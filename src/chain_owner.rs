const CHAIN_THREAD_NAME: &str = "elo-chain";

const CHAIN_IO_THREAD_NAME: &str = "elo-chain-io";

pub(crate) const CHAIN_COMMAND_CAPACITY: usize = 32;

const PENDING_MUTATING_CAPACITY: usize = CHAIN_COMMAND_CAPACITY;

const _: () = assert!(CHAIN_COMMAND_CAPACITY >= 1);
const _: () = assert!(PENDING_MUTATING_CAPACITY >= 1);

#[derive(Debug)]
pub enum ChainThreadError {
    Spawn(std::io::Error),
}

impl std::fmt::Display for ChainThreadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainThreadError::Spawn(error) => write!(f, "spawn chain thread: {error}"),
        }
    }
}

impl std::error::Error for ChainThreadError {}

#[derive(Debug)]
pub enum OpenChainError {
    Spawn(std::io::Error),
    Open(crate::storage::OpenError),
    Mempool(std::io::Error),
    ChannelClosed,
    ThreadPanicked,
}

impl std::fmt::Display for OpenChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenChainError::Spawn(error) => write!(f, "spawn chain thread: {error}"),
            OpenChainError::Open(error) => write!(f, "{error}"),
            OpenChainError::Mempool(error) => write!(f, "mempool: {error}"),
            OpenChainError::ThreadPanicked => write!(f, "chain thread panicked during open"),
            OpenChainError::ChannelClosed => write!(f, "chain thread stopped during open"),
        }
    }
}

impl std::error::Error for OpenChainError {}

#[derive(Debug)]
pub enum OpenChainProgressError<E> {
    Open(OpenChainError),
    Progress(E),
}

impl<E> From<crate::chain::OpenProgressError<E>> for OpenChainProgressError<E> {
    fn from(error: crate::chain::OpenProgressError<E>) -> OpenChainProgressError<E> {
        match error {
            crate::chain::OpenProgressError::Open(error) => {
                OpenChainProgressError::Open(OpenChainError::Open(error))
            }
            crate::chain::OpenProgressError::Progress(error) => {
                OpenChainProgressError::Progress(error)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenEvent {
    Migration(crate::storage::MigrationEvent),
    MempoolEntry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainCallError {
    Closed,
}

impl std::fmt::Display for ChainCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainCallError::Closed => write!(f, "chain owner thread is not running"),
        }
    }
}

impl std::error::Error for ChainCallError {}

#[derive(Debug)]
pub enum ChainShutdownError {
    ChannelClosed,
    Storage(crate::storage::StorageError),
    ThreadPanicked,
}

impl std::fmt::Display for ChainShutdownError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainShutdownError::ChannelClosed => {
                write!(f, "chain owner thread stopped before shutdown completed")
            }
            ChainShutdownError::Storage(error) => write!(f, "{error}"),
            ChainShutdownError::ThreadPanicked => write!(f, "chain owner thread panicked"),
        }
    }
}

impl std::error::Error for ChainShutdownError {}

type NodeWaitingReceiveResult = Result<
    (
        crate::net_processing::WaitingState,
        crate::net_processing::WaitingReceived,
    ),
    crate::net_processing::PeerError,
>;

pub(crate) struct AppliedReorg {
    pub(crate) fork_height: usize,
    pub(crate) connected_height: usize,
}

struct RecordReorg {
    reorg: Option<AppliedReorg>,
}

impl RecordReorg {
    fn new() -> Self {
        Self { reorg: None }
    }
}

impl crate::net_processing::BlockReorg for RecordReorg {
    fn reorg(&mut self, fork_height: usize, connected_height: usize) {
        assert!(self.reorg.is_none());
        self.reorg = Some(AppliedReorg {
            fork_height,
            connected_height,
        });
    }
}

pub(crate) enum NodeConnectBlocksOutcome {
    Connected {
        first: crate::utxo::ConnectedBlock,
        rest: Vec<crate::utxo::ConnectedBlock>,
        connected_height: usize,
        tip_height: usize,
    },
    OldestInvalid {
        error: crate::utxo::ConnectError,
        unconnected: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    },
    BufferedInvalid {
        first: crate::utxo::ConnectedBlock,
        rest: Vec<crate::utxo::ConnectedBlock>,
        error: crate::utxo::ConnectError,
        connected_height: usize,
        tip_height: usize,
        unconnected_tail: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    },
    Storage {
        error: crate::storage::StorageError,
        connected_height: usize,
    },
}

type NodeSyncingReceiveResult = (
    Option<AppliedReorg>,
    Result<
        (
            crate::net_processing::SyncingStateReceived,
            Option<crate::net_processing::Progress>,
        ),
        crate::net_processing::PeerError,
    >,
);

type NodeSyncedReceiveNonBlockResult = (
    Option<AppliedReorg>,
    Result<
        (
            crate::net_processing::SyncedState,
            crate::net_processing::SyncedReceived,
        ),
        crate::net_processing::PeerError,
    >,
);

type NodeSyncingTickResult = Result<
    (
        crate::net_processing::SyncingState,
        crate::net_processing::SyncingOutbound,
        std::time::Instant,
    ),
    crate::net_processing::PeerError,
>;

type NodeSyncedTickResult = Result<
    (
        crate::net_processing::SyncedState,
        crate::net_processing::SyncedOutbound,
        std::time::Instant,
    ),
    crate::net_processing::PeerError,
>;

enum ChainCommand {
    BlockHash {
        height: usize,
        reply: tokio::sync::oneshot::Sender<Option<bitcoin_hashes::sha256d::Hash>>,
    },
    Header {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<Option<crate::block::BlockHeader>>,
    },
    HeaderInfo {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<Option<crate::chain::HeaderInfo>>,
    },
    ConnectedHeaders {
        first: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
        reply: tokio::sync::oneshot::Sender<Vec<crate::chain::HeaderInfo>>,
    },
    BlockReadPlan {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::BlockReadPlan, crate::chain::ReadStoredBlockError>,
        >,
    },
    Flush {
        reply: tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>,
    },
    FilterHeight {
        reply: tokio::sync::oneshot::Sender<Option<usize>>,
    },
    BlockFilterReadPlan {
        height: usize,
        reply: tokio::sync::oneshot::Sender<Option<crate::chain::FilterReadPlan>>,
    },
    UtxoScan {
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::utxo::UtxoScan, crate::chain::ReadUtxoError>,
        >,
    },
    ForestVersion {
        reply: tokio::sync::oneshot::Sender<Option<crate::utxo_forest::ForestVersion>>,
    },
    TxposHeight {
        reply: tokio::sync::oneshot::Sender<Option<usize>>,
    },
    TxidHeight {
        reply: tokio::sync::oneshot::Sender<Option<usize>>,
    },
    ReadTransactionByTxid {
        txid: [u8; 32],
        reply: tokio::sync::oneshot::Sender<
            Result<Option<crate::index::StoredTransaction>, crate::index::IndexError>,
        >,
    },
    FilterReadPlan {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::FilterReadPlan, crate::chain::ReadIndexError>,
        >,
    },
    FilterReadEpoch {
        reply: tokio::sync::oneshot::Sender<Option<crate::storage::FilterReadEpoch>>,
    },
    TxIndexLookupPlan {
        txid: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::TxIndexLookupPlan, crate::chain::ReadIndexError>,
        >,
    },
    BlockTxIndexLookupPlan {
        block_hash: bitcoin_hashes::sha256d::Hash,
        txid: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<Option<crate::chain::TxIndexLookupPlan>>,
    },
    ResolveTxCandidates {
        epoch: crate::storage::TxIndexReadEpoch,
        candidates: Vec<crate::storage::TxCandidatePos>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::TxCandidatesResolution, crate::chain::ReadIndexError>,
        >,
    },
    TxIndexReadEpoch {
        reply: tokio::sync::oneshot::Sender<Option<crate::storage::TxIndexReadEpoch>>,
    },
    OpenIndexes {
        config: crate::index::IndexConfig,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::index::OpenedIndexes, crate::index::IndexError>,
        >,
    },
    PlanIndexBatch {
        request: crate::index::IndexPlanRequest,
        reply: tokio::sync::oneshot::Sender<
            Result<Option<crate::index::PlannedBatch>, crate::index::IndexError>,
        >,
    },
    PublishSnapshot {
        reply: tokio::sync::oneshot::Sender<()>,
    },
    RestartIfBelow {
        work_min: crate::pow::Work,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>,
    },
    DropUnconnectedHeaders {
        reply: tokio::sync::oneshot::Sender<Result<usize, crate::storage::StorageError>>,
    },
    MiningBase {
        clock: u64,
        reply: tokio::sync::oneshot::Sender<crate::chain::MiningBase>,
    },
    CheckBlockOnTip {
        raw: Vec<u8>,
        clock: u64,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::transaction::Amount, crate::submission::SubmitError>,
        >,
    },
    SubmitBlock {
        raw: Vec<u8>,
        clock: u64,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::submission::Accepted, crate::submission::SubmitError>,
        >,
    },
    SubmitBranch {
        branch: crate::submission::RawBranch,
        clock: u64,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::submission::Accepted, crate::submission::SubmitError>,
        >,
    },
    Mempool(crate::mempool_desk::MempoolCommand),
    NodeNewSyncing {
        work_min: crate::pow::Work,
        salt: crate::headerssync::Salt,
        timestamp: i64,
        reply: tokio::sync::oneshot::Sender<crate::net_processing::SyncingState>,
    },
    NodeWaitingIntoSyncing {
        waiting: crate::net_processing::WaitingState,
        work_min: crate::pow::Work,
        reply: tokio::sync::oneshot::Sender<crate::net_processing::SyncingState>,
    },
    NodeWaitingReceive {
        waiting: crate::net_processing::WaitingState,
        message: crate::transport::Message,
        now: std::time::Instant,
        reply: tokio::sync::oneshot::Sender<NodeWaitingReceiveResult>,
    },
    NodeSyncingReceive {
        state: Box<crate::net_processing::SyncingState>,
        message: crate::transport::Message,
        clock: u64,
        now: std::time::Instant,
        reply: tokio::sync::oneshot::Sender<NodeSyncingReceiveResult>,
    },
    NodeSyncedReceiveNonBlock {
        state: Box<crate::net_processing::SyncedState>,
        message: crate::transport::Message,
        clock: u64,
        now: std::time::Instant,
        reply: tokio::sync::oneshot::Sender<NodeSyncedReceiveNonBlockResult>,
    },
    NodeConnectBlocks {
        first: Box<crate::block::CheckedBlock>,
        rest: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
        reply: tokio::sync::oneshot::Sender<NodeConnectBlocksOutcome>,
    },
    NodeWindowPositions {
        start_height: std::num::NonZeroUsize,
        count: usize,
        reply: tokio::sync::oneshot::Sender<Vec<crate::chain::BlockPosition>>,
    },
    #[cfg(test)]
    SetConnectPauseGate {
        gate: Option<crate::block_decode_pool::DecodePauseGate>,
    },
    NodeSyncingTick {
        state: Box<crate::net_processing::SyncingState>,
        now: std::time::Instant,
        nonce: u64,
        reply: tokio::sync::oneshot::Sender<NodeSyncingTickResult>,
    },
    NodeSyncedTick {
        state: Box<crate::net_processing::SyncedState>,
        now: std::time::Instant,
        nonce: u64,
        reply: tokio::sync::oneshot::Sender<NodeSyncedTickResult>,
    },
    #[cfg(test)]
    ExtendHeaders {
        headers: crate::protocol::Headers,
        clock: u64,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::chain::ExtendError>>,
    },
    #[cfg(test)]
    ExtendOnLocator {
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
        reply: tokio::sync::oneshot::Sender<
            Result<Option<crate::chain::Extended>, crate::chain::ExtendError>,
        >,
    },
    #[cfg(test)]
    BlockPosition {
        height: std::num::NonZeroUsize,
        reply: tokio::sync::oneshot::Sender<Option<crate::chain::BlockPosition>>,
    },
    #[cfg(test)]
    ConnectBlocks {
        first: Box<crate::block::CheckedBlock>,
        rest: Vec<crate::block::CheckedBlock>,
        reply: tokio::sync::oneshot::Sender<
            Result<
                (
                    crate::utxo::ConnectedBlock,
                    Vec<crate::utxo::ConnectedBlock>,
                ),
                crate::utxo::ConnectError,
            >,
        >,
    },
    Shutdown {
        flush: bool,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>,
    },
}

impl ChainCommand {
    fn is_read_only_during_io(&self) -> bool {
        match self {
            ChainCommand::BlockHash { .. }
            | ChainCommand::Header { .. }
            | ChainCommand::HeaderInfo { .. }
            | ChainCommand::ConnectedHeaders { .. }
            | ChainCommand::BlockReadPlan { .. }
            | ChainCommand::FilterHeight { .. }
            | ChainCommand::BlockFilterReadPlan { .. }
            | ChainCommand::TxposHeight { .. }
            | ChainCommand::TxidHeight { .. }
            | ChainCommand::ReadTransactionByTxid { .. }
            | ChainCommand::FilterReadPlan { .. }
            | ChainCommand::FilterReadEpoch { .. }
            | ChainCommand::TxIndexLookupPlan { .. }
            | ChainCommand::BlockTxIndexLookupPlan { .. }
            | ChainCommand::ResolveTxCandidates { .. }
            | ChainCommand::TxIndexReadEpoch { .. }
            | ChainCommand::PlanIndexBatch { .. }
            | ChainCommand::PublishSnapshot { .. }
            | ChainCommand::MiningBase { .. }
            | ChainCommand::NodeNewSyncing { .. }
            | ChainCommand::NodeWaitingIntoSyncing { .. }
            | ChainCommand::NodeWaitingReceive { .. }
            | ChainCommand::NodeWindowPositions { .. }
            | ChainCommand::NodeSyncingTick { .. }
            | ChainCommand::NodeSyncedTick { .. } => true,
            #[cfg(test)]
            ChainCommand::SetConnectPauseGate { .. } | ChainCommand::BlockPosition { .. } => true,
            ChainCommand::Flush { .. }
            | ChainCommand::UtxoScan { .. }
            | ChainCommand::ForestVersion { .. }
            | ChainCommand::OpenIndexes { .. }
            | ChainCommand::RestartIfBelow { .. }
            | ChainCommand::DropUnconnectedHeaders { .. }
            | ChainCommand::CheckBlockOnTip { .. }
            | ChainCommand::SubmitBlock { .. }
            | ChainCommand::SubmitBranch { .. }
            | ChainCommand::Mempool(_)
            | ChainCommand::NodeSyncingReceive { .. }
            | ChainCommand::NodeSyncedReceiveNonBlock { .. }
            | ChainCommand::NodeConnectBlocks { .. }
            | ChainCommand::Shutdown { .. } => false,
            #[cfg(test)]
            ChainCommand::ExtendHeaders { .. }
            | ChainCommand::ExtendOnLocator { .. }
            | ChainCommand::ConnectBlocks { .. } => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IoMode {
    BackgroundWorker,
    #[cfg(test)]
    Inline,
}

enum WorkerJob {
    Checkpoint(crate::chain::CheckpointIoJob),
    Compaction(crate::chain::CompactionIoJob),
}

enum WorkerOutcome {
    Checkpoint(crate::chain::CheckpointIoResult),
    Compaction(crate::chain::CompactionIoResult),
}

struct IoWorker {
    mode: IoMode,
    job_tx: Option<std::sync::mpsc::SyncSender<WorkerJob>>,
    done_rx: tokio::sync::mpsc::Receiver<WorkerOutcome>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl IoWorker {
    fn spawn(mode: IoMode) -> Result<IoWorker, std::io::Error> {
        let (done_tx, done_rx) = tokio::sync::mpsc::channel(1);
        match mode {
            IoMode::BackgroundWorker => {
                let (job_tx, job_rx) = std::sync::mpsc::sync_channel::<WorkerJob>(1);
                let join = std::thread::Builder::new()
                    .name(String::from(CHAIN_IO_THREAD_NAME))
                    .spawn(move || {
                        while let Ok(job) = job_rx.recv() {
                            let outcome = match job {
                                WorkerJob::Checkpoint(job) => WorkerOutcome::Checkpoint(job.run()),
                                WorkerJob::Compaction(job) => WorkerOutcome::Compaction(job.run()),
                            };
                            if done_tx.blocking_send(outcome).is_err() {
                                break;
                            }
                        }
                    })?;
                Ok(IoWorker {
                    mode,
                    job_tx: Some(job_tx),
                    done_rx,
                    join: Some(join),
                })
            }
            #[cfg(test)]
            IoMode::Inline => Ok(IoWorker {
                mode,
                job_tx: None,
                done_rx,
                join: None,
            }),
        }
    }

    fn shutdown(mut self) {
        drop(self.job_tx.take());
        if let Some(join) = self.join.take() {
            join.join().expect("chain io worker panicked");
        }
    }
}

const INDEX_READ_ATTEMPTS_MAX: usize = 2;

const UTXO_SCAN_ATTEMPTS_MAX: usize = 2;

#[derive(Debug, Default)]
struct StopOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum IndexReadAttempt<T, E> {
    Settled(Result<T, E>),
    Stale,
}

async fn retry_index_read<T, E: From<crate::index::IndexError>>(
    attempt: impl AsyncFn() -> Result<IndexReadAttempt<T, E>, ChainCallError>,
) -> Result<Result<T, E>, ChainCallError> {
    for _ in 0..INDEX_READ_ATTEMPTS_MAX {
        match attempt().await? {
            IndexReadAttempt::Settled(result) => return Ok(result),
            IndexReadAttempt::Stale => {}
        }
    }
    let changed = crate::index::IndexError::new(crate::index::IndexErrorKind::ChangedDuringRead);
    Ok(Err(E::from(changed)))
}

async fn spawn_index_read<T: Send + 'static>(
    read_slot: impl Send + 'static,
    read: impl FnOnce() -> Result<T, crate::index::IndexError> + Send + 'static,
) -> Result<T, crate::index::IndexError> {
    tokio::task::spawn_blocking(move || {
        let _read_slot = read_slot;
        read()
    })
    .await
    .unwrap_or_else(|_| {
        Err(crate::index::IndexError::new(
            crate::index::IndexErrorKind::ReadTaskFailed,
        ))
    })
}

#[derive(Clone, Debug)]
pub struct ChainHandle {
    pub(crate) peers: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub(crate) indexes: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub(crate) utxo_scans: std::sync::Arc<tokio::sync::Mutex<()>>,
    tx: tokio::sync::mpsc::Sender<ChainCommand>,
    snapshot: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    mempool: tokio::sync::watch::Receiver<crate::mempool::Stats>,
    mempool_load_outcome: crate::mempool_persist::LoadOutcome,
    announcements: tokio::sync::broadcast::Sender<crate::tx_relay::Announcement>,
    mempool_wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
}

#[derive(Debug)]
pub struct ChainOwner {
    tx: tokio::sync::mpsc::Sender<ChainCommand>,
    join: std::thread::JoinHandle<()>,
}

impl ChainOwner {
    pub fn spawn_with_config(
        network: crate::chainparams::Network,
        mempool_bytes: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
    ) -> Result<(ChainOwner, ChainHandle), ChainThreadError> {
        let inner = crate::chain::ChainInner::new_with_config(network, script_pool);
        Self::spawn(inner, mempool_bytes)
    }

    #[cfg(test)]
    pub(crate) fn spawn_from_chain(chain: crate::chain::Chain) -> (ChainOwner, ChainHandle) {
        Self::spawn_with_mode(
            chain.into_inner(),
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            IoMode::BackgroundWorker,
        )
        .expect("spawn test chain thread")
    }

    #[cfg(test)]
    pub(crate) fn spawn_inline_from_chain(chain: crate::chain::Chain) -> (ChainOwner, ChainHandle) {
        Self::spawn_with_mode(
            chain.into_inner(),
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            IoMode::Inline,
        )
        .expect("spawn inline test chain thread")
    }

    fn spawn(
        inner: crate::chain::ChainInner,
        mempool_bytes: std::num::NonZeroUsize,
    ) -> Result<(ChainOwner, ChainHandle), ChainThreadError> {
        Self::spawn_with_mode(inner, mempool_bytes, IoMode::BackgroundWorker)
    }

    fn spawn_with_mode(
        mut inner: crate::chain::ChainInner,
        mempool_bytes: std::num::NonZeroUsize,
        mode: IoMode,
    ) -> Result<(ChainOwner, ChainHandle), ChainThreadError> {
        let initial = inner.snapshot();
        let (snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(initial);
        inner.attach_snapshot_sender(snapshot_tx);
        let mempool = crate::mempool::Mempool::new(mempool_bytes, crate::net::nonce());
        let mempool_rx = mempool.watch_stats();
        let announcements = crate::mempool_desk::announcements();
        let owner_announcements = announcements.clone();
        let mempool_wipes = crate::mempool_desk::mempool_wipes();
        let owner_wipes = mempool_wipes.clone();
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(CHAIN_COMMAND_CAPACITY);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(ChainThreadError::Spawn)?;
        let worker = IoWorker::spawn(mode).map_err(ChainThreadError::Spawn)?;
        let join = std::thread::Builder::new()
            .name(String::from(CHAIN_THREAD_NAME))
            .spawn(move || {
                let desk =
                    crate::mempool_desk::MempoolDesk::new(mempool, &mut inner, owner_announcements);
                owner_loop(inner, desk, owner_wipes, cmd_rx, runtime, worker);
            })
            .map_err(ChainThreadError::Spawn)?;
        Ok(Self::with_handle(
            cmd_tx,
            snapshot_rx,
            mempool_rx,
            crate::mempool_persist::LoadOutcome::Missing,
            announcements,
            mempool_wipes,
            join,
        ))
    }

    fn with_handle(
        tx: tokio::sync::mpsc::Sender<ChainCommand>,
        snapshot: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
        mempool: tokio::sync::watch::Receiver<crate::mempool::Stats>,
        mempool_load_outcome: crate::mempool_persist::LoadOutcome,
        announcements: tokio::sync::broadcast::Sender<crate::tx_relay::Announcement>,
        mempool_wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
        join: std::thread::JoinHandle<()>,
    ) -> (Self, ChainHandle) {
        let handle = ChainHandle {
            tx: tx.clone(),
            snapshot,
            mempool,
            mempool_load_outcome,
            announcements,
            mempool_wipes,
            peers: Default::default(),
            indexes: Default::default(),
            utxo_scans: Default::default(),
        };
        (Self { tx, join }, handle)
    }

    pub async fn open_with_nursery_bytes(
        network: crate::chainparams::Network,
        dir: std::path::PathBuf,
        clock: u64,
        nursery_bytes_budget: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
    ) -> Result<(ChainOwner, ChainHandle), OpenChainError> {
        match ChainOwner::open_with_nursery_bytes_and_progress(
            network,
            dir,
            clock,
            nursery_bytes_budget,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            script_pool,
            |_| Ok::<(), std::convert::Infallible>(()),
        )
        .await
        {
            Ok(opened) => Ok(opened),
            Err(OpenChainProgressError::Open(error)) => Err(error),
            Err(OpenChainProgressError::Progress(never)) => match never {},
        }
    }

    pub async fn open_with_nursery_bytes_and_progress<E: Send + 'static>(
        network: crate::chainparams::Network,
        dir: std::path::PathBuf,
        clock: u64,
        nursery_bytes_budget: std::num::NonZeroUsize,
        mempool_bytes: std::num::NonZeroUsize,
        script_pool: crate::script_pool::ScriptPool,
        on_event: impl FnMut(OpenEvent) -> Result<(), E> + Send + 'static,
    ) -> Result<(ChainOwner, ChainHandle), OpenChainProgressError<E>> {
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(CHAIN_COMMAND_CAPACITY);
        let (open_tx, open_rx) = tokio::sync::oneshot::channel();
        let mut mempool = crate::mempool::Mempool::new(mempool_bytes, crate::net::nonce());
        let mempool_rx = mempool.watch_stats();
        let announcements = crate::mempool_desk::announcements();
        let owner_announcements = announcements.clone();
        let mempool_wipes = crate::mempool_desk::mempool_wipes();
        let owner_wipes = mempool_wipes.clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(|error| OpenChainProgressError::Open(OpenChainError::Spawn(error)))?;
        let worker = IoWorker::spawn(IoMode::BackgroundWorker)
            .map_err(|error| OpenChainProgressError::Open(OpenChainError::Spawn(error)))?;
        let join = std::thread::Builder::new()
            .name(String::from(CHAIN_THREAD_NAME))
            .spawn(move || {
                let opened = open_chain_and_mempool(
                    network,
                    &dir,
                    clock,
                    nursery_bytes_budget,
                    script_pool,
                    &mut mempool,
                    on_event,
                );
                match opened {
                    Ok((mut inner, outcome)) => {
                        let initial = inner.snapshot();
                        let (snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(initial);
                        inner.attach_snapshot_sender(snapshot_tx);
                        if open_tx.send(Ok((snapshot_rx, outcome))).is_err() {
                            worker.shutdown();
                            return;
                        }
                        let desk = crate::mempool_desk::MempoolDesk::new(
                            mempool,
                            &mut inner,
                            owner_announcements,
                        );
                        owner_loop(inner, desk, owner_wipes, cmd_rx, runtime, worker);
                    }
                    Err(error) => {
                        worker.shutdown();
                        let _ = open_tx.send(Err(error));
                    }
                }
            })
            .map_err(|error| OpenChainProgressError::Open(OpenChainError::Spawn(error)))?;

        let failure = match open_rx.await {
            Ok(Ok((snapshot, outcome))) => {
                return Ok(Self::with_handle(
                    cmd_tx,
                    snapshot,
                    mempool_rx,
                    outcome,
                    announcements,
                    mempool_wipes,
                    join,
                ));
            }
            Ok(Err(error)) => error,
            Err(_) => OpenChainProgressError::Open(OpenChainError::ChannelClosed),
        };
        join.join()
            .map_err(|_| OpenChainProgressError::Open(OpenChainError::ThreadPanicked))?;
        Err(failure)
    }

    pub async fn shutdown(self) -> Result<(), ChainShutdownError> {
        self.shutdown_inner(true).await
    }

    pub async fn shutdown_without_flush(self) -> Result<(), ChainShutdownError> {
        self.shutdown_inner(false).await
    }

    #[cfg(test)]
    pub(crate) fn shutdown_without_flush_blocking(self) -> Result<(), ChainShutdownError> {
        let (reply, mut result) = tokio::sync::oneshot::channel();
        let mut command = ChainCommand::Shutdown {
            flush: false,
            reply,
        };
        let sent = loop {
            match self.tx.try_send(command) {
                Ok(()) => break true,
                Err(tokio::sync::mpsc::error::TrySendError::Full(unsent)) => {
                    command = unsent;
                    std::thread::yield_now();
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => break false,
            }
        };
        drop(self.tx);
        self.join
            .join()
            .map_err(|_| ChainShutdownError::ThreadPanicked)?;
        if !sent {
            return Err(ChainShutdownError::ChannelClosed);
        }
        result
            .try_recv()
            .map_err(|_| ChainShutdownError::ChannelClosed)?
            .map_err(ChainShutdownError::Storage)
    }

    async fn shutdown_inner(self, flush: bool) -> Result<(), ChainShutdownError> {
        let (reply, result) = tokio::sync::oneshot::channel();
        let sent = self.tx.send(ChainCommand::Shutdown { flush, reply }).await;
        drop(self.tx);
        let result = match sent {
            Ok(()) => result.await.map_err(|_| ChainShutdownError::ChannelClosed),
            Err(_) => Err(ChainShutdownError::ChannelClosed),
        };
        self.join
            .join()
            .map_err(|_| ChainShutdownError::ThreadPanicked)?;
        result?.map_err(ChainShutdownError::Storage)
    }
}

impl ChainHandle {
    pub fn snapshot(&self) -> crate::chain::ChainSnapshot {
        *self.snapshot.borrow()
    }

    pub fn network(&self) -> crate::chainparams::Network {
        self.snapshot().network()
    }

    pub(crate) fn watch_receiver(
        &self,
    ) -> tokio::sync::watch::Receiver<crate::chain::ChainSnapshot> {
        self.snapshot.clone()
    }

    pub(crate) fn watch_mempool(&self) -> tokio::sync::watch::Receiver<crate::mempool::Stats> {
        self.mempool.clone()
    }

    pub fn mempool_load_outcome(&self) -> crate::mempool_persist::LoadOutcome {
        self.mempool_load_outcome
    }

    async fn start_call<R>(
        &self,
        make_cmd: impl FnOnce(tokio::sync::oneshot::Sender<R>) -> ChainCommand,
    ) -> Result<tokio::sync::oneshot::Receiver<R>, ChainCallError> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.tx
            .send(make_cmd(reply))
            .await
            .map_err(|_| ChainCallError::Closed)?;
        Ok(result)
    }

    async fn call<R>(
        &self,
        make_cmd: impl FnOnce(tokio::sync::oneshot::Sender<R>) -> ChainCommand,
    ) -> Result<R, ChainCallError> {
        self.start_call(make_cmd)
            .await?
            .await
            .map_err(|_| ChainCallError::Closed)
    }

    pub(crate) async fn block_hash(
        &self,
        height: usize,
    ) -> Result<Option<bitcoin_hashes::sha256d::Hash>, ChainCallError> {
        self.call(|reply| ChainCommand::BlockHash { height, reply })
            .await
    }

    pub(crate) async fn header(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<crate::block::BlockHeader>, ChainCallError> {
        self.call(|reply| ChainCommand::Header { hash, reply })
            .await
    }

    pub(crate) async fn header_info(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<crate::chain::HeaderInfo>, ChainCallError> {
        self.call(|reply| ChainCommand::HeaderInfo { hash, reply })
            .await
    }

    pub(crate) async fn connected_headers(
        &self,
        first: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
    ) -> Result<Vec<crate::chain::HeaderInfo>, ChainCallError> {
        self.call(|reply| ChainCommand::ConnectedHeaders {
            first,
            count_max,
            reply,
        })
        .await
    }

    pub(crate) async fn block_read_plan(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<
        Result<crate::chain::BlockReadPlan, crate::chain::ReadStoredBlockError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::BlockReadPlan { hash, reply })
            .await
    }

    pub async fn flush(&self) -> Result<Result<(), crate::storage::StorageError>, ChainCallError> {
        self.call(|reply| ChainCommand::Flush { reply }).await
    }

    pub async fn filter_height(&self) -> Result<Option<usize>, ChainCallError> {
        self.call(|reply| ChainCommand::FilterHeight { reply })
            .await
    }

    pub async fn read_block_filter(
        &self,
        height: usize,
    ) -> Result<Result<Option<crate::index::StoredFilter>, crate::index::IndexError>, ChainCallError>
    {
        retry_index_read(async || {
            let Some(plan) = self
                .call(|reply| ChainCommand::BlockFilterReadPlan { height, reply })
                .await?
            else {
                return Ok(IndexReadAttempt::Settled(Ok(None)));
            };
            self.attempt_filter_read(plan, (), std::convert::identity)
                .await
        })
        .await
    }

    pub(crate) async fn utxo_stats(
        &self,
        hash: crate::utxo::UtxoSetHash,
    ) -> Result<Result<crate::utxo::UtxoSetStats, crate::chain::ReadUtxoError>, ChainCallError>
    {
        let slot = std::sync::Arc::clone(&self.utxo_scans).lock_owned().await;
        let slot = std::sync::Arc::new(slot);
        let stop = StopOnDrop::default();
        for _ in 0..UTXO_SCAN_ATTEMPTS_MAX {
            let scan = self
                .call(|reply| ChainCommand::UtxoScan {
                    stop: std::sync::Arc::clone(&stop.0),
                    reply,
                })
                .await?;
            let scan = match scan {
                Ok(scan) => scan,
                Err(error) => return Ok(Err(error)),
            };
            let version = scan.version();
            let slot = std::sync::Arc::clone(&slot);
            let scanned = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                scan.run(hash)
            })
            .await;
            let error = match scanned {
                Ok(Ok(stats)) => return Ok(Ok(stats)),
                Ok(Err(error)) => error,
                Err(_) => return Ok(Err(crate::chain::ReadUtxoError::ScanTaskFailed)),
            };
            let current = self
                .call(|reply| ChainCommand::ForestVersion { reply })
                .await?;
            if version == current {
                return Ok(Err(error.into()));
            }
        }
        Ok(Err(crate::chain::ReadUtxoError::ChangedDuringScan))
    }

    pub(crate) async fn unspent_output(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
        view: crate::mempool_desk::CoinView,
    ) -> Result<
        Result<Option<crate::mempool_desk::UnspentOutput>, crate::chain::ReadUtxoError>,
        ChainCallError,
    > {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Unspent {
            outpoint,
            view,
            reply,
        })
        .await
    }

    pub async fn txpos_height(&self) -> Result<Option<usize>, ChainCallError> {
        self.call(|reply| ChainCommand::TxposHeight { reply }).await
    }

    pub async fn txid_height(&self) -> Result<Option<usize>, ChainCallError> {
        self.call(|reply| ChainCommand::TxidHeight { reply }).await
    }

    pub async fn read_transaction_by_txid(
        &self,
        txid: [u8; 32],
    ) -> Result<
        Result<Option<crate::index::StoredTransaction>, crate::index::IndexError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::ReadTransactionByTxid { txid, reply })
            .await
    }

    pub(crate) fn index_status(
        &self,
    ) -> Result<(usize, crate::chain::ActiveIndexHeights), ChainCallError> {
        if self.tx.is_closed() {
            return Err(ChainCallError::Closed);
        }
        let snapshot = self.snapshot();
        Ok((snapshot.block_count(), snapshot.indexes))
    }

    pub(crate) async fn filter_read_plan(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Result<crate::chain::FilterReadPlan, crate::chain::ReadIndexError>, ChainCallError>
    {
        self.call(|reply| ChainCommand::FilterReadPlan { hash, reply })
            .await
    }

    pub(crate) async fn filter_read_epoch(
        &self,
    ) -> Result<Option<crate::storage::FilterReadEpoch>, ChainCallError> {
        self.call(|reply| ChainCommand::FilterReadEpoch { reply })
            .await
    }

    pub(crate) async fn tx_index_lookup_plan(
        &self,
        txid: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Result<crate::chain::TxIndexLookupPlan, crate::chain::ReadIndexError>, ChainCallError>
    {
        self.call(|reply| ChainCommand::TxIndexLookupPlan { txid, reply })
            .await
    }

    pub(crate) async fn block_tx_index_lookup_plan(
        &self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        txid: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<crate::chain::TxIndexLookupPlan>, ChainCallError> {
        self.call(|reply| ChainCommand::BlockTxIndexLookupPlan {
            block_hash,
            txid,
            reply,
        })
        .await
    }

    pub(crate) async fn resolve_tx_candidates(
        &self,
        epoch: crate::storage::TxIndexReadEpoch,
        candidates: Vec<crate::storage::TxCandidatePos>,
    ) -> Result<
        Result<crate::chain::TxCandidatesResolution, crate::chain::ReadIndexError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::ResolveTxCandidates {
            epoch,
            candidates,
            reply,
        })
        .await
    }

    pub(crate) async fn tx_index_read_epoch(
        &self,
    ) -> Result<Option<crate::storage::TxIndexReadEpoch>, ChainCallError> {
        self.call(|reply| ChainCommand::TxIndexReadEpoch { reply })
            .await
    }

    async fn attempt_filter_read<T: Send + 'static>(
        &self,
        plan: crate::chain::FilterReadPlan,
        read_slot: impl Send + 'static,
        render: impl FnOnce(crate::index::StoredFilter) -> T + Send + 'static,
    ) -> Result<IndexReadAttempt<Option<T>, crate::index::IndexError>, ChainCallError> {
        let epoch = plan.epoch();
        let result = spawn_index_read(read_slot, move || Ok(plan.read()?.map(render))).await;
        if let Err(error) = result
            && error.is_corrupt()
            && self.filter_read_epoch().await? != Some(epoch)
        {
            return Ok(IndexReadAttempt::Stale);
        }
        Ok(IndexReadAttempt::Settled(result))
    }

    pub(crate) async fn read_filter_by_hash<T: Send + 'static>(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
        render: impl FnOnce(crate::index::StoredFilter) -> T + Clone + Send + 'static,
    ) -> Result<Result<T, crate::chain::ReadIndexError>, ChainCallError> {
        retry_index_read(async || {
            let plan = match self.filter_read_plan(hash).await? {
                Ok(plan) => plan,
                Err(error) => return Ok(IndexReadAttempt::Settled(Err(error))),
            };
            let attempt = self
                .attempt_filter_read(plan, read_slot.clone(), render.clone())
                .await?;
            Ok(match attempt {
                IndexReadAttempt::Stale => IndexReadAttempt::Stale,
                IndexReadAttempt::Settled(result) => IndexReadAttempt::Settled(
                    result
                        .map_err(crate::chain::ReadIndexError::Index)
                        .and_then(|found| {
                            found.ok_or(crate::chain::ReadIndexError::FilterNotFound)
                        }),
                ),
            })
        })
        .await
    }

    pub(crate) async fn read_indexed_transaction<T: Send + 'static>(
        &self,
        txid: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
        render: impl FnOnce(crate::chain::IndexedTransaction) -> T + Clone + Send + 'static,
    ) -> Result<Result<T, crate::chain::ReadIndexError>, ChainCallError> {
        retry_index_read(async || {
            self.attempt_indexed_transaction_read(txid, read_slot.clone(), render.clone())
                .await
        })
        .await
    }

    pub(crate) async fn read_indexed_transaction_in_block<T: Send + 'static>(
        &self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        txid: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
        render: impl FnOnce(crate::chain::IndexedTransaction) -> T + Clone + Send + 'static,
    ) -> Result<crate::chain::BlockTransactionLookup<T>, ChainCallError> {
        let lookup = retry_index_read(async || {
            self.attempt_block_transaction_read(block_hash, txid, read_slot.clone(), render.clone())
                .await
        })
        .await?;
        Ok(lookup.unwrap_or(crate::chain::BlockTransactionLookup::Unavailable))
    }

    pub(crate) async fn indexed_block_read_plan(
        &self,
        txid: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
    ) -> Result<Result<crate::chain::BlockReadPlan, crate::chain::ReadIndexError>, ChainCallError>
    {
        retry_index_read(async || {
            let block_hash = match self
                .attempt_indexed_transaction_read(txid, read_slot.clone(), |indexed| {
                    indexed.stored.block_hash
                })
                .await?
            {
                IndexReadAttempt::Settled(Ok(block_hash)) => block_hash,
                IndexReadAttempt::Settled(Err(error)) => {
                    return Ok(IndexReadAttempt::Settled(Err(error)));
                }
                IndexReadAttempt::Stale => return Ok(IndexReadAttempt::Stale),
            };
            Ok(match self.block_read_plan(block_hash).await? {
                Ok(plan) => IndexReadAttempt::Settled(Ok(plan)),
                Err(_) => IndexReadAttempt::Stale,
            })
        })
        .await
    }

    async fn attempt_block_transaction_read<T: Send + 'static>(
        &self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        txid: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
        render: impl FnOnce(crate::chain::IndexedTransaction) -> T + Send + 'static,
    ) -> Result<
        IndexReadAttempt<crate::chain::BlockTransactionLookup<T>, crate::chain::ReadIndexError>,
        ChainCallError,
    > {
        use crate::chain::BlockTransactionLookup;
        let Some(plan) = self.block_tx_index_lookup_plan(block_hash, txid).await? else {
            return Ok(IndexReadAttempt::Settled(Ok(
                BlockTransactionLookup::Unavailable,
            )));
        };
        let epoch = plan.epoch();
        let mut candidates = match self.attempt_candidates(plan, read_slot.clone()).await? {
            IndexReadAttempt::Settled(Ok(candidates)) => candidates,
            IndexReadAttempt::Settled(Err(error)) => {
                return Ok(IndexReadAttempt::Settled(Err(error)));
            }
            IndexReadAttempt::Stale => return Ok(IndexReadAttempt::Stale),
        };
        candidates.retain(|candidate| candidate.block_hash() == block_hash);
        if candidates.is_empty() {
            return Ok(IndexReadAttempt::Settled(Ok(
                BlockTransactionLookup::Missing,
            )));
        }
        let attempt = self
            .attempt_candidates_read(txid, epoch, candidates, read_slot, move |indexed| {
                assert_eq!(indexed.stored.block_hash, block_hash);
                assert_eq!(indexed.stored.txid, txid);
                render(indexed)
            })
            .await?;
        Ok(match attempt {
            IndexReadAttempt::Settled(result) => IndexReadAttempt::Settled(result.map(|found| {
                found.map_or(
                    BlockTransactionLookup::Unavailable,
                    BlockTransactionLookup::Found,
                )
            })),
            IndexReadAttempt::Stale => IndexReadAttempt::Stale,
        })
    }

    async fn attempt_indexed_transaction_read<T: Send + 'static>(
        &self,
        txid: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
        render: impl FnOnce(crate::chain::IndexedTransaction) -> T + Send + 'static,
    ) -> Result<IndexReadAttempt<T, crate::chain::ReadIndexError>, ChainCallError> {
        use crate::chain::ReadIndexError;
        let plan = match self.tx_index_lookup_plan(txid).await? {
            Ok(plan) => plan,
            Err(error) => return Ok(IndexReadAttempt::Settled(Err(error))),
        };
        let epoch = plan.epoch();
        let candidates = match self.attempt_candidates(plan, read_slot.clone()).await? {
            IndexReadAttempt::Settled(Ok(candidates)) => candidates,
            IndexReadAttempt::Settled(Err(error)) => {
                return Ok(IndexReadAttempt::Settled(Err(error)));
            }
            IndexReadAttempt::Stale => return Ok(IndexReadAttempt::Stale),
        };
        if candidates.is_empty() {
            return Ok(IndexReadAttempt::Settled(Err(
                ReadIndexError::TransactionNotFound,
            )));
        }
        let attempt = self
            .attempt_candidates_read(txid, epoch, candidates, read_slot, render)
            .await?;
        Ok(match attempt {
            IndexReadAttempt::Settled(result) => IndexReadAttempt::Settled(
                result.and_then(|found| found.ok_or(ReadIndexError::TransactionNotFound)),
            ),
            IndexReadAttempt::Stale => IndexReadAttempt::Stale,
        })
    }

    async fn attempt_candidates(
        &self,
        plan: crate::chain::TxIndexLookupPlan,
        read_slot: impl Send + 'static,
    ) -> Result<
        IndexReadAttempt<Vec<crate::chain::ResolvedTxCandidate>, crate::chain::ReadIndexError>,
        ChainCallError,
    > {
        use crate::chain::TxCandidatesResolution;
        let epoch = plan.epoch();
        let candidates = match spawn_index_read(read_slot, move || plan.find_candidates()).await {
            Ok(candidates) => candidates,
            Err(error) => return self.settle_tx_index_error(error, epoch).await,
        };
        if candidates.is_empty() {
            return Ok(IndexReadAttempt::Settled(Ok(Vec::new())));
        }
        Ok(match self.resolve_tx_candidates(epoch, candidates).await? {
            Ok(TxCandidatesResolution::Ready(resolved)) => IndexReadAttempt::Settled(Ok(resolved)),
            Ok(TxCandidatesResolution::Stale) => IndexReadAttempt::Stale,
            Err(error) => IndexReadAttempt::Settled(Err(error)),
        })
    }

    async fn attempt_candidates_read<T: Send + 'static>(
        &self,
        txid: bitcoin_hashes::sha256d::Hash,
        epoch: crate::storage::TxIndexReadEpoch,
        candidates: Vec<crate::chain::ResolvedTxCandidate>,
        read_slot: impl Send + 'static,
        render: impl FnOnce(crate::chain::IndexedTransaction) -> T + Send + 'static,
    ) -> Result<IndexReadAttempt<Option<T>, crate::chain::ReadIndexError>, ChainCallError> {
        assert!(!candidates.is_empty());
        let read = spawn_index_read(read_slot, move || {
            let found = crate::chain::resolve_and_verify_tx_candidates(txid, &candidates)?;
            Ok(found.map(render))
        });
        match read.await {
            Ok(None) if self.tx_index_read_epoch().await? != Some(epoch) => {
                Ok(IndexReadAttempt::Stale)
            }
            Ok(found) => Ok(IndexReadAttempt::Settled(Ok(found))),
            Err(error) => self.settle_tx_index_error(error, epoch).await,
        }
    }

    async fn settle_tx_index_error<T>(
        &self,
        error: crate::index::IndexError,
        epoch: crate::storage::TxIndexReadEpoch,
    ) -> Result<IndexReadAttempt<T, crate::chain::ReadIndexError>, ChainCallError> {
        if error.is_corrupt() && self.tx_index_read_epoch().await? != Some(epoch) {
            return Ok(IndexReadAttempt::Stale);
        }
        Ok(IndexReadAttempt::Settled(Err(
            crate::chain::ReadIndexError::Index(error),
        )))
    }

    pub(crate) async fn open_indexes(
        &self,
        config: crate::index::IndexConfig,
    ) -> Result<Result<crate::index::OpenedIndexes, crate::index::IndexError>, ChainCallError> {
        self.call(|reply| ChainCommand::OpenIndexes { config, reply })
            .await
    }

    pub(crate) async fn start_plan_index_batch(
        &self,
        request: crate::index::IndexPlanRequest,
    ) -> Result<crate::index::IndexPlanReply, ChainCallError> {
        self.start_call(|reply| ChainCommand::PlanIndexBatch { request, reply })
            .await
    }

    pub(crate) async fn start_publish_snapshot(
        &self,
    ) -> Result<tokio::sync::oneshot::Receiver<()>, ChainCallError> {
        self.start_call(|reply| ChainCommand::PublishSnapshot { reply })
            .await
    }

    pub(crate) async fn restart_if_below(
        &self,
        work_min: crate::pow::Work,
    ) -> Result<Result<(), crate::storage::StorageError>, ChainCallError> {
        self.call(|reply| ChainCommand::RestartIfBelow { work_min, reply })
            .await
    }

    pub async fn drop_unconnected_headers(
        &self,
    ) -> Result<Result<usize, crate::storage::StorageError>, ChainCallError> {
        self.call(|reply| ChainCommand::DropUnconnectedHeaders { reply })
            .await
    }

    pub(crate) async fn mining_base(
        &self,
        clock: u64,
    ) -> Result<crate::chain::MiningBase, ChainCallError> {
        self.call(|reply| ChainCommand::MiningBase { clock, reply })
            .await
    }

    pub(crate) async fn check_block_on_tip(
        &self,
        raw: Vec<u8>,
        clock: u64,
    ) -> Result<Result<crate::transaction::Amount, crate::submission::SubmitError>, ChainCallError>
    {
        self.call(|reply| ChainCommand::CheckBlockOnTip { raw, clock, reply })
            .await
    }

    pub(crate) async fn submit_block(
        &self,
        raw: Vec<u8>,
        clock: u64,
    ) -> Result<Result<crate::submission::Accepted, crate::submission::SubmitError>, ChainCallError>
    {
        self.call(|reply| ChainCommand::SubmitBlock { raw, clock, reply })
            .await
    }

    pub(crate) async fn submit_branch(
        &self,
        branch: crate::submission::RawBranch,
        clock: u64,
    ) -> Result<Result<crate::submission::Accepted, crate::submission::SubmitError>, ChainCallError>
    {
        self.call(|reply| ChainCommand::SubmitBranch {
            branch,
            clock,
            reply,
        })
        .await
    }

    async fn call_mempool<R>(
        &self,
        make_command: impl FnOnce(
            tokio::sync::oneshot::Sender<R>,
        ) -> crate::mempool_desk::MempoolCommand,
    ) -> Result<R, ChainCallError> {
        self.call(|reply| ChainCommand::Mempool(make_command(reply)))
            .await
    }

    pub(crate) async fn accept_transaction(
        &self,
        transaction: crate::transaction::Transaction,
        clock: u64,
    ) -> Result<Result<(), crate::mempool_accept::Error>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Accept {
            transaction: Box::new(transaction),
            clock,
            reply,
        })
        .await
    }

    pub(crate) async fn send_transaction(
        &self,
        transaction: crate::transaction::Transaction,
        sat_per_kvb_max: u64,
        clock: u64,
    ) -> Result<Result<crate::mempool_accept::Sent, crate::mempool_accept::SendError>, ChainCallError>
    {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Send {
            transaction: Box::new(transaction),
            sat_per_kvb_max,
            clock,
            reply,
        })
        .await
    }

    pub(crate) async fn test_transactions(
        &self,
        transactions: Vec<crate::transaction::Transaction>,
        clock: u64,
    ) -> Result<Result<crate::mempool_desk::Tests, crate::mempool_accept::Fault>, ChainCallError>
    {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Test {
            transactions,
            clock,
            reply,
        })
        .await
    }

    pub(crate) async fn mempool_info(
        &self,
        clock: u64,
    ) -> Result<crate::mempool::Info, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Info { clock, reply })
            .await
    }

    pub(crate) async fn mempool_txids(
        &self,
    ) -> Result<Result<Vec<crate::mempool::Hash>, crate::mempool::Error>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Txids { reply })
            .await
    }

    pub(crate) async fn mempool_entry(
        &self,
        txid: crate::mempool::Hash,
    ) -> Result<Result<Option<crate::mempool::EntryInfo>, crate::mempool::Error>, ChainCallError>
    {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Entry { txid, reply })
            .await
    }

    pub(crate) async fn mempool_entries(
        &self,
    ) -> Result<Result<Vec<crate::mempool::EntryInfo>, crate::mempool::Error>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Entries { reply })
            .await
    }

    pub(crate) async fn raw_mempool_transaction(
        &self,
        txid: crate::mempool::Hash,
    ) -> Result<Option<Vec<u8>>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Raw { txid, reply })
            .await
    }

    pub(crate) async fn raw_mempool_transaction_with_coins(
        &self,
        txid: crate::mempool::Hash,
    ) -> Result<
        Result<Option<crate::mempool_desk::RawWithCoins>, crate::chain::ReadUtxoError>,
        ChainCallError,
    > {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::RawWithCoins { txid, reply })
            .await
    }

    pub(crate) async fn estimate_fee(
        &self,
        target: usize,
        mode: crate::fee_estimator::Mode,
        clock: u64,
    ) -> Result<crate::fee_estimator::Estimate, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::EstimateFee {
            target,
            mode,
            clock,
            reply,
        })
        .await
    }

    pub(crate) async fn unknown_transactions(
        &self,
        hashes: Vec<crate::protocol::TxHash>,
    ) -> Result<Vec<crate::protocol::TxHash>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::FindUnknown {
            hashes,
            reply,
        })
        .await
    }

    pub(crate) async fn serve_transactions(
        &self,
        entries: Vec<crate::protocol::TxEntry>,
    ) -> Result<crate::mempool_desk::Served, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Serve { entries, reply })
            .await
    }

    pub(crate) async fn unbroadcast_transactions(
        &self,
    ) -> Result<Vec<crate::tx_relay::Announcement>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::FindUnbroadcast { reply })
            .await
    }

    pub(crate) async fn mempool_snapshot(
        &self,
    ) -> Result<
        Result<Vec<crate::mempool_persist::SavedEntry>, crate::mempool::Error>,
        ChainCallError,
    > {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Snapshot { reply })
            .await
    }

    pub(crate) fn watch_announcements(
        &self,
    ) -> tokio::sync::broadcast::Receiver<crate::tx_relay::Announcement> {
        self.announcements.subscribe()
    }

    pub(crate) fn watch_mempool_wipes(
        &self,
    ) -> tokio::sync::broadcast::Receiver<crate::mempool_follow::Wipe> {
        self.mempool_wipes.subscribe()
    }

    #[cfg(test)]
    pub(crate) fn announcements_sender(
        &self,
    ) -> tokio::sync::broadcast::Sender<crate::tx_relay::Announcement> {
        self.announcements.clone()
    }

    #[cfg(test)]
    pub(crate) fn mempool_wipes_sender(
        &self,
    ) -> tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe> {
        self.mempool_wipes.clone()
    }

    pub(crate) async fn node_new_syncing(
        &self,
        work_min: crate::pow::Work,
        salt: crate::headerssync::Salt,
        timestamp: i64,
    ) -> Result<crate::net_processing::SyncingState, ChainCallError> {
        self.call(|reply| ChainCommand::NodeNewSyncing {
            work_min,
            salt,
            timestamp,
            reply,
        })
        .await
    }

    pub(crate) async fn node_waiting_into_syncing(
        &self,
        waiting: crate::net_processing::WaitingState,
        work_min: crate::pow::Work,
    ) -> Result<crate::net_processing::SyncingState, ChainCallError> {
        self.call(|reply| ChainCommand::NodeWaitingIntoSyncing {
            waiting,
            work_min,
            reply,
        })
        .await
    }

    pub(crate) async fn node_waiting_receive(
        &self,
        waiting: crate::net_processing::WaitingState,
        message: crate::transport::Message,
        now: std::time::Instant,
    ) -> Result<NodeWaitingReceiveResult, ChainCallError> {
        self.call(|reply| ChainCommand::NodeWaitingReceive {
            waiting,
            message,
            now,
            reply,
        })
        .await
    }

    pub(crate) async fn node_syncing_receive(
        &self,
        state: crate::net_processing::SyncingState,
        message: crate::transport::Message,
        clock: u64,
        now: std::time::Instant,
    ) -> Result<NodeSyncingReceiveResult, ChainCallError> {
        self.call(|reply| ChainCommand::NodeSyncingReceive {
            state: Box::new(state),
            message,
            clock,
            now,
            reply,
        })
        .await
    }

    pub(crate) async fn node_synced_receive_non_block(
        &self,
        state: crate::net_processing::SyncedState,
        message: crate::transport::Message,
        clock: u64,
        now: std::time::Instant,
    ) -> Result<NodeSyncedReceiveNonBlockResult, ChainCallError> {
        self.call(|reply| ChainCommand::NodeSyncedReceiveNonBlock {
            state: Box::new(state),
            message,
            clock,
            now,
            reply,
        })
        .await
    }

    pub(crate) async fn start_node_connect_blocks(
        &self,
        first: Box<crate::block::CheckedBlock>,
        rest: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    ) -> Result<tokio::sync::oneshot::Receiver<NodeConnectBlocksOutcome>, ChainCallError> {
        self.start_call(|reply| ChainCommand::NodeConnectBlocks { first, rest, reply })
            .await
    }

    pub(crate) async fn node_window_positions(
        &self,
        start_height: std::num::NonZeroUsize,
        count: usize,
    ) -> Result<Vec<crate::chain::BlockPosition>, ChainCallError> {
        assert!(count <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        self.call(|reply| ChainCommand::NodeWindowPositions {
            start_height,
            count,
            reply,
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn set_connect_pause_gate(
        &self,
        gate: Option<crate::block_decode_pool::DecodePauseGate>,
    ) -> Result<(), ChainCallError> {
        self.tx
            .send(ChainCommand::SetConnectPauseGate { gate })
            .await
            .map_err(|_| ChainCallError::Closed)
    }

    pub(crate) async fn node_syncing_tick(
        &self,
        state: crate::net_processing::SyncingState,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<NodeSyncingTickResult, ChainCallError> {
        self.call(|reply| ChainCommand::NodeSyncingTick {
            state: Box::new(state),
            now,
            nonce,
            reply,
        })
        .await
    }

    pub(crate) async fn node_synced_tick(
        &self,
        state: crate::net_processing::SyncedState,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<NodeSyncedTickResult, ChainCallError> {
        self.call(|reply| ChainCommand::NodeSyncedTick {
            state: Box::new(state),
            now,
            nonce,
            reply,
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn extend_headers(
        &self,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<Result<(), crate::chain::ExtendError>, ChainCallError> {
        self.call(|reply| ChainCommand::ExtendHeaders {
            headers,
            clock,
            reply,
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn extend_on_locator(
        &self,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Result<Option<crate::chain::Extended>, crate::chain::ExtendError>, ChainCallError>
    {
        self.call(|reply| ChainCommand::ExtendOnLocator {
            headers,
            clock,
            work_min,
            reply,
        })
        .await
    }

    #[cfg(test)]
    pub(crate) async fn block_position(
        &self,
        height: std::num::NonZeroUsize,
    ) -> Result<Option<crate::chain::BlockPosition>, ChainCallError> {
        self.call(|reply| ChainCommand::BlockPosition { height, reply })
            .await
    }

    #[cfg(test)]
    pub(crate) async fn connect_blocks(
        &self,
        first: crate::block::CheckedBlock,
        rest: Vec<crate::block::CheckedBlock>,
    ) -> Result<
        Result<
            (
                crate::utxo::ConnectedBlock,
                Vec<crate::utxo::ConnectedBlock>,
            ),
            crate::utxo::ConnectError,
        >,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::ConnectBlocks {
            first: Box::new(first),
            rest,
            reply,
        })
        .await
    }
}

#[cfg(test)]
pub(crate) fn connect_window_blocks(
    inner: &mut crate::chain::ChainInner,
    first: &crate::block::CheckedBlock,
    mut rest: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
) -> NodeConnectBlocksOutcome {
    assert!(rest.len() < crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
    let height_before = inner.connected_height();
    let mut connected = Vec::with_capacity(1 + rest.len());
    let mut end = 1 + rest.len();
    let mut failure = None;
    {
        let blocks: Vec<&crate::block::CheckedBlock> = std::iter::once(first)
            .chain(rest.iter().map(|(block, _)| block))
            .collect();
        while connected.len() < end {
            let start = connected.len();
            match inner.connect_blocks_indexed_up_to_flush(blocks[start], &blocks[start + 1..end]) {
                Ok((step_first, step_rest)) => {
                    connected.push(step_first);
                    connected.extend(step_rest);
                    assert!(connected.len() <= end);
                }
                Err(crate::chain::ConnectBlocksError::Storage(error)) => {
                    return NodeConnectBlocksOutcome::Storage {
                        error,
                        connected_height: inner.connected_height(),
                    };
                }
                Err(crate::chain::ConnectBlocksError::Block { index, error }) => {
                    assert!(!matches!(error, crate::utxo::ConnectError::Storage(_)));
                    assert!(start + index < end);
                    end = start + index;
                    failure = Some(error);
                }
            }
            assert_eq!(inner.connected_height(), height_before + connected.len());
        }
    }
    assert_eq!(connected.len(), end);

    let connected_height = inner.connected_height();
    let tip_height = crate::chain::ChainAccess::tip(inner).height();
    let mut connected = connected.into_iter();
    match (connected.next(), failure) {
        (Some(first), None) => NodeConnectBlocksOutcome::Connected {
            first,
            rest: connected.collect(),
            connected_height,
            tip_height,
        },
        (Some(first), Some(error)) => {
            let unconnected_tail = rest.split_off(end);
            NodeConnectBlocksOutcome::BufferedInvalid {
                first,
                rest: connected.collect(),
                error,
                connected_height,
                tip_height,
                unconnected_tail,
            }
        }
        (None, Some(error)) => NodeConnectBlocksOutcome::OldestInvalid {
            error,
            unconnected: rest,
        },
        (None, None) => unreachable!("a batch with no failure connects its first block"),
    }
}

struct PendingWindowConnect {
    height_before: usize,
    first: Box<crate::block::CheckedBlock>,
    rest: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    connected: Vec<crate::utxo::ConnectedBlock>,
    end: usize,
    failure: Option<crate::utxo::ConnectError>,
    flushed: bool,
    reply: tokio::sync::oneshot::Sender<NodeConnectBlocksOutcome>,
}

fn open_chain_and_mempool<E>(
    network: crate::chainparams::Network,
    dir: &std::path::Path,
    clock: u64,
    nursery_bytes_budget: std::num::NonZeroUsize,
    script_pool: crate::script_pool::ScriptPool,
    mempool: &mut crate::mempool::Mempool,
    mut on_event: impl FnMut(OpenEvent) -> Result<(), E>,
) -> Result<
    (
        crate::chain::ChainInner,
        crate::mempool_persist::LoadOutcome,
    ),
    OpenChainProgressError<E>,
> {
    let storage =
        crate::storage::PosixStorage::open(dir).map_err(crate::chain::OpenProgressError::Open)?;
    let mut inner = crate::chain::ChainInner::open_with_storage_work_min_and_nursery(
        network,
        Box::new(storage),
        clock,
        crate::pow::chain_work_min(network),
        nursery_bytes_budget,
        script_pool,
        &mut |event| on_event(OpenEvent::Migration(event)),
    )?;
    let (entries, outcome) = crate::mempool_persist::load(dir, network)
        .map_err(|error| OpenChainProgressError::Open(OpenChainError::Mempool(error)))?;
    mempool.reload(&mut inner, entries, clock, || {
        on_event(OpenEvent::MempoolEntry)
    })?;
    Ok((inner, outcome))
}

enum InFlightIo {
    WindowConnectCheckpoint {
        state: Box<PendingWindowConnect>,
        pending: Box<crate::chain::PendingConnectCheckpoint>,
    },
    FlushCheckpoint {
        reply: tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>,
    },
    FlushCompaction {
        reply: tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>,
    },
    BackgroundCompaction,
    #[cfg(test)]
    TestConnectCheckpoint {
        pending: Box<crate::chain::PendingConnectCheckpoint>,
        reply: tokio::sync::oneshot::Sender<
            Result<
                (
                    crate::utxo::ConnectedBlock,
                    Vec<crate::utxo::ConnectedBlock>,
                ),
                crate::utxo::ConnectError,
            >,
        >,
    },
}

enum LoopEvent {
    WorkerDone(Box<WorkerOutcome>),
    WorkerExited,
    Command(ChainCommand),
    CommandsClosed,
}

struct OwnerState {
    inner: crate::chain::ChainInner,
    desk: crate::mempool_desk::MempoolDesk,
    mempool_wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
    block_pool: crate::submission::BlockPool,
    worker: IoWorker,
    in_flight: Option<InFlightIo>,
    pending_mutating: std::collections::VecDeque<ChainCommand>,
    #[cfg(test)]
    connect_pause_gate: Option<crate::block_decode_pool::DecodePauseGate>,
    #[cfg(test)]
    never_stopped: std::sync::atomic::AtomicBool,
}

impl OwnerState {
    fn follow_mempool(&mut self) {
        if let Some(wipe) = self.desk.follow(&mut self.inner, crate::net::clock()) {
            let _ = self.mempool_wipes.send(wipe);
        }
    }

    fn dispatch_checkpoint(&mut self, job: crate::chain::CheckpointIoJob, state: InFlightIo) {
        assert!(self.in_flight.is_none());
        match self.worker.mode {
            IoMode::BackgroundWorker => {
                self.worker
                    .job_tx
                    .as_ref()
                    .expect("background worker channel exists")
                    .send(WorkerJob::Checkpoint(job))
                    .expect("chain io worker exited");
                self.in_flight = Some(state);
            }
            #[cfg(test)]
            IoMode::Inline => {
                self.in_flight = Some(state);
                let result = job.run();
                self.handle_worker_outcome(WorkerOutcome::Checkpoint(result));
            }
        }
    }

    fn dispatch_compaction(&mut self, job: crate::chain::CompactionIoJob, state: InFlightIo) {
        assert!(self.in_flight.is_none());
        match self.worker.mode {
            IoMode::BackgroundWorker => {
                self.worker
                    .job_tx
                    .as_ref()
                    .expect("background worker channel exists")
                    .send(WorkerJob::Compaction(job))
                    .expect("chain io worker exited");
                self.in_flight = Some(state);
            }
            #[cfg(test)]
            IoMode::Inline => {
                self.in_flight = Some(state);
                let result = job.run();
                self.handle_worker_outcome(WorkerOutcome::Compaction(result));
            }
        }
    }

    fn maybe_schedule_background_compaction(&mut self) {
        assert!(self.in_flight.is_none());
        if let Ok(crate::chain::CompactionStep::Background(job)) = self.inner.begin_maybe_compact()
        {
            self.dispatch_compaction(job, InFlightIo::BackgroundCompaction);
        }
    }

    fn step_window_connect(&mut self, mut state: PendingWindowConnect) {
        while state.connected.len() < state.end {
            let start = state.connected.len();
            let step = {
                let blocks: Vec<&crate::block::CheckedBlock> =
                    std::iter::once(state.first.as_ref())
                        .chain(state.rest.iter().map(|(block, _)| block))
                        .collect();
                self.inner.begin_connect_blocks_indexed_up_to_flush(
                    blocks[start],
                    &blocks[start + 1..state.end],
                )
            };
            match step {
                Ok(crate::chain::ConnectBlocksStep::Done(done)) => {
                    state.connected.push(done.first);
                    state.connected.extend(done.rest);
                    state.flushed |= done.flushed;
                    assert!(state.connected.len() <= state.end);
                    assert_eq!(
                        self.inner.connected_height(),
                        state.height_before + state.connected.len()
                    );
                }
                Ok(crate::chain::ConnectBlocksStep::PendingCheckpoint { pending, job }) => {
                    self.dispatch_checkpoint(
                        job,
                        InFlightIo::WindowConnectCheckpoint {
                            state: Box::new(state),
                            pending: Box::new(pending),
                        },
                    );
                    return;
                }
                Err(crate::chain::ConnectBlocksError::Storage(error)) => {
                    self.inner.publish_snapshot();
                    self.follow_mempool();
                    let _ = state.reply.send(NodeConnectBlocksOutcome::Storage {
                        error,
                        connected_height: self.inner.connected_height(),
                    });
                    return;
                }
                Err(crate::chain::ConnectBlocksError::Block { index, error }) => {
                    assert!(!matches!(error, crate::utxo::ConnectError::Storage(_)));
                    assert!(start + index < state.end);
                    state.end = start + index;
                    state.failure = Some(error);
                    assert_eq!(
                        self.inner.connected_height(),
                        state.height_before + state.connected.len()
                    );
                }
            }
        }
        assert_eq!(state.connected.len(), state.end);
        let connected_height = self.inner.connected_height();
        let tip_height = crate::chain::ChainAccess::tip(&self.inner).height();
        let mut connected = state.connected.into_iter();
        let outcome = match (connected.next(), state.failure) {
            (Some(first), None) => NodeConnectBlocksOutcome::Connected {
                first,
                rest: connected.collect(),
                connected_height,
                tip_height,
            },
            (Some(first), Some(error)) => {
                let unconnected_tail = state.rest.split_off(state.end);
                NodeConnectBlocksOutcome::BufferedInvalid {
                    first,
                    rest: connected.collect(),
                    error,
                    connected_height,
                    tip_height,
                    unconnected_tail,
                }
            }
            (None, Some(error)) => NodeConnectBlocksOutcome::OldestInvalid {
                error,
                unconnected: state.rest,
            },
            (None, None) => unreachable!("a batch with no failure connects its first block"),
        };
        self.inner.publish_snapshot();
        self.follow_mempool();
        let _ = state.reply.send(outcome);
        if state.flushed {
            self.maybe_schedule_background_compaction();
        }
    }

    fn finish_flush_after_checkpoint(
        &mut self,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>,
    ) {
        self.inner.publish_snapshot();
        match self.inner.begin_maybe_compact() {
            Ok(crate::chain::CompactionStep::Done) => {
                let result = self.inner.flush_indexes();
                self.inner.publish_snapshot();
                self.follow_mempool();
                let _ = reply.send(result);
            }
            Ok(crate::chain::CompactionStep::Background(job)) => {
                self.dispatch_compaction(job, InFlightIo::FlushCompaction { reply });
            }
            Err(error) => {
                self.inner.publish_snapshot();
                self.follow_mempool();
                let _ = reply.send(Err(error));
            }
        }
    }

    fn handle_worker_outcome(&mut self, outcome: WorkerOutcome) {
        let in_flight = self
            .in_flight
            .take()
            .expect("worker completed without in-flight job");
        match (in_flight, outcome) {
            (
                InFlightIo::WindowConnectCheckpoint { mut state, pending },
                WorkerOutcome::Checkpoint(result),
            ) => match self.inner.finish_connect_checkpoint(*pending, result) {
                Ok(done) => {
                    state.connected.push(done.first);
                    state.connected.extend(done.rest);
                    state.flushed |= done.flushed;
                    assert!(state.connected.len() <= state.end);
                    assert_eq!(
                        self.inner.connected_height(),
                        state.height_before + state.connected.len()
                    );
                    self.step_window_connect(*state);
                }
                Err(crate::chain::ConnectBlocksError::Storage(error)) => {
                    self.inner.publish_snapshot();
                    self.follow_mempool();
                    let _ = state.reply.send(NodeConnectBlocksOutcome::Storage {
                        error,
                        connected_height: self.inner.connected_height(),
                    });
                }
                Err(crate::chain::ConnectBlocksError::Block { .. }) => {
                    unreachable!("checkpoint completion cannot fail with block error");
                }
            },
            (InFlightIo::FlushCheckpoint { reply }, WorkerOutcome::Checkpoint(result)) => {
                match self.inner.finish_checkpoint_utxo(result) {
                    Ok(()) => self.finish_flush_after_checkpoint(reply),
                    Err(error) => {
                        self.inner.publish_snapshot();
                        self.follow_mempool();
                        let _ = reply.send(Err(error));
                    }
                }
            }
            (InFlightIo::FlushCompaction { reply }, WorkerOutcome::Compaction(result)) => {
                let result = self
                    .inner
                    .finish_maybe_compact(result)
                    .and_then(|()| self.inner.flush_indexes());
                self.inner.publish_snapshot();
                self.follow_mempool();
                let _ = reply.send(result);
            }
            (InFlightIo::BackgroundCompaction, WorkerOutcome::Compaction(result)) => {
                let _ = self.inner.finish_maybe_compact(result);
                self.inner.publish_snapshot();
                self.follow_mempool();
            }
            #[cfg(test)]
            (
                InFlightIo::TestConnectCheckpoint { pending, reply },
                WorkerOutcome::Checkpoint(result),
            ) => {
                let finished = self.inner.finish_connect_checkpoint(*pending, result);
                let flushed = matches!(&finished, Ok(done) if done.flushed);
                let mapped = finished
                    .map(|done| (done.first, done.rest))
                    .map_err(crate::chain::ConnectBlocksError::into_connect_error);
                self.inner.publish_snapshot();
                self.follow_mempool();
                let _ = reply.send(mapped);
                if flushed {
                    self.maybe_schedule_background_compaction();
                }
            }
            _ => unreachable!("worker outcome kind must match in-flight job kind"),
        }
    }

    fn execute_command(&mut self, cmd: ChainCommand) -> bool {
        let read_only = cmd.is_read_only_during_io();
        if !read_only {
            assert!(self.in_flight.is_none());
        }
        match cmd {
            ChainCommand::BlockHash { height, reply } => {
                let _ = reply.send(self.inner.block_hash(height));
            }
            ChainCommand::Header { hash, reply } => {
                let _ = reply.send(self.inner.header(hash));
            }
            ChainCommand::HeaderInfo { hash, reply } => {
                let _ = reply.send(self.inner.header_info(hash));
            }
            ChainCommand::ConnectedHeaders {
                first,
                count_max,
                reply,
            } => {
                let _ = reply.send(self.inner.connected_headers(first, count_max));
            }
            ChainCommand::BlockReadPlan { hash, reply } => {
                let _ = reply.send(self.inner.block_read_plan(hash));
            }
            ChainCommand::Flush { reply } => match self.inner.begin_checkpoint_utxo() {
                Ok(crate::chain::CheckpointStep::Done) => {
                    self.finish_flush_after_checkpoint(reply);
                    return false;
                }
                Ok(crate::chain::CheckpointStep::Background(job)) => {
                    self.dispatch_checkpoint(job, InFlightIo::FlushCheckpoint { reply });
                    return false;
                }
                Err(error) => {
                    self.inner.publish_snapshot();
                    let _ = reply.send(Err(error));
                }
            },
            ChainCommand::FilterHeight { reply } => {
                let height = self.inner.filter_height();
                self.inner.publish_snapshot();
                let _ = reply.send(height);
            }
            ChainCommand::BlockFilterReadPlan { height, reply } => {
                let _ = reply.send(self.inner.filter_read_plan_by_height(height));
            }
            ChainCommand::UtxoScan { stop, reply } => {
                let _ = reply.send(self.inner.utxo_scan(&stop));
            }
            ChainCommand::ForestVersion { reply } => {
                let _ = reply.send(self.inner.forest_version());
            }
            ChainCommand::TxposHeight { reply } => {
                let height = self.inner.txpos_height();
                self.inner.publish_snapshot();
                let _ = reply.send(height);
            }
            ChainCommand::TxidHeight { reply } => {
                let height = self.inner.txid_height();
                self.inner.publish_snapshot();
                let _ = reply.send(height);
            }
            ChainCommand::ReadTransactionByTxid { txid, reply } => {
                let hash = bitcoin_hashes::sha256d::Hash::from_byte_array(txid);
                let _ = reply.send(self.inner.lookup_transaction(hash));
            }
            ChainCommand::FilterReadPlan { hash, reply } => {
                let _ = reply.send(self.inner.filter_read_plan_by_hash(hash));
            }
            ChainCommand::FilterReadEpoch { reply } => {
                let _ = reply.send(self.inner.filter_read_epoch());
            }
            ChainCommand::TxIndexLookupPlan { txid, reply } => {
                let _ = reply.send(self.inner.tx_index_lookup_plan(txid));
            }
            ChainCommand::BlockTxIndexLookupPlan {
                block_hash,
                txid,
                reply,
            } => {
                let _ = reply.send(self.inner.block_tx_index_lookup_plan(block_hash, txid));
            }
            ChainCommand::ResolveTxCandidates {
                epoch,
                candidates,
                reply,
            } => {
                let _ = reply.send(self.inner.resolve_tx_candidates(epoch, &candidates));
            }
            ChainCommand::TxIndexReadEpoch { reply } => {
                let _ = reply.send(self.inner.tx_index_read_epoch());
            }
            ChainCommand::OpenIndexes { config, reply } => {
                let result = self
                    .inner
                    .with_store(|store| crate::index::open_consumers_with_heights(store, config))
                    .map(|(consumers, heights)| crate::index::OpenedIndexes { consumers, heights })
                    .ok_or_else(|| {
                        crate::index::IndexError::new(crate::index::IndexErrorKind::NoStore)
                    });
                let _ = reply.send(result);
            }
            ChainCommand::PlanIndexBatch { request, reply } => {
                let result = crate::index::prepare_shared_batch_on_inner(
                    &self.inner,
                    request.consumers(),
                    request.batch_max(),
                );
                let _ = reply.send(result);
            }
            ChainCommand::PublishSnapshot { reply } => {
                self.inner.publish_snapshot();
                let _ = reply.send(());
            }
            ChainCommand::RestartIfBelow { work_min, reply } => {
                let result = match self.inner.prepare_restart_if_below(work_min) {
                    Ok(None) => Ok(()),
                    Ok(Some(commit)) => {
                        let completed = commit.run();
                        self.inner.finish_restart(completed)
                    }
                    Err(error) => Err(error),
                };
                self.inner.publish_snapshot();
                let _ = reply.send(result);
            }
            ChainCommand::DropUnconnectedHeaders { reply } => {
                let _ = reply.send(self.inner.drop_unconnected_headers());
            }
            ChainCommand::MiningBase { clock, reply } => {
                let _ = reply.send(self.inner.mining_base(clock));
            }
            ChainCommand::CheckBlockOnTip { raw, clock, reply } => {
                let _ = reply.send(crate::submission::check_on_tip(
                    &mut self.inner,
                    &raw,
                    clock,
                ));
            }
            ChainCommand::SubmitBlock { raw, clock, reply } => {
                let result =
                    crate::submission::submit(&mut self.inner, &mut self.block_pool, &raw, clock);
                self.inner.publish_snapshot();
                let _ = reply.send(result);
            }
            ChainCommand::SubmitBranch {
                branch,
                clock,
                reply,
            } => {
                let result = crate::submission::submit_branch(
                    &mut self.inner,
                    &mut self.block_pool,
                    &branch,
                    clock,
                );
                self.inner.publish_snapshot();
                let _ = reply.send(result);
            }
            ChainCommand::Mempool(command) => self.desk.run(command, &mut self.inner),
            ChainCommand::NodeNewSyncing {
                work_min,
                salt,
                timestamp,
                reply,
            } => {
                let state = crate::net_processing::SyncingState::new(
                    &self.inner,
                    work_min,
                    salt,
                    timestamp,
                );
                let _ = reply.send(state);
            }
            ChainCommand::NodeWaitingIntoSyncing {
                waiting,
                work_min,
                reply,
            } => {
                let state = waiting.into_syncing(&self.inner, work_min);
                let _ = reply.send(state);
            }
            ChainCommand::NodeWaitingReceive {
                waiting,
                message,
                now,
                reply,
            } => {
                let result = waiting.receive(&self.inner, &message, now);
                let _ = reply.send(result);
            }
            ChainCommand::NodeSyncingReceive {
                state,
                message,
                clock,
                now,
                reply,
            } => {
                let is_headers = message.msg_type() == crate::protocol::HEADERS;
                let mut recorder = RecordReorg::new();
                let received = match state.receive_step(
                    &mut self.inner,
                    Some(&mut recorder),
                    &message,
                    clock,
                    now,
                ) {
                    Ok(crate::net_processing::SyncingStateStep::Done(received)) => Ok(received),
                    Ok(crate::net_processing::SyncingStateStep::Commit(pending, commit)) => {
                        let completed = commit.run();
                        pending.finish(&mut self.inner, Some(&mut recorder), completed)
                    }
                    Err(error) => Err(error),
                };
                self.inner.publish_snapshot();
                let result = received.map(|received| {
                    let progress = match &received {
                        crate::net_processing::SyncingStateReceived::NoReply(next)
                            if is_headers =>
                        {
                            Some(next.progress(&self.inner, now))
                        }
                        _ => None,
                    };
                    (received, progress)
                });
                let _ = reply.send((recorder.reorg, result));
            }
            ChainCommand::NodeSyncedReceiveNonBlock {
                state,
                message,
                clock,
                now,
                reply,
            } => {
                let mut recorder = RecordReorg::new();
                let result = match state.receive_step_non_block(
                    &mut self.inner,
                    &mut recorder,
                    &message,
                    clock,
                    now,
                ) {
                    Ok(crate::net_processing::SyncedStateStep::Done(next, received)) => {
                        Ok((next, received))
                    }
                    Ok(crate::net_processing::SyncedStateStep::Commit(pending, commit)) => {
                        let completed = commit.run();
                        pending.finish(&mut self.inner, &mut recorder, completed)
                    }
                    Err(error) => Err(error),
                };
                self.inner.publish_snapshot();
                let _ = reply.send((recorder.reorg, result));
            }
            ChainCommand::NodeConnectBlocks { first, rest, reply } => {
                #[cfg(test)]
                if let Some(gate) = &self.connect_pause_gate {
                    gate.wait_if_paused_for_chain(&self.never_stopped);
                }
                assert!(rest.len() < crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
                let end = 1 + rest.len();
                let state = PendingWindowConnect {
                    height_before: self.inner.connected_height(),
                    first,
                    rest,
                    connected: Vec::with_capacity(end),
                    end,
                    failure: None,
                    flushed: false,
                    reply,
                };
                self.step_window_connect(state);
                return false;
            }
            ChainCommand::NodeWindowPositions {
                start_height,
                count,
                reply,
            } => {
                assert!(count <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
                let mut positions = Vec::with_capacity(count);
                let base = start_height.get();
                for offset in 0..count {
                    let Some(height) = base
                        .checked_add(offset)
                        .and_then(std::num::NonZeroUsize::new)
                    else {
                        break;
                    };
                    let Some(position) =
                        crate::chain::ChainAccess::block_position(&self.inner, height)
                    else {
                        break;
                    };
                    positions.push(position);
                }
                let _ = reply.send(positions);
            }
            #[cfg(test)]
            ChainCommand::SetConnectPauseGate { gate } => {
                self.connect_pause_gate = gate;
            }
            ChainCommand::NodeSyncingTick {
                state,
                now,
                nonce,
                reply,
            } => {
                let result = state.tick(&self.inner, now, nonce);
                let _ = reply.send(result);
            }
            ChainCommand::NodeSyncedTick {
                state,
                now,
                nonce,
                reply,
            } => {
                let result = state.tick(&self.inner, None, now, nonce);
                let _ = reply.send(result);
            }
            #[cfg(test)]
            ChainCommand::ExtendHeaders {
                headers,
                clock,
                reply,
            } => {
                let result = match crate::chain::ChainAccess::prepare_extend(
                    &mut self.inner,
                    headers,
                    clock,
                ) {
                    Ok(crate::chain::ChainStep::Done(())) => Ok(()),
                    Ok(crate::chain::ChainStep::Pending(token, commit)) => {
                        let completed = commit.run();
                        self.inner.finish_header_commit(token, completed)
                    }
                    Err(error) => Err(error),
                };
                self.inner.publish_snapshot();
                let _ = reply.send(result);
            }
            #[cfg(test)]
            ChainCommand::ExtendOnLocator {
                headers,
                clock,
                work_min,
                reply,
            } => {
                let result = match self
                    .inner
                    .prepare_extend_on_locator(headers, clock, work_min)
                {
                    Ok(None) => Ok(None),
                    Ok(Some(crate::chain::ExtendStep::Done(extended))) => Ok(Some(extended)),
                    Ok(Some(crate::chain::ExtendStep::Pending(token, commit))) => {
                        let completed = commit.run();
                        self.inner
                            .finish_header_commit(token, completed)
                            .map(|committed| {
                                Some(match committed {
                                    crate::chain::CommittedExtended::Tip { full } => {
                                        crate::chain::Extended::Tip { full }
                                    }
                                    crate::chain::CommittedExtended::Reorged {
                                        full,
                                        fork_height,
                                    } => crate::chain::Extended::Reorged { full, fork_height },
                                })
                            })
                    }
                    Err(error) => Err(error),
                };
                self.inner.publish_snapshot();
                let _ = reply.send(result);
            }
            #[cfg(test)]
            ChainCommand::BlockPosition { height, reply } => {
                let _ = reply.send(crate::chain::ChainAccess::block_position(
                    &self.inner,
                    height,
                ));
            }
            #[cfg(test)]
            ChainCommand::ConnectBlocks { first, rest, reply } => {
                let rest_refs: Vec<&crate::block::CheckedBlock> = rest.iter().collect();
                match self.inner.begin_connect_blocks_indexed(&first, &rest_refs) {
                    Ok(crate::chain::ConnectBlocksStep::Done(done)) => {
                        let flushed = done.flushed;
                        self.inner.publish_snapshot();
                        self.follow_mempool();
                        let _ = reply.send(Ok((done.first, done.rest)));
                        if flushed {
                            self.maybe_schedule_background_compaction();
                        }
                    }
                    Ok(crate::chain::ConnectBlocksStep::PendingCheckpoint { pending, job }) => {
                        self.dispatch_checkpoint(
                            job,
                            InFlightIo::TestConnectCheckpoint {
                                pending: Box::new(pending),
                                reply,
                            },
                        );
                    }
                    Err(error) => {
                        self.inner.publish_snapshot();
                        self.follow_mempool();
                        let _ = reply.send(Err(error.into_connect_error()));
                    }
                }
                return false;
            }
            ChainCommand::Shutdown { flush, reply } => {
                let result = if flush {
                    let result = self.inner.flush();
                    self.inner.publish_snapshot();
                    result
                } else {
                    Ok(())
                };
                let _ = reply.send(result);
                return true;
            }
        }
        if self.in_flight.is_none() {
            self.follow_mempool();
        }
        false
    }

    fn drain_pending_mutating(&mut self) -> bool {
        while self.in_flight.is_none() {
            let Some(cmd) = self.pending_mutating.pop_front() else {
                break;
            };
            if self.execute_command(cmd) {
                return true;
            }
        }
        false
    }
}

fn owner_loop(
    inner: crate::chain::ChainInner,
    desk: crate::mempool_desk::MempoolDesk,
    mempool_wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
    mut rx: tokio::sync::mpsc::Receiver<ChainCommand>,
    runtime: tokio::runtime::Runtime,
    worker: IoWorker,
) {
    let mut state = OwnerState {
        inner,
        desk,
        mempool_wipes,
        block_pool: crate::submission::BlockPool::default(),
        worker,
        in_flight: None,
        pending_mutating: std::collections::VecDeque::with_capacity(PENDING_MUTATING_CAPACITY),
        #[cfg(test)]
        connect_pause_gate: None,
        #[cfg(test)]
        never_stopped: std::sync::atomic::AtomicBool::new(false),
    };

    runtime.block_on(async {
        let mut cmd_closed = false;
        loop {
            if state.in_flight.is_none() && state.pending_mutating.is_empty() && cmd_closed {
                break;
            }
            let accept_commands =
                !cmd_closed && state.pending_mutating.len() < PENDING_MUTATING_CAPACITY;
            let event = std::future::poll_fn(|cx| {
                if state.in_flight.is_some() {
                    match state.worker.done_rx.poll_recv(cx) {
                        std::task::Poll::Ready(Some(outcome)) => {
                            return std::task::Poll::Ready(LoopEvent::WorkerDone(Box::new(
                                outcome,
                            )));
                        }
                        std::task::Poll::Ready(None) => {
                            return std::task::Poll::Ready(LoopEvent::WorkerExited);
                        }
                        std::task::Poll::Pending => {}
                    }
                }
                if accept_commands {
                    match rx.poll_recv(cx) {
                        std::task::Poll::Ready(Some(cmd)) => {
                            return std::task::Poll::Ready(LoopEvent::Command(cmd));
                        }
                        std::task::Poll::Ready(None) => {
                            return std::task::Poll::Ready(LoopEvent::CommandsClosed);
                        }
                        std::task::Poll::Pending => {}
                    }
                }
                std::task::Poll::Pending
            })
            .await;

            match event {
                LoopEvent::WorkerDone(outcome) => {
                    state.handle_worker_outcome(*outcome);
                    if state.drain_pending_mutating() {
                        break;
                    }
                }
                LoopEvent::WorkerExited => {
                    panic!("chain io worker exited while job was in flight");
                }
                LoopEvent::Command(cmd) => {
                    if state.in_flight.is_some() && !cmd.is_read_only_during_io() {
                        assert!(state.pending_mutating.len() < PENDING_MUTATING_CAPACITY);
                        state.pending_mutating.push_back(cmd);
                    } else if state.execute_command(cmd) {
                        break;
                    }
                }
                LoopEvent::CommandsClosed => {
                    cmd_closed = true;
                }
            }
        }
    });

    let OwnerState {
        inner,
        desk,
        worker,
        ..
    } = state;
    drop(desk);
    drop(inner);
    worker.shutdown();
}

#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) struct TestChain {
        owner: Option<super::ChainOwner>,
        pub(crate) handle: super::ChainHandle,
    }

    impl TestChain {
        pub(crate) fn from_chain(chain: crate::chain::Chain) -> Self {
            Self::from_inner(chain.into_inner())
        }

        pub(crate) fn from_inner(chain: crate::chain::ChainInner) -> Self {
            let (owner, handle) =
                super::ChainOwner::spawn(chain, crate::mempool::DEFAULT_MEMPOOL_BYTES).unwrap();
            Self {
                owner: Some(owner),
                handle,
            }
        }

        pub(crate) fn new(network: crate::chainparams::Network) -> Self {
            Self::from_chain(crate::chain::Chain::new(network))
        }

        pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(future)
        }

        pub(crate) fn extend(&self, headers: &[crate::block::BlockHeader]) {
            self.extend_at(headers, crate::fixtures::CLOCK);
        }

        pub(crate) fn extend_at(&self, headers: &[crate::block::BlockHeader], clock: u64) {
            self.block_on(
                self.handle
                    .extend_headers(crate::fixtures::headers_batch(headers), clock),
            )
            .unwrap()
            .unwrap();
        }

        pub(crate) fn connect_range(&self, start_height: usize, blocks: &[crate::block::Block]) {
            self.block_on(self.handle.connect_range(start_height, blocks));
        }

        pub(crate) fn read_block_filter(
            &self,
            height: usize,
        ) -> Option<crate::index::StoredFilter> {
            self.block_on(self.handle.read_block_filter(height))
                .unwrap()
                .unwrap()
        }

        pub(crate) fn flush(&self) {
            self.block_on(self.handle.flush()).unwrap().unwrap();
        }
    }

    impl Drop for TestChain {
        fn drop(&mut self) {
            if let Some(owner) = self.owner.take() {
                let stopped = owner.shutdown_without_flush_blocking();
                if !std::thread::panicking() {
                    stopped.unwrap();
                }
            }
        }
    }

    impl super::ChainHandle {
        pub(crate) async fn connect_range(
            &self,
            start_height: usize,
            blocks: &[crate::block::Block],
        ) {
            let mut checked = std::collections::VecDeque::with_capacity(blocks.len());
            for (offset, block) in blocks.iter().enumerate() {
                let height = std::num::NonZeroUsize::new(start_height + offset).unwrap();
                let position = self.block_position(height).await.unwrap().unwrap();
                let mut raw = Vec::new();
                crate::serialize::Encode::encode(block, &mut raw);
                checked.push_back(crate::block::CheckedBlock::decode_raw(position, &raw).unwrap());
            }
            let first = checked.pop_front().unwrap();
            self.connect_blocks(first, checked.into())
                .await
                .unwrap()
                .unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const RESPONSIVENESS_NURSERY_BYTES: std::num::NonZeroUsize =
        std::num::NonZeroUsize::new(1024 * 1024).unwrap();

    const REPLIES_MEDIAN_MIN: usize = 4;

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(std::time::Duration::from_secs(25), future)
                    .await
                    .expect("chain owner test timed out")
            })
    }

    #[test]
    fn a_transaction_enters_the_mempool_on_the_chain_thread() {
        let transactions = &crate::fixtures::mempool_accept::TRANSACTIONS;
        let mut chain = crate::mempool_accept::support::core_chain();
        let threads = crate::script_pool::ScriptThreads::new(4).unwrap();
        *chain.script_pool() = crate::script_pool::ScriptPool::new(threads).unwrap();
        let (owner, handle) =
            super::ChainOwner::spawn(chain, crate::mempool::DEFAULT_MEMPOOL_BYTES).unwrap();
        block_on(async {
            for (_, hex, expected) in transactions {
                let transaction = crate::fixtures::transaction(hex);
                let answer = match handle.accept_transaction(transaction, 7).await.unwrap() {
                    Ok(()) => String::from("ok"),
                    Err(crate::mempool_accept::Error::Reject(reject)) => reject.reason(),
                    Err(error) => panic!("{error:?}"),
                };
                assert_eq!(answer, *expected);
            }
        });
        let stats = *handle.mempool.borrow();
        let rejects: u64 = stats.rejects.by_reason().map(|(_, count)| count).sum();
        let accepts = usize::try_from(stats.accepts).unwrap();
        let replaced = usize::try_from(stats.evictions.replaced).unwrap();
        assert_eq!(replaced, 3);
        assert_eq!(stats.transactions, accepts - replaced);
        assert_eq!(
            accepts + usize::try_from(rejects).unwrap(),
            transactions.len()
        );
        drop(handle);
        drop(owner);
    }

    #[test]
    fn finding_unbroadcast_transactions_keeps_the_queued_announcements() {
        let transactions = &crate::fixtures::mempool_accept::TRANSACTIONS;
        let (_, hex, _) = transactions
            .iter()
            .find(|(_, _, expected)| *expected == "ok")
            .unwrap();
        let chain = crate::mempool_accept::support::core_chain();
        let chain = super::test_support::TestChain::from_inner(chain);
        block_on(async {
            let transaction = crate::fixtures::transaction(hex);
            let txid = transaction.txid();
            let sent = chain.handle.send_transaction(transaction, 0, 7).await;
            assert_eq!(sent.unwrap(), Ok(crate::mempool_accept::Sent::Accepted));
            let mut announcements = chain.handle.watch_announcements();
            let sender = chain.handle.announcements_sender();
            let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]);
            let live = crate::tx_relay::Announcement {
                txid: hash,
                wtxid: hash,
                fee_sats: 1_000,
                virtual_size: 200,
            };
            for _ in 0..4_096 {
                assert!(sender.send(live).is_ok());
            }
            let unbroadcast = chain.handle.unbroadcast_transactions().await.unwrap();
            let txids: Vec<_> = unbroadcast.iter().map(|found| found.txid).collect();
            assert_eq!(txids, [txid]);
            for _ in 0..4_096 {
                assert_eq!(announcements.try_recv(), Ok(live));
            }
        });
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "elo-chain-owner-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn regtest_block(
        height: usize,
        prev: crate::block::BlockHeader,
        tag: u32,
        outputs_count: usize,
    ) -> crate::block::Block {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&tag.to_le_bytes());
        let outputs: Vec<_> = (0..outputs_count)
            .map(|_| crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![0x51],
            })
            .collect();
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
            merkle_root: coinbase.txid().to_byte_array(),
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
    }

    fn build_regtest_chain(
        count: usize,
        tag: u32,
        outputs_count: usize,
    ) -> Vec<crate::block::Block> {
        let mut prev = crate::chainparams::Network::Regtest.genesis();
        let mut blocks = Vec::with_capacity(count);
        for height in 1..=count {
            let block = regtest_block(height, prev, tag, outputs_count);
            prev = block.header;
            blocks.push(block);
        }
        blocks
    }

    fn check_block_at(
        block: &crate::block::Block,
        position: crate::chain::BlockPosition,
    ) -> crate::block::CheckedBlock {
        let mut raw = Vec::new();
        block.encode(&mut raw);
        let mut body = &raw[crate::block::BLOCK_HEADER_SIZE..];
        let matched = crate::block::MatchedHeader::new(position, block.header).unwrap();
        let downloaded = matched.decode_body(&mut body).unwrap();
        assert!(body.is_empty());
        downloaded.check().unwrap()
    }

    async fn http_get(address: std::net::SocketAddr, target: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    async fn rpc_post(address: std::net::SocketAddr, auth: &str, body: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response
    }

    fn metric_value(body: &str, name: &str) -> u64 {
        let prefix = format!("{name} ");
        body.lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap()
            .parse()
            .unwrap()
    }

    fn assert_batched_flushes(flushes: u64, blocks: usize) {
        assert!(
            (1..blocks as u64).contains(&flushes),
            "expected batched nursery flushes, got {flushes} flushes for {blocks} blocks"
        );
    }

    #[test]
    fn index_reads_retry_once_and_report_a_second_stale_attempt_as_an_error() {
        use super::IndexReadAttempt;
        type Attempt = IndexReadAttempt<u32, crate::chain::ReadIndexError>;
        let run = |attempts: [Attempt; 2]| {
            let remaining = std::cell::RefCell::new(std::collections::VecDeque::from(attempts));
            let result = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(super::retry_index_read(async || {
                    Ok(remaining.borrow_mut().pop_front().unwrap())
                }))
                .unwrap();
            (result, remaining.into_inner().len())
        };
        let not_found = crate::chain::ReadIndexError::TransactionNotFound;
        let changed = crate::chain::ReadIndexError::Index(crate::index::IndexError::new(
            crate::index::IndexErrorKind::ChangedDuringRead,
        ));

        let corrupt = crate::index::IndexError::new(crate::index::IndexErrorKind::CorruptTxid);
        let failed = crate::index::IndexError::new(crate::index::IndexErrorKind::ReadTaskFailed);
        assert!(corrupt.is_corrupt());
        assert!(!failed.is_corrupt());

        assert_eq!(run([Attempt::Settled(Ok(7)), Attempt::Stale]), (Ok(7), 1));
        assert_eq!(
            run([Attempt::Settled(Err(not_found)), Attempt::Stale]),
            (Err(not_found), 1)
        );
        assert_eq!(run([Attempt::Stale, Attempt::Settled(Ok(7))]), (Ok(7), 0));
        assert_eq!(run([Attempt::Stale, Attempt::Stale]), (Err(changed), 0));
    }

    async fn assert_responsive_during_connects<F: Future<Output = String>>(
        handle: &super::ChainHandle,
        blocks: &[crate::block::Block],
        label: &str,
        mut request: impl FnMut() -> F,
    ) {
        let mut checked_blocks = Vec::with_capacity(blocks.len());
        for (index, block) in blocks.iter().enumerate() {
            let height = std::num::NonZeroUsize::new(index + 1).unwrap();
            let position = handle.block_position(height).await.unwrap().unwrap();
            checked_blocks.push(check_block_at(block, position));
        }
        let mut replies = vec![0_usize; blocks.len()];
        let mut remaining = checked_blocks.into_iter().zip(&mut replies);
        let mut connects = std::collections::VecDeque::with_capacity(super::CHAIN_COMMAND_CAPACITY);
        while remaining.len() > 0 || !connects.is_empty() {
            let available = super::CHAIN_COMMAND_CAPACITY - connects.len();
            for (checked, count) in remaining.by_ref().take(available) {
                let connect = handle
                    .start_call(|reply| super::ChainCommand::ConnectBlocks {
                        first: Box::new(checked),
                        rest: Vec::new(),
                        reply,
                    })
                    .await
                    .unwrap();
                connects.push_back((connect, count));
            }

            let response = request().await;
            assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
            while let Some((connect, count)) = connects.front_mut() {
                match connect.try_recv() {
                    Ok(result) => {
                        result.unwrap();
                        connects.pop_front();
                    }
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                        **count += 1;
                        break;
                    }
                    Err(error) => panic!("chain owner dropped a connect: {error}"),
                }
            }
        }

        replies.sort_unstable();
        let median = replies[replies.len() / 2];
        assert!(
            median >= REPLIES_MEDIAN_MIN,
            "{label} waited for block connects: sorted replies per connect {replies:?}"
        );
    }

    #[test]
    fn metrics_scrape_stays_responsive_during_disk_backed_connect_blocks() {
        let dir = temp_dir("metrics");
        let blocks = build_regtest_chain(40, 1, 1_500);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;

        block_on(async {
            let (owner, handle) = super::ChainOwner::open_with_nursery_bytes(
                crate::chainparams::Network::Regtest,
                dir.clone(),
                clock,
                RESPONSIVENESS_NURSERY_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();

            handle
                .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                .await
                .unwrap()
                .unwrap();

            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let listener = crate::metrics::Metrics::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();

            let server = metrics.serve(listener);
            let mut server = std::pin::pin!(server);
            let work = async {
                assert_responsive_during_connects(&handle, &blocks, "metrics scrapes", || {
                    http_get(address, "/metrics")
                })
                .await;
                http_get(address, "/metrics").await
            };
            let mut work = std::pin::pin!(work);
            let final_body = std::future::poll_fn(|cx| {
                if let std::task::Poll::Ready(body) = work.as_mut().poll(cx) {
                    return std::task::Poll::Ready(body);
                }
                assert!(server.as_mut().poll(cx).is_pending());
                std::task::Poll::Pending
            })
            .await;

            assert_eq!(metric_value(&final_body, "elo_block_height"), 40);
            assert_batched_flushes(
                metric_value(&final_body, "elo_utxo_flushes_total"),
                blocks.len(),
            );

            owner.shutdown().await.unwrap();
            assert_eq!(
                handle.block_hash(0).await,
                Err(super::ChainCallError::Closed)
            );
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_open_that_stops_or_fails_at_the_mempool_keeps_the_file_and_frees_the_datadir() {
        let network = crate::chainparams::Network::Regtest;
        let dir = temp_dir("mempool-open");
        let path = dir.join("mempool.dat");
        let open = |stops: bool| {
            super::ChainOwner::open_with_nursery_bytes_and_progress(
                network,
                dir.clone(),
                1_700_000_000,
                RESPONSIVENESS_NURSERY_BYTES,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
                move |event| {
                    if stops && event == super::OpenEvent::MempoolEntry {
                        Err("stopped")
                    } else {
                        Ok(())
                    }
                },
            )
        };
        let saved = crate::mempool_persist::SavedEntry {
            transaction: crate::fixtures::transaction(&format!(
                "0200000001{}0000000000ffffffff0150c3000000000000015100000000",
                "01".repeat(32)
            )),
            time: 1_700_000_000,
            unbroadcast: true,
        };

        block_on(async {
            crate::mempool_persist::save(&dir, network, &[saved]).unwrap();
            let file = std::fs::read(&path).unwrap();
            assert!(matches!(
                open(true).await,
                Err(super::OpenChainProgressError::Progress("stopped"))
            ));
            assert_eq!(std::fs::read(&path).unwrap(), file);

            let (owner, handle) = open(false).await.unwrap();
            assert_eq!(
                handle.mempool_load_outcome(),
                crate::mempool_persist::LoadOutcome::Loaded
            );
            owner.shutdown().await.unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), file);

            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            let Err(super::OpenChainProgressError::Open(error)) = open(false).await else {
                panic!("a directory is not a mempool file");
            };
            assert!(matches!(error, super::OpenChainError::Mempool(_)));
            assert!(error.to_string().starts_with("mempool: "), "{error}");
        });

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rpc_metadata_stays_fast_and_getblock_accurate_during_disk_backed_connect() {
        let dir = temp_dir("rpc");
        let cookie_path = dir.join(".cookie");
        let blocks = build_regtest_chain(32, 2, 1_500);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;

        block_on(async {
            let (owner, handle) = super::ChainOwner::open_with_nursery_bytes(
                crate::chainparams::Network::Regtest,
                dir.clone(),
                clock,
                RESPONSIVENESS_NURSERY_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();

            handle
                .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                .await
                .unwrap()
                .unwrap();

            let rpc_listener = crate::rpc::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let rpc_addr = rpc_listener.local_addr().unwrap();
            let rpc_server = crate::rpc::Server::start_with_handle(
                handle.clone(),
                cookie_path.clone(),
                std::time::Instant::now(),
                Vec::new,
                || false,
            )
            .unwrap();
            let cookie = std::fs::read_to_string(&cookie_path).unwrap();
            let auth = encode_base64(cookie.as_bytes());

            {
                let server =
                    rpc_server.serve(rpc_listener, |_| Ok::<(), std::convert::Infallible>(()));
                let work = async {
                    let mut bodies = [
                        r#"{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}"#,
                        r#"{"jsonrpc":"2.0","id":2,"method":"getbestblockhash","params":[]}"#,
                    ]
                    .into_iter()
                    .cycle();
                    assert_responsive_during_connects(&handle, &blocks, "metadata RPCs", || {
                        rpc_post(rpc_addr, &auth, bodies.next().unwrap())
                    })
                    .await;

                    let tip_hash = crate::chain::hash_display(blocks.last().unwrap().header.hash())
                        .to_string();
                    let getblock_body = format!(
                        r#"{{"jsonrpc":"2.0","id":3,"method":"getblock","params":["{tip_hash}",1]}}"#
                    );
                    let response = rpc_post(rpc_addr, &auth, &getblock_body).await;
                    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
                    assert!(response.contains(&tip_hash), "{response}");
                    assert!(response.contains("\"height\":32"), "{response}");
                };

                let mut server = std::pin::pin!(server);
                let mut work = std::pin::pin!(work);
                std::future::poll_fn(|cx| {
                    if work.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                    assert!(server.as_mut().poll(cx).is_pending());
                    std::task::Poll::Pending
                })
                .await;
            }

            assert_batched_flushes(handle.snapshot().forest().flushes_total, blocks.len());

            owner.shutdown().await.unwrap();
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn index_runner_advances_and_rewinds_filters_with_chain_handle() {
        let dir = temp_dir("index");
        let chain_a = build_regtest_chain(8, 10, 16);
        let headers_a: Vec<_> = chain_a.iter().map(|b| b.header).collect();

        let mut fork_prev = chain_a[3].header;
        let mut fork_blocks = Vec::new();
        for height in 5..=10 {
            let block = regtest_block(height, fork_prev, 20, 16);
            fork_prev = block.header;
            fork_blocks.push(block);
        }
        let fork_headers: Vec<_> = fork_blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(fork_headers.last().unwrap().time) + 10;

        block_on(async {
            let (owner, handle) = super::ChainOwner::open_with_nursery_bytes(
                crate::chainparams::Network::Regtest,
                dir.clone(),
                clock,
                std::num::NonZeroUsize::new(64 * 1024).unwrap(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();

            let mut runner = crate::index::IndexRunner::with_block_filter_handle(handle.clone())
                .await
                .unwrap();

            assert!(matches!(
                crate::index::IndexRunner::with_block_filter_handle(handle.clone())
                    .await
                    .err()
                    .map(|error| error.kind()),
                Some(crate::index::IndexErrorKind::AlreadyRunning)
            ));

            handle
                .extend_headers(crate::fixtures::headers_batch(&headers_a), clock)
                .await
                .unwrap()
                .unwrap();
            for (index, block) in chain_a.iter().enumerate() {
                let height = std::num::NonZeroUsize::new(index + 1).unwrap();
                let pos = handle.block_position(height).await.unwrap().unwrap();
                let checked = check_block_at(block, pos);
                handle
                    .connect_blocks(checked, Vec::new())
                    .await
                    .unwrap()
                    .unwrap();
            }

            async fn run_to_height(
                runner: &mut crate::index::IndexRunner,
                handle: crate::chain::ChainHandle,
                target: usize,
                heights: &std::cell::RefCell<Vec<usize>>,
            ) {
                let index_fut = runner.run(|progress| {
                    heights.borrow_mut().push(progress.height);
                    Ok::<(), std::io::Error>(())
                });
                let wait_fut = async {
                    loop {
                        if handle.filter_height().await.unwrap() == Some(target) {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                };
                let mut index_fut = std::pin::pin!(index_fut);
                let mut wait_fut = std::pin::pin!(wait_fut);
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    std::future::poll_fn(|cx| {
                        if wait_fut.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(());
                        }
                        match index_fut.as_mut().poll(cx) {
                            std::task::Poll::Ready(Err(error)) => panic!("index error: {error:?}"),
                            std::task::Poll::Ready(Ok(never)) => match never {},
                            std::task::Poll::Pending => std::task::Poll::Pending,
                        }
                    }),
                )
                .await
                .expect("index must reach target");
            }

            let metrics = crate::metrics::Metrics::from_handle_with_indexes(
                &handle,
                crate::index::IndexConfig {
                    blockfilterindex: true,
                    txindex: false,
                },
            );
            let indexed_heights = std::cell::RefCell::new(Vec::new());

            run_to_height(&mut runner, handle.clone(), 8, &indexed_heights).await;
            let filter_8_a = handle.read_block_filter(8).await.unwrap().unwrap().unwrap();
            assert_eq!(filter_8_a.block_hash, chain_a[7].header.hash());
            assert_eq!(handle.snapshot().indexes.blockfilter, Some(8));
            assert!(
                metrics
                    .text()
                    .contains("elo_index_height{name=\"blockfilter\"} 8\n")
            );

            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let extended = handle
                .extend_on_locator(
                    crate::fixtures::headers_batch(&fork_headers),
                    clock,
                    work_min,
                )
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                extended,
                Some(crate::chain::Extended::Reorged { fork_height: 4, .. })
            ));
            for (index, block) in fork_blocks.iter().enumerate() {
                let height = std::num::NonZeroUsize::new(5 + index).unwrap();
                let pos = handle.block_position(height).await.unwrap().unwrap();
                let checked = check_block_at(block, pos);
                handle
                    .connect_blocks(checked, Vec::new())
                    .await
                    .unwrap()
                    .unwrap();
            }

            assert_eq!(handle.snapshot().indexes.blockfilter, None);
            let lagging = metrics.text();
            assert!(lagging.contains("elo_index_height{name=\"blockfilter\"} 0\n"));
            assert!(lagging.contains("elo_index_lag_blocks{name=\"blockfilter\"} 10\n"));
            assert_eq!(
                handle
                    .read_filter_by_hash(fork_blocks[3].header.hash(), (), std::convert::identity)
                    .await
                    .unwrap(),
                Err(crate::chain::ReadIndexError::FilterNotFound)
            );
            assert_eq!(handle.read_block_filter(10).await.unwrap(), Ok(None));
            run_to_height(&mut runner, handle.clone(), 10, &indexed_heights).await;
            assert_eq!(handle.snapshot().indexes.blockfilter, Some(10));
            assert!(
                metrics
                    .text()
                    .contains("elo_index_lag_blocks{name=\"blockfilter\"} 0\n")
            );
            assert_eq!(
                handle
                    .read_filter_by_hash(filter_8_a.block_hash, (), std::convert::identity)
                    .await
                    .unwrap(),
                Err(crate::chain::ReadIndexError::BlockNotFound)
            );
            let filter_8_b = handle.read_block_filter(8).await.unwrap().unwrap().unwrap();
            assert_eq!(filter_8_b.block_hash, fork_blocks[3].header.hash());
            assert_ne!(filter_8_b.block_hash, filter_8_a.block_hash);
            let filter_10 = handle
                .read_block_filter(10)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(filter_10.block_hash, fork_blocks[5].header.hash());

            runner.drain().await.unwrap();
            drop(runner);
            let mut runner = crate::index::IndexRunner::with_block_filter_handle(handle.clone())
                .await
                .unwrap();
            owner.shutdown().await.unwrap();
            assert!(matches!(runner.run(|_| Ok(())).await,
                Err(crate::index::RunError::Index(error)) if error.kind() == crate::index::IndexErrorKind::ChainClosed));
            drop(runner);
            assert_eq!(
                crate::index::IndexRunner::with_block_filter_handle(handle.clone())
                    .await
                    .err()
                    .unwrap()
                    .kind(),
                crate::index::IndexErrorKind::ChainClosed
            );
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2p_heartbeat_stays_responsive_while_owner_thread_connects_blocks() {
        use std::io::{Read, Write};

        let dir = temp_dir("p2p");
        let blocks = build_regtest_chain(12, 3, 1_500);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap();

        let blocks_for_peer = blocks.clone();
        let headers_for_peer = headers.clone();
        let (peer_done_tx, peer_done_rx) = tokio::sync::oneshot::channel::<()>();
        let peer_thread = std::thread::spawn(move || {
            let network = crate::chainparams::Network::Regtest;
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();

            let read_msg =
                |stream: &mut std::net::TcpStream| -> (crate::protocol::MessageType, Vec<u8>) {
                    let mut hdr = [0u8; 24];
                    stream.read_exact(&mut hdr).unwrap();
                    let mut cmd = [0u8; 12];
                    cmd.copy_from_slice(&hdr[4..16]);
                    let len = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
                    let mut payload = vec![0u8; len];
                    stream.read_exact(&mut payload).unwrap();
                    (crate::protocol::MessageType::new(cmd).unwrap(), payload)
                };
            let send_msg = |stream: &mut std::net::TcpStream,
                            msg_type: crate::protocol::MessageType,
                            payload: &[u8]| {
                let frame = crate::transport::encode(network, msg_type, payload);
                stream.write_all(&frame).unwrap();
            };

            let (msg_type, _) = read_msg(&mut stream);
            assert_eq!(msg_type, crate::protocol::VERSION);
            let version_payload = crate::fixtures::version_payload();
            send_msg(&mut stream, crate::protocol::VERSION, &version_payload);
            send_msg(&mut stream, crate::protocol::VERACK, &[]);

            let mut headers_sent = false;
            let mut pongs_received = 0usize;
            let mut blocks_sent = 0usize;
            let mut ping_sent_at: Option<(u64, std::time::Instant)> = None;
            let mut max_pong_rtt = std::time::Duration::ZERO;

            while blocks_sent < blocks_for_peer.len() || ping_sent_at.is_some() {
                let (msg_type, payload) = read_msg(&mut stream);
                if msg_type == crate::protocol::GETHEADERS {
                    let out = if !headers_sent {
                        headers_sent = true;
                        crate::fixtures::headers_payload_with(&headers_for_peer)
                    } else {
                        crate::fixtures::headers_payload_with(&[])
                    };
                    send_msg(&mut stream, crate::protocol::HEADERS, &out);
                } else if msg_type == crate::protocol::GETDATA {
                    let count = usize::from(payload[0]);
                    for idx in 0..count {
                        let start = 1 + idx * 36 + 4;
                        let hash_bytes: [u8; 32] = payload[start..start + 32].try_into().unwrap();
                        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array(hash_bytes);
                        if let Some(block) =
                            blocks_for_peer.iter().find(|b| b.header.hash() == hash)
                        {
                            let mut raw = Vec::new();
                            block.encode(&mut raw);
                            send_msg(&mut stream, crate::protocol::BLOCK, &raw);
                            blocks_sent += 1;
                            if ping_sent_at.is_none() {
                                let nonce = 0xdead_beef_0000_0000 + blocks_sent as u64;
                                send_msg(&mut stream, crate::protocol::PING, &nonce.to_le_bytes());
                                ping_sent_at = Some((nonce, std::time::Instant::now()));
                            }
                        }
                    }
                } else if msg_type == crate::protocol::PONG {
                    let nonce = u64::from_le_bytes(payload[..8].try_into().unwrap());
                    if let Some((expected, sent_at)) = ping_sent_at.take() {
                        assert_eq!(nonce, expected);
                        max_pong_rtt = max_pong_rtt.max(sent_at.elapsed());
                        pongs_received += 1;
                    }
                }
            }
            assert!(pongs_received >= 1);
            assert!(
                max_pong_rtt < std::time::Duration::from_millis(500),
                "pong RTT too high: {max_pong_rtt:?}"
            );
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let _ = peer_done_tx.send(());
        });

        block_on(async {
            let (owner, handle) = super::ChainOwner::open_with_nursery_bytes(
                crate::chainparams::Network::Regtest,
                dir.clone(),
                clock,
                RESPONSIVENESS_NURSERY_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = crate::node::RpcPeers::default();
            let rpc_stale_tip = crate::node::RpcStaleTip::default();
            let mode = crate::node::PeerMode::ConnectOnly {
                peers: vec![crate::node::PeerTarget::Address(
                    crate::net::PeerAddress::new(peer_addr).unwrap(),
                )],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [7u8; 32],
                crate::chainparams::Network::Regtest,
                crate::netgroup::NetGroupManager::new(None),
            );
            let peer_manager = crate::peer_manager::PeerManager::new(policy, addrman);
            let rng = crate::addrman::SystemAddrRng::from_urandom().unwrap();
            let mut node = crate::node::Node::new_with_handle(
                handle.clone(),
                peer_manager,
                rng,
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();
            let mut watch = handle.watch_receiver();
            let wait_done = async {
                while watch.borrow_and_update().block_count() < blocks.len() {
                    watch.changed().await.unwrap();
                }
                peer_done_rx.await.unwrap();
            };
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            {
                let mut run = std::pin::pin!(node.run(&mut on_log));
                let mut wait = std::pin::pin!(wait_done);
                std::future::poll_fn(|cx| {
                    if let std::task::Poll::Ready(stop) = run.as_mut().poll(cx) {
                        panic!("node stopped before connecting all blocks: {stop:?}");
                    }
                    wait.as_mut().poll(cx)
                })
                .await;
            }
            assert_eq!(handle.snapshot().block_count(), 12);
            assert_batched_flushes(handle.snapshot().forest().flushes_total, blocks.len());
            node.shutdown(None).await.unwrap();
            owner.shutdown().await.unwrap();
        });

        peer_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_metrics_cover_the_whole_download_window() {
        let (owner, handle) = super::ChainOwner::spawn_with_config(
            crate::chainparams::Network::Regtest,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let metrics = crate::metrics::Metrics::from_handle(&handle);
        for count in [
            crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX + 1,
            crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW,
        ] {
            let progress = crate::net_processing::Progress::from_snapshot_with_peer(
                handle.snapshot(),
                None,
                count,
                None,
            );
            metrics.progress(progress);
            assert_eq!(
                metric_value(&metrics.text(), "elo_blocks_in_flight"),
                count as u64
            );
        }
        block_on(owner.shutdown()).unwrap();
    }

    #[test]
    fn full_command_queue_resumes_senders_and_reports_closure() {
        let network = crate::chainparams::Network::Regtest;
        let (owner, mut handle) = super::ChainOwner::spawn_with_config(
            network,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        handle.tx = tx;
        block_on(async {
            let state = crate::index::ConsumerState {
                name: crate::index::IndexName::BlockFilter,
                committed_tip: None,
            };
            let first = handle
                .start_plan_index_batch(crate::index::IndexPlanRequest::new(vec![state], 1))
                .await
                .unwrap();
            let mut send = std::pin::pin!(
                handle.start_plan_index_batch(crate::index::IndexPlanRequest::new(vec![state], 2),)
            );
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(send.as_mut().poll(&mut cx).is_pending());
            let Some(super::ChainCommand::PlanIndexBatch { request, reply }) = rx.recv().await
            else {
                panic!("expected initial queued index batch");
            };
            assert_eq!(request.batch_max(), 1);
            assert!(reply.send(Ok(None)).is_ok());
            assert!(first.await.unwrap().unwrap().is_none());
            let batch = send.await.unwrap();
            let Some(super::ChainCommand::PlanIndexBatch { request, reply }) = rx.recv().await
            else {
                panic!("expected a batch once queue capacity is available");
            };
            assert_eq!(request.batch_max(), 2);
            assert!(reply.send(Ok(None)).is_ok());
            assert!(batch.await.unwrap().unwrap().is_none());
            drop(rx);
            assert!(matches!(
                handle
                    .start_plan_index_batch(crate::index::IndexPlanRequest::new(vec![state], 1))
                    .await,
                Err(super::ChainCallError::Closed)
            ));
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn shutdown_reports_a_panicked_owner_even_when_the_queue_is_closed() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let join = std::thread::spawn(|| panic!("simulated owner failure"));
        let owner = super::ChainOwner { tx, join };
        assert!(matches!(
            block_on(owner.shutdown_without_flush()),
            Err(super::ChainShutdownError::ThreadPanicked)
        ));
    }

    #[test]
    fn chain_handle_flush() {
        let network = crate::chainparams::Network::Regtest;
        let (owner, handle) = super::ChainOwner::spawn_with_config(
            network,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();

        block_on(async {
            let watch = handle.watch_receiver();
            handle.flush().await.unwrap().unwrap();
            assert!(!watch.has_changed().unwrap());
            owner.shutdown().await.unwrap();
            assert!(matches!(
                handle.flush().await,
                Err(crate::chain::ChainCallError::Closed)
            ));
        });
    }

    #[test]
    fn node_syncing_receive_reports_progress_only_for_headers() {
        let network = crate::chainparams::Network::Regtest;
        let (owner, handle) = super::ChainOwner::spawn_with_config(
            network,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let message = |msg_type, payload: &[u8]| {
            let frame = crate::transport::encode(network, msg_type, payload);
            let (header, payload) = frame.split_first_chunk().unwrap();
            let header = crate::transport::decode_header(network, header).unwrap();
            crate::transport::check_payload(header, payload.to_vec()).unwrap()
        };
        let headers = crate::fixtures::headers_on_genesis(crate::protocol::HEADERS_COUNT_MAX);

        block_on(async {
            let now = std::time::Instant::now();
            let clock = crate::fixtures::CLOCK;
            let state = handle
                .node_new_syncing(
                    handle.snapshot().tip().work(),
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                )
                .await
                .unwrap();
            let (state, _, _) = handle
                .node_syncing_tick(state, now, 7)
                .await
                .unwrap()
                .unwrap();
            let send_headers = message(crate::protocol::SENDHEADERS, &[]);
            let (_, received) = handle
                .node_syncing_receive(state, send_headers, clock, now)
                .await
                .unwrap();
            let (crate::net_processing::SyncingStateReceived::NoReply(state), None) =
                received.unwrap()
            else {
                panic!("sendheaders must not report sync progress");
            };
            let full_batch = message(
                crate::protocol::HEADERS,
                &crate::fixtures::headers_payload_with(&headers),
            );
            let (_, received) = handle
                .node_syncing_receive(state, full_batch, clock, now)
                .await
                .unwrap();
            assert!(matches!(
                received.unwrap(),
                (
                    crate::net_processing::SyncingStateReceived::NoReply(_),
                    Some(_)
                )
            ));
            assert_eq!(handle.snapshot().tip().height(), headers.len());
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn index_rpcs_and_metrics_work_through_chain_handle() {
        let dir = temp_dir("index_rpc_metrics");
        let cookie_path = dir.join(".cookie");
        let blocks = build_regtest_chain(2, 10, 16);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;
        let block1_hash = blocks[0].header.hash();
        let block1_txid = blocks[0]
            .transactions
            .as_ref()
            .unwrap()
            .iter()
            .next()
            .unwrap()
            .txid();

        block_on(async {
            let (owner, handle) = super::ChainOwner::open_with_nursery_bytes(
                crate::chainparams::Network::Regtest,
                dir.clone(),
                clock,
                std::num::NonZeroUsize::new(64 * 1024).unwrap(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();

            let index_config = crate::index::IndexConfig {
                blockfilterindex: true,
                txindex: true,
            };
            let (mut runner, initial_heights) =
                crate::index::IndexRunner::open_handle_with_heights(handle.clone(), index_config)
                    .await
                    .unwrap();
            assert_eq!(initial_heights.blockfilter, Some(0));
            assert_eq!(
                initial_heights.transactions,
                Some(crate::index::TransactionIndexHeights { txpos: 0, txid: 0 })
            );

            handle
                .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                .await
                .unwrap()
                .unwrap();
            for (index, block) in blocks.iter().enumerate() {
                let height = std::num::NonZeroUsize::new(index + 1).unwrap();
                let pos = handle.block_position(height).await.unwrap().unwrap();
                let checked = check_block_at(block, pos);
                handle
                    .connect_blocks(checked, Vec::new())
                    .await
                    .unwrap()
                    .unwrap();
            }

            runner.run_all_to_height(index_config, 2).await;

            let snapshot = handle.snapshot();
            assert_eq!(snapshot.indexes.blockfilter, Some(2));
            assert_eq!(snapshot.indexes.txpos, Some(2));
            assert_eq!(snapshot.indexes.txid, Some(2));
            let filter = handle
                .read_filter_by_hash(block1_hash, (), std::convert::identity)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(filter.block_hash, block1_hash);
            let indexed = handle
                .read_indexed_transaction(block1_txid, (), std::convert::identity)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(indexed.stored.block_hash, block1_hash);
            assert_eq!(indexed.transaction.txid(), block1_txid);
            assert_eq!(indexed.confirmations.get(), 2);
            assert_eq!(indexed.block_time, headers[0].time);

            let plan = handle
                .tx_index_lookup_plan(block1_txid)
                .await
                .unwrap()
                .unwrap();
            let epoch = plan.epoch();
            let candidates = plan.find_candidates().unwrap();
            assert_eq!(candidates.len(), 1);
            for stale in [
                crate::storage::TxIndexReadEpoch {
                    reorg_epoch: epoch.reorg_epoch.wrapping_add(1),
                    ..epoch
                },
                crate::storage::TxIndexReadEpoch {
                    tx_index_epoch: epoch.tx_index_epoch.wrapping_add(1),
                    ..epoch
                },
            ] {
                assert!(matches!(
                    handle
                        .resolve_tx_candidates(stale, candidates.clone())
                        .await
                        .unwrap(),
                    Ok(crate::chain::TxCandidatesResolution::Stale)
                ));
            }
            assert!(matches!(
                handle.resolve_tx_candidates(epoch, candidates).await.unwrap(),
                Ok(crate::chain::TxCandidatesResolution::Ready(resolved)) if resolved.len() == 1
            ));

            let mut same_prefix = block1_txid.to_byte_array();
            same_prefix[31] ^= 1;
            let same_prefix = bitcoin_hashes::sha256d::Hash::from_byte_array(same_prefix);
            assert!(matches!(
                handle
                    .read_indexed_transaction(same_prefix, (), std::convert::identity)
                    .await
                    .unwrap(),
                Err(crate::chain::ReadIndexError::TransactionNotFound)
            ));
            assert_eq!(handle.read_block_filter(3).await.unwrap(), Ok(None));

            let metrics_enabled =
                crate::metrics::Metrics::from_handle_with_indexes(&handle, index_config);
            let enabled_text = metrics_enabled.text();
            for expected in [
                "elo_index_enabled{name=\"blockfilter\"} 1\n",
                "elo_index_enabled{name=\"txpos\"} 1\n",
                "elo_index_enabled{name=\"txid\"} 1\n",
                "elo_index_height{name=\"blockfilter\"} 2\n",
                "elo_index_height{name=\"txpos\"} 2\n",
                "elo_index_height{name=\"txid\"} 2\n",
                "elo_index_lag_blocks{name=\"blockfilter\"} 0\n",
                "elo_index_lag_blocks{name=\"txpos\"} 0\n",
                "elo_index_lag_blocks{name=\"txid\"} 0\n",
            ] {
                assert!(
                    enabled_text.contains(expected),
                    "missing {expected} in:\n{enabled_text}"
                );
            }

            let metrics_disabled = crate::metrics::Metrics::from_handle(&handle);
            let disabled_text = metrics_disabled.text();
            for expected in [
                "elo_index_enabled{name=\"blockfilter\"} 0\n",
                "elo_index_enabled{name=\"txpos\"} 0\n",
                "elo_index_enabled{name=\"txid\"} 0\n",
                "elo_index_height{name=\"blockfilter\"} 0\n",
                "elo_index_height{name=\"txpos\"} 0\n",
                "elo_index_height{name=\"txid\"} 0\n",
                "elo_index_lag_blocks{name=\"blockfilter\"} 0\n",
                "elo_index_lag_blocks{name=\"txpos\"} 0\n",
                "elo_index_lag_blocks{name=\"txid\"} 0\n",
            ] {
                assert!(
                    disabled_text.contains(expected),
                    "missing {expected} in:\n{disabled_text}"
                );
            }

            let rpc_listener = crate::rpc::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let rpc_addr = rpc_listener.local_addr().unwrap();
            let rpc_server = crate::rpc::Server::start_with_handle_and_proxy(
                handle.clone(),
                cookie_path.clone(),
                std::time::Instant::now(),
                Vec::new,
                || false,
                crate::net::ProxyConfig::default(),
            )
            .unwrap()
            .with_indexes(index_config);
            let cookie = std::fs::read_to_string(&cookie_path).unwrap();
            let auth = encode_base64(cookie.as_bytes());

            let server = rpc_server.serve(rpc_listener, |_| Ok::<(), std::io::Error>(()));
            let client = async {
                let info = rpc_post(
                    rpc_addr,
                    &auth,
                    r#"{"jsonrpc":"2.0","id":1,"method":"getindexinfo","params":[]}"#,
                )
                .await;
                assert!(
                    info.contains("\"txindex\""),
                    "unexpected getindexinfo: {info}"
                );
                assert!(
                    info.contains("\"basic block filter index\""),
                    "unexpected getindexinfo: {info}"
                );
                assert!(
                    info.contains("\"best_block_height\":2"),
                    "unexpected: {info}"
                );

                let filter_req = format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"getblockfilter","params":["{}"]}}"#,
                    crate::chain::hash_display(block1_hash)
                );
                let filter = rpc_post(rpc_addr, &auth, &filter_req).await;
                assert!(
                    filter.contains("\"filter\""),
                    "unexpected getblockfilter: {filter}"
                );
                assert!(
                    filter.contains("\"header\""),
                    "unexpected getblockfilter: {filter}"
                );

                let tx_req = format!(
                    r#"{{"jsonrpc":"2.0","id":3,"method":"getrawtransaction","params":["{}",true]}}"#,
                    crate::chain::hash_display(block1_txid)
                );
                let tx = rpc_post(rpc_addr, &auth, &tx_req).await;
                assert!(
                    tx.contains(&crate::chain::hash_display(block1_txid).to_string()),
                    "unexpected getrawtransaction: {tx}"
                );
                assert!(
                    tx.contains(&crate::chain::hash_display(block1_hash).to_string()),
                    "unexpected getrawtransaction: {tx}"
                );

                let _ = rpc_post(
                    rpc_addr,
                    &auth,
                    r#"{"jsonrpc":"2.0","id":4,"method":"stop","params":[]}"#,
                )
                .await;
            };
            let mut server = std::pin::pin!(server);
            let mut client = std::pin::pin!(client);
            let mut server_res = None;
            let mut client_done = false;
            std::future::poll_fn(|cx| {
                if server_res.is_none()
                    && let std::task::Poll::Ready(res) = server.as_mut().poll(cx)
                {
                    server_res = Some(res);
                }
                if !client_done && client.as_mut().poll(cx).is_ready() {
                    client_done = true;
                }
                if server_res.is_some() && client_done {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            server_res.unwrap().unwrap();

            owner.shutdown().await.unwrap();
            assert_eq!(
                handle.index_status(),
                Err(crate::chain::ChainCallError::Closed)
            );
            assert!(matches!(
                handle
                    .read_filter_by_hash(block1_hash, (), std::convert::identity)
                    .await,
                Err(crate::chain::ChainCallError::Closed)
            ));
            assert!(matches!(
                handle
                    .read_indexed_transaction(block1_txid, (), std::convert::identity)
                    .await,
                Err(crate::chain::ChainCallError::Closed)
            ));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_owner_serves_foreground_commands_while_index_batch_executes() {
        let dir = temp_dir("index-batch-concurrency");
        let blocks = build_regtest_chain(9, 11, 500);
        let initial_headers: Vec<_> = blocks[..8].iter().map(|b| b.header).collect();
        let clock = u64::from(blocks.last().unwrap().header.time) + 10;
        let block8_hash = blocks[7].header.hash();

        block_on(async {
            let (owner, handle) = super::ChainOwner::open_with_nursery_bytes(
                crate::chainparams::Network::Regtest,
                dir.clone(),
                clock,
                RESPONSIVENESS_NURSERY_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();

            handle
                .extend_headers(crate::fixtures::headers_batch(&initial_headers), clock)
                .await
                .unwrap()
                .unwrap();
            for (index, block) in blocks[..8].iter().enumerate() {
                let height = std::num::NonZeroUsize::new(index + 1).unwrap();
                let pos = handle.block_position(height).await.unwrap().unwrap();
                let checked = check_block_at(block, pos);
                handle
                    .connect_blocks(checked, Vec::new())
                    .await
                    .unwrap()
                    .unwrap();
            }

            let config = crate::index::IndexConfig {
                blockfilterindex: true,
                txindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), config)
                .await
                .unwrap();
            let gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            runner.set_batch_pause_gate(Some(gate.clone()));

            {
                let mut run = std::pin::pin!(runner.run(|_| Ok(())));
                let mut foreground_done = false;
                let foreground_fut = async {
                    while !gate.wait_until_entered(1, std::time::Duration::from_millis(5)) {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                    assert_eq!(handle.block_hash(8).await.unwrap(), Some(block8_hash));
                    assert!(handle.block_read_plan(block8_hash).await.unwrap().is_ok());

                    handle
                        .extend_headers(crate::fixtures::headers_batch(&[blocks[8].header]), clock)
                        .await
                        .unwrap()
                        .unwrap();
                    let pos9 = handle
                        .block_position(std::num::NonZeroUsize::new(9).unwrap())
                        .await
                        .unwrap()
                        .unwrap();
                    let checked9 = check_block_at(&blocks[8], pos9);
                    handle
                        .connect_blocks(checked9, Vec::new())
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(handle.snapshot().tip().height(), 9);
                    assert_ne!(handle.snapshot().indexes.blockfilter, Some(8));
                };
                let mut foreground_fut = std::pin::pin!(foreground_fut);
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    std::future::poll_fn(|cx| {
                        if !foreground_done && foreground_fut.as_mut().poll(cx).is_ready() {
                            foreground_done = true;
                            return std::task::Poll::Ready(());
                        }
                        match run.as_mut().poll(cx) {
                            std::task::Poll::Ready(Err(error)) => {
                                panic!("index runner failed while paused: {error:?}")
                            }
                            std::task::Poll::Ready(Ok(never)) => match never {},
                            std::task::Poll::Pending => std::task::Poll::Pending,
                        }
                    }),
                )
                .await
                .expect("foreground commands must complete while index batch is paused");
            }

            {
                let mut drain = std::pin::pin!(runner.drain());
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(drain.as_mut().poll(&mut cx).is_pending());
                gate.release();
                drain.await.unwrap();
            }

            assert_eq!(handle.snapshot().indexes.blockfilter, Some(8));
            assert_eq!(handle.snapshot().indexes.txpos, Some(8));
            assert_eq!(handle.snapshot().indexes.txid, Some(8));

            runner.set_batch_pause_gate(None);
            runner.run_all_to_height(config, 9).await;
            assert_eq!(handle.snapshot().indexes.blockfilter, Some(9));
            assert_eq!(handle.snapshot().indexes.txpos, Some(9));
            assert_eq!(handle.snapshot().indexes.txid, Some(9));

            owner.shutdown().await.unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    const IO_GATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    type GateRelease = std::sync::mpsc::SyncSender<()>;
    type GateSender = std::sync::mpsc::SyncSender<GateRelease>;

    #[derive(Debug, Default)]
    struct IoOpGate {
        pending: std::sync::Mutex<Option<GateSender>>,
    }

    impl IoOpGate {
        fn arm(&self) -> std::sync::mpsc::Receiver<GateRelease> {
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
                release_rx.recv_timeout(IO_GATE_TIMEOUT).unwrap();
            }
        }
    }

    #[derive(Debug, Default)]
    struct StorageFaults {
        fail_utxo_grid_write: std::sync::atomic::AtomicBool,
        fail_superblock_write: std::sync::atomic::AtomicBool,
    }

    #[derive(Debug)]
    struct GatedDetachedStorage {
        inner: Box<dyn crate::storage::Storage>,
        block_meta_sync_gate: std::sync::Arc<IoOpGate>,
        utxo_grid_sync_gate: std::sync::Arc<IoOpGate>,
        faults: std::sync::Arc<StorageFaults>,
    }

    impl crate::storage::Storage for GatedDetachedStorage {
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
            if matches!(file, crate::storage::FileId::UtxoGrid)
                && self
                    .faults
                    .fail_utxo_grid_write
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                let io = std::io::Error::other("injected utxo grid write failure");
                return Err(crate::storage::StorageError::from_io(
                    file,
                    crate::storage::Operation::Write,
                    &io,
                ));
            }
            self.inner.write_sectors(file, start_sector, data)
        }

        fn write_padded_bytes(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            if matches!(file, crate::storage::FileId::UtxoGrid)
                && self
                    .faults
                    .fail_utxo_grid_write
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                let io = std::io::Error::other("injected utxo grid write failure");
                return Err(crate::storage::StorageError::from_io(
                    file,
                    crate::storage::Operation::Write,
                    &io,
                ));
            }
            self.inner.write_padded_bytes(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            match file {
                crate::storage::FileId::BlockSegment(_) | crate::storage::FileId::BlockMeta => {
                    self.block_meta_sync_gate.hit()
                }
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

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.inner.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.inner.index_sector_reader()
        }

        fn sector_reader(
            &self,
            file: crate::storage::FileId,
        ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
            self.inner.sector_reader(file)
        }

        fn utxo_grid_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.utxo_grid_storage().map(|inner| {
                Box::new(GatedDetachedStorage {
                    inner,
                    block_meta_sync_gate: std::sync::Arc::clone(&self.block_meta_sync_gate),
                    utxo_grid_sync_gate: std::sync::Arc::clone(&self.utxo_grid_sync_gate),
                    faults: std::sync::Arc::clone(&self.faults),
                }) as Box<dyn crate::storage::Storage>
            })
        }

        fn block_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.block_storage().map(|inner| {
                Box::new(GatedDetachedStorage {
                    inner,
                    block_meta_sync_gate: std::sync::Arc::clone(&self.block_meta_sync_gate),
                    utxo_grid_sync_gate: std::sync::Arc::clone(&self.utxo_grid_sync_gate),
                    faults: std::sync::Arc::clone(&self.faults),
                }) as Box<dyn crate::storage::Storage>
            })
        }
    }

    #[derive(Clone, Debug)]
    struct GatedChainStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        block_meta_sync_gate: std::sync::Arc<IoOpGate>,
        utxo_grid_sync_gate: std::sync::Arc<IoOpGate>,
        faults: std::sync::Arc<StorageFaults>,
    }

    impl crate::storage::Storage for GatedChainStorage {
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
            if matches!(file, crate::storage::FileId::Superblock)
                && self
                    .faults
                    .fail_superblock_write
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                let io = std::io::Error::other("injected superblock write failure");
                return Err(crate::storage::StorageError::from_io(
                    file,
                    crate::storage::Operation::Write,
                    &io,
                ));
            }
            self.inner.write_sectors(file, start_sector, data)
        }

        fn write_padded_bytes(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            if matches!(file, crate::storage::FileId::Superblock)
                && self
                    .faults
                    .fail_superblock_write
                    .load(std::sync::atomic::Ordering::SeqCst)
            {
                let io = std::io::Error::other("injected superblock write failure");
                return Err(crate::storage::StorageError::from_io(
                    file,
                    crate::storage::Operation::Write,
                    &io,
                ));
            }
            self.inner.write_padded_bytes(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            match file {
                crate::storage::FileId::BlockSegment(_) | crate::storage::FileId::BlockMeta => {
                    self.block_meta_sync_gate.hit()
                }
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

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.inner.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.inner.index_sector_reader()
        }

        fn sector_reader(
            &self,
            file: crate::storage::FileId,
        ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
            self.inner.sector_reader(file)
        }

        fn utxo_grid_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.utxo_grid_storage().map(|inner| {
                Box::new(GatedDetachedStorage {
                    inner,
                    block_meta_sync_gate: std::sync::Arc::clone(&self.block_meta_sync_gate),
                    utxo_grid_sync_gate: std::sync::Arc::clone(&self.utxo_grid_sync_gate),
                    faults: std::sync::Arc::clone(&self.faults),
                }) as Box<dyn crate::storage::Storage>
            })
        }

        fn block_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.block_storage().map(|inner| {
                Box::new(GatedDetachedStorage {
                    inner,
                    block_meta_sync_gate: std::sync::Arc::clone(&self.block_meta_sync_gate),
                    utxo_grid_sync_gate: std::sync::Arc::clone(&self.utxo_grid_sync_gate),
                    faults: std::sync::Arc::clone(&self.faults),
                }) as Box<dyn crate::storage::Storage>
            })
        }
    }

    async fn assert_read_only_calls_succeed(
        handle: &super::ChainHandle,
        block1_hash: bitcoin_hashes::sha256d::Hash,
        consumers: &[crate::index::ConsumerState],
    ) {
        assert_eq!(handle.block_hash(1).await.unwrap(), Some(block1_hash));
        let info = handle.header_info(block1_hash).await.unwrap().unwrap();
        assert_eq!(info.hash, block1_hash);
        let plan = handle.block_read_plan(block1_hash).await.unwrap().unwrap();
        assert_eq!(plan.info().hash, block1_hash);
        let positions = handle
            .node_window_positions(std::num::NonZeroUsize::new(1).unwrap(), 4)
            .await
            .unwrap();
        assert_eq!(positions.len(), 4);
        let plan_rx = handle
            .start_plan_index_batch(crate::index::IndexPlanRequest::new(consumers.to_vec(), 4))
            .await
            .unwrap();
        let planned = plan_rx.await.unwrap().unwrap();
        assert!(planned.is_some());
    }

    #[test]
    fn checkpoint_and_compaction_sync_gates_allow_read_only_commands_on_background_worker() {
        let blocks = build_regtest_chain(7, 21, 350);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;
        let block1_hash = headers[0].hash();
        let nursery_bytes = std::num::NonZeroUsize::new(16 * 1024).unwrap();

        let shared_disk = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let block_meta_sync_gate = std::sync::Arc::new(IoOpGate::default());
        let utxo_grid_sync_gate = std::sync::Arc::new(IoOpGate::default());
        let faults = std::sync::Arc::new(StorageFaults::default());
        let gated = GatedChainStorage {
            inner: shared_disk.clone(),
            block_meta_sync_gate: std::sync::Arc::clone(&block_meta_sync_gate),
            utxo_grid_sync_gate: std::sync::Arc::clone(&utxo_grid_sync_gate),
            faults,
        };
        let chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
            crate::chainparams::Network::Regtest,
            Box::new(gated),
            clock,
            nursery_bytes,
        )
        .unwrap();
        let (owner, handle) = super::ChainOwner::spawn_from_chain(chain);

        block_on(async {
            handle
                .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                .await
                .unwrap()
                .unwrap();
            let consumers = vec![crate::index::ConsumerState {
                name: crate::index::IndexName::BlockFilter,
                committed_tip: None,
            }];

            for (idx, block) in blocks[..4].iter().enumerate() {
                let height = std::num::NonZeroUsize::new(idx + 1).unwrap();
                let pos = handle.block_position(height).await.unwrap().unwrap();
                let checked = check_block_at(block, pos);
                let outcome = handle
                    .start_node_connect_blocks(Box::new(checked), Vec::new())
                    .await
                    .unwrap()
                    .await
                    .unwrap();
                assert!(matches!(
                    outcome,
                    super::NodeConnectBlocksOutcome::Connected { .. }
                ));
            }
            assert_eq!(handle.snapshot().forest().flushes_total, 4);

            let pos5 = handle
                .block_position(std::num::NonZeroUsize::new(5).unwrap())
                .await
                .unwrap()
                .unwrap();
            let checked5 = check_block_at(&blocks[4], pos5);
            let meta_entered = block_meta_sync_gate.arm();
            let connect5_rx = handle
                .start_node_connect_blocks(Box::new(checked5), Vec::new())
                .await
                .unwrap();

            let release_meta = meta_entered
                .recv_timeout(IO_GATE_TIMEOUT)
                .expect("expected BlockMeta sync gate hit during checkpoint");
            assert_read_only_calls_succeed(&handle, block1_hash, &consumers).await;

            let grid_checkpoint_entered = utxo_grid_sync_gate.arm();
            release_meta.send(()).unwrap();
            let release_grid_checkpoint = grid_checkpoint_entered
                .recv_timeout(IO_GATE_TIMEOUT)
                .expect("expected UtxoGrid sync gate hit during checkpoint flush");
            assert_read_only_calls_succeed(&handle, block1_hash, &consumers).await;

            let grid_compaction_entered = utxo_grid_sync_gate.arm();
            release_grid_checkpoint.send(()).unwrap();

            let outcome5 = connect5_rx.await.unwrap();
            assert!(matches!(
                outcome5,
                super::NodeConnectBlocksOutcome::Connected {
                    connected_height: 5,
                    ..
                }
            ));

            let release_grid_compaction = grid_compaction_entered
                .recv_timeout(IO_GATE_TIMEOUT)
                .expect("expected UtxoGrid sync gate hit during compaction");
            assert_read_only_calls_succeed(&handle, block1_hash, &consumers).await;
            release_grid_compaction.send(()).unwrap();

            owner.shutdown().await.unwrap();
        });

        let reopened = crate::chain::Chain::open_with_storage_and_nursery_bytes(
            crate::chainparams::Network::Regtest,
            Box::new(shared_disk),
            clock,
            nursery_bytes,
        )
        .unwrap();
        assert_eq!(reopened.connected_height(), 5);
    }

    #[test]
    fn inline_io_mode_blocks_read_only_commands_until_sync_gate_releases() {
        let blocks = build_regtest_chain(4, 22, 350);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;
        let block1_hash = headers[0].hash();
        let nursery_bytes = std::num::NonZeroUsize::new(16 * 1024).unwrap();

        let shared_disk = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let block_meta_sync_gate = std::sync::Arc::new(IoOpGate::default());
        let utxo_grid_sync_gate = std::sync::Arc::new(IoOpGate::default());
        let faults = std::sync::Arc::new(StorageFaults::default());
        let gated = GatedChainStorage {
            inner: shared_disk,
            block_meta_sync_gate: std::sync::Arc::clone(&block_meta_sync_gate),
            utxo_grid_sync_gate,
            faults,
        };
        let chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
            crate::chainparams::Network::Regtest,
            Box::new(gated),
            clock,
            nursery_bytes,
        )
        .unwrap();
        let (owner, handle) = super::ChainOwner::spawn_inline_from_chain(chain);

        block_on(async {
            handle
                .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                .await
                .unwrap()
                .unwrap();
            let consumers = vec![crate::index::ConsumerState {
                name: crate::index::IndexName::BlockFilter,
                committed_tip: None,
            }];

            let pos1 = handle
                .block_position(std::num::NonZeroUsize::new(1).unwrap())
                .await
                .unwrap()
                .unwrap();
            let checked1 = check_block_at(&blocks[0], pos1);
            let outcome1 = handle
                .start_node_connect_blocks(Box::new(checked1), Vec::new())
                .await
                .unwrap()
                .await
                .unwrap();
            assert!(matches!(
                outcome1,
                super::NodeConnectBlocksOutcome::Connected { .. }
            ));

            let pos2 = handle
                .block_position(std::num::NonZeroUsize::new(2).unwrap())
                .await
                .unwrap()
                .unwrap();
            let checked2 = check_block_at(&blocks[1], pos2);
            let meta_entered = block_meta_sync_gate.arm();
            let connect2_rx = handle
                .start_node_connect_blocks(Box::new(checked2), Vec::new())
                .await
                .unwrap();

            let release_meta = meta_entered
                .recv_timeout(IO_GATE_TIMEOUT)
                .expect("expected inline BlockMeta sync gate hit");

            let wait = std::time::Duration::from_millis(40);
            assert!(
                tokio::time::timeout(wait, handle.block_hash(1))
                    .await
                    .is_err()
            );
            assert!(
                tokio::time::timeout(wait, handle.header_info(block1_hash))
                    .await
                    .is_err()
            );
            assert!(
                tokio::time::timeout(wait, handle.block_read_plan(block1_hash))
                    .await
                    .is_err()
            );
            assert!(
                tokio::time::timeout(
                    wait,
                    handle.node_window_positions(std::num::NonZeroUsize::new(1).unwrap(), 4),
                )
                .await
                .is_err()
            );
            let plan_rx = handle
                .start_plan_index_batch(crate::index::IndexPlanRequest::new(consumers.clone(), 4))
                .await
                .unwrap();
            assert!(tokio::time::timeout(wait, plan_rx).await.is_err());

            release_meta.send(()).unwrap();
            let outcome2 = connect2_rx.await.unwrap();
            assert!(matches!(
                outcome2,
                super::NodeConnectBlocksOutcome::Connected {
                    connected_height: 2,
                    ..
                }
            ));
            assert_read_only_calls_succeed(&handle, block1_hash, &consumers).await;
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn node_connect_blocks_returns_before_compaction_finishes() {
        let blocks = build_regtest_chain(6, 23, 350);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;
        let nursery_bytes = std::num::NonZeroUsize::new(16 * 1024).unwrap();

        let shared_disk = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let block_meta_sync_gate = std::sync::Arc::new(IoOpGate::default());
        let utxo_grid_sync_gate = std::sync::Arc::new(IoOpGate::default());
        let faults = std::sync::Arc::new(StorageFaults::default());
        let gated = GatedChainStorage {
            inner: shared_disk.clone(),
            block_meta_sync_gate: std::sync::Arc::clone(&block_meta_sync_gate),
            utxo_grid_sync_gate: std::sync::Arc::clone(&utxo_grid_sync_gate),
            faults,
        };
        let chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
            crate::chainparams::Network::Regtest,
            Box::new(gated),
            clock,
            nursery_bytes,
        )
        .unwrap();
        let (owner, handle) = super::ChainOwner::spawn_from_chain(chain);

        block_on(async {
            handle
                .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                .await
                .unwrap()
                .unwrap();
            for (idx, block) in blocks[..4].iter().enumerate() {
                let height = std::num::NonZeroUsize::new(idx + 1).unwrap();
                let pos = handle.block_position(height).await.unwrap().unwrap();
                let checked = check_block_at(block, pos);
                let outcome = handle
                    .start_node_connect_blocks(Box::new(checked), Vec::new())
                    .await
                    .unwrap()
                    .await
                    .unwrap();
                assert!(matches!(
                    outcome,
                    super::NodeConnectBlocksOutcome::Connected { .. }
                ));
            }
            assert_eq!(handle.snapshot().forest().compaction_bytes_total, 0);

            let pos5 = handle
                .block_position(std::num::NonZeroUsize::new(5).unwrap())
                .await
                .unwrap()
                .unwrap();
            let checked5 = check_block_at(&blocks[4], pos5);
            let grid_flush_entered = utxo_grid_sync_gate.arm();
            let connect5_rx = handle
                .start_node_connect_blocks(Box::new(checked5), Vec::new())
                .await
                .unwrap();

            let release_flush = grid_flush_entered
                .recv_timeout(IO_GATE_TIMEOUT)
                .expect("expected UtxoGrid sync for checkpoint flush");
            let grid_compact_entered = utxo_grid_sync_gate.arm();
            release_flush.send(()).unwrap();

            let release_compact = grid_compact_entered
                .recv_timeout(IO_GATE_TIMEOUT)
                .expect("expected UtxoGrid sync for background compaction");

            let outcome5 = tokio::time::timeout(std::time::Duration::from_secs(2), connect5_rx)
                .await
                .expect("NodeConnectBlocks must return before compaction finishes")
                .unwrap();
            assert!(matches!(
                outcome5,
                super::NodeConnectBlocksOutcome::Connected {
                    connected_height: 5,
                    ..
                }
            ));
            let positions = handle
                .node_window_positions(std::num::NonZeroUsize::new(1).unwrap(), 6)
                .await
                .unwrap();
            assert_eq!(positions.len(), 6);

            release_compact.send(()).unwrap();
            handle.flush().await.unwrap().unwrap();
            assert!(handle.snapshot().forest().compaction_bytes_total > 0);
            owner.shutdown().await.unwrap();
        });

        let reopened = crate::chain::Chain::open_with_storage_and_nursery_bytes(
            crate::chainparams::Network::Regtest,
            Box::new(shared_disk),
            clock,
            nursery_bytes,
        )
        .unwrap();
        assert_eq!(reopened.connected_height(), 5);
    }

    #[test]
    fn shutdown_restart_and_write_errors_during_in_flight_io_recover_cleanly() {
        let blocks = build_regtest_chain(6, 24, 350);
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;
        let nursery_bytes = std::num::NonZeroUsize::new(16 * 1024).unwrap();

        {
            let shared_disk = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let block_meta_sync_gate = std::sync::Arc::new(IoOpGate::default());
            let utxo_grid_sync_gate = std::sync::Arc::new(IoOpGate::default());
            let faults = std::sync::Arc::new(StorageFaults::default());
            let gated = GatedChainStorage {
                inner: shared_disk.clone(),
                block_meta_sync_gate: std::sync::Arc::clone(&block_meta_sync_gate),
                utxo_grid_sync_gate,
                faults,
            };
            let chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
                crate::chainparams::Network::Regtest,
                Box::new(gated),
                clock,
                nursery_bytes,
            )
            .unwrap();
            let (owner, handle) = super::ChainOwner::spawn_from_chain(chain);
            block_on(async {
                handle
                    .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                    .await
                    .unwrap()
                    .unwrap();
                let pos1 = handle
                    .block_position(std::num::NonZeroUsize::new(1).unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                let checked1 = check_block_at(&blocks[0], pos1);
                let meta_entered = block_meta_sync_gate.arm();
                let connect_rx = handle
                    .start_node_connect_blocks(Box::new(checked1), Vec::new())
                    .await
                    .unwrap();
                let release = meta_entered.recv_timeout(IO_GATE_TIMEOUT).unwrap();
                let shutdown_fut = owner.shutdown();
                let mut shutdown_fut = std::pin::pin!(shutdown_fut);
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(shutdown_fut.as_mut().poll(&mut cx).is_pending());
                release.send(()).unwrap();
                assert!(matches!(
                    connect_rx.await.unwrap(),
                    super::NodeConnectBlocksOutcome::Connected {
                        connected_height: 1,
                        ..
                    }
                ));
                shutdown_fut.await.unwrap();
            });
            let reopened = crate::chain::Chain::open_with_storage_and_nursery_bytes(
                crate::chainparams::Network::Regtest,
                Box::new(shared_disk),
                clock,
                nursery_bytes,
            )
            .unwrap();
            assert_eq!(reopened.connected_height(), 1);
        }

        {
            let shared_disk = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let block_meta_sync_gate = std::sync::Arc::new(IoOpGate::default());
            let utxo_grid_sync_gate = std::sync::Arc::new(IoOpGate::default());
            let faults = std::sync::Arc::new(StorageFaults::default());
            let gated = GatedChainStorage {
                inner: shared_disk.clone(),
                block_meta_sync_gate,
                utxo_grid_sync_gate: std::sync::Arc::clone(&utxo_grid_sync_gate),
                faults,
            };
            let chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
                crate::chainparams::Network::Regtest,
                Box::new(gated),
                clock,
                nursery_bytes,
            )
            .unwrap();
            let (owner, handle) = super::ChainOwner::spawn_from_chain(chain);
            block_on(async {
                handle
                    .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                    .await
                    .unwrap()
                    .unwrap();
                for (idx, block) in blocks[..4].iter().enumerate() {
                    let pos = handle
                        .block_position(std::num::NonZeroUsize::new(idx + 1).unwrap())
                        .await
                        .unwrap()
                        .unwrap();
                    let checked = check_block_at(block, pos);
                    let _ = handle
                        .start_node_connect_blocks(Box::new(checked), Vec::new())
                        .await
                        .unwrap()
                        .await
                        .unwrap();
                }
                let pos5 = handle
                    .block_position(std::num::NonZeroUsize::new(5).unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                let checked5 = check_block_at(&blocks[4], pos5);
                let flush_entered = utxo_grid_sync_gate.arm();
                let connect5 = handle
                    .start_node_connect_blocks(Box::new(checked5), Vec::new())
                    .await
                    .unwrap();
                let release_flush = flush_entered.recv_timeout(IO_GATE_TIMEOUT).unwrap();
                let compact_entered = utxo_grid_sync_gate.arm();
                release_flush.send(()).unwrap();
                let release_compact = compact_entered.recv_timeout(IO_GATE_TIMEOUT).unwrap();
                assert!(matches!(
                    connect5.await.unwrap(),
                    super::NodeConnectBlocksOutcome::Connected {
                        connected_height: 5,
                        ..
                    }
                ));

                let restart_handle = handle.clone();
                let restart_fut = async move {
                    restart_handle
                        .restart_if_below(crate::pow::Work::from_be_bytes([0; 32]))
                        .await
                };
                let mut restart_fut = std::pin::pin!(restart_fut);
                assert!(
                    tokio::time::timeout(
                        std::time::Duration::from_millis(30),
                        restart_fut.as_mut()
                    )
                    .await
                    .is_err()
                );
                release_compact.send(()).unwrap();
                restart_fut.await.unwrap().unwrap();
                assert_eq!(handle.snapshot().utxo().height(), 5);
                assert!(handle.snapshot().forest().compaction_bytes_total > 0);
                owner.shutdown().await.unwrap();
            });
            let reopened = crate::chain::Chain::open_with_storage_and_nursery_bytes(
                crate::chainparams::Network::Regtest,
                Box::new(shared_disk),
                clock,
                nursery_bytes,
            )
            .unwrap();
            assert_eq!(reopened.connected_height(), 5);
        }

        {
            let shared_disk = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let block_meta_sync_gate = std::sync::Arc::new(IoOpGate::default());
            let utxo_grid_sync_gate = std::sync::Arc::new(IoOpGate::default());
            let faults = std::sync::Arc::new(StorageFaults::default());
            let gated = GatedChainStorage {
                inner: shared_disk.clone(),
                block_meta_sync_gate: std::sync::Arc::clone(&block_meta_sync_gate),
                utxo_grid_sync_gate,
                faults: std::sync::Arc::clone(&faults),
            };
            let chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
                crate::chainparams::Network::Regtest,
                Box::new(gated),
                clock,
                nursery_bytes,
            )
            .unwrap();
            let (owner, handle) = super::ChainOwner::spawn_from_chain(chain);
            block_on(async {
                handle
                    .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                    .await
                    .unwrap()
                    .unwrap();
                let pos1 = handle
                    .block_position(std::num::NonZeroUsize::new(1).unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                let checked1 = check_block_at(&blocks[0], pos1);
                assert!(matches!(
                    handle
                        .start_node_connect_blocks(Box::new(checked1), Vec::new())
                        .await
                        .unwrap()
                        .await
                        .unwrap(),
                    super::NodeConnectBlocksOutcome::Connected {
                        connected_height: 1,
                        ..
                    }
                ));

                let pos2 = handle
                    .block_position(std::num::NonZeroUsize::new(2).unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                let checked2 = check_block_at(&blocks[1], pos2);
                let meta_entered = block_meta_sync_gate.arm();
                let connect2 = handle
                    .start_node_connect_blocks(Box::new(checked2), Vec::new())
                    .await
                    .unwrap();
                let release_meta = meta_entered.recv_timeout(IO_GATE_TIMEOUT).unwrap();
                faults
                    .fail_utxo_grid_write
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                release_meta.send(()).unwrap();
                assert!(matches!(
                    connect2.await.unwrap(),
                    super::NodeConnectBlocksOutcome::Storage {
                        connected_height: 1,
                        ..
                    }
                ));
                faults
                    .fail_utxo_grid_write
                    .store(false, std::sync::atomic::Ordering::SeqCst);

                let pos2_retry = handle
                    .block_position(std::num::NonZeroUsize::new(2).unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                let checked2_retry = check_block_at(&blocks[1], pos2_retry);
                let meta_entered2 = block_meta_sync_gate.arm();
                let connect2_retry = handle
                    .start_node_connect_blocks(Box::new(checked2_retry), Vec::new())
                    .await
                    .unwrap();
                let release_meta2 = meta_entered2.recv_timeout(IO_GATE_TIMEOUT).unwrap();
                faults
                    .fail_superblock_write
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                release_meta2.send(()).unwrap();
                assert!(matches!(
                    connect2_retry.await.unwrap(),
                    super::NodeConnectBlocksOutcome::Storage { .. }
                ));
                assert!(handle.flush().await.unwrap().is_err());
                owner.shutdown_without_flush().await.unwrap();
            });
            let reopened = crate::chain::Chain::open_with_storage_and_nursery_bytes(
                crate::chainparams::Network::Regtest,
                Box::new(shared_disk),
                clock,
                nursery_bytes,
            )
            .unwrap();
            assert_eq!(reopened.connected_height(), 1);
        }
    }

    #[test]
    #[ignore]
    fn bench_chain_handle_read_latency_during_64mib_flush_and_compaction() {
        let nursery_bytes = std::num::NonZeroUsize::new(64 * 1024 * 1024).unwrap();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut prev = genesis;
        let mut blocks = Vec::with_capacity(220);
        for height in 1..=220usize {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&99_u32.to_le_bytes());
            let outputs: Vec<_> = (0..900)
                .map(|_| crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51; 1000],
                })
                .collect();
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
                merkle_root: coinbase.txid().to_byte_array(),
                time: prev.time + 1,
                ..genesis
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
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 10;
        let block1_hash = headers[0].hash();

        let measure = |mode: super::IoMode, label: &str| -> (u128, u128, u128, usize, u64, u64) {
            let dir = temp_dir(label);
            let storage = crate::storage::PosixStorage::open(&dir).unwrap();
            let mut on_migration = |_| Ok::<(), std::convert::Infallible>(());
            let inner = crate::chain::ChainInner::open_with_storage_work_min_and_nursery(
                crate::chainparams::Network::Regtest,
                Box::new(storage),
                clock,
                crate::pow::chain_work_min(crate::chainparams::Network::Regtest),
                nursery_bytes,
                crate::script_pool::ScriptPool::single_thread(),
                &mut on_migration,
            )
            .unwrap();
            let (owner, handle) = super::ChainOwner::spawn_with_mode(
                inner,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                mode,
            )
            .unwrap();

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();

            let (latencies_us, flushes, compaction_bytes) = rt.block_on(async {
                handle
                    .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                    .await
                    .unwrap()
                    .unwrap();
                let mut checked = Vec::with_capacity(blocks.len());
                for (idx, block) in blocks.iter().enumerate() {
                    let pos = handle
                        .block_position(std::num::NonZeroUsize::new(idx + 1).unwrap())
                        .await
                        .unwrap()
                        .unwrap();
                    checked.push(check_block_at(block, pos));
                }

                let first_block = checked.remove(0);
                let _ = handle
                    .start_node_connect_blocks(Box::new(first_block), Vec::new())
                    .await
                    .unwrap()
                    .await
                    .unwrap();

                let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let stop_reader = std::sync::Arc::clone(&stop);
                let reader_handle = handle.clone();
                let reader_thread = std::thread::spawn(move || {
                    let reader_rt = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .unwrap();
                    reader_rt.block_on(async move {
                        let mut samples = Vec::new();
                        let mut step = 0_usize;
                        while !stop_reader.load(std::sync::atomic::Ordering::Relaxed) {
                            let t0 = std::time::Instant::now();
                            match step % 4 {
                                0 => {
                                    let _ = reader_handle.block_hash(1).await.unwrap();
                                }
                                1 => {
                                    let _ = reader_handle.header_info(block1_hash).await.unwrap();
                                }
                                2 => {
                                    let _ =
                                        reader_handle.block_read_plan(block1_hash).await.unwrap();
                                }
                                _ => {
                                    let _ = reader_handle
                                        .node_window_positions(
                                            std::num::NonZeroUsize::new(1).unwrap(),
                                            8,
                                        )
                                        .await
                                        .unwrap();
                                }
                            }
                            samples.push(t0.elapsed().as_micros());
                            step += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                        }
                        samples
                    })
                });

                for block in checked {
                    let outcome = handle
                        .start_node_connect_blocks(Box::new(block), Vec::new())
                        .await
                        .unwrap()
                        .await
                        .unwrap();
                    assert!(matches!(
                        outcome,
                        super::NodeConnectBlocksOutcome::Connected { .. }
                    ));
                }
                handle.flush().await.unwrap().unwrap();
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                let samples = reader_thread.join().unwrap();
                let metrics = handle.snapshot().forest();
                owner.shutdown().await.unwrap();
                (
                    samples,
                    metrics.flushes_total,
                    metrics.compaction_bytes_total,
                )
            });

            let _ = std::fs::remove_dir_all(&dir);
            let mut sorted = latencies_us;
            sorted.sort_unstable();
            let count = sorted.len();
            assert!(count > 0);
            let p50 = sorted[count / 2];
            let p99 = sorted[(count * 99) / 100];
            let max = *sorted.last().unwrap();
            (p50, p99, max, count, flushes, compaction_bytes)
        };

        let (inline_p50, inline_p99, inline_max, inline_n, inline_flushes, inline_compact) =
            measure(super::IoMode::Inline, "bench-inline");
        let (bg_p50, bg_p99, bg_max, bg_n, bg_flushes, bg_compact) =
            measure(super::IoMode::BackgroundWorker, "bench-bg");

        eprintln!(
            "INLINE (before): samples={inline_n} flushes={inline_flushes} compact_bytes={inline_compact} p50={inline_p50}us p99={inline_p99}us max={inline_max}us"
        );
        eprintln!(
            "WORKER (after):  samples={bg_n} flushes={bg_flushes} compact_bytes={bg_compact} p50={bg_p50}us p99={bg_p99}us max={bg_max}us"
        );
        assert!(inline_flushes >= 3);
        assert!(bg_flushes >= 3);
        assert!(inline_compact > 0);
        assert!(bg_compact > 0);
        assert!(
            bg_p99 * 10 <= inline_p99,
            "expected >=10x p99 drop: before={inline_p99}us after={bg_p99}us"
        );
    }
}

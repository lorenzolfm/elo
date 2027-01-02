const CHAIN_THREAD_NAME: &str = "elo-chain";

pub(crate) const CHAIN_COMMAND_CAPACITY: usize = 32;

const DEFERRED_COMMANDS_MAX: usize = CHAIN_COMMAND_CAPACITY;

pub const PRUNE_EVENTS_CAPACITY: usize = 16;

const _: () = assert!(CHAIN_COMMAND_CAPACITY >= 1);
const _: () = assert!(DEFERRED_COMMANDS_MAX >= 1);
const _: () = assert!(PRUNE_EVENTS_CAPACITY >= 1);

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
    FeeEstimates(std::io::Error),
    ChannelClosed,
    ThreadPanicked,
}

impl std::fmt::Display for OpenChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenChainError::Spawn(error) => write!(f, "spawn chain thread: {error}"),
            OpenChainError::Open(error) => write!(f, "{error}"),
            OpenChainError::Mempool(error) => write!(f, "mempool: {error}"),
            OpenChainError::FeeEstimates(error) => write!(f, "fee estimates: {error}"),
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
pub(crate) struct ActiveBlockMeta {
    pub(crate) height: std::num::NonZeroU32,
    pub(crate) header_time: u32,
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

#[derive(Debug)]
pub(crate) enum DumpTxOutSetCallError {
    ReadUtxo(crate::chain::ReadUtxoError),
    Dump(crate::utxo::DumpSnapshotError),
}

impl From<crate::chain::ReadUtxoError> for DumpTxOutSetCallError {
    fn from(error: crate::chain::ReadUtxoError) -> Self {
        DumpTxOutSetCallError::ReadUtxo(error)
    }
}

#[derive(Debug)]
pub(crate) enum DumpSwiftSyncHintsCallError {
    Scan(crate::chain::HintsScanError),
    Dump(crate::utxo::DumpHintsError),
}

impl From<crate::chain::ReadUtxoError> for DumpSwiftSyncHintsCallError {
    fn from(error: crate::chain::ReadUtxoError) -> Self {
        DumpSwiftSyncHintsCallError::Scan(crate::chain::HintsScanError::ReadUtxo(error))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompactionState {
    Idle,
    Running,
    Failed(crate::storage::StorageError),
}

pub(crate) enum NodeConnectBlocksOutcome {
    Connected {
        first: crate::utxo::ConnectedBlock,
        rest: Vec<crate::utxo::ConnectedBlock>,
        connected_height: usize,
        tip_height: usize,
        unconnected: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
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
    ChainTxStats {
        block_hash: Option<bitcoin_hashes::sha256d::Hash>,
        blocks_count: Option<i32>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::ChainTxStats, crate::chain::ChainTxStatsError>,
        >,
    },
    DeploymentInfo {
        block_hash: Option<bitcoin_hashes::sha256d::Hash>,
        reply: tokio::sync::oneshot::Sender<Option<crate::chain::DeploymentInfo>>,
    },
    ConnectedHeaderInfoByHeight {
        height: usize,
        reply: tokio::sync::oneshot::Sender<Option<crate::chain::HeaderInfo>>,
    },
    ConnectedHeaders {
        first: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
        reply: tokio::sync::oneshot::Sender<Vec<crate::chain::HeaderInfo>>,
    },
    HeadersForLocator {
        locator: Vec<bitcoin_hashes::sha256d::Hash>,
        hash_stop: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
        reply: tokio::sync::oneshot::Sender<Vec<crate::block::BlockHeader>>,
    },
    HeadersForLocatorCapped {
        request: crate::protocol::GetHeaders,
        committed_tip: Option<(u32, bitcoin_hashes::sha256d::Hash)>,
        reply: tokio::sync::oneshot::Sender<Vec<crate::block::BlockHeader>>,
    },
    ConnectedTipHeader {
        reply: tokio::sync::oneshot::Sender<(usize, crate::block::BlockHeader)>,
    },
    HeadersRange {
        start_height: usize,
        count: usize,
        reply: tokio::sync::oneshot::Sender<Vec<crate::block::BlockHeader>>,
    },
    CheckpointHeadersProbe {
        start_height: usize,
        count: usize,
        checkpoint_height: std::num::NonZeroUsize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::CheckpointProbe, crate::chain::CheckpointHeadersError>,
        >,
    },
    CheckpointHeadersWithHashes {
        start_height: usize,
        count: usize,
        checkpoint_height: std::num::NonZeroUsize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::CheckpointHashes, crate::chain::CheckpointHeadersError>,
        >,
    },
    BlockReadPlan {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::BlockReadPlan, crate::chain::ReadStoredBlockError>,
        >,
    },
    BlockReadPlanByHeight {
        height: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::BlockReadPlan, crate::chain::ReadStoredBlockError>,
        >,
    },
    Flush {
        reply: tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>,
    },
    PruneBlockchain {
        height_or_timestamp: u64,
        reply: tokio::sync::oneshot::Sender<Result<u64, crate::chain::PruneBlockchainError>>,
    },
    InvalidateBlock {
        hash: bitcoin_hashes::sha256d::Hash,
        reply:
            tokio::sync::oneshot::Sender<Result<Option<usize>, crate::chain::InvalidateBlockError>>,
    },
    RecordInvalidUnconnectedBlock {
        position: crate::chain::BlockPosition,
        reply: tokio::sync::oneshot::Sender<Result<Option<usize>, crate::storage::StorageError>>,
    },
    ReconsiderBlock {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::chain::ReconsiderBlockError>>,
    },
    PreciousBlock {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<()>,
    },
    VerifyChain {
        check_level: crate::chain::VerifyChainLevel,
        num_blocks: crate::chain::VerifyChainBlocks,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    NodeBlockPosition {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<Option<crate::chain::BlockPosition>>,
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
    DumpUtxoScan {
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        reply: tokio::sync::oneshot::Sender<
            Result<(crate::utxo::UtxoScan, u64), crate::chain::ReadUtxoError>,
        >,
    },
    HintsScan {
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::HintsScan, crate::chain::HintsScanError>,
        >,
    },
    HintsScanVersion {
        reply: tokio::sync::oneshot::Sender<crate::chain::HintsScanVersion>,
    },
    ChainStates {
        clock: u64,
        reply: tokio::sync::oneshot::Sender<crate::chain::ChainStatesInfo>,
    },
    LoadTxOutSet {
        path: std::path::PathBuf,
        file: crate::chain::SnapshotFile,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::LoadTxOutSetInfo, crate::chain::LoadSnapshotError>,
        >,
    },
    CheckSwiftSyncEmpty {
        reply:
            tokio::sync::oneshot::Sender<Result<(), crate::swiftsync_ingest::SwiftSyncIngestError>>,
    },
    SwiftSyncBegin {
        target_height: usize,
        config: crate::swiftsync_ingest::SwiftSyncIngestConfig,
        reply:
            tokio::sync::oneshot::Sender<Result<(), crate::swiftsync_ingest::SwiftSyncIngestError>>,
    },
    SwiftSyncAbsorbBlock {
        height: std::num::NonZeroUsize,
        expected_hash: bitcoin_hashes::sha256d::Hash,
        raw_block: Vec<u8>,
        spent_coins: Vec<crate::swiftsync::SpentCoin>,
        hints: crate::swiftsync::EliasFano,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::chain::SwiftSyncAbsorbFailure>>,
    },
    SwiftSyncFinish {
        reply: tokio::sync::oneshot::Sender<
            Result<
                crate::swiftsync_ingest::SwiftSyncIngestInfo,
                crate::swiftsync_ingest::SwiftSyncIngestError,
            >,
        >,
    },
    SwiftSyncAbort {
        reply: tokio::sync::oneshot::Sender<()>,
    },
    ConnectBackgroundBlock {
        block: Box<crate::block::CheckedBlock>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::BackgroundValidationStep, crate::chain::ConnectBlocksError>,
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
    FilterRangeReadPlan {
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<
            Result<Option<crate::chain::FilterRangeReadPlan>, crate::chain::FilterRangeError>,
        >,
    },
    FilterHeadersReadPlan {
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<
            Result<Option<crate::chain::FilterHeadersReadPlan>, crate::chain::FilterRangeError>,
        >,
    },
    ConnectedFilterHeadersReadPlan {
        first: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<
                Option<crate::chain::ConnectedFilterHeadersReadPlan>,
                crate::chain::ReadIndexError,
            >,
        >,
    },
    FilterCheckpointsReadPlan {
        stop_hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<Option<crate::chain::FilterCheckpointsReadPlan>>,
    },
    TxIndexLookupPlan {
        txid: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::chain::TxIndexLookupPlan, crate::chain::ReadIndexError>,
        >,
    },
    ElectrumLookupPlan {
        script_hash: bitcoin_hashes::sha256::Hash,
        candidates_max: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<Option<crate::chain::ElectrumLookupPlan>, crate::chain::ReadIndexError>,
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
    CheckUtreexoBridgeStartup {
        tip_height: u32,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::utreexo_bridge::UtreexoBridgeError>>,
    },
    PlanUtreexoBridgeBatch {
        request: crate::utreexo_bridge::BridgePlanRequest,
        reply: tokio::sync::oneshot::Sender<
            Result<
                Option<crate::utreexo_bridge::PlannedBridgeBatch>,
                crate::utreexo_bridge::UtreexoBridgeError,
            >,
        >,
    },
    ActiveBlockHeight {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<Option<u32>>,
    },
    ActiveBlockHeightAndTime {
        hash: bitcoin_hashes::sha256d::Hash,
        reply: tokio::sync::oneshot::Sender<Option<ActiveBlockMeta>>,
    },
    PublishSnapshot {
        reply: tokio::sync::oneshot::Sender<()>,
    },
    RestartIfBelow {
        work_min: crate::pow::Work,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>,
    },
    AttachZmq {
        sender: crate::zmq::MessageSender,
        reply: tokio::sync::oneshot::Sender<()>,
    },
    DropUnconnectedHeaders {
        reply: tokio::sync::oneshot::Sender<Result<usize, crate::storage::StorageError>>,
    },
    MiningBase {
        clock: u64,
        reply: tokio::sync::oneshot::Sender<crate::chain::MiningBase>,
    },
    MiningInfo {
        clock: u64,
        window: crate::chain::HashRateWindow,
        reply: tokio::sync::oneshot::Sender<crate::chain::MiningInfo>,
    },
    NetworkHashPs {
        window: crate::chain::HashRateWindow,
        height: crate::chain::HashRateHeight,
        reply: tokio::sync::oneshot::Sender<Option<f64>>,
    },
    BlockTemplate {
        clock: u64,
        reply: tokio::sync::oneshot::Sender<
            Result<
                (crate::chain::MiningBase, crate::mempool::TemplateSelection),
                crate::mempool_desk::BlockTemplateError,
            >,
        >,
    },
    CheckBlockOnTip {
        raw: Vec<u8>,
        clock: u64,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::transaction::Amount, crate::submission::SubmitError>,
        >,
    },
    CheckBlockProposal {
        raw: Vec<u8>,
        clock: u64,
        reply: tokio::sync::oneshot::Sender<Result<(), crate::submission::SubmitError>>,
    },
    SubmitBlock {
        raw: Vec<u8>,
        clock: u64,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::submission::Accepted, crate::submission::SubmitError>,
        >,
    },
    SubmitHeader {
        header: crate::block::BlockHeader,
        clock: u64,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::submission::HeaderAccepted, crate::submission::HeaderSubmitError>,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommandAccess {
    Anytime,
    CommittedTip,
    IdleStorage,
}

impl ChainCommand {
    fn access(&self) -> CommandAccess {
        match self {
            ChainCommand::BlockHash { .. }
            | ChainCommand::Header { .. }
            | ChainCommand::HeaderInfo { .. }
            | ChainCommand::ChainTxStats { .. }
            | ChainCommand::DeploymentInfo { .. }
            | ChainCommand::ConnectedHeaderInfoByHeight { .. }
            | ChainCommand::ConnectedHeaders { .. }
            | ChainCommand::HeadersForLocator { .. }
            | ChainCommand::HeadersForLocatorCapped { .. }
            | ChainCommand::ConnectedTipHeader { .. }
            | ChainCommand::HeadersRange { .. }
            | ChainCommand::CheckpointHeadersProbe { .. }
            | ChainCommand::CheckpointHeadersWithHashes { .. }
            | ChainCommand::BlockReadPlan { .. }
            | ChainCommand::BlockReadPlanByHeight { .. }
            | ChainCommand::FilterHeight { .. }
            | ChainCommand::BlockFilterReadPlan { .. }
            | ChainCommand::ForestVersion { .. }
            | ChainCommand::HintsScanVersion { .. }
            | ChainCommand::TxposHeight { .. }
            | ChainCommand::TxidHeight { .. }
            | ChainCommand::ReadTransactionByTxid { .. }
            | ChainCommand::FilterReadPlan { .. }
            | ChainCommand::FilterReadEpoch { .. }
            | ChainCommand::FilterRangeReadPlan { .. }
            | ChainCommand::FilterHeadersReadPlan { .. }
            | ChainCommand::ConnectedFilterHeadersReadPlan { .. }
            | ChainCommand::FilterCheckpointsReadPlan { .. }
            | ChainCommand::TxIndexLookupPlan { .. }
            | ChainCommand::ElectrumLookupPlan { .. }
            | ChainCommand::BlockTxIndexLookupPlan { .. }
            | ChainCommand::ResolveTxCandidates { .. }
            | ChainCommand::TxIndexReadEpoch { .. }
            | ChainCommand::OpenIndexes { .. }
            | ChainCommand::PlanIndexBatch { .. }
            | ChainCommand::CheckUtreexoBridgeStartup { .. }
            | ChainCommand::PlanUtreexoBridgeBatch { .. }
            | ChainCommand::ActiveBlockHeight { .. }
            | ChainCommand::ActiveBlockHeightAndTime { .. }
            | ChainCommand::PublishSnapshot { .. }
            | ChainCommand::AttachZmq { .. }
            | ChainCommand::NodeNewSyncing { .. }
            | ChainCommand::NodeWaitingIntoSyncing { .. }
            | ChainCommand::NodeWaitingReceive { .. }
            | ChainCommand::NodeWindowPositions { .. }
            | ChainCommand::NodeSyncingTick { .. }
            | ChainCommand::NodeSyncedTick { .. }
            | ChainCommand::ChainStates { .. }
            | ChainCommand::NodeBlockPosition { .. } => CommandAccess::Anytime,
            ChainCommand::UtxoScan { .. }
            | ChainCommand::DumpUtxoScan { .. }
            | ChainCommand::HintsScan { .. }
            | ChainCommand::VerifyChain { .. }
            | ChainCommand::MiningBase { .. }
            | ChainCommand::MiningInfo { .. }
            | ChainCommand::NetworkHashPs { .. }
            | ChainCommand::BlockTemplate { .. } => CommandAccess::CommittedTip,
            ChainCommand::Flush { .. }
            | ChainCommand::PruneBlockchain { .. }
            | ChainCommand::InvalidateBlock { .. }
            | ChainCommand::RecordInvalidUnconnectedBlock { .. }
            | ChainCommand::ReconsiderBlock { .. }
            | ChainCommand::PreciousBlock { .. }
            | ChainCommand::LoadTxOutSet { .. }
            | ChainCommand::ConnectBackgroundBlock { .. }
            | ChainCommand::RestartIfBelow { .. }
            | ChainCommand::DropUnconnectedHeaders { .. }
            | ChainCommand::CheckBlockOnTip { .. }
            | ChainCommand::CheckBlockProposal { .. }
            | ChainCommand::SubmitBlock { .. }
            | ChainCommand::SubmitHeader { .. }
            | ChainCommand::SubmitBranch { .. }
            | ChainCommand::NodeSyncingReceive { .. }
            | ChainCommand::NodeSyncedReceiveNonBlock { .. }
            | ChainCommand::NodeConnectBlocks { .. }
            | ChainCommand::Shutdown { .. } => CommandAccess::IdleStorage,
            ChainCommand::Mempool(command) => match command {
                crate::mempool_desk::MempoolCommand::Info { .. }
                | crate::mempool_desk::MempoolCommand::Txids { .. }
                | crate::mempool_desk::MempoolCommand::TxidsWithSequence { .. }
                | crate::mempool_desk::MempoolCommand::Entry { .. }
                | crate::mempool_desk::MempoolCommand::Entries { .. }
                | crate::mempool_desk::MempoolCommand::Ancestors { .. }
                | crate::mempool_desk::MempoolCommand::Descendants { .. }
                | crate::mempool_desk::MempoolCommand::Cluster { .. }
                | crate::mempool_desk::MempoolCommand::FeerateDiagram { .. }
                | crate::mempool_desk::MempoolCommand::SpendingPrevouts { .. }
                | crate::mempool_desk::MempoolCommand::Contains { .. }
                | crate::mempool_desk::MempoolCommand::Raw { .. }
                | crate::mempool_desk::MempoolCommand::EstimateFee { .. }
                | crate::mempool_desk::MempoolCommand::FindUnknown { .. }
                | crate::mempool_desk::MempoolCommand::Serve { .. }
                | crate::mempool_desk::MempoolCommand::FindUnbroadcast { .. }
                | crate::mempool_desk::MempoolCommand::Snapshot { .. }
                | crate::mempool_desk::MempoolCommand::ScriptHash { .. }
                | crate::mempool_desk::MempoolCommand::OutpointStatus { .. }
                | crate::mempool_desk::MempoolCommand::Recent { .. }
                | crate::mempool_desk::MempoolCommand::FeeHistogram { .. }
                | crate::mempool_desk::MempoolCommand::FeeEstimatorSnapshot { .. }
                | crate::mempool_desk::MempoolCommand::MatchCompactShortIds { .. }
                | crate::mempool_desk::MempoolCommand::Prioritise { .. }
                | crate::mempool_desk::MempoolCommand::Prioritised { .. } => CommandAccess::Anytime,
                crate::mempool_desk::MempoolCommand::RawWithCoins { .. }
                | crate::mempool_desk::MempoolCommand::Unspent { .. }
                | crate::mempool_desk::MempoolCommand::UnspentBatch { .. } => {
                    CommandAccess::CommittedTip
                }
                crate::mempool_desk::MempoolCommand::Accept { .. }
                | crate::mempool_desk::MempoolCommand::Send { .. }
                | crate::mempool_desk::MempoolCommand::SubmitPackage { .. }
                | crate::mempool_desk::MempoolCommand::Test { .. }
                | crate::mempool_desk::MempoolCommand::Import { .. } => CommandAccess::IdleStorage,
            },
            ChainCommand::CheckSwiftSyncEmpty { .. }
            | ChainCommand::SwiftSyncBegin { .. }
            | ChainCommand::SwiftSyncAbsorbBlock { .. }
            | ChainCommand::SwiftSyncFinish { .. }
            | ChainCommand::SwiftSyncAbort { .. } => CommandAccess::IdleStorage,
            #[cfg(test)]
            ChainCommand::SetConnectPauseGate { .. } | ChainCommand::BlockPosition { .. } => {
                CommandAccess::Anytime
            }
            #[cfg(test)]
            ChainCommand::ExtendHeaders { .. }
            | ChainCommand::ExtendOnLocator { .. }
            | ChainCommand::ConnectBlocks { .. } => CommandAccess::IdleStorage,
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

#[derive(Debug, PartialEq, Eq)]
enum UtxoScanAttempt<T, E> {
    Settled(Result<T, E>),
    Stale,
}

struct UtxoScanSlot(std::sync::Arc<tokio::sync::OwnedMutexGuard<()>>);

impl UtxoScanSlot {
    async fn run<T: Send + 'static, E: Send + 'static>(
        self,
        scan: impl FnOnce() -> Result<T, E> + Send + 'static,
    ) -> Result<Result<T, E>, crate::chain::ReadUtxoError> {
        tokio::task::spawn_blocking(move || {
            let _slot = self.0;
            scan()
        })
        .await
        .map_err(|_| crate::chain::ReadUtxoError::ScanTaskFailed)
    }
}

async fn retry_index_read<T, E: From<crate::index::IndexError>, Fut>(
    mut attempt: impl FnMut() -> Fut,
) -> Result<Result<T, E>, ChainCallError>
where
    Fut: std::future::Future<Output = Result<IndexReadAttempt<T, E>, ChainCallError>>,
{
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
    pub(crate) utreexo_bridge: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub(crate) utxo_scans: std::sync::Arc<tokio::sync::Mutex<()>>,
    tx: tokio::sync::mpsc::Sender<ChainCommand>,
    snapshot: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    mempool: tokio::sync::watch::Receiver<crate::mempool::Stats>,
    mempool_load_outcome: crate::mempool_persist::LoadOutcome,
    fee_estimates_load_outcome: crate::fee_persist::LoadOutcome,
    compaction: tokio::sync::watch::Receiver<CompactionState>,
    announcements: tokio::sync::broadcast::Sender<crate::tx_relay::Announcement>,
    mempool_deltas: tokio::sync::broadcast::Sender<crate::mempool::ScriptDelta>,
    mempool_wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
    prune_events: tokio::sync::broadcast::Sender<crate::chain::PruneEvent>,
}

struct OwnerThreadParts {
    mempool: crate::mempool::Mempool,
    announcements: tokio::sync::broadcast::Sender<crate::tx_relay::Announcement>,
    wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
    prune_events: tokio::sync::broadcast::Sender<crate::chain::PruneEvent>,
    worker: crate::utxo_worker::UtxoWorker,
    compaction_tx: tokio::sync::watch::Sender<CompactionState>,
    cmd_rx: tokio::sync::mpsc::Receiver<ChainCommand>,
}

impl OwnerThreadParts {
    fn run(self, mut inner: crate::chain::ChainInner) {
        let desk =
            crate::mempool_desk::MempoolDesk::new(self.mempool, &mut inner, self.announcements);
        Owner::new(
            inner,
            desk,
            self.wipes,
            self.prune_events,
            self.worker,
            self.compaction_tx,
        )
        .run(self.cmd_rx);
    }
}

struct HandleParts {
    tx: tokio::sync::mpsc::Sender<ChainCommand>,
    mempool: tokio::sync::watch::Receiver<crate::mempool::Stats>,
    compaction: tokio::sync::watch::Receiver<CompactionState>,
    announcements: tokio::sync::broadcast::Sender<crate::tx_relay::Announcement>,
    mempool_deltas: tokio::sync::broadcast::Sender<crate::mempool::ScriptDelta>,
    mempool_wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
    prune_events: tokio::sync::broadcast::Sender<crate::chain::PruneEvent>,
}

impl HandleParts {
    fn finish(
        self,
        snapshot: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
        mempool_load_outcome: crate::mempool_persist::LoadOutcome,
        fee_estimates_load_outcome: crate::fee_persist::LoadOutcome,
        join: std::thread::JoinHandle<()>,
    ) -> (ChainOwner, ChainHandle) {
        let handle = ChainHandle {
            tx: self.tx.clone(),
            snapshot,
            mempool: self.mempool,
            mempool_load_outcome,
            fee_estimates_load_outcome,
            compaction: self.compaction,
            announcements: self.announcements,
            mempool_deltas: self.mempool_deltas,
            mempool_wipes: self.mempool_wipes,
            prune_events: self.prune_events,
            peers: Default::default(),
            indexes: Default::default(),
            utreexo_bridge: Default::default(),
            utxo_scans: Default::default(),
        };
        (ChainOwner { tx: self.tx, join }, handle)
    }
}

fn wire_owner(
    mempool_bytes: std::num::NonZeroUsize,
) -> std::io::Result<(OwnerThreadParts, HandleParts)> {
    let mempool = crate::mempool::Mempool::new(mempool_bytes, crate::net::nonce());
    let mempool_rx = mempool.watch_stats();
    let mempool_deltas = mempool.deltas_sender();
    let announcements = crate::mempool_desk::announcements();
    let owner_announcements = announcements.clone();
    let mempool_wipes = crate::mempool_desk::mempool_wipes();
    let owner_wipes = mempool_wipes.clone();
    let (prune_events, _) = tokio::sync::broadcast::channel(PRUNE_EVENTS_CAPACITY);
    let owner_prune_events = prune_events.clone();
    let (compaction_tx, compaction_rx) = tokio::sync::watch::channel(CompactionState::Idle);
    let worker = crate::utxo_worker::UtxoWorker::spawn()?;
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(CHAIN_COMMAND_CAPACITY);
    let owner_parts = OwnerThreadParts {
        mempool,
        announcements: owner_announcements,
        wipes: owner_wipes,
        prune_events: owner_prune_events,
        worker,
        compaction_tx,
        cmd_rx,
    };
    let handle_parts = HandleParts {
        tx: cmd_tx,
        mempool: mempool_rx,
        compaction: compaction_rx,
        announcements,
        mempool_deltas,
        mempool_wipes,
        prune_events,
    };
    Ok((owner_parts, handle_parts))
}

fn attach_snapshot(
    inner: &mut crate::chain::ChainInner,
) -> tokio::sync::watch::Receiver<crate::chain::ChainSnapshot> {
    let initial = inner.snapshot();
    let (snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(initial);
    inner.attach_snapshot_sender(snapshot_tx);
    snapshot_rx
}

fn spawn_chain_thread(
    run: impl FnOnce() + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(String::from(CHAIN_THREAD_NAME))
        .spawn(run)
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
        Self::spawn(chain.into_inner(), crate::mempool::DEFAULT_MEMPOOL_BYTES)
            .expect("spawn test chain thread")
    }

    fn spawn(
        mut inner: crate::chain::ChainInner,
        mempool_bytes: std::num::NonZeroUsize,
    ) -> Result<(ChainOwner, ChainHandle), ChainThreadError> {
        let snapshot_rx = attach_snapshot(&mut inner);
        let (owner_parts, handle_parts) =
            wire_owner(mempool_bytes).map_err(ChainThreadError::Spawn)?;
        let join =
            spawn_chain_thread(move || owner_parts.run(inner)).map_err(ChainThreadError::Spawn)?;
        Ok(handle_parts.finish(
            snapshot_rx,
            crate::mempool_persist::LoadOutcome::Missing,
            crate::fee_persist::LoadOutcome::Missing,
            join,
        ))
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
        ChainOwner::open_with_prune_and_progress(
            network,
            dir,
            clock,
            nursery_bytes_budget,
            mempool_bytes,
            crate::storage::PruneMode::Disabled,
            script_pool,
            on_event,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn open_with_prune_and_progress<E: Send + 'static>(
        network: crate::chainparams::Network,
        dir: std::path::PathBuf,
        clock: u64,
        nursery_bytes_budget: std::num::NonZeroUsize,
        mempool_bytes: std::num::NonZeroUsize,
        prune_mode: crate::storage::PruneMode,
        script_pool: crate::script_pool::ScriptPool,
        on_event: impl FnMut(OpenEvent) -> Result<(), E> + Send + 'static,
    ) -> Result<(ChainOwner, ChainHandle), OpenChainProgressError<E>> {
        let (open_tx, open_rx) = tokio::sync::oneshot::channel();
        let (mut owner_parts, handle_parts) = wire_owner(mempool_bytes)
            .map_err(|error| OpenChainProgressError::Open(OpenChainError::Spawn(error)))?;
        let join = spawn_chain_thread(move || {
            let opened = open_chain_and_mempool(
                network,
                &dir,
                clock,
                nursery_bytes_budget,
                script_pool,
                &mut owner_parts.mempool,
                on_event,
            );
            match opened {
                Ok((mut inner, mempool_outcome, fee_estimates_outcome)) => {
                    if let Err(error) = inner.configure_prune_mode(prune_mode) {
                        let _ = open_tx.send(Err(OpenChainProgressError::Open(
                            OpenChainError::Open(error),
                        )));
                        return;
                    }
                    let snapshot_rx = attach_snapshot(&mut inner);
                    if open_tx
                        .send(Ok((snapshot_rx, mempool_outcome, fee_estimates_outcome)))
                        .is_err()
                    {
                        return;
                    }
                    owner_parts.run(inner);
                }
                Err(error) => {
                    let _ = open_tx.send(Err(error));
                }
            }
        })
        .map_err(|error| OpenChainProgressError::Open(OpenChainError::Spawn(error)))?;

        let failure = match open_rx.await {
            Ok(Ok((snapshot, mempool_outcome, fee_estimates_outcome))) => {
                return Ok(handle_parts.finish(
                    snapshot,
                    mempool_outcome,
                    fee_estimates_outcome,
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

    pub(crate) fn watch_mempool_deltas(
        &self,
    ) -> tokio::sync::broadcast::Receiver<crate::mempool::ScriptDelta> {
        self.mempool_deltas.subscribe()
    }

    pub fn mempool_load_outcome(&self) -> crate::mempool_persist::LoadOutcome {
        self.mempool_load_outcome
    }

    pub fn fee_estimates_load_outcome(&self) -> crate::fee_persist::LoadOutcome {
        self.fee_estimates_load_outcome
    }

    pub(crate) fn watch_compaction(&self) -> tokio::sync::watch::Receiver<CompactionState> {
        self.compaction.clone()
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

    pub(crate) async fn chain_tx_stats(
        &self,
        block_hash: Option<bitcoin_hashes::sha256d::Hash>,
        blocks_count: Option<i32>,
    ) -> Result<Result<crate::chain::ChainTxStats, crate::chain::ChainTxStatsError>, ChainCallError>
    {
        self.call(|reply| ChainCommand::ChainTxStats {
            block_hash,
            blocks_count,
            reply,
        })
        .await
    }

    pub(crate) async fn deployment_info(
        &self,
        block_hash: Option<bitcoin_hashes::sha256d::Hash>,
    ) -> Result<Option<crate::chain::DeploymentInfo>, ChainCallError> {
        self.call(|reply| ChainCommand::DeploymentInfo { block_hash, reply })
            .await
    }

    pub(crate) async fn connected_header_info_by_height(
        &self,
        height: usize,
    ) -> Result<Option<crate::chain::HeaderInfo>, ChainCallError> {
        self.call(|reply| ChainCommand::ConnectedHeaderInfoByHeight { height, reply })
            .await
    }

    pub(crate) async fn connected_tip_header(
        &self,
    ) -> Result<(usize, crate::block::BlockHeader), ChainCallError> {
        self.call(|reply| ChainCommand::ConnectedTipHeader { reply })
            .await
    }

    pub(crate) async fn headers_range(
        &self,
        start_height: usize,
        count: usize,
    ) -> Result<Vec<crate::block::BlockHeader>, ChainCallError> {
        self.call(|reply| ChainCommand::HeadersRange {
            start_height,
            count,
            reply,
        })
        .await
    }

    pub(crate) async fn checkpoint_headers_probe(
        &self,
        start_height: usize,
        count: usize,
        checkpoint_height: std::num::NonZeroUsize,
    ) -> Result<
        Result<crate::chain::CheckpointProbe, crate::chain::CheckpointHeadersError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::CheckpointHeadersProbe {
            start_height,
            count,
            checkpoint_height,
            reply,
        })
        .await
    }

    pub(crate) async fn checkpoint_headers_with_hashes(
        &self,
        start_height: usize,
        count: usize,
        checkpoint_height: std::num::NonZeroUsize,
    ) -> Result<
        Result<crate::chain::CheckpointHashes, crate::chain::CheckpointHeadersError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::CheckpointHeadersWithHashes {
            start_height,
            count,
            checkpoint_height,
            reply,
        })
        .await
    }

    pub(crate) async fn block_read_plan_by_height(
        &self,
        height: usize,
    ) -> Result<
        Result<crate::chain::BlockReadPlan, crate::chain::ReadStoredBlockError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::BlockReadPlanByHeight { height, reply })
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

    pub(crate) async fn headers_for_locator(
        &self,
        locator: Vec<bitcoin_hashes::sha256d::Hash>,
        hash_stop: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
    ) -> Result<Vec<crate::block::BlockHeader>, ChainCallError> {
        self.call(|reply| ChainCommand::HeadersForLocator {
            locator,
            hash_stop,
            count_max,
            reply,
        })
        .await
    }

    pub(crate) async fn headers_for_locator_capped(
        &self,
        request: crate::protocol::GetHeaders,
        committed_tip: Option<(u32, bitcoin_hashes::sha256d::Hash)>,
    ) -> Result<Vec<crate::block::BlockHeader>, ChainCallError> {
        self.call(|reply| ChainCommand::HeadersForLocatorCapped {
            request,
            committed_tip,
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

    pub(crate) async fn prune_blockchain(
        &self,
        height_or_timestamp: u64,
    ) -> Result<Result<u64, crate::chain::PruneBlockchainError>, ChainCallError> {
        self.call(|reply| ChainCommand::PruneBlockchain {
            height_or_timestamp,
            reply,
        })
        .await
    }

    pub(crate) async fn invalidate_block(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Result<Option<usize>, crate::chain::InvalidateBlockError>, ChainCallError> {
        self.call(|reply| ChainCommand::InvalidateBlock { hash, reply })
            .await
    }

    pub(crate) async fn record_invalid_unconnected_block(
        &self,
        position: crate::chain::BlockPosition,
    ) -> Result<Result<Option<usize>, crate::storage::StorageError>, ChainCallError> {
        self.call(|reply| ChainCommand::RecordInvalidUnconnectedBlock { position, reply })
            .await
    }

    pub(crate) async fn reconsider_block(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Result<(), crate::chain::ReconsiderBlockError>, ChainCallError> {
        self.call(|reply| ChainCommand::ReconsiderBlock { hash, reply })
            .await
    }

    pub(crate) async fn precious_block(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<(), ChainCallError> {
        self.call(|reply| ChainCommand::PreciousBlock { hash, reply })
            .await
    }

    pub(crate) async fn verify_chain(
        &self,
        check_level: crate::chain::VerifyChainLevel,
        num_blocks: crate::chain::VerifyChainBlocks,
    ) -> Result<bool, ChainCallError> {
        self.call(|reply| ChainCommand::VerifyChain {
            check_level,
            num_blocks,
            reply,
        })
        .await
    }

    pub(crate) async fn node_block_position(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<crate::chain::BlockPosition>, ChainCallError> {
        self.call(|reply| ChainCommand::NodeBlockPosition { hash, reply })
            .await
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
        retry_index_read(|| async {
            let Some(plan) = self
                .call(|reply| ChainCommand::BlockFilterReadPlan { height, reply })
                .await?
            else {
                return Ok(IndexReadAttempt::Settled(Ok(None)));
            };
            self.attempt_filter_read(plan.epoch(), (), move || plan.read())
                .await
        })
        .await
    }

    pub(crate) async fn filter_read_plans_range(
        &self,
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<
        Result<Option<crate::chain::FilterRangeReadPlan>, crate::chain::FilterRangeError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::FilterRangeReadPlan {
            start_height,
            stop_hash,
            reply,
        })
        .await
    }

    pub(crate) async fn filter_headers_read_plan(
        &self,
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<
        Result<Option<crate::chain::FilterHeadersReadPlan>, crate::chain::FilterRangeError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::FilterHeadersReadPlan {
            start_height,
            stop_hash,
            reply,
        })
        .await
    }

    pub(crate) async fn filter_checkpoints_read_plan(
        &self,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<crate::chain::FilterCheckpointsReadPlan>, ChainCallError> {
        self.call(|reply| ChainCommand::FilterCheckpointsReadPlan { stop_hash, reply })
            .await
    }

    pub(crate) async fn read_filter_headers(
        &self,
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
    ) -> Result<
        Result<Option<crate::chain::FilterHeadersResult>, crate::index::IndexError>,
        ChainCallError,
    > {
        retry_index_read(|| async {
            let plan = match self
                .filter_headers_read_plan(start_height, stop_hash)
                .await?
            {
                Ok(Some(plan)) => plan,
                Ok(None) | Err(_) => return Ok(IndexReadAttempt::Settled(Ok(None))),
            };
            self.attempt_filter_read(plan.epoch(), read_slot.clone(), move || plan.read())
                .await
        })
        .await
    }

    pub(crate) async fn read_filter_checkpoints(
        &self,
        stop_hash: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
    ) -> Result<
        Result<Option<Vec<bitcoin_hashes::sha256d::Hash>>, crate::index::IndexError>,
        ChainCallError,
    > {
        retry_index_read(|| async {
            let Some(plan) = self.filter_checkpoints_read_plan(stop_hash).await? else {
                return Ok(IndexReadAttempt::Settled(Ok(None)));
            };
            self.attempt_filter_read(plan.epoch(), read_slot.clone(), move || plan.read())
                .await
        })
        .await
    }

    async fn retry_utxo_scan<T, E, Fut>(
        &self,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        mut attempt: impl FnMut(std::sync::Arc<std::sync::atomic::AtomicBool>, UtxoScanSlot) -> Fut,
    ) -> Result<Result<T, E>, ChainCallError>
    where
        E: From<crate::chain::ReadUtxoError>,
        Fut: std::future::Future<Output = Result<UtxoScanAttempt<T, E>, ChainCallError>>,
    {
        let guard = std::sync::Arc::new(std::sync::Arc::clone(&self.utxo_scans).lock_owned().await);
        let cancel_guard = StopOnDrop(stop);
        for _ in 0..UTXO_SCAN_ATTEMPTS_MAX {
            let slot = UtxoScanSlot(std::sync::Arc::clone(&guard));
            match attempt(std::sync::Arc::clone(&cancel_guard.0), slot).await? {
                UtxoScanAttempt::Settled(result) => return Ok(result),
                UtxoScanAttempt::Stale => assert_eq!(std::sync::Arc::strong_count(&guard), 1),
            }
        }
        Ok(Err(E::from(crate::chain::ReadUtxoError::ChangedDuringScan)))
    }

    async fn settle_forest_scan_error<T, E>(
        &self,
        version: Option<crate::utxo_forest::ForestVersion>,
        error: E,
    ) -> Result<UtxoScanAttempt<T, E>, ChainCallError> {
        let current = self
            .call(|reply| ChainCommand::ForestVersion { reply })
            .await?;
        if version == current {
            return Ok(UtxoScanAttempt::Settled(Err(error)));
        }
        Ok(UtxoScanAttempt::Stale)
    }

    pub(crate) async fn utxo_stats(
        &self,
        hash: crate::utxo::UtxoSetHash,
    ) -> Result<Result<crate::utxo::UtxoSetStats, crate::chain::ReadUtxoError>, ChainCallError>
    {
        self.retry_utxo_scan(
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            |stop, slot| async move {
                let scan = match self
                    .call(|reply| ChainCommand::UtxoScan { stop, reply })
                    .await?
                {
                    Ok(scan) => scan,
                    Err(error) => return Ok(UtxoScanAttempt::Settled(Err(error))),
                };
                let version = scan.version();
                let error = match slot.run(move || scan.run(hash)).await {
                    Ok(Ok(stats)) => return Ok(UtxoScanAttempt::Settled(Ok(stats))),
                    Ok(Err(error)) => error,
                    Err(error) => return Ok(UtxoScanAttempt::Settled(Err(error))),
                };
                self.settle_forest_scan_error(version, error.into()).await
            },
        )
        .await
    }

    pub(crate) async fn scan_tx_out_set(
        &self,
        scripts: std::sync::Arc<std::collections::HashMap<Vec<u8>, String>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        progress_per_mille: std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<Result<crate::utxo::TxOutSetScanResult, crate::chain::ReadUtxoError>, ChainCallError>
    {
        assert!(!scripts.is_empty());
        self.retry_utxo_scan(stop, |stop, slot| {
            let scripts = std::sync::Arc::clone(&scripts);
            let progress_per_mille = std::sync::Arc::clone(&progress_per_mille);
            async move {
                progress_per_mille.store(0, std::sync::atomic::Ordering::Relaxed);
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let snapshot = self.snapshot();
                    return Ok(UtxoScanAttempt::Settled(Ok(
                        crate::utxo::TxOutSetScanResult {
                            outcome: crate::utxo::TxOutSetScanOutcome::Aborted,
                            txouts: 0,
                            height: snapshot.block_count(),
                            best_block: snapshot.best_block_hash(),
                        },
                    )));
                }
                let scan = match self
                    .call(|reply| ChainCommand::UtxoScan {
                        stop: std::sync::Arc::clone(&stop),
                        reply,
                    })
                    .await?
                {
                    Ok(scan) => scan,
                    Err(error) => return Ok(UtxoScanAttempt::Settled(Err(error))),
                };
                let version = scan.version();
                let error = match slot
                    .run(move || scan.scan_scripts(&scripts, &stop, &progress_per_mille))
                    .await
                {
                    Ok(Ok(result)) => return Ok(UtxoScanAttempt::Settled(Ok(result))),
                    Ok(Err(error)) => error,
                    Err(error) => return Ok(UtxoScanAttempt::Settled(Err(error))),
                };
                self.settle_forest_scan_error(version, error.into()).await
            }
        })
        .await
    }

    pub(crate) async fn chain_states(
        &self,
        clock: u64,
    ) -> Result<crate::chain::ChainStatesInfo, ChainCallError> {
        self.call(|reply| ChainCommand::ChainStates { clock, reply })
            .await
    }

    pub(crate) async fn dump_tx_out_set(
        &self,
        path: std::path::PathBuf,
    ) -> Result<Result<crate::utxo::DumpTxOutSetInfo, DumpTxOutSetCallError>, ChainCallError> {
        let network = self.snapshot().network();
        self.retry_utxo_scan(
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            |stop, slot| {
                let path = path.clone();
                async move {
                    let (scan, nchaintx) = match self
                        .call(|reply| ChainCommand::DumpUtxoScan {
                            stop: std::sync::Arc::clone(&stop),
                            reply,
                        })
                        .await?
                    {
                        Ok(pair) => pair,
                        Err(error) => {
                            return Ok(UtxoScanAttempt::Settled(Err(
                                DumpTxOutSetCallError::ReadUtxo(error),
                            )));
                        }
                    };
                    let version = scan.version();
                    let error = match slot
                        .run(move || scan.dump_snapshot(network, nchaintx, &path, &stop))
                        .await
                    {
                        Ok(Ok(info)) => return Ok(UtxoScanAttempt::Settled(Ok(info))),
                        Ok(Err(error)) => error,
                        Err(error) => return Ok(UtxoScanAttempt::Settled(Err(error.into()))),
                    };
                    if matches!(
                        error,
                        crate::utxo::DumpSnapshotError::FileExists
                            | crate::utxo::DumpSnapshotError::Interrupted
                            | crate::utxo::DumpSnapshotError::Snapshot(_)
                    ) {
                        return Ok(UtxoScanAttempt::Settled(Err(DumpTxOutSetCallError::Dump(
                            error,
                        ))));
                    }
                    self.settle_forest_scan_error(version, DumpTxOutSetCallError::Dump(error))
                        .await
                }
            },
        )
        .await
    }

    pub(crate) async fn dump_swiftsync_hints(
        &self,
        path: std::path::PathBuf,
    ) -> Result<
        Result<crate::utxo::DumpSwiftSyncHintsInfo, DumpSwiftSyncHintsCallError>,
        ChainCallError,
    > {
        self.retry_utxo_scan(
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            |stop, slot| {
                let path = path.clone();
                async move {
                    let scan = match self
                        .call(|reply| ChainCommand::HintsScan {
                            stop: std::sync::Arc::clone(&stop),
                            reply,
                        })
                        .await?
                    {
                        Ok(scan) => scan,
                        Err(error) => {
                            return Ok(UtxoScanAttempt::Settled(Err(
                                DumpSwiftSyncHintsCallError::Scan(error),
                            )));
                        }
                    };
                    let version = scan.version();
                    let error = match slot.run(move || scan.dump_to_file(&path, &stop)).await {
                        Ok(Ok(info)) => return Ok(UtxoScanAttempt::Settled(Ok(info))),
                        Ok(Err(error)) => error,
                        Err(error) => return Ok(UtxoScanAttempt::Settled(Err(error.into()))),
                    };
                    if matches!(
                        error,
                        crate::utxo::DumpHintsError::FileExists
                            | crate::utxo::DumpHintsError::Interrupted
                            | crate::utxo::DumpHintsError::Io(_)
                    ) {
                        return Ok(UtxoScanAttempt::Settled(Err(
                            DumpSwiftSyncHintsCallError::Dump(error),
                        )));
                    }
                    let current = self
                        .call(|reply| ChainCommand::HintsScanVersion { reply })
                        .await?;
                    if !version.is_stale(&current) {
                        return Ok(UtxoScanAttempt::Settled(Err(
                            DumpSwiftSyncHintsCallError::Dump(error),
                        )));
                    }
                    Ok(UtxoScanAttempt::Stale)
                }
            },
        )
        .await
    }

    pub async fn check_swiftsync_empty(
        &self,
    ) -> Result<Result<(), crate::swiftsync_ingest::SwiftSyncIngestError>, ChainCallError> {
        self.call(|reply| ChainCommand::CheckSwiftSyncEmpty { reply })
            .await
    }

    pub(crate) async fn swiftsync_begin(
        &self,
        target_height: usize,
        config: crate::swiftsync_ingest::SwiftSyncIngestConfig,
    ) -> Result<Result<(), crate::swiftsync_ingest::SwiftSyncIngestError>, ChainCallError> {
        self.call(|reply| ChainCommand::SwiftSyncBegin {
            target_height,
            config,
            reply,
        })
        .await
    }

    pub(crate) async fn swiftsync_absorb_block(
        &self,
        height: std::num::NonZeroUsize,
        expected_hash: bitcoin_hashes::sha256d::Hash,
        raw_block: Vec<u8>,
        spent_coins: Vec<crate::swiftsync::SpentCoin>,
        hints: crate::swiftsync::EliasFano,
    ) -> Result<Result<(), crate::chain::SwiftSyncAbsorbFailure>, ChainCallError> {
        self.call(|reply| ChainCommand::SwiftSyncAbsorbBlock {
            height,
            expected_hash,
            raw_block,
            spent_coins,
            hints,
            reply,
        })
        .await
    }

    pub(crate) async fn swiftsync_finish(
        &self,
    ) -> Result<
        Result<
            crate::swiftsync_ingest::SwiftSyncIngestInfo,
            crate::swiftsync_ingest::SwiftSyncIngestError,
        >,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::SwiftSyncFinish { reply })
            .await
    }

    pub(crate) async fn swiftsync_abort(&self) -> Result<(), ChainCallError> {
        self.call(|reply| ChainCommand::SwiftSyncAbort { reply })
            .await
    }

    pub(crate) async fn load_tx_out_set(
        &self,
        path: std::path::PathBuf,
    ) -> Result<
        Result<crate::chain::LoadTxOutSetInfo, crate::chain::LoadSnapshotError>,
        ChainCallError,
    > {
        let _slot = std::sync::Arc::clone(&self.utxo_scans).lock_owned().await;
        let open_path = path.clone();
        let file =
            match tokio::task::spawn_blocking(move || crate::chain::SnapshotFile::open(&open_path))
                .await
            {
                Ok(Ok(file)) => file,
                Ok(Err(error)) => return Ok(Err(crate::chain::LoadSnapshotError::Io(error))),
                Err(_) => {
                    return Ok(Err(crate::chain::LoadSnapshotError::Io(
                        std::io::Error::other("snapshot open task failed"),
                    )));
                }
            };
        self.call(|reply| ChainCommand::LoadTxOutSet { path, file, reply })
            .await
    }

    pub(crate) async fn connect_background_block(
        &self,
        block: crate::block::CheckedBlock,
    ) -> Result<
        Result<crate::chain::BackgroundValidationStep, crate::chain::ConnectBlocksError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::ConnectBackgroundBlock {
            block: Box::new(block),
            reply,
        })
        .await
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

    pub(crate) async fn unspent_outputs(
        &self,
        outpoints: Vec<crate::transaction::OutPoint>,
        view: crate::mempool_desk::CoinView,
    ) -> Result<
        Result<crate::mempool_desk::UnspentBatch, crate::chain::ReadUtxoError>,
        ChainCallError,
    > {
        assert!(!outpoints.is_empty());
        assert!(outpoints.len() <= crate::mempool_desk::UNSPENT_BATCH_MAX);
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::UnspentBatch {
            outpoints,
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

    async fn electrum_lookup_plan(
        &self,
        script_hash: bitcoin_hashes::sha256::Hash,
        candidates_max: usize,
    ) -> Result<
        Result<Option<crate::chain::ElectrumLookupPlan>, crate::chain::ReadIndexError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::ElectrumLookupPlan {
            script_hash,
            candidates_max,
            reply,
        })
        .await
    }

    pub(crate) async fn lookup_script_hash(
        &self,
        script_hash: bitcoin_hashes::sha256::Hash,
        candidates_max: usize,
        read_slot: impl Clone + Send + 'static,
    ) -> Result<
        Result<crate::chain::ConfirmedScriptHashState, crate::chain::ReadIndexError>,
        ChainCallError,
    > {
        retry_index_read(|| async {
            self.attempt_electrum_read(script_hash, candidates_max, read_slot.clone())
                .await
        })
        .await
    }

    async fn attempt_electrum_read(
        &self,
        script_hash: bitcoin_hashes::sha256::Hash,
        candidates_max: usize,
        read_slot: impl Clone + Send + 'static,
    ) -> Result<
        IndexReadAttempt<crate::chain::ConfirmedScriptHashState, crate::chain::ReadIndexError>,
        ChainCallError,
    > {
        use crate::chain::TxCandidatesResolution;
        let plan = match self
            .electrum_lookup_plan(script_hash, candidates_max)
            .await?
        {
            Ok(Some(plan)) => plan,
            Ok(None) => {
                return Ok(IndexReadAttempt::Settled(Ok(
                    crate::chain::ConfirmedScriptHashState::default(),
                )));
            }
            Err(error) => return Ok(IndexReadAttempt::Settled(Err(error))),
        };
        let epoch = plan.epoch();
        let candidates =
            match spawn_index_read(read_slot.clone(), move || plan.find_candidates()).await {
                Ok(candidates) => candidates,
                Err(error) => return self.settle_tx_index_error(error, epoch).await,
            };
        if candidates.is_empty() {
            if self.tx_index_read_epoch().await? != Some(epoch) {
                return Ok(IndexReadAttempt::Stale);
            }
            return Ok(IndexReadAttempt::Settled(Ok(
                crate::chain::ConfirmedScriptHashState::default(),
            )));
        }
        let resolved = match self.resolve_tx_candidates(epoch, candidates).await? {
            Ok(TxCandidatesResolution::Ready(resolved)) => resolved,
            Ok(TxCandidatesResolution::Stale) => return Ok(IndexReadAttempt::Stale),
            Err(error) => return Ok(IndexReadAttempt::Settled(Err(error))),
        };
        if resolved.is_empty() {
            return Ok(IndexReadAttempt::Settled(Ok(
                crate::chain::ConfirmedScriptHashState::default(),
            )));
        }
        let read = spawn_index_read(read_slot, move || {
            crate::chain::resolve_and_verify_electrum_candidates(script_hash, &resolved)
        });
        match read.await {
            Ok(state) => {
                if self.tx_index_read_epoch().await? != Some(epoch) {
                    Ok(IndexReadAttempt::Stale)
                } else {
                    Ok(IndexReadAttempt::Settled(Ok(state)))
                }
            }
            Err(error) => self.settle_tx_index_error(error, epoch).await,
        }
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
        epoch: crate::storage::FilterReadEpoch,
        read_slot: impl Send + 'static,
        read: impl FnOnce() -> Result<T, crate::index::IndexError> + Send + 'static,
    ) -> Result<IndexReadAttempt<T, crate::index::IndexError>, ChainCallError> {
        let result = spawn_index_read(read_slot, read).await;
        if let Err(error) = &result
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
        retry_index_read(|| async {
            let plan = match self.filter_read_plan(hash).await? {
                Ok(plan) => plan,
                Err(error) => return Ok(IndexReadAttempt::Settled(Err(error))),
            };
            let render = render.clone();
            let attempt = self
                .attempt_filter_read(plan.epoch(), read_slot.clone(), move || {
                    Ok(plan.read()?.map(render))
                })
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

    pub(crate) async fn read_connected_filter_headers(
        &self,
        first: bitcoin_hashes::sha256d::Hash,
        count_max: usize,
        read_slot: impl Clone + Send + 'static,
    ) -> Result<
        Result<Vec<bitcoin_hashes::sha256d::Hash>, crate::chain::ReadIndexError>,
        ChainCallError,
    > {
        assert!(count_max >= 1);
        assert!(count_max <= crate::p2p_bounds::CFHEADERS_COUNT_MAX);
        retry_index_read(|| async {
            let plan = match self
                .call(|reply| ChainCommand::ConnectedFilterHeadersReadPlan {
                    first,
                    count_max,
                    reply,
                })
                .await?
            {
                Ok(Some(plan)) => plan,
                Ok(None) => return Ok(IndexReadAttempt::Settled(Ok(Vec::new()))),
                Err(error) => return Ok(IndexReadAttempt::Settled(Err(error))),
            };
            let epoch = plan.epoch();
            match self
                .attempt_filter_read(epoch, read_slot.clone(), move || plan.read())
                .await?
            {
                IndexReadAttempt::Stale => Ok(IndexReadAttempt::Stale),
                IndexReadAttempt::Settled(Ok(Some(headers))) => {
                    Ok(IndexReadAttempt::Settled(Ok(headers)))
                }
                IndexReadAttempt::Settled(Ok(None)) => {
                    if self.filter_read_epoch().await? != Some(epoch) {
                        Ok(IndexReadAttempt::Stale)
                    } else {
                        Ok(IndexReadAttempt::Settled(Err(
                            crate::chain::ReadIndexError::FilterNotFound,
                        )))
                    }
                }
                IndexReadAttempt::Settled(Err(error)) => Ok(IndexReadAttempt::Settled(Err(
                    crate::chain::ReadIndexError::Index(error),
                ))),
            }
        })
        .await
    }

    pub(crate) async fn read_indexed_transaction<T: Send + 'static>(
        &self,
        txid: bitcoin_hashes::sha256d::Hash,
        read_slot: impl Clone + Send + 'static,
        render: impl FnOnce(crate::chain::IndexedTransaction) -> T + Clone + Send + 'static,
    ) -> Result<Result<T, crate::chain::ReadIndexError>, ChainCallError> {
        retry_index_read(|| async {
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
        let lookup = retry_index_read(|| async {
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
        retry_index_read(|| async {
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

    pub(crate) async fn check_utreexo_bridge_startup(
        &self,
        tip_height: u32,
    ) -> Result<Result<(), crate::utreexo_bridge::UtreexoBridgeError>, ChainCallError> {
        self.call(|reply| ChainCommand::CheckUtreexoBridgeStartup { tip_height, reply })
            .await
    }

    pub(crate) async fn start_plan_utreexo_bridge_batch(
        &self,
        request: crate::utreexo_bridge::BridgePlanRequest,
    ) -> Result<crate::utreexo_bridge::BridgePlanReply, ChainCallError> {
        self.start_call(|reply| ChainCommand::PlanUtreexoBridgeBatch { request, reply })
            .await
    }

    pub(crate) async fn active_block_height(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<u32>, ChainCallError> {
        self.call(|reply| ChainCommand::ActiveBlockHeight { hash, reply })
            .await
    }

    pub(crate) async fn active_block_height_and_time(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<ActiveBlockMeta>, ChainCallError> {
        self.call(|reply| ChainCommand::ActiveBlockHeightAndTime { hash, reply })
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

    pub async fn attach_zmq(
        &self,
        sender: crate::zmq::MessageSender,
    ) -> Result<(), ChainCallError> {
        self.call(|reply| ChainCommand::AttachZmq { sender, reply })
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

    pub(crate) async fn mining_info(
        &self,
        clock: u64,
        window: crate::chain::HashRateWindow,
    ) -> Result<crate::chain::MiningInfo, ChainCallError> {
        self.call(|reply| ChainCommand::MiningInfo {
            clock,
            window,
            reply,
        })
        .await
    }

    pub(crate) async fn network_hash_ps(
        &self,
        window: crate::chain::HashRateWindow,
        height: crate::chain::HashRateHeight,
    ) -> Result<Option<f64>, ChainCallError> {
        self.call(|reply| ChainCommand::NetworkHashPs {
            window,
            height,
            reply,
        })
        .await
    }

    pub(crate) async fn block_template(
        &self,
        clock: u64,
    ) -> Result<
        Result<
            (crate::chain::MiningBase, crate::mempool::TemplateSelection),
            crate::mempool_desk::BlockTemplateError,
        >,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::BlockTemplate { clock, reply })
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

    pub(crate) async fn check_block_proposal(
        &self,
        raw: Vec<u8>,
        clock: u64,
    ) -> Result<Result<(), crate::submission::SubmitError>, ChainCallError> {
        self.call(|reply| ChainCommand::CheckBlockProposal { raw, clock, reply })
            .await
    }

    pub(crate) async fn prioritise_transaction(
        &self,
        txid: crate::mempool::Hash,
        fee_delta: i64,
    ) -> Result<Result<(), crate::mempool::PrioritiseError>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Prioritise {
            txid,
            fee_delta,
            reply,
        })
        .await
    }

    pub(crate) async fn prioritised_transactions(
        &self,
    ) -> Result<Vec<crate::mempool::PrioritisedTransaction>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Prioritised { reply })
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

    pub(crate) async fn submit_package(
        &self,
        transactions: Vec<crate::transaction::Transaction>,
        sat_per_kvb_max: u64,
        mark_unbroadcast: bool,
        clock: u64,
    ) -> Result<
        Result<crate::mempool_accept::PackageResult, crate::mempool_accept::Fault>,
        ChainCallError,
    > {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::SubmitPackage {
            transactions,
            sat_per_kvb_max,
            mark_unbroadcast,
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

    pub(crate) async fn mempool_txids_with_sequence(
        &self,
    ) -> Result<
        Result<(Vec<crate::mempool::Hash>, std::num::NonZeroU64), crate::mempool::Error>,
        ChainCallError,
    > {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::TxidsWithSequence { reply })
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

    pub(crate) async fn mempool_ancestors(
        &self,
        txid: crate::mempool::Hash,
        verbose: bool,
    ) -> Result<
        Result<Option<crate::mempool_desk::MempoolRelatives>, crate::mempool::Error>,
        ChainCallError,
    > {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Ancestors {
            txid,
            verbose,
            reply,
        })
        .await
    }

    pub(crate) async fn mempool_descendants(
        &self,
        txid: crate::mempool::Hash,
        verbose: bool,
    ) -> Result<
        Result<Option<crate::mempool_desk::MempoolRelatives>, crate::mempool::Error>,
        ChainCallError,
    > {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Descendants {
            txid,
            verbose,
            reply,
        })
        .await
    }

    pub(crate) async fn mempool_cluster(
        &self,
        txid: crate::mempool::Hash,
    ) -> Result<Result<Option<crate::mempool::ClusterInfo>, crate::mempool::Error>, ChainCallError>
    {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Cluster { txid, reply })
            .await
    }

    pub(crate) async fn mempool_feerate_diagram(
        &self,
    ) -> Result<Result<Vec<crate::mempool::DiagramPoint>, crate::mempool::Error>, ChainCallError>
    {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::FeerateDiagram { reply })
            .await
    }

    pub(crate) async fn tx_spending_prevout(
        &self,
        outpoints: Vec<crate::transaction::OutPoint>,
    ) -> Result<Vec<crate::mempool::SpendingPrevout>, ChainCallError> {
        assert!(!outpoints.is_empty());
        assert!(outpoints.len() <= crate::mempool::SPENDING_PREVOUTS_MAX);
        self.call_mempool(
            |reply| crate::mempool_desk::MempoolCommand::SpendingPrevouts { outpoints, reply },
        )
        .await
    }

    pub(crate) async fn mempool_contains(
        &self,
        txid: crate::mempool::Hash,
    ) -> Result<bool, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Contains { txid, reply })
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

    pub(crate) async fn import_mempool(
        &self,
        entries: Vec<crate::mempool_persist::SavedEntry>,
        options: crate::mempool_accept::ImportOptions,
    ) -> Result<
        Result<crate::mempool_persist::ReloadReport, crate::mempool_desk::ImportError>,
        ChainCallError,
    > {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Import {
            entries,
            options,
            reply,
        })
        .await
    }

    pub(crate) async fn mempool_script_hash(
        &self,
        script_hash: crate::mempool::ScriptHash,
    ) -> Result<Vec<crate::mempool::ScriptHashTx>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::ScriptHash {
            script_hash,
            reply,
        })
        .await
    }

    pub(crate) async fn mempool_outpoint_status(
        &self,
        outpoint: crate::transaction::OutPoint,
    ) -> Result<crate::mempool::MempoolOutpointStatus, ChainCallError> {
        self.call_mempool(
            |reply| crate::mempool_desk::MempoolCommand::OutpointStatus { outpoint, reply },
        )
        .await
    }

    pub(crate) async fn mempool_recent(
        &self,
    ) -> Result<Vec<crate::mempool::RecentTx>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::Recent { reply })
            .await
    }

    pub(crate) async fn mempool_fee_histogram(&self) -> Result<Vec<(u64, usize)>, ChainCallError> {
        self.call_mempool(|reply| crate::mempool_desk::MempoolCommand::FeeHistogram { reply })
            .await
    }

    pub(crate) async fn fee_estimator_snapshot(
        &self,
    ) -> Result<crate::fee_estimator::SavedFeeEstimator, ChainCallError> {
        self.call_mempool(
            |reply| crate::mempool_desk::MempoolCommand::FeeEstimatorSnapshot { reply },
        )
        .await
    }

    pub(crate) async fn match_compact_short_ids(
        &self,
        keys: (u64, u64),
        short_ids: Vec<crate::protocol::ShortTxId>,
    ) -> Result<crate::compact_block::MempoolMatchOutcome, ChainCallError> {
        assert!(short_ids.len() <= crate::p2p_bounds::COMPACT_BLOCK_SHORT_IDS_MAX);
        self.call_mempool(
            |reply| crate::mempool_desk::MempoolCommand::MatchCompactShortIds {
                keys,
                short_ids,
                reply,
            },
        )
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

    pub fn watch_prune_events(&self) -> tokio::sync::broadcast::Receiver<crate::chain::PruneEvent> {
        self.prune_events.subscribe()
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

    pub(crate) async fn submit_header(
        &self,
        header: crate::block::BlockHeader,
        clock: u64,
    ) -> Result<
        Result<crate::submission::HeaderAccepted, crate::submission::HeaderSubmitError>,
        ChainCallError,
    > {
        self.call(|reply| ChainCommand::SubmitHeader {
            header,
            clock,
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

pub(crate) fn connect_window_blocks(
    inner: &mut crate::chain::ChainInner,
    first: &crate::block::CheckedBlock,
    mut rest: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
) -> NodeConnectBlocksOutcome {
    assert!(rest.len() < crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
    let height_before = inner.connected_height();
    let mut rest_len = rest.len();
    let mut failure = None;
    let (connected_first, connected_rest) = loop {
        let blocks: Vec<&crate::block::CheckedBlock> =
            rest[..rest_len].iter().map(|(block, _)| block).collect();
        match inner.connect_blocks_indexed_up_to_flush(first, &blocks) {
            Ok(connected) => break connected,
            Err(crate::chain::ConnectBlocksError::Storage(error)) => {
                return NodeConnectBlocksOutcome::Storage {
                    error,
                    connected_height: inner.connected_height(),
                };
            }
            Err(crate::chain::ConnectBlocksError::Block { index, error }) => {
                assert!(!matches!(error, crate::utxo::ConnectError::Storage(_)));
                assert!(index <= rest_len);
                assert_eq!(inner.connected_height(), height_before);
                let Some(valid_rest_len) = index.checked_sub(1) else {
                    if let Err(storage_error) = inner.record_invalid_block_and_rollback() {
                        return NodeConnectBlocksOutcome::Storage {
                            error: storage_error,
                            connected_height: inner.connected_height(),
                        };
                    }
                    return NodeConnectBlocksOutcome::OldestInvalid {
                        error,
                        unconnected: rest,
                    };
                };
                rest_len = valid_rest_len;
                failure = Some(error);
            }
        }
    };

    assert!(connected_rest.len() <= rest_len);
    let connected_height = inner.connected_height();
    assert_eq!(connected_height, height_before + 1 + connected_rest.len());
    let mut unconnected = rest.split_off(connected_rest.len());
    match failure {
        Some(error) if connected_rest.len() == rest_len => {
            unconnected.remove(0);
            if let Err(storage_error) = inner.record_invalid_block_and_rollback() {
                return NodeConnectBlocksOutcome::Storage {
                    error: storage_error,
                    connected_height: inner.connected_height(),
                };
            }
            let tip_height = crate::chain::ChainAccess::tip(inner).height();
            assert_eq!(tip_height, connected_height);
            NodeConnectBlocksOutcome::BufferedInvalid {
                first: connected_first,
                rest: connected_rest,
                error,
                connected_height,
                tip_height,
                unconnected_tail: unconnected,
            }
        }
        Some(_) | None => {
            let tip_height = crate::chain::ChainAccess::tip(inner).height();
            NodeConnectBlocksOutcome::Connected {
                first: connected_first,
                rest: connected_rest,
                connected_height,
                tip_height,
                unconnected,
            }
        }
    }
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
        crate::fee_persist::LoadOutcome,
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
    let fee_outcome = match crate::fee_persist::load(dir, network)
        .map_err(|error| OpenChainProgressError::Open(OpenChainError::FeeEstimates(error)))?
    {
        crate::fee_persist::LoadResult::Loaded(saved) => mempool
            .restore_fee_estimator(saved, inner.connected_height())
            .into(),
        crate::fee_persist::LoadResult::Missing => crate::fee_persist::LoadOutcome::Missing,
        crate::fee_persist::LoadResult::Corrupt(error) => {
            crate::fee_persist::LoadOutcome::Reset(crate::fee_persist::ResetReason::Corrupt(error))
        }
    };
    let mempool_outcome = match crate::mempool_persist::load(dir, network)
        .map_err(|error| OpenChainProgressError::Open(OpenChainError::Mempool(error)))?
    {
        crate::mempool_persist::LoadResult::Loaded(entries) => {
            let report = mempool.reload(&mut inner, entries, clock, || {
                on_event(OpenEvent::MempoolEntry)
            })?;
            crate::mempool_persist::LoadOutcome::Loaded(report)
        }
        crate::mempool_persist::LoadResult::Missing => crate::mempool_persist::LoadOutcome::Missing,
        crate::mempool_persist::LoadResult::Corrupt(error) => {
            crate::mempool_persist::LoadOutcome::Corrupt(error)
        }
    };
    Ok((inner, mempool_outcome, fee_outcome))
}

struct Unpark(std::thread::Thread);

impl std::task::Wake for Unpark {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on_poll<T>(mut poll: impl FnMut(&mut std::task::Context<'_>) -> std::task::Poll<T>) -> T {
    let waker = std::task::Waker::from(std::sync::Arc::new(Unpark(std::thread::current())));
    let mut context = std::task::Context::from_waker(&waker);
    loop {
        if let std::task::Poll::Ready(value) = poll(&mut context) {
            return value;
        }
        std::thread::park();
    }
}

type StorageReply = tokio::sync::oneshot::Sender<Result<(), crate::storage::StorageError>>;

enum ParkedReply {
    Connect {
        outcome: NodeConnectBlocksOutcome,
        reply: tokio::sync::oneshot::Sender<NodeConnectBlocksOutcome>,
    },
    Submit {
        accepted: crate::submission::Accepted,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::submission::Accepted, crate::submission::SubmitError>,
        >,
    },
    Flush(StorageReply),
    Shutdown(StorageReply),
}

enum OwnerEvent {
    Command(ChainCommand),
    UtxoJobDone(crate::chain::CompletedUtxoJob),
}

struct StoppedOwner {
    reply: StorageReply,
    result: Result<(), crate::storage::StorageError>,
}

struct Owner {
    inner: crate::chain::ChainInner,
    desk: crate::mempool_desk::MempoolDesk,
    mempool_wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
    prune_events: tokio::sync::broadcast::Sender<crate::chain::PruneEvent>,
    block_pool: crate::submission::BlockPool,
    worker: crate::utxo_worker::UtxoWorker,
    running_job: Option<tokio::sync::oneshot::Receiver<crate::chain::CompletedUtxoJob>>,
    compaction: tokio::sync::watch::Sender<CompactionState>,
    auto_prune_pending: bool,
    deferred: std::collections::VecDeque<ChainCommand>,
    parked: Option<ParkedReply>,
    stopped: Option<StoppedOwner>,
    #[cfg(test)]
    connect_pause_gate: Option<crate::block_decode_pool::DecodePauseGate>,
}

impl Owner {
    fn new(
        inner: crate::chain::ChainInner,
        desk: crate::mempool_desk::MempoolDesk,
        mempool_wipes: tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe>,
        prune_events: tokio::sync::broadcast::Sender<crate::chain::PruneEvent>,
        worker: crate::utxo_worker::UtxoWorker,
        compaction: tokio::sync::watch::Sender<CompactionState>,
    ) -> Owner {
        Owner {
            inner,
            desk,
            mempool_wipes,
            prune_events,
            block_pool: crate::submission::BlockPool::default(),
            worker,
            running_job: None,
            compaction,
            auto_prune_pending: false,
            deferred: std::collections::VecDeque::new(),
            parked: None,
            stopped: None,
            #[cfg(test)]
            connect_pause_gate: None,
        }
    }

    fn emit_prune(&self, event: crate::chain::PruneEvent) {
        let _ = self.prune_events.send(event);
    }

    fn run(mut self, mut commands: tokio::sync::mpsc::Receiver<ChainCommand>) {
        while self.stopped.is_none()
            && let Some(event) = self.next_event(&mut commands)
        {
            match event {
                OwnerEvent::UtxoJobDone(completed) => {
                    let finished = match self.inner.finish_utxo_job(completed) {
                        Ok(Some(pruned)) => {
                            self.emit_prune(pruned);
                            Ok(())
                        }
                        Ok(None) => Ok(()),
                        Err(error) => Err(error),
                    };
                    self.advance_utxo_jobs(finished);
                }
                OwnerEvent::Command(command) if self.must_wait(&command) => {
                    assert!(self.deferred.len() < DEFERRED_COMMANDS_MAX);
                    self.deferred.push_back(command);
                    continue;
                }
                OwnerEvent::Command(command) => self.execute(command),
            }
            if !self.inner.has_uncommitted_batch()
                && let Some(wipe) = self.desk.follow(&mut self.inner, crate::net::clock())
            {
                let _ = self.mempool_wipes.send(wipe);
            }
        }
        if let Some(StoppedOwner { reply, result }) = self.stopped.take() {
            drop(self);
            let _ = reply.send(result);
        }
    }

    fn next_event(
        &mut self,
        commands: &mut tokio::sync::mpsc::Receiver<ChainCommand>,
    ) -> Option<OwnerEvent> {
        if let Some(index) = self
            .deferred
            .iter()
            .position(|command| !self.must_wait(command))
        {
            return self.deferred.remove(index).map(OwnerEvent::Command);
        }
        block_on_poll(|context| {
            if let Some(job) = &mut self.running_job
                && let std::task::Poll::Ready(completed) = std::pin::Pin::new(job).poll(context)
            {
                self.running_job = None;
                return std::task::Poll::Ready(Some(OwnerEvent::UtxoJobDone(
                    completed.expect("the UTXO worker completes its job"),
                )));
            }
            if self.deferred.len() == DEFERRED_COMMANDS_MAX {
                return std::task::Poll::Pending;
            }
            match commands.poll_recv(context) {
                std::task::Poll::Ready(Some(command)) => {
                    std::task::Poll::Ready(Some(OwnerEvent::Command(command)))
                }
                std::task::Poll::Ready(None) if self.running_job.is_none() => {
                    std::task::Poll::Ready(None)
                }
                std::task::Poll::Ready(None) | std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
    }

    fn must_wait(&self, command: &ChainCommand) -> bool {
        match command.access() {
            CommandAccess::Anytime => false,
            CommandAccess::CommittedTip => self.inner.has_uncommitted_batch(),
            CommandAccess::IdleStorage => self.running_job.is_some(),
        }
    }

    fn park(&mut self, reply: ParkedReply) {
        assert!(self.parked.is_none());
        self.parked = Some(reply);
        self.advance_utxo_jobs(Ok(()));
    }

    fn advance_utxo_jobs(&mut self, finished: Result<(), crate::storage::StorageError>) {
        assert!(self.running_job.is_none());
        match finished.and_then(|()| self.inner.start_utxo_job()) {
            Ok(Some(job)) => {
                self.set_compaction(if self.inner.is_compacting() {
                    CompactionState::Running
                } else {
                    CompactionState::Idle
                });
                self.running_job = Some(self.worker.start(job));
                if !self.inner.has_uncommitted_batch() {
                    self.reply_committed();
                }
            }
            Ok(None) => {
                if self.auto_prune_pending {
                    self.auto_prune_pending = false;
                    match self.inner.maybe_auto_prune() {
                        Ok(Some(pruned)) => self.emit_prune(pruned),
                        Ok(None) => {}
                        Err(error) => {
                            self.reply_failed(error);
                            return;
                        }
                    }
                }
                self.set_compaction(CompactionState::Idle);
                self.reply_committed();
                self.reply_idle();
            }
            Err(error) => self.reply_failed(error),
        }
    }

    fn set_compaction(&self, state: CompactionState) {
        self.compaction.send_if_modified(|current| {
            if matches!(current, CompactionState::Failed(_)) || *current == state {
                return false;
            }
            *current = state;
            true
        });
    }

    fn reply_committed(&mut self) {
        match self.parked.take() {
            Some(ParkedReply::Connect { outcome, reply }) => {
                let _ = reply.send(outcome);
            }
            Some(ParkedReply::Submit { accepted, reply }) => {
                let _ = reply.send(Ok(accepted));
            }
            waiting @ (Some(ParkedReply::Flush(_) | ParkedReply::Shutdown(_)) | None) => {
                self.parked = waiting;
            }
        }
    }

    fn reply_idle(&mut self) {
        let (reply, is_shutdown) = match self.parked.take() {
            Some(ParkedReply::Flush(reply)) => (reply, false),
            Some(ParkedReply::Shutdown(reply)) => (reply, true),
            Some(ParkedReply::Connect { .. } | ParkedReply::Submit { .. }) => {
                unreachable!("a committed batch has its reply")
            }
            None => return,
        };
        let result = self.inner.flush_indexes();
        self.inner.publish_snapshot();
        if is_shutdown {
            self.stopped = Some(StoppedOwner { reply, result });
        } else {
            let _ = reply.send(result);
        }
    }

    fn reply_failed(&mut self, error: crate::storage::StorageError) {
        self.inner.publish_snapshot();
        let is_compacting = *self.compaction.borrow() == CompactionState::Running;
        if is_compacting || self.parked.is_none() {
            self.set_compaction(CompactionState::Failed(error));
        }
        match self.parked.take() {
            Some(ParkedReply::Connect { reply, .. }) => {
                let _ = reply.send(NodeConnectBlocksOutcome::Storage {
                    error,
                    connected_height: self.inner.connected_height(),
                });
            }
            Some(ParkedReply::Submit { reply, .. }) => {
                let _ = reply.send(Err(crate::submission::SubmitError::Storage(error)));
            }
            Some(ParkedReply::Flush(reply)) => {
                let _ = reply.send(Err(error));
            }
            Some(ParkedReply::Shutdown(reply)) => {
                self.stopped = Some(StoppedOwner {
                    reply,
                    result: Err(error),
                });
            }
            None => {}
        }
    }

    fn execute(&mut self, command: ChainCommand) {
        assert!(!self.must_wait(&command));
        let inner = &mut self.inner;
        match command {
            ChainCommand::BlockHash { height, reply } => {
                let _ = reply.send(inner.block_hash(height));
            }
            ChainCommand::Header { hash, reply } => {
                let _ = reply.send(inner.header(hash));
            }
            ChainCommand::HeaderInfo { hash, reply } => {
                let _ = reply.send(inner.header_info(hash));
            }
            ChainCommand::ChainTxStats {
                block_hash,
                blocks_count,
                reply,
            } => {
                let _ = reply.send(inner.chain_tx_stats(block_hash, blocks_count));
            }
            ChainCommand::DeploymentInfo { block_hash, reply } => {
                let _ = reply.send(inner.deployment_info(block_hash));
            }
            ChainCommand::ConnectedHeaderInfoByHeight { height, reply } => {
                let _ = reply.send(inner.connected_header_info_by_height(height));
            }
            ChainCommand::ConnectedHeaders {
                first,
                count_max,
                reply,
            } => {
                let _ = reply.send(inner.connected_headers(first, count_max));
            }
            ChainCommand::HeadersForLocator {
                locator,
                hash_stop,
                count_max,
                reply,
            } => {
                let _ = reply.send(inner.headers_for_locator(&locator, hash_stop, count_max));
            }
            ChainCommand::HeadersForLocatorCapped {
                request,
                committed_tip,
                reply,
            } => {
                if !reply.is_closed() {
                    let headers = inner.headers_for_locator_capped(
                        request.locator(),
                        request.hash_stop(),
                        crate::protocol::HEADERS_COUNT_MAX,
                        committed_tip,
                    );
                    let _ = reply.send(headers);
                }
            }
            ChainCommand::ConnectedTipHeader { reply } => {
                let _ = reply.send(inner.connected_tip_header());
            }
            ChainCommand::HeadersRange {
                start_height,
                count,
                reply,
            } => {
                let _ = reply.send(inner.headers_range(start_height, count));
            }
            ChainCommand::CheckpointHeadersProbe {
                start_height,
                count,
                checkpoint_height,
                reply,
            } => {
                let _ = reply.send(inner.checkpoint_headers_probe(
                    start_height,
                    count,
                    checkpoint_height,
                ));
            }
            ChainCommand::CheckpointHeadersWithHashes {
                start_height,
                count,
                checkpoint_height,
                reply,
            } => {
                let _ = reply.send(inner.checkpoint_headers_with_hashes(
                    start_height,
                    count,
                    checkpoint_height,
                ));
            }
            ChainCommand::BlockReadPlan { hash, reply } => {
                let _ = reply.send(inner.block_read_plan(hash));
            }
            ChainCommand::BlockReadPlanByHeight { height, reply } => {
                let _ = reply.send(inner.block_read_plan_by_height(height));
            }
            ChainCommand::Flush { reply } => {
                if let Err(error) = inner.flush_background() {
                    let _ = reply.send(Err(error));
                } else {
                    inner.request_checkpoint();
                    self.park(ParkedReply::Flush(reply));
                }
            }
            ChainCommand::PruneBlockchain {
                height_or_timestamp,
                reply,
            } => {
                let result = match inner.prune_blockchain_with_event(height_or_timestamp) {
                    Ok((height, Some(pruned))) => {
                        self.emit_prune(pruned);
                        Ok(height)
                    }
                    Ok((height, None)) => Ok(height),
                    Err(error) => Err(error),
                };
                let _ = reply.send(result);
            }
            ChainCommand::InvalidateBlock { hash, reply } => {
                let result = inner.invalidate_block(hash);
                let rewound = matches!(
                    result,
                    Ok(Some(_))
                        | Err(crate::chain::InvalidateBlockError::PersistInvalidBlocks { .. })
                );
                let _ = reply.send(result);
                if rewound {
                    self.advance_utxo_jobs(Ok(()));
                }
            }
            ChainCommand::RecordInvalidUnconnectedBlock { position, reply } => {
                let result = inner.record_invalid_unconnected_block_and_rollback(position);
                let _ = reply.send(result);
            }
            ChainCommand::ReconsiderBlock { hash, reply } => {
                let result = inner.reconsider_block(hash);
                let _ = reply.send(result);
            }
            ChainCommand::PreciousBlock { hash, reply } => {
                inner.precious_block(hash);
                let _ = reply.send(());
            }
            ChainCommand::VerifyChain {
                check_level,
                num_blocks,
                reply,
            } => {
                let _ = reply.send(inner.verify_chain(check_level, num_blocks));
            }
            ChainCommand::NodeBlockPosition { hash, reply } => {
                let _ = reply.send(inner.block_position_by_hash(hash));
            }
            ChainCommand::FilterHeight { reply } => {
                let height = inner.filter_height();
                inner.publish_snapshot();
                let _ = reply.send(height);
            }
            ChainCommand::BlockFilterReadPlan { height, reply } => {
                let _ = reply.send(inner.filter_read_plan_by_height(height));
            }
            ChainCommand::FilterRangeReadPlan {
                start_height,
                stop_hash,
                reply,
            } => {
                if !reply.is_closed() {
                    let _ = reply.send(inner.filter_read_plans_range(start_height, stop_hash));
                }
            }
            ChainCommand::FilterHeadersReadPlan {
                start_height,
                stop_hash,
                reply,
            } => {
                if !reply.is_closed() {
                    let _ = reply.send(inner.filter_headers_read_plan(start_height, stop_hash));
                }
            }
            ChainCommand::ConnectedFilterHeadersReadPlan {
                first,
                count_max,
                reply,
            } => {
                let _ = reply.send(inner.connected_filter_headers_read_plan(first, count_max));
            }
            ChainCommand::FilterCheckpointsReadPlan { stop_hash, reply } => {
                if !reply.is_closed() {
                    let _ = reply.send(inner.filter_checkpoints_read_plan(stop_hash));
                }
            }
            ChainCommand::UtxoScan { stop, reply } => {
                let _ = reply.send(inner.utxo_scan(&stop));
            }
            ChainCommand::DumpUtxoScan { stop, reply } => {
                let nchaintx = inner.connected_tx_total();
                let _ = reply.send(inner.utxo_scan(&stop).map(|scan| (scan, nchaintx)));
            }
            ChainCommand::HintsScan { stop, reply } => {
                let _ = reply.send(inner.hints_scan(&stop));
            }
            ChainCommand::HintsScanVersion { reply } => {
                let _ = reply.send(inner.hints_scan_version());
            }
            ChainCommand::ChainStates { clock, reply } => {
                let _ = reply.send(inner.chain_states(clock));
            }
            ChainCommand::LoadTxOutSet { path, file, reply } => {
                let result = inner.load_utxo_snapshot_file(&path, file);
                if result.is_ok()
                    && let Some(wipe) = self.desk.on_snapshot_loaded(inner, crate::net::clock())
                {
                    let _ = self.mempool_wipes.send(wipe);
                }
                let _ = reply.send(result);
            }
            ChainCommand::ConnectBackgroundBlock { block, reply } => {
                let _ = reply.send(inner.connect_background_block(&block));
            }
            ChainCommand::ForestVersion { reply } => {
                let _ = reply.send(inner.forest_version());
            }
            ChainCommand::TxposHeight { reply } => {
                let height = inner.txpos_height();
                inner.publish_snapshot();
                let _ = reply.send(height);
            }
            ChainCommand::TxidHeight { reply } => {
                let height = inner.txid_height();
                inner.publish_snapshot();
                let _ = reply.send(height);
            }
            ChainCommand::ReadTransactionByTxid { txid, reply } => {
                let hash = bitcoin_hashes::sha256d::Hash::from_byte_array(txid);
                let _ = reply.send(inner.lookup_transaction(hash));
            }
            ChainCommand::FilterReadPlan { hash, reply } => {
                let _ = reply.send(inner.filter_read_plan_by_hash(hash));
            }
            ChainCommand::FilterReadEpoch { reply } => {
                let _ = reply.send(inner.filter_read_epoch());
            }
            ChainCommand::TxIndexLookupPlan { txid, reply } => {
                let _ = reply.send(inner.tx_index_lookup_plan(txid));
            }
            ChainCommand::ElectrumLookupPlan {
                script_hash,
                candidates_max,
                reply,
            } => {
                let _ = reply.send(inner.electrum_lookup_plan(script_hash, candidates_max));
            }
            ChainCommand::BlockTxIndexLookupPlan {
                block_hash,
                txid,
                reply,
            } => {
                let _ = reply.send(inner.block_tx_index_lookup_plan(block_hash, txid));
            }
            ChainCommand::ResolveTxCandidates {
                epoch,
                candidates,
                reply,
            } => {
                let _ = reply.send(inner.resolve_tx_candidates(epoch, &candidates));
            }
            ChainCommand::TxIndexReadEpoch { reply } => {
                let _ = reply.send(inner.tx_index_read_epoch());
            }
            ChainCommand::OpenIndexes { config, reply } => {
                let result = inner
                    .with_store(|store| {
                        let (consumers, heights) =
                            crate::index::open_consumers_with_heights(store, config);
                        crate::index::check_consumers_against_prune(store, &consumers)?;
                        Ok(crate::index::OpenedIndexes { consumers, heights })
                    })
                    .unwrap_or_else(|| {
                        Err(crate::index::IndexError::new(
                            crate::index::IndexErrorKind::NoStore,
                        ))
                    });
                if result.is_ok() {
                    inner.set_index_config(config);
                }
                let _ = reply.send(result);
            }
            ChainCommand::PlanIndexBatch { request, reply } => {
                let result = crate::index::prepare_shared_batch_on_inner(
                    inner,
                    request.consumers(),
                    request.batch_max(),
                );
                let _ = reply.send(result);
            }
            ChainCommand::CheckUtreexoBridgeStartup { tip_height, reply } => {
                let result =
                    crate::utreexo_bridge::check_bridge_startup_on_inner(inner, tip_height);
                let _ = reply.send(result);
            }
            ChainCommand::PlanUtreexoBridgeBatch { request, reply } => {
                let result = crate::utreexo_bridge::prepare_bridge_batch_on_inner(inner, request);
                let _ = reply.send(result);
            }
            ChainCommand::CheckSwiftSyncEmpty { reply } => {
                let _ = reply.send(inner.check_swiftsync_empty());
            }
            ChainCommand::SwiftSyncBegin {
                target_height,
                config,
                reply,
            } => {
                let _ = reply.send(inner.swiftsync_begin(target_height, config));
            }
            ChainCommand::SwiftSyncAbsorbBlock {
                height,
                expected_hash,
                raw_block,
                spent_coins,
                hints,
                reply,
            } => {
                let _ = reply.send(inner.swiftsync_absorb_block(
                    height,
                    expected_hash,
                    raw_block,
                    spent_coins,
                    &hints,
                ));
            }
            ChainCommand::SwiftSyncFinish { reply } => {
                let result = inner.swiftsync_finish();
                if result.is_ok()
                    && let Some(wipe) = self.desk.on_snapshot_loaded(inner, crate::net::clock())
                {
                    let _ = self.mempool_wipes.send(wipe);
                }
                let _ = reply.send(result);
            }
            ChainCommand::SwiftSyncAbort { reply } => {
                inner.swiftsync_abort();
                let _ = reply.send(());
            }
            ChainCommand::ActiveBlockHeight { hash, reply } => {
                let height = inner
                    .height_of(hash)
                    .filter(|&height| height > 0 && height <= inner.connected_height())
                    .and_then(|height| u32::try_from(height).ok());
                let _ = reply.send(height);
            }
            ChainCommand::ActiveBlockHeightAndTime { hash, reply } => {
                let result = inner
                    .height_of(hash)
                    .filter(|&height| height <= inner.connected_height())
                    .and_then(|height| {
                        let height_u32 = u32::try_from(height).ok()?;
                        let height_nz = std::num::NonZeroU32::new(height_u32)?;
                        Some(ActiveBlockMeta {
                            height: height_nz,
                            header_time: inner.header_at(height).time,
                        })
                    });
                let _ = reply.send(result);
            }
            ChainCommand::PublishSnapshot { reply } => {
                let prune_result = if self.running_job.is_none() {
                    inner
                        .maybe_auto_prune_without_publish()
                        .map(crate::chain::AutoPruneOutcome::event)
                } else {
                    self.auto_prune_pending = true;
                    Ok(None)
                };
                inner.publish_snapshot();
                match prune_result {
                    Ok(Some(pruned)) => self.emit_prune(pruned),
                    Ok(None) => {}
                    Err(error) => self.set_compaction(CompactionState::Failed(error)),
                }
                let _ = reply.send(());
            }
            ChainCommand::RestartIfBelow { work_min, reply } => {
                let result = match inner.prepare_restart_if_below(work_min) {
                    Ok(None) => Ok(()),
                    Ok(Some(commit)) => {
                        let completed = commit.run();
                        inner.finish_restart(completed)
                    }
                    Err(error) => Err(error),
                };
                inner.publish_snapshot();
                let _ = reply.send(result);
            }
            ChainCommand::AttachZmq { sender, reply } => {
                inner.attach_zmq(sender);
                let _ = reply.send(());
            }
            ChainCommand::DropUnconnectedHeaders { reply } => {
                let _ = reply.send(inner.drop_unconnected_headers());
            }
            ChainCommand::MiningBase { clock, reply } => {
                let _ = reply.send(inner.mining_base(clock));
            }
            ChainCommand::MiningInfo {
                clock,
                window,
                reply,
            } => {
                let _ = reply.send(inner.mining_info(clock, window));
            }
            ChainCommand::NetworkHashPs {
                window,
                height,
                reply,
            } => {
                let _ = reply.send(inner.network_hash_ps(window, height));
            }
            ChainCommand::BlockTemplate { clock, reply } => {
                let base = inner.mining_base(clock);
                let result = self
                    .desk
                    .block_template(
                        base.height.get(),
                        u64::from(base.recent_times.median_time_past()),
                    )
                    .map(|selection| (base, selection));
                let _ = reply.send(result);
            }
            ChainCommand::CheckBlockOnTip { raw, clock, reply } => {
                let _ = reply.send(crate::submission::check_on_tip(inner, &raw, clock));
            }
            ChainCommand::CheckBlockProposal { raw, clock, reply } => {
                let _ = reply.send(crate::submission::check_proposal_on_tip(inner, &raw, clock));
            }
            ChainCommand::SubmitBlock { raw, clock, reply } => {
                if inner.is_swiftsync_active() {
                    let _ = reply.send(Err(crate::submission::SubmitError::Reject(
                        crate::submission::Reject::Inconclusive,
                    )));
                    return;
                }
                let mut result =
                    crate::submission::submit(inner, &mut self.block_pool, &raw, clock);
                if matches!(
                    result,
                    Err(crate::submission::SubmitError::Reject(
                        crate::submission::Reject::Duplicate
                    ))
                ) && let Some(progress) = inner.snapshot().background_validation()
                    && let Some(next_height) = std::num::NonZeroUsize::new(progress.height + 1)
                    && let Some(position) = inner.block_position(next_height)
                    && let Some(checked) = crate::block::CheckedBlock::decode_raw(position, &raw)
                    && let Err(crate::chain::ConnectBlocksError::Storage(error)) =
                        inner.connect_background_block(&checked)
                {
                    result = Err(crate::submission::SubmitError::Storage(error));
                }
                inner.publish_snapshot();
                self.reply_submitted(result, reply);
            }
            ChainCommand::SubmitHeader {
                header,
                clock,
                reply,
            } => {
                if inner.is_swiftsync_active() || !inner.is_work_min_reached() {
                    let _ = reply.send(Err(crate::submission::HeaderSubmitError::Reject(
                        crate::submission::HeaderReject::Inconclusive,
                    )));
                    return;
                }
                if inner.header_info(header.hash()).is_some() {
                    let _ = reply.send(Ok(crate::submission::HeaderAccepted::Duplicate));
                    return;
                }
                if let Some(fork_height) = inner.height_of(header.prev)
                    && fork_height < crate::chain::ChainAccess::tip(inner).height()
                {
                    let result = match inner.check_branch_tip(fork_height, &[header], clock) {
                        Ok(_) => Err(crate::submission::HeaderSubmitError::Reject(
                            crate::submission::HeaderReject::Inconclusive,
                        )),
                        Err(error) => Err(crate::submission::HeaderSubmitError::from_extend(
                            error,
                            header.version,
                        )),
                    };
                    let _ = reply.send(result);
                    return;
                }
                let result = match crate::chain::ChainAccess::prepare_extend_headers(
                    inner,
                    vec![header],
                    clock,
                ) {
                    Ok(crate::chain::ChainStep::Done(())) => {
                        Ok(crate::submission::HeaderAccepted::Extended)
                    }
                    Ok(crate::chain::ChainStep::Pending(token, commit)) => {
                        let completed = commit.run();
                        inner
                            .finish_header_commit(token, completed)
                            .map(|()| crate::submission::HeaderAccepted::Extended)
                            .map_err(|error| {
                                crate::submission::HeaderSubmitError::from_extend(
                                    error,
                                    header.version,
                                )
                            })
                    }
                    Err(error) => Err(crate::submission::HeaderSubmitError::from_extend(
                        error,
                        header.version,
                    )),
                };
                if matches!(result, Ok(crate::submission::HeaderAccepted::Extended)) {
                    assert!(inner.header_info(header.hash()).is_some());
                    inner.publish_snapshot();
                    self.advance_utxo_jobs(Ok(()));
                }
                let _ = reply.send(result);
            }
            ChainCommand::SubmitBranch {
                branch,
                clock,
                reply,
            } => {
                if inner.is_swiftsync_active() {
                    let _ = reply.send(Err(crate::submission::SubmitError::Reject(
                        crate::submission::Reject::Inconclusive,
                    )));
                    return;
                }
                let result =
                    crate::submission::submit_branch(inner, &mut self.block_pool, &branch, clock);
                inner.publish_snapshot();
                self.reply_submitted(result, reply);
            }
            ChainCommand::Mempool(command) => self.desk.run(command, inner),
            ChainCommand::NodeNewSyncing {
                work_min,
                salt,
                timestamp,
                reply,
            } => {
                let state =
                    crate::net_processing::SyncingState::new(inner, work_min, salt, timestamp);
                let _ = reply.send(state);
            }
            ChainCommand::NodeWaitingIntoSyncing {
                waiting,
                work_min,
                reply,
            } => {
                let state = waiting.into_syncing(inner, work_min);
                let _ = reply.send(state);
            }
            ChainCommand::NodeWaitingReceive {
                waiting,
                message,
                now,
                reply,
            } => {
                let result = waiting.receive(inner, &message, now);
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
                let received =
                    match state.receive_step(inner, Some(&mut recorder), &message, clock, now) {
                        Ok(crate::net_processing::SyncingStateStep::Done(received)) => Ok(received),
                        Ok(crate::net_processing::SyncingStateStep::Commit(pending, commit)) => {
                            let completed = commit.run();
                            pending.finish(inner, Some(&mut recorder), completed)
                        }
                        Err(error) => Err(error),
                    };
                inner.publish_snapshot();
                let result = received.map(|received| {
                    let progress = match &received {
                        crate::net_processing::SyncingStateReceived::NoReply(next)
                            if is_headers =>
                        {
                            Some(next.progress(inner, now))
                        }
                        _ => None,
                    };
                    (received, progress)
                });
                self.advance_utxo_jobs(Ok(()));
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
                    inner,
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
                        pending.finish(inner, &mut recorder, completed)
                    }
                    Err(error) => Err(error),
                };
                inner.publish_snapshot();
                self.advance_utxo_jobs(Ok(()));
                let _ = reply.send((recorder.reorg, result));
            }
            ChainCommand::NodeConnectBlocks { first, rest, reply } => {
                #[cfg(test)]
                if let Some(gate) = &self.connect_pause_gate {
                    gate.wait_if_paused_for_chain(&std::sync::atomic::AtomicBool::new(false));
                }
                let outcome = connect_window_blocks(inner, &first, rest);
                inner.publish_snapshot();
                self.park(ParkedReply::Connect { outcome, reply });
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
                    let Some(position) = crate::chain::ChainAccess::block_position(inner, height)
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
                let result = state.tick(inner, now, nonce);
                let _ = reply.send(result);
            }
            ChainCommand::NodeSyncedTick {
                state,
                now,
                nonce,
                reply,
            } => {
                let result = state.tick(inner, None, now, nonce);
                let _ = reply.send(result);
            }
            #[cfg(test)]
            ChainCommand::ExtendHeaders {
                headers,
                clock,
                reply,
            } => {
                let result = match crate::chain::ChainAccess::prepare_extend(inner, headers, clock)
                {
                    Ok(crate::chain::ChainStep::Done(())) => Ok(()),
                    Ok(crate::chain::ChainStep::Pending(token, commit)) => {
                        let completed = commit.run();
                        inner.finish_header_commit(token, completed)
                    }
                    Err(error) => Err(error),
                };
                inner.publish_snapshot();
                self.advance_utxo_jobs(Ok(()));
                let _ = reply.send(result);
            }
            #[cfg(test)]
            ChainCommand::ExtendOnLocator {
                headers,
                clock,
                work_min,
                reply,
            } => {
                let result = match inner.prepare_extend_on_locator(headers, clock, work_min) {
                    Ok(None) => Ok(None),
                    Ok(Some(crate::chain::ExtendStep::Done(extended))) => Ok(Some(extended)),
                    Ok(Some(crate::chain::ExtendStep::Pending(token, commit))) => {
                        let completed = commit.run();
                        inner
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
                inner.publish_snapshot();
                self.advance_utxo_jobs(Ok(()));
                let _ = reply.send(result);
            }
            #[cfg(test)]
            ChainCommand::BlockPosition { height, reply } => {
                let _ = reply.send(crate::chain::ChainAccess::block_position(inner, height));
            }
            #[cfg(test)]
            ChainCommand::ConnectBlocks { first, rest, reply } => {
                let rest_refs: Vec<&crate::block::CheckedBlock> = rest.iter().collect();
                let result = inner.connect_blocks(&first, &rest_refs);
                inner.publish_snapshot();
                let _ = reply.send(result);
            }
            ChainCommand::Shutdown { flush, reply } => {
                if flush {
                    if let Err(error) = inner.flush_background() {
                        self.stopped = Some(StoppedOwner {
                            reply,
                            result: Err(error),
                        });
                    } else {
                        inner.request_checkpoint();
                        self.park(ParkedReply::Shutdown(reply));
                    }
                } else {
                    self.stopped = Some(StoppedOwner {
                        reply,
                        result: Ok(()),
                    });
                }
            }
        }
    }

    fn reply_submitted(
        &mut self,
        result: Result<crate::submission::Accepted, crate::submission::SubmitError>,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::submission::Accepted, crate::submission::SubmitError>,
        >,
    ) {
        match result {
            Ok(accepted) => self.park(ParkedReply::Submit { accepted, reply }),
            Err(error) => {
                self.advance_utxo_jobs(Ok(()));
                let _ = reply.send(Err(error));
            }
        }
    }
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

    const FLUSH_EVERY_BLOCK_BYTES: std::num::NonZeroUsize =
        std::num::NonZeroUsize::new(64).unwrap();

    pub(crate) fn open_sim_chain(
        storage: &crate::storage::test_support::SharedSimStorage,
    ) -> crate::chain::Chain {
        crate::chain::Chain::open_with_storage_and_nursery_bytes(
            crate::chainparams::Network::Regtest,
            Box::new(storage.clone()),
            crate::fixtures::CLOCK,
            FLUSH_EVERY_BLOCK_BYTES,
        )
        .unwrap()
    }

    pub(crate) fn chain_before_first_compaction(
        blocks: &[crate::block::Block],
        headers: &[crate::block::BlockHeader],
    ) -> (
        crate::storage::test_support::SharedSimStorage,
        crate::chain::Chain,
    ) {
        let connect_until_compaction = |height_max: usize| {
            let storage = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut chain = open_sim_chain(&storage);
            chain
                .extend(
                    crate::fixtures::headers_batch(headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            for block in &blocks[..height_max] {
                if chain.forest_metrics().counters.compaction_bytes_total > 0 {
                    break;
                }
                let height = std::num::NonZeroUsize::new(chain.connected_height() + 1).unwrap();
                let mut raw = Vec::new();
                crate::serialize::Encode::encode(block, &mut raw);
                let checked = crate::block::CheckedBlock::decode_raw(
                    chain.block_position(height).unwrap(),
                    &raw,
                )
                .unwrap();
                chain.connect_blocks(&checked, &[]).unwrap();
            }
            (storage, chain)
        };
        let compacted_height = connect_until_compaction(blocks.len()).1.connected_height();
        assert!(compacted_height > 1);
        assert!(compacted_height < blocks.len());
        let (storage, chain) = connect_until_compaction(compacted_height - 1);
        assert_eq!(chain.connected_height(), compacted_height - 1);
        assert_eq!(chain.forest_metrics().counters.compaction_bytes_total, 0);
        (storage, chain)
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
                package_parent: None,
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
                .block_on(super::retry_index_read(|| async {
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
                crate::mempool_persist::LoadOutcome::Loaded(crate::mempool_persist::ReloadReport {
                    loaded: 0,
                    expired: 0,
                    rejected: 1,
                    errors: 0,
                })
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
    fn fee_estimates_load_outcome_reports_missing_empty_loaded_rollback_corrupt_and_io_error() {
        let dir = temp_dir("fee-estimates-open");
        let path = dir.join("fee_estimates.dat");
        let network = crate::chainparams::Network::Regtest;
        let open = || {
            super::ChainOwner::open_with_nursery_bytes(
                network,
                dir.clone(),
                1_700_000_000,
                RESPONSIVENESS_NURSERY_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
        };

        block_on(async {
            let (owner, handle) = open().await.unwrap();
            assert_eq!(
                handle.fee_estimates_load_outcome(),
                crate::fee_persist::LoadOutcome::Missing
            );
            let empty_snapshot = handle.fee_estimator_snapshot().await.unwrap();
            owner.shutdown().await.unwrap();

            crate::fee_persist::save(&dir, network, &empty_snapshot).unwrap();
            let (owner, handle) = open().await.unwrap();
            assert_eq!(
                handle.fee_estimates_load_outcome(),
                crate::fee_persist::LoadOutcome::Empty
            );
            assert_eq!(
                handle.fee_estimator_snapshot().await.unwrap(),
                empty_snapshot
            );
            owner.shutdown().await.unwrap();

            let mut populated_at_zero = crate::fee_estimator::FeeEstimator::new();
            let txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
            populated_at_zero.add(txid, 0, 25_000);
            let populated_zero_snapshot = populated_at_zero.snapshot();
            crate::fee_persist::save(&dir, network, &populated_zero_snapshot).unwrap();
            let (owner, handle) = open().await.unwrap();
            assert_eq!(
                handle.fee_estimates_load_outcome(),
                crate::fee_persist::LoadOutcome::Loaded(
                    crate::fee_persist::ReloadReport::new(0, 0).unwrap()
                )
            );
            assert_eq!(
                handle.fee_estimator_snapshot().await.unwrap(),
                populated_zero_snapshot
            );
            owner.shutdown().await.unwrap();

            let mut ahead = crate::fee_estimator::FeeEstimator::new();
            ahead.add(txid, 0, 25_000);
            ahead.connect_block(1, std::iter::once(txid));
            crate::fee_persist::save(&dir, network, &ahead.snapshot()).unwrap();
            let (owner, handle) = open().await.unwrap();
            assert_eq!(
                handle.fee_estimates_load_outcome(),
                crate::fee_persist::LoadOutcome::Reset(crate::fee_persist::ResetReason::Rollback)
            );
            assert_eq!(
                handle.fee_estimator_snapshot().await.unwrap(),
                empty_snapshot
            );
            owner.shutdown().await.unwrap();

            std::fs::write(&path, b"corrupt-fee-estimates").unwrap();
            let (owner, handle) = open().await.unwrap();
            assert_eq!(
                handle.fee_estimates_load_outcome(),
                crate::fee_persist::LoadOutcome::Reset(crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::TooShort
                ))
            );
            assert_eq!(
                handle.fee_estimator_snapshot().await.unwrap(),
                empty_snapshot
            );
            owner.shutdown().await.unwrap();

            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
            let Err(error) = open().await else {
                panic!("a directory is not a fee estimates file");
            };
            assert!(matches!(error, super::OpenChainError::FeeEstimates(_)));
            assert!(error.to_string().starts_with("fee estimates: "), "{error}");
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
                let server = rpc_server.serve(
                    rpc_listener,
                    |_| Ok::<(), std::convert::Infallible>(()),
                    |_| Ok(()),
                );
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

            assert_batched_flushes(
                handle.snapshot().forest().counters.flushes_total,
                blocks.len(),
            );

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
                    electrumindex: false,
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
            assert_eq!(
                handle
                    .read_filter_headers(8, filter_8_a.block_hash, ())
                    .await
                    .unwrap(),
                Ok(None)
            );
            let headers = handle
                .read_filter_headers(8, filter_8_b.block_hash, ())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(headers.filter_hashes, [filter_8_b.filter_hash]);
            assert_eq!(
                handle
                    .read_filter_checkpoints(filter_8_a.block_hash, ())
                    .await
                    .unwrap(),
                Ok(None)
            );
            assert_eq!(
                handle
                    .read_filter_checkpoints(filter_8_b.block_hash, ())
                    .await
                    .unwrap(),
                Ok(Some(Vec::new()))
            );
            assert_eq!(
                handle
                    .read_connected_filter_headers(filter_8_b.block_hash, 1, ())
                    .await
                    .unwrap(),
                Ok(vec![filter_8_b.filter_header])
            );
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
            assert_batched_flushes(
                handle.snapshot().forest().counters.flushes_total,
                blocks.len(),
            );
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
                electrumindex: false,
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

            let server =
                rpc_server.serve(rpc_listener, |_| Ok::<(), std::io::Error>(()), |_| Ok(()));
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
                electrumindex: false,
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

    const BLOCKED_READ_WAIT: std::time::Duration = std::time::Duration::from_millis(200);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum StorageStage {
        Checkpoint,
        Compaction,
    }

    impl StorageStage {
        const ALL: [StorageStage; 2] = [StorageStage::Checkpoint, StorageStage::Compaction];
    }

    fn reopened_after_power_loss(
        storage: &crate::storage::test_support::SharedSimStorage,
    ) -> crate::chain::Chain {
        let durable = storage.disk().reboot();
        super::test_support::open_sim_chain(&crate::storage::test_support::SharedSimStorage::new(
            durable,
        ))
    }

    struct SimOwner {
        owner: Option<super::ChainOwner>,
        handle: super::ChainHandle,
        storage: crate::storage::test_support::SharedSimStorage,
        blocks: Vec<crate::block::Block>,
        next_height: usize,
    }

    impl SimOwner {
        fn before_first_compaction() -> SimOwner {
            let blocks = build_regtest_chain(24, 7, 3);
            let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
            let (storage, chain) =
                super::test_support::chain_before_first_compaction(&blocks[..20], &headers[..20]);
            let compacting_height = chain.connected_height() + 1;
            let (owner, handle) = super::ChainOwner::spawn_from_chain(chain);
            SimOwner {
                owner: Some(owner),
                handle,
                storage,
                blocks,
                next_height: compacting_height,
            }
        }

        async fn shutdown(&mut self) -> Result<(), super::ChainShutdownError> {
            self.owner.take().unwrap().shutdown().await
        }

        async fn checked_block(&self, height: usize) -> crate::block::CheckedBlock {
            let position = self
                .handle
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .await
                .unwrap()
                .unwrap();
            check_block_at(&self.blocks[height - 1], position)
        }

        async fn start_connect(
            &self,
            height: usize,
        ) -> tokio::sync::oneshot::Receiver<super::NodeConnectBlocksOutcome> {
            let block = self.checked_block(height).await;
            self.handle
                .start_node_connect_blocks(Box::new(block), Vec::new())
                .await
                .unwrap()
        }

        async fn start_connect_at<T>(
            &self,
            stage: StorageStage,
            arm: impl FnOnce(&crate::storage::test_support::SharedSimStorage) -> T,
        ) -> (
            tokio::sync::oneshot::Receiver<super::NodeConnectBlocksOutcome>,
            T,
        ) {
            match stage {
                StorageStage::Checkpoint => {
                    let armed = arm(&self.storage);
                    (self.start_connect(self.next_height).await, armed)
                }
                StorageStage::Compaction => {
                    let commit = self.storage.pause_next(
                        crate::storage::FileId::Superblock,
                        crate::storage::Operation::Sync,
                    );
                    let outcome = self.start_connect(self.next_height).await;
                    let held_commit = commit.wait();
                    let armed = arm(&self.storage);
                    drop(held_commit);
                    (outcome, armed)
                }
            }
        }

        async fn hold_connect_at(
            &self,
            stage: StorageStage,
        ) -> (
            tokio::sync::oneshot::Receiver<super::NodeConnectBlocksOutcome>,
            crate::storage::test_support::HeldOperation,
        ) {
            let (outcome, paused) = self.start_connect_at(stage, pause_grid_sync).await;
            (outcome, paused.wait())
        }

        async fn assert_reads_are_served(&self) {
            let height = self.next_height - 1;
            let hash = self.blocks[height - 1].header.hash();
            let start = std::num::NonZeroUsize::new(self.next_height).unwrap();
            assert_eq!(self.handle.block_hash(height).await.unwrap(), Some(hash));
            assert!(self.handle.header(hash).await.unwrap().is_some());
            assert!(self.handle.header_info(hash).await.unwrap().is_some());
            let plan = self.handle.block_read_plan(hash).await.unwrap().unwrap();
            assert!(plan.read_raw().is_ok());
            let positions = self.handle.node_window_positions(start, 2).await.unwrap();
            assert_eq!(positions.len(), 2);
            let consumer = crate::index::ConsumerState {
                name: crate::index::IndexName::BlockFilter,
                committed_tip: None,
            };
            let request = crate::index::IndexPlanRequest::new(vec![consumer], 1);
            let planned = self.handle.start_plan_index_batch(request).await.unwrap();
            assert!(planned.await.unwrap().unwrap().is_some());
            assert!(self.handle.filter_read_epoch().await.unwrap().is_some());
            assert!(self.handle.tx_index_read_epoch().await.unwrap().is_some());
            assert_eq!(self.handle.filter_height().await.unwrap(), None);
            assert!(self.handle.mempool_txids().await.unwrap().is_ok());
        }
    }

    fn pause_grid_sync(
        storage: &crate::storage::test_support::SharedSimStorage,
    ) -> crate::storage::test_support::PausedOperation {
        storage.pause_next(
            crate::storage::FileId::UtxoGrid,
            crate::storage::Operation::Sync,
        )
    }

    fn assert_connected(outcome: &super::NodeConnectBlocksOutcome, height: usize) {
        let super::NodeConnectBlocksOutcome::Connected {
            connected_height,
            unconnected,
            ..
        } = outcome
        else {
            panic!("block {height} must connect");
        };
        assert_eq!(*connected_height, height);
        assert!(unconnected.is_empty());
    }

    fn is_error_of(error: crate::storage::StorageError, failed: crate::storage::FileId) -> bool {
        matches!(error, crate::storage::StorageError::Io { file, .. } if file == failed)
    }

    async fn is_pending<F: Future>(future: F) -> bool {
        tokio::time::timeout(BLOCKED_READ_WAIT, future)
            .await
            .is_err()
    }

    #[test]
    fn reads_are_served_while_a_checkpoint_waits_for_its_sync() {
        let mut sim = SimOwner::before_first_compaction();
        let connecting_hash = sim.blocks[sim.next_height - 1].header.hash();
        block_on(async {
            let (mut outcome, held) = sim.hold_connect_at(StorageStage::Checkpoint).await;
            let before = sim.handle.snapshot();
            sim.assert_reads_are_served().await;
            assert_eq!(sim.handle.snapshot(), before);
            let handle = sim.handle.clone();
            let mut mining = std::pin::pin!(handle.mining_base(crate::fixtures::CLOCK));
            assert!(is_pending(mining.as_mut()).await);
            assert_eq!(before.block_count(), sim.next_height - 1);
            assert_eq!(
                outcome.try_recv().err(),
                Some(tokio::sync::oneshot::error::TryRecvError::Empty)
            );
            drop(held);
            assert_connected(&outcome.await.unwrap(), sim.next_height);
            assert_eq!(sim.handle.snapshot().block_count(), sim.next_height);
            assert_eq!(mining.await.unwrap().prev_hash, connecting_hash);
            sim.shutdown().await.unwrap();
        });
        let reopened = reopened_after_power_loss(&sim.storage);
        assert_eq!(reopened.connected_height(), sim.next_height);
    }

    #[test]
    fn a_read_that_waited_for_a_checkpoint_does_not_wait_for_the_compaction() {
        let mut sim = SimOwner::before_first_compaction();
        let connecting_hash = sim.blocks[sim.next_height - 1].header.hash();
        block_on(async {
            let handle = sim.handle.clone();
            let (outcome, held_checkpoint) = sim.hold_connect_at(StorageStage::Checkpoint).await;
            let mut restart = std::pin::pin!(handle.restart_if_below(crate::pow::Work::ZERO));
            assert!(is_pending(restart.as_mut()).await);
            let mut mining = std::pin::pin!(handle.mining_base(crate::fixtures::CLOCK));
            assert!(is_pending(mining.as_mut()).await);
            let commit = sim.storage.pause_next(
                crate::storage::FileId::Superblock,
                crate::storage::Operation::Sync,
            );
            drop(held_checkpoint);
            let held_commit = commit.wait();
            let compaction = pause_grid_sync(&sim.storage);
            drop(held_commit);
            let held_compaction = compaction.wait();
            assert_connected(&outcome.await.unwrap(), sim.next_height);
            let base = tokio::time::timeout(std::time::Duration::from_secs(10), mining)
                .await
                .expect("the read must not wait for the compaction");
            assert_eq!(base.unwrap().prev_hash, connecting_hash);
            assert!(is_pending(restart.as_mut()).await);
            drop(held_compaction);
            restart.await.unwrap().unwrap();
            sim.shutdown().await.unwrap();
        });
    }

    #[test]
    fn a_connect_replies_and_reads_are_served_while_its_compaction_waits_for_a_sync() {
        let mut sim = SimOwner::before_first_compaction();
        let connecting_hash = sim.blocks[sim.next_height - 1].header.hash();
        block_on(async {
            let mut compaction = sim.handle.watch_compaction();
            let (outcome, held) = sim.hold_connect_at(StorageStage::Compaction).await;
            assert_connected(&outcome.await.unwrap(), sim.next_height);
            assert_eq!(*compaction.borrow(), super::CompactionState::Running);
            let connected = sim.handle.snapshot();
            assert_eq!(connected.block_count(), sim.next_height);
            assert_eq!(connected.forest().counters.compaction_bytes_total, 0);
            sim.assert_reads_are_served().await;
            let mining = sim.handle.mining_base(crate::fixtures::CLOCK).await;
            assert_eq!(mining.unwrap().prev_hash, connecting_hash);
            drop(held);
            compaction
                .wait_for(|state| *state == super::CompactionState::Idle)
                .await
                .unwrap();
            assert!(
                sim.handle
                    .snapshot()
                    .forest()
                    .counters
                    .compaction_bytes_total
                    > 0
            );
            sim.shutdown().await.unwrap();
        });
        let reopened = reopened_after_power_loss(&sim.storage);
        assert_eq!(reopened.connected_height(), sim.next_height);
    }

    #[test]
    fn reads_wait_when_the_chain_thread_does_the_storage_work_itself() {
        for stage in StorageStage::ALL {
            let mut sim = SimOwner::before_first_compaction();
            block_on(async {
                let handle = sim.handle.clone();
                let block = sim.checked_block(sim.next_height).await;
                let commit = (stage == StorageStage::Compaction).then(|| {
                    sim.storage.pause_next(
                        crate::storage::FileId::Superblock,
                        crate::storage::Operation::Sync,
                    )
                });
                let checkpoint =
                    (stage == StorageStage::Checkpoint).then(|| pause_grid_sync(&sim.storage));
                let connected = sim
                    .handle
                    .start_call(|reply| super::ChainCommand::ConnectBlocks {
                        first: Box::new(block),
                        rest: Vec::new(),
                        reply,
                    })
                    .await
                    .unwrap();
                let held = match (commit, checkpoint) {
                    (Some(commit), None) => {
                        let held_commit = commit.wait();
                        let paused = pause_grid_sync(&sim.storage);
                        drop(held_commit);
                        paused.wait()
                    }
                    (None, Some(paused)) => paused.wait(),
                    _ => unreachable!("each stage arms one operation"),
                };
                let mut read = std::pin::pin!(handle.block_hash(1));
                assert!(is_pending(read.as_mut()).await, "{stage:?}");
                drop(held);
                assert_eq!(read.await.unwrap(), Some(sim.blocks[0].header.hash()));
                connected.await.unwrap().unwrap();
                sim.shutdown().await.unwrap();
            });
        }
    }

    #[test]
    fn commands_that_change_the_chain_wait_for_the_storage_work_in_order() {
        for stage in StorageStage::ALL {
            let mut sim = SimOwner::before_first_compaction();
            block_on(async {
                let handle = sim.handle.clone();
                let (outcome, held) = sim.hold_connect_at(stage).await;
                let mut extended = Vec::new();
                for block in &sim.blocks[20..] {
                    let headers = crate::fixtures::headers_batch(&[block.header]);
                    let reply = sim
                        .handle
                        .start_call(|reply| super::ChainCommand::ExtendHeaders {
                            headers,
                            clock: crate::fixtures::CLOCK,
                            reply,
                        })
                        .await
                        .unwrap();
                    extended.push(reply);
                }
                let mut restarted = Vec::new();
                while extended.len() + restarted.len() < super::DEFERRED_COMMANDS_MAX - 1 {
                    let reply = sim
                        .handle
                        .start_call(|reply| super::ChainCommand::RestartIfBelow {
                            work_min: crate::pow::Work::ZERO,
                            reply,
                        })
                        .await
                        .unwrap();
                    restarted.push(reply);
                }
                sim.assert_reads_are_served().await;
                assert!(restarted[0].try_recv().is_err());
                let next = sim.start_connect(sim.next_height + 1).await;
                let mut read = std::pin::pin!(handle.block_hash(1));
                assert!(is_pending(read.as_mut()).await);
                drop(held);
                assert!(read.await.unwrap().is_some());
                assert_connected(&outcome.await.unwrap(), sim.next_height);
                for reply in extended {
                    reply.await.unwrap().unwrap();
                }
                for reply in restarted {
                    reply.await.unwrap().unwrap();
                }
                assert_connected(&next.await.unwrap(), sim.next_height + 1);
                assert_eq!(sim.handle.snapshot().tip().height(), sim.blocks.len());
                sim.shutdown().await.unwrap();
            });
        }
    }

    #[test]
    fn a_shutdown_waits_for_the_storage_work_and_keeps_every_block() {
        for stage in StorageStage::ALL {
            for flush in [true, false] {
                let mut sim = SimOwner::before_first_compaction();
                block_on(async {
                    let (outcome, held) = sim.hold_connect_at(stage).await;
                    let (reply, mut stopped) = tokio::sync::oneshot::channel();
                    let shutdown = super::ChainCommand::Shutdown { flush, reply };
                    sim.handle.tx.send(shutdown).await.ok().unwrap();
                    assert!(is_pending(&mut stopped).await);
                    drop(held);
                    stopped.await.unwrap().unwrap();
                    assert_connected(&outcome.await.unwrap(), sim.next_height);
                    sim.owner.take().unwrap().join.join().unwrap();
                });
                let reopened = reopened_after_power_loss(&sim.storage);
                assert_eq!(
                    reopened.connected_height(),
                    sim.next_height,
                    "{stage:?} {flush}"
                );
            }
        }
    }

    #[test]
    fn a_power_loss_during_the_storage_work_keeps_every_committed_block() {
        for stage in StorageStage::ALL {
            let mut sim = SimOwner::before_first_compaction();
            block_on(async {
                let (outcome, held) = sim.hold_connect_at(stage).await;
                let mut reopened = reopened_after_power_loss(&sim.storage);
                let committed_height = match stage {
                    StorageStage::Checkpoint => sim.next_height - 1,
                    StorageStage::Compaction => sim.next_height,
                };
                assert_eq!(reopened.connected_height(), committed_height);
                for height in committed_height + 1..=20 {
                    let position = reopened
                        .block_position(std::num::NonZeroUsize::new(height).unwrap())
                        .unwrap();
                    let checked = check_block_at(&sim.blocks[height - 1], position);
                    reopened.connect_blocks(&checked, &[]).unwrap();
                }
                drop(held);
                assert_connected(&outcome.await.unwrap(), sim.next_height);
                sim.shutdown().await.unwrap();
            });
        }
    }

    #[test]
    fn a_failed_checkpoint_write_rolls_back_the_batch_and_connects_it_again() {
        for (file, operation) in [
            (
                crate::storage::FileId::BlockSegment(0),
                crate::storage::Operation::Sync,
            ),
            (
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Write,
            ),
            (
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Sync,
            ),
        ] {
            let mut sim = SimOwner::before_first_compaction();
            block_on(async {
                let before = sim.handle.snapshot();
                sim.storage.fail_next(file, operation);
                let outcome = sim.start_connect(sim.next_height).await.await.unwrap();
                let super::NodeConnectBlocksOutcome::Storage {
                    error,
                    connected_height,
                } = outcome
                else {
                    panic!("{file:?} {operation:?} must fail the connect");
                };
                assert!(is_error_of(error, file));
                assert_eq!(connected_height, sim.next_height - 1);
                let after = sim.handle.snapshot();
                assert_eq!(after.block_count(), before.block_count());
                assert_eq!(after.blocks_connected(), before.blocks_connected());
                assert_eq!(
                    *sim.handle.watch_compaction().borrow(),
                    super::CompactionState::Idle
                );
                let again = sim.start_connect(sim.next_height).await;
                assert_connected(&again.await.unwrap(), sim.next_height);
                sim.shutdown().await.unwrap();
            });
            let reopened = reopened_after_power_loss(&sim.storage);
            assert_eq!(reopened.connected_height(), sim.next_height);
        }
    }

    #[test]
    fn zmq_gets_a_block_only_after_its_checkpoint_commits() {
        let mut sim = SimOwner::before_first_compaction();
        block_on(async {
            let (sender, mut published) = crate::zmq::test_support::channel(|| 0);
            sim.handle.attach_zmq(sender).await.unwrap();
            sim.storage.fail_next(
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Sync,
            );
            let failed = sim.start_connect(sim.next_height).await;
            assert!(matches!(
                failed.await.unwrap(),
                super::NodeConnectBlocksOutcome::Storage { .. }
            ));
            assert_eq!(published.take(), None);

            let paused = sim.storage.pause_next(
                crate::storage::FileId::BlockSegment(0),
                crate::storage::Operation::Sync,
            );
            let outcome = sim.start_connect(sim.next_height).await;
            let held = paused.wait();
            assert_eq!(published.take(), None);
            drop(held);
            assert_connected(&outcome.await.unwrap(), sim.next_height);

            let mut hash = sim.blocks[sim.next_height - 1]
                .header
                .hash()
                .to_byte_array();
            hash.reverse();
            let (topic, _, sequence) = published.take().unwrap();
            assert_eq!((topic, sequence), (crate::zmq::Topic::RawBlock, 0));
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashBlock, hash.to_vec(), 0))
            );
            assert_eq!(published.take(), None);
            sim.shutdown().await.unwrap();
        });
    }

    #[test]
    fn zmq_gets_block_transactions_only_after_its_checkpoint_commits() {
        let mut sim = SimOwner::before_first_compaction();
        block_on(async {
            let (sender, mut published) = crate::zmq::test_support::channel_with_topics(
                &[crate::zmq::Topic::RawTx, crate::zmq::Topic::HashTx],
                || 0,
            );
            sim.handle.attach_zmq(sender).await.unwrap();
            sim.storage.fail_next(
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Sync,
            );
            let failed = sim.start_connect(sim.next_height).await;
            assert!(matches!(
                failed.await.unwrap(),
                super::NodeConnectBlocksOutcome::Storage { .. }
            ));
            assert_eq!(published.take(), None);

            let paused = sim.storage.pause_next(
                crate::storage::FileId::BlockSegment(0),
                crate::storage::Operation::Sync,
            );
            let outcome = sim.start_connect(sim.next_height).await;
            let held = paused.wait();
            assert_eq!(published.take(), None);
            drop(held);
            assert_connected(&outcome.await.unwrap(), sim.next_height);

            let block = &sim.blocks[sim.next_height - 1];
            let coinbase = &block.transactions.as_ref().unwrap().first;
            let mut expected_hash = coinbase.txid().to_byte_array();
            expected_hash.reverse();
            let (topic, raw_body, sequence) = published.take().unwrap();
            assert_eq!((topic, sequence), (crate::zmq::Topic::RawTx, 0));
            assert!(!raw_body.is_empty());
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, expected_hash.to_vec(), 0))
            );
            assert_eq!(published.take(), None);
            sim.shutdown().await.unwrap();
        });
    }

    #[test]
    fn zmq_publishes_mempool_accept_and_send_transactions_after_initial_download() {
        use crate::serialize::Encode;

        let ok_transactions: Vec<_> = crate::fixtures::mempool_accept::TRANSACTIONS
            .iter()
            .filter(|(_, _, expected)| *expected == "ok")
            .take(2)
            .collect();
        assert_eq!(ok_transactions.len(), 2);

        let chain = crate::mempool_accept::support::core_chain();
        let chain = super::test_support::TestChain::from_inner(chain);
        block_on(async {
            let (ibd_sender, mut ibd_published) = crate::zmq::test_support::channel_with_topics(
                &[crate::zmq::Topic::RawTx, crate::zmq::Topic::HashTx],
                || u64::MAX,
            );
            chain.handle.attach_zmq(ibd_sender).await.unwrap();
            let first_tx = crate::fixtures::transaction(ok_transactions[0].1);
            assert_eq!(
                chain.handle.accept_transaction(first_tx, 7).await.unwrap(),
                Ok(())
            );
            assert_eq!(ibd_published.take(), None);
        });

        let chain = crate::mempool_accept::support::core_chain();
        let chain = super::test_support::TestChain::from_inner(chain);
        block_on(async {
            let (sender, mut published) = crate::zmq::test_support::channel_with_topics(
                &[crate::zmq::Topic::RawTx, crate::zmq::Topic::HashTx],
                || 0,
            );
            chain.handle.attach_zmq(sender).await.unwrap();

            let first_tx = crate::fixtures::transaction(ok_transactions[0].1);
            let mut first_raw = Vec::new();
            first_tx.encode(&mut first_raw);
            let mut first_hash = first_tx.txid().to_byte_array();
            first_hash.reverse();
            assert_eq!(
                chain.handle.accept_transaction(first_tx, 7).await.unwrap(),
                Ok(())
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, first_raw, 0))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, first_hash.to_vec(), 0))
            );
            assert_eq!(published.take(), None);

            let second_tx = crate::fixtures::transaction(ok_transactions[1].1);
            let mut second_raw = Vec::new();
            second_tx.encode(&mut second_raw);
            let mut second_hash = second_tx.txid().to_byte_array();
            second_hash.reverse();
            assert_eq!(
                chain
                    .handle
                    .send_transaction(second_tx.clone(), 0, 7)
                    .await
                    .unwrap(),
                Ok(crate::mempool_accept::Sent::Accepted)
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, second_raw, 1))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, second_hash.to_vec(), 1))
            );
            assert_eq!(published.take(), None);

            assert_eq!(
                chain
                    .handle
                    .send_transaction(second_tx, 0, 7)
                    .await
                    .unwrap(),
                Ok(crate::mempool_accept::Sent::AlreadyInMempool)
            );
            assert_eq!(published.take(), None);
        });
    }

    #[test]
    fn zmq_publishes_submit_package_transactions_in_order_and_deduplicates_after_initial_download()
    {
        use crate::mempool_accept::support::{OP_TRUE, witness, witness_script_hash};
        use crate::serialize::Encode;

        const COIN_VALUE: i64 = 10_000_000;

        let (_, confirmed_hex) = crate::fixtures::mempool_accept::CONFIRMED[0];
        let confirmed_txid = crate::fixtures::transaction(confirmed_hex).txid();
        let coin = |vout| crate::transaction::OutPoint {
            txid: confirmed_txid,
            vout,
        };
        let output = |value| crate::transaction::TxOut {
            value,
            script_pubkey: witness_script_hash(&[OP_TRUE]),
        };
        let encoded_and_hash = |transaction: &crate::transaction::Transaction| {
            let mut raw = Vec::new();
            transaction.encode(&mut raw);
            let mut hash = transaction.txid().to_byte_array();
            hash.reverse();
            (raw, hash.to_vec())
        };

        let parent = crate::transaction::Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: coin(0),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            }],
            vec![
                output(COIN_VALUE),
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51, 0x02, 0x4e, 0x73],
                },
            ],
            0,
        )
        .unwrap();
        let child = crate::transaction::Transaction::new(
            3,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: parent.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: parent.txid(),
                        vout: 1,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[]),
                },
            ],
            vec![output(COIN_VALUE - 5_000)],
            0,
        )
        .unwrap();

        let existing_parent = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: coin(1),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            }],
            vec![output(COIN_VALUE - 2_000)],
            0,
        )
        .unwrap();
        let new_child = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: existing_parent.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            }],
            vec![output(COIN_VALUE - 4_000)],
            0,
        )
        .unwrap();

        let chain = crate::mempool_accept::support::core_chain();
        let chain = super::test_support::TestChain::from_inner(chain);
        block_on(async {
            let (ibd_sender, mut ibd_published) = crate::zmq::test_support::channel_with_topics(
                &[crate::zmq::Topic::RawTx, crate::zmq::Topic::HashTx],
                || u64::MAX,
            );
            chain.handle.attach_zmq(ibd_sender).await.unwrap();
            let result = chain
                .handle
                .submit_package(vec![parent.clone(), child.clone()], 0, false, 7)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result.package_msg(), "success");
            assert_eq!(result.accepted_txids(), &[parent.txid(), child.txid()]);
            assert_eq!(ibd_published.take(), None);
            assert!(
                chain
                    .handle
                    .unbroadcast_transactions()
                    .await
                    .unwrap()
                    .is_empty()
            );
        });

        let chain = crate::mempool_accept::support::core_chain();
        let chain = super::test_support::TestChain::from_inner(chain);
        block_on(async {
            let (sender, mut published) = crate::zmq::test_support::channel_with_topics(
                &[crate::zmq::Topic::RawTx, crate::zmq::Topic::HashTx],
                || 0,
            );
            chain.handle.attach_zmq(sender).await.unwrap();
            let mut announcements = chain.handle.watch_announcements();

            let (parent_raw, parent_hash) = encoded_and_hash(&parent);
            let (child_raw, child_hash) = encoded_and_hash(&child);
            let result = chain
                .handle
                .submit_package(vec![parent.clone(), child.clone()], 0, true, 7)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result.package_msg(), "success");
            assert_eq!(result.accepted_txids(), &[parent.txid(), child.txid()]);
            assert_eq!(announcements.try_recv().unwrap().txid, parent.txid());
            assert_eq!(announcements.try_recv().unwrap().txid, child.txid());
            assert!(announcements.try_recv().is_err());
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, parent_raw, 0))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, parent_hash, 0))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, child_raw, 1))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, child_hash, 1))
            );
            assert_eq!(published.take(), None);

            let unbroadcast: Vec<_> = chain
                .handle
                .unbroadcast_transactions()
                .await
                .unwrap()
                .into_iter()
                .map(|announcement| announcement.txid)
                .collect();
            assert!(unbroadcast.contains(&parent.txid()));
            assert!(unbroadcast.contains(&child.txid()));

            let duplicate = chain
                .handle
                .submit_package(vec![parent, child], 0, false, 7)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(duplicate.package_msg(), "success");
            assert!(duplicate.accepted_txids().is_empty());
            assert!(announcements.try_recv().is_err());
            assert_eq!(published.take(), None);

            let (existing_raw, existing_hash) = encoded_and_hash(&existing_parent);
            assert_eq!(
                chain
                    .handle
                    .accept_transaction(existing_parent.clone(), 7)
                    .await
                    .unwrap(),
                Ok(())
            );
            assert_eq!(
                announcements.try_recv().unwrap().txid,
                existing_parent.txid()
            );
            assert!(announcements.try_recv().is_err());
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, existing_raw, 2))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, existing_hash, 2))
            );
            assert_eq!(published.take(), None);

            let (new_child_raw, new_child_hash) = encoded_and_hash(&new_child);
            let partial = chain
                .handle
                .submit_package(vec![existing_parent, new_child.clone()], 0, false, 7)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(partial.package_msg(), "success");
            assert_eq!(partial.accepted_txids(), &[new_child.txid()]);
            assert_eq!(announcements.try_recv().unwrap().txid, new_child.txid());
            assert!(announcements.try_recv().is_err());
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, new_child_raw, 3))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, new_child_hash, 3))
            );
            assert_eq!(published.take(), None);

            let unbroadcast_after: Vec<_> = chain
                .handle
                .unbroadcast_transactions()
                .await
                .unwrap()
                .into_iter()
                .map(|announcement| announcement.txid)
                .collect();
            assert!(!unbroadcast_after.contains(&new_child.txid()));

            let truc_parent = crate::transaction::Transaction::new(
                3,
                vec![crate::transaction::TxIn {
                    previous_output: coin(2),
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                }],
                vec![
                    output(COIN_VALUE / 2 - 1_000),
                    output(COIN_VALUE / 2 - 1_000),
                ],
                0,
            )
            .unwrap();
            let (truc_parent_raw, truc_parent_hash) = encoded_and_hash(&truc_parent);
            assert_eq!(
                chain
                    .handle
                    .accept_transaction(truc_parent.clone(), 7)
                    .await
                    .unwrap(),
                Ok(())
            );
            assert_eq!(announcements.try_recv().unwrap().txid, truc_parent.txid());
            assert!(announcements.try_recv().is_err());
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, truc_parent_raw, 4))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, truc_parent_hash, 4))
            );
            assert_eq!(published.take(), None);

            let evicted_sibling = crate::transaction::Transaction::new(
                3,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: truc_parent.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                }],
                vec![output(COIN_VALUE / 2 - 3_000)],
                0,
            )
            .unwrap();
            let winner_sibling = crate::transaction::Transaction::new(
                3,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: truc_parent.txid(),
                        vout: 1,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                }],
                vec![output(COIN_VALUE / 2 - 11_000)],
                0,
            )
            .unwrap();
            let (evicted_raw, evicted_hash) = encoded_and_hash(&evicted_sibling);
            let (winner_raw, winner_hash) = encoded_and_hash(&winner_sibling);
            let invalid_siblings = chain
                .handle
                .submit_package(
                    vec![evicted_sibling.clone(), winner_sibling.clone()],
                    0,
                    true,
                    7,
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                invalid_siblings.package_msg(),
                "package-not-child-with-parents"
            );
            assert!(invalid_siblings.accepted_txids().is_empty());
            assert!(announcements.try_recv().is_err());
            assert_eq!(published.take(), None);

            let first_sibling = chain
                .handle
                .submit_package(vec![evicted_sibling.clone()], 0, true, 7)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(first_sibling.package_msg(), "success");
            assert_eq!(first_sibling.accepted_txids(), &[evicted_sibling.txid()]);
            assert_eq!(
                announcements.try_recv().unwrap().txid,
                evicted_sibling.txid()
            );
            assert!(announcements.try_recv().is_err());
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, evicted_raw, 5))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, evicted_hash, 5))
            );
            assert_eq!(published.take(), None);

            let replaced = chain
                .handle
                .submit_package(vec![winner_sibling.clone()], 0, true, 7)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(replaced.package_msg(), "success");
            assert_eq!(replaced.accepted_txids(), &[winner_sibling.txid()]);
            assert_eq!(
                announcements.try_recv().unwrap().txid,
                winner_sibling.txid()
            );
            assert!(announcements.try_recv().is_err());
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::RawTx, winner_raw, 6))
            );
            assert_eq!(
                published.take(),
                Some((crate::zmq::Topic::HashTx, winner_hash, 6))
            );
            assert_eq!(published.take(), None);

            let unbroadcast_evicted: Vec<_> = chain
                .handle
                .unbroadcast_transactions()
                .await
                .unwrap()
                .into_iter()
                .map(|announcement| announcement.txid)
                .collect();
            assert!(!unbroadcast_evicted.contains(&evicted_sibling.txid()));
            assert!(unbroadcast_evicted.contains(&winner_sibling.txid()));
        });
    }

    #[test]
    fn zmq_sequence_waits_for_checkpoint_and_tracks_mempool_events() {
        fn sequence_block(hash: bitcoin_hashes::sha256d::Hash, label: u8) -> Vec<u8> {
            let mut body = hash.to_byte_array().to_vec();
            body.reverse();
            body.push(label);
            body
        }

        fn sequence_mempool(
            txid: bitcoin_hashes::sha256d::Hash,
            label: u8,
            mempool_seq: u64,
        ) -> Vec<u8> {
            let mut body = txid.to_byte_array().to_vec();
            body.reverse();
            body.push(label);
            body.extend_from_slice(&mempool_seq.to_le_bytes());
            body
        }

        let mut sim = SimOwner::before_first_compaction();
        block_on(async {
            let (sender, mut published) =
                crate::zmq::test_support::channel_with_topics(&[crate::zmq::Topic::Sequence], || 0);
            sim.handle.attach_zmq(sender).await.unwrap();
            sim.storage.fail_next(
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Sync,
            );
            let failed = sim.start_connect(sim.next_height).await;
            assert!(matches!(
                failed.await.unwrap(),
                super::NodeConnectBlocksOutcome::Storage { .. }
            ));
            assert_eq!(published.take(), None);

            let paused = sim.storage.pause_next(
                crate::storage::FileId::BlockSegment(0),
                crate::storage::Operation::Sync,
            );
            let outcome = sim.start_connect(sim.next_height).await;
            let held = paused.wait();
            assert_eq!(published.take(), None);
            drop(held);
            assert_connected(&outcome.await.unwrap(), sim.next_height);

            let block = &sim.blocks[sim.next_height - 1];
            assert_eq!(
                published.take(),
                Some((
                    crate::zmq::Topic::Sequence,
                    sequence_block(block.header.hash(), b'C'),
                    0,
                ))
            );
            assert_eq!(published.take(), None);
            sim.shutdown().await.unwrap();
        });

        let ok_transactions: Vec<_> = crate::fixtures::mempool_accept::TRANSACTIONS
            .iter()
            .filter(|(_, _, expected)| *expected == "ok")
            .take(3)
            .collect();
        assert_eq!(ok_transactions.len(), 3);

        let chain = crate::mempool_accept::support::core_chain();
        let chain = super::test_support::TestChain::from_inner(chain);
        block_on(async {
            let (ibd_sender, mut ibd_published) = crate::zmq::test_support::channel_with_topics(
                &[crate::zmq::Topic::Sequence],
                || u64::MAX,
            );
            chain.handle.attach_zmq(ibd_sender).await.unwrap();
            let tx = crate::fixtures::transaction(ok_transactions[0].1);
            assert_eq!(
                chain.handle.accept_transaction(tx, 7).await.unwrap(),
                Ok(())
            );
            assert_eq!(ibd_published.take(), None);
        });

        let chain = crate::mempool_accept::support::core_chain();
        let chain = super::test_support::TestChain::from_inner(chain);
        block_on(async {
            let (sender, mut published) =
                crate::zmq::test_support::channel_with_topics(&[crate::zmq::Topic::Sequence], || 0);
            chain.handle.attach_zmq(sender).await.unwrap();

            let first_tx = crate::fixtures::transaction(ok_transactions[0].1);
            let first_txid = first_tx.txid();
            assert_eq!(
                chain.handle.accept_transaction(first_tx, 7).await.unwrap(),
                Ok(())
            );
            assert_eq!(
                published.take(),
                Some((
                    crate::zmq::Topic::Sequence,
                    sequence_mempool(first_txid, b'A', 1),
                    0,
                ))
            );
            assert_eq!(published.take(), None);

            let second_tx = crate::fixtures::transaction(ok_transactions[1].1);
            let second_txid = second_tx.txid();
            assert_eq!(
                chain
                    .handle
                    .send_transaction(second_tx, 0, 7)
                    .await
                    .unwrap(),
                Ok(crate::mempool_accept::Sent::Accepted)
            );
            assert_eq!(
                published.take(),
                Some((
                    crate::zmq::Topic::Sequence,
                    sequence_mempool(second_txid, b'A', 2),
                    1,
                ))
            );
            assert_eq!(published.take(), None);

            let third_tx = crate::fixtures::transaction(ok_transactions[2].1);
            let third_txid = third_tx.txid();
            let package = chain
                .handle
                .submit_package(vec![third_tx], 0, false, 7)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(package.accepted_txids(), &[third_txid]);
            assert_eq!(
                published.take(),
                Some((
                    crate::zmq::Topic::Sequence,
                    sequence_mempool(third_txid, b'A', 3),
                    2,
                ))
            );
            assert_eq!(published.take(), None);
        });
    }

    #[test]
    fn indexes_run_during_a_checkpoint_and_rewind_when_it_fails() {
        for fails in [false, true] {
            let mut sim = SimOwner::before_first_compaction();
            block_on(async {
                let config = crate::index::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                    electrumindex: true,
                };
                let heights = |height| crate::chain::ActiveIndexHeights {
                    blockfilter: Some(height),
                    txpos: Some(height),
                    txid: Some(height),
                    electrum: Some(height),
                };
                let mut runner = crate::index::IndexRunner::open_handle(sim.handle.clone(), config)
                    .await
                    .unwrap();
                let committed_height = sim.next_height - 1;
                let paused = sim.storage.pause_next(
                    crate::storage::FileId::BlockSegment(0),
                    crate::storage::Operation::Sync,
                );
                let outcome = sim.start_connect(sim.next_height).await;
                let held = paused.wait();
                runner.run_all_to_height(config, sim.next_height).await;
                let during = sim.handle.snapshot();
                assert_eq!(during.block_count(), committed_height);
                assert_eq!(during.indexes, heights(committed_height));
                if fails {
                    sim.storage.fail_next(
                        crate::storage::FileId::UtxoGrid,
                        crate::storage::Operation::Sync,
                    );
                }
                drop(held);
                let outcome = outcome.await.unwrap();
                if fails {
                    assert!(matches!(
                        outcome,
                        super::NodeConnectBlocksOutcome::Storage { .. }
                    ));
                    assert_eq!(sim.handle.snapshot().block_count(), committed_height);
                    runner.run_all_to_height(config, committed_height).await;
                    assert_eq!(sim.handle.snapshot().indexes, heights(committed_height));
                    let again = sim.start_connect(sim.next_height).await;
                    assert_connected(&again.await.unwrap(), sim.next_height);
                    runner.run_all_to_height(config, sim.next_height).await;
                } else {
                    assert_connected(&outcome, sim.next_height);
                }
                assert_eq!(sim.handle.snapshot().indexes, heights(sim.next_height));
                sim.shutdown().await.unwrap();
            });
        }
    }

    #[test]
    fn a_failed_checkpoint_commit_stops_connects_until_the_chain_reopens() {
        let mut sim = SimOwner::before_first_compaction();
        block_on(async {
            sim.storage.fail_next(
                crate::storage::FileId::Superblock,
                crate::storage::Operation::Write,
            );
            for _ in 0..2 {
                let outcome = sim.start_connect(sim.next_height).await;
                assert!(matches!(
                    outcome.await.unwrap(),
                    super::NodeConnectBlocksOutcome::Storage { .. }
                ));
            }
            assert!(sim.shutdown().await.is_err());
        });
        let reopened = reopened_after_power_loss(&sim.storage);
        assert_eq!(reopened.connected_height(), sim.next_height - 1);
    }

    #[test]
    fn a_failed_compaction_is_reported_and_keeps_the_connected_block() {
        for (file, operation, needs_reopen) in [
            (
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Sync,
                false,
            ),
            (
                crate::storage::FileId::Superblock,
                crate::storage::Operation::Write,
                true,
            ),
        ] {
            let mut sim = SimOwner::before_first_compaction();
            block_on(async {
                let mut compaction = sim.handle.watch_compaction();
                let (outcome, ()) = sim
                    .start_connect_at(StorageStage::Compaction, |storage| {
                        storage.fail_next(file, operation);
                    })
                    .await;
                assert_connected(&outcome.await.unwrap(), sim.next_height);
                let state = *compaction
                    .wait_for(|state| matches!(state, super::CompactionState::Failed(_)))
                    .await
                    .unwrap();
                let super::CompactionState::Failed(error) = state else {
                    unreachable!("the wait ends at a failure");
                };
                assert!(is_error_of(error, file));
                let next = sim.start_connect(sim.next_height + 1).await.await.unwrap();
                if needs_reopen {
                    assert!(matches!(
                        next,
                        super::NodeConnectBlocksOutcome::Storage { .. }
                    ));
                } else {
                    assert_connected(&next, sim.next_height + 1);
                }
                assert_eq!(sim.shutdown().await.is_err(), needs_reopen);
            });
            let reopened = reopened_after_power_loss(&sim.storage);
            assert_eq!(
                reopened.connected_height(),
                sim.next_height + usize::from(!needs_reopen)
            );
        }
    }

    #[test]
    #[ignore]
    fn benchmark_chain_reads_during_utxo_storage_work() {
        const NURSERY_BYTES: std::num::NonZeroUsize =
            std::num::NonZeroUsize::new(64 * 1024 * 1024).unwrap();
        const BLOCKS_COUNT: usize = 400;
        const OUTPUTS_PER_BLOCK: usize = 10_000;
        const READ_INTERVAL: std::time::Duration = std::time::Duration::from_millis(1);

        type Sample = (std::time::Instant, std::time::Duration);

        fn sample_reads(
            handle: &super::ChainHandle,
            hash: bitcoin_hashes::sha256d::Hash,
            stop: &std::sync::atomic::AtomicBool,
        ) -> Vec<Sample> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut samples = Vec::new();
                let mut reads = tokio::task::JoinSet::new();
                let mut ticks = tokio::time::interval(READ_INTERVAL);
                let mut kind = 0_usize;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    ticks.tick().await;
                    let handle = handle.clone();
                    kind = (kind + 1) % 4;
                    reads.spawn(async move {
                        let started = std::time::Instant::now();
                        match kind {
                            0 => drop(handle.block_hash(1).await.unwrap()),
                            1 => drop(handle.header_info(hash).await.unwrap()),
                            2 => drop(handle.block_read_plan(hash).await.unwrap()),
                            _ => {
                                let start = std::num::NonZeroUsize::MIN;
                                drop(handle.node_window_positions(start, 1_024).await.unwrap());
                            }
                        }
                        (started, started.elapsed())
                    });
                    while let Some(sample) = reads.try_join_next() {
                        samples.push(sample.unwrap());
                    }
                }
                while let Some(sample) = reads.join_next().await {
                    samples.push(sample.unwrap());
                }
                samples
            })
        }

        fn report(
            label: &str,
            samples: &[Sample],
            windows: &[(std::time::Instant, std::time::Instant)],
        ) {
            let mut latencies: Vec<_> = samples
                .iter()
                .filter(|(started, _)| {
                    windows
                        .iter()
                        .any(|(start, end)| start <= started && started <= end)
                })
                .map(|&(_, latency)| latency)
                .collect();
            latencies.sort_unstable();
            let total: std::time::Duration = windows
                .iter()
                .map(|(start, end)| end.duration_since(*start))
                .sum();
            assert!(!latencies.is_empty());
            let at = |percent: usize| latencies[(latencies.len() - 1) * percent / 100];
            eprintln!(
                "{label}: {} windows, {total:.0?}, {} reads: p50 {:.3?}, p99 {:.3?}, max {:.3?}",
                windows.len(),
                latencies.len(),
                at(50),
                at(99),
                at(100)
            );
        }

        let dir = temp_dir("benchmark-utxo-storage-work");
        let blocks = build_regtest_chain(BLOCKS_COUNT, 17, OUTPUTS_PER_BLOCK);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers[BLOCKS_COUNT - 1].time) + 10;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, handle) = super::ChainOwner::open_with_nursery_bytes(
                crate::chainparams::Network::Regtest,
                dir.clone(),
                clock,
                NURSERY_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();
            handle
                .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                .await
                .unwrap()
                .unwrap();
            let mut checked_blocks = Vec::with_capacity(BLOCKS_COUNT);
            for (index, block) in blocks.iter().enumerate() {
                let height = std::num::NonZeroUsize::new(index + 1).unwrap();
                let position = handle.block_position(height).await.unwrap().unwrap();
                checked_blocks.push(check_block_at(block, position));
            }
            drop(blocks);

            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let reader = {
                let handle = handle.clone();
                let stop = std::sync::Arc::clone(&stop);
                let hash = headers[0].hash();
                std::thread::spawn(move || sample_reads(&handle, hash, &stop))
            };
            let mut flushes = Vec::new();
            let mut compactions = Vec::new();
            for block in checked_blocks {
                let before = handle.snapshot().forest();
                let start = std::time::Instant::now();
                let outcome = handle
                    .start_node_connect_blocks(Box::new(block), Vec::new())
                    .await
                    .unwrap();
                assert!(matches!(
                    outcome.await.unwrap(),
                    super::NodeConnectBlocksOutcome::Connected { .. }
                ));
                handle
                    .restart_if_below(crate::pow::Work::ZERO)
                    .await
                    .unwrap()
                    .unwrap();
                let end = std::time::Instant::now();
                let after = handle.snapshot().forest();
                if after.counters.compaction_bytes_total > before.counters.compaction_bytes_total {
                    compactions.push((start, end));
                } else if after.counters.flushes_total > before.counters.flushes_total {
                    flushes.push((start, end));
                }
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let samples = reader.join().unwrap();
            report("flush", &samples, &flushes);
            report("flush and compaction", &samples, &compactions);
            owner.shutdown().await.unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_prune_events_emits_only_when_prune_height_advances() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut prev = genesis;
        let total_blocks = crate::storage::PRUNE_KEEP_BLOCKS + 10;
        let mut blocks = Vec::with_capacity(total_blocks);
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
                bits: genesis.bits,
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
        let clock = u64::from(prev.time) + 1_000;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            crate::chain::Chain::open_with_storage(regtest, Box::new(shared), clock).unwrap();
        chain.set_segment_sectors_max_for_test(1);
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (index, block) in blocks.iter().enumerate() {
            let height = std::num::NonZeroUsize::new(index + 1).unwrap();
            let pos = chain.block_position(height).unwrap();
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let checked = crate::block::CheckedBlock::decode_raw(pos, &raw).unwrap();
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        chain.checkpoint_utxo_for_test().unwrap();
        chain.set_prune_mode_for_test(crate::chain::PruneMode::Manual);

        let chain = super::test_support::TestChain::from_chain(chain);
        let mut rx = chain.handle.watch_prune_events();

        let none_height = chain
            .block_on(chain.handle.prune_blockchain(0))
            .unwrap()
            .unwrap();
        assert_eq!(none_height, 0);
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));

        let pruned_height = chain
            .block_on(chain.handle.prune_blockchain(6))
            .unwrap()
            .unwrap();
        assert!(pruned_height > 0);
        let snapshot = chain.handle.snapshot();
        assert_eq!(
            rx.try_recv().unwrap(),
            crate::chain::PruneEvent {
                mode: crate::chain::PruneTrigger::Manual,
                prune_height: std::num::NonZeroU64::new(pruned_height).unwrap(),
                size_on_disk_bytes: snapshot.size_on_disk(),
            }
        );

        let same_height = chain
            .block_on(chain.handle.prune_blockchain(pruned_height))
            .unwrap()
            .unwrap();
        assert_eq!(same_height, pruned_height);
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
    }
}

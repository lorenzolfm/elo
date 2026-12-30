pub(crate) const BATCH_BLOCKS_MAX: usize = 64;

const INDEX_WORKERS_MAX: usize = 8;

pub const INDEX_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const _: () = assert!(!INDEX_PROGRESS_INTERVAL.is_zero());
const _: () = assert!(INDEX_WORKERS_MAX >= 1);
const _: () = assert!(INDEX_WORKERS_MAX <= BATCH_BLOCKS_MAX);

fn default_index_worker_count() -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let count = cpus.clamp(1, INDEX_WORKERS_MAX);
    assert!(count >= 1);
    assert!(count <= INDEX_WORKERS_MAX);
    count
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexName {
    BlockFilter,
    Txpos,
    Txid,
    Electrum,
}

impl IndexName {
    pub const COUNT: usize = 4;

    pub const ALL: [IndexName; IndexName::COUNT] = [
        IndexName::BlockFilter,
        IndexName::Txpos,
        IndexName::Txid,
        IndexName::Electrum,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            IndexName::BlockFilter => "blockfilter",
            IndexName::Txpos => "txpos",
            IndexName::Txid => "txid",
            IndexName::Electrum => "electrum",
        }
    }

    fn buffer_is_empty(self, store: &crate::storage::HeaderStore) -> bool {
        match self {
            Self::BlockFilter => store.filter_buffer_is_empty(),
            Self::Txpos => store.txpos_buffer_is_empty(),
            Self::Txid => store.txid_buffer_is_empty(),
            Self::Electrum => store.electrum_buffer_is_empty(),
        }
    }

    fn tip_flush(self) -> Option<TipFlush> {
        match self {
            Self::BlockFilter => Some(IndexFlush::run::<BlockFilterBackend>),
            Self::Txpos => Some(IndexFlush::run::<TxposBackend>),
            Self::Txid | Self::Electrum => None,
        }
    }

    pub(crate) const fn slot(self) -> usize {
        match self {
            IndexName::BlockFilter => 0,
            IndexName::Txpos => 1,
            IndexName::Txid => 2,
            IndexName::Electrum => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcIndex {
    TxIndex,
    BasicBlockFilter,
    ElectrumIndex,
}

impl RpcIndex {
    pub const COUNT: usize = 3;

    pub const ALL: [RpcIndex; RpcIndex::COUNT] = [
        RpcIndex::TxIndex,
        RpcIndex::BasicBlockFilter,
        RpcIndex::ElectrumIndex,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            RpcIndex::TxIndex => "txindex",
            RpcIndex::BasicBlockFilter => "basic block filter index",
            RpcIndex::ElectrumIndex => "electrumindex",
        }
    }

    pub fn from_name(name: &str) -> Option<RpcIndex> {
        Self::ALL.into_iter().find(|index| index.name() == name)
    }

    pub const fn is_enabled(self, config: IndexConfig) -> bool {
        assert!(config.txindex || !config.electrumindex);
        match self {
            RpcIndex::TxIndex => config.txindex,
            RpcIndex::BasicBlockFilter => config.blockfilterindex,
            RpcIndex::ElectrumIndex => config.electrumindex,
        }
    }

    const fn slot(self) -> usize {
        match self {
            RpcIndex::TxIndex => 0,
            RpcIndex::BasicBlockFilter => 1,
            RpcIndex::ElectrumIndex => 2,
        }
    }
}

const _: () = {
    let mut left = 0usize;
    while left < RpcIndex::COUNT {
        let left_index = RpcIndex::ALL[left];
        assert!(left_index.slot() == left);
        let left_bytes = left_index.name().as_bytes();
        assert!(!left_bytes.is_empty());
        let mut right = left + 1;
        while right < RpcIndex::COUNT {
            let right_bytes = RpcIndex::ALL[right].name().as_bytes();
            let mut same = left_bytes.len() == right_bytes.len();
            let mut byte_index = 0usize;
            while same && byte_index < left_bytes.len() {
                same = left_bytes[byte_index] == right_bytes[byte_index];
                byte_index += 1;
            }
            assert!(!same);
            right += 1;
        }
        left += 1;
    }
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexProgress {
    pub name: IndexName,
    pub height: usize,
    pub rewound: bool,
}

#[derive(Default)]
pub struct IndexProgressThrottle {
    last: [Option<tokio::time::Instant>; IndexName::COUNT],
}

impl IndexProgressThrottle {
    pub fn should_emit(
        &mut self,
        progress: IndexProgress,
        tip_height: usize,
        now: tokio::time::Instant,
    ) -> bool {
        let slot = &mut self.last[progress.name.slot()];
        let emit = progress.rewound
            || progress.height >= tip_height
            || slot.is_none_or(|last_time| {
                now.saturating_duration_since(last_time) >= INDEX_PROGRESS_INTERVAL
            });
        if emit {
            *slot = Some(now);
        }
        emit
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IndexErrorKind {
    ChainClosed,
    AlreadyRunning,
    NoStore,
    Storage(crate::storage::StorageError),
    CorruptBlockMeta {
        start_height: usize,
        end_height: usize,
    },
    CorruptBlock {
        height: usize,
    },
    CorruptUndo {
        height: usize,
        error: crate::undo::UndoError,
    },
    CorruptFilterMeta {
        height: usize,
    },
    CorruptFilter {
        height: usize,
    },
    CorruptTxposMeta {
        height: usize,
    },
    CorruptTxpos {
        tx_num: u64,
    },
    CorruptTxidMeta {
        height: usize,
    },
    CorruptTxid,
    CorruptElectrumMeta {
        height: usize,
    },
    CorruptElectrum,
    ScriptHistoryTooLong {
        candidates_max: usize,
    },
    ChangedDuringRead,
    ReadTaskFailed,
    BatchTaskFailed,
    PrunedBlocks {
        index: IndexName,
        tip_height: usize,
        prune_height: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilterReadFailure {
    Corrupt(IndexError),
    Io(crate::storage::StorageError),
    ChangedDuringRead,
    Shutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexError(IndexErrorKind);

impl IndexError {
    pub const fn is_storage(self) -> bool {
        matches!(self.0, IndexErrorKind::Storage(_))
    }

    pub(crate) const fn is_script_history_too_long(self) -> bool {
        matches!(self.0, IndexErrorKind::ScriptHistoryTooLong { .. })
    }

    pub(crate) const fn is_corrupt(self) -> bool {
        match self.0 {
            IndexErrorKind::CorruptBlockMeta { .. }
            | IndexErrorKind::CorruptBlock { .. }
            | IndexErrorKind::CorruptUndo { .. }
            | IndexErrorKind::CorruptFilterMeta { .. }
            | IndexErrorKind::CorruptFilter { .. }
            | IndexErrorKind::CorruptTxposMeta { .. }
            | IndexErrorKind::CorruptTxpos { .. }
            | IndexErrorKind::CorruptTxidMeta { .. }
            | IndexErrorKind::CorruptTxid
            | IndexErrorKind::CorruptElectrumMeta { .. }
            | IndexErrorKind::CorruptElectrum => true,
            IndexErrorKind::ChainClosed
            | IndexErrorKind::AlreadyRunning
            | IndexErrorKind::NoStore
            | IndexErrorKind::Storage(_)
            | IndexErrorKind::ScriptHistoryTooLong { .. }
            | IndexErrorKind::ChangedDuringRead
            | IndexErrorKind::ReadTaskFailed
            | IndexErrorKind::BatchTaskFailed
            | IndexErrorKind::PrunedBlocks { .. } => false,
        }
    }

    pub(crate) fn classify_filter_read(self) -> FilterReadFailure {
        match self.0 {
            IndexErrorKind::CorruptFilterMeta { .. } | IndexErrorKind::CorruptFilter { .. } => {
                FilterReadFailure::Corrupt(self)
            }
            IndexErrorKind::Storage(error) => FilterReadFailure::Io(error),
            IndexErrorKind::ChangedDuringRead => FilterReadFailure::ChangedDuringRead,
            IndexErrorKind::ChainClosed | IndexErrorKind::ReadTaskFailed => {
                FilterReadFailure::Shutdown
            }
            IndexErrorKind::AlreadyRunning
            | IndexErrorKind::NoStore
            | IndexErrorKind::CorruptBlockMeta { .. }
            | IndexErrorKind::CorruptBlock { .. }
            | IndexErrorKind::CorruptUndo { .. }
            | IndexErrorKind::CorruptTxposMeta { .. }
            | IndexErrorKind::CorruptTxpos { .. }
            | IndexErrorKind::CorruptTxidMeta { .. }
            | IndexErrorKind::CorruptTxid
            | IndexErrorKind::CorruptElectrumMeta { .. }
            | IndexErrorKind::CorruptElectrum
            | IndexErrorKind::ScriptHistoryTooLong { .. }
            | IndexErrorKind::BatchTaskFailed
            | IndexErrorKind::PrunedBlocks { .. } => {
                unreachable!("non-filter index error during filter read: {self}")
            }
        }
    }

    pub(crate) const fn new(kind: IndexErrorKind) -> IndexError {
        IndexError(kind)
    }

    #[cfg(test)]
    pub(crate) const fn kind(self) -> IndexErrorKind {
        self.0
    }
}

impl std::fmt::Display for IndexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            IndexErrorKind::ChainClosed => write!(f, "chain owner thread is not running"),
            IndexErrorKind::AlreadyRunning => write!(f, "index runner already active"),
            IndexErrorKind::NoStore => write!(f, "index requires persistent storage"),
            IndexErrorKind::Storage(error) => write!(f, "{error}"),
            IndexErrorKind::CorruptBlockMeta {
                start_height,
                end_height,
            } => {
                write!(
                    f,
                    "corrupt block metadata while reading heights {start_height}..={end_height}"
                )
            }
            IndexErrorKind::CorruptBlock { height } => {
                write!(f, "stored block at height {height} is corrupt")
            }
            IndexErrorKind::CorruptUndo { height, error } => {
                write!(f, "stored undo at height {height} is corrupt: {error}")
            }
            IndexErrorKind::CorruptFilterMeta { height } => {
                write!(f, "stored filter metadata at height {height} is corrupt")
            }
            IndexErrorKind::CorruptFilter { height } => {
                write!(f, "stored filter at height {height} is corrupt")
            }
            IndexErrorKind::CorruptTxposMeta { height } => {
                write!(f, "stored txpos metadata at height {height} is corrupt")
            }
            IndexErrorKind::CorruptTxpos { tx_num } => {
                write!(f, "stored txpos entry for transaction {tx_num} is corrupt")
            }
            IndexErrorKind::CorruptTxidMeta { height } => {
                write!(f, "stored txid metadata at height {height} is corrupt")
            }
            IndexErrorKind::CorruptTxid => write!(f, "stored txid index is corrupt"),
            IndexErrorKind::CorruptElectrumMeta { height } => {
                write!(f, "stored electrum metadata at height {height} is corrupt")
            }
            IndexErrorKind::CorruptElectrum => write!(f, "stored electrum index is corrupt"),
            IndexErrorKind::ScriptHistoryTooLong { candidates_max } => {
                write!(
                    f,
                    "script history has more than {candidates_max} transactions"
                )
            }
            IndexErrorKind::ChangedDuringRead => {
                write!(f, "index changed during the read, try again")
            }
            IndexErrorKind::ReadTaskFailed => write!(f, "index read task failed"),
            IndexErrorKind::BatchTaskFailed => write!(f, "index batch task failed"),
            IndexErrorKind::PrunedBlocks {
                index,
                tip_height,
                prune_height,
            } => write!(
                f,
                "cannot build {} from height {tip_height}: blocks up to height {prune_height} are pruned",
                index.name()
            ),
        }
    }
}

impl std::error::Error for IndexError {}

impl From<crate::storage::StorageError> for IndexError {
    fn from(error: crate::storage::StorageError) -> IndexError {
        IndexError(IndexErrorKind::Storage(error))
    }
}

#[derive(Debug)]
pub enum RunError {
    Index(IndexError),
    Stdout(std::io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredFilter {
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) filter_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) filter_header: bitcoin_hashes::sha256d::Hash,
    pub(crate) bytes: Vec<u8>,
}

impl StoredFilter {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn block_hash_display(&self) -> impl std::fmt::Display {
        crate::chain::hash_display(self.block_hash)
    }

    pub fn filter_header_display(&self) -> impl std::fmt::Display {
        crate::chain::hash_display(self.filter_header)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredTransaction {
    pub(crate) txid: bitcoin_hashes::sha256d::Hash,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) block_height: usize,
    pub(crate) bytes: Vec<u8>,
}

impl StoredTransaction {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn block_height(&self) -> usize {
        self.block_height
    }

    pub fn block_hash_display(&self) -> impl std::fmt::Display {
        crate::chain::hash_display(self.block_hash)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexConfig {
    pub blockfilterindex: bool,
    pub txindex: bool,
    pub electrumindex: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndexHeights {
    pub blockfilter: Option<usize>,
    pub transactions: Option<TransactionIndexHeights>,
    pub electrum: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionIndexHeights {
    pub txpos: usize,
    pub txid: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConsumerTip {
    pub(crate) height: usize,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockInput {
    TxSpans,
    Txids,
    Filter,
    Electrum,
}

#[derive(Debug)]
pub(crate) struct ConnectedBlock<'a> {
    height: std::num::NonZeroUsize,
    block_hash: bitcoin_hashes::sha256d::Hash,
    tx_spans: Vec<(u32, u32)>,
    txids: Option<Vec<bitcoin_hashes::sha256d::Hash>>,
    undo: Option<UndoInputs<'a>>,
}

#[derive(Debug)]
struct UndoInputs<'a> {
    decoded: crate::undo::DecodedUndo,
    output_scripts: Vec<&'a [u8]>,
    electrum: Option<ElectrumSpends>,
}

#[derive(Debug)]
struct ElectrumSpends {
    tx_output_ends: Vec<usize>,
    intra_block_spends: Vec<(usize, usize)>,
    inter_block_spends: Vec<(usize, crate::transaction::OutPoint)>,
}

impl ConnectedBlock<'_> {
    fn txids(&self) -> &[bitcoin_hashes::sha256d::Hash] {
        let Some(txids) = self.txids.as_deref() else {
            unreachable!("consumer requires txids");
        };
        txids
    }

    fn filter(&self) -> &UndoInputs<'_> {
        let Some(undo) = &self.undo else {
            unreachable!("consumer requires filter inputs");
        };
        undo
    }

    fn electrum(&self) -> (&UndoInputs<'_>, &ElectrumSpends) {
        let Some(undo) = &self.undo else {
            unreachable!("consumer requires electrum inputs");
        };
        let Some(electrum) = &undo.electrum else {
            unreachable!("consumer requires electrum spend inputs");
        };
        (undo, electrum)
    }
}

impl UndoInputs<'_> {
    fn build_filter(&self) -> crate::blockfilter::BasicFilter {
        crate::blockfilter::BasicFilter::from_output_scripts_and_decoded_undo(
            self.output_scripts.iter().copied(),
            &self.decoded,
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisconnectedBlock {
    pub(crate) height: std::num::NonZeroUsize,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepOutcome {
    Idle,
    Advanced { height: usize },
    Rewound { height: usize },
}

pub(crate) struct PreparedConsumerBlock(Box<dyn std::any::Any + Send>);

pub(crate) type PrepareConnectFn = fn(&ConnectedBlock<'_>) -> PreparedConsumerBlock;

pub(crate) trait IndexConsumer: Send + Sync {
    fn name(&self) -> IndexName;

    fn input(&self) -> BlockInput;

    fn committed_tip(&self) -> Option<ConsumerTip>;

    fn block_hash_at(
        &self,
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<Option<bitcoin_hashes::sha256d::Hash>, IndexError>;

    fn corrupt_meta_error(&self, height: usize) -> IndexError;

    fn on_genesis(&mut self, network: crate::chainparams::Network) -> Result<(), IndexError>;

    fn prepare_connect_fn(&self) -> PrepareConnectFn;

    fn finalize_connect(
        &mut self,
        height: std::num::NonZeroUsize,
        block_hash: bitcoin_hashes::sha256d::Hash,
        prepared: PreparedConsumerBlock,
    );

    fn on_disconnect(&mut self, block: DisconnectedBlock) -> Result<(), IndexError>;

    fn commit(
        &mut self,
        store: &crate::chain::SharedHeaderStore,
        reorg_epoch: u64,
    ) -> Result<bool, IndexError>;

    fn rollback(&mut self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CommittedState<S> {
    tip: ConsumerTip,
    state: S,
}

pub(crate) struct PendingBlock<P> {
    block_hash: [u8; 32],
    payload: P,
}

pub(crate) struct PendingAppend<P, S> {
    start_height: usize,
    first: PendingBlock<P>,
    rest: Vec<PendingBlock<P>>,
    end_state: S,
}

impl<P, S> PendingAppend<P, S> {
    fn last(&self) -> &PendingBlock<P> {
        self.rest.last().unwrap_or(&self.first)
    }

    fn tip(&self) -> ConsumerTip {
        ConsumerTip {
            height: self.start_height + self.rest.len(),
            block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(self.last().block_hash),
        }
    }

    fn iter(&self) -> impl Iterator<Item = &PendingBlock<P>> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

enum PendingAction<P, S> {
    None,
    Append(PendingAppend<P, S>),
    Rewind { target_height: usize },
}

pub(crate) enum BeginAppendOutcome<S> {
    Committed,
    Prepare(S),
}

pub(crate) trait IndexBackend: Send + Sync {
    type State: Copy + Eq + std::fmt::Debug + Send + Sync;
    type Payload: Send + Sync;
    type PreparedBlock: Send + 'static;
    type FlushSnapshot: Send;
    type PreparedFlush: Send;

    const NAME: IndexName;
    const INITIAL_STATE: Self::State;
    const INPUT: BlockInput;

    fn committed_from_store(
        store: &crate::storage::HeaderStore,
    ) -> Option<CommittedState<Self::State>>;

    fn count(store: &crate::storage::HeaderStore) -> usize;

    fn meta_block_hash(
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<[u8; 32], crate::storage::ReadBlockError>;

    fn corrupt_meta_error(height: usize) -> IndexError;

    fn build_genesis(
        network: crate::chainparams::Network,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State);

    fn prepare_block(block: &ConnectedBlock<'_>) -> Self::PreparedBlock;

    fn finalize_block(
        prepared: Self::PreparedBlock,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State);

    fn begin_append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
    ) -> Result<BeginAppendOutcome<Self::FlushSnapshot>, crate::storage::StorageError>;

    fn begin_flush(
        store: &crate::storage::HeaderStore,
    ) -> Result<Option<Self::FlushSnapshot>, crate::storage::StorageError>;

    fn prepare_flush(
        snapshot: Self::FlushSnapshot,
    ) -> Result<Self::PreparedFlush, crate::storage::StorageError>;

    fn commit_prepared(
        store: &mut crate::storage::HeaderStore,
        prepared: Self::PreparedFlush,
    ) -> Result<(), crate::storage::StorageError>;

    fn truncate_to(
        store: &mut crate::storage::HeaderStore,
        target_count: usize,
    ) -> Result<(), crate::storage::StorageError>;
}

pub(crate) struct LaggingConsumer<B: IndexBackend> {
    committed: Option<CommittedState<B::State>>,
    pending: PendingAction<B::Payload, B::State>,
    _backend: std::marker::PhantomData<B>,
}

impl<B: IndexBackend> LaggingConsumer<B> {
    pub(crate) fn open(store: &crate::storage::HeaderStore) -> Self {
        LaggingConsumer {
            committed: B::committed_from_store(store),
            pending: PendingAction::None,
            _backend: std::marker::PhantomData,
        }
    }

    fn effective_tip(&self) -> Option<ConsumerTip> {
        match &self.pending {
            PendingAction::None => self.committed.map(|committed| committed.tip),
            PendingAction::Append(append) => Some(append.tip()),
            PendingAction::Rewind { .. } => {
                panic!("effective_tip called during pending rewind")
            }
        }
    }

    fn effective_state(&self) -> B::State {
        match &self.pending {
            PendingAction::None => self
                .committed
                .map_or(B::INITIAL_STATE, |committed| committed.state),
            PendingAction::Append(append) => append.end_state,
            PendingAction::Rewind { .. } => {
                panic!("effective_state called during pending rewind")
            }
        }
    }

    fn push_pending(
        &mut self,
        height: usize,
        block_hash: bitcoin_hashes::sha256d::Hash,
        payload: B::Payload,
        end_state: B::State,
    ) {
        assert!(!matches!(self.pending, PendingAction::Rewind { .. }));
        let block = PendingBlock {
            block_hash: *block_hash.as_byte_array(),
            payload,
        };
        if let PendingAction::Append(append) = &mut self.pending {
            assert_eq!(height, append.start_height + append.rest.len() + 1);
            append.rest.push(block);
            append.end_state = end_state;
        } else {
            self.pending = PendingAction::Append(PendingAppend {
                start_height: height,
                first: block,
                rest: Vec::new(),
                end_state,
            });
        }
    }
}

fn prepare_backend_block<B: IndexBackend>(block: &ConnectedBlock<'_>) -> PreparedConsumerBlock {
    PreparedConsumerBlock(Box::new(B::prepare_block(block)))
}

impl<B: IndexBackend> IndexConsumer for LaggingConsumer<B> {
    fn name(&self) -> IndexName {
        B::NAME
    }

    fn input(&self) -> BlockInput {
        B::INPUT
    }

    fn committed_tip(&self) -> Option<ConsumerTip> {
        self.committed.map(|committed| committed.tip)
    }

    fn block_hash_at(
        &self,
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<Option<bitcoin_hashes::sha256d::Hash>, IndexError> {
        if height >= B::count(store) {
            return Ok(None);
        }
        let block_hash = match B::meta_block_hash(store, height) {
            Ok(block_hash) => block_hash,
            Err(crate::storage::ReadBlockError::Io(error)) => {
                return Err(IndexError::new(IndexErrorKind::Storage(error)));
            }
            Err(crate::storage::ReadBlockError::Corrupt) => {
                return Err(B::corrupt_meta_error(height));
            }
        };
        Ok(Some(bitcoin_hashes::sha256d::Hash::from_byte_array(
            block_hash,
        )))
    }

    fn corrupt_meta_error(&self, height: usize) -> IndexError {
        B::corrupt_meta_error(height)
    }

    fn on_genesis(&mut self, network: crate::chainparams::Network) -> Result<(), IndexError> {
        assert_eq!(self.effective_tip(), None);
        let genesis_hash = network.genesis().hash();
        let (payload, end_state) = B::build_genesis(network, self.effective_state());
        self.push_pending(0, genesis_hash, payload, end_state);
        Ok(())
    }

    fn prepare_connect_fn(&self) -> PrepareConnectFn {
        prepare_backend_block::<B>
    }

    fn finalize_connect(
        &mut self,
        height: std::num::NonZeroUsize,
        block_hash: bitcoin_hashes::sha256d::Hash,
        prepared: PreparedConsumerBlock,
    ) {
        let Some(prev) = self.effective_tip() else {
            unreachable!("on_genesis runs before finalize_connect");
        };
        let height = height.get();
        assert_eq!(height, prev.height + 1);
        let Ok(prepared) = prepared.0.downcast::<B::PreparedBlock>() else {
            unreachable!("prepared block matches consumer backend");
        };
        let (payload, end_state) = B::finalize_block(*prepared, self.effective_state());
        self.push_pending(height, block_hash, payload, end_state);
    }

    fn on_disconnect(&mut self, block: DisconnectedBlock) -> Result<(), IndexError> {
        assert!(!matches!(self.pending, PendingAction::Append(_)));
        let target_height = block.height.get() - 1;
        if let PendingAction::Rewind {
            target_height: current_target,
        } = &mut self.pending
        {
            assert_eq!(*current_target, block.height.get());
            *current_target = target_height;
        } else {
            let committed = self
                .committed
                .expect("on_disconnect requires committed tip");
            assert_eq!(committed.tip.height, block.height.get());
            assert_eq!(committed.tip.block_hash, block.block_hash);
            self.pending = PendingAction::Rewind { target_height };
        }
        Ok(())
    }

    fn commit(
        &mut self,
        store: &crate::chain::SharedHeaderStore,
        reorg_epoch: u64,
    ) -> Result<bool, IndexError> {
        let _writer = store.lock_index_writer();
        let action = std::mem::replace(&mut self.pending, PendingAction::None);
        match action {
            PendingAction::None => Ok(true),
            PendingAction::Append(append) => {
                let tip = append.tip();
                let end_state = append.end_state;
                let snapshot = {
                    let mut guard = crate::chain::lock_header_store(store);
                    if store_snapshot_stale(&guard, reorg_epoch) {
                        return Ok(false);
                    }
                    if self.committed != B::committed_from_store(&guard) {
                        return Err(IndexError::new(IndexErrorKind::AlreadyRunning));
                    }
                    let begin = B::begin_append(&mut guard, &append);
                    match begin {
                        Ok(BeginAppendOutcome::Committed) => {
                            self.committed = B::committed_from_store(&guard);
                            assert_eq!(B::count(&guard), tip.height + 1);
                            assert_eq!(
                                self.committed,
                                Some(CommittedState {
                                    tip,
                                    state: end_state,
                                })
                            );
                            return Ok(true);
                        }
                        Ok(BeginAppendOutcome::Prepare(snapshot)) => snapshot,
                        Err(error) => {
                            self.committed = B::committed_from_store(&guard);
                            return Err(error.into());
                        }
                    }
                };

                drop(append);
                let prepared = B::prepare_flush(snapshot)?;

                let mut guard = crate::chain::lock_header_store(store);
                if store_snapshot_stale(&guard, reorg_epoch) {
                    self.committed = B::committed_from_store(&guard);
                    return Ok(false);
                }
                let result = B::commit_prepared(&mut guard, prepared);
                self.committed = B::committed_from_store(&guard);
                result?;
                assert_eq!(B::count(&guard), tip.height + 1);
                assert_eq!(
                    self.committed,
                    Some(CommittedState {
                        tip,
                        state: end_state,
                    })
                );
                Ok(true)
            }
            PendingAction::Rewind { target_height } => {
                let mut guard = crate::chain::lock_header_store(store);
                if store_snapshot_stale(&guard, reorg_epoch) {
                    return Ok(false);
                }
                if self.committed != B::committed_from_store(&guard) {
                    return Err(IndexError::new(IndexErrorKind::AlreadyRunning));
                }
                let result = B::truncate_to(&mut guard, target_height + 1);
                self.committed = B::committed_from_store(&guard);
                result?;
                let committed = self.committed.expect("rewound store retains genesis tip");
                assert_eq!(committed.tip.height, target_height);
                Ok(true)
            }
        }
    }

    fn rollback(&mut self) {
        self.pending = PendingAction::None;
    }
}

pub(crate) struct BlockFilterBackend;

impl IndexBackend for BlockFilterBackend {
    type State = bitcoin_hashes::sha256d::Hash;
    type Payload = crate::storage::PendingFilter;
    type PreparedBlock = crate::blockfilter::BasicFilter;
    type FlushSnapshot = crate::storage::FilterFlushSnapshot;
    type PreparedFlush = crate::storage::PreparedFilterFlush;

    const NAME: IndexName = IndexName::BlockFilter;
    const INITIAL_STATE: Self::State = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
    const INPUT: BlockInput = BlockInput::Filter;

    fn committed_from_store(
        store: &crate::storage::HeaderStore,
    ) -> Option<CommittedState<Self::State>> {
        store.filter_tip().map(|tip| CommittedState {
            tip: ConsumerTip {
                height: tip.height,
                block_hash: tip.block_hash,
            },
            state: tip.filter_header,
        })
    }

    fn count(store: &crate::storage::HeaderStore) -> usize {
        store.filter_count()
    }

    fn meta_block_hash(
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<[u8; 32], crate::storage::ReadBlockError> {
        store.filter_meta(height).map(|meta| meta.block_hash)
    }

    fn corrupt_meta_error(height: usize) -> IndexError {
        IndexError::new(IndexErrorKind::CorruptFilterMeta { height })
    }

    fn build_genesis(
        network: crate::chainparams::Network,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State) {
        let genesis_hash = network.genesis().hash();
        let filter = crate::blockfilter::BasicFilter::from_elements(
            genesis_hash,
            [network.genesis_output_script()],
        );
        crate::storage::PendingFilter::new(filter, prev_state)
    }

    fn prepare_block(block: &ConnectedBlock<'_>) -> Self::PreparedBlock {
        let filter = block.filter().build_filter();
        assert_eq!(filter.block_hash(), block.block_hash);
        filter
    }

    fn finalize_block(
        prepared: Self::PreparedBlock,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State) {
        crate::storage::PendingFilter::new(prepared, prev_state)
    }

    fn begin_append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
    ) -> Result<BeginAppendOutcome<Self::FlushSnapshot>, crate::storage::StorageError> {
        let raw_records: Vec<crate::storage::FilterRecord<'_>> = append
            .iter()
            .map(|record| record.payload.record())
            .collect();
        match store.begin_append_filters(&raw_records)? {
            crate::storage::FilterAppendPhase::Buffered => Ok(BeginAppendOutcome::Committed),
            crate::storage::FilterAppendPhase::NeedsFlush(snapshot) => {
                Ok(BeginAppendOutcome::Prepare(*snapshot))
            }
        }
    }

    fn begin_flush(
        store: &crate::storage::HeaderStore,
    ) -> Result<Option<Self::FlushSnapshot>, crate::storage::StorageError> {
        store.begin_flush_filters()
    }

    fn prepare_flush(
        snapshot: Self::FlushSnapshot,
    ) -> Result<Self::PreparedFlush, crate::storage::StorageError> {
        crate::storage::HeaderStore::prepare_filter_flush(snapshot)
    }

    fn commit_prepared(
        store: &mut crate::storage::HeaderStore,
        prepared: Self::PreparedFlush,
    ) -> Result<(), crate::storage::StorageError> {
        store.commit_prepared_filters(prepared)
    }

    fn truncate_to(
        store: &mut crate::storage::HeaderStore,
        target_count: usize,
    ) -> Result<(), crate::storage::StorageError> {
        store.truncate_filters_to(target_count)
    }
}

pub(crate) struct TxposBackend;

impl IndexBackend for TxposBackend {
    type State = u64;
    type Payload = Vec<crate::txindex::TxPos>;
    type PreparedBlock = Vec<crate::txindex::TxPos>;
    type FlushSnapshot = crate::storage::TxposFlushSnapshot;
    type PreparedFlush = crate::storage::PreparedTxposFlush;

    const NAME: IndexName = IndexName::Txpos;
    const INITIAL_STATE: Self::State = 0;
    const INPUT: BlockInput = BlockInput::TxSpans;

    fn committed_from_store(
        store: &crate::storage::HeaderStore,
    ) -> Option<CommittedState<Self::State>> {
        store.txpos_tip().map(|tip| CommittedState {
            tip: ConsumerTip {
                height: tip.height,
                block_hash: tip.block_hash,
            },
            state: tip.tx_count,
        })
    }

    fn count(store: &crate::storage::HeaderStore) -> usize {
        store.txpos_count()
    }

    fn meta_block_hash(
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<[u8; 32], crate::storage::ReadBlockError> {
        store.txpos_meta(height).map(|meta| meta.block_hash)
    }

    fn corrupt_meta_error(height: usize) -> IndexError {
        IndexError::new(IndexErrorKind::CorruptTxposMeta { height })
    }

    fn build_genesis(
        network: crate::chainparams::Network,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State) {
        assert_eq!(prev_state, 0);
        let raw_genesis = network.genesis_block_bytes();
        let spans = crate::txindex::tx_spans_from_raw_block(&raw_genesis)
            .expect("network genesis block encodes one transaction");
        assert_eq!(spans.len(), 1);
        let (offset, len) = spans[0];
        let pos = crate::txindex::TxPos {
            block_height: 0,
            offset,
            len,
        };
        assert!(pos.is_valid());
        (vec![pos], 1)
    }

    fn prepare_block(block: &ConnectedBlock<'_>) -> Self::PreparedBlock {
        let height = block.height.get();
        let Ok(block_height) = u32::try_from(height) else {
            unreachable!("block height fits in u32");
        };
        let positions: Vec<crate::txindex::TxPos> = block
            .tx_spans
            .iter()
            .map(|&(offset, len)| crate::txindex::TxPos {
                block_height,
                offset,
                len,
            })
            .collect();
        assert!(!positions.is_empty());
        positions
    }

    fn finalize_block(
        prepared: Self::PreparedBlock,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State) {
        assert!(!prepared.is_empty());
        let Ok(tx_count) = u64::try_from(prepared.len()) else {
            unreachable!("tx count fits u64");
        };
        let Some(end_tx_count) = prev_state.checked_add(tx_count) else {
            unreachable!("txpos total fits u64");
        };
        assert!(end_tx_count <= crate::txindex::TX_NUM_COUNT_MAX);
        (prepared, end_tx_count)
    }

    fn begin_append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
    ) -> Result<BeginAppendOutcome<Self::FlushSnapshot>, crate::storage::StorageError> {
        let raw_records: Vec<crate::storage::TxposBlockRecord<'_>> = append
            .iter()
            .map(|record| crate::storage::TxposBlockRecord {
                block_hash: record.block_hash,
                positions: &record.payload,
            })
            .collect();
        match store.begin_append_txpos(&raw_records)? {
            crate::storage::TxposAppendPhase::Buffered => Ok(BeginAppendOutcome::Committed),
            crate::storage::TxposAppendPhase::NeedsFlush(snapshot) => {
                Ok(BeginAppendOutcome::Prepare(*snapshot))
            }
        }
    }

    fn begin_flush(
        store: &crate::storage::HeaderStore,
    ) -> Result<Option<Self::FlushSnapshot>, crate::storage::StorageError> {
        store.begin_flush_txpos()
    }

    fn prepare_flush(
        snapshot: Self::FlushSnapshot,
    ) -> Result<Self::PreparedFlush, crate::storage::StorageError> {
        crate::storage::HeaderStore::prepare_txpos_flush(snapshot)
    }

    fn commit_prepared(
        store: &mut crate::storage::HeaderStore,
        prepared: Self::PreparedFlush,
    ) -> Result<(), crate::storage::StorageError> {
        store.commit_prepared_txpos(prepared)
    }

    fn truncate_to(
        store: &mut crate::storage::HeaderStore,
        target_count: usize,
    ) -> Result<(), crate::storage::StorageError> {
        store.truncate_txpos_to(target_count)
    }
}

pub(crate) struct TxidBackend;

impl IndexBackend for TxidBackend {
    type State = u64;
    type Payload = Vec<crate::txindex::TxidKey>;
    type PreparedBlock = Vec<bitcoin_hashes::sha256d::Hash>;
    type FlushSnapshot = crate::storage::TxidFlushSnapshot;
    type PreparedFlush = crate::storage::PreparedTxidFlush;

    const NAME: IndexName = IndexName::Txid;
    const INITIAL_STATE: Self::State = 0;
    const INPUT: BlockInput = BlockInput::Txids;

    fn committed_from_store(
        store: &crate::storage::HeaderStore,
    ) -> Option<CommittedState<Self::State>> {
        store.txid_tip().map(|tip| CommittedState {
            tip: ConsumerTip {
                height: tip.height,
                block_hash: tip.block_hash,
            },
            state: tip.tx_count,
        })
    }

    fn count(store: &crate::storage::HeaderStore) -> usize {
        store.txid_count()
    }

    fn meta_block_hash(
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<[u8; 32], crate::storage::ReadBlockError> {
        store.txid_meta(height).map(|meta| meta.block_hash)
    }

    fn corrupt_meta_error(height: usize) -> IndexError {
        IndexError::new(IndexErrorKind::CorruptTxidMeta { height })
    }

    fn build_genesis(
        network: crate::chainparams::Network,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State) {
        assert_eq!(prev_state, 0);
        let genesis = network.genesis();
        let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(genesis.merkle_root);
        let tx_num = crate::txindex::TxNum::new(0).expect("tx_num 0 is valid");
        (vec![crate::txindex::TxidKey::from_txid(txid, tx_num)], 1)
    }

    fn prepare_block(block: &ConnectedBlock<'_>) -> Self::PreparedBlock {
        let txids = block.txids().to_vec();
        assert!(!txids.is_empty());
        txids
    }

    fn finalize_block(
        prepared: Self::PreparedBlock,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State) {
        assert!(!prepared.is_empty());
        let mut next_tx_num = prev_state;
        let mut keys = Vec::with_capacity(prepared.len());
        for txid in prepared {
            let Some(tx_num) = crate::txindex::TxNum::new(next_tx_num) else {
                unreachable!("connected transaction number fits in 40 bits");
            };
            keys.push(crate::txindex::TxidKey::from_txid(txid, tx_num));
            let Some(next) = next_tx_num.checked_add(1) else {
                unreachable!("transaction count fits in u64");
            };
            next_tx_num = next;
        }
        assert!(!keys.is_empty());
        assert!(next_tx_num <= crate::txindex::TX_NUM_COUNT_MAX);
        (keys, next_tx_num)
    }

    fn begin_append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
    ) -> Result<BeginAppendOutcome<Self::FlushSnapshot>, crate::storage::StorageError> {
        let raw_records: Vec<crate::storage::TxidBlockRecord<'_>> = append
            .iter()
            .map(|record| crate::storage::TxidBlockRecord {
                block_hash: record.block_hash,
                keys: &record.payload,
            })
            .collect();
        match store.begin_append_txid(&raw_records)? {
            crate::storage::TxidAppendPhase::Buffered => Ok(BeginAppendOutcome::Committed),
            crate::storage::TxidAppendPhase::NeedsFlush(snapshot) => {
                Ok(BeginAppendOutcome::Prepare(*snapshot))
            }
        }
    }

    fn begin_flush(
        store: &crate::storage::HeaderStore,
    ) -> Result<Option<Self::FlushSnapshot>, crate::storage::StorageError> {
        store.begin_flush_txid()
    }

    fn prepare_flush(
        snapshot: Self::FlushSnapshot,
    ) -> Result<Self::PreparedFlush, crate::storage::StorageError> {
        crate::storage::HeaderStore::prepare_txid_flush(snapshot)
    }

    fn commit_prepared(
        store: &mut crate::storage::HeaderStore,
        prepared: Self::PreparedFlush,
    ) -> Result<(), crate::storage::StorageError> {
        store.commit_prepared_txid(prepared)
    }

    fn truncate_to(
        store: &mut crate::storage::HeaderStore,
        target_count: usize,
    ) -> Result<(), crate::storage::StorageError> {
        store.truncate_txid_to(target_count)
    }
}

pub(crate) struct ElectrumBlockScripts {
    tx_count: usize,
    scripts: Vec<([u8; crate::txindex::TXID_PREFIX_BYTES], usize)>,
}

pub(crate) struct ElectrumBackend;

impl IndexBackend for ElectrumBackend {
    type State = u64;
    type Payload = (u64, Vec<crate::txindex::TxidKey>);
    type PreparedBlock = ElectrumBlockScripts;
    type FlushSnapshot = crate::storage::ElectrumFlushSnapshot;
    type PreparedFlush = crate::storage::PreparedElectrumFlush;

    const NAME: IndexName = IndexName::Electrum;
    const INITIAL_STATE: Self::State = 0;
    const INPUT: BlockInput = BlockInput::Electrum;

    fn committed_from_store(
        store: &crate::storage::HeaderStore,
    ) -> Option<CommittedState<Self::State>> {
        store.electrum_tip().map(|tip| CommittedState {
            tip: ConsumerTip {
                height: tip.height,
                block_hash: tip.block_hash,
            },
            state: tip.tx_count,
        })
    }

    fn count(store: &crate::storage::HeaderStore) -> usize {
        store.electrum_count()
    }

    fn meta_block_hash(
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<[u8; 32], crate::storage::ReadBlockError> {
        store.electrum_meta(height).map(|meta| meta.block_hash)
    }

    fn corrupt_meta_error(height: usize) -> IndexError {
        IndexError::new(IndexErrorKind::CorruptElectrumMeta { height })
    }

    fn build_genesis(
        network: crate::chainparams::Network,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State) {
        assert_eq!(prev_state, 0);
        let tx_num = crate::txindex::TxNum::new(0).expect("tx_num 0 is valid");
        let key =
            crate::txindex::TxidKey::from_script_pubkey(network.genesis_output_script(), tx_num);
        ((1, vec![key]), 1)
    }

    fn prepare_block(block: &ConnectedBlock<'_>) -> Self::PreparedBlock {
        let (undo_inputs, electrum) = block.electrum();
        let undo = &undo_inputs.decoded;
        assert_eq!(undo.block_hash(), block.block_hash);
        assert_eq!(electrum.tx_output_ends.len(), block.tx_spans.len());
        assert_eq!(electrum.inter_block_spends.len(), undo.spent.len());
        let script_prefix =
            |script: &[u8]| crate::txindex::script_hash_prefix(crate::txindex::script_hash(script));
        let mut scripts = Vec::with_capacity(
            undo_inputs.output_scripts.len() + electrum.intra_block_spends.len() + undo.spent.len(),
        );
        let mut output_start = 0usize;
        for (tx_index, &output_end) in electrum.tx_output_ends.iter().enumerate() {
            for &script in &undo_inputs.output_scripts[output_start..output_end] {
                scripts.push((script_prefix(script), tx_index));
            }
            output_start = output_end;
        }
        assert_eq!(output_start, undo_inputs.output_scripts.len());
        for &(tx_index, script_index) in &electrum.intra_block_spends {
            scripts.push((
                script_prefix(undo_inputs.output_scripts[script_index]),
                tx_index,
            ));
        }
        for (&(tx_index, expected_outpoint), (outpoint, coin)) in
            electrum.inter_block_spends.iter().zip(&undo.spent)
        {
            assert_eq!(outpoint.outpoint(), expected_outpoint);
            scripts.push((script_prefix(coin.script_pubkey().as_slice()), tx_index));
        }
        scripts.sort_unstable();
        scripts.dedup();
        assert!(!scripts.is_empty());
        ElectrumBlockScripts {
            tx_count: electrum.tx_output_ends.len(),
            scripts,
        }
    }

    fn finalize_block(
        prepared: Self::PreparedBlock,
        prev_state: Self::State,
    ) -> (Self::Payload, Self::State) {
        assert!(!prepared.scripts.is_empty());
        let Ok(tx_count) = u64::try_from(prepared.tx_count) else {
            unreachable!("block transaction count fits in u64");
        };
        let Some(next_tx_num) = prev_state.checked_add(tx_count) else {
            unreachable!("transaction count fits in u64");
        };
        assert!(next_tx_num <= crate::txindex::TX_NUM_COUNT_MAX);
        let keys = prepared
            .scripts
            .into_iter()
            .map(|(prefix, tx_index)| {
                assert!(tx_index < prepared.tx_count);
                let Some(tx_num) = u64::try_from(tx_index)
                    .ok()
                    .and_then(|tx_offset| prev_state.checked_add(tx_offset))
                    .and_then(crate::txindex::TxNum::new)
                else {
                    unreachable!("connected transaction number fits in 40 bits");
                };
                crate::txindex::TxidKey::new(prefix, tx_num)
            })
            .collect();
        ((tx_count, keys), next_tx_num)
    }

    fn begin_append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
    ) -> Result<BeginAppendOutcome<Self::FlushSnapshot>, crate::storage::StorageError> {
        let raw_records: Vec<crate::storage::ElectrumBlockRecord<'_>> = append
            .iter()
            .map(|record| crate::storage::ElectrumBlockRecord {
                block_hash: record.block_hash,
                tx_count: record.payload.0,
                keys: &record.payload.1,
            })
            .collect();
        match store.begin_append_electrum(&raw_records)? {
            crate::storage::ElectrumAppendPhase::Buffered => Ok(BeginAppendOutcome::Committed),
            crate::storage::ElectrumAppendPhase::NeedsFlush(snapshot) => {
                Ok(BeginAppendOutcome::Prepare(*snapshot))
            }
        }
    }

    fn begin_flush(
        store: &crate::storage::HeaderStore,
    ) -> Result<Option<Self::FlushSnapshot>, crate::storage::StorageError> {
        store.begin_flush_electrum()
    }

    fn prepare_flush(
        snapshot: Self::FlushSnapshot,
    ) -> Result<Self::PreparedFlush, crate::storage::StorageError> {
        crate::storage::HeaderStore::prepare_electrum_flush(snapshot)
    }

    fn commit_prepared(
        store: &mut crate::storage::HeaderStore,
        prepared: Self::PreparedFlush,
    ) -> Result<(), crate::storage::StorageError> {
        store.commit_prepared_electrum(prepared)
    }

    fn truncate_to(
        store: &mut crate::storage::HeaderStore,
        target_count: usize,
    ) -> Result<(), crate::storage::StorageError> {
        store.truncate_electrum_to(target_count)
    }
}

pub(crate) type BlockFilterConsumer = LaggingConsumer<BlockFilterBackend>;
pub(crate) type TxposConsumer = LaggingConsumer<TxposBackend>;
pub(crate) type TxidConsumer = LaggingConsumer<TxidBackend>;
pub(crate) type ElectrumConsumer = LaggingConsumer<ElectrumBackend>;

type TipFlush =
    fn(IndexFlush, &crate::chain::SharedHeaderStore) -> Result<(), crate::storage::StorageError>;

#[derive(Clone, Copy)]
enum IndexFlush {
    Explicit,
    AtTip { reorg_epoch: u64 },
}

impl IndexFlush {
    fn stale(self, store: &crate::storage::HeaderStore) -> bool {
        match self {
            Self::Explicit => {
                assert!(!store.is_commit_in_flight());
                false
            }
            Self::AtTip { reorg_epoch } => store_snapshot_stale(store, reorg_epoch),
        }
    }

    fn run<B: IndexBackend>(
        self,
        store: &crate::chain::SharedHeaderStore,
    ) -> Result<(), crate::storage::StorageError> {
        let _writer = store.lock_index_writer();
        let snapshot = {
            let guard = crate::chain::lock_header_store(store);
            if self.stale(&guard) {
                return Ok(());
            }
            if let Self::AtTip { .. } = self
                && B::count(&guard) != guard.staged_blocks_height() + 1
            {
                return Ok(());
            }
            B::begin_flush(&guard)?
        };
        if let Some(snapshot) = snapshot {
            let prepared = B::prepare_flush(snapshot)?;
            let mut guard = crate::chain::lock_header_store(store);
            if self.stale(&guard) {
                return Ok(());
            }
            let tip = B::committed_from_store(&guard);
            B::commit_prepared(&mut guard, prepared)?;
            assert_eq!(B::committed_from_store(&guard), tip);
            assert!(B::NAME.buffer_is_empty(&guard));
        }
        Ok(())
    }
}

pub(crate) fn flush_indexes(
    store: &crate::chain::SharedHeaderStore,
) -> Result<(), crate::storage::StorageError> {
    IndexFlush::Explicit.run::<BlockFilterBackend>(store)?;
    IndexFlush::Explicit.run::<TxposBackend>(store)?;
    IndexFlush::Explicit.run::<TxidBackend>(store)?;
    IndexFlush::Explicit.run::<ElectrumBackend>(store)
}

enum AdvancePlan {
    GenesisOnly,
    Blocks {
        include_genesis: bool,
        start_height: std::num::NonZeroUsize,
        first_hash: bitcoin_hashes::sha256d::Hash,
        rest_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
    },
}

enum ConsumerBatch {
    Rewind {
        store: crate::chain::SharedHeaderStore,
        reorg_epoch: u64,
        committed_height: usize,
        tip: ConsumerTip,
        committed_hashes: Vec<(usize, Option<bitcoin_hashes::sha256d::Hash>)>,
        batch_max: usize,
    },
    Advance {
        store: crate::chain::SharedHeaderStore,
        reorg_epoch: u64,
        network: crate::chainparams::Network,
        committed_height: usize,
        plan: AdvancePlan,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConsumerState {
    pub(crate) name: IndexName,
    pub(crate) committed_tip: Option<ConsumerTip>,
}

impl ConsumerState {
    fn from_consumer(consumer: &dyn IndexConsumer) -> Self {
        Self {
            name: consumer.name(),
            committed_tip: consumer.committed_tip(),
        }
    }
}

fn assert_unique_consumer_names(consumers: &[ConsumerState]) {
    assert!(!consumers.is_empty());
    assert!(consumers.len() <= IndexName::COUNT);
    let mut seen = [false; IndexName::COUNT];
    for consumer in consumers {
        let slot = consumer.name.slot();
        assert!(!seen[slot]);
        seen[slot] = true;
    }
}

pub(crate) struct IndexPlanRequest {
    consumers: Vec<ConsumerState>,
    batch_max: usize,
}

impl IndexPlanRequest {
    pub(crate) fn new(consumers: Vec<ConsumerState>, batch_max: usize) -> Self {
        assert_unique_consumer_names(&consumers);
        assert!(batch_max >= 1);
        assert!(batch_max <= BATCH_BLOCKS_MAX);
        Self {
            consumers,
            batch_max,
        }
    }

    pub(crate) fn consumers(&self) -> &[ConsumerState] {
        &self.consumers
    }

    pub(crate) fn batch_max(&self) -> usize {
        self.batch_max
    }
}

pub(crate) struct OpenedIndexes {
    pub(crate) consumers: Vec<Box<dyn IndexConsumer>>,
    pub(crate) heights: IndexHeights,
}

pub(crate) struct PlannedBatch(PlannedBatchKind);

enum PlannedBatchKind {
    Consume {
        participants: Vec<usize>,
        batch: ConsumerBatch,
    },
    Flush {
        store: crate::chain::SharedHeaderStore,
        reorg_epoch: u64,
    },
}

pub(crate) fn prepare_shared_batch_on_inner(
    chain: &crate::chain::ChainInner,
    consumers: &[ConsumerState],
    batch_max: usize,
) -> Result<Option<PlannedBatch>, IndexError> {
    assert_unique_consumer_names(consumers);
    assert!(batch_max >= 1);
    assert!(batch_max <= BATCH_BLOCKS_MAX);
    if chain.is_commit_in_flight() {
        return Ok(None);
    }
    let Some(store) = chain.shared_store() else {
        return Err(IndexError::new(IndexErrorKind::NoStore));
    };
    let (committed_height, reorg_epoch) = {
        let guard = crate::chain::lock_header_store(&store);
        assert!(!guard.is_commit_in_flight());
        if guard.needs_recovery() {
            return Ok(None);
        }
        (guard.staged_blocks_height(), guard.reorg_epoch())
    };
    let committed_hash =
        |height: usize| (height <= committed_height).then(|| chain.header_hash_at(height));

    for (index, consumer) in consumers.iter().enumerate() {
        if let Some(tip) = consumer.committed_tip
            && committed_hash(tip.height) != Some(tip.block_hash)
        {
            let mut committed_hashes = Vec::with_capacity(batch_max + 1);
            for offset in 0..=batch_max {
                if let Some(height) = tip.height.checked_sub(offset) {
                    committed_hashes.push((height, committed_hash(height)));
                }
            }
            return Ok(Some(PlannedBatch(PlannedBatchKind::Consume {
                participants: vec![index],
                batch: ConsumerBatch::Rewind {
                    store,
                    reorg_epoch,
                    committed_height,
                    tip,
                    committed_hashes,
                    batch_max,
                },
            })));
        }
    }

    let lowest_tip = consumers
        .iter()
        .map(|consumer| consumer.committed_tip)
        .min_by_key(|tip| tip.map(|tip| tip.height))
        .expect("a batch has at least one consumer");
    if lowest_tip.is_some_and(|tip| tip.height == committed_height) {
        let pending = {
            let guard = crate::chain::lock_header_store(&store);
            consumers.iter().any(|consumer| {
                let name = consumer.name;
                name.tip_flush().is_some() && !name.buffer_is_empty(&guard)
            })
        };
        return Ok(pending.then_some(PlannedBatch(PlannedBatchKind::Flush { store, reorg_epoch })));
    }

    let mut participants = Vec::with_capacity(consumers.len());
    let mut cap_height = committed_height;
    for (index, consumer) in consumers.iter().enumerate() {
        let tip = consumer.committed_tip;
        if tip == lowest_tip {
            participants.push(index);
        } else {
            let higher = tip.expect("an empty consumer is always in the lowest group");
            assert!(lowest_tip.is_none_or(|lowest| lowest.height < higher.height));
            cap_height = cap_height.min(higher.height);
        }
    }
    assert!(!participants.is_empty());

    let mut remaining = batch_max;
    let (include_genesis, start_height) = match lowest_tip {
        None => {
            remaining -= 1;
            (true, 1)
        }
        Some(tip) => {
            assert!(tip.height <= committed_height);
            (false, tip.height + 1)
        }
    };

    let end_height = cap_height.min((start_height - 1).saturating_add(remaining));
    let plan = if start_height > end_height {
        assert!(include_genesis);
        AdvancePlan::GenesisOnly
    } else {
        let Some(start_nz) = std::num::NonZeroUsize::new(start_height) else {
            unreachable!("connected block height is nonzero");
        };
        let first_hash = chain.header_hash_at(start_height);
        let mut rest_hashes = Vec::with_capacity(end_height - start_height);
        for height in (start_height + 1)..=end_height {
            rest_hashes.push(chain.header_hash_at(height));
        }
        AdvancePlan::Blocks {
            include_genesis,
            start_height: start_nz,
            first_hash,
            rest_hashes,
        }
    };
    Ok(Some(PlannedBatch(PlannedBatchKind::Consume {
        participants,
        batch: ConsumerBatch::Advance {
            store,
            reorg_epoch,
            network: chain.network(),
            committed_height,
            plan,
        },
    })))
}

fn committed_hash_from_snapshot(
    committed_hashes: &[(usize, Option<bitcoin_hashes::sha256d::Hash>)],
    height: usize,
) -> Option<bitcoin_hashes::sha256d::Hash> {
    committed_hashes
        .iter()
        .find_map(|(entry_height, hash)| (*entry_height == height).then_some(*hash))
        .flatten()
}

fn store_snapshot_stale(store: &crate::storage::HeaderStore, reorg_epoch: u64) -> bool {
    store.is_commit_in_flight() || store.needs_recovery() || store.reorg_epoch() != reorg_epoch
}

struct ElectrumScan {
    spends: ElectrumSpends,
    created_tx_outputs:
        std::collections::HashMap<bitcoin_hashes::sha256d::Hash, std::ops::Range<usize>>,
    has_invalid_intra_outpoint: bool,
}

impl ElectrumScan {
    fn new(tx_count: usize) -> Self {
        Self {
            spends: ElectrumSpends {
                tx_output_ends: Vec::with_capacity(tx_count),
                intra_block_spends: Vec::new(),
                inter_block_spends: Vec::new(),
            },
            created_tx_outputs: std::collections::HashMap::with_capacity(tx_count),
            has_invalid_intra_outpoint: false,
        }
    }
}

struct UndoScan<'a> {
    spends: crate::undo::UncheckedSpendScan,
    output_scripts: Vec<&'a [u8]>,
    raw_undo: &'a [u8],
    electrum: Option<ElectrumScan>,
}

impl<'a> UndoScan<'a> {
    fn new(tx_count: usize, raw_undo: &'a [u8], electrum: bool) -> Self {
        Self {
            spends: crate::undo::UncheckedSpendScan::with_capacity(tx_count),
            output_scripts: Vec::with_capacity(tx_count),
            raw_undo,
            electrum: electrum.then(|| ElectrumScan::new(tx_count)),
        }
    }

    fn scan_transaction(
        &mut self,
        input: &mut &'a [u8],
    ) -> Result<crate::transaction::RawTransactionSpan<'a>, crate::serialize::Error> {
        let tx_index = self
            .electrum
            .as_ref()
            .map_or(0, |electrum| electrum.spends.tx_output_ends.len());
        let span = crate::transaction::scan_raw_with_inputs_and_outputs(
            input,
            |outpoint| {
                self.spends.spend(outpoint);
                if let Some(electrum) = &mut self.electrum
                    && tx_index > 0
                {
                    if let Some(range) = electrum.created_tx_outputs.get(&outpoint.txid) {
                        let script_index = usize::try_from(outpoint.vout)
                            .ok()
                            .and_then(|vout| range.start.checked_add(vout))
                            .filter(|&index| index < range.end);
                        match script_index {
                            Some(index) => {
                                electrum.spends.intra_block_spends.push((tx_index, index));
                            }
                            None => electrum.has_invalid_intra_outpoint = true,
                        }
                    } else {
                        electrum
                            .spends
                            .inter_block_spends
                            .push((tx_index, outpoint));
                    }
                }
            },
            |script| self.output_scripts.push(script),
        )?;
        if let Some(electrum) = &mut self.electrum {
            electrum
                .spends
                .tx_output_ends
                .push(self.output_scripts.len());
        }
        Ok(span)
    }

    fn record_created_tx(&mut self, txid: bitcoin_hashes::sha256d::Hash) {
        self.spends.create(txid);
        if let Some(electrum) = &mut self.electrum {
            let ends = &electrum.spends.tx_output_ends;
            let end = *ends
                .last()
                .expect("scan_transaction pushes tx_output_ends before record_created_tx");
            let start = ends.len().checked_sub(2).map_or(0, |prev| ends[prev]);
            electrum.created_tx_outputs.insert(txid, start..end);
        }
    }

    fn finish(
        self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        height: std::num::NonZeroUsize,
    ) -> Result<UndoInputs<'a>, ScanError> {
        let electrum = match self.electrum {
            Some(electrum) if electrum.has_invalid_intra_outpoint => {
                return Err(ScanError::CorruptBlock);
            }
            electrum => electrum.map(|electrum| electrum.spends),
        };
        let block_height =
            std::num::NonZeroU32::try_from(height).expect("a stored block height fits in u32");
        let decoded = self
            .spends
            .finish(block_hash, block_height)
            .and_then(|spends| crate::undo::decode_undo(&spends, self.raw_undo))
            .map_err(ScanError::CorruptUndo)?;
        assert_eq!(decoded.block_hash(), block_hash);
        if let Some(electrum) = &electrum {
            assert_eq!(electrum.inter_block_spends.len(), decoded.spent.len());
        }
        Ok(UndoInputs {
            decoded,
            output_scripts: self.output_scripts,
            electrum,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanError {
    CorruptBlock,
    CorruptUndo(crate::undo::UndoError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BatchInputs {
    txids: bool,
    filter: bool,
    electrum: bool,
}

impl BatchInputs {
    fn needs_undo(self) -> bool {
        self.filter || self.electrum
    }

    fn for_consumers(consumers: &[&mut dyn IndexConsumer]) -> Self {
        assert!(!consumers.is_empty());
        assert!(consumers.len() <= IndexName::COUNT);
        let mut inputs = Self {
            txids: false,
            filter: false,
            electrum: false,
        };
        for consumer in consumers {
            match consumer.input() {
                BlockInput::TxSpans => {}
                BlockInput::Txids => inputs.txids = true,
                BlockInput::Filter => inputs.filter = true,
                BlockInput::Electrum => inputs.electrum = true,
            }
        }
        inputs
    }

    fn scan<'a>(
        self,
        height: std::num::NonZeroUsize,
        expected_hash: bitcoin_hashes::sha256d::Hash,
        expected_count: u32,
        raw_block: &'a [u8],
        raw_undo: Option<&'a [u8]>,
    ) -> Result<ConnectedBlock<'a>, ScanError> {
        assert_eq!(self.needs_undo(), raw_undo.is_some());
        let Some(frame) = crate::txindex::RawBlockFrame::open(raw_block) else {
            return Err(ScanError::CorruptBlock);
        };
        let tx_count = frame.tx_count();
        let Ok(expected_tx_count) = usize::try_from(expected_count) else {
            return Err(ScanError::CorruptBlock);
        };
        if tx_count != expected_tx_count || frame.header().hash() != expected_hash {
            return Err(ScanError::CorruptBlock);
        }

        let mut txids = self.txids.then(|| Vec::with_capacity(tx_count));
        let mut undo = raw_undo.map(|raw_undo| UndoScan::new(tx_count, raw_undo, self.electrum));
        let Some(tx_spans) = frame.scan(|input| {
            let span = match &mut undo {
                Some(undo) => undo.scan_transaction(input)?,
                None => crate::transaction::scan_raw(input)?,
            };
            if txids.is_some() || undo.is_some() {
                let txid = span.txid();
                if let Some(txids) = &mut txids {
                    txids.push(txid);
                }
                if let Some(undo) = &mut undo {
                    undo.record_created_tx(txid);
                }
            }
            Ok(span)
        }) else {
            return Err(ScanError::CorruptBlock);
        };
        if let Some(txids) = &txids {
            assert_eq!(txids.len(), tx_spans.len());
        }
        let undo = match undo {
            Some(undo) => Some(undo.finish(expected_hash, height)?),
            None => None,
        };

        Ok(ConnectedBlock {
            height,
            block_hash: expected_hash,
            tx_spans,
            txids,
            undo,
        })
    }
}

fn rollback_consumers(consumers: &mut [&mut dyn IndexConsumer]) {
    for consumer in consumers.iter_mut() {
        consumer.rollback();
    }
}

#[derive(Clone, Copy)]
struct BlockJob {
    height: std::num::NonZeroUsize,
    block_hash: bitcoin_hashes::sha256d::Hash,
    meta: crate::storage::BlockMeta,
}

enum BlockSource {
    Segments(Box<dyn crate::storage::SegmentReader>),
    Store(crate::chain::SharedHeaderStore),
}

impl BlockSource {
    fn read(
        &mut self,
        inputs: BatchInputs,
        meta: &crate::storage::BlockMeta,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), crate::storage::ReadBlockError> {
        if inputs.needs_undo() {
            let (raw_block, raw_undo) = match self {
                Self::Segments(reader) => {
                    crate::storage::read_block_and_undo_with_reader(reader.as_mut(), meta)?
                }
                Self::Store(store) => {
                    crate::chain::lock_header_store(store).read_block_and_undo_with_meta(meta)?
                }
            };
            Ok((raw_block, Some(raw_undo)))
        } else {
            let raw_block = match self {
                Self::Segments(reader) => {
                    crate::storage::read_block_with_reader(reader.as_mut(), meta)?
                }
                Self::Store(store) => {
                    crate::chain::lock_header_store(store).read_block_with_meta(meta)?
                }
            };
            Ok((raw_block, None))
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BlockPrepareError {
    StaleSuspect(IndexError),
    Fatal(IndexError),
}

impl BlockPrepareError {
    fn from_read(error: crate::storage::ReadBlockError, height: std::num::NonZeroUsize) -> Self {
        match error {
            crate::storage::ReadBlockError::Io(error) => {
                if error.kind() == std::io::ErrorKind::NotFound {
                    Self::StaleSuspect(error.into())
                } else {
                    Self::Fatal(error.into())
                }
            }
            crate::storage::ReadBlockError::Corrupt => {
                Self::StaleSuspect(IndexError::new(IndexErrorKind::CorruptBlock {
                    height: height.get(),
                }))
            }
        }
    }
}

fn prepare_block(
    source: &mut BlockSource,
    inputs: BatchInputs,
    prepare_fns: &[PrepareConnectFn],
    job: &BlockJob,
) -> Result<Vec<PreparedConsumerBlock>, BlockPrepareError> {
    assert!(!prepare_fns.is_empty());
    assert!(prepare_fns.len() <= IndexName::COUNT);
    let (raw_block, raw_undo) = source
        .read(inputs, &job.meta)
        .map_err(|error| BlockPrepareError::from_read(error, job.height))?;
    let connected = match inputs.scan(
        job.height,
        job.block_hash,
        job.meta.tx_count,
        &raw_block,
        raw_undo.as_deref(),
    ) {
        Ok(connected) => connected,
        Err(ScanError::CorruptBlock) => {
            return Err(BlockPrepareError::from_read(
                crate::storage::ReadBlockError::Corrupt,
                job.height,
            ));
        }
        Err(ScanError::CorruptUndo(error)) => {
            return Err(BlockPrepareError::Fatal(IndexError::new(
                IndexErrorKind::CorruptUndo {
                    height: job.height.get(),
                    error,
                },
            )));
        }
    };
    let prepared: Vec<PreparedConsumerBlock> = prepare_fns
        .iter()
        .map(|prepare| prepare(&connected))
        .collect();
    assert_eq!(prepared.len(), prepare_fns.len());
    Ok(prepared)
}

type PreparedJobOutput = (usize, Result<Vec<PreparedConsumerBlock>, BlockPrepareError>);

struct PrepBatch {
    inputs: BatchInputs,
    prepare_fns: Vec<PrepareConnectFn>,
    jobs: Vec<BlockJob>,
    next_job: std::sync::atomic::AtomicUsize,
}

struct ActivePrepBatch {
    batch: std::sync::Arc<PrepBatch>,
    sources: Vec<BlockSource>,
    in_flight: usize,
    outputs: Vec<PreparedJobOutput>,
}

enum PrepPoolPhase {
    Idle,
    Active(ActivePrepBatch),
    Panicked,
    Stopped,
}

struct SharedPrepPool {
    phase: std::sync::Mutex<PrepPoolPhase>,
    worker_cv: std::sync::Condvar,
    caller_cv: std::sync::Condvar,
}

struct PrepPanicGuard<'a> {
    shared: &'a SharedPrepPool,
    armed: bool,
}

impl PrepPanicGuard<'_> {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for PrepPanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            mark_prep_panicked(self.shared);
        }
    }
}

fn lock_prep_phase(
    mutex: &std::sync::Mutex<PrepPoolPhase>,
) -> std::sync::MutexGuard<'_, PrepPoolPhase> {
    mutex.lock().expect("index prep pool mutex poisoned")
}

fn wait_prep_condvar<'a>(
    condvar: &std::sync::Condvar,
    guard: std::sync::MutexGuard<'a, PrepPoolPhase>,
) -> std::sync::MutexGuard<'a, PrepPoolPhase> {
    condvar.wait(guard).expect("index prep pool mutex poisoned")
}

fn lock_prep_for_cleanup(
    mutex: &std::sync::Mutex<PrepPoolPhase>,
) -> std::sync::MutexGuard<'_, PrepPoolPhase> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn mark_prep_panicked(shared: &SharedPrepPool) {
    let previous = {
        let mut phase = lock_prep_for_cleanup(&shared.phase);
        if let PrepPoolPhase::Active(active) = &*phase {
            active.batch.next_job.fetch_max(
                active.batch.jobs.len(),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        std::mem::replace(&mut *phase, PrepPoolPhase::Panicked)
    };
    shared.worker_cv.notify_all();
    shared.caller_cv.notify_all();
    drop(previous);
}

fn active_prep_in_flight(phase: &PrepPoolPhase) -> usize {
    match phase {
        PrepPoolPhase::Active(active) => active.in_flight,
        PrepPoolPhase::Panicked => panic!("index prep worker thread panicked"),
        PrepPoolPhase::Idle | PrepPoolPhase::Stopped => {
            panic!("index prep pool left active state unexpectedly")
        }
    }
}

fn run_prep_worker_slice(
    mut source: BlockSource,
    inputs: BatchInputs,
    prepare_fns: &[PrepareConnectFn],
    jobs: &[BlockJob],
    next_job: &std::sync::atomic::AtomicUsize,
) -> Vec<PreparedJobOutput> {
    assert!(!prepare_fns.is_empty());
    assert!(prepare_fns.len() <= IndexName::COUNT);
    assert!(!jobs.is_empty());
    assert!(jobs.len() <= BATCH_BLOCKS_MAX);
    let mut outputs = Vec::new();
    loop {
        let index = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(job) = jobs.get(index) else {
            break;
        };
        let output = prepare_block(&mut source, inputs, prepare_fns, job);
        let failed = output.is_err();
        assert!(outputs.len() < jobs.len());
        outputs.push((index, output));
        if failed {
            next_job.fetch_max(jobs.len(), std::sync::atomic::Ordering::Relaxed);
            break;
        }
    }
    assert!(outputs.len() <= jobs.len());
    outputs
}

fn prep_worker_loop(shared: std::sync::Arc<SharedPrepPool>) {
    let panic_guard = PrepPanicGuard {
        shared: &shared,
        armed: true,
    };
    loop {
        let (batch, source) = {
            let mut phase = lock_prep_phase(&shared.phase);
            loop {
                match &mut *phase {
                    PrepPoolPhase::Stopped | PrepPoolPhase::Panicked => {
                        panic_guard.disarm();
                        return;
                    }
                    PrepPoolPhase::Active(active) => {
                        if let Some(source) = active.sources.pop() {
                            assert!(active.in_flight < INDEX_WORKERS_MAX);
                            active.in_flight += 1;
                            break (std::sync::Arc::clone(&active.batch), source);
                        }
                    }
                    PrepPoolPhase::Idle => {}
                }
                phase = wait_prep_condvar(&shared.worker_cv, phase);
            }
        };
        let worker_outputs = run_prep_worker_slice(
            source,
            batch.inputs,
            &batch.prepare_fns,
            &batch.jobs,
            &batch.next_job,
        );
        let notify_caller = {
            let mut phase = lock_prep_phase(&shared.phase);
            match &mut *phase {
                PrepPoolPhase::Active(active) => {
                    assert!(active.outputs.len() + worker_outputs.len() <= active.batch.jobs.len());
                    active.outputs.extend(worker_outputs);
                    assert!(active.in_flight >= 1);
                    active.in_flight -= 1;
                    active.in_flight == 0 && active.sources.is_empty()
                }
                PrepPoolPhase::Panicked => {
                    panic_guard.disarm();
                    return;
                }
                PrepPoolPhase::Idle | PrepPoolPhase::Stopped => {
                    unreachable!("active index prep worker cannot observe idle or stopped pool");
                }
            }
        };
        if notify_caller {
            shared.caller_cv.notify_one();
        }
    }
}

struct PrepWorkerPool {
    shared: std::sync::Arc<SharedPrepPool>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl PrepWorkerPool {
    fn spawn(background_count: usize) -> Result<PrepWorkerPool, std::io::Error> {
        assert!(background_count >= 1);
        assert!(background_count < INDEX_WORKERS_MAX);
        let shared = std::sync::Arc::new(SharedPrepPool {
            phase: std::sync::Mutex::new(PrepPoolPhase::Idle),
            worker_cv: std::sync::Condvar::new(),
            caller_cv: std::sync::Condvar::new(),
        });
        let mut pool = PrepWorkerPool {
            shared,
            workers: Vec::with_capacity(background_count),
        };
        for index in 0..background_count {
            let shared = std::sync::Arc::clone(&pool.shared);
            let handle = std::thread::Builder::new()
                .name(format!("index-prep-{index}"))
                .spawn(move || prep_worker_loop(shared))?;
            pool.workers.push(handle);
        }
        assert_eq!(pool.workers.len(), background_count);
        Ok(pool)
    }
}

impl Drop for PrepWorkerPool {
    fn drop(&mut self) {
        let (panicked, previous) = {
            let mut phase = lock_prep_for_cleanup(&self.shared.phase);
            match &*phase {
                PrepPoolPhase::Idle => {
                    let previous = std::mem::replace(&mut *phase, PrepPoolPhase::Stopped);
                    (false, Some(previous))
                }
                PrepPoolPhase::Panicked => (true, None),
                PrepPoolPhase::Active(active) => {
                    assert!(
                        std::thread::panicking(),
                        "index prep pool dropped while batch active"
                    );
                    active.batch.next_job.fetch_max(
                        active.batch.jobs.len(),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    let previous = std::mem::replace(&mut *phase, PrepPoolPhase::Panicked);
                    (true, Some(previous))
                }
                PrepPoolPhase::Stopped => {
                    unreachable!("index prep pool dropped in stopped state");
                }
            }
        };
        self.shared.worker_cv.notify_all();
        drop(previous);
        for handle in self.workers.drain(..) {
            let joined = handle.join();
            assert!(
                panicked || std::thread::panicking() || joined.is_ok(),
                "index prep worker thread panicked"
            );
        }
    }
}

struct IndexPrepPool {
    workers: Option<PrepWorkerPool>,
}

impl IndexPrepPool {
    fn new(worker_count: usize) -> Result<IndexPrepPool, std::io::Error> {
        assert!(worker_count >= 1);
        assert!(worker_count <= INDEX_WORKERS_MAX);
        let background_count = worker_count - 1;
        if background_count == 0 {
            return Ok(IndexPrepPool::single_thread());
        }
        Ok(IndexPrepPool {
            workers: Some(PrepWorkerPool::spawn(background_count)?),
        })
    }

    fn new_or_single_thread(worker_count: usize) -> IndexPrepPool {
        IndexPrepPool::new(worker_count).unwrap_or_else(|_| IndexPrepPool::single_thread())
    }

    fn single_thread() -> IndexPrepPool {
        IndexPrepPool { workers: None }
    }

    fn worker_count(&self) -> usize {
        let count = match &self.workers {
            None => 1,
            Some(pool) => pool.workers.len() + 1,
        };
        assert!(count >= 1);
        assert!(count <= INDEX_WORKERS_MAX);
        count
    }
}

fn prepare_blocks(
    prep_pool: &mut IndexPrepPool,
    mut sources: Vec<BlockSource>,
    inputs: BatchInputs,
    consumers: &[&mut dyn IndexConsumer],
    jobs: &[BlockJob],
) -> Result<Vec<Vec<PreparedConsumerBlock>>, BlockPrepareError> {
    assert!(!jobs.is_empty());
    assert!(jobs.len() <= BATCH_BLOCKS_MAX);
    assert!(!consumers.is_empty());
    assert!(consumers.len() <= IndexName::COUNT);
    assert!(sources.len() <= INDEX_WORKERS_MAX);
    assert!(sources.len() <= prep_pool.worker_count());
    assert!(sources.len() <= jobs.len());
    let Some(own_source) = sources.pop() else {
        unreachable!("a batch has at least one block source");
    };
    let prepare_fns: Vec<PrepareConnectFn> = consumers
        .iter()
        .map(|consumer| consumer.prepare_connect_fn())
        .collect();
    let mut outputs = if sources.is_empty() {
        let next_job = std::sync::atomic::AtomicUsize::new(0);
        run_prep_worker_slice(own_source, inputs, &prepare_fns, jobs, &next_job)
    } else {
        let Some(pool) = &prep_pool.workers else {
            unreachable!("multiple block sources require a multi-worker prep pool");
        };
        let worker_source_count = sources.len();
        assert!(worker_source_count <= pool.workers.len());
        let batch = std::sync::Arc::new(PrepBatch {
            inputs,
            prepare_fns,
            jobs: jobs.to_vec(),
            next_job: std::sync::atomic::AtomicUsize::new(0),
        });
        let panic_guard = PrepPanicGuard {
            shared: &pool.shared,
            armed: true,
        };
        {
            let mut phase = lock_prep_phase(&pool.shared.phase);
            match *phase {
                PrepPoolPhase::Idle => {
                    *phase = PrepPoolPhase::Active(ActivePrepBatch {
                        batch: std::sync::Arc::clone(&batch),
                        sources,
                        in_flight: 0,
                        outputs: Vec::with_capacity(batch.jobs.len()),
                    });
                }
                PrepPoolPhase::Panicked => panic!("index prep worker thread panicked"),
                PrepPoolPhase::Active(_) | PrepPoolPhase::Stopped => {
                    panic!("index prep pool started batch in unexpected state")
                }
            }
        }
        for _ in 0..worker_source_count {
            pool.shared.worker_cv.notify_one();
        }
        let own_outputs = run_prep_worker_slice(
            own_source,
            batch.inputs,
            &batch.prepare_fns,
            &batch.jobs,
            &batch.next_job,
        );
        let (mut finished_outputs, unused_sources) = {
            let mut phase = lock_prep_phase(&pool.shared.phase);
            let unused_sources = match &mut *phase {
                PrepPoolPhase::Active(active) => std::mem::take(&mut active.sources),
                PrepPoolPhase::Panicked => panic!("index prep worker thread panicked"),
                PrepPoolPhase::Idle | PrepPoolPhase::Stopped => {
                    panic!("index prep pool left active state unexpectedly")
                }
            };
            while active_prep_in_flight(&phase) > 0 {
                phase = wait_prep_condvar(&pool.shared.caller_cv, phase);
            }
            let PrepPoolPhase::Active(finished) =
                std::mem::replace(&mut *phase, PrepPoolPhase::Idle)
            else {
                unreachable!("index prep pool finished in non-active state");
            };
            assert!(finished.sources.is_empty());
            assert_eq!(finished.in_flight, 0);
            panic_guard.disarm();
            (finished.outputs, unused_sources)
        };
        drop(unused_sources);
        assert!(finished_outputs.len() + own_outputs.len() <= jobs.len());
        finished_outputs.extend(own_outputs);
        finished_outputs
    };
    assert!(!outputs.is_empty());
    assert!(outputs.len() <= jobs.len());
    outputs.sort_unstable_by_key(|&(index, _)| index);
    for (position, (index, _)) in outputs.iter().enumerate() {
        assert_eq!(position, *index);
    }
    let prepared = outputs
        .into_iter()
        .map(|(_, output)| output)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(prepared.len(), jobs.len());
    Ok(prepared)
}

fn execute_shared_batch(
    consumers: &mut [&mut dyn IndexConsumer],
    batch: ConsumerBatch,
    prep_pool: &mut IndexPrepPool,
) -> Result<Vec<IndexProgress>, IndexError> {
    match execute_shared_batch_inner(consumers, batch, prep_pool) {
        Ok(commits) => Ok(commits),
        Err(error) => {
            rollback_consumers(consumers);
            Err(error)
        }
    }
}

fn execute_shared_batch_inner(
    consumers: &mut [&mut dyn IndexConsumer],
    batch: ConsumerBatch,
    prep_pool: &mut IndexPrepPool,
) -> Result<Vec<IndexProgress>, IndexError> {
    assert!(!consumers.is_empty());
    let worker_count = prep_pool.worker_count();
    assert!(worker_count >= 1);
    assert!(worker_count <= INDEX_WORKERS_MAX);
    match batch {
        ConsumerBatch::Rewind {
            store,
            reorg_epoch,
            committed_height,
            tip,
            committed_hashes,
            batch_max,
        } => {
            assert_eq!(consumers.len(), 1);
            let consumer = &mut *consumers[0];
            assert!(batch_max >= 1);
            assert!(batch_max <= BATCH_BLOCKS_MAX);
            let mut height = tip.height;
            let mut rewound = 0usize;
            let mut reached_common = false;
            while rewound < batch_max {
                let Some(height_nz) = std::num::NonZeroUsize::new(height) else {
                    let consumer_genesis = {
                        let guard = crate::chain::lock_header_store(&store);
                        if store_snapshot_stale(&guard, reorg_epoch) {
                            drop(guard);
                            consumer.rollback();
                            return Ok(Vec::new());
                        }
                        consumer.block_hash_at(&guard, 0)?
                    };
                    let Some(consumer_genesis) = consumer_genesis else {
                        return Err(consumer.corrupt_meta_error(0));
                    };
                    if committed_hash_from_snapshot(&committed_hashes, 0) != Some(consumer_genesis)
                    {
                        return Err(consumer.corrupt_meta_error(0));
                    }
                    reached_common = true;
                    break;
                };
                let consumer_hash = {
                    let guard = crate::chain::lock_header_store(&store);
                    if store_snapshot_stale(&guard, reorg_epoch) {
                        drop(guard);
                        consumer.rollback();
                        return Ok(Vec::new());
                    }
                    consumer.block_hash_at(&guard, height)?
                };
                let Some(consumer_hash) = consumer_hash else {
                    return Err(consumer.corrupt_meta_error(height));
                };
                if committed_hash_from_snapshot(&committed_hashes, height) == Some(consumer_hash) {
                    reached_common = true;
                    break;
                }
                consumer.on_disconnect(DisconnectedBlock {
                    height: height_nz,
                    block_hash: consumer_hash,
                })?;
                height -= 1;
                rewound += 1;
            }
            assert!(rewound >= 1);
            if !consumer.commit(&store, reorg_epoch)? {
                return Ok(Vec::new());
            }
            let Some(new_tip) = consumer.committed_tip() else {
                unreachable!("rewound consumer retains genesis tip");
            };
            assert_eq!(new_tip.height, height);
            assert!(new_tip.height < tip.height);
            if reached_common {
                assert!(new_tip.height <= committed_height);
                assert_eq!(
                    committed_hash_from_snapshot(&committed_hashes, new_tip.height),
                    Some(new_tip.block_hash)
                );
            }
            Ok(vec![IndexProgress {
                name: consumer.name(),
                height,
                rewound: true,
            }])
        }
        ConsumerBatch::Advance {
            store,
            reorg_epoch,
            network,
            committed_height,
            plan,
        } => {
            let expected_tip = match plan {
                AdvancePlan::GenesisOnly => {
                    for consumer in consumers.iter_mut() {
                        consumer.on_genesis(network)?;
                    }
                    ConsumerTip {
                        height: 0,
                        block_hash: network.genesis().hash(),
                    }
                }
                AdvancePlan::Blocks {
                    include_genesis,
                    start_height,
                    first_hash,
                    rest_hashes,
                } => {
                    let count = 1 + rest_hashes.len();
                    assert!(count <= BATCH_BLOCKS_MAX);
                    if include_genesis {
                        assert_eq!(start_height.get(), 1);
                        assert!(count < BATCH_BLOCKS_MAX);
                        for consumer in consumers.iter_mut() {
                            consumer.on_genesis(network)?;
                        }
                    }
                    let Some(end_nz) = start_height.checked_add(rest_hashes.len()) else {
                        unreachable!("batch end height fits in usize");
                    };
                    let (metas_result, mut sources) = {
                        let guard = crate::chain::lock_header_store(&store);
                        if store_snapshot_stale(&guard, reorg_epoch) {
                            drop(guard);
                            rollback_consumers(consumers);
                            return Ok(Vec::new());
                        }
                        let metas_result = guard.block_metas_in_range(start_height, end_nz);
                        let sources: Vec<BlockSource> =
                            std::iter::from_fn(|| guard.segment_reader())
                                .take(worker_count.min(count))
                                .map(BlockSource::Segments)
                                .collect();
                        (metas_result, sources)
                    };
                    if sources.is_empty() {
                        sources.push(BlockSource::Store(std::sync::Arc::clone(&store)));
                    }
                    let metas = match metas_result {
                        Ok(metas) => {
                            assert_eq!(metas.len(), count);
                            metas
                        }
                        Err(crate::storage::ReadBlockError::Io(error)) => {
                            return Err(IndexError::new(IndexErrorKind::Storage(error)));
                        }
                        Err(crate::storage::ReadBlockError::Corrupt) => {
                            return Err(IndexError::new(IndexErrorKind::CorruptBlockMeta {
                                start_height: start_height.get(),
                                end_height: end_nz.get(),
                            }));
                        }
                    };
                    let inputs = BatchInputs::for_consumers(consumers);
                    let last_hash = rest_hashes.last().copied().unwrap_or(first_hash);
                    let jobs: Vec<BlockJob> = std::iter::once(first_hash)
                        .chain(rest_hashes)
                        .zip(metas)
                        .enumerate()
                        .map(|(offset, (block_hash, meta))| {
                            let Some(height) = start_height.checked_add(offset) else {
                                unreachable!("connected block height fits in usize");
                            };
                            BlockJob {
                                height,
                                block_hash,
                                meta,
                            }
                        })
                        .collect();
                    assert_eq!(jobs.len(), count);
                    let prepared =
                        match prepare_blocks(prep_pool, sources, inputs, consumers, &jobs) {
                            Ok(prepared) => prepared,
                            Err(BlockPrepareError::Fatal(error)) => return Err(error),
                            Err(BlockPrepareError::StaleSuspect(error)) => {
                                let guard = crate::chain::lock_header_store(&store);
                                if store_snapshot_stale(&guard, reorg_epoch) {
                                    drop(guard);
                                    rollback_consumers(consumers);
                                    return Ok(Vec::new());
                                }
                                return Err(error);
                            }
                        };
                    for (job, blocks) in jobs.iter().zip(prepared) {
                        assert_eq!(blocks.len(), consumers.len());
                        for (consumer, block) in consumers.iter_mut().zip(blocks) {
                            consumer.finalize_connect(job.height, job.block_hash, block);
                        }
                    }
                    ConsumerTip {
                        height: end_nz.get(),
                        block_hash: last_hash,
                    }
                }
            };

            let mut commits = Vec::with_capacity(consumers.len());
            let mut stale = false;
            for consumer in consumers.iter_mut() {
                if !consumer.commit(&store, reorg_epoch)? {
                    stale = true;
                    break;
                }
                assert_eq!(consumer.committed_tip(), Some(expected_tip));
                assert!(expected_tip.height <= committed_height);
                commits.push(IndexProgress {
                    name: consumer.name(),
                    height: expected_tip.height,
                    rewound: false,
                });
            }
            if stale {
                rollback_consumers(consumers);
            }
            Ok(commits)
        }
    }
}

#[cfg(test)]
fn step_outcome_from_commits(commits: Vec<IndexProgress>) -> StepOutcome {
    assert!(commits.len() <= 1);
    match commits.into_iter().next() {
        None => StepOutcome::Idle,
        Some(IndexProgress {
            height,
            rewound: false,
            ..
        }) => StepOutcome::Advanced { height },
        Some(IndexProgress {
            height,
            rewound: true,
            ..
        }) => StepOutcome::Rewound { height },
    }
}

#[cfg(test)]
fn prepare_consumer_batch(
    chain: &crate::chain::Chain,
    consumer: &dyn IndexConsumer,
    batch_max: usize,
) -> Result<Option<ConsumerBatch>, IndexError> {
    let states = [ConsumerState::from_consumer(consumer)];
    match chain.with_inner(|inner| prepare_shared_batch_on_inner(inner, &states, batch_max))? {
        Some(PlannedBatch(PlannedBatchKind::Consume {
            participants,
            batch,
        })) => {
            assert_eq!(participants, [0]);
            Ok(Some(batch))
        }
        Some(PlannedBatch(PlannedBatchKind::Flush { .. })) | None => Ok(None),
    }
}

#[cfg(test)]
fn execute_consumer_batch(
    consumer: &mut dyn IndexConsumer,
    batch: ConsumerBatch,
) -> Result<StepOutcome, IndexError> {
    let mut muts: [&mut dyn IndexConsumer; 1] = [consumer];
    let mut prep_pool = IndexPrepPool::new_or_single_thread(default_index_worker_count());
    execute_shared_batch(&mut muts, batch, &mut prep_pool).map(step_outcome_from_commits)
}

#[cfg(test)]
pub(crate) fn step_consumer(
    chain: &crate::chain::Chain,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    let Some(batch) = prepare_consumer_batch(chain, consumer, batch_max)? else {
        return Ok(StepOutcome::Idle);
    };
    execute_consumer_batch(consumer, batch)
}

#[cfg(test)]
pub(crate) fn step_consumers_on_inner(
    chain: &mut crate::chain::ChainInner,
    consumers: &mut [Box<dyn IndexConsumer>],
    batch_max: usize,
) -> Result<Vec<IndexProgress>, IndexError> {
    let states: Vec<ConsumerState> = consumers
        .iter()
        .map(|consumer| ConsumerState::from_consumer(consumer.as_ref()))
        .collect();
    let Some(planned) = prepare_shared_batch_on_inner(chain, &states, batch_max)? else {
        return Ok(Vec::new());
    };
    let mut prep_pool = IndexPrepPool::new_or_single_thread(default_index_worker_count());
    let outcome = execute_planned_batch(consumers, planned, &mut prep_pool);
    chain.publish_snapshot();
    outcome
}

#[cfg(test)]
fn step_consumers_with_pool(
    chain: &crate::chain::Chain,
    consumers: &mut [Box<dyn IndexConsumer>],
    batch_max: usize,
    prep_pool: &mut IndexPrepPool,
) -> Result<Vec<IndexProgress>, IndexError> {
    let states: Vec<ConsumerState> = consumers
        .iter()
        .map(|consumer| ConsumerState::from_consumer(consumer.as_ref()))
        .collect();
    let Some(planned) =
        chain.with_inner(|inner| prepare_shared_batch_on_inner(inner, &states, batch_max))?
    else {
        return Ok(Vec::new());
    };
    execute_planned_batch(consumers, planned, prep_pool)
}

fn execute_planned_batch(
    consumers: &mut [Box<dyn IndexConsumer>],
    planned: PlannedBatch,
    prep_pool: &mut IndexPrepPool,
) -> Result<Vec<IndexProgress>, IndexError> {
    assert!(!consumers.is_empty());
    assert!(consumers.len() <= IndexName::COUNT);
    let (participants, batch) = match planned.0 {
        PlannedBatchKind::Consume {
            participants,
            batch,
        } => (participants, batch),
        PlannedBatchKind::Flush { store, reorg_epoch } => {
            for consumer in consumers {
                flush_at_tip(&store, reorg_epoch, consumer.name())?;
            }
            return Ok(Vec::new());
        }
    };
    assert!(!participants.is_empty());
    assert!(participants.len() <= consumers.len());
    let mut active: Vec<&mut dyn IndexConsumer> = Vec::with_capacity(participants.len());
    for (index, consumer) in consumers.iter_mut().enumerate() {
        if participants.contains(&index) {
            active.push(consumer.as_mut());
        }
    }
    assert_eq!(active.len(), participants.len());
    let ConsumerBatch::Advance {
        store,
        reorg_epoch,
        committed_height,
        ..
    } = &batch
    else {
        return execute_shared_batch(&mut active, batch, prep_pool);
    };
    let store = std::sync::Arc::clone(store);
    let reorg_epoch = *reorg_epoch;
    let tip_height = *committed_height;
    let commits = execute_shared_batch(&mut active, batch, prep_pool)?;
    for progress in &commits {
        if progress.height == tip_height {
            flush_at_tip(&store, reorg_epoch, progress.name)?;
        }
    }
    Ok(commits)
}

fn flush_at_tip(
    store: &crate::chain::SharedHeaderStore,
    reorg_epoch: u64,
    name: IndexName,
) -> Result<(), IndexError> {
    if let Some(flush) = name.tip_flush() {
        flush(IndexFlush::AtTip { reorg_epoch }, store)?;
    }
    Ok(())
}

pub(crate) type IndexPlanReply =
    tokio::sync::oneshot::Receiver<Result<Option<PlannedBatch>, IndexError>>;

struct RunnerResources {
    consumers: Vec<Box<dyn IndexConsumer>>,
    prep_pool: IndexPrepPool,
}

type IndexBatchOutput = (RunnerResources, Result<Vec<IndexProgress>, IndexError>);

type IndexBatchTask = tokio::task::JoinHandle<IndexBatchOutput>;

enum BatchCompletion {
    Idle {
        resources: RunnerResources,
        outcome: Result<Vec<IndexProgress>, IndexError>,
    },
    Failed,
}

enum RunnerState {
    Idle(RunnerResources),
    Planning {
        resources: RunnerResources,
        reply: IndexPlanReply,
    },
    Running(IndexBatchTask),
    Publishing {
        completion: BatchCompletion,
        reply: Option<tokio::sync::oneshot::Receiver<()>>,
    },
    Failed,
}

pub struct IndexRunner {
    chain: crate::chain::ChainHandle,
    watch: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    state: RunnerState,
    #[cfg(test)]
    batch_pause_gate: Option<crate::block_decode_pool::DecodePauseGate>,
    _guard: std::sync::Arc<tokio::sync::OwnedMutexGuard<()>>,
}

pub(crate) fn check_consumers_against_prune(
    store: &crate::storage::HeaderStore,
    consumers: &[Box<dyn IndexConsumer>],
) -> Result<(), IndexError> {
    const { assert!(usize::BITS <= u64::BITS) };
    let prune_height = store.prune_state().prune_height();
    if prune_height == 0 {
        return Ok(());
    }
    for consumer in consumers {
        let tip_height = consumer.committed_tip().map_or(0, |tip| tip.height);
        if (tip_height as u64) < prune_height {
            return Err(IndexError::new(IndexErrorKind::PrunedBlocks {
                index: consumer.name(),
                tip_height,
                prune_height,
            }));
        }
    }
    Ok(())
}

pub(crate) fn open_consumers_with_heights(
    store: &crate::storage::HeaderStore,
    config: IndexConfig,
) -> (Vec<Box<dyn IndexConsumer>>, IndexHeights) {
    assert!(config.blockfilterindex || config.txindex);
    assert!(config.txindex || !config.electrumindex);
    let mut consumers = Vec::with_capacity(IndexName::COUNT);
    let mut add = |consumer: Box<dyn IndexConsumer>| {
        let height = consumer.committed_tip().map_or(0, |tip| tip.height);
        consumers.push(consumer);
        height
    };
    let blockfilter = config
        .blockfilterindex
        .then(|| add(Box::new(BlockFilterConsumer::open(store))));
    let transactions = config.txindex.then(|| TransactionIndexHeights {
        txpos: add(Box::new(TxposConsumer::open(store))),
        txid: add(Box::new(TxidConsumer::open(store))),
    });
    let electrum = config
        .electrumindex
        .then(|| add(Box::new(ElectrumConsumer::open(store))));
    assert!(!consumers.is_empty());
    assert!(consumers.len() <= IndexName::COUNT);
    (
        consumers,
        IndexHeights {
            blockfilter,
            transactions,
            electrum,
        },
    )
}

impl IndexRunner {
    #[cfg(test)]
    pub(crate) async fn open_handle(
        chain: crate::chain::ChainHandle,
        config: IndexConfig,
    ) -> Result<IndexRunner, IndexError> {
        Self::open_handle_with_heights(chain, config)
            .await
            .map(|(runner, _)| runner)
    }

    pub async fn open_handle_with_heights(
        chain: crate::chain::ChainHandle,
        config: IndexConfig,
    ) -> Result<(IndexRunner, IndexHeights), IndexError> {
        assert!(config.blockfilterindex || config.txindex);
        assert!(config.txindex || !config.electrumindex);
        let guard = chain
            .indexes
            .clone()
            .try_lock_owned()
            .map_err(|_| IndexError::new(IndexErrorKind::AlreadyRunning))?;
        match chain.open_indexes(config).await {
            Ok(Ok(opened)) => {
                assert!(!opened.consumers.is_empty());
                assert!(opened.consumers.len() <= IndexName::COUNT);
                let watch = chain.watch_receiver();
                let prep_pool = IndexPrepPool::new_or_single_thread(default_index_worker_count());
                let runner = IndexRunner {
                    chain,
                    watch,
                    state: RunnerState::Idle(RunnerResources {
                        consumers: opened.consumers,
                        prep_pool,
                    }),
                    #[cfg(test)]
                    batch_pause_gate: None,
                    _guard: std::sync::Arc::new(guard),
                };
                Ok((runner, opened.heights))
            }
            Ok(Err(error)) => Err(error),
            Err(crate::chain::ChainCallError::Closed) => {
                Err(IndexError::new(IndexErrorKind::ChainClosed))
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn with_block_filter_handle(
        chain: crate::chain::ChainHandle,
    ) -> Result<IndexRunner, IndexError> {
        IndexRunner::open_handle(
            chain,
            IndexConfig {
                blockfilterindex: true,
                txindex: false,
                electrumindex: false,
            },
        )
        .await
    }

    #[cfg(test)]
    pub(crate) fn set_batch_pause_gate(
        &mut self,
        gate: Option<crate::block_decode_pool::DecodePauseGate>,
    ) {
        self.batch_pause_gate = gate;
    }

    fn start_planned_batch(&mut self, mut resources: RunnerResources, planned: PlannedBatch) {
        assert!(!resources.consumers.is_empty());
        assert!(resources.consumers.len() <= IndexName::COUNT);
        let guard = std::sync::Arc::clone(&self._guard);
        #[cfg(test)]
        let pause_gate = self.batch_pause_gate.clone();
        let handle = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            if let Some(gate) = pause_gate {
                let never_stopped = std::sync::atomic::AtomicBool::new(false);
                gate.wait_if_paused_for_chain(&never_stopped);
            }
            let outcome =
                execute_planned_batch(&mut resources.consumers, planned, &mut resources.prep_pool);
            drop(guard);
            (resources, outcome)
        });
        self.state = RunnerState::Running(handle);
    }

    async fn finish_planning(&mut self) -> Result<bool, IndexError> {
        let RunnerState::Planning { reply, .. } = &mut self.state else {
            unreachable!("index batch plan pending");
        };
        let planned = reply.await;
        let RunnerState::Planning { resources, .. } =
            std::mem::replace(&mut self.state, RunnerState::Failed)
        else {
            unreachable!("index batch plan pending");
        };
        match planned {
            Ok(Ok(Some(planned))) => {
                self.start_planned_batch(resources, planned);
                Ok(true)
            }
            Ok(Ok(None)) => {
                self.state = RunnerState::Idle(resources);
                Ok(false)
            }
            Ok(Err(error)) => {
                self.state = RunnerState::Idle(resources);
                Err(error)
            }
            Err(_) => {
                self.state = RunnerState::Idle(resources);
                Err(IndexError::new(IndexErrorKind::ChainClosed))
            }
        }
    }

    async fn finish_running(&mut self) {
        let RunnerState::Running(handle) = &mut self.state else {
            unreachable!("index batch pending");
        };
        let completion = match handle.await {
            Ok((resources, outcome)) => {
                assert!(!resources.consumers.is_empty());
                assert!(resources.consumers.len() <= IndexName::COUNT);
                BatchCompletion::Idle { resources, outcome }
            }
            Err(_) => BatchCompletion::Failed,
        };
        self.state = RunnerState::Publishing {
            completion,
            reply: None,
        };
    }

    fn settle_completion(
        &mut self,
        completion: BatchCompletion,
        snapshot_published: bool,
    ) -> Result<Vec<IndexProgress>, IndexError> {
        match completion {
            BatchCompletion::Idle { resources, outcome } => {
                assert!(!resources.consumers.is_empty());
                assert!(resources.consumers.len() <= IndexName::COUNT);
                self.state = RunnerState::Idle(resources);
                match outcome {
                    Err(error) => Err(error),
                    Ok(commits) if snapshot_published => {
                        assert!(commits.len() <= IndexName::COUNT);
                        Ok(commits)
                    }
                    Ok(_) => Err(IndexError::new(IndexErrorKind::ChainClosed)),
                }
            }
            BatchCompletion::Failed => {
                self.state = RunnerState::Failed;
                Err(IndexError::new(IndexErrorKind::BatchTaskFailed))
            }
        }
    }

    async fn finish_publishing(&mut self) -> Result<Vec<IndexProgress>, IndexError> {
        let needs_send = match &self.state {
            RunnerState::Publishing { reply, .. } => reply.is_none(),
            _ => unreachable!("index snapshot publish pending"),
        };
        if needs_send {
            match self.chain.start_publish_snapshot().await {
                Ok(published) => {
                    let RunnerState::Publishing { reply, .. } = &mut self.state else {
                        unreachable!("index snapshot publish pending");
                    };
                    *reply = Some(published);
                }
                Err(crate::chain::ChainCallError::Closed) => {
                    let RunnerState::Publishing { completion, .. } =
                        std::mem::replace(&mut self.state, RunnerState::Failed)
                    else {
                        unreachable!("index snapshot publish pending");
                    };
                    return self.settle_completion(completion, false);
                }
            }
        }
        let published = {
            let RunnerState::Publishing {
                reply: Some(reply), ..
            } = &mut self.state
            else {
                unreachable!("index snapshot publish reply pending");
            };
            reply.await
        };
        let RunnerState::Publishing { completion, .. } =
            std::mem::replace(&mut self.state, RunnerState::Failed)
        else {
            unreachable!("index snapshot publish pending");
        };
        self.settle_completion(completion, published.is_ok())
    }

    pub async fn drain(&mut self) -> Result<(), IndexError> {
        if matches!(self.state, RunnerState::Planning { .. }) {
            self.finish_planning().await?;
        }
        if matches!(self.state, RunnerState::Running(_)) {
            self.finish_running().await;
        }
        if matches!(self.state, RunnerState::Publishing { .. }) {
            let _commits = self.finish_publishing().await?;
        }
        assert!(matches!(
            self.state,
            RunnerState::Idle(_) | RunnerState::Failed
        ));
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn run_all_to_height(&mut self, config: IndexConfig, height: usize) {
        let active = self.chain.snapshot().indexes;
        let mut caught_up = [
            !config.blockfilterindex || active.blockfilter.is_some_and(|h| h >= height),
            !config.txindex || active.txpos.is_some_and(|h| h >= height),
            !config.txindex || active.txid.is_some_and(|h| h >= height),
            !config.electrumindex || active.electrum.is_some_and(|h| h >= height),
        ];
        if caught_up.iter().all(|&ready| ready) {
            return;
        }
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.run(|progress| {
                assert!(progress.height <= height);
                caught_up[progress.name.slot()] = progress.height == height;
                if caught_up.iter().all(|&ready| ready) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Ok(())
            }),
        )
        .await
        .expect("all indexes must reach the requested height");
        assert!(
            matches!(
                result,
                Err(RunError::Stdout(ref error)) if error.kind() == std::io::ErrorKind::Interrupted
            ),
            "{result:?}"
        );
        assert!(caught_up.iter().all(|&ready| ready));
        self.drain().await.unwrap();
    }

    pub async fn run(
        &mut self,
        mut on_commit: impl FnMut(IndexProgress) -> Result<(), std::io::Error>,
    ) -> Result<std::convert::Infallible, RunError> {
        loop {
            match &self.state {
                RunnerState::Failed => {
                    return Err(RunError::Index(IndexError::new(
                        IndexErrorKind::BatchTaskFailed,
                    )));
                }
                RunnerState::Idle(resources) => {
                    self.watch.borrow_and_update();
                    let states: Vec<ConsumerState> = resources
                        .consumers
                        .iter()
                        .map(|consumer| ConsumerState::from_consumer(consumer.as_ref()))
                        .collect();
                    let request = IndexPlanRequest::new(states, BATCH_BLOCKS_MAX);
                    let reply = self
                        .chain
                        .start_plan_index_batch(request)
                        .await
                        .map_err(|_| {
                            RunError::Index(IndexError::new(IndexErrorKind::ChainClosed))
                        })?;
                    let RunnerState::Idle(resources) =
                        std::mem::replace(&mut self.state, RunnerState::Failed)
                    else {
                        unreachable!("index runner was idle");
                    };
                    self.state = RunnerState::Planning { resources, reply };
                }
                RunnerState::Planning { .. } => {
                    let started = self.finish_planning().await.map_err(RunError::Index)?;
                    if !started {
                        self.watch.changed().await.map_err(|_| {
                            RunError::Index(IndexError::new(IndexErrorKind::ChainClosed))
                        })?;
                    }
                }
                RunnerState::Running(_) => {
                    self.finish_running().await;
                }
                RunnerState::Publishing { .. } => {
                    let commits = self.finish_publishing().await.map_err(RunError::Index)?;
                    assert!(commits.len() <= IndexName::COUNT);
                    for progress in commits {
                        on_commit(progress).map_err(RunError::Stdout)?;
                    }
                    yield_now().await;
                }
            }
        }
    }
}

async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|context| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            context.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn make_coinbase(
        height: usize,
        tag: u32,
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&tag.to_le_bytes());
        crate::transaction::Transaction::new(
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
        .unwrap()
    }

    fn mine_block(
        prev: crate::block::BlockHeader,
        coinbase: crate::transaction::Transaction,
        rest: Vec<crate::transaction::Transaction>,
    ) -> crate::block::Block {
        let mut txids = Vec::with_capacity(1 + rest.len());
        txids.push(*coinbase.txid().as_byte_array());
        for tx in &rest {
            txids.push(*tx.txid().as_byte_array());
        }
        let merkle_root = crate::merkle::root(txids).hash;
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root,
            time: prev.time + 1,
            ..crate::chainparams::Network::Regtest.genesis()
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        }
    }

    fn checked_block(
        chain: &crate::chain::Chain,
        height: usize,
        block: &crate::block::Block,
    ) -> crate::block::CheckedBlock {
        let position = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        let mut raw = Vec::new();
        block.encode(&mut raw);
        crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
    }

    fn connect_blocks_on_chain(
        chain: &mut crate::chain::Chain,
        start_height: usize,
        blocks: &[crate::block::Block],
    ) {
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let checked: Vec<_> = blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(chain, start_height + offset, block))
            .collect();
        let (first, rest) = checked.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();
        chain.flush().unwrap();
    }

    fn open_sim_chain(
        disk: crate::storage::test_support::SimDisk,
    ) -> (
        crate::chain::Chain,
        crate::storage::test_support::SharedSimStorage,
    ) {
        let shared = crate::storage::test_support::SharedSimStorage::new(disk);
        let chain = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(shared.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        (chain, shared)
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum RecordedEvent {
        Genesis,
        Connect {
            height: usize,
            block_hash: bitcoin_hashes::sha256d::Hash,
            undo_non_empty: bool,
        },
        Disconnect {
            height: usize,
            block_hash: bitcoin_hashes::sha256d::Hash,
        },
        Commit(Option<super::ConsumerTip>),
    }

    struct RecordingConsumer {
        committed: Vec<bitcoin_hashes::sha256d::Hash>,
        pending_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
        events: Vec<RecordedEvent>,
    }

    impl RecordingConsumer {
        fn new() -> RecordingConsumer {
            RecordingConsumer {
                committed: Vec::new(),
                pending_hashes: Vec::new(),
                events: Vec::new(),
            }
        }
    }

    fn prepare_recording_block(block: &super::ConnectedBlock<'_>) -> super::PreparedConsumerBlock {
        super::PreparedConsumerBlock(Box::new(
            block.filter().decoded.block_hash() == block.block_hash,
        ))
    }

    impl super::IndexConsumer for RecordingConsumer {
        fn name(&self) -> super::IndexName {
            super::IndexName::BlockFilter
        }

        fn input(&self) -> super::BlockInput {
            super::BlockInput::Filter
        }

        fn committed_tip(&self) -> Option<super::ConsumerTip> {
            let height = self.committed.len().checked_sub(1)?;
            Some(super::ConsumerTip {
                height,
                block_hash: self.committed[height],
            })
        }

        fn block_hash_at(
            &self,
            _store: &crate::storage::HeaderStore,
            height: usize,
        ) -> Result<Option<bitcoin_hashes::sha256d::Hash>, super::IndexError> {
            Ok(self.committed.get(height).copied())
        }

        fn corrupt_meta_error(&self, height: usize) -> super::IndexError {
            super::IndexError::new(super::IndexErrorKind::CorruptFilterMeta { height })
        }

        fn on_genesis(
            &mut self,
            network: crate::chainparams::Network,
        ) -> Result<(), super::IndexError> {
            self.pending_hashes = vec![network.genesis().hash()];
            self.events.push(RecordedEvent::Genesis);
            Ok(())
        }

        fn prepare_connect_fn(&self) -> super::PrepareConnectFn {
            prepare_recording_block
        }

        fn finalize_connect(
            &mut self,
            height: std::num::NonZeroUsize,
            block_hash: bitcoin_hashes::sha256d::Hash,
            prepared: super::PreparedConsumerBlock,
        ) {
            if self.pending_hashes.is_empty() {
                self.pending_hashes = self.committed.clone();
            }
            assert_eq!(height.get(), self.pending_hashes.len());
            let undo_non_empty = *prepared.0.downcast::<bool>().unwrap();
            self.pending_hashes.push(block_hash);
            self.events.push(RecordedEvent::Connect {
                height: height.get(),
                block_hash,
                undo_non_empty,
            });
        }

        fn on_disconnect(
            &mut self,
            block: super::DisconnectedBlock,
        ) -> Result<(), super::IndexError> {
            if self.pending_hashes.is_empty() {
                self.pending_hashes = self.committed.clone();
            }
            let popped = self.pending_hashes.pop().unwrap();
            assert_eq!(popped, block.block_hash);
            assert_eq!(self.pending_hashes.len(), block.height.get());
            self.events.push(RecordedEvent::Disconnect {
                height: block.height.get(),
                block_hash: block.block_hash,
            });
            Ok(())
        }

        fn commit(
            &mut self,
            _store: &crate::chain::SharedHeaderStore,
            _reorg_epoch: u64,
        ) -> Result<bool, super::IndexError> {
            if !self.pending_hashes.is_empty() {
                self.committed = std::mem::take(&mut self.pending_hashes);
            }
            self.events
                .push(RecordedEvent::Commit(self.committed_tip()));
            Ok(true)
        }

        fn rollback(&mut self) {
            self.pending_hashes.clear();
        }
    }

    #[test]
    fn consumer_seam_delivers_connects_in_height_order_and_disconnects_in_reverse_order() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=5 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let mut consumer = RecordingConsumer::new();
        assert_eq!(super::IndexConsumer::committed_tip(&consumer), None);

        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 2),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 2),
            Ok(super::StepOutcome::Advanced { height: 3 })
        );
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Advanced { height: 5 })
        );
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Idle)
        );
        assert_eq!(
            consumer.events,
            vec![
                RecordedEvent::Genesis,
                RecordedEvent::Connect {
                    height: 1,
                    block_hash: blocks[0].header.hash(),
                    undo_non_empty: true,
                },
                RecordedEvent::Commit(Some(super::ConsumerTip {
                    height: 1,
                    block_hash: blocks[0].header.hash(),
                })),
                RecordedEvent::Connect {
                    height: 2,
                    block_hash: blocks[1].header.hash(),
                    undo_non_empty: true,
                },
                RecordedEvent::Connect {
                    height: 3,
                    block_hash: blocks[2].header.hash(),
                    undo_non_empty: true,
                },
                RecordedEvent::Commit(Some(super::ConsumerTip {
                    height: 3,
                    block_hash: blocks[2].header.hash(),
                })),
                RecordedEvent::Connect {
                    height: 4,
                    block_hash: blocks[3].header.hash(),
                    undo_non_empty: true,
                },
                RecordedEvent::Connect {
                    height: 5,
                    block_hash: blocks[4].header.hash(),
                    undo_non_empty: true,
                },
                RecordedEvent::Commit(Some(super::ConsumerTip {
                    height: 5,
                    block_hash: blocks[4].header.hash(),
                })),
            ]
        );

        let mut fork_prev = blocks[1].header;
        let mut fork_blocks = Vec::new();
        for height in 3..=7 {
            let cb = make_coinbase(
                height,
                100 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(fork_prev, cb, Vec::new());
            fork_prev = block.header;
            fork_blocks.push(block);
        }
        let fork_headers: Vec<_> = fork_blocks.iter().map(|block| block.header).collect();
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorged,
            Some(crate::chain::Extended::Reorged { fork_height: 2, .. })
        ));

        consumer.events.clear();
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Rewound { height: 2 })
        );
        assert_eq!(
            consumer.events,
            vec![
                RecordedEvent::Disconnect {
                    height: 5,
                    block_hash: blocks[4].header.hash(),
                },
                RecordedEvent::Disconnect {
                    height: 4,
                    block_hash: blocks[3].header.hash(),
                },
                RecordedEvent::Disconnect {
                    height: 3,
                    block_hash: blocks[2].header.hash(),
                },
                RecordedEvent::Commit(Some(super::ConsumerTip {
                    height: 2,
                    block_hash: blocks[1].header.hash(),
                })),
            ]
        );
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Idle)
        );

        let checked_fork: Vec<_> = fork_blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(&chain, 3 + offset, block))
            .collect();
        let (first, rest) = checked_fork.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();

        consumer.events.clear();
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Advanced { height: 7 })
        );
        assert_eq!(consumer.events.len(), 6);
        for (index, fork_block) in fork_blocks.iter().enumerate() {
            assert_eq!(
                consumer.events[index],
                RecordedEvent::Connect {
                    height: 3 + index,
                    block_hash: fork_block.header.hash(),
                    undo_non_empty: true,
                }
            );
        }
    }

    #[test]
    fn block_filter_consumer_tracks_spends_survives_crashes_reorgs_and_restart_catchup() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());

        let mut prev = network.genesis();
        let mut all_blocks = Vec::new();
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb1_txid = cb1.txid();
        let block1 = mine_block(prev, cb1, Vec::new());
        prev = block1.header;
        all_blocks.push(block1);

        for height in 2..=101 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            all_blocks.push(block);
        }

        let spend_tx = crate::transaction::Transaction::new(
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
                    value: 4_000_000_000,
                    script_pubkey: vec![0x53, 0x54],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xaa, 0xbb],
                },
            ],
            0,
        )
        .unwrap();
        let cb102 = make_coinbase(
            102,
            102,
            vec![crate::transaction::TxOut {
                value: 6_000_000_000,
                script_pubkey: vec![0x55],
            }],
        );
        let block102 = mine_block(prev, cb102, vec![spend_tx]);
        prev = block102.header;
        all_blocks.push(block102);

        for height in 103..=105 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x56],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            all_blocks.push(block);
        }

        connect_blocks_on_chain(&mut chain, 1, &all_blocks);
        assert_eq!(chain.filter_height(), None);
        assert_eq!(chain.read_block_filter(0), Ok(None));

        let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(
            super::IndexConsumer::name(&consumer),
            super::IndexName::BlockFilter
        );
        assert_eq!(super::IndexConsumer::name(&consumer).name(), "blockfilter");

        let second_sector = crate::storage::SECTOR_SIZE + 10;
        shared
            .disk()
            .corrupt_bit(crate::storage::FileId::BlockMeta, second_sector, 0);
        let error = super::step_consumer(&chain, &mut consumer, 50).unwrap_err();
        assert_eq!(
            error.to_string(),
            "corrupt block metadata while reading heights 1..=49"
        );
        assert_eq!(consumer.effective_tip(), None);
        shared
            .disk()
            .corrupt_bit(crate::storage::FileId::BlockMeta, second_sector, 0);

        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 50),
            Ok(super::StepOutcome::Advanced { height: 49 })
        );
        assert_eq!(chain.filter_height(), Some(49));
        chain.flush().unwrap();

        let lagged_disk = shared.disk().reboot();
        let (mut restarted_chain, restarted_shared) = open_sim_chain(lagged_disk);
        assert_eq!(restarted_chain.connected_height(), 105);
        assert_eq!(restarted_chain.filter_height(), Some(49));

        let mut restarted_consumer = restarted_chain
            .with_store(super::BlockFilterConsumer::open)
            .unwrap();
        let before_catchup = restarted_shared.disk().reboot();
        restarted_shared.disk().clear_trace();
        assert_eq!(
            super::step_consumer(&restarted_chain, &mut restarted_consumer, 64),
            Ok(super::StepOutcome::Advanced { height: 105 })
        );
        assert_eq!(
            super::step_consumer(&restarted_chain, &mut restarted_consumer, 64),
            Ok(super::StepOutcome::Idle)
        );
        restarted_chain.flush().unwrap();
        let ops = restarted_shared.disk().ops().to_vec();
        assert!(!ops.is_empty());

        let genesis_filter = crate::blockfilter::BasicFilter::from_elements(
            network.genesis().hash(),
            [network.genesis_output_script()],
        );
        let mut expected_chain = crate::blockfilter::FilterHeaderChain::new();
        let genesis_header = expected_chain.push_filter(&genesis_filter);
        let stored0 = restarted_chain.read_block_filter(0).unwrap().unwrap();
        assert_eq!(stored0.bytes(), genesis_filter.as_bytes());
        assert_eq!(stored0.filter_header, genesis_header);
        assert_eq!(
            stored0.block_hash_display().to_string(),
            crate::chain::hash_display(network.genesis().hash()).to_string()
        );
        assert_eq!(
            stored0.filter_header_display().to_string(),
            crate::chain::hash_display(genesis_header).to_string()
        );

        let stored105 = restarted_chain.read_block_filter(105).unwrap().unwrap();
        assert_eq!(
            stored105.block_hash_display().to_string(),
            crate::chain::hash_display(all_blocks[104].header.hash()).to_string()
        );
        assert_eq!(restarted_chain.read_block_filter(106), Ok(None));

        let stored102 = restarted_chain.read_block_filter(102).unwrap().unwrap();
        let decoded102 = crate::blockfilter::BasicFilter::decode(
            all_blocks[101].header.hash(),
            stored102.bytes(),
        )
        .unwrap();
        assert!(decoded102.match_script(&[0x51]));
        assert!(decoded102.match_script(&[0x53, 0x54]));
        assert!(decoded102.match_script(&[0x55]));
        assert!(!decoded102.match_script(&[crate::script::OP_RETURN, 0x02, 0xaa, 0xbb]));

        for (op_index, op) in ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &before_catchup,
                &ops,
                op_index,
                None,
            );
            let (mut recovered_chain, _) = open_sim_chain(crashed);
            let mut recovered_consumer = recovered_chain
                .with_store(super::BlockFilterConsumer::open)
                .unwrap();
            let mut steps = 0;
            while super::step_consumer(&recovered_chain, &mut recovered_consumer, 64).unwrap()
                != super::StepOutcome::Idle
            {
                steps += 1;
                assert!(steps <= 3);
            }
            assert_eq!(recovered_chain.filter_height(), Some(105));
            assert_eq!(
                recovered_chain.read_block_filter(105).unwrap(),
                restarted_chain.read_block_filter(105).unwrap()
            );
            if matches!(op, crate::storage::test_support::RecordedOp::Write { .. }) {
                let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                    &before_catchup,
                    &ops,
                    op_index,
                    Some(512),
                );
                let (recovered_torn, _) = open_sim_chain(torn);
                let mut torn_consumer = recovered_torn
                    .with_store(super::BlockFilterConsumer::open)
                    .unwrap();
                while super::step_consumer(&recovered_torn, &mut torn_consumer, 64).unwrap()
                    != super::StepOutcome::Idle
                {}
                assert_eq!(recovered_torn.filter_height(), Some(105));
            }
            let _ = &mut recovered_chain;
        }

        let (mut reorg_chain, _) = open_sim_chain(restarted_shared.disk().reboot());
        let mut branch_prev = all_blocks[101].header;
        let mut branch_blocks = Vec::new();
        for height in 103..=106 {
            let cb = make_coinbase(
                height,
                500 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x57],
                }],
            );
            let block = mine_block(branch_prev, cb, Vec::new());
            branch_prev = block.header;
            branch_blocks.push(block);
        }
        let branch_headers: Vec<_> = branch_blocks.iter().map(|block| block.header).collect();
        reorg_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&branch_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        let checked_branch: Vec<_> = branch_blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(&reorg_chain, 103 + offset, block))
            .collect();
        let (first, rest) = checked_branch.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        reorg_chain.connect_blocks(first, &rest_refs).unwrap();

        assert_eq!(reorg_chain.filter_height(), None);
        assert_eq!(reorg_chain.read_block_filter(103), Ok(None));
        assert_eq!(
            reorg_chain.read_block_filter(102).unwrap(),
            restarted_chain.read_block_filter(102).unwrap()
        );

        let mut reorg_consumer = reorg_chain
            .with_store(super::BlockFilterConsumer::open)
            .unwrap();
        assert_eq!(
            super::step_consumer(&reorg_chain, &mut reorg_consumer, 64),
            Ok(super::StepOutcome::Rewound { height: 102 })
        );
        assert_eq!(reorg_chain.filter_height(), Some(102));
        assert_eq!(
            super::step_consumer(&reorg_chain, &mut reorg_consumer, 64),
            Ok(super::StepOutcome::Advanced { height: 106 })
        );
        assert_eq!(reorg_chain.filter_height(), Some(106));
        let new103 = reorg_chain.read_block_filter(103).unwrap().unwrap();
        let decoded103 =
            crate::blockfilter::BasicFilter::decode(branch_blocks[0].header.hash(), new103.bytes())
                .unwrap();
        assert!(decoded103.match_script(&[0x57]));
        assert!(!decoded103.match_script(&[0x56]));
    }

    #[test]
    fn format_2_undo_under_format_3_undo_reads_indexes_and_reorgs_like_format_3_only() {
        const FORMAT_2_BLOCKS: usize = 103;

        let network = crate::chainparams::Network::Regtest;
        let output = |value: i64, script: &[u8]| crate::transaction::TxOut {
            value,
            script_pubkey: script.to_vec(),
        };
        let spend = |previous: &[(bitcoin_hashes::sha256d::Hash, u32)],
                     outputs: Vec<crate::transaction::TxOut>| {
            crate::transaction::Transaction::new(
                1,
                previous
                    .iter()
                    .map(|&(txid, vout)| crate::transaction::TxIn {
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
        let mut blocks: Vec<crate::block::Block> = Vec::new();
        let mut coinbases = Vec::new();
        let extend = |blocks: &mut Vec<crate::block::Block>,
                      tag: u32,
                      rest: Vec<crate::transaction::Transaction>| {
            let height = blocks.len() + 1;
            let prev = blocks
                .last()
                .map_or_else(|| network.genesis(), |block| block.header);
            let coinbase = make_coinbase(height, tag, vec![output(5_000_000_000, &[0x51])]);
            let txid = coinbase.txid();
            blocks.push(mine_block(prev, coinbase, rest));
            txid
        };
        for _ in 1..=101 {
            coinbases.push(extend(&mut blocks, 0, Vec::new()));
        }
        let split = spend(
            &[(coinbases[1], 0), (coinbases[0], 0)],
            vec![
                output(4_000_000_000, &[0x52]),
                output(5_999_000_000, &[0x53, 0x54]),
            ],
        );
        let split_txid = split.txid();
        let same_block = spend(&[(split_txid, 0)], vec![output(3_999_000_000, &[0x55])]);
        let same_block_txid = same_block.txid();
        extend(&mut blocks, 0, vec![split, same_block]);
        extend(&mut blocks, 0, Vec::new());
        assert_eq!(blocks.len(), FORMAT_2_BLOCKS);
        let across = spend(
            &[(same_block_txid, 0), (coinbases[2], 0), (split_txid, 1)],
            vec![output(14_990_000_000, &[0x56]), output(1_000_000, &[0x57])],
        );
        let across_txid = across.txid();
        let after = spend(&[(across_txid, 1)], vec![output(900_000, &[0x58])]);
        extend(&mut blocks, 0, vec![across, after]);
        let last = spend(&[(across_txid, 0)], vec![output(14_000_000_000, &[0x51])]);
        extend(&mut blocks, 0, vec![last]);

        let mut branch = blocks[..101].to_vec();
        let branch_spend = spend(&[(coinbases[0], 0)], vec![output(4_000_000_000, &[0x59])]);
        extend(&mut branch, 7, vec![branch_spend]);
        for _ in 103..=106 {
            extend(&mut branch, 7, Vec::new());
        }

        let index_filters = |chain: &crate::chain::Chain| {
            let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();
            for _ in 0..8 {
                if super::step_consumer(chain, &mut consumer, 64).unwrap()
                    == super::StepOutcome::Idle
                {
                    return;
                }
            }
            panic!("the filter index does not reach the tip");
        };
        let assert_same = |chain: &crate::chain::Chain,
                           reference: &crate::chain::Chain,
                           blocks: &[crate::block::Block]| {
            assert_eq!(chain.connected_height(), blocks.len());
            assert_eq!(chain.utxo_stats().unwrap(), reference.utxo_stats().unwrap());
            assert_eq!(chain.filter_height(), Some(blocks.len()));
            for (height, block) in (1..).zip(blocks) {
                let plan = |chain: &crate::chain::Chain| {
                    chain.block_read_plan(block.header.hash()).unwrap()
                };
                let (plan, reference_plan) = (plan(chain), plan(reference));
                let stored = plan.read_raw_and_spent(u32::MAX).unwrap().unwrap();
                assert_eq!(
                    stored,
                    reference_plan
                        .read_raw_and_spent(u32::MAX)
                        .unwrap()
                        .unwrap()
                );
                for details in [
                    crate::rpc::block_details::TransactionDetails::Fee,
                    crate::rpc::block_details::TransactionDetails::FeeAndPrevouts,
                ] {
                    let json = |plan: &crate::chain::BlockReadPlan| {
                        crate::rpc::block_details::BlockWithSpent::read(plan, network)
                            .unwrap()
                            .unwrap()
                            .into_json(details)
                            .unwrap()
                    };
                    let block_json = json(&plan);
                    assert_eq!(block_json, json(&reference_plan));
                    assert_eq!(
                        block_json.contains("\"fee\""),
                        !block.transactions.as_ref().unwrap().rest.is_empty()
                    );
                }
                assert_eq!(
                    chain.read_block_filter(height).unwrap().unwrap(),
                    reference.read_block_filter(height).unwrap().unwrap()
                );
            }
        };
        let reorg = |chain: &mut crate::chain::Chain| {
            let headers: Vec<_> = branch[101..].iter().map(|block| block.header).collect();
            let extended = chain
                .extend_on_locator(
                    crate::fixtures::headers_batch(&headers),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .unwrap();
            assert_eq!(
                extended,
                Some(crate::chain::Extended::Reorged {
                    full: false,
                    fork_height: 101,
                })
            );
            let checked: Vec<_> = (102..)
                .zip(&branch[101..])
                .map(|(height, block)| checked_block(chain, height, block))
                .collect();
            let (first, rest) = checked.split_first().unwrap();
            chain
                .connect_blocks(first, &rest.iter().collect::<Vec<_>>())
                .unwrap();
        };
        let new_disk = crate::storage::test_support::SimDisk::new;

        let (mut reference, _) = open_sim_chain(new_disk());
        connect_blocks_on_chain(&mut reference, 1, &blocks);
        index_filters(&reference);

        let (mut old_chain, old_storage) = open_sim_chain(new_disk());
        connect_blocks_on_chain(&mut old_chain, 1, &blocks[..FORMAT_2_BLOCKS]);
        old_chain.flush().unwrap();
        drop(old_chain);
        let mut old_disk = old_storage.disk().reboot();
        crate::storage::test_support::rewrite_sim_disk_undo_to_v2(&mut old_disk, network);
        crate::storage::test_support::downgrade_sim_disk_to_v5(&mut old_disk, network);
        let undo_versions = |disk: &crate::storage::test_support::SimDisk| -> Vec<u8> {
            disk.durable_bytes(crate::storage::FileId::UndoSegment(0))
                .chunks(crate::storage::SECTOR_SIZE)
                .map(|record| record[0])
                .collect()
        };
        let old_undo = old_disk
            .durable_bytes(crate::storage::FileId::UndoSegment(0))
            .to_vec();
        assert_eq!(undo_versions(&old_disk), [2; FORMAT_2_BLOCKS]);

        let (mut chain, storage) = open_sim_chain(old_disk);
        assert_eq!(chain.connected_height(), FORMAT_2_BLOCKS);
        connect_blocks_on_chain(&mut chain, FORMAT_2_BLOCKS + 1, &blocks[FORMAT_2_BLOCKS..]);
        index_filters(&chain);
        assert_same(&chain, &reference, &blocks);
        chain.flush().unwrap();
        drop(chain);

        let disk = storage.disk().reboot();
        assert_eq!(
            undo_versions(&disk),
            [[2; FORMAT_2_BLOCKS].as_slice(), &[3, 3]].concat()
        );
        assert!(
            disk.durable_bytes(crate::storage::FileId::UndoSegment(0))
                .starts_with(&old_undo)
        );
        let (mut restarted, _) = open_sim_chain(disk);
        assert_same(&restarted, &reference, &blocks);

        reorg(&mut restarted);
        reorg(&mut reference);
        index_filters(&restarted);
        index_filters(&reference);
        assert_same(&restarted, &reference, &branch);
        let (mut branch_only, _) = open_sim_chain(new_disk());
        connect_blocks_on_chain(&mut branch_only, 1, &branch);
        assert_eq!(
            restarted.utxo_stats().unwrap(),
            branch_only.utxo_stats().unwrap()
        );
    }

    async fn connect_blocks_on_handle(
        handle: &crate::chain::ChainHandle,
        start_height: usize,
        blocks: &[crate::block::Block],
    ) {
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        handle
            .extend_headers(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .await
            .unwrap()
            .unwrap();
        handle.connect_range(start_height, blocks).await;
    }

    #[test]
    fn reorg_to_genesis_keeps_genesis_filter_and_errors_are_reported_cleanly() {
        let memory_chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        assert_eq!(memory_chain.filter_height(), None);
        assert_eq!(memory_chain.read_block_filter(0), Ok(None));
        let mut recorder = RecordingConsumer::new();
        assert_eq!(
            super::step_consumer(&memory_chain, &mut recorder, 1)
                .unwrap_err()
                .kind(),
            super::IndexErrorKind::NoStore
        );
        let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(memory_chain);
        let open_err = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(super::IndexRunner::open_handle(
                handle,
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: false,
                    electrumindex: false,
                },
            ))
            .err()
            .map(super::IndexError::kind);
        assert_eq!(open_err, Some(super::IndexErrorKind::NoStore));
        owner.shutdown_without_flush_blocking().unwrap();

        let io_err = crate::storage::StorageError::from_io(
            crate::storage::FileId::FilterMeta,
            crate::storage::Operation::Write,
            &std::io::Error::new(std::io::ErrorKind::StorageFull, "full"),
        );
        assert!(super::IndexError::from(io_err).is_storage());
        assert!(
            !super::IndexError::new(super::IndexErrorKind::CorruptBlock { height: 1 }).is_storage()
        );
        for kind in [
            super::IndexErrorKind::NoStore,
            super::IndexErrorKind::Storage(io_err),
            super::IndexErrorKind::CorruptBlock { height: 1 },
            super::IndexErrorKind::CorruptUndo {
                height: 2,
                error: crate::undo::UndoError::BlockHashMismatch,
            },
            super::IndexErrorKind::CorruptFilterMeta { height: 3 },
            super::IndexErrorKind::CorruptFilter { height: 4 },
        ] {
            assert!(!super::IndexError::new(kind).to_string().is_empty());
        }

        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block1 = mine_block(network.genesis(), cb1, Vec::new());
        connect_blocks_on_chain(&mut chain, 1, &[block1]);

        let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );
        assert_eq!(chain.filter_height(), Some(1));
        assert!(chain.read_block_filter(1).unwrap().is_some());
        assert_eq!(chain.read_block_filter(2), Ok(None));

        let mut fork_prev = network.genesis();
        let mut fork_blocks = Vec::new();
        for height in 1..=2 {
            let cb = make_coinbase(
                height,
                50 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(fork_prev, cb, Vec::new());
            fork_prev = block.header;
            fork_blocks.push(block);
        }
        let fork_headers: Vec<_> = fork_blocks.iter().map(|block| block.header).collect();
        chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(chain.read_block_filter(1), Ok(None));

        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Rewound { height: 0 })
        );
        assert_eq!(chain.filter_height(), Some(0));

        let checked_fork: Vec<_> = fork_blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(&chain, 1 + offset, block))
            .collect();
        let (first, rest) = checked_fork.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();

        shared
            .disk()
            .set_fail_at(2, std::io::ErrorKind::StorageFull);
        let failed = super::step_consumer(&chain, &mut consumer, 10).unwrap_err();
        assert!(matches!(failed.kind(), super::IndexErrorKind::Storage(_)));
        shared.disk().clear_fail();
        assert_eq!(chain.filter_height(), Some(0));

        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Advanced { height: 2 })
        );
        assert_eq!(chain.filter_height(), Some(2));
        chain.flush().unwrap();

        shared
            .disk()
            .corrupt_bit(crate::storage::FileId::FilterSegment(0), 0, 0);
        assert_eq!(
            chain.read_block_filter(0).unwrap_err().kind(),
            super::IndexErrorKind::CorruptFilter { height: 0 }
        );

        for (raw_block, label) in [
            (
                {
                    let mut bytes = Vec::new();
                    fork_blocks[0].encode(&mut bytes);
                    bytes.push(0x00);
                    bytes
                },
                "trailing_byte",
            ),
            (
                {
                    let mut bytes = Vec::new();
                    fork_blocks[1].encode(&mut bytes);
                    bytes
                },
                "wrong_hash",
            ),
            (
                {
                    let header_only = crate::block::Block {
                        header: fork_blocks[0].header,
                        transactions: None,
                    };
                    let mut bytes = Vec::new();
                    header_only.encode(&mut bytes);
                    bytes
                },
                "header_only",
            ),
        ] {
            let bad_shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let (mut bad_store, _) =
                crate::storage::HeaderStore::open(Box::new(bad_shared.clone()), network).unwrap();
            let fork_hdrs = [fork_blocks[0].header];
            let (_, work1) = crate::pow::proven(&fork_hdrs[0], network).unwrap();
            let (_, work0) = crate::pow::proven(&network.genesis(), network).unwrap();
            bad_store
                .commit(
                    0,
                    &[],
                    &network.genesis(),
                    &fork_hdrs,
                    fork_hdrs[0].hash(),
                    work0.saturating_add(work1),
                )
                .unwrap();
            let raw_undo = vec![0u8; crate::undo::UNDO_RAW_SIZE_MIN as usize];
            bad_store
                .append_blocks(&[crate::storage::BlockRecord {
                    raw_block: &raw_block,
                    raw_undo: &raw_undo,
                    tx_count: 1,
                    out_count: 1,
                }])
                .unwrap();
            let mut bad_chain = crate::chain::Chain::new(network);
            bad_chain
                .extend(
                    crate::fixtures::headers_batch(&fork_hdrs),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            bad_chain.replace_store_for_test(bad_store);
            let mut bad_consumer = bad_chain
                .with_store(super::BlockFilterConsumer::open)
                .unwrap();
            assert_eq!(
                super::step_consumer(&bad_chain, &mut bad_consumer, 10)
                    .unwrap_err()
                    .kind(),
                super::IndexErrorKind::CorruptBlock { height: 1 },
                "{label}"
            );
        }
    }

    #[test]
    fn index_runner_wakes_on_chain_change_and_commits_async() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let (chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let mut watch = handle.watch_receiver();
            let wait_pending =
                tokio::time::timeout(std::time::Duration::from_millis(20), watch.changed()).await;
            assert!(wait_pending.is_err());

            let mut runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: false,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            let commits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let commits_ref = std::rc::Rc::clone(&commits);

            let run_future = async move {
                let _ = runner
                    .run(|progress| {
                        commits_ref
                            .borrow_mut()
                            .push((progress.name.name(), progress.height));
                        Ok(())
                    })
                    .await;
            };
            let driver = async {
                while commits.borrow().is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                assert_eq!(commits.borrow().as_slice(), &[("blockfilter", 0)]);
                let cb1 = make_coinbase(
                    1,
                    1,
                    vec![crate::transaction::TxOut {
                        value: 5_000_000_000,
                        script_pubkey: vec![0x51],
                    }],
                );
                let block1 = mine_block(network.genesis(), cb1, Vec::new());
                connect_blocks_on_handle(&handle, 1, &[block1]).await;
                while commits.borrow().len() < 2 {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                assert_eq!(
                    commits.borrow().as_slice(),
                    &[("blockfilter", 0), ("blockfilter", 1)]
                );
                assert_eq!(handle.filter_height().await.unwrap(), Some(1));
            };

            let mut run_pin = std::pin::pin!(run_future);
            let mut driver_pin = std::pin::pin!(driver);
            let done = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                std::future::poll_fn(|context| {
                    if driver_pin.as_mut().poll(context).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                    let _ = run_pin.as_mut().poll(context);
                    std::task::Poll::Pending
                }),
            )
            .await;
            assert!(done.is_ok());
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn bounded_rewind_rolls_back_on_mid_rewind_error_and_rejects_mismatched_genesis() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=35 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 64),
            Ok(super::StepOutcome::Advanced { height: 35 })
        );
        assert_eq!(chain.filter_height(), Some(35));

        let mut fork_prev = blocks[28].header;
        let mut fork_blocks = Vec::new();
        for height in 30..=36 {
            let cb = make_coinbase(
                height,
                200 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(fork_prev, cb, Vec::new());
            fork_prev = block.header;
            fork_blocks.push(block);
        }
        let fork_headers: Vec<_> = fork_blocks.iter().map(|block| block.header).collect();
        chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        let checked_fork: Vec<_> = fork_blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(&chain, 30 + offset, block))
            .collect();
        let (first, rest) = checked_fork.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();
        assert_eq!(chain.filter_height(), None);
        chain.flush().unwrap();

        let stale_meta = chain
            .with_store(|store| store.persisted_filter_meta(32).unwrap())
            .unwrap();
        let corrupt_stale_disk = shared.disk().reboot();
        {
            let mut stale_disk = corrupt_stale_disk.clone();
            stale_disk.corrupt_bit(
                crate::storage::FileId::FilterSegment(stale_meta.filter_segment),
                (stale_meta.filter_sector as usize) * crate::storage::SECTOR_SIZE,
                0,
            );
            let (stale_chain, _) = open_sim_chain(stale_disk);
            assert_eq!(stale_chain.read_block_filter(32), Ok(None));
        }

        shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        let mid_err = super::step_consumer(&chain, &mut consumer, 10).unwrap_err();
        assert!(matches!(mid_err.kind(), super::IndexErrorKind::Storage(_)));
        shared.disk().clear_fail();

        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 2),
            Ok(super::StepOutcome::Rewound { height: 33 })
        );
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 2),
            Ok(super::StepOutcome::Rewound { height: 31 })
        );
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Rewound { height: 29 })
        );
        assert_eq!(chain.filter_height(), Some(29));
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 10),
            Ok(super::StepOutcome::Advanced { height: 36 })
        );
        assert_eq!(chain.filter_height(), Some(36));
        chain.flush().unwrap();

        let mut bad_meta_disk = shared.disk().reboot();
        let (bad_meta_chain, bad_meta_shared) = open_sim_chain(bad_meta_disk.clone());
        bad_meta_shared
            .disk()
            .corrupt_bit(crate::storage::FileId::FilterMeta, 100, 0);
        assert_eq!(
            bad_meta_chain.read_block_filter(0).unwrap_err().kind(),
            super::IndexErrorKind::CorruptFilterMeta { height: 0 }
        );
        bad_meta_disk.corrupt_bit(crate::storage::FileId::FilterMeta, 100, 0);

        let mut bad_genesis_consumer = RecordingConsumer::new();
        bad_genesis_consumer.committed.push(blocks[0].header.hash());
        assert_eq!(
            super::step_consumer(&chain, &mut bad_genesis_consumer, 1)
                .unwrap_err()
                .kind(),
            super::IndexErrorKind::CorruptFilterMeta { height: 0 }
        );
    }

    #[test]
    fn post_superblock_truncation_io_error_keeps_store_and_consumer_consistent() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=35 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 64),
            Ok(super::StepOutcome::Advanced { height: 35 })
        );
        chain.flush().unwrap();

        let mut fork_prev = blocks[9].header;
        let mut fork_blocks = Vec::new();
        for height in 11..=36 {
            let cb = make_coinbase(
                height,
                400 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(fork_prev, cb, Vec::new());
            fork_prev = block.header;
            fork_blocks.push(block);
        }
        let fork_headers: Vec<_> = fork_blocks.iter().map(|block| block.header).collect();
        chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();

        let before_rewind = shared.disk().reboot();
        let mut saw_pre_commit_fail = false;
        let mut saw_post_commit_fail = false;
        for fail_at in 0..128 {
            let (mut fail_chain, fail_shared) = open_sim_chain(before_rewind.clone());
            let mut fail_consumer = fail_chain
                .with_store(super::BlockFilterConsumer::open)
                .unwrap();
            fail_shared
                .disk()
                .set_fail_at(fail_at, std::io::ErrorKind::PermissionDenied);
            let step = super::step_consumer(&fail_chain, &mut fail_consumer, 64);
            fail_shared.disk().clear_fail();
            match step {
                Ok(super::StepOutcome::Rewound { height: 10 }) => break,
                Ok(other) => panic!("unexpected outcome at op {fail_at}: {other:?}"),
                Err(err) => {
                    assert!(matches!(err.kind(), super::IndexErrorKind::Storage(_)));
                    if fail_chain.filter_height() == Some(10) {
                        saw_post_commit_fail = true;
                        assert_eq!(
                            super::IndexConsumer::committed_tip(&fail_consumer),
                            Some(super::ConsumerTip {
                                height: 10,
                                block_hash: blocks[9].header.hash(),
                            })
                        );
                        assert_eq!(
                            super::step_consumer(&fail_chain, &mut fail_consumer, 64),
                            Ok(super::StepOutcome::Idle)
                        );
                    } else {
                        saw_pre_commit_fail = true;
                        assert_eq!(
                            super::IndexConsumer::committed_tip(&fail_consumer),
                            Some(super::ConsumerTip {
                                height: 35,
                                block_hash: blocks[34].header.hash(),
                            })
                        );
                        assert_eq!(
                            super::step_consumer(&fail_chain, &mut fail_consumer, 64),
                            Ok(super::StepOutcome::Rewound { height: 10 })
                        );
                    }
                    let checked_fork: Vec<_> = fork_blocks
                        .iter()
                        .enumerate()
                        .map(|(offset, block)| checked_block(&fail_chain, 11 + offset, block))
                        .collect();
                    let (first, rest) = checked_fork.split_first().unwrap();
                    let rest_refs: Vec<_> = rest.iter().collect();
                    fail_chain.connect_blocks(first, &rest_refs).unwrap();
                    assert_eq!(
                        super::step_consumer(&fail_chain, &mut fail_consumer, 64),
                        Ok(super::StepOutcome::Advanced { height: 36 })
                    );
                    assert_eq!(fail_chain.filter_height(), Some(36));
                }
            }
        }
        assert!(saw_pre_commit_fail);
        assert!(saw_post_commit_fail);
    }

    #[test]
    fn restart_if_below_publishes_the_reset_tip_once() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block1 = mine_block(network.genesis(), cb1, Vec::new());
        chain
            .extend(
                crate::fixtures::headers_batch(&[block1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let mut snapshots = chain.watch_snapshots();
        assert_eq!(snapshots.borrow().tip().height(), 1);
        let high_work = crate::pow::Work::from_be_bytes([0xff; 32]);
        chain.restart_if_below(high_work).unwrap();
        assert!(snapshots.has_changed().unwrap());
        assert_eq!(snapshots.borrow_and_update().tip().height(), 0);

        chain.restart_if_below(high_work).unwrap();
        assert!(!snapshots.has_changed().unwrap());
    }

    #[test]
    fn step_consumer_idles_while_header_commit_is_in_flight_and_wakes_on_finish() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block1 = mine_block(network.genesis(), cb1, Vec::new());
        let cb2 = make_coinbase(
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block2 = mine_block(block1.header, cb2, Vec::new());
        connect_blocks_on_chain(&mut chain, 1, &[block1]);

        let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();

        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&[block2.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let crate::chain::ChainStep::Pending(token, commit) = step else {
            panic!("persistent chain extend must yield a pending commit");
        };
        assert!(chain.is_commit_in_flight());
        assert_eq!(chain.committed_blocks_height(), None);
        assert_eq!(chain.committed_block_hash(0), None);
        assert_eq!(chain.filter_height(), None);
        assert_eq!(chain.read_block_filter(0), Ok(None));
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 2).unwrap(),
            super::StepOutcome::Idle
        );

        let mut snapshots = chain.watch_snapshots();
        assert_eq!(snapshots.borrow_and_update().tip().height(), 1);
        let completed = commit.run();
        chain.finish_header_commit(token, completed).unwrap();
        assert!(!chain.is_commit_in_flight());
        assert!(snapshots.has_changed().unwrap());
        assert_eq!(snapshots.borrow().tip().height(), 2);
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 2).unwrap(),
            super::StepOutcome::Advanced { height: 1 }
        );
        assert_eq!(chain.filter_height(), Some(1));
    }

    fn open_sim_inner(
        storage: crate::storage::test_support::SharedSimStorage,
    ) -> crate::chain::ChainInner {
        crate::chain::ChainInner::open_with_storage_work_min_and_nursery::<
            std::convert::Infallible,
        >(
            crate::chainparams::Network::Regtest,
            Box::new(storage),
            crate::fixtures::CLOCK,
            crate::pow::Work::from_be_bytes(crate::chainparams::Network::Regtest.chain_work_min()),
            std::num::NonZeroUsize::new(1 << 20).unwrap(),
            crate::script_pool::ScriptPool::single_thread(),
            &mut |_| Ok(()),
        )
        .unwrap()
    }

    const BATCH_INPUTS: [super::BatchInputs; 8] = [
        super::BatchInputs {
            txids: false,
            filter: false,
            electrum: false,
        },
        super::BatchInputs {
            txids: false,
            filter: true,
            electrum: false,
        },
        super::BatchInputs {
            txids: false,
            filter: false,
            electrum: true,
        },
        super::BatchInputs {
            txids: false,
            filter: true,
            electrum: true,
        },
        super::BatchInputs {
            txids: true,
            filter: false,
            electrum: false,
        },
        super::BatchInputs {
            txids: true,
            filter: true,
            electrum: false,
        },
        super::BatchInputs {
            txids: true,
            filter: false,
            electrum: true,
        },
        super::BatchInputs {
            txids: true,
            filter: true,
            electrum: true,
        },
    ];

    #[test]
    fn batch_inputs_reject_mismatched_hash_count_and_trailing_bytes() {
        let network = crate::chainparams::Network::Regtest;
        let raw = network.genesis_block_bytes();
        let mut trailing = raw.clone();
        trailing.push(0);
        let hash = network.genesis().hash();
        let wrong_hash = crate::chainparams::Network::Mainnet.genesis().hash();
        let height = std::num::NonZeroUsize::MIN;
        let empty_undo = crate::undo::encode_undo(hash, &[], &[]);
        for inputs in BATCH_INPUTS {
            let undo = inputs.needs_undo().then_some(empty_undo.as_slice());
            assert!(inputs.scan(height, hash, 1, &raw, undo).is_ok());
            assert_eq!(
                inputs.scan(height, wrong_hash, 1, &raw, undo).unwrap_err(),
                super::ScanError::CorruptBlock
            );
            assert_eq!(
                inputs.scan(height, hash, 2, &raw, undo).unwrap_err(),
                super::ScanError::CorruptBlock
            );
            assert_eq!(
                inputs.scan(height, hash, 1, &trailing, undo).unwrap_err(),
                super::ScanError::CorruptBlock
            );
        }
    }

    #[test]
    fn shared_batch_publishes_committed_filter_when_txpos_write_fails() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut inner = open_sim_inner(storage.clone());
        let (sender, receiver) = tokio::sync::watch::channel(inner.snapshot());
        inner.attach_snapshot_sender(sender);
        let (mut consumers, _) = inner
            .with_store(|store| {
                super::open_consumers_with_heights(
                    store,
                    super::IndexConfig {
                        blockfilterindex: true,
                        txindex: true,
                        electrumindex: false,
                    },
                )
            })
            .unwrap();
        inner
            .with_store_mut(|store| {
                store.set_txpos_buffer_entries_budget(1);
            })
            .unwrap();
        let first_txpos_write = 0;
        storage
            .disk()
            .set_fail_once_at(first_txpos_write, std::io::ErrorKind::StorageFull);
        let error = super::step_consumers_on_inner(&mut inner, &mut consumers, 1).unwrap_err();
        assert_eq!(
            error,
            super::IndexError::from(crate::storage::StorageError::from_io(
                crate::storage::FileId::Superblock,
                crate::storage::Operation::Write,
                &std::io::Error::from(std::io::ErrorKind::StorageFull),
            ))
        );
        let snapshot = inner.snapshot();
        assert_eq!(snapshot.indexes.blockfilter, Some(0));
        assert_eq!(snapshot.indexes.txpos, None);
        assert_eq!(snapshot.indexes.txid, None);
        assert_eq!(*receiver.borrow(), snapshot);
        assert_eq!(consumers[0].committed_tip().unwrap().height, 0);
        assert_eq!(consumers[1].committed_tip(), None);
        assert_eq!(consumers[2].committed_tip(), None);
    }

    #[test]
    fn stale_filter_consumer_cannot_append_genesis_twice() {
        let (mut chain, storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 1, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let mut current = chain.with_store(super::BlockFilterConsumer::open).unwrap();
        let mut stale = chain.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&chain, &mut current, 1),
            Ok(super::StepOutcome::Advanced { height: 0 })
        );
        storage.disk().clear_trace();
        assert_eq!(
            super::step_consumer(&chain, &mut stale, 1)
                .unwrap_err()
                .kind(),
            super::IndexErrorKind::AlreadyRunning
        );
        assert!(storage.disk().ops().is_empty());
        assert_eq!(chain.filter_height(), Some(0));
        assert_eq!(
            super::step_consumer(&chain, &mut current, 1),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );
    }

    #[test]
    fn tip_with_only_deferred_buffers_plans_no_batch() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let blocks = mine_chain_blocks(network.genesis(), 1, 3, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let config = super::IndexConfig {
            blockfilterindex: true,
            txindex: true,
            electrumindex: true,
        };
        let (mut consumers, _) = chain
            .with_store(|store| super::open_consumers_with_heights(store, config))
            .unwrap();
        let plan = |consumers: &[Box<dyn super::IndexConsumer>]| {
            let states: Vec<super::ConsumerState> = consumers
                .iter()
                .map(|consumer| super::ConsumerState::from_consumer(consumer.as_ref()))
                .collect();
            chain
                .with_inner(|inner| super::prepare_shared_batch_on_inner(inner, &states, 64))
                .unwrap()
        };

        let planned = plan(&consumers).expect("empty indexes must plan a batch");
        let mut prep_pool = super::IndexPrepPool::new(super::default_index_worker_count()).unwrap();
        let commits =
            super::execute_planned_batch(&mut consumers, planned, &mut prep_pool).unwrap();
        assert_eq!(commits.len(), super::IndexName::COUNT);
        assert!(commits.iter().all(|progress| progress.height == 3));
        let store = chain.shared_store().unwrap();
        let buffers_empty = super::IndexName::ALL
            .map(|name| name.buffer_is_empty(&crate::chain::lock_header_store(&store)));
        assert_eq!(buffers_empty, [true, true, false, false]);
        assert!(plan(&consumers).is_none());
    }

    #[test]
    fn step_consumers_on_inner_idles_while_header_commit_is_in_flight() {
        let network = crate::chainparams::Network::Regtest;
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut inner = open_sim_inner(storage);
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block1 = mine_block(network.genesis(), cb1, Vec::new());
        let cb2 = make_coinbase(
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block2 = mine_block(block1.header, cb2, Vec::new());

        let step1 = crate::chain::ChainAccess::prepare_extend(
            &mut inner,
            crate::fixtures::headers_batch(&[block1.header]),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let crate::chain::ChainStep::Pending(token1, commit1) = step1 else {
            panic!("persistent chain extend must yield a pending commit");
        };
        let completed1 = commit1.run();
        inner.finish_header_commit(token1, completed1).unwrap();
        let pos1 = crate::chain::ChainAccess::block_position(
            &inner,
            std::num::NonZeroUsize::new(1).unwrap(),
        )
        .unwrap();
        let mut raw1 = Vec::new();
        block1.encode(&mut raw1);
        let checked1 = crate::block::CheckedBlock::decode_raw(pos1, &raw1).unwrap();
        inner.connect_blocks(&checked1, &[]).unwrap();

        let mut consumers: Vec<Box<dyn super::IndexConsumer>> = vec![Box::new(
            inner.with_store(super::BlockFilterConsumer::open).unwrap(),
        )];
        assert!(!inner.is_commit_in_flight());

        let step2 = crate::chain::ChainAccess::prepare_extend(
            &mut inner,
            crate::fixtures::headers_batch(&[block2.header]),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let crate::chain::ChainStep::Pending(token2, commit2) = step2 else {
            panic!("persistent chain extend must yield a pending commit");
        };
        assert!(inner.is_commit_in_flight());
        assert!(
            super::step_consumers_on_inner(&mut inner, &mut consumers, 2)
                .unwrap()
                .is_empty()
        );

        let completed2 = commit2.run();
        inner.finish_header_commit(token2, completed2).unwrap();
        assert!(!inner.is_commit_in_flight());
        assert_eq!(
            super::step_consumers_on_inner(&mut inner, &mut consumers, 2).unwrap(),
            [super::IndexProgress {
                name: super::IndexName::BlockFilter,
                height: 1,
                rewound: false
            }]
        );
    }

    fn encode_tx_bytes(tx: &crate::transaction::Transaction) -> Vec<u8> {
        let mut bytes = Vec::new();
        tx.encode(&mut bytes);
        bytes
    }

    #[test]
    fn txpos_and_txid_consumers_index_lookup_survive_crashes_and_unwind_reorgs() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());

        let mut prev = network.genesis();
        let mut all_blocks = Vec::new();
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb1_txid = cb1.txid();
        let block1 = mine_block(prev, cb1, Vec::new());
        prev = block1.header;
        all_blocks.push(block1);

        for height in 2..=101 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            all_blocks.push(block);
        }

        let spend_tx = crate::transaction::Transaction::new(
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
                    value: 4_000_000_000,
                    script_pubkey: vec![0x53, 0x54],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xaa, 0xbb],
                },
            ],
            0,
        )
        .unwrap();
        let cb102 = make_coinbase(
            102,
            102,
            vec![crate::transaction::TxOut {
                value: 6_000_000_000,
                script_pubkey: vec![0x55],
            }],
        );
        let block102 = mine_block(prev, cb102, vec![spend_tx.clone()]);
        prev = block102.header;
        all_blocks.push(block102);

        for height in 103..=105 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x56],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            all_blocks.push(block);
        }

        connect_blocks_on_chain(&mut chain, 1, &all_blocks);
        assert_eq!(chain.txpos_height(), None);
        assert_eq!(chain.txid_height(), None);
        assert_eq!(
            chain.read_transaction_by_txid(*cb1_txid.as_byte_array()),
            Ok(None)
        );

        let mut txpos = chain.with_store(super::TxposConsumer::open).unwrap();
        let mut txid = chain.with_store(super::TxidConsumer::open).unwrap();
        assert_eq!(super::IndexConsumer::name(&txpos), super::IndexName::Txpos);
        assert_eq!(super::IndexConsumer::name(&txid), super::IndexName::Txid);
        assert_eq!(super::IndexConsumer::name(&txpos).name(), "txpos");
        assert_eq!(super::IndexConsumer::name(&txid).name(), "txid");

        assert_eq!(
            super::step_consumer(&chain, &mut txpos, 50),
            Ok(super::StepOutcome::Advanced { height: 49 })
        );
        assert_eq!(chain.txpos_height(), Some(49));
        assert_eq!(chain.txid_height(), None);
        assert_eq!(
            chain.read_transaction_by_txid(*cb1_txid.as_byte_array()),
            Ok(None)
        );
        assert_eq!(
            super::step_consumer(&chain, &mut txid, 40),
            Ok(super::StepOutcome::Advanced { height: 39 })
        );
        assert_eq!(chain.txid_height(), Some(39));
        chain.flush().unwrap();

        let lagged_disk = shared.disk().reboot();
        let (heights_chain, _) = open_sim_chain(lagged_disk.clone());
        let (heights_owner, heights_handle) =
            crate::chain_owner::ChainOwner::spawn_from_chain(heights_chain);
        let (_, heights) = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(super::IndexRunner::open_handle_with_heights(
                heights_handle,
                super::IndexConfig {
                    blockfilterindex: false,
                    txindex: true,
                    electrumindex: false,
                },
            ))
            .unwrap();
        heights_owner.shutdown_without_flush_blocking().unwrap();
        assert_eq!(heights.blockfilter, None);
        assert_eq!(
            heights.transactions,
            Some(super::TransactionIndexHeights {
                txpos: 49,
                txid: 39,
            })
        );

        let (mut restarted_chain, restarted_shared) = open_sim_chain(lagged_disk);
        assert_eq!(restarted_chain.txpos_height(), Some(49));
        assert_eq!(restarted_chain.txid_height(), Some(39));

        let mut restarted_txpos = restarted_chain
            .with_store(super::TxposConsumer::open)
            .unwrap();
        let mut restarted_txid = restarted_chain
            .with_store(super::TxidConsumer::open)
            .unwrap();

        let before_catchup = restarted_shared.disk().reboot();
        restarted_shared.disk().clear_trace();
        while super::step_consumer(&restarted_chain, &mut restarted_txpos, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        while super::step_consumer(&restarted_chain, &mut restarted_txid, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        restarted_chain.flush().unwrap();
        let ops = restarted_shared.disk().ops().to_vec();
        assert!(!ops.is_empty());

        assert_eq!(restarted_chain.txpos_height(), Some(105));
        assert_eq!(restarted_chain.txid_height(), Some(105));

        let genesis_txid = network.genesis().merkle_root;
        let genesis_stored = restarted_chain
            .read_transaction_by_txid(genesis_txid)
            .unwrap()
            .unwrap();
        assert_eq!(genesis_stored.block_height(), 0);
        assert_eq!(
            genesis_stored.block_hash_display().to_string(),
            crate::chain::hash_display(network.genesis().hash()).to_string()
        );
        assert_eq!(
            genesis_stored.txid,
            bitcoin_hashes::sha256d::Hash::from_byte_array(genesis_txid)
        );
        let raw_genesis = network.genesis_block_bytes();
        let (gen_off, gen_len) = crate::txindex::tx_spans_from_raw_block(&raw_genesis).unwrap()[0];
        assert_eq!(
            genesis_stored.bytes(),
            &raw_genesis[(gen_off as usize)..((gen_off + gen_len) as usize)]
        );

        for (index, block) in all_blocks.iter().enumerate() {
            let height = index + 1;
            for tx in block.transactions.as_ref().unwrap().iter() {
                let stored = restarted_chain
                    .read_transaction_by_txid(*tx.txid().as_byte_array())
                    .unwrap()
                    .unwrap();
                assert_eq!(stored.block_height(), height);
                assert_eq!(stored.bytes(), encode_tx_bytes(tx).as_slice());
            }
        }
        assert_eq!(
            restarted_chain.read_transaction_by_txid([0xab; 32]),
            Ok(None)
        );

        for (op_index, op) in ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &before_catchup,
                &ops,
                op_index,
                None,
            );
            let (recovered_chain, _) = open_sim_chain(crashed);
            assert!(matches!(recovered_chain.txpos_height(), Some(49 | 105)));
            assert!(matches!(
                recovered_chain.txid_height(),
                Some(39 | 103 | 105)
            ));
            let mut rec_txpos = recovered_chain
                .with_store(super::TxposConsumer::open)
                .unwrap();
            let mut rec_txid = recovered_chain
                .with_store(super::TxidConsumer::open)
                .unwrap();
            while super::step_consumer(&recovered_chain, &mut rec_txpos, 64).unwrap()
                != super::StepOutcome::Idle
            {}
            while super::step_consumer(&recovered_chain, &mut rec_txid, 64).unwrap()
                != super::StepOutcome::Idle
            {}
            assert_eq!(recovered_chain.txpos_height(), Some(105));
            assert_eq!(recovered_chain.txid_height(), Some(105));
            let fetched = recovered_chain
                .read_transaction_by_txid(*spend_tx.txid().as_byte_array())
                .unwrap()
                .unwrap();
            assert_eq!(fetched.bytes(), encode_tx_bytes(&spend_tx).as_slice());

            if matches!(op, crate::storage::test_support::RecordedOp::Write { .. }) {
                let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                    &before_catchup,
                    &ops,
                    op_index,
                    Some(512),
                );
                let (recovered_torn, _) = open_sim_chain(torn);
                assert!(matches!(recovered_torn.txpos_height(), Some(49 | 105)));
                assert!(matches!(recovered_torn.txid_height(), Some(39 | 103 | 105)));
                let mut torn_txpos = recovered_torn
                    .with_store(super::TxposConsumer::open)
                    .unwrap();
                let mut torn_txid = recovered_torn
                    .with_store(super::TxidConsumer::open)
                    .unwrap();
                while super::step_consumer(&recovered_torn, &mut torn_txpos, 64).unwrap()
                    != super::StepOutcome::Idle
                {}
                while super::step_consumer(&recovered_torn, &mut torn_txid, 64).unwrap()
                    != super::StepOutcome::Idle
                {}
                assert_eq!(recovered_torn.txpos_height(), Some(105));
                assert_eq!(recovered_torn.txid_height(), Some(105));
            }
        }

        let (mut reorg_chain, reorg_shared) = open_sim_chain(restarted_shared.disk().reboot());
        let stale_103_txid = *all_blocks[102]
            .transactions
            .as_ref()
            .unwrap()
            .first
            .txid()
            .as_byte_array();
        let mut branch_prev = all_blocks[101].header;
        let mut branch_blocks = Vec::new();
        for height in 103..=106 {
            let cb = make_coinbase(
                height,
                900 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x57],
                }],
            );
            let block = mine_block(branch_prev, cb, Vec::new());
            branch_prev = block.header;
            branch_blocks.push(block);
        }
        let branch_headers: Vec<_> = branch_blocks.iter().map(|block| block.header).collect();
        reorg_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&branch_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(
            reorg_chain.read_transaction_by_txid(stale_103_txid),
            Ok(None)
        );
        let checked_branch: Vec<_> = branch_blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(&reorg_chain, 103 + offset, block))
            .collect();
        let (first, rest) = checked_branch.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        reorg_chain.connect_blocks(first, &rest_refs).unwrap();
        reorg_chain.flush().unwrap();

        assert_eq!(reorg_chain.txpos_height(), None);
        assert_eq!(reorg_chain.txid_height(), None);
        assert_eq!(
            reorg_chain.read_transaction_by_txid(stale_103_txid),
            Ok(None)
        );
        assert!(
            reorg_chain
                .read_transaction_by_txid(*spend_tx.txid().as_byte_array())
                .unwrap()
                .is_some()
        );

        let before_reorg_unwind = reorg_shared.disk().reboot();
        reorg_shared.disk().clear_trace();
        let mut reorg_txpos = reorg_chain.with_store(super::TxposConsumer::open).unwrap();
        let mut reorg_txid = reorg_chain.with_store(super::TxidConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&reorg_chain, &mut reorg_txpos, 2),
            Ok(super::StepOutcome::Rewound { height: 103 })
        );
        assert_eq!(
            super::step_consumer(&reorg_chain, &mut reorg_txpos, 10),
            Ok(super::StepOutcome::Rewound { height: 102 })
        );
        assert_eq!(
            super::step_consumer(&reorg_chain, &mut reorg_txid, 2),
            Ok(super::StepOutcome::Rewound { height: 103 })
        );
        assert_eq!(
            super::step_consumer(&reorg_chain, &mut reorg_txid, 10),
            Ok(super::StepOutcome::Rewound { height: 102 })
        );
        assert_eq!(reorg_chain.txpos_height(), Some(102));
        assert_eq!(reorg_chain.txid_height(), Some(102));
        assert_eq!(
            super::step_consumer(&reorg_chain, &mut reorg_txpos, 64),
            Ok(super::StepOutcome::Advanced { height: 106 })
        );
        assert_eq!(
            super::step_consumer(&reorg_chain, &mut reorg_txid, 64),
            Ok(super::StepOutcome::Advanced { height: 106 })
        );
        let unwind_ops = reorg_shared.disk().ops().to_vec();
        assert!(!unwind_ops.is_empty());

        assert_eq!(reorg_chain.txpos_height(), Some(106));
        assert_eq!(reorg_chain.txid_height(), Some(106));
        assert_eq!(
            reorg_chain.read_transaction_by_txid(stale_103_txid),
            Ok(None)
        );
        for (offset, block) in branch_blocks.iter().enumerate() {
            let tx = &block.transactions.as_ref().unwrap().first;
            let stored = reorg_chain
                .read_transaction_by_txid(*tx.txid().as_byte_array())
                .unwrap()
                .unwrap();
            assert_eq!(stored.block_height(), 103 + offset);
            assert_eq!(stored.bytes(), encode_tx_bytes(tx).as_slice());
        }

        for op_index in 0..unwind_ops.len() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &before_reorg_unwind,
                &unwind_ops,
                op_index,
                None,
            );
            let (rec_chain, _) = open_sim_chain(crashed);
            let mut r_txpos = rec_chain.with_store(super::TxposConsumer::open).unwrap();
            let mut r_txid = rec_chain.with_store(super::TxidConsumer::open).unwrap();
            while super::step_consumer(&rec_chain, &mut r_txpos, 64).unwrap()
                != super::StepOutcome::Idle
            {}
            while super::step_consumer(&rec_chain, &mut r_txid, 64).unwrap()
                != super::StepOutcome::Idle
            {}
            assert_eq!(rec_chain.txpos_height(), Some(106));
            assert_eq!(rec_chain.txid_height(), Some(106));
            assert_eq!(rec_chain.read_transaction_by_txid(stale_103_txid), Ok(None));
            let branch_last_tx = &branch_blocks[3].transactions.as_ref().unwrap().first;
            assert!(
                rec_chain
                    .read_transaction_by_txid(*branch_last_tx.txid().as_byte_array())
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn txid_prefix_collision_returns_only_matching_full_txid() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block1 = mine_block(network.genesis(), cb1.clone(), Vec::new());
        let cb2 = make_coinbase(
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x52],
            }],
        );
        let block2 = mine_block(block1.header, cb2.clone(), Vec::new());
        let cb3 = make_coinbase(
            3,
            3,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x53],
            }],
        );
        let block3 = mine_block(block2.header, cb3.clone(), Vec::new());
        let cb4 = make_coinbase(
            4,
            4,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x54],
            }],
        );
        let block4 = mine_block(block3.header, cb4.clone(), Vec::new());
        let cb5 = make_coinbase(
            5,
            5,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x55],
            }],
        );
        let block5 = mine_block(block4.header, cb5.clone(), Vec::new());
        connect_blocks_on_chain(
            &mut chain,
            1,
            &[
                block1.clone(),
                block2.clone(),
                block3.clone(),
                block4.clone(),
                block5.clone(),
            ],
        );

        let mut txpos = chain.with_store(super::TxposConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&chain, &mut txpos, 10),
            Ok(super::StepOutcome::Advanced { height: 5 })
        );

        let cb2_txid = cb2.txid();
        let cb2_prefix: [u8; 8] = cb2_txid.as_byte_array()[..8].try_into().unwrap();
        let cb5_txid = cb5.txid();
        let cb5_prefix: [u8; 8] = cb5_txid.as_byte_array()[..8].try_into().unwrap();
        let genesis_txid =
            bitcoin_hashes::sha256d::Hash::from_byte_array(network.genesis().merkle_root);

        chain
            .with_store_mut(|store| {
                let k0 = [crate::txindex::TxidKey::from_txid(
                    genesis_txid,
                    crate::txindex::TxNum::new(0).unwrap(),
                )];
                let k1 = [crate::txindex::TxidKey::new(
                    cb2_prefix,
                    crate::txindex::TxNum::new(1).unwrap(),
                )];
                let k2 = [crate::txindex::TxidKey::new(
                    cb2_prefix,
                    crate::txindex::TxNum::new(2).unwrap(),
                )];
                let k3 = [crate::txindex::TxidKey::new(
                    cb2_prefix,
                    crate::txindex::TxNum::new(3).unwrap(),
                )];
                let k4 = [crate::txindex::TxidKey::new(
                    cb5_prefix,
                    crate::txindex::TxNum::new(4).unwrap(),
                )];
                let k5 = [crate::txindex::TxidKey::new(
                    cb5_prefix,
                    crate::txindex::TxNum::new(5).unwrap(),
                )];
                store
                    .append_txid(&[
                        crate::storage::TxidBlockRecord {
                            block_hash: *network.genesis().hash().as_byte_array(),
                            keys: &k0,
                        },
                        crate::storage::TxidBlockRecord {
                            block_hash: *block1.header.hash().as_byte_array(),
                            keys: &k1,
                        },
                        crate::storage::TxidBlockRecord {
                            block_hash: *block2.header.hash().as_byte_array(),
                            keys: &k2,
                        },
                        crate::storage::TxidBlockRecord {
                            block_hash: *block3.header.hash().as_byte_array(),
                            keys: &k3,
                        },
                        crate::storage::TxidBlockRecord {
                            block_hash: *block4.header.hash().as_byte_array(),
                            keys: &k4,
                        },
                        crate::storage::TxidBlockRecord {
                            block_hash: *block5.header.hash().as_byte_array(),
                            keys: &k5,
                        },
                    ])
                    .unwrap();
            })
            .unwrap();

        let candidates = chain
            .with_store(|store| store.find_txid_candidates(cb2_prefix).unwrap())
            .unwrap();
        assert_eq!(candidates.len(), 3);

        let found_cb2 = chain
            .read_transaction_by_txid(*cb2_txid.as_byte_array())
            .unwrap()
            .unwrap();
        assert_eq!(found_cb2.block_height(), 2);
        assert_eq!(found_cb2.bytes(), encode_tx_bytes(&cb2).as_slice());

        let found_cb5 = chain
            .read_transaction_by_txid(*cb5_txid.as_byte_array())
            .unwrap()
            .unwrap();
        assert_eq!(found_cb5.block_height(), 5);
        assert_eq!(found_cb5.bytes(), encode_tx_bytes(&cb5).as_slice());

        let mut fake_txid = *cb2_txid.as_byte_array();
        fake_txid[31] ^= 0xff;
        assert_eq!(chain.read_transaction_by_txid(fake_txid), Ok(None));
    }

    #[test]
    fn txpos_and_txid_runner_errors_and_corruption_paths() {
        let memory_chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        assert_eq!(memory_chain.txpos_height(), None);
        assert_eq!(memory_chain.txid_height(), None);
        assert_eq!(memory_chain.read_transaction_by_txid([0; 32]), Ok(None));
        let (mem_owner, mem_handle) =
            crate::chain_owner::ChainOwner::spawn_from_chain(memory_chain);
        let open_err = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(super::IndexRunner::open_handle(
                mem_handle,
                super::IndexConfig {
                    blockfilterindex: false,
                    txindex: true,
                    electrumindex: false,
                },
            ))
            .err()
            .map(super::IndexError::kind);
        assert_eq!(open_err, Some(super::IndexErrorKind::NoStore));
        mem_owner.shutdown_without_flush_blocking().unwrap();
        for kind in [
            super::IndexErrorKind::CorruptTxposMeta { height: 1 },
            super::IndexErrorKind::CorruptTxpos { tx_num: 2 },
            super::IndexErrorKind::CorruptTxidMeta { height: 3 },
            super::IndexErrorKind::CorruptTxid,
        ] {
            assert!(!super::IndexError::new(kind).to_string().is_empty());
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            let cb1 = make_coinbase(
                1,
                1,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let cb1_txid = *cb1.txid().as_byte_array();
            let block1 = mine_block(network.genesis(), cb1, Vec::new());
            connect_blocks_on_chain(&mut chain, 1, &[block1]);

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let mut runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            let commits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let commits_ref = std::rc::Rc::clone(&commits);
            let run_future = async move {
                let _ = runner
                    .run(|progress| {
                        commits_ref
                            .borrow_mut()
                            .push((progress.name.name(), progress.height));
                        Ok(())
                    })
                    .await;
            };
            let driver = async {
                while commits.borrow().len() < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                assert_eq!(
                    commits.borrow().as_slice(),
                    &[("blockfilter", 1), ("txpos", 1), ("txid", 1)]
                );
            };
            let mut run_pin = std::pin::pin!(run_future);
            let mut driver_pin = std::pin::pin!(driver);
            let done = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                std::future::poll_fn(|context| {
                    if driver_pin.as_mut().poll(context).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                    let _ = run_pin.as_mut().poll(context);
                    std::task::Poll::Pending
                }),
            )
            .await;
            assert!(done.is_ok());
            assert_eq!(handle.filter_height().await.unwrap(), Some(1));
            assert_eq!(handle.txpos_height().await.unwrap(), Some(1));
            assert_eq!(handle.txid_height().await.unwrap(), Some(1));
            assert!(
                handle
                    .read_transaction_by_txid(cb1_txid)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_some()
            );

            shared
                .disk()
                .corrupt_bit(crate::storage::FileId::BlockSegment(0), 82, 0);
            let corrupt_res = handle.read_transaction_by_txid(cb1_txid).await.unwrap();
            assert!(
                corrupt_res == Ok(None)
                    || matches!(
                        corrupt_res.err().map(super::IndexError::kind),
                        Some(super::IndexErrorKind::CorruptBlock { height: 1 })
                    )
            );
            owner.shutdown_without_flush().await.unwrap();
        });

        let network = crate::chainparams::Network::Regtest;
        let (mut rb_chain, rb_shared) =
            open_sim_chain(crate::storage::test_support::SimDisk::new());
        let rb_cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let rb_block1 = mine_block(network.genesis(), rb_cb1, Vec::new());
        connect_blocks_on_chain(&mut rb_chain, 1, &[rb_block1]);
        let mut txpos_consumer = rb_chain.with_store(super::TxposConsumer::open).unwrap();
        let mut txid_consumer = rb_chain.with_store(super::TxidConsumer::open).unwrap();

        rb_shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::Interrupted);
        assert!(super::step_consumer(&rb_chain, &mut txpos_consumer, 8).is_err());
        rb_shared.disk().clear_fail();
        assert_eq!(
            super::step_consumer(&rb_chain, &mut txpos_consumer, 8),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );

        rb_shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::Interrupted);
        assert!(super::step_consumer(&rb_chain, &mut txid_consumer, 8).is_err());
        rb_shared.disk().clear_fail();
        assert_eq!(
            super::step_consumer(&rb_chain, &mut txid_consumer, 8),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );
    }

    #[test]
    fn index_progress_throttle_limits_ibd_per_consumer_and_emits_immediately_on_tip_and_rewind() {
        let mut throttle = super::IndexProgressThrottle::default();
        let t0 = tokio::time::Instant::now();
        let progress = |name, height, rewound| super::IndexProgress {
            name,
            height,
            rewound,
        };

        assert!(throttle.should_emit(progress(super::IndexName::BlockFilter, 0, false), 100, t0));
        assert!(!throttle.should_emit(
            progress(super::IndexName::BlockFilter, 64, false),
            100,
            t0 + std::time::Duration::from_secs(4) + std::time::Duration::from_millis(999),
        ));
        assert!(throttle.should_emit(
            progress(super::IndexName::Txpos, 64, false),
            100,
            t0 + std::time::Duration::from_secs(1),
        ));
        assert!(!throttle.should_emit(
            progress(super::IndexName::Txpos, 80, false),
            100,
            t0 + std::time::Duration::from_secs(5),
        ));
        assert!(throttle.should_emit(
            progress(super::IndexName::Txid, 64, false),
            100,
            t0 + std::time::Duration::from_secs(2),
        ));
        assert!(!throttle.should_emit(
            progress(super::IndexName::Txid, 80, false),
            100,
            t0 + std::time::Duration::from_secs(6),
        ));
        assert!(throttle.should_emit(
            progress(super::IndexName::Txid, 90, false),
            100,
            t0 + std::time::Duration::from_secs(7),
        ));

        assert!(throttle.should_emit(
            progress(super::IndexName::BlockFilter, 90, false),
            100,
            t0 + super::INDEX_PROGRESS_INTERVAL,
        ));
        assert!(!throttle.should_emit(
            progress(super::IndexName::BlockFilter, 95, false),
            100,
            t0 + super::INDEX_PROGRESS_INTERVAL + std::time::Duration::from_secs(1),
        ));

        assert!(throttle.should_emit(
            progress(super::IndexName::BlockFilter, 100, false),
            100,
            t0 + super::INDEX_PROGRESS_INTERVAL + std::time::Duration::from_secs(2),
        ));
        assert!(throttle.should_emit(
            progress(super::IndexName::BlockFilter, 101, false),
            100,
            t0 + super::INDEX_PROGRESS_INTERVAL + std::time::Duration::from_secs(2),
        ));

        assert!(throttle.should_emit(
            progress(super::IndexName::Txpos, 50, true),
            100,
            t0 + std::time::Duration::from_secs(2),
        ));
    }

    #[test]
    fn handle_runner_drain_reports_a_cancelled_runs_pending_write_error() {
        let network = crate::chainparams::Network::Regtest;
        let (owner, chain) = crate::chain::ChainOwner::spawn_with_config(
            network,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let (reply, batch) = std::sync::mpsc::channel();
        let error = super::IndexError::from(crate::storage::StorageError::from_io(
            crate::storage::FileId::FilterMeta,
            crate::storage::Operation::Write,
            &std::io::Error::from(std::io::ErrorKind::StorageFull),
        ));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let handle = tokio::task::spawn_blocking(move || {
                let outcome = batch.recv().unwrap();
                let consumers: Vec<Box<dyn super::IndexConsumer>> =
                    vec![Box::new(RecordingConsumer::new())];
                (
                    super::RunnerResources {
                        consumers,
                        prep_pool: super::IndexPrepPool::single_thread(),
                    },
                    outcome,
                )
            });
            let mut runner = super::IndexRunner {
                watch: chain.watch_receiver(),
                _guard: std::sync::Arc::new(chain.indexes.clone().try_lock_owned().unwrap()),
                chain,
                state: super::RunnerState::Running(handle),
                batch_pause_gate: None,
            };
            {
                let mut run = std::pin::pin!(runner.run(|_| Ok(())));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(std::future::Future::poll(run.as_mut(), &mut cx).is_pending());
            }
            reply.send(Err(error)).unwrap();
            assert_eq!(runner.drain().await, Err(error));
            runner.drain().await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn handle_runner_drain_reports_panicked_batch_task() {
        let failed = super::IndexError::new(super::IndexErrorKind::BatchTaskFailed);
        assert!(!failed.is_corrupt());

        let network = crate::chainparams::Network::Regtest;
        let (owner, chain) = crate::chain::ChainOwner::spawn_with_config(
            network,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let handle = tokio::task::spawn_blocking(|| -> super::IndexBatchOutput {
                panic!("simulated index worker panic")
            });
            let mut runner = super::IndexRunner {
                watch: chain.watch_receiver(),
                _guard: std::sync::Arc::new(chain.indexes.clone().try_lock_owned().unwrap()),
                chain,
                state: super::RunnerState::Running(handle),
                batch_pause_gate: None,
            };
            assert_eq!(runner.drain().await, Err(failed));
            runner.drain().await.unwrap();
            assert!(matches!(
                runner.run(|_| Ok(())).await,
                Err(super::RunError::Index(error)) if error == failed
            ));
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn index_runner_does_not_self_wakeup_after_publishing_snapshot() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let blocks = mine_chain_blocks(network.genesis(), 1, 3, 1);
            let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            connect_blocks_on_chain(&mut chain, 1, &blocks);
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let config = super::IndexConfig {
                blockfilterindex: true,
                txindex: true,
                electrumindex: false,
            };
            let mut runner = super::IndexRunner::open_handle(handle.clone(), config)
                .await
                .unwrap();
            runner.run_all_to_height(config, 3).await;
            assert_eq!(handle.snapshot().indexes.blockfilter, Some(3));
            assert_eq!(handle.snapshot().indexes.txpos, Some(3));
            assert_eq!(handle.snapshot().indexes.txid, Some(3));

            let woken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let idle = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                runner.run(|_| {
                    woken.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                }),
            )
            .await;
            assert!(idle.is_err());
            assert_eq!(woken.load(std::sync::atomic::Ordering::Relaxed), 0);
            assert!(matches!(runner.state, super::RunnerState::Idle(_)));
            runner.drain().await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn handle_runner_drain_preserves_completion_when_cancelled_during_publish() {
        let network = crate::chainparams::Network::Regtest;
        let error = super::IndexError::from(crate::storage::StorageError::from_io(
            crate::storage::FileId::FilterMeta,
            crate::storage::Operation::Write,
            &std::io::Error::from(std::io::ErrorKind::StorageFull),
        ));
        let failed = super::IndexError::new(super::IndexErrorKind::BatchTaskFailed);
        let closed = super::IndexError::new(super::IndexErrorKind::ChainClosed);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, chain) = crate::chain::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let (publish_tx, publish_rx) = tokio::sync::oneshot::channel();
            let consumers: Vec<Box<dyn super::IndexConsumer>> =
                vec![Box::new(RecordingConsumer::new())];
            let mut runner = super::IndexRunner {
                watch: chain.watch_receiver(),
                _guard: std::sync::Arc::new(chain.indexes.clone().try_lock_owned().unwrap()),
                chain: chain.clone(),
                state: super::RunnerState::Publishing {
                    completion: super::BatchCompletion::Idle {
                        resources: super::RunnerResources {
                            consumers,
                            prep_pool: super::IndexPrepPool::single_thread(),
                        },
                        outcome: Err(error),
                    },
                    reply: Some(publish_rx),
                },
                batch_pause_gate: None,
            };
            {
                let mut run = std::pin::pin!(runner.run(|_| Ok(())));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(std::future::Future::poll(run.as_mut(), &mut cx).is_pending());
            }
            assert!(matches!(
                runner.state,
                super::RunnerState::Publishing { .. }
            ));
            publish_tx.send(()).unwrap();
            assert_eq!(runner.drain().await, Err(error));
            assert!(matches!(runner.state, super::RunnerState::Idle(_)));
            runner.drain().await.unwrap();
            drop(runner);

            let (publish_tx, publish_rx) = tokio::sync::oneshot::channel();
            let mut failed_runner = super::IndexRunner {
                watch: chain.watch_receiver(),
                _guard: std::sync::Arc::new(chain.indexes.clone().try_lock_owned().unwrap()),
                chain: chain.clone(),
                state: super::RunnerState::Publishing {
                    completion: super::BatchCompletion::Failed,
                    reply: Some(publish_rx),
                },
                batch_pause_gate: None,
            };
            {
                let mut run = std::pin::pin!(failed_runner.run(|_| Ok(())));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(std::future::Future::poll(run.as_mut(), &mut cx).is_pending());
            }
            publish_tx.send(()).unwrap();
            assert_eq!(failed_runner.drain().await, Err(failed));
            assert!(matches!(failed_runner.state, super::RunnerState::Failed));
            failed_runner.drain().await.unwrap();
            drop(failed_runner);

            owner.shutdown().await.unwrap();
            let consumers: Vec<Box<dyn super::IndexConsumer>> =
                vec![Box::new(RecordingConsumer::new())];
            let mut closed_runner = super::IndexRunner {
                watch: chain.watch_receiver(),
                _guard: std::sync::Arc::new(chain.indexes.clone().try_lock_owned().unwrap()),
                chain,
                state: super::RunnerState::Publishing {
                    completion: super::BatchCompletion::Idle {
                        resources: super::RunnerResources {
                            consumers,
                            prep_pool: super::IndexPrepPool::single_thread(),
                        },
                        outcome: Ok(Vec::new()),
                    },
                    reply: None,
                },
                batch_pause_gate: None,
            };
            assert_eq!(closed_runner.drain().await, Err(closed));
            assert!(matches!(closed_runner.state, super::RunnerState::Idle(_)));
        });
    }

    #[test]
    fn dropped_runner_keeps_index_lock_until_running_batch_finishes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let blocks = mine_chain_blocks(network.genesis(), 1, 2, 1);
            let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            connect_blocks_on_chain(&mut chain, 1, &blocks);
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let config = super::IndexConfig {
                blockfilterindex: true,
                txindex: false,
                electrumindex: false,
            };
            let mut runner = super::IndexRunner::open_handle(handle.clone(), config)
                .await
                .unwrap();
            let gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            runner.set_batch_pause_gate(Some(gate.clone()));

            {
                let mut run = std::pin::pin!(runner.run(|_| Ok(())));
                let entered = async {
                    while !gate.wait_until_entered(1, std::time::Duration::from_millis(5)) {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                };
                let mut entered = std::pin::pin!(entered);
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    std::future::poll_fn(|cx| {
                        if entered.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(());
                        }
                        match run.as_mut().poll(cx) {
                            std::task::Poll::Ready(Err(error)) => {
                                panic!("runner failed while paused: {error:?}")
                            }
                            std::task::Poll::Ready(Ok(never)) => match never {},
                            std::task::Poll::Pending => std::task::Poll::Pending,
                        }
                    }),
                )
                .await
                .expect("blocking batch entered pause gate");
            }
            drop(runner);

            let reopen_err = super::IndexRunner::open_handle(handle.clone(), config)
                .await
                .err()
                .expect("index lock must stay held while detached batch runs");
            assert_eq!(reopen_err.kind(), super::IndexErrorKind::AlreadyRunning);

            gate.release();
            let mut reopened = None;
            for _ in 0..500 {
                match super::IndexRunner::open_handle(handle.clone(), config).await {
                    Ok(runner) => {
                        reopened = Some(runner);
                        break;
                    }
                    Err(error) if error.kind() == super::IndexErrorKind::AlreadyRunning => {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    Err(error) => panic!("unexpected reopen error: {error:?}"),
                }
            }
            let mut reopened = reopened.expect("index lock releases after detached batch finishes");
            reopened.drain().await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn planned_flush_at_tip_skips_cleanly_on_concurrent_needs_recovery() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut consumers: Vec<Box<dyn super::IndexConsumer>> = vec![Box::new(
            chain.with_store(super::BlockFilterConsumer::open).unwrap(),
        )];
        let step = super::step_consumer(&chain, consumers[0].as_mut(), 64).unwrap();
        assert_eq!(step, super::StepOutcome::Advanced { height: 0 });
        assert!(
            !chain
                .with_store(crate::storage::HeaderStore::filter_buffer_is_empty)
                .unwrap()
        );

        let states = [super::ConsumerState::from_consumer(consumers[0].as_ref())];
        let planned = chain
            .with_inner(|inner| super::prepare_shared_batch_on_inner(inner, &states, 64))
            .unwrap()
            .expect("buffered tip must plan a flush");
        assert!(matches!(planned.0, super::PlannedBatchKind::Flush { .. }));

        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block1 = mine_block(network.genesis(), cb1, Vec::new());
        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&[block1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let crate::chain::ChainStep::Pending(token, commit) = step else {
            panic!("persistent chain extend must yield a pending commit");
        };
        shared.disk().clear_trace();
        shared
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::WriteZero);
        let completed = commit.run();
        assert!(chain.finish_header_commit(token, completed).is_err());
        assert!(
            chain
                .with_store(crate::storage::HeaderStore::needs_recovery)
                .unwrap()
        );

        let mut prep_pool = super::IndexPrepPool::new(super::default_index_worker_count()).unwrap();
        assert_eq!(
            super::execute_planned_batch(&mut consumers, planned, &mut prep_pool),
            Ok(Vec::new())
        );
    }

    #[test]
    fn off_lock_segment_not_found_after_concurrent_reorg_rolls_back_cleanly() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, storage) = open_gated_chain();
        let blocks = mine_chain_blocks(network.genesis(), 1, 2, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();
        let batch = super::prepare_consumer_batch(&chain, &consumer, 64)
            .unwrap()
            .expect("blocks 0..=2 must plan an advance batch");

        let read_gate = std::sync::Arc::clone(&storage.read_gate);
        read_gate.arm();
        let worker = std::thread::spawn(move || {
            let result = super::execute_consumer_batch(&mut consumer, batch);
            (consumer, result)
        });
        read_gate.wait_entered();

        let fork = mine_chain_blocks(blocks[0].header, 2, 2, 99);
        let fork_headers: Vec<_> = fork.iter().map(|block| block.header).collect();
        let work_min = crate::pow::chain_work_min(network);
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                work_min,
            )
            .unwrap();
        assert!(matches!(
            reorged,
            Some(crate::chain::Extended::Reorged { fork_height: 1, .. })
        ));
        storage
            .inner
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::NotFound);
        read_gate.release();

        let (mut consumer, result) = worker.join().unwrap();
        assert_eq!(result, Ok(super::StepOutcome::Idle));
        assert_eq!(super::IndexConsumer::committed_tip(&consumer), None);

        let batch = super::prepare_consumer_batch(&chain, &consumer, 64)
            .unwrap()
            .expect("non-stale batch must plan");
        storage
            .inner
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::NotFound);
        let err = super::execute_consumer_batch(&mut consumer, batch).unwrap_err();
        assert!(err.is_storage());
    }

    #[test]
    fn index_runner_produces_identical_filters_to_step_consumer() {
        use std::future::Future;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let mut prev = network.genesis();
            let mut blocks = Vec::new();
            for height in 1..=20 {
                let cb = make_coinbase(
                    height,
                    height as u32,
                    vec![crate::transaction::TxOut {
                        value: 5_000_000_000,
                        script_pubkey: vec![0x51, (height & 0xff) as u8],
                    }],
                );
                let block = mine_block(prev, cb, Vec::new());
                prev = block.header;
                blocks.push(block);
            }

            let (mut sync_chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            connect_blocks_on_chain(&mut sync_chain, 1, &blocks);
            let mut sync_consumer = sync_chain
                .with_store(super::BlockFilterConsumer::open)
                .unwrap();
            for height in 0..=20 {
                assert_eq!(
                    super::step_consumer(&sync_chain, &mut sync_consumer, 1),
                    Ok(super::StepOutcome::Advanced { height })
                );
            }

            let (mut async_chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            connect_blocks_on_chain(&mut async_chain, 1, &blocks);
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(async_chain);
            let mut runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: false,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            let commits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let commits_ref = std::rc::Rc::clone(&commits);

            let run_future = async move {
                let _ = runner
                    .run(|progress| {
                        commits_ref
                            .borrow_mut()
                            .push((progress.name.name(), progress.height));
                        Ok(())
                    })
                    .await;
            };
            let driver = async {
                loop {
                    if !commits.borrow().is_empty() {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            };

            let mut run_pin = std::pin::pin!(run_future);
            let mut driver_pin = std::pin::pin!(driver);
            let done = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                std::future::poll_fn(|context| {
                    let _ = run_pin.as_mut().poll(context);
                    if driver_pin.as_mut().poll(context).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                    std::task::Poll::Pending
                }),
            )
            .await;
            assert!(done.is_ok());
            assert_eq!(commits.borrow().as_slice(), &[("blockfilter", 20)]);

            for height in 0..=20 {
                assert_eq!(
                    handle.read_block_filter(height).await.unwrap(),
                    sync_chain.read_block_filter(height)
                );
            }
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn blocking_index_batch_rolls_back_to_idle_on_concurrent_commit_in_flight_and_reorg() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=3 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();

        let batch = super::prepare_consumer_batch(&chain, &consumer, 64)
            .unwrap()
            .unwrap();

        let cb4 = make_coinbase(
            4,
            4,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block4 = mine_block(prev, cb4, Vec::new());
        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&[block4.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let crate::chain::ChainStep::Pending(token, commit) = step else {
            panic!("persistent chain extend must yield a pending commit");
        };

        assert_eq!(
            super::execute_consumer_batch(&mut consumer, batch),
            Ok(super::StepOutcome::Idle)
        );
        assert_eq!(super::IndexConsumer::committed_tip(&consumer), None);

        let completed = commit.run();
        chain.finish_header_commit(token, completed).unwrap();

        let batch_before_reorg = super::prepare_consumer_batch(&chain, &consumer, 64)
            .unwrap()
            .unwrap();

        let mut fork_prev = blocks[0].header;
        let mut fork_blocks = Vec::new();
        for height in 2..=5 {
            let cb = make_coinbase(
                height,
                100 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(fork_prev, cb, Vec::new());
            fork_prev = block.header;
            fork_blocks.push(block);
        }
        let fork_headers: Vec<_> = fork_blocks.iter().map(|block| block.header).collect();
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorged,
            Some(crate::chain::Extended::Reorged { fork_height: 1, .. })
        ));

        assert_eq!(
            super::execute_consumer_batch(&mut consumer, batch_before_reorg),
            Ok(super::StepOutcome::Idle)
        );
        assert_eq!(super::IndexConsumer::committed_tip(&consumer), None);

        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 64),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );
    }

    #[test]
    fn blocking_index_batch_rolls_back_to_idle_on_concurrent_needs_recovery() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block1 = mine_block(network.genesis(), cb1, Vec::new());
        connect_blocks_on_chain(&mut chain, 1, std::slice::from_ref(&block1));
        let mut consumer = chain.with_store(super::BlockFilterConsumer::open).unwrap();

        let batch = super::prepare_consumer_batch(&chain, &consumer, 64)
            .unwrap()
            .unwrap();

        let cb2 = make_coinbase(
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block2 = mine_block(block1.header, cb2, Vec::new());
        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&[block2.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let crate::chain::ChainStep::Pending(token, commit) = step else {
            panic!("persistent chain extend must yield a pending commit");
        };
        shared.disk().clear_trace();
        shared
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::WriteZero);
        let completed = commit.run();
        assert!(chain.finish_header_commit(token, completed).is_err());
        assert!(!chain.is_commit_in_flight());
        assert!(
            chain
                .with_store(crate::storage::HeaderStore::needs_recovery)
                .unwrap()
        );

        assert_eq!(
            super::execute_consumer_batch(&mut consumer, batch),
            Ok(super::StepOutcome::Idle)
        );
        assert_eq!(super::IndexConsumer::committed_tip(&consumer), None);
        assert!(
            super::prepare_consumer_batch(&chain, &consumer, 64)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn txid_write_buffer_immediate_lookup_reorgs_flush_and_crash_replay() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());

        let cb1 = make_coinbase(
            1,
            10,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb1_txid = cb1.txid();
        let block1 = mine_block(network.genesis(), cb1, Vec::new());
        let mut prev = block1.header;
        let mut blocks = vec![block1];
        for height in 2..=101 {
            let cb = make_coinbase(
                height,
                10 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        let spend_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: cb1_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 4_999_990_000,
                script_pubkey: vec![0x53],
            }],
            0,
        )
        .unwrap();
        let cb102 = make_coinbase(
            102,
            200,
            vec![crate::transaction::TxOut {
                value: 5_000_010_000,
                script_pubkey: vec![0x54],
            }],
        );
        let block102 = mine_block(prev, cb102, vec![spend_tx.clone()]);
        prev = block102.header;
        blocks.push(block102);
        for height in 103..=105 {
            let cb = make_coinbase(
                height,
                200 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x55],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }

        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let mut txpos = chain.with_store(super::TxposConsumer::open).unwrap();
        let mut txid = chain.with_store(super::TxidConsumer::open).unwrap();
        while super::step_consumer(&chain, &mut txpos, 64).unwrap() != super::StepOutcome::Idle {}
        chain.flush().unwrap();

        shared.disk().clear_trace();
        while super::step_consumer(&chain, &mut txid, 64).unwrap() != super::StepOutcome::Idle {}
        assert!(!shared.disk().ops().iter().any(|op| matches!(
            op,
            crate::storage::test_support::RecordedOp::Write {
                file: crate::storage::FileId::TxidGrid
                    | crate::storage::FileId::TxidMeta
                    | crate::storage::FileId::Superblock,
                ..
            } | crate::storage::test_support::RecordedOp::Sync {
                file: crate::storage::FileId::TxidGrid
                    | crate::storage::FileId::TxidMeta
                    | crate::storage::FileId::Superblock,
            }
        )));

        assert_eq!(chain.txid_height(), Some(105));
        let stored_spend = chain
            .read_transaction_by_txid(*spend_tx.txid().as_byte_array())
            .unwrap()
            .unwrap();
        assert_eq!(stored_spend.block_height(), 102);
        assert_eq!(stored_spend.bytes(), encode_tx_bytes(&spend_tx).as_slice());

        let (mut crashed_chain, crashed_shared) = open_sim_chain(shared.disk().reboot());
        assert_eq!(crashed_chain.txpos_height(), Some(105));
        assert_eq!(crashed_chain.txid_height(), None);
        assert_eq!(
            crashed_chain.read_transaction_by_txid(*spend_tx.txid().as_byte_array()),
            Ok(None)
        );
        let mut replay_txid = crashed_chain.with_store(super::TxidConsumer::open).unwrap();
        while super::step_consumer(&crashed_chain, &mut replay_txid, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        assert_eq!(crashed_chain.txid_height(), Some(105));
        let replayed_spend = crashed_chain
            .read_transaction_by_txid(*spend_tx.txid().as_byte_array())
            .unwrap()
            .unwrap();
        assert_eq!(replayed_spend.block_height(), 102);
        assert_eq!(
            replayed_spend.bytes(),
            encode_tx_bytes(&spend_tx).as_slice()
        );

        crashed_chain.flush().unwrap();
        let (mut reopened_chain, reopened_shared) = open_sim_chain(crashed_shared.disk().reboot());
        assert_eq!(reopened_chain.txid_height(), Some(105));
        assert_eq!(
            reopened_chain
                .read_transaction_by_txid(*spend_tx.txid().as_byte_array())
                .unwrap()
                .unwrap()
                .block_height(),
            102
        );

        let mut tip_prev = blocks.last().unwrap().header;
        let mut tip_blocks = Vec::new();
        for height in 106..=108 {
            let cb = make_coinbase(
                height,
                300 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x56],
                }],
            );
            let block = mine_block(tip_prev, cb, Vec::new());
            tip_prev = block.header;
            tip_blocks.push(block);
        }
        connect_blocks_on_chain(&mut reopened_chain, 106, &tip_blocks);
        let mut reopened_txpos = reopened_chain
            .with_store(super::TxposConsumer::open)
            .unwrap();
        let mut reopened_txid = reopened_chain
            .with_store(super::TxidConsumer::open)
            .unwrap();
        while super::step_consumer(&reopened_chain, &mut reopened_txpos, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        while super::step_consumer(&reopened_chain, &mut reopened_txid, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        assert_eq!(reopened_chain.txid_height(), Some(108));
        let stale_107_txid = *tip_blocks[1]
            .transactions
            .as_ref()
            .unwrap()
            .first
            .txid()
            .as_byte_array();
        assert_eq!(
            reopened_chain
                .read_transaction_by_txid(stale_107_txid)
                .unwrap()
                .unwrap()
                .block_height(),
            107
        );

        let mut in_buf_prev = tip_blocks[0].header;
        let mut in_buf_branch = Vec::new();
        for height in 107..=109 {
            let cb = make_coinbase(
                height,
                400 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x57],
                }],
            );
            let block = mine_block(in_buf_prev, cb, Vec::new());
            in_buf_prev = block.header;
            in_buf_branch.push(block);
        }
        let in_buf_headers: Vec<_> = in_buf_branch.iter().map(|b| b.header).collect();
        reopened_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&in_buf_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        let checked_in_buf: Vec<_> = in_buf_branch
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(&reopened_chain, 107 + offset, block))
            .collect();
        let (first_in_buf, rest_in_buf) = checked_in_buf.split_first().unwrap();
        let rest_in_buf_refs: Vec<_> = rest_in_buf.iter().collect();
        reopened_chain
            .connect_blocks(first_in_buf, &rest_in_buf_refs)
            .unwrap();
        while super::step_consumer(&reopened_chain, &mut reopened_txpos, 64).unwrap()
            != super::StepOutcome::Idle
        {}

        reopened_shared.disk().clear_trace();
        assert_eq!(
            super::step_consumer(&reopened_chain, &mut reopened_txid, 64),
            Ok(super::StepOutcome::Rewound { height: 106 })
        );
        assert_eq!(
            super::step_consumer(&reopened_chain, &mut reopened_txid, 64),
            Ok(super::StepOutcome::Advanced { height: 109 })
        );
        assert!(reopened_shared.disk().ops().is_empty());
        assert_eq!(reopened_chain.txid_height(), Some(109));
        assert_eq!(
            reopened_chain.read_transaction_by_txid(stale_107_txid),
            Ok(None)
        );
        let new_109_txid = *in_buf_branch[2]
            .transactions
            .as_ref()
            .unwrap()
            .first
            .txid()
            .as_byte_array();
        assert_eq!(
            reopened_chain
                .read_transaction_by_txid(new_109_txid)
                .unwrap()
                .unwrap()
                .block_height(),
            109
        );

        let mut across_prev = blocks[102].header;
        let mut across_branch = Vec::new();
        for height in 104..=110 {
            let cb = make_coinbase(
                height,
                500 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x58],
                }],
            );
            let block = mine_block(across_prev, cb, Vec::new());
            across_prev = block.header;
            across_branch.push(block);
        }
        let across_headers: Vec<_> = across_branch.iter().map(|b| b.header).collect();
        reopened_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&across_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        let checked_across: Vec<_> = across_branch
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(&reopened_chain, 104 + offset, block))
            .collect();
        let (first_across, rest_across) = checked_across.split_first().unwrap();
        let rest_across_refs: Vec<_> = rest_across.iter().collect();
        reopened_chain
            .connect_blocks(first_across, &rest_across_refs)
            .unwrap();
        reopened_chain.flush().unwrap();
        while super::step_consumer(&reopened_chain, &mut reopened_txpos, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        assert_eq!(
            super::step_consumer(&reopened_chain, &mut reopened_txid, 64),
            Ok(super::StepOutcome::Rewound { height: 103 })
        );
        assert_eq!(
            super::step_consumer(&reopened_chain, &mut reopened_txid, 64),
            Ok(super::StepOutcome::Advanced { height: 110 })
        );
        assert_eq!(reopened_chain.txid_height(), Some(110));
        assert_eq!(
            reopened_chain.read_transaction_by_txid(new_109_txid),
            Ok(None)
        );
        let final_110_txid = *across_branch
            .last()
            .unwrap()
            .transactions
            .as_ref()
            .unwrap()
            .first
            .txid()
            .as_byte_array();
        assert_eq!(
            reopened_chain
                .read_transaction_by_txid(final_110_txid)
                .unwrap()
                .unwrap()
                .block_height(),
            110
        );
    }

    #[test]
    fn filter_and_txpos_write_buffer_read_through_shutdown_crash_and_runner_flush() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, shared) = open_sim_chain(crate::storage::test_support::SimDisk::new());

        let cb1 = make_coinbase(
            1,
            10,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb1_txid = cb1.txid();
        let block1 = mine_block(network.genesis(), cb1, Vec::new());
        let mut prev = block1.header;
        let mut blocks = vec![block1];
        for height in 2..=101 {
            let cb = make_coinbase(
                height,
                10 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        let spend_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: cb1_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 4_999_990_000,
                script_pubkey: vec![0x53],
            }],
            0,
        )
        .unwrap();
        let cb102 = make_coinbase(
            102,
            200,
            vec![crate::transaction::TxOut {
                value: 5_000_010_000,
                script_pubkey: vec![0x54],
            }],
        );
        let block102 = mine_block(prev, cb102, vec![spend_tx.clone()]);
        prev = block102.header;
        blocks.push(block102);
        for height in 103..=200 {
            let subsidy = if height >= 150 {
                2_500_000_000
            } else {
                5_000_000_000
            };
            let cb = make_coinbase(
                height,
                200 + height as u32,
                vec![crate::transaction::TxOut {
                    value: subsidy,
                    script_pubkey: vec![0x55],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }

        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let mut filter = chain.with_store(super::BlockFilterConsumer::open).unwrap();
        let mut txpos = chain.with_store(super::TxposConsumer::open).unwrap();
        let mut txid = chain.with_store(super::TxidConsumer::open).unwrap();

        shared.disk().clear_trace();
        let consumers: [&mut dyn super::IndexConsumer; 3] = [&mut filter, &mut txpos, &mut txid];
        for consumer in consumers {
            for height in [63, 127, 191, 200] {
                assert_eq!(
                    super::step_consumer(&chain, consumer, 64).unwrap(),
                    super::StepOutcome::Advanced { height }
                );
            }
            assert_eq!(
                super::step_consumer(&chain, consumer, 64).unwrap(),
                super::StepOutcome::Idle
            );
        }

        let sync_count_before_flush = shared
            .disk()
            .ops()
            .iter()
            .filter(|op| matches!(op, crate::storage::test_support::RecordedOp::Sync { .. }))
            .count();
        assert_eq!(sync_count_before_flush, 0);

        assert_eq!(chain.filter_height(), Some(200));
        assert_eq!(chain.txpos_height(), Some(200));
        assert_eq!(chain.txid_height(), Some(200));

        let filter_102 = chain.read_block_filter(102).unwrap().unwrap();
        let expected_102 = blocks[101].header.hash();
        assert_eq!(filter_102.block_hash, expected_102);
        assert!(!filter_102.bytes().is_empty());

        let stored_spend = chain
            .read_transaction_by_txid(*spend_tx.txid().as_byte_array())
            .unwrap()
            .unwrap();
        assert_eq!(stored_spend.block_height(), 102);
        assert_eq!(stored_spend.bytes(), encode_tx_bytes(&spend_tx).as_slice());

        let (crashed_chain, crashed_shared) = open_sim_chain(shared.disk().reboot());
        assert_eq!(crashed_chain.connected_height(), 200);
        assert_eq!(crashed_chain.filter_height(), None);
        assert_eq!(crashed_chain.txpos_height(), None);
        assert_eq!(crashed_chain.txid_height(), None);
        assert_eq!(crashed_chain.read_block_filter(102), Ok(None));
        assert_eq!(
            crashed_chain.read_transaction_by_txid(*spend_tx.txid().as_byte_array()),
            Ok(None)
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(crashed_chain);
            let mut runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            crashed_shared.disk().clear_trace();
            runner.run_all_to_height(ALL_INDEXES, 200).await;
            assert_eq!(handle.filter_height().await.unwrap(), Some(200));
            assert_eq!(handle.txpos_height().await.unwrap(), Some(200));
            assert_eq!(handle.txid_height().await.unwrap(), Some(200));
            drop(runner);
            owner.shutdown_without_flush().await.unwrap();
        });

        let runner_syncs = crashed_shared
            .disk()
            .ops()
            .iter()
            .filter(|op| matches!(op, crate::storage::test_support::RecordedOp::Sync { .. }))
            .count();
        assert!(runner_syncs > 0);
        assert!(runner_syncs <= 10);

        let (reopened_after_runner, _) = open_sim_chain(crashed_shared.disk().reboot());
        assert_eq!(reopened_after_runner.filter_height(), Some(200));
        assert_eq!(reopened_after_runner.txpos_height(), Some(200));
        assert_eq!(reopened_after_runner.txid_height(), None);
        assert_eq!(
            reopened_after_runner
                .read_block_filter(102)
                .unwrap()
                .unwrap()
                .bytes(),
            filter_102.bytes()
        );

        chain.flush().unwrap();
        let (f_empty, tp_empty, ti_empty) = chain
            .with_store(|store| {
                (
                    store.filter_buffer_is_empty(),
                    store.txpos_buffer_is_empty(),
                    store.txid_buffer_is_empty(),
                )
            })
            .unwrap();
        assert!(f_empty);
        assert!(tp_empty);
        assert!(ti_empty);

        let (reopened_after_flush, _) = open_sim_chain(shared.disk().reboot());
        assert_eq!(reopened_after_flush.filter_height(), Some(200));
        assert_eq!(reopened_after_flush.txpos_height(), Some(200));
        assert_eq!(reopened_after_flush.txid_height(), Some(200));
        assert_eq!(
            reopened_after_flush
                .read_block_filter(102)
                .unwrap()
                .unwrap()
                .bytes(),
            filter_102.bytes()
        );
        assert_eq!(
            reopened_after_flush
                .read_transaction_by_txid(*spend_tx.txid().as_byte_array())
                .unwrap()
                .unwrap()
                .bytes(),
            encode_tx_bytes(&spend_tx).as_slice()
        );
    }

    #[test]
    fn index_flush_before_rewind_preserves_buffered_tips_across_restart() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let blocks = mine_chain_blocks(network.genesis(), 1, 4, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let config = super::IndexConfig {
            blockfilterindex: true,
            txindex: true,
            electrumindex: true,
        };
        let (mut consumers, _) = chain
            .with_store(|store| super::open_consumers_with_heights(store, config))
            .unwrap();
        assert_eq!(consumers.len(), super::IndexName::COUNT);
        for consumer in &mut consumers {
            assert_eq!(
                super::step_consumer(&chain, consumer.as_mut(), 64),
                Ok(super::StepOutcome::Advanced { height: 4 })
            );
        }
        let store = chain.shared_store().unwrap();
        let reorg_epoch = crate::chain::lock_header_store(&store).reorg_epoch();
        let fork = mine_chain_blocks(blocks[0].header, 2, 5, 100);
        let headers: Vec<_> = fork.iter().map(|block| block.header).collect();
        chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert_eq!(chain.filter_height(), None);
        assert_eq!(chain.txpos_height(), None);
        assert_eq!(chain.txid_height(), None);
        storage.disk().clear_trace();
        for name in super::IndexName::ALL {
            super::flush_at_tip(&store, reorg_epoch, name).unwrap();
            assert!(!name.buffer_is_empty(&crate::chain::lock_header_store(&store)));
        }
        assert!(storage.disk().ops().is_empty());
        assert_eq!(
            chain.with_store(crate::storage::HeaderStore::staged_blocks_height),
            Some(1)
        );
        chain.flush().unwrap();

        let (reopened, _) = open_sim_chain(storage.disk().reboot());
        assert_eq!(reopened.filter_height(), None);
        assert_eq!(reopened.txpos_height(), None);
        assert_eq!(reopened.txid_height(), None);
        let (mut consumers, _) = reopened
            .with_store(|store| super::open_consumers_with_heights(store, config))
            .unwrap();
        assert_eq!(consumers.len(), super::IndexName::COUNT);
        for consumer in &mut consumers {
            assert_eq!(consumer.committed_tip().unwrap().height, 4);
            assert_eq!(
                super::step_consumer(&reopened, consumer.as_mut(), 64),
                Ok(super::StepOutcome::Rewound { height: 1 })
            );
        }
        assert_eq!(reopened.filter_height(), Some(1));
        assert_eq!(reopened.txpos_height(), Some(1));
        assert_eq!(reopened.txid_height(), Some(1));
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    enum GateState {
        #[default]
        Idle,
        Armed,
        Entered,
    }

    #[derive(Debug, Default)]
    struct IoGate {
        state: std::sync::Mutex<GateState>,
        condvar: std::sync::Condvar,
    }

    impl IoGate {
        const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

        fn arm(&self) {
            let mut state = self.state.lock().unwrap();
            assert_eq!(*state, GateState::Idle);
            *state = GateState::Armed;
        }

        fn maybe_pause(&self) {
            let mut state = self.state.lock().unwrap();
            if *state != GateState::Armed {
                return;
            }
            *state = GateState::Entered;
            self.condvar.notify_all();
            let (state, _) = self
                .condvar
                .wait_timeout_while(state, Self::TIMEOUT, |state| *state == GateState::Entered)
                .unwrap();
            assert_eq!(*state, GateState::Idle, "timed out waiting for I/O release");
        }

        fn wait_entered(&self) {
            let state = self.state.lock().unwrap();
            let (state, _) = self
                .condvar
                .wait_timeout_while(state, Self::TIMEOUT, |state| *state == GateState::Armed)
                .unwrap();
            assert_eq!(*state, GateState::Entered, "timed out waiting for I/O");
        }

        fn release(&self) {
            let mut state = self.state.lock().unwrap();
            assert_eq!(*state, GateState::Entered);
            *state = GateState::Idle;
            self.condvar.notify_all();
        }
    }

    #[derive(Clone, Debug)]
    struct GatedSegmentReader {
        inner: crate::storage::test_support::SharedSimStorage,
        read_gate: std::sync::Arc<IoGate>,
    }

    impl crate::storage::SegmentReader for GatedSegmentReader {
        fn read_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            if matches!(file, crate::storage::FileId::BlockSegment(_)) {
                self.read_gate.maybe_pause();
            }
            <crate::storage::test_support::SharedSimStorage as crate::storage::SegmentReader>::read_sectors(
                &mut self.inner,
                file,
                start_sector,
                out,
            )
        }
    }

    #[derive(Debug)]
    struct GatedIndexStorage {
        inner: Box<dyn crate::storage::Storage>,
        index_write_gate: std::sync::Arc<IoGate>,
    }

    impl crate::storage::Storage for GatedIndexStorage {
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
            if matches!(
                file,
                crate::storage::FileId::TxidGrid | crate::storage::FileId::FilterSegment(_)
            ) {
                self.index_write_gate.maybe_pause();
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

    #[derive(Clone, Debug)]
    struct GatedStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        read_gate: std::sync::Arc<IoGate>,
        index_write_gate: std::sync::Arc<IoGate>,
    }

    impl crate::storage::Storage for GatedStorage {
        fn sector_reader(
            &self,
            file: crate::storage::FileId,
        ) -> Option<std::sync::Arc<dyn crate::storage::SectorReader>> {
            self.inner.sector_reader(file)
        }

        fn segment_reader(&self) -> Option<Box<dyn crate::storage::SegmentReader>> {
            Some(Box::new(GatedSegmentReader {
                inner: self.inner.clone(),
                read_gate: std::sync::Arc::clone(&self.read_gate),
            }))
        }

        fn index_storage(
            &self,
            name: super::IndexName,
        ) -> Option<Box<dyn crate::storage::Storage>> {
            Some(Box::new(GatedIndexStorage {
                inner: self.inner.index_storage(name).unwrap(),
                index_write_gate: std::sync::Arc::clone(&self.index_write_gate),
            }))
        }

        fn utxo_grid_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.utxo_grid_storage()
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

    fn open_gated_chain() -> (crate::chain::Chain, GatedStorage) {
        let storage = GatedStorage {
            inner: crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            ),
            read_gate: Default::default(),
            index_write_gate: Default::default(),
        };
        let chain = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        (chain, storage)
    }

    #[test]
    fn failed_tip_flush_surfaces_from_the_runner_and_the_next_run_completes_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (chain, storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            let store = chain.shared_store().unwrap();
            let buffer_is_empty =
                || crate::chain::lock_header_store(&store).filter_buffer_is_empty();
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let mut runner = super::IndexRunner::with_block_filter_handle(handle.clone())
                .await
                .unwrap();

            storage
                .disk()
                .set_fail_once_at(0, std::io::ErrorKind::StorageFull);
            let failed = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                runner.run(|_| panic!("a failed flush must not report progress")),
            )
            .await
            .unwrap();
            assert!(matches!(failed, Err(super::RunError::Index(error)) if error.is_storage()));
            assert_eq!(handle.filter_height().await.unwrap(), Some(0));
            assert!(!buffer_is_empty());
            let (before_retry, _) = open_sim_chain(storage.disk().reboot());
            assert_eq!(before_retry.filter_height(), None);

            {
                let mut retry = std::pin::pin!(runner.run(|_| panic!("unexpected progress")));
                let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(std::future::Future::poll(retry.as_mut(), &mut context).is_pending());
            }
            runner.drain().await.unwrap();
            assert_eq!(handle.filter_height().await.unwrap(), Some(0));
            assert!(buffer_is_empty());
            let (after_retry, _) = open_sim_chain(storage.disk().reboot());
            assert_eq!(after_retry.filter_height(), Some(0));
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn off_lock_index_read_and_txid_flush_do_not_block_reactor_operations() {
        let (mut chain, storage) = open_gated_chain();
        let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 5, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks[..3]);
        chain
            .with_store_mut(|store| {
                store.set_txid_buffer_keys_budget(2);
            })
            .unwrap();
        let mut consumer = chain.with_store(super::TxidConsumer::open).unwrap();
        let batch = super::prepare_consumer_batch(&chain, &consumer, 64)
            .unwrap()
            .unwrap();

        storage.read_gate.arm();
        storage.index_write_gate.arm();
        let worker = std::thread::spawn(move || {
            let outcome = super::execute_consumer_batch(&mut consumer, batch);
            (consumer, outcome)
        });

        let stage_block =
            |chain: &mut crate::chain::Chain, height: usize, block: &crate::block::Block| {
                chain
                    .extend(
                        crate::fixtures::headers_batch(&[block.header]),
                        crate::fixtures::CLOCK,
                    )
                    .unwrap();
                let checked = checked_block(chain, height, block);
                chain.connect_blocks(&checked, &[]).unwrap();
            };

        storage.read_gate.wait_entered();
        let info_during_read = chain.blockchain_info(crate::fixtures::CLOCK);
        assert!(info_during_read.size_on_disk > 0);
        let raw_block_1 = chain.read_raw_block(blocks[0].header.hash()).unwrap();
        assert!(!raw_block_1.is_empty());
        stage_block(&mut chain, 4, &blocks[3]);
        let info_after_stage_4 = chain.blockchain_info(crate::fixtures::CLOCK);
        assert!(info_after_stage_4.size_on_disk > info_during_read.size_on_disk);
        storage.read_gate.release();

        storage.index_write_gate.wait_entered();
        assert!(chain.shared_store().unwrap().is_index_commit_in_flight());
        let info_during_flush = chain.blockchain_info(crate::fixtures::CLOCK);
        assert_eq!(
            info_during_flush.size_on_disk,
            info_after_stage_4.size_on_disk
        );
        let raw_block_4 = chain.read_raw_block(blocks[3].header.hash()).unwrap();
        assert!(!raw_block_4.is_empty());
        stage_block(&mut chain, 5, &blocks[4]);
        let mut competing = chain.with_store(super::TxidConsumer::open).unwrap();
        let competing_batch = super::prepare_consumer_batch(&chain, &competing, 64)
            .unwrap()
            .unwrap();
        let competing_worker = std::thread::spawn(move || {
            super::execute_consumer_batch(&mut competing, competing_batch)
        });
        storage.index_write_gate.release();

        let (_consumer, outcome) = worker.join().unwrap();
        assert_eq!(outcome, Ok(super::StepOutcome::Advanced { height: 3 }));
        assert_eq!(
            competing_worker.join().unwrap().unwrap_err().kind(),
            super::IndexErrorKind::AlreadyRunning
        );
        assert!(!chain.shared_store().unwrap().is_index_commit_in_flight());
        assert_eq!(chain.txid_height(), Some(3));
    }

    #[test]
    fn concurrent_reorg_during_off_lock_txid_prepare_aborts_and_allows_rewind() {
        let (chain, storage) = open_gated_chain();
        reorg_during_index_batch(chain, &storage.index_write_gate, true);
    }

    #[test]
    fn concurrent_reorg_during_block_read_discards_truncated_payload() {
        let (chain, storage) = open_gated_chain();
        reorg_during_index_batch(chain, &storage.read_gate, false);
    }

    fn reorg_during_index_batch(
        mut chain: crate::chain::Chain,
        gate: &IoGate,
        expect_writer: bool,
    ) {
        let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 4, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        chain
            .with_store_mut(|store| {
                store.set_txid_buffer_keys_budget(2);
            })
            .unwrap();
        let mut consumer = chain.with_store(super::TxidConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 3),
            Ok(super::StepOutcome::Advanced { height: 2 })
        );
        assert_eq!(chain.txid_height(), Some(2));

        let batch = super::prepare_consumer_batch(&chain, &consumer, 64)
            .unwrap()
            .unwrap();
        gate.arm();
        let worker = std::thread::spawn(move || {
            let outcome = super::execute_consumer_batch(&mut consumer, batch);
            (consumer, outcome)
        });

        gate.wait_entered();
        assert_eq!(
            chain.shared_store().unwrap().is_index_commit_in_flight(),
            expect_writer
        );

        let fork = mine_chain_blocks(blocks[0].header, 2, 5, 102);
        let fork_headers: Vec<_> = fork.iter().map(|block| block.header).collect();
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorged,
            Some(crate::chain::Extended::Reorged { fork_height: 1, .. })
        ));
        gate.release();

        let (mut consumer, outcome) = worker.join().unwrap();
        assert_eq!(outcome, Ok(super::StepOutcome::Idle));
        assert!(!chain.shared_store().unwrap().is_index_commit_in_flight());
        assert!(
            !chain
                .with_store(crate::storage::HeaderStore::needs_recovery)
                .unwrap()
        );
        assert_eq!(
            chain
                .with_store(crate::storage::HeaderStore::txid_count)
                .unwrap(),
            3
        );
        assert_eq!(chain.txid_height(), None);
        assert_eq!(
            super::IndexConsumer::committed_tip(&consumer)
                .unwrap()
                .height,
            2
        );

        assert_eq!(
            super::step_consumer(&chain, &mut consumer, 64),
            Ok(super::StepOutcome::Rewound { height: 1 })
        );
        assert_eq!(chain.txid_height(), Some(1));
        assert!(
            !chain
                .with_store(crate::storage::HeaderStore::needs_recovery)
                .unwrap()
        );
    }

    #[derive(Clone, Debug)]
    struct DelayedSegmentReader {
        inner: crate::grid::sim::SimStorage,
        block_read_delay: std::time::Duration,
    }

    impl crate::storage::SegmentReader for DelayedSegmentReader {
        fn read_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            if matches!(file, crate::storage::FileId::BlockSegment(_)) {
                std::thread::sleep(self.block_read_delay);
            }
            <crate::grid::sim::SimStorage as crate::storage::SegmentReader>::read_sectors(
                &mut self.inner,
                file,
                start_sector,
                out,
            )
        }
    }

    #[derive(Debug)]
    struct DelayedIndexStorage {
        inner: Box<dyn crate::storage::Storage>,
        txid_grid_delay: std::time::Duration,
    }

    impl crate::storage::Storage for DelayedIndexStorage {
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
            if file == crate::storage::FileId::TxidGrid {
                std::thread::sleep(self.txid_grid_delay);
            }
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            if file == crate::storage::FileId::TxidGrid {
                std::thread::sleep(self.txid_grid_delay);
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
    struct DelayedSimStorage {
        inner: crate::grid::sim::SimStorage,
        block_read_delay: std::time::Duration,
        txid_grid_delay: std::time::Duration,
    }

    impl crate::storage::Storage for DelayedSimStorage {
        fn segment_reader(&self) -> Option<Box<dyn crate::storage::SegmentReader>> {
            Some(Box::new(DelayedSegmentReader {
                inner: self.inner.clone(),
                block_read_delay: self.block_read_delay,
            }))
        }

        fn index_storage(
            &self,
            name: super::IndexName,
        ) -> Option<Box<dyn crate::storage::Storage>> {
            Some(Box::new(DelayedIndexStorage {
                inner: self.inner.index_storage(name).unwrap(),
                txid_grid_delay: self.txid_grid_delay,
            }))
        }

        fn utxo_grid_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.utxo_grid_storage()
        }

        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            if matches!(file, crate::storage::FileId::BlockSegment(_)) {
                std::thread::sleep(self.block_read_delay);
            }
            self.inner.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            if file == crate::storage::FileId::TxidGrid {
                std::thread::sleep(self.txid_grid_delay);
            }
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            if file == crate::storage::FileId::TxidGrid {
                std::thread::sleep(self.txid_grid_delay);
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

    fn p95_and_max(
        samples: &mut [std::time::Duration],
    ) -> (std::time::Duration, std::time::Duration) {
        assert!(!samples.is_empty());
        samples.sort_unstable();
        let p95_idx = ((samples.len() - 1) * 95) / 100;
        (samples[p95_idx], *samples.last().unwrap())
    }

    #[test]
    fn off_lock_index_io_benchmark_reports_reactor_lock_wait_latency() {
        let network = crate::chainparams::Network::Regtest;
        let block_read_delay = std::time::Duration::from_millis(3);
        let txid_grid_delay = std::time::Duration::from_millis(8);
        let blocks = mine_chain_blocks(network.genesis(), 1, 8, 1);

        let setup_chain = |delay_read: std::time::Duration, delay_txid: std::time::Duration| {
            let storage = DelayedSimStorage {
                inner: crate::grid::sim::SimStorage::new(),
                block_read_delay: delay_read,
                txid_grid_delay: delay_txid,
            };
            let mut chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(storage),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            connect_blocks_on_chain(&mut chain, 1, &blocks);
            chain
                .with_store_mut(|store| {
                    store.set_txid_buffer_keys_budget(4);
                })
                .unwrap();
            chain
        };

        let baseline_view = setup_chain(block_read_delay, txid_grid_delay);
        let baseline_store = baseline_view.shared_store().unwrap();
        let (baseline_started, baseline_ready) = std::sync::mpsc::sync_channel(0);
        let baseline_blocks_len = blocks.len();
        let baseline_worker = std::thread::spawn(move || {
            let mut guard = crate::chain::lock_header_store(&baseline_store);
            baseline_started.send(()).unwrap();
            let end_nz = std::num::NonZeroUsize::new(baseline_blocks_len).unwrap();
            let metas = guard
                .block_metas_in_range(std::num::NonZeroUsize::new(1).unwrap(), end_nz)
                .unwrap();
            let mut tx_num = 1u64;
            let mut key_vecs = Vec::new();
            let mut block_hashes = Vec::new();
            let genesis_hash = *network.genesis().hash().as_byte_array();
            let genesis_txid = crate::block::Block::decode_exact(&network.genesis_block_bytes())
                .unwrap()
                .transactions
                .unwrap()
                .first
                .txid();
            key_vecs.push(vec![crate::txindex::TxidKey::from_txid(
                genesis_txid,
                crate::txindex::TxNum::new(0).unwrap(),
            )]);
            block_hashes.push(genesis_hash);
            for meta in &metas {
                let raw_block = guard.read_block_with_meta(meta).unwrap();
                let block = crate::block::Block::decode_exact(&raw_block).unwrap();
                let block_hash = *block.header.hash().as_byte_array();
                let txs = block.transactions.unwrap();
                let mut keys = Vec::new();
                for tx in std::iter::once(&txs.first).chain(txs.rest.iter()) {
                    keys.push(crate::txindex::TxidKey::from_txid(
                        tx.txid(),
                        crate::txindex::TxNum::new(tx_num).unwrap(),
                    ));
                    tx_num += 1;
                }
                key_vecs.push(keys);
                block_hashes.push(block_hash);
            }
            let records: Vec<crate::storage::TxidBlockRecord<'_>> = block_hashes
                .iter()
                .zip(key_vecs.iter())
                .map(|(hash, keys)| crate::storage::TxidBlockRecord {
                    block_hash: *hash,
                    keys,
                })
                .collect();
            guard.append_txid(&records).unwrap();
        });

        baseline_ready.recv_timeout(IoGate::TIMEOUT).unwrap();
        let lock_start = std::time::Instant::now();
        assert_eq!(
            baseline_view.with_store(crate::storage::HeaderStore::blocks_height),
            Some(blocks.len())
        );
        let baseline_wait = lock_start.elapsed();
        baseline_worker.join().unwrap();

        let mut postfix_view = setup_chain(block_read_delay, txid_grid_delay);
        let postfix_snapshots = postfix_view.watch_snapshots();
        let mut consumer = postfix_view.with_store(super::TxidConsumer::open).unwrap();
        let batch = super::prepare_consumer_batch(&postfix_view, &consumer, 64)
            .unwrap()
            .unwrap();
        let (postfix_started, postfix_ready) = std::sync::mpsc::sync_channel(0);
        let postfix_worker = std::thread::spawn(move || {
            postfix_started.send(()).unwrap();
            super::execute_consumer_batch(&mut consumer, batch)
        });

        postfix_ready.recv_timeout(IoGate::TIMEOUT).unwrap();
        let mut postfix_lock_waits = Vec::new();
        let mut postfix_info_waits = Vec::new();
        const SAMPLES_MAX: usize = 5000;
        for _ in 0..SAMPLES_MAX {
            let info_start = std::time::Instant::now();
            let info = postfix_snapshots
                .borrow()
                .blockchain_info(crate::fixtures::CLOCK);
            postfix_info_waits.push(info_start.elapsed());
            assert!(info.size_on_disk > 0);

            let lock_start = std::time::Instant::now();
            let height = postfix_view.with_store(crate::storage::HeaderStore::blocks_height);
            postfix_lock_waits.push(lock_start.elapsed());
            assert_eq!(height, Some(blocks.len()));
            if postfix_worker.is_finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(postfix_worker.is_finished(), "index worker timed out");
        assert_eq!(
            postfix_worker.join().unwrap(),
            Ok(super::StepOutcome::Advanced { height: 8 })
        );

        let (post_lock_p95, post_lock_max) = p95_and_max(&mut postfix_lock_waits);
        let (post_info_p95, post_info_max) = p95_and_max(&mut postfix_info_waits);
        eprintln!(
            "baseline lock wait={baseline_wait:?} | postfix lock p95={post_lock_p95:?} max={post_lock_max:?} | postfix blockchain_info p95={post_info_p95:?} max={post_info_max:?}"
        );
    }

    fn mine_chain_blocks(
        mut prev: crate::block::BlockHeader,
        start_height: usize,
        count: usize,
        tag_base: u32,
    ) -> Vec<crate::block::Block> {
        assert!(start_height > 0);
        assert!(count <= 128);
        let mut blocks = Vec::with_capacity(count);
        for offset in 0..count {
            let height = start_height + offset;
            let cb = make_coinbase(
                height,
                tag_base + u32::try_from(offset).unwrap(),
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        blocks
    }

    const ALL_INDEXES: super::IndexConfig = super::IndexConfig {
        blockfilterindex: true,
        txindex: true,
        electrumindex: false,
    };

    const ALL_INDEXES_AND_ELECTRUM: super::IndexConfig = super::IndexConfig {
        electrumindex: true,
        ..ALL_INDEXES
    };

    async fn run_runner_until(
        runner: &mut super::IndexRunner,
        required: &[super::IndexName],
        target_height: usize,
    ) -> Vec<super::IndexProgress> {
        let mut seen = Vec::new();
        let mut caught_up = [false; super::IndexName::COUNT];
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            runner.run(|progress| {
                seen.push(progress);
                caught_up[progress.name.slot()] =
                    !progress.rewound && progress.height == target_height;
                if required.iter().all(|name| caught_up[name.slot()]) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Ok(())
            }),
        )
        .await
        .expect("runner reached target height in time");
        assert!(matches!(
            result,
            Err(super::RunError::Stdout(ref error))
                if error.kind() == std::io::ErrorKind::Interrupted
        ));
        runner.drain().await.unwrap();
        seen
    }

    #[test]
    fn shared_batch_discards_all_pending_work_on_corrupt_second_block_and_retries() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut chain, storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 2, 1);
            connect_blocks_on_chain(&mut chain, 1, &blocks);
            let second = chain
                .with_store(|store| store.block_meta(std::num::NonZeroUsize::new(2).unwrap()))
                .unwrap()
                .unwrap();
            let segment = crate::storage::FileId::BlockSegment(second.blk_segment);
            let offset = usize::try_from(second.blk_sector).unwrap() * crate::storage::SECTOR_SIZE;
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let mut runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            storage.disk().corrupt_bit(segment, offset, 0);
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                runner.run(|_| panic!("corrupt batch must not report progress")),
            )
            .await
            .unwrap();
            assert!(matches!(result, Err(super::RunError::Index(error))
                if error.kind() == super::IndexErrorKind::CorruptBlock { height: 2 }));
            assert_eq!(handle.filter_height().await.unwrap(), None);
            assert_eq!(handle.txpos_height().await.unwrap(), None);
            assert_eq!(handle.txid_height().await.unwrap(), None);

            storage.disk().corrupt_bit(segment, offset, 0);
            runner.run_all_to_height(ALL_INDEXES, 2).await;
            assert_eq!(handle.filter_height().await.unwrap(), Some(2));
            assert_eq!(handle.txpos_height().await.unwrap(), Some(2));
            assert_eq!(handle.txid_height().await.unwrap(), Some(2));
            drop(runner);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn aligned_all_three_consumers_read_each_block_and_undo_once() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let (mut chain, storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            let block_count = 70usize;
            let blocks = mine_chain_blocks(network.genesis(), 1, block_count, 100);
            connect_blocks_on_chain(&mut chain, 1, &blocks);

            storage.disk().reads = Default::default();
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let mut runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            runner.run_all_to_height(ALL_INDEXES, block_count).await;

            let reads = storage.disk().reads;
            assert_eq!(reads.block_calls, block_count);
            assert_eq!(reads.undo_calls, block_count);
            assert_eq!(handle.filter_height().await.unwrap(), Some(block_count));
            assert_eq!(handle.txpos_height().await.unwrap(), Some(block_count));
            assert_eq!(handle.txid_height().await.unwrap(), Some(block_count));

            let last_txid = *blocks[block_count - 1]
                .transactions
                .as_ref()
                .unwrap()
                .first
                .txid()
                .as_byte_array();
            assert_eq!(
                handle
                    .read_transaction_by_txid(last_txid)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()
                    .block_height(),
                block_count
            );
            assert!(
                handle
                    .read_block_filter(block_count)
                    .await
                    .unwrap()
                    .unwrap()
                    .is_some()
            );
            drop(runner);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn txindex_only_reads_each_block_once_and_zero_undo_segments() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let (mut chain, storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            let block_count = 70usize;
            let blocks = mine_chain_blocks(network.genesis(), 1, block_count, 200);
            connect_blocks_on_chain(&mut chain, 1, &blocks);

            storage.disk().reads = Default::default();
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let mut runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: false,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            run_runner_until(
                &mut runner,
                &[super::IndexName::Txpos, super::IndexName::Txid],
                block_count,
            )
            .await;

            let reads = storage.disk().reads;
            assert_eq!(reads.block_calls, block_count);
            assert_eq!(reads.undo_calls, 0);
            assert_eq!(handle.filter_height().await.unwrap(), None);
            assert_eq!(handle.txpos_height().await.unwrap(), Some(block_count));
            assert_eq!(handle.txid_height().await.unwrap(), Some(block_count));

            let last_txid = *blocks[block_count - 1]
                .transactions
                .as_ref()
                .unwrap()
                .first
                .txid()
                .as_byte_array();
            assert_eq!(
                handle
                    .read_transaction_by_txid(last_txid)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()
                    .block_height(),
                block_count
            );
            drop(runner);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn staggered_consumers_align_share_reads_and_reorg_cleanly() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let (mut chain, storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            let first_five = mine_chain_blocks(network.genesis(), 1, 5, 300);
            connect_blocks_on_chain(&mut chain, 1, &first_five);

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let mut tx_only_runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: false,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            run_runner_until(
                &mut tx_only_runner,
                &[super::IndexName::Txpos, super::IndexName::Txid],
                5,
            )
            .await;
            drop(tx_only_runner);
            assert_eq!(handle.filter_height().await.unwrap(), None);
            assert_eq!(handle.txpos_height().await.unwrap(), Some(5));
            assert_eq!(handle.txid_height().await.unwrap(), Some(5));

            let next_five = mine_chain_blocks(first_five[4].header, 6, 5, 400);
            connect_blocks_on_handle(&handle, 6, &next_five).await;

            storage.disk().reads = Default::default();
            let mut all_runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            let events = run_runner_until(
                &mut all_runner,
                &[
                    super::IndexName::BlockFilter,
                    super::IndexName::Txpos,
                    super::IndexName::Txid,
                ],
                10,
            )
            .await;
            assert_eq!(
                events,
                vec![
                    super::IndexProgress {
                        name: super::IndexName::BlockFilter,
                        height: 5,
                        rewound: false,
                    },
                    super::IndexProgress {
                        name: super::IndexName::BlockFilter,
                        height: 10,
                        rewound: false,
                    },
                    super::IndexProgress {
                        name: super::IndexName::Txpos,
                        height: 10,
                        rewound: false,
                    },
                    super::IndexProgress {
                        name: super::IndexName::Txid,
                        height: 10,
                        rewound: false,
                    },
                ]
            );
            let reads = storage.disk().reads;
            assert_eq!(reads.block_calls, 10);
            assert_eq!(reads.undo_calls, 10);
            drop(all_runner);
            owner.shutdown().await.unwrap();

            let (mut chain, storage) = open_sim_chain(storage.disk().reboot());
            let extra_two = mine_chain_blocks(next_five[4].header, 11, 2, 450);
            connect_blocks_on_chain(&mut chain, 11, &extra_two);
            {
                let mut txpos = chain.with_store(super::TxposConsumer::open).unwrap();
                storage.disk().reads = Default::default();
                assert_eq!(
                    super::step_consumer(&chain, &mut txpos, super::BATCH_BLOCKS_MAX),
                    Ok(super::StepOutcome::Advanced { height: 12 })
                );
                let txpos_reads = storage.disk().reads;
                assert_eq!(txpos_reads.block_calls, 2);
                assert_eq!(txpos_reads.undo_calls, 0);
            }
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let mut all_runner = super::IndexRunner::open_handle(
                handle.clone(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            storage.disk().reads = Default::default();
            let catchup_events = run_runner_until(
                &mut all_runner,
                &[super::IndexName::BlockFilter, super::IndexName::Txid],
                12,
            )
            .await;
            assert_eq!(
                catchup_events,
                vec![
                    super::IndexProgress {
                        name: super::IndexName::BlockFilter,
                        height: 12,
                        rewound: false,
                    },
                    super::IndexProgress {
                        name: super::IndexName::Txid,
                        height: 12,
                        rewound: false,
                    },
                ]
            );
            let catchup_reads = storage.disk().reads;
            assert_eq!(catchup_reads.block_calls, 2);
            assert_eq!(catchup_reads.undo_calls, 2);

            let old_height_8_txid = *next_five[2]
                .transactions
                .as_ref()
                .unwrap()
                .first
                .txid()
                .as_byte_array();
            let fork_blocks = mine_chain_blocks(next_five[1].header, 8, 7, 900);
            let fork_headers: Vec<_> = fork_blocks.iter().map(|block| block.header).collect();
            handle
                .extend_on_locator(
                    crate::fixtures::headers_batch(&fork_headers),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .await
                .unwrap()
                .unwrap();
            let mut checked_fork = Vec::with_capacity(fork_blocks.len());
            for (offset, block) in fork_blocks.iter().enumerate() {
                let position = handle
                    .block_position(std::num::NonZeroUsize::new(8 + offset).unwrap())
                    .await
                    .unwrap()
                    .unwrap();
                let mut raw = Vec::new();
                crate::serialize::Encode::encode(block, &mut raw);
                checked_fork.push(crate::block::CheckedBlock::decode_raw(position, &raw).unwrap());
            }
            let mut iter = checked_fork.into_iter();
            let first_fork = iter.next().unwrap();
            let rest_fork: Vec<_> = iter.collect();
            handle
                .connect_blocks(first_fork, rest_fork)
                .await
                .unwrap()
                .unwrap();

            storage.disk().reads = Default::default();
            let reorg_events = run_runner_until(
                &mut all_runner,
                &[
                    super::IndexName::BlockFilter,
                    super::IndexName::Txpos,
                    super::IndexName::Txid,
                ],
                14,
            )
            .await;
            assert_eq!(
                reorg_events,
                vec![
                    super::IndexProgress {
                        name: super::IndexName::BlockFilter,
                        height: 7,
                        rewound: true,
                    },
                    super::IndexProgress {
                        name: super::IndexName::Txpos,
                        height: 7,
                        rewound: true,
                    },
                    super::IndexProgress {
                        name: super::IndexName::Txid,
                        height: 7,
                        rewound: true,
                    },
                    super::IndexProgress {
                        name: super::IndexName::BlockFilter,
                        height: 14,
                        rewound: false,
                    },
                    super::IndexProgress {
                        name: super::IndexName::Txpos,
                        height: 14,
                        rewound: false,
                    },
                    super::IndexProgress {
                        name: super::IndexName::Txid,
                        height: 14,
                        rewound: false,
                    },
                ]
            );
            let reorg_reads = storage.disk().reads;
            assert_eq!(reorg_reads.block_calls, 7);
            assert_eq!(reorg_reads.undo_calls, 7);

            assert_eq!(handle.filter_height().await.unwrap(), Some(14));
            assert_eq!(handle.txpos_height().await.unwrap(), Some(14));
            assert_eq!(handle.txid_height().await.unwrap(), Some(14));
            assert_eq!(
                handle
                    .read_transaction_by_txid(old_height_8_txid)
                    .await
                    .unwrap(),
                Ok(None)
            );
            let new_tip_txid = *fork_blocks
                .last()
                .unwrap()
                .transactions
                .as_ref()
                .unwrap()
                .first
                .txid()
                .as_byte_array();
            assert_eq!(
                handle
                    .read_transaction_by_txid(new_tip_txid)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()
                    .block_height(),
                14
            );
            drop(all_runner);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn benchmark_unified_index_catchup_reads_and_throughput() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let block_count = 128usize;
            let blocks = mine_chain_blocks(network.genesis(), 1, block_count, 500);

            let (mut all_chain, all_storage) =
                open_sim_chain(crate::storage::test_support::SimDisk::new());
            connect_blocks_on_chain(&mut all_chain, 1, &blocks);
            all_storage.disk().reads = Default::default();
            let all_start = std::time::Instant::now();
            let (all_owner, all_handle) =
                crate::chain_owner::ChainOwner::spawn_from_chain(all_chain);
            let mut all_runner = super::IndexRunner::open_handle(
                all_handle,
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            all_runner.run_all_to_height(ALL_INDEXES, block_count).await;
            let all_elapsed = all_start.elapsed();
            let all_reads = all_storage.disk().reads;
            assert_eq!(all_reads.block_calls, block_count);
            assert_eq!(all_reads.undo_calls, block_count);
            drop(all_runner);
            all_owner.shutdown_without_flush().await.unwrap();

            let (mut tx_chain, tx_storage) =
                open_sim_chain(crate::storage::test_support::SimDisk::new());
            connect_blocks_on_chain(&mut tx_chain, 1, &blocks);
            tx_storage.disk().reads = Default::default();
            let tx_start = std::time::Instant::now();
            let (tx_owner, tx_handle) = crate::chain_owner::ChainOwner::spawn_from_chain(tx_chain);
            let mut tx_runner = super::IndexRunner::open_handle(
                tx_handle,
                super::IndexConfig {
                    blockfilterindex: false,
                    txindex: true,
                    electrumindex: false,
                },
            )
            .await
            .unwrap();
            run_runner_until(
                &mut tx_runner,
                &[super::IndexName::Txpos, super::IndexName::Txid],
                block_count,
            )
            .await;
            let tx_elapsed = tx_start.elapsed();
            let tx_reads = tx_storage.disk().reads;
            assert_eq!(tx_reads.block_calls, block_count);
            assert_eq!(tx_reads.undo_calls, 0);
            drop(tx_runner);
            tx_owner.shutdown_without_flush().await.unwrap();

            eprintln!(
                "unified index catch-up ({block_count} blocks) all three {all_elapsed:?} {all_reads:?}, txindex only {tx_elapsed:?} {tx_reads:?}"
            );
        });
    }

    struct TempPosixDir {
        path: std::path::PathBuf,
    }

    impl TempPosixDir {
        fn new(label: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("elo-index-test-{label}-{pid}-{seq}"));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempPosixDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let ty = entry.file_type().unwrap();
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_all(&entry.path(), &dst_path);
            } else {
                std::fs::copy(entry.path(), dst_path).unwrap();
            }
        }
    }

    fn collect_relative_files(
        root: &std::path::Path,
        dir: &std::path::Path,
        out: &mut Vec<std::path::PathBuf>,
    ) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let ty = entry.file_type().unwrap();
            let path = entry.path();
            if ty.is_dir() {
                collect_relative_files(root, &path, out);
            } else {
                out.push(path.strip_prefix(root).unwrap().to_path_buf());
            }
        }
    }

    fn open_posix_chain(dir: &std::path::Path) -> crate::chain::Chain {
        let storage = crate::storage::PosixStorage::open(dir).unwrap();
        crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(storage),
            crate::fixtures::CLOCK,
        )
        .unwrap()
    }

    fn build_populated_chain_blocks(
        block_count: usize,
        extra_txs_per_mature_block: usize,
    ) -> Vec<crate::block::Block> {
        let network = crate::chainparams::Network::Regtest;
        let mut prev = network.genesis();
        let mut blocks = Vec::with_capacity(block_count);
        let mut mature_coinbases: Vec<(bitcoin_hashes::sha256d::Hash, i64)> = Vec::new();
        for height in 1..=block_count {
            let mut rest = Vec::new();
            if height > 100 && !mature_coinbases.is_empty() {
                let spend_idx = (height - 101) % mature_coinbases.len();
                let (mut prev_txid, mut prev_value) = mature_coinbases[spend_idx];
                let mut prev_vout = 0u32;
                let tx_count = extra_txs_per_mature_block.max(1);
                for step in 0..tx_count {
                    let out_value = prev_value;
                    let tx = crate::transaction::Transaction::new(
                        1,
                        vec![crate::transaction::TxIn {
                            previous_output: crate::transaction::OutPoint {
                                txid: prev_txid,
                                vout: prev_vout,
                            },
                            script_sig: Vec::new(),
                            sequence: u32::MAX,
                            witness: crate::transaction::Witness::default(),
                        }],
                        vec![
                            crate::transaction::TxOut {
                                value: out_value,
                                script_pubkey: vec![
                                    0x02,
                                    (height & 0xff) as u8,
                                    (step & 0xff) as u8,
                                    0x75,
                                    0x51,
                                ],
                            },
                            crate::transaction::TxOut {
                                value: 0,
                                script_pubkey: vec![
                                    crate::script::OP_RETURN,
                                    0x04,
                                    (height & 0xff) as u8,
                                    ((height >> 8) & 0xff) as u8,
                                    (step & 0xff) as u8,
                                    0xaa,
                                ],
                            },
                        ],
                        0,
                    )
                    .unwrap();
                    prev_txid = tx.txid();
                    prev_value = out_value;
                    prev_vout = 0;
                    rest.push(tx);
                }
                mature_coinbases[spend_idx] = (prev_txid, prev_value);
            }
            let cb_value = 5_000_000_000i64 >> (height / 150);
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: cb_value,
                    script_pubkey: vec![0x51],
                }],
            );
            let cb_txid = cb.txid();
            let block = mine_block(prev, cb, rest);
            prev = block.header;
            blocks.push(block);
            if height <= 100 {
                mature_coinbases.push((cb_txid, cb_value));
            }
        }
        blocks
    }

    fn index_all_consumers_to_tip(chain: &mut crate::chain::Chain, worker_count: usize) {
        let mut consumers = chain
            .with_store(|store| {
                super::open_consumers_with_heights(store, ALL_INDEXES_AND_ELECTRUM).0
            })
            .unwrap();
        let mut prep_pool = super::IndexPrepPool::new(worker_count).unwrap();
        loop {
            let commits = super::step_consumers_with_pool(
                chain,
                &mut consumers,
                super::BATCH_BLOCKS_MAX,
                &mut prep_pool,
            )
            .unwrap();
            if commits.is_empty() {
                break;
            }
        }
        chain.flush().unwrap();
    }

    #[test]
    fn parallel_batch_prep_matches_single_worker_bit_for_bit() {
        let block_count = super::BATCH_BLOCKS_MAX * 2 + 2;
        let blocks = build_populated_chain_blocks(block_count, 3);

        let dir_single = TempPosixDir::new("equiv-single");
        let mut chain_single = open_posix_chain(&dir_single.path);
        connect_blocks_on_chain(&mut chain_single, 1, &blocks);
        index_all_consumers_to_tip(&mut chain_single, 1);

        let dir_parallel = TempPosixDir::new("equiv-parallel");
        let mut chain_parallel = open_posix_chain(&dir_parallel.path);
        connect_blocks_on_chain(&mut chain_parallel, 1, &blocks);
        index_all_consumers_to_tip(&mut chain_parallel, 4);

        assert_eq!(chain_single.filter_height(), Some(block_count));
        assert_eq!(chain_parallel.filter_height(), Some(block_count));
        assert_eq!(chain_single.txpos_height(), Some(block_count));
        assert_eq!(chain_parallel.txpos_height(), Some(block_count));
        assert_eq!(chain_single.txid_height(), Some(block_count));
        assert_eq!(chain_parallel.txid_height(), Some(block_count));
        assert_eq!(chain_single.electrum_height(), Some(block_count));
        assert_eq!(chain_parallel.electrum_height(), Some(block_count));

        for height in 0..=block_count {
            let filter_single = chain_single.read_block_filter(height).unwrap().unwrap();
            let filter_parallel = chain_parallel.read_block_filter(height).unwrap().unwrap();
            assert_eq!(filter_single, filter_parallel);
        }

        let genesis_txid = crate::chainparams::Network::Regtest.genesis().merkle_root;
        assert_eq!(
            chain_single.read_transaction_by_txid(genesis_txid).unwrap(),
            chain_parallel
                .read_transaction_by_txid(genesis_txid)
                .unwrap()
        );
        for block in &blocks {
            for tx in block.transactions.as_ref().unwrap().iter() {
                let txid = *tx.txid().as_byte_array();
                let single_tx = chain_single
                    .read_transaction_by_txid(txid)
                    .unwrap()
                    .unwrap();
                let parallel_tx = chain_parallel
                    .read_transaction_by_txid(txid)
                    .unwrap()
                    .unwrap();
                assert_eq!(single_tx, parallel_tx);
            }
        }

        let mut single_files = Vec::new();
        let mut parallel_files = Vec::new();
        collect_relative_files(&dir_single.path, &dir_single.path, &mut single_files);
        collect_relative_files(&dir_parallel.path, &dir_parallel.path, &mut parallel_files);
        single_files.sort();
        parallel_files.sort();
        assert_eq!(single_files, parallel_files);
        for rel in &single_files {
            assert_eq!(
                std::fs::read(dir_single.path.join(rel)).unwrap(),
                std::fs::read(dir_parallel.path.join(rel)).unwrap(),
                "stored file {} must match bit for bit",
                rel.display()
            );
        }
    }

    #[test]
    fn parallel_batch_prep_reports_lowest_corrupt_height() {
        let block_count = super::BATCH_BLOCKS_MAX;
        let blocks = build_populated_chain_blocks(block_count, 1);
        let dir = TempPosixDir::new("error-order");
        let mut chain = open_posix_chain(&dir.path);
        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let low_height = 10usize;
        let high_height = 40usize;
        let (low_meta, high_meta) = chain
            .with_store(|store| {
                let metas = store
                    .block_metas_in_range(
                        std::num::NonZeroUsize::new(1).unwrap(),
                        std::num::NonZeroUsize::new(block_count).unwrap(),
                    )
                    .unwrap();
                (metas[low_height - 1], metas[high_height - 1])
            })
            .unwrap();
        assert_eq!(low_meta.blk_segment, 0);
        assert_eq!(high_meta.blk_segment, 0);

        let seg_path = dir.path.join("blocks").join("blk00000.dat");
        let mut raw_seg = std::fs::read(&seg_path).unwrap();
        for meta in [low_meta, high_meta] {
            let offset =
                usize::try_from(meta.blk_sector).unwrap() * crate::storage::SECTOR_SIZE + 16;
            raw_seg[offset] ^= 0xff;
        }
        std::fs::write(&seg_path, &raw_seg).unwrap();

        for worker_count in [1, 4, 4, 4, 4, super::INDEX_WORKERS_MAX] {
            let mut consumers = chain
                .with_store(|store| {
                    super::open_consumers_with_heights(store, ALL_INDEXES_AND_ELECTRUM).0
                })
                .unwrap();
            let mut prep_pool = super::IndexPrepPool::new(worker_count).unwrap();
            let err = super::step_consumers_with_pool(
                &chain,
                &mut consumers,
                super::BATCH_BLOCKS_MAX,
                &mut prep_pool,
            )
            .unwrap_err();
            assert_eq!(
                err.kind(),
                super::IndexErrorKind::CorruptBlock { height: low_height }
            );
            assert_eq!(chain.filter_height(), None);
            assert_eq!(chain.txpos_height(), None);
            assert_eq!(chain.txid_height(), None);
            assert_eq!(chain.electrum_height(), None);
        }
    }

    #[derive(Debug)]
    struct FailingSegmentReader {
        reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        kind: std::io::ErrorKind,
    }

    impl crate::storage::SegmentReader for FailingSegmentReader {
        fn read_sectors(
            &mut self,
            file: crate::storage::FileId,
            _start_sector: u64,
            _out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(crate::storage::StorageError::from_io(
                file,
                crate::storage::Operation::Read,
                &self.kind.into(),
            ))
        }
    }

    #[test]
    fn prepare_blocks_stops_claiming_jobs_after_an_error() {
        let (mut chain, _storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 8, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let start_height = std::num::NonZeroUsize::MIN;
        let end_height = std::num::NonZeroUsize::new(blocks.len()).unwrap();
        let metas = chain
            .with_store(|store| store.block_metas_in_range(start_height, end_height))
            .unwrap()
            .unwrap();
        let jobs: Vec<super::BlockJob> = blocks
            .iter()
            .zip(metas)
            .enumerate()
            .map(|(offset, (block, meta))| super::BlockJob {
                height: start_height.checked_add(offset).unwrap(),
                block_hash: block.header.hash(),
                meta,
            })
            .collect();
        let mut consumer = chain.with_store(super::TxidConsumer::open).unwrap();
        let consumers: [&mut dyn super::IndexConsumer; 1] = [&mut consumer];
        let inputs = super::BatchInputs::for_consumers(&consumers);

        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied,
        ] {
            let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let source = super::BlockSource::Segments(Box::new(FailingSegmentReader {
                reads: std::sync::Arc::clone(&reads),
                kind,
            }));
            let error = super::IndexError::from(crate::storage::StorageError::from_io(
                crate::storage::FileId::BlockSegment(jobs[0].meta.blk_segment),
                crate::storage::Operation::Read,
                &kind.into(),
            ));
            let expected = if kind == std::io::ErrorKind::NotFound {
                super::BlockPrepareError::StaleSuspect(error)
            } else {
                super::BlockPrepareError::Fatal(error)
            };
            let mut prep_pool = super::IndexPrepPool::single_thread();
            assert_eq!(
                super::prepare_blocks(&mut prep_pool, vec![source], inputs, &consumers, &jobs)
                    .err(),
                Some(expected)
            );
            assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn parallel_batch_prep_rolls_back_cleanly_on_stale_epoch_reorg() {
        let (mut chain, storage) = open_gated_chain();
        let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 16, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let mut consumers = chain
            .with_store(|store| {
                super::open_consumers_with_heights(store, ALL_INDEXES_AND_ELECTRUM).0
            })
            .unwrap();
        let states: Vec<super::ConsumerState> = consumers
            .iter()
            .map(|consumer| super::ConsumerState::from_consumer(consumer.as_ref()))
            .collect();
        let planned = chain
            .with_inner(|inner| {
                super::prepare_shared_batch_on_inner(inner, &states, super::BATCH_BLOCKS_MAX)
            })
            .unwrap()
            .unwrap();

        storage.read_gate.arm();
        let worker = std::thread::spawn(move || {
            let mut prep_pool = super::IndexPrepPool::new(4).unwrap();
            let outcome = super::execute_planned_batch(&mut consumers, planned, &mut prep_pool);
            (consumers, outcome)
        });

        storage.read_gate.wait_entered();
        let fork = mine_chain_blocks(blocks[5].header, 7, 12, 200);
        let fork_headers: Vec<_> = fork.iter().map(|block| block.header).collect();
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        assert!(matches!(
            reorged,
            Some(crate::chain::Extended::Reorged { fork_height: 6, .. })
        ));
        storage.read_gate.release();

        let (consumers, outcome) = worker.join().unwrap();
        assert_eq!(outcome, Ok(Vec::new()));
        assert_eq!(chain.filter_height(), None);
        assert_eq!(chain.txpos_height(), None);
        assert_eq!(chain.txid_height(), None);
        assert_eq!(chain.electrum_height(), None);
        for consumer in &consumers {
            assert_eq!(consumer.committed_tip(), None);
        }
    }

    #[derive(Debug)]
    struct TrackingSegmentReader {
        inner: Box<dyn crate::storage::SegmentReader>,
        tids: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<std::thread::ThreadId>>>,
        barrier: Option<std::sync::Arc<std::sync::Barrier>>,
        entered: bool,
    }

    impl crate::storage::SegmentReader for TrackingSegmentReader {
        fn read_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.tids
                .lock()
                .unwrap()
                .insert(std::thread::current().id());
            if !self.entered {
                self.entered = true;
                if let Some(barrier) = &self.barrier {
                    barrier.wait();
                }
            }
            self.inner.read_sectors(file, start_sector, out)
        }
    }

    #[derive(Debug)]
    struct PanickingSegmentReader {
        inner: Box<dyn crate::storage::SegmentReader>,
        barrier: std::sync::Arc<std::sync::Barrier>,
        caller_tid: std::thread::ThreadId,
        panic_on_caller: bool,
        panicked: std::sync::Arc<std::sync::atomic::AtomicBool>,
        entered: bool,
    }

    impl crate::storage::SegmentReader for PanickingSegmentReader {
        fn read_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            if !self.entered {
                self.entered = true;
                self.barrier.wait();
                let is_caller = std::thread::current().id() == self.caller_tid;
                if is_caller == self.panic_on_caller
                    && !self
                        .panicked
                        .swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    panic!("injected index prep panic");
                }
            }
            self.inner.read_sectors(file, start_sector, out)
        }
    }

    #[test]
    fn prep_pool_reuses_worker_threads_across_batches_and_joins_on_drop() {
        let (mut chain, _storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 6, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let start_height = std::num::NonZeroUsize::MIN;
        let end_height = std::num::NonZeroUsize::new(blocks.len()).unwrap();
        let metas = chain
            .with_store(|store| store.block_metas_in_range(start_height, end_height))
            .unwrap()
            .unwrap();
        let jobs: Vec<super::BlockJob> = blocks
            .iter()
            .zip(metas)
            .enumerate()
            .map(|(offset, (block, meta))| super::BlockJob {
                height: start_height.checked_add(offset).unwrap(),
                block_hash: block.header.hash(),
                meta,
            })
            .collect();
        let mut consumer = chain.with_store(super::TxidConsumer::open).unwrap();
        let consumers: [&mut dyn super::IndexConsumer; 1] = [&mut consumer];
        let inputs = super::BatchInputs::for_consumers(&consumers);

        let worker_count = 3usize;
        let mut prep_pool = super::IndexPrepPool::new(worker_count).unwrap();
        let weak_shared = std::sync::Arc::downgrade(&prep_pool.workers.as_ref().unwrap().shared);
        let caller_tid = std::thread::current().id();

        let mut batch_tids = Vec::with_capacity(3);
        for _ in 0..3 {
            let tids = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(worker_count));
            let sources: Vec<super::BlockSource> = (0..worker_count)
                .map(|_| {
                    let reader = chain
                        .with_store(|store| store.segment_reader())
                        .unwrap()
                        .unwrap();
                    super::BlockSource::Segments(Box::new(TrackingSegmentReader {
                        inner: reader,
                        tids: std::sync::Arc::clone(&tids),
                        barrier: Some(std::sync::Arc::clone(&barrier)),
                        entered: false,
                    }))
                })
                .collect();
            let prepared =
                super::prepare_blocks(&mut prep_pool, sources, inputs, &consumers, &jobs).unwrap();
            assert_eq!(prepared.len(), jobs.len());
            let seen = tids.lock().unwrap().clone();
            assert_eq!(seen.len(), worker_count);
            assert!(seen.contains(&caller_tid));
            batch_tids.push(seen);
        }

        assert_eq!(batch_tids[0], batch_tids[1]);
        assert_eq!(batch_tids[1], batch_tids[2]);

        drop(prep_pool);
        assert!(weak_shared.upgrade().is_none());
    }

    #[test]
    fn prep_pool_single_worker_runs_inline_without_background_threads() {
        let (mut chain, _storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 4, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let start_height = std::num::NonZeroUsize::MIN;
        let end_height = std::num::NonZeroUsize::new(blocks.len()).unwrap();
        let metas = chain
            .with_store(|store| store.block_metas_in_range(start_height, end_height))
            .unwrap()
            .unwrap();
        let jobs: Vec<super::BlockJob> = blocks
            .iter()
            .zip(metas)
            .enumerate()
            .map(|(offset, (block, meta))| super::BlockJob {
                height: start_height.checked_add(offset).unwrap(),
                block_hash: block.header.hash(),
                meta,
            })
            .collect();
        let mut consumer = chain.with_store(super::TxidConsumer::open).unwrap();
        let consumers: [&mut dyn super::IndexConsumer; 1] = [&mut consumer];
        let inputs = super::BatchInputs::for_consumers(&consumers);

        let mut prep_pool = super::IndexPrepPool::new(1).unwrap();
        assert!(prep_pool.workers.is_none());
        assert_eq!(prep_pool.worker_count(), 1);

        let caller_tid = std::thread::current().id();
        let tids = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        let reader = chain
            .with_store(|store| store.segment_reader())
            .unwrap()
            .unwrap();
        let source = super::BlockSource::Segments(Box::new(TrackingSegmentReader {
            inner: reader,
            tids: std::sync::Arc::clone(&tids),
            barrier: None,
            entered: false,
        }));
        let prepared =
            super::prepare_blocks(&mut prep_pool, vec![source], inputs, &consumers, &jobs).unwrap();
        assert_eq!(prepared.len(), jobs.len());
        let seen = tids.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen.contains(&caller_tid));
    }

    #[test]
    fn prep_pool_propagates_worker_panic_and_drops_cleanly() {
        let (mut chain, _storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let blocks = mine_chain_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 6, 1);
        connect_blocks_on_chain(&mut chain, 1, &blocks);
        let start_height = std::num::NonZeroUsize::MIN;
        let end_height = std::num::NonZeroUsize::new(blocks.len()).unwrap();
        let metas = chain
            .with_store(|store| store.block_metas_in_range(start_height, end_height))
            .unwrap()
            .unwrap();
        let jobs: Vec<super::BlockJob> = blocks
            .iter()
            .zip(metas)
            .enumerate()
            .map(|(offset, (block, meta))| super::BlockJob {
                height: start_height.checked_add(offset).unwrap(),
                block_hash: block.header.hash(),
                meta,
            })
            .collect();
        let mut consumer = chain.with_store(super::TxidConsumer::open).unwrap();
        let consumers: [&mut dyn super::IndexConsumer; 1] = [&mut consumer];
        let inputs = super::BatchInputs::for_consumers(&consumers);

        for panic_on_caller in [false, true] {
            let worker_count = 3usize;
            let mut prep_pool = super::IndexPrepPool::new(worker_count).unwrap();
            let weak_shared =
                std::sync::Arc::downgrade(&prep_pool.workers.as_ref().unwrap().shared);
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(worker_count));
            let caller_tid = std::thread::current().id();
            let panicked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let sources: Vec<super::BlockSource> = (0..worker_count)
                .map(|_| {
                    let reader = chain
                        .with_store(|store| store.segment_reader())
                        .unwrap()
                        .unwrap();
                    super::BlockSource::Segments(Box::new(PanickingSegmentReader {
                        inner: reader,
                        barrier: std::sync::Arc::clone(&barrier),
                        caller_tid,
                        panic_on_caller,
                        panicked: std::sync::Arc::clone(&panicked),
                        entered: false,
                    }))
                })
                .collect();

            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                super::prepare_blocks(&mut prep_pool, sources, inputs, &consumers, &jobs)
            }));
            assert!(result.is_err());

            drop(prep_pool);
            assert!(weak_shared.upgrade().is_none());
        }
    }

    #[test]
    #[ignore]
    fn benchmark_parallel_index_batch_prep_throughput() {
        let block_count = 512usize;
        let txs_per_block = 48usize;
        let blocks = build_populated_chain_blocks(block_count, txs_per_block);

        let parallel_workers = super::default_index_worker_count();
        assert!(parallel_workers >= 2);

        let dir_base = TempPosixDir::new("bench-base");
        {
            let mut chain = open_posix_chain(&dir_base.path);
            connect_blocks_on_chain(&mut chain, 1, &blocks);
            chain.flush().unwrap();
        }

        let run_once = |worker_count: usize, label: &str| -> std::time::Duration {
            let run_dir = TempPosixDir::new(label);
            copy_dir_all(&dir_base.path, &run_dir.path);
            let mut chain = open_posix_chain(&run_dir.path);
            let start = std::time::Instant::now();
            index_all_consumers_to_tip(&mut chain, worker_count);
            let elapsed = start.elapsed();
            assert_eq!(chain.filter_height(), Some(block_count));
            assert_eq!(chain.txpos_height(), Some(block_count));
            assert_eq!(chain.txid_height(), Some(block_count));
            assert_eq!(chain.electrum_height(), Some(block_count));
            elapsed
        };

        let _warmup = run_once(1, "bench-warmup");

        let mut single_runs = Vec::with_capacity(3);
        let mut parallel_runs = Vec::with_capacity(3);
        for run in 0..3 {
            single_runs.push(run_once(1, &format!("bench-single-{run}")));
            parallel_runs.push(run_once(parallel_workers, &format!("bench-parallel-{run}")));
        }

        let avg_secs = |runs: &[std::time::Duration]| -> f64 {
            runs.iter()
                .map(std::time::Duration::as_secs_f64)
                .sum::<f64>()
                / (runs.len() as f64)
        };
        let single_avg = avg_secs(&single_runs);
        let parallel_avg = avg_secs(&parallel_runs);
        let single_bps = (block_count as f64) / single_avg;
        let parallel_bps = (block_count as f64) / parallel_avg;
        let speedup = single_avg / parallel_avg;

        eprintln!(
            "parallel index batch prep benchmark ({block_count} blocks, {txs_per_block} extra txs/mature block, workers=1 vs {parallel_workers}):"
        );
        eprintln!(
            "  worker_count=1: {single_runs:?} avg={single_avg:.4}s ({single_bps:.1} blocks/s)"
        );
        eprintln!(
            "  worker_count={parallel_workers}: {parallel_runs:?} avg={parallel_avg:.4}s ({parallel_bps:.1} blocks/s)"
        );
        eprintln!("  speedup: {speedup:.2}x");
    }

    #[test]
    fn electrum_index_tracks_outputs_inter_and_intra_block_spends_dedup_collisions_and_reorgs() {
        let network = crate::chainparams::Network::Regtest;
        let (mut chain, storage) = open_sim_chain(crate::storage::test_support::SimDisk::new());

        let script_a = vec![0x51, 0x01, 0xaa];
        let script_b = vec![0x51, 0x01, 0xbb];
        let script_c = vec![0x51, 0x01, 0xcc];
        let script_d = vec![0x51, 0x01, 0xdd];

        let mut blocks = Vec::with_capacity(102);
        let mut prev = network.genesis();
        let cb1 = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: script_a.clone(),
            }],
        );
        let cb1_txid = cb1.txid();
        let b1 = mine_block(prev, cb1.clone(), Vec::new());
        prev = b1.header;
        blocks.push(b1);

        let cb2 = make_coinbase(
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: script_b.clone(),
            }],
        );
        let b2 = mine_block(prev, cb2.clone(), Vec::new());
        prev = b2.header;
        blocks.push(b2);

        for height in 3..=101 {
            let cb = make_coinbase(
                height,
                u32::try_from(height).unwrap(),
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }

        let tx1 = crate::transaction::Transaction::new(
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
                    script_pubkey: script_a.clone(),
                },
                crate::transaction::TxOut {
                    value: 2_500_000_000,
                    script_pubkey: script_b.clone(),
                },
            ],
            0,
        )
        .unwrap();
        let tx1_txid = tx1.txid();

        let tx2 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: tx1_txid,
                    vout: 1,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 2_400_000_000,
                script_pubkey: script_c.clone(),
            }],
            0,
        )
        .unwrap();

        let cb102 = make_coinbase(
            102,
            102,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b102 = mine_block(prev, cb102, vec![tx1.clone(), tx2.clone()]);
        prev = b102.header;
        blocks.push(b102);

        let tx3 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: cb2.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 300_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let cb103 = make_coinbase(
            103,
            103,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        blocks.push(mine_block(prev, cb103, vec![tx3.clone()]));

        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let config = super::IndexConfig {
            blockfilterindex: false,
            txindex: true,
            electrumindex: true,
        };
        let (mut consumers, _) = chain
            .with_store(|store| super::open_consumers_with_heights(store, config))
            .unwrap();
        for consumer in &mut consumers {
            loop {
                match super::step_consumer(&chain, consumer.as_mut(), 64).unwrap() {
                    super::StepOutcome::Advanced { .. } => {}
                    super::StepOutcome::Idle => break,
                    super::StepOutcome::Rewound { .. } => panic!("unexpected rewind"),
                }
            }
        }
        assert_eq!(chain.electrum_height(), Some(103));

        let hits_a = chain
            .read_transactions_by_script_hash(
                *crate::txindex::script_hash(&script_a).as_byte_array(),
            )
            .unwrap();
        assert_eq!(hits_a.len(), 2);
        assert_eq!(hits_a[0].block_height(), 1);
        assert_eq!(hits_a[0].bytes(), encode_tx_bytes(&cb1).as_slice());
        assert_eq!(hits_a[1].block_height(), 102);
        assert_eq!(hits_a[1].bytes(), encode_tx_bytes(&tx1).as_slice());

        let hits_b = chain
            .read_transactions_by_script_hash(
                *crate::txindex::script_hash(&script_b).as_byte_array(),
            )
            .unwrap();
        let hits_b_expected = [(2, &cb2), (102, &tx1), (102, &tx2), (103, &tx3)];
        assert_eq!(hits_b.len(), hits_b_expected.len());
        for (hit, (height, transaction)) in hits_b.iter().zip(hits_b_expected) {
            assert_eq!(hit.block_height(), height);
            assert_eq!(hit.bytes(), encode_tx_bytes(transaction).as_slice());
        }

        let hash_b = crate::txindex::script_hash(&script_b);
        let prefix_b = crate::txindex::script_hash_prefix(hash_b);
        let lookup_with_limit = |chain: &crate::chain::Chain, candidates_max: usize| {
            chain.with_inner(|inner| inner.lookup_script_hash(hash_b, candidates_max))
        };
        let plan_with_limit = |chain: &crate::chain::Chain, candidates_max: usize| {
            chain
                .with_store(|store| store.electrum_lookup_plan(prefix_b, candidates_max))
                .unwrap()
                .map(|plan| plan.expect("both indexes have a tip"))
        };
        let assert_limits = |chain: &crate::chain::Chain| {
            let too_long = lookup_with_limit(chain, 3).unwrap_err();
            assert_eq!(
                too_long.kind(),
                super::IndexErrorKind::ScriptHistoryTooLong { candidates_max: 3 }
            );
            assert!(!too_long.is_corrupt());
            assert_eq!(lookup_with_limit(chain, 4).unwrap(), hits_b);
            let positions = plan_with_limit(chain, 4)
                .unwrap()
                .find_candidate_positions()
                .unwrap();
            let tx_nums: Vec<u64> = positions
                .iter()
                .map(|position| match *position {
                    crate::storage::TxCandidatePos::Buffered { tx_num }
                    | crate::storage::TxCandidatePos::Persisted { tx_num, .. } => tx_num,
                })
                .collect();
            assert_eq!(tx_nums, [2, 103, 104, 106]);
        };
        assert_limits(&chain);
        assert_eq!(
            plan_with_limit(&chain, 3).unwrap_err(),
            crate::storage::CandidateLookupError::TooMany
        );
        chain.flush().unwrap();
        assert_limits(&chain);
        assert_eq!(
            plan_with_limit(&chain, 3)
                .unwrap()
                .find_candidate_positions()
                .unwrap_err(),
            crate::storage::TxCandidateLookupError::Candidates(
                crate::storage::CandidateLookupError::TooMany
            )
        );

        let hash_c = *crate::txindex::script_hash(&script_c).as_byte_array();
        let hits_c = chain.read_transactions_by_script_hash(hash_c).unwrap();
        assert_eq!(hits_c.len(), 1);
        assert_eq!(hits_c[0].block_height(), 102);
        assert_eq!(hits_c[0].bytes(), encode_tx_bytes(&tx2).as_slice());

        let mut colliding_hash = hash_c;
        colliding_hash[31] ^= 0xff;
        let colliding_hits = chain
            .read_transactions_by_script_hash(colliding_hash)
            .unwrap();
        assert!(colliding_hits.is_empty());

        let mut colliding_hash_b = *hash_b.as_byte_array();
        colliding_hash_b[31] ^= 0xff;
        storage.disk().reads = Default::default();
        let colliding_hits_b = chain
            .read_transactions_by_script_hash(colliding_hash_b)
            .unwrap();
        assert!(colliding_hits_b.is_empty());
        assert_eq!(storage.disk().reads.undo_calls, 2);

        let fork_cb102 = make_coinbase(
            102,
            9102,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: script_d.clone(),
            }],
        );
        let fork_b102 = mine_block(blocks[100].header, fork_cb102.clone(), Vec::new());
        let fork_cb103 = make_coinbase(
            103,
            9103,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let fork_b103 = mine_block(fork_b102.header, fork_cb103, Vec::new());
        let fork_cb104 = make_coinbase(
            104,
            9104,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let fork_b104 = mine_block(fork_b103.header, fork_cb104, Vec::new());
        chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&[
                    fork_b102.header,
                    fork_b103.header,
                    fork_b104.header,
                ]),
                crate::fixtures::CLOCK,
                crate::pow::Work::ZERO,
            )
            .unwrap();
        let checked_102 = checked_block(&chain, 102, &fork_b102);
        let checked_103 = checked_block(&chain, 103, &fork_b103);
        let checked_104 = checked_block(&chain, 104, &fork_b104);
        chain
            .connect_blocks(&checked_102, &[&checked_103, &checked_104])
            .unwrap();
        chain.flush().unwrap();

        for consumer in &mut consumers {
            while !matches!(
                super::step_consumer(&chain, consumer.as_mut(), 64).unwrap(),
                super::StepOutcome::Idle
            ) {}
        }
        assert_eq!(chain.electrum_height(), Some(104));

        let hits_a_after = chain
            .read_transactions_by_script_hash(
                *crate::txindex::script_hash(&script_a).as_byte_array(),
            )
            .unwrap();
        assert_eq!(hits_a_after.len(), 1);
        assert_eq!(hits_a_after[0].block_height(), 1);

        assert_eq!(
            chain
                .read_transactions_by_script_hash(*hash_b.as_byte_array())
                .unwrap(),
            hits_b[..1]
        );
        assert!(
            chain
                .read_transactions_by_script_hash(hash_c)
                .unwrap()
                .is_empty()
        );
        let hits_d = chain
            .read_transactions_by_script_hash(
                *crate::txindex::script_hash(&script_d).as_byte_array(),
            )
            .unwrap();
        assert_eq!(hits_d.len(), 1);
        assert_eq!(hits_d[0].block_height(), 102);
        assert_eq!(hits_d[0].bytes(), encode_tx_bytes(&fork_cb102).as_slice());
    }

    #[test]
    fn unified_raw_scanner_matches_block_decode_across_tx_kinds_and_combinations() {
        use crate::serialize::Encode;

        let height = std::num::NonZeroUsize::new(10).unwrap();
        let height_u32 = std::num::NonZeroU32::new(10).unwrap();

        let coinbase = make_coinbase(
            10,
            10,
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x00, 0x14, 0x10, 0x11],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x04, 0xaa, 0xbb, 0xcc, 0xdd],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: Vec::new(),
                },
            ],
        );

        let spent_outpoint_legacy = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
            vout: 0,
        };
        let legacy_tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: spent_outpoint_legacy,
                script_sig: vec![0x51],
                sequence: 0xffff_fffe,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 100_000,
                    script_pubkey: vec![0x76, 0xa9, 0x14, 0x22, 0x33],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xde, 0xad],
                },
                crate::transaction::TxOut {
                    value: 50_000,
                    script_pubkey: Vec::new(),
                },
            ],
            0,
        )
        .unwrap();

        let spent_outpoint_segwit = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
            vout: 1,
        };
        let segwit_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: spent_outpoint_segwit,
                script_sig: Vec::new(),
                sequence: 0xffff_ffff,
                witness: crate::transaction::Witness::from_reserved_value([0xab; 32]),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 200_000,
                    script_pubkey: vec![0x00, 0x14, 0x44, 0x55],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0xff],
                },
            ],
            123,
        )
        .unwrap();

        let intra_spend_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: segwit_tx.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_ffff,
                witness: crate::transaction::Witness::from_reserved_value([0xcd; 32]),
            }],
            vec![crate::transaction::TxOut {
                value: 199_000,
                script_pubkey: vec![0x51, 0x20, 0x99],
            }],
            0,
        )
        .unwrap();

        let prev = crate::chainparams::Network::Regtest.genesis();
        let block = mine_block(prev, coinbase, vec![legacy_tx, segwit_tx, intra_spend_tx]);
        let mut raw_block = Vec::new();
        block.encode(&mut raw_block);
        let block_hash = block.header.hash();

        let spent_coin_legacy = crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(150_000).unwrap(),
            crate::transaction::SpendableScript::new(vec![0x76, 0xa9, 0x01, 0x77]).unwrap(),
            std::num::NonZeroU32::new(1).unwrap(),
            false,
            crate::utxo_forest::OutNum::new(1).unwrap(),
        );
        let spent_coin_segwit = crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(250_000).unwrap(),
            crate::transaction::SpendableScript::new(vec![0x00, 0x14, 0x88, 0x99]).unwrap(),
            std::num::NonZeroU32::new(2).unwrap(),
            false,
            crate::utxo_forest::OutNum::new(2).unwrap(),
        );
        let raw_undo = crate::undo::encode_undo(
            block_hash,
            &[
                (
                    crate::transaction::NonNullOutPoint::new(spent_outpoint_legacy).unwrap(),
                    spent_coin_legacy,
                ),
                (
                    crate::transaction::NonNullOutPoint::new(spent_outpoint_segwit).unwrap(),
                    spent_coin_segwit,
                ),
            ],
            &[],
        );

        let decoded_block = crate::block::Block::decode_exact(&raw_block).unwrap();
        let decoded_txs = decoded_block.transactions.as_ref().unwrap();
        let expected_txids: Vec<bitcoin_hashes::sha256d::Hash> =
            decoded_txs.iter().map(|tx| tx.txid()).collect();
        let mut offset = u32::try_from(crate::block::BLOCK_HEADER_SIZE + 1).unwrap();
        let mut expected_positions = Vec::new();
        for tx in decoded_txs.iter() {
            let mut encoded = Vec::new();
            tx.encode(&mut encoded);
            let len = u32::try_from(encoded.len()).unwrap();
            expected_positions.push(crate::txindex::TxPos {
                block_height: 10,
                offset,
                len,
            });
            offset += len;
        }
        let expected_keys: Vec<crate::txindex::TxidKey> = (10..)
            .zip(&expected_txids)
            .map(|(tx_num, &txid)| {
                crate::txindex::TxidKey::from_txid(
                    txid,
                    crate::txindex::TxNum::new(tx_num).unwrap(),
                )
            })
            .collect();
        let expected_filter = crate::blockfilter::BasicFilter::from_block_and_undo(
            height_u32,
            &decoded_block,
            &raw_undo,
        )
        .unwrap();
        let (expected_pending, expected_header) = crate::storage::PendingFilter::new(
            expected_filter,
            crate::blockfilter::GENESIS_PREV_FILTER_HEADER,
        );

        let mut expected_electrum_keys = Vec::new();
        for (idx, tx) in decoded_txs.iter().enumerate() {
            let tx_num = crate::txindex::TxNum::new(10 + u64::try_from(idx).unwrap()).unwrap();
            for output in tx.outputs() {
                expected_electrum_keys.push(crate::txindex::TxidKey::from_script_pubkey(
                    &output.script_pubkey,
                    tx_num,
                ));
            }
        }
        expected_electrum_keys.push(crate::txindex::TxidKey::from_script_pubkey(
            &[0x76, 0xa9, 0x01, 0x77],
            crate::txindex::TxNum::new(11).unwrap(),
        ));
        expected_electrum_keys.push(crate::txindex::TxidKey::from_script_pubkey(
            &[0x00, 0x14, 0x88, 0x99],
            crate::txindex::TxNum::new(12).unwrap(),
        ));
        expected_electrum_keys.push(crate::txindex::TxidKey::from_script_pubkey(
            &[0x00, 0x14, 0x44, 0x55],
            crate::txindex::TxNum::new(13).unwrap(),
        ));
        expected_electrum_keys.sort_unstable();
        expected_electrum_keys.dedup();

        for inputs in BATCH_INPUTS {
            let undo = inputs.needs_undo().then_some(raw_undo.as_slice());
            let connected = inputs
                .scan(height, block_hash, 4, &raw_block, undo)
                .unwrap();

            let prepared_positions =
                <super::TxposBackend as super::IndexBackend>::prepare_block(&connected);
            let (positions, next_count) =
                <super::TxposBackend as super::IndexBackend>::finalize_block(
                    prepared_positions,
                    10,
                );
            assert_eq!(next_count, 14);
            assert_eq!(positions, expected_positions);

            assert_eq!(connected.txids.is_some(), inputs.txids);
            if inputs.txids {
                assert_eq!(connected.txids(), expected_txids.as_slice());
                let prepared_txids =
                    <super::TxidBackend as super::IndexBackend>::prepare_block(&connected);
                let (keys, next_count) =
                    <super::TxidBackend as super::IndexBackend>::finalize_block(prepared_txids, 10);
                assert_eq!(next_count, 14);
                assert_eq!(keys, expected_keys);
            }

            assert_eq!(connected.undo.is_some(), inputs.needs_undo());
            if inputs.filter {
                let prepared_filter =
                    <super::BlockFilterBackend as super::IndexBackend>::prepare_block(&connected);
                let (pending, header) =
                    <super::BlockFilterBackend as super::IndexBackend>::finalize_block(
                        prepared_filter,
                        crate::blockfilter::GENESIS_PREV_FILTER_HEADER,
                    );
                assert_eq!(header, expected_header);
                assert_eq!(pending.record(), expected_pending.record());
            }

            assert_eq!(
                connected
                    .undo
                    .as_ref()
                    .and_then(|undo| undo.electrum.as_ref())
                    .is_some(),
                inputs.electrum
            );
            if inputs.electrum {
                let prepared_scripts =
                    <super::ElectrumBackend as super::IndexBackend>::prepare_block(&connected);
                let ((tx_count, keys), next_count) =
                    <super::ElectrumBackend as super::IndexBackend>::finalize_block(
                        prepared_scripts,
                        10,
                    );
                assert_eq!(tx_count, 4);
                assert_eq!(next_count, 14);
                assert_eq!(keys, expected_electrum_keys);
            }
        }
    }

    #[test]
    fn unified_raw_scanner_rejects_malformed_blocks_and_reports_null_outpoint_as_corrupt_undo() {
        use crate::serialize::Encode;

        let network = crate::chainparams::Network::Regtest;
        let genesis_raw = network.genesis_block_bytes();
        let genesis_hash = network.genesis().hash();
        let height = std::num::NonZeroUsize::MIN;
        let empty_undo = crate::undo::encode_undo(genesis_hash, &[], &[]);

        let all_inputs = super::BatchInputs {
            txids: true,
            filter: true,
            electrum: true,
        };

        assert_eq!(
            all_inputs
                .scan(
                    height,
                    genesis_hash,
                    1,
                    &genesis_raw[..80],
                    Some(&empty_undo)
                )
                .unwrap_err(),
            super::ScanError::CorruptBlock
        );
        assert_eq!(
            all_inputs
                .scan(
                    height,
                    genesis_hash,
                    1,
                    &genesis_raw[..genesis_raw.len() - 1],
                    Some(&empty_undo),
                )
                .unwrap_err(),
            super::ScanError::CorruptBlock
        );

        let mut oversized = vec![0u8; crate::transaction::BLOCK_WEIGHT_MAX + 1];
        oversized[..80].copy_from_slice(&genesis_raw[..80]);
        assert_eq!(
            all_inputs
                .scan(height, genesis_hash, 1, &oversized, Some(&empty_undo))
                .unwrap_err(),
            super::ScanError::CorruptBlock
        );

        let mut zero_tx = genesis_raw[..80].to_vec();
        zero_tx.push(0);
        assert_eq!(
            all_inputs
                .scan(height, genesis_hash, 0, &zero_tx, Some(&empty_undo))
                .unwrap_err(),
            super::ScanError::CorruptBlock
        );

        let mut too_many = genesis_raw[..80].to_vec();
        let over_limit = crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 1;
        crate::serialize::write_compact_size(&mut too_many, over_limit);
        assert_eq!(
            all_inputs
                .scan(
                    height,
                    genesis_hash,
                    u32::try_from(over_limit).unwrap(),
                    &too_many,
                    Some(&empty_undo),
                )
                .unwrap_err(),
            super::ScanError::CorruptBlock
        );

        let spend = |previous_output: crate::transaction::OutPoint| {
            crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output,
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
            .unwrap()
        };
        let parent_outpoint = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
            vout: 0,
        };
        let parent = spend(parent_outpoint);
        let parent_coin = crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(10).unwrap(),
            crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
            std::num::NonZeroU32::new(1).unwrap(),
            false,
            crate::utxo_forest::OutNum::new(1).unwrap(),
        );
        let intra_height = std::num::NonZeroUsize::new(2).unwrap();
        for (vout, scans) in [(0, true), (1, false)] {
            let child = spend(crate::transaction::OutPoint {
                txid: parent.txid(),
                vout,
            });
            let coinbase = make_coinbase(2, 2, Vec::new());
            let block = mine_block(network.genesis(), coinbase, vec![parent.clone(), child]);
            let mut raw = Vec::new();
            block.encode(&mut raw);
            let undo = crate::undo::encode_undo(
                block.header.hash(),
                &[(
                    crate::transaction::NonNullOutPoint::new(parent_outpoint).unwrap(),
                    parent_coin.clone(),
                )],
                &[],
            );
            let scanned = all_inputs.scan(intra_height, block.header.hash(), 3, &raw, Some(&undo));
            if scans {
                assert!(scanned.is_ok());
            } else {
                assert_eq!(scanned.unwrap_err(), super::ScanError::CorruptBlock);
            }
        }

        let mut invalid_witness_flag_block = genesis_raw[..80].to_vec();
        invalid_witness_flag_block.push(1);
        invalid_witness_flag_block.extend_from_slice(&[
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x01, 0x01, 0xaa,
            0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(
            all_inputs
                .scan(
                    height,
                    genesis_hash,
                    1,
                    &invalid_witness_flag_block,
                    Some(&empty_undo),
                )
                .unwrap_err(),
            super::ScanError::CorruptBlock
        );

        let mut superfluous_witness_block = genesis_raw[..80].to_vec();
        superfluous_witness_block.push(1);
        superfluous_witness_block.extend_from_slice(&[
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
            0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ]);
        assert_eq!(
            all_inputs
                .scan(
                    height,
                    genesis_hash,
                    1,
                    &superfluous_witness_block,
                    Some(&empty_undo),
                )
                .unwrap_err(),
            super::ScanError::CorruptBlock
        );

        let null_input_tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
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
        let cb = make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let null_block = mine_block(network.genesis(), cb, vec![null_input_tx]);
        let mut null_raw = Vec::new();
        null_block.encode(&mut null_raw);
        let null_hash = null_block.header.hash();
        let null_undo = crate::undo::encode_undo(null_hash, &[], &[]);

        assert_eq!(
            all_inputs
                .scan(height, null_hash, 2, &null_raw, Some(&null_undo))
                .unwrap_err(),
            super::ScanError::CorruptUndo(crate::undo::UndoError::NullOutPoint)
        );

        let mut null_trailing = null_raw;
        null_trailing.push(0);
        assert_eq!(
            all_inputs
                .scan(height, null_hash, 2, &null_trailing, Some(&null_undo))
                .unwrap_err(),
            super::ScanError::CorruptBlock
        );
    }

    #[test]
    fn shared_undo_decode_matches_baseline_for_inter_and_intra_block_spends() {
        use crate::serialize::Encode;

        let network = crate::chainparams::Network::Regtest;
        let height = std::num::NonZeroUsize::new(2).unwrap();
        let block_height = std::num::NonZeroU32::new(2).unwrap();

        let coinbase_script = vec![0x00, 0x14, 0xaa, 0x01];
        let prev_script = vec![0x00, 0x14, 0xbb, 0x02];
        let intra_script = vec![0x00, 0x14, 0xcc, 0x03];
        let final_script = vec![0x51, 0x20, 0xdd, 0x04];

        let prev_outpoint = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]),
            vout: 1,
        };
        let tx1 = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: prev_outpoint,
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 90_000,
                    script_pubkey: intra_script.clone(),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xca, 0xfe],
                },
            ],
            0,
        )
        .unwrap();
        let tx1_id = tx1.txid();

        let tx2 = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: tx1_id,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 80_000,
                script_pubkey: final_script.clone(),
            }],
            0,
        )
        .unwrap();

        let cb = make_coinbase(
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: coinbase_script.clone(),
            }],
        );
        let block = mine_block(network.genesis(), cb, vec![tx1, tx2]);
        let block_hash = block.header.hash();
        let mut raw_block = Vec::new();
        block.encode(&mut raw_block);

        let spent_coin = crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(100_000).unwrap(),
            crate::transaction::SpendableScript::new(prev_script.clone()).unwrap(),
            std::num::NonZeroU32::new(1).unwrap(),
            false,
            crate::utxo_forest::OutNum::new(7).unwrap(),
        );
        let raw_undo = crate::undo::encode_undo(
            block_hash,
            &[(
                crate::transaction::NonNullOutPoint::new(prev_outpoint).unwrap(),
                spent_coin,
            )],
            &[],
        );

        let dual_inputs = super::BatchInputs {
            txids: false,
            filter: true,
            electrum: true,
        };
        let connected = dual_inputs
            .scan(height, block_hash, 3, &raw_block, Some(&raw_undo))
            .unwrap();

        let prepared_filter =
            <super::BlockFilterBackend as super::IndexBackend>::prepare_block(&connected);
        let expected_filter =
            crate::blockfilter::BasicFilter::from_block_and_undo(block_height, &block, &raw_undo)
                .unwrap();
        assert_eq!(prepared_filter, expected_filter);

        let prepared_electrum =
            <super::ElectrumBackend as super::IndexBackend>::prepare_block(&connected);
        let script_prefix =
            |script: &[u8]| crate::txindex::script_hash_prefix(crate::txindex::script_hash(script));
        let mut expected_scripts = vec![
            (script_prefix(&coinbase_script), 0),
            (script_prefix(&intra_script), 1),
            (
                script_prefix(&[crate::script::OP_RETURN, 0x02, 0xca, 0xfe]),
                1,
            ),
            (script_prefix(&prev_script), 1),
            (script_prefix(&intra_script), 2),
            (script_prefix(&final_script), 2),
        ];
        expected_scripts.sort_unstable();
        expected_scripts.dedup();
        assert_eq!(prepared_electrum.tx_count, 3);
        assert_eq!(prepared_electrum.scripts, expected_scripts);

        let filter_only = super::BatchInputs {
            txids: false,
            filter: true,
            electrum: false,
        }
        .scan(height, block_hash, 3, &raw_block, Some(&raw_undo))
        .unwrap();
        assert_eq!(
            <super::BlockFilterBackend as super::IndexBackend>::prepare_block(&filter_only),
            expected_filter
        );

        let electrum_only = super::BatchInputs {
            txids: false,
            filter: false,
            electrum: true,
        }
        .scan(height, block_hash, 3, &raw_block, Some(&raw_undo))
        .unwrap();
        let electrum_only_prepared =
            <super::ElectrumBackend as super::IndexBackend>::prepare_block(&electrum_only);
        assert_eq!(electrum_only_prepared.tx_count, prepared_electrum.tx_count);
        assert_eq!(electrum_only_prepared.scripts, prepared_electrum.scripts);

        let wrong_hash_undo = crate::undo::encode_undo(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x99; 32]),
            &[],
            &[],
        );
        let empty_spent_undo = crate::undo::encode_undo(block_hash, &[], &[]);
        let mut trailing_undo = raw_undo.clone();
        trailing_undo.push(0x00);
        let mut bad_version_undo = raw_undo.clone();
        bad_version_undo[0..4].copy_from_slice(&99u32.to_le_bytes());

        let corrupt_cases = [
            (wrong_hash_undo, crate::undo::UndoError::BlockHashMismatch),
            (
                empty_spent_undo,
                crate::undo::UndoError::SpentCountMismatch {
                    expected: 1,
                    found: 0,
                },
            ),
            (trailing_undo, crate::undo::UndoError::TrailingData),
            (
                bad_version_undo.clone(),
                crate::undo::UndoError::UnknownVersion(99),
            ),
        ];

        for (bad_undo, expected_error) in corrupt_cases {
            assert_eq!(
                dual_inputs
                    .scan(height, block_hash, 3, &raw_block, Some(&bad_undo))
                    .unwrap_err(),
                super::ScanError::CorruptUndo(expected_error)
            );
        }

        let bad_shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let (mut bad_store, _) =
            crate::storage::HeaderStore::open(Box::new(bad_shared), network).unwrap();
        let hdrs = [block.header];
        let (_, work1) = crate::pow::proven(&hdrs[0], network).unwrap();
        let (_, work0) = crate::pow::proven(&network.genesis(), network).unwrap();
        bad_store
            .commit(
                0,
                &[],
                &network.genesis(),
                &hdrs,
                block_hash,
                work0.saturating_add(work1),
            )
            .unwrap();
        bad_store
            .append_blocks(&[crate::storage::BlockRecord {
                raw_block: &raw_block,
                raw_undo: &bad_version_undo,
                tx_count: 3,
                out_count: 3,
            }])
            .unwrap();
        let mut bad_chain = crate::chain::Chain::new(network);
        bad_chain
            .extend(
                crate::fixtures::headers_batch(&hdrs),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        bad_chain.replace_store_for_test(bad_store);
        let mut bad_consumers: Vec<Box<dyn super::IndexConsumer>> = bad_chain
            .with_store(|store| -> Vec<Box<dyn super::IndexConsumer>> {
                vec![
                    Box::new(super::BlockFilterConsumer::open(store)),
                    Box::new(super::ElectrumConsumer::open(store)),
                ]
            })
            .unwrap();
        let mut prep_pool = super::IndexPrepPool::single_thread();
        let err =
            super::step_consumers_with_pool(&bad_chain, &mut bad_consumers, 10, &mut prep_pool)
                .unwrap_err();
        assert_eq!(
            err.kind(),
            super::IndexErrorKind::CorruptUndo {
                height: 1,
                error: crate::undo::UndoError::UnknownVersion(99),
            }
        );
    }

    #[test]
    #[ignore]
    fn benchmark_unified_raw_block_scanner_64_segwit_blocks() {
        use crate::serialize::Encode;

        const BLOCK_COUNT: usize = 64;
        const TXS_PER_BLOCK: usize = 500;
        const RUNS: usize = 5;

        struct BenchBlock {
            height: std::num::NonZeroUsize,
            hash: bitcoin_hashes::sha256d::Hash,
            tx_count: u32,
            raw_block: Vec<u8>,
            raw_undo: Vec<u8>,
        }

        let mut prev = crate::chainparams::Network::Regtest.genesis();
        let mut raw_blocks: Vec<BenchBlock> = Vec::with_capacity(BLOCK_COUNT);

        for block_idx in 0..BLOCK_COUNT {
            let height = block_idx + 2;
            let height_nz = std::num::NonZeroUsize::new(height).unwrap();
            let cb = make_coinbase(
                height,
                u32::try_from(height).unwrap(),
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x00, 0x14, (block_idx & 0xff) as u8, 0x01],
                }],
            );
            let mut rest = Vec::with_capacity(TXS_PER_BLOCK - 1);
            let mut spent_coins = Vec::with_capacity(TXS_PER_BLOCK - 1);
            for tx_idx in 1..TXS_PER_BLOCK {
                let mut txid_bytes = [0u8; 32];
                txid_bytes[0..4].copy_from_slice(&(block_idx as u32).to_le_bytes());
                txid_bytes[4..8].copy_from_slice(&(tx_idx as u32).to_le_bytes());
                txid_bytes[31] = 0x01;
                let outpoint = crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes),
                    vout: (tx_idx % 4) as u32,
                };
                let mut witness_val = [0u8; 32];
                witness_val[0..4].copy_from_slice(&(tx_idx as u32).to_le_bytes());
                let tx = crate::transaction::Transaction::new(
                    2,
                    vec![crate::transaction::TxIn {
                        previous_output: outpoint,
                        script_sig: Vec::new(),
                        sequence: 0xffff_fffe,
                        witness: crate::transaction::Witness::from_reserved_value(witness_val),
                    }],
                    vec![
                        crate::transaction::TxOut {
                            value: 100_000,
                            script_pubkey: vec![
                                0x00,
                                0x14,
                                (block_idx & 0xff) as u8,
                                (tx_idx & 0xff) as u8,
                                ((tx_idx >> 8) & 0xff) as u8,
                            ],
                        },
                        crate::transaction::TxOut {
                            value: 50_000,
                            script_pubkey: vec![
                                0x51,
                                0x20,
                                (block_idx & 0xff) as u8,
                                (tx_idx & 0xff) as u8,
                            ],
                        },
                    ],
                    0,
                )
                .unwrap();
                rest.push(tx);
                let coin = crate::utxo_forest::ForestCoin::new(
                    crate::transaction::Amount::from_satoshis(160_000).unwrap(),
                    crate::transaction::SpendableScript::new(vec![
                        0x00,
                        0x14,
                        (tx_idx & 0xff) as u8,
                        0xee,
                    ])
                    .unwrap(),
                    std::num::NonZeroU32::new(1).unwrap(),
                    false,
                    crate::utxo_forest::OutNum::new(u64::try_from(tx_idx).unwrap()).unwrap(),
                );
                spent_coins.push((
                    crate::transaction::NonNullOutPoint::new(outpoint).unwrap(),
                    coin,
                ));
            }
            let block = mine_block(prev, cb, rest);
            prev = block.header;
            let hash = block.header.hash();
            let mut raw_block = Vec::new();
            block.encode(&mut raw_block);
            let raw_undo = crate::undo::encode_undo(hash, &spent_coins, &[]);
            raw_blocks.push(BenchBlock {
                height: height_nz,
                hash,
                tx_count: u32::try_from(TXS_PER_BLOCK).unwrap(),
                raw_block,
                raw_undo,
            });
        }

        let inputs = super::BatchInputs {
            txids: true,
            filter: true,
            electrum: false,
        };

        let mut unified_times = Vec::with_capacity(RUNS);
        let mut legacy_times = Vec::with_capacity(RUNS);
        let mut unified_checksum = Vec::new();
        let mut legacy_checksum = Vec::new();

        for run in 0..RUNS {
            let start = std::time::Instant::now();
            let mut txpos_state = 0u64;
            let mut txid_state = 0u64;
            let mut filter_state = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
            for item in &raw_blocks {
                let connected = inputs
                    .scan(
                        item.height,
                        item.hash,
                        item.tx_count,
                        &item.raw_block,
                        Some(&item.raw_undo),
                    )
                    .unwrap();
                let prepared_txpos =
                    <super::TxposBackend as super::IndexBackend>::prepare_block(&connected);
                let (positions, next_txpos) =
                    <super::TxposBackend as super::IndexBackend>::finalize_block(
                        prepared_txpos,
                        txpos_state,
                    );
                let prepared_txid =
                    <super::TxidBackend as super::IndexBackend>::prepare_block(&connected);
                let (keys, next_txid) = <super::TxidBackend as super::IndexBackend>::finalize_block(
                    prepared_txid,
                    txid_state,
                );
                let prepared_filter =
                    <super::BlockFilterBackend as super::IndexBackend>::prepare_block(&connected);
                let (_pending_filter, next_filter) =
                    <super::BlockFilterBackend as super::IndexBackend>::finalize_block(
                        prepared_filter,
                        filter_state,
                    );
                txpos_state = next_txpos;
                txid_state = next_txid;
                filter_state = next_filter;
                if run == 0 {
                    unified_checksum.push((positions, keys, next_filter));
                }
            }
            unified_times.push(start.elapsed());

            let start = std::time::Instant::now();
            let mut txpos_state = 0u64;
            let mut txid_state = 0u64;
            let mut filter_state = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
            for item in &raw_blocks {
                let block = crate::block::Block::decode_exact(&item.raw_block).unwrap();
                let spans = crate::txindex::tx_spans_from_raw_block(&item.raw_block).unwrap();
                let block_height = u32::try_from(item.height.get()).unwrap();
                let positions: Vec<crate::txindex::TxPos> = spans
                    .iter()
                    .map(|&(offset, len)| crate::txindex::TxPos {
                        block_height,
                        offset,
                        len,
                    })
                    .collect();
                txpos_state += positions.len() as u64;
                let txs = block.transactions.as_ref().unwrap();
                let mut keys = Vec::with_capacity(txs.len());
                for tx in txs.iter() {
                    keys.push(crate::txindex::TxidKey::from_txid(
                        tx.txid(),
                        crate::txindex::TxNum::new(txid_state).unwrap(),
                    ));
                    txid_state += 1;
                }
                let filter = crate::blockfilter::BasicFilter::from_block_and_undo(
                    std::num::NonZeroU32::try_from(item.height).unwrap(),
                    &block,
                    &item.raw_undo,
                )
                .unwrap();
                let (_pending_filter, next_filter) =
                    crate::storage::PendingFilter::new(filter, filter_state);
                filter_state = next_filter;
                if run == 0 {
                    legacy_checksum.push((positions, keys, next_filter));
                }
            }
            assert_eq!(txpos_state, (BLOCK_COUNT * TXS_PER_BLOCK) as u64);
            assert_eq!(txid_state, (BLOCK_COUNT * TXS_PER_BLOCK) as u64);
            legacy_times.push(start.elapsed());
        }

        assert_eq!(unified_checksum, legacy_checksum);
        unified_times.sort();
        legacy_times.sort();
        let unified_median = unified_times[RUNS / 2];
        let legacy_median = legacy_times[RUNS / 2];
        let unified_bps = BLOCK_COUNT as f64 / unified_median.as_secs_f64();
        let legacy_bps = BLOCK_COUNT as f64 / legacy_median.as_secs_f64();
        let speedup = legacy_median.as_secs_f64() / unified_median.as_secs_f64();
        eprintln!(
            "64 SegWit blocks x 500 txs (all 3 backends): legacy Block::decode median={legacy_median:?} ({legacy_bps:.1} blk/s) vs unified raw scanner median={unified_median:?} ({unified_bps:.1} blk/s), speedup={speedup:.2}x"
        );
    }

    #[test]
    fn rpc_index_name_lookup_and_config_enablement() {
        for index in super::RpcIndex::ALL {
            assert_eq!(super::RpcIndex::from_name(index.name()), Some(index));
        }
        assert_eq!(super::RpcIndex::from_name(""), None);
        assert_eq!(super::RpcIndex::from_name("unknown"), None);
        assert_eq!(super::RpcIndex::from_name("electrum"), None);

        let only_tx_and_electrum = super::IndexConfig {
            blockfilterindex: false,
            txindex: true,
            electrumindex: true,
        };
        assert!(super::RpcIndex::TxIndex.is_enabled(only_tx_and_electrum));
        assert!(!super::RpcIndex::BasicBlockFilter.is_enabled(only_tx_and_electrum));
        assert!(super::RpcIndex::ElectrumIndex.is_enabled(only_tx_and_electrum));
    }

    #[test]
    #[should_panic]
    fn rpc_index_is_enabled_rejects_electrumindex_without_txindex() {
        let invalid = super::IndexConfig {
            blockfilterindex: false,
            txindex: false,
            electrumindex: true,
        };
        let _ = super::RpcIndex::ElectrumIndex.is_enabled(invalid);
    }

    #[test]
    #[ignore]
    fn benchmark_dual_consumer_shared_undo_decode_64_segwit_blocks() {
        use crate::serialize::Encode;

        const BLOCK_COUNT: usize = 64;
        const TXS_PER_BLOCK: usize = 500;
        const RUNS: usize = 7;

        struct BenchBlock {
            height: std::num::NonZeroUsize,
            hash: bitcoin_hashes::sha256d::Hash,
            tx_count: u32,
            raw_block: Vec<u8>,
            raw_undo: Vec<u8>,
        }

        let mut prev = crate::chainparams::Network::Regtest.genesis();
        let mut raw_blocks: Vec<BenchBlock> = Vec::with_capacity(BLOCK_COUNT);

        for block_idx in 0..BLOCK_COUNT {
            let height = block_idx + 2;
            let height_nz = std::num::NonZeroUsize::new(height).unwrap();
            let cb = make_coinbase(
                height,
                u32::try_from(height).unwrap(),
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x00, 0x14, (block_idx & 0xff) as u8, 0x01],
                }],
            );
            let mut rest = Vec::with_capacity(TXS_PER_BLOCK - 1);
            let mut spent_coins = Vec::with_capacity(TXS_PER_BLOCK - 1);
            for tx_idx in 1..TXS_PER_BLOCK {
                let mut txid_bytes = [0u8; 32];
                txid_bytes[0..4].copy_from_slice(&(block_idx as u32).to_le_bytes());
                txid_bytes[4..8].copy_from_slice(&(tx_idx as u32).to_le_bytes());
                txid_bytes[31] = 0x01;
                let outpoint = crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes),
                    vout: (tx_idx % 4) as u32,
                };
                let mut witness_val = [0u8; 32];
                witness_val[0..4].copy_from_slice(&(tx_idx as u32).to_le_bytes());
                let tx = crate::transaction::Transaction::new(
                    2,
                    vec![crate::transaction::TxIn {
                        previous_output: outpoint,
                        script_sig: Vec::new(),
                        sequence: 0xffff_fffe,
                        witness: crate::transaction::Witness::from_reserved_value(witness_val),
                    }],
                    vec![
                        crate::transaction::TxOut {
                            value: 100_000,
                            script_pubkey: vec![
                                0x00,
                                0x14,
                                (block_idx & 0xff) as u8,
                                (tx_idx & 0xff) as u8,
                                ((tx_idx >> 8) & 0xff) as u8,
                            ],
                        },
                        crate::transaction::TxOut {
                            value: 50_000,
                            script_pubkey: vec![
                                0x51,
                                0x20,
                                (block_idx & 0xff) as u8,
                                (tx_idx & 0xff) as u8,
                            ],
                        },
                    ],
                    0,
                )
                .unwrap();
                rest.push(tx);
                let mut spent_script = vec![0x00, 0x14];
                spent_script.extend_from_slice(&[
                    (block_idx & 0xff) as u8,
                    (tx_idx & 0xff) as u8,
                    ((tx_idx >> 8) & 0xff) as u8,
                    0xee,
                    0x01,
                    0x02,
                    0x03,
                    0x04,
                    0x05,
                    0x06,
                    0x07,
                    0x08,
                    0x09,
                    0x0a,
                    0x0b,
                    0x0c,
                    0x0d,
                    0x0e,
                    0x0f,
                    0x10,
                ]);
                let coin = crate::utxo_forest::ForestCoin::new(
                    crate::transaction::Amount::from_satoshis(160_000).unwrap(),
                    crate::transaction::SpendableScript::new(spent_script).unwrap(),
                    std::num::NonZeroU32::new(1).unwrap(),
                    false,
                    crate::utxo_forest::OutNum::new(u64::try_from(tx_idx).unwrap()).unwrap(),
                );
                spent_coins.push((
                    crate::transaction::NonNullOutPoint::new(outpoint).unwrap(),
                    coin,
                ));
            }
            let block = mine_block(prev, cb, rest);
            prev = block.header;
            let hash = block.header.hash();
            let mut raw_block = Vec::new();
            block.encode(&mut raw_block);
            let raw_undo = crate::undo::encode_undo(hash, &spent_coins, &[]);
            raw_blocks.push(BenchBlock {
                height: height_nz,
                hash,
                tx_count: u32::try_from(TXS_PER_BLOCK).unwrap(),
                raw_block,
                raw_undo,
            });
        }

        let inputs = super::BatchInputs {
            txids: false,
            filter: true,
            electrum: true,
        };

        let mut times = Vec::with_capacity(RUNS);
        let mut final_filter_header = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
        let mut total_electrum_keys = 0usize;

        for run in 0..RUNS {
            let start = std::time::Instant::now();
            let mut filter_state = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;
            let mut electrum_state = 0u64;
            let mut electrum_keys = 0usize;
            for item in &raw_blocks {
                let connected = inputs
                    .scan(
                        item.height,
                        item.hash,
                        item.tx_count,
                        &item.raw_block,
                        Some(&item.raw_undo),
                    )
                    .unwrap();
                let prepared_filter =
                    <super::BlockFilterBackend as super::IndexBackend>::prepare_block(&connected);
                let (_pending_filter, next_filter) =
                    <super::BlockFilterBackend as super::IndexBackend>::finalize_block(
                        prepared_filter,
                        filter_state,
                    );
                let prepared_electrum =
                    <super::ElectrumBackend as super::IndexBackend>::prepare_block(&connected);
                let ((_tx_count, keys), next_electrum) =
                    <super::ElectrumBackend as super::IndexBackend>::finalize_block(
                        prepared_electrum,
                        electrum_state,
                    );
                filter_state = next_filter;
                electrum_state = next_electrum;
                electrum_keys += keys.len();
            }
            assert_eq!(electrum_state, (BLOCK_COUNT * TXS_PER_BLOCK) as u64);
            if run == 0 {
                final_filter_header = filter_state;
                total_electrum_keys = electrum_keys;
            } else {
                assert_eq!(filter_state, final_filter_header);
                assert_eq!(electrum_keys, total_electrum_keys);
            }
            times.push(start.elapsed());
        }

        times.sort();
        let median = times[RUNS / 2];
        let min = times[0];
        let max = times[RUNS - 1];
        let bps = BLOCK_COUNT as f64 / median.as_secs_f64();
        eprintln!(
            "64 SegWit blocks x 500 txs (filter+electrum): median={median:?} min={min:?} max={max:?} ({bps:.1} blk/s) final_filter={final_filter_header:?} electrum_keys={total_electrum_keys}"
        );
    }

    #[test]
    fn filter_read_error_classification_separates_storage_faults_from_races_and_shutdown() {
        let corrupt_meta =
            super::IndexError::new(super::IndexErrorKind::CorruptFilterMeta { height: 7 });
        assert_eq!(
            corrupt_meta.classify_filter_read(),
            super::FilterReadFailure::Corrupt(corrupt_meta)
        );

        let corrupt_filter =
            super::IndexError::new(super::IndexErrorKind::CorruptFilter { height: 9 });
        assert_eq!(
            corrupt_filter.classify_filter_read(),
            super::FilterReadFailure::Corrupt(corrupt_filter)
        );

        let storage = crate::storage::StorageError::from_io(
            crate::storage::FileId::FilterMeta,
            crate::storage::Operation::Read,
            &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert_eq!(
            super::IndexError::from(storage).classify_filter_read(),
            super::FilterReadFailure::Io(storage)
        );

        assert_eq!(
            super::IndexError::new(super::IndexErrorKind::ChangedDuringRead).classify_filter_read(),
            super::FilterReadFailure::ChangedDuringRead
        );
        assert_eq!(
            super::IndexError::new(super::IndexErrorKind::ChainClosed).classify_filter_read(),
            super::FilterReadFailure::Shutdown
        );
        assert_eq!(
            super::IndexError::new(super::IndexErrorKind::ReadTaskFailed).classify_filter_read(),
            super::FilterReadFailure::Shutdown
        );

        let non_filter = std::panic::catch_unwind(|| {
            super::IndexError::new(super::IndexErrorKind::CorruptElectrum).classify_filter_read()
        });
        assert!(non_filter.is_err());
    }
}

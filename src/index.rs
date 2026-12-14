use crate::serialize::Decode;

pub(crate) const BATCH_BLOCKS_MAX: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IndexErrorKind {
    NoStore,
    Storage(crate::storage::StorageError),
    CorruptBlock {
        height: usize,
    },
    CorruptUndo {
        height: usize,
        error: crate::blockfilter::UndoError,
    },
    CorruptFilterMeta {
        height: usize,
    },
    CorruptFilter {
        height: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexError(IndexErrorKind);

impl IndexError {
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
            IndexErrorKind::NoStore => write!(f, "index requires persistent storage"),
            IndexErrorKind::Storage(error) => write!(f, "{error}"),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConsumerTip {
    pub(crate) height: usize,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
}

#[derive(Debug)]
pub(crate) struct ConnectedBlock<'a> {
    pub(crate) height: std::num::NonZeroUsize,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) block: &'a crate::block::Block,
    pub(crate) raw_undo: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisconnectedBlock {
    pub(crate) height: std::num::NonZeroUsize,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepOutcome {
    Idle,
    Advanced { height: usize },
    Rewound { height: usize },
}

pub(crate) trait IndexConsumer {
    fn name(&self) -> &'static str;

    fn committed_tip(&self) -> Option<ConsumerTip>;

    fn block_hash_at(
        &self,
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<Option<bitcoin_hashes::sha256d::Hash>, IndexError>;

    fn on_genesis(&mut self, network: crate::chainparams::Network) -> Result<(), IndexError>;

    fn on_connect(&mut self, block: &ConnectedBlock<'_>) -> Result<(), IndexError>;

    fn on_disconnect(&mut self, block: DisconnectedBlock) -> Result<(), IndexError>;

    fn commit(&mut self, store: &mut crate::storage::HeaderStore) -> Result<(), IndexError>;

    fn rollback(&mut self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CommittedFilterTip {
    tip: ConsumerTip,
    filter_header: bitcoin_hashes::sha256d::Hash,
}

fn committed_from_store(store: &crate::storage::HeaderStore) -> Option<CommittedFilterTip> {
    store.filter_tip().map(|tip| CommittedFilterTip {
        tip: ConsumerTip {
            height: tip.height,
            block_hash: tip.block_hash,
        },
        filter_header: tip.filter_header,
    })
}

struct PendingFilter {
    block_hash: [u8; 32],
    filter_hash: [u8; 32],
    filter_header: [u8; 32],
    raw_filter: Vec<u8>,
}

struct PendingAppend {
    start_height: usize,
    first: PendingFilter,
    rest: Vec<PendingFilter>,
}

impl PendingAppend {
    fn last(&self) -> &PendingFilter {
        self.rest.last().unwrap_or(&self.first)
    }

    fn tip(&self) -> ConsumerTip {
        ConsumerTip {
            height: self.start_height + self.rest.len(),
            block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(self.last().block_hash),
        }
    }

    fn tip_filter_header(&self) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::from_byte_array(self.last().filter_header)
    }

    fn iter(&self) -> impl Iterator<Item = &PendingFilter> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

enum PendingAction {
    None,
    Append(PendingAppend),
    Rewind { target_height: usize },
}

pub(crate) struct BlockFilterConsumer {
    committed: Option<CommittedFilterTip>,
    pending: PendingAction,
}

impl BlockFilterConsumer {
    pub(crate) fn open(store: &crate::storage::HeaderStore) -> BlockFilterConsumer {
        BlockFilterConsumer {
            committed: committed_from_store(store),
            pending: PendingAction::None,
        }
    }

    fn effective_tip(&self) -> Option<ConsumerTip> {
        match &self.pending {
            PendingAction::None => self.committed.map(|committed| committed.tip),
            PendingAction::Append(append) => Some(append.tip()),
            PendingAction::Rewind { .. } => panic!("effective_tip called during pending rewind"),
        }
    }

    fn effective_filter_header(&self) -> bitcoin_hashes::sha256d::Hash {
        match &self.pending {
            PendingAction::None => self.committed.map_or(
                crate::blockfilter::GENESIS_PREV_FILTER_HEADER,
                |committed| committed.filter_header,
            ),
            PendingAction::Append(append) => append.tip_filter_header(),
            PendingAction::Rewind { .. } => {
                panic!("effective_filter_header called during pending rewind")
            }
        }
    }

    fn push_filter(&mut self, height: usize, filter: &crate::blockfilter::BasicFilter) {
        assert!(!matches!(self.pending, PendingAction::Rewind { .. }));
        let block_hash = filter.block_hash();
        let filter_hash = filter.filter_hash();
        let filter_header = filter.filter_header(self.effective_filter_header());
        let pending_filter = PendingFilter {
            block_hash: *block_hash.as_byte_array(),
            filter_hash: *filter_hash.as_byte_array(),
            filter_header: *filter_header.as_byte_array(),
            raw_filter: filter.as_bytes().to_vec(),
        };
        if let PendingAction::Append(append) = &mut self.pending {
            assert_eq!(height, append.start_height + append.rest.len() + 1);
            append.rest.push(pending_filter);
        } else {
            self.pending = PendingAction::Append(PendingAppend {
                start_height: height,
                first: pending_filter,
                rest: Vec::new(),
            });
        }
    }
}

impl IndexConsumer for BlockFilterConsumer {
    fn name(&self) -> &'static str {
        "blockfilter"
    }

    fn committed_tip(&self) -> Option<ConsumerTip> {
        self.committed.map(|committed| committed.tip)
    }

    fn block_hash_at(
        &self,
        store: &crate::storage::HeaderStore,
        height: usize,
    ) -> Result<Option<bitcoin_hashes::sha256d::Hash>, IndexError> {
        if height >= store.filter_count() {
            return Ok(None);
        }
        let meta = match store.filter_meta(height) {
            Ok(meta) => meta,
            Err(crate::storage::ReadBlockError::Io(error)) => {
                return Err(IndexError::new(IndexErrorKind::Storage(error)));
            }
            Err(crate::storage::ReadBlockError::Corrupt) => {
                return Err(IndexError::new(IndexErrorKind::CorruptFilterMeta {
                    height,
                }));
            }
        };
        Ok(Some(bitcoin_hashes::sha256d::Hash::from_byte_array(
            meta.block_hash,
        )))
    }

    fn on_genesis(&mut self, network: crate::chainparams::Network) -> Result<(), IndexError> {
        assert_eq!(self.effective_tip(), None);
        let genesis_hash = network.genesis().hash();
        let filter = crate::blockfilter::BasicFilter::from_elements(
            genesis_hash,
            [network.genesis_output_script()],
        );
        self.push_filter(0, &filter);
        Ok(())
    }

    fn on_connect(&mut self, block: &ConnectedBlock<'_>) -> Result<(), IndexError> {
        let prev = self
            .effective_tip()
            .expect("on_genesis runs before on_connect");
        assert_eq!(block.height.get(), prev.height + 1);
        assert_eq!(block.block.header.hash(), block.block_hash);
        let filter =
            crate::blockfilter::BasicFilter::from_block_and_undo(block.block, block.raw_undo)
                .map_err(|error| {
                    IndexError::new(IndexErrorKind::CorruptUndo {
                        height: block.height.get(),
                        error,
                    })
                })?;
        self.push_filter(block.height.get(), &filter);
        Ok(())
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
                .expect("on_disconnect requires committed filter tip");
            assert_eq!(committed.tip.height, block.height.get());
            assert_eq!(committed.tip.block_hash, block.block_hash);
            self.pending = PendingAction::Rewind { target_height };
        }
        Ok(())
    }

    fn commit(&mut self, store: &mut crate::storage::HeaderStore) -> Result<(), IndexError> {
        let action = std::mem::replace(&mut self.pending, PendingAction::None);
        match action {
            PendingAction::None => Ok(()),
            PendingAction::Append(append) => {
                let tip = append.tip();
                let tip_filter_header = append.tip_filter_header();
                let raw_records: Vec<crate::storage::FilterRecord<'_>> = append
                    .iter()
                    .map(|record| crate::storage::FilterRecord {
                        block_hash: record.block_hash,
                        filter_hash: record.filter_hash,
                        filter_header: record.filter_header,
                        raw_filter: &record.raw_filter,
                    })
                    .collect();
                store.append_filters(&raw_records)?;
                self.committed = Some(CommittedFilterTip {
                    tip,
                    filter_header: tip_filter_header,
                });
                assert_eq!(store.filter_count(), tip.height + 1);
                Ok(())
            }
            PendingAction::Rewind { target_height } => {
                let result = store.truncate_filters_to(target_height + 1);
                self.committed = committed_from_store(store);
                result?;
                let committed = self
                    .committed
                    .expect("rewound filter store retains genesis tip");
                assert_eq!(committed.tip.height, target_height);
                Ok(())
            }
        }
    }

    fn rollback(&mut self) {
        self.pending = PendingAction::None;
    }
}

trait IndexChainAccess {
    fn is_commit_in_flight(&self) -> bool;
    fn committed_blocks_height(&self) -> Option<usize>;
    fn committed_block_hash(&self, height: usize) -> Option<bitcoin_hashes::sha256d::Hash>;
    fn network(&self) -> crate::chainparams::Network;
    fn with_store<R>(&self, f: impl FnOnce(&crate::storage::HeaderStore) -> R) -> Option<R>;
    fn with_store_mut<R>(
        &mut self,
        f: impl FnOnce(&mut crate::storage::HeaderStore) -> R,
    ) -> Option<R>;
}

impl IndexChainAccess for crate::chain::ChainView {
    fn is_commit_in_flight(&self) -> bool {
        crate::chain::ChainView::is_commit_in_flight(self)
    }

    fn committed_blocks_height(&self) -> Option<usize> {
        crate::chain::ChainView::committed_blocks_height(self)
    }

    fn committed_block_hash(&self, height: usize) -> Option<bitcoin_hashes::sha256d::Hash> {
        crate::chain::ChainView::committed_block_hash(self, height)
    }

    fn network(&self) -> crate::chainparams::Network {
        crate::chain::ChainView::network(self)
    }

    fn with_store<R>(&self, f: impl FnOnce(&crate::storage::HeaderStore) -> R) -> Option<R> {
        crate::chain::ChainView::with_store(self, f)
    }

    fn with_store_mut<R>(
        &mut self,
        f: impl FnOnce(&mut crate::storage::HeaderStore) -> R,
    ) -> Option<R> {
        crate::chain::ChainView::with_store_mut(self, f)
    }
}

impl IndexChainAccess for crate::chain::ChainInner {
    fn is_commit_in_flight(&self) -> bool {
        crate::chain::ChainInner::is_commit_in_flight(self)
    }

    fn committed_blocks_height(&self) -> Option<usize> {
        crate::chain::ChainInner::committed_blocks_height(self)
    }

    fn committed_block_hash(&self, height: usize) -> Option<bitcoin_hashes::sha256d::Hash> {
        crate::chain::ChainInner::committed_block_hash(self, height)
    }

    fn network(&self) -> crate::chainparams::Network {
        crate::chain::ChainAccess::network(self)
    }

    fn with_store<R>(&self, f: impl FnOnce(&crate::storage::HeaderStore) -> R) -> Option<R> {
        crate::chain::ChainInner::with_store(self, f)
    }

    fn with_store_mut<R>(
        &mut self,
        f: impl FnOnce(&mut crate::storage::HeaderStore) -> R,
    ) -> Option<R> {
        crate::chain::ChainInner::with_store_mut(self, f)
    }
}

pub(crate) fn step_consumer(
    chain: &crate::chain::ChainView,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    assert!(batch_max >= 1);
    assert!(batch_max <= BATCH_BLOCKS_MAX);
    let mut chain_view = chain.clone();
    match step_consumer_inner(&mut chain_view, consumer, batch_max) {
        Ok(outcome) => Ok(outcome),
        Err(error) => {
            consumer.rollback();
            Err(error)
        }
    }
}

pub(crate) fn step_consumer_on_inner(
    chain: &mut crate::chain::ChainInner,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    assert!(batch_max >= 1);
    assert!(batch_max <= BATCH_BLOCKS_MAX);
    match step_consumer_inner(chain, consumer, batch_max) {
        Ok(outcome) => {
            if !matches!(outcome, StepOutcome::Idle) {
                chain.publish_snapshot();
            }
            Ok(outcome)
        }
        Err(error) => {
            consumer.rollback();
            Err(error)
        }
    }
}

fn step_consumer_inner(
    chain: &mut impl IndexChainAccess,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    if chain.is_commit_in_flight() {
        return Ok(StepOutcome::Idle);
    }
    let Some(committed_height) = chain.committed_blocks_height() else {
        return Err(IndexError::new(IndexErrorKind::NoStore));
    };

    if let Some(tip) = consumer.committed_tip()
        && chain.committed_block_hash(tip.height) != Some(tip.block_hash)
    {
        let mut height = tip.height;
        let mut rewound = 0usize;
        let mut reached_common = false;
        while rewound < batch_max {
            let Some(height_nz) = std::num::NonZeroUsize::new(height) else {
                let Some(genesis_hash) = chain
                    .with_store(|store| consumer.block_hash_at(store, 0))
                    .ok_or(IndexError::new(IndexErrorKind::NoStore))??
                else {
                    return Err(IndexError::new(IndexErrorKind::CorruptFilterMeta {
                        height: 0,
                    }));
                };
                if chain.committed_block_hash(0) != Some(genesis_hash) {
                    return Err(IndexError::new(IndexErrorKind::CorruptFilterMeta {
                        height: 0,
                    }));
                }
                reached_common = true;
                break;
            };
            let Some(consumer_hash) = chain
                .with_store(|store| consumer.block_hash_at(store, height))
                .ok_or(IndexError::new(IndexErrorKind::NoStore))??
            else {
                return Err(IndexError::new(IndexErrorKind::CorruptFilterMeta {
                    height,
                }));
            };
            if chain.committed_block_hash(height) == Some(consumer_hash) {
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
        chain
            .with_store_mut(|store| consumer.commit(store))
            .ok_or(IndexError::new(IndexErrorKind::NoStore))??;
        let new_tip = consumer
            .committed_tip()
            .expect("rewound consumer retains genesis tip");
        assert_eq!(new_tip.height, height);
        assert!(new_tip.height < tip.height);
        if reached_common {
            assert!(new_tip.height <= committed_height);
            assert_eq!(
                chain.committed_block_hash(new_tip.height),
                Some(new_tip.block_hash)
            );
        }
        return Ok(StepOutcome::Rewound { height });
    }

    let mut remaining = batch_max;
    let mut did_work = false;
    let start_height = match consumer.committed_tip() {
        None => {
            consumer.on_genesis(chain.network())?;
            did_work = true;
            remaining -= 1;
            1
        }
        Some(tip) => {
            assert!(tip.height <= committed_height);
            tip.height + 1
        }
    };

    let end_height = committed_height.min(start_height.saturating_sub(1).saturating_add(remaining));
    for height in start_height..=end_height {
        let height_nz =
            std::num::NonZeroUsize::new(height).expect("connected block height is nonzero");
        let expected_hash = chain
            .committed_block_hash(height)
            .expect("height within committed_height has block hash");
        let read_result = chain
            .with_store(|store| store.read_block_and_undo(height_nz))
            .ok_or(IndexError::new(IndexErrorKind::NoStore))?;
        let (_, raw_block, raw_undo) = match read_result {
            Ok(data) => data,
            Err(crate::storage::ReadBlockError::Io(error)) => {
                return Err(IndexError::new(IndexErrorKind::Storage(error)));
            }
            Err(crate::storage::ReadBlockError::Corrupt) => {
                return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
            }
        };
        let mut slice = raw_block.as_slice();
        let Ok(block) = crate::block::Block::decode(&mut slice) else {
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        };
        if !slice.is_empty() || block.header.hash() != expected_hash || block.transactions.is_none()
        {
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        }
        consumer.on_connect(&ConnectedBlock {
            height: height_nz,
            block_hash: expected_hash,
            block: &block,
            raw_undo: &raw_undo,
        })?;
        did_work = true;
    }

    if !did_work {
        return Ok(StepOutcome::Idle);
    }

    chain
        .with_store_mut(|store| consumer.commit(store))
        .ok_or(IndexError::new(IndexErrorKind::NoStore))??;

    let new_tip = consumer
        .committed_tip()
        .expect("advanced consumer has committed tip");
    assert!(new_tip.height <= committed_height);
    Ok(StepOutcome::Advanced {
        height: new_tip.height,
    })
}

enum IndexRunnerMode {
    Sync {
        chain: crate::chain::ChainView,
        consumer: Box<dyn IndexConsumer>,
    },
    Handle {
        chain: crate::chain::ChainHandle,
        watch: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
        name: &'static str,
    },
}

pub struct IndexRunner {
    mode: IndexRunnerMode,
}

impl IndexRunner {
    pub fn with_block_filter(chain: crate::chain::ChainView) -> Result<IndexRunner, IndexError> {
        let Some(consumer) = chain.with_store(BlockFilterConsumer::open) else {
            return Err(IndexError::new(IndexErrorKind::NoStore));
        };
        Ok(IndexRunner {
            mode: IndexRunnerMode::Sync {
                chain,
                consumer: Box::new(consumer),
            },
        })
    }

    pub async fn with_block_filter_handle(
        chain: crate::chain::ChainHandle,
    ) -> Result<IndexRunner, IndexError> {
        match chain.open_block_filter_index().await {
            Ok(Ok(())) => {
                let watch = chain.watch_receiver();
                Ok(IndexRunner {
                    mode: IndexRunnerMode::Handle {
                        chain,
                        watch,
                        name: "blockfilter",
                    },
                })
            }
            Ok(Err(error)) => Err(error),
            Err(crate::chain::ChainCallError::Closed) => {
                Err(IndexError::new(IndexErrorKind::NoStore))
            }
        }
    }

    pub async fn run(
        &mut self,
        mut on_commit: impl FnMut(&'static str, usize) -> Result<(), std::io::Error>,
    ) -> Result<std::convert::Infallible, RunError> {
        match &mut self.mode {
            IndexRunnerMode::Sync { chain, consumer } => loop {
                let generation = chain.change_generation();
                match step_consumer(chain, consumer.as_mut(), BATCH_BLOCKS_MAX)
                    .map_err(RunError::Index)?
                {
                    StepOutcome::Idle => {
                        chain.wait_change(generation).await;
                    }
                    StepOutcome::Advanced { height } | StepOutcome::Rewound { height } => {
                        on_commit(consumer.name(), height).map_err(RunError::Stdout)?;
                        yield_now().await;
                    }
                }
            },
            IndexRunnerMode::Handle { chain, watch, name } => loop {
                let generation = watch.borrow_and_update().change_generation();
                let outcome = match chain.step_block_filter_index(BATCH_BLOCKS_MAX).await {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(error)) => return Err(RunError::Index(error)),
                    Err(crate::chain::ChainCallError::Closed) => {
                        return std::future::pending().await;
                    }
                };
                match outcome {
                    StepOutcome::Idle => {
                        if watch.borrow().change_generation() == generation
                            && watch.changed().await.is_err()
                        {
                            return std::future::pending().await;
                        }
                    }
                    StepOutcome::Advanced { height } | StepOutcome::Rewound { height } => {
                        on_commit(name, height).map_err(RunError::Stdout)?;
                        yield_now().await;
                    }
                }
            },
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

    impl super::IndexConsumer for RecordingConsumer {
        fn name(&self) -> &'static str {
            "recording"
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

        fn on_genesis(
            &mut self,
            network: crate::chainparams::Network,
        ) -> Result<(), super::IndexError> {
            self.pending_hashes = vec![network.genesis().hash()];
            self.events.push(RecordedEvent::Genesis);
            Ok(())
        }

        fn on_connect(
            &mut self,
            block: &super::ConnectedBlock<'_>,
        ) -> Result<(), super::IndexError> {
            if self.pending_hashes.is_empty() {
                self.pending_hashes = self.committed.clone();
            }
            assert_eq!(block.height.get(), self.pending_hashes.len());
            self.pending_hashes.push(block.block_hash);
            self.events.push(RecordedEvent::Connect {
                height: block.height.get(),
                block_hash: block.block_hash,
                undo_non_empty: !block.raw_undo.is_empty(),
            });
            Ok(())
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
            _store: &mut crate::storage::HeaderStore,
        ) -> Result<(), super::IndexError> {
            if !self.pending_hashes.is_empty() {
                self.committed = std::mem::take(&mut self.pending_hashes);
            }
            self.events
                .push(RecordedEvent::Commit(self.committed_tip()));
            Ok(())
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

        let view = chain.view();
        let mut consumer = RecordingConsumer::new();
        assert_eq!(super::IndexConsumer::committed_tip(&consumer), None);

        assert_eq!(
            super::step_consumer(&view, &mut consumer, 2),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 2),
            Ok(super::StepOutcome::Advanced { height: 3 })
        );
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 10),
            Ok(super::StepOutcome::Advanced { height: 5 })
        );
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 10),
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
            super::step_consumer(&view, &mut consumer, 10),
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
            super::step_consumer(&view, &mut consumer, 10),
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
            super::step_consumer(&view, &mut consumer, 10),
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

        let view = chain.view();
        let mut consumer = view.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(super::IndexConsumer::name(&consumer), "blockfilter");

        assert_eq!(
            super::step_consumer(&view, &mut consumer, 50),
            Ok(super::StepOutcome::Advanced { height: 49 })
        );
        assert_eq!(chain.filter_height(), Some(49));

        let lagged_disk = shared.disk().reboot();
        let (restarted_chain, restarted_shared) = open_sim_chain(lagged_disk);
        assert_eq!(restarted_chain.connected_height(), 105);
        assert_eq!(restarted_chain.filter_height(), Some(49));

        let restarted_view = restarted_chain.view();
        let mut restarted_consumer = restarted_view
            .with_store(super::BlockFilterConsumer::open)
            .unwrap();
        let before_catchup = restarted_shared.disk().reboot();
        restarted_shared.disk().clear_trace();
        assert_eq!(
            super::step_consumer(&restarted_view, &mut restarted_consumer, 64),
            Ok(super::StepOutcome::Advanced { height: 105 })
        );
        assert_eq!(
            super::step_consumer(&restarted_view, &mut restarted_consumer, 64),
            Ok(super::StepOutcome::Idle)
        );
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
            let recovered_view = recovered_chain.view();
            let mut recovered_consumer = recovered_view
                .with_store(super::BlockFilterConsumer::open)
                .unwrap();
            let mut steps = 0;
            while super::step_consumer(&recovered_view, &mut recovered_consumer, 64).unwrap()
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
                let torn_view = recovered_torn.view();
                let mut torn_consumer = torn_view
                    .with_store(super::BlockFilterConsumer::open)
                    .unwrap();
                while super::step_consumer(&torn_view, &mut torn_consumer, 64).unwrap()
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

        let reorg_view = reorg_chain.view();
        let mut reorg_consumer = reorg_view
            .with_store(super::BlockFilterConsumer::open)
            .unwrap();
        assert_eq!(
            super::step_consumer(&reorg_view, &mut reorg_consumer, 64),
            Ok(super::StepOutcome::Rewound { height: 102 })
        );
        assert_eq!(reorg_chain.filter_height(), Some(102));
        assert_eq!(
            super::step_consumer(&reorg_view, &mut reorg_consumer, 64),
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
    fn reorg_to_genesis_keeps_genesis_filter_and_errors_are_reported_cleanly() {
        let memory_chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        assert_eq!(memory_chain.filter_height(), None);
        assert_eq!(memory_chain.read_block_filter(0), Ok(None));
        assert_eq!(
            super::IndexRunner::with_block_filter(memory_chain.view())
                .err()
                .map(super::IndexError::kind),
            Some(super::IndexErrorKind::NoStore)
        );
        let mut recorder = RecordingConsumer::new();
        assert_eq!(
            super::step_consumer(&memory_chain.view(), &mut recorder, 1)
                .unwrap_err()
                .kind(),
            super::IndexErrorKind::NoStore
        );

        let io_err = crate::storage::StorageError::from_io(
            crate::storage::FileId::FilterMeta,
            crate::storage::Operation::Write,
            &std::io::Error::new(std::io::ErrorKind::StorageFull, "full"),
        );
        for kind in [
            super::IndexErrorKind::NoStore,
            super::IndexErrorKind::Storage(io_err),
            super::IndexErrorKind::CorruptBlock { height: 1 },
            super::IndexErrorKind::CorruptUndo {
                height: 2,
                error: crate::blockfilter::UndoError::BlockHashMismatch,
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

        let view = chain.view();
        let mut consumer = view.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 10),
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
            super::step_consumer(&view, &mut consumer, 10),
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
        let failed = super::step_consumer(&view, &mut consumer, 10).unwrap_err();
        assert!(matches!(failed.kind(), super::IndexErrorKind::Storage(_)));
        shared.disk().clear_fail();
        assert_eq!(chain.filter_height(), Some(0));

        assert_eq!(
            super::step_consumer(&view, &mut consumer, 10),
            Ok(super::StepOutcome::Advanced { height: 2 })
        );
        assert_eq!(chain.filter_height(), Some(2));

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
            let raw_undo = vec![0u8; crate::utxo::UNDO_RAW_SIZE_MIN as usize];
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
            let bad_view = bad_chain.view();
            bad_chain.replace_store_for_test(bad_store);
            let mut bad_consumer = bad_view
                .with_store(super::BlockFilterConsumer::open)
                .unwrap();
            assert_eq!(
                super::step_consumer(&bad_view, &mut bad_consumer, 10)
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
            let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            let view = chain.view();
            let gen0 = view.change_generation();
            assert_eq!(gen0, 0);
            let wait_pending =
                tokio::time::timeout(std::time::Duration::from_millis(20), view.wait_change(gen0))
                    .await;
            assert!(wait_pending.is_err());

            let mut runner = super::IndexRunner::with_block_filter(chain.view()).unwrap();
            let commits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let commits_ref = std::rc::Rc::clone(&commits);

            let run_future = async move {
                let _ = runner
                    .run(|name, height| {
                        commits_ref.borrow_mut().push((name, height));
                        Ok(())
                    })
                    .await;
            };
            let driver = async {
                for _ in 0..16 {
                    if !commits.borrow().is_empty() {
                        break;
                    }
                    super::yield_now().await;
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
                connect_blocks_on_chain(&mut chain, 1, &[block1]);
                assert_ne!(view.change_generation(), gen0);
                for _ in 0..16 {
                    if commits.borrow().len() >= 2 {
                        break;
                    }
                    super::yield_now().await;
                }
                assert_eq!(
                    commits.borrow().as_slice(),
                    &[("blockfilter", 0), ("blockfilter", 1)]
                );
                assert_eq!(chain.filter_height(), Some(1));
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

        let view = chain.view();
        let mut consumer = view.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 64),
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

        let stale_meta = view
            .with_store(|store| store.filter_meta(32).unwrap())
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
        let mid_err = super::step_consumer(&view, &mut consumer, 10).unwrap_err();
        assert!(matches!(mid_err.kind(), super::IndexErrorKind::Storage(_)));
        shared.disk().clear_fail();

        assert_eq!(
            super::step_consumer(&view, &mut consumer, 2),
            Ok(super::StepOutcome::Rewound { height: 33 })
        );
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 2),
            Ok(super::StepOutcome::Rewound { height: 31 })
        );
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 10),
            Ok(super::StepOutcome::Rewound { height: 29 })
        );
        assert_eq!(chain.filter_height(), Some(29));
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 10),
            Ok(super::StepOutcome::Advanced { height: 36 })
        );
        assert_eq!(chain.filter_height(), Some(36));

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
            super::step_consumer(&view, &mut bad_genesis_consumer, 1)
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

        let view = chain.view();
        let mut consumer = view.with_store(super::BlockFilterConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 64),
            Ok(super::StepOutcome::Advanced { height: 35 })
        );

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
            let fail_view = fail_chain.view();
            let mut fail_consumer = fail_view
                .with_store(super::BlockFilterConsumer::open)
                .unwrap();
            fail_shared
                .disk()
                .set_fail_at(fail_at, std::io::ErrorKind::PermissionDenied);
            let step = super::step_consumer(&fail_view, &mut fail_consumer, 64);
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
                            super::step_consumer(&fail_view, &mut fail_consumer, 64),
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
                            super::step_consumer(&fail_view, &mut fail_consumer, 64),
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
                        super::step_consumer(&fail_view, &mut fail_consumer, 64),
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
    fn restart_if_below_preserves_generation_and_wakes_multiple_waiters() {
        struct CountWaker(std::sync::atomic::AtomicUsize);

        impl std::task::Wake for CountWaker {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }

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

        let view = chain.view();
        let gen_before = view.change_generation();
        let waker_a_count = std::sync::Arc::new(CountWaker(std::sync::atomic::AtomicUsize::new(0)));
        let waker_b_count = std::sync::Arc::new(CountWaker(std::sync::atomic::AtomicUsize::new(0)));
        let waker_a = std::task::Waker::from(std::sync::Arc::clone(&waker_a_count));
        let waker_b = std::task::Waker::from(std::sync::Arc::clone(&waker_b_count));
        let mut ctx_a = std::task::Context::from_waker(&waker_a);
        let mut ctx_b = std::task::Context::from_waker(&waker_b);

        let mut wait_a = std::pin::pin!(view.wait_change(gen_before));
        let mut wait_b = std::pin::pin!(view.wait_change(gen_before));
        assert!(wait_a.as_mut().poll(&mut ctx_a).is_pending());
        assert!(wait_a.as_mut().poll(&mut ctx_a).is_pending());
        assert!(wait_b.as_mut().poll(&mut ctx_b).is_pending());

        let high_work = crate::pow::Work::from_be_bytes([0xff; 32]);
        chain.restart_if_below(high_work).unwrap();

        let gen_after_first = view.change_generation();
        assert_eq!(gen_after_first, gen_before + 1);
        assert_eq!(waker_a_count.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(waker_b_count.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(wait_a.as_mut().poll(&mut ctx_a).is_ready());
        assert!(wait_b.as_mut().poll(&mut ctx_b).is_ready());

        chain.restart_if_below(high_work).unwrap();
        assert_eq!(view.change_generation(), gen_after_first + 1);
    }

    #[test]
    fn step_consumer_idles_while_header_commit_is_in_flight_and_wakes_on_finish() {
        use std::future::Future;

        struct CountWaker(std::sync::atomic::AtomicUsize);

        impl std::task::Wake for CountWaker {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }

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

        let view = chain.view();
        let mut consumer = view.with_store(super::BlockFilterConsumer::open).unwrap();

        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&[block2.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let crate::chain::ChainStep::Pending(token, commit) = step else {
            panic!("persistent chain extend must yield a pending commit");
        };
        assert!(view.is_commit_in_flight());
        assert_eq!(view.committed_blocks_height(), None);
        assert_eq!(view.committed_block_hash(0), None);
        assert_eq!(chain.filter_height(), None);
        assert_eq!(chain.read_block_filter(0), Ok(None));
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 2).unwrap(),
            super::StepOutcome::Idle
        );

        let gen_in_flight = view.change_generation();
        let waker_count = std::sync::Arc::new(CountWaker(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(std::sync::Arc::clone(&waker_count));
        let mut ctx = std::task::Context::from_waker(&waker);
        let mut wait = std::pin::pin!(view.wait_change(gen_in_flight));
        assert!(wait.as_mut().poll(&mut ctx).is_pending());

        let completed = commit.run();
        chain.finish_header_commit(token, completed).unwrap();
        assert!(!view.is_commit_in_flight());
        assert_eq!(waker_count.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(wait.as_mut().poll(&mut ctx).is_ready());
        assert_eq!(
            super::step_consumer(&view, &mut consumer, 2).unwrap(),
            super::StepOutcome::Advanced { height: 1 }
        );
        assert_eq!(chain.filter_height(), Some(1));
    }

    #[test]
    fn step_consumer_on_inner_idles_while_header_commit_is_in_flight() {
        let network = crate::chainparams::Network::Regtest;
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut inner = crate::chain::ChainInner::open_with_storage_work_min_and_nursery::<
            std::convert::Infallible,
        >(
            network,
            Box::new(storage),
            crate::fixtures::CLOCK,
            crate::pow::Work::from_be_bytes(network.chain_work_min()),
            crate::chainparams::AssumeValid::disabled(),
            std::num::NonZeroUsize::new(1 << 20).unwrap(),
            crate::script_pool::ScriptPool::single_thread(),
            &mut |_| Ok(()),
        )
        .unwrap();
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

        let mut consumer = inner.with_store(super::BlockFilterConsumer::open).unwrap();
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
        assert_eq!(
            super::step_consumer_on_inner(&mut inner, &mut consumer, 2).unwrap(),
            super::StepOutcome::Idle
        );

        let completed2 = commit2.run();
        inner.finish_header_commit(token2, completed2).unwrap();
        assert!(!inner.is_commit_in_flight());
        assert_eq!(
            super::step_consumer_on_inner(&mut inner, &mut consumer, 2).unwrap(),
            super::StepOutcome::Advanced { height: 1 }
        );
    }
}

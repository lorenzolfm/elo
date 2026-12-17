use crate::serialize::Decode;

pub(crate) const BATCH_BLOCKS_MAX: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IndexErrorKind {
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
        error: crate::blockfilter::UndoError,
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexError(IndexErrorKind);

impl IndexError {
    pub const fn is_storage(self) -> bool {
        matches!(self.0, IndexErrorKind::Storage(_))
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

    pub fn txid_display(&self) -> impl std::fmt::Display {
        crate::chain::hash_display(self.txid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexConfig {
    pub blockfilterindex: bool,
    pub txindex: bool,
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
    pub(crate) raw_block: &'a [u8],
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

    fn corrupt_meta_error(&self, height: usize) -> IndexError;

    fn on_genesis(&mut self, network: crate::chainparams::Network) -> Result<(), IndexError>;

    fn on_connect(&mut self, block: &ConnectedBlock<'_>) -> Result<(), IndexError>;

    fn on_disconnect(&mut self, block: DisconnectedBlock) -> Result<(), IndexError>;

    fn commit(&mut self, store: &mut crate::storage::HeaderStore) -> Result<(), IndexError>;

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

pub(crate) trait IndexBackend {
    type State: Copy + Eq + std::fmt::Debug;
    type Payload;

    const NAME: &'static str;
    const INITIAL_STATE: Self::State;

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

    fn build_block(
        block: &ConnectedBlock<'_>,
        prev_state: Self::State,
    ) -> Result<(Self::Payload, Self::State), IndexError>;

    fn append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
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

impl<B: IndexBackend> IndexConsumer for LaggingConsumer<B> {
    fn name(&self) -> &'static str {
        B::NAME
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

    fn on_connect(&mut self, block: &ConnectedBlock<'_>) -> Result<(), IndexError> {
        let prev = self
            .effective_tip()
            .expect("on_genesis runs before on_connect");
        let height = block.height.get();
        assert_eq!(height, prev.height + 1);
        assert_eq!(block.block.header.hash(), block.block_hash);
        let (payload, end_state) = B::build_block(block, self.effective_state())?;
        self.push_pending(height, block.block_hash, payload, end_state);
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
                .expect("on_disconnect requires committed tip");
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
                let end_state = append.end_state;
                let result = B::append(store, &append);
                self.committed = B::committed_from_store(store);
                result?;
                assert_eq!(B::count(store), tip.height + 1);
                assert_eq!(
                    self.committed,
                    Some(CommittedState {
                        tip,
                        state: end_state,
                    })
                );
                Ok(())
            }
            PendingAction::Rewind { target_height } => {
                let result = B::truncate_to(store, target_height + 1);
                self.committed = B::committed_from_store(store);
                result?;
                let committed = self.committed.expect("rewound store retains genesis tip");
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
    fn committed_block_hash(&self, height: usize) -> Option<bitcoin_hashes::sha256d::Hash>;
    fn with_store<R>(&self, f: impl FnOnce(&crate::storage::HeaderStore) -> R) -> Option<R>;
    fn with_store_mut<R>(
        &mut self,
        f: impl FnOnce(&mut crate::storage::HeaderStore) -> R,
    ) -> Option<R>;
}

impl IndexChainAccess for crate::chain::ChainView {
    fn committed_block_hash(&self, height: usize) -> Option<bitcoin_hashes::sha256d::Hash> {
        crate::chain::ChainView::committed_block_hash(self, height)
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
    fn committed_block_hash(&self, height: usize) -> Option<bitcoin_hashes::sha256d::Hash> {
        crate::chain::ChainInner::committed_block_hash(self, height)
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

pub(crate) struct PendingFilter {
    filter_hash: [u8; 32],
    filter_header: [u8; 32],
    raw_filter: Vec<u8>,
}

pub(crate) struct BlockFilterBackend;

impl BlockFilterBackend {
    fn build_payload(
        block_hash: bitcoin_hashes::sha256d::Hash,
        filter: &crate::blockfilter::BasicFilter,
        prev_filter_header: bitcoin_hashes::sha256d::Hash,
    ) -> (PendingFilter, bitcoin_hashes::sha256d::Hash) {
        assert_eq!(filter.block_hash(), block_hash);
        let filter_hash = filter.filter_hash();
        let filter_header = filter.filter_header(prev_filter_header);
        let payload = PendingFilter {
            filter_hash: *filter_hash.as_byte_array(),
            filter_header: *filter_header.as_byte_array(),
            raw_filter: filter.as_bytes().to_vec(),
        };
        (payload, filter_header)
    }
}

impl IndexBackend for BlockFilterBackend {
    type State = bitcoin_hashes::sha256d::Hash;
    type Payload = PendingFilter;

    const NAME: &'static str = "blockfilter";
    const INITIAL_STATE: Self::State = crate::blockfilter::GENESIS_PREV_FILTER_HEADER;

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
        BlockFilterBackend::build_payload(genesis_hash, &filter, prev_state)
    }

    fn build_block(
        block: &ConnectedBlock<'_>,
        prev_state: Self::State,
    ) -> Result<(Self::Payload, Self::State), IndexError> {
        let filter =
            crate::blockfilter::BasicFilter::from_block_and_undo(block.block, block.raw_undo)
                .map_err(|error| {
                    IndexError::new(IndexErrorKind::CorruptUndo {
                        height: block.height.get(),
                        error,
                    })
                })?;
        Ok(BlockFilterBackend::build_payload(
            block.block_hash,
            &filter,
            prev_state,
        ))
    }

    fn append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
    ) -> Result<(), crate::storage::StorageError> {
        let raw_records: Vec<crate::storage::FilterRecord<'_>> = append
            .iter()
            .map(|record| crate::storage::FilterRecord {
                block_hash: record.block_hash,
                filter_hash: record.payload.filter_hash,
                filter_header: record.payload.filter_header,
                raw_filter: &record.payload.raw_filter,
            })
            .collect();
        store.append_filters(&raw_records)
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

    const NAME: &'static str = "txpos";
    const INITIAL_STATE: Self::State = 0;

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

    fn build_block(
        block: &ConnectedBlock<'_>,
        prev_state: Self::State,
    ) -> Result<(Self::Payload, Self::State), IndexError> {
        let height = block.height.get();
        let block_height = u32::try_from(height).expect("block height fits in u32");
        let Some(spans) = crate::txindex::tx_spans_from_raw_block(block.raw_block) else {
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        };
        let expected_txs = block
            .block
            .transactions
            .as_ref()
            .expect("connected block has transactions")
            .len();
        if spans.len() != expected_txs {
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        }
        let positions: Vec<crate::txindex::TxPos> = spans
            .into_iter()
            .map(|(offset, len)| crate::txindex::TxPos {
                block_height,
                offset,
                len,
            })
            .collect();
        assert!(!positions.is_empty());
        let end_tx_count = prev_state
            .checked_add(u64::try_from(positions.len()).expect("tx count fits u64"))
            .expect("txpos total fits u64");
        assert!(end_tx_count <= crate::txindex::TX_NUM_COUNT_MAX);
        Ok((positions, end_tx_count))
    }

    fn append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
    ) -> Result<(), crate::storage::StorageError> {
        let raw_records: Vec<crate::storage::TxposBlockRecord<'_>> = append
            .iter()
            .map(|record| crate::storage::TxposBlockRecord {
                block_hash: record.block_hash,
                positions: &record.payload,
            })
            .collect();
        store.append_txpos(&raw_records)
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

    const NAME: &'static str = "txid";
    const INITIAL_STATE: Self::State = 0;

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

    fn build_block(
        block: &ConnectedBlock<'_>,
        prev_state: Self::State,
    ) -> Result<(Self::Payload, Self::State), IndexError> {
        let transactions = block
            .block
            .transactions
            .as_ref()
            .expect("connected block has transactions");
        let mut next_tx_num = prev_state;
        let mut keys = Vec::with_capacity(transactions.len());
        for tx in transactions.iter() {
            let tx_num = crate::txindex::TxNum::new(next_tx_num)
                .expect("connected transaction number fits in 40 bits");
            keys.push(crate::txindex::TxidKey::from_txid(tx.txid(), tx_num));
            next_tx_num = next_tx_num
                .checked_add(1)
                .expect("transaction count fits in u64");
        }
        assert!(!keys.is_empty());
        assert!(next_tx_num <= crate::txindex::TX_NUM_COUNT_MAX);
        Ok((keys, next_tx_num))
    }

    fn append(
        store: &mut crate::storage::HeaderStore,
        append: &PendingAppend<Self::Payload, Self::State>,
    ) -> Result<(), crate::storage::StorageError> {
        let raw_records: Vec<crate::storage::TxidBlockRecord<'_>> = append
            .iter()
            .map(|record| crate::storage::TxidBlockRecord {
                block_hash: record.block_hash,
                keys: &record.payload,
            })
            .collect();
        store.append_txid(&raw_records)
    }

    fn truncate_to(
        store: &mut crate::storage::HeaderStore,
        target_count: usize,
    ) -> Result<(), crate::storage::StorageError> {
        store.truncate_txid_to(target_count)
    }
}

pub(crate) type BlockFilterConsumer = LaggingConsumer<BlockFilterBackend>;
pub(crate) type TxposConsumer = LaggingConsumer<TxposBackend>;
pub(crate) type TxidConsumer = LaggingConsumer<TxidBackend>;

#[cfg(test)]
pub(crate) fn step_consumer(
    chain: &crate::chain::ChainView,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    let mut step = std::pin::pin!(step_consumer_async(chain, consumer, batch_max));
    for _ in 0..batch_max {
        if let std::task::Poll::Ready(result) = step.as_mut().poll(&mut context) {
            return result;
        }
    }
    panic!("a stable chain needs at most one poll per block")
}

const SLICE_BLOCKS_MAX: usize = 4;

const SLICE_BYTES_MAX: usize = 1024 * 1024;

fn rewind_consumer(
    chain: &mut impl IndexChainAccess,
    consumer: &mut dyn IndexConsumer,
    committed_height: usize,
    tip: ConsumerTip,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    let mut height = tip.height;
    let mut rewound = 0usize;
    let mut reached_common = false;
    while rewound < batch_max {
        let Some(height_nz) = std::num::NonZeroUsize::new(height) else {
            let Some(genesis_hash) = chain
                .with_store(|store| consumer.block_hash_at(store, 0))
                .ok_or(IndexError::new(IndexErrorKind::NoStore))??
            else {
                return Err(consumer.corrupt_meta_error(0));
            };
            if chain.committed_block_hash(0) != Some(genesis_hash) {
                return Err(consumer.corrupt_meta_error(0));
            }
            reached_common = true;
            break;
        };
        let Some(consumer_hash) = chain
            .with_store(|store| consumer.block_hash_at(store, height))
            .ok_or(IndexError::new(IndexErrorKind::NoStore))??
        else {
            return Err(consumer.corrupt_meta_error(height));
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
    let Some(new_tip) = consumer.committed_tip() else {
        panic!("rewound consumer retains genesis tip");
    };
    assert_eq!(new_tip.height, height);
    assert!(new_tip.height < tip.height);
    if reached_common {
        assert!(new_tip.height <= committed_height);
        assert_eq!(
            chain.committed_block_hash(new_tip.height),
            Some(new_tip.block_hash)
        );
    }
    Ok(StepOutcome::Rewound { height })
}

fn load_block_metas(
    chain: &impl IndexChainAccess,
    start_height: usize,
    end_height: usize,
) -> Result<Vec<crate::storage::BlockMeta>, IndexError> {
    assert!(start_height <= end_height);
    let start_nz =
        std::num::NonZeroUsize::new(start_height).expect("metadata starts after genesis");
    let end_nz = std::num::NonZeroUsize::new(end_height).expect("metadata starts after genesis");
    let read_result = chain
        .with_store(|store| store.block_metas_in_range(start_nz, end_nz))
        .ok_or(IndexError::new(IndexErrorKind::NoStore))?;
    match read_result {
        Ok(metas) => {
            assert_eq!(metas.len(), end_height - start_height + 1);
            Ok(metas)
        }
        Err(crate::storage::ReadBlockError::Io(error)) => {
            Err(IndexError::new(IndexErrorKind::Storage(error)))
        }
        Err(crate::storage::ReadBlockError::Corrupt) => {
            Err(IndexError::new(IndexErrorKind::CorruptBlockMeta {
                start_height,
                end_height,
            }))
        }
    }
}

fn connect_block_with_meta(
    chain: &impl IndexChainAccess,
    consumer: &mut dyn IndexConsumer,
    height: usize,
    meta: &crate::storage::BlockMeta,
) -> Result<(bitcoin_hashes::sha256d::Hash, usize), IndexError> {
    let height_nz = std::num::NonZeroUsize::new(height).expect("connected block follows genesis");
    let Some(expected_hash) = chain.committed_block_hash(height) else {
        return Err(IndexError::new(IndexErrorKind::NoStore));
    };
    let read_result = chain
        .with_store(|store| store.read_block_and_undo_with_meta(meta))
        .ok_or(IndexError::new(IndexErrorKind::NoStore))?;
    let (raw_block, raw_undo) = match read_result {
        Ok(data) => data,
        Err(crate::storage::ReadBlockError::Io(error)) => {
            return Err(IndexError::new(IndexErrorKind::Storage(error)));
        }
        Err(crate::storage::ReadBlockError::Corrupt) => {
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        }
    };
    let raw_bytes = raw_block.len().saturating_add(raw_undo.len());
    let mut slice = raw_block.as_slice();
    let Ok(block) = crate::block::Block::decode(&mut slice) else {
        return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
    };
    if !slice.is_empty() || block.header.hash() != expected_hash || block.transactions.is_none() {
        return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
    }
    consumer.on_connect(&ConnectedBlock {
        height: height_nz,
        block_hash: expected_hash,
        block: &block,
        raw_block: &raw_block,
        raw_undo: &raw_undo,
    })?;
    Ok((expected_hash, raw_bytes))
}

struct PendingStep<'a>(&'a mut dyn IndexConsumer);

impl Drop for PendingStep<'_> {
    fn drop(&mut self) {
        self.0.rollback();
    }
}

async fn step_consumer_async(
    chain: &crate::chain::ChainView,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    assert!(batch_max >= 1);
    assert!(batch_max <= BATCH_BLOCKS_MAX);
    let step = PendingStep(consumer);
    step_consumer_async_inner(chain, step.0, batch_max).await
}

pub(crate) fn step_consumer_on_inner(
    chain: &mut crate::chain::ChainInner,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    assert!(batch_max >= 1);
    assert!(batch_max <= BATCH_BLOCKS_MAX);
    let step = PendingStep(consumer);
    let outcome = step_consumer_on_inner_body(chain, step.0, batch_max)?;
    if !matches!(outcome, StepOutcome::Idle) {
        chain.publish_snapshot();
    }
    Ok(outcome)
}

fn step_consumer_on_inner_body(
    chain: &mut crate::chain::ChainInner,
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
        return rewind_consumer(chain, consumer, committed_height, tip, batch_max);
    }

    let (mut pending_tip, mut remaining) = match consumer.committed_tip() {
        None => {
            consumer.on_genesis(chain.network())?;
            (
                ConsumerTip {
                    height: 0,
                    block_hash: chain.network().genesis().hash(),
                },
                batch_max - 1,
            )
        }
        Some(tip) => {
            assert!(tip.height <= committed_height);
            (tip, batch_max)
        }
    };

    let start_height = pending_tip.height + 1;
    let end_height = committed_height.min(pending_tip.height.saturating_add(remaining));
    if start_height <= end_height {
        let metas = load_block_metas(chain, start_height, end_height)?;
        for (offset, meta) in metas.iter().enumerate() {
            let height = start_height + offset;
            let (block_hash, _) = connect_block_with_meta(chain, consumer, height, meta)?;
            pending_tip = ConsumerTip { height, block_hash };
            remaining -= 1;
        }
    }

    if remaining == batch_max {
        return Ok(StepOutcome::Idle);
    }

    chain
        .with_store_mut(|store| consumer.commit(store))
        .ok_or(IndexError::new(IndexErrorKind::NoStore))??;

    assert_eq!(consumer.committed_tip(), Some(pending_tip));
    assert!(pending_tip.height <= committed_height);
    Ok(StepOutcome::Advanced {
        height: pending_tip.height,
    })
}

async fn step_consumer_async_inner(
    chain: &crate::chain::ChainView,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    if chain.is_commit_in_flight() {
        return Ok(StepOutcome::Idle);
    }
    let Some(mut committed_height) = chain.committed_blocks_height() else {
        return Err(IndexError::new(IndexErrorKind::NoStore));
    };

    if let Some(tip) = consumer.committed_tip()
        && chain.committed_block_hash(tip.height) != Some(tip.block_hash)
    {
        let mut chain_view = chain.clone();
        return rewind_consumer(&mut chain_view, consumer, committed_height, tip, batch_max);
    }

    let (mut pending_tip, mut remaining) = match consumer.committed_tip() {
        None => {
            consumer.on_genesis(chain.network())?;
            (
                ConsumerTip {
                    height: 0,
                    block_hash: chain.network().genesis().hash(),
                },
                batch_max - 1,
            )
        }
        Some(tip) => {
            assert!(tip.height <= committed_height);
            (tip, batch_max)
        }
    };

    let mut slice_blocks = 0usize;
    let mut slice_bytes = 0usize;

    'load: loop {
        let start_height = pending_tip.height + 1;
        let end_height = committed_height.min(pending_tip.height.saturating_add(remaining));
        if start_height > end_height {
            break;
        }
        let batch_generation = chain.change_generation();
        let metas = load_block_metas(chain, start_height, end_height)?;
        for (offset, meta) in metas.iter().enumerate() {
            let height = start_height + offset;
            let (block_hash, raw_bytes) = connect_block_with_meta(chain, consumer, height, meta)?;
            pending_tip = ConsumerTip { height, block_hash };
            remaining -= 1;
            slice_blocks += 1;
            slice_bytes = slice_bytes.saturating_add(raw_bytes);

            let has_more = offset + 1 < metas.len();
            if has_more && (slice_blocks >= SLICE_BLOCKS_MAX || slice_bytes >= SLICE_BYTES_MAX) {
                yield_now().await;
                slice_blocks = 0;
                slice_bytes = 0;
                while chain.is_commit_in_flight() {
                    chain.wait_change(chain.change_generation()).await;
                }
                let Some(next_committed_height) = chain.committed_blocks_height() else {
                    return Err(IndexError::new(IndexErrorKind::NoStore));
                };
                if chain.committed_block_hash(pending_tip.height) != Some(pending_tip.block_hash) {
                    return Ok(StepOutcome::Idle);
                }
                committed_height = next_committed_height;
                if chain.change_generation() != batch_generation {
                    continue 'load;
                }
            }
        }
        break;
    }

    if remaining == batch_max {
        return Ok(StepOutcome::Idle);
    }

    chain
        .with_store_mut(|store| consumer.commit(store))
        .ok_or(IndexError::new(IndexErrorKind::NoStore))??;

    assert_eq!(consumer.committed_tip(), Some(pending_tip));
    assert!(pending_tip.height <= committed_height);
    Ok(StepOutcome::Advanced {
        height: pending_tip.height,
    })
}

enum IndexRunnerMode {
    Sync {
        chain: crate::chain::ChainView,
        consumers: Vec<Box<dyn IndexConsumer>>,
    },
    Handle {
        chain: crate::chain::ChainHandle,
        watch: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    },
}

pub struct IndexRunner {
    mode: IndexRunnerMode,
}

impl IndexRunner {
    pub fn open(
        chain: crate::chain::ChainView,
        config: IndexConfig,
    ) -> Result<IndexRunner, IndexError> {
        assert!(config.blockfilterindex || config.txindex);
        let Some(consumers) = chain.with_store(|store| {
            let mut list: Vec<Box<dyn IndexConsumer>> = Vec::new();
            if config.blockfilterindex {
                list.push(Box::new(BlockFilterConsumer::open(store)));
            }
            if config.txindex {
                list.push(Box::new(TxposConsumer::open(store)));
                list.push(Box::new(TxidConsumer::open(store)));
            }
            list
        }) else {
            return Err(IndexError::new(IndexErrorKind::NoStore));
        };
        assert!(!consumers.is_empty());
        Ok(IndexRunner {
            mode: IndexRunnerMode::Sync { chain, consumers },
        })
    }

    #[cfg(test)]
    pub fn with_block_filter(chain: crate::chain::ChainView) -> Result<IndexRunner, IndexError> {
        IndexRunner::open(
            chain,
            IndexConfig {
                blockfilterindex: true,
                txindex: false,
            },
        )
    }

    pub async fn open_handle(
        chain: crate::chain::ChainHandle,
        config: IndexConfig,
    ) -> Result<IndexRunner, IndexError> {
        assert!(config.blockfilterindex || config.txindex);
        match chain.open_indexes(config).await {
            Ok(Ok(())) => {
                let watch = chain.watch_receiver();
                Ok(IndexRunner {
                    mode: IndexRunnerMode::Handle { chain, watch },
                })
            }
            Ok(Err(error)) => Err(error),
            Err(crate::chain::ChainCallError::Closed) => {
                Err(IndexError::new(IndexErrorKind::NoStore))
            }
        }
    }

    pub async fn with_block_filter_handle(
        chain: crate::chain::ChainHandle,
    ) -> Result<IndexRunner, IndexError> {
        IndexRunner::open_handle(
            chain,
            IndexConfig {
                blockfilterindex: true,
                txindex: false,
            },
        )
        .await
    }

    pub async fn run(
        &mut self,
        mut on_commit: impl FnMut(&'static str, usize) -> Result<(), std::io::Error>,
    ) -> Result<std::convert::Infallible, RunError> {
        match &mut self.mode {
            IndexRunnerMode::Sync { chain, consumers } => loop {
                let generation = chain.change_generation();
                let mut any_work = false;
                for consumer in consumers.iter_mut() {
                    match step_consumer_async(chain, consumer.as_mut(), BATCH_BLOCKS_MAX)
                        .await
                        .map_err(RunError::Index)?
                    {
                        StepOutcome::Idle => {}
                        StepOutcome::Advanced { height } | StepOutcome::Rewound { height } => {
                            on_commit(consumer.name(), height).map_err(RunError::Stdout)?;
                            any_work = true;
                        }
                    }
                }
                if any_work {
                    yield_now().await;
                } else {
                    chain.wait_change(generation).await;
                }
            },
            IndexRunnerMode::Handle { chain, watch } => loop {
                let _ = watch.borrow_and_update();
                let commits = match chain.step_indexes(BATCH_BLOCKS_MAX).await {
                    Ok(Ok(commits)) => commits,
                    Ok(Err(error)) => return Err(RunError::Index(error)),
                    Err(crate::chain::ChainCallError::Closed) => {
                        return std::future::pending().await;
                    }
                };
                if commits.is_empty() {
                    if watch.changed().await.is_err() {
                        return std::future::pending().await;
                    }
                } else {
                    for (name, height) in commits {
                        on_commit(name, height).map_err(RunError::Stdout)?;
                    }
                    yield_now().await;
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

        let second_sector = crate::storage::SECTOR_SIZE + 10;
        shared
            .disk()
            .corrupt_bit(crate::storage::FileId::BlockMeta, second_sector, 0);
        let error = super::step_consumer(&view, &mut consumer, 50).unwrap_err();
        assert_eq!(
            error.to_string(),
            "corrupt block metadata while reading heights 1..=49"
        );
        assert_eq!(consumer.effective_tip(), None);
        shared
            .disk()
            .corrupt_bit(crate::storage::FileId::BlockMeta, second_sector, 0);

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

        let view = chain.view();
        let mut txpos = view.with_store(super::TxposConsumer::open).unwrap();
        let mut txid = view.with_store(super::TxidConsumer::open).unwrap();
        assert_eq!(super::IndexConsumer::name(&txpos), "txpos");
        assert_eq!(super::IndexConsumer::name(&txid), "txid");

        assert_eq!(
            super::step_consumer(&view, &mut txpos, 50),
            Ok(super::StepOutcome::Advanced { height: 49 })
        );
        assert_eq!(chain.txpos_height(), Some(49));
        assert_eq!(chain.txid_height(), None);
        assert_eq!(
            chain.read_transaction_by_txid(*cb1_txid.as_byte_array()),
            Ok(None)
        );
        assert_eq!(
            super::step_consumer(&view, &mut txid, 40),
            Ok(super::StepOutcome::Advanced { height: 39 })
        );
        assert_eq!(chain.txid_height(), Some(39));
        chain.flush().unwrap();

        let lagged_disk = shared.disk().reboot();
        let (mut restarted_chain, restarted_shared) = open_sim_chain(lagged_disk);
        assert_eq!(restarted_chain.txpos_height(), Some(49));
        assert_eq!(restarted_chain.txid_height(), Some(39));

        let restarted_view = restarted_chain.view();
        let mut restarted_txpos = restarted_view
            .with_store(super::TxposConsumer::open)
            .unwrap();
        let mut restarted_txid = restarted_view
            .with_store(super::TxidConsumer::open)
            .unwrap();

        let before_catchup = restarted_shared.disk().reboot();
        restarted_shared.disk().clear_trace();
        while super::step_consumer(&restarted_view, &mut restarted_txpos, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        while super::step_consumer(&restarted_view, &mut restarted_txid, 64).unwrap()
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
            genesis_stored.txid_display().to_string(),
            crate::chain::hash_display(bitcoin_hashes::sha256d::Hash::from_byte_array(
                genesis_txid
            ))
            .to_string()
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
            assert!(matches!(
                recovered_chain.txpos_height(),
                Some(49) | Some(105)
            ));
            assert!(matches!(
                recovered_chain.txid_height(),
                Some(39) | Some(103) | Some(105)
            ));
            let recovered_view = recovered_chain.view();
            let mut rec_txpos = recovered_view
                .with_store(super::TxposConsumer::open)
                .unwrap();
            let mut rec_txid = recovered_view
                .with_store(super::TxidConsumer::open)
                .unwrap();
            while super::step_consumer(&recovered_view, &mut rec_txpos, 64).unwrap()
                != super::StepOutcome::Idle
            {}
            while super::step_consumer(&recovered_view, &mut rec_txid, 64).unwrap()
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
                assert!(matches!(
                    recovered_torn.txpos_height(),
                    Some(49) | Some(105)
                ));
                assert!(matches!(
                    recovered_torn.txid_height(),
                    Some(39) | Some(103) | Some(105)
                ));
                let torn_view = recovered_torn.view();
                let mut torn_txpos = torn_view.with_store(super::TxposConsumer::open).unwrap();
                let mut torn_txid = torn_view.with_store(super::TxidConsumer::open).unwrap();
                while super::step_consumer(&torn_view, &mut torn_txpos, 64).unwrap()
                    != super::StepOutcome::Idle
                {}
                while super::step_consumer(&torn_view, &mut torn_txid, 64).unwrap()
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
        let reorg_view = reorg_chain.view();
        let mut reorg_txpos = reorg_view.with_store(super::TxposConsumer::open).unwrap();
        let mut reorg_txid = reorg_view.with_store(super::TxidConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&reorg_view, &mut reorg_txpos, 2),
            Ok(super::StepOutcome::Rewound { height: 103 })
        );
        assert_eq!(
            super::step_consumer(&reorg_view, &mut reorg_txpos, 10),
            Ok(super::StepOutcome::Rewound { height: 102 })
        );
        assert_eq!(
            super::step_consumer(&reorg_view, &mut reorg_txid, 2),
            Ok(super::StepOutcome::Rewound { height: 103 })
        );
        assert_eq!(
            super::step_consumer(&reorg_view, &mut reorg_txid, 10),
            Ok(super::StepOutcome::Rewound { height: 102 })
        );
        assert_eq!(reorg_chain.txpos_height(), Some(102));
        assert_eq!(reorg_chain.txid_height(), Some(102));
        assert_eq!(
            super::step_consumer(&reorg_view, &mut reorg_txpos, 64),
            Ok(super::StepOutcome::Advanced { height: 106 })
        );
        assert_eq!(
            super::step_consumer(&reorg_view, &mut reorg_txid, 64),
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
            let rec_view = rec_chain.view();
            let mut r_txpos = rec_view.with_store(super::TxposConsumer::open).unwrap();
            let mut r_txid = rec_view.with_store(super::TxidConsumer::open).unwrap();
            while super::step_consumer(&rec_view, &mut r_txpos, 64).unwrap()
                != super::StepOutcome::Idle
            {}
            while super::step_consumer(&rec_view, &mut r_txid, 64).unwrap()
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

        let view = chain.view();
        let mut txpos = view.with_store(super::TxposConsumer::open).unwrap();
        assert_eq!(
            super::step_consumer(&view, &mut txpos, 10),
            Ok(super::StepOutcome::Advanced { height: 5 })
        );

        let cb2_txid = cb2.txid();
        let cb2_prefix: [u8; 8] = cb2_txid.as_byte_array()[..8].try_into().unwrap();
        let cb5_txid = cb5.txid();
        let cb5_prefix: [u8; 8] = cb5_txid.as_byte_array()[..8].try_into().unwrap();
        let genesis_txid =
            bitcoin_hashes::sha256d::Hash::from_byte_array(network.genesis().merkle_root);

        view.with_store_mut(|store| {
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

        let candidates = view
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
        assert_eq!(
            super::IndexRunner::open(
                memory_chain.view(),
                super::IndexConfig {
                    blockfilterindex: false,
                    txindex: true,
                },
            )
            .err()
            .map(super::IndexError::kind),
            Some(super::IndexErrorKind::NoStore)
        );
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

            let mut runner = super::IndexRunner::open(
                chain.view(),
                super::IndexConfig {
                    blockfilterindex: true,
                    txindex: true,
                },
            )
            .unwrap();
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
                    if commits.borrow().len() >= 3 {
                        break;
                    }
                    super::yield_now().await;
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
            assert_eq!(chain.filter_height(), Some(1));
            assert_eq!(chain.txpos_height(), Some(1));
            assert_eq!(chain.txid_height(), Some(1));
            assert!(chain.read_transaction_by_txid(cb1_txid).unwrap().is_some());

            shared
                .disk()
                .corrupt_bit(crate::storage::FileId::BlockSegment(0), 82, 0);
            let corrupt_res = chain.read_transaction_by_txid(cb1_txid);
            assert!(
                corrupt_res == Ok(None)
                    || matches!(
                        corrupt_res.err().map(super::IndexError::kind),
                        Some(super::IndexErrorKind::CorruptBlock { height: 1 })
                    )
            );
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
        let rb_view = rb_chain.view();
        let mut txpos_consumer = rb_view.with_store(super::TxposConsumer::open).unwrap();
        let mut txid_consumer = rb_view.with_store(super::TxidConsumer::open).unwrap();

        rb_shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::Interrupted);
        assert!(super::step_consumer(&rb_view, &mut txpos_consumer, 8).is_err());
        rb_shared.disk().clear_fail();
        assert_eq!(
            super::step_consumer(&rb_view, &mut txpos_consumer, 8),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );

        rb_shared
            .disk()
            .set_fail_at(0, std::io::ErrorKind::Interrupted);
        assert!(super::step_consumer(&rb_view, &mut txid_consumer, 8).is_err());
        rb_shared.disk().clear_fail();
        assert_eq!(
            super::step_consumer(&rb_view, &mut txid_consumer, 8),
            Ok(super::StepOutcome::Advanced { height: 1 })
        );
    }

    #[test]
    fn index_runner_yields_mid_batch_and_produces_identical_filters_to_step_consumer() {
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
            let sync_view = sync_chain.view();
            let mut sync_consumer = sync_view
                .with_store(super::BlockFilterConsumer::open)
                .unwrap();
            for height in 0..=20 {
                assert_eq!(
                    super::step_consumer(&sync_view, &mut sync_consumer, 1),
                    Ok(super::StepOutcome::Advanced { height })
                );
            }

            let (mut async_chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
            connect_blocks_on_chain(&mut async_chain, 1, &blocks);
            let mut runner = super::IndexRunner::with_block_filter(async_chain.view()).unwrap();
            let commits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let commits_ref = std::rc::Rc::clone(&commits);
            let polls_before_commit = std::rc::Rc::new(std::cell::Cell::new(0usize));
            let polls_ref = std::rc::Rc::clone(&polls_before_commit);

            let run_future = async move {
                let _ = runner
                    .run(|name, height| {
                        commits_ref.borrow_mut().push((name, height));
                        Ok(())
                    })
                    .await;
            };
            let driver = async {
                loop {
                    if !commits.borrow().is_empty() {
                        break;
                    }
                    polls_ref.set(polls_ref.get() + 1);
                    super::yield_now().await;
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
            assert!(polls_before_commit.get() >= 4);

            for height in 0..=20 {
                assert_eq!(
                    async_chain.read_block_filter(height),
                    sync_chain.read_block_filter(height)
                );
            }
        });
    }

    #[test]
    fn index_runner_waits_on_mid_batch_commit_in_flight_and_rolls_back_on_reorg() {
        use std::future::Future;

        let waker = std::task::Waker::noop();
        let mut ctx = std::task::Context::from_waker(waker);

        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=13 {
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
        connect_blocks_on_chain(&mut chain, 1, &blocks[..12]);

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
        let mut run_pin = std::pin::pin!(run_future);

        assert!(run_pin.as_mut().poll(&mut ctx).is_pending());
        assert!(commits.borrow().is_empty());

        let step = chain
            .prepare_extend(
                crate::fixtures::headers_batch(&[blocks[12].header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let crate::chain::ChainStep::Pending(token, commit) = step else {
            panic!("persistent chain extend must yield a pending commit");
        };
        assert!(chain.view().is_commit_in_flight());
        assert!(run_pin.as_mut().poll(&mut ctx).is_pending());
        assert!(run_pin.as_mut().poll(&mut ctx).is_pending());
        assert!(commits.borrow().is_empty());

        let completed = commit.run();
        chain.finish_header_commit(token, completed).unwrap();
        assert!(!chain.view().is_commit_in_flight());

        for _ in 0..16 {
            let _ = run_pin.as_mut().poll(&mut ctx);
            if !commits.borrow().is_empty() {
                break;
            }
        }
        assert_eq!(commits.borrow().as_slice(), &[("blockfilter", 12)]);
        assert_eq!(chain.filter_height(), Some(12));

        let checked_13 = checked_block(&chain, 13, &blocks[12]);
        chain.connect_blocks(&checked_13, &[]).unwrap();
        chain.flush().unwrap();

        let mut tail_blocks = Vec::new();
        let mut tail_prev = blocks[12].header;
        for height in 14..=24 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = mine_block(tail_prev, cb, Vec::new());
            tail_prev = block.header;
            tail_blocks.push(block);
        }
        connect_blocks_on_chain(&mut chain, 14, &tail_blocks);

        assert!(run_pin.as_mut().poll(&mut ctx).is_pending());
        assert!(run_pin.as_mut().poll(&mut ctx).is_pending());
        assert_eq!(commits.borrow().len(), 1);

        let mut fork_prev = blocks[6].header;
        let mut fork_blocks = Vec::new();
        for height in 8..=25 {
            let cb = make_coinbase(
                height,
                500 + height as u32,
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
            .map(|(offset, block)| checked_block(&chain, 8 + offset, block))
            .collect();
        let (first, rest) = checked_fork.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();
        chain.flush().unwrap();

        for _ in 0..32 {
            let _ = run_pin.as_mut().poll(&mut ctx);
            if commits.borrow().len() >= 3 {
                break;
            }
        }
        assert_eq!(
            commits.borrow().as_slice(),
            &[("blockfilter", 12), ("blockfilter", 7), ("blockfilter", 25),]
        );
        assert_eq!(chain.filter_height(), Some(25));
        assert_eq!(
            chain.read_block_filter(25).unwrap().unwrap().block_hash,
            fork_blocks.last().unwrap().header.hash()
        );
    }

    #[test]
    fn step_consumer_async_rolls_back_cancelled_slices_and_honors_batch_limits() {
        use std::future::Future;

        let waker = std::task::Waker::noop();
        let mut ctx = std::task::Context::from_waker(waker);

        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=10 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51, height as u8],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let view = chain.view();
        let mut consumer = view.with_store(super::BlockFilterConsumer::open).unwrap();

        {
            let mut cancelled =
                std::pin::pin!(super::step_consumer_async(&view, &mut consumer, 10));
            assert!(cancelled.as_mut().poll(&mut ctx).is_pending());
        }
        assert_eq!(consumer.effective_tip(), None);
        assert_eq!(chain.filter_height(), None);

        {
            let mut first = std::pin::pin!(super::step_consumer_async(&view, &mut consumer, 5));
            assert_eq!(
                first.as_mut().poll(&mut ctx),
                std::task::Poll::Ready(Ok(super::StepOutcome::Advanced { height: 4 }))
            );
        }
        {
            let mut cancelled = std::pin::pin!(super::step_consumer_async(&view, &mut consumer, 6));
            assert!(cancelled.as_mut().poll(&mut ctx).is_pending());
        }
        assert_eq!(
            consumer.effective_tip(),
            super::IndexConsumer::committed_tip(&consumer)
        );
        assert_eq!(chain.filter_height(), Some(4));
        let mut second = std::pin::pin!(super::step_consumer_async(&view, &mut consumer, 6));
        assert!(second.as_mut().poll(&mut ctx).is_pending());
        assert_eq!(
            second.as_mut().poll(&mut ctx),
            std::task::Poll::Ready(Ok(super::StepOutcome::Advanced { height: 10 }))
        );
    }

    #[test]
    fn step_consumer_async_yields_on_slice_bytes_max_and_resets_counter() {
        use std::future::Future;

        let waker = std::task::Waker::noop();
        let mut ctx = std::task::Context::from_waker(waker);

        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=4 {
            let script_pubkey = if height <= 2 {
                let mut script = vec![0x6a];
                script.resize(600_000, height as u8);
                script
            } else {
                vec![0x51, height as u8]
            };
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey,
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let view = chain.view();
        let mut consumer = view.with_store(super::BlockFilterConsumer::open).unwrap();
        let genesis_outcome = {
            let mut fut = std::pin::pin!(super::step_consumer_async(&view, &mut consumer, 1));
            match fut.as_mut().poll(&mut ctx) {
                std::task::Poll::Ready(res) => res,
                std::task::Poll::Pending => panic!("genesis-only step must not yield"),
            }
        };
        assert_eq!(
            genesis_outcome,
            Ok(super::StepOutcome::Advanced { height: 0 })
        );

        let mut fut = std::pin::pin!(super::step_consumer_async(&view, &mut consumer, 8));
        assert!(fut.as_mut().poll(&mut ctx).is_pending());
        assert_eq!(
            fut.as_mut().poll(&mut ctx),
            std::task::Poll::Ready(Ok(super::StepOutcome::Advanced { height: 4 }))
        );
    }

    #[test]
    fn step_consumer_async_reloads_metas_on_mid_batch_change_and_caps_remaining() {
        use std::future::Future;

        let waker = std::task::Waker::noop();
        let mut ctx = std::task::Context::from_waker(waker);

        let network = crate::chainparams::Network::Regtest;
        let (mut chain, _) = open_sim_chain(crate::storage::test_support::SimDisk::new());
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=8 {
            let cb = make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51, height as u8],
                }],
            );
            let block = mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        connect_blocks_on_chain(&mut chain, 1, &blocks);

        let view = chain.view();
        let mut consumer = view.with_store(super::BlockFilterConsumer::open).unwrap();
        let genesis_outcome = {
            let mut fut = std::pin::pin!(super::step_consumer_async(&view, &mut consumer, 1));
            match fut.as_mut().poll(&mut ctx) {
                std::task::Poll::Ready(res) => res,
                std::task::Poll::Pending => panic!("genesis-only step must not yield"),
            }
        };
        assert_eq!(
            genesis_outcome,
            Ok(super::StepOutcome::Advanced { height: 0 })
        );

        let mut fut = std::pin::pin!(super::step_consumer_async(&view, &mut consumer, 8));
        assert!(fut.as_mut().poll(&mut ctx).is_pending());

        let mut fork_prev = blocks[3].header;
        let mut fork_blocks = Vec::new();
        for height in 5..=12 {
            let cb = make_coinbase(
                height,
                700 + height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52, height as u8, 0xaa],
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
            .map(|(offset, block)| checked_block(&chain, 5 + offset, block))
            .collect();
        let (first, rest) = checked_fork.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();
        chain.flush().unwrap();

        assert_eq!(
            fut.as_mut().poll(&mut ctx),
            std::task::Poll::Ready(Ok(super::StepOutcome::Advanced { height: 8 }))
        );
        assert_eq!(
            chain.read_block_filter(8).unwrap().unwrap().block_hash,
            fork_blocks[3].header.hash()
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
        let view = chain.view();
        let mut txpos = view.with_store(super::TxposConsumer::open).unwrap();
        let mut txid = view.with_store(super::TxidConsumer::open).unwrap();
        while super::step_consumer(&view, &mut txpos, 64).unwrap() != super::StepOutcome::Idle {}

        shared.disk().clear_trace();
        while super::step_consumer(&view, &mut txid, 64).unwrap() != super::StepOutcome::Idle {}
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
        let crashed_view = crashed_chain.view();
        let mut replay_txid = crashed_view.with_store(super::TxidConsumer::open).unwrap();
        while super::step_consumer(&crashed_view, &mut replay_txid, 64).unwrap()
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
        let reopened_view = reopened_chain.view();
        let mut reopened_txpos = reopened_view
            .with_store(super::TxposConsumer::open)
            .unwrap();
        let mut reopened_txid = reopened_view.with_store(super::TxidConsumer::open).unwrap();
        while super::step_consumer(&reopened_view, &mut reopened_txpos, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        while super::step_consumer(&reopened_view, &mut reopened_txid, 64).unwrap()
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
        while super::step_consumer(&reopened_view, &mut reopened_txpos, 64).unwrap()
            != super::StepOutcome::Idle
        {}

        reopened_shared.disk().clear_trace();
        assert_eq!(
            super::step_consumer(&reopened_view, &mut reopened_txid, 64),
            Ok(super::StepOutcome::Rewound { height: 106 })
        );
        assert_eq!(
            super::step_consumer(&reopened_view, &mut reopened_txid, 64),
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
        while super::step_consumer(&reopened_view, &mut reopened_txpos, 64).unwrap()
            != super::StepOutcome::Idle
        {}
        assert_eq!(
            super::step_consumer(&reopened_view, &mut reopened_txid, 64),
            Ok(super::StepOutcome::Rewound { height: 103 })
        );
        assert_eq!(
            super::step_consumer(&reopened_view, &mut reopened_txid, 64),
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
}

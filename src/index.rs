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

struct PendingFilter {
    block_hash: [u8; 32],
    filter_hash: [u8; 32],
    filter_header: [u8; 32],
    raw_filter: Vec<u8>,
}

enum PendingAction {
    None,
    Append {
        records: Vec<PendingFilter>,
        tip: ConsumerTip,
        tip_filter_header: bitcoin_hashes::sha256d::Hash,
    },
    Rewind {
        target_height: usize,
    },
}

pub(crate) struct BlockFilterConsumer {
    committed_tip: Option<ConsumerTip>,
    committed_filter_header: bitcoin_hashes::sha256d::Hash,
    pending: PendingAction,
}

impl BlockFilterConsumer {
    pub(crate) fn open(store: &crate::storage::HeaderStore) -> BlockFilterConsumer {
        let (committed_tip, committed_filter_header) = match store.filter_tip() {
            Some((height, block_hash, filter_header)) => {
                (Some(ConsumerTip { height, block_hash }), filter_header)
            }
            None => (None, crate::blockfilter::GENESIS_PREV_FILTER_HEADER),
        };
        BlockFilterConsumer {
            committed_tip,
            committed_filter_header,
            pending: PendingAction::None,
        }
    }

    fn effective_tip(&self) -> Option<ConsumerTip> {
        match &self.pending {
            PendingAction::None => self.committed_tip,
            PendingAction::Append { tip, .. } => Some(*tip),
            PendingAction::Rewind { .. } => self.committed_tip,
        }
    }

    fn effective_filter_header(&self) -> bitcoin_hashes::sha256d::Hash {
        match &self.pending {
            PendingAction::None | PendingAction::Rewind { .. } => self.committed_filter_header,
            PendingAction::Append {
                tip_filter_header, ..
            } => *tip_filter_header,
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
        let tip = ConsumerTip { height, block_hash };
        if let PendingAction::Append {
            records,
            tip: pending_tip,
            tip_filter_header,
        } = &mut self.pending
        {
            records.push(pending_filter);
            *pending_tip = tip;
            *tip_filter_header = filter_header;
        } else {
            self.pending = PendingAction::Append {
                records: vec![pending_filter],
                tip,
                tip_filter_header: filter_header,
            };
        }
    }
}

impl IndexConsumer for BlockFilterConsumer {
    fn name(&self) -> &'static str {
        "blockfilter"
    }

    fn committed_tip(&self) -> Option<ConsumerTip> {
        self.committed_tip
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
        let Some(prev) = self.effective_tip() else {
            return Err(IndexError::new(IndexErrorKind::CorruptBlock {
                height: block.height.get(),
            }));
        };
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
        assert!(!matches!(self.pending, PendingAction::Append { .. }));
        let target_height = block.height.get() - 1;
        if let PendingAction::Rewind {
            target_height: current_target,
        } = &mut self.pending
        {
            assert_eq!(*current_target, block.height.get());
            *current_target = target_height;
        } else {
            let Some(tip) = self.committed_tip else {
                return Err(IndexError::new(IndexErrorKind::CorruptFilterMeta {
                    height: block.height.get(),
                }));
            };
            assert_eq!(tip.height, block.height.get());
            assert_eq!(tip.block_hash, block.block_hash);
            self.pending = PendingAction::Rewind { target_height };
        }
        Ok(())
    }

    fn commit(&mut self, store: &mut crate::storage::HeaderStore) -> Result<(), IndexError> {
        let action = std::mem::replace(&mut self.pending, PendingAction::None);
        match action {
            PendingAction::None => Ok(()),
            PendingAction::Append {
                records,
                tip,
                tip_filter_header,
            } => {
                let raw_records: Vec<crate::storage::FilterRecord<'_>> = records
                    .iter()
                    .map(|record| crate::storage::FilterRecord {
                        block_hash: record.block_hash,
                        filter_hash: record.filter_hash,
                        filter_header: record.filter_header,
                        raw_filter: &record.raw_filter,
                    })
                    .collect();
                store.append_filters(&raw_records)?;
                self.committed_tip = Some(tip);
                self.committed_filter_header = tip_filter_header;
                assert_eq!(store.filter_count(), tip.height + 1);
                Ok(())
            }
            PendingAction::Rewind { target_height } => {
                store.truncate_filters_to(target_height + 1)?;
                let Some((height, block_hash, filter_header)) = store.filter_tip() else {
                    return Err(IndexError::new(IndexErrorKind::CorruptFilterMeta {
                        height: target_height,
                    }));
                };
                assert_eq!(height, target_height);
                self.committed_tip = Some(ConsumerTip { height, block_hash });
                self.committed_filter_header = filter_header;
                Ok(())
            }
        }
    }

    fn rollback(&mut self) {
        self.pending = PendingAction::None;
    }
}

pub(crate) fn step_consumer(
    chain: &crate::chain::ChainView,
    consumer: &mut dyn IndexConsumer,
    batch_max: usize,
) -> Result<StepOutcome, IndexError> {
    assert!(batch_max >= 1);
    let Some(committed_height) = chain.committed_blocks_height() else {
        return Err(IndexError::new(IndexErrorKind::NoStore));
    };

    if let Some(tip) = consumer.committed_tip()
        && chain.committed_block_hash(tip.height) != Some(tip.block_hash)
    {
        let mut height = tip.height;
        while let Some(height_nz) = std::num::NonZeroUsize::new(height) {
            let Some(consumer_hash) = chain
                .with_store(|store| consumer.block_hash_at(store, height))
                .ok_or(IndexError::new(IndexErrorKind::NoStore))??
            else {
                consumer.rollback();
                return Err(IndexError::new(IndexErrorKind::CorruptFilterMeta {
                    height,
                }));
            };
            if chain.committed_block_hash(height) == Some(consumer_hash) {
                break;
            }
            if let Err(error) = consumer.on_disconnect(DisconnectedBlock {
                height: height_nz,
                block_hash: consumer_hash,
            }) {
                consumer.rollback();
                return Err(error);
            }
            height -= 1;
        }
        let commit_result = chain
            .with_store_mut(|store| consumer.commit(store))
            .ok_or(IndexError::new(IndexErrorKind::NoStore))?;
        if let Err(error) = commit_result {
            consumer.rollback();
            return Err(error);
        }
        if let Some(new_tip) = consumer.committed_tip() {
            assert_eq!(new_tip.height, height);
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
            if let Err(error) = consumer.on_genesis(chain.network()) {
                consumer.rollback();
                return Err(error);
            }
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
        let Some(height_nz) = std::num::NonZeroUsize::new(height) else {
            consumer.rollback();
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        };
        let Some(expected_hash) = chain.committed_block_hash(height) else {
            consumer.rollback();
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        };
        let read_result = chain
            .with_store(|store| store.read_block_and_undo(height_nz))
            .ok_or(IndexError::new(IndexErrorKind::NoStore))?;
        let (_, raw_block, raw_undo) = match read_result {
            Ok(data) => data,
            Err(crate::storage::ReadBlockError::Io(error)) => {
                consumer.rollback();
                return Err(IndexError::new(IndexErrorKind::Storage(error)));
            }
            Err(crate::storage::ReadBlockError::Corrupt) => {
                consumer.rollback();
                return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
            }
        };
        let mut slice = raw_block.as_slice();
        let Ok(block) = crate::block::Block::decode(&mut slice) else {
            consumer.rollback();
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        };
        if !slice.is_empty() || block.header.hash() != expected_hash {
            consumer.rollback();
            return Err(IndexError::new(IndexErrorKind::CorruptBlock { height }));
        }
        if let Err(error) = consumer.on_connect(&ConnectedBlock {
            height: height_nz,
            block_hash: expected_hash,
            block: &block,
            raw_undo: &raw_undo,
        }) {
            consumer.rollback();
            return Err(error);
        }
        did_work = true;
    }

    if !did_work {
        return Ok(StepOutcome::Idle);
    }

    let commit_result = chain
        .with_store_mut(|store| consumer.commit(store))
        .ok_or(IndexError::new(IndexErrorKind::NoStore))?;
    if let Err(error) = commit_result {
        consumer.rollback();
        return Err(error);
    }

    let new_height = consumer.committed_tip().map_or(0, |tip| tip.height);
    assert!(new_height <= committed_height);
    Ok(StepOutcome::Advanced { height: new_height })
}

pub struct IndexRunner {
    chain: crate::chain::ChainView,
    consumer: Box<dyn IndexConsumer>,
}

impl IndexRunner {
    pub fn with_block_filter(chain: crate::chain::ChainView) -> Result<IndexRunner, IndexError> {
        let Some(consumer) = chain.with_store(BlockFilterConsumer::open) else {
            return Err(IndexError::new(IndexErrorKind::NoStore));
        };
        Ok(IndexRunner {
            chain,
            consumer: Box::new(consumer),
        })
    }

    pub async fn run(
        &mut self,
        mut on_commit: impl FnMut(&'static str, usize) -> Result<(), std::io::Error>,
    ) -> Result<std::convert::Infallible, RunError> {
        loop {
            let generation = self.chain.change_generation();
            match step_consumer(&self.chain, self.consumer.as_mut(), BATCH_BLOCKS_MAX)
                .map_err(RunError::Index)?
            {
                StepOutcome::Idle => {
                    self.chain.wait_change(generation).await;
                }
                StepOutcome::Advanced { height } | StepOutcome::Rewound { height } => {
                    on_commit(self.consumer.name(), height).map_err(RunError::Stdout)?;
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
}

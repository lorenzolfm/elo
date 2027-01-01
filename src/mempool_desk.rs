type Hash = crate::mempool::Hash;

type Reply<T> = tokio::sync::oneshot::Sender<T>;

pub(crate) type Served = Vec<(crate::protocol::TxEntry, Option<Vec<u8>>)>;

pub(crate) type Tests = Vec<Result<crate::mempool_accept::Tested, crate::mempool_accept::Reject>>;

const ANNOUNCEMENTS_MAX: usize = 4_096;

const MEMPOOL_WIPES_MAX: usize = 64;

const _: () = assert!(MEMPOOL_WIPES_MAX >= 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoinView {
    Chain,
    ChainAndMempool,
    ChainAndMempoolWithSpent,
}

impl CoinView {
    fn has_mempool(self) -> bool {
        match self {
            CoinView::Chain => false,
            CoinView::ChainAndMempool | CoinView::ChainAndMempoolWithSpent => true,
        }
    }

    fn hides_spent(self) -> bool {
        match self {
            CoinView::ChainAndMempool => true,
            CoinView::Chain | CoinView::ChainAndMempoolWithSpent => false,
        }
    }
}

pub(crate) const MEMPOOL_COIN_HEIGHT: u32 = 0x7fff_ffff;

pub(crate) const UNSPENT_BATCH_MAX: usize = 15;

const _: () = assert!(MEMPOOL_COIN_HEIGHT == crate::undo::COIN_HEIGHT_MAX);
const _: () = assert!(UNSPENT_BATCH_MAX == 15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnspentStatus {
    Mempool,
    Confirmed {
        height: std::num::NonZeroU32,
        confirmations: std::num::NonZeroUsize,
        is_coinbase: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnspentCoinHeight {
    Confirmed(std::num::NonZeroU32),
    Mempool,
}

impl UnspentCoinHeight {
    pub(crate) const fn wire_height(self) -> u32 {
        match self {
            UnspentCoinHeight::Confirmed(height) => height.get(),
            UnspentCoinHeight::Mempool => MEMPOOL_COIN_HEIGHT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnspentOutput {
    pub(crate) best_block: Hash,
    pub(crate) status: UnspentStatus,
    pub(crate) value: crate::transaction::Amount,
    pub(crate) script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnspentBatchCoin {
    pub(crate) height: UnspentCoinHeight,
    pub(crate) value: crate::transaction::Amount,
    pub(crate) script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnspentBatch {
    pub(crate) chain_height: usize,
    pub(crate) chain_tip_hash: Hash,
    pub(crate) coins: Vec<Option<UnspentBatchCoin>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawWithCoins {
    pub(crate) raw: Vec<u8>,
    pub(crate) fee: crate::transaction::Amount,
    pub(crate) coins: Vec<crate::mempool::Coin>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MempoolRelatives {
    Txids(Vec<Hash>),
    Entries(Vec<crate::mempool::EntryInfo>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockTemplateError {
    UnsettledReorg,
    Mempool(crate::mempool::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImportError {
    InitialBlockDownload,
    Storage(crate::storage::StorageError),
}

pub(crate) enum MempoolCommand {
    Accept {
        transaction: Box<crate::transaction::Transaction>,
        clock: u64,
        reply: Reply<Result<(), crate::mempool_accept::Error>>,
    },
    Send {
        transaction: Box<crate::transaction::Transaction>,
        sat_per_kvb_max: u64,
        clock: u64,
        reply: Reply<Result<crate::mempool_accept::Sent, crate::mempool_accept::SendError>>,
    },
    SubmitPackage {
        transactions: Vec<crate::transaction::Transaction>,
        sat_per_kvb_max: u64,
        mark_unbroadcast: bool,
        clock: u64,
        reply: Reply<Result<crate::mempool_accept::PackageResult, crate::mempool_accept::Fault>>,
    },
    Test {
        transactions: Vec<crate::transaction::Transaction>,
        clock: u64,
        reply: Reply<Result<Tests, crate::mempool_accept::Fault>>,
    },
    Info {
        clock: u64,
        reply: Reply<crate::mempool::Info>,
    },
    Txids {
        reply: Reply<Result<Vec<Hash>, crate::mempool::Error>>,
    },
    TxidsWithSequence {
        reply: Reply<Result<(Vec<Hash>, std::num::NonZeroU64), crate::mempool::Error>>,
    },
    Entry {
        txid: Hash,
        reply: Reply<Result<Option<crate::mempool::EntryInfo>, crate::mempool::Error>>,
    },
    Entries {
        reply: Reply<Result<Vec<crate::mempool::EntryInfo>, crate::mempool::Error>>,
    },
    Ancestors {
        txid: Hash,
        verbose: bool,
        reply: Reply<Result<Option<MempoolRelatives>, crate::mempool::Error>>,
    },
    Descendants {
        txid: Hash,
        verbose: bool,
        reply: Reply<Result<Option<MempoolRelatives>, crate::mempool::Error>>,
    },
    Cluster {
        txid: Hash,
        reply: Reply<Result<Option<crate::mempool::ClusterInfo>, crate::mempool::Error>>,
    },
    FeerateDiagram {
        reply: Reply<Result<Vec<crate::mempool::DiagramPoint>, crate::mempool::Error>>,
    },
    SpendingPrevouts {
        outpoints: Vec<crate::transaction::OutPoint>,
        reply: Reply<Vec<crate::mempool::SpendingPrevout>>,
    },
    Raw {
        txid: Hash,
        reply: Reply<Option<Vec<u8>>>,
    },
    RawWithCoins {
        txid: Hash,
        reply: Reply<Result<Option<RawWithCoins>, crate::chain::ReadUtxoError>>,
    },
    EstimateFee {
        target: usize,
        mode: crate::fee_estimator::Mode,
        clock: u64,
        reply: Reply<crate::fee_estimator::Estimate>,
    },
    FindUnknown {
        hashes: Vec<crate::protocol::TxHash>,
        reply: Reply<Vec<crate::protocol::TxHash>>,
    },
    Serve {
        entries: Vec<crate::protocol::TxEntry>,
        reply: Reply<Served>,
    },
    FindUnbroadcast {
        reply: Reply<Vec<crate::tx_relay::Announcement>>,
    },
    Unspent {
        outpoint: crate::transaction::NonNullOutPoint,
        view: CoinView,
        reply: Reply<Result<Option<UnspentOutput>, crate::chain::ReadUtxoError>>,
    },
    UnspentBatch {
        outpoints: Vec<crate::transaction::OutPoint>,
        view: CoinView,
        reply: Reply<Result<UnspentBatch, crate::chain::ReadUtxoError>>,
    },
    Snapshot {
        reply: Reply<Result<Vec<crate::mempool_persist::SavedEntry>, crate::mempool::Error>>,
    },
    Import {
        entries: Vec<crate::mempool_persist::SavedEntry>,
        clock: u64,
        options: crate::mempool_accept::ImportOptions,
        reply: Reply<Result<crate::mempool_persist::ReloadReport, ImportError>>,
    },
    ScriptHash {
        script_hash: crate::mempool::ScriptHash,
        reply: Reply<Vec<crate::mempool::ScriptHashTx>>,
    },
    OutpointStatus {
        outpoint: crate::transaction::OutPoint,
        reply: Reply<crate::mempool::MempoolOutpointStatus>,
    },
    Recent {
        reply: Reply<Vec<crate::mempool::RecentTx>>,
    },
    FeeHistogram {
        reply: Reply<Vec<(u64, usize)>>,
    },
    FeeEstimatorSnapshot {
        reply: Reply<crate::fee_estimator::SavedFeeEstimator>,
    },
    MatchCompactShortIds {
        keys: (u64, u64),
        short_ids: Vec<crate::protocol::ShortTxId>,
        reply: Reply<crate::compact_block::MempoolMatchOutcome>,
    },
    Prioritise {
        txid: Hash,
        fee_delta: i64,
        reply: Reply<Result<(), crate::mempool::PrioritiseError>>,
    },
    Prioritised {
        reply: Reply<Vec<crate::mempool::PrioritisedTransaction>>,
    },
}

pub(crate) fn announcements() -> tokio::sync::broadcast::Sender<crate::tx_relay::Announcement> {
    tokio::sync::broadcast::Sender::new(ANNOUNCEMENTS_MAX)
}

pub(crate) fn mempool_wipes() -> tokio::sync::broadcast::Sender<crate::mempool_follow::Wipe> {
    tokio::sync::broadcast::Sender::new(MEMPOOL_WIPES_MAX)
}

pub(crate) struct MempoolDesk {
    mempool: crate::mempool::Mempool,
    follower: crate::mempool_follow::MempoolFollower,
    announcements: tokio::sync::broadcast::Sender<crate::tx_relay::Announcement>,
}

impl MempoolDesk {
    pub(crate) fn new(
        mempool: crate::mempool::Mempool,
        chain: &mut crate::chain::ChainInner,
        announcements: tokio::sync::broadcast::Sender<crate::tx_relay::Announcement>,
    ) -> MempoolDesk {
        assert!(!mempool.has_pending_sequence_events());
        MempoolDesk {
            mempool,
            follower: crate::mempool_follow::MempoolFollower::new(chain),
            announcements,
        }
    }

    pub(crate) fn follow(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        clock: u64,
    ) -> Option<crate::mempool_follow::Wipe> {
        let wipe = self.follower.follow(chain, &mut self.mempool, clock);
        self.publish_zmq_sequence_events(chain);
        assert!(!self.mempool.has_pending_sequence_events());
        wipe
    }

    fn publish_zmq_sequence_events(&mut self, chain: &mut crate::chain::ChainInner) {
        let events = self.mempool.take_sequence_events();
        assert!(!self.mempool.has_pending_sequence_events());
        chain.publish_zmq_mempool_events(&events);
    }

    pub(crate) fn on_snapshot_loaded(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        clock: u64,
    ) -> Option<crate::mempool_follow::Wipe> {
        self.follower
            .reset_to_chain(chain, &mut self.mempool, clock)
    }

    pub(crate) fn block_template(
        &mut self,
        height: usize,
        prev_median_time_past: u64,
    ) -> Result<crate::mempool::TemplateSelection, BlockTemplateError> {
        if self.follower.has_unsettled_reorg() {
            return Err(BlockTemplateError::UnsettledReorg);
        }
        self.mempool
            .block_template(height, prev_median_time_past)
            .map_err(BlockTemplateError::Mempool)
    }

    fn announcement_of(&self, entry: &crate::mempool::Entry) -> crate::tx_relay::Announcement {
        let mut single_parent: Option<&crate::mempool::Entry> = None;
        for input in entry.transaction.checked().inputs() {
            let prev = input.previous_output().outpoint().txid;
            if let Some(parent) = self.mempool.get(prev) {
                match single_parent {
                    None => single_parent = Some(parent),
                    Some(existing) if existing.transaction.txid() == prev => {}
                    Some(_) => return crate::tx_relay::Announcement::of(entry),
                }
            }
        }
        let Some(parent_entry) = single_parent else {
            return crate::tx_relay::Announcement::of(entry);
        };
        assert_ne!(parent_entry.transaction.txid(), entry.transaction.txid());
        assert!(parent_entry.virtual_size() > 0);
        let parent_has_mempool_parent = parent_entry.transaction.checked().inputs().any(|input| {
            self.mempool
                .get(input.previous_output().outpoint().txid)
                .is_some()
        });
        if parent_has_mempool_parent
            || parent_entry
                .transaction
                .weight()
                .saturating_add(entry.transaction.weight())
                > crate::mempool_accept::PACKAGE_WEIGHT_MAX
        {
            return crate::tx_relay::Announcement::of(entry);
        }
        crate::tx_relay::Announcement::with_package_parent(
            entry,
            crate::tx_relay::PackageParent {
                txid: parent_entry.transaction.txid(),
                wtxid: parent_entry.transaction.wtxid(),
                fee_sats: parent_entry.fee.satoshis(),
                virtual_size: parent_entry.virtual_size(),
            },
        )
    }

    fn announce_entry(&self, entry: &crate::mempool::Entry) {
        let _ = self.announcements.send(self.announcement_of(entry));
    }

    fn notify_accepted(&self, txid: Hash, chain: &mut crate::chain::ChainInner) {
        let entry = self
            .mempool
            .get(txid)
            .expect("accepted transaction is in mempool");
        assert_eq!(entry.transaction.txid(), txid);
        self.announce_entry(entry);
        chain.publish_zmq_transaction(&entry.transaction);
    }

    fn find(&self, hash: crate::protocol::TxHash) -> Option<&crate::mempool::Entry> {
        match hash {
            crate::protocol::TxHash::Txid(txid) => self.mempool.get(txid),
            crate::protocol::TxHash::Wtxid(wtxid) => self.mempool.get_by_wtxid(wtxid),
        }
    }

    fn is_known(&self, hash: crate::protocol::TxHash) -> bool {
        let (crate::protocol::TxHash::Txid(id) | crate::protocol::TxHash::Wtxid(id)) = hash;
        self.find(hash).is_some() || self.follower.is_confirmed(&id)
    }

    fn serve(
        &mut self,
        entry: crate::protocol::TxEntry,
    ) -> (crate::protocol::TxEntry, Option<Vec<u8>>) {
        let found = self.find(entry.hash()).map(|found| {
            let transaction = &found.transaction;
            (transaction.txid(), transaction.encoded(entry.encoding()))
        });
        let Some((txid, bytes)) = found else {
            return (entry, None);
        };
        self.mempool.mark_broadcast(txid);
        (entry, Some(bytes))
    }

    pub(crate) fn run(&mut self, command: MempoolCommand, chain: &mut crate::chain::ChainInner) {
        match command {
            MempoolCommand::Accept {
                transaction,
                clock,
                reply,
            } => {
                let txid = transaction.txid();
                let result = self.mempool.accept(chain, *transaction, clock);
                if result.is_ok() {
                    self.notify_accepted(txid, chain);
                }
                self.publish_zmq_sequence_events(chain);
                let _ = reply.send(result);
            }
            MempoolCommand::Send {
                transaction,
                sat_per_kvb_max,
                clock,
                reply,
            } => {
                let txid = transaction.txid();
                let result = self
                    .mempool
                    .send(chain, *transaction, sat_per_kvb_max, clock);
                match result {
                    Ok(crate::mempool_accept::Sent::Accepted) => {
                        self.notify_accepted(txid, chain);
                    }
                    Ok(crate::mempool_accept::Sent::AlreadyInMempool) => {
                        let entry = self
                            .mempool
                            .get(txid)
                            .expect("already-in-mempool transaction is in mempool");
                        assert_eq!(entry.transaction.txid(), txid);
                        self.announce_entry(entry);
                    }
                    Err(_) => {}
                }
                self.publish_zmq_sequence_events(chain);
                let _ = reply.send(result);
            }
            MempoolCommand::SubmitPackage {
                transactions,
                sat_per_kvb_max,
                mark_unbroadcast,
                clock,
                reply,
            } => {
                let result =
                    self.mempool
                        .accept_package(chain, transactions, sat_per_kvb_max, clock);
                if let Ok(package) = &result {
                    let accepted = package.accepted_txids();
                    assert!(accepted.len() <= crate::mempool_accept::PACKAGE_COUNT_MAX);
                    for &txid in accepted {
                        if self.mempool.get(txid).is_some() {
                            if mark_unbroadcast {
                                self.mempool.mark_unbroadcast(txid);
                            }
                            self.notify_accepted(txid, chain);
                        }
                    }
                }
                self.publish_zmq_sequence_events(chain);
                let _ = reply.send(result);
            }
            MempoolCommand::Test {
                transactions,
                clock,
                reply,
            } => {
                let _ = reply.send(self.mempool.test_accept(chain, transactions, clock));
            }
            MempoolCommand::Info { clock, reply } => {
                let _ = reply.send(self.mempool.info(clock));
            }
            MempoolCommand::Txids { reply } => {
                let _ = reply.send(self.mempool.txids_best_first());
            }
            MempoolCommand::TxidsWithSequence { reply } => {
                let sequence = self.mempool.sequence();
                let _ = reply.send(
                    self.mempool
                        .txids_best_first()
                        .map(|txids| (txids, sequence)),
                );
            }
            MempoolCommand::Entry { txid, reply } => {
                let _ = reply.send(self.mempool.describe(txid));
            }
            MempoolCommand::Entries { reply } => {
                let _ = reply.send(self.entries());
            }
            MempoolCommand::Ancestors {
                txid,
                verbose,
                reply,
            } => {
                let result = if verbose {
                    self.mempool
                        .ancestor_entries(txid)
                        .map(|entries| entries.map(MempoolRelatives::Entries))
                } else {
                    self.mempool
                        .ancestor_txids(txid)
                        .map(|txids| txids.map(MempoolRelatives::Txids))
                };
                let _ = reply.send(result);
            }
            MempoolCommand::Descendants {
                txid,
                verbose,
                reply,
            } => {
                let result = if verbose {
                    self.mempool
                        .descendant_entries(txid)
                        .map(|entries| entries.map(MempoolRelatives::Entries))
                } else {
                    self.mempool
                        .descendant_txids(txid)
                        .map(|txids| txids.map(MempoolRelatives::Txids))
                };
                let _ = reply.send(result);
            }
            MempoolCommand::Cluster { txid, reply } => {
                let _ = reply.send(self.mempool.cluster(txid));
            }
            MempoolCommand::FeerateDiagram { reply } => {
                let _ = reply.send(self.mempool.feerate_diagram());
            }
            MempoolCommand::SpendingPrevouts { outpoints, reply } => {
                let _ = reply.send(self.mempool.spending_prevouts(outpoints));
            }
            MempoolCommand::Raw { txid, reply } => {
                let raw = self.mempool.get(txid).map(|entry| {
                    entry
                        .transaction
                        .encoded(crate::protocol::TxEncoding::Witness)
                });
                let _ = reply.send(raw);
            }
            MempoolCommand::RawWithCoins { txid, reply } => {
                let _ = reply.send(self.raw_with_coins(txid, chain));
            }
            MempoolCommand::EstimateFee {
                target,
                mode,
                clock,
                reply,
            } => {
                let _ = reply.send(self.mempool.estimate_fee(target, mode, clock));
            }
            MempoolCommand::FindUnknown { mut hashes, reply } => {
                hashes.retain(|&hash| !self.is_known(hash));
                let _ = reply.send(hashes);
            }
            MempoolCommand::Serve { entries, reply } => {
                let served = entries.into_iter().map(|entry| self.serve(entry)).collect();
                let _ = reply.send(served);
            }
            MempoolCommand::FindUnbroadcast { reply } => {
                let unbroadcast = self
                    .mempool
                    .unbroadcast()
                    .take(crate::p2p_bounds::TX_ANNOUNCE_QUEUE_MAX)
                    .map(|entry| self.announcement_of(entry))
                    .collect();
                let _ = reply.send(unbroadcast);
            }
            MempoolCommand::Unspent {
                outpoint,
                view,
                reply,
            } => {
                let _ = reply.send(self.unspent(outpoint, view, chain));
            }
            MempoolCommand::UnspentBatch {
                outpoints,
                view,
                reply,
            } => {
                let _ = reply.send(self.unspent_batch(&outpoints, view, chain));
            }
            MempoolCommand::Snapshot { reply } => {
                let _ = reply.send(self.mempool.snapshot_for_persist());
            }
            MempoolCommand::Import {
                entries,
                clock,
                options,
                reply,
            } => {
                assert!(entries.len() <= crate::mempool_persist::ENTRIES_MAX);
                if chain.snapshot().is_initial_download(clock) {
                    let _ = reply.send(Err(ImportError::InitialBlockDownload));
                } else {
                    let (accepted_txids, reply_result) =
                        match self.mempool.import(chain, entries, clock, options) {
                            Ok(imported) => (imported.accepted_txids, Ok(imported.report)),
                            Err(failed) => (
                                failed.accepted_txids,
                                Err(ImportError::Storage(failed.error)),
                            ),
                        };
                    assert!(accepted_txids.len() <= crate::mempool_persist::ENTRIES_MAX);
                    for txid in accepted_txids {
                        if let Some(entry) = self.mempool.get(txid) {
                            if options.broadcast_transactions {
                                self.announce_entry(entry);
                            }
                            chain.publish_zmq_transaction(&entry.transaction);
                        }
                    }
                    self.publish_zmq_sequence_events(chain);
                    let _ = reply.send(reply_result);
                }
            }
            MempoolCommand::ScriptHash { script_hash, reply } => {
                let _ = reply.send(self.mempool.script_hash_txs(script_hash));
            }
            MempoolCommand::OutpointStatus { outpoint, reply } => {
                let _ = reply.send(self.mempool.outpoint_status(outpoint));
            }
            MempoolCommand::Recent { reply } => {
                let _ = reply.send(self.mempool.recent_txs());
            }
            MempoolCommand::FeeHistogram { reply } => {
                let _ = reply.send(self.mempool.fee_histogram_entries());
            }
            MempoolCommand::FeeEstimatorSnapshot { reply } => {
                let _ = reply.send(self.mempool.fee_estimator_snapshot());
            }
            MempoolCommand::MatchCompactShortIds {
                keys,
                short_ids,
                reply,
            } => {
                let _ = reply.send(self.match_compact_short_ids(keys, &short_ids));
            }
            MempoolCommand::Prioritise {
                txid,
                fee_delta,
                reply,
            } => {
                let _ = reply.send(self.mempool.prioritise_transaction(txid, fee_delta));
            }
            MempoolCommand::Prioritised { reply } => {
                let _ = reply.send(self.mempool.prioritised_transactions());
            }
        }
        assert!(!self.mempool.has_pending_sequence_events());
    }

    fn match_compact_short_ids(
        &self,
        keys: (u64, u64),
        short_ids: &[crate::protocol::ShortTxId],
    ) -> crate::compact_block::MempoolMatchOutcome {
        assert!(short_ids.len() <= crate::p2p_bounds::COMPACT_BLOCK_SHORT_IDS_MAX);
        if short_ids.is_empty() {
            return crate::compact_block::MempoolMatchOutcome::Matched(Vec::new());
        }
        let mut wanted: std::collections::HashMap<crate::protocol::ShortTxId, bool> =
            std::collections::HashMap::with_capacity(short_ids.len());
        for &short_id in short_ids {
            wanted.entry(short_id).or_insert(false);
        }
        let mut matches = Vec::new();
        let mut matched_weight: usize = 0;
        let mut matched_bytes: usize = 0;
        for entry in self.mempool.entries() {
            let wtxid = entry.transaction.wtxid();
            let short_id = crate::compact_block::short_tx_id(keys, wtxid);
            let Some(seen) = wanted.get_mut(&short_id) else {
                continue;
            };
            if *seen {
                return crate::compact_block::MempoolMatchOutcome::Collision;
            }
            let Some(next_weight) = matched_weight.checked_add(entry.transaction.weight()) else {
                return crate::compact_block::MempoolMatchOutcome::Oversized;
            };
            if next_weight > crate::transaction::BLOCK_WEIGHT_MAX {
                return crate::compact_block::MempoolMatchOutcome::Oversized;
            }
            let raw = entry
                .transaction
                .encoded(crate::protocol::TxEncoding::Witness);
            let Some(next_bytes) = matched_bytes.checked_add(raw.len()) else {
                return crate::compact_block::MempoolMatchOutcome::Oversized;
            };
            if next_bytes > crate::p2p_bounds::COMPACT_BLOCK_BODY_BYTES_MAX {
                return crate::compact_block::MempoolMatchOutcome::Oversized;
            }
            *seen = true;
            matched_weight = next_weight;
            matched_bytes = next_bytes;
            matches.push(crate::compact_block::MempoolMatch {
                short_id,
                wtxid,
                raw,
            });
        }
        assert!(matches.len() <= wanted.len());
        assert!(matched_bytes <= crate::p2p_bounds::COMPACT_BLOCK_BODY_BYTES_MAX);
        crate::compact_block::MempoolMatchOutcome::Matched(matches)
    }

    fn unspent(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
        view: CoinView,
        chain: &crate::chain::ChainInner,
    ) -> Result<Option<UnspentOutput>, crate::chain::ReadUtxoError> {
        let best_height = chain.connected_height();
        let best_block = chain.header_hash_at(best_height);
        if view.has_mempool() {
            let crate::transaction::OutPoint { txid, vout } = outpoint.outpoint();
            if view.hides_spent() && self.mempool.is_spent(outpoint) {
                return Ok(None);
            }
            if let Some(entry) = self.mempool.get(txid) {
                let outputs = entry.transaction.checked().outputs();
                let output = usize::try_from(vout)
                    .ok()
                    .and_then(|vout| outputs.iter().nth(vout));
                return Ok(output.map(|output| UnspentOutput {
                    best_block,
                    status: UnspentStatus::Mempool,
                    value: output.value(),
                    script_pubkey: output.script_pubkey().to_vec(),
                }));
            }
        }
        let Some(coin) = chain.unspent_coin(outpoint)? else {
            return Ok(None);
        };
        const { assert!(u32::BITS <= usize::BITS) };
        let height = coin.height();
        let coin_height = usize::try_from(height.get()).expect("u32 fits in usize");
        assert!(coin_height <= best_height);
        let confirmations = std::num::NonZeroUsize::new(best_height - coin_height + 1)
            .expect("confirmed coin has at least one confirmation");
        Ok(Some(UnspentOutput {
            best_block,
            status: UnspentStatus::Confirmed {
                height,
                confirmations,
                is_coinbase: coin.is_coinbase(),
            },
            value: coin.value(),
            script_pubkey: coin.script_pubkey().as_slice().to_vec(),
        }))
    }

    fn unspent_batch(
        &self,
        outpoints: &[crate::transaction::OutPoint],
        view: CoinView,
        chain: &crate::chain::ChainInner,
    ) -> Result<UnspentBatch, crate::chain::ReadUtxoError> {
        assert!(!outpoints.is_empty());
        assert!(outpoints.len() <= UNSPENT_BATCH_MAX);
        let chain_height = chain.connected_height();
        let chain_tip_hash = chain.header_hash_at(chain_height);
        let mut coins = Vec::with_capacity(outpoints.len());
        for &raw_outpoint in outpoints {
            let Some(outpoint) = crate::transaction::NonNullOutPoint::new(raw_outpoint) else {
                coins.push(None);
                continue;
            };
            if view.has_mempool() {
                if view.hides_spent() && self.mempool.is_spent(outpoint) {
                    coins.push(None);
                    continue;
                }
                if let Some(entry) = self.mempool.get(raw_outpoint.txid) {
                    let outputs = entry.transaction.checked().outputs();
                    let found = usize::try_from(raw_outpoint.vout)
                        .ok()
                        .and_then(|vout| outputs.iter().nth(vout))
                        .map(|output| UnspentBatchCoin {
                            height: UnspentCoinHeight::Mempool,
                            value: output.value(),
                            script_pubkey: output.script_pubkey().to_vec(),
                        });
                    coins.push(found);
                    continue;
                }
            }
            let found = chain.unspent_coin(outpoint)?.map(|coin| {
                const { assert!(u32::BITS <= usize::BITS) };
                let coin_height = coin.height();
                let coin_height_usize =
                    usize::try_from(coin_height.get()).expect("u32 fits in usize");
                assert!(coin_height_usize <= chain_height);
                UnspentBatchCoin {
                    height: UnspentCoinHeight::Confirmed(coin_height),
                    value: coin.value(),
                    script_pubkey: coin.script_pubkey().as_slice().to_vec(),
                }
            });
            coins.push(found);
        }
        assert_eq!(coins.len(), outpoints.len());
        Ok(UnspentBatch {
            chain_height,
            chain_tip_hash,
            coins,
        })
    }

    fn raw_with_coins(
        &self,
        txid: Hash,
        chain: &crate::chain::ChainInner,
    ) -> Result<Option<RawWithCoins>, crate::chain::ReadUtxoError> {
        let Some(entry) = self.mempool.get(txid) else {
            return Ok(None);
        };
        let unconfirmed = |outpoint| self.mempool.unconfirmed_coin(outpoint);
        let transaction = entry.transaction.checked();
        let coins = crate::mempool_accept::find_coins(unconfirmed, chain, transaction)?
            .ok_or(crate::chain::ReadUtxoError::MissingDuringReorg)?;
        Ok(Some(RawWithCoins {
            raw: entry
                .transaction
                .encoded(crate::protocol::TxEncoding::Witness),
            fee: entry.fee,
            coins,
        }))
    }

    fn entries(&mut self) -> Result<Vec<crate::mempool::EntryInfo>, crate::mempool::Error> {
        let txids = self.mempool.txids_best_first()?;
        let mut entries = Vec::with_capacity(txids.len());
        for txid in txids {
            entries.extend(self.mempool.describe(txid)?);
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::{ImportError, MempoolCommand, MempoolDesk, announcements};

    const IBD_TIP_AGE_SECONDS_MAX: u64 = 24 * 60 * 60;

    fn sample_entry() -> crate::mempool_persist::SavedEntry {
        let (_, hex) = crate::fixtures::mempool_accept::CONFIRMED[0];
        let coin = crate::transaction::OutPoint {
            txid: crate::fixtures::transaction(hex).txid(),
            vout: 0,
        };
        let witness = crate::mempool_accept::support::witness(&[vec![
            crate::mempool_accept::support::OP_TRUE,
        ]]);
        let transaction = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: coin,
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness,
            }],
            vec![crate::transaction::TxOut {
                value: 9_999_000,
                script_pubkey: crate::mempool_accept::support::witness_script_hash(&[
                    crate::mempool_accept::support::OP_TRUE,
                ]),
            }],
            0,
        )
        .unwrap();
        crate::mempool_persist::SavedEntry {
            transaction,
            time: 1,
            unbroadcast: true,
        }
    }

    #[test]
    fn import_command_rejects_during_ibd_without_mutating_mempool_or_announcing() {
        let mut chain = crate::mempool_accept::support::core_chain();
        let tip_time = u64::from(
            crate::chainparams::Network::Regtest.genesis().time
                + crate::fixtures::mempool_accept::TIP_HEIGHT
                    * crate::fixtures::mempool_accept::BLOCK_SECONDS,
        );
        let ibd_clock = tip_time + IBD_TIP_AGE_SECONDS_MAX + 1;
        let synced_clock = tip_time + IBD_TIP_AGE_SECONDS_MAX;
        assert!(chain.snapshot().is_initial_download(ibd_clock));
        assert!(!chain.snapshot().is_initial_download(synced_clock));

        let announce_tx = announcements();
        let mut announce_rx = announce_tx.subscribe();
        let mut desk = MempoolDesk::new(
            crate::mempool::Mempool::new(std::num::NonZeroUsize::new(1 << 20).unwrap(), 0),
            &mut chain,
            announce_tx,
        );
        let entry = sample_entry();
        let txid = entry.transaction.txid();
        let options = crate::mempool_accept::ImportOptions {
            use_current_time: true,
            apply_unbroadcast_set: true,
            broadcast_transactions: true,
        };

        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        desk.run(
            MempoolCommand::Import {
                entries: vec![entry.clone()],
                clock: ibd_clock,
                options,
                reply: reply_tx,
            },
            &mut chain,
        );
        assert_eq!(
            reply_rx.blocking_recv().unwrap(),
            Err(ImportError::InitialBlockDownload)
        );
        assert!(desk.mempool.get(txid).is_none());
        assert!(desk.mempool.entries().next().is_none());
        assert!(announce_rx.try_recv().is_err());

        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        desk.run(
            MempoolCommand::Import {
                entries: vec![entry],
                clock: synced_clock,
                options,
                reply: reply_tx,
            },
            &mut chain,
        );
        let report = reply_rx.blocking_recv().unwrap().unwrap();
        assert_eq!(report.loaded, 1);
        assert!(desk.mempool.get(txid).is_some());
        assert_eq!(announce_rx.try_recv().unwrap().txid, txid);
        assert!(announce_rx.try_recv().is_err());
    }
}

use crate::serialize::Encode;

const SIPHASH_KEY_INPUT_BYTES: usize = crate::block::BLOCK_HEADER_SIZE + size_of::<u64>();

const _: () = assert!(SIPHASH_KEY_INPUT_BYTES == 88);

pub(crate) fn siphash_keys(header: &crate::block::BlockHeader, nonce: u64) -> (u64, u64) {
    let mut input = [0u8; SIPHASH_KEY_INPUT_BYTES];
    input[..crate::block::BLOCK_HEADER_SIZE].copy_from_slice(&header.to_bytes());
    input[crate::block::BLOCK_HEADER_SIZE..].copy_from_slice(&nonce.to_le_bytes());
    let digest = bitcoin_hashes::sha256::Hash::hash(&input);
    let bytes = digest.as_byte_array();
    let k0 = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let k1 = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    (k0, k1)
}

pub(crate) fn short_tx_id(
    keys: (u64, u64),
    wtxid: bitcoin_hashes::sha256d::Hash,
) -> crate::protocol::ShortTxId {
    let hash = bitcoin_hashes::siphash24::Hash::hash_to_u64_with_keys(
        keys.0,
        keys.1,
        wtxid.as_byte_array(),
    );
    crate::protocol::ShortTxId::from_siphash(hash)
}

pub(crate) fn build_compact_block(
    block: &crate::block::Block,
    nonce: u64,
) -> Result<crate::protocol::CmpctBlock, crate::protocol::CmpctBlockError> {
    let transactions = block
        .transactions
        .as_ref()
        .ok_or(crate::protocol::CmpctBlockError::EmptyBlock)?;
    let total_txs = transactions.len();
    assert!(total_txs >= 1);
    if crate::p2p_bounds::check_compact_block_txn_count(total_txs).is_err() {
        return Err(crate::protocol::CmpctBlockError::TooManyTransactions(
            total_txs,
        ));
    }
    assert!(total_txs <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
    let keys = siphash_keys(&block.header, nonce);
    let mut short_ids = Vec::with_capacity(transactions.rest.len());
    for tx in &transactions.rest {
        short_ids.push(short_tx_id(keys, tx.wtxid()));
    }
    assert_eq!(short_ids.len(), transactions.rest.len());
    let prefilled_txns = vec![crate::protocol::PrefilledTransaction::new(
        0,
        transactions.first.clone(),
    )];
    let cmpct_block =
        crate::protocol::CmpctBlock::new(block.header, nonce, short_ids, prefilled_txns)
            .expect("validated compact block invariants");
    assert_eq!(cmpct_block.total_tx_count(), total_txs);
    Ok(cmpct_block)
}

pub(crate) fn block_txn_encoded_size(
    header: &crate::block::BlockHeader,
    transactions: &crate::block::Transactions,
    request: &crate::protocol::GetBlockTxn,
) -> Option<std::num::NonZeroUsize> {
    assert_eq!(header.hash(), request.block_hash());
    let total_txs = transactions.len();
    assert!(total_txs >= 1);
    let indexes = request.indexes();
    assert!(!indexes.is_empty());
    assert!(indexes.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
    let &max_index = indexes.last().expect("getblocktxn has at least one index");
    if max_index >= total_txs {
        return None;
    }
    let mut size = 32 + crate::serialize::compact_size_length(indexes.len());
    for &index in indexes {
        assert!(index < total_txs);
        let tx = match index {
            0 => &transactions.first,
            other => &transactions.rest[other - 1],
        };
        size += tx.size_with_witness();
    }
    Some(std::num::NonZeroUsize::new(size).expect("blocktxn includes 32-byte block hash"))
}

pub(crate) fn build_block_txn(
    header: &crate::block::BlockHeader,
    transactions: &crate::block::Transactions,
    request: &crate::protocol::GetBlockTxn,
) -> Option<crate::protocol::BlockTxn> {
    assert_eq!(header.hash(), request.block_hash());
    let total_txs = transactions.len();
    assert!(total_txs >= 1);
    let indexes = request.indexes();
    assert!(!indexes.is_empty());
    assert!(indexes.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
    let &max_index = indexes.last().expect("getblocktxn has at least one index");
    if max_index >= total_txs {
        return None;
    }
    let mut selected = Vec::with_capacity(indexes.len());
    for &index in indexes {
        assert!(index < total_txs);
        let tx = match index {
            0 => &transactions.first,
            other => &transactions.rest[other - 1],
        };
        selected.push(tx.clone());
    }
    assert_eq!(selected.len(), indexes.len());
    Some(crate::protocol::BlockTxn::new(
        request.block_hash(),
        selected,
    ))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MempoolMatch {
    pub(crate) short_id: crate::protocol::ShortTxId,
    pub(crate) wtxid: bitcoin_hashes::sha256d::Hash,
    pub(crate) raw: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MempoolMatchOutcome {
    Matched(Vec<MempoolMatch>),
    Collision,
    Oversized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FallbackReason {
    ShortIdCollision,
    DuplicateTxMatch,
    ResourceLimit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FilledCompactBlock {
    pub(crate) position: crate::chain::BlockPosition,
    pub(crate) header: crate::block::BlockHeader,
    pub(crate) raw_body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum InitOutcome {
    Complete(FilledCompactBlock),
    NeedTransactions(crate::protocol::GetBlockTxn),
    Fallback(FallbackReason),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FillOutcome {
    Unknown,
    Complete(FilledCompactBlock),
    Fallback(crate::chain::BlockPosition),
}

#[derive(Clone, Debug, Default)]
struct RecentTxPool {
    entries: std::collections::VecDeque<(bitcoin_hashes::sha256d::Hash, Vec<u8>)>,
    bytes: usize,
}

impl RecentTxPool {
    fn assert_invariants(&self) {
        assert!(self.entries.len() <= crate::p2p_bounds::COMPACT_BLOCK_RECENT_TXS_MAX);
        assert!(self.bytes <= crate::p2p_bounds::COMPACT_BLOCK_RECENT_TXS_BYTES_MAX);
        let tracked_bytes: usize = self
            .entries
            .iter()
            .map(|(_, raw)| {
                assert!(!raw.is_empty());
                raw.len()
            })
            .sum();
        assert_eq!(self.bytes, tracked_bytes);
    }

    fn record(&mut self, wtxid: bitcoin_hashes::sha256d::Hash, raw: Vec<u8>) {
        self.assert_invariants();
        if raw.is_empty() || raw.len() > crate::p2p_bounds::COMPACT_BLOCK_RECENT_TXS_BYTES_MAX {
            return;
        }
        if self.entries.iter().any(|(existing, _)| *existing == wtxid) {
            return;
        }
        while self.entries.len() >= crate::p2p_bounds::COMPACT_BLOCK_RECENT_TXS_MAX
            || self.bytes + raw.len() > crate::p2p_bounds::COMPACT_BLOCK_RECENT_TXS_BYTES_MAX
        {
            let (_, evicted) = self
                .entries
                .pop_front()
                .expect("non-empty recent tx pool when over capacity");
            self.bytes = self
                .bytes
                .checked_sub(evicted.len())
                .expect("recent tx byte accounting matches entries");
        }
        self.bytes += raw.len();
        self.entries.push_back((wtxid, raw));
        self.assert_invariants();
    }

    fn iter(&self) -> impl Iterator<Item = (bitcoin_hashes::sha256d::Hash, &[u8])> {
        self.entries
            .iter()
            .map(|(wtxid, raw)| (*wtxid, raw.as_slice()))
    }
}

#[derive(Clone, Debug)]
struct PartiallyDownloadedBlock {
    position: crate::chain::BlockPosition,
    header: crate::block::BlockHeader,
    txns: Vec<Option<Vec<u8>>>,
    missing_indices: Vec<usize>,
    requested_at: std::time::Instant,
    bytes: usize,
}

impl PartiallyDownloadedBlock {
    fn assert_invariants(&self) {
        assert_eq!(self.header.hash(), self.position.hash());
        assert!(!self.txns.is_empty());
        assert!(self.txns.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        assert!(!self.missing_indices.is_empty());
        assert!(self.missing_indices.len() <= self.txns.len());
        assert!(
            crate::serialize::compact_size_length(self.txns.len()) + self.bytes
                <= crate::p2p_bounds::COMPACT_BLOCK_BODY_BYTES_MAX
        );
        #[cfg(any(debug_assertions, test))]
        {
            for pair in self.missing_indices.windows(2) {
                assert!(pair[0] < pair[1]);
            }
            for &index in &self.missing_indices {
                assert!(index < self.txns.len());
                assert!(self.txns[index].is_none());
            }
            let missing_count = self.txns.iter().filter(|slot| slot.is_none()).count();
            assert_eq!(missing_count, self.missing_indices.len());
            let slot_bytes: usize = self
                .txns
                .iter()
                .filter_map(|slot| slot.as_ref().map(Vec::len))
                .sum();
            assert_eq!(self.bytes, slot_bytes);
        }
    }
}

fn assemble_body(txns: &[Option<Vec<u8>>]) -> Vec<u8> {
    assert!(!txns.is_empty());
    assert!(txns.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
    let body_tx_bytes: usize = txns
        .iter()
        .map(|slot| slot.as_ref().expect("all transactions present").len())
        .sum();
    let expected_len = crate::serialize::compact_size_length(txns.len()) + body_tx_bytes;
    assert!(expected_len <= crate::p2p_bounds::COMPACT_BLOCK_BODY_BYTES_MAX);
    let mut body = Vec::with_capacity(expected_len);
    crate::serialize::write_compact_size(&mut body, txns.len());
    for slot in txns {
        let raw = slot.as_ref().expect("all transactions present");
        body.extend_from_slice(raw);
    }
    assert_eq!(body.len(), expected_len);
    body
}

struct MatchPlacement<'a> {
    short_id_slots: &'a std::collections::HashMap<crate::protocol::ShortTxId, usize>,
    used_wtxids: &'a mut std::collections::HashSet<bitcoin_hashes::sha256d::Hash>,
    slot_wtxids: &'a mut [Option<bitcoin_hashes::sha256d::Hash>],
    txns: &'a mut [Option<Vec<u8>>],
    stored_bytes: &'a mut usize,
    body_bytes_max: usize,
}

impl MatchPlacement<'_> {
    fn try_place(
        &mut self,
        short_id: crate::protocol::ShortTxId,
        wtxid: bitcoin_hashes::sha256d::Hash,
        raw: impl FnOnce() -> Vec<u8>,
        raw_len: usize,
    ) -> Result<(), FallbackReason> {
        let Some(&slot_index) = self.short_id_slots.get(&short_id) else {
            return Ok(());
        };
        if let Some(existing_wtxid) = self.slot_wtxids[slot_index] {
            if existing_wtxid != wtxid {
                return Err(FallbackReason::DuplicateTxMatch);
            }
            return Ok(());
        }
        if !self.used_wtxids.insert(wtxid) {
            return Err(FallbackReason::DuplicateTxMatch);
        }
        let Some(next_bytes) = self.stored_bytes.checked_add(raw_len) else {
            return Err(FallbackReason::ResourceLimit);
        };
        if next_bytes > self.body_bytes_max {
            return Err(FallbackReason::ResourceLimit);
        }
        *self.stored_bytes = next_bytes;
        self.slot_wtxids[slot_index] = Some(wtxid);
        self.txns[slot_index] = Some(raw());
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CompactBlockManager {
    partials: std::collections::BTreeMap<
        (crate::p2p_bounds::PeerId, bitcoin_hashes::sha256d::Hash),
        PartiallyDownloadedBlock,
    >,
    partial_bytes: usize,
    recent_txs: RecentTxPool,
}

impl CompactBlockManager {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn assert_invariants(&self) {
        assert!(self.partials.len() <= crate::p2p_bounds::COMPACT_BLOCK_IN_FLIGHT_MAX);
        assert!(self.partial_bytes <= crate::p2p_bounds::COMPACT_BLOCK_PARTIAL_BYTES_MAX);
        let mut tracked_bytes: usize = 0;
        for partial in self.partials.values() {
            partial.assert_invariants();
            tracked_bytes += partial.bytes;
        }
        assert_eq!(self.partial_bytes, tracked_bytes);
        self.recent_txs.assert_invariants();
    }

    fn remove_partial(
        &mut self,
        key: &(crate::p2p_bounds::PeerId, bitcoin_hashes::sha256d::Hash),
    ) -> Option<PartiallyDownloadedBlock> {
        let removed = self.partials.remove(key)?;
        self.partial_bytes = self
            .partial_bytes
            .checked_sub(removed.bytes)
            .expect("partial byte accounting matches entries");
        Some(removed)
    }

    fn remove_partials_where<F>(
        &mut self,
        mut predicate: F,
    ) -> Vec<(crate::p2p_bounds::PeerId, crate::chain::BlockPosition)>
    where
        F: FnMut(
            &(crate::p2p_bounds::PeerId, bitcoin_hashes::sha256d::Hash),
            &PartiallyDownloadedBlock,
        ) -> bool,
    {
        let keys: Vec<(crate::p2p_bounds::PeerId, bitcoin_hashes::sha256d::Hash)> = self
            .partials
            .iter()
            .filter(|(key, partial)| predicate(key, partial))
            .map(|(&key, _)| key)
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            let partial = self
                .remove_partial(&key)
                .expect("filtered key exists in partials");
            removed.push((key.0, partial.position));
        }
        removed
    }

    pub(crate) fn clear(&mut self) {
        self.assert_invariants();
        self.partials.clear();
        self.partial_bytes = 0;
        self.assert_invariants();
    }

    pub(crate) fn prune_connected(&mut self, connected_height: usize) {
        self.assert_invariants();
        let _ = self.remove_partials_where(|_, partial| {
            partial.position.height().get() <= connected_height
        });
        self.assert_invariants();
    }

    pub(crate) fn record_recent_tx(&mut self, wtxid: bitcoin_hashes::sha256d::Hash, raw: Vec<u8>) {
        self.recent_txs.record(wtxid, raw);
    }

    #[cfg(test)]
    pub(crate) fn partial_count(&self) -> usize {
        self.assert_invariants();
        self.partials.len()
    }

    #[cfg(test)]
    pub(crate) fn recent_tx_count(&self) -> usize {
        self.assert_invariants();
        self.recent_txs.entries.len()
    }

    pub(crate) fn next_wake(&self) -> Option<std::time::Instant> {
        self.assert_invariants();
        self.partials
            .values()
            .map(|partial| partial.requested_at + crate::p2p_bounds::COMPACT_BLOCK_TXN_TIMEOUT)
            .min()
    }

    pub(crate) fn init_compact_block(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        cmpct_block: &crate::protocol::CmpctBlock,
        mempool_outcome: MempoolMatchOutcome,
        now: std::time::Instant,
    ) -> InitOutcome {
        self.assert_invariants();
        let header = cmpct_block.header();
        let block_hash = header.hash();
        assert_eq!(block_hash, position.hash());

        let key = (peer, block_hash);
        let _ = self.remove_partial(&key);

        let mempool_matches = match mempool_outcome {
            MempoolMatchOutcome::Matched(matches) => matches,
            MempoolMatchOutcome::Collision => {
                self.assert_invariants();
                return InitOutcome::Fallback(FallbackReason::DuplicateTxMatch);
            }
            MempoolMatchOutcome::Oversized => {
                self.assert_invariants();
                return InitOutcome::Fallback(FallbackReason::ResourceLimit);
            }
        };
        assert!(mempool_matches.len() <= cmpct_block.short_ids().len());

        let total_txs = cmpct_block.total_tx_count();
        let body_tx_bytes_max = crate::p2p_bounds::COMPACT_BLOCK_BODY_BYTES_MAX
            - crate::serialize::compact_size_length(total_txs);
        let mut txns: Vec<Option<Vec<u8>>> = vec![None; total_txs];
        let mut used_wtxids: std::collections::HashSet<bitcoin_hashes::sha256d::Hash> =
            std::collections::HashSet::with_capacity(total_txs.min(1024));
        let mut stored_bytes: usize = 0;

        for prefilled in cmpct_block.prefilled_txns() {
            let absolute_index = prefilled.index();
            assert!(absolute_index < total_txs);
            assert!(txns[absolute_index].is_none());
            let mut raw = Vec::new();
            prefilled.transaction().encode(&mut raw);
            let wtxid = prefilled.transaction().wtxid();
            if !used_wtxids.insert(wtxid) {
                self.assert_invariants();
                return InitOutcome::Fallback(FallbackReason::DuplicateTxMatch);
            }
            let Some(next_bytes) = stored_bytes.checked_add(raw.len()) else {
                self.assert_invariants();
                return InitOutcome::Fallback(FallbackReason::ResourceLimit);
            };
            if next_bytes > body_tx_bytes_max {
                self.assert_invariants();
                return InitOutcome::Fallback(FallbackReason::ResourceLimit);
            }
            stored_bytes = next_bytes;
            txns[absolute_index] = Some(raw);
        }

        let mut short_id_slots: std::collections::HashMap<crate::protocol::ShortTxId, usize> =
            std::collections::HashMap::with_capacity(cmpct_block.short_ids().len());
        let mut short_id_cursor = 0usize;
        for (slot_index, slot) in txns.iter().enumerate() {
            if slot.is_some() {
                continue;
            }
            let short_id = cmpct_block.short_ids()[short_id_cursor];
            short_id_cursor += 1;
            if short_id_slots.insert(short_id, slot_index).is_some() {
                self.assert_invariants();
                return InitOutcome::Fallback(FallbackReason::ShortIdCollision);
            }
        }
        assert_eq!(short_id_cursor, cmpct_block.short_ids().len());

        let mut slot_wtxids: Vec<Option<bitcoin_hashes::sha256d::Hash>> = vec![None; total_txs];
        let mut placement = MatchPlacement {
            short_id_slots: &short_id_slots,
            used_wtxids: &mut used_wtxids,
            slot_wtxids: &mut slot_wtxids,
            txns: &mut txns,
            stored_bytes: &mut stored_bytes,
            body_bytes_max: body_tx_bytes_max,
        };
        for matched in mempool_matches {
            let raw_len = matched.raw.len();
            if let Err(reason) =
                placement.try_place(matched.short_id, matched.wtxid, || matched.raw, raw_len)
            {
                self.assert_invariants();
                return InitOutcome::Fallback(reason);
            }
        }

        let keys = siphash_keys(&header, cmpct_block.nonce());
        for (wtxid, raw) in self.recent_txs.iter() {
            let short_id = short_tx_id(keys, wtxid);
            if let Err(reason) = placement.try_place(short_id, wtxid, || raw.to_vec(), raw.len()) {
                self.assert_invariants();
                return InitOutcome::Fallback(reason);
            }
        }

        let mut missing_indices = Vec::new();
        for (index, slot) in txns.iter().enumerate() {
            if slot.is_none() {
                missing_indices.push(index);
            }
        }

        if missing_indices.is_empty() {
            let raw_body = assemble_body(&txns);
            self.assert_invariants();
            return InitOutcome::Complete(FilledCompactBlock {
                position,
                header,
                raw_body,
            });
        }

        if self.partials.len() >= crate::p2p_bounds::COMPACT_BLOCK_IN_FLIGHT_MAX
            || self
                .partial_bytes
                .checked_add(stored_bytes)
                .is_none_or(|next| next > crate::p2p_bounds::COMPACT_BLOCK_PARTIAL_BYTES_MAX)
        {
            self.assert_invariants();
            return InitOutcome::Fallback(FallbackReason::ResourceLimit);
        }

        let request = crate::protocol::GetBlockTxn::new(block_hash, missing_indices.clone());
        let partial = PartiallyDownloadedBlock {
            position,
            header,
            txns,
            missing_indices,
            requested_at: now,
            bytes: stored_bytes,
        };
        partial.assert_invariants();
        self.partial_bytes += stored_bytes;
        self.partials.insert(key, partial);
        self.assert_invariants();
        InitOutcome::NeedTransactions(request)
    }

    pub(crate) fn fill_block_txn(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        block_txn: &crate::protocol::BlockTxn,
    ) -> Result<FillOutcome, crate::protocol::BlockTxnError> {
        self.assert_invariants();
        let key = (peer, block_txn.block_hash());
        let Some(mut partial) = self.remove_partial(&key) else {
            return Ok(FillOutcome::Unknown);
        };
        self.assert_invariants();

        if block_txn.transactions().len() != partial.missing_indices.len() {
            return Err(crate::protocol::BlockTxnError::CountMismatch {
                expected: partial.missing_indices.len(),
                actual: block_txn.transactions().len(),
            });
        }

        let body_tx_bytes_max = crate::p2p_bounds::COMPACT_BLOCK_BODY_BYTES_MAX
            - crate::serialize::compact_size_length(partial.txns.len());
        let mut total_bytes = partial.bytes;
        for (&slot_index, tx) in partial
            .missing_indices
            .iter()
            .zip(block_txn.transactions().iter())
        {
            assert!(partial.txns[slot_index].is_none());
            let mut raw = Vec::new();
            tx.encode(&mut raw);
            let Some(next_bytes) = total_bytes.checked_add(raw.len()) else {
                return Ok(FillOutcome::Fallback(partial.position));
            };
            if next_bytes > body_tx_bytes_max {
                return Ok(FillOutcome::Fallback(partial.position));
            }
            total_bytes = next_bytes;
            partial.txns[slot_index] = Some(raw);
        }

        let raw_body = assemble_body(&partial.txns);
        Ok(FillOutcome::Complete(FilledCompactBlock {
            position: partial.position,
            header: partial.header,
            raw_body,
        }))
    }

    pub(crate) fn take_timeouts(
        &mut self,
        now: std::time::Instant,
    ) -> Vec<(crate::p2p_bounds::PeerId, crate::chain::BlockPosition)> {
        self.assert_invariants();
        let timed_out = self.remove_partials_where(|_, partial| {
            now.saturating_duration_since(partial.requested_at)
                >= crate::p2p_bounds::COMPACT_BLOCK_TXN_TIMEOUT
        });
        self.assert_invariants();
        timed_out
    }

    pub(crate) fn remove_block(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        block_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<crate::chain::BlockPosition> {
        self.assert_invariants();
        let removed = self.remove_partial(&(peer, block_hash))?;
        self.assert_invariants();
        Some(removed.position)
    }

    pub(crate) fn remove_peer(&mut self, peer: crate::p2p_bounds::PeerId) {
        self.assert_invariants();
        let _ = self.remove_partials_where(|(p, _), _| *p == peer);
        self.assert_invariants();
    }

    pub(crate) fn reorg(&mut self, fork_height: usize) {
        self.assert_invariants();
        let _ =
            self.remove_partials_where(|_, partial| partial.position.height().get() > fork_height);
        self.assert_invariants();
    }
}

#[cfg(any(test, fuzzing))]
pub mod fuzz {
    use crate::serialize::Encode;

    pub fn compact_block(data: &[u8]) {
        let _ = crate::protocol::SendCmpct::from_bytes(data);
        let _ = crate::protocol::GetBlockTxn::from_bytes(data);
        let _ = crate::protocol::NotFound::from_bytes(data);

        if let Ok(send_cmpct) = crate::protocol::SendCmpct::from_bytes(data) {
            let mut encoded = Vec::new();
            send_cmpct.encode(&mut encoded);
            assert_eq!(
                crate::protocol::SendCmpct::from_bytes(&encoded),
                Ok(send_cmpct)
            );
        }

        if let Ok(get_block_txn) = crate::protocol::GetBlockTxn::from_bytes(data) {
            let mut encoded = Vec::new();
            get_block_txn.encode(&mut encoded);
            assert_eq!(
                crate::protocol::GetBlockTxn::from_bytes(&encoded),
                Ok(get_block_txn)
            );
        }

        let mut manager = super::CompactBlockManager::new();
        let peer = crate::p2p_bounds::PeerId::new(1);
        let start = std::time::Instant::now();

        if let Ok(cmpct_block) = crate::protocol::CmpctBlock::from_bytes(data) {
            let mut encoded = Vec::new();
            cmpct_block.encode(&mut encoded);
            assert_eq!(
                crate::protocol::CmpctBlock::from_bytes(&encoded),
                Ok(cmpct_block.clone())
            );

            let position = crate::chain::BlockPosition::new(
                crate::chainparams::Network::Regtest,
                std::num::NonZeroUsize::new(1).expect("height 1 is non-zero"),
                cmpct_block.header().hash(),
                0,
            );
            let keys = super::siphash_keys(&cmpct_block.header(), cmpct_block.nonce());
            let mut wanted: std::collections::HashSet<crate::protocol::ShortTxId> =
                cmpct_block.short_ids().iter().copied().collect();
            let mut mempool_matches = Vec::new();
            for prefilled in cmpct_block.prefilled_txns().iter().take(4) {
                let mut raw = Vec::new();
                prefilled.transaction().encode(&mut raw);
                let wtxid = prefilled.transaction().wtxid();
                manager.record_recent_tx(wtxid, raw.clone());
                let short_id = super::short_tx_id(keys, wtxid);
                if wanted.remove(&short_id) {
                    mempool_matches.push(super::MempoolMatch {
                        short_id,
                        wtxid,
                        raw,
                    });
                }
            }
            let _ = manager.init_compact_block(
                peer,
                position,
                &cmpct_block,
                super::MempoolMatchOutcome::Matched(mempool_matches),
                start,
            );
            let _ = manager.take_timeouts(start + crate::p2p_bounds::COMPACT_BLOCK_TXN_TIMEOUT);
        }

        if let Ok(block_txn) = crate::protocol::BlockTxn::from_bytes(data) {
            let mut encoded = Vec::new();
            block_txn.encode(&mut encoded);
            assert_eq!(
                crate::protocol::BlockTxn::from_bytes(&encoded),
                Ok(block_txn.clone())
            );
            let _ = manager.fill_block_txn(peer, &block_txn);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn sample_header(nonce: u32) -> crate::block::BlockHeader {
        crate::block::BlockHeader {
            version: 0x2000_0000,
            prev: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
            merkle_root: [0x22; 32],
            time: 1_700_000_000,
            bits: 0x207f_ffff,
            nonce,
        }
    }

    fn sample_coinbase(tag: u8) -> crate::transaction::Transaction {
        let mut raw = Vec::new();
        1i32.encode(&mut raw);
        1u8.encode(&mut raw);
        [0u8; 32].encode(&mut raw);
        u32::MAX.encode(&mut raw);
        2u8.encode(&mut raw);
        raw.extend_from_slice(&[0x01, tag]);
        u32::MAX.encode(&mut raw);
        1u8.encode(&mut raw);
        5_000_000_000i64.encode(&mut raw);
        1u8.encode(&mut raw);
        raw.push(0x51);
        0u32.encode(&mut raw);
        let mut input = raw.as_slice();
        <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut input).unwrap()
    }

    fn sample_spend_tx(prev_tag: u8, value: i64) -> crate::transaction::Transaction {
        let mut raw = Vec::new();
        2i32.encode(&mut raw);
        1u8.encode(&mut raw);
        [prev_tag; 32].encode(&mut raw);
        0u32.encode(&mut raw);
        0u8.encode(&mut raw);
        0xffff_fffeu32.encode(&mut raw);
        1u8.encode(&mut raw);
        value.encode(&mut raw);
        1u8.encode(&mut raw);
        raw.push(0x51);
        0u32.encode(&mut raw);
        let mut input = raw.as_slice();
        <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut input).unwrap()
    }

    fn sample_position(
        header: &crate::block::BlockHeader,
        height: usize,
    ) -> crate::chain::BlockPosition {
        crate::chain::BlockPosition::new(
            crate::chainparams::Network::Regtest,
            std::num::NonZeroUsize::new(height).unwrap(),
            header.hash(),
            0,
        )
    }

    #[test]
    fn sendcmpct_wire_codec_roundtrip() {
        let msg = crate::protocol::SendCmpct::LOW_BANDWIDTH_V2;
        let mut bytes = Vec::new();
        msg.encode(&mut bytes);
        assert_eq!(bytes, [0, 2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(crate::protocol::SendCmpct::from_bytes(&bytes), Ok(msg));
        assert!(crate::protocol::SendCmpct::from_bytes(&bytes[..8]).is_err());
        let mut with_extra = bytes;
        with_extra.push(0);
        assert!(crate::protocol::SendCmpct::from_bytes(&with_extra).is_err());
    }

    #[test]
    fn getdata_compact_block_encodes_inv_type_4() {
        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
        let req = crate::protocol::GetData::compact_block(hash);
        assert!(req.is_compact());
        assert_eq!(req.count(), 1);
        let mut bytes = Vec::new();
        req.encode(&mut bytes);
        assert_eq!(bytes.len(), 1 + 4 + 32);
        assert_eq!(bytes[0], 1);
        assert_eq!(
            &bytes[1..5],
            &crate::protocol::INV_TYPE_CMPCT_BLOCK.to_le_bytes()
        );
        assert_eq!(&bytes[5..37], hash.as_byte_array());

        let not_found = crate::protocol::NotFound::compact_block(hash);
        let mut nf_bytes = Vec::new();
        not_found.encode(&mut nf_bytes);
        let decoded = crate::protocol::NotFound::from_bytes(&nf_bytes).unwrap();
        assert_eq!(decoded.items().len(), 1);
        assert_eq!(
            decoded.items()[0].inv_type,
            crate::protocol::INV_TYPE_CMPCT_BLOCK
        );
        assert_eq!(decoded.items()[0].hash, hash);
    }

    #[test]
    fn siphash_short_id_matches_bip152_derivation() {
        let header = sample_header(7);
        let nonce = 0x0102_0304_0506_0708u64;
        let (k0, k1) = super::siphash_keys(&header, nonce);
        let mut key_input = Vec::new();
        header.encode(&mut key_input);
        nonce.encode(&mut key_input);
        let digest = bitcoin_hashes::sha256::Hash::hash(&key_input);
        assert_eq!(
            k0,
            u64::from_le_bytes(digest.as_byte_array()[0..8].try_into().unwrap())
        );
        assert_eq!(
            k1,
            u64::from_le_bytes(digest.as_byte_array()[8..16].try_into().unwrap())
        );

        let tx = sample_spend_tx(0xaa, 10_000);
        let wtxid = tx.wtxid();
        let expected_u64 =
            bitcoin_hashes::siphash24::Hash::hash_to_u64_with_keys(k0, k1, wtxid.as_byte_array());
        let short_id = super::short_tx_id((k0, k1), wtxid);
        assert_eq!(short_id.as_bytes(), &expected_u64.to_le_bytes()[..6]);
    }

    #[test]
    fn getblocktxn_differential_index_roundtrip_and_bounds() {
        let block_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x55; 32]);
        let req = crate::protocol::GetBlockTxn::new(block_hash, vec![0, 1, 4, 10]);
        let mut bytes = Vec::new();
        req.encode(&mut bytes);
        assert_eq!(&bytes[32..], &[4, 0, 0, 2, 5]);
        assert_eq!(crate::protocol::GetBlockTxn::from_bytes(&bytes), Ok(req));

        let mut empty = Vec::new();
        block_hash.encode(&mut empty);
        crate::serialize::write_compact_size(&mut empty, 0);
        assert_eq!(
            crate::protocol::GetBlockTxn::from_bytes(&empty),
            Err(crate::protocol::GetBlockTxnError::Empty)
        );

        let mut overflow = Vec::new();
        block_hash.encode(&mut overflow);
        crate::serialize::write_compact_size(&mut overflow, 2);
        crate::serialize::write_compact_size(&mut overflow, 10);
        crate::serialize::write_compact_size(
            &mut overflow,
            crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX,
        );
        assert_eq!(
            crate::protocol::GetBlockTxn::from_bytes(&overflow),
            Err(crate::protocol::GetBlockTxnError::InvalidDiffIndex)
        );
    }

    #[test]
    fn reconstruct_from_mempool_recent_pool_and_blocktxn() {
        let header = sample_header(9);
        let position = sample_position(&header, 10);
        let nonce = 42u64;
        let keys = super::siphash_keys(&header, nonce);

        let coinbase = sample_coinbase(1);
        let tx_mempool = sample_spend_tx(2, 50_000);
        let tx_recent = sample_spend_tx(3, 40_000);
        let tx_missing = sample_spend_tx(4, 30_000);

        let mut raw_mempool = Vec::new();
        tx_mempool.encode(&mut raw_mempool);
        let mut raw_recent = Vec::new();
        tx_recent.encode(&mut raw_recent);

        let sid_mempool = super::short_tx_id(keys, tx_mempool.wtxid());
        let sid_recent = super::short_tx_id(keys, tx_recent.wtxid());
        let sid_missing = super::short_tx_id(keys, tx_missing.wtxid());

        let cmpct = crate::protocol::CmpctBlock::new(
            header,
            nonce,
            vec![sid_mempool, sid_recent, sid_missing],
            vec![crate::protocol::PrefilledTransaction::new(
                0,
                coinbase.clone(),
            )],
        )
        .unwrap();

        let mut encoded_cmpct = Vec::new();
        cmpct.encode(&mut encoded_cmpct);
        assert_eq!(
            crate::protocol::CmpctBlock::from_bytes(&encoded_cmpct),
            Ok(cmpct.clone())
        );

        let peer = crate::p2p_bounds::PeerId::new(7);
        let start = std::time::Instant::now();
        let mut manager = super::CompactBlockManager::new();
        manager.record_recent_tx(tx_recent.wtxid(), raw_recent);

        let outcome = manager.init_compact_block(
            peer,
            position,
            &cmpct,
            super::MempoolMatchOutcome::Matched(vec![super::MempoolMatch {
                short_id: sid_mempool,
                wtxid: tx_mempool.wtxid(),
                raw: raw_mempool,
            }]),
            start,
        );
        let super::InitOutcome::NeedTransactions(get_block_txn) = outcome else {
            panic!("expected NeedTransactions");
        };
        assert_eq!(get_block_txn.block_hash(), header.hash());
        assert_eq!(get_block_txn.indexes(), &[3]);
        assert_eq!(manager.partial_count(), 1);

        let block_txn = crate::protocol::BlockTxn::new(header.hash(), vec![tx_missing.clone()]);
        let super::FillOutcome::Complete(filled) =
            manager.fill_block_txn(peer, &block_txn).unwrap()
        else {
            panic!("expected Complete");
        };
        assert_eq!(manager.partial_count(), 0);
        assert_eq!(filled.position, position);

        let mut expected_body = Vec::new();
        crate::serialize::write_compact_size(&mut expected_body, 4);
        coinbase.encode(&mut expected_body);
        tx_mempool.encode(&mut expected_body);
        tx_recent.encode(&mut expected_body);
        tx_missing.encode(&mut expected_body);
        assert_eq!(filled.raw_body, expected_body);
    }

    #[test]
    fn short_id_collision_and_duplicate_match_fall_back() {
        let header = sample_header(11);
        let position = sample_position(&header, 12);
        let nonce = 99u64;
        let keys = super::siphash_keys(&header, nonce);

        let coinbase = sample_coinbase(1);
        let tx_a = sample_spend_tx(5, 10_000);
        let tx_b = sample_spend_tx(6, 20_000);
        let sid_a = super::short_tx_id(keys, tx_a.wtxid());

        let colliding_cmpct = crate::protocol::CmpctBlock::new(
            header,
            nonce,
            vec![sid_a, sid_a],
            vec![crate::protocol::PrefilledTransaction::new(
                0,
                coinbase.clone(),
            )],
        )
        .unwrap();
        let peer = crate::p2p_bounds::PeerId::new(1);
        let now = std::time::Instant::now();
        let mut manager = super::CompactBlockManager::new();
        assert_eq!(
            manager.init_compact_block(
                peer,
                position,
                &colliding_cmpct,
                super::MempoolMatchOutcome::Matched(Vec::new()),
                now,
            ),
            super::InitOutcome::Fallback(super::FallbackReason::ShortIdCollision)
        );
        assert_eq!(manager.partial_count(), 0);

        let single_cmpct = crate::protocol::CmpctBlock::new(
            header,
            nonce,
            vec![sid_a],
            vec![crate::protocol::PrefilledTransaction::new(0, coinbase)],
        )
        .unwrap();
        assert_eq!(
            manager.init_compact_block(
                peer,
                position,
                &single_cmpct,
                super::MempoolMatchOutcome::Collision,
                now,
            ),
            super::InitOutcome::Fallback(super::FallbackReason::DuplicateTxMatch)
        );
        assert_eq!(
            manager.init_compact_block(
                peer,
                position,
                &single_cmpct,
                super::MempoolMatchOutcome::Oversized,
                now,
            ),
            super::InitOutcome::Fallback(super::FallbackReason::ResourceLimit)
        );
        let mut raw_a = Vec::new();
        tx_a.encode(&mut raw_a);
        let mut raw_b = Vec::new();
        tx_b.encode(&mut raw_b);
        assert_eq!(
            manager.init_compact_block(
                peer,
                position,
                &single_cmpct,
                super::MempoolMatchOutcome::Matched(vec![super::MempoolMatch {
                    short_id: sid_a,
                    wtxid: tx_a.wtxid(),
                    raw: raw_a,
                }]),
                now,
            ),
            super::InitOutcome::Complete(super::FilledCompactBlock {
                position,
                header,
                raw_body: {
                    let mut body = Vec::new();
                    crate::serialize::write_compact_size(&mut body, 2);
                    sample_coinbase(1).encode(&mut body);
                    tx_a.encode(&mut body);
                    body
                },
            })
        );
        manager.record_recent_tx(tx_b.wtxid(), raw_b);
        assert_eq!(manager.partial_count(), 0);
    }

    #[test]
    fn timeout_and_blocktxn_count_mismatch() {
        let header = sample_header(13);
        let position = sample_position(&header, 14);
        let coinbase = sample_coinbase(1);
        let cmpct = crate::protocol::CmpctBlock::new(
            header,
            5,
            vec![crate::protocol::ShortTxId::from_bytes([1, 2, 3, 4, 5, 6])],
            vec![crate::protocol::PrefilledTransaction::new(0, coinbase)],
        )
        .unwrap();
        let peer = crate::p2p_bounds::PeerId::new(2);
        let start = std::time::Instant::now();
        let mut manager = super::CompactBlockManager::new();
        let outcome = manager.init_compact_block(
            peer,
            position,
            &cmpct,
            super::MempoolMatchOutcome::Matched(Vec::new()),
            start,
        );
        assert!(matches!(outcome, super::InitOutcome::NeedTransactions(_)));

        let bad_txn = crate::protocol::BlockTxn::new(header.hash(), Vec::new());
        assert_eq!(
            manager.fill_block_txn(peer, &bad_txn),
            Err(crate::protocol::BlockTxnError::CountMismatch {
                expected: 1,
                actual: 0,
            })
        );
        assert_eq!(manager.partial_count(), 0);

        let _ = manager.init_compact_block(
            peer,
            position,
            &cmpct,
            super::MempoolMatchOutcome::Matched(Vec::new()),
            start,
        );
        assert!(manager.take_timeouts(start).is_empty());
        let timed_out = manager.take_timeouts(start + crate::p2p_bounds::COMPACT_BLOCK_TXN_TIMEOUT);
        assert_eq!(timed_out, vec![(peer, position)]);
        assert_eq!(manager.partial_count(), 0);
    }

    #[test]
    fn oversized_compact_reconstruction_and_cleanup_fall_back() {
        let header = sample_header(17);
        let position = sample_position(&header, 18);
        let nonce = 123u64;
        let keys = super::siphash_keys(&header, nonce);
        let coinbase = sample_coinbase(1);
        let tx = sample_spend_tx(9, 10_000);
        let sid = super::short_tx_id(keys, tx.wtxid());

        let cmpct = crate::protocol::CmpctBlock::new(
            header,
            nonce,
            vec![sid],
            vec![crate::protocol::PrefilledTransaction::new(0, coinbase)],
        )
        .unwrap();
        let peer = crate::p2p_bounds::PeerId::new(3);
        let now = std::time::Instant::now();
        let mut manager = super::CompactBlockManager::new();

        let oversized_outcome = manager.init_compact_block(
            peer,
            position,
            &cmpct,
            super::MempoolMatchOutcome::Matched(vec![super::MempoolMatch {
                short_id: sid,
                wtxid: tx.wtxid(),
                raw: vec![0u8; crate::p2p_bounds::COMPACT_BLOCK_BODY_BYTES_MAX],
            }]),
            now,
        );
        assert_eq!(
            oversized_outcome,
            super::InitOutcome::Fallback(super::FallbackReason::ResourceLimit)
        );
        assert_eq!(manager.partial_count(), 0);

        let _ = manager.init_compact_block(
            peer,
            position,
            &cmpct,
            super::MempoolMatchOutcome::Matched(Vec::new()),
            now,
        );
        assert_eq!(manager.partial_count(), 1);
        let fallback_reinit = manager.init_compact_block(
            peer,
            position,
            &cmpct,
            super::MempoolMatchOutcome::Collision,
            now,
        );
        assert_eq!(
            fallback_reinit,
            super::InitOutcome::Fallback(super::FallbackReason::DuplicateTxMatch)
        );
        assert_eq!(manager.partial_count(), 0);

        let _ = manager.init_compact_block(
            peer,
            position,
            &cmpct,
            super::MempoolMatchOutcome::Matched(Vec::new()),
            now,
        );
        assert_eq!(manager.partial_count(), 1);
        manager.prune_connected(17);
        assert_eq!(manager.partial_count(), 1);
        manager.prune_connected(18);
        assert_eq!(manager.partial_count(), 0);

        let _ = manager.init_compact_block(
            peer,
            position,
            &cmpct,
            super::MempoolMatchOutcome::Matched(Vec::new()),
            now,
        );
        assert_eq!(manager.partial_count(), 1);
        manager.clear();
        assert_eq!(manager.partial_count(), 0);
    }

    #[test]
    fn fuzz_compact_block_handles_corpus_and_fewer_short_ids_than_prefilled() {
        for entry in std::fs::read_dir("fuzz/corpus/compact_block").unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            super::fuzz::compact_block(&bytes);
        }

        let header = sample_header(23);
        let nonce = 77u64;
        let keys = super::siphash_keys(&header, nonce);
        let coinbase = sample_coinbase(1);
        let tx = sample_spend_tx(8, 25_000);
        let coinbase_sid = super::short_tx_id(keys, coinbase.wtxid());

        let prefilled_only = crate::protocol::CmpctBlock::new(
            header,
            nonce,
            Vec::new(),
            vec![crate::protocol::PrefilledTransaction::new(
                0,
                coinbase.clone(),
            )],
        )
        .unwrap();
        let mut encoded = Vec::new();
        prefilled_only.encode(&mut encoded);
        super::fuzz::compact_block(&encoded);

        let fewer_short_ids = crate::protocol::CmpctBlock::new(
            header,
            nonce,
            vec![coinbase_sid],
            vec![
                crate::protocol::PrefilledTransaction::new(0, coinbase),
                crate::protocol::PrefilledTransaction::new(2, tx.clone()),
            ],
        )
        .unwrap();
        encoded.clear();
        fewer_short_ids.encode(&mut encoded);
        super::fuzz::compact_block(&encoded);

        let block_txn = crate::protocol::BlockTxn::new(header.hash(), vec![tx]);
        encoded.clear();
        block_txn.encode(&mut encoded);
        super::fuzz::compact_block(&encoded);
    }

    fn sample_witness_spend_tx(prev_tag: u8, value: i64) -> crate::transaction::Transaction {
        let mut raw = Vec::new();
        2i32.encode(&mut raw);
        0u8.encode(&mut raw);
        1u8.encode(&mut raw);
        1u8.encode(&mut raw);
        [prev_tag; 32].encode(&mut raw);
        0u32.encode(&mut raw);
        0u8.encode(&mut raw);
        0xffff_fffeu32.encode(&mut raw);
        1u8.encode(&mut raw);
        value.encode(&mut raw);
        1u8.encode(&mut raw);
        raw.push(0x51);
        1u8.encode(&mut raw);
        2u8.encode(&mut raw);
        raw.extend_from_slice(&[0xaa, 0xbb]);
        0u32.encode(&mut raw);
        let mut input = raw.as_slice();
        <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut input).unwrap()
    }

    #[test]
    fn build_compact_block_and_block_txn_roundtrip_and_reconstruct() {
        let header = sample_header(31);
        let coinbase = sample_coinbase(4);
        let tx_known = sample_witness_spend_tx(0x21, 50_000);
        let tx_missing = sample_witness_spend_tx(0x22, 60_000);
        assert_ne!(tx_known.txid(), tx_known.wtxid());
        assert_ne!(tx_missing.txid(), tx_missing.wtxid());

        let empty_block = crate::block::Block {
            header,
            transactions: None,
        };
        assert_eq!(
            super::build_compact_block(&empty_block, 1),
            Err(crate::protocol::CmpctBlockError::EmptyBlock)
        );

        let transactions = crate::block::Transactions {
            first: coinbase.clone(),
            rest: vec![tx_known.clone(), tx_missing.clone()],
        };
        let block = crate::block::Block {
            header,
            transactions: Some(transactions.clone()),
        };
        let nonce = 0x1234_5678_9abc_def0u64;
        let cmpct = super::build_compact_block(&block, nonce).unwrap();
        assert_eq!(cmpct.header(), header);
        assert_eq!(cmpct.nonce(), nonce);
        assert_eq!(cmpct.prefilled_txns().len(), 1);
        assert_eq!(cmpct.prefilled_txns()[0].index(), 0);
        assert_eq!(cmpct.prefilled_txns()[0].transaction(), &coinbase);
        let keys = super::siphash_keys(&header, nonce);
        assert_eq!(
            cmpct.short_ids(),
            &[
                super::short_tx_id(keys, tx_known.wtxid()),
                super::short_tx_id(keys, tx_missing.wtxid()),
            ]
        );

        let mut cmpct_wire = Vec::new();
        cmpct.encode(&mut cmpct_wire);
        let decoded_cmpct = crate::protocol::CmpctBlock::from_bytes(&cmpct_wire).unwrap();
        assert_eq!(decoded_cmpct, cmpct);

        let mut known_raw = Vec::new();
        tx_known.encode(&mut known_raw);
        let mut manager = super::CompactBlockManager::new();
        let peer = crate::p2p_bounds::PeerId::new(1);
        let position = sample_position(&header, 10);
        let now = std::time::Instant::now();
        let super::InitOutcome::NeedTransactions(get_block_txn) = manager.init_compact_block(
            peer,
            position,
            &decoded_cmpct,
            super::MempoolMatchOutcome::Matched(vec![super::MempoolMatch {
                short_id: super::short_tx_id(keys, tx_known.wtxid()),
                wtxid: tx_known.wtxid(),
                raw: known_raw,
            }]),
            now,
        ) else {
            panic!("expected missing transaction request");
        };
        assert_eq!(get_block_txn.block_hash(), header.hash());
        assert_eq!(get_block_txn.indexes(), &[2]);

        let mut req_wire = Vec::new();
        get_block_txn.encode(&mut req_wire);
        let decoded_req = crate::protocol::GetBlockTxn::from_bytes(&req_wire).unwrap();
        assert_eq!(decoded_req, get_block_txn);

        let block_txn = super::build_block_txn(&header, &transactions, &decoded_req).unwrap();
        assert_eq!(block_txn.block_hash(), header.hash());
        assert_eq!(block_txn.transactions(), std::slice::from_ref(&tx_missing));

        let mut resp_wire = Vec::new();
        block_txn.encode(&mut resp_wire);
        let decoded_resp = crate::protocol::BlockTxn::from_bytes(&resp_wire).unwrap();
        assert_eq!(decoded_resp, block_txn);

        let super::FillOutcome::Complete(filled) =
            manager.fill_block_txn(peer, &decoded_resp).unwrap()
        else {
            panic!("expected completed compact block");
        };
        let mut expected_block_raw = Vec::new();
        block.encode(&mut expected_block_raw);
        assert_eq!(
            filled.raw_body,
            expected_block_raw[crate::block::BLOCK_HEADER_SIZE..]
        );

        let coinbase_and_missing = crate::protocol::GetBlockTxn::new(header.hash(), vec![0, 2]);
        let subset = super::build_block_txn(&header, &transactions, &coinbase_and_missing).unwrap();
        assert_eq!(subset.transactions(), [coinbase, tx_missing].as_slice());

        let out_of_range_exact = crate::protocol::GetBlockTxn::new(header.hash(), vec![3]);
        assert_eq!(
            super::build_block_txn(&header, &transactions, &out_of_range_exact),
            None
        );
        let out_of_range_trailing =
            crate::protocol::GetBlockTxn::new(header.hash(), vec![0, 1, 2, 3]);
        assert_eq!(
            super::build_block_txn(&header, &transactions, &out_of_range_trailing),
            None
        );
        let out_of_range_high = crate::protocol::GetBlockTxn::new(header.hash(), vec![0, 10]);
        assert_eq!(
            super::build_block_txn(&header, &transactions, &out_of_range_high),
            None
        );
    }

    fn sample_incomplete_cmpct(
        header: crate::block::BlockHeader,
        tag: u8,
    ) -> crate::protocol::CmpctBlock {
        crate::protocol::CmpctBlock::new(
            header,
            u64::from(tag),
            vec![crate::protocol::ShortTxId::from_bytes([tag, 2, 3, 4, 5, 6])],
            vec![crate::protocol::PrefilledTransaction::new(
                0,
                sample_coinbase(tag),
            )],
        )
        .unwrap()
    }

    #[test]
    fn remove_block_handles_absent_and_present_entries() {
        let header_a = sample_header(41);
        let header_b = sample_header(42);
        let pos_a = sample_position(&header_a, 20);
        let pos_b = sample_position(&header_b, 21);
        let cmpct_a = sample_incomplete_cmpct(header_a, 1);
        let cmpct_b = sample_incomplete_cmpct(header_b, 2);
        let peer_a = crate::p2p_bounds::PeerId::new(1);
        let peer_b = crate::p2p_bounds::PeerId::new(2);
        let now = std::time::Instant::now();

        let mut manager = super::CompactBlockManager::new();
        assert_eq!(manager.remove_block(peer_a, header_a.hash()), None);
        assert_eq!(manager.partial_count(), 0);

        let unknown_txn = crate::protocol::BlockTxn::new(header_a.hash(), Vec::new());
        assert_eq!(
            manager.fill_block_txn(peer_a, &unknown_txn),
            Ok(super::FillOutcome::Unknown)
        );
        assert_eq!(manager.partial_count(), 0);

        assert!(matches!(
            manager.init_compact_block(
                peer_a,
                pos_a,
                &cmpct_a,
                super::MempoolMatchOutcome::Matched(Vec::new()),
                now,
            ),
            super::InitOutcome::NeedTransactions(_)
        ));
        assert!(matches!(
            manager.init_compact_block(
                peer_b,
                pos_b,
                &cmpct_b,
                super::MempoolMatchOutcome::Matched(Vec::new()),
                now,
            ),
            super::InitOutcome::NeedTransactions(_)
        ));
        assert_eq!(manager.partial_count(), 2);

        assert_eq!(manager.remove_block(peer_a, header_b.hash()), None);
        assert_eq!(manager.partial_count(), 2);

        assert_eq!(manager.remove_block(peer_a, header_a.hash()), Some(pos_a));
        assert_eq!(manager.partial_count(), 1);
        assert_eq!(manager.remove_block(peer_a, header_a.hash()), None);
        assert_eq!(manager.partial_count(), 1);

        assert_eq!(manager.remove_block(peer_b, header_b.hash()), Some(pos_b));
        assert_eq!(manager.partial_count(), 0);
    }

    #[test]
    fn remove_peer_only_removes_target_peer_partials() {
        let header_1 = sample_header(51);
        let header_2 = sample_header(52);
        let header_3 = sample_header(53);
        let pos_1 = sample_position(&header_1, 30);
        let pos_2 = sample_position(&header_2, 31);
        let pos_3 = sample_position(&header_3, 32);
        let cmpct_1 = sample_incomplete_cmpct(header_1, 1);
        let cmpct_2 = sample_incomplete_cmpct(header_2, 2);
        let cmpct_3 = sample_incomplete_cmpct(header_3, 3);
        let peer_1 = crate::p2p_bounds::PeerId::new(10);
        let peer_2 = crate::p2p_bounds::PeerId::new(20);
        let peer_3 = crate::p2p_bounds::PeerId::new(30);
        let now = std::time::Instant::now();

        let mut manager = super::CompactBlockManager::new();
        for (peer, pos, cmpct) in [
            (peer_1, pos_1, &cmpct_1),
            (peer_1, pos_2, &cmpct_2),
            (peer_2, pos_3, &cmpct_3),
        ] {
            assert!(matches!(
                manager.init_compact_block(
                    peer,
                    pos,
                    cmpct,
                    super::MempoolMatchOutcome::Matched(Vec::new()),
                    now,
                ),
                super::InitOutcome::NeedTransactions(_)
            ));
        }
        assert_eq!(manager.partial_count(), 3);

        manager.remove_peer(peer_3);
        assert_eq!(manager.partial_count(), 3);

        manager.remove_peer(peer_1);
        assert_eq!(manager.partial_count(), 1);
        assert_eq!(manager.remove_block(peer_1, header_1.hash()), None);
        assert_eq!(manager.remove_block(peer_1, header_2.hash()), None);
        assert_eq!(manager.remove_block(peer_2, header_3.hash()), Some(pos_3));
        assert_eq!(manager.partial_count(), 0);
    }

    #[test]
    fn reorg_removes_only_partials_above_fork_height() {
        let header_below = sample_header(61);
        let header_at = sample_header(62);
        let header_above = sample_header(63);
        let pos_below = sample_position(&header_below, 40);
        let pos_at = sample_position(&header_at, 41);
        let pos_above = sample_position(&header_above, 42);
        let cmpct_below = sample_incomplete_cmpct(header_below, 1);
        let cmpct_at = sample_incomplete_cmpct(header_at, 2);
        let cmpct_above = sample_incomplete_cmpct(header_above, 3);
        let peer = crate::p2p_bounds::PeerId::new(4);
        let now = std::time::Instant::now();

        let mut manager = super::CompactBlockManager::new();
        for (pos, cmpct) in [
            (pos_below, &cmpct_below),
            (pos_at, &cmpct_at),
            (pos_above, &cmpct_above),
        ] {
            assert!(matches!(
                manager.init_compact_block(
                    peer,
                    pos,
                    cmpct,
                    super::MempoolMatchOutcome::Matched(Vec::new()),
                    now,
                ),
                super::InitOutcome::NeedTransactions(_)
            ));
        }
        assert_eq!(manager.partial_count(), 3);

        manager.reorg(42);
        assert_eq!(manager.partial_count(), 3);

        manager.reorg(41);
        assert_eq!(manager.partial_count(), 2);
        assert_eq!(manager.remove_block(peer, header_above.hash()), None);
        assert_eq!(manager.remove_block(peer, header_at.hash()), Some(pos_at));
        assert_eq!(
            manager.remove_block(peer, header_below.hash()),
            Some(pos_below)
        );
        assert_eq!(manager.partial_count(), 0);
    }

    #[test]
    fn take_timeouts_returns_expired_entries_in_btreemap_key_order() {
        let header_a = sample_header(71);
        let header_b = sample_header(72);
        let header_c = sample_header(73);
        let header_fresh = sample_header(74);
        let pos_a = sample_position(&header_a, 50);
        let pos_b = sample_position(&header_b, 51);
        let pos_c = sample_position(&header_c, 52);
        let pos_fresh = sample_position(&header_fresh, 53);
        let cmpct_a = sample_incomplete_cmpct(header_a, 1);
        let cmpct_b = sample_incomplete_cmpct(header_b, 2);
        let cmpct_c = sample_incomplete_cmpct(header_c, 3);
        let cmpct_fresh = sample_incomplete_cmpct(header_fresh, 4);

        let peer_low = crate::p2p_bounds::PeerId::new(1);
        let peer_high = crate::p2p_bounds::PeerId::new(5);
        let start = std::time::Instant::now();
        let fresh_at = start + std::time::Duration::from_secs(1);

        let mut manager = super::CompactBlockManager::new();
        for (peer, pos, cmpct, requested_at) in [
            (peer_high, pos_c, &cmpct_c, start),
            (peer_low, pos_b, &cmpct_b, start),
            (peer_low, pos_a, &cmpct_a, start),
            (peer_high, pos_fresh, &cmpct_fresh, fresh_at),
        ] {
            assert!(matches!(
                manager.init_compact_block(
                    peer,
                    pos,
                    cmpct,
                    super::MempoolMatchOutcome::Matched(Vec::new()),
                    requested_at,
                ),
                super::InitOutcome::NeedTransactions(_)
            ));
        }
        assert_eq!(manager.partial_count(), 4);

        let mut expected = vec![
            ((peer_high, header_c.hash()), pos_c),
            ((peer_low, header_b.hash()), pos_b),
            ((peer_low, header_a.hash()), pos_a),
        ];
        expected.sort_by_key(|(key, _)| *key);
        let expected_pairs: Vec<(crate::p2p_bounds::PeerId, crate::chain::BlockPosition)> =
            expected
                .into_iter()
                .map(|((peer, _), pos)| (peer, pos))
                .collect();

        let timed_out = manager.take_timeouts(start + crate::p2p_bounds::COMPACT_BLOCK_TXN_TIMEOUT);
        assert_eq!(timed_out, expected_pairs);
        assert_eq!(manager.partial_count(), 1);
        assert_eq!(
            manager.remove_block(peer_high, header_fresh.hash()),
            Some(pos_fresh)
        );
        assert_eq!(manager.partial_count(), 0);
    }
}

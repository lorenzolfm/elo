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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MempoolMatch {
    pub(crate) short_id: crate::protocol::ShortTxId,
    pub(crate) wtxid: bitcoin_hashes::sha256d::Hash,
    pub(crate) raw: Vec<u8>,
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

#[derive(Clone, Debug, Default)]
struct RecentTxPool {
    entries: std::collections::VecDeque<(bitcoin_hashes::sha256d::Hash, Vec<u8>)>,
    bytes: usize,
}

impl RecentTxPool {
    fn assert_invariants(&self) {
        assert!(self.entries.len() <= crate::p2p_bounds::COMPACT_BLOCK_RECENT_TXS_MAX);
        assert!(self.bytes <= crate::p2p_bounds::COMPACT_BLOCK_RECENT_TXS_BYTES_MAX);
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

fn assemble_body(txns: &[Option<Vec<u8>>]) -> Vec<u8> {
    assert!(!txns.is_empty());
    assert!(txns.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
    let body_tx_bytes: usize = txns
        .iter()
        .map(|slot| slot.as_ref().expect("all transactions present").len())
        .sum();
    let mut body =
        Vec::with_capacity(crate::serialize::compact_size_length(txns.len()) + body_tx_bytes);
    crate::serialize::write_compact_size(&mut body, txns.len());
    for slot in txns {
        let raw = slot.as_ref().expect("all transactions present");
        body.extend_from_slice(raw);
    }
    body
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
        let tracked_bytes: usize = self.partials.values().map(|partial| partial.bytes).sum();
        assert_eq!(self.partial_bytes, tracked_bytes);
        self.recent_txs.assert_invariants();
    }

    pub(crate) fn record_recent_tx(&mut self, wtxid: bitcoin_hashes::sha256d::Hash, raw: Vec<u8>) {
        self.recent_txs.record(wtxid, raw);
    }

    #[cfg(test)]
    pub(crate) fn partial_count(&self) -> usize {
        self.assert_invariants();
        self.partials.len()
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
        mempool_matches: Vec<MempoolMatch>,
        now: std::time::Instant,
    ) -> Result<InitOutcome, crate::protocol::CmpctBlockError> {
        self.assert_invariants();
        let block_hash = cmpct_block.header.hash();
        assert_eq!(block_hash, position.hash());

        let total_txs = cmpct_block.total_tx_count();
        let mut txns: Vec<Option<Vec<u8>>> = vec![None; total_txs];
        let mut used_wtxids: std::collections::HashSet<bitcoin_hashes::sha256d::Hash> =
            std::collections::HashSet::with_capacity(total_txs.min(1024));
        let mut stored_bytes: usize = 0;

        let mut last_prefilled_index: Option<usize> = None;
        for prefilled in &cmpct_block.prefilled_txns {
            let absolute_index = match last_prefilled_index {
                None => prefilled.diff_index,
                Some(prev) => prev
                    .checked_add(prefilled.diff_index)
                    .and_then(|sum| sum.checked_add(1))
                    .ok_or(crate::protocol::CmpctBlockError::InvalidDiffIndex)?,
            };
            if absolute_index >= total_txs {
                return Err(crate::protocol::CmpctBlockError::InvalidDiffIndex);
            }
            last_prefilled_index = Some(absolute_index);
            let mut raw = Vec::new();
            prefilled.transaction.encode(&mut raw);
            let wtxid = prefilled.transaction.wtxid();
            if !used_wtxids.insert(wtxid) {
                return Ok(InitOutcome::Fallback(FallbackReason::DuplicateTxMatch));
            }
            stored_bytes = stored_bytes.saturating_add(raw.len());
            txns[absolute_index] = Some(raw);
        }

        let mut short_id_slots: std::collections::HashMap<crate::protocol::ShortTxId, usize> =
            std::collections::HashMap::with_capacity(cmpct_block.short_ids.len());
        let mut short_id_cursor = 0usize;
        for (slot_index, slot) in txns.iter().enumerate() {
            if slot.is_some() {
                continue;
            }
            let short_id = cmpct_block.short_ids[short_id_cursor];
            short_id_cursor += 1;
            if short_id_slots.insert(short_id, slot_index).is_some() {
                return Ok(InitOutcome::Fallback(FallbackReason::ShortIdCollision));
            }
        }
        assert_eq!(short_id_cursor, cmpct_block.short_ids.len());

        let mut slot_wtxids: Vec<Option<bitcoin_hashes::sha256d::Hash>> = vec![None; total_txs];
        for matched in mempool_matches {
            let Some(&slot_index) = short_id_slots.get(&matched.short_id) else {
                continue;
            };
            if let Some(existing_wtxid) = slot_wtxids[slot_index] {
                if existing_wtxid != matched.wtxid {
                    return Ok(InitOutcome::Fallback(FallbackReason::DuplicateTxMatch));
                }
                continue;
            }
            if !used_wtxids.insert(matched.wtxid) {
                return Ok(InitOutcome::Fallback(FallbackReason::DuplicateTxMatch));
            }
            stored_bytes = stored_bytes.saturating_add(matched.raw.len());
            slot_wtxids[slot_index] = Some(matched.wtxid);
            txns[slot_index] = Some(matched.raw);
        }

        let keys = siphash_keys(&cmpct_block.header, cmpct_block.nonce);
        for (wtxid, raw) in self.recent_txs.iter() {
            let short_id = short_tx_id(keys, wtxid);
            let Some(&slot_index) = short_id_slots.get(&short_id) else {
                continue;
            };
            if let Some(existing_wtxid) = slot_wtxids[slot_index] {
                if existing_wtxid != wtxid {
                    return Ok(InitOutcome::Fallback(FallbackReason::DuplicateTxMatch));
                }
                continue;
            }
            if !used_wtxids.insert(wtxid) {
                return Ok(InitOutcome::Fallback(FallbackReason::DuplicateTxMatch));
            }
            stored_bytes = stored_bytes.saturating_add(raw.len());
            slot_wtxids[slot_index] = Some(wtxid);
            txns[slot_index] = Some(raw.to_vec());
        }

        let mut missing_indices = Vec::new();
        for (index, slot) in txns.iter().enumerate() {
            if slot.is_none() {
                missing_indices.push(index);
            }
        }

        let key = (peer, block_hash);
        if let Some(previous) = self.partials.remove(&key) {
            self.partial_bytes = self
                .partial_bytes
                .checked_sub(previous.bytes)
                .expect("partial byte accounting matches entries");
        }

        if missing_indices.is_empty() {
            let raw_body = assemble_body(&txns);
            self.assert_invariants();
            return Ok(InitOutcome::Complete(FilledCompactBlock {
                position,
                header: cmpct_block.header,
                raw_body,
            }));
        }

        if self.partials.len() >= crate::p2p_bounds::COMPACT_BLOCK_IN_FLIGHT_MAX
            || self
                .partial_bytes
                .checked_add(stored_bytes)
                .is_none_or(|next| next > crate::p2p_bounds::COMPACT_BLOCK_PARTIAL_BYTES_MAX)
        {
            self.assert_invariants();
            return Ok(InitOutcome::Fallback(FallbackReason::ResourceLimit));
        }

        let request = crate::protocol::GetBlockTxn::new(block_hash, missing_indices.clone());
        self.partial_bytes += stored_bytes;
        self.partials.insert(
            key,
            PartiallyDownloadedBlock {
                position,
                header: cmpct_block.header,
                txns,
                missing_indices,
                requested_at: now,
                bytes: stored_bytes,
            },
        );
        self.assert_invariants();
        Ok(InitOutcome::NeedTransactions(request))
    }

    pub(crate) fn fill_block_txn(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        block_txn: &crate::protocol::BlockTxn,
    ) -> Result<Option<FilledCompactBlock>, crate::protocol::BlockTxnError> {
        self.assert_invariants();
        let key = (peer, block_txn.block_hash);
        let Some(mut partial) = self.partials.remove(&key) else {
            return Ok(None);
        };
        self.partial_bytes = self
            .partial_bytes
            .checked_sub(partial.bytes)
            .expect("partial byte accounting matches entries");
        self.assert_invariants();

        if block_txn.transactions.len() != partial.missing_indices.len() {
            return Err(crate::protocol::BlockTxnError::CountMismatch {
                expected: partial.missing_indices.len(),
                actual: block_txn.transactions.len(),
            });
        }

        for (&slot_index, tx) in partial
            .missing_indices
            .iter()
            .zip(block_txn.transactions.iter())
        {
            assert!(partial.txns[slot_index].is_none());
            let mut raw = Vec::new();
            tx.encode(&mut raw);
            partial.txns[slot_index] = Some(raw);
        }

        let raw_body = assemble_body(&partial.txns);
        Ok(Some(FilledCompactBlock {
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
        let expired_keys: Vec<(crate::p2p_bounds::PeerId, bitcoin_hashes::sha256d::Hash)> = self
            .partials
            .iter()
            .filter(|(_, partial)| {
                now.saturating_duration_since(partial.requested_at)
                    >= crate::p2p_bounds::COMPACT_BLOCK_TXN_TIMEOUT
            })
            .map(|(&key, _)| key)
            .collect();
        let mut timed_out = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            let partial = self
                .partials
                .remove(&key)
                .expect("expired key exists in partials");
            self.partial_bytes = self
                .partial_bytes
                .checked_sub(partial.bytes)
                .expect("partial byte accounting matches entries");
            timed_out.push((key.0, partial.position));
        }
        self.assert_invariants();
        timed_out
    }

    pub(crate) fn remove_block(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        block_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<crate::chain::BlockPosition> {
        self.assert_invariants();
        let removed = self.partials.remove(&(peer, block_hash))?;
        self.partial_bytes = self
            .partial_bytes
            .checked_sub(removed.bytes)
            .expect("partial byte accounting matches entries");
        self.assert_invariants();
        Some(removed.position)
    }

    pub(crate) fn remove_peer(&mut self, peer: crate::p2p_bounds::PeerId) {
        self.assert_invariants();
        let keys: Vec<(crate::p2p_bounds::PeerId, bitcoin_hashes::sha256d::Hash)> = self
            .partials
            .keys()
            .copied()
            .filter(|(p, _)| *p == peer)
            .collect();
        for key in keys {
            let removed = self
                .partials
                .remove(&key)
                .expect("peer key exists in partials");
            self.partial_bytes = self
                .partial_bytes
                .checked_sub(removed.bytes)
                .expect("partial byte accounting matches entries");
        }
        self.assert_invariants();
    }

    pub(crate) fn reorg(&mut self, fork_height: usize) {
        self.assert_invariants();
        let keys: Vec<(crate::p2p_bounds::PeerId, bitcoin_hashes::sha256d::Hash)> = self
            .partials
            .iter()
            .filter(|(_, partial)| partial.position.height().get() > fork_height)
            .map(|(&key, _)| key)
            .collect();
        for key in keys {
            let removed = self
                .partials
                .remove(&key)
                .expect("reorged key exists in partials");
            self.partial_bytes = self
                .partial_bytes
                .checked_sub(removed.bytes)
                .expect("partial byte accounting matches entries");
        }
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
                cmpct_block.header.hash(),
                0,
            );
            let keys = super::siphash_keys(&cmpct_block.header, cmpct_block.nonce);
            let mut mempool_matches = Vec::new();
            for prefilled in cmpct_block.prefilled_txns.iter().take(4) {
                let mut raw = Vec::new();
                prefilled.transaction.encode(&mut raw);
                let wtxid = prefilled.transaction.wtxid();
                manager.record_recent_tx(wtxid, raw.clone());
                mempool_matches.push(super::MempoolMatch {
                    short_id: super::short_tx_id(keys, wtxid),
                    wtxid,
                    raw,
                });
            }
            let _ =
                manager.init_compact_block(peer, position, &cmpct_block, mempool_matches, start);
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

        let cmpct = crate::protocol::CmpctBlock {
            header,
            nonce,
            short_ids: vec![sid_mempool, sid_recent, sid_missing],
            prefilled_txns: vec![crate::protocol::PrefilledTransaction {
                diff_index: 0,
                transaction: coinbase.clone(),
            }],
        };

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

        let outcome = manager
            .init_compact_block(
                peer,
                position,
                &cmpct,
                vec![super::MempoolMatch {
                    short_id: sid_mempool,
                    wtxid: tx_mempool.wtxid(),
                    raw: raw_mempool,
                }],
                start,
            )
            .unwrap();
        let super::InitOutcome::NeedTransactions(get_block_txn) = outcome else {
            panic!("expected NeedTransactions");
        };
        assert_eq!(get_block_txn.block_hash, header.hash());
        assert_eq!(get_block_txn.indexes, vec![3]);
        assert_eq!(manager.partial_count(), 1);

        let block_txn = crate::protocol::BlockTxn {
            block_hash: header.hash(),
            transactions: vec![tx_missing.clone()],
        };
        let filled = manager
            .fill_block_txn(peer, &block_txn)
            .unwrap()
            .expect("matching partial block");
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

        let colliding_cmpct = crate::protocol::CmpctBlock {
            header,
            nonce,
            short_ids: vec![sid_a, sid_a],
            prefilled_txns: vec![crate::protocol::PrefilledTransaction {
                diff_index: 0,
                transaction: coinbase.clone(),
            }],
        };
        let peer = crate::p2p_bounds::PeerId::new(1);
        let now = std::time::Instant::now();
        let mut manager = super::CompactBlockManager::new();
        assert_eq!(
            manager
                .init_compact_block(peer, position, &colliding_cmpct, Vec::new(), now)
                .unwrap(),
            super::InitOutcome::Fallback(super::FallbackReason::ShortIdCollision)
        );
        assert_eq!(manager.partial_count(), 0);

        let single_cmpct = crate::protocol::CmpctBlock {
            header,
            nonce,
            short_ids: vec![sid_a],
            prefilled_txns: vec![crate::protocol::PrefilledTransaction {
                diff_index: 0,
                transaction: coinbase,
            }],
        };
        let mut raw_a = Vec::new();
        tx_a.encode(&mut raw_a);
        let mut raw_b = Vec::new();
        tx_b.encode(&mut raw_b);
        assert_eq!(
            manager
                .init_compact_block(
                    peer,
                    position,
                    &single_cmpct,
                    vec![
                        super::MempoolMatch {
                            short_id: sid_a,
                            wtxid: tx_a.wtxid(),
                            raw: raw_a,
                        },
                        super::MempoolMatch {
                            short_id: sid_a,
                            wtxid: tx_b.wtxid(),
                            raw: raw_b,
                        },
                    ],
                    now,
                )
                .unwrap(),
            super::InitOutcome::Fallback(super::FallbackReason::DuplicateTxMatch)
        );
        assert_eq!(manager.partial_count(), 0);
    }

    #[test]
    fn timeout_and_blocktxn_count_mismatch() {
        let header = sample_header(13);
        let position = sample_position(&header, 14);
        let coinbase = sample_coinbase(1);
        let cmpct = crate::protocol::CmpctBlock {
            header,
            nonce: 5,
            short_ids: vec![crate::protocol::ShortTxId::from_bytes([1, 2, 3, 4, 5, 6])],
            prefilled_txns: vec![crate::protocol::PrefilledTransaction {
                diff_index: 0,
                transaction: coinbase,
            }],
        };
        let peer = crate::p2p_bounds::PeerId::new(2);
        let start = std::time::Instant::now();
        let mut manager = super::CompactBlockManager::new();
        let outcome = manager
            .init_compact_block(peer, position, &cmpct, Vec::new(), start)
            .unwrap();
        assert!(matches!(outcome, super::InitOutcome::NeedTransactions(_)));

        let bad_txn = crate::protocol::BlockTxn {
            block_hash: header.hash(),
            transactions: Vec::new(),
        };
        assert_eq!(
            manager.fill_block_txn(peer, &bad_txn),
            Err(crate::protocol::BlockTxnError::CountMismatch {
                expected: 1,
                actual: 0,
            })
        );
        assert_eq!(manager.partial_count(), 0);

        let _ = manager
            .init_compact_block(peer, position, &cmpct, Vec::new(), start)
            .unwrap();
        assert!(manager.take_timeouts(start).is_empty());
        let timed_out = manager.take_timeouts(start + crate::p2p_bounds::COMPACT_BLOCK_TXN_TIMEOUT);
        assert_eq!(timed_out, vec![(peer, position)]);
        assert_eq!(manager.partial_count(), 0);
    }
}

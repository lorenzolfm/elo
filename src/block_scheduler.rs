pub(crate) const BLOCK_HEAD_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

const DELIVERY_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

const HEAD_STALL_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);

const DELIVERY_SAMPLES_MAX: usize = crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX;

const _: () = assert!(!BLOCK_HEAD_STALL_TIMEOUT.is_zero());
const _: () =
    assert!(BLOCK_HEAD_STALL_TIMEOUT.as_secs() < crate::net_processing::BLOCK_STALL_WARN.as_secs());
const _: () = assert!(!DELIVERY_WINDOW.is_zero());
const _: () = assert!(!HEAD_STALL_COOLDOWN.is_zero());
const _: () = assert!(DELIVERY_SAMPLES_MAX >= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);

#[derive(Debug)]
enum DownloadSlot {
    Unassigned(crate::chain::BlockPosition),
    InFlight {
        position: crate::chain::BlockPosition,
        peer: crate::peer_manager::PeerId,
        assigned_at: std::time::Instant,
        stall_warned: bool,
    },
    Buffered(Box<crate::block::CheckedBlock>),
}

impl DownloadSlot {
    fn position(&self) -> crate::chain::BlockPosition {
        match self {
            DownloadSlot::Unassigned(position) | DownloadSlot::InFlight { position, .. } => {
                *position
            }
            DownloadSlot::Buffered(block) => block.position(),
        }
    }

    fn height(&self) -> std::num::NonZeroUsize {
        self.position().height()
    }
}

#[derive(Clone, Debug, Default)]
struct PeerDeliveryStats {
    recent: std::collections::VecDeque<std::time::Instant>,
    head_stalled_at: Option<std::time::Instant>,
}

impl PeerDeliveryStats {
    fn record_delivery(&mut self, now: std::time::Instant) {
        self.prune(now);
        if self.recent.len() == DELIVERY_SAMPLES_MAX {
            let _ = self.recent.pop_front();
        }
        self.recent.push_back(now);
        self.head_stalled_at = None;
        assert!(self.recent.len() <= DELIVERY_SAMPLES_MAX);
    }

    fn prune(&mut self, now: std::time::Instant) {
        while let Some(&front) = self.recent.front() {
            if now.saturating_duration_since(front) > DELIVERY_WINDOW {
                let _ = self.recent.pop_front();
            } else {
                break;
            }
        }
    }

    fn recent_deliveries(&self, now: std::time::Instant) -> usize {
        self.recent
            .iter()
            .filter(|&&ts| now.saturating_duration_since(ts) <= DELIVERY_WINDOW)
            .count()
    }

    fn is_penalized(&self, now: std::time::Instant) -> bool {
        self.head_stalled_at
            .is_some_and(|at| now.saturating_duration_since(at) < HEAD_STALL_COOLDOWN)
    }

    fn mark_head_stalled(&mut self, now: std::time::Instant) {
        self.head_stalled_at = Some(now);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeerCandidate {
    pub(crate) peer: crate::peer_manager::PeerId,
    pub(crate) best_work: Option<crate::pow::Work>,
    pub(crate) best_height: Option<usize>,
    pub(crate) ping_time: Option<std::time::Duration>,
}

#[derive(Debug)]
pub(crate) struct ScheduledRequest {
    pub(crate) peer: crate::peer_manager::PeerId,
    pub(crate) get_data: crate::protocol::GetData,
}

#[derive(Debug, Default)]
pub(crate) struct SchedulerTickOutcome {
    pub(crate) timed_out_peers: Vec<crate::peer_manager::PeerId>,
    pub(crate) stalls: Vec<(crate::peer_manager::PeerId, crate::net::StallWarning)>,
    pub(crate) reassigned_from: Option<crate::peer_manager::PeerId>,
}

#[derive(Debug, Default)]
pub(crate) struct BlockScheduler {
    slots: std::collections::VecDeque<DownloadSlot>,
    peer_in_flight: std::collections::BTreeMap<crate::peer_manager::PeerId, usize>,
    delivery: std::collections::BTreeMap<crate::peer_manager::PeerId, PeerDeliveryStats>,
}

impl BlockScheduler {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn clear(&mut self) {
        self.slots.clear();
        self.peer_in_flight.clear();
        self.delivery.clear();
    }

    pub(crate) fn in_flight_count(&self) -> usize {
        let total: usize = self.peer_in_flight.values().copied().sum();
        assert!(total <= crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX);
        total
    }

    pub(crate) fn buffered_count(&self) -> usize {
        let count = self
            .slots
            .iter()
            .filter(|slot| matches!(slot, DownloadSlot::Buffered(_)))
            .count();
        assert!(count <= crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX);
        count
    }

    pub(crate) fn peer_in_flight_count(&self, peer: crate::peer_manager::PeerId) -> usize {
        let count = self.peer_in_flight.get(&peer).copied().unwrap_or(0);
        assert!(count <= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
        count
    }

    pub(crate) fn peer_in_flight_heights(&self, peer: crate::peer_manager::PeerId) -> Vec<usize> {
        let expected = self.peer_in_flight_count(peer);
        let mut heights = Vec::with_capacity(expected);
        for slot in &self.slots {
            if let DownloadSlot::InFlight {
                position,
                peer: owner,
                ..
            } = slot
                && *owner == peer
            {
                heights.push(position.height().get());
            }
        }
        assert_eq!(heights.len(), expected);
        assert!(heights.len() <= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
        heights
    }

    pub(crate) fn active_peers(&self) -> impl Iterator<Item = crate::peer_manager::PeerId> + '_ {
        self.peer_in_flight.keys().copied()
    }

    pub(crate) fn peer_active_stall(
        &self,
        peer: crate::peer_manager::PeerId,
        now: std::time::Instant,
    ) -> Option<crate::net::StallWarning> {
        let earliest = self
            .slots
            .iter()
            .filter_map(|slot| match *slot {
                DownloadSlot::InFlight {
                    peer: owner,
                    assigned_at,
                    stall_warned: true,
                    ..
                } if owner == peer => Some(assigned_at),
                _ => None,
            })
            .min()?;
        assert!(earliest <= now);
        Some(crate::net::StallWarning::new(
            crate::net_processing::StallKind::Block,
            now.duration_since(earliest),
        ))
    }

    pub(crate) fn release_peer(&mut self, peer: crate::peer_manager::PeerId) {
        let mut released: usize = 0;
        for slot in &mut self.slots {
            if let DownloadSlot::InFlight {
                position,
                peer: owner,
                ..
            } = *slot
                && owner == peer
            {
                *slot = DownloadSlot::Unassigned(position);
                released += 1;
            }
        }
        let tracked = self.peer_in_flight.remove(&peer).unwrap_or(0);
        assert_eq!(released, tracked);
        let _ = self.delivery.remove(&peer);
        self.trim_trailing_unassigned();
    }

    fn release_peer_slots_for_reassign(
        &mut self,
        peer: crate::peer_manager::PeerId,
        now: std::time::Instant,
    ) {
        let mut released: usize = 0;
        for slot in &mut self.slots {
            if let DownloadSlot::InFlight {
                position,
                peer: owner,
                ..
            } = *slot
                && owner == peer
            {
                *slot = DownloadSlot::Unassigned(position);
                released += 1;
            }
        }
        let tracked = self.peer_in_flight.remove(&peer).unwrap_or(0);
        assert_eq!(released, tracked);
        self.delivery
            .entry(peer)
            .or_default()
            .mark_head_stalled(now);
        self.trim_trailing_unassigned();
    }

    fn trim_trailing_unassigned(&mut self) {
        while matches!(self.slots.back(), Some(DownloadSlot::Unassigned(_))) {
            let _ = self.slots.pop_back();
        }
    }

    pub(crate) fn reorg(&mut self, fork_height: usize, connected_height: usize) {
        assert!(fork_height < usize::MAX);
        assert!(connected_height <= fork_height);
        self.assert_invariants(connected_height);
        let keep = fork_height.saturating_sub(connected_height);
        while self.slots.len() > keep {
            if let Some(DownloadSlot::InFlight { peer, .. }) = self.slots.pop_back() {
                self.decrement_peer_in_flight(peer);
            }
        }
        self.trim_trailing_unassigned();
        self.assert_invariants(connected_height);
    }

    pub(crate) fn match_block(
        &self,
        chain: &crate::chain::Chain,
        peer: crate::peer_manager::PeerId,
        header: crate::block::BlockHeader,
    ) -> Option<crate::block::MatchedHeader> {
        let hash = header.hash();
        let matched = self.slots.iter().find_map(|slot| match *slot {
            DownloadSlot::InFlight {
                position,
                peer: owner,
                ..
            } if owner == peer && position.hash() == hash => {
                crate::block::MatchedHeader::new(position, header)
            }
            DownloadSlot::Unassigned(_)
            | DownloadSlot::InFlight { .. }
            | DownloadSlot::Buffered(_) => None,
        })?;
        assert_eq!(
            chain.block_position(matched.position().height()),
            Some(matched.position())
        );
        Some(matched)
    }

    pub(crate) fn accept_block(
        &mut self,
        chain: &mut crate::chain::Chain,
        peer: crate::peer_manager::PeerId,
        block: crate::block::CheckedBlock,
        now: std::time::Instant,
    ) -> Result<Option<crate::net_processing::ConnectedBlocks>, crate::utxo::ConnectError> {
        let connected_before = chain.connected_height();
        self.assert_invariants(connected_before);
        let expected = connected_before + 1;
        let position = block.position();
        let height = position.height().get();
        assert!(height >= expected);
        let offset = height - expected;
        assert!(offset < self.slots.len());
        assert!(matches!(
            self.slots.get(offset),
            Some(DownloadSlot::InFlight {
                position: in_flight_pos,
                peer: owner,
                ..
            }) if *in_flight_pos == position && *owner == peer
        ));

        if height > expected {
            if let Some(slot) = self.slots.get_mut(offset) {
                *slot = DownloadSlot::Buffered(Box::new(block));
            }
            self.decrement_peer_in_flight(peer);
            self.delivery.entry(peer).or_default().record_delivery(now);
            self.assert_invariants(connected_before);
            return Ok(None);
        }

        assert_eq!(offset, 0);
        let buffered: Vec<&crate::block::CheckedBlock> = self
            .slots
            .iter()
            .skip(1)
            .map_while(|slot| match slot {
                DownloadSlot::Buffered(checked) => Some(checked.as_ref()),
                DownloadSlot::Unassigned(_) | DownloadSlot::InFlight { .. } => None,
            })
            .collect();
        let (first, rest) = chain.connect_blocks(&block, &buffered)?;
        assert_eq!(rest.len(), buffered.len());
        assert!(rest.len() < crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX);

        let drained_front = self.slots.pop_front();
        assert!(matches!(
            drained_front,
            Some(DownloadSlot::InFlight {
                position: in_flight_pos,
                peer: owner,
                ..
            }) if in_flight_pos == position && owner == peer
        ));
        for _ in 0..rest.len() {
            let drained = self.slots.pop_front();
            assert!(matches!(drained, Some(DownloadSlot::Buffered(_))));
        }
        self.decrement_peer_in_flight(peer);
        self.delivery.entry(peer).or_default().record_delivery(now);
        self.trim_trailing_unassigned();
        self.assert_invariants(chain.connected_height());
        Ok(Some(crate::net_processing::ConnectedBlocks::new(
            first, rest,
        )))
    }

    pub(crate) fn tick(
        &mut self,
        chain: &crate::chain::Chain,
        candidates: &[PeerCandidate],
        now: std::time::Instant,
    ) -> SchedulerTickOutcome {
        let connected_height = chain.connected_height();
        self.assert_invariants(connected_height);

        let mut timed_out_set = std::collections::BTreeSet::new();
        let mut peer_already_warned = std::collections::BTreeSet::new();
        for slot in &self.slots {
            if let DownloadSlot::InFlight {
                peer,
                assigned_at,
                stall_warned,
                ..
            } = *slot
            {
                assert!(assigned_at <= now);
                if now >= assigned_at + crate::net_processing::BLOCK_TIMEOUT {
                    timed_out_set.insert(peer);
                }
                if stall_warned {
                    peer_already_warned.insert(peer);
                }
            }
        }

        let mut newly_warned: std::collections::BTreeMap<
            crate::peer_manager::PeerId,
            std::time::Instant,
        > = std::collections::BTreeMap::new();
        for slot in &mut self.slots {
            if let DownloadSlot::InFlight {
                peer,
                assigned_at,
                stall_warned,
                ..
            } = slot
                && !timed_out_set.contains(peer)
                && !*stall_warned
                && now >= *assigned_at + crate::net_processing::BLOCK_STALL_WARN
            {
                *stall_warned = true;
                if !peer_already_warned.contains(peer) {
                    newly_warned
                        .entry(*peer)
                        .and_modify(|earliest| *earliest = (*earliest).min(*assigned_at))
                        .or_insert(*assigned_at);
                }
            }
        }

        let stalls: Vec<(crate::peer_manager::PeerId, crate::net::StallWarning)> = newly_warned
            .into_iter()
            .map(|(peer, earliest)| {
                (
                    peer,
                    crate::net::StallWarning::new(
                        crate::net_processing::StallKind::Block,
                        now.duration_since(earliest),
                    ),
                )
            })
            .collect();

        let mut reassigned_from = None;
        if let Some(&DownloadSlot::InFlight {
            position,
            peer: head_peer,
            assigned_at,
            ..
        }) = self.slots.front()
            && !timed_out_set.contains(&head_peer)
        {
            let window_pressure = self.slots.len() == crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX
                || self.buffered_count() > 0;
            let has_alternative = self.has_alternative_candidate(
                chain,
                candidates,
                head_peer,
                position.height().get(),
            );
            if window_pressure && has_alternative && now >= assigned_at + BLOCK_HEAD_STALL_TIMEOUT {
                self.release_peer_slots_for_reassign(head_peer, now);
                reassigned_from = Some(head_peer);
            }
        }

        let timed_out_peers: Vec<crate::peer_manager::PeerId> = timed_out_set.into_iter().collect();
        self.assert_invariants(connected_height);
        SchedulerTickOutcome {
            timed_out_peers,
            stalls,
            reassigned_from,
        }
    }

    pub(crate) fn assign(
        &mut self,
        chain: &crate::chain::Chain,
        candidates: &[PeerCandidate],
        now: std::time::Instant,
    ) -> Vec<ScheduledRequest> {
        let connected_height = chain.connected_height();
        self.assert_invariants(connected_height);
        if candidates.is_empty() {
            return Vec::new();
        }

        let tip_height = chain.tip().height();
        let tip_work = chain.tip().work();
        let window_limit = crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX
            .min(tip_height.saturating_sub(connected_height));

        while self.slots.len() < window_limit {
            let next_height_usize = connected_height + 1 + self.slots.len();
            let Some(next_height) = std::num::NonZeroUsize::new(next_height_usize) else {
                break;
            };
            let Some(position) = chain.block_position(next_height) else {
                break;
            };
            self.slots.push_back(DownloadSlot::Unassigned(position));
        }

        let has_tier0 = candidates.iter().any(|c| c.best_work >= Some(tip_work));
        let has_tier1 = candidates
            .iter()
            .any(|c| c.best_height.is_some_and(|h| h > connected_height));

        let mut assigned_by_peer: std::collections::BTreeMap<
            crate::peer_manager::PeerId,
            Vec<crate::chain::BlockPosition>,
        > = std::collections::BTreeMap::new();

        for idx in 0..self.slots.len() {
            let Some(&DownloadSlot::Unassigned(position)) = self.slots.get(idx) else {
                continue;
            };
            let slot_height = position.height().get();
            let Some(selected_peer) = self.select_best_candidate(
                candidates,
                tip_work,
                connected_height,
                slot_height,
                has_tier0,
                has_tier1,
                now,
            ) else {
                continue;
            };

            if let Some(slot) = self.slots.get_mut(idx) {
                *slot = DownloadSlot::InFlight {
                    position,
                    peer: selected_peer,
                    assigned_at: now,
                    stall_warned: false,
                };
            }
            self.increment_peer_in_flight(selected_peer);
            assigned_by_peer
                .entry(selected_peer)
                .or_default()
                .push(position);
        }

        self.trim_trailing_unassigned();
        self.assert_invariants(connected_height);

        let mut requests = Vec::with_capacity(assigned_by_peer.len());
        for (peer, positions) in assigned_by_peer {
            let mut iter = positions.into_iter();
            let Some(first) = iter.next() else {
                continue;
            };
            let rest: Vec<bitcoin_hashes::sha256d::Hash> =
                iter.map(|position| position.hash()).collect();
            requests.push(ScheduledRequest {
                peer,
                get_data: crate::protocol::GetData::witness_blocks(first.hash(), rest),
            });
        }
        requests
    }

    pub(crate) fn next_wake(
        &self,
        chain: &crate::chain::Chain,
        candidates: &[PeerCandidate],
    ) -> Option<std::time::Instant> {
        let mut peer_warned: std::collections::BTreeSet<crate::peer_manager::PeerId> =
            std::collections::BTreeSet::new();
        let mut peer_earliest: std::collections::BTreeMap<
            crate::peer_manager::PeerId,
            std::time::Instant,
        > = std::collections::BTreeMap::new();

        for slot in &self.slots {
            if let DownloadSlot::InFlight {
                peer,
                assigned_at,
                stall_warned,
                ..
            } = *slot
            {
                if stall_warned {
                    peer_warned.insert(peer);
                }
                peer_earliest
                    .entry(peer)
                    .and_modify(|earliest| *earliest = (*earliest).min(assigned_at))
                    .or_insert(assigned_at);
            }
        }

        let mut wake: Option<std::time::Instant> = None;
        for (peer, earliest) in peer_earliest {
            let timeout = earliest + crate::net_processing::BLOCK_TIMEOUT;
            let peer_wake = if peer_warned.contains(&peer) {
                timeout
            } else {
                (earliest + crate::net_processing::BLOCK_STALL_WARN).min(timeout)
            };
            wake = Some(wake.map_or(peer_wake, |current| current.min(peer_wake)));
        }

        if let Some(&DownloadSlot::InFlight {
            position,
            peer: head_peer,
            assigned_at,
            ..
        }) = self.slots.front()
        {
            let window_pressure = self.slots.len() == crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX
                || self.buffered_count() > 0;
            if window_pressure
                && self.has_alternative_candidate(
                    chain,
                    candidates,
                    head_peer,
                    position.height().get(),
                )
            {
                let head_wake = assigned_at + BLOCK_HEAD_STALL_TIMEOUT;
                wake = Some(wake.map_or(head_wake, |current| current.min(head_wake)));
            }
        }

        wake
    }

    fn has_alternative_candidate(
        &self,
        chain: &crate::chain::Chain,
        candidates: &[PeerCandidate],
        excluded_peer: crate::peer_manager::PeerId,
        slot_height: usize,
    ) -> bool {
        let tip_work = chain.tip().work();
        let connected_height = chain.connected_height();
        let has_tier0 = candidates.iter().any(|c| c.best_work >= Some(tip_work));
        let has_tier1 = candidates
            .iter()
            .any(|c| c.best_height.is_some_and(|h| h > connected_height));
        candidates.iter().any(|candidate| {
            candidate.peer != excluded_peer
                && self.peer_in_flight_count(candidate.peer)
                    < crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
                && candidate_tier(
                    candidate,
                    tip_work,
                    connected_height,
                    slot_height,
                    has_tier0,
                    has_tier1,
                )
                .is_some()
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "candidate ranking takes tip work, heights, tier availability, and timestamp"
    )]
    fn select_best_candidate(
        &self,
        candidates: &[PeerCandidate],
        tip_work: crate::pow::Work,
        connected_height: usize,
        slot_height: usize,
        has_tier0: bool,
        has_tier1: bool,
        now: std::time::Instant,
    ) -> Option<crate::peer_manager::PeerId> {
        candidates
            .iter()
            .filter_map(|candidate| {
                let in_flight = self.peer_in_flight_count(candidate.peer);
                if in_flight >= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX {
                    return None;
                }
                let tier = candidate_tier(
                    candidate,
                    tip_work,
                    connected_height,
                    slot_height,
                    has_tier0,
                    has_tier1,
                )?;
                let stats = self.delivery.get(&candidate.peer);
                let penalized = stats.is_some_and(|s| s.is_penalized(now));
                let recent_deliveries = stats.map_or(0, |s| s.recent_deliveries(now));
                let rtt_rank = candidate
                    .ping_time
                    .map_or((1_u8, std::time::Duration::MAX), |rtt| (0_u8, rtt));
                let key = (
                    tier,
                    penalized,
                    std::cmp::Reverse(recent_deliveries),
                    rtt_rank,
                    in_flight,
                    candidate.peer,
                );
                Some((key, candidate.peer))
            })
            .min_by_key(|(key, _)| *key)
            .map(|(_, peer)| peer)
    }

    fn increment_peer_in_flight(&mut self, peer: crate::peer_manager::PeerId) {
        let entry = self.peer_in_flight.entry(peer).or_insert(0);
        assert!(*entry < crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
        *entry += 1;
    }

    fn decrement_peer_in_flight(&mut self, peer: crate::peer_manager::PeerId) {
        if let Some(count) = self.peer_in_flight.get_mut(&peer) {
            assert!(*count > 0);
            *count -= 1;
            if *count == 0 {
                let _ = self.peer_in_flight.remove(&peer);
            }
        } else {
            unreachable!("in-flight peer must be tracked");
        }
    }

    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn assert_invariants(&self, connected_height: usize) {
        assert!(self.slots.len() <= crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX);
        if let Some(front) = self.slots.front() {
            assert!(!matches!(front, DownloadSlot::Buffered(_)));
        }
        let mut counts: std::collections::BTreeMap<crate::peer_manager::PeerId, usize> =
            std::collections::BTreeMap::new();
        for (offset, slot) in self.slots.iter().enumerate() {
            assert_eq!(slot.height().get(), connected_height + 1 + offset);
            if let DownloadSlot::InFlight { peer, .. } = *slot {
                let entry = counts.entry(peer).or_insert(0);
                *entry += 1;
                assert!(*entry <= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
            }
        }
        assert_eq!(self.peer_in_flight, counts);
    }
}

fn candidate_tier(
    candidate: &PeerCandidate,
    tip_work: crate::pow::Work,
    connected_height: usize,
    slot_height: usize,
    has_tier0: bool,
    has_tier1: bool,
) -> Option<u8> {
    assert!(slot_height > connected_height);
    if candidate.best_work >= Some(tip_work) {
        Some(0)
    } else if candidate
        .best_height
        .is_some_and(|height| height >= slot_height)
    {
        Some(1)
    } else if !has_tier0 && !has_tier1 && candidate.best_height.is_none() {
        Some(2)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn mine_regtest_block(
        height: usize,
        prev: crate::block::BlockHeader,
        tag: u32,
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
                value: 0,
                script_pubkey: vec![0x51],
            }],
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

    fn mine_regtest_chain(
        mut prev: crate::block::BlockHeader,
        start_height: usize,
        count: usize,
        tag: u32,
    ) -> Vec<crate::block::Block> {
        let mut blocks = Vec::with_capacity(count);
        for offset in 0..count {
            let block = mine_regtest_block(start_height + offset, prev, tag);
            prev = block.header;
            blocks.push(block);
        }
        blocks
    }

    fn extend_chain(chain: &mut crate::chain::Chain, blocks: &[crate::block::Block]) {
        let header_list: Vec<crate::block::BlockHeader> =
            blocks.iter().map(|block| block.header).collect();
        let headers = crate::fixtures::headers_batch(&header_list);
        let clock = u64::from(blocks.last().unwrap().header.time);
        chain.extend(headers, clock).unwrap();
    }

    fn checked_block(
        chain: &crate::chain::Chain,
        height: usize,
        block: &crate::block::Block,
    ) -> crate::block::CheckedBlock {
        let mut payload = Vec::new();
        block.encode(&mut payload);
        let pos = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        let matched = crate::block::MatchedHeader::new(pos, block.header).unwrap();
        matched
            .decode_body(&mut payload[crate::block::BLOCK_HEADER_SIZE..].as_ref())
            .unwrap()
            .check()
            .unwrap()
    }

    #[test]
    fn schedules_across_multiple_peers_with_strict_per_peer_and_global_bounds() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 140, 1);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let now = std::time::Instant::now();
        let candidates: Vec<super::PeerCandidate> = (1_u64..=10)
            .map(|id| super::PeerCandidate {
                peer: crate::peer_manager::PeerId::new(id),
                best_work: Some(tip_work),
                best_height: Some(140),
                ping_time: Some(std::time::Duration::from_millis(20)),
            })
            .collect();

        let mut scheduler = super::BlockScheduler::new();
        let requests = scheduler.assign(&chain, &candidates, now);
        assert_eq!(
            scheduler.in_flight_count(),
            crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX
        );
        assert_eq!(requests.len(), 10);

        let mut seen_heights = std::collections::BTreeSet::new();
        for c in &candidates {
            let heights = scheduler.peer_in_flight_heights(c.peer);
            assert!(!heights.is_empty());
            assert!(heights.len() <= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
            for h in heights {
                assert!(seen_heights.insert(h));
            }
        }
        assert_eq!(
            seen_heights.len(),
            crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX
        );
    }

    #[test]
    fn ranks_candidates_by_rtt_and_delivery_rate_not_peer_id() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 20, 2);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let slow_id = crate::peer_manager::PeerId::new(1);
        let fast_id = crate::peer_manager::PeerId::new(9);
        let candidates = vec![
            super::PeerCandidate {
                peer: slow_id,
                best_work: Some(tip_work),
                best_height: Some(20),
                ping_time: Some(std::time::Duration::from_millis(250)),
            },
            super::PeerCandidate {
                peer: fast_id,
                best_work: Some(tip_work),
                best_height: Some(20),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
        ];

        let now = std::time::Instant::now();
        let mut scheduler = super::BlockScheduler::new();
        let requests = scheduler.assign(&chain, &candidates, now);
        assert_eq!(requests.len(), 2);
        assert_eq!(
            scheduler.peer_in_flight_count(fast_id),
            crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
        );
        assert_eq!(scheduler.peer_in_flight_count(slow_id), 4);
    }

    #[test]
    fn release_peer_preserves_buffered_blocks_and_reassigns_only_dropped_peer() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 4, 3);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let p2 = crate::peer_manager::PeerId::new(2);
        let candidates = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];

        let now = std::time::Instant::now();
        let mut scheduler = super::BlockScheduler::new();
        let _ = scheduler.assign(&chain, &candidates, now);
        assert_eq!(scheduler.peer_in_flight_heights(p1), vec![1, 3]);
        assert_eq!(scheduler.peer_in_flight_heights(p2), vec![2, 4]);

        let b2 = checked_block(&chain, 2, &blocks[1]);
        assert!(
            scheduler
                .accept_block(&mut chain, p2, b2, now)
                .unwrap()
                .is_none()
        );
        let b4 = checked_block(&chain, 4, &blocks[3]);
        assert!(
            scheduler
                .accept_block(&mut chain, p2, b4, now)
                .unwrap()
                .is_none()
        );
        assert_eq!(scheduler.buffered_count(), 2);
        assert_eq!(scheduler.peer_in_flight_count(p2), 0);

        scheduler.release_peer(p1);
        assert_eq!(scheduler.buffered_count(), 2);
        assert_eq!(scheduler.peer_in_flight_count(p1), 0);

        let reassigned = scheduler.assign(&chain, &[candidates[1]], now);
        assert_eq!(reassigned.len(), 1);
        assert_eq!(reassigned[0].peer, p2);
        assert_eq!(scheduler.peer_in_flight_heights(p2), vec![1, 3]);
        assert_eq!(scheduler.buffered_count(), 2);

        let b1 = checked_block(&chain, 1, &blocks[0]);
        let connected = scheduler
            .accept_block(&mut chain, p2, b1, now)
            .unwrap()
            .unwrap();
        let (first, rest) = connected.into_parts();
        assert_eq!(first.height().get(), 1);
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].height().get(), 2);
        assert_eq!(chain.connected_height(), 2);
        assert_eq!(scheduler.buffered_count(), 1);
    }

    #[test]
    fn head_of_line_stall_reassigns_oldest_slot_before_600s_timeout() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 4, 4);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let p2 = crate::peer_manager::PeerId::new(2);
        let candidates = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];

        let t0 = std::time::Instant::now();
        let mut scheduler = super::BlockScheduler::new();
        let _ = scheduler.assign(&chain, &candidates, t0);
        assert_eq!(scheduler.peer_in_flight_heights(p1), vec![1, 3]);

        let b2 = checked_block(&chain, 2, &blocks[1]);
        assert!(
            scheduler
                .accept_block(&mut chain, p2, b2, t0)
                .unwrap()
                .is_none()
        );
        assert_eq!(scheduler.buffered_count(), 1);

        let t1 = t0 + super::BLOCK_HEAD_STALL_TIMEOUT;
        let outcome = scheduler.tick(&chain, &candidates, t1);
        assert_eq!(outcome.reassigned_from, Some(p1));
        assert!(outcome.timed_out_peers.is_empty());
        assert_eq!(scheduler.peer_in_flight_count(p1), 0);
        assert_eq!(scheduler.buffered_count(), 1);

        let requests = scheduler.assign(&chain, &candidates, t1);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].peer, p2);
        assert_eq!(scheduler.peer_in_flight_heights(p2), vec![1, 3, 4]);
    }

    #[test]
    fn reorg_truncates_slots_across_peers_and_keeps_counts_exact() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 6, 5);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let p2 = crate::peer_manager::PeerId::new(2);
        let candidates = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(6),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(tip_work),
                best_height: Some(6),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];

        let now = std::time::Instant::now();
        let mut scheduler = super::BlockScheduler::new();
        let _ = scheduler.assign(&chain, &candidates, now);
        assert_eq!(scheduler.peer_in_flight_heights(p1), vec![1, 3, 5]);
        assert_eq!(scheduler.peer_in_flight_heights(p2), vec![2, 4, 6]);

        scheduler.reorg(3, 0);
        assert_eq!(scheduler.peer_in_flight_heights(p1), vec![1, 3]);
        assert_eq!(scheduler.peer_in_flight_heights(p2), vec![2]);
        assert_eq!(scheduler.in_flight_count(), 3);

        scheduler.reorg(0, 0);
        assert_eq!(scheduler.in_flight_count(), 0);
        assert_eq!(scheduler.peer_in_flight_count(p1), 0);
        assert_eq!(scheduler.peer_in_flight_count(p2), 0);
    }

    #[test]
    fn stall_warning_emits_once_and_block_timeout_disconnects_peer_only() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 2, 6);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let candidates = vec![super::PeerCandidate {
            peer: p1,
            best_work: Some(tip_work),
            best_height: Some(2),
            ping_time: Some(std::time::Duration::from_millis(20)),
        }];

        let now = std::time::Instant::now();
        let mut scheduler = super::BlockScheduler::new();
        let _ = scheduler.assign(&chain, &candidates, now);

        let before_warn = now + std::time::Duration::from_secs(59);
        let t0 = scheduler.tick(&chain, &candidates, before_warn);
        assert!(t0.stalls.is_empty());
        assert!(t0.timed_out_peers.is_empty());

        let at_warn = now + crate::net_processing::BLOCK_STALL_WARN;
        let t1 = scheduler.tick(&chain, &candidates, at_warn);
        assert_eq!(t1.stalls.len(), 1);
        assert_eq!(t1.stalls[0].0, p1);
        assert!(t1.timed_out_peers.is_empty());

        let after_warn =
            now + crate::net_processing::BLOCK_STALL_WARN + std::time::Duration::from_secs(10);
        let t2 = scheduler.tick(&chain, &candidates, after_warn);
        assert!(t2.stalls.is_empty());
        assert!(t2.timed_out_peers.is_empty());

        let at_timeout = now + crate::net_processing::BLOCK_TIMEOUT;
        let t3 = scheduler.tick(&chain, &candidates, at_timeout);
        assert_eq!(t3.timed_out_peers, vec![p1]);
        scheduler.release_peer(p1);
        assert_eq!(scheduler.in_flight_count(), 0);
        assert_eq!(scheduler.peer_in_flight_count(p1), 0);
    }

    #[test]
    fn tier_fallback_prefers_tip_work_then_above_connected_then_unknown_height() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 4, 7);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p_tier0 = crate::peer_manager::PeerId::new(1);
        let p_tier1 = crate::peer_manager::PeerId::new(2);
        let p_tier2 = crate::peer_manager::PeerId::new(3);
        let now = std::time::Instant::now();

        let mut scheduler = super::BlockScheduler::new();
        let all_three = vec![
            super::PeerCandidate {
                peer: p_tier2,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(5)),
            },
            super::PeerCandidate {
                peer: p_tier1,
                best_work: None,
                best_height: Some(2),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
            super::PeerCandidate {
                peer: p_tier0,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(50)),
            },
        ];
        let _ = scheduler.assign(&chain, &all_three, now);
        assert_eq!(scheduler.peer_in_flight_heights(p_tier0), vec![1, 2, 3, 4]);
        assert_eq!(scheduler.peer_in_flight_count(p_tier1), 0);
        assert_eq!(scheduler.peer_in_flight_count(p_tier2), 0);

        scheduler.clear();
        let tier1_and_2 = vec![
            super::PeerCandidate {
                peer: p_tier2,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(5)),
            },
            super::PeerCandidate {
                peer: p_tier1,
                best_work: None,
                best_height: Some(2),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
        ];
        let _ = scheduler.assign(&chain, &tier1_and_2, now);
        assert_eq!(scheduler.peer_in_flight_heights(p_tier1), vec![1, 2]);
        assert_eq!(scheduler.peer_in_flight_count(p_tier2), 0);

        scheduler.clear();
        let only_tier2 = vec![super::PeerCandidate {
            peer: p_tier2,
            best_work: None,
            best_height: None,
            ping_time: Some(std::time::Duration::from_millis(5)),
        }];
        let _ = scheduler.assign(&chain, &only_tier2, now);
        assert_eq!(scheduler.peer_in_flight_heights(p_tier2), vec![1, 2, 3, 4]);
    }

    #[test]
    fn delivery_stats_prune_window_and_penalty_boundaries() {
        let t0 = std::time::Instant::now();
        let mut stats = super::PeerDeliveryStats::default();
        assert_eq!(stats.recent_deliveries(t0), 0);
        assert!(!stats.is_penalized(t0));

        stats.record_delivery(t0);
        assert_eq!(stats.recent_deliveries(t0), 1);
        stats.record_delivery(t0 + std::time::Duration::from_secs(1));
        assert_eq!(
            stats.recent_deliveries(t0 + std::time::Duration::from_secs(1)),
            2
        );

        let at_window = t0 + super::DELIVERY_WINDOW;
        assert_eq!(stats.recent_deliveries(at_window), 2);
        stats.prune(at_window);
        assert_eq!(stats.recent.len(), 2);

        let past_window = at_window + std::time::Duration::from_nanos(1);
        assert_eq!(stats.recent_deliveries(past_window), 1);
        stats.prune(past_window);
        assert_eq!(stats.recent.len(), 1);

        let past_both = t0
            + std::time::Duration::from_secs(1)
            + super::DELIVERY_WINDOW
            + std::time::Duration::from_nanos(1);
        assert_eq!(stats.recent_deliveries(past_both), 0);
        stats.prune(past_both);
        assert!(stats.recent.is_empty());

        for i in 0..=super::DELIVERY_SAMPLES_MAX {
            stats.record_delivery(past_both + std::time::Duration::from_nanos(i as u64));
        }
        assert_eq!(stats.recent.len(), super::DELIVERY_SAMPLES_MAX);

        stats.mark_head_stalled(past_both);
        assert!(stats.is_penalized(past_both));
        assert!(stats.is_penalized(
            past_both + super::HEAD_STALL_COOLDOWN - std::time::Duration::from_nanos(1)
        ));
        assert!(!stats.is_penalized(past_both + super::HEAD_STALL_COOLDOWN));

        stats.mark_head_stalled(past_both);
        assert!(stats.is_penalized(past_both));
        stats.record_delivery(past_both + std::time::Duration::from_secs(1));
        assert!(!stats.is_penalized(past_both + std::time::Duration::from_secs(1)));
    }

    #[test]
    fn ranks_candidates_by_delivery_rate_penalized_state_and_measured_rtt() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 20, 8);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let p2 = crate::peer_manager::PeerId::new(2);
        let t0 = std::time::Instant::now();

        let mut scheduler = super::BlockScheduler::new();
        let candidates_rtt = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(20),
                ping_time: None,
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(tip_work),
                best_height: Some(20),
                ping_time: Some(std::time::Duration::from_millis(50)),
            },
        ];
        let _ = scheduler.assign(&chain, &candidates_rtt, t0);
        assert_eq!(
            scheduler.peer_in_flight_count(p2),
            crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
        );
        assert_eq!(scheduler.peer_in_flight_count(p1), 4);

        let b1 = checked_block(&chain, 1, &blocks[0]);
        let connected = scheduler
            .accept_block(&mut chain, p2, b1, t0)
            .unwrap()
            .unwrap();
        assert_eq!(connected.into_parts().0.height().get(), 1);
        let b2 = checked_block(&chain, 2, &blocks[1]);
        let connected2 = scheduler
            .accept_block(&mut chain, p2, b2, t0)
            .unwrap()
            .unwrap();
        assert_eq!(connected2.into_parts().0.height().get(), 2);

        scheduler.release_peer(p1);
        let same_rtt = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(20),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(tip_work),
                best_height: Some(20),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];
        let reqs = scheduler.assign(&chain, &same_rtt, t0);
        assert!(!reqs.is_empty());
        assert_eq!(
            scheduler.peer_in_flight_count(p2),
            crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
        );

        let mut sched2 = super::BlockScheduler::new();
        let mut chain2 = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let blocks2 = mine_regtest_chain(genesis, 1, 130, 9);
        extend_chain(&mut chain2, &blocks2);
        let tip_work2 = chain2.tip().work();
        let peers_full: Vec<super::PeerCandidate> = (1_u64..=9)
            .map(|id| super::PeerCandidate {
                peer: crate::peer_manager::PeerId::new(id),
                best_work: Some(tip_work2),
                best_height: Some(130),
                ping_time: Some(std::time::Duration::from_millis(10 + id)),
            })
            .collect();
        let _ = sched2.assign(&chain2, &peers_full, t0);
        assert_eq!(
            sched2.in_flight_count(),
            crate::p2p_bounds::BLOCKS_DOWNLOAD_WINDOW_MAX
        );
        let head_owner = crate::peer_manager::PeerId::new(1);
        assert!(sched2.peer_in_flight_heights(head_owner).contains(&1));

        let t_stall = t0 + super::BLOCK_HEAD_STALL_TIMEOUT;
        let outcome = sched2.tick(&chain2, &peers_full, t_stall);
        assert_eq!(outcome.reassigned_from, Some(head_owner));
        assert_eq!(sched2.peer_in_flight_count(head_owner), 0);

        let peer9 = crate::peer_manager::PeerId::new(9);
        let two_peers = vec![peers_full[0], peers_full[8]];
        let _ = sched2.assign(&chain2, &two_peers, t_stall);
        assert!(sched2.peer_in_flight_heights(peer9).contains(&1));
        assert!(!sched2.peer_in_flight_heights(head_owner).contains(&1));

        sched2.release_peer(peer9);
        let after_cooldown = t_stall + super::HEAD_STALL_COOLDOWN;
        let _ = sched2.assign(&chain2, &two_peers, after_cooldown);
        assert!(sched2.peer_in_flight_heights(head_owner).contains(&1));
    }

    #[test]
    fn match_block_and_peer_active_stall_check_owner_and_hash() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 4, 10);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let p2 = crate::peer_manager::PeerId::new(2);
        let candidates = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];

        let t0 = std::time::Instant::now();
        let mut scheduler = super::BlockScheduler::new();
        let _ = scheduler.assign(&chain, &candidates, t0);
        assert_eq!(scheduler.peer_in_flight_heights(p1), vec![1, 3]);
        assert_eq!(scheduler.peer_in_flight_heights(p2), vec![2, 4]);
        let active: Vec<crate::peer_manager::PeerId> = scheduler.active_peers().collect();
        assert_eq!(active, vec![p1, p2]);

        assert!(
            scheduler
                .match_block(&chain, p1, blocks[0].header)
                .is_some()
        );
        assert!(
            scheduler
                .match_block(&chain, p2, blocks[0].header)
                .is_none()
        );
        assert!(
            scheduler
                .match_block(&chain, p1, blocks[1].header)
                .is_none()
        );
        assert!(scheduler.match_block(&chain, p1, genesis).is_none());

        assert!(scheduler.peer_active_stall(p1, t0).is_none());
        let at_warn = t0 + crate::net_processing::BLOCK_STALL_WARN;
        let tick = scheduler.tick(&chain, &candidates, at_warn);
        assert_eq!(tick.stalls.len(), 2);
        let stall_p1 = scheduler.peer_active_stall(p1, at_warn).unwrap();
        assert_eq!(stall_p1.elapsed(), crate::net_processing::BLOCK_STALL_WARN);
        assert!(
            scheduler
                .peer_active_stall(crate::peer_manager::PeerId::new(99), at_warn)
                .is_none()
        );

        scheduler.release_peer(p1);
        assert_eq!(scheduler.peer_in_flight_heights(p2), vec![2, 4]);
        assert!(
            scheduler
                .match_block(&chain, p1, blocks[0].header)
                .is_none()
        );
        assert!(scheduler.peer_active_stall(p1, at_warn).is_none());
    }

    #[test]
    fn next_wake_tracks_warn_timeout_and_head_stall_pressure() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 130, 11);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let p2 = crate::peer_manager::PeerId::new(2);
        let t0 = std::time::Instant::now();

        let mut scheduler = super::BlockScheduler::new();
        assert_eq!(scheduler.next_wake(&chain, &[]), None);

        let one_peer = vec![super::PeerCandidate {
            peer: p1,
            best_work: Some(tip_work),
            best_height: Some(130),
            ping_time: Some(std::time::Duration::from_millis(20)),
        }];
        let _ = scheduler.assign(&chain, &one_peer, t0);
        assert_eq!(
            scheduler.next_wake(&chain, &one_peer),
            Some(t0 + crate::net_processing::BLOCK_STALL_WARN)
        );

        let at_warn = t0 + crate::net_processing::BLOCK_STALL_WARN;
        let _ = scheduler.tick(&chain, &one_peer, at_warn);
        assert_eq!(
            scheduler.next_wake(&chain, &one_peer),
            Some(t0 + crate::net_processing::BLOCK_TIMEOUT)
        );

        let mut sched2 = super::BlockScheduler::new();
        let mut small_chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        extend_chain(&mut small_chain, &blocks[..4]);
        let small_tip_work = small_chain.tip().work();
        let two_peers = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(small_tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(small_tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];
        let _ = sched2.assign(&small_chain, &two_peers, t0);
        assert_eq!(
            sched2.next_wake(&small_chain, &two_peers),
            Some(t0 + crate::net_processing::BLOCK_STALL_WARN)
        );

        let b2 = checked_block(&small_chain, 2, &blocks[1]);
        assert!(
            sched2
                .accept_block(&mut small_chain, p2, b2, t0)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            sched2.next_wake(&small_chain, &two_peers),
            Some(t0 + super::BLOCK_HEAD_STALL_TIMEOUT)
        );
        assert_eq!(
            sched2.next_wake(&small_chain, &[two_peers[0]]),
            Some(t0 + crate::net_processing::BLOCK_STALL_WARN)
        );

        let mut sched3 = super::BlockScheduler::new();
        let nine_peers: Vec<super::PeerCandidate> = (1_u64..=9)
            .map(|id| super::PeerCandidate {
                peer: crate::peer_manager::PeerId::new(id),
                best_work: Some(tip_work),
                best_height: Some(130),
                ping_time: Some(std::time::Duration::from_millis(10)),
            })
            .collect();
        let _ = sched3.assign(&chain, &nine_peers[..8], t0);
        assert_eq!(sched3.buffered_count(), 0);
        assert_eq!(
            sched3.next_wake(&chain, &nine_peers),
            Some(t0 + super::BLOCK_HEAD_STALL_TIMEOUT)
        );
        assert_eq!(
            sched3.next_wake(&chain, &nine_peers[..8]),
            Some(t0 + crate::net_processing::BLOCK_STALL_WARN)
        );
    }

    #[test]
    fn has_alternative_candidate_and_assign_tier_boundaries() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 4, 12);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let p2 = crate::peer_manager::PeerId::new(2);
        let t0 = std::time::Instant::now();

        let mut scheduler = super::BlockScheduler::new();
        let full_cands = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];
        let _ = scheduler.assign(&chain, &full_cands, t0);
        let b1 = checked_block(&chain, 1, &blocks[0]);
        assert!(
            scheduler
                .accept_block(&mut chain, p1, b1, t0)
                .unwrap()
                .is_some()
        );
        assert_eq!(chain.connected_height(), 1);

        scheduler.clear();
        let stale_and_unknown = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: None,
                best_height: Some(1),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];
        let _ = scheduler.assign(&chain, &stale_and_unknown, t0);
        assert_eq!(scheduler.peer_in_flight_heights(p2), vec![2, 3, 4]);
        assert_eq!(scheduler.peer_in_flight_count(p1), 0);

        let p3 = crate::peer_manager::PeerId::new(3);
        let stale_and_two_unknown = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: None,
                best_height: Some(1),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p3,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(30)),
            },
        ];
        assert!(scheduler.has_alternative_candidate(&chain, &stale_and_two_unknown, p2, 2));

        let with_tier0_and_unknown = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
            super::PeerCandidate {
                peer: p3,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(30)),
            },
        ];
        assert!(!scheduler.has_alternative_candidate(&chain, &with_tier0_and_unknown, p1, 2));
        assert!(scheduler.has_alternative_candidate(&chain, &with_tier0_and_unknown, p3, 2));

        let with_tier1_and_unknown = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: None,
                best_height: Some(4),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
            super::PeerCandidate {
                peer: p3,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(30)),
            },
        ];
        assert!(!scheduler.has_alternative_candidate(&chain, &with_tier1_and_unknown, p1, 2));
        assert!(scheduler.has_alternative_candidate(&chain, &with_tier1_and_unknown, p3, 2));

        let below_connected_and_two_unknown = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: None,
                best_height: Some(0),
                ping_time: Some(std::time::Duration::from_millis(10)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p3,
                best_work: None,
                best_height: None,
                ping_time: Some(std::time::Duration::from_millis(30)),
            },
        ];
        assert!(scheduler.has_alternative_candidate(
            &chain,
            &below_connected_and_two_unknown,
            p2,
            2,
        ));
    }

    #[test]
    fn tick_handles_direct_timeout_multi_slot_warn_and_reorg_above_zero() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = mine_regtest_chain(genesis, 1, 6, 13);
        extend_chain(&mut chain, &blocks);
        let tip_work = chain.tip().work();

        let p1 = crate::peer_manager::PeerId::new(1);
        let p2 = crate::peer_manager::PeerId::new(2);
        let cands = vec![
            super::PeerCandidate {
                peer: p1,
                best_work: Some(tip_work),
                best_height: Some(6),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
            super::PeerCandidate {
                peer: p2,
                best_work: Some(tip_work),
                best_height: Some(6),
                ping_time: Some(std::time::Duration::from_millis(20)),
            },
        ];

        let t0 = std::time::Instant::now();
        let mut scheduler = super::BlockScheduler::new();
        let _ = scheduler.assign(&chain, &cands, t0);

        let before_head_stall =
            t0 + super::BLOCK_HEAD_STALL_TIMEOUT - std::time::Duration::from_secs(1);
        assert!(
            scheduler
                .tick(&chain, &cands, before_head_stall)
                .reassigned_from
                .is_none()
        );

        let direct_timeout =
            scheduler.tick(&chain, &cands, t0 + crate::net_processing::BLOCK_TIMEOUT);
        assert_eq!(direct_timeout.timed_out_peers, vec![p1, p2]);
        assert!(direct_timeout.stalls.is_empty());
        assert!(direct_timeout.reassigned_from.is_none());

        scheduler.clear();
        let _ = scheduler.assign(&chain, &[cands[0]], t0);
        let b1 = checked_block(&chain, 1, &blocks[0]);
        assert!(
            scheduler
                .accept_block(&mut chain, p1, b1, t0)
                .unwrap()
                .is_some()
        );
        assert_eq!(chain.connected_height(), 1);

        let t1 = t0 + std::time::Duration::from_secs(10);
        scheduler.reorg(3, 1);
        assert_eq!(scheduler.peer_in_flight_heights(p1), vec![2, 3]);
        let _ = scheduler.assign(&chain, &[cands[0]], t1);
        assert_eq!(scheduler.peer_in_flight_heights(p1), vec![2, 3, 4, 5, 6]);

        let warn1 = scheduler.tick(
            &chain,
            &[cands[0]],
            t0 + crate::net_processing::BLOCK_STALL_WARN,
        );
        assert_eq!(warn1.stalls.len(), 1);
        let warn2 = scheduler.tick(
            &chain,
            &[cands[0]],
            t1 + crate::net_processing::BLOCK_STALL_WARN,
        );
        assert!(warn2.stalls.is_empty());
    }
}

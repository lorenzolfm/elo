pub(crate) const SWIFTSYNC_WINDOW_SLOTS_MAX: usize = crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW;

pub(crate) const SWIFTSYNC_IN_FLIGHT_PER_PEER_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;

pub(crate) const SWIFTSYNC_WAITING_BYTES_MAX: usize =
    crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX;

pub(crate) const SWIFTSYNC_WAITING_BYTES_MIN: usize =
    2 * (crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);

pub(crate) const SWIFTSYNC_STALL_TIMEOUT_DEFAULT_MS: u64 = 2_000;

pub(crate) const SWIFTSYNC_STALL_TIMEOUT_MAX_MS: u64 = 64_000;

pub(crate) const SWIFTSYNC_REQUEST_TIMEOUT_DEFAULT_MS: u64 = 600_000;

pub(crate) const SWIFTSYNC_NO_PEER_TIMEOUT_DEFAULT: std::time::Duration =
    std::time::Duration::from_secs(30);

const STALL_DECAY_NUMERATOR: u128 = 85;
const STALL_DECAY_DENOMINATOR: u128 = 100;
const HALF_BASE_OVERHEAD_BYTES: usize = 64;

const _: () = assert!(SWIFTSYNC_WINDOW_SLOTS_MAX == 1_024);
const _: () = assert!(SWIFTSYNC_IN_FLIGHT_PER_PEER_MAX == 16);
const _: () = assert!(SWIFTSYNC_WAITING_BYTES_MAX == 64 * 1024 * 1024);
const _: () = assert!(SWIFTSYNC_WAITING_BYTES_MIN == 8_000_000);
const _: () = assert!(SWIFTSYNC_WAITING_BYTES_MAX >= SWIFTSYNC_WAITING_BYTES_MIN);
const _: () = assert!(SWIFTSYNC_WAITING_BYTES_MAX <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);
const _: () = assert!(SWIFTSYNC_STALL_TIMEOUT_DEFAULT_MS < SWIFTSYNC_STALL_TIMEOUT_MAX_MS);
const _: () = assert!(SWIFTSYNC_STALL_TIMEOUT_MAX_MS < SWIFTSYNC_REQUEST_TIMEOUT_DEFAULT_MS);
const _: () = assert!(STALL_DECAY_NUMERATOR < STALL_DECAY_DENOMINATOR);
const _: () = assert!(SWIFTSYNC_NO_PEER_TIMEOUT_DEFAULT.as_secs() >= 1);

pub(crate) fn spent_coins_memory_bytes(coins: &[crate::swiftsync::SpentCoin]) -> usize {
    let mut total = HALF_BASE_OVERHEAD_BYTES;
    for coin in coins {
        total = total
            .saturating_add(size_of::<crate::swiftsync::SpentCoin>())
            .saturating_add(coin.output().script_pubkey().as_slice().len());
    }
    total
}

pub(crate) fn raw_block_memory_bytes(raw_block: &[u8]) -> usize {
    HALF_BASE_OVERHEAD_BYTES.saturating_add(raw_block.len())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SwiftSyncCandidate {
    pub(crate) peer: crate::p2p_bounds::PeerId,
    pub(crate) best_height: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SwiftSyncHalfKind {
    Block,
    Spent,
}

enum HalfPayload {
    Block(Vec<u8>),
    Spent(Vec<crate::swiftsync::SpentCoin>),
}

impl HalfPayload {
    fn kind(&self) -> SwiftSyncHalfKind {
        match self {
            HalfPayload::Block(_) => SwiftSyncHalfKind::Block,
            HalfPayload::Spent(_) => SwiftSyncHalfKind::Spent,
        }
    }

    fn memory_bytes(&self) -> usize {
        match self {
            HalfPayload::Block(raw_block) => raw_block_memory_bytes(raw_block),
            HalfPayload::Spent(spent_coins) => spent_coins_memory_bytes(spent_coins),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SwiftSyncRequest {
    pub(crate) peer: crate::p2p_bounds::PeerId,
    pub(crate) height: std::num::NonZeroUsize,
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) kind: SwiftSyncHalfKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwiftSyncDisconnectReason {
    WindowStall(std::time::Duration),
    RequestTimeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiveHalfOutcome {
    Ignored,
    Buffered,
    ReadyAtHead,
    ShedForMemoryCap,
}

#[derive(Debug)]
pub(crate) struct ReadySwiftSyncBlock {
    pub(crate) height: std::num::NonZeroUsize,
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) raw_block: Vec<u8>,
    pub(crate) spent_coins: Vec<crate::swiftsync::SpentCoin>,
    #[cfg(test)]
    pub(crate) spent_peer: crate::p2p_bounds::PeerId,
}

#[derive(Debug, Default)]
pub(crate) struct SwiftSyncTick {
    pub(crate) disconnects: Vec<(crate::p2p_bounds::PeerId, SwiftSyncDisconnectReason)>,
    pub(crate) next_wake_ms: Option<u64>,
}

#[derive(Debug)]
enum HalfSlot<T> {
    Unassigned,
    InFlight {
        peer: crate::p2p_bounds::PeerId,
        requested_at_ms: u64,
    },
    Received {
        data: T,
        peer: crate::p2p_bounds::PeerId,
        bytes: usize,
    },
}

impl<T> HalfSlot<T> {
    fn assign(&mut self, peer: crate::p2p_bounds::PeerId, requested_at_ms: u64) {
        assert!(self.is_unassigned());
        *self = HalfSlot::InFlight {
            peer,
            requested_at_ms,
        };
    }

    fn is_unassigned(&self) -> bool {
        matches!(self, HalfSlot::Unassigned)
    }

    fn is_received(&self) -> bool {
        matches!(self, HalfSlot::Received { .. })
    }

    fn in_flight_peer(&self) -> Option<(crate::p2p_bounds::PeerId, u64)> {
        match *self {
            HalfSlot::InFlight {
                peer,
                requested_at_ms,
            } => Some((peer, requested_at_ms)),
            HalfSlot::Unassigned | HalfSlot::Received { .. } => None,
        }
    }

    fn received_bytes(&self) -> usize {
        match self {
            HalfSlot::Received { bytes, .. } => *bytes,
            HalfSlot::Unassigned | HalfSlot::InFlight { .. } => 0,
        }
    }
}

#[derive(Debug)]
enum SlotState {
    Waiting {
        height: std::num::NonZeroUsize,
        hash: bitcoin_hashes::sha256d::Hash,
        block: HalfSlot<Vec<u8>>,
        spent: HalfSlot<Vec<crate::swiftsync::SpentCoin>>,
        refused_block_peers: std::collections::BTreeSet<crate::p2p_bounds::PeerId>,
        refused_spent_peers: std::collections::BTreeSet<crate::p2p_bounds::PeerId>,
    },
    Absorbing {
        height: std::num::NonZeroUsize,
        hash: bitcoin_hashes::sha256d::Hash,
        block_peer: crate::p2p_bounds::PeerId,
        spent_peer: crate::p2p_bounds::PeerId,
        refused_block_peers: std::collections::BTreeSet<crate::p2p_bounds::PeerId>,
        refused_spent_peers: std::collections::BTreeSet<crate::p2p_bounds::PeerId>,
    },
}

impl SlotState {
    #[cfg(any(debug_assertions, test))]
    fn height(&self) -> std::num::NonZeroUsize {
        match *self {
            SlotState::Waiting { height, .. } | SlotState::Absorbing { height, .. } => height,
        }
    }

    fn is_ready_pair(&self) -> bool {
        matches!(
            self,
            SlotState::Waiting {
                block: HalfSlot::Received { .. },
                spent: HalfSlot::Received { .. },
                ..
            }
        )
    }

    fn is_empty_unassigned(&self) -> bool {
        matches!(
            self,
            SlotState::Waiting {
                block: HalfSlot::Unassigned,
                spent: HalfSlot::Unassigned,
                refused_block_peers,
                refused_spent_peers,
                ..
            } if refused_block_peers.is_empty() && refused_spent_peers.is_empty()
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowStall {
    peer: crate::p2p_bounds::PeerId,
    blocking_height: std::num::NonZeroUsize,
    kind: SwiftSyncHalfKind,
    since_ms: u64,
}

#[derive(Debug, Default)]
struct PeerCounts {
    block_in_flight: usize,
    spent_in_flight: usize,
}

#[derive(Debug)]
pub(crate) struct SwiftSyncDownloader {
    stop_height: usize,
    base_height: usize,
    slots: std::collections::VecDeque<SlotState>,
    peers: std::collections::BTreeMap<crate::p2p_bounds::PeerId, PeerCounts>,
    waiting_block_bytes: usize,
    waiting_spent_bytes: usize,
    waiting_bytes_max: usize,
    high_water_bytes: usize,
    window_slots_max: usize,
    in_flight_per_peer_max: usize,
    stall_timeout_ms: u64,
    request_timeout_ms: u64,
    active_stall: Option<WindowStall>,
    last_now_ms: u64,
}

impl SwiftSyncDownloader {
    pub(crate) fn new(stop_height: usize) -> SwiftSyncDownloader {
        Self::with_limits(
            stop_height,
            SWIFTSYNC_WAITING_BYTES_MAX,
            SWIFTSYNC_WINDOW_SLOTS_MAX,
            SWIFTSYNC_IN_FLIGHT_PER_PEER_MAX,
            SWIFTSYNC_STALL_TIMEOUT_DEFAULT_MS,
            SWIFTSYNC_REQUEST_TIMEOUT_DEFAULT_MS,
        )
    }

    pub(crate) fn with_limits(
        stop_height: usize,
        waiting_bytes_max: usize,
        window_slots_max: usize,
        in_flight_per_peer_max: usize,
        stall_timeout_ms: u64,
        request_timeout_ms: u64,
    ) -> SwiftSyncDownloader {
        assert!(stop_height >= 1);
        assert!(waiting_bytes_max >= HALF_BASE_OVERHEAD_BYTES * 2);
        assert!(window_slots_max >= 1);
        assert!(window_slots_max <= SWIFTSYNC_WINDOW_SLOTS_MAX);
        assert!(in_flight_per_peer_max >= 1);
        assert!(in_flight_per_peer_max <= SWIFTSYNC_IN_FLIGHT_PER_PEER_MAX);
        assert!(stall_timeout_ms >= 1);
        assert!(stall_timeout_ms <= SWIFTSYNC_STALL_TIMEOUT_MAX_MS);
        assert!(request_timeout_ms >= stall_timeout_ms);
        let two_payloads = 2usize.saturating_mul(crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
        let high_water_bytes = if waiting_bytes_max > two_payloads {
            waiting_bytes_max - two_payloads
        } else {
            waiting_bytes_max / 2
        };
        assert!(high_water_bytes < waiting_bytes_max);
        SwiftSyncDownloader {
            stop_height,
            base_height: 1,
            slots: std::collections::VecDeque::new(),
            peers: std::collections::BTreeMap::new(),
            waiting_block_bytes: 0,
            waiting_spent_bytes: 0,
            waiting_bytes_max,
            high_water_bytes,
            window_slots_max,
            in_flight_per_peer_max,
            stall_timeout_ms,
            request_timeout_ms,
            active_stall: None,
            last_now_ms: 0,
        }
    }

    pub(crate) fn next_height(&self) -> usize {
        self.base_height
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.base_height > self.stop_height
    }

    pub(crate) fn is_absorbing(&self) -> bool {
        matches!(self.slots.front(), Some(SlotState::Absorbing { .. }))
    }

    pub(crate) fn waiting_bytes(&self) -> usize {
        self.waiting_block_bytes
            .saturating_add(self.waiting_spent_bytes)
    }

    #[cfg(test)]
    pub(crate) fn waiting_bytes_max(&self) -> usize {
        self.waiting_bytes_max
    }

    #[cfg(test)]
    pub(crate) fn unpaired_bytes(&self) -> usize {
        let mut total = 0usize;
        for slot in &self.slots {
            if let SlotState::Waiting { block, spent, .. } = slot {
                let has_block = block.is_received();
                let has_spent = spent.is_received();
                if has_block ^ has_spent {
                    total = total
                        .saturating_add(block.received_bytes())
                        .saturating_add(spent.received_bytes());
                }
            }
        }
        total
    }

    pub(crate) fn peer_has_in_flight_block(
        &self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> bool {
        self.in_flight_slot_offset(peer, hash, SwiftSyncHalfKind::Block)
            .is_some()
    }

    pub(crate) fn peer_has_in_flight_spent(
        &self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> bool {
        self.in_flight_slot_offset(peer, hash, SwiftSyncHalfKind::Spent)
            .is_some()
    }

    fn in_flight_slot_offset(
        &self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
        kind: SwiftSyncHalfKind,
    ) -> Option<usize> {
        self.slots.iter().position(|slot| {
            let SlotState::Waiting {
                hash: slot_hash,
                block,
                spent,
                ..
            } = slot
            else {
                return false;
            };
            if *slot_hash != hash {
                return false;
            }
            match kind {
                SwiftSyncHalfKind::Block => block.in_flight_peer(),
                SwiftSyncHalfKind::Spent => spent.in_flight_peer(),
            }
            .is_some_and(|(assigned_peer, _)| assigned_peer == peer)
        })
    }

    pub(crate) fn reorg(&mut self, fork_height: usize) -> bool {
        let mut invalidated_progress = fork_height < self.base_height - 1;
        let keep_len = fork_height.saturating_sub(self.base_height - 1);
        while self.slots.len() > keep_len {
            if self.slots.len() == 1
                && matches!(self.slots.front(), Some(SlotState::Absorbing { .. }))
            {
                invalidated_progress = true;
                break;
            }
            let dropped = self.slots.pop_back().expect("slot above keep_len exists");
            match dropped {
                SlotState::Waiting { block, spent, .. } => {
                    match block {
                        HalfSlot::InFlight { peer, .. } => {
                            self.dec_in_flight(peer, SwiftSyncHalfKind::Block);
                        }
                        HalfSlot::Received { bytes, .. } => {
                            assert!(self.waiting_block_bytes >= bytes);
                            self.waiting_block_bytes -= bytes;
                        }
                        HalfSlot::Unassigned => {}
                    }
                    match spent {
                        HalfSlot::InFlight { peer, .. } => {
                            self.dec_in_flight(peer, SwiftSyncHalfKind::Spent);
                        }
                        HalfSlot::Received { bytes, .. } => {
                            assert!(self.waiting_spent_bytes >= bytes);
                            self.waiting_spent_bytes -= bytes;
                        }
                        HalfSlot::Unassigned => {}
                    }
                }
                SlotState::Absorbing { .. } => {
                    unreachable!("absorbing slot is only at index 0");
                }
            }
        }
        if let Some(stall) = self.active_stall
            && stall.blocking_height.get() > fork_height
        {
            self.active_stall = None;
        }
        self.trim_trailing_unassigned();
        self.assert_invariants();
        invalidated_progress
    }

    pub(crate) fn reset(&mut self) {
        self.base_height = 1;
        self.slots.clear();
        self.peers.clear();
        self.waiting_block_bytes = 0;
        self.waiting_spent_bytes = 0;
        self.active_stall = None;
        self.stall_timeout_ms = SWIFTSYNC_STALL_TIMEOUT_DEFAULT_MS;
        self.assert_invariants();
    }

    pub(crate) fn can_progress(&self, candidates: &[SwiftSyncCandidate]) -> bool {
        if self.is_complete() || self.is_absorbing() {
            return true;
        }
        if candidates.is_empty() {
            return false;
        }
        let Some(front) = self.slots.front() else {
            return true;
        };
        let SlotState::Waiting {
            block,
            spent,
            refused_block_peers,
            refused_spent_peers,
            ..
        } = front
        else {
            return true;
        };
        let block_ok = block.is_received()
            || candidates
                .iter()
                .any(|c| !refused_block_peers.contains(&c.peer));
        let spent_ok = spent.is_received()
            || candidates
                .iter()
                .any(|c| !refused_spent_peers.contains(&c.peer));
        block_ok && spent_ok
    }

    pub(crate) fn assign(
        &mut self,
        header_height: usize,
        candidates: &[SwiftSyncCandidate],
        hash_at: impl Fn(usize) -> bitcoin_hashes::sha256d::Hash,
        now_ms: u64,
    ) -> Vec<SwiftSyncRequest> {
        assert!(now_ms >= self.last_now_ms);
        self.last_now_ms = now_ms;
        if self.is_complete() || candidates.is_empty() {
            self.assert_invariants();
            return Vec::new();
        }
        let max_target = self.stop_height.min(header_height);
        if max_target < self.base_height {
            self.assert_invariants();
            return Vec::new();
        }
        let max_window_len = (max_target - self.base_height + 1).min(self.window_slots_max);
        let at_high_water = self.waiting_bytes() >= self.high_water_bytes;
        let scan_len = if at_high_water { 1 } else { max_window_len };

        let mut requests = Vec::new();
        for offset in 0..scan_len {
            if offset == self.slots.len() {
                let height_raw = self.base_height + offset;
                assert!(height_raw <= max_target);
                let height = std::num::NonZeroUsize::new(height_raw).expect("height >= 1");
                self.slots.push_back(SlotState::Waiting {
                    height,
                    hash: hash_at(height_raw),
                    block: HalfSlot::Unassigned,
                    spent: HalfSlot::Unassigned,
                    refused_block_peers: std::collections::BTreeSet::new(),
                    refused_spent_peers: std::collections::BTreeSet::new(),
                });
            }
            for kind in [SwiftSyncHalfKind::Block, SwiftSyncHalfKind::Spent] {
                if let Some(request) = self.assign_half(offset, kind, candidates, now_ms) {
                    requests.push(request);
                }
            }
        }

        self.trim_trailing_unassigned();
        self.update_stall_state(candidates, now_ms);
        self.assert_invariants();
        requests
    }

    fn assign_half(
        &mut self,
        offset: usize,
        kind: SwiftSyncHalfKind,
        candidates: &[SwiftSyncCandidate],
        now_ms: u64,
    ) -> Option<SwiftSyncRequest> {
        let peer = self.pick_peer(offset, kind, candidates)?;
        let SlotState::Waiting {
            height,
            hash,
            block,
            spent,
            ..
        } = &mut self.slots[offset]
        else {
            unreachable!("peer selected for waiting slot");
        };
        assert_eq!(height.get(), self.base_height + offset);
        let counts = self.peers.entry(peer).or_default();
        match kind {
            SwiftSyncHalfKind::Block => {
                assert!(counts.block_in_flight < self.in_flight_per_peer_max);
                block.assign(peer, now_ms);
                counts.block_in_flight += 1;
            }
            SwiftSyncHalfKind::Spent => {
                assert!(counts.spent_in_flight < self.in_flight_per_peer_max);
                spent.assign(peer, now_ms);
                counts.spent_in_flight += 1;
            }
        }
        Some(SwiftSyncRequest {
            peer,
            height: *height,
            hash: *hash,
            kind,
        })
    }

    fn pick_peer(
        &self,
        offset: usize,
        kind: SwiftSyncHalfKind,
        candidates: &[SwiftSyncCandidate],
    ) -> Option<crate::p2p_bounds::PeerId> {
        let SlotState::Waiting {
            height,
            block,
            spent,
            refused_block_peers,
            refused_spent_peers,
            ..
        } = &self.slots[offset]
        else {
            return None;
        };
        let refused = match kind {
            SwiftSyncHalfKind::Block if block.is_unassigned() => refused_block_peers,
            SwiftSyncHalfKind::Spent if spent.is_unassigned() => refused_spent_peers,
            SwiftSyncHalfKind::Block | SwiftSyncHalfKind::Spent => return None,
        };
        let mut best: Option<(u8, usize, crate::p2p_bounds::PeerId)> = None;
        for candidate in candidates {
            if refused.contains(&candidate.peer) {
                continue;
            }
            let in_flight = self
                .peers
                .get(&candidate.peer)
                .map_or(0, |counts| match kind {
                    SwiftSyncHalfKind::Block => counts.block_in_flight,
                    SwiftSyncHalfKind::Spent => counts.spent_in_flight,
                });
            if in_flight >= self.in_flight_per_peer_max {
                continue;
            }
            let tier = match candidate.best_height {
                Some(h) if h >= height.get() => 0,
                None => 1,
                Some(_) => 2,
            };
            let key = (tier, in_flight, candidate.peer);
            if best.is_none_or(|current| key < current) {
                best = Some(key);
            }
        }
        best.map(|(_, _, peer)| peer)
    }

    pub(crate) fn receive_block(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
        raw_block: Vec<u8>,
    ) -> ReceiveHalfOutcome {
        self.receive_half(peer, hash, HalfPayload::Block(raw_block))
    }

    pub(crate) fn receive_spent(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
        spent_coins: Vec<crate::swiftsync::SpentCoin>,
    ) -> ReceiveHalfOutcome {
        self.receive_half(peer, hash, HalfPayload::Spent(spent_coins))
    }

    fn receive_half(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
        payload: HalfPayload,
    ) -> ReceiveHalfOutcome {
        let kind = payload.kind();
        let Some(offset) = self.in_flight_slot_offset(peer, hash, kind) else {
            return ReceiveHalfOutcome::Ignored;
        };
        self.dec_in_flight(peer, kind);
        let outcome = self.store_received_half(offset, peer, payload);
        self.finish_half_request(offset, peer, kind);
        outcome
    }

    fn store_received_half(
        &mut self,
        offset: usize,
        peer: crate::p2p_bounds::PeerId,
        payload: HalfPayload,
    ) -> ReceiveHalfOutcome {
        let bytes = payload.memory_bytes();
        if offset == 0 {
            self.shed_tail_for_head(bytes);
        } else if self.waiting_bytes().saturating_add(bytes) > self.waiting_bytes_max {
            let SlotState::Waiting { block, spent, .. } = &mut self.slots[offset] else {
                unreachable!("matched waiting slot");
            };
            match payload {
                HalfPayload::Block(_) => *block = HalfSlot::Unassigned,
                HalfPayload::Spent(_) => *spent = HalfSlot::Unassigned,
            }
            return ReceiveHalfOutcome::ShedForMemoryCap;
        }
        let SlotState::Waiting { block, spent, .. } = &mut self.slots[offset] else {
            unreachable!("matched waiting slot");
        };
        match payload {
            HalfPayload::Block(data) => {
                assert!(!block.is_received());
                *block = HalfSlot::Received { data, peer, bytes };
                self.waiting_block_bytes = self.waiting_block_bytes.saturating_add(bytes);
            }
            HalfPayload::Spent(data) => {
                assert!(!spent.is_received());
                *spent = HalfSlot::Received { data, peer, bytes };
                self.waiting_spent_bytes = self.waiting_spent_bytes.saturating_add(bytes);
            }
        }
        if offset == 0 && self.slots[0].is_ready_pair() {
            ReceiveHalfOutcome::ReadyAtHead
        } else {
            ReceiveHalfOutcome::Buffered
        }
    }

    pub(crate) fn on_not_found(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
        kind: SwiftSyncHalfKind,
    ) -> bool {
        let Some(offset) = self.in_flight_slot_offset(peer, hash, kind) else {
            return false;
        };
        let SlotState::Waiting {
            block,
            spent,
            refused_block_peers,
            refused_spent_peers,
            ..
        } = &mut self.slots[offset]
        else {
            unreachable!("matched waiting slot");
        };
        match kind {
            SwiftSyncHalfKind::Block => {
                *block = HalfSlot::Unassigned;
                refused_block_peers.insert(peer);
            }
            SwiftSyncHalfKind::Spent => {
                *spent = HalfSlot::Unassigned;
                refused_spent_peers.insert(peer);
            }
        }
        self.dec_in_flight(peer, kind);
        self.finish_half_request(offset, peer, kind);
        true
    }

    fn finish_half_request(
        &mut self,
        offset: usize,
        peer: crate::p2p_bounds::PeerId,
        kind: SwiftSyncHalfKind,
    ) {
        if offset == 0
            && let Some(stall) = self.active_stall
            && stall.kind == kind
        {
            assert_eq!(stall.blocking_height.get(), self.base_height);
            assert_eq!(stall.peer, peer);
            self.active_stall = None;
        }
        self.trim_trailing_unassigned();
        self.assert_invariants();
    }

    pub(crate) fn take_next_ready(&mut self) -> Option<ReadySwiftSyncBlock> {
        let is_ready = self.slots.front().is_some_and(SlotState::is_ready_pair);
        if !is_ready {
            return None;
        }
        let front = self.slots.pop_front().expect("front ready slot exists");
        let SlotState::Waiting {
            height,
            hash,
            block:
                HalfSlot::Received {
                    data: raw_block,
                    peer: block_peer,
                    bytes: block_bytes,
                },
            spent:
                HalfSlot::Received {
                    data: spent_coins,
                    peer: spent_peer,
                    bytes: spent_bytes,
                },
            refused_block_peers,
            refused_spent_peers,
        } = front
        else {
            unreachable!("checked ready pair");
        };
        assert!(self.waiting_block_bytes >= block_bytes);
        assert!(self.waiting_spent_bytes >= spent_bytes);
        self.waiting_block_bytes -= block_bytes;
        self.waiting_spent_bytes -= spent_bytes;
        self.slots.push_front(SlotState::Absorbing {
            height,
            hash,
            block_peer,
            spent_peer,
            refused_block_peers,
            refused_spent_peers,
        });
        if let Some(stall) = self.active_stall
            && stall.blocking_height == height
        {
            self.active_stall = None;
        }
        self.assert_invariants();
        Some(ReadySwiftSyncBlock {
            height,
            hash,
            raw_block,
            spent_coins,
            #[cfg(test)]
            spent_peer,
        })
    }

    pub(crate) fn finish_absorb_ok(&mut self, height: std::num::NonZeroUsize) {
        let front = self.slots.pop_front().expect("absorbing slot present");
        let SlotState::Absorbing {
            height: slot_height,
            ..
        } = front
        else {
            panic!("front slot must be absorbing");
        };
        assert_eq!(slot_height, height);
        assert_eq!(height.get(), self.base_height);
        self.base_height += 1;
        self.decay_stall_timeout();
        if self.is_complete() {
            self.slots.clear();
            self.peers.clear();
            self.waiting_block_bytes = 0;
            self.waiting_spent_bytes = 0;
            self.active_stall = None;
        } else {
            self.trim_trailing_unassigned();
        }
        self.assert_invariants();
    }

    pub(crate) fn fail_absorb_invalid_block(
        &mut self,
        height: std::num::NonZeroUsize,
        kept_spent_coins: Vec<crate::swiftsync::SpentCoin>,
    ) -> crate::p2p_bounds::PeerId {
        self.fail_absorb_half(height, HalfPayload::Spent(kept_spent_coins))
    }

    pub(crate) fn fail_absorb_bad_spent(
        &mut self,
        height: std::num::NonZeroUsize,
        kept_raw_block: Vec<u8>,
    ) -> crate::p2p_bounds::PeerId {
        self.fail_absorb_half(height, HalfPayload::Block(kept_raw_block))
    }

    fn fail_absorb_half(
        &mut self,
        height: std::num::NonZeroUsize,
        kept: HalfPayload,
    ) -> crate::p2p_bounds::PeerId {
        let SlotState::Absorbing {
            height: slot_height,
            hash,
            block_peer,
            spent_peer,
            mut refused_block_peers,
            mut refused_spent_peers,
        } = self.slots.pop_front().expect("absorbing slot present")
        else {
            panic!("front slot must be absorbing");
        };
        assert_eq!(slot_height, height);
        assert_eq!(height.get(), self.base_height);
        let (blamed_peer, retained) = match kept {
            HalfPayload::Spent(_) => {
                refused_block_peers.insert(block_peer);
                if spent_peer == block_peer {
                    refused_spent_peers.insert(spent_peer);
                    (block_peer, None)
                } else {
                    (block_peer, Some((spent_peer, kept)))
                }
            }
            HalfPayload::Block(_) => {
                refused_spent_peers.insert(spent_peer);
                (spent_peer, Some((block_peer, kept)))
            }
        };
        self.slots.push_front(SlotState::Waiting {
            height,
            hash,
            block: HalfSlot::Unassigned,
            spent: HalfSlot::Unassigned,
            refused_block_peers,
            refused_spent_peers,
        });
        if let Some((peer, payload)) = retained {
            let outcome = self.store_received_half(0, peer, payload);
            assert_eq!(outcome, ReceiveHalfOutcome::Buffered);
        }
        self.remove_peer(blamed_peer);
        self.assert_invariants();
        blamed_peer
    }

    pub(crate) fn remove_peer(&mut self, peer: crate::p2p_bounds::PeerId) {
        self.peers.remove(&peer);
        if let Some(stall) = self.active_stall
            && stall.peer == peer
        {
            self.active_stall = None;
        }
        for slot in &mut self.slots {
            if let SlotState::Waiting { block, spent, .. } = slot {
                if matches!(block, HalfSlot::InFlight { peer: p, .. } if *p == peer) {
                    *block = HalfSlot::Unassigned;
                }
                if matches!(spent, HalfSlot::InFlight { peer: p, .. } if *p == peer) {
                    *spent = HalfSlot::Unassigned;
                }
            }
        }
        self.trim_trailing_unassigned();
        self.assert_invariants();
    }

    pub(crate) fn next_wake_ms(&self) -> Option<u64> {
        if self.is_complete() {
            return None;
        }
        let mut next_wake: Option<u64> = None;
        if let Some(stall) = self.active_stall {
            let wake = stall.since_ms.saturating_add(self.stall_timeout_ms);
            next_wake = Some(next_wake.map_or(wake, |cur| cur.min(wake)));
        }
        for slot in &self.slots {
            if let SlotState::Waiting { block, spent, .. } = slot {
                for (_, requested_at_ms) in [block.in_flight_peer(), spent.in_flight_peer()]
                    .into_iter()
                    .flatten()
                {
                    let wake = requested_at_ms.saturating_add(self.request_timeout_ms);
                    next_wake = Some(next_wake.map_or(wake, |cur| cur.min(wake)));
                }
            }
        }
        next_wake
    }

    pub(crate) fn tick(&mut self, candidates: &[SwiftSyncCandidate], now_ms: u64) -> SwiftSyncTick {
        assert!(now_ms >= self.last_now_ms);
        self.last_now_ms = now_ms;
        let mut tick = SwiftSyncTick::default();
        if self.is_complete() {
            self.assert_invariants();
            return tick;
        }

        let mut timed_out_peers: std::collections::BTreeSet<crate::p2p_bounds::PeerId> =
            std::collections::BTreeSet::new();
        for slot in &self.slots {
            if let SlotState::Waiting { block, spent, .. } = slot {
                for half_peer in [block.in_flight_peer(), spent.in_flight_peer()]
                    .into_iter()
                    .flatten()
                {
                    let (peer, requested_at_ms) = half_peer;
                    if now_ms.saturating_sub(requested_at_ms) >= self.request_timeout_ms {
                        timed_out_peers.insert(peer);
                    }
                }
            }
        }
        for peer in timed_out_peers {
            self.remove_peer(peer);
            tick.disconnects
                .push((peer, SwiftSyncDisconnectReason::RequestTimeout));
        }

        self.update_stall_state(candidates, now_ms);
        if let Some(stall) = self.active_stall
            && now_ms.saturating_sub(stall.since_ms) >= self.stall_timeout_ms
        {
            let timeout = std::time::Duration::from_millis(self.stall_timeout_ms);
            let peer = stall.peer;
            self.active_stall = None;
            self.stall_timeout_ms = self
                .stall_timeout_ms
                .saturating_mul(2)
                .min(SWIFTSYNC_STALL_TIMEOUT_MAX_MS);
            self.remove_peer(peer);
            tick.disconnects
                .push((peer, SwiftSyncDisconnectReason::WindowStall(timeout)));
        }

        tick.next_wake_ms = self.next_wake_ms();
        self.assert_invariants();
        tick
    }

    fn update_stall_state(&mut self, candidates: &[SwiftSyncCandidate], now_ms: u64) {
        let Some(SlotState::Waiting {
            height,
            block,
            spent,
            refused_block_peers,
            refused_spent_peers,
            ..
        }) = self.slots.front()
        else {
            self.active_stall = None;
            return;
        };
        let height = *height;
        let head_has_one_half = block.is_received() ^ spent.is_received();
        let has_buffered_behind = self.slots.iter().skip(1).any(|slot| {
            matches!(
                slot,
                SlotState::Waiting { block, spent, .. }
                    if block.is_received() || spent.is_received()
            )
        });
        let window_or_buffer_blocked = self.slots.len() >= self.window_slots_max
            || self.waiting_bytes() >= self.high_water_bytes
            || head_has_one_half
            || has_buffered_behind;

        if !window_or_buffer_blocked {
            self.active_stall = None;
            return;
        }

        let candidate_holder = [
            (
                SwiftSyncHalfKind::Block,
                block.in_flight_peer(),
                refused_block_peers,
            ),
            (
                SwiftSyncHalfKind::Spent,
                spent.in_flight_peer(),
                refused_spent_peers,
            ),
        ]
        .into_iter()
        .find_map(|(kind, in_flight, refused)| {
            let (holder, _) = in_flight?;
            let alternative_exists = candidates
                .iter()
                .any(|c| c.peer != holder && !refused.contains(&c.peer));
            alternative_exists.then_some((holder, kind))
        });

        match candidate_holder {
            Some((holder, kind)) => {
                let keep = self.active_stall.is_some_and(|stall| {
                    stall.peer == holder && stall.blocking_height == height && stall.kind == kind
                });
                if !keep {
                    self.active_stall = Some(WindowStall {
                        peer: holder,
                        blocking_height: height,
                        kind,
                        since_ms: now_ms,
                    });
                }
            }
            None => {
                self.active_stall = None;
            }
        }
    }

    fn shed_tail_for_head(&mut self, incoming_head_bytes: usize) {
        assert!(matches!(
            self.slots.front(),
            Some(SlotState::Waiting { .. })
        ));
        let mut index = self.slots.len();
        while index > 1
            && self.waiting_bytes().saturating_add(incoming_head_bytes) > self.waiting_bytes_max
        {
            index -= 1;
            let SlotState::Waiting { block, spent, .. } = &mut self.slots[index] else {
                continue;
            };
            if let HalfSlot::Received { bytes, .. } = spent {
                let b = *bytes;
                assert!(self.waiting_spent_bytes >= b);
                self.waiting_spent_bytes -= b;
                *spent = HalfSlot::Unassigned;
            }
            if self
                .waiting_block_bytes
                .saturating_add(self.waiting_spent_bytes)
                .saturating_add(incoming_head_bytes)
                <= self.waiting_bytes_max
            {
                break;
            }
            if let HalfSlot::Received { bytes, .. } = block {
                let b = *bytes;
                assert!(self.waiting_block_bytes >= b);
                self.waiting_block_bytes -= b;
                *block = HalfSlot::Unassigned;
            }
        }
    }

    fn dec_in_flight(&mut self, peer: crate::p2p_bounds::PeerId, kind: SwiftSyncHalfKind) {
        let counts = self
            .peers
            .get_mut(&peer)
            .expect("peer with in-flight request is tracked");
        match kind {
            SwiftSyncHalfKind::Block => {
                assert!(counts.block_in_flight >= 1);
                counts.block_in_flight -= 1;
            }
            SwiftSyncHalfKind::Spent => {
                assert!(counts.spent_in_flight >= 1);
                counts.spent_in_flight -= 1;
            }
        }
        if counts.block_in_flight == 0 && counts.spent_in_flight == 0 {
            self.peers.remove(&peer);
        }
    }

    fn decay_stall_timeout(&mut self) {
        let decayed =
            (u128::from(self.stall_timeout_ms) * STALL_DECAY_NUMERATOR) / STALL_DECAY_DENOMINATOR;
        let decayed_u64 = u64::try_from(decayed).expect("decayed timeout fits in u64");
        self.stall_timeout_ms = decayed_u64.max(SWIFTSYNC_STALL_TIMEOUT_DEFAULT_MS);
    }

    fn trim_trailing_unassigned(&mut self) {
        while self
            .slots
            .back()
            .is_some_and(SlotState::is_empty_unassigned)
        {
            self.slots.pop_back();
        }
    }

    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn assert_invariants(&self) {
        assert!(self.base_height >= 1);
        assert!(self.base_height <= self.stop_height + 1);
        assert!(self.slots.len() <= self.window_slots_max);
        assert!(self.stall_timeout_ms >= 1);
        assert!(self.stall_timeout_ms <= SWIFTSYNC_STALL_TIMEOUT_MAX_MS);
        let head_bytes = match self.slots.front() {
            Some(SlotState::Waiting { block, spent, .. }) => block
                .received_bytes()
                .saturating_add(spent.received_bytes()),
            _ => 0,
        };
        assert!(
            self.waiting_bytes().saturating_sub(head_bytes) <= self.waiting_bytes_max,
            "out-of-order waiting bytes exceeded cap"
        );
        #[cfg(any(debug_assertions, test))]
        {
            let mut seen_block_bytes = 0usize;
            let mut seen_spent_bytes = 0usize;
            let mut seen_peers: std::collections::BTreeMap<
                crate::p2p_bounds::PeerId,
                (usize, usize),
            > = std::collections::BTreeMap::new();
            for (offset, slot) in self.slots.iter().enumerate() {
                assert_eq!(slot.height().get(), self.base_height + offset);
                match slot {
                    SlotState::Waiting { block, spent, .. } => {
                        match block {
                            HalfSlot::InFlight { peer, .. } => {
                                seen_peers.entry(*peer).or_default().0 += 1;
                            }
                            HalfSlot::Received { bytes, .. } => {
                                seen_block_bytes = seen_block_bytes.saturating_add(*bytes);
                            }
                            HalfSlot::Unassigned => {}
                        }
                        match spent {
                            HalfSlot::InFlight { peer, .. } => {
                                seen_peers.entry(*peer).or_default().1 += 1;
                            }
                            HalfSlot::Received { bytes, .. } => {
                                seen_spent_bytes = seen_spent_bytes.saturating_add(*bytes);
                            }
                            HalfSlot::Unassigned => {}
                        }
                    }
                    SlotState::Absorbing { .. } => {
                        assert_eq!(offset, 0);
                    }
                }
            }
            assert_eq!(seen_block_bytes, self.waiting_block_bytes);
            assert_eq!(seen_spent_bytes, self.waiting_spent_bytes);
            assert_eq!(seen_peers.len(), self.peers.len());
            for (peer, (blk, sp)) in seen_peers {
                let tracked = self.peers.get(&peer).expect("tracked peer exists");
                assert_eq!(tracked.block_in_flight, blk);
                assert_eq!(tracked.spent_in_flight, sp);
                assert!(blk <= self.in_flight_per_peer_max);
                assert!(sp <= self.in_flight_per_peer_max);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_of(height: usize) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::hash(&height.to_le_bytes())
    }

    fn peer(id: u64) -> crate::p2p_bounds::PeerId {
        crate::p2p_bounds::PeerId::new(id)
    }

    fn dummy_coin(height: u32, satoshis: i64) -> crate::swiftsync::SpentCoin {
        crate::swiftsync::SpentCoin::from_raw(satoshis, vec![0x51], height, false).unwrap()
    }

    #[test]
    fn parallel_assignment_and_memory_bound_shedding() {
        let mut dl = SwiftSyncDownloader::with_limits(8, 2_000, 8, 4, 2_000, 60_000);
        let p1 = peer(1);
        let p2 = peer(2);
        let candidates = [
            SwiftSyncCandidate {
                peer: p1,
                best_height: Some(8),
            },
            SwiftSyncCandidate {
                peer: p2,
                best_height: Some(8),
            },
        ];

        let reqs = dl.assign(8, &candidates, hash_of, 0);
        assert_eq!(reqs.len(), 16);
        assert_eq!(
            reqs.iter()
                .filter(|r| r.kind == SwiftSyncHalfKind::Block)
                .count(),
            8
        );
        assert_eq!(
            reqs.iter()
                .filter(|r| r.kind == SwiftSyncHalfKind::Spent)
                .count(),
            8
        );

        let big_block = vec![0xaa; 900];
        let r2 = reqs
            .iter()
            .find(|r| r.height.get() == 2 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        assert_eq!(
            dl.receive_block(r2.peer, r2.hash, big_block.clone()),
            ReceiveHalfOutcome::Buffered
        );
        let r3 = reqs
            .iter()
            .find(|r| r.height.get() == 3 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        assert_eq!(
            dl.receive_block(r3.peer, r3.hash, big_block.clone()),
            ReceiveHalfOutcome::Buffered
        );
        assert!(dl.unpaired_bytes() > 0);
        let r4 = reqs
            .iter()
            .find(|r| r.height.get() == 4 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        assert_eq!(
            dl.receive_block(r4.peer, r4.hash, big_block.clone()),
            ReceiveHalfOutcome::ShedForMemoryCap
        );
        assert!(dl.waiting_bytes() <= dl.waiting_bytes_max());

        let r1_block = reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        let r1_spent = reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        assert_eq!(
            dl.receive_block(r1_block.peer, r1_block.hash, big_block.clone()),
            ReceiveHalfOutcome::Buffered
        );
        assert!(dl.waiting_bytes() <= dl.waiting_bytes_max());
        assert_eq!(
            dl.receive_spent(r1_spent.peer, r1_spent.hash, vec![dummy_coin(1, 1000)]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        let ready = dl.take_next_ready().unwrap();
        assert_eq!(ready.height.get(), 1);
        dl.finish_absorb_ok(ready.height);
        assert_eq!(dl.next_height(), 2);
    }

    #[test]
    fn not_found_reassigns_immediately_and_detects_no_viable_peer() {
        let mut dl = SwiftSyncDownloader::new(2);
        let p1 = peer(1);
        let p2 = peer(2);
        let candidates = [
            SwiftSyncCandidate {
                peer: p1,
                best_height: Some(2),
            },
            SwiftSyncCandidate {
                peer: p2,
                best_height: Some(2),
            },
        ];
        let reqs = dl.assign(2, &candidates, hash_of, 100);
        let r1_spent = reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        let other = if r1_spent.peer == p1 { p2 } else { p1 };
        assert!(dl.on_not_found(r1_spent.peer, r1_spent.hash, SwiftSyncHalfKind::Spent));
        assert!(dl.can_progress(&candidates));

        let reassigned = dl.assign(2, &candidates, hash_of, 110);
        assert_eq!(reassigned.len(), 1);
        assert_eq!(reassigned[0].peer, other);
        assert_eq!(reassigned[0].height.get(), 1);
        assert_eq!(reassigned[0].kind, SwiftSyncHalfKind::Spent);

        assert!(dl.on_not_found(other, r1_spent.hash, SwiftSyncHalfKind::Spent));
        assert!(!dl.can_progress(&candidates));
    }

    #[test]
    fn stall_disconnects_and_reassigns_and_bad_spent_retries_keeping_block() {
        let mut dl = SwiftSyncDownloader::with_limits(2, 64_000, 4, 4, 2_000, 60_000);
        let p1 = peer(1);
        let p2 = peer(2);
        let candidates = [
            SwiftSyncCandidate {
                peer: p1,
                best_height: Some(2),
            },
            SwiftSyncCandidate {
                peer: p2,
                best_height: Some(2),
            },
        ];
        let reqs = dl.assign(2, &candidates, hash_of, 0);
        let r1_block = *reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        let r1_spent = *reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        assert_eq!(
            dl.receive_block(r1_block.peer, r1_block.hash, vec![1, 2, 3]),
            ReceiveHalfOutcome::Buffered
        );

        let started = dl.tick(&candidates, 0);
        assert!(started.disconnects.is_empty());
        let before = dl.tick(&candidates, 1_999);
        assert!(before.disconnects.is_empty());
        let at_stall = dl.tick(&candidates, 2_000);
        assert_eq!(
            at_stall.disconnects,
            vec![(
                r1_spent.peer,
                SwiftSyncDisconnectReason::WindowStall(std::time::Duration::from_secs(2))
            )]
        );

        let remaining = [SwiftSyncCandidate {
            peer: if r1_spent.peer == p1 { p2 } else { p1 },
            best_height: Some(2),
        }];
        let retry = dl.assign(2, &remaining, hash_of, 2_000);
        let retry_spent = retry
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        assert_eq!(
            dl.receive_spent(retry_spent.peer, retry_spent.hash, vec![dummy_coin(1, 50)]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        let ready = dl.take_next_ready().unwrap();
        let blamed = dl.fail_absorb_bad_spent(ready.height, ready.raw_block);
        assert_eq!(blamed, retry_spent.peer);
        let p3 = peer(3);
        let retry2 = dl.assign(
            2,
            &[SwiftSyncCandidate {
                peer: p3,
                best_height: Some(2),
            }],
            hash_of,
            2_100,
        );
        assert!(
            retry2
                .iter()
                .any(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent && r.peer == p3)
        );
        assert!(
            !retry2
                .iter()
                .any(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Block)
        );
    }

    #[test]
    fn fail_absorb_sheds_second_slot_to_respect_waiting_bytes_cap_and_drops_same_peer_spent() {
        let mut dl = SwiftSyncDownloader::with_limits(4, 1_000, 4, 4, 2_000, 60_000);
        let p1 = peer(1);
        let p2 = peer(2);
        let candidates = [
            SwiftSyncCandidate {
                peer: p1,
                best_height: Some(4),
            },
            SwiftSyncCandidate {
                peer: p2,
                best_height: Some(4),
            },
        ];
        let reqs = dl.assign(4, &candidates, hash_of, 0);
        let r1_block = *reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        let r1_spent = *reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        let r2_block = *reqs
            .iter()
            .find(|r| r.height.get() == 2 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();

        assert_eq!(
            dl.receive_block(r1_block.peer, r1_block.hash, vec![0xaa; 500]),
            ReceiveHalfOutcome::Buffered
        );
        assert_eq!(
            dl.receive_spent(r1_spent.peer, r1_spent.hash, vec![dummy_coin(1, 50)]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        let ready = dl.take_next_ready().unwrap();
        assert_eq!(
            dl.receive_block(r2_block.peer, r2_block.hash, vec![0xbb; 800]),
            ReceiveHalfOutcome::Buffered
        );
        assert!(dl.waiting_bytes() > 800);

        let _ = dl.fail_absorb_bad_spent(ready.height, ready.raw_block);
        assert!(
            dl.waiting_bytes() <= dl.waiting_bytes_max(),
            "waiting_bytes={} exceeded max={}",
            dl.waiting_bytes(),
            dl.waiting_bytes_max()
        );

        let mut dl_same = SwiftSyncDownloader::with_limits(2, 64_000, 2, 4, 2_000, 60_000);
        let single = [SwiftSyncCandidate {
            peer: p1,
            best_height: Some(2),
        }];
        let sreqs = dl_same.assign(2, &single, hash_of, 0);
        let sb = sreqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        let ss = sreqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        assert_eq!(sb.peer, p1);
        assert_eq!(ss.peer, p1);
        assert_eq!(
            dl_same.receive_block(p1, sb.hash, vec![1, 2, 3]),
            ReceiveHalfOutcome::Buffered
        );
        assert_eq!(
            dl_same.receive_spent(p1, ss.hash, vec![dummy_coin(1, 50)]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        let ready_same = dl_same.take_next_ready().unwrap();
        assert_eq!(
            dl_same.fail_absorb_invalid_block(ready_same.height, ready_same.spent_coins),
            p1
        );
        assert_eq!(dl_same.waiting_bytes(), 0);
        let retry_both = dl_same.assign(
            2,
            &[SwiftSyncCandidate {
                peer: p2,
                best_height: Some(2),
            }],
            hash_of,
            100,
        );
        assert!(
            retry_both
                .iter()
                .any(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Block && r.peer == p2)
        );
        assert!(
            retry_both
                .iter()
                .any(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent && r.peer == p2)
        );
    }

    #[test]
    fn reorg_trims_unabsorbed_slots_and_flags_invalidated_progress() {
        let mut dl = SwiftSyncDownloader::with_limits(8, 64_000, 8, 4, 2_000, 60_000);
        let p1 = peer(1);
        let candidates = [SwiftSyncCandidate {
            peer: p1,
            best_height: Some(8),
        }];
        let reqs = dl.assign(8, &candidates, hash_of, 0);
        let r1_block = reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        let r1_spent = reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        let r3_block = reqs
            .iter()
            .find(|r| r.height.get() == 3 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        assert_eq!(
            dl.receive_block(p1, r1_block.hash, vec![1, 2, 3]),
            ReceiveHalfOutcome::Buffered
        );
        assert_eq!(
            dl.receive_spent(p1, r1_spent.hash, vec![dummy_coin(1, 50)]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        assert_eq!(
            dl.receive_block(p1, r3_block.hash, vec![4, 5, 6]),
            ReceiveHalfOutcome::Buffered
        );
        let ready = dl.take_next_ready().unwrap();
        dl.finish_absorb_ok(ready.height);

        assert!(!dl.reorg(2));
        assert_eq!(dl.waiting_bytes(), 0);
        let new_hash = |h: usize| bitcoin_hashes::sha256d::Hash::hash(&(h + 1000).to_le_bytes());
        let reassigned = dl.assign(8, &candidates, new_hash, 50);
        let r3_new = reassigned
            .iter()
            .find(|r| r.height.get() == 3 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        assert_eq!(r3_new.hash, new_hash(3));

        assert!(dl.reorg(0));
    }

    #[test]
    fn stall_timer_fires_even_when_healthy_peer_keeps_pipeline_full() {
        let mut dl = SwiftSyncDownloader::with_limits(32, 64_000, 32, 4, 2_000, 60_000);
        let p1 = peer(1);
        let p2 = peer(2);
        let candidates = [
            SwiftSyncCandidate {
                peer: p1,
                best_height: Some(32),
            },
            SwiftSyncCandidate {
                peer: p2,
                best_height: Some(32),
            },
        ];
        let reqs = dl.assign(32, &candidates, hash_of, 0);
        let r1_block = *reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Block)
            .unwrap();
        let r1_spent = *reqs
            .iter()
            .find(|r| r.height.get() == 1 && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        let healthy = if r1_spent.peer == p1 { p2 } else { p1 };
        if r1_block.peer == healthy {
            assert_eq!(
                dl.receive_block(r1_block.peer, r1_block.hash, vec![1, 2, 3]),
                ReceiveHalfOutcome::Buffered
            );
        } else {
            let healthy_block = *reqs
                .iter()
                .find(|r| r.peer == healthy && r.kind == SwiftSyncHalfKind::Block)
                .unwrap();
            assert_eq!(
                dl.receive_block(healthy, healthy_block.hash, vec![1, 2, 3]),
                ReceiveHalfOutcome::Buffered
            );
        }
        let _ = dl.assign(32, &candidates, hash_of, 100);
        let healthy_spent = reqs
            .iter()
            .find(|r| r.peer == healthy && r.kind == SwiftSyncHalfKind::Spent)
            .unwrap();
        assert_eq!(
            dl.receive_spent(healthy, healthy_spent.hash, vec![dummy_coin(1, 50)]),
            ReceiveHalfOutcome::Buffered
        );
        let _ = dl.assign(32, &candidates, hash_of, 1_000);

        let at_stall = dl.tick(&candidates, 2_100);
        assert_eq!(
            at_stall.disconnects,
            vec![(
                r1_spent.peer,
                SwiftSyncDisconnectReason::WindowStall(std::time::Duration::from_secs(2))
            )]
        );
    }

    fn candidate(id: u64) -> SwiftSyncCandidate {
        SwiftSyncCandidate {
            peer: peer(id),
            best_height: Some(2),
        }
    }

    #[test]
    fn assignment_ranks_peers_by_slot_height() {
        let mut downloader = SwiftSyncDownloader::new(2);
        let candidates = [
            SwiftSyncCandidate {
                peer: peer(1),
                best_height: Some(0),
            },
            SwiftSyncCandidate {
                peer: peer(2),
                best_height: None,
            },
            SwiftSyncCandidate {
                peer: peer(3),
                best_height: Some(1),
            },
        ];
        let requests = downloader.assign(2, &candidates, hash_of, 0);
        let (pairs, remainder) = requests.as_chunks::<2>();
        assert!(remainder.is_empty());
        assert_eq!(pairs.len(), 2);
        for ([block, spent], (height, expected_peer)) in
            pairs.iter().zip([(1, peer(3)), (2, peer(2))])
        {
            assert_eq!(block.height.get(), height);
            assert_eq!(block.hash, hash_of(height));
            assert_eq!(block.peer, expected_peer);
            assert_eq!(block.kind, SwiftSyncHalfKind::Block);
            assert_eq!(
                *spent,
                SwiftSyncRequest {
                    kind: SwiftSyncHalfKind::Spent,
                    ..*block
                }
            );
        }
    }

    #[test]
    fn fail_absorb_bad_spent_keeps_raw_block_when_block_and_spent_share_peer() {
        let mut downloader = SwiftSyncDownloader::new(1);
        let block = SwiftSyncRequest {
            peer: peer(1),
            height: std::num::NonZeroUsize::MIN,
            hash: hash_of(1),
            kind: SwiftSyncHalfKind::Block,
        };
        let spent = SwiftSyncRequest {
            kind: SwiftSyncHalfKind::Spent,
            ..block
        };
        assert_eq!(
            downloader.assign(1, &[candidate(1)], hash_of, 0),
            [block, spent]
        );

        let raw_block = vec![1, 2, 3];
        assert_eq!(
            downloader.receive_block(block.peer, block.hash, raw_block.clone()),
            ReceiveHalfOutcome::Buffered
        );
        assert_eq!(
            downloader.receive_spent(spent.peer, spent.hash, vec![dummy_coin(1, 50)]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        let ready = downloader.take_next_ready().unwrap();
        assert_eq!(
            downloader.fail_absorb_bad_spent(ready.height, ready.raw_block),
            spent.peer
        );
        assert_eq!(
            downloader.waiting_bytes(),
            raw_block_memory_bytes(&raw_block)
        );

        let retry = downloader.assign(1, &[candidate(1), candidate(2)], hash_of, 100);
        assert_eq!(
            retry,
            [SwiftSyncRequest {
                peer: peer(2),
                ..spent
            }]
        );
        assert_eq!(
            downloader.receive_spent(peer(2), spent.hash, vec![dummy_coin(1, 75)]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        let ready = downloader.take_next_ready().unwrap();
        assert_eq!(ready.raw_block, raw_block);
        assert_eq!(ready.spent_peer, peer(2));
    }

    #[test]
    fn invalid_block_keeps_spent_from_another_peer_and_rejects_stale_replies() {
        let mut downloader = SwiftSyncDownloader::new(1);
        let hash = hash_of(1);
        let candidates = [candidate(1), candidate(2), candidate(3)];
        assert_eq!(downloader.assign(1, &candidates, hash_of, 0).len(), 2);
        assert!(downloader.on_not_found(peer(1), hash, SwiftSyncHalfKind::Block));
        assert_eq!(downloader.assign(1, &candidates, hash_of, 1).len(), 1);
        assert!(!downloader.peer_has_in_flight_block(peer(1), hash));
        assert!(downloader.peer_has_in_flight_block(peer(2), hash));
        assert!(downloader.peer_has_in_flight_spent(peer(1), hash));
        assert!(!downloader.peer_has_in_flight_spent(peer(2), hash));
        assert!(!downloader.on_not_found(peer(1), hash, SwiftSyncHalfKind::Block));
        assert_eq!(
            downloader.receive_block(peer(1), hash, vec![0]),
            ReceiveHalfOutcome::Ignored
        );
        assert_eq!(
            downloader.receive_spent(peer(1), hash_of(2), vec![]),
            ReceiveHalfOutcome::Ignored
        );
        assert_eq!(downloader.waiting_bytes(), 0);

        let coins = vec![dummy_coin(1, 50)];
        assert_eq!(
            downloader.receive_spent(peer(1), hash, coins.clone()),
            ReceiveHalfOutcome::Buffered
        );
        assert_eq!(
            downloader.receive_block(peer(2), hash, vec![1]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        let ready = downloader.take_next_ready().unwrap();
        assert_eq!(
            downloader.fail_absorb_invalid_block(ready.height, ready.spent_coins),
            peer(2)
        );
        assert_eq!(downloader.waiting_bytes(), spent_coins_memory_bytes(&coins));

        let retry = downloader.assign(1, &candidates, hash_of, 2);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].kind, SwiftSyncHalfKind::Block);
        assert_eq!(retry[0].peer, peer(3));
        assert_eq!(
            downloader.receive_block(peer(3), hash, vec![2]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        let ready = downloader.take_next_ready().unwrap();
        assert_eq!(ready.spent_peer, peer(1));
        assert_eq!(ready.spent_coins, coins);
        assert_eq!(downloader.waiting_bytes(), 0);
    }

    #[test]
    fn tail_at_memory_cap_and_other_head_half_do_not_clear_block_stall() {
        let raw_block = vec![1; 128];
        let cap = raw_block_memory_bytes(&raw_block);
        let mut downloader = SwiftSyncDownloader::with_limits(2, cap, 2, 2, 2_000, 60_000);
        let candidates = [candidate(1), candidate(2)];
        assert_eq!(downloader.assign(2, &candidates, hash_of, 0).len(), 4);
        assert_eq!(downloader.next_wake_ms(), Some(2_000));
        assert_eq!(
            downloader.receive_block(peer(2), hash_of(2), raw_block),
            ReceiveHalfOutcome::Buffered
        );
        assert_eq!(downloader.waiting_bytes(), cap);
        assert_eq!(
            downloader.receive_spent(peer(2), hash_of(2), vec![]),
            ReceiveHalfOutcome::ShedForMemoryCap
        );
        assert!(!downloader.peer_has_in_flight_spent(peer(2), hash_of(2)));
        assert_eq!(downloader.next_wake_ms(), Some(2_000));

        assert_eq!(
            downloader.receive_spent(peer(1), hash_of(1), vec![]),
            ReceiveHalfOutcome::Buffered
        );
        assert_eq!(downloader.waiting_bytes(), spent_coins_memory_bytes(&[]));
        assert_eq!(downloader.next_wake_ms(), Some(2_000));
        assert!(downloader.on_not_found(peer(1), hash_of(1), SwiftSyncHalfKind::Block));
        assert_eq!(downloader.next_wake_ms(), None);

        let retry = downloader.assign(2, &candidates, hash_of, 1);
        assert_eq!(retry[0].peer, peer(2));
        assert_eq!(
            downloader.receive_block(peer(2), hash_of(1), vec![1; 128]),
            ReceiveHalfOutcome::ReadyAtHead
        );
        assert_eq!(
            downloader.waiting_bytes(),
            cap + spent_coins_memory_bytes(&[])
        );
    }
}

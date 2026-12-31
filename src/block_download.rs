pub(crate) const BLOCK_STALLING_TIMEOUT_DEFAULT: std::time::Duration =
    std::time::Duration::from_secs(2);

pub(crate) const BLOCK_STALLING_TIMEOUT_MAX: std::time::Duration =
    std::time::Duration::from_secs(64);

const BLOCK_STALLING_DECAY_NUMERATOR: u128 = 85;
const BLOCK_STALLING_DECAY_DENOMINATOR: u128 = 100;
const BLOCK_STALLING_DECAY_STEPS_MAX: usize = 32;

const OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES: usize = crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX
    - crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;

const _: () = assert!(BLOCK_STALLING_TIMEOUT_DEFAULT.as_secs() == 2);
const _: () = assert!(BLOCK_STALLING_TIMEOUT_MAX.as_secs() == 64);
const _: () =
    assert!(BLOCK_STALLING_TIMEOUT_DEFAULT.as_millis() < BLOCK_STALLING_TIMEOUT_MAX.as_millis());
const _: () = assert!(
    BLOCK_STALLING_TIMEOUT_DEFAULT.as_millis() * 32 == BLOCK_STALLING_TIMEOUT_MAX.as_millis()
);
const _: () =
    assert!(BLOCK_STALLING_TIMEOUT_MAX.as_secs() < crate::net_processing::BLOCK_TIMEOUT.as_secs());
const _: () = assert!(BLOCK_STALLING_DECAY_NUMERATOR < BLOCK_STALLING_DECAY_DENOMINATOR);
const _: () = assert!(BLOCK_STALLING_DECAY_STEPS_MAX >= 24);
const _: () = assert!(
    OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES < crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX
);
const _: () = assert!(
    OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES >= 15 * (crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize)
);

pub(crate) const WINDOW_BLOCK_BYTES_MAX: usize = crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX
    + crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;

const _: () = assert!(WINDOW_BLOCK_BYTES_MAX <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DownloadCandidate {
    pub(crate) peer: crate::p2p_bounds::PeerId,
    pub(crate) best: Option<crate::net_processing::PeerBest>,
    pub(crate) supports_compact_block_v2: bool,
    pub(crate) is_inbound: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DownloadPreference<'a> {
    #[default]
    Neutral,
    Prefer(crate::p2p_bounds::PeerId),
    Deprioritize(&'a [crate::p2p_bounds::PeerId]),
}

impl From<Option<crate::p2p_bounds::PeerId>> for DownloadPreference<'_> {
    fn from(peer: Option<crate::p2p_bounds::PeerId>) -> Self {
        peer.map_or(Self::Neutral, Self::Prefer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManualAssignError {
    AlreadyDownloaded,
    AlreadyInFlight,
    OutOfWindow,
    PeerInFlightFull,
}

#[derive(Debug)]
pub(crate) struct AssignedRequest {
    pub(crate) peer: crate::p2p_bounds::PeerId,
    pub(crate) get_data: crate::protocol::GetData,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConnectedEntry {
    pub(crate) block: crate::utxo::ConnectedBlock,
    pub(crate) peer: crate::p2p_bounds::PeerId,
}

#[derive(Debug)]
pub(crate) struct ConnectedBatch {
    first: ConnectedEntry,
    rest: Vec<ConnectedEntry>,
}

impl ConnectedBatch {
    pub(crate) fn new(first: ConnectedEntry, rest: Vec<ConnectedEntry>) -> ConnectedBatch {
        assert!(rest.len() < crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        let mut prev_height = first.block.height().get();
        for entry in &rest {
            assert_eq!(entry.block.height().get(), prev_height + 1);
            prev_height = entry.block.height().get();
        }
        ConnectedBatch { first, rest }
    }

    pub(crate) fn into_parts(self) -> (ConnectedEntry, Vec<ConnectedEntry>) {
        assert!(self.rest.len() < crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        (self.first, self.rest)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        1 + self.rest.len()
    }
}

#[derive(Debug, Default)]
pub(crate) struct DownloaderTick {
    pub(crate) disconnects: Vec<(crate::p2p_bounds::PeerId, crate::net_processing::PeerError)>,
    pub(crate) stall_warnings: Vec<(
        crate::p2p_bounds::PeerId,
        crate::net_processing::StallWarning,
    )>,
    pub(crate) next_wake: Option<std::time::Instant>,
}

#[derive(Debug)]
pub(crate) struct PendingConnectBatch {
    pub(crate) first: Box<crate::block::CheckedBlock>,
    pub(crate) rest: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
}

#[derive(Debug)]
pub(crate) enum BufferCheckedOutcome {
    Stale,
    Buffered,
    ShedForBufferCap,
    ReadyToConnect(PendingConnectBatch),
}

#[derive(Debug)]
enum WindowSlot {
    Unassigned,
    InFlight {
        position: crate::chain::BlockPosition,
        peer: crate::p2p_bounds::PeerId,
    },
    Validating {
        position: crate::chain::BlockPosition,
        peer: crate::p2p_bounds::PeerId,
    },
    Buffered {
        block: Box<crate::block::CheckedBlock>,
        peer: crate::p2p_bounds::PeerId,
        bytes: usize,
    },
    Connecting {
        position: crate::chain::BlockPosition,
        peer: crate::p2p_bounds::PeerId,
        bytes: usize,
    },
}

#[derive(Debug)]
struct DownloadWindow {
    base_height: std::num::NonZeroUsize,
    slots: std::collections::VecDeque<WindowSlot>,
    peers: std::collections::BTreeMap<crate::p2p_bounds::PeerId, PeerInFlight>,
    buffered_count: usize,
    buffered_bytes: usize,
    connecting_len: usize,
    connecting_bytes: usize,
    active_stall: Option<WindowStall>,
}

impl DownloadWindow {
    fn pop_connecting(&mut self, block: crate::utxo::ConnectedBlock) -> ConnectedEntry {
        let slot = self.slots.pop_front().expect("connecting slot present");
        let WindowSlot::Connecting {
            position,
            peer,
            bytes,
        } = slot
        else {
            unreachable!("drained slot must be connecting");
        };
        assert_eq!(position.height(), block.height());
        assert!(self.connecting_len >= 1);
        assert!(self.connecting_bytes >= bytes);
        self.connecting_len -= 1;
        self.connecting_bytes -= bytes;
        ConnectedEntry { block, peer }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerBlockTimer {
    Waiting(std::time::Instant),
    Warned(std::time::Instant),
}

#[derive(Debug)]
struct PeerInFlight {
    positions: Vec<crate::chain::BlockPosition>,
    timer: PeerBlockTimer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowStall {
    peer: crate::p2p_bounds::PeerId,
    blocking_height: std::num::NonZeroUsize,
    since: std::time::Instant,
}

const COMPACT_FALLBACK_HASHES_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX * 2;

const _: () = assert!(COMPACT_FALLBACK_HASHES_MAX >= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);

#[derive(Debug)]
pub(crate) struct BlockDownloader {
    window: Option<DownloadWindow>,
    stalling_timeout: std::time::Duration,
    connect_paused: bool,
    not_found_until: std::collections::BTreeMap<crate::p2p_bounds::PeerId, std::time::Instant>,
    compact_fallback_hashes: std::collections::VecDeque<bitcoin_hashes::sha256d::Hash>,
}

impl Default for BlockDownloader {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::net_processing::BlockReorg for BlockDownloader {
    fn reorg(&mut self, fork_height: usize, connected_height: usize) {
        BlockDownloader::reorg(self, fork_height, connected_height);
    }
}

impl BlockDownloader {
    pub(crate) fn new() -> BlockDownloader {
        BlockDownloader {
            window: None,
            stalling_timeout: BLOCK_STALLING_TIMEOUT_DEFAULT,
            connect_paused: false,
            not_found_until: std::collections::BTreeMap::new(),
            compact_fallback_hashes: std::collections::VecDeque::new(),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.window = None;
        self.connect_paused = false;
        self.not_found_until.clear();
        self.compact_fallback_hashes.clear();
    }

    pub(crate) fn mark_compact_fallback(&mut self, hash: bitcoin_hashes::sha256d::Hash) {
        assert!(self.compact_fallback_hashes.len() <= COMPACT_FALLBACK_HASHES_MAX);
        if self.compact_fallback_hashes.contains(&hash) {
            return;
        }
        if self.compact_fallback_hashes.len() == COMPACT_FALLBACK_HASHES_MAX {
            let _ = self.compact_fallback_hashes.pop_front();
        }
        self.compact_fallback_hashes.push_back(hash);
        assert!(self.compact_fallback_hashes.len() <= COMPACT_FALLBACK_HASHES_MAX);
    }

    fn is_compact_fallback(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.compact_fallback_hashes.contains(&hash)
    }

    pub(crate) fn find_in_flight_position(
        &self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<crate::chain::BlockPosition> {
        let window = self.window.as_ref()?;
        let entry = window.peers.get(&peer)?;
        entry
            .positions
            .iter()
            .copied()
            .find(|position| position.hash() == hash)
    }

    pub(crate) fn is_connect_paused(&self) -> bool {
        self.connect_paused
    }

    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn assert_invariants(&self, connected_height: usize) {
        assert!(self.stalling_timeout >= BLOCK_STALLING_TIMEOUT_DEFAULT);
        assert!(self.stalling_timeout <= BLOCK_STALLING_TIMEOUT_MAX);
        let Some(window) = &self.window else {
            return;
        };
        let (paused_blocks, paused_bytes) = match window.slots.front() {
            Some(WindowSlot::Buffered { bytes, .. }) => (1, *bytes),
            _ => (0, 0),
        };
        assert!(
            window.buffered_count - paused_blocks
                <= crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BLOCKS_MAX
        );
        assert!(
            window.buffered_bytes - paused_bytes
                <= crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX
        );
        assert!(window.buffered_bytes + window.connecting_bytes <= WINDOW_BLOCK_BYTES_MAX);
        assert!(window.connecting_len <= window.slots.len());
        assert_eq!(window.base_height.get(), connected_height + 1);
        assert!(!window.slots.is_empty());
        assert!(window.slots.len() <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        if self.connect_paused {
            assert_eq!(window.connecting_len, 0);
            assert_eq!(window.connecting_bytes, 0);
        } else {
            assert!(!matches!(
                window.slots.front(),
                Some(WindowSlot::Buffered { .. })
            ));
        }
        assert!(!matches!(window.slots.back(), Some(WindowSlot::Unassigned)));

        #[cfg(any(debug_assertions, test))]
        {
            let mut seen_buffered_count = 0_usize;
            let mut seen_buffered_bytes = 0_usize;
            let mut seen_in_flight = 0_usize;
            let mut seen_connecting_count = 0_usize;
            let mut seen_connecting_bytes = 0_usize;
            for (offset, slot) in window.slots.iter().enumerate() {
                let expected_height = window.base_height.get() + offset;
                match slot {
                    WindowSlot::Unassigned => {
                        assert!(offset >= window.connecting_len);
                    }
                    WindowSlot::InFlight { position, peer } => {
                        assert!(offset >= window.connecting_len);
                        assert_eq!(position.height().get(), expected_height);
                        seen_in_flight += 1;
                        let entry = window
                            .peers
                            .get(peer)
                            .expect("in-flight slot peer must be tracked");
                        assert!(entry.positions.contains(position));
                    }
                    WindowSlot::Validating { position, .. } => {
                        assert!(offset >= window.connecting_len);
                        assert_eq!(position.height().get(), expected_height);
                    }
                    WindowSlot::Buffered { block, bytes, .. } => {
                        assert!(offset >= window.connecting_len);
                        assert_eq!(block.position().height().get(), expected_height);
                        assert_eq!(*bytes, block.buffered_bytes());
                        seen_buffered_count += 1;
                        seen_buffered_bytes += *bytes;
                    }
                    WindowSlot::Connecting {
                        position, bytes, ..
                    } => {
                        assert!(offset < window.connecting_len);
                        assert_eq!(position.height().get(), expected_height);
                        seen_connecting_count += 1;
                        seen_connecting_bytes += *bytes;
                    }
                }
            }
            assert_eq!(seen_buffered_count, window.buffered_count);
            assert_eq!(seen_buffered_bytes, window.buffered_bytes);
            assert_eq!(seen_connecting_count, window.connecting_len);
            assert_eq!(seen_connecting_bytes, window.connecting_bytes);

            let mut peer_in_flight_sum = 0_usize;
            for (&peer_id, entry) in &window.peers {
                assert!(!entry.positions.is_empty());
                assert!(entry.positions.len() <= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
                let mut prev_height = 0_usize;
                for position in &entry.positions {
                    let height = position.height().get();
                    assert!(height > prev_height);
                    prev_height = height;
                    let offset = height
                        .checked_sub(window.base_height.get())
                        .expect("peer in-flight height at or above base");
                    match window.slots.get(offset) {
                        Some(WindowSlot::InFlight {
                            position: slot_pos,
                            peer: slot_peer,
                        }) => {
                            assert_eq!(slot_pos, position);
                            assert_eq!(*slot_peer, peer_id);
                        }
                        _ => panic!("peer in-flight position missing from window"),
                    }
                }
                peer_in_flight_sum += entry.positions.len();
            }
            assert_eq!(peer_in_flight_sum, seen_in_flight);
        }

        if let Some(stall) = window.active_stall {
            assert_eq!(stall.blocking_height, window.base_height);
            assert!(window.peers.contains_key(&stall.peer));
            assert!(matches!(
                window.slots.front(),
                Some(WindowSlot::InFlight { peer, .. }) if *peer == stall.peer
            ));
        }
    }

    pub(crate) fn in_flight_count(&self) -> usize {
        let total: usize = self.window.as_ref().map_or(0, |window| {
            window
                .peers
                .values()
                .map(|entry| entry.positions.len())
                .sum()
        });
        assert!(total <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        total
    }

    #[cfg(test)]
    pub(crate) fn buffered_count(&self) -> usize {
        let count = self
            .window
            .as_ref()
            .map_or(0, |window| window.buffered_count);
        assert!(count <= crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BLOCKS_MAX);
        count
    }

    #[cfg(test)]
    pub(crate) fn buffered_bytes(&self) -> usize {
        let bytes = self
            .window
            .as_ref()
            .map_or(0, |window| window.buffered_bytes);
        assert!(bytes <= crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX);
        bytes
    }

    #[cfg(test)]
    pub(crate) fn stalling_timeout(&self) -> std::time::Duration {
        self.stalling_timeout
    }

    #[cfg(test)]
    pub(crate) fn active_stalling_peer(&self) -> Option<crate::p2p_bounds::PeerId> {
        self.window
            .as_ref()
            .and_then(|window| window.active_stall.map(|stall| stall.peer))
    }

    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn tracked_peers(&self) -> impl Iterator<Item = crate::p2p_bounds::PeerId> + '_ {
        self.window
            .iter()
            .flat_map(|window| window.peers.keys().copied())
    }

    pub(crate) fn peer_in_flight_count(&self, peer: crate::p2p_bounds::PeerId) -> usize {
        let count = self
            .window
            .as_ref()
            .and_then(|window| window.peers.get(&peer))
            .map_or(0, |entry| entry.positions.len());
        assert!(count <= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
        count
    }

    pub(crate) fn peer_in_flight_heights(&self, peer: crate::p2p_bounds::PeerId) -> Vec<usize> {
        let Some(entry) = self
            .window
            .as_ref()
            .and_then(|window| window.peers.get(&peer))
        else {
            return Vec::new();
        };
        let heights: Vec<usize> = entry
            .positions
            .iter()
            .map(|position| position.height().get())
            .collect();
        assert!(heights.len() <= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
        heights
    }

    pub(crate) fn peer_stall(
        &self,
        peer: crate::p2p_bounds::PeerId,
        now: std::time::Instant,
    ) -> Option<crate::net_processing::StallWarning> {
        let entry = self
            .window
            .as_ref()
            .and_then(|window| window.peers.get(&peer))?;
        match entry.timer {
            PeerBlockTimer::Warned(since) => {
                assert!(since <= now);
                Some(crate::net_processing::StallWarning::new(
                    crate::net_processing::StallKind::Block,
                    now.duration_since(since),
                ))
            }
            PeerBlockTimer::Waiting(_) => None,
        }
    }

    pub(crate) fn next_wake(&self) -> Option<std::time::Instant> {
        assert!(self.stalling_timeout >= BLOCK_STALLING_TIMEOUT_DEFAULT);
        assert!(self.stalling_timeout <= BLOCK_STALLING_TIMEOUT_MAX);
        let window = self.window.as_ref()?;
        assert!(window.peers.len() <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        let mut earliest = window
            .active_stall
            .map(|stall| stall.since + self.stalling_timeout);
        for entry in window.peers.values() {
            let wake = match entry.timer {
                PeerBlockTimer::Waiting(since) => since + crate::net_processing::BLOCK_STALL_WARN,
                PeerBlockTimer::Warned(since) => since + crate::net_processing::BLOCK_TIMEOUT,
            };
            earliest = Some(earliest.map_or(wake, |current| current.min(wake)));
        }
        earliest
    }

    pub(crate) fn buffered_and_connecting_bytes(&self) -> usize {
        let bytes = self
            .window
            .as_ref()
            .map_or(0, |window| window.buffered_bytes + window.connecting_bytes);
        assert!(bytes <= WINDOW_BLOCK_BYTES_MAX);
        bytes
    }

    pub(crate) fn match_block_local(
        &self,
        peer: crate::p2p_bounds::PeerId,
        header: crate::block::BlockHeader,
        connected_height: usize,
    ) -> Option<crate::block::MatchedHeader> {
        let window = self.window.as_ref()?;
        let entry = window.peers.get(&peer)?;
        let hash = header.hash();
        let position = entry
            .positions
            .iter()
            .copied()
            .find(|position| position.hash() == hash)?;
        assert!(position.height().get() > connected_height);
        crate::block::MatchedHeader::new(position, header)
    }

    pub(crate) fn claim_unsolicited_compact(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        header: crate::block::BlockHeader,
        now: std::time::Instant,
        connected_height: usize,
    ) -> Option<crate::block::MatchedHeader> {
        self.assert_invariants(connected_height);
        assert_eq!(position.hash(), header.hash());
        let height = position.height().get();
        if height <= connected_height {
            return None;
        }
        let offset = height - (connected_height + 1);
        if offset >= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW {
            return None;
        }
        if offset > 0 && self.is_buffer_full() {
            return None;
        }
        if self.is_compact_fallback(position.hash()) {
            return None;
        }
        if let Some(window) = &self.window
            && let Some(slot) = window.slots.get(offset)
            && !matches!(slot, WindowSlot::Unassigned)
        {
            return None;
        }
        if self.peer_in_flight_count(peer) >= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX {
            return None;
        }
        self.mark_in_flight(connected_height, position, peer, now);
        self.assert_invariants(connected_height);
        crate::block::MatchedHeader::new(position, header)
    }

    pub(crate) fn begin_validation(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        now: std::time::Instant,
        connected_height: usize,
    ) {
        self.replace_in_flight(
            peer,
            position,
            now,
            connected_height,
            WindowSlot::Validating { position, peer },
        );
        self.assert_invariants(connected_height);
    }

    pub(crate) fn shed_in_flight(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        now: std::time::Instant,
        connected_height: usize,
    ) {
        self.replace_in_flight(
            peer,
            position,
            now,
            connected_height,
            WindowSlot::Unassigned,
        );
        self.trim_window();
        self.assert_invariants(connected_height);
    }

    fn replace_in_flight(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        now: std::time::Instant,
        connected_height: usize,
        next: WindowSlot,
    ) {
        self.assert_invariants(connected_height);
        self.clear_peer_in_flight_position(peer, position, now);
        let window = self.window.as_mut().expect("in-flight block has window");
        let offset = position
            .height()
            .get()
            .checked_sub(window.base_height.get())
            .expect("in-flight height at or above base");
        let previous = std::mem::replace(&mut window.slots[offset], next);
        assert!(matches!(
            previous,
            WindowSlot::InFlight { position: slot_pos, peer: slot_peer }
                if slot_pos == position && slot_peer == peer
        ));
        if offset == 0 {
            window.active_stall = None;
        }
    }

    pub(crate) fn fail_validation(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        connected_height: usize,
    ) -> bool {
        self.assert_invariants(connected_height);
        let expected = connected_height + 1;
        let Some(offset) = position.height().get().checked_sub(expected) else {
            return false;
        };
        let matched = self.window.as_mut().is_some_and(|window| {
            let is_match = matches!(
                window.slots.get(offset),
                Some(WindowSlot::Validating { position: slot_pos, peer: slot_peer })
                    if *slot_pos == position && *slot_peer == peer
            );
            if is_match {
                window.slots[offset] = WindowSlot::Unassigned;
            }
            is_match
        });
        if matched {
            self.trim_window();
            self.assert_invariants(connected_height);
        }
        matched
    }

    pub(crate) fn buffer_checked_block(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        block: crate::block::CheckedBlock,
        connected_height: usize,
    ) -> BufferCheckedOutcome {
        self.assert_invariants(connected_height);
        let position = block.position();
        let expected = connected_height + 1;
        let Some(offset) = position.height().get().checked_sub(expected) else {
            return BufferCheckedOutcome::Stale;
        };
        let is_validating = self.window.as_ref().is_some_and(|window| {
            matches!(
                window.slots.get(offset),
                Some(WindowSlot::Validating { position: slot_pos, peer: slot_peer })
                    if *slot_pos == position && *slot_peer == peer
            )
        });
        if !is_validating {
            return BufferCheckedOutcome::Stale;
        }

        let block_bytes = block.buffered_bytes();
        if offset > 0
            && self.buffered_and_connecting_bytes() + block_bytes
                > crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX
        {
            assert!(self.is_buffer_full());
            let window = self.window.as_mut().expect("validating block has window");
            window.slots[offset] = WindowSlot::Unassigned;
            self.trim_window();
            self.assert_invariants(connected_height);
            return BufferCheckedOutcome::ShedForBufferCap;
        }
        let window = self.window.as_mut().expect("validating block has window");
        window.slots[offset] = WindowSlot::Buffered {
            block: Box::new(block),
            peer,
            bytes: block_bytes,
        };
        window.buffered_count += 1;
        window.buffered_bytes += block_bytes;
        if offset == 0 && !self.connect_paused {
            let batch = self
                .take_buffered_connect_batch(connected_height)
                .expect("oldest block is buffered");
            return BufferCheckedOutcome::ReadyToConnect(batch);
        }
        self.assert_invariants(connected_height);
        BufferCheckedOutcome::Buffered
    }

    fn take_buffered_connect_batch(
        &mut self,
        connected_height: usize,
    ) -> Option<PendingConnectBatch> {
        let front_buffered = self.window.as_ref().is_some_and(|window| {
            matches!(window.slots.front(), Some(WindowSlot::Buffered { .. }))
        });
        if !front_buffered {
            self.assert_invariants(connected_height);
            return None;
        }
        let contiguous_len = self.contiguous_buffered_len();
        let window = self.window.as_mut().expect("buffered front has window");
        assert_eq!(window.connecting_len, 0);
        assert_eq!(window.connecting_bytes, 0);
        let front_slot = std::mem::replace(&mut window.slots[0], WindowSlot::Unassigned);
        let WindowSlot::Buffered {
            block: first_block,
            peer: first_peer,
            bytes: first_bytes,
        } = front_slot
        else {
            unreachable!("front slot must be buffered");
        };
        assert!(window.buffered_count >= 1);
        assert!(window.buffered_bytes >= first_bytes);
        window.buffered_count -= 1;
        window.buffered_bytes -= first_bytes;
        window.slots[0] = WindowSlot::Connecting {
            position: first_block.position(),
            peer: first_peer,
            bytes: first_bytes,
        };
        let mut rest = Vec::with_capacity(contiguous_len);
        let mut connecting_bytes = first_bytes;
        for slot_index in 1..=contiguous_len {
            let slot = std::mem::replace(&mut window.slots[slot_index], WindowSlot::Unassigned);
            let WindowSlot::Buffered {
                block: buffered_block,
                peer: buffered_peer,
                bytes: buffered_bytes,
            } = slot
            else {
                unreachable!("contiguous prefix slots must be buffered");
            };
            assert!(window.buffered_count >= 1);
            assert!(window.buffered_bytes >= buffered_bytes);
            window.buffered_count -= 1;
            window.buffered_bytes -= buffered_bytes;
            let buffered_position = buffered_block.position();
            window.slots[slot_index] = WindowSlot::Connecting {
                position: buffered_position,
                peer: buffered_peer,
                bytes: buffered_bytes,
            };
            connecting_bytes += buffered_bytes;
            rest.push((*buffered_block, buffered_peer));
        }
        window.connecting_len = 1 + contiguous_len;
        window.connecting_bytes = connecting_bytes;
        window.active_stall = None;
        self.assert_invariants(connected_height);
        Some(PendingConnectBatch {
            first: first_block,
            rest,
        })
    }

    pub(crate) fn finish_connect_success(
        &mut self,
        first_connected: crate::utxo::ConnectedBlock,
        rest_connected: Vec<crate::utxo::ConnectedBlock>,
        new_connected_height: usize,
        tip_height: usize,
        unconnected: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    ) -> (ConnectedBatch, Option<PendingConnectBatch>) {
        let batch = self.drain_connected(
            first_connected,
            rest_connected,
            new_connected_height,
            tip_height,
        );
        self.rebuffer_unconnected(0, unconnected);
        let next_batch = self.take_buffered_connect_batch(new_connected_height);
        (batch, next_batch)
    }

    pub(crate) fn finish_connect_success_paused(
        &mut self,
        first_connected: crate::utxo::ConnectedBlock,
        rest_connected: Vec<crate::utxo::ConnectedBlock>,
        new_connected_height: usize,
        tip_height: usize,
        unconnected: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    ) -> ConnectedBatch {
        let batch = self.drain_connected(
            first_connected,
            rest_connected,
            new_connected_height,
            tip_height,
        );
        self.rebuffer_unconnected(0, unconnected);
        self.connect_paused = true;
        self.assert_invariants(new_connected_height);
        batch
    }

    pub(crate) fn resume_connect_batch(
        &mut self,
        connected_height: usize,
    ) -> Option<PendingConnectBatch> {
        self.connect_paused = false;
        self.take_buffered_connect_batch(connected_height)
    }

    pub(crate) fn finish_connect_oldest_invalid(
        &mut self,
        connected_height: usize,
        unconnected: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    ) -> crate::p2p_bounds::PeerId {
        let culprit = self.release_invalid_front(unconnected);
        self.assert_invariants(connected_height);
        culprit
    }

    pub(crate) fn finish_connect_buffered_invalid(
        &mut self,
        first_connected: crate::utxo::ConnectedBlock,
        rest_connected: Vec<crate::utxo::ConnectedBlock>,
        new_connected_height: usize,
        tip_height: usize,
        unconnected_tail: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    ) -> (ConnectedBatch, crate::p2p_bounds::PeerId) {
        let batch = self.drain_connected(
            first_connected,
            rest_connected,
            new_connected_height,
            tip_height,
        );
        let culprit = self.release_invalid_front(unconnected_tail);
        self.assert_invariants(new_connected_height);
        (batch, culprit)
    }

    fn drain_connected(
        &mut self,
        first_connected: crate::utxo::ConnectedBlock,
        rest_connected: Vec<crate::utxo::ConnectedBlock>,
        new_connected_height: usize,
        tip_height: usize,
    ) -> ConnectedBatch {
        let window = self
            .window
            .as_mut()
            .expect("connecting batch must come from active window");
        assert!(window.active_stall.is_none());
        let connected_count = 1 + rest_connected.len();
        assert!(connected_count <= window.connecting_len);
        assert_eq!(
            window.base_height.get() + connected_count,
            new_connected_height + 1
        );
        let first = window.pop_connecting(first_connected);
        let rest = rest_connected
            .into_iter()
            .map(|block| window.pop_connecting(block))
            .collect();
        window.base_height = std::num::NonZeroUsize::new(new_connected_height + 1)
            .expect("new base height is at least 1");
        self.stalling_timeout = if new_connected_height >= tip_height {
            BLOCK_STALLING_TIMEOUT_DEFAULT
        } else {
            decay_stalling_timeout(self.stalling_timeout, connected_count)
        };
        ConnectedBatch::new(first, rest)
    }

    fn release_invalid_front(
        &mut self,
        unconnected: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    ) -> crate::p2p_bounds::PeerId {
        let window = self
            .window
            .as_mut()
            .expect("connecting batch must come from active window");
        let invalid = std::mem::replace(&mut window.slots[0], WindowSlot::Unassigned);
        let WindowSlot::Connecting { peer: culprit, .. } = invalid else {
            unreachable!("first connecting slot must be connecting");
        };
        self.rebuffer_unconnected(1, unconnected);
        culprit
    }

    fn rebuffer_unconnected(
        &mut self,
        first_slot: usize,
        unconnected: Vec<(crate::block::CheckedBlock, crate::p2p_bounds::PeerId)>,
    ) {
        let window = self
            .window
            .as_mut()
            .expect("connecting batch must come from active window");
        assert_eq!(window.connecting_len, first_slot + unconnected.len());
        for (index, (block, peer)) in unconnected.into_iter().enumerate() {
            let bytes = block.buffered_bytes();
            let previous = std::mem::replace(
                &mut window.slots[first_slot + index],
                WindowSlot::Buffered {
                    block: Box::new(block),
                    peer,
                    bytes,
                },
            );
            assert!(matches!(previous, WindowSlot::Connecting { .. }));
            window.buffered_count += 1;
            window.buffered_bytes += bytes;
        }
        window.connecting_len = 0;
        window.connecting_bytes = 0;
        self.trim_window();
    }

    pub(crate) fn finish_connect_storage_error(
        &mut self,
        connected_before: usize,
        connected_after: usize,
    ) {
        if connected_after != connected_before {
            assert!(connected_after > connected_before);
            self.clear();
        } else if let Some(window) = self.window.as_mut() {
            let count = window.connecting_len;
            for slot_index in 0..count {
                window.slots[slot_index] = WindowSlot::Unassigned;
            }
            window.connecting_len = 0;
            window.connecting_bytes = 0;
            self.trim_window();
        }
        self.assert_invariants(connected_after);
    }

    #[cfg(test)]
    pub(crate) fn assign_blocks(
        &mut self,
        chain: &impl crate::chain::ChainAccess,
        candidates: &[DownloadCandidate],
        preferred: Option<crate::p2p_bounds::PeerId>,
        now: std::time::Instant,
    ) -> Vec<AssignedRequest> {
        self.assign_blocks_inner(
            chain.connected_height(),
            chain.tip(),
            |height| chain.block_position(height),
            candidates,
            preferred.into(),
            false,
            now,
        )
    }

    #[cfg(test)]
    pub(crate) fn assign_blocks_with_compact(
        &mut self,
        chain: &impl crate::chain::ChainAccess,
        candidates: &[DownloadCandidate],
        preferred: Option<crate::p2p_bounds::PeerId>,
        allow_compact: bool,
        now: std::time::Instant,
    ) -> Vec<AssignedRequest> {
        self.assign_blocks_inner(
            chain.connected_height(),
            chain.tip(),
            |height| chain.block_position(height),
            candidates,
            preferred.into(),
            allow_compact,
            now,
        )
    }

    pub(crate) fn assign_manual_block(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        connected_height: usize,
        now: std::time::Instant,
    ) -> Result<(), ManualAssignError> {
        self.assert_invariants(connected_height);
        let height = position.height().get();
        if height <= connected_height {
            return Err(ManualAssignError::AlreadyDownloaded);
        }
        let window_end = connected_height.saturating_add(crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        if height > window_end {
            return Err(ManualAssignError::OutOfWindow);
        }
        if let Some(window) = &self.window {
            assert_eq!(window.base_height.get(), connected_height + 1);
            let offset = height - window.base_height.get();
            match window.slots.get(offset) {
                Some(WindowSlot::InFlight { .. } | WindowSlot::Validating { .. }) => {
                    return Err(ManualAssignError::AlreadyInFlight);
                }
                Some(WindowSlot::Buffered { .. } | WindowSlot::Connecting { .. }) => {
                    return Err(ManualAssignError::AlreadyDownloaded);
                }
                None | Some(WindowSlot::Unassigned) => {}
            }
        }
        if self.peer_in_flight_count(peer) >= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX {
            return Err(ManualAssignError::PeerInFlightFull);
        }
        self.mark_in_flight(connected_height, position, peer, now);
        self.assert_invariants(connected_height);
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "block assignment needs connected height, tip, window positions, candidates, peer preference, compact flag, and clock"
    )]
    pub(crate) fn assign_blocks_with_positions(
        &mut self,
        connected_height: usize,
        tip: crate::chain::Tip,
        positions: &std::collections::BTreeMap<usize, crate::chain::BlockPosition>,
        candidates: &[DownloadCandidate],
        preference: DownloadPreference<'_>,
        allow_compact: bool,
        now: std::time::Instant,
    ) -> Vec<AssignedRequest> {
        self.assign_blocks_inner(
            connected_height,
            tip,
            |height| positions.get(&height.get()).copied(),
            candidates,
            preference,
            allow_compact,
            now,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "inner block assignment needs connected height, tip, position lookup, candidates, peer preference, compact flag, and clock"
    )]
    fn assign_blocks_inner(
        &mut self,
        connected_height: usize,
        tip: crate::chain::Tip,
        lookup_position: impl Fn(std::num::NonZeroUsize) -> Option<crate::chain::BlockPosition>,
        candidates: &[DownloadCandidate],
        preference: DownloadPreference<'_>,
        allow_compact: bool,
        now: std::time::Instant,
    ) -> Vec<AssignedRequest> {
        assert!(candidates.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        let mut seen_candidates = std::collections::BTreeSet::new();
        for candidate in candidates {
            assert!(seen_candidates.insert(candidate.peer));
        }

        let tip_height = tip.height();
        let tip_work = tip.work();
        self.assert_invariants(connected_height);

        if connected_height >= tip_height || candidates.is_empty() {
            if let Some(window) = self.window.as_mut() {
                window.active_stall = None;
            }
            self.assert_invariants(connected_height);
            return Vec::new();
        }

        let mut ordered: Vec<DownloadCandidate> = candidates
            .iter()
            .copied()
            .filter(|candidate| !self.not_found_until.contains_key(&candidate.peer))
            .collect();
        let has_tip_or_unknown = ordered
            .iter()
            .any(|candidate| candidate_tier(*candidate, tip_work) < 2);

        ordered.sort_by_key(|candidate| {
            let tier = candidate_tier(*candidate, tip_work);
            let deprioritized =
                matches!(preference, DownloadPreference::Deprioritize(peers) if peers.contains(&candidate.peer));
            let not_preferred = preference != DownloadPreference::Prefer(candidate.peer);
            let in_flight = self.peer_in_flight_count(candidate.peer);
            (
                deprioritized,
                tier,
                candidate.is_inbound,
                not_preferred,
                in_flight,
                candidate.peer,
            )
        });

        let window_start = connected_height + 1;
        let window_end = tip_height
            .min(connected_height.saturating_add(crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW));
        let buffer_full = self.is_buffer_full();

        let mut requests = Vec::new();
        for candidate in &ordered {
            let already = self.peer_in_flight_count(candidate.peer);
            let free = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX - already;
            if free == 0 {
                continue;
            }
            let scan_end = if buffer_full {
                window_start
            } else {
                window_end
            };
            let mut picked = Vec::with_capacity(free);
            let mut height = window_start;
            while height <= scan_end && picked.len() < free {
                if !self.is_slot_occupied(connected_height, height)
                    && (!has_tip_or_unknown || candidate_can_serve(*candidate, height, tip_work))
                {
                    let non_zero =
                        std::num::NonZeroUsize::new(height).expect("block height is at least 1");
                    let Some(position) = lookup_position(non_zero) else {
                        break;
                    };
                    picked.push(position);
                }
                height += 1;
            }
            if picked.is_empty() {
                continue;
            }
            for &position in &picked {
                self.mark_in_flight(connected_height, position, candidate.peer, now);
            }
            let mut iter = picked.into_iter();
            let first = iter.next().expect("picked is non-empty");
            let rest: Vec<bitcoin_hashes::sha256d::Hash> =
                iter.map(|position| position.hash()).collect();
            let use_compact = allow_compact
                && candidate.supports_compact_block_v2
                && rest.is_empty()
                && first.height().get() == tip_height
                && !self.is_compact_fallback(first.hash());
            let get_data = if use_compact {
                crate::protocol::GetData::compact_block(first.hash())
            } else {
                crate::protocol::GetData::witness_blocks(first.hash(), rest)
            };
            requests.push(AssignedRequest {
                peer: candidate.peer,
                get_data,
            });
        }

        assert!(requests.len() <= candidates.len());
        self.refresh_window_stall(connected_height, tip_height, tip_work, &ordered, now);
        self.assert_invariants(connected_height);
        requests
    }

    pub(crate) fn release_compact(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        hash: bitcoin_hashes::sha256d::Hash,
        connected_height: usize,
        now: std::time::Instant,
    ) -> bool {
        let Some(position) = self.find_in_flight_position(peer, hash) else {
            return false;
        };
        self.shed_in_flight(peer, position, now, connected_height);
        self.mark_compact_fallback(hash);
        assert!(self.find_in_flight_position(peer, hash).is_none());
        true
    }

    pub(crate) fn witness_not_found(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        connected_height: usize,
        now: std::time::Instant,
    ) {
        self.shed_in_flight(peer, position, now, connected_height);
        self.not_found_until
            .insert(peer, now + BLOCK_STALLING_TIMEOUT_DEFAULT);
        assert!(self.not_found_until.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        assert!(
            self.find_in_flight_position(peer, position.hash())
                .is_none()
        );
    }

    pub(crate) fn next_retry(&self) -> Option<std::time::Instant> {
        self.not_found_until.values().copied().min()
    }

    pub(crate) fn expire_refusals(&mut self, now: std::time::Instant) -> bool {
        let previous = self.not_found_until.len();
        self.not_found_until.retain(|_, until| now < *until);
        self.not_found_until.len() < previous
    }

    pub(crate) fn remove_peer(&mut self, peer: crate::p2p_bounds::PeerId, connected_height: usize) {
        self.not_found_until.remove(&peer);
        self.assert_invariants(connected_height);
        if let Some(window) = self.window.as_mut() {
            if window.active_stall.is_some_and(|stall| stall.peer == peer) {
                window.active_stall = None;
            }
            if let Some(entry) = window.peers.remove(&peer) {
                for position in entry.positions {
                    let offset = position
                        .height()
                        .get()
                        .checked_sub(window.base_height.get())
                        .expect("in-flight height at or above base");
                    assert!(matches!(
                        window.slots.get(offset),
                        Some(WindowSlot::InFlight { position: slot_pos, peer: slot_peer })
                            if *slot_pos == position && *slot_peer == peer
                    ));
                    window.slots[offset] = WindowSlot::Unassigned;
                }
                self.trim_window();
            }
        }
        self.assert_invariants(connected_height);
    }

    pub(crate) fn reorg(&mut self, fork_height: usize, connected_height: usize) {
        assert!(fork_height < usize::MAX);
        assert!(connected_height <= fork_height);
        self.not_found_until.clear();
        let Some(window) = self.window.as_mut() else {
            return;
        };
        assert_eq!(window.connecting_len, 0);
        assert_eq!(window.connecting_bytes, 0);

        let Some(keep_len) = fork_height.checked_sub(window.base_height.get() - 1) else {
            self.clear();
            self.assert_invariants(connected_height);
            return;
        };
        if keep_len == 0 || connected_height + 1 != window.base_height.get() {
            self.clear();
            self.assert_invariants(connected_height);
            return;
        }

        while window.slots.len() > keep_len {
            let dropped = window.slots.pop_back().expect("slot above keep_len");
            match dropped {
                WindowSlot::Unassigned | WindowSlot::Validating { .. } => {}
                WindowSlot::InFlight { position, peer } => {
                    let remove_peer = {
                        let entry = window
                            .peers
                            .get_mut(&peer)
                            .expect("in-flight peer must exist");
                        let index = entry
                            .positions
                            .iter()
                            .position(|pos| *pos == position)
                            .expect("in-flight position must exist");
                        entry.positions.remove(index);
                        entry.positions.is_empty()
                    };
                    if remove_peer {
                        window.peers.remove(&peer);
                    }
                }
                WindowSlot::Buffered { bytes, .. } => {
                    assert!(window.buffered_count >= 1);
                    assert!(window.buffered_bytes >= bytes);
                    window.buffered_count -= 1;
                    window.buffered_bytes -= bytes;
                }
                WindowSlot::Connecting { .. } => {
                    unreachable!("reorg cannot run with active connect batch");
                }
            }
        }
        window.active_stall = None;
        self.trim_window();
        self.assert_invariants(connected_height);
    }

    pub(crate) fn tick(
        &mut self,
        now: std::time::Instant,
        connected_height: usize,
    ) -> DownloaderTick {
        self.assert_invariants(connected_height);
        let mut tick = DownloaderTick::default();
        let Some(window) = self.window.as_mut() else {
            return tick;
        };
        let mut stalled_peer = None;

        if let Some(stall) = window.active_stall {
            assert!(stall.since <= now);
            let deadline = stall.since + self.stalling_timeout;
            if now >= deadline {
                let used = self.stalling_timeout;
                self.stalling_timeout = self
                    .stalling_timeout
                    .saturating_mul(2)
                    .min(BLOCK_STALLING_TIMEOUT_MAX);
                window.active_stall = None;
                stalled_peer = Some(stall.peer);
                tick.disconnects.push((
                    stall.peer,
                    crate::net_processing::PeerError::BlockStallTimeout(used),
                ));
            } else {
                tick.next_wake = Some(deadline);
            }
        }

        for (&peer_id, entry) in &mut window.peers {
            if stalled_peer == Some(peer_id) {
                continue;
            }
            match entry.timer {
                PeerBlockTimer::Waiting(since) => {
                    assert!(since <= now);
                    let timeout = since + crate::net_processing::BLOCK_TIMEOUT;
                    if now >= timeout {
                        tick.disconnects
                            .push((peer_id, crate::net_processing::PeerError::BlockTimeout));
                        continue;
                    }
                    let warn_at = since + crate::net_processing::BLOCK_STALL_WARN;
                    if now >= warn_at {
                        entry.timer = PeerBlockTimer::Warned(since);
                        tick.stall_warnings.push((
                            peer_id,
                            crate::net_processing::StallWarning::new(
                                crate::net_processing::StallKind::Block,
                                now.duration_since(since),
                            ),
                        ));
                        tick.next_wake = Some(
                            tick.next_wake
                                .map_or(timeout, |current| current.min(timeout)),
                        );
                    } else {
                        tick.next_wake = Some(
                            tick.next_wake
                                .map_or(warn_at, |current| current.min(warn_at)),
                        );
                    }
                }
                PeerBlockTimer::Warned(since) => {
                    assert!(since <= now);
                    let timeout = since + crate::net_processing::BLOCK_TIMEOUT;
                    if now >= timeout {
                        tick.disconnects
                            .push((peer_id, crate::net_processing::PeerError::BlockTimeout));
                    } else {
                        tick.next_wake = Some(
                            tick.next_wake
                                .map_or(timeout, |current| current.min(timeout)),
                        );
                    }
                }
            }
        }

        if let Some(wake) = tick.next_wake {
            assert!(wake > now);
        }
        self.assert_invariants(connected_height);
        tick
    }

    fn is_slot_occupied(&self, connected_height: usize, height: usize) -> bool {
        let Some(window) = &self.window else {
            return false;
        };
        assert_eq!(window.base_height.get(), connected_height + 1);
        let offset = height
            .checked_sub(window.base_height.get())
            .expect("height is within download window");
        matches!(
            window.slots.get(offset),
            Some(
                WindowSlot::InFlight { .. }
                    | WindowSlot::Validating { .. }
                    | WindowSlot::Buffered { .. }
                    | WindowSlot::Connecting { .. }
            )
        )
    }

    fn mark_in_flight(
        &mut self,
        connected_height: usize,
        position: crate::chain::BlockPosition,
        peer: crate::p2p_bounds::PeerId,
        now: std::time::Instant,
    ) {
        let base_height =
            std::num::NonZeroUsize::new(connected_height + 1).expect("base height is at least 1");
        let offset = position
            .height()
            .get()
            .checked_sub(base_height.get())
            .expect("assigned block is above connected height");
        assert!(offset < crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        let window = self.window.get_or_insert_with(|| DownloadWindow {
            base_height,
            slots: std::collections::VecDeque::new(),
            peers: std::collections::BTreeMap::new(),
            buffered_count: 0,
            buffered_bytes: 0,
            connecting_len: 0,
            connecting_bytes: 0,
            active_stall: None,
        });
        assert_eq!(window.base_height, base_height);
        while window.slots.len() <= offset {
            window.slots.push_back(WindowSlot::Unassigned);
        }
        assert!(matches!(window.slots[offset], WindowSlot::Unassigned));
        window.slots[offset] = WindowSlot::InFlight { position, peer };

        let entry = window.peers.entry(peer).or_insert_with(|| PeerInFlight {
            positions: Vec::with_capacity(crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX),
            timer: PeerBlockTimer::Waiting(now),
        });
        assert!(entry.positions.len() < crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
        let insert_at = entry
            .positions
            .binary_search_by_key(&position.height(), crate::chain::BlockPosition::height)
            .expect_err("duplicate in-flight height for peer");
        entry.positions.insert(insert_at, position);
    }

    fn clear_peer_in_flight_position(
        &mut self,
        peer: crate::p2p_bounds::PeerId,
        position: crate::chain::BlockPosition,
        now: std::time::Instant,
    ) {
        let window = self.window.as_mut().expect("in-flight block has window");
        let remove_peer = {
            let entry = window
                .peers
                .get_mut(&peer)
                .expect("accepted block must be in flight on peer");
            assert!(entry.positions.len() <= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
            let index = entry
                .positions
                .iter()
                .position(|existing| *existing == position)
                .expect("accepted block position must exist for peer");
            entry.positions.remove(index);
            assert!(!entry.positions.contains(&position));
            if entry.positions.is_empty() {
                true
            } else {
                if index == 0 {
                    entry.timer = PeerBlockTimer::Waiting(now);
                }
                false
            }
        };
        if remove_peer {
            window.peers.remove(&peer);
        }
    }

    fn contiguous_buffered_len(&self) -> usize {
        let Some(window) = &self.window else {
            return 0;
        };
        let len = window
            .slots
            .iter()
            .skip(1)
            .take_while(|slot| matches!(slot, WindowSlot::Buffered { .. }))
            .count();
        assert!(len <= window.buffered_count);
        assert!(len < crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        len
    }

    fn trim_window(&mut self) {
        let is_empty = if let Some(window) = self.window.as_mut() {
            while matches!(window.slots.back(), Some(WindowSlot::Unassigned)) {
                window.slots.pop_back();
            }
            if window.slots.is_empty() {
                assert!(window.peers.is_empty());
                assert_eq!(window.buffered_count, 0);
                assert_eq!(window.buffered_bytes, 0);
                assert_eq!(window.connecting_len, 0);
                assert_eq!(window.connecting_bytes, 0);
                assert!(window.active_stall.is_none());
                true
            } else {
                false
            }
        } else {
            false
        };
        if is_empty {
            self.window = None;
        }
    }

    fn is_buffer_full(&self) -> bool {
        self.buffered_and_connecting_bytes() > OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES
    }

    fn refresh_window_stall(
        &mut self,
        connected_height: usize,
        tip_height: usize,
        tip_work: crate::pow::Work,
        candidates: &[DownloadCandidate],
        now: std::time::Instant,
    ) {
        let Some((holder, base_height)) = self.window.as_ref().and_then(|window| {
            let WindowSlot::InFlight { peer, .. } = window.slots.front()? else {
                return None;
            };
            Some((*peer, window.base_height))
        }) else {
            if let Some(window) = self.window.as_mut() {
                window.active_stall = None;
            }
            return;
        };

        let blocked_height = self.find_blocked_height(connected_height, tip_height);

        let has_waiting_peer = candidates.iter().any(|candidate| {
            candidate.peer != holder
                && self.peer_in_flight_count(candidate.peer)
                    < crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
                && candidate_can_serve(*candidate, blocked_height, tip_work)
        });
        let window = self.window.as_mut().expect("active window exists");
        if !has_waiting_peer {
            window.active_stall = None;
            return;
        }
        assert!(connected_height < tip_height);
        assert_eq!(base_height.get(), connected_height + 1);
        assert!(matches!(
            window.slots.front(),
            Some(WindowSlot::InFlight { peer, .. }) if *peer == holder
        ));
        if blocked_height > base_height.get() {
            assert!(
                window.buffered_bytes > OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES
                    || (window.slots.len() == crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW
                        && !window
                            .slots
                            .iter()
                            .any(|slot| matches!(slot, WindowSlot::Unassigned)))
            );
        } else {
            assert_eq!(blocked_height, base_height.get());
            assert!(
                tip_height
                    <= connected_height.saturating_add(crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW)
            );
        }

        match window.active_stall {
            Some(stall) => {
                assert_eq!(stall.peer, holder);
                assert_eq!(stall.blocking_height, base_height);
            }
            None => {
                window.active_stall = Some(WindowStall {
                    peer: holder,
                    blocking_height: base_height,
                    since: now,
                });
            }
        }
    }

    fn find_blocked_height(&self, connected_height: usize, tip_height: usize) -> usize {
        assert!(connected_height < tip_height);
        let window = self.window.as_ref().expect("active window exists");
        let base_height = window.base_height.get();
        assert_eq!(base_height, connected_height + 1);
        let window_limit =
            connected_height.saturating_add(crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);

        if self.is_buffer_full() {
            let scan_end = tip_height.min(window_limit.saturating_add(1));
            let blocked = (base_height..=scan_end)
                .find(|&height| !self.is_slot_occupied(connected_height, height));
            if let Some(height) = blocked {
                assert!(height > base_height);
                assert!(height <= tip_height);
                return height;
            }
            assert!(tip_height <= window_limit);
            return base_height;
        }

        if tip_height <= window_limit {
            return base_height;
        }

        let blocked = window_limit + 1;
        assert!(blocked > base_height);
        assert!(blocked <= tip_height);
        blocked
    }
}

fn candidate_tier(candidate: DownloadCandidate, tip_work: crate::pow::Work) -> u8 {
    match candidate.best {
        Some(best) if best.work() >= tip_work => 0,
        None => 1,
        Some(_) => 2,
    }
}

fn candidate_can_serve(
    candidate: DownloadCandidate,
    height: usize,
    tip_work: crate::pow::Work,
) -> bool {
    assert!(height >= 1);
    candidate
        .best
        .is_none_or(|best| best.work() >= tip_work || height <= best.height())
}

pub(crate) fn decay_stalling_timeout(
    current: std::time::Duration,
    connected_count: usize,
) -> std::time::Duration {
    let default_ms = BLOCK_STALLING_TIMEOUT_DEFAULT.as_millis();
    let max_ms = BLOCK_STALLING_TIMEOUT_MAX.as_millis();
    let mut millis = current.as_millis();
    assert!(millis >= default_ms);
    assert!(millis <= max_ms);
    let steps = connected_count.min(BLOCK_STALLING_DECAY_STEPS_MAX);
    for _ in 0..steps {
        if millis <= default_ms {
            break;
        }
        millis = (millis * BLOCK_STALLING_DECAY_NUMERATOR / BLOCK_STALLING_DECAY_DENOMINATOR)
            .max(default_ms);
    }
    let result = std::time::Duration::from_millis(
        u64::try_from(millis).expect("stalling timeout fits in u64 millis"),
    );
    assert!(result >= BLOCK_STALLING_TIMEOUT_DEFAULT);
    assert!(result <= BLOCK_STALLING_TIMEOUT_MAX);
    result
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    #[derive(Debug)]
    enum AcceptOutcome {
        Buffered,
        ShedForBufferCap,
        Connected(super::ConnectedBatch),
    }

    #[derive(Debug)]
    enum AcceptError {
        Storage,
        BufferedInvalid {
            culprit: crate::p2p_bounds::PeerId,
            error: crate::utxo::ConnectError,
            connected_prefix: Box<super::ConnectedBatch>,
        },
    }

    impl super::BlockDownloader {
        fn accept_block(
            &mut self,
            chain: &mut crate::chain::Chain,
            peer: crate::p2p_bounds::PeerId,
            block: crate::block::CheckedBlock,
            now: std::time::Instant,
        ) -> Result<AcceptOutcome, AcceptError> {
            let connected_before = chain.connected_height();
            self.begin_validation(peer, block.position(), now, connected_before);
            let batch = match self.buffer_checked_block(peer, block, connected_before) {
                super::BufferCheckedOutcome::Stale => panic!("accepted block must be in flight"),
                super::BufferCheckedOutcome::Buffered => return Ok(AcceptOutcome::Buffered),
                super::BufferCheckedOutcome::ShedForBufferCap => {
                    return Ok(AcceptOutcome::ShedForBufferCap);
                }
                super::BufferCheckedOutcome::ReadyToConnect(batch) => batch,
            };
            match chain.connect_window_blocks(&batch.first, batch.rest) {
                crate::chain_owner::NodeConnectBlocksOutcome::Connected {
                    first,
                    rest,
                    connected_height,
                    tip_height,
                    unconnected,
                } => {
                    let (batch, next_batch) = self.finish_connect_success(
                        first,
                        rest,
                        connected_height,
                        tip_height,
                        unconnected,
                    );
                    assert!(next_batch.is_none());
                    Ok(AcceptOutcome::Connected(batch))
                }
                crate::chain_owner::NodeConnectBlocksOutcome::OldestInvalid { error, .. } => {
                    panic!("unexpected invalid oldest block: {error:?}")
                }
                crate::chain_owner::NodeConnectBlocksOutcome::BufferedInvalid {
                    first,
                    rest,
                    error,
                    connected_height,
                    tip_height,
                    unconnected_tail,
                } => {
                    let (connected_prefix, culprit) = self.finish_connect_buffered_invalid(
                        first,
                        rest,
                        connected_height,
                        tip_height,
                        unconnected_tail,
                    );
                    Err(AcceptError::BufferedInvalid {
                        culprit,
                        error,
                        connected_prefix: Box::new(connected_prefix),
                    })
                }
                crate::chain_owner::NodeConnectBlocksOutcome::Storage {
                    connected_height, ..
                } => {
                    self.finish_connect_storage_error(connected_before, connected_height);
                    Err(AcceptError::Storage)
                }
            }
        }
    }

    struct MinedBlock {
        header: crate::block::BlockHeader,
        coinbase_bytes: Vec<u8>,
        extra_tx_bytes: Vec<Vec<u8>>,
    }

    fn mine_regtest_blocks(
        mut prev: crate::block::BlockHeader,
        start_height: usize,
        count: usize,
        extra_script_bytes: usize,
    ) -> Vec<MinedBlock> {
        let mut blocks = Vec::with_capacity(count);
        for index in 0..count {
            let height = start_height + index;
            let height_nz = std::num::NonZeroUsize::new(height).unwrap();
            let mut script_sig = crate::block::encode_bip34_height(height_nz)
                .as_slice()
                .to_vec();
            script_sig.extend_from_slice(&(height as u32).to_le_bytes());

            let mut coinbase = Vec::new();
            1_i32.encode(&mut coinbase);
            coinbase.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
            coinbase.extend_from_slice(&[0u8; 32]);
            u32::MAX.encode(&mut coinbase);
            coinbase.extend_from_slice(
                crate::serialize::encode_compact_size(script_sig.len()).as_slice(),
            );
            coinbase.extend_from_slice(&script_sig);
            u32::MAX.encode(&mut coinbase);
            if extra_script_bytes == 0 {
                coinbase.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
                0_i64.encode(&mut coinbase);
                coinbase.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
                coinbase.push(0x51);
            } else {
                let mut script_pubkey = Vec::with_capacity(extra_script_bytes + 8);
                script_pubkey.push(0x6a);
                let mut remaining = extra_script_bytes;
                while remaining > 0 {
                    let chunk = remaining.min(520);
                    if chunk <= 75 {
                        script_pubkey.push(chunk as u8);
                    } else if chunk <= 255 {
                        script_pubkey.push(0x4c);
                        script_pubkey.push(chunk as u8);
                    } else {
                        script_pubkey.push(0x4d);
                        script_pubkey.extend_from_slice(&(chunk as u16).to_le_bytes());
                    }
                    script_pubkey.resize(script_pubkey.len() + chunk, 0xab);
                    remaining -= chunk;
                }
                coinbase.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
                0_i64.encode(&mut coinbase);
                coinbase.extend_from_slice(
                    crate::serialize::encode_compact_size(script_pubkey.len()).as_slice(),
                );
                coinbase.extend_from_slice(&script_pubkey);
            }
            0_u32.encode(&mut coinbase);

            let merkle_root = bitcoin_hashes::sha256d::Hash::hash(&coinbase).to_byte_array();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: 4,
                prev: prev.hash(),
                merkle_root,
                time: prev.time + 1,
                bits: prev.bits,
                nonce: 0,
            });
            prev = header;
            blocks.push(MinedBlock {
                header,
                coinbase_bytes: coinbase,
                extra_tx_bytes: Vec::new(),
            });
        }
        blocks
    }

    fn mine_block_with_invalid_spend(prev: crate::block::BlockHeader, height: usize) -> MinedBlock {
        let height_nz = std::num::NonZeroUsize::new(height).unwrap();
        let mut script_sig = crate::block::encode_bip34_height(height_nz)
            .as_slice()
            .to_vec();
        script_sig.extend_from_slice(&(height as u32).to_le_bytes());

        let mut coinbase = Vec::new();
        1_i32.encode(&mut coinbase);
        coinbase.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
        coinbase.extend_from_slice(&[0u8; 32]);
        u32::MAX.encode(&mut coinbase);
        coinbase
            .extend_from_slice(crate::serialize::encode_compact_size(script_sig.len()).as_slice());
        coinbase.extend_from_slice(&script_sig);
        u32::MAX.encode(&mut coinbase);
        coinbase.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
        0_i64.encode(&mut coinbase);
        coinbase.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
        coinbase.push(0x51);
        0_u32.encode(&mut coinbase);

        let mut bad_tx = Vec::new();
        1_i32.encode(&mut bad_tx);
        bad_tx.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
        bad_tx.extend_from_slice(&[0x99u8; 32]);
        0_u32.encode(&mut bad_tx);
        bad_tx.extend_from_slice(crate::serialize::encode_compact_size(0).as_slice());
        u32::MAX.encode(&mut bad_tx);
        bad_tx.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
        1_000_i64.encode(&mut bad_tx);
        bad_tx.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
        bad_tx.push(0x51);
        0_u32.encode(&mut bad_tx);

        let h0 = bitcoin_hashes::sha256d::Hash::hash(&coinbase);
        let h1 = bitcoin_hashes::sha256d::Hash::hash(&bad_tx);
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(h0.as_ref());
        combined[32..].copy_from_slice(h1.as_ref());
        let merkle_root = bitcoin_hashes::sha256d::Hash::hash(&combined).to_byte_array();

        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: 4,
            prev: prev.hash(),
            merkle_root,
            time: prev.time + 1,
            bits: prev.bits,
            nonce: 0,
        });
        MinedBlock {
            header,
            coinbase_bytes: coinbase,
            extra_tx_bytes: vec![bad_tx],
        }
    }

    fn encode_block_body(block: &MinedBlock) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(
            crate::serialize::encode_compact_size(1 + block.extra_tx_bytes.len()).as_slice(),
        );
        body.extend_from_slice(&block.coinbase_bytes);
        for tx in &block.extra_tx_bytes {
            body.extend_from_slice(tx);
        }
        body
    }

    fn checked_block(
        chain: &crate::chain::Chain,
        height: usize,
        mined: &MinedBlock,
    ) -> crate::block::CheckedBlock {
        let pos = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        let matched = crate::block::MatchedHeader::new(pos, mined.header).unwrap();
        let body = encode_block_body(mined);
        let mut slice = body.as_slice();
        matched.decode_body(&mut slice).unwrap().check().unwrap()
    }

    fn extend_chain(chain: &mut crate::chain::Chain, blocks: &[MinedBlock]) {
        let mut offset = 0_usize;
        while offset < blocks.len() {
            let end = (offset + crate::p2p_bounds::HEADERS_COUNT_MAX).min(blocks.len());
            let mut payload = Vec::new();
            payload
                .extend_from_slice(crate::serialize::encode_compact_size(end - offset).as_slice());
            for block in &blocks[offset..end] {
                block.header.encode(&mut payload);
                payload.push(0);
            }
            let headers = crate::protocol::Headers::decode(&mut payload.as_slice()).unwrap();
            let clock = u64::from(blocks[end - 1].header.time);
            chain.extend(headers, clock).unwrap();
            offset = end;
        }
    }

    fn candidate_unknown(id: u64) -> super::DownloadCandidate {
        super::DownloadCandidate {
            peer: crate::p2p_bounds::PeerId::new(id),
            best: None,
            supports_compact_block_v2: false,
            is_inbound: false,
        }
    }

    #[test]
    fn parallel_assignment_respects_per_peer_cap_and_moving_window() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(
            crate::chainparams::Network::Regtest.genesis(),
            1,
            crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW + 32,
            0,
        );
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let t0 = std::time::Instant::now();
        let candidates = [
            candidate_unknown(1),
            candidate_unknown(2),
            candidate_unknown(3),
        ];

        let reqs = downloader.assign_blocks(&chain, &candidates, None, t0);
        assert_eq!(reqs.len(), 3);
        for req in &reqs {
            assert_eq!(
                req.get_data.count(),
                crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
            );
        }
        assert_eq!(
            downloader.in_flight_count(),
            3 * crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
        );
        assert_eq!(
            downloader.peer_in_flight_heights(crate::p2p_bounds::PeerId::new(1)),
            (1..=16).collect::<Vec<_>>()
        );
        assert_eq!(
            downloader.peer_in_flight_heights(crate::p2p_bounds::PeerId::new(2)),
            (17..=32).collect::<Vec<_>>()
        );
        assert_eq!(
            downloader.peer_in_flight_heights(crate::p2p_bounds::PeerId::new(3)),
            (33..=48).collect::<Vec<_>>()
        );

        let b17 = checked_block(&chain, 17, &mined[16]);
        let out = downloader
            .accept_block(&mut chain, crate::p2p_bounds::PeerId::new(2), b17, t0)
            .unwrap();
        assert!(matches!(out, AcceptOutcome::Buffered));
        assert_eq!(downloader.buffered_count(), 1);
        assert_eq!(chain.connected_height(), 0);

        let refill = downloader.assign_blocks(&chain, &candidates, None, t0);
        assert_eq!(refill.len(), 1);
        assert_eq!(refill[0].peer, crate::p2p_bounds::PeerId::new(2));
        assert_eq!(refill[0].get_data.count(), 1);
        assert_eq!(
            downloader.peer_in_flight_heights(crate::p2p_bounds::PeerId::new(2)),
            (18..=32).chain(std::iter::once(49)).collect::<Vec<_>>()
        );

        for height in 1..=16 {
            let blk = checked_block(&chain, height, &mined[height - 1]);
            let outcome = downloader
                .accept_block(&mut chain, crate::p2p_bounds::PeerId::new(1), blk, t0)
                .unwrap();
            match outcome {
                AcceptOutcome::Connected(batch) => {
                    if height < 16 {
                        assert_eq!(batch.len(), 1);
                    } else {
                        assert_eq!(batch.len(), 2);
                    }
                }
                other => panic!("expected Connected at height {height}, got {other:?}"),
            }
        }
        assert_eq!(chain.connected_height(), 17);
        assert_eq!(downloader.buffered_count(), 0);
        assert_eq!(downloader.buffered_bytes(), 0);
    }

    #[test]
    fn adaptive_stall_timeout_doubles_up_to_64s_and_reassigns_oldest_block() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let total = crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW + 16;
        let mined =
            mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, total, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let mut now = std::time::Instant::now();
        let p_staller = crate::p2p_bounds::PeerId::new(1);
        let p_fast = crate::p2p_bounds::PeerId::new(2);
        let candidates = [candidate_unknown(1), candidate_unknown(2)];

        let initial = downloader.assign_blocks(&chain, &candidates, None, now);
        assert_eq!(initial.len(), 2);
        assert_eq!(
            downloader.peer_in_flight_heights(p_staller),
            (1..=16).collect::<Vec<_>>()
        );
        assert_eq!(downloader.active_stalling_peer(), None);

        loop {
            let fast_heights = downloader.peer_in_flight_heights(p_fast);
            if fast_heights.is_empty() {
                break;
            }
            for height in fast_heights {
                let blk = checked_block(&chain, height, &mined[height - 1]);
                let out = downloader
                    .accept_block(&mut chain, p_fast, blk, now)
                    .unwrap();
                assert!(matches!(out, AcceptOutcome::Buffered));
            }
            let _ = downloader.assign_blocks(&chain, &candidates, None, now);
        }

        assert_eq!(
            downloader.buffered_count(),
            crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW - crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
        );
        assert_eq!(downloader.active_stalling_peer(), Some(p_staller));
        assert_eq!(
            downloader.stalling_timeout(),
            std::time::Duration::from_secs(2)
        );

        let before = downloader.tick(now + std::time::Duration::from_millis(1_999), 0);
        assert!(before.disconnects.is_empty());

        let expected_sequence = [2_u64, 4, 8, 16, 32, 64, 64];
        let mut current_staller = p_staller;
        for (step, &expected_secs) in expected_sequence.iter().enumerate() {
            assert_eq!(
                downloader.stalling_timeout(),
                std::time::Duration::from_secs(expected_secs)
            );
            now += std::time::Duration::from_secs(expected_secs);
            let ticked = downloader.tick(now, 0);
            assert_eq!(
                ticked.disconnects,
                vec![(
                    current_staller,
                    crate::net_processing::PeerError::BlockStallTimeout(
                        std::time::Duration::from_secs(expected_secs)
                    ),
                )]
            );
            downloader.remove_peer(current_staller, 0);
            assert_eq!(
                downloader.buffered_count(),
                crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW - crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
            );

            let next_staller = crate::p2p_bounds::PeerId::new(100 + step as u64);
            let next_candidates = [
                super::DownloadCandidate {
                    peer: next_staller,
                    best: None,
                    supports_compact_block_v2: false,
                    is_inbound: false,
                },
                candidate_unknown(2),
            ];
            let reassigned =
                downloader.assign_blocks(&chain, &next_candidates, Some(next_staller), now);
            assert_eq!(reassigned.len(), 1);
            assert_eq!(reassigned[0].peer, next_staller);
            assert_eq!(
                downloader.peer_in_flight_heights(next_staller),
                (1..=16).collect::<Vec<_>>()
            );
            assert_eq!(downloader.active_stalling_peer(), Some(next_staller));
            current_staller = next_staller;
        }

        for height in 1..=16 {
            let blk = checked_block(&chain, height, &mined[height - 1]);
            let outcome = downloader
                .accept_block(&mut chain, current_staller, blk, now)
                .unwrap();
            assert!(matches!(outcome, AcceptOutcome::Connected(_)));
        }
        assert_eq!(
            chain.connected_height(),
            crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW
        );
        assert_eq!(downloader.buffered_count(), 0);
        assert_eq!(downloader.buffered_bytes(), 0);
        assert_eq!(
            downloader.stalling_timeout(),
            super::BLOCK_STALLING_TIMEOUT_DEFAULT
        );
    }

    #[test]
    fn out_of_order_buffer_byte_cap_blocks_excess_and_triggers_stall_without_deadlock() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(
            crate::chainparams::Network::Regtest.genesis(),
            1,
            96,
            950_000,
        );
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let p2 = crate::p2p_bounds::PeerId::new(2);
        let candidates = [candidate_unknown(1), candidate_unknown(2)];

        let reqs = downloader.assign_blocks(&chain, &candidates, None, now);
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            downloader.peer_in_flight_heights(p1),
            (1..=16).collect::<Vec<_>>()
        );
        assert_eq!(
            downloader.peer_in_flight_heights(p2),
            (17..=32).collect::<Vec<_>>()
        );

        let mut buffered = 0_usize;
        let mut shed = 0_usize;
        loop {
            let p2_heights = downloader.peer_in_flight_heights(p2);
            if p2_heights.is_empty() {
                break;
            }
            for height in p2_heights {
                let blk = checked_block(&chain, height, &mined[height - 1]);
                match downloader.accept_block(&mut chain, p2, blk, now).unwrap() {
                    AcceptOutcome::Buffered => buffered += 1,
                    AcceptOutcome::ShedForBufferCap => shed += 1,
                    AcceptOutcome::Connected(_) => panic!("unexpected connect"),
                }
            }
            let _ = downloader.assign_blocks(&chain, &candidates, None, now);
        }

        assert!(buffered >= 64);
        assert!(shed >= 1);
        assert!(downloader.buffered_bytes() <= crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX);
        assert!(downloader.buffered_bytes() > super::OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES);
        assert_eq!(
            downloader.peer_in_flight_heights(p1),
            (1..=16).collect::<Vec<_>>()
        );
        assert!(downloader.peer_in_flight_heights(p2).is_empty());

        let while_full = downloader.assign_blocks(&chain, &candidates, None, now);
        assert!(while_full.is_empty());
        assert_eq!(downloader.active_stalling_peer(), Some(p1));

        downloader.remove_peer(p1, 0);
        let recovery = downloader.assign_blocks(&chain, &[candidate_unknown(2)], None, now);
        assert_eq!(recovery.len(), 1);
        assert_eq!(recovery[0].peer, p2);
        assert_eq!(downloader.peer_in_flight_heights(p2), vec![1]);

        let b1 = checked_block(&chain, 1, &mined[0]);
        let out = downloader.accept_block(&mut chain, p2, b1, now).unwrap();
        let AcceptOutcome::Connected(batch) = out else {
            panic!("expected Connected");
        };
        assert_eq!(batch.len(), 1);
        assert_eq!(chain.connected_height(), 1);
        for height in 2..=16 {
            let step_assign = downloader.assign_blocks(&chain, &[candidate_unknown(2)], None, now);
            assert_eq!(step_assign.len(), 1);
            assert_eq!(downloader.peer_in_flight_heights(p2), vec![height]);
            let blk = checked_block(&chain, height, &mined[height - 1]);
            let out = downloader.accept_block(&mut chain, p2, blk, now).unwrap();
            let AcceptOutcome::Connected(step_batch) = out else {
                panic!("expected Connected at height {height}");
            };
            if height < 16 {
                assert_eq!(step_batch.len(), 1);
            } else {
                assert_eq!(step_batch.len(), 1 + buffered);
            }
        }
        assert_eq!(chain.connected_height(), 16 + buffered);
        assert_eq!(downloader.buffered_count(), 0);
        assert_eq!(downloader.buffered_bytes(), 0);
    }

    #[test]
    fn invalid_buffered_block_blames_its_sender_and_commits_honest_prefix() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mut mined =
            mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 17, 0);
        let bad_18 = mine_block_with_invalid_spend(mined[16].header, 18);
        mined.push(bad_18);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let p_honest = crate::p2p_bounds::PeerId::new(1);
        let p_evil = crate::p2p_bounds::PeerId::new(2);
        let candidates = [candidate_unknown(1), candidate_unknown(2)];

        let reqs = downloader.assign_blocks(&chain, &candidates, None, now);
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            downloader.peer_in_flight_heights(p_honest),
            (1..=16).collect::<Vec<_>>()
        );
        assert_eq!(downloader.peer_in_flight_heights(p_evil), vec![17, 18]);

        let b17 = checked_block(&chain, 17, &mined[16]);
        let b18 = checked_block(&chain, 18, &mined[17]);
        assert!(matches!(
            downloader
                .accept_block(&mut chain, p_evil, b17, now)
                .unwrap(),
            AcceptOutcome::Buffered
        ));
        assert!(matches!(
            downloader
                .accept_block(&mut chain, p_evil, b18, now)
                .unwrap(),
            AcceptOutcome::Buffered
        ));

        for height in 1..=15 {
            let blk = checked_block(&chain, height, &mined[height - 1]);
            assert!(matches!(
                downloader
                    .accept_block(&mut chain, p_honest, blk, now)
                    .unwrap(),
                AcceptOutcome::Connected(_)
            ));
        }

        let b16 = checked_block(&chain, 16, &mined[15]);
        let err = downloader
            .accept_block(&mut chain, p_honest, b16, now)
            .unwrap_err();
        let AcceptError::BufferedInvalid {
            culprit,
            error,
            connected_prefix,
        } = err
        else {
            panic!("expected BufferedInvalid, got {err:?}");
        };
        assert_eq!(culprit, p_evil);
        assert_eq!(error, crate::utxo::ConnectError::MissingInputs);
        assert_eq!(connected_prefix.len(), 2);
        assert_eq!(chain.connected_height(), 17);
        assert_eq!(downloader.buffered_count(), 0);
        assert_eq!(downloader.buffered_bytes(), 0);
    }

    #[test]
    fn buffer_stays_under_the_byte_cap_when_an_invalid_batch_returns_its_tail() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mut mined =
            mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 1, 0);
        mined.push(mine_block_with_invalid_spend(mined[0].header, 2));
        let chunk_bytes = 990_000_usize;
        let batch_len = 66_usize;
        let cap_height = 70_usize;
        let total = 5 * crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;
        let small_bytes: usize = mined
            .iter()
            .map(|block| crate::block::BLOCK_HEADER_SIZE + encode_block_body(block).len())
            .sum();
        let cap_bytes = crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX
            - small_bytes
            - (cap_height - 3) * chunk_bytes;
        for height in 3..=total {
            let prev = mined.last().unwrap().header;
            let bytes = if height == cap_height {
                cap_bytes
            } else {
                chunk_bytes
            };
            mined.push(mine_block_with_exact_bytes(prev, height, bytes));
        }
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let candidates: Vec<_> = (1..=5).map(candidate_unknown).collect();
        let requests = downloader.assign_blocks(&chain, &candidates, None, now);
        assert_eq!(requests.len(), candidates.len());
        let sender = |height: usize| {
            let index = (height - 1) / crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;
            crate::p2p_bounds::PeerId::new(index as u64 + 1)
        };

        for height in 2..=batch_len {
            let block = checked_block(&chain, height, &mined[height - 1]);
            assert!(matches!(
                downloader
                    .accept_block(&mut chain, sender(height), block, now)
                    .unwrap(),
                AcceptOutcome::Buffered
            ));
        }
        let first = checked_block(&chain, 1, &mined[0]);
        downloader.begin_validation(sender(1), first.position(), now, 0);
        let super::BufferCheckedOutcome::ReadyToConnect(batch) =
            downloader.buffer_checked_block(sender(1), first, 0)
        else {
            panic!("the oldest block must be ready to connect");
        };
        assert_eq!(batch.rest.len(), batch_len - 1);
        assert_eq!(downloader.buffered_count(), 0);

        let mut buffered = 0_usize;
        let mut shed = 0_usize;
        for height in batch_len + 1..=total {
            let block = checked_block(&chain, height, &mined[height - 1]);
            downloader.begin_validation(sender(height), block.position(), now, 0);
            match downloader.buffer_checked_block(sender(height), block, 0) {
                super::BufferCheckedOutcome::Buffered => buffered += 1,
                super::BufferCheckedOutcome::ShedForBufferCap => shed += 1,
                other => panic!("unexpected outcome at height {height}: {other:?}"),
            }
        }
        assert_eq!((buffered, shed), (4, 10));
        assert_eq!(
            downloader.buffered_and_connecting_bytes(),
            crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX
        );
        assert!(
            downloader
                .assign_blocks(&chain, &candidates, None, now)
                .is_empty()
        );

        let crate::chain_owner::NodeConnectBlocksOutcome::BufferedInvalid {
            first,
            rest,
            error,
            connected_height,
            tip_height,
            unconnected_tail,
        } = chain.connect_window_blocks(&batch.first, batch.rest)
        else {
            panic!("the second block must be invalid");
        };
        assert_eq!(error, crate::utxo::ConnectError::MissingInputs);
        assert_eq!(unconnected_tail.len(), batch_len - 2);
        let (prefix, culprit) = downloader.finish_connect_buffered_invalid(
            first,
            rest,
            connected_height,
            tip_height,
            unconnected_tail,
        );
        assert_eq!(prefix.len(), 1);
        assert_eq!(culprit, sender(2));
        assert_eq!(downloader.buffered_count(), batch_len - 2 + buffered);
        assert!(downloader.buffered_bytes() <= crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX);
        assert_eq!(
            downloader.buffered_and_connecting_bytes(),
            downloader.buffered_bytes()
        );
    }

    #[test]
    fn shed_in_flight_frees_the_slot_for_a_new_request() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 3, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let peer = crate::p2p_bounds::PeerId::new(1);
        let _ = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, now);
        for (height, left) in [(2, vec![1, 3]), (3, vec![1]), (1, vec![])] {
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            downloader.shed_in_flight(peer, position, now, 0);
            assert_eq!(downloader.peer_in_flight_heights(peer), left);
        }
        let retry = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, now);
        assert_eq!(retry.len(), 1);
        assert_eq!(downloader.peer_in_flight_heights(peer), vec![1, 2, 3]);
    }

    #[test]
    fn invalid_oldest_block_returns_the_rest_of_its_batch_to_the_buffer() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mut mined = vec![mine_block_with_invalid_spend(
            crate::chainparams::Network::Regtest.genesis(),
            1,
        )];
        mined.extend(mine_regtest_blocks(mined[0].header, 2, 2, 0));
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let peer = crate::p2p_bounds::PeerId::new(1);
        let _ = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, now);
        for height in 2..=3 {
            let block = checked_block(&chain, height, &mined[height - 1]);
            assert!(matches!(
                downloader
                    .accept_block(&mut chain, peer, block, now)
                    .unwrap(),
                AcceptOutcome::Buffered
            ));
        }
        let bytes_before = downloader.buffered_bytes();
        let first = checked_block(&chain, 1, &mined[0]);
        downloader.begin_validation(peer, first.position(), now, 0);
        let super::BufferCheckedOutcome::ReadyToConnect(batch) =
            downloader.buffer_checked_block(peer, first, 0)
        else {
            panic!("the oldest block must be ready to connect");
        };
        let crate::chain_owner::NodeConnectBlocksOutcome::OldestInvalid { error, unconnected } =
            chain.connect_window_blocks(&batch.first, batch.rest)
        else {
            panic!("the oldest block must be invalid");
        };
        assert_eq!(error, crate::utxo::ConnectError::MissingInputs);
        assert_eq!(chain.connected_height(), 0);
        assert_eq!(chain.tip().height(), 0);
        assert_eq!(
            downloader.finish_connect_oldest_invalid(0, unconnected),
            peer
        );
        assert_eq!(downloader.buffered_count(), 2);
        assert_eq!(downloader.buffered_bytes(), bytes_before);
        let retry = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, now);
        assert!(retry.is_empty());
        assert!(downloader.peer_in_flight_heights(peer).is_empty());
    }

    #[test]
    fn a_connect_that_stops_at_a_flush_gives_its_tail_back() {
        for is_paused in [false, true] {
            let mut chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
                crate::chainparams::Network::Regtest,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    crate::storage::test_support::SimDisk::new(),
                )),
                crate::fixtures::CLOCK,
                std::num::NonZeroUsize::new(64).unwrap(),
            )
            .unwrap();
            let mined =
                mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 5, 0);
            extend_chain(&mut chain, &mined);
            let peer = crate::p2p_bounds::PeerId::new(1);
            let now = std::time::Instant::now();
            let mut downloader = super::BlockDownloader::new();
            let assigned = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, now);
            assert_eq!(assigned.len(), 1);
            let buffer = |downloader: &mut super::BlockDownloader, height: usize, chain: &_| {
                let block = checked_block(chain, height, &mined[height - 1]);
                let connected_height = chain.connected_height();
                downloader.begin_validation(peer, block.position(), now, connected_height);
                downloader.buffer_checked_block(peer, block, connected_height)
            };
            for height in [2, 3, 4] {
                assert!(matches!(
                    buffer(&mut downloader, height, &chain),
                    super::BufferCheckedOutcome::Buffered
                ));
            }
            let super::BufferCheckedOutcome::ReadyToConnect(batch) =
                buffer(&mut downloader, 1, &chain)
            else {
                panic!("the oldest block must start a batch");
            };
            let bytes_before = downloader.buffered_and_connecting_bytes();
            let first_bytes = batch.first.buffered_bytes();
            let crate::chain_owner::NodeConnectBlocksOutcome::Connected {
                first,
                rest,
                connected_height,
                tip_height,
                unconnected,
            } = chain.connect_window_blocks(&batch.first, batch.rest)
            else {
                panic!("the first block must connect");
            };
            assert_eq!(connected_height, 1);
            assert_eq!(unconnected.len(), 3);
            let next = if is_paused {
                downloader.finish_connect_success_paused(first, rest, 1, tip_height, unconnected);
                assert!(downloader.is_connect_paused());
                assert_eq!(downloader.buffered_count(), 3);
                assert!(matches!(
                    buffer(&mut downloader, 5, &chain),
                    super::BufferCheckedOutcome::Buffered
                ));
                downloader.resume_connect_batch(1)
            } else {
                downloader
                    .finish_connect_success(first, rest, 1, tip_height, unconnected)
                    .1
            };
            let next = next.expect("the tail starts the next batch");
            assert!(!downloader.is_connect_paused());
            let heights: Vec<usize> = std::iter::once(next.first.as_ref())
                .chain(next.rest.iter().map(|(block, _)| block))
                .map(|block| block.height().get())
                .collect();
            if is_paused {
                assert_eq!(heights, [2, 3, 4, 5]);
            } else {
                assert_eq!(heights, [2, 3, 4]);
                assert_eq!(
                    downloader.buffered_and_connecting_bytes(),
                    bytes_before - first_bytes
                );
            }
        }
    }

    #[test]
    fn a_paused_downloader_buffers_the_oldest_block_until_it_resumes() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 3, 0);
        extend_chain(&mut chain, &mined);
        let peer = crate::p2p_bounds::PeerId::new(1);
        let now = std::time::Instant::now();
        let mut downloader = super::BlockDownloader::new();
        let _ = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, now);
        let first = checked_block(&chain, 1, &mined[0]);
        downloader.begin_validation(peer, first.position(), now, 0);
        let super::BufferCheckedOutcome::ReadyToConnect(batch) =
            downloader.buffer_checked_block(peer, first, 0)
        else {
            panic!("the oldest block must start a batch");
        };
        let (connected, _) = chain.connect_blocks_indexed(&batch.first, &[]).unwrap();
        downloader.finish_connect_success_paused(connected, Vec::new(), 1, 3, Vec::new());

        let second = checked_block(&chain, 2, &mined[1]);
        downloader.begin_validation(peer, second.position(), now, 1);
        assert!(matches!(
            downloader.buffer_checked_block(peer, second, 1),
            super::BufferCheckedOutcome::Buffered
        ));
        downloader.assert_invariants(1);
        let resumed = downloader.resume_connect_batch(1).unwrap();
        assert_eq!(resumed.first.height().get(), 2);
        assert!(resumed.rest.is_empty());
    }

    #[test]
    fn connect_window_blocks_returns_the_blocks_after_a_flush() {
        let mut chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
            crate::chainparams::Network::Regtest,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            )),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(64).unwrap(),
        )
        .unwrap();
        let mut mined =
            mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 5, 0);
        mined.push(mine_block_with_invalid_spend(mined[4].header, 6));
        mined.extend(mine_regtest_blocks(mined[5].header, 7, 2, 0));
        extend_chain(&mut chain, &mined);

        let peer = crate::p2p_bounds::PeerId::new(1);
        let mut first = checked_block(&chain, 1, &mined[0]);
        let mut rest: Vec<_> = (2..=mined.len())
            .map(|height| (checked_block(&chain, height, &mined[height - 1]), peer))
            .collect();
        for height in 1..=5 {
            let crate::chain_owner::NodeConnectBlocksOutcome::Connected {
                first: connected,
                rest: connected_rest,
                connected_height,
                tip_height,
                mut unconnected,
            } = chain.connect_window_blocks(&first, rest)
            else {
                panic!("block {height} must connect and flush");
            };
            assert_eq!(connected.height().get(), height);
            assert!(connected_rest.is_empty());
            assert_eq!(connected_height, height);
            assert_eq!(chain.connected_height(), height);
            assert_eq!(tip_height, 8);
            first = unconnected.remove(0).0;
            rest = unconnected;
        }
        let crate::chain_owner::NodeConnectBlocksOutcome::OldestInvalid { error, unconnected } =
            chain.connect_window_blocks(&first, rest)
        else {
            panic!("the sixth block must be invalid");
        };
        assert_eq!(error, crate::utxo::ConnectError::MissingInputs);
        assert_eq!(chain.connected_height(), 5);
        let tail: Vec<usize> = unconnected
            .iter()
            .map(|(block, _)| block.height().get())
            .collect();
        assert_eq!(tail, vec![7, 8]);
    }

    #[test]
    fn reorg_keeps_slots_up_to_fork_and_drops_above() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 24, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let p2 = crate::p2p_bounds::PeerId::new(2);
        let candidates = [candidate_unknown(1), candidate_unknown(2)];

        let _ = downloader.assign_blocks(&chain, &candidates, None, now);
        let b17 = checked_block(&chain, 17, &mined[16]);
        let b18 = checked_block(&chain, 18, &mined[17]);
        assert!(matches!(
            downloader.accept_block(&mut chain, p2, b17, now).unwrap(),
            AcceptOutcome::Buffered
        ));
        assert!(matches!(
            downloader.accept_block(&mut chain, p2, b18, now).unwrap(),
            AcceptOutcome::Buffered
        ));

        downloader.reorg(17, 0);
        assert_eq!(
            downloader.peer_in_flight_heights(p1),
            (1..=16).collect::<Vec<_>>()
        );
        assert!(downloader.peer_in_flight_heights(p2).is_empty());
        assert_eq!(downloader.buffered_count(), 1);
        assert_eq!(downloader.in_flight_count(), 16);

        downloader.reorg(0, 0);
        assert_eq!(downloader.in_flight_count(), 0);
        assert_eq!(downloader.buffered_count(), 0);
        assert_eq!(downloader.buffered_bytes(), 0);
    }

    #[test]
    fn per_peer_block_timer_warns_at_60s_and_times_out_at_600s() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 4, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let t0 = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let _ = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, t0);
        assert_eq!(
            downloader.next_wake(),
            Some(t0 + crate::net_processing::BLOCK_STALL_WARN)
        );

        let t_warn = t0 + crate::net_processing::BLOCK_STALL_WARN;
        let warned = downloader.tick(t_warn, 0);
        assert!(warned.disconnects.is_empty());
        assert_eq!(warned.stall_warnings.len(), 1);
        assert_eq!(warned.stall_warnings[0].0, p1);
        assert_eq!(
            warned.stall_warnings[0].1.kind(),
            crate::net_processing::StallKind::Block
        );
        assert_eq!(
            downloader.peer_stall(p1, t_warn).map(|w| w.kind()),
            Some(crate::net_processing::StallKind::Block)
        );
        assert_eq!(
            warned.next_wake,
            Some(t0 + crate::net_processing::BLOCK_TIMEOUT)
        );

        let t_timeout = t0 + crate::net_processing::BLOCK_TIMEOUT;
        let before_timeout = downloader.tick(t_timeout - std::time::Duration::from_millis(1), 0);
        assert!(before_timeout.disconnects.is_empty());
        assert_eq!(before_timeout.next_wake, Some(t_timeout));
        assert_eq!(downloader.next_wake(), Some(t_timeout));

        let timed_out = downloader.tick(t_timeout, 0);
        assert_eq!(
            timed_out.disconnects,
            vec![(p1, crate::net_processing::PeerError::BlockTimeout)]
        );
    }

    #[test]
    fn delivering_oldest_resets_peer_timer_while_out_of_order_does_not() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 4, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let t0 = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let _ = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, t0);

        let t1 = t0 + std::time::Duration::from_secs(30);
        let b2 = checked_block(&chain, 2, &mined[1]);
        assert!(matches!(
            downloader.accept_block(&mut chain, p1, b2, t1).unwrap(),
            AcceptOutcome::Buffered
        ));
        assert_eq!(
            downloader.next_wake(),
            Some(t0 + crate::net_processing::BLOCK_STALL_WARN)
        );

        let t2 = t0 + std::time::Duration::from_secs(40);
        let b1 = checked_block(&chain, 1, &mined[0]);
        assert!(matches!(
            downloader.accept_block(&mut chain, p1, b1, t2).unwrap(),
            AcceptOutcome::Connected(_)
        ));
        assert_eq!(
            downloader.next_wake(),
            Some(t2 + crate::net_processing::BLOCK_STALL_WARN)
        );
    }

    #[test]
    fn aimd_decay_and_behind_peer_eligibility_and_stall_gating() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let total = crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW;
        let mined_window =
            mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, total, 0);
        extend_chain(&mut chain, &mined_window);

        let mut downloader = super::BlockDownloader::new();
        let t0 = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let p2 = crate::p2p_bounds::PeerId::new(2);
        let tip_work = chain.tip().work();
        let empty = downloader.assign_blocks(&chain, &[], None, t0);
        assert!(empty.is_empty());

        let c_p1_tip = super::DownloadCandidate {
            peer: p1,
            best: Some(crate::net_processing::PeerBest::for_test(tip_work, total)),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let c_p2_behind = super::DownloadCandidate {
            peer: p2,
            best: Some(crate::net_processing::PeerBest::for_test(
                crate::pow::Work::ZERO,
                20,
            )),
            supports_compact_block_v2: false,
            is_inbound: false,
        };

        let assigned = downloader.assign_blocks(&chain, &[c_p1_tip, c_p2_behind], None, t0);
        assert_eq!(assigned.len(), 2);
        assert_eq!(
            downloader.peer_in_flight_heights(p1),
            (1..=16).collect::<Vec<_>>()
        );
        assert_eq!(
            downloader.peer_in_flight_heights(p2),
            (17..=20).collect::<Vec<_>>()
        );

        let c_p2_tip = super::DownloadCandidate {
            peer: p2,
            best: Some(crate::net_processing::PeerBest::for_test(tip_work, total)),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        loop {
            let heights = downloader.peer_in_flight_heights(p2);
            if heights.is_empty() {
                break;
            }
            for height in heights {
                let blk = checked_block(&chain, height, &mined_window[height - 1]);
                assert!(matches!(
                    downloader.accept_block(&mut chain, p2, blk, t0).unwrap(),
                    AcceptOutcome::Buffered
                ));
            }
            let _ = downloader.assign_blocks(&chain, &[c_p1_tip, c_p2_tip], None, t0);
        }
        assert_eq!(downloader.active_stalling_peer(), Some(p1));

        let extra = mine_regtest_blocks(mined_window.last().unwrap().header, total + 1, 20, 0);
        extend_chain(&mut chain, &extra);
        let new_tip_work = chain.tip().work();
        let c_p1_new = super::DownloadCandidate {
            peer: p1,
            best: Some(crate::net_processing::PeerBest::for_test(
                new_tip_work,
                total + 20,
            )),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let c_p2_still_behind = super::DownloadCandidate {
            peer: p2,
            best: Some(crate::net_processing::PeerBest::for_test(tip_work, total)),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let _ = downloader.assign_blocks(&chain, &[c_p1_new, c_p2_still_behind], None, t0);
        assert_eq!(downloader.active_stalling_peer(), None);

        let c_p2_new = super::DownloadCandidate {
            peer: p2,
            best: Some(crate::net_processing::PeerBest::for_test(
                new_tip_work,
                total + 20,
            )),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let _ = downloader.assign_blocks(&chain, &[c_p1_new, c_p2_new], None, t0);
        assert_eq!(downloader.active_stalling_peer(), Some(p1));
        assert_eq!(
            downloader.next_wake(),
            Some(t0 + super::BLOCK_STALLING_TIMEOUT_DEFAULT)
        );

        let t_stall = t0 + std::time::Duration::from_secs(2);
        let ticked = downloader.tick(t_stall, 0);
        assert_eq!(ticked.disconnects.len(), 1);
        assert_eq!(
            downloader.stalling_timeout(),
            std::time::Duration::from_secs(4)
        );
        downloader.remove_peer(p1, 0);

        let _ = downloader.assign_blocks(&chain, &[c_p2_new], None, t_stall);
        let b1 = checked_block(&chain, 1, &mined_window[0]);
        assert!(matches!(
            downloader
                .accept_block(&mut chain, p2, b1, t_stall)
                .unwrap(),
            AcceptOutcome::Connected(_)
        ));
        assert_eq!(
            downloader.stalling_timeout(),
            std::time::Duration::from_millis(3_400)
        );

        let b3 = checked_block(&chain, 3, &mined_window[2]);
        assert!(matches!(
            downloader
                .accept_block(&mut chain, p2, b3, t_stall)
                .unwrap(),
            AcceptOutcome::Buffered
        ));
        let b2 = checked_block(&chain, 2, &mined_window[1]);
        assert!(matches!(
            downloader
                .accept_block(&mut chain, p2, b2, t_stall)
                .unwrap(),
            AcceptOutcome::Connected(_)
        ));
        assert_eq!(
            downloader.stalling_timeout(),
            std::time::Duration::from_millis(2_456)
        );

        for height in 4..=16 {
            let blk = checked_block(&chain, height, &mined_window[height - 1]);
            assert!(matches!(
                downloader
                    .accept_block(&mut chain, p2, blk, t_stall)
                    .unwrap(),
                AcceptOutcome::Connected(_)
            ));
        }
        assert_eq!(chain.connected_height(), total);
        let _ = downloader.assign_blocks(&chain, &[c_p2_new], None, t_stall);
        for (offset, mined) in extra.iter().enumerate() {
            let height = total + 1 + offset;
            if downloader.peer_in_flight_heights(p2).is_empty() {
                let _ = downloader.assign_blocks(&chain, &[c_p2_new], None, t_stall);
            }
            let blk = checked_block(&chain, height, mined);
            assert!(matches!(
                downloader
                    .accept_block(&mut chain, p2, blk, t_stall)
                    .unwrap(),
                AcceptOutcome::Connected(_)
            ));
        }
        assert_eq!(chain.connected_height(), total + 20);
        assert_eq!(
            downloader.stalling_timeout(),
            super::BLOCK_STALLING_TIMEOUT_DEFAULT
        );
        assert!(
            downloader
                .assign_blocks(&chain, &[c_p2_new], None, t_stall)
                .is_empty()
        );
    }

    #[test]
    fn reorg_partial_truncates_peer_positions_and_rollback_clears_via_trait() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 20, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let p2 = crate::p2p_bounds::PeerId::new(2);
        let _ = downloader.assign_blocks(
            &chain,
            &[candidate_unknown(1), candidate_unknown(2)],
            None,
            now,
        );
        let b1 = checked_block(&chain, 1, &mined[0]);
        assert!(matches!(
            downloader.accept_block(&mut chain, p1, b1, now).unwrap(),
            AcceptOutcome::Connected(_)
        ));
        assert_eq!(chain.connected_height(), 1);
        assert_eq!(
            downloader.peer_in_flight_heights(p1),
            (2..=16).collect::<Vec<_>>()
        );

        crate::net_processing::BlockReorg::reorg(&mut downloader, 10, 1);
        assert_eq!(
            downloader.peer_in_flight_heights(p1),
            (2..=10).collect::<Vec<_>>()
        );
        assert!(downloader.peer_in_flight_heights(p2).is_empty());

        crate::net_processing::BlockReorg::reorg(&mut downloader, 5, 0);
        assert_eq!(downloader.in_flight_count(), 0);
        assert_eq!(downloader.buffered_count(), 0);
    }

    #[test]
    fn post_commit_storage_error_clears_window_instead_of_panicking() {
        #[derive(Debug)]
        struct TargetedFailStorage {
            inner: crate::storage::test_support::SharedSimStorage,
            fail: std::sync::Arc<
                std::sync::Mutex<Option<(crate::storage::FileId, crate::storage::Operation)>>,
            >,
        }

        impl TargetedFailStorage {
            fn maybe_fail(
                &self,
                file: crate::storage::FileId,
                op: crate::storage::Operation,
            ) -> Result<(), crate::storage::StorageError> {
                if *self.fail.lock().unwrap() == Some((file, op)) {
                    let io = std::io::Error::other("injected storage error");
                    return Err(crate::storage::StorageError::from_io(file, op, &io));
                }
                Ok(())
            }
        }

        impl crate::storage::Storage for TargetedFailStorage {
            fn read_sectors(
                &self,
                file: crate::storage::FileId,
                start_sector: u64,
                out: &mut [crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.maybe_fail(file, crate::storage::Operation::Read)?;
                self.inner.read_sectors(file, start_sector, out)
            }

            fn write_sectors(
                &mut self,
                file: crate::storage::FileId,
                start_sector: u64,
                data: &[crate::storage::Sector],
            ) -> Result<(), crate::storage::StorageError> {
                self.maybe_fail(file, crate::storage::Operation::Write)?;
                self.inner.write_sectors(file, start_sector, data)
            }

            fn sync(
                &mut self,
                file: crate::storage::FileId,
            ) -> Result<(), crate::storage::StorageError> {
                self.maybe_fail(file, crate::storage::Operation::Sync)?;
                self.inner.sync(file)
            }

            fn truncate_sectors(
                &mut self,
                file: crate::storage::FileId,
                sector_count: u64,
            ) -> Result<(), crate::storage::StorageError> {
                self.maybe_fail(file, crate::storage::Operation::Truncate)?;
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

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let fail = std::sync::Arc::new(std::sync::Mutex::new(None));
        let mut chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
            crate::chainparams::Network::Regtest,
            Box::new(TargetedFailStorage {
                inner: shared,
                fail: std::sync::Arc::clone(&fail),
            }),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(64).unwrap(),
        )
        .unwrap();
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 4, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let _ = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, now);
        assert_eq!(downloader.peer_in_flight_heights(p1), vec![1, 2, 3, 4]);

        let b1 = checked_block(&chain, 1, &mined[0]);
        *fail.lock().unwrap() = Some((
            crate::storage::FileId::UtxoGrid,
            crate::storage::Operation::Write,
        ));
        let pre_err = downloader
            .accept_block(&mut chain, p1, b1, now)
            .unwrap_err();
        assert!(matches!(pre_err, AcceptError::Storage));
        assert_eq!(chain.connected_height(), 0);
        assert_eq!(downloader.peer_in_flight_heights(p1), vec![2, 3, 4]);

        *fail.lock().unwrap() = None;
        let _ = downloader.assign_blocks(&chain, &[candidate_unknown(1)], None, now);
        let b1_retry = checked_block(&chain, 1, &mined[0]);
        assert!(matches!(
            downloader
                .accept_block(&mut chain, p1, b1_retry, now)
                .unwrap(),
            AcceptOutcome::Connected(_)
        ));
        assert_eq!(chain.connected_height(), 1);
        assert_eq!(downloader.peer_in_flight_heights(p1), vec![2, 3, 4]);

        let b2 = checked_block(&chain, 2, &mined[1]);
        *fail.lock().unwrap() = Some((
            crate::storage::FileId::Superblock,
            crate::storage::Operation::Write,
        ));
        let post_err = downloader
            .accept_block(&mut chain, p1, b2, now)
            .unwrap_err();
        assert!(matches!(post_err, AcceptError::Storage));
        assert_eq!(chain.connected_height(), 2);
        assert_eq!(downloader.in_flight_count(), 0);
        assert_eq!(downloader.buffered_count(), 0);
    }

    fn mine_block_with_exact_bytes(
        prev: crate::block::BlockHeader,
        height: usize,
        target_bytes: usize,
    ) -> MinedBlock {
        let height_nz = std::num::NonZeroUsize::new(height).unwrap();
        let mut script_sig = crate::block::encode_bip34_height(height_nz)
            .as_slice()
            .to_vec();
        script_sig.extend_from_slice(&(height as u32).to_le_bytes());

        let mut prefix = Vec::new();
        1_i32.encode(&mut prefix);
        prefix.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
        prefix.extend_from_slice(&[0u8; 32]);
        u32::MAX.encode(&mut prefix);
        prefix
            .extend_from_slice(crate::serialize::encode_compact_size(script_sig.len()).as_slice());
        prefix.extend_from_slice(&script_sig);
        u32::MAX.encode(&mut prefix);
        prefix.extend_from_slice(crate::serialize::encode_compact_size(1).as_slice());
        0_i64.encode(&mut prefix);

        let fixed_overhead = crate::block::BLOCK_HEADER_SIZE + 1 + prefix.len() + 4;
        let script_field_bytes = target_bytes.checked_sub(fixed_overhead).unwrap();
        let script_len = [1_usize, 3, 5]
            .into_iter()
            .find_map(|varint_len| {
                let len = script_field_bytes.checked_sub(varint_len)?;
                (crate::serialize::encode_compact_size(len).as_slice().len() == varint_len)
                    .then_some(len)
            })
            .unwrap();
        assert!(script_len >= 1);

        let mut script_pubkey = vec![0x00u8; script_len];
        script_pubkey[0] = 0x6a;

        let mut coinbase = prefix;
        coinbase.extend_from_slice(
            crate::serialize::encode_compact_size(script_pubkey.len()).as_slice(),
        );
        coinbase.extend_from_slice(&script_pubkey);
        0_u32.encode(&mut coinbase);

        let merkle_root = bitcoin_hashes::sha256d::Hash::hash(&coinbase).to_byte_array();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: 4,
            prev: prev.hash(),
            merkle_root,
            time: prev.time + 1,
            bits: prev.bits,
            nonce: 0,
        });
        let block = MinedBlock {
            header,
            coinbase_bytes: coinbase,
            extra_tx_bytes: Vec::new(),
        };
        assert_eq!(
            crate::block::BLOCK_HEADER_SIZE + encode_block_body(&block).len(),
            target_bytes
        );
        block
    }

    #[test]
    fn buffer_high_water_boundary_occupied_tip_and_out_of_order_stall_preservation() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mut mined =
            mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 16, 0);
        let chunk_bytes = 990_000_usize;
        let large_count = 63_usize;
        for offset in 0..large_count {
            let prev = mined.last().unwrap().header;
            mined.push(mine_block_with_exact_bytes(prev, 17 + offset, chunk_bytes));
        }
        let remainder_bytes =
            super::OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES - large_count * chunk_bytes;
        mined.push(mine_block_with_exact_bytes(
            mined.last().unwrap().header,
            80,
            remainder_bytes,
        ));
        mined.push(mine_block_with_exact_bytes(
            mined.last().unwrap().header,
            81,
            200,
        ));
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let t0 = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let p2 = crate::p2p_bounds::PeerId::new(2);
        let candidates = [candidate_unknown(1), candidate_unknown(2)];

        let reqs = downloader.assign_blocks(&chain, &candidates, None, t0);
        assert_eq!(reqs.len(), 2);
        assert_eq!(
            downloader.peer_in_flight_heights(p1),
            (1..=16).collect::<Vec<_>>()
        );

        for _ in 0..4 {
            let heights = downloader.peer_in_flight_heights(p2);
            assert_eq!(heights.len(), 16);
            for height in heights {
                let blk = checked_block(&chain, height, &mined[height - 1]);
                assert!(matches!(
                    downloader.accept_block(&mut chain, p2, blk, t0).unwrap(),
                    AcceptOutcome::Buffered
                ));
            }
            if downloader.buffered_bytes() < super::OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES {
                let refill = downloader.assign_blocks(&chain, &candidates, None, t0);
                assert_eq!(refill.len(), 1);
                assert_eq!(refill[0].peer, p2);
            }
        }

        assert_eq!(
            downloader.buffered_bytes(),
            super::OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES
        );
        assert!(downloader.peer_in_flight_heights(p2).is_empty());

        let at_high_water = downloader.assign_blocks(&chain, &candidates, None, t0);
        assert_eq!(at_high_water.len(), 1);
        assert_eq!(at_high_water[0].peer, p2);
        assert_eq!(downloader.peer_in_flight_heights(p2), vec![81]);
        assert_eq!(downloader.active_stalling_peer(), Some(p1));

        let b81 = checked_block(&chain, 81, &mined[80]);
        assert!(matches!(
            downloader.accept_block(&mut chain, p2, b81, t0).unwrap(),
            AcceptOutcome::Buffered
        ));
        assert_eq!(
            downloader.buffered_bytes(),
            super::OUT_OF_ORDER_BUFFER_HIGH_WATER_BYTES + 200
        );

        let occupied_tip = downloader.assign_blocks(&chain, &candidates, None, t0);
        assert!(occupied_tip.is_empty());
        assert_eq!(downloader.active_stalling_peer(), Some(p1));

        let extra = mine_regtest_blocks(mined.last().unwrap().header, 82, 2, 0);
        extend_chain(&mut chain, &extra);
        let tip_work = chain.tip().work();
        let c_p1_tip = super::DownloadCandidate {
            peer: p1,
            best: Some(crate::net_processing::PeerBest::for_test(tip_work, 83)),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let c_p2_behind = super::DownloadCandidate {
            peer: p2,
            best: Some(crate::net_processing::PeerBest::for_test(
                crate::pow::Work::ZERO,
                81,
            )),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let behind_while_full =
            downloader.assign_blocks(&chain, &[c_p1_tip, c_p2_behind], None, t0);
        assert!(behind_while_full.is_empty());
        assert_eq!(downloader.active_stalling_peer(), None);

        let c_p2_tip = super::DownloadCandidate {
            peer: p2,
            best: Some(crate::net_processing::PeerBest::for_test(tip_work, 83)),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let stalled = downloader.assign_blocks(&chain, &[c_p1_tip, c_p2_tip], None, t0);
        assert!(stalled.is_empty());
        assert_eq!(downloader.active_stalling_peer(), Some(p1));
        let stall_deadline = t0 + super::BLOCK_STALLING_TIMEOUT_DEFAULT;
        assert_eq!(downloader.next_wake(), Some(stall_deadline));

        let t1 = t0 + std::time::Duration::from_millis(500);
        let b2 = checked_block(&chain, 2, &mined[1]);
        assert!(matches!(
            downloader.accept_block(&mut chain, p1, b2, t1).unwrap(),
            AcceptOutcome::Buffered
        ));
        assert_eq!(downloader.active_stalling_peer(), Some(p1));
        assert_eq!(downloader.next_wake(), Some(stall_deadline));
    }

    #[test]
    fn peer_meeting_tip_work_with_lower_reported_height_is_eligible_beyond_height() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 20, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let now = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let candidate = super::DownloadCandidate {
            peer: p1,
            best: Some(crate::net_processing::PeerBest::for_test(
                chain.tip().work(),
                5,
            )),
            supports_compact_block_v2: false,
            is_inbound: false,
        };

        let reqs = downloader.assign_blocks(&chain, &[candidate], None, now);
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            downloader.peer_in_flight_heights(p1),
            (1..=16).collect::<Vec<_>>()
        );
    }

    #[test]
    fn schedules_compact_block_for_tip_outside_ibd_and_falls_back() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 1, 0);
        extend_chain(&mut chain, &mined);

        let now = std::time::Instant::now();
        let p1 = crate::p2p_bounds::PeerId::new(1);
        let v2_peer = super::DownloadCandidate {
            peer: p1,
            best: Some(crate::net_processing::PeerBest::for_test(
                chain.tip().work(),
                1,
            )),
            supports_compact_block_v2: true,
            is_inbound: false,
        };

        let mut ibd_downloader = super::BlockDownloader::new();
        let ibd_reqs =
            ibd_downloader.assign_blocks_with_compact(&chain, &[v2_peer], None, false, now);
        assert_eq!(ibd_reqs.len(), 1);
        assert!(!ibd_reqs[0].get_data.is_compact());

        let mut tip_downloader = super::BlockDownloader::new();
        let tip_reqs =
            tip_downloader.assign_blocks_with_compact(&chain, &[v2_peer], None, true, now);
        assert_eq!(tip_reqs.len(), 1);
        assert!(tip_reqs[0].get_data.is_compact());

        let tip_hash = mined[0].header.hash();
        let position = tip_downloader
            .find_in_flight_position(p1, tip_hash)
            .unwrap();
        tip_downloader.shed_in_flight(p1, position, now, 0);
        tip_downloader.mark_compact_fallback(tip_hash);
        let fallback_reqs =
            tip_downloader.assign_blocks_with_compact(&chain, &[v2_peer], None, true, now);
        assert_eq!(fallback_reqs.len(), 1);
        assert!(!fallback_reqs[0].get_data.is_compact());
    }

    #[test]
    fn tip_stall_arms_within_window_when_another_peer_can_serve_and_single_peer_stays_uncontested()
    {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 2, 0);
        extend_chain(&mut chain, &mined[..1]);

        let mut downloader = super::BlockDownloader::new();
        let t0 = std::time::Instant::now();
        let p_inbound = crate::p2p_bounds::PeerId::new(1);
        let p_outbound = crate::p2p_bounds::PeerId::new(2);
        let tip1_work = chain.tip().work();

        let c_inbound = super::DownloadCandidate {
            peer: p_inbound,
            best: Some(crate::net_processing::PeerBest::for_test(tip1_work, 1)),
            supports_compact_block_v2: false,
            is_inbound: true,
        };
        let reqs = downloader.assign_blocks(&chain, &[c_inbound], None, t0);
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].peer, p_inbound);
        assert_eq!(downloader.active_stalling_peer(), None);

        let c_outbound_behind = super::DownloadCandidate {
            peer: p_outbound,
            best: Some(crate::net_processing::PeerBest::for_test(
                crate::pow::Work::ZERO,
                0,
            )),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let _ = downloader.assign_blocks(&chain, &[c_inbound, c_outbound_behind], None, t0);
        assert_eq!(downloader.active_stalling_peer(), None);

        let _ = downloader.assign_blocks(&chain, &[c_outbound_behind], None, t0);
        assert_eq!(downloader.active_stalling_peer(), None);
        let c_outbound_tip = super::DownloadCandidate {
            peer: p_outbound,
            best: Some(crate::net_processing::PeerBest::for_test(tip1_work, 1)),
            supports_compact_block_v2: false,
            is_inbound: false,
        };
        let _ = downloader.assign_blocks(&chain, &[c_inbound, c_outbound_tip], None, t0);
        assert_eq!(downloader.active_stalling_peer(), Some(p_inbound));

        let ticked = downloader.tick(t0 + super::BLOCK_STALLING_TIMEOUT_DEFAULT, 0);
        assert_eq!(ticked.disconnects.len(), 1);
        assert_eq!(ticked.disconnects[0].0, p_inbound);
        downloader.remove_peer(p_inbound, 0);

        let reassigned = downloader.assign_blocks(
            &chain,
            &[c_outbound_tip],
            None,
            t0 + super::BLOCK_STALLING_TIMEOUT_DEFAULT,
        );
        assert_eq!(reassigned.len(), 1);
        assert_eq!(reassigned[0].peer, p_outbound);
        assert_eq!(downloader.active_stalling_peer(), None);
    }

    #[test]
    fn witness_refusals_clear_stalls_and_delay_retries_until_the_deadline() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mined = mine_regtest_blocks(crate::chainparams::Network::Regtest.genesis(), 1, 1, 0);
        extend_chain(&mut chain, &mined);

        let mut downloader = super::BlockDownloader::new();
        let t0 = std::time::Instant::now();
        let p_inbound = crate::p2p_bounds::PeerId::new(1);
        let p_outbound = crate::p2p_bounds::PeerId::new(2);
        let tip_work = chain.tip().work();
        let hash = mined[0].header.hash();

        let c_inbound = super::DownloadCandidate {
            peer: p_inbound,
            best: Some(crate::net_processing::PeerBest::for_test(tip_work, 1)),
            supports_compact_block_v2: false,
            is_inbound: true,
        };
        let c_outbound = super::DownloadCandidate {
            peer: p_outbound,
            best: Some(crate::net_processing::PeerBest::for_test(tip_work, 1)),
            supports_compact_block_v2: false,
            is_inbound: false,
        };

        let initial =
            downloader.assign_blocks(&chain, &[c_inbound, c_outbound], Some(p_inbound), t0);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].peer, p_outbound);

        assert!(!downloader.release_compact(p_inbound, hash, 0, t0));
        let position = downloader
            .find_in_flight_position(p_outbound, hash)
            .unwrap();
        downloader.witness_not_found(p_outbound, position, 0, t0);
        assert!(downloader.peer_in_flight_heights(p_outbound).is_empty());

        let positions = [(1, position)].into_iter().collect();
        let excluded = downloader.assign_blocks_with_positions(
            0,
            chain.tip(),
            &positions,
            &[c_inbound, c_outbound],
            super::DownloadPreference::Neutral,
            false,
            t0,
        );
        assert_eq!(excluded.len(), 1);
        assert_eq!(excluded[0].peer, p_inbound);
        assert_eq!(downloader.active_stalling_peer(), None);
        downloader.witness_not_found(p_inbound, position, 0, t0);
        let candidates = [c_inbound, c_outbound];
        assert!(
            downloader
                .assign_blocks(&chain, &candidates, None, t0)
                .is_empty()
        );
        let retry = t0 + super::BLOCK_STALLING_TIMEOUT_DEFAULT;
        assert_eq!(downloader.next_retry(), Some(retry));
        assert!(!downloader.expire_refusals(retry - std::time::Duration::from_nanos(1)));
        assert!(downloader.expire_refusals(retry));
        assert_eq!(downloader.next_retry(), None);
        let requests = downloader.assign_blocks(&chain, &candidates, None, retry);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].peer, p_outbound);
        assert!(downloader.release_compact(p_outbound, hash, 0, retry));
        assert!(!downloader.release_compact(p_outbound, hash, 0, retry));
        let third = super::DownloadCandidate {
            supports_compact_block_v2: true,
            ..candidate_unknown(3)
        };
        let fallback = downloader.assign_blocks_with_positions(
            0,
            chain.tip(),
            &positions,
            &[c_inbound, c_outbound, third],
            super::DownloadPreference::Deprioritize(&[p_inbound, p_outbound]),
            true,
            retry,
        );
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].peer, third.peer);
        assert!(!fallback[0].get_data.is_compact());
    }
}

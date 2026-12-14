#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to utreexo compact-state sync in follow-up slices of #123"
    )
)]

pub(crate) const UPROOF_HEADER_OVERHEAD_BYTES: usize = 32 + 5 + 5 + 5;

const SCRIPT_LEN_COMPACT_SIZE_MAX: usize = 3;

pub(crate) const COMPACT_LEAF_DATA_BYTES_MAX: usize = size_of::<u32>()
    + size_of::<i64>()
    + 1
    + SCRIPT_LEN_COMPACT_SIZE_MAX
    + crate::script::SCRIPT_SIZE_MAX;

pub(crate) const PART_PAYLOAD_LIMIT_DEFAULT: usize = crate::transport::PAYLOAD_LENGTH_MAX as usize;

pub(crate) const PART_PAYLOAD_LIMIT_MIN: usize =
    UPROOF_HEADER_OVERHEAD_BYTES + COMPACT_LEAF_DATA_BYTES_MAX;

pub(crate) const IN_FLIGHT_BLOCKS_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;

pub(crate) const IN_FLIGHT_PER_PEER_MAX: usize = 4;

pub(crate) const PEERS_CONNECTED_MAX: usize = crate::p2p_bounds::PEERS_COUNT_MAX;

pub(crate) const PEER_HISTORY_MAX: usize = 1_024;

pub(crate) const PEER_ROTATION_SCORE_THRESHOLD: u32 = 3;

pub(crate) const PROOF_TIMEOUT_DEFAULT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) const PEER_COOLDOWN_DEFAULT: std::time::Duration = std::time::Duration::from_secs(600);

const PROOF_TIMEOUT_MAX: std::time::Duration = std::time::Duration::from_secs(86_400);

const PEER_COOLDOWN_MAX: std::time::Duration = std::time::Duration::from_secs(604_800);

const SYNC_ITERATIONS_MAX: usize = 100_000;

const POLL_READ_STEPS_MAX: usize = 64;

const POLL_IGNORED_MESSAGES_MAX: usize = 16;

const V2_READ_BUF_LEN: usize = 4096;

const TYPICAL_LEAF_ESTIMATE_BYTES: usize = 48;

const MAX_COMPACT_U64_BYTES: usize = 9;

const _: () = assert!(UPROOF_HEADER_OVERHEAD_BYTES == 47);
const _: () =
    assert!(crate::script::SCRIPT_SIZE_MAX >= 0xfd && crate::script::SCRIPT_SIZE_MAX <= 0xffff);
const _: () = assert!(COMPACT_LEAF_DATA_BYTES_MAX == 10_016);
const _: () = assert!(PART_PAYLOAD_LIMIT_DEFAULT == 4_000_000);
const _: () = assert!(PART_PAYLOAD_LIMIT_MIN == 10_063);
const _: () = assert!(PART_PAYLOAD_LIMIT_MIN <= PART_PAYLOAD_LIMIT_DEFAULT);
const _: () = assert!(
    proof_hashes_per_part(PART_PAYLOAD_LIMIT_DEFAULT) * size_of::<crate::utreexo::Hash>()
        + UPROOF_HEADER_OVERHEAD_BYTES
        <= PART_PAYLOAD_LIMIT_DEFAULT
);
const _: () = assert!(proof_hashes_per_part(PART_PAYLOAD_LIMIT_DEFAULT) == 124_998);
const _: () = assert!(
    (proof_hashes_per_part(PART_PAYLOAD_LIMIT_DEFAULT) + 1) * size_of::<crate::utreexo::Hash>()
        + UPROOF_HEADER_OVERHEAD_BYTES
        > PART_PAYLOAD_LIMIT_DEFAULT
);
const _: () = assert!(
    leaf_data_per_part(PART_PAYLOAD_LIMIT_DEFAULT) * COMPACT_LEAF_DATA_BYTES_MAX
        + UPROOF_HEADER_OVERHEAD_BYTES
        <= PART_PAYLOAD_LIMIT_DEFAULT
);
const _: () = assert!(leaf_data_per_part(PART_PAYLOAD_LIMIT_DEFAULT) == 399);
const _: () = assert!(
    leaf_data_per_part(UPROOF_HEADER_OVERHEAD_BYTES + 2 * COMPACT_LEAF_DATA_BYTES_MAX - 1) == 1
);
const _: () = assert!(
    32 + 5 + crate::utreexo::PROOF_TARGETS_MAX * MAX_COMPACT_U64_BYTES + 2
        <= PART_PAYLOAD_LIMIT_DEFAULT
);
const _: () = assert!(IN_FLIGHT_BLOCKS_MAX >= 1);
const _: () = assert!(IN_FLIGHT_PER_PEER_MAX >= 1);
const _: () = assert!(PEERS_CONNECTED_MAX >= 1);
const _: () = assert!(PEER_HISTORY_MAX > PEERS_CONNECTED_MAX);
const _: () = assert!(PEER_ROTATION_SCORE_THRESHOLD >= 1);
const _: () = assert!(!PROOF_TIMEOUT_DEFAULT.is_zero());
const _: () = assert!(PROOF_TIMEOUT_DEFAULT.as_secs() <= PROOF_TIMEOUT_MAX.as_secs());
const _: () = assert!(!PEER_COOLDOWN_DEFAULT.is_zero());
const _: () = assert!(PEER_COOLDOWN_DEFAULT.as_secs() <= PEER_COOLDOWN_MAX.as_secs());
const _: () = assert!(POLL_READ_STEPS_MAX >= 1);
const _: () = assert!(POLL_IGNORED_MESSAGES_MAX >= 1);
const _: () = assert!(V2_READ_BUF_LEN > 0);

pub(crate) const fn proof_hashes_per_part(part_payload_limit: usize) -> usize {
    assert!(part_payload_limit >= PART_PAYLOAD_LIMIT_MIN);
    assert!(part_payload_limit <= crate::transport::V2_UPROOF_PAYLOAD_LENGTH_MAX);
    let count =
        (part_payload_limit - UPROOF_HEADER_OVERHEAD_BYTES) / size_of::<crate::utreexo::Hash>();
    assert!(count >= 1);
    count
}

pub(crate) const fn leaf_data_per_part(part_payload_limit: usize) -> usize {
    assert!(part_payload_limit >= PART_PAYLOAD_LIMIT_MIN);
    assert!(part_payload_limit <= crate::transport::V2_UPROOF_PAYLOAD_LENGTH_MAX);
    let count = (part_payload_limit - UPROOF_HEADER_OVERHEAD_BYTES) / COMPACT_LEAF_DATA_BYTES_MAX;
    assert!(count >= 1);
    count
}

pub(crate) fn estimate_full_proof_bytes_upper(targets_count: usize, num_leaves: u64) -> usize {
    assert!(targets_count <= crate::utreexo::PROOF_TARGETS_MAX);
    assert!(num_leaves <= crate::utreexo::LEAVES_MAX);
    let rows = crate::utreexo::forest_rows(num_leaves);
    let hashes_max = crate::utreexo::proof_hashes_max(targets_count, rows);
    let hashes_bytes = hashes_max.saturating_mul(size_of::<crate::utreexo::Hash>());
    let targets_bytes = targets_count.saturating_mul(MAX_COMPACT_U64_BYTES);
    let leaves_bytes = targets_count.saturating_mul(TYPICAL_LEAF_ESTIMATE_BYTES);
    UPROOF_HEADER_OVERHEAD_BYTES
        .saturating_add(hashes_bytes)
        .saturating_add(targets_bytes)
        .saturating_add(leaves_bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PeerKey(std::net::SocketAddr);

impl PeerKey {
    pub(crate) fn new(addr: std::net::SocketAddr) -> Self {
        Self(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ))
    }

    pub(crate) fn addr(self) -> std::net::SocketAddr {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServiceClaim {
    Claimed,
    Verified,
    Refuted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerRejectReason {
    AllServiceBits,
    MissingUtreexoService,
    AlreadyConnected,
    PoolFull,
    InCooldown,
}

impl std::fmt::Display for PeerRejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerRejectReason::AllServiceBits => {
                write!(f, "peer advertises all service bits (0xffffffffffffffff)")
            }
            PeerRejectReason::MissingUtreexoService => {
                write!(f, "peer does not advertise utreexo service bit")
            }
            PeerRejectReason::AlreadyConnected => write!(f, "peer is already connected"),
            PeerRejectReason::PoolFull => write!(f, "utreexo peer pool is full"),
            PeerRejectReason::InCooldown => write!(f, "peer is in rotation cooldown"),
        }
    }
}

impl std::error::Error for PeerRejectReason {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnqueueError {
    WindowFull,
    UnexpectedHeight { expected: u32, actual: u32 },
    HeightOverflow,
    TooManySpentLeaves { count: usize, max: usize },
    DuplicateBlockHash,
    LeafCountOverflow,
}

impl std::fmt::Display for EnqueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnqueueError::WindowFull => write!(f, "utreexo proof window is full"),
            EnqueueError::UnexpectedHeight { expected, actual } => {
                write!(f, "expected next block height {expected}, got {actual}")
            }
            EnqueueError::HeightOverflow => write!(f, "block height would overflow u32"),
            EnqueueError::TooManySpentLeaves { count, max } => {
                write!(f, "block has {count} spent leaves, more than {max}")
            }
            EnqueueError::DuplicateBlockHash => {
                write!(f, "block hash is already queued in the proof window")
            }
            EnqueueError::LeafCountOverflow => {
                write!(f, "block adds would exceed utreexo forest leaf limit")
            }
        }
    }
}

impl std::error::Error for EnqueueError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofFailureReason {
    NotFound,
    Disconnected,
    Timeout,
    MalformedReply,
    InvalidProof,
    AssemblyConflict,
}

impl std::fmt::Display for ProofFailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProofFailureReason::NotFound => write!(f, "notfound"),
            ProofFailureReason::Disconnected => write!(f, "disconnected"),
            ProofFailureReason::Timeout => write!(f, "timeout"),
            ProofFailureReason::MalformedReply => write!(f, "malformed_reply"),
            ProofFailureReason::InvalidProof => write!(f, "invalid_proof"),
            ProofFailureReason::AssemblyConflict => write!(f, "assembly_conflict"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProofFailureEvent {
    pub(crate) peer: std::net::SocketAddr,
    pub(crate) height: u32,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) reason: ProofFailureReason,
}

impl ProofFailureEvent {
    pub(crate) fn as_log_event(&self) -> crate::logging::Event<'_> {
        crate::logging::Event::ProofFailed {
            peer: self.peer,
            height: self.height,
            hash: self.block_hash,
            reason: &self.reason,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingBlock {
    pub(crate) height: u32,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) spent_leaf_hashes: Vec<crate::utreexo::Hash>,
    pub(crate) added_leaf_hashes: Vec<crate::utreexo::Hash>,
    pub(crate) estimated_proof_bytes: Option<usize>,
}

impl PendingBlock {
    pub(crate) fn new(
        height: u32,
        block_hash: bitcoin_hashes::sha256d::Hash,
        spent_leaf_hashes: Vec<crate::utreexo::Hash>,
        added_leaf_hashes: Vec<crate::utreexo::Hash>,
    ) -> Self {
        Self {
            height,
            block_hash,
            spent_leaf_hashes,
            added_leaf_hashes,
            estimated_proof_bytes: None,
        }
    }

    pub(crate) fn with_estimated_proof_bytes(mut self, bytes: usize) -> Self {
        self.estimated_proof_bytes = Some(bytes);
        self
    }

    pub(crate) fn with_proactive_estimate(mut self, num_leaves: u64) -> Self {
        let estimate = estimate_full_proof_bytes_upper(self.spent_leaf_hashes.len(), num_leaves);
        self.estimated_proof_bytes = Some(estimate);
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectedProof {
    pub(crate) height: u32,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) proof: crate::utreexo_bridge::BlockProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OutboundProofRequest {
    pub(crate) peer: std::net::SocketAddr,
    pub(crate) height: u32,
    pub(crate) request: crate::protocol::GetUtreexoProof,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientStep {
    pub(crate) connected_blocks: Vec<ConnectedProof>,
    pub(crate) failures: Vec<ProofFailureEvent>,
    pub(crate) disconnect_peers: Vec<std::net::SocketAddr>,
    pub(crate) blocks_waiting_on_proof: usize,
    pub(crate) next_deadline: Option<std::time::Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UtreexoClientConfig {
    pub(crate) proof_timeout: std::time::Duration,
    pub(crate) peer_cooldown: std::time::Duration,
    pub(crate) rotation_score_threshold: u32,
    pub(crate) in_flight_per_peer_max: usize,
    pub(crate) part_payload_limit_override: Option<usize>,
}

impl Default for UtreexoClientConfig {
    fn default() -> Self {
        Self {
            proof_timeout: PROOF_TIMEOUT_DEFAULT,
            peer_cooldown: PEER_COOLDOWN_DEFAULT,
            rotation_score_threshold: PEER_ROTATION_SCORE_THRESHOLD,
            in_flight_per_peer_max: IN_FLIGHT_PER_PEER_MAX,
            part_payload_limit_override: None,
        }
    }
}

impl UtreexoClientConfig {
    #[cfg_attr(false, mutants::skip)]
    fn assert_valid(&self) {
        assert!(!self.proof_timeout.is_zero());
        assert!(self.proof_timeout <= PROOF_TIMEOUT_MAX);
        assert!(!self.peer_cooldown.is_zero());
        assert!(self.peer_cooldown <= PEER_COOLDOWN_MAX);
        assert!(self.rotation_score_threshold >= 1);
        assert!(self.in_flight_per_peer_max >= 1);
        assert!(self.in_flight_per_peer_max <= IN_FLIGHT_BLOCKS_MAX);
        if let Some(limit) = self.part_payload_limit_override {
            assert!(limit >= PART_PAYLOAD_LIMIT_MIN);
            assert!(limit <= crate::transport::V2_UPROOF_PAYLOAD_LENGTH_MAX);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestKind {
    Full,
    Targets,
    ProofHashes { chunk_index: usize },
    LeafData { chunk_index: usize },
}

#[derive(Clone, Debug)]
struct InFlightRequest {
    height: u32,
    block_hash: bitcoin_hashes::sha256d::Hash,
    kind: RequestKind,
    request: crate::protocol::GetUtreexoProof,
    sent_at: std::time::Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveClaim {
    Claimed,
    Verified,
}

impl ActiveClaim {
    fn as_service_claim(self) -> ServiceClaim {
        match self {
            ActiveClaim::Claimed => ServiceClaim::Claimed,
            ActiveClaim::Verified => ServiceClaim::Verified,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerHistoryState {
    Active {
        claim: ActiveClaim,
        failure_score: u32,
    },
    Cooldown {
        claim: ServiceClaim,
        failure_score: u32,
        until: std::time::Instant,
    },
}

impl PeerHistoryState {
    fn service_claim(self) -> ServiceClaim {
        match self {
            PeerHistoryState::Active { claim, .. } => claim.as_service_claim(),
            PeerHistoryState::Cooldown { claim, .. } => claim,
        }
    }

    fn failure_score(self) -> u32 {
        match self {
            PeerHistoryState::Active { failure_score, .. }
            | PeerHistoryState::Cooldown { failure_score, .. } => failure_score,
        }
    }
}

#[derive(Clone, Debug)]
struct ConnectedPeer {
    in_flight: std::collections::BTreeMap<bitcoin_hashes::sha256d::Hash, InFlightRequest>,
}

#[derive(Debug)]
struct PeerPool {
    connected: std::collections::BTreeMap<PeerKey, ConnectedPeer>,
    history: std::collections::BTreeMap<PeerKey, PeerHistoryState>,
    history_order: std::collections::VecDeque<PeerKey>,
    in_flight_per_peer_max: usize,
    rotation_score_threshold: u32,
    cooldown: std::time::Duration,
}

impl PeerPool {
    fn new(config: &UtreexoClientConfig) -> Self {
        config.assert_valid();
        Self {
            connected: std::collections::BTreeMap::new(),
            history: std::collections::BTreeMap::new(),
            history_order: std::collections::VecDeque::new(),
            in_flight_per_peer_max: config.in_flight_per_peer_max,
            rotation_score_threshold: config.rotation_score_threshold,
            cooldown: config.peer_cooldown,
        }
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self) {
        assert_eq!(self.history.len(), self.history_order.len());
        assert!(self.history.len() <= PEER_HISTORY_MAX);
        assert!(self.connected.len() <= PEERS_CONNECTED_MAX);
        for (key, peer) in &self.connected {
            assert!(peer.in_flight.len() <= self.in_flight_per_peer_max);
            let Some(&state) = self.history.get(key) else {
                panic!("connected peer must exist in history");
            };
            match state {
                PeerHistoryState::Active { failure_score, .. } => {
                    assert!(failure_score < self.rotation_score_threshold);
                }
                PeerHistoryState::Cooldown { .. } => {
                    panic!("connected peer must not be in cooldown");
                }
            }
        }
    }

    fn add_peer(
        &mut self,
        peer: std::net::SocketAddr,
        services: crate::protocol::ServiceFlags,
        wire: crate::transport::WireVersion,
        now: std::time::Instant,
    ) -> Result<(), PeerRejectReason> {
        self.assert_invariants();
        if services.is_all_bits() {
            return Err(PeerRejectReason::AllServiceBits);
        }
        if !services.is_plausible_utreexo() {
            return Err(PeerRejectReason::MissingUtreexoService);
        }
        let key = PeerKey::new(peer);
        if self.connected.contains_key(&key) {
            return Err(PeerRejectReason::AlreadyConnected);
        }
        if self.connected.len() >= PEERS_CONNECTED_MAX {
            return Err(PeerRejectReason::PoolFull);
        }
        if let Some(existing) = self.history.get_mut(&key) {
            if let PeerHistoryState::Cooldown { until, .. } = *existing {
                if now < until {
                    return Err(PeerRejectReason::InCooldown);
                }
                *existing = PeerHistoryState::Active {
                    claim: ActiveClaim::Claimed,
                    failure_score: 0,
                };
            }
        } else {
            self.evict_oldest_history_if_full();
            let inserted = self.history.insert(
                key,
                PeerHistoryState::Active {
                    claim: ActiveClaim::Claimed,
                    failure_score: 0,
                },
            );
            assert!(inserted.is_none());
            self.history_order.push_back(key);
        }

        assert!(wire.max_payload_len(crate::protocol::UPROOF) >= PART_PAYLOAD_LIMIT_DEFAULT);
        let prev = self.connected.insert(
            key,
            ConnectedPeer {
                in_flight: std::collections::BTreeMap::new(),
            },
        );
        assert!(prev.is_none());
        self.assert_invariants();
        Ok(())
    }

    fn evict_oldest_history_if_full(&mut self) {
        if self.history.len() < PEER_HISTORY_MAX {
            return;
        }
        let bound = self.history_order.len();
        for _ in 0..bound {
            let Some(candidate) = self.history_order.pop_front() else {
                break;
            };
            if self.connected.contains_key(&candidate) {
                self.history_order.push_back(candidate);
            } else {
                let removed = self.history.remove(&candidate);
                assert!(removed.is_some());
                return;
            }
        }
        assert!(self.history.len() < PEER_HISTORY_MAX);
    }

    fn mark_verified(&mut self, key: PeerKey) {
        let entry = self
            .history
            .get_mut(&key)
            .expect("connected peer exists in history");
        if let PeerHistoryState::Active { claim, .. } = entry
            && *claim == ActiveClaim::Claimed
        {
            *claim = ActiveClaim::Verified;
        }
    }

    fn is_refuted(&self, key: PeerKey) -> bool {
        self.history
            .get(&key)
            .is_some_and(|entry| entry.service_claim() == ServiceClaim::Refuted)
    }

    fn record_penalty(
        &mut self,
        key: PeerKey,
        reason: ProofFailureReason,
        is_full_request: bool,
        now: std::time::Instant,
    ) -> bool {
        let Some(entry) = self.history.get_mut(&key) else {
            return false;
        };
        let threshold = self.rotation_score_threshold;
        match *entry {
            PeerHistoryState::Active {
                claim,
                failure_score,
            } => match reason {
                ProofFailureReason::NotFound => {
                    if !is_full_request && claim == ActiveClaim::Claimed {
                        let next_score = failure_score.saturating_add(1);
                        if next_score >= threshold {
                            *entry = PeerHistoryState::Cooldown {
                                claim: ServiceClaim::Refuted,
                                failure_score: next_score,
                                until: now + self.cooldown,
                            };
                            return true;
                        }
                        *entry = PeerHistoryState::Active {
                            claim,
                            failure_score: next_score,
                        };
                    }
                    false
                }
                ProofFailureReason::Disconnected | ProofFailureReason::Timeout => {
                    if claim == ActiveClaim::Claimed {
                        *entry = PeerHistoryState::Cooldown {
                            claim: ServiceClaim::Refuted,
                            failure_score: threshold,
                            until: now + self.cooldown,
                        };
                        true
                    } else {
                        let next_score = failure_score.saturating_add(1);
                        if next_score >= threshold {
                            *entry = PeerHistoryState::Cooldown {
                                claim: ServiceClaim::Verified,
                                failure_score: next_score,
                                until: now + self.cooldown,
                            };
                            true
                        } else {
                            *entry = PeerHistoryState::Active {
                                claim,
                                failure_score: next_score,
                            };
                            false
                        }
                    }
                }
                ProofFailureReason::MalformedReply
                | ProofFailureReason::InvalidProof
                | ProofFailureReason::AssemblyConflict => {
                    *entry = PeerHistoryState::Cooldown {
                        claim: ServiceClaim::Refuted,
                        failure_score: threshold,
                        until: now + self.cooldown,
                    };
                    true
                }
            },
            PeerHistoryState::Cooldown {
                claim,
                failure_score,
                until,
            } => {
                let next_claim = match reason {
                    ProofFailureReason::MalformedReply
                    | ProofFailureReason::InvalidProof
                    | ProofFailureReason::AssemblyConflict => ServiceClaim::Refuted,
                    ProofFailureReason::NotFound
                    | ProofFailureReason::Disconnected
                    | ProofFailureReason::Timeout => claim,
                };
                *entry = PeerHistoryState::Cooldown {
                    claim: next_claim,
                    failure_score,
                    until: until.max(now + self.cooldown),
                };
                true
            }
        }
    }

    fn select_peer(
        &self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        is_full_request: bool,
        failed_peers: &std::collections::BTreeSet<PeerKey>,
        full_failed_peers: &std::collections::BTreeSet<PeerKey>,
        only_peer: Option<PeerKey>,
        prefer_verified: bool,
    ) -> Option<PeerKey> {
        self.connected
            .iter()
            .filter_map(|(&key, peer)| {
                if only_peer.is_some_and(|required| required != key) {
                    return None;
                }
                if peer.in_flight.len() >= self.in_flight_per_peer_max {
                    return None;
                }
                if peer.in_flight.contains_key(&block_hash) {
                    return None;
                }
                if failed_peers.contains(&key) {
                    return None;
                }
                if is_full_request && full_failed_peers.contains(&key) {
                    return None;
                }
                let PeerHistoryState::Active {
                    claim,
                    failure_score,
                } = *self
                    .history
                    .get(&key)
                    .expect("connected peer exists in history")
                else {
                    unreachable!("connected peer is always active");
                };
                let claim_rank = match claim {
                    ActiveClaim::Verified => 0u8,
                    ActiveClaim::Claimed => u8::from(prefer_verified),
                };
                Some(((claim_rank, failure_score, peer.in_flight.len(), key), key))
            })
            .min_by_key(|&(rank, _)| rank)
            .map(|(_, key)| key)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkStatus {
    Pending,
    InFlight(PeerKey),
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChunkRange {
    start: usize,
    end: usize,
    status: ChunkStatus,
}

#[derive(Clone, Debug)]
struct PartialChunksState {
    targets_peer: PeerKey,
    contributors: std::collections::BTreeSet<PeerKey>,
    assembler: crate::utreexo_bridge::PartialProofAssembler,
    hash_chunks: Vec<ChunkRange>,
    leaf_chunks: Vec<ChunkRange>,
}

impl PartialChunksState {
    fn all_done(&self) -> bool {
        self.hash_chunks
            .iter()
            .all(|chunk| chunk.status == ChunkStatus::Done)
            && self
                .leaf_chunks
                .iter()
                .all(|chunk| chunk.status == ChunkStatus::Done)
    }

    fn in_flight_peers(&self) -> std::collections::BTreeSet<PeerKey> {
        let mut peers = std::collections::BTreeSet::new();
        for chunk in self.hash_chunks.iter().chain(self.leaf_chunks.iter()) {
            if let ChunkStatus::InFlight(peer) = chunk.status {
                peers.insert(peer);
            }
        }
        peers
    }
}

#[derive(Clone, Debug)]
enum FetchState {
    Full {
        in_flight: Option<PeerKey>,
    },
    NeedTargets {
        in_flight: Option<PeerKey>,
    },
    PartialChunks(Box<PartialChunksState>),
    AbandoningChunks {
        remaining: std::collections::BTreeSet<PeerKey>,
    },
    Ready {
        proof: crate::utreexo_bridge::BlockProof,
        contributors: std::collections::BTreeSet<PeerKey>,
    },
}

#[derive(Clone, Debug)]
struct BlockSyncEntry {
    block: PendingBlock,
    num_leaves_before: u64,
    full_failed_peers: std::collections::BTreeSet<PeerKey>,
    failed_peers: std::collections::BTreeSet<PeerKey>,
    isolate_single_peer: bool,
    state: FetchState,
}

impl BlockSyncEntry {
    fn is_ready(&self) -> bool {
        matches!(self.state, FetchState::Ready { .. })
    }

    fn abandon_partial_chunks(&mut self, isolate_single_peer: bool) {
        if isolate_single_peer {
            self.isolate_single_peer = true;
        }
        let FetchState::PartialChunks(chunks) = &self.state else {
            unreachable!("abandon_partial_chunks called outside PartialChunks state");
        };
        let remaining = chunks.in_flight_peers();
        if remaining.is_empty() {
            self.state = FetchState::NeedTargets { in_flight: None };
        } else {
            self.state = FetchState::AbandoningChunks { remaining };
        }
    }

    fn drain_abandoned_peer(&mut self, peer: PeerKey) {
        let FetchState::AbandoningChunks { remaining } = &mut self.state else {
            unreachable!("drain_abandoned_peer called outside AbandoningChunks state");
        };
        let removed = remaining.remove(&peer);
        assert!(removed);
        if remaining.is_empty() {
            self.state = FetchState::NeedTargets { in_flight: None };
        }
    }

    fn record_request_failure(
        &mut self,
        peer: PeerKey,
        kind: RequestKind,
        full_notfound: bool,
        abandon_on_targets_peer: bool,
    ) {
        match (&mut self.state, kind) {
            (FetchState::Full { in_flight }, RequestKind::Full) => {
                assert_eq!(*in_flight, Some(peer));
                if full_notfound {
                    self.full_failed_peers.insert(peer);
                } else {
                    self.failed_peers.insert(peer);
                }
                self.state = FetchState::NeedTargets { in_flight: None };
            }
            (FetchState::NeedTargets { in_flight }, RequestKind::Targets) => {
                assert_eq!(*in_flight, Some(peer));
                *in_flight = None;
                self.failed_peers.insert(peer);
            }
            (
                FetchState::PartialChunks(chunks),
                RequestKind::ProofHashes { chunk_index } | RequestKind::LeafData { chunk_index },
            ) => {
                let chunk = match kind {
                    RequestKind::ProofHashes { .. } => &mut chunks.hash_chunks[chunk_index],
                    RequestKind::LeafData { .. } => &mut chunks.leaf_chunks[chunk_index],
                    RequestKind::Full | RequestKind::Targets => {
                        unreachable!("matched partial chunk request kind")
                    }
                };
                assert_eq!(chunk.status, ChunkStatus::InFlight(peer));
                chunk.status = ChunkStatus::Pending;
                self.failed_peers.insert(peer);
                let is_targets_peer = peer == chunks.targets_peer;
                if is_targets_peer && (self.isolate_single_peer || abandon_on_targets_peer) {
                    self.abandon_partial_chunks(false);
                }
            }
            (
                FetchState::AbandoningChunks { .. },
                RequestKind::ProofHashes { .. } | RequestKind::LeafData { .. },
            ) => {
                self.drain_abandoned_peer(peer);
            }
            _ => unreachable!("in-flight request kind matches entry fetch state"),
        }
    }
}

fn build_chunk_ranges(total: usize, step: usize) -> Vec<ChunkRange> {
    assert!(step >= 1);
    if total == 0 {
        return Vec::new();
    }
    let chunk_count = total.div_ceil(step);
    let mut chunks = Vec::with_capacity(chunk_count);
    let mut start = 0usize;
    for _ in 0..chunk_count {
        assert!(start < total);
        let end = start.saturating_add(step).min(total);
        assert!(end > start);
        chunks.push(ChunkRange {
            start,
            end,
            status: ChunkStatus::Pending,
        });
        start = end;
    }
    assert_eq!(start, total);
    assert_eq!(chunks.len(), chunk_count);
    chunks
}

#[derive(Debug)]
pub(crate) struct UtreexoClient {
    stump: crate::utreexo::Stump,
    next_connect_height: u32,
    next_enqueue_height: u32,
    next_enqueue_num_leaves: u64,
    config: UtreexoClientConfig,
    peers: PeerPool,
    queue: std::collections::BTreeMap<u32, BlockSyncEntry>,
    queued_hashes: std::collections::BTreeMap<bitcoin_hashes::sha256d::Hash, u32>,
}

impl UtreexoClient {
    pub(crate) fn new(
        stump: crate::utreexo::Stump,
        next_height: u32,
        config: UtreexoClientConfig,
    ) -> Self {
        config.assert_valid();
        let num_leaves = stump.num_leaves();
        Self {
            stump,
            next_connect_height: next_height,
            next_enqueue_height: next_height,
            next_enqueue_num_leaves: num_leaves,
            config,
            peers: PeerPool::new(&config),
            queue: std::collections::BTreeMap::new(),
            queued_hashes: std::collections::BTreeMap::new(),
        }
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self) {
        self.peers.assert_invariants();
        assert_eq!(self.queue.len(), self.queued_hashes.len());
        assert!(self.queue.len() <= IN_FLIGHT_BLOCKS_MAX);
        assert!(self.next_connect_height <= self.next_enqueue_height);
        assert_eq!(
            usize::try_from(self.next_enqueue_height - self.next_connect_height),
            Ok(self.queue.len())
        );
        for (&peer_key, peer) in &self.peers.connected {
            for (&block_hash, req) in &peer.in_flight {
                assert_eq!(req.block_hash, block_hash);
                let entry = self
                    .queue
                    .get(&req.height)
                    .expect("in-flight request height is queued");
                assert_eq!(entry.block.block_hash, block_hash);
                match (&entry.state, req.kind) {
                    (FetchState::Full { in_flight }, RequestKind::Full) => {
                        assert_eq!(*in_flight, Some(peer_key));
                    }
                    (FetchState::NeedTargets { in_flight }, RequestKind::Targets) => {
                        assert_eq!(*in_flight, Some(peer_key));
                    }
                    (
                        FetchState::PartialChunks(chunks),
                        RequestKind::ProofHashes { chunk_index },
                    ) => {
                        assert_eq!(
                            chunks.hash_chunks[chunk_index].status,
                            ChunkStatus::InFlight(peer_key)
                        );
                    }
                    (FetchState::PartialChunks(chunks), RequestKind::LeafData { chunk_index }) => {
                        assert_eq!(
                            chunks.leaf_chunks[chunk_index].status,
                            ChunkStatus::InFlight(peer_key)
                        );
                    }
                    (
                        FetchState::AbandoningChunks { remaining },
                        RequestKind::ProofHashes { .. } | RequestKind::LeafData { .. },
                    ) => {
                        assert!(remaining.contains(&peer_key));
                    }
                    _ => panic!("in-flight request does not match queue entry state"),
                }
            }
        }
        for (&height, entry) in &self.queue {
            let block_hash = entry.block.block_hash;
            assert_eq!(self.queued_hashes.get(&block_hash), Some(&height));
            match &entry.state {
                FetchState::Full {
                    in_flight: Some(peer_key),
                }
                | FetchState::NeedTargets {
                    in_flight: Some(peer_key),
                } => {
                    assert!(
                        self.peers
                            .connected
                            .get(peer_key)
                            .is_some_and(|peer| peer.in_flight.contains_key(&block_hash))
                    );
                }
                FetchState::PartialChunks(chunks) => {
                    assert!(chunks.contributors.contains(&chunks.targets_peer));
                    for chunk in chunks.hash_chunks.iter().chain(chunks.leaf_chunks.iter()) {
                        if let ChunkStatus::InFlight(peer_key) = chunk.status {
                            assert!(
                                self.peers
                                    .connected
                                    .get(&peer_key)
                                    .is_some_and(|peer| peer.in_flight.contains_key(&block_hash))
                            );
                        }
                    }
                }
                FetchState::AbandoningChunks { remaining } => {
                    assert!(!remaining.is_empty());
                    for peer_key in remaining {
                        assert!(
                            self.peers
                                .connected
                                .get(peer_key)
                                .is_some_and(|peer| peer.in_flight.contains_key(&block_hash))
                        );
                    }
                }
                FetchState::Ready { contributors, .. } => {
                    assert!(!contributors.is_empty());
                }
                FetchState::Full { in_flight: None }
                | FetchState::NeedTargets { in_flight: None } => {}
            }
        }
    }

    pub(crate) fn stump(&self) -> &crate::utreexo::Stump {
        &self.stump
    }

    pub(crate) fn next_connect_height(&self) -> u32 {
        self.next_connect_height
    }

    pub(crate) fn blocks_waiting_on_proof(&self) -> usize {
        self.queue
            .values()
            .filter(|entry| !entry.is_ready())
            .count()
    }

    pub(crate) fn buffered_ready_blocks(&self) -> usize {
        self.queue.values().filter(|entry| entry.is_ready()).count()
    }

    pub(crate) fn queued_blocks_len(&self) -> usize {
        self.queue.len()
    }

    pub(crate) fn connected_peers_len(&self) -> usize {
        self.peers.connected.len()
    }

    pub(crate) fn peer_claim(&self, peer: std::net::SocketAddr) -> Option<ServiceClaim> {
        self.peers
            .history
            .get(&PeerKey::new(peer))
            .map(|entry| entry.service_claim())
    }

    pub(crate) fn peer_failure_score(&self, peer: std::net::SocketAddr) -> Option<u32> {
        self.peers
            .history
            .get(&PeerKey::new(peer))
            .map(|entry| entry.failure_score())
    }

    pub(crate) fn peer_failed_height(&self, peer: std::net::SocketAddr, height: u32) -> bool {
        let key = PeerKey::new(peer);
        self.queue
            .get(&height)
            .is_some_and(|entry| entry.failed_peers.contains(&key))
    }

    pub(crate) fn effective_part_payload_limit(&self) -> usize {
        let limit = self
            .config
            .part_payload_limit_override
            .unwrap_or(PART_PAYLOAD_LIMIT_DEFAULT);
        assert!(limit >= PART_PAYLOAD_LIMIT_MIN);
        assert!(limit <= crate::transport::V2_UPROOF_PAYLOAD_LENGTH_MAX);
        limit
    }

    pub(crate) fn add_peer(
        &mut self,
        peer: std::net::SocketAddr,
        services: crate::protocol::ServiceFlags,
        wire: crate::transport::WireVersion,
        now: std::time::Instant,
    ) -> Result<(), PeerRejectReason> {
        self.peers.add_peer(peer, services, wire, now)
    }

    pub(crate) fn enqueue_block(&mut self, block: PendingBlock) -> Result<(), EnqueueError> {
        self.assert_invariants();
        if self.queue.len() >= IN_FLIGHT_BLOCKS_MAX {
            return Err(EnqueueError::WindowFull);
        }
        if block.height != self.next_enqueue_height {
            return Err(EnqueueError::UnexpectedHeight {
                expected: self.next_enqueue_height,
                actual: block.height,
            });
        }
        if block.spent_leaf_hashes.len() > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(EnqueueError::TooManySpentLeaves {
                count: block.spent_leaf_hashes.len(),
                max: crate::utreexo::PROOF_TARGETS_MAX,
            });
        }
        if self.queued_hashes.contains_key(&block.block_hash) {
            return Err(EnqueueError::DuplicateBlockHash);
        }
        let Some(next_enqueue_height) = self.next_enqueue_height.checked_add(1) else {
            return Err(EnqueueError::HeightOverflow);
        };
        let next_leaves = crate::utreexo::check_add_capacity(
            self.next_enqueue_num_leaves,
            block.added_leaf_hashes.len(),
        )
        .map_err(|_| EnqueueError::LeafCountOverflow)?;

        let part_limit = self.effective_part_payload_limit();
        let start_partial = block
            .estimated_proof_bytes
            .is_some_and(|est| est > part_limit);
        let state = if start_partial {
            FetchState::NeedTargets { in_flight: None }
        } else {
            FetchState::Full { in_flight: None }
        };

        let height = block.height;
        let block_hash = block.block_hash;
        let prev = self.queue.insert(
            height,
            BlockSyncEntry {
                block,
                num_leaves_before: self.next_enqueue_num_leaves,
                full_failed_peers: std::collections::BTreeSet::new(),
                failed_peers: std::collections::BTreeSet::new(),
                isolate_single_peer: false,
                state,
            },
        );
        assert!(prev.is_none());
        let hash_prev = self.queued_hashes.insert(block_hash, height);
        assert!(hash_prev.is_none());
        self.next_enqueue_height = next_enqueue_height;
        self.next_enqueue_num_leaves = next_leaves;
        self.assert_invariants();
        Ok(())
    }

    pub(crate) fn next_deadline(&self) -> Option<std::time::Instant> {
        let mut earliest: Option<std::time::Instant> = None;
        for peer in self.peers.connected.values() {
            for request in peer.in_flight.values() {
                let deadline = request.sent_at + self.config.proof_timeout;
                earliest = Some(match earliest {
                    Some(current) => current.min(deadline),
                    None => deadline,
                });
            }
        }
        earliest
    }

    pub(crate) fn next_requests(&mut self, now: std::time::Instant) -> Vec<OutboundProofRequest> {
        self.assert_invariants();
        let mut outbound = Vec::new();
        let heights: Vec<u32> = self.queue.keys().copied().collect();
        for height in heights {
            let prefer_verified = height == self.next_connect_height;
            for _ in 0..PEERS_CONNECTED_MAX {
                let Some(planned) = self.plan_next_for_height(height, prefer_verified) else {
                    break;
                };
                let (peer_key, kind, request, block_hash) = planned;
                let entry = self.queue.get_mut(&height).expect("queued height exists");
                match (&mut entry.state, kind) {
                    (FetchState::Full { in_flight }, RequestKind::Full) => {
                        assert!(in_flight.is_none());
                        *in_flight = Some(peer_key);
                    }
                    (FetchState::NeedTargets { in_flight }, RequestKind::Targets) => {
                        assert!(in_flight.is_none());
                        *in_flight = Some(peer_key);
                    }
                    (
                        FetchState::PartialChunks(chunks),
                        RequestKind::ProofHashes { chunk_index },
                    ) => {
                        assert_eq!(chunks.hash_chunks[chunk_index].status, ChunkStatus::Pending);
                        chunks.hash_chunks[chunk_index].status = ChunkStatus::InFlight(peer_key);
                    }
                    (FetchState::PartialChunks(chunks), RequestKind::LeafData { chunk_index }) => {
                        assert_eq!(chunks.leaf_chunks[chunk_index].status, ChunkStatus::Pending);
                        chunks.leaf_chunks[chunk_index].status = ChunkStatus::InFlight(peer_key);
                    }
                    _ => unreachable!("planned request matches fetch state"),
                }
                let peer = self
                    .peers
                    .connected
                    .get_mut(&peer_key)
                    .expect("selected peer is connected");
                let prev = peer.in_flight.insert(
                    block_hash,
                    InFlightRequest {
                        height,
                        block_hash,
                        kind,
                        request: request.clone(),
                        sent_at: now,
                    },
                );
                assert!(prev.is_none());
                outbound.push(OutboundProofRequest {
                    peer: peer_key.addr(),
                    height,
                    request,
                });
            }
        }
        self.assert_invariants();
        outbound
    }

    fn plan_next_for_height(
        &self,
        height: u32,
        prefer_verified: bool,
    ) -> Option<(
        PeerKey,
        RequestKind,
        crate::protocol::GetUtreexoProof,
        bitcoin_hashes::sha256d::Hash,
    )> {
        let entry = self.queue.get(&height)?;
        let block_hash = entry.block.block_hash;
        match &entry.state {
            FetchState::Full { in_flight: None } => {
                let peer_key = self.peers.select_peer(
                    block_hash,
                    true,
                    &entry.failed_peers,
                    &entry.full_failed_peers,
                    None,
                    prefer_verified,
                )?;
                let request = crate::protocol::GetUtreexoProof::all(block_hash);
                Some((peer_key, RequestKind::Full, request, block_hash))
            }
            FetchState::NeedTargets { in_flight: None } => {
                let peer_key = self.peers.select_peer(
                    block_hash,
                    false,
                    &entry.failed_peers,
                    &entry.full_failed_peers,
                    None,
                    prefer_verified,
                )?;
                let request = crate::protocol::GetUtreexoProof::partial(
                    block_hash,
                    crate::protocol::GETUPROOF_MASK_TARGETS,
                    Vec::new(),
                    Vec::new(),
                )
                .expect("empty bitmaps are always within bounds");
                Some((peer_key, RequestKind::Targets, request, block_hash))
            }
            FetchState::PartialChunks(chunks) => {
                let only_peer = entry.isolate_single_peer.then_some(chunks.targets_peer);
                let peer_key = self.peers.select_peer(
                    block_hash,
                    false,
                    &entry.failed_peers,
                    &entry.full_failed_peers,
                    only_peer,
                    prefer_verified,
                )?;
                if let Some((chunk_index, chunk)) = chunks
                    .hash_chunks
                    .iter()
                    .enumerate()
                    .find(|(_, chunk)| chunk.status == ChunkStatus::Pending)
                {
                    let bitmap = crate::protocol::bitmap_from_range(chunk.start, chunk.end);
                    let request = crate::protocol::GetUtreexoProof::partial(
                        block_hash,
                        0,
                        bitmap,
                        Vec::new(),
                    )
                    .expect("proof hash chunk bitmap is within bounds");
                    return Some((
                        peer_key,
                        RequestKind::ProofHashes { chunk_index },
                        request,
                        block_hash,
                    ));
                }
                if let Some((chunk_index, chunk)) = chunks
                    .leaf_chunks
                    .iter()
                    .enumerate()
                    .find(|(_, chunk)| chunk.status == ChunkStatus::Pending)
                {
                    let bitmap = crate::protocol::bitmap_from_range(chunk.start, chunk.end);
                    let request = crate::protocol::GetUtreexoProof::partial(
                        block_hash,
                        0,
                        Vec::new(),
                        bitmap,
                    )
                    .expect("leaf data chunk bitmap is within bounds");
                    return Some((
                        peer_key,
                        RequestKind::LeafData { chunk_index },
                        request,
                        block_hash,
                    ));
                }
                None
            }
            FetchState::Full { in_flight: Some(_) }
            | FetchState::NeedTargets { in_flight: Some(_) }
            | FetchState::AbandoningChunks { .. }
            | FetchState::Ready { .. } => None,
        }
    }

    fn abandon_orphaned_partial_chunks(&mut self, removed_peer: PeerKey) {
        let refuted = self.peers.is_refuted(removed_peer);
        for entry in self.queue.values_mut() {
            let should_abandon = matches!(
                &entry.state,
                FetchState::PartialChunks(chunks)
                    if chunks.targets_peer == removed_peer && (entry.isolate_single_peer || refuted)
            );
            if should_abandon {
                entry.abandon_partial_chunks(false);
            }
        }
    }

    pub(crate) fn remove_peer(
        &mut self,
        peer: std::net::SocketAddr,
        now: std::time::Instant,
    ) -> ClientStep {
        self.assert_invariants();
        let mut step = ClientStep::default();
        let key = PeerKey::new(peer);
        let Some(removed) = self.peers.connected.remove(&key) else {
            step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
            step.next_deadline = self.next_deadline();
            return step;
        };
        let mut had_active_in_flight = false;
        for (_, in_flight) in removed.in_flight {
            let Some(entry) = self.queue.get_mut(&in_flight.height) else {
                continue;
            };
            if matches!(entry.state, FetchState::AbandoningChunks { .. }) {
                entry.drain_abandoned_peer(key);
                continue;
            }
            had_active_in_flight = true;
            entry.record_request_failure(key, in_flight.kind, false, false);
            step.failures.push(ProofFailureEvent {
                peer: key.addr(),
                height: in_flight.height,
                block_hash: in_flight.block_hash,
                reason: ProofFailureReason::Disconnected,
            });
        }
        if had_active_in_flight {
            let _ = self
                .peers
                .record_penalty(key, ProofFailureReason::Disconnected, false, now);
        }
        self.abandon_orphaned_partial_chunks(key);
        step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
        step.next_deadline = self.next_deadline();
        self.assert_invariants();
        step
    }

    pub(crate) fn on_timeout(&mut self, now: std::time::Instant) -> ClientStep {
        self.assert_invariants();
        let mut step = ClientStep::default();
        let mut expired: Vec<(PeerKey, bitcoin_hashes::sha256d::Hash)> = Vec::new();
        for (&peer_key, peer) in &self.peers.connected {
            for (&block_hash, req) in &peer.in_flight {
                if now >= req.sent_at + self.config.proof_timeout {
                    expired.push((peer_key, block_hash));
                }
            }
        }
        let mut rotated = std::collections::BTreeSet::new();
        for (peer_key, block_hash) in expired {
            let Some(peer) = self.peers.connected.get_mut(&peer_key) else {
                continue;
            };
            let Some(in_flight) = peer.in_flight.remove(&block_hash) else {
                continue;
            };
            if let Some(entry) = self.queue.get_mut(&in_flight.height) {
                entry.record_request_failure(peer_key, in_flight.kind, false, false);
            }
            let should_rotate =
                self.peers
                    .record_penalty(peer_key, ProofFailureReason::Timeout, false, now);
            if should_rotate {
                rotated.insert(peer_key);
            }
            step.failures.push(ProofFailureEvent {
                peer: peer_key.addr(),
                height: in_flight.height,
                block_hash: in_flight.block_hash,
                reason: ProofFailureReason::Timeout,
            });
        }
        self.evict_rotated_peers(&rotated, &mut step);
        step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
        step.next_deadline = self.next_deadline();
        self.assert_invariants();
        step
    }

    pub(crate) fn on_notfound(
        &mut self,
        peer: std::net::SocketAddr,
        not_found: &crate::protocol::NotFound,
        now: std::time::Instant,
    ) -> ClientStep {
        self.assert_invariants();
        let mut step = ClientStep::default();
        let peer_key = PeerKey::new(peer);
        let mut rotated = std::collections::BTreeSet::new();
        for item in not_found.items() {
            if item.inv_type != crate::protocol::INV_TYPE_UTREEXO_BLOCK {
                continue;
            }
            let Some(connected) = self.peers.connected.get_mut(&peer_key) else {
                break;
            };
            let Some(in_flight) = connected.in_flight.remove(&item.hash) else {
                continue;
            };
            let is_full = in_flight.kind == RequestKind::Full;
            if let Some(entry) = self.queue.get_mut(&in_flight.height) {
                if matches!(entry.state, FetchState::AbandoningChunks { .. }) {
                    entry.drain_abandoned_peer(peer_key);
                    continue;
                }
                entry.record_request_failure(peer_key, in_flight.kind, is_full, false);
            }
            let should_rotate =
                self.peers
                    .record_penalty(peer_key, ProofFailureReason::NotFound, is_full, now);
            if should_rotate {
                rotated.insert(peer_key);
            }
            step.failures.push(ProofFailureEvent {
                peer: peer_key.addr(),
                height: in_flight.height,
                block_hash: in_flight.block_hash,
                reason: ProofFailureReason::NotFound,
            });
        }
        self.evict_rotated_peers(&rotated, &mut step);
        step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
        step.next_deadline = self.next_deadline();
        self.assert_invariants();
        step
    }

    pub(crate) fn on_malformed_reply(
        &mut self,
        peer: std::net::SocketAddr,
        now: std::time::Instant,
    ) -> ClientStep {
        self.assert_invariants();
        let mut step = ClientStep::default();
        let peer_key = PeerKey::new(peer);
        let Some(removed) = self.peers.connected.remove(&peer_key) else {
            step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
            step.next_deadline = self.next_deadline();
            return step;
        };
        for (_, in_flight) in removed.in_flight {
            if let Some(entry) = self.queue.get_mut(&in_flight.height) {
                entry.record_request_failure(peer_key, in_flight.kind, false, true);
            }
            step.failures.push(ProofFailureEvent {
                peer: peer_key.addr(),
                height: in_flight.height,
                block_hash: in_flight.block_hash,
                reason: ProofFailureReason::MalformedReply,
            });
        }
        let _ = self
            .peers
            .record_penalty(peer_key, ProofFailureReason::MalformedReply, false, now);
        self.abandon_orphaned_partial_chunks(peer_key);
        step.disconnect_peers.push(peer_key.addr());
        step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
        step.next_deadline = self.next_deadline();
        self.assert_invariants();
        step
    }

    pub(crate) fn on_uproof(
        &mut self,
        peer: std::net::SocketAddr,
        reply: crate::protocol::UtreexoProofMessage,
        now: std::time::Instant,
    ) -> ClientStep {
        self.assert_invariants();
        let mut step = ClientStep::default();
        let peer_key = PeerKey::new(peer);
        let block_hash = reply.block_hash();
        let Some(in_flight) = self
            .peers
            .connected
            .get_mut(&peer_key)
            .and_then(|connected| connected.in_flight.remove(&block_hash))
        else {
            step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
            step.next_deadline = self.next_deadline();
            return step;
        };

        let height = in_flight.height;
        let part_limit = self.effective_part_payload_limit();
        let Some(entry) = self.queue.get_mut(&height) else {
            step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
            step.next_deadline = self.next_deadline();
            return step;
        };
        assert_eq!(entry.block.block_hash, block_hash);

        if matches!(entry.state, FetchState::AbandoningChunks { .. }) {
            entry.drain_abandoned_peer(peer_key);
            step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
            step.next_deadline = self.next_deadline();
            self.assert_invariants();
            return step;
        }

        let outcome = match in_flight.kind {
            RequestKind::Full => match handle_full_uproof(entry, peer_key, reply) {
                Ok(()) => ChunkOutcome::Applied,
                Err(reason) => ChunkOutcome::PeerFailure {
                    reason,
                    abandon_assembly: false,
                },
            },
            RequestKind::Targets => {
                match handle_targets_uproof(entry, peer_key, &in_flight.request, &reply, part_limit)
                {
                    Ok(()) => ChunkOutcome::Applied,
                    Err(reason) => ChunkOutcome::PeerFailure {
                        reason,
                        abandon_assembly: false,
                    },
                }
            }
            RequestKind::ProofHashes { chunk_index } => handle_chunk_uproof(
                entry,
                peer_key,
                &in_flight.request,
                &reply,
                ChunkKind::ProofHashes(chunk_index),
            ),
            RequestKind::LeafData { chunk_index } => handle_chunk_uproof(
                entry,
                peer_key,
                &in_flight.request,
                &reply,
                ChunkKind::LeafData(chunk_index),
            ),
        };

        let mut rotated = std::collections::BTreeSet::new();
        match outcome {
            ChunkOutcome::Applied => {
                self.drain_ready_blocks(now, &mut step, &mut rotated);
                if !rotated.contains(&peer_key) {
                    self.peers.mark_verified(peer_key);
                }
            }
            ChunkOutcome::PeerFailure {
                reason,
                abandon_assembly,
            } => {
                entry.record_request_failure(peer_key, in_flight.kind, false, abandon_assembly);
                let should_rotate = self.peers.record_penalty(peer_key, reason, false, now);
                if should_rotate {
                    rotated.insert(peer_key);
                }
                step.failures.push(ProofFailureEvent {
                    peer: peer_key.addr(),
                    height,
                    block_hash,
                    reason,
                });
            }
            ChunkOutcome::AmbiguousMismatch { reason } => {
                if let FetchState::PartialChunks(chunks) = &mut entry.state {
                    match in_flight.kind {
                        RequestKind::ProofHashes { chunk_index } => {
                            let chunk = &mut chunks.hash_chunks[chunk_index];
                            assert_eq!(chunk.status, ChunkStatus::InFlight(peer_key));
                            chunk.status = ChunkStatus::Pending;
                        }
                        RequestKind::LeafData { chunk_index } => {
                            let chunk = &mut chunks.leaf_chunks[chunk_index];
                            assert_eq!(chunk.status, ChunkStatus::InFlight(peer_key));
                            chunk.status = ChunkStatus::Pending;
                        }
                        RequestKind::Full | RequestKind::Targets => {
                            unreachable!("ambiguous mismatch only occurs on chunk replies");
                        }
                    }
                    entry.abandon_partial_chunks(true);
                } else {
                    unreachable!("ambiguous mismatch only occurs in PartialChunks state");
                }
                step.failures.push(ProofFailureEvent {
                    peer: peer_key.addr(),
                    height,
                    block_hash,
                    reason,
                });
            }
        }

        self.evict_rotated_peers(&rotated, &mut step);
        step.blocks_waiting_on_proof = self.blocks_waiting_on_proof();
        step.next_deadline = self.next_deadline();
        self.assert_invariants();
        step
    }

    fn drain_ready_blocks(
        &mut self,
        now: std::time::Instant,
        step: &mut ClientStep,
        rotated: &mut std::collections::BTreeSet<PeerKey>,
    ) {
        for _ in 0..IN_FLIGHT_BLOCKS_MAX {
            let height = self.next_connect_height;
            let Some(entry) = self.queue.get(&height) else {
                break;
            };
            if !entry.is_ready() {
                break;
            }
            let entry = self
                .queue
                .remove(&height)
                .expect("checked ready entry exists");
            let block_hash = entry.block.block_hash;
            let removed_height = self.queued_hashes.remove(&block_hash);
            assert_eq!(removed_height, Some(height));
            let FetchState::Ready {
                proof,
                contributors,
            } = entry.state
            else {
                unreachable!("checked entry is ready");
            };
            assert!(!contributors.is_empty());
            assert_eq!(entry.num_leaves_before, self.stump.num_leaves());
            match apply_block_proof(&mut self.stump, &proof, &entry.block) {
                Ok(()) => {
                    self.next_connect_height = self
                        .next_connect_height
                        .checked_add(1)
                        .expect("block height fits in u32");
                    step.connected_blocks.push(ConnectedProof {
                        height,
                        block_hash,
                        proof,
                    });
                }
                Err(_) => {
                    let mut failed_peers = entry.failed_peers;
                    let single_contributor = contributors.len() == 1;
                    for contributor in contributors {
                        if single_contributor {
                            failed_peers.insert(contributor);
                            if self.peers.record_penalty(
                                contributor,
                                ProofFailureReason::InvalidProof,
                                false,
                                now,
                            ) {
                                rotated.insert(contributor);
                            }
                        }
                        step.failures.push(ProofFailureEvent {
                            peer: contributor.addr(),
                            height,
                            block_hash,
                            reason: ProofFailureReason::InvalidProof,
                        });
                    }
                    let re_entry = BlockSyncEntry {
                        block: entry.block,
                        num_leaves_before: entry.num_leaves_before,
                        full_failed_peers: entry.full_failed_peers,
                        failed_peers,
                        isolate_single_peer: entry.isolate_single_peer || !single_contributor,
                        state: FetchState::NeedTargets { in_flight: None },
                    };
                    let prev = self.queue.insert(height, re_entry);
                    assert!(prev.is_none());
                    let prev_hash = self.queued_hashes.insert(block_hash, height);
                    assert!(prev_hash.is_none());
                    break;
                }
            }
        }
    }

    fn evict_rotated_peers(
        &mut self,
        rotated: &std::collections::BTreeSet<PeerKey>,
        step: &mut ClientStep,
    ) {
        for &peer_key in rotated {
            let Some(removed) = self.peers.connected.remove(&peer_key) else {
                continue;
            };
            let refuted = self.peers.is_refuted(peer_key);
            for (_, in_flight) in removed.in_flight {
                if let Some(entry) = self.queue.get_mut(&in_flight.height) {
                    if matches!(entry.state, FetchState::AbandoningChunks { .. }) {
                        entry.drain_abandoned_peer(peer_key);
                        continue;
                    }
                    entry.record_request_failure(peer_key, in_flight.kind, false, refuted);
                }
                step.failures.push(ProofFailureEvent {
                    peer: peer_key.addr(),
                    height: in_flight.height,
                    block_hash: in_flight.block_hash,
                    reason: ProofFailureReason::Disconnected,
                });
            }
            self.abandon_orphaned_partial_chunks(peer_key);
            step.disconnect_peers.push(peer_key.addr());
        }
    }
}

#[derive(Clone, Copy)]
enum ChunkKind {
    ProofHashes(usize),
    LeafData(usize),
}

enum ChunkOutcome {
    Applied,
    PeerFailure {
        reason: ProofFailureReason,
        abandon_assembly: bool,
    },
    AmbiguousMismatch {
        reason: ProofFailureReason,
    },
}

fn validate_targets_and_expected_hashes(
    targets: &[u64],
    expected_targets_count: usize,
    num_leaves_before: u64,
) -> Result<usize, ProofFailureReason> {
    if targets.len() != expected_targets_count {
        return Err(ProofFailureReason::MalformedReply);
    }
    let mut sorted = targets.to_vec();
    sorted.sort_unstable();
    crate::utreexo::expected_proof_hashes(num_leaves_before, &sorted)
        .map_err(|_| ProofFailureReason::InvalidProof)
}

fn handle_full_uproof(
    entry: &mut BlockSyncEntry,
    peer_key: PeerKey,
    reply: crate::protocol::UtreexoProofMessage,
) -> Result<(), ProofFailureReason> {
    assert!(matches!(
        entry.state,
        FetchState::Full { in_flight: Some(p) } if p == peer_key
    ));
    let expected_hashes = validate_targets_and_expected_hashes(
        reply.targets(),
        entry.block.spent_leaf_hashes.len(),
        entry.num_leaves_before,
    )?;
    if reply.proof_hashes().len() != expected_hashes {
        return Err(ProofFailureReason::InvalidProof);
    }
    let block_proof = crate::utreexo_bridge::BlockProof::new(
        reply.block_hash(),
        reply.targets().to_vec(),
        reply.proof_hashes().to_vec(),
        reply.leaf_data().to_vec(),
    )
    .map_err(|_| ProofFailureReason::MalformedReply)?;
    let mut contributors = std::collections::BTreeSet::new();
    contributors.insert(peer_key);
    entry.state = FetchState::Ready {
        proof: block_proof,
        contributors,
    };
    Ok(())
}

fn handle_targets_uproof(
    entry: &mut BlockSyncEntry,
    peer_key: PeerKey,
    request: &crate::protocol::GetUtreexoProof,
    reply: &crate::protocol::UtreexoProofMessage,
    part_payload_limit: usize,
) -> Result<(), ProofFailureReason> {
    assert!(matches!(
        entry.state,
        FetchState::NeedTargets { in_flight: Some(p) } if p == peer_key
    ));
    let total_proof_hashes = validate_targets_and_expected_hashes(
        reply.targets(),
        entry.block.spent_leaf_hashes.len(),
        entry.num_leaves_before,
    )?;
    let total_leaves = reply.targets().len();
    let mut assembler = crate::utreexo_bridge::PartialProofAssembler::new(
        entry.block.block_hash,
        total_proof_hashes,
        total_leaves,
    );
    assembler
        .apply(request, reply)
        .map_err(map_assembly_error)?;
    let mut contributors = std::collections::BTreeSet::new();
    contributors.insert(peer_key);

    let hash_chunks = build_chunk_ranges(
        total_proof_hashes,
        proof_hashes_per_part(part_payload_limit),
    );
    let leaf_chunks = build_chunk_ranges(total_leaves, leaf_data_per_part(part_payload_limit));
    if hash_chunks.is_empty() && leaf_chunks.is_empty() {
        let block_proof = assembler.finish().map_err(map_assembly_error)?;
        entry.state = FetchState::Ready {
            proof: block_proof,
            contributors,
        };
    } else {
        entry.state = FetchState::PartialChunks(Box::new(PartialChunksState {
            targets_peer: peer_key,
            contributors,
            assembler,
            hash_chunks,
            leaf_chunks,
        }));
    }
    Ok(())
}

fn handle_chunk_uproof(
    entry: &mut BlockSyncEntry,
    peer_key: PeerKey,
    request: &crate::protocol::GetUtreexoProof,
    reply: &crate::protocol::UtreexoProofMessage,
    kind: ChunkKind,
) -> ChunkOutcome {
    let FetchState::PartialChunks(chunks) = &mut entry.state else {
        unreachable!("chunk reply only arrives in PartialChunks state");
    };
    let is_targets_peer = peer_key == chunks.targets_peer;
    if let Err(error) = chunks.assembler.apply(request, reply) {
        let reason = map_assembly_error(error);
        let is_ambiguous = matches!(
            error,
            crate::utreexo_bridge::AssemblyError::ProofHashCountMismatch { .. }
                | crate::utreexo_bridge::AssemblyError::ConflictingProofHash { .. }
                | crate::utreexo_bridge::AssemblyError::ConflictingLeafData { .. }
        );
        if is_ambiguous && !is_targets_peer {
            return ChunkOutcome::AmbiguousMismatch { reason };
        }
        return ChunkOutcome::PeerFailure {
            reason,
            abandon_assembly: is_targets_peer,
        };
    }
    match kind {
        ChunkKind::ProofHashes(index) => {
            let chunk = &mut chunks.hash_chunks[index];
            assert_eq!(chunk.status, ChunkStatus::InFlight(peer_key));
            chunk.status = ChunkStatus::Done;
        }
        ChunkKind::LeafData(index) => {
            let chunk = &mut chunks.leaf_chunks[index];
            assert_eq!(chunk.status, ChunkStatus::InFlight(peer_key));
            chunk.status = ChunkStatus::Done;
        }
    }
    chunks.contributors.insert(peer_key);

    if chunks.all_done() {
        let placeholder = FetchState::NeedTargets { in_flight: None };
        let FetchState::PartialChunks(done_chunks) =
            std::mem::replace(&mut entry.state, placeholder)
        else {
            unreachable!("state was PartialChunks");
        };
        let block_proof = done_chunks
            .assembler
            .finish()
            .expect("all partial chunks validated and assembled");
        assert!(!done_chunks.contributors.is_empty());
        entry.state = FetchState::Ready {
            proof: block_proof,
            contributors: done_chunks.contributors,
        };
    }
    ChunkOutcome::Applied
}

fn map_assembly_error(error: crate::utreexo_bridge::AssemblyError) -> ProofFailureReason {
    match error {
        crate::utreexo_bridge::AssemblyError::ConflictingProofHash { .. }
        | crate::utreexo_bridge::AssemblyError::ConflictingLeafData { .. } => {
            ProofFailureReason::AssemblyConflict
        }
        crate::utreexo_bridge::AssemblyError::BlockHashMismatch
        | crate::utreexo_bridge::AssemblyError::UnexpectedTargets
        | crate::utreexo_bridge::AssemblyError::TargetsAlreadySet
        | crate::utreexo_bridge::AssemblyError::ProofHashCountMismatch { .. }
        | crate::utreexo_bridge::AssemblyError::LeafDataCountMismatch { .. }
        | crate::utreexo_bridge::AssemblyError::MissingTargets
        | crate::utreexo_bridge::AssemblyError::MissingProofHash { .. }
        | crate::utreexo_bridge::AssemblyError::MissingLeafData { .. }
        | crate::utreexo_bridge::AssemblyError::InvalidProof(_) => {
            ProofFailureReason::MalformedReply
        }
    }
}

fn apply_block_proof(
    stump: &mut crate::utreexo::Stump,
    block_proof: &crate::utreexo_bridge::BlockProof,
    block: &PendingBlock,
) -> Result<(), crate::utreexo::Error> {
    assert_eq!(block_proof.block_hash(), block.block_hash);
    if block_proof.targets().len() != block.spent_leaf_hashes.len() {
        return Err(crate::utreexo::Error::TargetHashCountMismatch {
            targets: block_proof.targets().len(),
            hashes: block.spent_leaf_hashes.len(),
        });
    }
    let mut pairs: Vec<(u64, crate::utreexo::Hash)> = block_proof
        .targets()
        .iter()
        .copied()
        .zip(block.spent_leaf_hashes.iter().copied())
        .collect();
    pairs.sort_unstable_by_key(|&(target, _)| target);
    let sorted_targets: Vec<u64> = pairs.iter().map(|&(target, _)| target).collect();
    let sorted_hashes: Vec<crate::utreexo::Hash> = pairs.iter().map(|&(_, hash)| hash).collect();
    let proof = crate::utreexo::Proof::new(sorted_targets, block_proof.proof_hashes().to_vec())?;
    stump.modify(&block.added_leaf_hashes, &sorted_hashes, &proof)
}

#[derive(Debug)]
enum V1PartialFrame {
    Header {
        bytes: [u8; crate::transport::MESSAGE_HEADER_SIZE],
        filled: usize,
    },
    Payload {
        header: crate::transport::MessageHeader,
        payload: Vec<u8>,
        filled: usize,
    },
}

impl V1PartialFrame {
    fn new() -> Self {
        Self::Header {
            bytes: [0u8; crate::transport::MESSAGE_HEADER_SIZE],
            filled: 0,
        }
    }

    fn missing(&mut self) -> (&mut [u8], &mut usize) {
        match self {
            Self::Header { bytes, filled } => (&mut bytes[*filled..], filled),
            Self::Payload {
                payload, filled, ..
            } => (&mut payload[*filled..], filled),
        }
    }

    fn cut(
        &mut self,
        network: crate::chainparams::Network,
    ) -> Result<Option<crate::transport::Message>, crate::transport::Error> {
        if let Self::Header {
            bytes,
            filled: crate::transport::MESSAGE_HEADER_SIZE,
        } = self
        {
            let header = crate::transport::decode_header(network, bytes)?;
            let payload = vec![0u8; header.payload_length()];
            *self = Self::Payload {
                header,
                payload,
                filled: 0,
            };
        }
        if let Self::Payload {
            header,
            payload,
            filled,
        } = self
            && *filled == payload.len()
        {
            let header = *header;
            let payload = std::mem::take(payload);
            *self = Self::new();
            let message = crate::transport::check_payload(header, payload)?;
            return Ok(Some(message));
        }
        Ok(None)
    }
}

enum ClientPeerFraming {
    V1 {
        network: crate::chainparams::Network,
        frame: V1PartialFrame,
    },
    V2(Box<crate::transport::V2Transport>),
}

impl ClientPeerFraming {
    fn from_bridge(framing: crate::utreexo_bridge::BridgeFraming) -> Self {
        match framing {
            crate::utreexo_bridge::BridgeFraming::V1 { network } => Self::V1 {
                network,
                frame: V1PartialFrame::new(),
            },
            crate::utreexo_bridge::BridgeFraming::V2(transport) => Self::V2(transport),
        }
    }

    fn encode(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        match self {
            Self::V1 { network, .. } => crate::transport::try_encode(*network, msg_type, payload),
            Self::V2(transport) => transport.try_encode(msg_type, payload),
        }
    }

    fn poll_read_message<S>(
        &mut self,
        stream: &mut S,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<
        Result<Option<crate::transport::Message>, crate::utreexo_bridge::ConnectionError>,
    >
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        match self {
            Self::V1 { network, frame } => {
                let network = *network;
                for _ in 0..POLL_READ_STEPS_MAX {
                    match frame.cut(network) {
                        Ok(Some(message)) => return std::task::Poll::Ready(Ok(Some(message))),
                        Ok(None) => {}
                        Err(error) => {
                            return std::task::Poll::Ready(Err(
                                crate::utreexo_bridge::ConnectionError::Transport(error),
                            ));
                        }
                    }
                    let (missing, filled) = frame.missing();
                    assert!(!missing.is_empty());
                    let mut read_buf = tokio::io::ReadBuf::new(missing);
                    match tokio::io::AsyncRead::poll_read(
                        std::pin::Pin::new(&mut *stream),
                        cx,
                        &mut read_buf,
                    ) {
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                        std::task::Poll::Ready(Err(error)) => {
                            return std::task::Poll::Ready(Err(
                                crate::utreexo_bridge::ConnectionError::Io(error),
                            ));
                        }
                        std::task::Poll::Ready(Ok(())) => {
                            let count = read_buf.filled().len();
                            if count == 0 {
                                return std::task::Poll::Ready(Ok(None));
                            }
                            *filled += count;
                        }
                    }
                }
                match frame.cut(network) {
                    Ok(Some(message)) => std::task::Poll::Ready(Ok(Some(message))),
                    Ok(None) => {
                        cx.waker().wake_by_ref();
                        std::task::Poll::Pending
                    }
                    Err(error) => std::task::Poll::Ready(Err(
                        crate::utreexo_bridge::ConnectionError::Transport(error),
                    )),
                }
            }
            Self::V2(transport) => {
                let mut raw = [0u8; V2_READ_BUF_LEN];
                for _ in 0..POLL_READ_STEPS_MAX {
                    match transport.next_message() {
                        Ok(Some(message)) => return std::task::Poll::Ready(Ok(Some(message))),
                        Ok(None) => {}
                        Err(error) => {
                            return std::task::Poll::Ready(Err(
                                crate::utreexo_bridge::ConnectionError::Transport(error),
                            ));
                        }
                    }
                    let want = transport.next_read_len().min(raw.len());
                    assert!(want > 0);
                    let mut read_buf = tokio::io::ReadBuf::new(&mut raw[..want]);
                    match tokio::io::AsyncRead::poll_read(
                        std::pin::Pin::new(&mut *stream),
                        cx,
                        &mut read_buf,
                    ) {
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                        std::task::Poll::Ready(Err(error)) => {
                            return std::task::Poll::Ready(Err(
                                crate::utreexo_bridge::ConnectionError::Io(error),
                            ));
                        }
                        std::task::Poll::Ready(Ok(())) => {
                            let count = read_buf.filled().len();
                            if count == 0 {
                                return std::task::Poll::Ready(Ok(None));
                            }
                            let mut slice = &raw[..count];
                            match transport.feed(&mut slice) {
                                Ok(Some(message)) => {
                                    assert!(slice.is_empty());
                                    return std::task::Poll::Ready(Ok(Some(message)));
                                }
                                Ok(None) => {
                                    assert!(slice.is_empty());
                                }
                                Err(error) => {
                                    return std::task::Poll::Ready(Err(
                                        crate::utreexo_bridge::ConnectionError::Transport(error),
                                    ));
                                }
                            }
                        }
                    }
                }
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
        }
    }

    #[cfg(test)]
    async fn read_message<S>(
        &mut self,
        stream: &mut S,
    ) -> Result<Option<crate::transport::Message>, crate::utreexo_bridge::ConnectionError>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        std::future::poll_fn(|cx| self.poll_read_message(stream, cx)).await
    }
}

pub(crate) struct PeerConnection<S> {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) services: crate::protocol::ServiceFlags,
    pub(crate) framing: crate::utreexo_bridge::BridgeFraming,
    pub(crate) stream: S,
}

#[derive(Debug)]
enum PeerIoEvent {
    Uproof {
        peer: std::net::SocketAddr,
        message: crate::protocol::UtreexoProofMessage,
    },
    NotFound {
        peer: std::net::SocketAddr,
        message: crate::protocol::NotFound,
    },
    Malformed {
        peer: std::net::SocketAddr,
    },
    Disconnected {
        peer: std::net::SocketAddr,
    },
    Timeout,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyncReport {
    pub(crate) connected_blocks: Vec<ConnectedProof>,
    pub(crate) failures: Vec<ProofFailureEvent>,
    pub(crate) max_blocks_waiting_on_proof: usize,
    pub(crate) disconnected_peers: Vec<std::net::SocketAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncError {
    Enqueue(EnqueueError),
    StalledNoPeers,
    StepLimitExceeded,
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::Enqueue(error) => write!(f, "{error}"),
            SyncError::StalledNoPeers => {
                write!(f, "utreexo proof sync stalled with no remaining peers")
            }
            SyncError::StepLimitExceeded => write!(f, "utreexo proof sync exceeded step limit"),
        }
    }
}

impl std::error::Error for SyncError {}

struct ActivePeerIo<S> {
    addr: std::net::SocketAddr,
    stream: S,
    framing: ClientPeerFraming,
    write_buf: Vec<u8>,
    write_offset: usize,
}

impl<S> ActivePeerIo<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    fn enqueue_request(&mut self, request: &crate::protocol::GetUtreexoProof) -> bool {
        let payload = request.to_bytes();
        let Some(frame) = self.framing.encode(crate::protocol::GETUPROOF, &payload) else {
            return false;
        };
        self.write_buf.extend_from_slice(&frame);
        true
    }

    fn poll_flush_writes(&mut self, cx: &mut std::task::Context<'_>) -> Result<(), ()> {
        while self.write_offset < self.write_buf.len() {
            match tokio::io::AsyncWrite::poll_write(
                std::pin::Pin::new(&mut self.stream),
                cx,
                &self.write_buf[self.write_offset..],
            ) {
                std::task::Poll::Pending => return Ok(()),
                std::task::Poll::Ready(Ok(0)) => return Err(()),
                std::task::Poll::Ready(Ok(count)) => {
                    self.write_offset += count;
                    assert!(self.write_offset <= self.write_buf.len());
                }
                std::task::Poll::Ready(Err(_)) => return Err(()),
            }
        }
        self.write_buf.clear();
        self.write_offset = 0;
        match tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.stream), cx) {
            std::task::Poll::Pending | std::task::Poll::Ready(Ok(())) => Ok(()),
            std::task::Poll::Ready(Err(_)) => Err(()),
        }
    }

    fn poll_io(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<PeerIoEvent> {
        for _ in 0..POLL_IGNORED_MESSAGES_MAX {
            match self.framing.poll_read_message(&mut self.stream, cx) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Ok(Some(message))) => {
                    let msg_type = message.msg_type();
                    if msg_type == crate::protocol::UPROOF {
                        return match crate::protocol::UtreexoProofMessage::from_bytes(
                            message.payload(),
                        ) {
                            Ok(uproof) => std::task::Poll::Ready(PeerIoEvent::Uproof {
                                peer: self.addr,
                                message: uproof,
                            }),
                            Err(_) => {
                                std::task::Poll::Ready(PeerIoEvent::Malformed { peer: self.addr })
                            }
                        };
                    }
                    if msg_type == crate::protocol::NOTFOUND {
                        return match crate::protocol::NotFound::from_bytes(message.payload()) {
                            Ok(not_found) => std::task::Poll::Ready(PeerIoEvent::NotFound {
                                peer: self.addr,
                                message: not_found,
                            }),
                            Err(_) => {
                                std::task::Poll::Ready(PeerIoEvent::Malformed { peer: self.addr })
                            }
                        };
                    }
                }
                std::task::Poll::Ready(Ok(None)) | std::task::Poll::Ready(Err(_)) => {
                    return std::task::Poll::Ready(PeerIoEvent::Disconnected { peer: self.addr });
                }
            }
        }
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

pub(crate) async fn sync_blocks_over_network<S>(
    client: &mut UtreexoClient,
    peers: Vec<PeerConnection<S>>,
    blocks: Vec<PendingBlock>,
    metrics: Option<&crate::metrics::Metrics>,
    mut on_failure: impl FnMut(&ProofFailureEvent),
) -> Result<SyncReport, SyncError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut active_peers: std::collections::BTreeMap<PeerKey, ActivePeerIo<S>> =
        std::collections::BTreeMap::new();

    let now = std::time::Instant::now();
    for conn in peers {
        let wire = conn.framing.wire_version();
        if client.add_peer(conn.addr, conn.services, wire, now).is_ok() {
            active_peers.insert(
                PeerKey::new(conn.addr),
                ActivePeerIo {
                    addr: conn.addr,
                    stream: conn.stream,
                    framing: ClientPeerFraming::from_bridge(conn.framing),
                    write_buf: Vec::new(),
                    write_offset: 0,
                },
            );
        }
    }

    let mut remaining_blocks = std::collections::VecDeque::from(blocks);
    let mut report = SyncReport {
        connected_blocks: Vec::new(),
        failures: Vec::new(),
        max_blocks_waiting_on_proof: 0,
        disconnected_peers: Vec::new(),
    };

    let mut poll_start = 0usize;
    for _ in 0..SYNC_ITERATIONS_MAX {
        while client.queued_blocks_len() < IN_FLIGHT_BLOCKS_MAX {
            let Some(next_block) = remaining_blocks.pop_front() else {
                break;
            };
            client
                .enqueue_block(next_block)
                .map_err(SyncError::Enqueue)?;
        }

        let waiting = client.blocks_waiting_on_proof();
        report.max_blocks_waiting_on_proof = report.max_blocks_waiting_on_proof.max(waiting);
        if let Some(metrics) = metrics {
            metrics.set_utreexo_blocks_waiting_proof(waiting);
        }

        if remaining_blocks.is_empty() && client.queued_blocks_len() == 0 {
            if let Some(metrics) = metrics {
                metrics.set_utreexo_blocks_waiting_proof(0);
            }
            return Ok(report);
        }

        let now = std::time::Instant::now();
        let outbound = client.next_requests(now);
        let mut dropped_on_send = false;
        for req in outbound {
            let key = PeerKey::new(req.peer);
            let queued = active_peers
                .get_mut(&key)
                .is_some_and(|peer_io| peer_io.enqueue_request(&req.request));
            if !queued {
                dropped_on_send = true;
                active_peers.remove(&key);
                let step = client.remove_peer(req.peer, std::time::Instant::now());
                record_step(
                    step,
                    &mut report,
                    &mut active_peers,
                    metrics,
                    &mut on_failure,
                );
            }
        }
        if dropped_on_send {
            continue;
        }

        let Some(deadline) = client.next_deadline() else {
            return Err(SyncError::StalledNoPeers);
        };

        let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline));
        let mut sleep = std::pin::pin!(sleep);
        let event = std::future::poll_fn(|cx| {
            for peer_io in active_peers.values_mut() {
                if peer_io.poll_flush_writes(cx).is_err() {
                    return std::task::Poll::Ready(PeerIoEvent::Disconnected {
                        peer: peer_io.addr,
                    });
                }
            }
            if sleep.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(PeerIoEvent::Timeout);
            }
            if !active_peers.is_empty() {
                let start = poll_start % active_peers.len();
                for peer_io in active_peers.values_mut().skip(start) {
                    if let std::task::Poll::Ready(event) = peer_io.poll_io(cx) {
                        return std::task::Poll::Ready(event);
                    }
                }
                for peer_io in active_peers.values_mut().take(start) {
                    if let std::task::Poll::Ready(event) = peer_io.poll_io(cx) {
                        return std::task::Poll::Ready(event);
                    }
                }
            }
            std::task::Poll::Pending
        })
        .await;
        poll_start = poll_start.wrapping_add(1);

        let now = std::time::Instant::now();
        let step = match event {
            PeerIoEvent::Uproof { peer, message } => client.on_uproof(peer, message, now),
            PeerIoEvent::NotFound { peer, message } => client.on_notfound(peer, &message, now),
            PeerIoEvent::Malformed { peer } => {
                active_peers.remove(&PeerKey::new(peer));
                client.on_malformed_reply(peer, now)
            }
            PeerIoEvent::Disconnected { peer } => {
                active_peers.remove(&PeerKey::new(peer));
                client.remove_peer(peer, now)
            }
            PeerIoEvent::Timeout => client.on_timeout(now.max(deadline)),
        };
        record_step(
            step,
            &mut report,
            &mut active_peers,
            metrics,
            &mut on_failure,
        );
    }

    Err(SyncError::StepLimitExceeded)
}

fn record_step<S>(
    step: ClientStep,
    report: &mut SyncReport,
    active_peers: &mut std::collections::BTreeMap<PeerKey, ActivePeerIo<S>>,
    metrics: Option<&crate::metrics::Metrics>,
    on_failure: &mut impl FnMut(&ProofFailureEvent),
) {
    report.max_blocks_waiting_on_proof = report
        .max_blocks_waiting_on_proof
        .max(step.blocks_waiting_on_proof);
    if let Some(metrics) = metrics {
        metrics.set_utreexo_blocks_waiting_proof(step.blocks_waiting_on_proof);
    }
    report.connected_blocks.extend(step.connected_blocks);
    for failure in step.failures {
        on_failure(&failure);
        report.failures.push(failure);
    }
    for peer in step.disconnect_peers {
        active_peers.remove(&PeerKey::new(peer));
        report.disconnected_peers.push(peer);
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    const BLOCK_978273_HEIGHT: u32 = 978_273;
    const BLOCK_978274_HEIGHT: u32 = 978_274;
    const BLOCK_978275_HEIGHT: u32 = 978_275;

    const BLOCK_978273_HASH: &str =
        "0000000000000000000000000000000000000000000000000000000000978273";
    const BLOCK_978274_HASH: &str =
        "00000000000000000000f47d182334a5c882f7dbc22feb343d718d8a8a225cc9";
    const BLOCK_978275_HASH: &str =
        "0000000000000000000000000000000000000000000000000000000000978275";

    const BLOCK_978274_TARGETS_COUNT: usize = 12_827;
    const BLOCK_978274_PROOF_HASHES_COUNT: usize = 116_241;
    const BLOCK_978274_UPROOF_PAYLOAD_LEN: usize = 4_016_584;

    fn utreexo_services() -> crate::protocol::ServiceFlags {
        crate::protocol::ServiceFlags::from_bits(
            crate::protocol::ServiceFlags::NETWORK_WITNESS.bits()
                | crate::protocol::ServiceFlags::UTREEXO.bits(),
        )
    }

    fn deterministic_hash(tag: u8, value: u64) -> crate::utreexo::Hash {
        let mut preimage = [0u8; 9];
        preimage[0] = tag;
        preimage[1..].copy_from_slice(&value.to_le_bytes());
        crate::utreexo::sha512_256(&preimage)
    }

    fn block_hash(index: u32) -> bitcoin_hashes::sha256d::Hash {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&index.to_le_bytes());
        bytes[31] = 0x11;
        bitcoin_hashes::sha256d::Hash::from_byte_array(bytes)
    }

    fn peer_addr(octet: u8, port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::from(([198, 51, 100, octet], port))
    }

    fn count_proof_hashes_for_full_tree(rows: u8, sorted_targets: &[u64]) -> usize {
        let mut count = 0usize;
        let mut current: Vec<u64> = sorted_targets.to_vec();
        for _row in 0..rows {
            let mut next = Vec::with_capacity(current.len());
            let mut iter = current.into_iter().peekable();
            while let Some(pos) = iter.next() {
                if (pos & 1) == 0 && iter.peek().copied() == Some(pos + 1) {
                    let _ = iter.next();
                } else {
                    count += 1;
                }
                next.push((pos >> 1) + (1u64 << rows));
            }
            current = next;
        }
        assert_eq!(current.len(), 1);
        count
    }

    fn build_targets_with_exact_hash_count(
        rows: u8,
        targets_count: usize,
        desired_hashes: usize,
    ) -> Vec<u64> {
        let base_a = 1u64 << 20;
        let base_b = 1u64 << 30;
        let make_targets = |split: usize| -> Vec<u64> {
            let mut targets = Vec::with_capacity(targets_count);
            for index in 0..(targets_count - split) {
                targets.push(base_a + (index as u64) * 512);
            }
            for index in 0..split {
                targets.push(base_b + (index as u64) * 1024);
            }
            targets
        };
        let mut low = 0usize;
        let mut high = targets_count;
        while low < high {
            let mid = low + (high - low) / 2;
            let hashes = count_proof_hashes_for_full_tree(rows, &make_targets(mid));
            if hashes < desired_hashes {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        let mut targets = make_targets(low);
        let mut hashes = count_proof_hashes_for_full_tree(rows, &targets);
        let mut pair_index = 0usize;
        while hashes > desired_hashes {
            let excess = hashes - desired_hashes;
            let shift = if excess >= 9 {
                0u32
            } else {
                u32::try_from(9 - excess).unwrap()
            };
            let pos = targets[pair_index];
            targets[pair_index + 1] = pos + (1u64 << shift);
            hashes = count_proof_hashes_for_full_tree(rows, &targets);
            pair_index += 2;
        }
        assert_eq!(hashes, desired_hashes);
        targets
    }

    fn synthesize_subtree_root_and_proof_hashes(
        subtree_rows: u8,
        forest_rows: u8,
        sorted_targets: &[u64],
        sorted_target_hashes: &[crate::utreexo::Hash],
    ) -> (crate::utreexo::Hash, Vec<crate::utreexo::Hash>) {
        assert_eq!(sorted_targets.len(), sorted_target_hashes.len());
        assert!(subtree_rows <= forest_rows);
        let mut proof_hashes = Vec::new();
        let mut current: Vec<(u64, crate::utreexo::Hash)> = sorted_targets
            .iter()
            .copied()
            .zip(sorted_target_hashes.iter().copied())
            .collect();
        let mut root_hash = None;
        for row in 0..=subtree_rows {
            let mut next = Vec::with_capacity(current.len());
            let mut iter = current.into_iter().peekable();
            while let Some((pos, hash)) = iter.next() {
                if row == subtree_rows {
                    root_hash = Some(hash);
                } else if (pos & 1) == 0
                    && iter
                        .peek()
                        .is_some_and(|&(next_pos, _)| next_pos == pos + 1)
                {
                    let (_, right_hash) = iter.next().unwrap();
                    next.push((
                        crate::utreexo::parent_pos(pos, forest_rows),
                        crate::utreexo::parent_hash(hash, right_hash),
                    ));
                } else {
                    let sibling_pos = pos ^ 1;
                    let sibling_hash = deterministic_hash(0x53, sibling_pos);
                    proof_hashes.push(sibling_hash);
                    let combined = if (pos & 1) == 0 {
                        crate::utreexo::parent_hash(hash, sibling_hash)
                    } else {
                        crate::utreexo::parent_hash(sibling_hash, hash)
                    };
                    next.push((crate::utreexo::parent_pos(pos, forest_rows), combined));
                }
            }
            current = next;
        }
        assert!(current.is_empty());
        (root_hash.expect("root computed"), proof_hashes)
    }

    fn build_978273_to_978275_chain() -> (
        crate::utreexo::Stump,
        crate::utreexo::Stump,
        Vec<super::PendingBlock>,
        crate::utreexo_bridge::ProofStore,
    ) {
        let hash_273 = crate::fixtures::hash_from_display_hex(BLOCK_978273_HASH);
        let hash_274 = crate::fixtures::hash_from_display_hex(BLOCK_978274_HASH);
        let hash_275 = crate::fixtures::hash_from_display_hex(BLOCK_978275_HASH);

        let subtree_rows = 32u8;
        let initial_num_leaves = (1u64 << 32) + 4;
        let forest_rows = crate::utreexo::forest_rows(initial_num_leaves);
        assert_eq!(forest_rows, 33);

        let sorted_targets_274 = build_targets_with_exact_hash_count(
            subtree_rows,
            BLOCK_978274_TARGETS_COUNT,
            BLOCK_978274_PROOF_HASHES_COUNT,
        );
        let sorted_leaf_hashes_274: Vec<crate::utreexo::Hash> = sorted_targets_274
            .iter()
            .map(|&pos| deterministic_hash(0x4c, pos))
            .collect();
        let (big_root, proof_hashes_274) = synthesize_subtree_root_and_proof_hashes(
            subtree_rows,
            forest_rows,
            &sorted_targets_274,
            &sorted_leaf_hashes_274,
        );
        assert_eq!(proof_hashes_274.len(), BLOCK_978274_PROOF_HASHES_COUNT);

        let small_leaves = [
            deterministic_hash(0x61, 0),
            deterministic_hash(0x61, 1),
            deterministic_hash(0x61, 2),
            deterministic_hash(0x61, 3),
        ];
        let small_left = crate::utreexo::parent_hash(small_leaves[0], small_leaves[1]);
        let small_right = crate::utreexo::parent_hash(small_leaves[2], small_leaves[3]);
        let small_root = crate::utreexo::parent_hash(small_left, small_right);

        let initial_stump = crate::utreexo::Stump::from_parts(
            vec![Some(big_root), Some(small_root)],
            initial_num_leaves,
        )
        .unwrap();

        let base_small = 1u64 << 32;
        let targets_273 = vec![base_small, base_small + 2];
        let spent_273 = vec![small_leaves[0], small_leaves[2]];
        let proof_hashes_273 = vec![small_leaves[1], small_leaves[3]];
        let leaves_273 = vec![
            crate::protocol::CompactLeafData::new(
                BLOCK_978273_HEIGHT - 1,
                false,
                crate::transaction::Amount::from_satoshis(50_000).unwrap(),
                crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
            ),
            crate::protocol::CompactLeafData::new(
                BLOCK_978273_HEIGHT - 1,
                false,
                crate::transaction::Amount::from_satoshis(60_000).unwrap(),
                crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
            ),
        ];
        let proof_273 = crate::utreexo_bridge::BlockProof::new(
            hash_273,
            targets_273,
            proof_hashes_273,
            leaves_273,
        )
        .unwrap();
        let adds_273 = vec![
            deterministic_hash(0x71, 0),
            deterministic_hash(0x71, 1),
            deterministic_hash(0x71, 2),
            deterministic_hash(0x71, 3),
        ];
        let pending_273 =
            super::PendingBlock::new(BLOCK_978273_HEIGHT, hash_273, spent_273, adds_273);

        let mut leaf_data_274 = Vec::with_capacity(BLOCK_978274_TARGETS_COUNT);
        for index in 0..BLOCK_978274_TARGETS_COUNT {
            let script = if index < 1_883 {
                crate::protocol::CompactScriptPubKey::other(vec![0x51; 34]).unwrap()
            } else if index == 1_883 {
                crate::protocol::CompactScriptPubKey::other(vec![0x51; 37]).unwrap()
            } else {
                crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash
            };
            leaf_data_274.push(crate::protocol::CompactLeafData::new(
                BLOCK_978274_HEIGHT - 1 - u32::try_from(index % 1000).unwrap(),
                index == 0,
                crate::transaction::Amount::from_satoshis(10_000 + i64::try_from(index).unwrap())
                    .unwrap(),
                script,
            ));
        }
        let mut targets_274 = sorted_targets_274;
        let mut spent_274 = sorted_leaf_hashes_274;
        targets_274.swap(0, 17);
        spent_274.swap(0, 17);
        let proof_274 = crate::utreexo_bridge::BlockProof::new(
            hash_274,
            targets_274,
            proof_hashes_274,
            leaf_data_274,
        )
        .unwrap();
        assert_eq!(
            proof_274.full_encoded_size(),
            BLOCK_978274_UPROOF_PAYLOAD_LEN
        );
        assert!(proof_274.full_encoded_size() > crate::transport::PAYLOAD_LENGTH_MAX as usize);

        let adds_274 = vec![
            deterministic_hash(0x81, 0),
            deterministic_hash(0x81, 1),
            deterministic_hash(0x81, 2),
            deterministic_hash(0x81, 3),
        ];
        let pending_274 =
            super::PendingBlock::new(BLOCK_978274_HEIGHT, hash_274, spent_274, adds_274.clone());

        let base_275 = initial_num_leaves + 4;
        let targets_275 = vec![base_275, base_275 + 2];
        let spent_275 = vec![adds_274[0], adds_274[2]];
        let proof_hashes_275 = vec![adds_274[1], adds_274[3]];
        let leaves_275 = vec![
            crate::protocol::CompactLeafData::new(
                BLOCK_978274_HEIGHT,
                false,
                crate::transaction::Amount::from_satoshis(70_000).unwrap(),
                crate::protocol::CompactScriptPubKey::PubKeyHash,
            ),
            crate::protocol::CompactLeafData::new(
                BLOCK_978274_HEIGHT,
                false,
                crate::transaction::Amount::from_satoshis(80_000).unwrap(),
                crate::protocol::CompactScriptPubKey::ScriptHash,
            ),
        ];
        let proof_275 = crate::utreexo_bridge::BlockProof::new(
            hash_275,
            targets_275,
            proof_hashes_275,
            leaves_275,
        )
        .unwrap();
        let adds_275 = vec![deterministic_hash(0x91, 0), deterministic_hash(0x91, 1)];
        let pending_275 =
            super::PendingBlock::new(BLOCK_978275_HEIGHT, hash_275, spent_275, adds_275);

        let mut expected_stump = initial_stump.clone();
        super::apply_block_proof(&mut expected_stump, &proof_273, &pending_273).unwrap();
        super::apply_block_proof(&mut expected_stump, &proof_274, &pending_274).unwrap();
        super::apply_block_proof(&mut expected_stump, &proof_275, &pending_275).unwrap();

        let mut store = crate::utreexo_bridge::ProofStore::new();
        store.insert(BLOCK_978273_HEIGHT, proof_273);
        store.insert(BLOCK_978274_HEIGHT, proof_274);
        store.insert(BLOCK_978275_HEIGHT, proof_275);
        store.set_bridge_tip(Some(BLOCK_978275_HEIGHT));

        (
            initial_stump,
            expected_stump,
            vec![pending_273, pending_274, pending_275],
            store,
        )
    }

    fn build_small_chain(
        count: u32,
    ) -> (
        crate::utreexo::Stump,
        crate::utreexo::Stump,
        Vec<super::PendingBlock>,
        crate::utreexo_bridge::ProofStore,
    ) {
        let mut forest = crate::utreexo::Forest::new();
        let seed_leaves: Vec<crate::utreexo::Hash> =
            (0u64..16).map(|i| deterministic_hash(0x01, i)).collect();
        forest.add(&seed_leaves).unwrap();
        let initial_stump = forest.stump();

        let mut blocks = Vec::new();
        let mut store = crate::utreexo_bridge::ProofStore::new();
        for step in 1..=count {
            let live = forest.live_leaves();
            let chosen = [live[0], live[2], live[5], live[7]];
            let targets: Vec<u64> = chosen.iter().map(|&(pos, _)| pos).collect();
            let spent_hashes: Vec<crate::utreexo::Hash> =
                chosen.iter().map(|&(_, hash)| hash).collect();
            let proof = forest.prove(&targets).unwrap();
            let leaves: Vec<crate::protocol::CompactLeafData> = (0..chosen.len())
                .map(|idx| {
                    crate::protocol::CompactLeafData::new(
                        step,
                        idx == 0,
                        crate::transaction::Amount::from_satoshis(10_000 + idx as i64).unwrap(),
                        crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
                    )
                })
                .collect();
            let hash = block_hash(step);
            let block_proof = crate::utreexo_bridge::BlockProof::new(
                hash,
                targets.clone(),
                proof.hashes().to_vec(),
                leaves,
            )
            .unwrap();
            let added: Vec<crate::utreexo::Hash> = (0u64..4)
                .map(|j| deterministic_hash(0x20 + u8::try_from(step).unwrap(), j))
                .collect();
            forest.modify(&added, &targets).unwrap();
            store.insert(step, block_proof);
            blocks.push(super::PendingBlock::new(step, hash, spent_hashes, added));
        }
        store.set_bridge_tip(Some(count));
        (initial_stump, forest.stump(), blocks, store)
    }

    async fn serve_drop_over_limit_v1_bridge(
        mut stream: tokio::net::TcpStream,
        network: crate::chainparams::Network,
        store: crate::utreexo_bridge::ProofStore,
        drop_limit: usize,
        dropped_hashes: std::sync::Arc<std::sync::Mutex<Vec<bitcoin_hashes::sha256d::Hash>>>,
    ) {
        let mut framing = super::ClientPeerFraming::V1 {
            network,
            frame: super::V1PartialFrame::new(),
        };
        while let Ok(Some(message)) = framing.read_message(&mut stream).await {
            if message.msg_type() != crate::protocol::GETUPROOF {
                continue;
            }
            let request = crate::protocol::GetUtreexoProof::from_bytes(message.payload()).unwrap();
            let Some(proof) =
                crate::utreexo_bridge::ProofLookup::lookup_proof(&store, &request.block_hash())
            else {
                let not_found = crate::protocol::NotFound::utreexo_proof(request.block_hash());
                let mut payload = Vec::new();
                crate::serialize::Encode::encode(&not_found, &mut payload);
                let frame = crate::transport::encode(network, crate::protocol::NOTFOUND, &payload);
                if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                    break;
                }
                continue;
            };
            if proof.selected_encoded_size(&request) > drop_limit {
                dropped_hashes.lock().unwrap().push(request.block_hash());
                drop(stream);
                return;
            }
            let reply = proof.select(&request);
            let frame =
                crate::transport::encode(network, crate::protocol::UPROOF, &reply.to_bytes());
            if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                break;
            }
        }
    }

    fn test_key_pair(sk_seed: u8, ent_seed: u8) -> crate::bip324::KeyPair {
        let mut sk_bytes = [sk_seed; crate::bip324::KEY_LEN];
        sk_bytes[0] = (sk_seed & 0x7f) | 1;
        let sk = secp256k1::SecretKey::from_secret_bytes(sk_bytes).unwrap();
        crate::bip324::KeyPair::new(sk, [ent_seed; crate::bip324::KEY_LEN])
    }

    fn v2_utreexo_pair(
        network: crate::chainparams::Network,
    ) -> (crate::transport::V2Transport, crate::transport::V2Transport) {
        let init_kp = test_key_pair(0x51, 0x52);
        let resp_kp = test_key_pair(0x53, 0x54);
        let init_pub = init_kp.pubkey();
        let resp_pub = resp_kp.pubkey();
        let client = crate::transport::V2Transport::with_utreexo(init_kp.derive_cipher(
            &resp_pub,
            network,
            crate::bip324::Role::Initiator,
        ));
        let server = crate::transport::V2Transport::with_utreexo(resp_kp.derive_cipher(
            &init_pub,
            network,
            crate::bip324::Role::Responder,
        ));
        (client, server)
    }

    #[test]
    fn sync_completes_past_block_978274_with_castor_4mb_drop_bridge_and_partial_bridge() {
        let (initial_stump, expected_stump, blocks, store) = build_978273_to_978275_chain();
        let network = crate::chainparams::Network::Mainnet;
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let castor_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let castor_addr = castor_listener.local_addr().unwrap();
            let partial_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let partial_addr = partial_listener.local_addr().unwrap();

            let dropped_hashes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let dropped_hashes_server = dropped_hashes.clone();
            let castor_store = store.clone();
            let castor_task = tokio::spawn(async move {
                let (stream, _) = castor_listener.accept().await.unwrap();
                serve_drop_over_limit_v1_bridge(
                    stream,
                    network,
                    castor_store,
                    crate::transport::PAYLOAD_LENGTH_MAX as usize,
                    dropped_hashes_server,
                )
                .await;
            });

            let partial_store = store.clone();
            let partial_task = tokio::spawn(async move {
                let (stream, _) = partial_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &partial_store,
                )
                .await
            });

            let castor_stream = tokio::net::TcpStream::connect(castor_addr).await.unwrap();
            let partial_stream = tokio::net::TcpStream::connect(partial_addr).await.unwrap();

            let mut client = super::UtreexoClient::new(
                initial_stump,
                BLOCK_978273_HEIGHT,
                super::UtreexoClientConfig::default(),
            );
            let mut log_lines = Vec::new();
            let report = super::sync_blocks_over_network(
                &mut client,
                vec![
                    super::PeerConnection {
                        addr: castor_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: castor_stream,
                    },
                    super::PeerConnection {
                        addr: partial_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: partial_stream,
                    },
                ],
                blocks,
                Some(&metrics),
                |failure| {
                    let mut buf = Vec::new();
                    failure.as_log_event().write(&mut buf).unwrap();
                    log_lines.push(String::from_utf8(buf).unwrap());
                },
            )
            .await
            .unwrap();

            assert_eq!(report.connected_blocks.len(), 3);
            assert_eq!(report.connected_blocks[0].height, BLOCK_978273_HEIGHT);
            assert_eq!(report.connected_blocks[1].height, BLOCK_978274_HEIGHT);
            assert_eq!(report.connected_blocks[2].height, BLOCK_978275_HEIGHT);
            assert_eq!(client.stump(), &expected_stump);
            assert_eq!(client.next_connect_height(), BLOCK_978275_HEIGHT + 1);
            assert_eq!(client.blocks_waiting_on_proof(), 0);
            assert!(report.max_blocks_waiting_on_proof >= 1);

            let hash_274 = crate::fixtures::hash_from_display_hex(BLOCK_978274_HASH);
            assert_eq!(
                report
                    .failures
                    .iter()
                    .filter(|f| f.height == BLOCK_978274_HEIGHT && f.block_hash == hash_274)
                    .count(),
                1
            );
            assert!(
                !dropped_hashes.lock().unwrap().is_empty()
                    || report.failures.iter().any(|f| {
                        f.height == BLOCK_978274_HEIGHT
                            && (f.reason == super::ProofFailureReason::Disconnected
                                || f.reason == super::ProofFailureReason::NotFound)
                    })
            );
            assert!(log_lines.iter().any(|line| {
                line.contains("level=warn event=proof_failed")
                    && line.contains("height=978274")
                    && line.contains(BLOCK_978274_HASH)
                    && (line.contains("reason=disconnected") || line.contains("reason=notfound"))
            }));

            castor_task.await.unwrap();
            partial_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn castor_drop_on_verified_peer_records_failure_and_partial_bridge_completes_block_978274() {
        let (initial_stump, expected_stump, mut blocks, store) = build_978273_to_978275_chain();
        let network = crate::chainparams::Network::Mainnet;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let castor_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let castor_addr = castor_listener.local_addr().unwrap();
            let partial_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let partial_addr = partial_listener.local_addr().unwrap();

            let dropped_hashes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let dropped_hashes_server = dropped_hashes.clone();
            let castor_store = store.clone();
            let castor_task = tokio::spawn(async move {
                let (stream, _) = castor_listener.accept().await.unwrap();
                serve_drop_over_limit_v1_bridge(
                    stream,
                    network,
                    castor_store,
                    crate::transport::PAYLOAD_LENGTH_MAX as usize,
                    dropped_hashes_server,
                )
                .await;
            });

            let partial_store = store.clone();
            let partial_task = tokio::spawn(async move {
                let (stream, _) = partial_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &partial_store,
                )
                .await
            });

            let castor_stream = tokio::net::TcpStream::connect(castor_addr).await.unwrap();
            let partial_stream = tokio::net::TcpStream::connect(partial_addr).await.unwrap();

            let mut client = super::UtreexoClient::new(
                initial_stump,
                BLOCK_978273_HEIGHT,
                super::UtreexoClientConfig {
                    in_flight_per_peer_max: 1,
                    ..super::UtreexoClientConfig::default()
                },
            );
            let now = std::time::Instant::now();
            client
                .add_peer(
                    castor_addr,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();

            let mut castor_framing = super::ClientPeerFraming::V1 {
                network,
                frame: super::V1PartialFrame::new(),
            };
            let mut castor_stream = castor_stream;
            let block_273 = blocks.remove(0);
            client.enqueue_block(block_273).unwrap();
            let reqs = client.next_requests(now);
            assert_eq!(reqs.len(), 1);
            assert_eq!(reqs[0].peer, castor_addr);
            let frame = castor_framing
                .encode(crate::protocol::GETUPROOF, &reqs[0].request.to_bytes())
                .unwrap();
            castor_stream.write_all(&frame).await.unwrap();
            castor_stream.flush().await.unwrap();
            let msg = castor_framing
                .read_message(&mut castor_stream)
                .await
                .unwrap()
                .unwrap();
            let uproof = crate::protocol::UtreexoProofMessage::from_bytes(msg.payload()).unwrap();
            let step = client.on_uproof(castor_addr, uproof, now);
            assert_eq!(step.connected_blocks.len(), 1);
            assert_eq!(
                client.peer_claim(castor_addr),
                Some(super::ServiceClaim::Verified)
            );

            client.remove_peer(castor_addr, now);
            let castor_stream_reconnected = castor_stream;
            let report = super::sync_blocks_over_network(
                &mut client,
                vec![
                    super::PeerConnection {
                        addr: castor_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: castor_stream_reconnected,
                    },
                    super::PeerConnection {
                        addr: partial_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: partial_stream,
                    },
                ],
                blocks,
                None,
                |_| {},
            )
            .await
            .unwrap();

            let hash_274 = crate::fixtures::hash_from_display_hex(BLOCK_978274_HASH);
            assert_eq!(dropped_hashes.lock().unwrap().as_slice(), &[hash_274]);
            assert!(report.failures.iter().any(|f| {
                f.peer == castor_addr
                    && f.height == BLOCK_978274_HEIGHT
                    && f.reason == super::ProofFailureReason::Disconnected
            }));
            assert_eq!(client.peer_failure_score(castor_addr), Some(1));
            assert_eq!(client.stump(), &expected_stump);
            assert_eq!(report.connected_blocks.len(), 2);
            assert_eq!(report.connected_blocks[0].height, BLOCK_978274_HEIGHT);
            assert_eq!(report.connected_blocks[1].height, BLOCK_978275_HEIGHT);

            castor_task.await.unwrap();
            partial_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn proactive_partial_fetches_block_978274_without_sending_full_request() {
        let (initial_stump, expected_stump, mut blocks, store) = build_978273_to_978275_chain();
        let num_leaves_before_274 =
            initial_stump.num_leaves() + blocks[0].added_leaf_hashes.len() as u64;
        blocks[1] = blocks[1]
            .clone()
            .with_proactive_estimate(num_leaves_before_274);
        assert!(blocks[1].estimated_proof_bytes.unwrap() > super::PART_PAYLOAD_LIMIT_DEFAULT);

        let network = crate::chainparams::Network::Mainnet;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let seen_masks = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen_masks_server = seen_masks.clone();
            let hash_274 = crate::fixtures::hash_from_display_hex(BLOCK_978274_HASH);

            let server_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut framing = super::ClientPeerFraming::V1 {
                    network,
                    frame: super::V1PartialFrame::new(),
                };
                while let Ok(Some(message)) = framing.read_message(&mut stream).await {
                    if message.msg_type() != crate::protocol::GETUPROOF {
                        continue;
                    }
                    let req =
                        crate::protocol::GetUtreexoProof::from_bytes(message.payload()).unwrap();
                    if req.block_hash() == hash_274 {
                        seen_masks_server.lock().unwrap().push(req.request_mask());
                    }
                    let reply = crate::utreexo_bridge::serve_getuproof(
                        &store,
                        crate::transport::WireVersion::V1,
                        &req,
                    );
                    let payload = reply.encode_payload();
                    assert!(payload.len() <= super::PART_PAYLOAD_LIMIT_DEFAULT);
                    let frame = crate::transport::encode(network, reply.msg_type(), &payload);
                    stream.write_all(&frame).await.unwrap();
                    stream.flush().await.unwrap();
                }
            });

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut client = super::UtreexoClient::new(
                initial_stump,
                BLOCK_978273_HEIGHT,
                super::UtreexoClientConfig::default(),
            );
            let report = super::sync_blocks_over_network(
                &mut client,
                vec![super::PeerConnection {
                    addr,
                    services: utreexo_services(),
                    framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                    stream,
                }],
                blocks,
                None,
                |_| {},
            )
            .await
            .unwrap();

            server_task.await.unwrap();

            assert!(report.failures.is_empty());
            assert_eq!(client.stump(), &expected_stump);
            let masks = seen_masks.lock().unwrap();
            assert!(!masks.is_empty());
            assert_eq!(masks[0], crate::protocol::GETUPROOF_MASK_TARGETS);
            assert!(
                !masks.contains(&crate::protocol::GETUPROOF_MASK_ALL),
                "proactive partial mode must not send full request"
            );
        });
    }

    #[test]
    fn checks_service_bits_by_use_and_rejects_all_bits_spam() {
        let (initial_stump, _, blocks, store) = build_small_chain(2);
        let now = std::time::Instant::now();
        let mut client =
            super::UtreexoClient::new(initial_stump, 1, super::UtreexoClientConfig::default());

        assert_eq!(
            client.add_peer(
                peer_addr(1, 8333),
                crate::protocol::ServiceFlags::ALL_BITS,
                crate::transport::WireVersion::V1,
                now,
            ),
            Err(super::PeerRejectReason::AllServiceBits)
        );
        assert_eq!(
            client.add_peer(
                peer_addr(2, 8333),
                crate::protocol::ServiceFlags::NETWORK_WITNESS,
                crate::transport::WireVersion::V1,
                now,
            ),
            Err(super::PeerRejectReason::MissingUtreexoService)
        );

        let fake_peer = peer_addr(3, 8333);
        let good_peer = peer_addr(4, 8333);
        client
            .add_peer(
                fake_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        assert_eq!(client.connected_peers_len(), 1);
        assert_eq!(
            client.peer_claim(fake_peer),
            Some(super::ServiceClaim::Claimed)
        );
        assert_eq!(
            super::PeerRejectReason::AllServiceBits.to_string(),
            "peer advertises all service bits (0xffffffffffffffff)"
        );
        assert_eq!(
            super::PeerRejectReason::MissingUtreexoService.to_string(),
            "peer does not advertise utreexo service bit"
        );
        assert_eq!(
            super::PeerRejectReason::AlreadyConnected.to_string(),
            "peer is already connected"
        );
        assert_eq!(
            super::PeerRejectReason::PoolFull.to_string(),
            "utreexo peer pool is full"
        );
        assert_eq!(
            super::PeerRejectReason::InCooldown.to_string(),
            "peer is in rotation cooldown"
        );
        assert_eq!(super::ProofFailureReason::NotFound.to_string(), "notfound");
        assert_eq!(
            super::ProofFailureReason::Disconnected.to_string(),
            "disconnected"
        );
        assert_eq!(super::ProofFailureReason::Timeout.to_string(), "timeout");
        assert_eq!(
            super::ProofFailureReason::MalformedReply.to_string(),
            "malformed_reply"
        );
        assert_eq!(
            super::ProofFailureReason::InvalidProof.to_string(),
            "invalid_proof"
        );
        assert_eq!(
            super::ProofFailureReason::AssemblyConflict.to_string(),
            "assembly_conflict"
        );

        client.enqueue_block(blocks[0].clone()).unwrap();
        let reqs = client.next_requests(now);
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].peer, fake_peer);

        let drop_step = client.remove_peer(fake_peer, now);
        assert_eq!(drop_step.failures.len(), 1);
        assert_eq!(
            drop_step.failures[0].reason,
            super::ProofFailureReason::Disconnected
        );
        assert_eq!(
            client.peer_claim(fake_peer),
            Some(super::ServiceClaim::Refuted)
        );
        assert!(client.peer_failed_height(fake_peer, 1));
        assert_eq!(
            client.add_peer(
                fake_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now + std::time::Duration::from_secs(10),
            ),
            Err(super::PeerRejectReason::InCooldown)
        );

        client
            .add_peer(
                good_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        assert_eq!(
            client.peer_claim(good_peer),
            Some(super::ServiceClaim::Claimed)
        );
        let partial_reqs = client.next_requests(now);
        assert_eq!(partial_reqs.len(), 1);
        assert_eq!(partial_reqs[0].peer, good_peer);
        assert_eq!(
            partial_reqs[0].request.request_mask(),
            crate::protocol::GETUPROOF_MASK_TARGETS
        );
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &partial_reqs[0].request,
            )
        else {
            panic!("expected targets reply");
        };
        let step = client.on_uproof(good_peer, targets_reply, now);
        assert!(step.failures.is_empty());
        assert_eq!(
            client.peer_claim(good_peer),
            Some(super::ServiceClaim::Verified)
        );
    }

    #[test]
    fn tracks_failures_per_peer_and_height_scores_drops_and_timeouts_and_rotates_out() {
        let (initial_stump, expected_stump, blocks, store) = build_small_chain(4);
        let now = std::time::Instant::now();
        let config = super::UtreexoClientConfig {
            proof_timeout: std::time::Duration::from_secs(10),
            peer_cooldown: std::time::Duration::from_secs(60),
            rotation_score_threshold: 3,
            in_flight_per_peer_max: 4,
            part_payload_limit_override: None,
        };
        let mut client = super::UtreexoClient::new(initial_stump, 1, config);

        let flaky = peer_addr(10, 8333);
        let reliable = peer_addr(11, 8333);
        client
            .add_peer(
                flaky,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();

        client.enqueue_block(blocks[0].clone()).unwrap();
        let reqs = client.next_requests(now);
        let crate::utreexo_bridge::BridgeReply::Proof(p1) = crate::utreexo_bridge::serve_getuproof(
            &store,
            crate::transport::WireVersion::V1,
            &reqs[0].request,
        ) else {
            panic!("expected proof");
        };
        let step = client.on_uproof(flaky, p1, now);
        assert_eq!(step.connected_blocks.len(), 1);
        assert_eq!(
            client.peer_claim(flaky),
            Some(super::ServiceClaim::Verified)
        );

        client.enqueue_block(blocks[1].clone()).unwrap();
        let reqs_h2 = client.next_requests(now);
        assert_eq!(reqs_h2.len(), 1);
        let nf_full = crate::protocol::NotFound::utreexo_proof(blocks[1].block_hash);
        let nf_step = client.on_notfound(flaky, &nf_full, now);
        assert_eq!(nf_step.failures.len(), 1);
        assert_eq!(
            nf_step.failures[0].reason,
            super::ProofFailureReason::NotFound
        );
        assert_eq!(client.peer_failure_score(flaky), Some(0));
        assert!(!client.peer_failed_height(flaky, 2));

        let reqs_h2_partial = client.next_requests(now);
        assert_eq!(reqs_h2_partial.len(), 1);
        assert_eq!(reqs_h2_partial[0].peer, flaky);
        assert_eq!(
            reqs_h2_partial[0].request.request_mask(),
            crate::protocol::GETUPROOF_MASK_TARGETS
        );
        let nf_partial_step = client.on_notfound(flaky, &nf_full, now);
        assert_eq!(nf_partial_step.failures.len(), 1);
        assert!(client.peer_failed_height(flaky, 2));
        assert!(client.next_requests(now).is_empty());

        client.enqueue_block(blocks[2].clone()).unwrap();
        let reqs_h3 = client.next_requests(now);
        assert_eq!(reqs_h3.len(), 1);
        assert_eq!(reqs_h3[0].height, 3);
        let drop_step = client.remove_peer(flaky, now);
        assert_eq!(drop_step.failures.len(), 1);
        assert_eq!(client.peer_failure_score(flaky), Some(1));
        assert!(client.peer_failed_height(flaky, 3));

        client
            .add_peer(
                flaky,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now + std::time::Duration::from_secs(1),
            )
            .unwrap();
        assert!(
            client
                .next_requests(now + std::time::Duration::from_secs(1))
                .is_empty(),
            "reconnected peer must not be sent heights 2 or 3 again"
        );

        client.enqueue_block(blocks[3].clone()).unwrap();
        let t1 = now + std::time::Duration::from_secs(2);
        let reqs_h4 = client.next_requests(t1);
        assert_eq!(reqs_h4.len(), 1);
        assert_eq!(reqs_h4[0].height, 4);
        assert_eq!(client.next_deadline(), Some(t1 + config.proof_timeout));
        let early_timeout =
            client.on_timeout(t1 + config.proof_timeout - std::time::Duration::from_millis(1));
        assert!(early_timeout.failures.is_empty());
        let timeout_step = client.on_timeout(t1 + config.proof_timeout);
        assert_eq!(timeout_step.failures.len(), 1);
        assert_eq!(
            timeout_step.failures[0].reason,
            super::ProofFailureReason::Timeout
        );
        assert_eq!(client.peer_failure_score(flaky), Some(2));
        assert!(timeout_step.disconnect_peers.is_empty());

        client
            .add_peer(
                reliable,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                t1 + config.proof_timeout,
            )
            .unwrap();
        let mut cursor_time = t1 + config.proof_timeout;
        for _ in 0..64 {
            let outbound = client.next_requests(cursor_time);
            if outbound.is_empty() {
                break;
            }
            for req in outbound {
                assert_ne!(req.peer, flaky);
                let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                    crate::utreexo_bridge::serve_getuproof(
                        &store,
                        crate::transport::WireVersion::V1,
                        &req.request,
                    )
                else {
                    panic!("expected proof");
                };
                client.on_uproof(req.peer, msg, cursor_time);
            }
            cursor_time += std::time::Duration::from_millis(1);
        }
        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.next_connect_height(), 5);

        let third_block = super::PendingBlock::new(5, block_hash(5), Vec::new(), Vec::new());
        client.enqueue_block(third_block).unwrap();
        client.remove_peer(reliable, cursor_time);
        let reqs_h5 = client.next_requests(cursor_time);
        assert_eq!(reqs_h5.len(), 1);
        assert_eq!(reqs_h5[0].peer, flaky);
        let rotate_step = client.on_timeout(cursor_time + config.proof_timeout);
        assert_eq!(client.peer_failure_score(flaky), Some(3));
        assert_eq!(rotate_step.disconnect_peers, vec![flaky]);
        assert_eq!(client.connected_peers_len(), 0);

        let after_rotate = cursor_time + config.proof_timeout;
        assert_eq!(
            client.add_peer(
                flaky,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                after_rotate + std::time::Duration::from_secs(10),
            ),
            Err(super::PeerRejectReason::InCooldown)
        );
        client
            .add_peer(
                flaky,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                after_rotate + config.peer_cooldown,
            )
            .unwrap();
        assert_eq!(client.peer_claim(flaky), Some(super::ServiceClaim::Claimed));
        assert_eq!(client.peer_failure_score(flaky), Some(0));
    }

    #[test]
    fn downloads_later_blocks_out_of_order_while_earlier_block_stalls_and_exposes_metric() {
        let (initial_stump, expected_stump, blocks, store) = build_small_chain(4);
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                in_flight_per_peer_max: 4,
                ..super::UtreexoClientConfig::default()
            },
        );
        let slow_peer = peer_addr(20, 8333);
        let fast_peer = peer_addr(21, 8333);
        client
            .add_peer(
                slow_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        client
            .add_peer(
                fast_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();

        for block in &blocks {
            client.enqueue_block(block.clone()).unwrap();
        }
        assert_eq!(client.blocks_waiting_on_proof(), 4);

        let reqs = client.next_requests(now);
        assert_eq!(reqs.len(), 4);

        for req in &reqs {
            if req.height == 1 {
                continue;
            }
            let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                crate::utreexo_bridge::serve_getuproof(
                    &store,
                    crate::transport::WireVersion::V1,
                    &req.request,
                )
            else {
                panic!("expected proof");
            };
            let step = client.on_uproof(req.peer, msg, now);
            assert!(step.connected_blocks.is_empty());
        }

        assert_eq!(client.buffered_ready_blocks(), 3);
        assert_eq!(client.blocks_waiting_on_proof(), 1);
        assert_eq!(client.next_connect_height(), 1);

        let h1_req = reqs.iter().find(|req| req.height == 1).unwrap();
        let crate::utreexo_bridge::BridgeReply::Proof(h1_msg) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &h1_req.request,
            )
        else {
            panic!("expected proof");
        };
        let drain_step = client.on_uproof(h1_req.peer, h1_msg, now);
        assert_eq!(drain_step.connected_blocks.len(), 4);
        assert_eq!(
            drain_step
                .connected_blocks
                .iter()
                .map(|c| c.height)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
        assert_eq!(drain_step.blocks_waiting_on_proof, 0);
        assert_eq!(client.buffered_ready_blocks(), 0);
        assert_eq!(client.stump(), &expected_stump);
    }

    #[test]
    fn corrupt_proof_penalizes_contributor_and_refetches_from_honest_peer() {
        let (initial_stump, expected_stump, blocks, store) = build_small_chain(1);
        let now = std::time::Instant::now();
        let mut client =
            super::UtreexoClient::new(initial_stump, 1, super::UtreexoClientConfig::default());
        let bad_peer = peer_addr(30, 8333);
        let honest_peer = peer_addr(31, 8333);
        client
            .add_peer(
                bad_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        client
            .add_peer(
                honest_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();

        client.enqueue_block(blocks[0].clone()).unwrap();
        let reqs = client.next_requests(now);
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].peer, bad_peer);

        let crate::utreexo_bridge::BridgeReply::Proof(good_msg) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &reqs[0].request,
            )
        else {
            panic!("expected proof");
        };
        let mut bad_hashes = good_msg.proof_hashes().to_vec();
        bad_hashes[0][0] ^= 0xff;
        let corrupt_msg = crate::protocol::UtreexoProofMessage::new(
            good_msg.block_hash(),
            bad_hashes,
            good_msg.targets().to_vec(),
            good_msg.leaf_data().to_vec(),
        )
        .unwrap();

        let bad_step = client.on_uproof(bad_peer, corrupt_msg, now);
        assert!(bad_step.connected_blocks.is_empty());
        assert_eq!(bad_step.disconnect_peers, vec![bad_peer]);
        assert_eq!(
            client.peer_claim(bad_peer),
            Some(super::ServiceClaim::Refuted)
        );
        assert!(bad_step.failures.iter().any(|f| {
            f.peer == bad_peer
                && f.height == 1
                && f.reason == super::ProofFailureReason::InvalidProof
        }));
        assert!(client.peer_failed_height(bad_peer, 1));

        for _ in 0..16 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            for req in outbound {
                assert_eq!(req.peer, honest_peer);
                let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                    crate::utreexo_bridge::serve_getuproof(
                        &store,
                        crate::transport::WireVersion::V1,
                        &req.request,
                    )
                else {
                    panic!("expected proof");
                };
                client.on_uproof(req.peer, msg, now);
            }
        }
        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn sync_recovers_from_silent_timeout_bridge_over_network() {
        let (initial_stump, expected_stump, blocks, store) = build_small_chain(2);
        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let silent_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let silent_addr = silent_listener.local_addr().unwrap();
            let healthy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let healthy_addr = healthy_listener.local_addr().unwrap();

            let silent_task = tokio::spawn(async move {
                let (mut stream, _) = silent_listener.accept().await.unwrap();
                let mut buf = [0u8; 256];
                while let Ok(n) = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });

            let healthy_store = store.clone();
            let healthy_task = tokio::spawn(async move {
                let (stream, _) = healthy_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &healthy_store,
                )
                .await
            });

            let silent_stream = tokio::net::TcpStream::connect(silent_addr).await.unwrap();
            let healthy_stream = tokio::net::TcpStream::connect(healthy_addr).await.unwrap();

            let mut client = super::UtreexoClient::new(
                initial_stump,
                1,
                super::UtreexoClientConfig {
                    proof_timeout: std::time::Duration::from_millis(50),
                    in_flight_per_peer_max: 1,
                    ..super::UtreexoClientConfig::default()
                },
            );
            let report = super::sync_blocks_over_network(
                &mut client,
                vec![
                    super::PeerConnection {
                        addr: silent_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: silent_stream,
                    },
                    super::PeerConnection {
                        addr: healthy_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: healthy_stream,
                    },
                ],
                blocks,
                None,
                |_| {},
            )
            .await
            .unwrap();

            assert_eq!(client.stump(), &expected_stump);
            assert_eq!(report.connected_blocks.len(), 2);
            assert!(report.failures.iter().any(|f| {
                f.peer == silent_addr && f.reason == super::ProofFailureReason::Timeout
            }));
            assert!(report.disconnected_peers.contains(&silent_addr));
            assert_eq!(
                client.peer_claim(silent_addr),
                Some(super::ServiceClaim::Refuted)
            );

            silent_task.await.unwrap();
            healthy_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn mixed_v1_and_v2_bridges_size_parts_for_v1_and_sync_with_live_forest() {
        let network = crate::chainparams::Network::Regtest;
        let mut live = crate::utreexo_forest::LiveForest::new();
        let genesis = network.genesis();
        let mut utxo = crate::utxo::UtxoSet::new(network);

        let mut prev_hash = genesis.hash();
        let mut blocks_pending = Vec::new();
        let mut store = crate::utreexo_bridge::ProofStore::new();
        let initial_stump = live.stump();

        for height_u32 in 1u32..=3 {
            let prev_mtp = genesis.time + (height_u32 - 1);
            let height_nz = std::num::NonZeroUsize::new(height_u32 as usize).unwrap();
            let mut script_sig = crate::block::encode_bip34_height(height_nz)
                .as_slice()
                .to_vec();
            script_sig.extend_from_slice(&height_u32.to_le_bytes());
            let mut outputs = Vec::new();
            for idx in 0..4u64 {
                outputs.push(crate::transaction::TxOut {
                    value: 1_000_000 + idx as i64,
                    script_pubkey: vec![0x51],
                });
            }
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
                outputs,
                0,
            )
            .unwrap();
            let merkle = crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash;
            let header = crate::block::BlockHeader {
                version: 4,
                prev: prev_hash,
                merkle_root: merkle,
                time: prev_mtp + 1,
                bits: genesis.bits,
                nonce: 0,
            };
            let block_hash = header.hash();
            let transactions = crate::block::Transactions {
                first: coinbase.clone(),
                rest: Vec::new(),
            };
            let block = crate::block::Block {
                header,
                transactions: Some(transactions),
            };
            let pos = crate::chain::BlockPosition::new(network, height_nz, block_hash, prev_mtp);
            let checked = crate::block::PositionedBlock::new(block.clone(), pos.position())
                .unwrap()
                .check()
                .unwrap();
            let checked_block = crate::block::CheckedBlock::from_checked(pos, checked).unwrap();
            utxo.connect_block(&checked_block, crate::utxo::ScriptCheck::Skip, |_| prev_mtp)
                .unwrap();
            let raw_undo = utxo.encode_tip_undo();
            let block_proof = live.add_block(&block, &raw_undo).unwrap();

            let mut added_hashes = Vec::new();
            let height_nz32 = std::num::NonZeroU32::new(height_u32).unwrap();
            for (vout, out) in coinbase.outputs().iter().enumerate() {
                let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                    coinbase.txid(),
                    u32::try_from(vout).unwrap(),
                );
                let amount = crate::transaction::Amount::from_satoshis(out.value).unwrap();
                added_hashes.push(crate::utreexo_forest::utreexo_leaf_hash(
                    block_hash,
                    outpoint,
                    height_nz32,
                    true,
                    amount,
                    &out.script_pubkey,
                ));
            }
            store.insert(height_u32, block_proof);
            blocks_pending.push(
                super::PendingBlock::new(height_u32, block_hash, Vec::new(), added_hashes)
                    .with_estimated_proof_bytes(super::PART_PAYLOAD_LIMIT_DEFAULT + 1),
            );
            prev_hash = block_hash;
        }
        store.set_bridge_tip(Some(3));
        let expected_stump = live.stump();

        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let v1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let v1_addr = v1_listener.local_addr().unwrap();
            let v2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let v2_addr = v2_listener.local_addr().unwrap();

            let (client_v2, server_v2) = v2_utreexo_pair(network);

            let v1_store = store.clone();
            let v1_task = tokio::spawn(async move {
                let (stream, _) = v1_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &v1_store,
                )
                .await
            });

            let v2_store = store.clone();
            let v2_task = tokio::spawn(async move {
                let (stream, _) = v2_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V2(Box::new(server_v2)),
                    &v2_store,
                )
                .await
            });

            let v1_stream = tokio::net::TcpStream::connect(v1_addr).await.unwrap();
            let v2_stream = tokio::net::TcpStream::connect(v2_addr).await.unwrap();

            let mut client = super::UtreexoClient::new(
                initial_stump,
                1,
                super::UtreexoClientConfig {
                    part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                    ..super::UtreexoClientConfig::default()
                },
            );
            assert_eq!(
                client.effective_part_payload_limit(),
                super::PART_PAYLOAD_LIMIT_MIN
            );

            let report = super::sync_blocks_over_network(
                &mut client,
                vec![
                    super::PeerConnection {
                        addr: v1_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: v1_stream,
                    },
                    super::PeerConnection {
                        addr: v2_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V2(Box::new(client_v2)),
                        stream: v2_stream,
                    },
                ],
                blocks_pending,
                None,
                |_| {},
            )
            .await
            .unwrap();

            assert!(report.failures.is_empty());
            assert_eq!(report.connected_blocks.len(), 3);
            assert_eq!(client.stump(), &expected_stump);

            v1_task.await.unwrap().unwrap();
            v2_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn multi_chunk_hash_and_leaf_bitmaps_assemble_across_v1_and_v2_bridges() {
        let rows = 16u8;
        let num_leaves = 1u64 << rows;
        let targets_count = 64usize;
        let sorted_targets: Vec<u64> = (0..targets_count).map(|i| (i as u64) * 512 + 3).collect();
        let spent_hashes: Vec<crate::utreexo::Hash> = sorted_targets
            .iter()
            .map(|&pos| deterministic_hash(0x41, pos))
            .collect();
        let (root_hash, proof_hashes) =
            synthesize_subtree_root_and_proof_hashes(rows, rows, &sorted_targets, &spent_hashes);
        assert!(proof_hashes.len() > super::proof_hashes_per_part(super::PART_PAYLOAD_LIMIT_MIN));
        assert!(targets_count > super::leaf_data_per_part(super::PART_PAYLOAD_LIMIT_MIN));

        let initial_stump =
            crate::utreexo::Stump::from_parts(vec![Some(root_hash)], num_leaves).unwrap();
        let hash = block_hash(777);
        let leaf_data: Vec<crate::protocol::CompactLeafData> = (0..targets_count)
            .map(|i| {
                crate::protocol::CompactLeafData::new(
                    100 + u32::try_from(i).unwrap(),
                    i == 0,
                    crate::transaction::Amount::from_satoshis(5_000 + i as i64).unwrap(),
                    crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
                )
            })
            .collect();
        let proof =
            crate::utreexo_bridge::BlockProof::new(hash, sorted_targets, proof_hashes, leaf_data)
                .unwrap();
        let added = vec![deterministic_hash(0x42, 0), deterministic_hash(0x42, 1)];
        let pending = super::PendingBlock::new(1, hash, spent_hashes, added)
            .with_estimated_proof_bytes(super::PART_PAYLOAD_LIMIT_MIN + 1);

        let mut expected_stump = initial_stump.clone();
        super::apply_block_proof(&mut expected_stump, &proof, &pending).unwrap();

        let mut store = crate::utreexo_bridge::ProofStore::new();
        store.insert(1, proof);
        store.set_bridge_tip(Some(1));

        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let v1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let v1_addr = v1_listener.local_addr().unwrap();
            let v2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let v2_addr = v2_listener.local_addr().unwrap();
            let (client_v2, server_v2) = v2_utreexo_pair(network);

            let v1_store = store.clone();
            let v1_task = tokio::spawn(async move {
                let (stream, _) = v1_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &v1_store,
                )
                .await
            });
            let v2_store = store.clone();
            let v2_task = tokio::spawn(async move {
                let (stream, _) = v2_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V2(Box::new(server_v2)),
                    &v2_store,
                )
                .await
            });

            let v1_stream = tokio::net::TcpStream::connect(v1_addr).await.unwrap();
            let v2_stream = tokio::net::TcpStream::connect(v2_addr).await.unwrap();

            let mut client = super::UtreexoClient::new(
                initial_stump,
                1,
                super::UtreexoClientConfig {
                    part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                    ..super::UtreexoClientConfig::default()
                },
            );
            let report = super::sync_blocks_over_network(
                &mut client,
                vec![
                    super::PeerConnection {
                        addr: v1_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: v1_stream,
                    },
                    super::PeerConnection {
                        addr: v2_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V2(Box::new(client_v2)),
                        stream: v2_stream,
                    },
                ],
                vec![pending],
                None,
                |_| {},
            )
            .await
            .unwrap();

            assert!(report.failures.is_empty());
            assert_eq!(report.connected_blocks.len(), 1);
            assert_eq!(client.stump(), &expected_stump);
            assert_eq!(
                client.peer_claim(v1_addr),
                Some(super::ServiceClaim::Verified)
            );
            assert_eq!(
                client.peer_claim(v2_addr),
                Some(super::ServiceClaim::Verified)
            );

            v1_task.await.unwrap().unwrap();
            v2_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn peer_history_evicts_oldest_disconnected_peer_and_preserves_connected_peers() {
        let (initial_stump, _, blocks, _) = build_small_chain(1);
        let now = std::time::Instant::now();
        let mut client =
            super::UtreexoClient::new(initial_stump, 1, super::UtreexoClientConfig::default());

        let pinned = std::net::SocketAddr::from(([198, 51, 100, 1], 8333));
        let evicted = std::net::SocketAddr::from(([198, 51, 100, 2], 8333));
        client
            .add_peer(
                pinned,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        client
            .add_peer(
                evicted,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        client.enqueue_block(blocks[0].clone()).unwrap();
        let reqs = client.next_requests(now);
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].peer, pinned);
        let _ = client.on_malformed_reply(evicted, now);
        assert_eq!(
            client.peer_claim(evicted),
            Some(super::ServiceClaim::Refuted)
        );
        assert_eq!(
            client.add_peer(
                evicted,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now + std::time::Duration::from_secs(1),
            ),
            Err(super::PeerRejectReason::InCooldown)
        );

        for index in 2..super::PEER_HISTORY_MAX {
            let port = u16::try_from(10_000 + index).unwrap();
            let peer = std::net::SocketAddr::from(([198, 51, 100, 3], port));
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
            client.remove_peer(peer, now);
        }
        assert_eq!(
            client.peer_claim(evicted),
            Some(super::ServiceClaim::Refuted)
        );

        let overflow_peer = std::net::SocketAddr::from(([198, 51, 100, 4], 9000));
        client
            .add_peer(
                overflow_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        client.remove_peer(overflow_peer, now);

        assert_eq!(client.peer_claim(evicted), None);
        assert_eq!(
            client.peer_claim(pinned),
            Some(super::ServiceClaim::Claimed)
        );
        assert_eq!(client.connected_peers_len(), 1);
    }

    #[test]
    fn claimed_peer_notfound_on_full_is_unpenalized_while_partial_notfound_rotates_out() {
        let (initial_stump, _, blocks, _) = build_small_chain(3);
        let now = std::time::Instant::now();
        let config = super::UtreexoClientConfig {
            rotation_score_threshold: 3,
            ..super::UtreexoClientConfig::default()
        };
        let mut client = super::UtreexoClient::new(initial_stump, 1, config);
        let peer = peer_addr(50, 8333);
        client
            .add_peer(
                peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();

        for block in &blocks {
            client.enqueue_block(block.clone()).unwrap();
        }
        let full_reqs = client.next_requests(now);
        assert_eq!(full_reqs.len(), 3);
        for req in &full_reqs {
            let nf = crate::protocol::NotFound::utreexo_proof(req.request.block_hash());
            let step = client.on_notfound(peer, &nf, now);
            assert!(step.disconnect_peers.is_empty());
        }
        assert_eq!(client.peer_failure_score(peer), Some(0));
        assert_eq!(client.peer_claim(peer), Some(super::ServiceClaim::Claimed));

        let partial_reqs = client.next_requests(now);
        assert_eq!(partial_reqs.len(), 3);
        for (idx, req) in partial_reqs.iter().enumerate() {
            let nf = crate::protocol::NotFound::utreexo_proof(req.request.block_hash());
            let step = client.on_notfound(peer, &nf, now);
            let expected_score = u32::try_from(idx + 1).unwrap();
            assert_eq!(client.peer_failure_score(peer), Some(expected_score));
            if idx < 2 {
                assert!(step.disconnect_peers.is_empty());
                assert_eq!(client.connected_peers_len(), 1);
            } else {
                assert_eq!(step.disconnect_peers, vec![peer]);
                assert_eq!(client.connected_peers_len(), 0);
                assert_eq!(client.peer_claim(peer), Some(super::ServiceClaim::Refuted));
            }
        }
        assert_eq!(
            client.add_peer(
                peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now + std::time::Duration::from_secs(1),
            ),
            Err(super::PeerRejectReason::InCooldown)
        );
        assert_eq!(
            client.add_peer(
                peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now + config.peer_cooldown,
            ),
            Ok(())
        );
    }

    #[test]
    fn select_peer_prefers_verified_higher_key_and_retries_failed_hash_and_leaf_chunks() {
        let rows = 16u8;
        let num_leaves = 1u64 << rows;
        let targets_count = 64usize;
        let sorted_targets: Vec<u64> = (0..targets_count).map(|i| (i as u64) * 512 + 3).collect();
        let spent_hashes: Vec<crate::utreexo::Hash> = sorted_targets
            .iter()
            .map(|&pos| deterministic_hash(0x55, pos))
            .collect();
        let (root_hash, proof_hashes) =
            synthesize_subtree_root_and_proof_hashes(rows, rows, &sorted_targets, &spent_hashes);
        let initial_stump =
            crate::utreexo::Stump::from_parts(vec![Some(root_hash)], num_leaves).unwrap();
        let hash = block_hash(888);
        let leaf_data: Vec<crate::protocol::CompactLeafData> = (0..targets_count)
            .map(|i| {
                crate::protocol::CompactLeafData::new(
                    200 + u32::try_from(i).unwrap(),
                    i == 0,
                    crate::transaction::Amount::from_satoshis(5_000 + i as i64).unwrap(),
                    crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
                )
            })
            .collect();
        let proof =
            crate::utreexo_bridge::BlockProof::new(hash, sorted_targets, proof_hashes, leaf_data)
                .unwrap();
        let pending =
            super::PendingBlock::new(1, hash, spent_hashes, vec![deterministic_hash(0x56, 0)])
                .with_estimated_proof_bytes(super::PART_PAYLOAD_LIMIT_MIN + 1);
        let mut expected_stump = initial_stump.clone();
        super::apply_block_proof(&mut expected_stump, &proof, &pending).unwrap();

        let mut store = crate::utreexo_bridge::ProofStore::new();
        store.insert(1, proof);
        store.set_bridge_tip(Some(1));

        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                ..super::UtreexoClientConfig::default()
            },
        );
        let low_claimed = peer_addr(60, 8333);
        let high_verified = peer_addr(61, 8333);
        client
            .add_peer(
                high_verified,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        client.enqueue_block(pending).unwrap();
        let target_reqs = client.next_requests(now);
        assert_eq!(target_reqs.len(), 1);
        assert_eq!(target_reqs[0].peer, high_verified);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &target_reqs[0].request,
            )
        else {
            panic!("expected targets");
        };
        client.on_uproof(high_verified, targets_reply, now);
        assert_eq!(
            client.peer_claim(high_verified),
            Some(super::ServiceClaim::Verified)
        );

        client
            .add_peer(
                low_claimed,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        let chunk_reqs = client.next_requests(now);
        assert_eq!(chunk_reqs.len(), 2);
        assert_eq!(chunk_reqs[0].peer, high_verified);
        assert_eq!(chunk_reqs[1].peer, low_claimed);
        assert!(!chunk_reqs[1].request.proof_bitmap().is_empty());

        let drop_step = client.remove_peer(low_claimed, now);
        assert_eq!(drop_step.failures.len(), 1);
        assert_eq!(
            drop_step.failures[0].reason,
            super::ProofFailureReason::Disconnected
        );

        let crate::utreexo_bridge::BridgeReply::Proof(first_chunk_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &chunk_reqs[0].request,
            )
        else {
            panic!("expected proof hash chunk");
        };
        client.on_uproof(high_verified, first_chunk_reply, now);

        let leaf_flaky = peer_addr(62, 8333);
        client
            .add_peer(
                leaf_flaky,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        let mut failed_leaf_once = false;
        for _ in 0..256 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            for req in outbound {
                if !failed_leaf_once
                    && req.peer == leaf_flaky
                    && !req.request.leaf_bitmap().is_empty()
                {
                    failed_leaf_once = true;
                    let nf = crate::protocol::NotFound::utreexo_proof(req.request.block_hash());
                    let step = client.on_notfound(leaf_flaky, &nf, now);
                    assert_eq!(step.failures.len(), 1);
                    continue;
                }
                let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                    crate::utreexo_bridge::serve_getuproof(
                        &store,
                        crate::transport::WireVersion::V1,
                        &req.request,
                    )
                else {
                    panic!("expected chunk proof");
                };
                client.on_uproof(req.peer, msg, now);
            }
        }
        assert!(failed_leaf_once);
        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn enqueue_block_and_targets_reply_enforce_bounds_and_one_leaf_forest() {
        let leaf0 = deterministic_hash(0x90, 0);
        let one_leaf_stump = crate::utreexo::Stump::from_parts(vec![Some(leaf0)], 1).unwrap();
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            one_leaf_stump.clone(),
            1,
            super::UtreexoClientConfig::default(),
        );
        let bad_a = peer_addr(70, 8333);
        let bad_b = peer_addr(71, 8333);
        let good = peer_addr(72, 8333);
        for peer in [bad_a, bad_b, good] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
        }

        let too_many_spent = vec![leaf0; crate::utreexo::PROOF_TARGETS_MAX + 2];
        assert_eq!(
            client.enqueue_block(super::PendingBlock::new(
                1,
                block_hash(901),
                too_many_spent,
                Vec::new(),
            )),
            Err(super::EnqueueError::TooManySpentLeaves {
                count: crate::utreexo::PROOF_TARGETS_MAX + 2,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            })
        );

        let mut max_client = super::UtreexoClient::new(
            one_leaf_stump.clone(),
            1,
            super::UtreexoClientConfig::default(),
        );
        assert_eq!(
            max_client.enqueue_block(
                super::PendingBlock::new(
                    1,
                    block_hash(902),
                    vec![leaf0; crate::utreexo::PROOF_TARGETS_MAX],
                    Vec::new(),
                )
                .with_estimated_proof_bytes(super::PART_PAYLOAD_LIMIT_DEFAULT),
            ),
            Ok(())
        );
        max_client
            .add_peer(
                good,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        let exact_limit_reqs = max_client.next_requests(now);
        assert_eq!(exact_limit_reqs.len(), 1);
        assert_eq!(
            exact_limit_reqs[0].request.request_mask(),
            crate::protocol::GETUPROOF_MASK_ALL
        );

        let hash_1 = block_hash(903);
        let leaf_data_1 = crate::protocol::CompactLeafData::new(
            1,
            true,
            crate::transaction::Amount::from_satoshis(50_000).unwrap(),
            crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
        );
        let added_1 = vec![deterministic_hash(0x91, 1)];
        let pending_1 = super::PendingBlock::new(1, hash_1, vec![leaf0], added_1)
            .with_estimated_proof_bytes(super::PART_PAYLOAD_LIMIT_DEFAULT + 1);
        client.enqueue_block(pending_1.clone()).unwrap();

        let req_a = client.next_requests(now);
        assert_eq!(req_a.len(), 1);
        assert_eq!(req_a[0].peer, bad_a);
        assert_eq!(
            req_a[0].request.request_mask(),
            crate::protocol::GETUPROOF_MASK_TARGETS
        );
        let extra_hash_reply =
            crate::protocol::UtreexoProofMessage::new(hash_1, vec![leaf0], vec![0], Vec::new())
                .unwrap();
        let step_a = client.on_uproof(bad_a, extra_hash_reply, now);
        assert_eq!(step_a.failures.len(), 1);
        assert_eq!(
            step_a.failures[0].reason,
            super::ProofFailureReason::MalformedReply
        );

        let req_b = client.next_requests(now);
        assert_eq!(req_b.len(), 1);
        assert_eq!(req_b[0].peer, bad_b);
        let extra_leaf_reply = crate::protocol::UtreexoProofMessage::new(
            hash_1,
            Vec::new(),
            vec![0],
            vec![leaf_data_1.clone()],
        )
        .unwrap();
        let step_b = client.on_uproof(bad_b, extra_leaf_reply, now);
        assert_eq!(step_b.failures.len(), 1);
        assert_eq!(
            step_b.failures[0].reason,
            super::ProofFailureReason::MalformedReply
        );

        let req_good = client.next_requests(now);
        assert_eq!(req_good.len(), 1);
        assert_eq!(req_good[0].peer, good);
        let targets_only =
            crate::protocol::UtreexoProofMessage::new(hash_1, Vec::new(), vec![0], Vec::new())
                .unwrap();
        let step_targets = client.on_uproof(good, targets_only, now);
        assert!(step_targets.failures.is_empty());
        assert!(step_targets.connected_blocks.is_empty());

        let leaf_req = client.next_requests(now);
        assert_eq!(leaf_req.len(), 1);
        assert_eq!(leaf_req[0].peer, good);
        assert!(!leaf_req[0].request.leaf_bitmap().is_empty());
        let leaf_only = crate::protocol::UtreexoProofMessage::new(
            hash_1,
            Vec::new(),
            Vec::new(),
            vec![leaf_data_1.clone()],
        )
        .unwrap();
        let step_done = client.on_uproof(good, leaf_only, now);
        assert_eq!(step_done.connected_blocks.len(), 1);
        assert_eq!(client.blocks_waiting_on_proof(), 0);

        let proof_1 =
            crate::utreexo_bridge::BlockProof::new(hash_1, vec![0], Vec::new(), vec![leaf_data_1])
                .unwrap();
        let mut expected_stump = one_leaf_stump;
        super::apply_block_proof(&mut expected_stump, &proof_1, &pending_1).unwrap();
        assert_eq!(client.stump(), &expected_stump);
    }

    #[test]
    fn v1_bridge_notfound_on_oversized_block_978274_recovers_in_parts_over_same_tcp_connection() {
        let (initial_stump, expected_stump, blocks, store) = build_978273_to_978275_chain();
        let network = crate::chainparams::Network::Mainnet;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let bridge_store = store.clone();
            let server_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &bridge_store,
                )
                .await
            });

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut client = super::UtreexoClient::new(
                initial_stump,
                BLOCK_978273_HEIGHT,
                super::UtreexoClientConfig::default(),
            );
            let report = super::sync_blocks_over_network(
                &mut client,
                vec![super::PeerConnection {
                    addr,
                    services: utreexo_services(),
                    framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                    stream,
                }],
                blocks,
                None,
                |_| {},
            )
            .await
            .unwrap();

            assert_eq!(report.connected_blocks.len(), 3);
            assert_eq!(client.stump(), &expected_stump);
            assert!(report.failures.iter().any(|f| {
                f.peer == addr
                    && f.height == BLOCK_978274_HEIGHT
                    && f.reason == super::ProofFailureReason::NotFound
            }));
            assert!(report.disconnected_peers.is_empty());
            server_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn malformed_tcp_reply_evicts_bad_peer_and_syncs_more_than_window_blocks() {
        let block_count = u32::try_from(super::IN_FLIGHT_BLOCKS_MAX + 2).unwrap();
        let (initial_stump, expected_stump, blocks, store) = build_small_chain(block_count);
        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let bad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bad_addr = bad_listener.local_addr().unwrap();
            let good_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let good_addr = good_listener.local_addr().unwrap();

            let bad_task = tokio::spawn(async move {
                let (mut stream, _) = bad_listener.accept().await.unwrap();
                let mut framing = super::ClientPeerFraming::V1 {
                    network,
                    frame: super::V1PartialFrame::new(),
                };
                if let Ok(Some(_)) = framing.read_message(&mut stream).await {
                    let garbage = crate::transport::encode(
                        network,
                        crate::protocol::UPROOF,
                        &[0xff, 0xfe, 0xfd],
                    );
                    let _ = stream.write_all(&garbage).await;
                    let _ = stream.flush().await;
                }
            });

            let good_store = store.clone();
            let good_task = tokio::spawn(async move {
                let (stream, _) = good_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &good_store,
                )
                .await
            });

            let bad_stream = tokio::net::TcpStream::connect(bad_addr).await.unwrap();
            let good_stream = tokio::net::TcpStream::connect(good_addr).await.unwrap();

            let mut client =
                super::UtreexoClient::new(initial_stump, 1, super::UtreexoClientConfig::default());
            let report = super::sync_blocks_over_network(
                &mut client,
                vec![
                    super::PeerConnection {
                        addr: bad_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: bad_stream,
                    },
                    super::PeerConnection {
                        addr: good_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: good_stream,
                    },
                ],
                blocks,
                None,
                |_| {},
            )
            .await
            .unwrap();

            assert_eq!(report.connected_blocks.len(), block_count as usize);
            assert_eq!(client.stump(), &expected_stump);
            assert!(report.failures.iter().any(|f| {
                f.peer == bad_addr && f.reason == super::ProofFailureReason::MalformedReply
            }));
            assert!(report.disconnected_peers.contains(&bad_addr));
            assert_eq!(
                client.peer_claim(bad_addr),
                Some(super::ServiceClaim::Refuted)
            );
            assert_eq!(
                client.peer_claim(good_addr),
                Some(super::ServiceClaim::Verified)
            );

            bad_task.await.unwrap();
            good_task.await.unwrap().unwrap();
        });
    }

    fn build_multi_chunk_block_fixture() -> (
        crate::utreexo::Stump,
        crate::utreexo::Stump,
        super::PendingBlock,
        crate::utreexo_bridge::ProofStore,
        Vec<u64>,
    ) {
        let rows = 16u8;
        let num_leaves = 1u64 << rows;
        let targets_count = 64usize;
        let sorted_targets: Vec<u64> = (0..targets_count).map(|i| (i as u64) * 256 + 1).collect();
        let spent_hashes: Vec<crate::utreexo::Hash> = sorted_targets
            .iter()
            .map(|&pos| deterministic_hash(0x61, pos))
            .collect();
        let (root_hash, proof_hashes) =
            synthesize_subtree_root_and_proof_hashes(rows, rows, &sorted_targets, &spent_hashes);
        let initial_stump =
            crate::utreexo::Stump::from_parts(vec![Some(root_hash)], num_leaves).unwrap();
        let hash = block_hash(950);
        let leaf_data: Vec<crate::protocol::CompactLeafData> = (0..targets_count)
            .map(|i| {
                crate::protocol::CompactLeafData::new(
                    300 + u32::try_from(i).unwrap(),
                    i == 0,
                    crate::transaction::Amount::from_satoshis(5_000 + i as i64).unwrap(),
                    crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
                )
            })
            .collect();
        let proof = crate::utreexo_bridge::BlockProof::new(
            hash,
            sorted_targets.clone(),
            proof_hashes,
            leaf_data,
        )
        .unwrap();
        let pending =
            super::PendingBlock::new(1, hash, spent_hashes, vec![deterministic_hash(0x62, 0)])
                .with_estimated_proof_bytes(super::PART_PAYLOAD_LIMIT_MIN + 1);
        let mut expected_stump = initial_stump.clone();
        super::apply_block_proof(&mut expected_stump, &proof, &pending).unwrap();

        let mut store = crate::utreexo_bridge::ProofStore::new();
        store.insert(1, proof);
        store.set_bridge_tip(Some(1));

        let bogus_targets: Vec<u64> = (0..targets_count).map(|i| (i as u64) * 512 + 3).collect();
        let real_hashes =
            crate::utreexo::expected_proof_hashes(num_leaves, &sorted_targets).unwrap();
        let bogus_hashes =
            crate::utreexo::expected_proof_hashes(num_leaves, &bogus_targets).unwrap();
        assert!(real_hashes > super::proof_hashes_per_part(super::PART_PAYLOAD_LIMIT_MIN));
        assert!(bogus_hashes > real_hashes);

        (initial_stump, expected_stump, pending, store, bogus_targets)
    }

    #[test]
    fn byzantine_targets_poisoning_isolates_and_evicts_liar_without_banning_honest_peers() {
        let (initial_stump, expected_stump, pending, store, bogus_targets) =
            build_multi_chunk_block_fixture();
        let block_hash = pending.block_hash;
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                ..super::UtreexoClientConfig::default()
            },
        );
        let malicious = peer_addr(80, 8333);
        let honest_a = peer_addr(81, 8333);
        let honest_b = peer_addr(82, 8333);
        for peer in [malicious, honest_a, honest_b] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
        }
        client.enqueue_block(pending).unwrap();

        let target_reqs = client.next_requests(now);
        assert_eq!(target_reqs.len(), 1);
        assert_eq!(target_reqs[0].peer, malicious);
        let bogus_targets_msg = crate::protocol::UtreexoProofMessage::new(
            block_hash,
            Vec::new(),
            bogus_targets.clone(),
            Vec::new(),
        )
        .unwrap();
        let step = client.on_uproof(malicious, bogus_targets_msg, now);
        assert!(step.failures.is_empty());

        let chunk_reqs = client.next_requests(now);
        assert_eq!(chunk_reqs.len(), 3);
        let honest_a_req = chunk_reqs
            .iter()
            .find(|req| req.peer == honest_a)
            .expect("honest_a assigned chunk");
        let honest_b_req = chunk_reqs
            .iter()
            .find(|req| req.peer == honest_b)
            .expect("honest_b assigned chunk");
        let malicious_req = chunk_reqs
            .iter()
            .find(|req| req.peer == malicious)
            .expect("malicious assigned chunk");

        let crate::utreexo_bridge::BridgeReply::Proof(honest_a_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &honest_a_req.request,
            )
        else {
            panic!("expected honest_a chunk reply");
        };
        let mismatch_step = client.on_uproof(honest_a, honest_a_reply, now);
        assert!(mismatch_step.disconnect_peers.is_empty());
        assert_eq!(client.connected_peers_len(), 3);
        assert!(!client.peer_failed_height(honest_a, 1));
        assert_eq!(
            client.peer_claim(honest_a),
            Some(super::ServiceClaim::Claimed)
        );
        assert!(client.next_requests(now).is_empty());

        let crate::utreexo_bridge::BridgeReply::Proof(honest_b_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &honest_b_req.request,
            )
        else {
            panic!("expected honest_b chunk reply");
        };
        let drain_b = client.on_uproof(honest_b, honest_b_reply, now);
        assert!(drain_b.failures.is_empty());
        assert!(drain_b.disconnect_peers.is_empty());
        assert!(client.next_requests(now).is_empty());

        let nf_malicious =
            crate::protocol::NotFound::utreexo_proof(malicious_req.request.block_hash());
        let drain_m = client.on_notfound(malicious, &nf_malicious, now);
        assert!(drain_m.failures.is_empty());

        let retry_targets = client.next_requests(now);
        assert_eq!(retry_targets.len(), 1);
        assert_eq!(retry_targets[0].peer, malicious);
        let bogus_targets_retry = crate::protocol::UtreexoProofMessage::new(
            block_hash,
            Vec::new(),
            bogus_targets,
            Vec::new(),
        )
        .unwrap();
        let _ = client.on_uproof(malicious, bogus_targets_retry, now);

        let isolated_chunks = client.next_requests(now);
        assert_eq!(isolated_chunks.len(), 1);
        assert_eq!(isolated_chunks[0].peer, malicious);
        let short_reply = crate::protocol::UtreexoProofMessage::new(
            block_hash,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let caught_step = client.on_uproof(malicious, short_reply, now);
        assert_eq!(caught_step.disconnect_peers, vec![malicious]);
        assert_eq!(
            client.peer_claim(malicious),
            Some(super::ServiceClaim::Refuted)
        );
        assert!(client.peer_failed_height(malicious, 1));
        assert_eq!(client.connected_peers_len(), 2);

        for _ in 0..256 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            assert_eq!(outbound.len(), 1);
            assert!(outbound[0].peer == honest_a || outbound[0].peer == honest_b);
            let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                crate::utreexo_bridge::serve_getuproof(
                    &store,
                    crate::transport::WireVersion::V1,
                    &outbound[0].request,
                )
            else {
                panic!("expected honest reply");
            };
            client.on_uproof(outbound[0].peer, msg, now);
        }

        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
        assert_eq!(client.connected_peers_len(), 2);
    }

    #[test]
    fn multi_peer_corrupt_chunk_isolates_culprit_and_completes_from_honest_peer() {
        let (initial_stump, expected_stump, pending, store, _) = build_multi_chunk_block_fixture();
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                ..super::UtreexoClientConfig::default()
            },
        );
        let bad_peer = peer_addr(85, 8333);
        let honest_peer = peer_addr(86, 8333);
        client
            .add_peer(
                honest_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();
        client.enqueue_block(pending).unwrap();

        let target_reqs = client.next_requests(now);
        assert_eq!(target_reqs.len(), 1);
        assert_eq!(target_reqs[0].peer, honest_peer);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &target_reqs[0].request,
            )
        else {
            panic!("expected targets reply");
        };
        let _ = client.on_uproof(honest_peer, targets_reply, now);

        client
            .add_peer(
                bad_peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();

        let mut saw_multi_contributor_failure = false;
        let mut bad_evicted = false;
        for _ in 0..512 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            for req in outbound {
                let crate::utreexo_bridge::BridgeReply::Proof(mut msg) =
                    crate::utreexo_bridge::serve_getuproof(
                        &store,
                        crate::transport::WireVersion::V1,
                        &req.request,
                    )
                else {
                    panic!("expected proof chunk");
                };
                if req.peer == bad_peer && !msg.proof_hashes().is_empty() {
                    let mut hashes = msg.proof_hashes().to_vec();
                    hashes[0][0] ^= 0xff;
                    msg = crate::protocol::UtreexoProofMessage::new(
                        msg.block_hash(),
                        hashes,
                        msg.targets().to_vec(),
                        msg.leaf_data().to_vec(),
                    )
                    .unwrap();
                }
                let step = client.on_uproof(req.peer, msg, now);
                if step
                    .failures
                    .iter()
                    .any(|f| f.reason == super::ProofFailureReason::InvalidProof)
                {
                    if step.disconnect_peers.is_empty() {
                        saw_multi_contributor_failure = true;
                        assert_eq!(client.connected_peers_len(), 2);
                    } else {
                        assert_eq!(step.disconnect_peers, vec![bad_peer]);
                        bad_evicted = true;
                    }
                }
            }
        }

        assert!(saw_multi_contributor_failure);
        assert!(bad_evicted);
        assert_eq!(
            client.peer_claim(bad_peer),
            Some(super::ServiceClaim::Refuted)
        );
        assert_eq!(
            client.peer_claim(honest_peer),
            Some(super::ServiceClaim::Verified)
        );
        assert_eq!(client.connected_peers_len(), 1);
        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn pipelined_disconnect_scores_once_and_does_not_cooldown_verified_peer() {
        let (initial_stump, _, blocks, store) = build_small_chain(5);
        let now = std::time::Instant::now();
        let config = super::UtreexoClientConfig {
            rotation_score_threshold: 3,
            in_flight_per_peer_max: 4,
            ..super::UtreexoClientConfig::default()
        };
        let mut client = super::UtreexoClient::new(initial_stump, 1, config);
        let peer = peer_addr(90, 8333);
        client
            .add_peer(
                peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now,
            )
            .unwrap();

        client.enqueue_block(blocks[0].clone()).unwrap();
        let reqs = client.next_requests(now);
        let crate::utreexo_bridge::BridgeReply::Proof(p1) = crate::utreexo_bridge::serve_getuproof(
            &store,
            crate::transport::WireVersion::V1,
            &reqs[0].request,
        ) else {
            panic!("expected proof");
        };
        let _ = client.on_uproof(peer, p1, now);
        assert_eq!(client.peer_claim(peer), Some(super::ServiceClaim::Verified));

        for block in &blocks[1..5] {
            client.enqueue_block(block.clone()).unwrap();
        }
        let pipelined = client.next_requests(now);
        assert_eq!(pipelined.len(), 4);

        let drop_step = client.remove_peer(peer, now);
        assert_eq!(drop_step.failures.len(), 4);
        assert_eq!(client.peer_failure_score(peer), Some(1));
        assert_eq!(client.peer_claim(peer), Some(super::ServiceClaim::Verified));
        assert_eq!(
            client.add_peer(
                peer,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                now + std::time::Duration::from_secs(1),
            ),
            Ok(())
        );
    }

    #[test]
    fn isolated_targets_peer_disconnect_abandons_partial_chunks_so_next_peer_completes() {
        let (initial_stump, expected_stump, pending, store, _) = build_multi_chunk_block_fixture();
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                ..super::UtreexoClientConfig::default()
            },
        );
        let peer_a = peer_addr(92, 8333);
        let peer_b = peer_addr(93, 8333);
        for peer in [peer_a, peer_b] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
        }
        client.enqueue_block(pending).unwrap();

        let target_reqs = client.next_requests(now);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &target_reqs[0].request,
            )
        else {
            panic!("expected targets");
        };
        let _ = client.on_uproof(peer_a, targets_reply, now);

        let chunk_reqs = client.next_requests(now);
        assert_eq!(chunk_reqs.len(), 2);
        let b_req = chunk_reqs.iter().find(|req| req.peer == peer_b).unwrap();
        let wrong_count_reply = crate::protocol::UtreexoProofMessage::new(
            b_req.request.block_hash(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let _ = client.on_uproof(peer_b, wrong_count_reply, now);
        let a_req = chunk_reqs.iter().find(|req| req.peer == peer_a).unwrap();
        let crate::utreexo_bridge::BridgeReply::Proof(a_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &a_req.request,
            )
        else {
            panic!("expected chunk");
        };
        let _ = client.on_uproof(peer_a, a_reply, now);

        let isolated_target_req = client.next_requests(now);
        assert_eq!(isolated_target_req.len(), 1);
        assert_eq!(isolated_target_req[0].peer, peer_a);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply_2) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &isolated_target_req[0].request,
            )
        else {
            panic!("expected targets");
        };
        let _ = client.on_uproof(peer_a, targets_reply_2, now);

        let _ = client.remove_peer(peer_a, now);

        for _ in 0..256 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            assert_eq!(outbound.len(), 1);
            assert_eq!(outbound[0].peer, peer_b);
            let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                crate::utreexo_bridge::serve_getuproof(
                    &store,
                    crate::transport::WireVersion::V1,
                    &outbound[0].request,
                )
            else {
                panic!("expected reply from peer_b");
            };
            client.on_uproof(peer_b, msg, now);
        }

        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn noisy_peer_flooding_pings_does_not_starve_healthy_peer_or_timeout_over_tcp() {
        let (initial_stump, expected_stump, blocks, store) = build_small_chain(2);
        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let noisy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let noisy_addr = noisy_listener.local_addr().unwrap();
            let healthy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let healthy_addr = healthy_listener.local_addr().unwrap();

            let noisy_task = tokio::spawn(async move {
                let (mut stream, _) = noisy_listener.accept().await.unwrap();
                let ping_frame =
                    crate::transport::encode(network, crate::protocol::PING, &0u64.to_le_bytes());
                for _ in 0..2_000 {
                    if stream.write_all(&ping_frame).await.is_err() {
                        break;
                    }
                }
                let _ = stream.flush().await;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            });

            let healthy_store = store.clone();
            let healthy_task = tokio::spawn(async move {
                let (stream, _) = healthy_listener.accept().await.unwrap();
                crate::utreexo_bridge::serve_connection(
                    stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &healthy_store,
                )
                .await
            });

            let noisy_stream = tokio::net::TcpStream::connect(noisy_addr).await.unwrap();
            let healthy_stream = tokio::net::TcpStream::connect(healthy_addr).await.unwrap();

            let mut client = super::UtreexoClient::new(
                initial_stump,
                1,
                super::UtreexoClientConfig {
                    proof_timeout: std::time::Duration::from_millis(50),
                    in_flight_per_peer_max: 1,
                    ..super::UtreexoClientConfig::default()
                },
            );
            let report = super::sync_blocks_over_network(
                &mut client,
                vec![
                    super::PeerConnection {
                        addr: noisy_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: noisy_stream,
                    },
                    super::PeerConnection {
                        addr: healthy_addr,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: healthy_stream,
                    },
                ],
                blocks,
                None,
                |_| {},
            )
            .await
            .unwrap();

            assert_eq!(report.connected_blocks.len(), 2);
            assert_eq!(client.stump(), &expected_stump);
            assert!(report.failures.iter().any(|f| {
                f.peer == noisy_addr && f.reason == super::ProofFailureReason::Timeout
            }));
            assert!(report.disconnected_peers.contains(&noisy_addr));

            noisy_task.await.unwrap();
            healthy_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn refuted_targets_peer_abandons_orphaned_partial_chunks() {
        let (initial_stump, expected_stump, pending, store, _) = build_multi_chunk_block_fixture();
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                ..super::UtreexoClientConfig::default()
            },
        );
        let peer_a = peer_addr(96, 8333);
        let peer_b = peer_addr(97, 8333);
        for peer in [peer_a, peer_b] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
        }
        client.enqueue_block(pending).unwrap();

        let target_reqs = client.next_requests(now);
        assert_eq!(target_reqs.len(), 1);
        assert_eq!(target_reqs[0].peer, peer_a);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &target_reqs[0].request,
            )
        else {
            panic!("expected targets reply");
        };
        let _ = client.on_uproof(peer_a, targets_reply, now);

        let chunk_reqs = client.next_requests(now);
        assert_eq!(chunk_reqs.len(), 2);
        let a_req = chunk_reqs.iter().find(|req| req.peer == peer_a).unwrap();
        let b_req = chunk_reqs.iter().find(|req| req.peer == peer_b).unwrap();
        let crate::utreexo_bridge::BridgeReply::Proof(a_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &a_req.request,
            )
        else {
            panic!("expected peer_a chunk");
        };
        let _ = client.on_uproof(peer_a, a_reply, now);

        let malformed_step = client.on_malformed_reply(peer_a, now);
        assert_eq!(malformed_step.disconnect_peers, vec![peer_a]);
        assert_eq!(
            client.peer_claim(peer_a),
            Some(super::ServiceClaim::Refuted)
        );
        assert!(client.next_requests(now).is_empty());

        let crate::utreexo_bridge::BridgeReply::Proof(b_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &b_req.request,
            )
        else {
            panic!("expected peer_b chunk");
        };
        let _ = client.on_uproof(peer_b, b_reply, now);

        let next_reqs = client.next_requests(now);
        assert_eq!(next_reqs.len(), 1);
        assert_eq!(next_reqs[0].peer, peer_b);
        assert!(next_reqs[0].request.requests_targets());
        assert!(next_reqs[0].request.proof_bitmap().is_empty());
        let crate::utreexo_bridge::BridgeReply::Proof(b_targets) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &next_reqs[0].request,
            )
        else {
            panic!("expected targets from peer_b");
        };
        let _ = client.on_uproof(peer_b, b_targets, now);

        for _ in 0..256 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            assert_eq!(outbound.len(), 1);
            assert_eq!(outbound[0].peer, peer_b);
            let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                crate::utreexo_bridge::serve_getuproof(
                    &store,
                    crate::transport::WireVersion::V1,
                    &outbound[0].request,
                )
            else {
                panic!("expected chunk from peer_b");
            };
            let _ = client.on_uproof(peer_b, msg, now);
        }

        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn verified_targets_peer_disconnect_preserves_partial_chunks() {
        let (initial_stump, expected_stump, pending, store, _) = build_multi_chunk_block_fixture();
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                ..super::UtreexoClientConfig::default()
            },
        );
        let peer_a = peer_addr(98, 8333);
        let peer_b = peer_addr(99, 8333);
        for peer in [peer_a, peer_b] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
        }
        client.enqueue_block(pending).unwrap();

        let target_reqs = client.next_requests(now);
        assert_eq!(target_reqs.len(), 1);
        assert_eq!(target_reqs[0].peer, peer_a);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &target_reqs[0].request,
            )
        else {
            panic!("expected targets reply");
        };
        let _ = client.on_uproof(peer_a, targets_reply, now);
        assert_eq!(
            client.peer_claim(peer_a),
            Some(super::ServiceClaim::Verified)
        );

        let _ = client.remove_peer(peer_a, now);

        let next_reqs = client.next_requests(now);
        assert_eq!(next_reqs.len(), 1);
        assert_eq!(next_reqs[0].peer, peer_b);
        assert!(!next_reqs[0].request.requests_targets());
        assert!(!next_reqs[0].request.proof_bitmap().is_empty());
        let crate::utreexo_bridge::BridgeReply::Proof(first_chunk) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &next_reqs[0].request,
            )
        else {
            panic!("expected chunk from peer_b");
        };
        let _ = client.on_uproof(peer_b, first_chunk, now);

        for _ in 0..256 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            assert_eq!(outbound.len(), 1);
            assert_eq!(outbound[0].peer, peer_b);
            let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                crate::utreexo_bridge::serve_getuproof(
                    &store,
                    crate::transport::WireVersion::V1,
                    &outbound[0].request,
                )
            else {
                panic!("expected chunk from peer_b");
            };
            let _ = client.on_uproof(peer_b, msg, now);
        }

        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn isolated_targets_peer_notfound_on_hash_chunk_abandons_partial_chunks() {
        let (initial_stump, expected_stump, pending, store, _) = build_multi_chunk_block_fixture();
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                ..super::UtreexoClientConfig::default()
            },
        );
        let peer_a = peer_addr(100, 8333);
        let peer_b = peer_addr(101, 8333);
        for peer in [peer_a, peer_b] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
        }
        client.enqueue_block(pending).unwrap();

        let target_reqs = client.next_requests(now);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &target_reqs[0].request,
            )
        else {
            panic!("expected targets");
        };
        let _ = client.on_uproof(peer_a, targets_reply, now);

        let chunk_reqs = client.next_requests(now);
        assert_eq!(chunk_reqs.len(), 2);
        let b_req = chunk_reqs.iter().find(|req| req.peer == peer_b).unwrap();
        let mismatch = crate::protocol::UtreexoProofMessage::new(
            b_req.request.block_hash(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let _ = client.on_uproof(peer_b, mismatch, now);
        let a_req = chunk_reqs.iter().find(|req| req.peer == peer_a).unwrap();
        let crate::utreexo_bridge::BridgeReply::Proof(a_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &a_req.request,
            )
        else {
            panic!("expected chunk");
        };
        let _ = client.on_uproof(peer_a, a_reply, now);

        let isolated_target_req = client.next_requests(now);
        assert_eq!(isolated_target_req.len(), 1);
        assert_eq!(isolated_target_req[0].peer, peer_a);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply_2) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &isolated_target_req[0].request,
            )
        else {
            panic!("expected targets");
        };
        let _ = client.on_uproof(peer_a, targets_reply_2, now);

        let isolated_hash_req = client.next_requests(now);
        assert_eq!(isolated_hash_req.len(), 1);
        assert_eq!(isolated_hash_req[0].peer, peer_a);
        assert!(!isolated_hash_req[0].request.proof_bitmap().is_empty());
        let nf =
            crate::protocol::NotFound::utreexo_proof(isolated_hash_req[0].request.block_hash());
        let nf_step = client.on_notfound(peer_a, &nf, now);
        assert!(nf_step.disconnect_peers.is_empty());
        assert_eq!(client.connected_peers_len(), 2);

        let fallback_target_req = client.next_requests(now);
        assert_eq!(fallback_target_req.len(), 1);
        assert_eq!(fallback_target_req[0].peer, peer_b);
        assert!(fallback_target_req[0].request.requests_targets());
        let crate::utreexo_bridge::BridgeReply::Proof(b_targets) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &fallback_target_req[0].request,
            )
        else {
            panic!("expected targets from peer_b");
        };
        let _ = client.on_uproof(peer_b, b_targets, now);

        for _ in 0..256 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            assert_eq!(outbound.len(), 1);
            assert_eq!(outbound[0].peer, peer_b);
            let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                crate::utreexo_bridge::serve_getuproof(
                    &store,
                    crate::transport::WireVersion::V1,
                    &outbound[0].request,
                )
            else {
                panic!("expected reply from peer_b");
            };
            let _ = client.on_uproof(peer_b, msg, now);
        }

        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn malformed_reply_from_non_targets_leaf_peer_preserves_partial_chunks() {
        let (initial_stump, expected_stump, pending, store, _) = build_multi_chunk_block_fixture();
        let now = std::time::Instant::now();
        let mut client = super::UtreexoClient::new(
            initial_stump,
            1,
            super::UtreexoClientConfig {
                part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
                ..super::UtreexoClientConfig::default()
            },
        );
        let peer_a = peer_addr(102, 8333);
        let peer_b = peer_addr(103, 8333);
        for peer in [peer_a, peer_b] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
        }
        client.enqueue_block(pending).unwrap();

        let target_reqs = client.next_requests(now);
        assert_eq!(target_reqs.len(), 1);
        assert_eq!(target_reqs[0].peer, peer_a);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &target_reqs[0].request,
            )
        else {
            panic!("expected targets");
        };
        let _ = client.on_uproof(peer_a, targets_reply, now);

        for _ in 0..16 {
            let chunk_reqs = client.next_requests(now);
            assert!(!chunk_reqs.is_empty());
            if let Some(b_leaf_req) = chunk_reqs
                .iter()
                .find(|req| req.peer == peer_b && !req.request.leaf_bitmap().is_empty())
            {
                let _ = b_leaf_req;
                for req in chunk_reqs.iter().filter(|req| req.peer == peer_a) {
                    let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                        crate::utreexo_bridge::serve_getuproof(
                            &store,
                            crate::transport::WireVersion::V1,
                            &req.request,
                        )
                    else {
                        panic!("expected peer_a reply");
                    };
                    let _ = client.on_uproof(peer_a, msg, now);
                }
                let malformed_step = client.on_malformed_reply(peer_b, now);
                assert_eq!(malformed_step.disconnect_peers, vec![peer_b]);
                break;
            }
            for req in chunk_reqs {
                let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                    crate::utreexo_bridge::serve_getuproof(
                        &store,
                        crate::transport::WireVersion::V1,
                        &req.request,
                    )
                else {
                    panic!("expected chunk reply");
                };
                let _ = client.on_uproof(req.peer, msg, now);
            }
        }

        assert_eq!(client.connected_peers_len(), 1);
        let resumed_reqs = client.next_requests(now);
        assert_eq!(resumed_reqs.len(), 1);
        assert_eq!(resumed_reqs[0].peer, peer_a);
        assert!(!resumed_reqs[0].request.requests_targets());
        assert!(!resumed_reqs[0].request.leaf_bitmap().is_empty());
        let crate::utreexo_bridge::BridgeReply::Proof(first_resumed) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &resumed_reqs[0].request,
            )
        else {
            panic!("expected resumed leaf chunk");
        };
        let _ = client.on_uproof(peer_a, first_resumed, now);

        for _ in 0..256 {
            let outbound = client.next_requests(now);
            if outbound.is_empty() {
                break;
            }
            assert_eq!(outbound.len(), 1);
            assert_eq!(outbound[0].peer, peer_a);
            let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                crate::utreexo_bridge::serve_getuproof(
                    &store,
                    crate::transport::WireVersion::V1,
                    &outbound[0].request,
                )
            else {
                panic!("expected leaf chunk");
            };
            let _ = client.on_uproof(peer_a, msg, now);
        }

        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn abandoning_chunks_drains_timed_out_in_flight_peer_without_panicking() {
        let (initial_stump, expected_stump, pending, store, _) = build_multi_chunk_block_fixture();
        let now = std::time::Instant::now();
        let config = super::UtreexoClientConfig {
            proof_timeout: std::time::Duration::from_secs(10),
            part_payload_limit_override: Some(super::PART_PAYLOAD_LIMIT_MIN),
            ..super::UtreexoClientConfig::default()
        };
        let mut client = super::UtreexoClient::new(initial_stump, 1, config);
        let peer_a = peer_addr(104, 8333);
        let peer_b = peer_addr(105, 8333);
        let peer_c = peer_addr(106, 8333);
        for peer in [peer_a, peer_b, peer_c] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();
        }
        client.enqueue_block(pending).unwrap();

        let target_reqs = client.next_requests(now);
        assert_eq!(target_reqs.len(), 1);
        assert_eq!(target_reqs[0].peer, peer_a);
        let crate::utreexo_bridge::BridgeReply::Proof(targets_reply) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &target_reqs[0].request,
            )
        else {
            panic!("expected targets");
        };
        let _ = client.on_uproof(peer_a, targets_reply, now);

        let chunk_reqs = client.next_requests(now);
        assert_eq!(chunk_reqs.len(), 3);
        let b_req = chunk_reqs.iter().find(|req| req.peer == peer_b).unwrap();
        let mismatch = crate::protocol::UtreexoProofMessage::new(
            b_req.request.block_hash(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let _ = client.on_uproof(peer_b, mismatch, now);
        assert!(client.next_requests(now).is_empty());

        let timeout_step = client.on_timeout(now + config.proof_timeout);
        assert_eq!(timeout_step.failures.len(), 2);

        let retry_reqs = client.next_requests(now + config.proof_timeout);
        assert_eq!(retry_reqs.len(), 1);
        assert!(retry_reqs[0].request.requests_targets());
        let retry_peer = retry_reqs[0].peer;
        let crate::utreexo_bridge::BridgeReply::Proof(retry_targets) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &retry_reqs[0].request,
            )
        else {
            panic!("expected retry targets");
        };
        let _ = client.on_uproof(retry_peer, retry_targets, now + config.proof_timeout);

        for _ in 0..256 {
            let outbound = client.next_requests(now + config.proof_timeout);
            if outbound.is_empty() {
                break;
            }
            for req in outbound {
                let crate::utreexo_bridge::BridgeReply::Proof(msg) =
                    crate::utreexo_bridge::serve_getuproof(
                        &store,
                        crate::transport::WireVersion::V1,
                        &req.request,
                    )
                else {
                    panic!("expected retry chunk");
                };
                let _ = client.on_uproof(req.peer, msg, now + config.proof_timeout);
            }
        }

        assert_eq!(client.stump(), &expected_stump);
        assert_eq!(client.blocks_waiting_on_proof(), 0);
    }

    #[test]
    fn dropped_preconnected_peer_on_send_retries_remaining_peer_over_network() {
        let (initial_stump, expected_stump, blocks, store) = build_small_chain(1);
        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
            let server_task = tokio::spawn(async move {
                crate::utreexo_bridge::serve_connection(
                    server_stream,
                    crate::utreexo_bridge::BridgeFraming::V1 { network },
                    &store,
                )
                .await
            });

            let ghost_addr = peer_addr(1, 8333);
            let live_addr = peer_addr(2, 8333);
            let now = std::time::Instant::now();
            let mut client =
                super::UtreexoClient::new(initial_stump, 1, super::UtreexoClientConfig::default());
            client
                .add_peer(
                    ghost_addr,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    now,
                )
                .unwrap();

            let report = super::sync_blocks_over_network(
                &mut client,
                vec![super::PeerConnection {
                    addr: live_addr,
                    services: utreexo_services(),
                    framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                    stream: client_stream,
                }],
                blocks,
                None,
                |_| {},
            )
            .await
            .unwrap();

            assert_eq!(report.connected_blocks.len(), 1);
            assert_eq!(client.stump(), &expected_stump);
            assert!(report.failures.iter().any(|f| {
                f.peer == ghost_addr && f.reason == super::ProofFailureReason::Disconnected
            }));

            server_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn poll_loop_rotates_starting_peer_when_multiple_peers_are_ready() {
        let (initial_stump, _, blocks, _) = build_small_chain(3);
        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let (client_a, mut server_a) = tokio::io::duplex(64 * 1024);
            let (client_b, mut server_b) = tokio::io::duplex(64 * 1024);

            let encode_notfound = |hash: bitcoin_hashes::sha256d::Hash| {
                let mut payload = Vec::new();
                crate::serialize::Encode::encode(
                    &crate::protocol::NotFound::utreexo_proof(hash),
                    &mut payload,
                );
                crate::transport::encode(network, crate::protocol::NOTFOUND, &payload)
            };
            let malformed = crate::transport::encode(network, crate::protocol::UPROOF, &[]);

            server_a
                .write_all(&encode_notfound(blocks[0].block_hash))
                .await
                .unwrap();
            server_a
                .write_all(&encode_notfound(blocks[2].block_hash))
                .await
                .unwrap();
            server_a.write_all(&malformed).await.unwrap();
            server_a.flush().await.unwrap();

            server_b
                .write_all(&encode_notfound(blocks[1].block_hash))
                .await
                .unwrap();
            server_b.write_all(&malformed).await.unwrap();
            server_b.flush().await.unwrap();

            let peer_a = peer_addr(110, 8333);
            let peer_b = peer_addr(111, 8333);
            let mut client =
                super::UtreexoClient::new(initial_stump, 1, super::UtreexoClientConfig::default());
            let mut observed_peers = Vec::new();
            let result = super::sync_blocks_over_network(
                &mut client,
                vec![
                    super::PeerConnection {
                        addr: peer_a,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: client_a,
                    },
                    super::PeerConnection {
                        addr: peer_b,
                        services: utreexo_services(),
                        framing: crate::utreexo_bridge::BridgeFraming::V1 { network },
                        stream: client_b,
                    },
                ],
                blocks,
                None,
                |event| observed_peers.push(event.peer),
            )
            .await;

            assert_eq!(result, Err(super::SyncError::StalledNoPeers));
            assert!(observed_peers.len() >= 3);
            assert_eq!(observed_peers[0], peer_a);
            assert_eq!(observed_peers[1], peer_b);
            assert_eq!(observed_peers[2], peer_a);
            drop((server_a, server_b));
        });
    }

    #[test]
    fn invalid_ready_block_extends_existing_cooldown_for_single_contributor() {
        let (initial_stump, _, blocks, store) = build_small_chain(2);
        let t0 = std::time::Instant::now();
        let config = super::UtreexoClientConfig {
            peer_cooldown: std::time::Duration::from_secs(60),
            ..super::UtreexoClientConfig::default()
        };
        let mut client = super::UtreexoClient::new(initial_stump, 1, config);
        let peer_good = peer_addr(112, 8333);
        let peer_bad = peer_addr(113, 8333);
        for peer in [peer_good, peer_bad] {
            client
                .add_peer(
                    peer,
                    utreexo_services(),
                    crate::transport::WireVersion::V1,
                    t0,
                )
                .unwrap();
        }
        client.enqueue_block(blocks[0].clone()).unwrap();
        client.enqueue_block(blocks[1].clone()).unwrap();

        let reqs = client.next_requests(t0);
        assert_eq!(reqs.len(), 2);
        let b1_req = reqs
            .iter()
            .find(|req| req.request.block_hash() == blocks[0].block_hash)
            .unwrap();
        let b2_req = reqs
            .iter()
            .find(|req| req.request.block_hash() == blocks[1].block_hash)
            .unwrap();
        assert_eq!(b1_req.peer, peer_good);
        assert_eq!(b2_req.peer, peer_bad);

        let crate::utreexo_bridge::BridgeReply::Proof(b2_valid) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &b2_req.request,
            )
        else {
            panic!("expected block 2 proof");
        };
        let mut corrupt_hashes = b2_valid.proof_hashes().to_vec();
        assert!(!corrupt_hashes.is_empty());
        corrupt_hashes[0][0] ^= 0xff;
        let b2_corrupt = crate::protocol::UtreexoProofMessage::new(
            b2_valid.block_hash(),
            corrupt_hashes,
            b2_valid.targets().to_vec(),
            b2_valid.leaf_data().to_vec(),
        )
        .unwrap();
        let _ = client.on_uproof(peer_bad, b2_corrupt, t0);

        let _ = client.on_malformed_reply(peer_bad, t0);
        assert_eq!(
            client.peer_claim(peer_bad),
            Some(super::ServiceClaim::Refuted)
        );

        let t1 = t0 + std::time::Duration::from_secs(10);
        let crate::utreexo_bridge::BridgeReply::Proof(b1_valid) =
            crate::utreexo_bridge::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &b1_req.request,
            )
        else {
            panic!("expected block 1 proof");
        };
        let connect_step = client.on_uproof(peer_good, b1_valid, t1);
        assert_eq!(connect_step.connected_blocks.len(), 1);
        assert!(connect_step.failures.iter().any(|f| {
            f.peer == peer_bad
                && f.height == 2
                && f.reason == super::ProofFailureReason::InvalidProof
        }));

        assert_eq!(
            client.add_peer(
                peer_bad,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                t0 + config.peer_cooldown,
            ),
            Err(super::PeerRejectReason::InCooldown)
        );
        assert_eq!(
            client.add_peer(
                peer_bad,
                utreexo_services(),
                crate::transport::WireVersion::V1,
                t1 + config.peer_cooldown,
            ),
            Ok(())
        );
    }
}

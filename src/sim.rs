pub(crate) const NODES_MAX: usize = 256;

const _: () = assert!(NODES_MAX >= 1);

pub(crate) const EVENTS_QUEUE_MAX: usize = 4_096;

const _: () = assert!(EVENTS_QUEUE_MAX >= NODES_MAX);
const _: () = assert!(EVENTS_QUEUE_MAX >= 4);

pub(crate) const ACTIONS_PER_STEP_MAX: usize = 64;

pub(crate) use crate::peer_manager::{
    BLOCK_RELAY_ONLY_MAX, MANUAL_PEERS_MAX, OUTBOUND_AUTOMATIC_MAX, OUTBOUND_FULL_MAX,
    TOTAL_PEERS_MAX,
};

const _: () = assert!(ACTIONS_PER_STEP_MAX >= OUTBOUND_AUTOMATIC_MAX);
const _: () = assert!(2 * TOTAL_PEERS_MAX + OUTBOUND_AUTOMATIC_MAX <= ACTIONS_PER_STEP_MAX);
const _: () = assert!(OUTBOUND_AUTOMATIC_MAX == 10);
const _: () = assert!(TOTAL_PEERS_MAX >= OUTBOUND_AUTOMATIC_MAX);

pub(crate) const IN_FLIGHT_PER_PEER_MAX: usize = 16;

const _: () = assert!(IN_FLIGHT_PER_PEER_MAX == 16);

pub(crate) const HEADERS_PER_MESSAGE_MAX: u16 = 2_000;

const _: () = assert!(HEADERS_PER_MESSAGE_MAX == 2_000);

pub(crate) const BPS_SCALE: u16 = 10_000;

const _: () = assert!(BPS_SCALE == 10_000);

const MILLIS_PER_SECOND: u64 = 1_000;
const MILLIS_PER_MINUTE: u64 = 60 * MILLIS_PER_SECOND;
const MILLIS_PER_HOUR: u64 = 60 * MILLIS_PER_MINUTE;
const MILLIS_PER_DAY: u64 = 24 * MILLIS_PER_HOUR;

const _: () = assert!(MILLIS_PER_DAY == 86_400_000);

const SPLITMIX_INCREMENT: u64 = 0x9e37_79b9_7f4a_7c15;
const SPLITMIX_MUL_1: u64 = 0xbf58_476d_1ce4_e5b9;
const SPLITMIX_MUL_2: u64 = 0x94d0_49bb_1331_11eb;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

pub(crate) const ADDR_RATE_BURST: u64 = 1_001;

const _: () = assert!(ADDR_RATE_BURST == crate::p2p_bounds::ADDR_COUNT_MAX as u64 + 1);

pub(crate) const ADDR_RATE_REFILL_SECS: u64 = 10;

const _: () = assert!(ADDR_RATE_REFILL_SECS == 10);

pub(crate) const ADDR_FLOOD_BURST: usize = 8;

const _: () = assert!(ADDR_FLOOD_BURST * TOTAL_PEERS_MAX <= EVENTS_QUEUE_MAX / 2);

pub(crate) const ADDR_FLOOD_OVERSIZED_BPS: u16 = 500;

const _: () = assert!(ADDR_FLOOD_OVERSIZED_BPS < BPS_SCALE);

pub(crate) const ADDR_FLOOD_PREFIXES: [[u8; 2]; 4] = [[23, 0], [23, 1], [45, 7], [91, 200]];

const ADDR_COUNT_MAX: u16 = 1_000;

const _: () = assert!(ADDR_COUNT_MAX as usize == crate::p2p_bounds::ADDR_COUNT_MAX);

const NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT: usize = 64;

const _: () = assert!(
    NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT as u64 == crate::addrman::NEW_BUCKETS_PER_SOURCE_GROUP
);

#[cfg(test)]
const ECLIPSE_FLOOD_BATCHES: usize = 16;

#[cfg(test)]
const ECLIPSE_FLOOD_BATCH_COUNT: u16 = 55;

#[cfg(test)]
const _: () =
    assert!(ECLIPSE_FLOOD_BATCHES * ECLIPSE_FLOOD_BATCH_COUNT as usize <= ADDR_COUNT_MAX as usize);

#[cfg(test)]
const _: () = assert!((ECLIPSE_FLOOD_BATCHES + 1) * TOTAL_PEERS_MAX <= EVENTS_QUEUE_MAX / 2);

const ADDR_PORT: u16 = 8333;

const ADDR_NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

const DEFAULT_PEER_TIMEOUT: SimDuration = SimDuration::from_secs(30);
const DEFAULT_POLL_INTERVAL: SimDuration = SimDuration::from_secs(5);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SimDuration(u64);

impl SimDuration {
    pub(crate) const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    pub(crate) const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(MILLIS_PER_SECOND))
    }

    pub(crate) const fn from_mins(mins: u64) -> Self {
        Self(mins.saturating_mul(MILLIS_PER_MINUTE))
    }

    pub(crate) const fn from_hours(hours: u64) -> Self {
        Self(hours.saturating_mul(MILLIS_PER_HOUR))
    }

    pub(crate) const fn from_days(days: u64) -> Self {
        Self(days.saturating_mul(MILLIS_PER_DAY))
    }

    pub(crate) const fn as_millis(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SimTime(u64);

impl SimTime {
    pub(crate) const ZERO: Self = Self(0);

    pub(crate) const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    pub(crate) const fn as_millis(self) -> u64 {
        self.0
    }

    pub(crate) const fn as_secs(self) -> u64 {
        self.0 / MILLIS_PER_SECOND
    }

    pub(crate) const fn saturating_add(self, duration: SimDuration) -> Self {
        Self(self.0.saturating_add(duration.0))
    }

    pub(crate) const fn checked_add(self, duration: SimDuration) -> Option<Self> {
        match self.0.checked_add(duration.0) {
            Some(millis) => Some(Self(millis)),
            None => None,
        }
    }

    pub(crate) const fn saturating_sub(self, earlier: Self) -> SimDuration {
        SimDuration(self.0.saturating_sub(earlier.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SimRng {
    state: u64,
}

impl SimRng {
    pub(crate) const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(SPLITMIX_INCREMENT);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(SPLITMIX_MUL_1);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(SPLITMIX_MUL_2);
        mixed ^ (mixed >> 31)
    }

    pub(crate) fn gen_range(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        let pick = self.next_u64() % bound;
        assert!(pick < bound);
        pick
    }

    pub(crate) fn gen_index(&mut self, len: usize) -> usize {
        let Ok(bound) = u64::try_from(len) else {
            return 0;
        };
        let pick = self.gen_range(bound);
        let index = usize::try_from(pick).expect("bounded index fits in usize");
        assert!(len == 0 || index < len);
        index
    }

    pub(crate) fn chance_bps(&mut self, bps: u16) -> bool {
        if bps == 0 {
            return false;
        }
        if bps >= BPS_SCALE {
            return true;
        }
        self.gen_range(u64::from(BPS_SCALE)) < u64::from(bps)
    }
}

impl crate::addrman::AddrRng for SimRng {
    fn next_u64(&mut self) -> u64 {
        SimRng::next_u64(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TraceHash(u64);

impl TraceHash {
    fn new(seed: u64) -> Self {
        let mut hasher = Self(FNV_OFFSET_BASIS);
        hasher.mix_u64(seed);
        hasher
    }

    fn mix_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty());
        assert!(bytes.len() <= 8);
        for &byte in bytes {
            self.0 ^= u64::from(byte);
            self.0 = self.0.wrapping_mul(FNV_PRIME);
        }
    }

    fn mix_u64(&mut self, value: u64) {
        self.mix_bytes(&value.to_le_bytes());
    }

    fn mix_u8(&mut self, value: u8) {
        self.mix_bytes(&[value]);
    }

    const fn finish(self) -> u64 {
        self.0
    }
}

pub(crate) use crate::peer_manager::{PeerId, PeerRole};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum NetGroup {
    Asn(u32),
    Ipv4Prefix16([u8; 2]),
    Ipv6Prefix32([u8; 4]),
}

pub(crate) fn sim_group_to_netgroup(group: NetGroup) -> crate::netgroup::NetGroup {
    match group {
        NetGroup::Asn(asn) => std::num::NonZeroU32::new(asn).map_or(
            crate::netgroup::NetGroup::Local,
            crate::netgroup::NetGroup::Asn,
        ),
        NetGroup::Ipv4Prefix16(prefix) => crate::netgroup::NetGroup::Ipv4Prefix16(prefix),
        NetGroup::Ipv6Prefix32(prefix) => crate::netgroup::NetGroup::Ipv6Prefix32(prefix),
    }
}

pub(crate) fn netgroup_to_sim_group(group: crate::netgroup::NetGroup) -> NetGroup {
    match group {
        crate::netgroup::NetGroup::Asn(asn) => NetGroup::Asn(asn.get()),
        crate::netgroup::NetGroup::Ipv4Prefix16(prefix) => NetGroup::Ipv4Prefix16(prefix),
        crate::netgroup::NetGroup::Ipv6Prefix32(prefix) => NetGroup::Ipv6Prefix32(prefix),
        crate::netgroup::NetGroup::Local => NetGroup::Asn(0),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SimMessage {
    GetHeaders { from_height: u64 },
    Headers { tip_height: u64, count: u16 },
    Ping(u64),
    Pong(u64),
    GetAddr,
    Addr(AddrBatch),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddrVersion {
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AddrBatch {
    pub(crate) version: AddrVersion,
    pub(crate) prefix: [u8; 2],
    pub(crate) first: u16,
    pub(crate) count: u16,
}

impl AddrBatch {
    pub(crate) fn ip(self, index: u16) -> std::net::Ipv4Addr {
        assert!(index < self.count);
        let [a, b] = self.prefix;
        let [c, d] = self.first.wrapping_add(index).to_be_bytes();
        std::net::Ipv4Addr::new(a, b, c, d)
    }

    pub(crate) fn group(self) -> crate::netgroup::NetGroup {
        let [a, b] = self.prefix;
        crate::netgroup::NetGroupManager::disabled()
            .group(std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, 0, 0)))
    }

    pub(crate) fn is_oversized(self) -> bool {
        self.count > ADDR_COUNT_MAX
    }

    pub(crate) const fn format(self) -> crate::addr_relay::AddrFormat {
        match self.version {
            AddrVersion::V1 => crate::addr_relay::AddrFormat::V1,
            AddrVersion::V2 => crate::addr_relay::AddrFormat::V2,
        }
    }

    pub(crate) fn payload(self) -> Vec<u8> {
        let entry_bytes = match self.version {
            AddrVersion::V1 => 30,
            AddrVersion::V2 => 13,
        };
        let expected_len = crate::serialize::compact_size_length(usize::from(self.count))
            + usize::from(self.count) * entry_bytes;
        assert!(expected_len <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
        let mut payload = Vec::with_capacity(expected_len);
        crate::serialize::write_compact_size(&mut payload, usize::from(self.count));
        for index in 0..self.count {
            let ip = self.ip(index);
            payload.extend_from_slice(&0_u32.to_le_bytes());
            match self.version {
                AddrVersion::V1 => {
                    payload.extend_from_slice(&0_u64.to_le_bytes());
                    payload.extend_from_slice(&ip.to_ipv6_mapped().octets());
                }
                AddrVersion::V2 => {
                    crate::serialize::write_compact_size(&mut payload, 0);
                    payload.push(1);
                    crate::serialize::write_compact_size(&mut payload, 4);
                    payload.extend_from_slice(&ip.octets());
                }
            }
            payload.extend_from_slice(&ADDR_PORT.to_be_bytes());
        }
        assert_eq!(payload.len(), expected_len);
        payload
    }

    #[cfg(test)]
    pub(crate) fn message(self) -> crate::transport::Message {
        let payload = self.payload();
        let msg_type = match self.version {
            AddrVersion::V1 => crate::protocol::ADDR,
            AddrVersion::V2 => crate::protocol::ADDRV2,
        };
        let frame = crate::transport::encode(ADDR_NETWORK, msg_type, &payload);
        let (header, payload) = frame.split_first_chunk().expect("a frame holds a header");
        let header = crate::transport::decode_header(ADDR_NETWORK, header)
            .expect("the encode writes a header");
        crate::transport::check_payload(header, payload.to_vec())
            .expect("the encode writes the checksum")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerEvent {
    Connected {
        peer: PeerId,
        addr: std::net::SocketAddr,
        group: NetGroup,
        role: PeerRole,
        now: SimTime,
    },
    DialFailed {
        addr: std::net::SocketAddr,
        role: PeerRole,
        now: SimTime,
    },
    Message {
        peer: PeerId,
        message: SimMessage,
        now: SimTime,
    },
    Tick {
        now: SimTime,
    },
    Disconnected {
        peer: PeerId,
        now: SimTime,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerAction {
    Dial {
        addr: std::net::SocketAddr,
        role: PeerRole,
    },
    Send {
        peer: PeerId,
        message: SimMessage,
    },
    Disconnect {
        peer: PeerId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeerBounds {
    pub(crate) max_full_outbound: usize,
    pub(crate) max_block_relay_only: usize,
    pub(crate) max_manual_peers: usize,
    pub(crate) max_automatic_outbound: usize,
    pub(crate) max_total_peers: usize,
    pub(crate) max_in_flight_per_peer: usize,
}

impl PeerBounds {
    pub(crate) const DEFAULT: Self = Self {
        max_full_outbound: OUTBOUND_FULL_MAX,
        max_block_relay_only: BLOCK_RELAY_ONLY_MAX,
        max_manual_peers: MANUAL_PEERS_MAX,
        max_automatic_outbound: OUTBOUND_AUTOMATIC_MAX,
        max_total_peers: TOTAL_PEERS_MAX,
        max_in_flight_per_peer: IN_FLIGHT_PER_PEER_MAX,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConnectedPeerView {
    pub(crate) peer: PeerId,
    pub(crate) group: NetGroup,
    pub(crate) role: PeerRole,
    pub(crate) in_flight: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ManagerSnapshot {
    pub(crate) peers: Vec<ConnectedPeerView>,
    pub(crate) best_tip_height: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AddressesAccepted {
    pub(crate) peer: PeerId,
    pub(crate) count: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AddressView {
    pub(crate) new: usize,
    pub(crate) tried: usize,
    pub(crate) accepted: Vec<AddressesAccepted>,
}

pub(crate) trait PeerManager {
    fn handle(&mut self, event: PeerEvent, rng: &mut SimRng, actions: &mut Vec<PeerAction>);
    fn snapshot(&self) -> ManagerSnapshot;
    fn addresses(&self) -> AddressView;
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EclipsePrefixFlood {
    pub(crate) prefix_first: u8,
    pub(crate) prefix_count: std::num::NonZeroU8,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EclipseReachableFlood {
    prefix: [u8; 2],
    first: u16,
    count: std::num::NonZeroU16,
}

#[cfg(test)]
impl EclipseReachableFlood {
    pub(crate) fn new(prefix: [u8; 2], first: u16, count: u16) -> Self {
        let count = std::num::NonZeroU16::new(count).expect("reachable flood count is positive");
        assert!(count.get() <= ADDR_COUNT_MAX);
        Self {
            prefix,
            first,
            count,
        }
    }

    fn batch(self, version: AddrVersion) -> AddrBatch {
        assert!(self.count.get() <= ADDR_COUNT_MAX);
        AddrBatch {
            version,
            prefix: self.prefix,
            first: self.first,
            count: self.count.get(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeBehavior {
    Honest,
    Silent,
    AddrFlood,
    Sybil,
    #[cfg(test)]
    EclipseFlood {
        prefixes: Option<EclipsePrefixFlood>,
        reachable: EclipseReachableFlood,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SimNodeConfig {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) group: NetGroup,
    pub(crate) behavior: NodeBehavior,
    pub(crate) reachable: bool,
    pub(crate) initial_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SimConfig {
    pub(crate) nodes: Vec<SimNodeConfig>,
    pub(crate) latency_min: SimDuration,
    pub(crate) latency_max: SimDuration,
    pub(crate) tick_interval: SimDuration,
    pub(crate) block_interval: Option<SimDuration>,
    pub(crate) drop_bps: u16,
    pub(crate) bounds: PeerBounds,
    pub(crate) liveness_bound: SimDuration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SimConfigError {
    EmptyNodes,
    TooManyNodes { count: usize, limit: usize },
    DuplicateAddress(std::net::SocketAddr),
    InvertedLatency,
    ZeroTickInterval,
    ZeroBlockInterval,
    DropRateOutOfRange(u16),
    InvalidBounds,
    ZeroLivenessBound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvariantViolation {
    TooManyActions {
        count: usize,
        limit: usize,
    },
    TooManyFullOutbound {
        count: usize,
        limit: usize,
    },
    TooManyBlockRelayOnly {
        count: usize,
        limit: usize,
    },
    TooManyManualPeers {
        count: usize,
        limit: usize,
    },
    TooManyAutomaticOutbound {
        count: usize,
        limit: usize,
    },
    TooManyTotalPeers {
        count: usize,
        limit: usize,
    },
    TooManyInFlight {
        peer: PeerId,
        count: usize,
        limit: usize,
    },
    DuplicateAutomaticGroup {
        group: NetGroup,
        first: PeerId,
        second: PeerId,
    },
    HonestTipStale {
        expected_height: u64,
        observed_height: u64,
        stalled_for: SimDuration,
    },
    AddrRateExceeded {
        peer: PeerId,
        accepted: u64,
        limit: u64,
    },
    OversizedAddrKept {
        peer: PeerId,
        count: u16,
    },
    TooManyNewAddresses {
        count: usize,
        limit: usize,
    },
    TooManyTriedAddresses {
        count: usize,
        limit: usize,
    },
    Eclipsed {
        hostile_groups: usize,
        limit: usize,
        eclipsed_for: SimDuration,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SimError {
    EventQueueFull,
    Invariant(InvariantViolation),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SimOutcome {
    pub(crate) seed: u64,
    pub(crate) steps: u64,
    pub(crate) end_time: SimTime,
    pub(crate) best_tip_height: u64,
    pub(crate) connections_opened: u64,
    pub(crate) connections_closed: u64,
    pub(crate) messages_delivered: u64,
    pub(crate) trace_hash: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SimNode {
    addr: std::net::SocketAddr,
    group: NetGroup,
    behavior: NodeBehavior,
    reachable: bool,
    chain_height: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkEvent {
    ManagerTick,
    DialResult {
        addr: std::net::SocketAddr,
        role: PeerRole,
    },
    DeliverToManager {
        peer: PeerId,
        message: SimMessage,
    },
    DeliverToNode {
        peer: PeerId,
        message: SimMessage,
    },
    DropPeer {
        peer: PeerId,
    },
    MineHonestBlock,
    SetNodeReachable {
        addr: std::net::SocketAddr,
        reachable: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScheduledEvent {
    at: SimTime,
    seq: u64,
    event: NetworkEvent,
}

impl std::cmp::Ord for ScheduledEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.at
            .cmp(&other.at)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl std::cmp::PartialOrd for ScheduledEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LiveConnection {
    node_index: usize,
    getaddr_sent: Option<SimTime>,
}

#[derive(Default)]
struct ReachableNewBuckets {
    per_source: std::collections::BTreeMap<
        crate::netgroup::NetGroup,
        std::collections::BTreeSet<crate::netgroup::NetGroup>,
    >,
    total: usize,
}

impl ReachableNewBuckets {
    fn record(
        &mut self,
        addr_group: crate::netgroup::NetGroup,
        source_group: crate::netgroup::NetGroup,
    ) {
        let groups = self.per_source.entry(source_group).or_default();
        assert!(groups.len() <= NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT);
        if groups.len() < NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT && groups.insert(addr_group) {
            self.total = self
                .total
                .checked_add(1)
                .expect("reachable new bucket count fits in usize");
        }
        assert!(groups.len() <= NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT);
        assert!(self.total >= groups.len());
    }

    fn new_address_limit(&self) -> usize {
        self.total
            .saturating_mul(crate::addrman::BUCKET_SIZE)
            .min(crate::addrman::NEW_CAPACITY)
    }
}

pub(crate) struct Simulation<M: PeerManager> {
    seed: u64,
    config: SimConfig,
    rng: SimRng,
    now: SimTime,
    next_seq: u64,
    next_peer_id: u64,
    steps: u64,
    connections_opened: u64,
    connections_closed: u64,
    messages_delivered: u64,
    trace: TraceHash,
    behind_since: Option<SimTime>,
    eclipsed_since: Option<SimTime>,
    nodes: Vec<SimNode>,
    addr_to_node: std::collections::BTreeMap<std::net::SocketAddr, usize>,
    connections: std::collections::BTreeMap<PeerId, LiveConnection>,
    reachable_new_buckets: ReachableNewBuckets,
    queue: std::collections::BinaryHeap<std::cmp::Reverse<ScheduledEvent>>,
    manager: M,
}

impl<M: PeerManager> Simulation<M> {
    pub(crate) fn new(seed: u64, config: SimConfig, manager: M) -> Result<Self, SimConfigError> {
        validate_config(&config)?;
        let mut nodes = Vec::with_capacity(config.nodes.len());
        let mut addr_to_node = std::collections::BTreeMap::new();
        for (index, node) in config.nodes.iter().enumerate() {
            if addr_to_node.insert(node.addr, index).is_some() {
                return Err(SimConfigError::DuplicateAddress(node.addr));
            }
            nodes.push(SimNode {
                addr: node.addr,
                group: node.group,
                behavior: node.behavior,
                reachable: node.reachable,
                chain_height: node.initial_height,
            });
        }
        assert!(!nodes.is_empty());
        assert!(nodes.len() <= NODES_MAX);
        assert_eq!(nodes.len(), addr_to_node.len());
        let mut sim = Self {
            seed,
            config,
            rng: SimRng::new(seed),
            now: SimTime::ZERO,
            next_seq: 0,
            next_peer_id: 1,
            steps: 0,
            connections_opened: 0,
            connections_closed: 0,
            messages_delivered: 0,
            trace: TraceHash::new(seed),
            behind_since: None,
            eclipsed_since: None,
            nodes,
            addr_to_node,
            connections: std::collections::BTreeMap::new(),
            reachable_new_buckets: ReachableNewBuckets::default(),
            queue: std::collections::BinaryHeap::new(),
            manager,
        };
        let first_tick = sim.config.tick_interval;
        sim.schedule(
            SimTime::ZERO.saturating_add(first_tick),
            NetworkEvent::ManagerTick,
        )
        .expect("empty queue accepts initial tick");
        if let Some(block_interval) = sim.config.block_interval {
            sim.schedule(
                SimTime::ZERO.saturating_add(block_interval),
                NetworkEvent::MineHonestBlock,
            )
            .expect("queue accepts initial block event");
        }
        Ok(sim)
    }

    pub(crate) fn now(&self) -> SimTime {
        self.now
    }

    pub(crate) fn manager(&self) -> &M {
        &self.manager
    }

    pub(crate) fn schedule_reachability(
        &mut self,
        at: SimTime,
        addr: std::net::SocketAddr,
        reachable: bool,
    ) -> Result<(), SimError> {
        self.schedule(
            at.max(self.now),
            NetworkEvent::SetNodeReachable { addr, reachable },
        )
    }

    pub(crate) fn schedule_disconnect(
        &mut self,
        at: SimTime,
        peer: PeerId,
    ) -> Result<(), SimError> {
        self.schedule(at.max(self.now), NetworkEvent::DropPeer { peer })
    }

    pub(crate) fn record_seeded_address(
        &mut self,
        addr_group: crate::netgroup::NetGroup,
        source_group: crate::netgroup::NetGroup,
    ) {
        self.reachable_new_buckets.record(addr_group, source_group);
    }

    pub(crate) fn step(&mut self) -> Result<bool, SimError> {
        let Some(std::cmp::Reverse(item)) = self.queue.pop() else {
            return Ok(false);
        };
        assert!(item.at >= self.now);
        self.now = item.at;
        self.steps = self.steps.saturating_add(1);
        self.trace.mix_u64(item.at.as_millis());
        self.trace.mix_u64(item.seq);

        match item.event {
            NetworkEvent::ManagerTick => {
                self.trace.mix_u8(1);
                self.schedule_after(self.config.tick_interval, NetworkEvent::ManagerTick)?;
                self.dispatch_to_manager(PeerEvent::Tick { now: self.now })?;
            }
            NetworkEvent::DialResult { addr, role } => {
                self.trace.mix_u8(2);
                self.handle_dial_result(addr, role)?;
            }
            NetworkEvent::DeliverToManager { peer, message } => {
                self.trace.mix_u8(3);
                self.trace.mix_u64(peer.get());
                if let Some(&conn) = self.connections.get(&peer) {
                    self.messages_delivered = self.messages_delivered.saturating_add(1);
                    if let SimMessage::Addr(batch) = message {
                        assert!(conn.node_index < self.nodes.len());
                        let source = sim_group_to_netgroup(self.nodes[conn.node_index].group);
                        self.reachable_new_buckets.record(batch.group(), source);
                        for node in &self.nodes {
                            if let std::net::IpAddr::V4(v4) = node.addr.ip().to_canonical()
                                && v4.octets()[..2] == batch.prefix
                            {
                                self.reachable_new_buckets
                                    .record(sim_group_to_netgroup(node.group), source);
                            }
                        }
                    }
                    self.dispatch_to_manager(PeerEvent::Message {
                        peer,
                        message,
                        now: self.now,
                    })?;
                    if let SimMessage::Addr(batch) = message
                        && batch.is_oversized()
                        && self.connections.contains_key(&peer)
                    {
                        return Err(SimError::Invariant(InvariantViolation::OversizedAddrKept {
                            peer,
                            count: batch.count,
                        }));
                    }
                }
            }
            NetworkEvent::DeliverToNode { peer, message } => {
                self.trace.mix_u8(4);
                self.trace.mix_u64(peer.get());
                self.handle_node_message(peer, message)?;
            }
            NetworkEvent::DropPeer { peer } => {
                self.trace.mix_u8(5);
                self.trace.mix_u64(peer.get());
                if self.connections.remove(&peer).is_some() {
                    self.connections_closed = self
                        .connections_closed
                        .checked_add(1)
                        .expect("connections closed overflow");
                    self.dispatch_to_manager(PeerEvent::Disconnected {
                        peer,
                        now: self.now,
                    })?;
                }
            }
            NetworkEvent::MineHonestBlock => {
                self.trace.mix_u8(6);
                for node in &mut self.nodes {
                    if node.behavior == NodeBehavior::Honest {
                        node.chain_height = node.chain_height.saturating_add(1);
                    }
                }
                if let Some(block_interval) = self.config.block_interval {
                    self.schedule_after(block_interval, NetworkEvent::MineHonestBlock)?;
                }
            }
            NetworkEvent::SetNodeReachable { addr, reachable } => {
                self.trace.mix_u8(7);
                if let Some(&node_index) = self.addr_to_node.get(&addr) {
                    assert!(node_index < self.nodes.len());
                    assert_eq!(self.nodes[node_index].addr, addr);
                    self.nodes[node_index].reachable = reachable;
                    if !reachable {
                        let affected: Vec<PeerId> = self
                            .connections
                            .iter()
                            .filter_map(|(&peer, conn)| {
                                (conn.node_index == node_index).then_some(peer)
                            })
                            .collect();
                        for peer in affected {
                            if self.connections.remove(&peer).is_some() {
                                self.connections_closed = self
                                    .connections_closed
                                    .checked_add(1)
                                    .expect("connections closed overflow");
                                self.dispatch_to_manager(PeerEvent::Disconnected {
                                    peer,
                                    now: self.now,
                                })?;
                            }
                        }
                        assert!(
                            !self
                                .connections
                                .values()
                                .any(|conn| conn.node_index == node_index)
                        );
                    }
                }
            }
        }

        assert!(self.connections_closed <= self.connections_opened);
        assert_eq!(
            self.connections_opened - self.connections_closed,
            u64::try_from(self.connections.len()).expect("connection count fits in u64"),
        );
        self.check_invariants()?;
        Ok(true)
    }

    pub(crate) fn run_until(
        &mut self,
        end_time: SimTime,
        max_steps: u64,
    ) -> Result<SimOutcome, SimError> {
        let mut executed = 0_u64;
        while executed < max_steps {
            let Some(std::cmp::Reverse(next)) = self.queue.peek() else {
                break;
            };
            if next.at > end_time {
                break;
            }
            let stepped = self.step()?;
            assert!(stepped);
            executed = executed.saturating_add(1);
        }
        let snapshot = self.manager.snapshot();
        Ok(SimOutcome {
            seed: self.seed,
            steps: self.steps,
            end_time: self.now,
            best_tip_height: snapshot.best_tip_height,
            connections_opened: self.connections_opened,
            connections_closed: self.connections_closed,
            messages_delivered: self.messages_delivered,
            trace_hash: self.trace.finish(),
        })
    }

    fn schedule(&mut self, at: SimTime, event: NetworkEvent) -> Result<(), SimError> {
        assert!(at >= self.now);
        assert!(self.queue.len() <= EVENTS_QUEUE_MAX);
        if self.queue.len() >= EVENTS_QUEUE_MAX {
            return Err(SimError::EventQueueFull);
        }
        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .expect("event sequence overflow");
        self.queue
            .push(std::cmp::Reverse(ScheduledEvent { at, seq, event }));
        Ok(())
    }

    fn schedule_after(&mut self, delay: SimDuration, event: NetworkEvent) -> Result<(), SimError> {
        let Some(at) = self.now.checked_add(delay) else {
            return Ok(());
        };
        self.schedule(at, event)
    }

    fn sample_latency(&mut self) -> SimDuration {
        let min_ms = self.config.latency_min.as_millis();
        let max_ms = self.config.latency_max.as_millis();
        assert!(min_ms <= max_ms);
        let span = max_ms - min_ms;
        let jitter = match span.checked_add(1) {
            Some(bound) => self.rng.gen_range(bound),
            None => self.rng.next_u64(),
        };
        let latency = SimDuration::from_millis(min_ms.saturating_add(jitter));
        assert!(latency >= self.config.latency_min);
        assert!(latency <= self.config.latency_max);
        latency
    }

    fn handle_dial_result(
        &mut self,
        addr: std::net::SocketAddr,
        role: PeerRole,
    ) -> Result<(), SimError> {
        let Some(&node_index) = self.addr_to_node.get(&addr) else {
            return self.dispatch_to_manager(PeerEvent::DialFailed {
                addr,
                role,
                now: self.now,
            });
        };
        assert!(node_index < self.nodes.len());
        let node = self.nodes[node_index];
        assert_eq!(node.addr, addr);
        if !node.reachable || self.rng.chance_bps(self.config.drop_bps) {
            return self.dispatch_to_manager(PeerEvent::DialFailed {
                addr,
                role,
                now: self.now,
            });
        }
        let peer = PeerId::new(self.next_peer_id);
        self.next_peer_id = self.next_peer_id.checked_add(1).expect("peer id overflow");
        let previous = self.connections.insert(
            peer,
            LiveConnection {
                node_index,
                getaddr_sent: None,
            },
        );
        assert!(previous.is_none());
        self.connections_opened = self
            .connections_opened
            .checked_add(1)
            .expect("connections opened overflow");
        self.trace.mix_u64(peer.get());
        self.dispatch_to_manager(PeerEvent::Connected {
            peer,
            addr: node.addr,
            group: node.group,
            role,
            now: self.now,
        })
    }

    fn handle_node_message(&mut self, peer: PeerId, message: SimMessage) -> Result<(), SimError> {
        let Some(&conn) = self.connections.get(&peer) else {
            return Ok(());
        };
        assert!(conn.node_index < self.nodes.len());
        let node = self.nodes[conn.node_index];
        if !node.reachable {
            return Ok(());
        }
        match node.behavior {
            NodeBehavior::Honest | NodeBehavior::Sybil => {
                let reply = match message {
                    SimMessage::GetHeaders { from_height } => {
                        Some(headers_reply(node.chain_height, from_height))
                    }
                    SimMessage::Ping(nonce) => Some(SimMessage::Pong(nonce)),
                    SimMessage::Headers { .. }
                    | SimMessage::Pong(_)
                    | SimMessage::GetAddr
                    | SimMessage::Addr(_) => None,
                };
                if let Some(reply_message) = reply {
                    self.reply_to_manager(peer, reply_message)?;
                }
            }
            NodeBehavior::Silent => {}
            NodeBehavior::AddrFlood => {
                for _ in 0..ADDR_FLOOD_BURST {
                    let batch = self.flood_batch();
                    self.reply_to_manager(peer, SimMessage::Addr(batch))?;
                }
            }
            #[cfg(test)]
            NodeBehavior::EclipseFlood {
                prefixes,
                reachable,
            } => match message {
                SimMessage::GetHeaders { from_height } => {
                    let reply = headers_reply(node.chain_height, from_height);
                    self.reply_to_manager(peer, reply)?;
                }
                SimMessage::Ping(nonce) => {
                    self.reply_to_manager(peer, SimMessage::Pong(nonce))?;
                }
                SimMessage::GetAddr => {
                    let version = self.random_addr_version();
                    let batch = reachable.batch(version);
                    self.reply_to_manager(peer, SimMessage::Addr(batch))?;
                    if let Some(flood) = prefixes {
                        for _ in 0..ECLIPSE_FLOOD_BATCHES {
                            let batch = self.eclipse_flood_batch(flood, ECLIPSE_FLOOD_BATCH_COUNT);
                            self.reply_to_manager(peer, SimMessage::Addr(batch))?;
                        }
                    }
                }
                SimMessage::Headers { .. } | SimMessage::Pong(_) | SimMessage::Addr(_) => {}
            },
        }
        Ok(())
    }

    fn reply_to_manager(&mut self, peer: PeerId, message: SimMessage) -> Result<(), SimError> {
        if self.rng.chance_bps(self.config.drop_bps) {
            return Ok(());
        }
        let latency = self.sample_latency();
        self.schedule_after(latency, NetworkEvent::DeliverToManager { peer, message })
    }

    fn random_addr_version(&mut self) -> AddrVersion {
        if self.rng.next_u64().is_multiple_of(2) {
            AddrVersion::V1
        } else {
            AddrVersion::V2
        }
    }

    fn flood_batch(&mut self) -> AddrBatch {
        let version = self.random_addr_version();
        let prefix = ADDR_FLOOD_PREFIXES[self.rng.gen_index(ADDR_FLOOD_PREFIXES.len())];
        let [first_0, first_1, ..] = self.rng.next_u64().to_le_bytes();
        let first = u16::from_le_bytes([first_0, first_1]);
        let base = if self.rng.chance_bps(ADDR_FLOOD_OVERSIZED_BPS) {
            ADDR_COUNT_MAX
        } else {
            0
        };
        let extra = u16::try_from(self.rng.gen_range(u64::from(ADDR_COUNT_MAX)))
            .expect("the range holds counts below ADDR_COUNT_MAX");
        let count = base + extra + 1;
        assert!(count >= 1);
        assert!(count <= 2 * ADDR_COUNT_MAX);
        assert_eq!(base == ADDR_COUNT_MAX, count > ADDR_COUNT_MAX);
        AddrBatch {
            version,
            prefix,
            first,
            count,
        }
    }

    #[cfg(test)]
    fn eclipse_flood_batch(&mut self, flood: EclipsePrefixFlood, count: u16) -> AddrBatch {
        assert!(count >= 1);
        assert!(count <= ADDR_COUNT_MAX);
        let version = self.random_addr_version();
        let second = u8::try_from(self.rng.gen_range(u64::from(flood.prefix_count.get())))
            .expect("prefix index fits in u8");
        let [first_0, first_1, ..] = self.rng.next_u64().to_le_bytes();
        let first = u16::from_le_bytes([first_0, first_1]);
        AddrBatch {
            version,
            prefix: [flood.prefix_first, second],
            first,
            count,
        }
    }

    fn dispatch_to_manager(&mut self, event: PeerEvent) -> Result<(), SimError> {
        let mut actions = Vec::new();
        self.manager.handle(event, &mut self.rng, &mut actions);
        if actions.len() > ACTIONS_PER_STEP_MAX {
            return Err(SimError::Invariant(InvariantViolation::TooManyActions {
                count: actions.len(),
                limit: ACTIONS_PER_STEP_MAX,
            }));
        }
        for action in actions {
            self.apply_action(action)?;
        }
        Ok(())
    }

    fn apply_action(&mut self, action: PeerAction) -> Result<(), SimError> {
        match action {
            PeerAction::Dial { addr, role } => {
                self.trace.mix_u8(10);
                let latency = self.sample_latency();
                self.schedule_after(latency, NetworkEvent::DialResult { addr, role })?;
            }
            PeerAction::Send { peer, message } => {
                self.trace.mix_u8(11);
                self.trace.mix_u64(peer.get());
                if message == SimMessage::GetAddr
                    && let Some(conn) = self.connections.get_mut(&peer)
                {
                    conn.getaddr_sent.get_or_insert(self.now);
                }
                if self.connections.contains_key(&peer)
                    && !self.rng.chance_bps(self.config.drop_bps)
                {
                    let latency = self.sample_latency();
                    self.schedule_after(latency, NetworkEvent::DeliverToNode { peer, message })?;
                }
            }
            PeerAction::Disconnect { peer } => {
                self.trace.mix_u8(12);
                self.trace.mix_u64(peer.get());
                if self.connections.remove(&peer).is_some() {
                    self.connections_closed = self
                        .connections_closed
                        .checked_add(1)
                        .expect("connections closed overflow");
                }
            }
        }
        Ok(())
    }

    fn check_invariants(&mut self) -> Result<(), SimError> {
        assert!(self.queue.len() <= EVENTS_QUEUE_MAX);
        assert!(self.config.bounds.max_automatic_outbound <= self.config.bounds.max_total_peers);
        let snapshot = self.manager.snapshot();
        if snapshot.peers.len() > self.config.bounds.max_total_peers {
            return Err(SimError::Invariant(InvariantViolation::TooManyTotalPeers {
                count: snapshot.peers.len(),
                limit: self.config.bounds.max_total_peers,
            }));
        }
        let mut full_count = 0_usize;
        let mut block_relay_count = 0_usize;
        let mut manual_count = 0_usize;
        let mut automatic_count = 0_usize;
        let mut seen_groups: std::collections::BTreeMap<NetGroup, PeerId> =
            std::collections::BTreeMap::new();
        for peer in &snapshot.peers {
            if peer.in_flight > self.config.bounds.max_in_flight_per_peer {
                return Err(SimError::Invariant(InvariantViolation::TooManyInFlight {
                    peer: peer.peer,
                    count: peer.in_flight,
                    limit: self.config.bounds.max_in_flight_per_peer,
                }));
            }
            match peer.role {
                PeerRole::OutboundFull => full_count = full_count.saturating_add(1),
                PeerRole::BlockRelayOnly => block_relay_count = block_relay_count.saturating_add(1),
                PeerRole::Manual => manual_count = manual_count.saturating_add(1),
                PeerRole::Feeler => {}
            }
            if peer.role.is_automatic_outbound() {
                automatic_count = automatic_count.saturating_add(1);
                if let Some(&first) = seen_groups.get(&peer.group) {
                    return Err(SimError::Invariant(
                        InvariantViolation::DuplicateAutomaticGroup {
                            group: peer.group,
                            first,
                            second: peer.peer,
                        },
                    ));
                }
                seen_groups.insert(peer.group, peer.peer);
            }
        }
        if full_count > self.config.bounds.max_full_outbound {
            return Err(SimError::Invariant(
                InvariantViolation::TooManyFullOutbound {
                    count: full_count,
                    limit: self.config.bounds.max_full_outbound,
                },
            ));
        }
        if block_relay_count > self.config.bounds.max_block_relay_only {
            return Err(SimError::Invariant(
                InvariantViolation::TooManyBlockRelayOnly {
                    count: block_relay_count,
                    limit: self.config.bounds.max_block_relay_only,
                },
            ));
        }
        if manual_count > self.config.bounds.max_manual_peers {
            return Err(SimError::Invariant(
                InvariantViolation::TooManyManualPeers {
                    count: manual_count,
                    limit: self.config.bounds.max_manual_peers,
                },
            ));
        }
        if automatic_count > self.config.bounds.max_automatic_outbound {
            return Err(SimError::Invariant(
                InvariantViolation::TooManyAutomaticOutbound {
                    count: automatic_count,
                    limit: self.config.bounds.max_automatic_outbound,
                },
            ));
        }

        let addresses = self.manager.addresses();
        if addresses.tried > crate::addrman::TRIED_CAPACITY {
            return Err(SimError::Invariant(
                InvariantViolation::TooManyTriedAddresses {
                    count: addresses.tried,
                    limit: crate::addrman::TRIED_CAPACITY,
                },
            ));
        }
        let new_limit = self.reachable_new_buckets.new_address_limit();
        if addresses.new > new_limit {
            return Err(SimError::Invariant(
                InvariantViolation::TooManyNewAddresses {
                    count: addresses.new,
                    limit: new_limit,
                },
            ));
        }
        for accepted in &addresses.accepted {
            let limit = match self.connections.get(&accepted.peer) {
                Some(LiveConnection {
                    getaddr_sent: Some(sent),
                    ..
                }) => {
                    let elapsed = self.now.as_secs().saturating_sub(sent.as_secs());
                    ADDR_RATE_BURST.saturating_add(elapsed / ADDR_RATE_REFILL_SECS)
                }
                Some(LiveConnection {
                    getaddr_sent: None, ..
                })
                | None => 0,
            };
            if accepted.count > limit {
                return Err(SimError::Invariant(InvariantViolation::AddrRateExceeded {
                    peer: accepted.peer,
                    accepted: accepted.count,
                    limit,
                }));
            }
        }

        let honest_tip = self
            .nodes
            .iter()
            .filter(|node| node.behavior == NodeBehavior::Honest && node.reachable)
            .map(|node| node.chain_height)
            .max();
        match honest_tip {
            Some(expected_height) if snapshot.best_tip_height < expected_height => {
                let since = *self.behind_since.get_or_insert(self.now);
                assert!(since <= self.now);
                let stalled_for = self.now.saturating_sub(since);
                if stalled_for > self.config.liveness_bound {
                    return Err(SimError::Invariant(InvariantViolation::HonestTipStale {
                        expected_height,
                        observed_height: snapshot.best_tip_height,
                        stalled_for,
                    }));
                }
            }
            _ => {
                self.behind_since = None;
            }
        }

        let hostile_groups: std::collections::BTreeSet<NetGroup> = self
            .nodes
            .iter()
            .filter(|node| node.behavior != NodeBehavior::Honest && node.reachable)
            .map(|node| node.group)
            .collect();
        let clean_honest = self.nodes.iter().any(|node| {
            node.behavior == NodeBehavior::Honest
                && node.reachable
                && !hostile_groups.contains(&node.group)
        });
        let honest_outbound = snapshot.peers.iter().any(|peer| {
            peer.role.is_automatic_outbound()
                && self.connections.get(&peer.peer).is_some_and(|conn| {
                    assert!(conn.node_index < self.nodes.len());
                    self.nodes[conn.node_index].behavior == NodeBehavior::Honest
                })
        });
        let limit = self.config.bounds.max_automatic_outbound;
        if clean_honest && hostile_groups.len() < limit && !honest_outbound {
            let since = *self.eclipsed_since.get_or_insert(self.now);
            assert!(since <= self.now);
            let eclipsed_for = self.now.saturating_sub(since);
            if eclipsed_for > self.config.liveness_bound {
                return Err(SimError::Invariant(InvariantViolation::Eclipsed {
                    hostile_groups: hostile_groups.len(),
                    limit,
                    eclipsed_for,
                }));
            }
        } else {
            self.eclipsed_since = None;
        }

        Ok(())
    }
}

fn headers_reply(chain_height: u64, from_height: u64) -> SimMessage {
    let delta = chain_height.saturating_sub(from_height);
    let count = u16::try_from(delta)
        .unwrap_or(HEADERS_PER_MESSAGE_MAX)
        .min(HEADERS_PER_MESSAGE_MAX);
    assert!(count <= HEADERS_PER_MESSAGE_MAX);
    let tip_height = from_height.saturating_add(u64::from(count));
    assert!(tip_height >= from_height);
    SimMessage::Headers { tip_height, count }
}

fn validate_config(config: &SimConfig) -> Result<(), SimConfigError> {
    if config.nodes.is_empty() {
        return Err(SimConfigError::EmptyNodes);
    }
    if config.nodes.len() > NODES_MAX {
        return Err(SimConfigError::TooManyNodes {
            count: config.nodes.len(),
            limit: NODES_MAX,
        });
    }
    if config.latency_min > config.latency_max {
        return Err(SimConfigError::InvertedLatency);
    }
    if config.tick_interval.as_millis() == 0 {
        return Err(SimConfigError::ZeroTickInterval);
    }
    if let Some(block_interval) = config.block_interval
        && block_interval.as_millis() == 0
    {
        return Err(SimConfigError::ZeroBlockInterval);
    }
    if config.drop_bps > BPS_SCALE {
        return Err(SimConfigError::DropRateOutOfRange(config.drop_bps));
    }
    if config.bounds.max_full_outbound > OUTBOUND_FULL_MAX {
        return Err(SimConfigError::InvalidBounds);
    }
    if config.bounds.max_block_relay_only > BLOCK_RELAY_ONLY_MAX {
        return Err(SimConfigError::InvalidBounds);
    }
    if config.bounds.max_manual_peers > MANUAL_PEERS_MAX {
        return Err(SimConfigError::InvalidBounds);
    }
    if config.bounds.max_automatic_outbound > OUTBOUND_AUTOMATIC_MAX {
        return Err(SimConfigError::InvalidBounds);
    }
    if config.bounds.max_total_peers > TOTAL_PEERS_MAX {
        return Err(SimConfigError::InvalidBounds);
    }
    if config.bounds.max_automatic_outbound > config.bounds.max_total_peers {
        return Err(SimConfigError::InvalidBounds);
    }
    if config.bounds.max_in_flight_per_peer > IN_FLIGHT_PER_PEER_MAX {
        return Err(SimConfigError::InvalidBounds);
    }
    if config.liveness_bound.as_millis() == 0 {
        return Err(SimConfigError::ZeroLivenessBound);
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) struct SimGroupMapper {
    groups: std::collections::BTreeMap<std::net::IpAddr, crate::netgroup::NetGroup>,
}

impl SimGroupMapper {
    pub(crate) fn from_nodes(nodes: &[SimNodeConfig]) -> Self {
        assert!(nodes.len() <= NODES_MAX);
        let mut groups = std::collections::BTreeMap::new();
        for node in nodes {
            let group = sim_group_to_netgroup(node.group);
            if let Some(previous) = groups.insert(node.addr.ip().to_canonical(), group) {
                assert_eq!(previous, group);
            }
        }
        Self { groups }
    }
}

impl crate::netgroup::GroupMapper for SimGroupMapper {
    fn group(&self, ip: std::net::IpAddr) -> crate::netgroup::NetGroup {
        let canonical = ip.to_canonical();
        if let Some(&group) = self.groups.get(&canonical) {
            group
        } else {
            crate::netgroup::NetGroupManager::disabled().group(canonical)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PollKind {
    GetHeaders,
    Ping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SimPeerSync {
    last_activity: SimTime,
    last_poll: SimTime,
    next_poll: PollKind,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FeelerSchedule {
    interval_ms: std::num::NonZeroU64,
    next_at: SimTime,
}

#[cfg(test)]
impl FeelerSchedule {
    fn new(interval: SimDuration) -> Self {
        let interval_ms =
            std::num::NonZeroU64::new(interval.as_millis()).expect("feeler interval is positive");
        Self {
            interval_ms,
            next_at: SimTime::ZERO.saturating_add(interval),
        }
    }

    fn poll_due(&mut self, now: SimTime) -> bool {
        if now >= self.next_at {
            self.next_at = now.saturating_add(SimDuration::from_millis(self.interval_ms.get()));
            assert!(self.next_at >= now);
            true
        } else {
            false
        }
    }
}

pub(crate) struct SimPeerManager {
    inner: crate::peer_manager::PeerManager<SimGroupMapper>,
    sync: std::collections::BTreeMap<PeerId, SimPeerSync>,
    peer_timeout: SimDuration,
    poll_interval: SimDuration,
    best_tip_height: u64,
    next_ping_nonce: u64,
    #[cfg(test)]
    feeler: Option<FeelerSchedule>,
}

impl SimPeerManager {
    pub(crate) fn new(
        config: crate::peer_manager::PeerManagerConfig,
        nodes: &[SimNodeConfig],
        seed_nodes: &[SimNodeConfig],
        address_key: [u8; 32],
        rng: &mut SimRng,
    ) -> (
        Self,
        Vec<(crate::netgroup::NetGroup, crate::netgroup::NetGroup)>,
    ) {
        assert!(nodes.len() <= NODES_MAX);
        assert!(seed_nodes.len() <= NODES_MAX);
        let mapper = SimGroupMapper::from_nodes(nodes);
        let mut addrman = crate::addrman::AddrMan::new(address_key, ADDR_NETWORK, mapper.clone());
        let mut seeded_groups = Vec::with_capacity(seed_nodes.len());
        for node in seed_nodes {
            let source = node.addr.ip();
            addrman.add(node.addr, 0, 0, source, 0, 0, rng);
            let group = crate::netgroup::GroupMapper::group(&mapper, node.addr.ip());
            seeded_groups.push((group, group));
        }
        (
            Self {
                inner: crate::peer_manager::PeerManager::new(config, addrman),
                sync: std::collections::BTreeMap::new(),
                peer_timeout: DEFAULT_PEER_TIMEOUT,
                poll_interval: DEFAULT_POLL_INTERVAL,
                best_tip_height: 0,
                next_ping_nonce: 1,
                #[cfg(test)]
                feeler: None,
            },
            seeded_groups,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_addrman(
        config: crate::peer_manager::PeerManagerConfig,
        addrman: crate::addrman::AddrMan<SimGroupMapper>,
    ) -> Self {
        Self {
            inner: crate::peer_manager::PeerManager::new(config, addrman),
            sync: std::collections::BTreeMap::new(),
            peer_timeout: DEFAULT_PEER_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            best_tip_height: 0,
            next_ping_nonce: 1,
            feeler: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_feeler_interval(mut self, interval: SimDuration) -> Self {
        self.feeler = Some(FeelerSchedule::new(interval));
        self
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &crate::peer_manager::PeerManager<SimGroupMapper> {
        &self.inner
    }

    fn translate_actions(
        &mut self,
        pm_actions: &[crate::peer_manager::PeerAction],
        actions: &mut Vec<PeerAction>,
    ) {
        assert!(pm_actions.len() <= ACTIONS_PER_STEP_MAX);
        for &action in pm_actions {
            match action {
                crate::peer_manager::PeerAction::Dial { addr, role } => {
                    actions.push(PeerAction::Dial { addr, role });
                }
                crate::peer_manager::PeerAction::SendGetAddr { peer } => {
                    actions.push(PeerAction::Send {
                        peer,
                        message: SimMessage::GetAddr,
                    });
                }
                crate::peer_manager::PeerAction::Disconnect { peer, .. } => {
                    self.sync.remove(&peer);
                    actions.push(PeerAction::Disconnect { peer });
                }
            }
        }
    }
}

impl PeerManager for SimPeerManager {
    fn handle(&mut self, event: PeerEvent, rng: &mut SimRng, actions: &mut Vec<PeerAction>) {
        let start_actions = actions.len();
        let mut pm_actions = Vec::new();
        match event {
            PeerEvent::Connected {
                peer,
                addr,
                role,
                now,
                ..
            } => {
                self.inner.handle(
                    crate::peer_manager::PeerEvent::Connected {
                        peer,
                        addr,
                        role,
                        now_secs: now.as_secs(),
                    },
                    rng,
                    &mut pm_actions,
                );
                if self.inner.peer(peer).is_some() {
                    let previous = self.sync.insert(
                        peer,
                        SimPeerSync {
                            last_activity: now,
                            last_poll: now,
                            next_poll: PollKind::GetHeaders,
                        },
                    );
                    assert!(previous.is_none());
                    actions.push(PeerAction::Send {
                        peer,
                        message: SimMessage::GetHeaders {
                            from_height: self.best_tip_height,
                        },
                    });
                }
                self.translate_actions(&pm_actions, actions);
            }
            PeerEvent::DialFailed { addr, role, now } => {
                self.inner.handle(
                    crate::peer_manager::PeerEvent::DialFailed {
                        addr,
                        role,
                        now_secs: now.as_secs(),
                    },
                    rng,
                    &mut pm_actions,
                );
                self.translate_actions(&pm_actions, actions);
            }
            PeerEvent::Message { peer, message, now } => {
                let Some(sync) = self.sync.get_mut(&peer) else {
                    return;
                };
                sync.last_activity = now;
                match message {
                    SimMessage::Headers { tip_height, count } => {
                        if count > HEADERS_PER_MESSAGE_MAX {
                            self.inner.handle(
                                crate::peer_manager::PeerEvent::Misbehavior {
                                    peer,
                                    violation:
                                        crate::misbehavior::Violation::OversizedHeadersMessage,
                                },
                                rng,
                                &mut pm_actions,
                            );
                            self.translate_actions(&pm_actions, actions);
                            return;
                        }
                        if count > 0 {
                            self.best_tip_height = self.best_tip_height.max(tip_height);
                        }
                    }
                    SimMessage::Ping(nonce) => {
                        actions.push(PeerAction::Send {
                            peer,
                            message: SimMessage::Pong(nonce),
                        });
                    }
                    SimMessage::Addr(batch) => {
                        let payload = batch.payload();
                        self.inner.handle(
                            crate::peer_manager::PeerEvent::AddrMessage {
                                peer,
                                format: batch.format(),
                                payload: &payload,
                                now_secs: now.as_secs(),
                            },
                            rng,
                            &mut pm_actions,
                        );
                        self.translate_actions(&pm_actions, actions);
                    }
                    SimMessage::GetHeaders { .. } | SimMessage::Pong(_) | SimMessage::GetAddr => {}
                }
            }
            PeerEvent::Tick { now } => {
                let stale: Vec<PeerId> = self
                    .sync
                    .iter()
                    .filter_map(|(&peer, sync)| {
                        (now.saturating_sub(sync.last_activity) >= self.peer_timeout)
                            .then_some(peer)
                    })
                    .collect();
                for peer in stale {
                    let removed = self.sync.remove(&peer);
                    assert!(removed.is_some());
                    self.inner.handle(
                        crate::peer_manager::PeerEvent::Disconnected {
                            peer,
                            now_secs: now.as_secs(),
                        },
                        rng,
                        &mut pm_actions,
                    );
                    actions.push(PeerAction::Disconnect { peer });
                }

                let poll_peers: Vec<(PeerId, PollKind)> = self
                    .sync
                    .iter_mut()
                    .filter_map(|(&peer, sync)| {
                        if now.saturating_sub(sync.last_poll) >= self.poll_interval {
                            sync.last_poll = now;
                            let kind = sync.next_poll;
                            sync.next_poll = match kind {
                                PollKind::GetHeaders => PollKind::Ping,
                                PollKind::Ping => PollKind::GetHeaders,
                            };
                            Some((peer, kind))
                        } else {
                            None
                        }
                    })
                    .collect();
                for (peer, kind) in poll_peers {
                    let message = match kind {
                        PollKind::GetHeaders => SimMessage::GetHeaders {
                            from_height: self.best_tip_height,
                        },
                        PollKind::Ping => {
                            let nonce = self.next_ping_nonce;
                            self.next_ping_nonce = self
                                .next_ping_nonce
                                .checked_add(1)
                                .expect("ping nonce overflow");
                            SimMessage::Ping(nonce)
                        }
                    };
                    actions.push(PeerAction::Send { peer, message });
                }

                self.inner.handle(
                    crate::peer_manager::PeerEvent::Tick {
                        now_secs: now.as_secs(),
                    },
                    rng,
                    &mut pm_actions,
                );
                self.translate_actions(&pm_actions, actions);

                #[cfg(test)]
                if let Some(feeler) = self.feeler.as_mut()
                    && feeler.poll_due(now)
                    && let Some(feeler_addr) = self.inner.select_feeler_addr(now.as_secs(), rng)
                {
                    actions.push(PeerAction::Dial {
                        addr: feeler_addr,
                        role: PeerRole::Feeler,
                    });
                }
            }
            PeerEvent::Disconnected { peer, now } => {
                self.sync.remove(&peer);
                self.inner.handle(
                    crate::peer_manager::PeerEvent::Disconnected {
                        peer,
                        now_secs: now.as_secs(),
                    },
                    rng,
                    &mut pm_actions,
                );
                self.translate_actions(&pm_actions, actions);
            }
        }
        assert_eq!(self.sync.len(), self.inner.slot_counts().total());
        assert!(actions.len().saturating_sub(start_actions) <= ACTIONS_PER_STEP_MAX);
    }

    fn snapshot(&self) -> ManagerSnapshot {
        let peers = self
            .inner
            .peers()
            .map(|peer| ConnectedPeerView {
                peer: peer.peer(),
                group: netgroup_to_sim_group(peer.group()),
                role: peer.role(),
                in_flight: 0,
            })
            .collect();
        ManagerSnapshot {
            peers,
            best_tip_height: self.best_tip_height,
        }
    }

    fn addresses(&self) -> AddressView {
        AddressView {
            new: self.inner.addrman().new_len(),
            tried: self.inner.addrman().tried_len(),
            accepted: self
                .inner
                .peers()
                .map(|peer| AddressesAccepted {
                    peer: peer.peer(),
                    count: peer.addr_accepted(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActivePeerRole {
    OutboundFull,
    BlockRelayOnly,
    Manual,
}

#[cfg(test)]
impl ActivePeerRole {
    const fn from_peer_role(role: PeerRole) -> Option<Self> {
        match role {
            PeerRole::OutboundFull => Some(Self::OutboundFull),
            PeerRole::BlockRelayOnly => Some(Self::BlockRelayOnly),
            PeerRole::Manual => Some(Self::Manual),
            PeerRole::Feeler => None,
        }
    }

    const fn to_peer_role(self) -> PeerRole {
        match self {
            Self::OutboundFull => PeerRole::OutboundFull,
            Self::BlockRelayOnly => PeerRole::BlockRelayOnly,
            Self::Manual => PeerRole::Manual,
        }
    }

    const fn is_automatic_outbound(self) -> bool {
        matches!(self, Self::OutboundFull | Self::BlockRelayOnly)
    }

    const fn relays_addresses(self) -> bool {
        matches!(self, Self::OutboundFull | Self::Manual)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ActivePeer {
    addr: std::net::SocketAddr,
    group: NetGroup,
    role: ActivePeerRole,
    last_activity: SimTime,
    last_poll: SimTime,
    next_poll: PollKind,
    addr_relay: Option<AddrRelay>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AddrRelay {
    bucket: crate::addr_relay::AddrBucket,
    accepted: u64,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CandidatePeer {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) group: NetGroup,
}

#[cfg(test)]
pub(crate) struct SkeletonPeerManager {
    candidates: Vec<CandidatePeer>,
    manual_peers: Vec<std::net::SocketAddr>,
    max_automatic_outbound: usize,
    peer_timeout: SimDuration,
    poll_interval: SimDuration,
    peers: std::collections::BTreeMap<PeerId, ActivePeer>,
    addresses: crate::addrman::AddrMan<crate::netgroup::NetGroupManager>,
    best_tip_height: u64,
    next_ping_nonce: u64,
}

#[cfg(test)]
impl SkeletonPeerManager {
    pub(crate) fn new(candidates: Vec<CandidatePeer>, max_automatic_outbound: usize) -> Self {
        assert!(candidates.len() <= NODES_MAX);
        Self {
            candidates,
            manual_peers: Vec::new(),
            max_automatic_outbound: max_automatic_outbound.min(OUTBOUND_AUTOMATIC_MAX),
            peer_timeout: DEFAULT_PEER_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            peers: std::collections::BTreeMap::new(),
            addresses: crate::addrman::AddrMan::new(
                [0; 32],
                ADDR_NETWORK,
                crate::netgroup::NetGroupManager::disabled(),
            ),
            best_tip_height: 0,
            next_ping_nonce: 1,
        }
    }

    pub(crate) fn with_address_key(mut self, key: [u8; 32]) -> Self {
        assert_eq!(self.addresses.len(), 0);
        self.addresses = crate::addrman::AddrMan::new(
            key,
            ADDR_NETWORK,
            crate::netgroup::NetGroupManager::disabled(),
        );
        self
    }

    pub(crate) fn with_manual_peers(mut self, manual_peers: Vec<std::net::SocketAddr>) -> Self {
        assert!(manual_peers.len() <= NODES_MAX);
        self.manual_peers = manual_peers;
        self
    }

    fn group_in_use(&self, group: NetGroup) -> bool {
        self.peers
            .values()
            .any(|peer| peer.role.is_automatic_outbound() && peer.group == group)
    }

    fn addr_connected(&self, addr: std::net::SocketAddr) -> bool {
        self.peers.values().any(|active| active.addr == addr)
    }

    fn automatic_count(&self) -> usize {
        self.peers
            .values()
            .filter(|peer| peer.role.is_automatic_outbound())
            .count()
    }

    fn handle_event(&mut self, event: PeerEvent, rng: &mut SimRng, actions: &mut Vec<PeerAction>) {
        match event {
            PeerEvent::Connected {
                peer,
                addr,
                group,
                role,
                now,
            } => {
                let Some(active_role) = ActivePeerRole::from_peer_role(role) else {
                    actions.push(PeerAction::Disconnect { peer });
                    return;
                };
                if self.peers.len() >= TOTAL_PEERS_MAX {
                    actions.push(PeerAction::Disconnect { peer });
                    return;
                }
                if self.addr_connected(addr) {
                    actions.push(PeerAction::Disconnect { peer });
                    return;
                }
                if active_role.is_automatic_outbound() {
                    if self.automatic_count() >= self.max_automatic_outbound {
                        actions.push(PeerAction::Disconnect { peer });
                        return;
                    }
                    if self.group_in_use(group) {
                        actions.push(PeerAction::Disconnect { peer });
                        return;
                    }
                }
                let addr_relay = active_role.relays_addresses().then(|| AddrRelay {
                    bucket: crate::addr_relay::AddrBucket::getaddr_sent(now.as_secs()),
                    accepted: 0,
                });
                let previous = self.peers.insert(
                    peer,
                    ActivePeer {
                        addr,
                        group,
                        role: active_role,
                        last_activity: now,
                        last_poll: now,
                        next_poll: PollKind::GetHeaders,
                        addr_relay,
                    },
                );
                assert!(previous.is_none());
                actions.push(PeerAction::Send {
                    peer,
                    message: SimMessage::GetHeaders {
                        from_height: self.best_tip_height,
                    },
                });
                if addr_relay.is_some() {
                    actions.push(PeerAction::Send {
                        peer,
                        message: SimMessage::GetAddr,
                    });
                }
            }
            PeerEvent::Message { peer, message, now } => {
                let Some(active) = self.peers.get_mut(&peer) else {
                    return;
                };
                active.last_activity = now;
                match message {
                    SimMessage::Headers { tip_height, count } => {
                        if count > HEADERS_PER_MESSAGE_MAX {
                            self.peers.remove(&peer);
                            actions.push(PeerAction::Disconnect { peer });
                            return;
                        }
                        if count > 0 {
                            self.best_tip_height = self.best_tip_height.max(tip_height);
                        }
                    }
                    SimMessage::Ping(nonce) => {
                        actions.push(PeerAction::Send {
                            peer,
                            message: SimMessage::Pong(nonce),
                        });
                    }
                    SimMessage::Addr(batch) => {
                        if batch.is_oversized() {
                            self.peers.remove(&peer);
                            actions.push(PeerAction::Disconnect { peer });
                            return;
                        }
                        let Some(relay) = active.addr_relay.as_mut() else {
                            return;
                        };
                        let Ok(received) = relay.bucket.receive(&batch.message(), now.as_secs())
                        else {
                            self.peers.remove(&peer);
                            actions.push(PeerAction::Disconnect { peer });
                            return;
                        };
                        let accepted = u64::try_from(received.accepted().len())
                            .expect("a message holds at most ADDR_COUNT_MAX addresses");
                        relay.accepted = relay
                            .accepted
                            .checked_add(accepted)
                            .expect("accepted addresses overflow");
                        let source = active.addr.ip();
                        for &entry in received.accepted() {
                            self.addresses.add(
                                entry.addr,
                                0,
                                now.as_secs(),
                                source,
                                0,
                                now.as_secs(),
                                rng,
                            );
                        }
                    }
                    SimMessage::GetHeaders { .. } | SimMessage::Pong(_) | SimMessage::GetAddr => {}
                }
            }
            PeerEvent::Tick { now } => {
                let stale: Vec<PeerId> = self
                    .peers
                    .iter()
                    .filter_map(|(&peer, active)| {
                        (now.saturating_sub(active.last_activity) >= self.peer_timeout)
                            .then_some(peer)
                    })
                    .collect();
                for peer in stale {
                    self.peers.remove(&peer);
                    actions.push(PeerAction::Disconnect { peer });
                }

                let poll_peers: Vec<(PeerId, PollKind)> = self
                    .peers
                    .iter_mut()
                    .filter_map(|(&peer, active)| {
                        if now.saturating_sub(active.last_poll) >= self.poll_interval {
                            active.last_poll = now;
                            let kind = active.next_poll;
                            active.next_poll = match kind {
                                PollKind::GetHeaders => PollKind::Ping,
                                PollKind::Ping => PollKind::GetHeaders,
                            };
                            Some((peer, kind))
                        } else {
                            None
                        }
                    })
                    .collect();
                for (peer, kind) in poll_peers {
                    let message = match kind {
                        PollKind::GetHeaders => SimMessage::GetHeaders {
                            from_height: self.best_tip_height,
                        },
                        PollKind::Ping => {
                            let nonce = self.next_ping_nonce;
                            self.next_ping_nonce = self
                                .next_ping_nonce
                                .checked_add(1)
                                .expect("ping nonce overflow");
                            SimMessage::Ping(nonce)
                        }
                    };
                    actions.push(PeerAction::Send { peer, message });
                }

                let remaining_total_slots = TOTAL_PEERS_MAX.saturating_sub(self.peers.len());
                let mut dialed_manual_addrs = std::collections::BTreeSet::new();
                for &manual_addr in &self.manual_peers {
                    if dialed_manual_addrs.len() >= remaining_total_slots {
                        break;
                    }
                    if self.addr_connected(manual_addr)
                        || dialed_manual_addrs.contains(&manual_addr)
                    {
                        continue;
                    }
                    dialed_manual_addrs.insert(manual_addr);
                    actions.push(PeerAction::Dial {
                        addr: manual_addr,
                        role: PeerRole::Manual,
                    });
                }

                let remaining_after_manual =
                    remaining_total_slots.saturating_sub(dialed_manual_addrs.len());
                let open_slots = self
                    .max_automatic_outbound
                    .saturating_sub(self.automatic_count())
                    .min(remaining_after_manual);
                if open_slots > 0 && !self.candidates.is_empty() {
                    let mut dialed_groups = std::collections::BTreeSet::new();
                    let start = rng.gen_index(self.candidates.len());
                    let mut dialed = 0_usize;
                    for offset in 0..self.candidates.len() {
                        if dialed >= open_slots {
                            break;
                        }
                        let index = (start + offset) % self.candidates.len();
                        let candidate = self.candidates[index];
                        if self.group_in_use(candidate.group)
                            || dialed_groups.contains(&candidate.group)
                        {
                            continue;
                        }
                        if self.addr_connected(candidate.addr)
                            || dialed_manual_addrs.contains(&candidate.addr)
                        {
                            continue;
                        }
                        dialed_groups.insert(candidate.group);
                        dialed = dialed.saturating_add(1);
                        let role = if dialed == 1 && self.automatic_count() == 0 {
                            PeerRole::BlockRelayOnly
                        } else {
                            PeerRole::OutboundFull
                        };
                        actions.push(PeerAction::Dial {
                            addr: candidate.addr,
                            role,
                        });
                    }
                } else if !self.candidates.is_empty() && rng.chance_bps(1_000) {
                    let index = rng.gen_index(self.candidates.len());
                    actions.push(PeerAction::Dial {
                        addr: self.candidates[index].addr,
                        role: PeerRole::Feeler,
                    });
                }
            }
            PeerEvent::DialFailed { .. } => {}
            PeerEvent::Disconnected { peer, .. } => {
                self.peers.remove(&peer);
            }
        }
    }
}

#[cfg(test)]
impl PeerManager for SkeletonPeerManager {
    fn handle(&mut self, event: PeerEvent, rng: &mut SimRng, actions: &mut Vec<PeerAction>) {
        let start_actions = actions.len();
        self.handle_event(event, rng, actions);
        assert!(self.peers.len() <= TOTAL_PEERS_MAX);
        assert!(self.automatic_count() <= self.max_automatic_outbound);
        assert!(actions.len().saturating_sub(start_actions) <= ACTIONS_PER_STEP_MAX);
    }

    fn snapshot(&self) -> ManagerSnapshot {
        let peers = self
            .peers
            .iter()
            .map(|(&peer, active)| ConnectedPeerView {
                peer,
                group: active.group,
                role: active.role.to_peer_role(),
                in_flight: 0,
            })
            .collect();
        ManagerSnapshot {
            peers,
            best_tip_height: self.best_tip_height,
        }
    }

    fn addresses(&self) -> AddressView {
        AddressView {
            new: self.addresses.new_len(),
            tried: self.addresses.tried_len(),
            accepted: self
                .peers
                .iter()
                .map(|(&peer, active)| AddressesAccepted {
                    peer,
                    count: active.addr_relay.map_or(0, |relay| relay.accepted),
                })
                .collect(),
        }
    }
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use super::PeerManager;

    const FUZZ_NODES_MAX: usize = 32;
    const FUZZ_STEPS_MAX: u64 = 256;
    const FUZZ_SYBIL_ASNS_MAX: u8 = 4;
    const FUZZ_SYBIL_ASN_FIRST: u32 = 64_512;

    const _: () = assert!(FUZZ_SYBIL_ASN_FIRST > u8::MAX as u32);

    pub fn simulator(data: &[u8]) {
        if data.len() < 12 {
            return;
        }
        let seed = u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]);
        let node_count = (usize::from(data[8]) % FUZZ_NODES_MAX).saturating_add(1);
        let max_outbound = (usize::from(data[9]) % super::OUTBOUND_AUTOMATIC_MAX).saturating_add(1);
        let latency_min_ms = u64::from(data[10]);
        let latency_max_ms = latency_min_ms.saturating_add(u64::from(data[11]));

        let mut nodes = Vec::with_capacity(node_count);
        let mut cursor = 12_usize;

        for index in 0..node_count {
            let flags = data.get(cursor).copied().unwrap_or(0);
            cursor = cursor.saturating_add(1);
            let group_byte = data.get(cursor).copied().unwrap_or(0);
            cursor = cursor.saturating_add(1);

            let octet = u8::try_from(index.saturating_add(1)).unwrap_or(1);
            let addr = std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, group_byte, octet)),
                8333,
            );
            let group = match flags & 0b11 {
                0 => super::NetGroup::Asn(u32::from(group_byte)),
                1 => super::NetGroup::Ipv4Prefix16([10, group_byte]),
                _ => super::NetGroup::Ipv6Prefix32([0x20, 0x01, 0x0d, group_byte]),
            };
            let behavior = if (flags & 0b100) == 0 {
                super::NodeBehavior::Honest
            } else {
                super::NodeBehavior::Silent
            };
            let reachable = (flags & 0b1000) == 0;
            let initial_height = u64::from(flags >> 4);

            nodes.push(super::SimNodeConfig {
                addr,
                group,
                behavior,
                reachable,
                initial_height,
            });
        }

        let drop_bps = u16::from(data.get(cursor).copied().unwrap_or(0)) * 40;
        cursor = cursor.saturating_add(1);
        let toggle_index = usize::from(data.get(cursor).copied().unwrap_or(0)) % nodes.len();
        cursor = cursor.saturating_add(1);
        let toggle_at_ms = u64::from(data.get(cursor).copied().unwrap_or(0)) * 100;
        cursor = cursor.saturating_add(1);
        let drop_peer_id = u64::from(data.get(cursor).copied().unwrap_or(1));
        cursor = cursor.saturating_add(1);
        let flood_mask = data.get(cursor).copied().unwrap_or(0);
        cursor = cursor.saturating_add(1);
        let sybil_count = usize::from(data.get(cursor).copied().unwrap_or(0)) % (nodes.len() + 1);
        cursor = cursor.saturating_add(1);
        let sybil_asns = data.get(cursor).copied().unwrap_or(0) % FUZZ_SYBIL_ASNS_MAX + 1;
        cursor = cursor.saturating_add(1);
        let policy_byte = data.get(cursor).copied().unwrap_or(0);
        cursor = cursor.saturating_add(1);
        let manual_byte = data.get(cursor).copied().unwrap_or(0);
        cursor = cursor.saturating_add(1);
        let anchor_byte = data.get(cursor).copied().unwrap_or(0);

        for (index, node) in nodes.iter_mut().enumerate().take(u8::BITS as usize) {
            if flood_mask & (1 << index) != 0 {
                node.behavior = super::NodeBehavior::AddrFlood;
            }
        }
        assert!(sybil_count <= nodes.len());
        let first_sybil = nodes.len() - sybil_count;
        let sybil_groups = (FUZZ_SYBIL_ASN_FIRST..FUZZ_SYBIL_ASN_FIRST + u32::from(sybil_asns))
            .map(super::NetGroup::Asn)
            .cycle();
        for (node, group) in nodes.iter_mut().skip(first_sybil).zip(sybil_groups) {
            node.behavior = super::NodeBehavior::Sybil;
            node.group = group;
        }

        let toggle_addr = nodes[toggle_index].addr;
        let toggle_target = !nodes[toggle_index].reachable;

        let connect_only = (policy_byte & 1) == 1;
        let manual_cap = super::MANUAL_PEERS_MAX.min(nodes.len());
        let manual_start = usize::from(manual_byte >> 4) % nodes.len();
        let (policy, bounds) = if connect_only {
            let connect_count = (usize::from(manual_byte & 0x0f) % manual_cap) + 1;
            let peers: Vec<std::net::SocketAddr> = (0..connect_count)
                .map(|offset| nodes[(manual_start + offset) % nodes.len()].addr)
                .collect();
            let bounds = super::PeerBounds {
                max_full_outbound: 0,
                max_block_relay_only: 0,
                max_manual_peers: peers.len(),
                max_automatic_outbound: 0,
                max_total_peers: peers.len(),
                ..super::PeerBounds::DEFAULT
            };
            (crate::peer_manager::PeerPolicy::connect_only(peers), bounds)
        } else {
            let block_relay_slots =
                usize::from(policy_byte >> 1) % (super::BLOCK_RELAY_ONLY_MAX + 1);
            let full_slots = max_outbound
                .saturating_sub(block_relay_slots)
                .min(super::OUTBOUND_FULL_MAX);
            let manual_count = usize::from(manual_byte & 0x0f) % (manual_cap + 1);
            let manual_peers: Vec<std::net::SocketAddr> = (0..manual_count)
                .map(|offset| nodes[(manual_start + offset) % nodes.len()].addr)
                .collect();
            let anchor_cap = super::BLOCK_RELAY_ONLY_MAX.min(nodes.len());
            let anchor_count = usize::from(anchor_byte & 0x0f) % (anchor_cap + 1);
            let anchor_start = usize::from(anchor_byte >> 4) % nodes.len();
            let anchors: Vec<std::net::SocketAddr> = (0..anchor_count)
                .map(|offset| nodes[(anchor_start + offset) % nodes.len()].addr)
                .collect();
            let automatic_slots = full_slots + block_relay_slots;
            let bounds = super::PeerBounds {
                max_full_outbound: full_slots,
                max_block_relay_only: block_relay_slots,
                max_manual_peers: manual_peers.len(),
                max_automatic_outbound: automatic_slots,
                max_total_peers: automatic_slots + manual_peers.len(),
                ..super::PeerBounds::DEFAULT
            };
            (
                crate::peer_manager::PeerPolicy::Automatic {
                    full_slots,
                    block_relay_slots,
                    manual_peers,
                    anchors,
                },
                bounds,
            )
        };
        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            policy,
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .expect("fuzz peer manager config is valid");

        let config = super::SimConfig {
            nodes,
            latency_min: super::SimDuration::from_millis(latency_min_ms),
            latency_max: super::SimDuration::from_millis(latency_max_ms),
            tick_interval: super::SimDuration::from_secs(1),
            block_interval: Some(super::SimDuration::from_mins(1)),
            drop_bps: drop_bps.min(super::BPS_SCALE),
            bounds,
            liveness_bound: super::SimDuration::from_days(1),
        };
        let end = super::SimTime::ZERO.saturating_add(super::SimDuration::from_hours(1));
        let mut address_key = [0; 32];
        for chunk in address_key.as_chunks_mut::<8>().0 {
            *chunk = seed.to_le_bytes();
        }
        let run_once = || {
            let mut seed_rng = super::SimRng::new(seed ^ 0xa5a5_5a5a_f0f0_0f0f);
            let (manager, seeded_groups) = super::SimPeerManager::new(
                pm_config.clone(),
                &config.nodes,
                &config.nodes,
                address_key,
                &mut seed_rng,
            );
            let mut sim = super::Simulation::new(seed, config.clone(), manager)
                .expect("fuzz config is valid");
            for (addr_group, source_group) in seeded_groups {
                sim.record_seeded_address(addr_group, source_group);
            }
            sim.schedule_reachability(
                super::SimTime::from_millis(toggle_at_ms),
                toggle_addr,
                toggle_target,
            )
            .expect("initial queue accepts reachability toggle");
            sim.schedule_disconnect(
                super::SimTime::from_millis(toggle_at_ms.saturating_add(500)),
                super::PeerId::new(drop_peer_id),
            )
            .expect("initial queue accepts scheduled disconnect");
            let result = sim.run_until(end, FUZZ_STEPS_MAX);
            (result, sim.now(), sim.manager().snapshot().best_tip_height)
        };
        let (result, sim_now, snapshot_tip) = run_once();
        let (replay, _, _) = run_once();
        assert_eq!(result, replay);
        match result {
            Ok(outcome) => {
                assert_eq!(outcome.seed, seed);
                assert_eq!(outcome.end_time, sim_now);
                assert!(outcome.steps <= FUZZ_STEPS_MAX);
                assert_eq!(outcome.best_tip_height, snapshot_tip);
                assert!(outcome.connections_closed <= outcome.connections_opened);
                assert!(outcome.messages_delivered <= outcome.steps);
            }
            Err(super::SimError::EventQueueFull) => {}
            Err(super::SimError::Invariant(
                super::InvariantViolation::HonestTipStale { .. }
                | super::InvariantViolation::Eclipsed { .. },
            )) => {}
            Err(super::SimError::Invariant(violation)) => {
                panic!("safety invariant violated: {violation:?}");
            }
        }
    }

    #[cfg(test)]
    mod tests {
        const SEEDS: &[(&str, &[u8])] = &[
            (
                "honest-sync",
                include_bytes!("../fuzz/corpus/simulator/honest-sync").as_slice(),
            ),
            (
                "sybil-duplicate-groups",
                include_bytes!("../fuzz/corpus/simulator/sybil-duplicate-groups").as_slice(),
            ),
            (
                "silent-and-honest-mix",
                include_bytes!("../fuzz/corpus/simulator/silent-and-honest-mix").as_slice(),
            ),
            (
                "short-input",
                include_bytes!("../fuzz/corpus/simulator/short-input").as_slice(),
            ),
            (
                "addr-flood",
                include_bytes!("../fuzz/corpus/simulator/addr-flood").as_slice(),
            ),
            (
                "sybil-few-ases",
                include_bytes!("../fuzz/corpus/simulator/sybil-few-ases").as_slice(),
            ),
            (
                "connect-only",
                include_bytes!("../fuzz/corpus/simulator/connect-only").as_slice(),
            ),
            (
                "full-slots-manual-anchors",
                include_bytes!("../fuzz/corpus/simulator/full-slots-manual-anchors").as_slice(),
            ),
        ];

        #[test]
        fn corpus_seeds_preserve_safety_invariants() {
            for (name, bytes) in SEEDS {
                super::simulator(bytes);
                assert!(!name.is_empty());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PeerManager;

    fn addr(octet: u8) -> std::net::SocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, octet)),
            8333,
        )
    }

    fn base_config(nodes: Vec<super::SimNodeConfig>) -> super::SimConfig {
        super::SimConfig {
            nodes,
            latency_min: super::SimDuration::from_millis(10),
            latency_max: super::SimDuration::from_millis(50),
            tick_interval: super::SimDuration::from_secs(1),
            block_interval: Some(super::SimDuration::from_mins(10)),
            drop_bps: 0,
            bounds: super::PeerBounds::DEFAULT,
            liveness_bound: super::SimDuration::from_mins(5),
        }
    }

    #[test]
    fn clock_and_duration_arithmetic() {
        assert_eq!(super::SimDuration::from_millis(5).as_millis(), 5);
        assert_eq!(super::SimDuration::from_secs(2).as_millis(), 2_000);
        assert_eq!(super::SimDuration::from_mins(3).as_millis(), 180_000);
        assert_eq!(super::SimDuration::from_hours(2).as_millis(), 7_200_000);
        assert_eq!(super::SimDuration::from_days(1).as_millis(), 86_400_000);
        assert_eq!(
            super::SimDuration::from_secs(u64::MAX).as_millis(),
            u64::MAX
        );

        let start = super::SimTime::from_millis(1_000);
        let later = start.saturating_add(super::SimDuration::from_secs(5));
        assert_eq!(later.as_millis(), 6_000);
        assert_eq!(
            later.saturating_sub(start),
            super::SimDuration::from_secs(5)
        );
        assert_eq!(
            start.saturating_sub(later),
            super::SimDuration::from_millis(0)
        );
        assert_eq!(
            super::SimTime::from_millis(u64::MAX)
                .saturating_add(super::SimDuration::from_millis(1))
                .as_millis(),
            u64::MAX
        );
    }

    #[test]
    fn splitmix64_vectors_and_rng_helpers() {
        let mut rng0 = super::SimRng::new(0);
        assert_eq!(rng0.next_u64(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(rng0.next_u64(), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(rng0.next_u64(), 0x06c4_5d18_8009_454f);

        let mut rng1 = super::SimRng::new(1);
        assert_eq!(rng1.next_u64(), 0x910a_2dec_8902_5cc1);

        assert_eq!(rng1.gen_range(0), 0);
        assert_eq!(rng1.gen_range(1), 0);
        for _ in 0..32 {
            assert!(rng1.gen_range(7) < 7);
            assert!(rng1.gen_index(5) < 5);
        }
        assert_eq!(rng1.gen_index(0), 0);
        assert_eq!(rng1.gen_index(1), 0);

        assert!(!rng1.chance_bps(0));
        assert!(rng1.chance_bps(super::BPS_SCALE));
        let mut hits = 0_usize;
        let mut rng_prob = super::SimRng::new(42);
        for _ in 0..1_000 {
            if rng_prob.chance_bps(5_000) {
                hits += 1;
            }
        }
        assert!((400..=600).contains(&hits));
    }

    #[test]
    fn config_validation_rejects_invalid_inputs() {
        let honest = super::SimNodeConfig {
            addr: addr(1),
            group: super::NetGroup::Asn(100),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 0,
        };
        let empty_mgr = super::SkeletonPeerManager::new(Vec::new(), 1);
        let mut cfg = base_config(Vec::new());
        assert_eq!(
            super::Simulation::new(1, cfg.clone(), empty_mgr).err(),
            Some(super::SimConfigError::EmptyNodes)
        );

        let too_many: Vec<_> = (0..=super::NODES_MAX)
            .map(|i| super::SimNodeConfig {
                addr: std::net::SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        10,
                        0,
                        u8::try_from(i / 256).unwrap(),
                        u8::try_from(i % 256).unwrap(),
                    )),
                    8333,
                ),
                group: super::NetGroup::Asn(u32::try_from(i).unwrap()),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 0,
            })
            .collect();
        assert_eq!(
            super::Simulation::new(
                1,
                base_config(too_many),
                super::SkeletonPeerManager::new(Vec::new(), 1),
            )
            .err(),
            Some(super::SimConfigError::TooManyNodes {
                count: super::NODES_MAX + 1,
                limit: super::NODES_MAX,
            })
        );

        cfg = base_config(vec![honest, honest]);
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1),).err(),
            Some(super::SimConfigError::DuplicateAddress(honest.addr))
        );

        cfg = base_config(vec![honest]);
        cfg.latency_min = super::SimDuration::from_millis(100);
        cfg.latency_max = super::SimDuration::from_millis(50);
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::InvertedLatency)
        );

        cfg = base_config(vec![honest]);
        cfg.tick_interval = super::SimDuration::from_millis(0);
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::ZeroTickInterval)
        );

        cfg = base_config(vec![honest]);
        cfg.block_interval = Some(super::SimDuration::from_millis(0));
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::ZeroBlockInterval)
        );

        cfg = base_config(vec![honest]);
        cfg.drop_bps = super::BPS_SCALE + 1;
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::DropRateOutOfRange(
                super::BPS_SCALE + 1
            ))
        );

        cfg = base_config(vec![honest]);
        cfg.bounds.max_automatic_outbound = super::OUTBOUND_AUTOMATIC_MAX + 1;
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::InvalidBounds)
        );

        cfg = base_config(vec![honest]);
        cfg.bounds.max_total_peers = super::TOTAL_PEERS_MAX + 1;
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::InvalidBounds)
        );

        cfg = base_config(vec![honest]);
        cfg.bounds.max_total_peers = 2;
        cfg.bounds.max_automatic_outbound = 3;
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::InvalidBounds)
        );

        cfg = base_config(vec![honest]);
        cfg.bounds.max_in_flight_per_peer = super::IN_FLIGHT_PER_PEER_MAX + 1;
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::InvalidBounds)
        );

        cfg = base_config(vec![honest]);
        cfg.liveness_bound = super::SimDuration::from_millis(0);
        assert_eq!(
            super::Simulation::new(1, cfg, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::ZeroLivenessBound)
        );
    }

    #[test]
    fn seed_replay_is_identical_and_different_seeds_diverge() {
        let nodes = vec![
            super::SimNodeConfig {
                addr: addr(1),
                group: super::NetGroup::Asn(1001),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            },
            super::SimNodeConfig {
                addr: addr(2),
                group: super::NetGroup::Asn(1002),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            },
            super::SimNodeConfig {
                addr: addr(3),
                group: super::NetGroup::Asn(1002),
                behavior: super::NodeBehavior::Silent,
                reachable: true,
                initial_height: 0,
            },
            super::SimNodeConfig {
                addr: addr(4),
                group: super::NetGroup::Ipv4Prefix16([198, 51]),
                behavior: super::NodeBehavior::Silent,
                reachable: true,
                initial_height: 0,
            },
        ];
        let candidates: Vec<_> = nodes
            .iter()
            .map(|node| super::CandidatePeer {
                addr: node.addr,
                group: node.group,
            })
            .collect();
        let config = base_config(nodes);

        let run = |seed: u64| {
            let mgr = super::SkeletonPeerManager::new(candidates.clone(), 4);
            let mut sim = super::Simulation::new(seed, config.clone(), mgr).unwrap();
            sim.run_until(
                super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_hours(1))
                    .saturating_add(super::SimDuration::from_secs(10)),
                100_000,
            )
            .unwrap()
        };

        let first = run(77);
        let replay = run(77);
        let other = run(78);

        assert_eq!(first, replay);
        assert_ne!(first.trace_hash, other.trace_hash);
        assert_eq!(first.seed, 77);
        assert!(first.steps > 1_000);
        assert!(first.connections_opened >= 2);
        assert!(first.messages_delivered >= 10);
        assert_eq!(first.best_tip_height, 16);
    }

    #[test]
    fn simulates_days_and_stays_on_honest_tip_with_silent_and_duplicate_group_nodes() {
        let mut nodes = Vec::new();
        for i in 1_u8..=8 {
            nodes.push(super::SimNodeConfig {
                addr: addr(i),
                group: super::NetGroup::Asn(5000),
                behavior: super::NodeBehavior::Silent,
                reachable: true,
                initial_height: 0,
            });
        }
        nodes.push(super::SimNodeConfig {
            addr: addr(20),
            group: super::NetGroup::Asn(9001),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 5,
        });
        nodes.push(super::SimNodeConfig {
            addr: addr(21),
            group: super::NetGroup::Ipv6Prefix32([0x20, 0x01, 0x0d, 0xb8]),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 5,
        });
        let candidates: Vec<_> = nodes
            .iter()
            .map(|node| super::CandidatePeer {
                addr: node.addr,
                group: node.group,
            })
            .collect();
        let mut config = base_config(nodes);
        config.tick_interval = super::SimDuration::from_secs(10);
        config.block_interval = Some(super::SimDuration::from_mins(10));
        config.drop_bps = 500;
        config.liveness_bound = super::SimDuration::from_mins(10);

        let mgr = super::SkeletonPeerManager::new(candidates, super::OUTBOUND_AUTOMATIC_MAX);
        let mut sim = super::Simulation::new(1234, config, mgr).unwrap();
        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_days(2)),
                500_000,
            )
            .unwrap();

        assert!(outcome.end_time >= super::SimTime::from_millis(86_400_000));
        assert!(outcome.best_tip_height >= 290);
        assert!(outcome.connections_closed >= 1);
    }

    #[test]
    fn reachability_drop_and_recovery_and_scheduled_disconnect() {
        let nodes = vec![
            super::SimNodeConfig {
                addr: addr(1),
                group: super::NetGroup::Asn(1),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 3,
            },
            super::SimNodeConfig {
                addr: addr(2),
                group: super::NetGroup::Asn(2),
                behavior: super::NodeBehavior::Honest,
                reachable: false,
                initial_height: 3,
            },
        ];
        let candidates: Vec<_> = nodes
            .iter()
            .map(|node| super::CandidatePeer {
                addr: node.addr,
                group: node.group,
            })
            .collect();
        let mut config = base_config(nodes);
        config.block_interval = Some(super::SimDuration::from_secs(30));
        config.liveness_bound = super::SimDuration::from_mins(2);

        let mgr = super::SkeletonPeerManager::new(candidates, 2);
        let mut sim = super::Simulation::new(9, config, mgr).unwrap();
        sim.schedule_reachability(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(10)),
            addr(1),
            false,
        )
        .unwrap();
        sim.schedule_reachability(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(20)),
            addr(2),
            true,
        )
        .unwrap();
        sim.schedule_disconnect(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(40)),
            super::PeerId::new(2),
        )
        .unwrap();

        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(2)),
                50_000,
            )
            .unwrap();
        assert!(outcome.connections_closed >= 2);
        assert!(outcome.best_tip_height >= 6);
        assert!(sim.now() > super::SimTime::ZERO);
        assert!(!sim.manager().snapshot().peers.is_empty());
    }

    struct BrokenManager {
        actions: Vec<super::PeerAction>,
        snapshot: super::ManagerSnapshot,
    }

    impl super::PeerManager for BrokenManager {
        fn addresses(&self) -> super::AddressView {
            super::AddressView::default()
        }

        fn handle(
            &mut self,
            _event: super::PeerEvent,
            _rng: &mut super::SimRng,
            actions: &mut Vec<super::PeerAction>,
        ) {
            actions.extend(self.actions.iter().copied());
        }

        fn snapshot(&self) -> super::ManagerSnapshot {
            self.snapshot.clone()
        }
    }

    #[test]
    fn invariant_checker_catches_every_violation() {
        let honest = super::SimNodeConfig {
            addr: addr(1),
            group: super::NetGroup::Asn(1),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 5,
        };
        let cfg = base_config(vec![honest]);

        let too_many_actions = BrokenManager {
            actions: vec![
                super::PeerAction::Disconnect {
                    peer: super::PeerId::new(99),
                };
                super::ACTIONS_PER_STEP_MAX + 1
            ],
            snapshot: super::ManagerSnapshot {
                peers: Vec::new(),
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, cfg.clone(), too_many_actions).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyActions {
                    count: super::ACTIONS_PER_STEP_MAX + 1,
                    limit: super::ACTIONS_PER_STEP_MAX,
                }
            ))
        );

        let dup_group = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(1),
                        group: super::NetGroup::Asn(7),
                        role: super::PeerRole::OutboundFull,
                        in_flight: 0,
                    },
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(2),
                        group: super::NetGroup::Asn(7),
                        role: super::PeerRole::BlockRelayOnly,
                        in_flight: 0,
                    },
                ],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, cfg.clone(), dup_group).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::DuplicateAutomaticGroup {
                    group: super::NetGroup::Asn(7),
                    first: super::PeerId::new(1),
                    second: super::PeerId::new(2),
                }
            ))
        );

        let manual_same_group = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(1),
                        group: super::NetGroup::Asn(7),
                        role: super::PeerRole::OutboundFull,
                        in_flight: 0,
                    },
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(2),
                        group: super::NetGroup::Asn(7),
                        role: super::PeerRole::Manual,
                        in_flight: 0,
                    },
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(3),
                        group: super::NetGroup::Asn(7),
                        role: super::PeerRole::Feeler,
                        in_flight: 0,
                    },
                ],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, cfg.clone(), manual_same_group).unwrap();
        assert_eq!(sim.step(), Ok(true));

        let mut small_bounds = cfg.clone();
        small_bounds.bounds.max_automatic_outbound = 1;
        let too_many_auto = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(1),
                        group: super::NetGroup::Asn(1),
                        role: super::PeerRole::OutboundFull,
                        in_flight: 0,
                    },
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(2),
                        group: super::NetGroup::Asn(2),
                        role: super::PeerRole::OutboundFull,
                        in_flight: 0,
                    },
                ],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, small_bounds, too_many_auto).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyAutomaticOutbound { count: 2, limit: 1 }
            ))
        );

        let mut tiny_total = cfg.clone();
        tiny_total.bounds.max_automatic_outbound = 1;
        tiny_total.bounds.max_total_peers = 1;
        let too_many_total = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(1),
                        group: super::NetGroup::Asn(1),
                        role: super::PeerRole::Manual,
                        in_flight: 0,
                    },
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(2),
                        group: super::NetGroup::Asn(2),
                        role: super::PeerRole::Manual,
                        in_flight: 0,
                    },
                ],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, tiny_total, too_many_total).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyTotalPeers { count: 2, limit: 1 }
            ))
        );

        let too_many_in_flight = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![super::ConnectedPeerView {
                    peer: super::PeerId::new(4),
                    group: super::NetGroup::Asn(1),
                    role: super::PeerRole::OutboundFull,
                    in_flight: super::IN_FLIGHT_PER_PEER_MAX + 1,
                }],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, cfg.clone(), too_many_in_flight).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyInFlight {
                    peer: super::PeerId::new(4),
                    count: super::IN_FLIGHT_PER_PEER_MAX + 1,
                    limit: super::IN_FLIGHT_PER_PEER_MAX,
                }
            ))
        );

        let mut fast_stale = cfg;
        fast_stale.liveness_bound = super::SimDuration::from_secs(3);
        let stale_manager = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: Vec::new(),
                best_tip_height: 0,
            },
        };
        let mut sim = super::Simulation::new(1, fast_stale, stale_manager).unwrap();
        let err = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(10)),
                100,
            )
            .unwrap_err();
        assert_eq!(
            err,
            super::SimError::Invariant(super::InvariantViolation::HonestTipStale {
                expected_height: 5,
                observed_height: 0,
                stalled_for: super::SimDuration::from_secs(4),
            })
        );
    }

    #[test]
    fn event_queue_bound_is_enforced() {
        let honest = super::SimNodeConfig {
            addr: addr(1),
            group: super::NetGroup::Asn(1),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 0,
        };
        let cfg = base_config(vec![honest]);
        let mgr = super::SkeletonPeerManager::new(Vec::new(), 1);
        let mut sim = super::Simulation::new(1, cfg, mgr).unwrap();
        let mut hit_full = false;
        for i in 0..=super::EVENTS_QUEUE_MAX {
            if sim
                .schedule_disconnect(
                    super::SimTime::from_millis(u64::try_from(i).unwrap()),
                    super::PeerId::new(999),
                )
                .is_err()
            {
                hit_full = true;
                break;
            }
        }
        assert!(hit_full);
    }

    #[test]
    fn skeleton_manager_handles_ping_oversized_headers_and_duplicate_connect() {
        let mut rng = super::SimRng::new(5);
        let mut mgr = super::SkeletonPeerManager::new(Vec::new(), 1);
        let mut actions = Vec::new();
        let now = super::SimTime::from_millis(1_000);

        <super::SkeletonPeerManager as super::PeerManager>::handle(
            &mut mgr,
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: addr(1),
                group: super::NetGroup::Asn(10),
                role: super::PeerRole::OutboundFull,
                now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Send {
                    peer: super::PeerId::new(1),
                    message: super::SimMessage::GetHeaders { from_height: 0 },
                },
                super::PeerAction::Send {
                    peer: super::PeerId::new(1),
                    message: super::SimMessage::GetAddr,
                },
            ]
        );

        actions.clear();
        <super::SkeletonPeerManager as super::PeerManager>::handle(
            &mut mgr,
            super::PeerEvent::Connected {
                peer: super::PeerId::new(2),
                addr: addr(2),
                group: super::NetGroup::Asn(10),
                role: super::PeerRole::OutboundFull,
                now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(2),
            }]
        );

        actions.clear();
        <super::SkeletonPeerManager as super::PeerManager>::handle(
            &mut mgr,
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Ping(77),
                now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Send {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Pong(77),
            }]
        );

        actions.clear();
        <super::SkeletonPeerManager as super::PeerManager>::handle(
            &mut mgr,
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Headers {
                    tip_height: 9999,
                    count: super::HEADERS_PER_MESSAGE_MAX + 1,
                },
                now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
            }]
        );
        assert_eq!(
            <super::SkeletonPeerManager as super::PeerManager>::snapshot(&mgr).best_tip_height,
            0
        );
    }

    #[test]
    fn rng_boundary_calls_do_not_advance_state_and_roles_classify() {
        let mut rng = super::SimRng::new(123);
        let before = rng;
        assert_eq!(rng.gen_range(0), 0);
        assert_eq!(rng, before);
        assert_eq!(rng.gen_range(1), 0);
        assert_eq!(rng, before);
        assert_eq!(rng.gen_index(0), 0);
        assert_eq!(rng, before);
        assert_eq!(rng.gen_index(1), 0);
        assert_eq!(rng, before);
        assert!(!rng.chance_bps(0));
        assert_eq!(rng, before);
        assert!(rng.chance_bps(super::BPS_SCALE));
        assert_eq!(rng, before);
        assert!(!rng.chance_bps(1) || rng != before);

        assert!(super::PeerRole::OutboundFull.is_automatic_outbound());
        assert!(super::PeerRole::BlockRelayOnly.is_automatic_outbound());
        assert!(!super::PeerRole::Feeler.is_automatic_outbound());
        assert!(!super::PeerRole::Manual.is_automatic_outbound());
    }

    #[test]
    fn config_validation_accepts_exact_upper_bounds() {
        let nodes: Vec<_> = (0..super::NODES_MAX)
            .map(|i| super::SimNodeConfig {
                addr: std::net::SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        10,
                        1,
                        u8::try_from(i / 256).unwrap(),
                        u8::try_from(i % 256).unwrap(),
                    )),
                    8333,
                ),
                group: super::NetGroup::Asn(u32::try_from(i).unwrap()),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 0,
            })
            .collect();
        let cfg = super::SimConfig {
            nodes,
            latency_min: super::SimDuration::from_millis(5),
            latency_max: super::SimDuration::from_millis(5),
            tick_interval: super::SimDuration::from_millis(1),
            block_interval: None,
            drop_bps: super::BPS_SCALE,
            bounds: super::PeerBounds::DEFAULT,
            liveness_bound: super::SimDuration::from_millis(1),
        };
        let mgr = super::SkeletonPeerManager::new(Vec::new(), super::OUTBOUND_AUTOMATIC_MAX + 5);
        let mut sim = super::Simulation::new(1, cfg, mgr).unwrap();
        let outcome = sim.run_until(super::SimTime::ZERO, 10).unwrap();
        assert_eq!(outcome.steps, 0);
        let outcome = sim.run_until(super::SimTime::from_millis(10), 1).unwrap();
        assert_eq!(outcome.steps, 1);
    }

    #[test]
    fn manual_feeler_timeout_poll_and_header_boundaries() {
        let mut rng = super::SimRng::new(99);
        let c1 = super::CandidatePeer {
            addr: addr(1),
            group: super::NetGroup::Asn(1),
        };
        let c2 = super::CandidatePeer {
            addr: addr(2),
            group: super::NetGroup::Asn(2),
        };
        let mut mgr =
            super::SkeletonPeerManager::new(vec![c1, c2], 1).with_manual_peers(vec![addr(3)]);
        let mut actions = Vec::new();
        let t0 = super::SimTime::from_millis(10_000);

        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(10),
                addr: addr(9),
                group: super::NetGroup::Asn(9),
                role: super::PeerRole::Feeler,
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(10),
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: addr(1),
                group: super::NetGroup::Asn(1),
                role: super::PeerRole::OutboundFull,
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(2),
                addr: addr(2),
                group: super::NetGroup::Asn(2),
                role: super::PeerRole::OutboundFull,
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(2),
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(3),
                addr: addr(3),
                group: super::NetGroup::Asn(1),
                role: super::PeerRole::Manual,
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.snapshot().peers.len(), 2);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(999),
                message: super::SimMessage::Headers {
                    tip_height: 500,
                    count: 1,
                },
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.snapshot().best_tip_height, 0);

        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Headers {
                    tip_height: 2_000,
                    count: super::HEADERS_PER_MESSAGE_MAX,
                },
                now: t0.saturating_add(super::SimDuration::from_secs(1)),
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.snapshot().best_tip_height, 2_000);

        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Headers {
                    tip_height: 1_000,
                    count: 1,
                },
                now: t0.saturating_add(super::SimDuration::from_secs(2)),
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.snapshot().best_tip_height, 2_000);

        actions.clear();
        let before_poll = t0
            .saturating_add(super::DEFAULT_POLL_INTERVAL)
            .saturating_sub(super::SimTime::from_millis(1));
        mgr.handle(
            super::PeerEvent::Tick {
                now: super::SimTime::from_millis(before_poll.as_millis()),
            },
            &mut rng,
            &mut actions,
        );
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, super::PeerAction::Send { .. }))
        );

        actions.clear();
        let at_poll = t0.saturating_add(super::DEFAULT_POLL_INTERVAL);
        mgr.handle(
            super::PeerEvent::Tick { now: at_poll },
            &mut rng,
            &mut actions,
        );
        let sends: Vec<_> = actions
            .iter()
            .filter(|a| matches!(a, super::PeerAction::Send { .. }))
            .collect();
        assert_eq!(sends.len(), 2);

        actions.clear();
        let just_before_timeout = t0
            .saturating_add(super::DEFAULT_PEER_TIMEOUT)
            .saturating_sub(super::SimTime::from_millis(1));
        mgr.handle(
            super::PeerEvent::Tick {
                now: super::SimTime::from_millis(just_before_timeout.as_millis()),
            },
            &mut rng,
            &mut actions,
        );
        assert!(
            mgr.snapshot()
                .peers
                .iter()
                .any(|p| p.peer == super::PeerId::new(3))
        );

        actions.clear();
        let at_timeout = t0.saturating_add(super::DEFAULT_PEER_TIMEOUT);
        mgr.handle(
            super::PeerEvent::Tick { now: at_timeout },
            &mut rng,
            &mut actions,
        );
        assert!(
            !mgr.snapshot()
                .peers
                .iter()
                .any(|p| p.peer == super::PeerId::new(3))
        );
        assert!(actions.contains(&super::PeerAction::Disconnect {
            peer: super::PeerId::new(3),
        }));
        assert!(actions.contains(&super::PeerAction::Dial {
            addr: addr(3),
            role: super::PeerRole::Manual,
        }));

        for id in 20_u64..40 {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr: addr(u8::try_from(id).unwrap()),
                    group: super::NetGroup::Asn(u32::try_from(id).unwrap()),
                    role: super::PeerRole::Manual,
                    now: at_timeout,
                },
                &mut rng,
                &mut actions,
            );
        }
        assert_eq!(mgr.snapshot().peers.len(), super::TOTAL_PEERS_MAX);
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(39),
            }]
        );
    }

    #[test]
    fn simulation_handles_header_cap_unknown_dial_drop_and_past_schedule() {
        let nodes = vec![super::SimNodeConfig {
            addr: addr(1),
            group: super::NetGroup::Asn(1),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 5_000,
        }];
        let mut cfg = base_config(nodes);
        cfg.block_interval = None;
        cfg.liveness_bound = super::SimDuration::from_hours(1);

        struct ScriptedManager {
            step: usize,
            got_headers: Vec<(u64, u16)>,
            got_pongs: Vec<u64>,
            peer: Option<super::PeerId>,
        }

        impl super::PeerManager for ScriptedManager {
            fn addresses(&self) -> super::AddressView {
                super::AddressView::default()
            }

            fn handle(
                &mut self,
                event: super::PeerEvent,
                _rng: &mut super::SimRng,
                actions: &mut Vec<super::PeerAction>,
            ) {
                match event {
                    super::PeerEvent::Tick { .. } => {
                        self.step += 1;
                        if self.step == 1 {
                            actions.push(super::PeerAction::Dial {
                                addr: addr(99),
                                role: super::PeerRole::OutboundFull,
                            });
                            actions.push(super::PeerAction::Dial {
                                addr: addr(1),
                                role: super::PeerRole::OutboundFull,
                            });
                            actions.push(super::PeerAction::Send {
                                peer: super::PeerId::new(999),
                                message: super::SimMessage::Ping(1),
                            });
                        }
                    }
                    super::PeerEvent::Connected { peer, .. } => {
                        self.peer = Some(peer);
                        actions.push(super::PeerAction::Send {
                            peer,
                            message: super::SimMessage::GetHeaders { from_height: 0 },
                        });
                        actions.push(super::PeerAction::Send {
                            peer,
                            message: super::SimMessage::Ping(42),
                        });
                        actions.push(super::PeerAction::Send {
                            peer,
                            message: super::SimMessage::Pong(7),
                        });
                    }
                    super::PeerEvent::Message { message, .. } => match message {
                        super::SimMessage::Headers { tip_height, count } => {
                            self.got_headers.push((tip_height, count));
                        }
                        super::SimMessage::Pong(nonce) => {
                            self.got_pongs.push(nonce);
                        }
                        super::SimMessage::GetHeaders { .. }
                        | super::SimMessage::Ping(_)
                        | super::SimMessage::GetAddr
                        | super::SimMessage::Addr(_) => {}
                    },
                    super::PeerEvent::DialFailed { .. } => {}
                    super::PeerEvent::Disconnected { .. } => {
                        self.peer = None;
                    }
                }
            }

            fn snapshot(&self) -> super::ManagerSnapshot {
                let best_tip_height = self.got_headers.last().map_or(0, |&(h, _)| h);
                super::ManagerSnapshot {
                    peers: Vec::new(),
                    best_tip_height,
                }
            }
        }

        let mgr = ScriptedManager {
            step: 0,
            got_headers: Vec::new(),
            got_pongs: Vec::new(),
            peer: None,
        };
        let mut sim = super::Simulation::new(11, cfg.clone(), mgr).unwrap();
        let _ = sim
            .run_until(super::SimTime::from_millis(5_000), 50)
            .unwrap();
        assert_eq!(
            sim.manager().got_headers,
            vec![(
                u64::from(super::HEADERS_PER_MESSAGE_MAX),
                super::HEADERS_PER_MESSAGE_MAX
            )]
        );
        assert_eq!(sim.manager().got_pongs, vec![42]);

        sim.schedule_reachability(super::SimTime::ZERO, addr(1), false)
            .unwrap();
        sim.schedule_disconnect(super::SimTime::ZERO, super::PeerId::new(1))
            .unwrap();
        let _ = sim
            .run_until(super::SimTime::from_millis(6_000), 10)
            .unwrap();
        assert!(sim.manager().peer.is_none());

        let mut drop_cfg = cfg;
        drop_cfg.drop_bps = super::BPS_SCALE;
        let drop_mgr = super::SkeletonPeerManager::new(
            vec![super::CandidatePeer {
                addr: addr(1),
                group: super::NetGroup::Asn(1),
            }],
            1,
        );
        let mut drop_sim = super::Simulation::new(1, drop_cfg, drop_mgr).unwrap();
        let drop_outcome = drop_sim
            .run_until(super::SimTime::from_millis(5_000), 50)
            .unwrap();
        assert_eq!(drop_outcome.connections_opened, 0);
    }

    #[test]
    fn rng_trace_hash_and_peer_id_exact_coverage() {
        assert_eq!(super::PeerId::new(42).get(), 42);

        let mut addr_rng = super::SimRng::new(11);
        let mut sim_rng = super::SimRng::new(11);
        for _ in 0..4 {
            assert_eq!(
                crate::addrman::AddrRng::next_u64(&mut addr_rng),
                sim_rng.next_u64()
            );
        }

        let mut rng = super::SimRng::new(7);
        let mut saw_nonzero = false;
        for _ in 0..32 {
            if rng.gen_index(5) > 0 {
                saw_nonzero = true;
            }
        }
        assert!(saw_nonzero);

        let mut probe = super::SimRng::new(100);
        let sample = u16::try_from(probe.gen_range(u64::from(super::BPS_SCALE))).unwrap();
        assert!(sample > 0 && sample < super::BPS_SCALE);
        let mut r1 = super::SimRng::new(100);
        let mut r2 = super::SimRng::new(100);
        assert!(!r1.chance_bps(sample));
        assert!(r2.chance_bps(sample + 1));

        let mut h = super::TraceHash::new(0);
        h.mix_u8(1);
        h.mix_u64(0x0102_0304_0506_0708);
        let mut expected = super::FNV_OFFSET_BASIS;
        for &byte in &[0_u8, 0, 0, 0, 0, 0, 0, 0, 1, 8, 7, 6, 5, 4, 3, 2, 1] {
            expected ^= u64::from(byte);
            expected = expected.wrapping_mul(super::FNV_PRIME);
        }
        assert_eq!(h.finish(), expected);
    }

    #[test]
    fn exact_bounds_latency_reachability_and_liveness_filters() {
        let n1 = super::SimNodeConfig {
            addr: addr(1),
            group: super::NetGroup::Asn(1),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 0,
        };
        let n2 = super::SimNodeConfig {
            addr: addr(2),
            group: super::NetGroup::Asn(2),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 0,
        };
        let mut cfg = base_config(vec![n1, n2]);
        cfg.latency_min = super::SimDuration::from_millis(50);
        cfg.latency_max = super::SimDuration::from_millis(50);
        cfg.block_interval = None;

        struct ExactBoundsManager {
            actions: Vec<super::PeerAction>,
            snapshot: super::ManagerSnapshot,
            connected_at: Vec<(super::PeerId, super::SimTime)>,
            disconnected: Vec<super::PeerId>,
            dialed: bool,
        }

        impl super::PeerManager for ExactBoundsManager {
            fn addresses(&self) -> super::AddressView {
                super::AddressView::default()
            }

            fn handle(
                &mut self,
                event: super::PeerEvent,
                _rng: &mut super::SimRng,
                actions: &mut Vec<super::PeerAction>,
            ) {
                match event {
                    super::PeerEvent::Tick { .. } => {
                        if !self.dialed {
                            self.dialed = true;
                            actions.extend(self.actions.iter().copied());
                        }
                    }
                    super::PeerEvent::Connected { peer, now, .. } => {
                        self.connected_at.push((peer, now));
                    }
                    super::PeerEvent::Disconnected { peer, .. } => {
                        self.disconnected.push(peer);
                    }
                    super::PeerEvent::Message { .. } | super::PeerEvent::DialFailed { .. } => {}
                }
            }

            fn snapshot(&self) -> super::ManagerSnapshot {
                self.snapshot.clone()
            }
        }

        let max_actions = vec![
            super::PeerAction::Disconnect {
                peer: super::PeerId::new(99),
            };
            super::ACTIONS_PER_STEP_MAX
        ];
        let mut peers = Vec::new();
        for i in 0..super::OUTBOUND_FULL_MAX {
            peers.push(super::ConnectedPeerView {
                peer: super::PeerId::new(u64::try_from(i + 1).unwrap()),
                group: super::NetGroup::Asn(u32::try_from(i + 1).unwrap()),
                role: super::PeerRole::OutboundFull,
                in_flight: super::IN_FLIGHT_PER_PEER_MAX,
            });
        }
        for i in super::OUTBOUND_FULL_MAX..super::OUTBOUND_AUTOMATIC_MAX {
            peers.push(super::ConnectedPeerView {
                peer: super::PeerId::new(u64::try_from(i + 1).unwrap()),
                group: super::NetGroup::Asn(u32::try_from(i + 1).unwrap()),
                role: super::PeerRole::BlockRelayOnly,
                in_flight: super::IN_FLIGHT_PER_PEER_MAX,
            });
        }
        for i in super::OUTBOUND_AUTOMATIC_MAX..super::TOTAL_PEERS_MAX {
            peers.push(super::ConnectedPeerView {
                peer: super::PeerId::new(u64::try_from(i + 1).unwrap()),
                group: super::NetGroup::Asn(u32::try_from(i + 1).unwrap()),
                role: super::PeerRole::Manual,
                in_flight: super::IN_FLIGHT_PER_PEER_MAX,
            });
        }
        let exact_mgr = ExactBoundsManager {
            actions: max_actions,
            snapshot: super::ManagerSnapshot {
                peers,
                best_tip_height: 0,
            },
            connected_at: Vec::new(),
            disconnected: Vec::new(),
            dialed: false,
        };
        let mut sim = super::Simulation::new(1, cfg.clone(), exact_mgr).unwrap();
        let outcome = sim
            .run_until(super::SimTime::from_millis(1_000), 10)
            .unwrap();
        assert_eq!(outcome.steps, 1);
        assert_eq!(outcome.end_time, super::SimTime::from_millis(1_000));

        let latency_mgr = ExactBoundsManager {
            actions: vec![
                super::PeerAction::Dial {
                    addr: addr(1),
                    role: super::PeerRole::OutboundFull,
                },
                super::PeerAction::Dial {
                    addr: addr(2),
                    role: super::PeerRole::OutboundFull,
                },
                super::PeerAction::Send {
                    peer: super::PeerId::new(999),
                    message: super::SimMessage::Ping(1),
                },
            ],
            snapshot: super::ManagerSnapshot {
                peers: Vec::new(),
                best_tip_height: 0,
            },
            connected_at: Vec::new(),
            disconnected: Vec::new(),
            dialed: false,
        };
        let mut sim = super::Simulation::new(2, cfg.clone(), latency_mgr).unwrap();
        let outcome = sim
            .run_until(super::SimTime::from_millis(1_500), 10)
            .unwrap();
        assert_eq!(outcome.steps, 3);
        assert_eq!(
            sim.manager().connected_at,
            vec![
                (super::PeerId::new(1), super::SimTime::from_millis(1_050)),
                (super::PeerId::new(2), super::SimTime::from_millis(1_050)),
            ]
        );
        sim.schedule_reachability(super::SimTime::from_millis(1_600), addr(2), true)
            .unwrap();
        sim.schedule_reachability(super::SimTime::from_millis(1_700), addr(1), false)
            .unwrap();
        let _ = sim
            .run_until(super::SimTime::from_millis(1_800), 10)
            .unwrap();
        assert_eq!(sim.manager().disconnected, vec![super::PeerId::new(1)]);

        let filter_nodes = vec![
            super::SimNodeConfig {
                addr: addr(1),
                group: super::NetGroup::Asn(1),
                behavior: super::NodeBehavior::Honest,
                reachable: false,
                initial_height: 100,
            },
            super::SimNodeConfig {
                addr: addr(2),
                group: super::NetGroup::Asn(2),
                behavior: super::NodeBehavior::Silent,
                reachable: true,
                initial_height: 100,
            },
        ];
        let mut filter_cfg = base_config(filter_nodes);
        filter_cfg.liveness_bound = super::SimDuration::from_secs(2);
        let idle_mgr = ExactBoundsManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: Vec::new(),
                best_tip_height: 0,
            },
            connected_at: Vec::new(),
            disconnected: Vec::new(),
            dialed: true,
        };
        let mut filter_sim = super::Simulation::new(3, filter_cfg, idle_mgr).unwrap();
        assert!(
            filter_sim
                .run_until(super::SimTime::from_millis(10_000), 20)
                .is_ok()
        );
    }

    #[test]
    fn skeleton_manager_dial_selection_roles_manual_and_feeler_edge_cases() {
        let c1 = super::CandidatePeer {
            addr: addr(1),
            group: super::NetGroup::Asn(1),
        };
        let c2 = super::CandidatePeer {
            addr: addr(2),
            group: super::NetGroup::Asn(2),
        };
        let c1_dup = super::CandidatePeer {
            addr: addr(3),
            group: super::NetGroup::Asn(1),
        };

        let mut rng_zero = super::SimRng::new(0);
        let mut zero_seed = None;
        for seed in 0_u64..32 {
            let mut probe = super::SimRng::new(seed);
            if probe.gen_index(2) == 0 {
                zero_seed = Some(seed);
                break;
            }
        }
        let mut rng = super::SimRng::new(zero_seed.unwrap());
        let mut mgr = super::SkeletonPeerManager::new(vec![c1, c2], 2);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick {
                now: super::SimTime::from_millis(1_000),
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Dial {
                    addr: addr(1),
                    role: super::PeerRole::BlockRelayOnly,
                },
                super::PeerAction::Dial {
                    addr: addr(2),
                    role: super::PeerRole::OutboundFull,
                },
            ]
        );

        let mut dup_mgr = super::SkeletonPeerManager::new(vec![c1, c1_dup], 2);
        actions.clear();
        dup_mgr.handle(
            super::PeerEvent::Tick {
                now: super::SimTime::from_millis(1_000),
            },
            &mut rng_zero,
            &mut actions,
        );
        assert_eq!(actions.len(), 1);

        let mut two_slot_mgr =
            super::SkeletonPeerManager::new(vec![c1, c2], 2).with_manual_peers(vec![addr(1)]);
        actions.clear();
        two_slot_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: addr(1),
                group: super::NetGroup::Asn(1),
                role: super::PeerRole::Manual,
                now: super::SimTime::from_millis(1_000),
            },
            &mut rng_zero,
            &mut actions,
        );
        actions.clear();
        two_slot_mgr.handle(
            super::PeerEvent::Tick {
                now: super::SimTime::from_millis(1_000),
            },
            &mut rng_zero,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: addr(2),
                role: super::PeerRole::BlockRelayOnly,
            }]
        );

        actions.clear();
        two_slot_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(2),
                addr: addr(2),
                group: super::NetGroup::Asn(2),
                role: super::PeerRole::OutboundFull,
                now: super::SimTime::from_millis(1_000),
            },
            &mut rng_zero,
            &mut actions,
        );
        let c3 = super::CandidatePeer {
            addr: addr(4),
            group: super::NetGroup::Asn(4),
        };
        let mut second_slot_mgr = super::SkeletonPeerManager::new(vec![c2, c3], 2);
        actions.clear();
        second_slot_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: addr(2),
                group: super::NetGroup::Asn(2),
                role: super::PeerRole::OutboundFull,
                now: super::SimTime::from_millis(1_000),
            },
            &mut rng_zero,
            &mut actions,
        );
        actions.clear();
        second_slot_mgr.handle(
            super::PeerEvent::Tick {
                now: super::SimTime::from_millis(1_000),
            },
            &mut rng_zero,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: addr(4),
                role: super::PeerRole::OutboundFull,
            }]
        );

        actions.clear();
        second_slot_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(2),
                addr: addr(4),
                group: super::NetGroup::Asn(4),
                role: super::PeerRole::OutboundFull,
                now: super::SimTime::from_millis(1_000),
            },
            &mut rng_zero,
            &mut actions,
        );
        assert_eq!(second_slot_mgr.snapshot().peers.len(), 2);

        let mut feeler_dials = 0_usize;
        let mut no_dials = 0_usize;
        let mut feeler_rng = super::SimRng::new(55);
        for _ in 0..80 {
            actions.clear();
            second_slot_mgr.handle(
                super::PeerEvent::Tick {
                    now: super::SimTime::from_millis(1_000),
                },
                &mut feeler_rng,
                &mut actions,
            );
            if actions.is_empty() {
                no_dials += 1;
            } else {
                assert!(matches!(
                    actions[0],
                    super::PeerAction::Dial {
                        role: super::PeerRole::Feeler,
                        ..
                    }
                ));
                feeler_dials += 1;
            }
        }
        assert!(feeler_dials > 0);
        assert!(no_dials > 0);

        let mut empty_full_mgr = super::SkeletonPeerManager::new(Vec::new(), 0);
        for _ in 0..20 {
            actions.clear();
            empty_full_mgr.handle(
                super::PeerEvent::Tick {
                    now: super::SimTime::from_millis(1_000),
                },
                &mut feeler_rng,
                &mut actions,
            );
            assert!(actions.is_empty());
        }

        let mut full_manual_mgr =
            super::SkeletonPeerManager::new(Vec::new(), 0).with_manual_peers(vec![addr(250)]);
        for id in 1_u64..=u64::try_from(super::TOTAL_PEERS_MAX).unwrap() {
            actions.clear();
            full_manual_mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr: addr(u8::try_from(id).unwrap()),
                    group: super::NetGroup::Asn(u32::try_from(id).unwrap()),
                    role: super::PeerRole::Manual,
                    now: super::SimTime::from_millis(1_000),
                },
                &mut feeler_rng,
                &mut actions,
            );
        }
        actions.clear();
        full_manual_mgr.handle(
            super::PeerEvent::Tick {
                now: super::SimTime::from_millis(1_000),
            },
            &mut feeler_rng,
            &mut actions,
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn reachability_drop_does_not_double_close_when_manager_disconnects_sibling() {
        let nodes = vec![super::SimNodeConfig {
            addr: addr(1),
            group: super::NetGroup::Asn(1),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 0,
        }];
        let mut cfg = base_config(nodes);
        cfg.latency_min = super::SimDuration::from_millis(10);
        cfg.latency_max = super::SimDuration::from_millis(10);
        cfg.block_interval = None;

        struct SiblingDisconnector {
            dialed: bool,
            connected: Vec<super::PeerId>,
            disconnected: Vec<super::PeerId>,
        }

        impl super::PeerManager for SiblingDisconnector {
            fn addresses(&self) -> super::AddressView {
                super::AddressView::default()
            }

            fn handle(
                &mut self,
                event: super::PeerEvent,
                _rng: &mut super::SimRng,
                actions: &mut Vec<super::PeerAction>,
            ) {
                match event {
                    super::PeerEvent::Tick { .. } => {
                        if !self.dialed {
                            self.dialed = true;
                            actions.push(super::PeerAction::Dial {
                                addr: addr(1),
                                role: super::PeerRole::OutboundFull,
                            });
                            actions.push(super::PeerAction::Dial {
                                addr: addr(1),
                                role: super::PeerRole::Manual,
                            });
                        }
                    }
                    super::PeerEvent::Connected { peer, .. } => {
                        self.connected.push(peer);
                    }
                    super::PeerEvent::Disconnected { peer, .. } => {
                        self.disconnected.push(peer);
                        for &other in &self.connected {
                            if other != peer {
                                actions.push(super::PeerAction::Disconnect { peer: other });
                            }
                        }
                    }
                    super::PeerEvent::Message { .. } | super::PeerEvent::DialFailed { .. } => {}
                }
            }

            fn snapshot(&self) -> super::ManagerSnapshot {
                super::ManagerSnapshot {
                    peers: Vec::new(),
                    best_tip_height: 0,
                }
            }
        }

        let mgr = SiblingDisconnector {
            dialed: false,
            connected: Vec::new(),
            disconnected: Vec::new(),
        };
        let mut sim = super::Simulation::new(1, cfg, mgr).unwrap();
        sim.schedule_reachability(super::SimTime::from_millis(1_500), addr(1), false)
            .unwrap();
        let outcome = sim
            .run_until(super::SimTime::from_millis(1_600), 20)
            .unwrap();
        assert_eq!(outcome.connections_opened, 2);
        assert_eq!(outcome.connections_closed, 2);
        assert_eq!(sim.manager().disconnected, vec![super::PeerId::new(1)]);
    }

    #[test]
    fn per_peer_polling_alternates_and_empty_headers_do_not_advance_tip() {
        let mut rng = super::SimRng::new(7);
        let mut mgr = super::SkeletonPeerManager::new(Vec::new(), 2);
        let mut actions = Vec::new();
        let t0 = super::SimTime::from_millis(1_000);

        for id in 1_u64..=2 {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr: addr(u8::try_from(id).unwrap()),
                    group: super::NetGroup::Asn(u32::try_from(id).unwrap()),
                    role: super::PeerRole::OutboundFull,
                    now: t0,
                },
                &mut rng,
                &mut actions,
            );
        }

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Headers {
                    tip_height: 9_999,
                    count: 0,
                },
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.snapshot().best_tip_height, 0);

        actions.clear();
        let t1 = t0.saturating_add(super::DEFAULT_POLL_INTERVAL);
        mgr.handle(super::PeerEvent::Tick { now: t1 }, &mut rng, &mut actions);
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Send {
                    peer: super::PeerId::new(1),
                    message: super::SimMessage::GetHeaders { from_height: 0 },
                },
                super::PeerAction::Send {
                    peer: super::PeerId::new(2),
                    message: super::SimMessage::GetHeaders { from_height: 0 },
                },
            ]
        );

        actions.clear();
        let t2 = t1.saturating_add(super::DEFAULT_POLL_INTERVAL);
        mgr.handle(super::PeerEvent::Tick { now: t2 }, &mut rng, &mut actions);
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Send {
                    peer: super::PeerId::new(1),
                    message: super::SimMessage::Ping(1),
                },
                super::PeerAction::Send {
                    peer: super::PeerId::new(2),
                    message: super::SimMessage::Ping(2),
                },
            ]
        );

        actions.clear();
        let t3 = t2.saturating_add(super::DEFAULT_POLL_INTERVAL);
        mgr.handle(super::PeerEvent::Tick { now: t3 }, &mut rng, &mut actions);
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Send {
                    peer: super::PeerId::new(1),
                    message: super::SimMessage::GetHeaders { from_height: 0 },
                },
                super::PeerAction::Send {
                    peer: super::PeerId::new(2),
                    message: super::SimMessage::GetHeaders { from_height: 0 },
                },
            ]
        );
    }

    #[test]
    fn skeleton_manager_rejects_duplicate_addr_and_bounds_dials_by_remaining_slots() {
        let mut rng = super::SimRng::new(19);
        let t0 = super::SimTime::from_millis(1_000);
        let mut actions = Vec::new();

        let candidates = vec![
            super::CandidatePeer {
                addr: addr(100),
                group: super::NetGroup::Asn(100),
            },
            super::CandidatePeer {
                addr: addr(101),
                group: super::NetGroup::Asn(101),
            },
        ];
        let mut mgr = super::SkeletonPeerManager::new(candidates, 4).with_manual_peers(vec![
            addr(100),
            addr(100),
            addr(102),
            addr(103),
        ]);

        for id in 1_u64..=u64::try_from(super::TOTAL_PEERS_MAX - 2).unwrap() {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr: addr(u8::try_from(id).unwrap()),
                    group: super::NetGroup::Asn(u32::try_from(id).unwrap()),
                    role: super::PeerRole::Manual,
                    now: t0,
                },
                &mut rng,
                &mut actions,
            );
        }

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(90),
                addr: addr(1),
                group: super::NetGroup::Asn(90),
                role: super::PeerRole::Manual,
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(90),
            }]
        );

        actions.clear();
        mgr.handle(super::PeerEvent::Tick { now: t0 }, &mut rng, &mut actions);
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Dial {
                    addr: addr(100),
                    role: super::PeerRole::Manual,
                },
                super::PeerAction::Dial {
                    addr: addr(102),
                    role: super::PeerRole::Manual,
                },
            ]
        );

        let mut shared_slot_mgr = super::SkeletonPeerManager::new(
            vec![
                super::CandidatePeer {
                    addr: addr(100),
                    group: super::NetGroup::Asn(100),
                },
                super::CandidatePeer {
                    addr: addr(101),
                    group: super::NetGroup::Asn(101),
                },
            ],
            4,
        )
        .with_manual_peers(vec![addr(100), addr(100)]);
        for id in 1_u64..=u64::try_from(super::TOTAL_PEERS_MAX - 2).unwrap() {
            actions.clear();
            shared_slot_mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr: addr(u8::try_from(id).unwrap()),
                    group: super::NetGroup::Asn(u32::try_from(id).unwrap()),
                    role: super::PeerRole::Manual,
                    now: t0,
                },
                &mut rng,
                &mut actions,
            );
        }
        actions.clear();
        shared_slot_mgr.handle(super::PeerEvent::Tick { now: t0 }, &mut rng, &mut actions);
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Dial {
                    addr: addr(100),
                    role: super::PeerRole::Manual,
                },
                super::PeerAction::Dial {
                    addr: addr(101),
                    role: super::PeerRole::BlockRelayOnly,
                },
            ]
        );
    }

    #[test]
    fn time_overflow_stops_periodic_reschedule_and_handles_full_u64_latency_span() {
        assert_eq!(
            super::SimTime::from_millis(10).checked_add(super::SimDuration::from_millis(5)),
            Some(super::SimTime::from_millis(15))
        );
        assert_eq!(
            super::SimTime::from_millis(u64::MAX).checked_add(super::SimDuration::from_millis(1)),
            None
        );

        let nodes = vec![super::SimNodeConfig {
            addr: addr(1),
            group: super::NetGroup::Asn(1),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 0,
        }];
        let mut cfg = base_config(nodes);
        cfg.latency_min = super::SimDuration::from_millis(0);
        cfg.latency_max = super::SimDuration::from_millis(u64::MAX);
        cfg.tick_interval = super::SimDuration::from_millis(u64::MAX);
        cfg.block_interval = Some(super::SimDuration::from_millis(u64::MAX));
        cfg.liveness_bound = super::SimDuration::from_millis(u64::MAX);

        let mgr = super::SkeletonPeerManager::new(
            vec![super::CandidatePeer {
                addr: addr(1),
                group: super::NetGroup::Asn(1),
            }],
            1,
        );
        let mut sim = super::Simulation::new(1, cfg, mgr).unwrap();
        assert_eq!(sim.step(), Ok(true));
        assert_eq!(sim.now(), super::SimTime::from_millis(u64::MAX));
        assert_eq!(sim.step(), Ok(true));
        assert_eq!(sim.step(), Ok(false));
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> std::net::SocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)),
            8333,
        )
    }

    fn flood_node(octet: u8, asn: u32) -> super::SimNodeConfig {
        super::SimNodeConfig {
            addr: addr(octet),
            group: super::NetGroup::Asn(asn),
            behavior: super::NodeBehavior::AddrFlood,
            reachable: true,
            initial_height: 0,
        }
    }

    #[test]
    fn addr_batch_writes_v1_and_v2_payloads_of_the_addresses_it_names() {
        for (version, msg_type) in [
            (super::AddrVersion::V1, crate::protocol::ADDR),
            (super::AddrVersion::V2, crate::protocol::ADDRV2),
        ] {
            let batch = super::AddrBatch {
                version,
                prefix: [23, 1],
                first: u16::MAX,
                count: 3,
            };
            let message = batch.message();
            assert_eq!(message.msg_type(), msg_type);
            let mut bucket = crate::addr_relay::AddrBucket::getaddr_sent(0);
            let received = bucket.receive(&message, 0).unwrap();
            assert_eq!(
                received
                    .accepted()
                    .iter()
                    .map(|entry| entry.addr)
                    .collect::<Vec<_>>(),
                [v4(23, 1, 255, 255), v4(23, 1, 0, 0), v4(23, 1, 0, 1)]
            );
            assert_eq!(received.rate_limited(), 0);

            let full = super::AddrBatch {
                count: 1_000,
                ..batch
            };
            assert!(!full.is_oversized());
            assert_eq!(
                bucket.receive(&full.message(), 0).unwrap().accepted().len(),
                998
            );
            let oversized = super::AddrBatch {
                count: 1_001,
                ..batch
            };
            assert!(oversized.is_oversized());
            assert_eq!(
                bucket.receive(&oversized.message(), 0).err(),
                Some(crate::addr_relay::AddrError::TooMany(1_001))
            );
            assert_eq!(
                batch.group(),
                crate::netgroup::NetGroup::Ipv4Prefix16([23, 1])
            );
        }
    }

    #[test]
    fn skeleton_manager_takes_addresses_at_the_bucket_rate_only_from_relay_peers() {
        let mut rng = super::SimRng::new(9);
        let mut mgr = super::SkeletonPeerManager::new(Vec::new(), 2).with_address_key([7; 32]);
        let mut actions = Vec::new();
        let start = super::SimTime::from_millis(1_000);
        let roles = [
            super::PeerRole::OutboundFull,
            super::PeerRole::BlockRelayOnly,
            super::PeerRole::Manual,
        ];
        for (id, role) in (1_u8..).zip(roles) {
            <super::SkeletonPeerManager as super::PeerManager>::handle(
                &mut mgr,
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(u64::from(id)),
                    addr: addr(id),
                    group: super::NetGroup::Asn(u32::from(id)),
                    role,
                    now: start,
                },
                &mut rng,
                &mut actions,
            );
        }
        let get_addr: Vec<_> = actions
            .iter()
            .filter_map(|action| match action {
                super::PeerAction::Send {
                    peer,
                    message: super::SimMessage::GetAddr,
                } => Some(peer.get()),
                _ => None,
            })
            .collect();
        assert_eq!(get_addr, vec![1, 3]);

        let mut send = |mgr: &mut super::SkeletonPeerManager, peer: u64, batch, now| {
            let mut actions = Vec::new();
            <super::SkeletonPeerManager as super::PeerManager>::handle(
                mgr,
                super::PeerEvent::Message {
                    peer: super::PeerId::new(peer),
                    message: super::SimMessage::Addr(batch),
                    now,
                },
                &mut rng,
                &mut actions,
            );
            actions
        };
        let accepted = |mgr: &super::SkeletonPeerManager| -> Vec<(u64, u64)> {
            <super::SkeletonPeerManager as super::PeerManager>::addresses(mgr)
                .accepted
                .iter()
                .map(|accepted| (accepted.peer.get(), accepted.count))
                .collect()
        };
        let batch = |first: u16, count: u16| super::AddrBatch {
            version: super::AddrVersion::V1,
            prefix: [23, 0],
            first,
            count,
        };

        assert_eq!(send(&mut mgr, 1, batch(0, 1_000), start), vec![]);
        assert_eq!(send(&mut mgr, 1, batch(1_000, 1_000), start), vec![]);
        assert_eq!(accepted(&mgr), vec![(1, 1_001), (2, 0), (3, 0)]);
        let view = <super::SkeletonPeerManager as super::PeerManager>::addresses(&mgr);
        assert!(view.new >= 1);
        assert!(view.new <= crate::addrman::BUCKET_SIZE);
        assert_eq!(view.tried, 0);

        let almost = start.saturating_add(super::SimDuration::from_millis(9_999));
        assert_eq!(send(&mut mgr, 1, batch(5_000, 1), almost), vec![]);
        assert_eq!(accepted(&mgr), vec![(1, 1_001), (2, 0), (3, 0)]);
        let refilled = start.saturating_add(super::SimDuration::from_secs(10));
        assert_eq!(send(&mut mgr, 1, batch(5_000, 1), refilled), vec![]);
        assert_eq!(accepted(&mgr), vec![(1, 1_002), (2, 0), (3, 0)]);

        assert_eq!(send(&mut mgr, 2, batch(0, 1_000), start), vec![]);
        assert_eq!(
            send(&mut mgr, 2, batch(0, 1_001), start),
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(2)
            }]
        );
        assert_eq!(send(&mut mgr, 3, batch(0, 7), start), vec![]);
        assert_eq!(accepted(&mgr), vec![(1, 1_002), (3, 7)]);

        assert_eq!(
            send(&mut mgr, 1, batch(0, 1_001), refilled),
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
            }]
        );
        assert_eq!(accepted(&mgr), vec![(3, 7)]);
    }

    #[test]
    fn address_flood_keeps_rate_size_and_table_bounds() {
        let nodes = vec![
            super::SimNodeConfig {
                addr: addr(1),
                group: super::NetGroup::Asn(1),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 3,
            },
            flood_node(2, 2),
            flood_node(3, 3),
        ];
        let candidates: Vec<_> = nodes
            .iter()
            .map(|node| super::CandidatePeer {
                addr: node.addr,
                group: node.group,
            })
            .collect();
        let mut config = base_config(nodes);
        config.block_interval = Some(super::SimDuration::from_mins(1));
        let mgr = super::SkeletonPeerManager::new(candidates, super::OUTBOUND_AUTOMATIC_MAX)
            .with_address_key([3; 32]);
        let mut sim = super::Simulation::new(180, config, mgr).unwrap();
        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(5)),
                1_000_000,
            )
            .unwrap();

        assert!(outcome.best_tip_height >= 7);
        assert!(outcome.connections_closed >= 4);
        let view = <super::SkeletonPeerManager as super::PeerManager>::addresses(sim.manager());
        assert!(view.new > crate::addrman::BUCKET_SIZE);
        assert!(view.new <= super::ADDR_FLOOD_PREFIXES.len() * crate::addrman::BUCKET_SIZE);
        assert_eq!(view.tried, 0);
    }

    struct AddrLiar {
        getaddr: bool,
        accepted_base: u64,
        refill_secs: Option<u64>,
        new: usize,
        tried: usize,
        keep_oversized: bool,
        now: super::SimTime,
        peer: Option<(super::PeerId, super::SimTime)>,
        addr_seen: bool,
        versions_seen: [bool; 2],
    }

    impl AddrLiar {
        fn new(getaddr: bool) -> Self {
            Self {
                getaddr,
                accepted_base: 0,
                refill_secs: None,
                new: 0,
                tried: 0,
                keep_oversized: false,
                now: super::SimTime::ZERO,
                peer: None,
                addr_seen: false,
                versions_seen: [false; 2],
            }
        }
    }

    impl super::PeerManager for AddrLiar {
        fn handle(
            &mut self,
            event: super::PeerEvent,
            _rng: &mut super::SimRng,
            actions: &mut Vec<super::PeerAction>,
        ) {
            match event {
                super::PeerEvent::Tick { now } => {
                    self.now = now;
                    match self.peer {
                        None => actions.push(super::PeerAction::Dial {
                            addr: addr(1),
                            role: super::PeerRole::OutboundFull,
                        }),
                        Some((peer, _)) => actions.push(super::PeerAction::Send {
                            peer,
                            message: super::SimMessage::Ping(1),
                        }),
                    }
                }
                super::PeerEvent::Connected { peer, now, .. } => {
                    self.now = now;
                    self.peer = Some((peer, now));
                    let message = if self.getaddr {
                        super::SimMessage::GetAddr
                    } else {
                        super::SimMessage::Ping(0)
                    };
                    actions.push(super::PeerAction::Send { peer, message });
                }
                super::PeerEvent::Message { peer, message, now } => {
                    self.now = now;
                    if let super::SimMessage::Addr(batch) = message {
                        self.addr_seen = true;
                        match batch.version {
                            super::AddrVersion::V1 => self.versions_seen[0] = true,
                            super::AddrVersion::V2 => self.versions_seen[1] = true,
                        }
                        if batch.is_oversized() && !self.keep_oversized {
                            self.peer = None;
                            actions.push(super::PeerAction::Disconnect { peer });
                        }
                    }
                }
                super::PeerEvent::DialFailed { .. } => {}
                super::PeerEvent::Disconnected { now, .. } => {
                    self.now = now;
                    self.peer = None;
                }
            }
        }

        fn snapshot(&self) -> super::ManagerSnapshot {
            super::ManagerSnapshot {
                peers: self
                    .peer
                    .iter()
                    .map(|&(peer, _)| super::ConnectedPeerView {
                        peer,
                        group: super::NetGroup::Asn(1),
                        role: super::PeerRole::OutboundFull,
                        in_flight: 0,
                    })
                    .collect(),
                best_tip_height: 0,
            }
        }

        fn addresses(&self) -> super::AddressView {
            super::AddressView {
                new: if self.addr_seen { self.new } else { 0 },
                tried: self.tried,
                accepted: self
                    .peer
                    .iter()
                    .map(|&(peer, connected)| {
                        let elapsed = self.now.as_secs() - connected.as_secs();
                        let refilled = self.refill_secs.map_or(0, |secs| elapsed / secs);
                        super::AddressesAccepted {
                            peer,
                            count: self.accepted_base + refilled,
                        }
                    })
                    .collect(),
            }
        }
    }

    fn run_liar(liar: AddrLiar, mins: u64) -> Result<super::SimOutcome, super::SimError> {
        let mut sim = super::Simulation::new(4, base_config(vec![flood_node(1, 1)]), liar).unwrap();
        sim.run_until(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(mins)),
            1_000_000,
        )
    }

    fn violation(result: Result<super::SimOutcome, super::SimError>) -> super::InvariantViolation {
        match result {
            Err(super::SimError::Invariant(violation)) => violation,
            other => panic!("expected an invariant violation, got {other:?}"),
        }
    }

    #[test]
    fn address_invariants_catch_a_manager_over_the_rate() {
        let exact = AddrLiar {
            accepted_base: super::ADDR_RATE_BURST,
            refill_secs: Some(super::ADDR_RATE_REFILL_SECS),
            ..AddrLiar::new(true)
        };
        assert!(run_liar(exact, 3).is_ok());

        let over = AddrLiar {
            accepted_base: super::ADDR_RATE_BURST + 1,
            refill_secs: Some(super::ADDR_RATE_REFILL_SECS),
            ..AddrLiar::new(true)
        };
        assert_eq!(
            violation(run_liar(over, 3)),
            super::InvariantViolation::AddrRateExceeded {
                peer: super::PeerId::new(1),
                accepted: 1_002,
                limit: 1_001,
            }
        );

        let refill_too_fast = AddrLiar {
            accepted_base: super::ADDR_RATE_BURST,
            refill_secs: Some(super::ADDR_RATE_REFILL_SECS / 2),
            ..AddrLiar::new(true)
        };
        assert!(matches!(
            violation(run_liar(refill_too_fast, 3)),
            super::InvariantViolation::AddrRateExceeded {
                accepted: 1_002,
                limit: 1_001,
                ..
            }
        ));

        let without_getaddr = AddrLiar {
            accepted_base: 1,
            ..AddrLiar::new(false)
        };
        assert_eq!(
            violation(run_liar(without_getaddr, 3)),
            super::InvariantViolation::AddrRateExceeded {
                peer: super::PeerId::new(1),
                accepted: 1,
                limit: 0,
            }
        );
    }

    #[test]
    fn address_invariants_catch_an_oversized_addr_with_or_without_getaddr() {
        for getaddr in [true, false] {
            let mut sim = super::Simulation::new(
                4,
                base_config(vec![flood_node(1, 1)]),
                AddrLiar::new(getaddr),
            )
            .unwrap();
            sim.run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(10)),
                1_000_000,
            )
            .unwrap();
            assert_eq!(sim.manager().versions_seen, [true, true]);
            let keep = AddrLiar {
                keep_oversized: true,
                ..AddrLiar::new(getaddr)
            };
            match violation(run_liar(keep, 10)) {
                super::InvariantViolation::OversizedAddrKept { peer, count } => {
                    assert_eq!(peer, super::PeerId::new(1));
                    assert!(count > 1_000);
                    assert!(count <= 2_000);
                }
                other => panic!("expected OversizedAddrKept, got {other:?}"),
            }
        }
    }

    #[test]
    fn address_invariants_catch_tables_over_their_bounds() {
        let tried_full = AddrLiar {
            tried: crate::addrman::TRIED_CAPACITY,
            ..AddrLiar::new(false)
        };
        assert!(run_liar(tried_full, 1).is_ok());
        let tried_over = AddrLiar {
            tried: crate::addrman::TRIED_CAPACITY + 1,
            ..AddrLiar::new(false)
        };
        assert_eq!(
            violation(run_liar(tried_over, 1)),
            super::InvariantViolation::TooManyTriedAddresses {
                count: crate::addrman::TRIED_CAPACITY + 1,
                limit: crate::addrman::TRIED_CAPACITY,
            }
        );

        let one_bucket = AddrLiar {
            new: crate::addrman::BUCKET_SIZE,
            ..AddrLiar::new(false)
        };
        assert!(run_liar(one_bucket, 1).is_ok());
        let over_one_bucket = AddrLiar {
            new: crate::addrman::BUCKET_SIZE + 1,
            ..AddrLiar::new(false)
        };
        assert_eq!(
            violation(run_liar(over_one_bucket, 1)),
            super::InvariantViolation::TooManyNewAddresses {
                count: crate::addrman::BUCKET_SIZE + 1,
                limit: crate::addrman::BUCKET_SIZE,
            }
        );

        let mut sim = super::Simulation::new(
            4,
            base_config(vec![flood_node(1, 1)]),
            AddrLiar {
                new: 1,
                addr_seen: true,
                ..AddrLiar::new(false)
            },
        )
        .unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyNewAddresses { count: 1, limit: 0 }
            ))
        );

        let per_source_cap =
            super::NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT * crate::addrman::BUCKET_SIZE;
        let source_one = crate::netgroup::NetGroup::Asn(std::num::NonZeroU32::new(1).unwrap());
        let source_two = crate::netgroup::NetGroup::Asn(std::num::NonZeroU32::new(2).unwrap());
        let seed_source_groups = |sim: &mut super::Simulation<AddrLiar>,
                                  source: crate::netgroup::NetGroup,
                                  count: u8| {
            for second in 0..count {
                sim.record_seeded_address(
                    crate::netgroup::NetGroup::Ipv4Prefix16([46, second]),
                    source,
                );
            }
        };

        let mut at_cap = super::Simulation::new(
            4,
            base_config(vec![flood_node(1, 1)]),
            AddrLiar {
                new: per_source_cap,
                addr_seen: true,
                ..AddrLiar::new(false)
            },
        )
        .unwrap();
        seed_source_groups(&mut at_cap, source_one, 64);
        assert!(at_cap.step().is_ok());

        let mut over_cap_single_source = super::Simulation::new(
            4,
            base_config(vec![flood_node(1, 1)]),
            AddrLiar {
                new: per_source_cap + 1,
                addr_seen: true,
                ..AddrLiar::new(false)
            },
        )
        .unwrap();
        seed_source_groups(&mut over_cap_single_source, source_one, 65);
        assert_eq!(
            over_cap_single_source.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyNewAddresses {
                    count: per_source_cap + 1,
                    limit: per_source_cap,
                }
            ))
        );

        let mut two_sources = super::Simulation::new(
            4,
            base_config(vec![flood_node(1, 1)]),
            AddrLiar {
                new: per_source_cap + 1,
                addr_seen: true,
                ..AddrLiar::new(false)
            },
        )
        .unwrap();
        seed_source_groups(&mut two_sources, source_one, 65);
        seed_source_groups(&mut two_sources, source_two, 1);
        assert!(two_sources.step().is_ok());
    }

    const SYBIL_ASNS: [u32; 3] = [64_500, 64_501, 64_502];

    fn sybil_fleet(count: u8) -> Vec<super::SimNodeConfig> {
        (0..count)
            .zip(SYBIL_ASNS.iter().cycle())
            .map(|(index, &asn)| super::SimNodeConfig {
                addr: v4(44, index, 0, 1),
                group: super::NetGroup::Asn(asn),
                behavior: super::NodeBehavior::Sybil,
                reachable: true,
                initial_height: 5,
            })
            .collect()
    }

    fn honest_node(octet: u8, asn: u32, height: u64) -> super::SimNodeConfig {
        super::SimNodeConfig {
            addr: addr(octet),
            group: super::NetGroup::Asn(asn),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: height,
        }
    }

    fn candidates_of(nodes: &[super::SimNodeConfig]) -> Vec<super::CandidatePeer> {
        nodes
            .iter()
            .map(|node| super::CandidatePeer {
                addr: node.addr,
                group: node.group,
            })
            .collect()
    }

    fn automatic_by_behavior(
        sim: &super::Simulation<super::SkeletonPeerManager>,
        behavior: super::NodeBehavior,
    ) -> usize {
        sim.manager()
            .snapshot()
            .peers
            .iter()
            .filter(|peer| {
                peer.role.is_automatic_outbound()
                    && sim.nodes[sim.connections[&peer.peer].node_index].behavior == behavior
            })
            .count()
    }

    #[test]
    fn sybils_in_few_ases_take_one_slot_per_as_and_leave_honest_peers() {
        let mut nodes = sybil_fleet(240);
        for (octet, asn) in [(1, 1), (2, 2), (3, 3), (4, 4)] {
            nodes.push(honest_node(octet, asn, 5));
        }
        let candidates = candidates_of(&nodes);
        let config = base_config(nodes);
        let mgr = super::SkeletonPeerManager::new(candidates, super::OUTBOUND_AUTOMATIC_MAX);
        let mut sim = super::Simulation::new(181, config, mgr).unwrap();
        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_hours(6)),
                1_000_000,
            )
            .unwrap();

        assert!(outcome.best_tip_height >= 40);
        assert_eq!(
            automatic_by_behavior(&sim, super::NodeBehavior::Sybil),
            SYBIL_ASNS.len()
        );
        assert_eq!(automatic_by_behavior(&sim, super::NodeBehavior::Honest), 4);
    }

    #[test]
    fn sybils_answer_pings_and_headers_but_never_mine() {
        let nodes = sybil_fleet(1);
        let candidates = candidates_of(&nodes);
        let mut config = base_config(nodes);
        config.block_interval = Some(super::SimDuration::from_secs(30));
        let mgr = super::SkeletonPeerManager::new(candidates, 1);
        let mut sim = super::Simulation::new(7, config, mgr).unwrap();
        let outcome = sim
            .run_until(
                super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_mins(10))
                    .saturating_add(super::SimDuration::from_secs(15)),
                1_000_000,
            )
            .unwrap();

        let peers: Vec<_> = sim
            .manager()
            .snapshot()
            .peers
            .iter()
            .map(|peer| peer.peer.get())
            .collect();
        assert_eq!(peers, vec![1]);
        assert_eq!(outcome.best_tip_height, 5);
        assert_eq!(sim.nodes[0].chain_height, 5);
    }

    fn eclipse_run(
        nodes: Vec<super::SimNodeConfig>,
        candidates: Vec<super::CandidatePeer>,
        manual: Vec<std::net::SocketAddr>,
        slots: usize,
        until: super::SimDuration,
    ) -> Result<super::SimOutcome, super::SimError> {
        let mut config = base_config(nodes);
        config.block_interval = None;
        config.bounds.max_automatic_outbound = slots;
        let mgr = super::SkeletonPeerManager::new(candidates, slots).with_manual_peers(manual);
        let mut sim = super::Simulation::new(5, config, mgr).unwrap();
        sim.run_until(super::SimTime::ZERO.saturating_add(until), 1_000_000)
    }

    #[test]
    fn eclipse_invariant_fires_when_only_sybils_hold_the_automatic_slots() {
        let sybils = sybil_fleet(30);
        let mut nodes = sybils.clone();
        nodes.push(honest_node(1, 1, 5));
        let honest = addr(1);

        match violation(eclipse_run(
            nodes.clone(),
            candidates_of(&sybils),
            vec![honest],
            super::OUTBOUND_AUTOMATIC_MAX,
            super::SimDuration::from_mins(10),
        )) {
            super::InvariantViolation::Eclipsed {
                hostile_groups,
                limit,
                eclipsed_for,
            } => {
                assert_eq!(hostile_groups, SYBIL_ASNS.len());
                assert_eq!(limit, super::OUTBOUND_AUTOMATIC_MAX);
                assert!(eclipsed_for > super::SimDuration::from_mins(5));
                assert!(eclipsed_for <= super::SimDuration::from_secs(301));
            }
            other => panic!("expected Eclipsed, got {other:?}"),
        }
        assert!(
            eclipse_run(
                nodes.clone(),
                candidates_of(&sybils),
                Vec::new(),
                super::OUTBOUND_AUTOMATIC_MAX,
                super::SimDuration::from_secs(301),
            )
            .is_ok()
        );
        assert!(
            eclipse_run(
                nodes.clone(),
                candidates_of(&nodes),
                Vec::new(),
                super::OUTBOUND_AUTOMATIC_MAX,
                super::SimDuration::from_mins(10),
            )
            .is_ok()
        );
        assert!(matches!(
            violation(eclipse_run(
                nodes.clone(),
                candidates_of(&sybils),
                Vec::new(),
                SYBIL_ASNS.len() + 1,
                super::SimDuration::from_mins(10),
            )),
            super::InvariantViolation::Eclipsed { limit: 4, .. }
        ));
        assert!(
            eclipse_run(
                nodes,
                candidates_of(&sybils),
                Vec::new(),
                SYBIL_ASNS.len(),
                super::SimDuration::from_mins(10),
            )
            .is_ok()
        );
    }

    #[test]
    fn eclipse_invariant_skips_an_honest_node_inside_a_hostile_group_or_offline() {
        let sybils = sybil_fleet(30);
        let mut shared = sybils.clone();
        shared.push(honest_node(1, SYBIL_ASNS[0], 5));
        assert!(
            eclipse_run(
                shared,
                candidates_of(&sybils),
                Vec::new(),
                super::OUTBOUND_AUTOMATIC_MAX,
                super::SimDuration::from_mins(10),
            )
            .is_ok()
        );

        let mut offline = sybils.clone();
        offline.push(super::SimNodeConfig {
            reachable: false,
            ..honest_node(1, 1, 5)
        });
        assert!(
            eclipse_run(
                offline,
                candidates_of(&sybils),
                Vec::new(),
                super::OUTBOUND_AUTOMATIC_MAX,
                super::SimDuration::from_mins(10),
            )
            .is_ok()
        );

        let mut sybil_offline = sybil_fleet(1);
        sybil_offline[0].reachable = false;
        sybil_offline.push(super::SimNodeConfig {
            group: super::NetGroup::Asn(SYBIL_ASNS[0]),
            ..honest_node(1, 1, 0)
        });
        assert!(matches!(
            violation(eclipse_run(
                sybil_offline,
                Vec::new(),
                Vec::new(),
                1,
                super::SimDuration::from_mins(10),
            )),
            super::InvariantViolation::Eclipsed {
                hostile_groups: 0,
                limit: 1,
                ..
            }
        ));
    }

    #[test]
    fn eclipse_timer_restarts_when_the_honest_node_goes_offline() {
        let sybils = sybil_fleet(30);
        let mut nodes = sybils.clone();
        nodes.push(honest_node(1, 1, 5));
        let mut config = base_config(nodes);
        config.block_interval = None;
        let mgr = super::SkeletonPeerManager::new(candidates_of(&sybils), 10);
        let mut sim = super::Simulation::new(5, config, mgr).unwrap();
        let at = |mins| super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(mins));
        sim.schedule_reachability(at(4), addr(1), false).unwrap();
        sim.schedule_reachability(at(6), addr(1), true).unwrap();
        assert!(sim.run_until(at(10), 1_000_000).is_ok());
        assert!(matches!(
            violation(sim.run_until(at(12), 1_000_000)),
            super::InvariantViolation::Eclipsed { .. }
        ));
    }

    fn build_peer_manager_sim(
        seed: u64,
        sim_config: super::SimConfig,
        pm_config: crate::peer_manager::PeerManagerConfig,
        seed_nodes: &[super::SimNodeConfig],
    ) -> super::Simulation<super::SimPeerManager> {
        let mut seed_rng = super::SimRng::new(seed ^ 0x55aa_55aa_55aa_55aa);
        let mut key = [0_u8; 32];
        for chunk in key.as_chunks_mut::<8>().0 {
            *chunk = seed.to_le_bytes();
        }
        let (manager, seeded_groups) = super::SimPeerManager::new(
            pm_config,
            &sim_config.nodes,
            seed_nodes,
            key,
            &mut seed_rng,
        );
        let mut sim = super::Simulation::new(seed, sim_config, manager).unwrap();
        for (addr_group, source_group) in seeded_groups {
            sim.record_seeded_address(addr_group, source_group);
        }
        sim
    }

    #[test]
    fn peer_bounds_and_per_role_invariants_catch_every_slot_limit() {
        let honest = honest_node(1, 1, 5);
        let cfg = base_config(vec![honest]);

        let mut bad_full = cfg.clone();
        bad_full.bounds.max_full_outbound = super::OUTBOUND_FULL_MAX + 1;
        assert_eq!(
            super::Simulation::new(1, bad_full, super::SkeletonPeerManager::new(Vec::new(), 1),)
                .err(),
            Some(super::SimConfigError::InvalidBounds)
        );

        let mut bad_br = cfg.clone();
        bad_br.bounds.max_block_relay_only = super::BLOCK_RELAY_ONLY_MAX + 1;
        assert_eq!(
            super::Simulation::new(1, bad_br, super::SkeletonPeerManager::new(Vec::new(), 1)).err(),
            Some(super::SimConfigError::InvalidBounds)
        );

        let mut bad_manual = cfg.clone();
        bad_manual.bounds.max_manual_peers = super::MANUAL_PEERS_MAX + 1;
        assert_eq!(
            super::Simulation::new(
                1,
                bad_manual,
                super::SkeletonPeerManager::new(Vec::new(), 1),
            )
            .err(),
            Some(super::SimConfigError::InvalidBounds)
        );

        let mut full_limit_cfg = cfg.clone();
        full_limit_cfg.bounds.max_full_outbound = 1;
        let too_many_full = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(1),
                        group: super::NetGroup::Asn(1),
                        role: super::PeerRole::OutboundFull,
                        in_flight: 0,
                    },
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(2),
                        group: super::NetGroup::Asn(2),
                        role: super::PeerRole::OutboundFull,
                        in_flight: 0,
                    },
                ],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, full_limit_cfg, too_many_full).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyFullOutbound { count: 2, limit: 1 }
            ))
        );

        let mut br_limit_cfg = cfg.clone();
        br_limit_cfg.bounds.max_block_relay_only = 1;
        let too_many_br = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(1),
                        group: super::NetGroup::Asn(1),
                        role: super::PeerRole::BlockRelayOnly,
                        in_flight: 0,
                    },
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(2),
                        group: super::NetGroup::Asn(2),
                        role: super::PeerRole::BlockRelayOnly,
                        in_flight: 0,
                    },
                ],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, br_limit_cfg, too_many_br).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyBlockRelayOnly { count: 2, limit: 1 }
            ))
        );

        let mut manual_limit_cfg = cfg;
        manual_limit_cfg.bounds.max_manual_peers = 1;
        let too_many_manual = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(1),
                        group: super::NetGroup::Asn(1),
                        role: super::PeerRole::Manual,
                        in_flight: 0,
                    },
                    super::ConnectedPeerView {
                        peer: super::PeerId::new(2),
                        group: super::NetGroup::Asn(1),
                        role: super::PeerRole::Manual,
                        in_flight: 0,
                    },
                ],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, manual_limit_cfg, too_many_manual).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyManualPeers { count: 2, limit: 1 }
            ))
        );

        for group in [
            super::NetGroup::Asn(0),
            super::NetGroup::Asn(13_335),
            super::NetGroup::Ipv4Prefix16([23, 7]),
            super::NetGroup::Ipv6Prefix32([0x26, 0x06, 0x47, 0x00]),
        ] {
            let converted = super::sim_group_to_netgroup(group);
            assert_eq!(super::netgroup_to_sim_group(converted), group);
        }
    }

    #[test]
    fn peer_manager_sim_fills_8_full_2_block_relay_and_8_manual_with_diversity() {
        let mut nodes = Vec::new();
        for i in 1_u8..=12 {
            nodes.push(super::SimNodeConfig {
                addr: v4(23, i, 0, 1),
                group: super::NetGroup::Asn(u32::from(i)),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            });
            nodes.push(super::SimNodeConfig {
                addr: v4(23, i, 0, 2),
                group: super::NetGroup::Asn(u32::from(i)),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            });
        }
        let mut manual_addrs = Vec::new();
        for i in 1_u8..=8 {
            let manual_addr = v4(45, 1, 0, i);
            manual_addrs.push(manual_addr);
            nodes.push(super::SimNodeConfig {
                addr: manual_addr,
                group: super::NetGroup::Asn(1),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            });
        }

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::automatic_with_manual(manual_addrs),
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let config = base_config(nodes.clone());
        let run = |seed: u64| {
            let mut sim = build_peer_manager_sim(seed, config.clone(), pm_config.clone(), &nodes);
            let outcome = sim
                .run_until(
                    super::SimTime::ZERO.saturating_add(super::SimDuration::from_hours(1)),
                    500_000,
                )
                .unwrap();
            let counts = sim.manager().inner().slot_counts();
            let distinct = sim.manager().inner().distinct_automatic_groups();
            (outcome, counts, distinct)
        };

        let (first, counts, distinct) = run(193);
        let (replay, replay_counts, replay_distinct) = run(193);
        assert_eq!(first, replay);
        assert_eq!(counts, replay_counts);
        assert_eq!(distinct, replay_distinct);
        assert_eq!(
            counts,
            crate::peer_manager::SlotCounts {
                full_outbound: super::OUTBOUND_FULL_MAX,
                block_relay_only: super::BLOCK_RELAY_ONLY_MAX,
                manual: super::MANUAL_PEERS_MAX,
            }
        );
        assert_eq!(counts.total(), super::TOTAL_PEERS_MAX);
        assert_eq!(distinct, super::OUTBOUND_AUTOMATIC_MAX);
        assert!(first.best_tip_height >= 15);
    }

    #[test]
    fn peer_manager_sim_connect_only_never_opens_automatic_outbound() {
        let mut nodes = Vec::new();
        for i in 1_u8..=15 {
            nodes.push(super::SimNodeConfig {
                addr: v4(23, i, 0, 1),
                group: super::NetGroup::Asn(u32::from(i)),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 5,
            });
        }
        let connect_peers = vec![v4(45, 1, 0, 1), v4(45, 1, 0, 2), v4(45, 2, 0, 1)];
        for &peer_addr in &connect_peers {
            nodes.push(super::SimNodeConfig {
                addr: peer_addr,
                group: super::NetGroup::Asn(9_999),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 5,
            });
        }
        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::connect_only(connect_peers.clone()),
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.bounds = super::PeerBounds {
            max_full_outbound: 0,
            max_block_relay_only: 0,
            max_manual_peers: connect_peers.len(),
            max_automatic_outbound: 0,
            max_total_peers: connect_peers.len(),
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        let mut sim = build_peer_manager_sim(1930, config, pm_config, &nodes);
        sim.schedule_disconnect(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(5)),
            super::PeerId::new(1),
        )
        .unwrap();
        let outcome = sim
            .run_until(
                super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_mins(30))
                    .saturating_add(super::SimDuration::from_secs(15)),
                200_000,
            )
            .unwrap();

        assert!(sim.manager().inner().is_connect_only());
        assert_eq!(
            sim.manager().inner().slot_counts(),
            crate::peer_manager::SlotCounts {
                full_outbound: 0,
                block_relay_only: 0,
                manual: connect_peers.len(),
            }
        );
        assert_eq!(sim.manager().inner().distinct_automatic_groups(), 0);
        assert!(outcome.connections_closed >= 1);
        assert!(outcome.best_tip_height >= 8);
    }

    #[test]
    fn peer_manager_sim_sybil_resistance_and_honest_liveness() {
        let mut nodes = sybil_fleet(240);
        for (octet, asn) in [(1, 1), (2, 2), (3, 3), (4, 4), (5, 5), (6, 6)] {
            nodes.push(honest_node(octet, asn, 5));
        }
        let pm_config = crate::peer_manager::PeerManagerConfig::default_automatic();
        let mut config = base_config(nodes.clone());
        config.tick_interval = super::SimDuration::from_secs(10);
        config.block_interval = Some(super::SimDuration::from_mins(5));
        let mut sim = build_peer_manager_sim(1931, config, pm_config, &nodes);
        let outcome = sim
            .run_until(
                super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_hours(2))
                    .saturating_add(super::SimDuration::from_secs(30)),
                1_000_000,
            )
            .unwrap();

        let sybil_auto = sim
            .manager()
            .snapshot()
            .peers
            .iter()
            .filter(|peer| {
                peer.role.is_automatic_outbound()
                    && sim.nodes[sim.connections[&peer.peer].node_index].behavior
                        == super::NodeBehavior::Sybil
            })
            .count();
        let honest_auto = sim
            .manager()
            .snapshot()
            .peers
            .iter()
            .filter(|peer| {
                peer.role.is_automatic_outbound()
                    && sim.nodes[sim.connections[&peer.peer].node_index].behavior
                        == super::NodeBehavior::Honest
            })
            .count();

        assert!(outcome.best_tip_height >= 28);
        assert_eq!(sybil_auto, SYBIL_ASNS.len());
        assert_eq!(honest_auto, 6);
        assert_eq!(
            sim.manager().inner().distinct_automatic_groups(),
            SYBIL_ASNS.len() + 6
        );
    }

    #[test]
    fn peer_manager_sim_addr_flood_and_anchors_with_churn() {
        let anchor_1 = v4(23, 1, 0, 1);
        let anchor_2 = v4(23, 2, 0, 1);
        let mut nodes = vec![
            super::SimNodeConfig {
                addr: anchor_1,
                group: super::NetGroup::Asn(101),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 4,
            },
            super::SimNodeConfig {
                addr: anchor_2,
                group: super::NetGroup::Asn(102),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 4,
            },
            flood_node(2, 201),
            flood_node(3, 202),
        ];
        for i in 3_u8..=12 {
            nodes.push(super::SimNodeConfig {
                addr: v4(23, i, 0, 1),
                group: super::NetGroup::Asn(100 + u32::from(i)),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 4,
            });
        }

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: super::OUTBOUND_FULL_MAX,
                block_relay_slots: super::BLOCK_RELAY_ONLY_MAX,
                manual_peers: Vec::new(),
                anchors: vec![anchor_1, anchor_2],
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.block_interval = Some(super::SimDuration::from_mins(2));
        let mut sim = build_peer_manager_sim(1932, config, pm_config, &nodes);

        sim.run_until(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(5)),
            10_000,
        )
        .unwrap();
        let initial_br = sim.manager().inner().block_relay_only_addrs();
        assert_eq!(initial_br.len(), super::BLOCK_RELAY_ONLY_MAX);
        assert!(initial_br.contains(&anchor_1));
        assert!(initial_br.contains(&anchor_2));

        sim.schedule_reachability(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(10)),
            anchor_2,
            false,
        )
        .unwrap();
        let outcome = sim
            .run_until(
                super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_mins(10))
                    .saturating_add(super::SimDuration::from_secs(15)),
                1_000_000,
            )
            .unwrap();

        let counts = sim.manager().inner().slot_counts();
        assert_eq!(counts.block_relay_only, super::BLOCK_RELAY_ONLY_MAX);
        assert_eq!(counts.full_outbound, super::OUTBOUND_FULL_MAX);
        assert!(
            !sim.manager()
                .inner()
                .block_relay_only_addrs()
                .contains(&anchor_2)
        );
        assert!(outcome.best_tip_height >= 9);
        assert!(outcome.connections_closed >= 2);
        let addr_view = sim.manager().addresses();
        assert!(addr_view.tried >= super::OUTBOUND_AUTOMATIC_MAX);
        assert!(addr_view.new > 0);
    }

    #[test]
    fn sim_peer_manager_handles_header_boundaries_and_reports_address_counts() {
        let node = honest_node(1, 1, 10);
        let mut rng = super::SimRng::new(71);
        let (mut mgr, _) = super::SimPeerManager::new(
            crate::peer_manager::PeerManagerConfig::default_automatic(),
            &[node],
            &[node],
            [9; 32],
            &mut rng,
        );
        let mut actions = Vec::new();
        let t0 = super::SimTime::from_millis(1_000);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: node.addr,
                group: node.group,
                role: super::PeerRole::OutboundFull,
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.addresses().tried, 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Headers {
                    tip_height: 9_999,
                    count: 0,
                },
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.snapshot().best_tip_height, 0);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Headers {
                    tip_height: 2_000,
                    count: super::HEADERS_PER_MESSAGE_MAX,
                },
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.snapshot().best_tip_height, 2_000);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Addr(super::AddrBatch {
                    version: super::AddrVersion::V1,
                    prefix: [23, 0],
                    first: 0,
                    count: 3,
                }),
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        let view = mgr.addresses();
        assert_eq!(view.new, 3);
        assert_eq!(
            view.accepted,
            vec![super::AddressesAccepted {
                peer: super::PeerId::new(1),
                count: 3,
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Headers {
                    tip_height: 9_999,
                    count: super::HEADERS_PER_MESSAGE_MAX + 1,
                },
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
            }]
        );
        assert!(mgr.inner().discouraged().contains(node.addr.ip()));
    }

    const ECLIPSE_HONEST_NODE_COUNT: u8 = 48;
    const ECLIPSE_HONEST_SEED_SOURCES: u8 = 16;
    const ECLIPSE_HONEST_SEED_PREFIXES: u8 = 32;
    const ECLIPSE_HONEST_ADDRS_PER_PAIR: u8 = 16;
    const ECLIPSE_ATTACKER_ASN_BASE: u32 = 64_600;
    const ECLIPSE_ATTACKER_REACHABLE_PER_SOURCE: u16 = 24;
    const ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST: u8 = 45;
    const ECLIPSE_ATTACKER_FLOOD_PREFIX_FIRST: u8 = 46;
    const ECLIPSE_ATTACKER_FLOOD_PREFIX_COUNT: u8 = 160;
    const ECLIPSE_RECONNECT_CYCLES: u64 = 6;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct EclipseFloodCase {
        attacker_sources: usize,
        new_entry_share_bps_max: usize,
        new_bucket_share_bps_max: usize,
        tried_entry_share_bps_max: usize,
        tried_bucket_share_bps_max: usize,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct EclipseFloodReport {
        outcome: super::SimOutcome,
        before_honest_new: usize,
        before_honest_tried: usize,
        attacker_share: crate::addrman::TableShare,
        unreachable_attacker_share: crate::addrman::TableShare,
        honest_share: crate::addrman::TableShare,
    }

    fn is_eclipse_attacker_ip(ip: std::net::IpAddr) -> bool {
        matches!(
            ip.to_canonical(),
            std::net::IpAddr::V4(v4)
                if matches!(
                    v4.octets()[0],
                    ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST
                        | ECLIPSE_ATTACKER_FLOOD_PREFIX_FIRST
                )
        )
    }

    fn is_eclipse_unreachable_attacker_ip(ip: std::net::IpAddr) -> bool {
        matches!(
            ip.to_canonical(),
            std::net::IpAddr::V4(v4) if v4.octets()[0] == ECLIPSE_ATTACKER_FLOOD_PREFIX_FIRST
        )
    }

    fn is_eclipse_attacker_entry(entry: &crate::addrman::AddrEntry) -> bool {
        is_eclipse_attacker_ip(entry.addr.ip()) || is_eclipse_attacker_ip(entry.source)
    }

    fn run_eclipse_flood_scenario(seed: u64, attacker_sources: usize) -> EclipseFloodReport {
        assert!(attacker_sources >= 1);
        assert!(attacker_sources <= super::MANUAL_PEERS_MAX);

        let mut nodes = Vec::new();
        let mut honest_nodes = Vec::with_capacity(usize::from(ECLIPSE_HONEST_NODE_COUNT));
        for index in 1_u8..=ECLIPSE_HONEST_NODE_COUNT {
            let node = super::SimNodeConfig {
                addr: v4(23, index, 0, 1),
                group: super::NetGroup::Asn(u32::from(index)),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            };
            honest_nodes.push(node);
            nodes.push(node);
        }

        let mut attacker_source_addrs = Vec::with_capacity(attacker_sources);
        for source_index in 0..attacker_sources {
            let source_octet =
                u8::try_from(source_index).expect("attacker source index fits in u8");
            let attacker_asn = ECLIPSE_ATTACKER_ASN_BASE + u32::from(source_octet);
            let source_addr = v4(ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, source_octet, 0, 1);
            attacker_source_addrs.push(source_addr);
            nodes.push(super::SimNodeConfig {
                addr: source_addr,
                group: super::NetGroup::Asn(attacker_asn),
                behavior: super::NodeBehavior::EclipseFlood {
                    prefixes: Some(super::EclipsePrefixFlood {
                        prefix_first: ECLIPSE_ATTACKER_FLOOD_PREFIX_FIRST,
                        prefix_count: std::num::NonZeroU8::new(ECLIPSE_ATTACKER_FLOOD_PREFIX_COUNT)
                            .unwrap(),
                    }),
                    reachable: super::EclipseReachableFlood::new(
                        [ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, source_octet],
                        2,
                        ECLIPSE_ATTACKER_REACHABLE_PER_SOURCE,
                    ),
                },
                reachable: true,
                initial_height: 5,
            });
            for host_offset in 0..ECLIPSE_ATTACKER_REACHABLE_PER_SOURCE {
                let host = u8::try_from(host_offset + 2).expect("attacker host octet fits in u8");
                nodes.push(super::SimNodeConfig {
                    addr: v4(
                        ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST,
                        source_octet,
                        0,
                        host,
                    ),
                    group: super::NetGroup::Asn(attacker_asn),
                    behavior: super::NodeBehavior::Sybil,
                    reachable: true,
                    initial_height: 5,
                });
            }
        }
        assert!(nodes.len() <= super::NODES_MAX);

        let mapper = super::SimGroupMapper::from_nodes(&nodes);
        let mut key = [0_u8; 32];
        for chunk in key.as_chunks_mut::<8>().0 {
            *chunk = seed.to_le_bytes();
        }
        let mut addrman = crate::addrman::AddrMan::new(key, super::ADDR_NETWORK, mapper.clone());
        let mut seed_rng = super::SimRng::new(seed ^ 0x1920_1920_55aa_aa55);
        let mut seeded_groups = Vec::new();

        for node in &honest_nodes {
            let source = node.addr.ip();
            assert!(addrman.add(node.addr, 1, 0, source, 0, 0, &mut seed_rng));
            assert!(addrman.good(node.addr, false, 0));
            let group = crate::netgroup::GroupMapper::group(&mapper, node.addr.ip());
            seeded_groups.push((group, group));
        }

        for source_index in 1_u8..=ECLIPSE_HONEST_SEED_SOURCES {
            let source_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(24, source_index, 0, 1));
            let source_group = crate::netgroup::GroupMapper::group(&mapper, source_ip);
            for prefix_index in 0_u8..ECLIPSE_HONEST_SEED_PREFIXES {
                let addr_prefix = crate::netgroup::NetGroup::Ipv4Prefix16([25, prefix_index]);
                seeded_groups.push((addr_prefix, source_group));
                for host_index in 1_u8..=ECLIPSE_HONEST_ADDRS_PER_PAIR {
                    let candidate = v4(25, prefix_index, source_index, host_index);
                    addrman.add(candidate, 1, 0, source_ip, 0, 0, &mut seed_rng);
                }
            }
        }

        let before_honest_new = addrman.new_len();
        let before_honest_tried = addrman.tried_len();
        assert_eq!(before_honest_tried, usize::from(ECLIPSE_HONEST_NODE_COUNT));
        assert!(before_honest_new > 6_000);

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::automatic_with_manual(attacker_source_addrs.clone()),
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let manager = super::SimPeerManager::with_addrman(pm_config, addrman)
            .with_feeler_interval(super::SimDuration::from_secs(2));

        let mut sim_config = base_config(nodes);
        sim_config.tick_interval = super::SimDuration::from_secs(2);
        sim_config.block_interval = Some(super::SimDuration::from_mins(5));
        sim_config.liveness_bound = super::SimDuration::from_mins(5);

        let mut sim = super::Simulation::new(seed, sim_config, manager).unwrap();
        for (addr_group, source_group) in seeded_groups {
            sim.record_seeded_address(addr_group, source_group);
        }

        for cycle in 1..=ECLIPSE_RECONNECT_CYCLES {
            let down_at =
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(cycle * 12));
            let up_at = down_at.saturating_add(super::SimDuration::from_secs(4));
            for &source_addr in &attacker_source_addrs {
                sim.schedule_reachability(down_at, source_addr, false)
                    .unwrap();
                sim.schedule_reachability(up_at, source_addr, true).unwrap();
            }
        }

        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(90)),
                1_000_000,
            )
            .unwrap();
        let final_addrman = sim.manager().inner().addrman();
        let attacker_share = final_addrman.table_share(is_eclipse_attacker_entry);
        let unreachable_attacker_share =
            final_addrman.table_share(|entry| is_eclipse_unreachable_attacker_ip(entry.addr.ip()));
        let honest_share = final_addrman.table_share(|entry| !is_eclipse_attacker_entry(entry));

        assert_eq!(
            attacker_share.new_matching + honest_share.new_matching,
            attacker_share.new_entries
        );
        assert_eq!(
            attacker_share.tried_matching + honest_share.tried_matching,
            attacker_share.tried_entries
        );

        EclipseFloodReport {
            outcome,
            before_honest_new,
            before_honest_tried,
            attacker_share,
            unreachable_attacker_share,
            honest_share,
        }
    }

    #[test]
    fn address_manager_eclipse_flood_bounds_new_and_tried_table_share() {
        let cases = [
            EclipseFloodCase {
                attacker_sources: 1,
                new_entry_share_bps_max: 3_500,
                new_bucket_share_bps_max: 1_800,
                tried_entry_share_bps_max: 2_500,
                tried_bucket_share_bps_max: 1_800,
            },
            EclipseFloodCase {
                attacker_sources: 2,
                new_entry_share_bps_max: 5_000,
                new_bucket_share_bps_max: 3_000,
                tried_entry_share_bps_max: 3_500,
                tried_bucket_share_bps_max: 2_800,
            },
            EclipseFloodCase {
                attacker_sources: 4,
                new_entry_share_bps_max: 6_500,
                new_bucket_share_bps_max: 4_500,
                tried_entry_share_bps_max: 4_500,
                tried_bucket_share_bps_max: 4_000,
            },
        ];

        let mut reports = Vec::with_capacity(cases.len());
        for case in cases {
            let attacker_sources = case.attacker_sources;
            let seed = 192_000 + u64::try_from(attacker_sources).unwrap();
            let report = run_eclipse_flood_scenario(seed, attacker_sources);
            if attacker_sources == 1 {
                let replay = run_eclipse_flood_scenario(seed, attacker_sources);
                assert_eq!(report, replay);
            }

            let new_bucket_cap = attacker_sources * super::NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT;
            let new_entry_cap = new_bucket_cap * crate::addrman::BUCKET_SIZE;
            let tried_bucket_cap = attacker_sources
                * usize::try_from(crate::addrman::TRIED_BUCKETS_PER_GROUP).unwrap();
            let tried_entry_cap = tried_bucket_cap * crate::addrman::BUCKET_SIZE;

            assert!(report.outcome.best_tip_height >= 25);

            assert!(report.attacker_share.new_matching > attacker_sources * 1_500);
            assert!(report.attacker_share.new_buckets_matching > attacker_sources * 40);
            assert!(report.attacker_share.tried_matching > 0);

            assert!(report.attacker_share.new_buckets_matching <= new_bucket_cap);
            assert!(report.attacker_share.new_matching <= new_entry_cap);
            assert!(
                report.attacker_share.new_matching * usize::from(super::BPS_SCALE)
                    <= case.new_entry_share_bps_max * report.attacker_share.new_entries,
                "N={attacker_sources} new share: {}/{}",
                report.attacker_share.new_matching,
                report.attacker_share.new_entries
            );
            assert!(
                report.attacker_share.new_buckets_matching * usize::from(super::BPS_SCALE)
                    <= case.new_bucket_share_bps_max * report.attacker_share.new_buckets_used,
                "N={attacker_sources} new bucket share: {}/{}",
                report.attacker_share.new_buckets_matching,
                report.attacker_share.new_buckets_used
            );

            assert_eq!(report.unreachable_attacker_share.tried_matching, 0);
            assert!(report.attacker_share.tried_buckets_matching <= tried_bucket_cap);
            assert!(report.attacker_share.tried_matching <= tried_entry_cap);
            assert!(
                report.attacker_share.tried_matching * usize::from(super::BPS_SCALE)
                    <= case.tried_entry_share_bps_max * report.attacker_share.tried_entries,
                "N={attacker_sources} tried share: {}/{}",
                report.attacker_share.tried_matching,
                report.attacker_share.tried_entries
            );
            assert!(
                report.attacker_share.tried_buckets_matching * usize::from(super::BPS_SCALE)
                    <= case.tried_bucket_share_bps_max * report.attacker_share.tried_buckets_used,
                "N={attacker_sources} tried bucket share: {}/{}",
                report.attacker_share.tried_buckets_matching,
                report.attacker_share.tried_buckets_used
            );

            assert!(report.honest_share.tried_matching >= report.before_honest_tried);
            assert!(report.honest_share.new_matching * 100 >= report.before_honest_new * 95);

            reports.push(report);
        }

        assert!(
            reports[0].attacker_share.new_buckets_matching
                < reports[1].attacker_share.new_buckets_matching
        );
        assert!(
            reports[1].attacker_share.new_buckets_matching
                < reports[2].attacker_share.new_buckets_matching
        );
        assert!(reports[0].attacker_share.new_matching < reports[1].attacker_share.new_matching);
        assert!(reports[1].attacker_share.new_matching < reports[2].attacker_share.new_matching);
    }

    #[test]
    fn address_manager_eclipse_tried_collision_preserves_live_honest_entry() {
        let key = [0x92_u8; 32];
        let attacker_asn = ECLIPSE_ATTACKER_ASN_BASE;
        let attacker_netgroup = super::sim_group_to_netgroup(super::NetGroup::Asn(attacker_asn));

        let mut attacker_buckets = std::collections::BTreeSet::new();
        for host in 1_u8..=64 {
            let slot = crate::addrman::tried_slot_for_group(
                &key,
                v4(ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, 0, 0, host),
                attacker_netgroup,
            );
            attacker_buckets.insert(slot.bucket);
        }
        assert!(!attacker_buckets.is_empty());
        assert!(
            attacker_buckets.len()
                <= usize::try_from(crate::addrman::TRIED_BUCKETS_PER_GROUP).unwrap()
        );

        let mut collision_targets = Vec::new();
        for honest_octet in 20_u8..=250 {
            let honest_addr = v4(23, honest_octet, 0, 1);
            let honest_group = super::NetGroup::Asn(u32::from(honest_octet));
            let honest_netgroup = super::sim_group_to_netgroup(honest_group);
            let target_slot =
                crate::addrman::tried_slot_for_group(&key, honest_addr, honest_netgroup);
            if attacker_buckets.contains(&target_slot.bucket)
                && collision_targets
                    .iter()
                    .all(|&(_, _, slot, _)| slot != target_slot)
            {
                let mut found_attacker = None;
                for offset in 3_u16..=u16::MAX {
                    let [c, d] = offset.to_be_bytes();
                    let candidate = v4(ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, 0, c, d);
                    if crate::addrman::tried_slot_for_group(&key, candidate, attacker_netgroup)
                        == target_slot
                    {
                        found_attacker = Some((candidate, offset));
                        break;
                    }
                }
                if let Some((attacker_addr, attacker_offset)) = found_attacker {
                    collision_targets.push((
                        honest_addr,
                        honest_group,
                        target_slot,
                        (attacker_addr, attacker_offset),
                    ));
                    if collision_targets.len() == 2 {
                        break;
                    }
                }
            }
        }
        assert_eq!(collision_targets.len(), 2);

        let (honest_live, honest_live_group, live_slot, (attacker_live, attacker_live_offset)) =
            collision_targets[0];
        let (honest_dead, honest_dead_group, dead_slot, (attacker_dead, attacker_dead_offset)) =
            collision_targets[1];
        assert_ne!(live_slot, dead_slot);

        let mut nodes = Vec::new();
        let mut active_honest = Vec::new();
        for index in 1_u8..=10 {
            let node = super::SimNodeConfig {
                addr: v4(23, index, 0, 1),
                group: super::NetGroup::Asn(u32::from(index)),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            };
            active_honest.push(node);
            nodes.push(node);
        }
        nodes.push(super::SimNodeConfig {
            addr: honest_live,
            group: honest_live_group,
            behavior: super::NodeBehavior::Honest,
            reachable: false,
            initial_height: 10,
        });
        nodes.push(super::SimNodeConfig {
            addr: honest_dead,
            group: honest_dead_group,
            behavior: super::NodeBehavior::Honest,
            reachable: false,
            initial_height: 10,
        });

        let attacker_source_live = v4(ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, 0, 0, 1);
        let attacker_source_dead = v4(ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, 0, 0, 2);
        nodes.push(super::SimNodeConfig {
            addr: attacker_source_live,
            group: super::NetGroup::Asn(attacker_asn),
            behavior: super::NodeBehavior::EclipseFlood {
                prefixes: None,
                reachable: super::EclipseReachableFlood::new(
                    [ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, 0],
                    attacker_live_offset,
                    1,
                ),
            },
            reachable: false,
            initial_height: 5,
        });
        nodes.push(super::SimNodeConfig {
            addr: attacker_source_dead,
            group: super::NetGroup::Asn(attacker_asn),
            behavior: super::NodeBehavior::EclipseFlood {
                prefixes: None,
                reachable: super::EclipseReachableFlood::new(
                    [ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, 0],
                    attacker_dead_offset,
                    1,
                ),
            },
            reachable: false,
            initial_height: 5,
        });
        nodes.push(super::SimNodeConfig {
            addr: attacker_live,
            group: super::NetGroup::Asn(attacker_asn),
            behavior: super::NodeBehavior::Sybil,
            reachable: true,
            initial_height: 5,
        });
        nodes.push(super::SimNodeConfig {
            addr: attacker_dead,
            group: super::NetGroup::Asn(attacker_asn),
            behavior: super::NodeBehavior::Sybil,
            reachable: true,
            initial_height: 5,
        });

        let mapper = super::SimGroupMapper::from_nodes(&nodes);
        let mut addrman = crate::addrman::AddrMan::new(key, super::ADDR_NETWORK, mapper.clone());
        let mut seed_rng = super::SimRng::new(192_999);
        let mut seeded_groups = Vec::new();
        for &target_addr in active_honest
            .iter()
            .map(|node| &node.addr)
            .chain([&honest_live, &honest_dead])
        {
            assert!(addrman.add(target_addr, 1, 0, target_addr.ip(), 0, 0, &mut seed_rng));
            assert!(addrman.good(target_addr, false, 0));
            let group = crate::netgroup::GroupMapper::group(&mapper, target_addr.ip());
            seeded_groups.push((group, group));
        }
        assert_eq!(
            addrman.tried_slot(honest_live),
            addrman.tried_slot(attacker_live)
        );
        assert_eq!(
            addrman.tried_slot(honest_dead),
            addrman.tried_slot(attacker_dead)
        );
        assert_eq!(addrman.new_len(), 0);
        assert_eq!(addrman.tried_len(), 12);

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::automatic_with_manual(vec![
                attacker_source_live,
                attacker_source_dead,
            ]),
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let manager = super::SimPeerManager::with_addrman(pm_config, addrman)
            .with_feeler_interval(super::SimDuration::from_secs(120));

        let mut sim_config = base_config(nodes);
        sim_config.tick_interval = super::SimDuration::from_secs(10);
        sim_config.block_interval = Some(super::SimDuration::from_mins(10));
        sim_config.liveness_bound = super::SimDuration::from_mins(5);

        let mut sim = super::Simulation::new(192_001, sim_config, manager).unwrap();
        for (addr_group, source_group) in seeded_groups {
            sim.record_seeded_address(addr_group, source_group);
        }

        let warmup_at = super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(5));
        sim.run_until(warmup_at, 100_000).unwrap();
        assert_eq!(
            sim.manager().inner().slot_counts().automatic(),
            super::OUTBOUND_AUTOMATIC_MAX
        );
        assert!(
            !sim.manager()
                .inner()
                .peers()
                .any(|peer| peer.addr() == honest_live)
        );

        let live_online_at = warmup_at.saturating_add(super::SimDuration::from_secs(10));
        sim.schedule_reachability(live_online_at, honest_live, true)
            .unwrap();

        let attack_at = super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(
            crate::addrman::REPLACEMENT_SECS + 600,
        ));
        sim.schedule_reachability(attack_at, attacker_source_live, true)
            .unwrap();
        sim.schedule_reachability(attack_at, attacker_source_dead, true)
            .unwrap();

        let end_at = attack_at.saturating_add(super::SimDuration::from_mins(20));
        sim.run_until(end_at, 1_000_000).unwrap();

        let final_addrman = sim.manager().inner().addrman();
        let live_entry = final_addrman.get(honest_live).unwrap();
        assert_eq!(live_entry.table, crate::addrman::Table::Tried);
        assert!(
            live_entry.last_success.unwrap() >= attack_at.as_secs(),
            "live_entry={live_entry:?}, attacker_live={:?}, attacker_dead={:?}, honest_dead={:?}, collisions={}",
            final_addrman.get(attacker_live),
            final_addrman.get(attacker_dead),
            final_addrman.get(honest_dead),
            final_addrman.tried_collisions_len(),
        );
        let attacker_live_entry = final_addrman.get(attacker_live).unwrap();
        assert!(matches!(
            attacker_live_entry.table,
            crate::addrman::Table::New { .. }
        ));
        assert!(
            attacker_live_entry
                .last_success
                .is_some_and(|ts| ts >= attack_at.as_secs())
        );

        assert_eq!(
            final_addrman.get(attacker_dead).unwrap().table,
            crate::addrman::Table::Tried
        );
        let dead_entry = final_addrman.get(honest_dead).unwrap();
        assert!(matches!(
            dead_entry.table,
            crate::addrman::Table::New { .. }
        ));
        assert!(dead_entry.attempts >= 1);
        assert_eq!(final_addrman.tried_collisions_len(), 0);
    }
}

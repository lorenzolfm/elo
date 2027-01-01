pub(crate) const NODES_MAX: usize = 256;

const _: () = assert!(NODES_MAX >= 1);
const _: () = assert!(NODES_MAX <= crate::misbehavior::DISCOURAGED_MAX);

pub(crate) const EVENTS_QUEUE_MAX: usize = 4_096;

const _: () = assert!(EVENTS_QUEUE_MAX >= NODES_MAX);
const _: () = assert!(EVENTS_QUEUE_MAX >= 4);

pub(crate) const ACTIONS_PER_STEP_MAX: usize =
    2 * crate::p2p_bounds::PEERS_COUNT_MAX + OUTBOUND_AUTOMATIC_MAX;

pub(crate) use crate::peer_manager::{
    BLOCK_RELAY_ONLY_MAX, MANUAL_PEERS_MAX, OUTBOUND_AUTOMATIC_MAX, OUTBOUND_FULL_MAX,
    TOTAL_PEERS_MAX,
};

const _: () = assert!(ACTIONS_PER_STEP_MAX == 280);
const _: () = assert!(ACTIONS_PER_STEP_MAX <= EVENTS_QUEUE_MAX);
const _: () = assert!(OUTBOUND_AUTOMATIC_MAX == 10);
const _: () = assert!(TOTAL_PEERS_MAX >= OUTBOUND_AUTOMATIC_MAX);

pub(crate) const IN_FLIGHT_PER_PEER_MAX: usize = 16;

const _: () = assert!(IN_FLIGHT_PER_PEER_MAX == crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);

pub(crate) const BLOCK_DOWNLOAD_WINDOW: usize = crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW;

const _: () = assert!(BLOCK_DOWNLOAD_WINDOW == 1_024);
const _: () = assert!(BLOCK_DOWNLOAD_WINDOW >= IN_FLIGHT_PER_PEER_MAX);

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

pub(crate) const HEADERS_TIMEOUT: SimDuration =
    SimDuration::from_std(crate::net_processing::HEADERS_TIMEOUT);
pub(crate) const HEADERS_SYNC_TIMEOUT_BASE: SimDuration =
    SimDuration::from_std(crate::net_processing::HEADERS_SYNC_TIMEOUT_BASE);
pub(crate) const HEADERS_SYNC_PROGRESS_WINDOW: SimDuration =
    SimDuration::from_std(crate::net_processing::HEADERS_SYNC_PROGRESS_WINDOW);
pub(crate) const HEADERS_SYNC_HEADERS_PER_WINDOW_MIN: usize =
    crate::net_processing::HEADERS_SYNC_HEADERS_PER_WINDOW_MIN;
const TRICKLE_HEADERS_DELAY: SimDuration =
    SimDuration::from_millis(HEADERS_TIMEOUT.as_millis() - MILLIS_PER_SECOND);
pub(crate) const BLOCK_TIMEOUT: SimDuration =
    SimDuration::from_std(crate::net_processing::BLOCK_TIMEOUT);
pub(crate) const BLOCK_STALLING_TIMEOUT_DEFAULT: SimDuration =
    SimDuration::from_std(crate::block_download::BLOCK_STALLING_TIMEOUT_DEFAULT);
pub(crate) const BLOCK_STALLING_TIMEOUT_MAX: SimDuration =
    SimDuration::from_std(crate::block_download::BLOCK_STALLING_TIMEOUT_MAX);

const _: () = assert!(HEADERS_TIMEOUT.as_millis() == 120_000);
const _: () = assert!(TRICKLE_HEADERS_DELAY.as_millis() > 0);
const _: () = assert!(TRICKLE_HEADERS_DELAY.as_millis() < HEADERS_TIMEOUT.as_millis());
const _: () = assert!(HEADERS_SYNC_PROGRESS_WINDOW.as_millis() > HEADERS_TIMEOUT.as_millis());
const _: () =
    assert!(HEADERS_SYNC_PROGRESS_WINDOW.as_millis() < HEADERS_SYNC_TIMEOUT_BASE.as_millis());
#[cfg(test)]
const STALE_HEADER_REPLAY_DELAY: SimDuration = SimDuration::from_secs(115);
#[cfg(test)]
const _: () = assert!(STALE_HEADER_REPLAY_DELAY.as_millis() < HEADERS_TIMEOUT.as_millis());
const _: () = assert!(BLOCK_TIMEOUT.as_millis() == 600_000);
const _: () = assert!(BLOCK_STALLING_TIMEOUT_DEFAULT.as_millis() == 2_000);
const _: () = assert!(BLOCK_STALLING_TIMEOUT_MAX.as_millis() == 64_000);
const _: () =
    assert!(BLOCK_STALLING_TIMEOUT_DEFAULT.as_millis() < BLOCK_STALLING_TIMEOUT_MAX.as_millis());
const _: () = assert!(BLOCK_STALLING_TIMEOUT_MAX.as_millis() < BLOCK_TIMEOUT.as_millis());

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SimDuration(u64);

impl SimDuration {
    pub(crate) const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    pub(crate) const fn from_std(duration: std::time::Duration) -> Self {
        assert!(duration.subsec_nanos().is_multiple_of(1_000_000));
        let millis = duration.as_millis();
        assert!(millis <= u64::MAX as u128);
        Self(millis as u64)
    }

    pub(crate) const fn to_std(self) -> std::time::Duration {
        std::time::Duration::from_millis(self.0)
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

    pub(crate) const fn saturating_add(self, other: Self) -> Self {
        Self(self.0.saturating_add(other.0))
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
        crate::netgroup::NetGroup::Local | crate::netgroup::NetGroup::TorV3(_) => NetGroup::Asn(0),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockRequest {
    heights: [u64; IN_FLIGHT_PER_PEER_MAX],
    count: u8,
}

impl BlockRequest {
    pub(crate) fn new(heights: &[u64]) -> Self {
        assert!(!heights.is_empty());
        assert!(heights.len() <= IN_FLIGHT_PER_PEER_MAX);
        let mut stored = [0_u64; IN_FLIGHT_PER_PEER_MAX];
        let mut prev = 0_u64;
        for (slot, &height) in stored.iter_mut().zip(heights.iter()) {
            assert!(height > prev);
            prev = height;
            *slot = height;
        }
        let count = u8::try_from(heights.len()).expect("block request count fits in u8");
        assert_eq!(usize::from(count), heights.len());
        Self {
            heights: stored,
            count,
        }
    }

    pub(crate) fn heights(&self) -> &[u64] {
        let len = usize::from(self.count);
        assert!(len >= 1);
        assert!(len <= IN_FLIGHT_PER_PEER_MAX);
        &self.heights[..len]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OversizedPayloadLen(u32);

impl OversizedPayloadLen {
    pub(crate) const MIN: Self = Self(crate::transport::PAYLOAD_LENGTH_MAX + 1);

    #[cfg(test)]
    pub(crate) const fn new(len: u32) -> Option<Self> {
        if len > crate::transport::PAYLOAD_LENGTH_MAX {
            Some(Self(len))
        } else {
            None
        }
    }

    pub(crate) const fn get(self) -> u32 {
        assert!(self.0 > crate::transport::PAYLOAD_LENGTH_MAX);
        self.0
    }
}

const _: () = assert!(OversizedPayloadLen::MIN.get() == 4_000_001);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SimMessage {
    GetHeaders {
        from_height: u64,
    },
    Headers {
        tip_height: u64,
        count: u16,
    },
    InvalidHeaders,
    GetData(BlockRequest),
    Block {
        height: u64,
    },
    InvalidBlock {
        height: u64,
    },
    MutatedBlock {
        height: u64,
    },
    OversizedFrame(OversizedPayloadLen),
    Ping(u64),
    Pong(u64),
    GetAddr,
    Addr(AddrBatch),
    #[cfg(test)]
    BlockInv,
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
    PreHandshakeMessage {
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
    pub(crate) max_inbound_peers: usize,
    pub(crate) max_automatic_outbound: usize,
    pub(crate) max_total_peers: usize,
    pub(crate) max_in_flight_per_peer: usize,
}

impl PeerBounds {
    pub(crate) const DEFAULT: Self = Self {
        max_full_outbound: OUTBOUND_FULL_MAX,
        max_block_relay_only: BLOCK_RELAY_ONLY_MAX,
        max_manual_peers: MANUAL_PEERS_MAX,
        max_inbound_peers: 0,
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
    fn restart(&mut self, _nodes: &[SimNodeConfig]) {
        unreachable!("only SimPeerManager schedules restarts")
    }
    fn is_discouraged(&self, _ip: std::net::IpAddr) -> bool {
        false
    }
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
pub(crate) enum StallKind {
    Headers,
    TrickleHeaders,
    Blocks,
    HeadersAndBlocks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvalidDataKind {
    InvalidHeaders,
    InvalidBlock,
    MutatedBlock,
    PreHandshakeMessage,
    OversizedFrame,
}

impl InvalidDataKind {
    pub(crate) const ALL: [Self; 5] = [
        Self::InvalidHeaders,
        Self::InvalidBlock,
        Self::MutatedBlock,
        Self::PreHandshakeMessage,
        Self::OversizedFrame,
    ];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeBehavior {
    Honest,
    Silent,
    AddrFlood,
    Sybil,
    Stall(StallKind),
    InvalidData(InvalidDataKind),
    #[cfg(test)]
    EclipseFlood {
        prefixes: Option<EclipsePrefixFlood>,
        reachable: EclipseReachableFlood,
    },
    #[cfg(test)]
    StaleHeaderReplay,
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
    TooManyInboundPeers {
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
    HeadersStallKept {
        peer: PeerId,
        stalled_for: SimDuration,
    },
    BlockStallKept {
        peer: PeerId,
        stalled_for: SimDuration,
    },
    InvalidDataKept {
        peer: PeerId,
        violation: crate::misbehavior::Violation,
    },
    InvalidDataAdvancedTip {
        peer: PeerId,
        violation: crate::misbehavior::Violation,
        before: u64,
        after: u64,
    },
    MisbehavingPeerNotDiscouraged {
        ip: std::net::IpAddr,
        violation: crate::misbehavior::Violation,
    },
    PeerImproperlyDiscouraged {
        ip: std::net::IpAddr,
        violation: crate::misbehavior::Violation,
    },
    DiscouragedPeerDialed {
        addr: std::net::SocketAddr,
        role: PeerRole,
    },
    DiscouragedPeerConnected {
        peer: PeerId,
        ip: std::net::IpAddr,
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
    ForceRestart,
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingBlocks {
    heights: std::collections::BTreeSet<u64>,
    oldest_since: SimTime,
}

impl PendingBlocks {
    fn record(slot: &mut Option<Self>, request: BlockRequest, now: SimTime) {
        assert!(!request.heights().is_empty());
        let pending = slot.get_or_insert_with(|| Self {
            heights: std::collections::BTreeSet::new(),
            oldest_since: now,
        });
        for &height in request.heights() {
            pending.heights.insert(height);
        }
        assert!(!pending.heights.is_empty());
    }

    fn on_block(slot: &mut Option<Self>, height: u64, now: SimTime) {
        let Some(pending) = slot.as_mut() else {
            return;
        };
        assert!(!pending.heights.is_empty());
        let was_oldest = pending.heights.first().copied() == Some(height);
        if pending.heights.remove(&height) {
            if pending.heights.is_empty() {
                *slot = None;
            } else if was_oldest {
                pending.oldest_since = now;
            }
        }
    }

    fn oldest_since(&self) -> SimTime {
        assert!(!self.heights.is_empty());
        self.oldest_since
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LiveConnection {
    node_index: usize,
    role: PeerRole,
    getaddr_sent: Option<SimTime>,
    headers_pending_since: Option<SimTime>,
    pending_blocks: Option<PendingBlocks>,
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
    discouraged_ips: std::collections::BTreeSet<std::net::IpAddr>,
    #[cfg(test)]
    node_latencies: std::collections::BTreeMap<std::net::SocketAddr, SimDuration>,
    reachable_new_buckets: ReachableNewBuckets,
    queue: std::collections::BinaryHeap<std::cmp::Reverse<ScheduledEvent>>,
    manager: M,
}

impl Simulation<SimPeerManager> {
    pub(crate) fn schedule_restart(&mut self, at: SimTime) -> Result<(), SimError> {
        self.schedule(at.max(self.now), NetworkEvent::ForceRestart)
    }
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
            discouraged_ips: std::collections::BTreeSet::new(),
            #[cfg(test)]
            node_latencies: std::collections::BTreeMap::new(),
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

    #[cfg(test)]
    pub(crate) fn schedule_inbound_connect(
        &mut self,
        at: SimTime,
        addr: std::net::SocketAddr,
    ) -> Result<(), SimError> {
        self.schedule(
            at.max(self.now),
            NetworkEvent::DialResult {
                addr,
                role: PeerRole::Inbound,
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn schedule_mine_block(&mut self, at: SimTime) -> Result<(), SimError> {
        self.schedule(at.max(self.now), NetworkEvent::MineHonestBlock)
    }

    #[cfg(test)]
    pub(crate) fn set_node_latency(&mut self, addr: std::net::SocketAddr, latency: SimDuration) {
        self.node_latencies.insert(addr, latency);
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
            NetworkEvent::ForceRestart => {
                self.trace.mix_u8(8);
                self.manager.restart(&self.config.nodes);
                self.connections_closed = self.connections_opened;
                self.connections.clear();
                self.discouraged_ips.clear();
                self.queue.retain(|item| match item.0.event {
                    NetworkEvent::ManagerTick
                    | NetworkEvent::MineHonestBlock
                    | NetworkEvent::SetNodeReachable { .. }
                    | NetworkEvent::ForceRestart => true,
                    NetworkEvent::DropPeer { peer } => peer.get() >= self.next_peer_id,
                    NetworkEvent::DialResult { .. }
                    | NetworkEvent::DeliverToManager { .. }
                    | NetworkEvent::DeliverToNode { .. } => false,
                });
            }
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
                if let Some(conn) = self.connections.get_mut(&peer) {
                    let node_index = conn.node_index;
                    let role = conn.role;
                    match message {
                        SimMessage::Headers { .. } => {
                            conn.headers_pending_since = None;
                        }
                        SimMessage::Block { height } => {
                            PendingBlocks::on_block(&mut conn.pending_blocks, height, self.now);
                        }
                        SimMessage::GetHeaders { .. }
                        | SimMessage::InvalidHeaders
                        | SimMessage::GetData(_)
                        | SimMessage::InvalidBlock { .. }
                        | SimMessage::MutatedBlock { .. }
                        | SimMessage::OversizedFrame(_)
                        | SimMessage::Ping(_)
                        | SimMessage::Pong(_)
                        | SimMessage::GetAddr
                        | SimMessage::Addr(_) => {}
                        #[cfg(test)]
                        SimMessage::BlockInv => {}
                    }
                    self.messages_delivered = self.messages_delivered.saturating_add(1);
                    assert!(node_index < self.nodes.len());
                    let node_ip = self.nodes[node_index].addr.ip().to_canonical();
                    let invalid_violation = message_invalid_data_violation(message);
                    let invalid_before = invalid_violation.map(|violation| {
                        let was_discouraged = self.manager.is_discouraged(node_ip);
                        let tip_before = self.manager.snapshot().best_tip_height;
                        if should_discourage_violation(role, violation) {
                            self.discouraged_ips.insert(node_ip);
                        }
                        (violation, was_discouraged, tip_before)
                    });
                    if let SimMessage::Addr(batch) = message {
                        let source = sim_group_to_netgroup(self.nodes[node_index].group);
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
                    if let Some((violation, was_discouraged, tip_before)) = invalid_before {
                        let snapshot_after = self.manager.snapshot();
                        if self.connections.contains_key(&peer)
                            || snapshot_after.peers.iter().any(|entry| entry.peer == peer)
                        {
                            return Err(SimError::Invariant(InvariantViolation::InvalidDataKept {
                                peer,
                                violation,
                            }));
                        }
                        if snapshot_after.best_tip_height > tip_before {
                            return Err(SimError::Invariant(
                                InvariantViolation::InvalidDataAdvancedTip {
                                    peer,
                                    violation,
                                    before: tip_before,
                                    after: snapshot_after.best_tip_height,
                                },
                            ));
                        }
                        self.verify_discourage_policy(node_ip, role, violation, was_discouraged)?;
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
                let mut honest_max: Option<u64> = None;
                for node in &mut self.nodes {
                    if node.behavior == NodeBehavior::Honest {
                        node.chain_height = node.chain_height.saturating_add(1);
                        honest_max = Some(
                            honest_max.map_or(node.chain_height, |cur| cur.max(node.chain_height)),
                        );
                    }
                }
                if let Some(honest_tip) = honest_max {
                    for node in &mut self.nodes {
                        if matches!(
                            node.behavior,
                            NodeBehavior::Stall(StallKind::Blocks)
                                | NodeBehavior::InvalidData(
                                    InvalidDataKind::InvalidBlock | InvalidDataKind::MutatedBlock
                                )
                        ) {
                            node.chain_height = node.chain_height.max(honest_tip);
                        }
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
        let canonical_ip = node.addr.ip().to_canonical();
        if node.behavior == NodeBehavior::InvalidData(InvalidDataKind::PreHandshakeMessage) {
            self.trace.mix_u8(13);
            self.trace
                .mix_u64(u64::try_from(node_index).expect("node index fits in u64"));
            let violation = crate::misbehavior::Violation::PreHandshakeMessage;
            let was_discouraged = self.manager.is_discouraged(canonical_ip);
            if should_discourage_violation(role, violation) {
                self.discouraged_ips.insert(canonical_ip);
            }
            self.dispatch_to_manager(PeerEvent::PreHandshakeMessage {
                addr: node.addr,
                role,
                now: self.now,
            })?;
            return self.verify_discourage_policy(canonical_ip, role, violation, was_discouraged);
        }
        let ip_was_discouraged = self.discouraged_ips.contains(&canonical_ip)
            || self.manager.is_discouraged(canonical_ip);
        let peer = PeerId::new(self.next_peer_id);
        self.next_peer_id = self.next_peer_id.checked_add(1).expect("peer id overflow");
        let previous = self.connections.insert(
            peer,
            LiveConnection {
                node_index,
                role,
                getaddr_sent: None,
                headers_pending_since: None,
                pending_blocks: None,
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
        })?;
        #[cfg(test)]
        if node.behavior == NodeBehavior::StaleHeaderReplay && self.connections.contains_key(&peer)
        {
            self.reply_to_manager(peer, SimMessage::BlockInv)?;
        }
        if role != PeerRole::Manual && ip_was_discouraged {
            let kept = self.connections.contains_key(&peer)
                || self
                    .manager
                    .snapshot()
                    .peers
                    .iter()
                    .any(|entry| entry.peer == peer);
            if kept {
                return Err(SimError::Invariant(
                    InvariantViolation::DiscouragedPeerConnected {
                        peer,
                        ip: canonical_ip,
                    },
                ));
            }
        }
        Ok(())
    }

    fn handle_node_message(&mut self, peer: PeerId, message: SimMessage) -> Result<(), SimError> {
        enum NodeRequest {
            GetHeaders { from_height: u64 },
            GetData(BlockRequest),
            Ping(u64),
            GetAddr,
        }

        enum RequestBehavior {
            Honest,
            Sybil,
            Stall(StallKind),
            InvalidHeaders,
            InvalidBlock,
            MutatedBlock,
            #[cfg(test)]
            EclipseFlood {
                prefixes: Option<EclipsePrefixFlood>,
                reachable: EclipseReachableFlood,
            },
            #[cfg(test)]
            StaleHeaderReplay,
        }

        enum ConnectedDispatch {
            OversizedFrame,
            PerRequest(RequestBehavior),
        }

        let Some(conn) = self.connections.get(&peer) else {
            return Ok(());
        };
        let node_index = conn.node_index;
        assert!(node_index < self.nodes.len());
        let node = self.nodes[node_index];
        assert_ne!(
            node.behavior,
            NodeBehavior::InvalidData(InvalidDataKind::PreHandshakeMessage),
            "pre-handshake node never establishes a connection",
        );
        if !node.reachable {
            return Ok(());
        }
        let dispatch = match node.behavior {
            NodeBehavior::Silent => return Ok(()),
            NodeBehavior::InvalidData(InvalidDataKind::PreHandshakeMessage) => {
                unreachable!("pre-handshake node never establishes a connection");
            }
            NodeBehavior::AddrFlood => {
                for _ in 0..ADDR_FLOOD_BURST {
                    let batch = self.flood_batch();
                    self.reply_to_manager(peer, SimMessage::Addr(batch))?;
                }
                return Ok(());
            }
            NodeBehavior::Honest => ConnectedDispatch::PerRequest(RequestBehavior::Honest),
            NodeBehavior::Sybil => ConnectedDispatch::PerRequest(RequestBehavior::Sybil),
            NodeBehavior::Stall(kind) => {
                ConnectedDispatch::PerRequest(RequestBehavior::Stall(kind))
            }
            NodeBehavior::InvalidData(InvalidDataKind::InvalidHeaders) => {
                ConnectedDispatch::PerRequest(RequestBehavior::InvalidHeaders)
            }
            NodeBehavior::InvalidData(InvalidDataKind::InvalidBlock) => {
                ConnectedDispatch::PerRequest(RequestBehavior::InvalidBlock)
            }
            NodeBehavior::InvalidData(InvalidDataKind::MutatedBlock) => {
                ConnectedDispatch::PerRequest(RequestBehavior::MutatedBlock)
            }
            NodeBehavior::InvalidData(InvalidDataKind::OversizedFrame) => {
                ConnectedDispatch::OversizedFrame
            }
            #[cfg(test)]
            NodeBehavior::EclipseFlood {
                prefixes,
                reachable,
            } => ConnectedDispatch::PerRequest(RequestBehavior::EclipseFlood {
                prefixes,
                reachable,
            }),
            #[cfg(test)]
            NodeBehavior::StaleHeaderReplay => {
                ConnectedDispatch::PerRequest(RequestBehavior::StaleHeaderReplay)
            }
        };
        let request = match message {
            SimMessage::GetHeaders { from_height } => NodeRequest::GetHeaders { from_height },
            SimMessage::GetData(request) => NodeRequest::GetData(request),
            SimMessage::Ping(nonce) => NodeRequest::Ping(nonce),
            SimMessage::GetAddr => NodeRequest::GetAddr,
            SimMessage::Headers { .. }
            | SimMessage::InvalidHeaders
            | SimMessage::Block { .. }
            | SimMessage::InvalidBlock { .. }
            | SimMessage::MutatedBlock { .. }
            | SimMessage::OversizedFrame(_)
            | SimMessage::Pong(_)
            | SimMessage::Addr(_) => return Ok(()),
            #[cfg(test)]
            SimMessage::BlockInv => return Ok(()),
        };
        let behavior = match dispatch {
            ConnectedDispatch::OversizedFrame => {
                self.reply_to_manager(peer, SimMessage::OversizedFrame(OversizedPayloadLen::MIN))?;
                return Ok(());
            }
            ConnectedDispatch::PerRequest(behavior) => behavior,
        };
        match request {
            NodeRequest::GetHeaders { from_height } => match behavior {
                RequestBehavior::InvalidHeaders => {
                    self.reply_to_manager(peer, SimMessage::InvalidHeaders)?;
                }
                RequestBehavior::Stall(StallKind::Headers | StallKind::HeadersAndBlocks) => {}
                RequestBehavior::Stall(StallKind::TrickleHeaders) => {
                    let reply = if node.chain_height > from_height {
                        SimMessage::Headers {
                            tip_height: from_height.saturating_add(1),
                            count: 1,
                        }
                    } else {
                        SimMessage::Headers {
                            tip_height: from_height,
                            count: 0,
                        }
                    };
                    self.schedule_after(
                        TRICKLE_HEADERS_DELAY,
                        NetworkEvent::DeliverToManager {
                            peer,
                            message: reply,
                        },
                    )?;
                }
                RequestBehavior::Honest
                | RequestBehavior::Sybil
                | RequestBehavior::Stall(StallKind::Blocks)
                | RequestBehavior::InvalidBlock
                | RequestBehavior::MutatedBlock => {
                    let reply = headers_reply(node.chain_height, from_height);
                    self.reply_to_manager(peer, reply)?;
                }
                #[cfg(test)]
                RequestBehavior::EclipseFlood { .. } => {
                    let reply = headers_reply(node.chain_height, from_height);
                    self.reply_to_manager(peer, reply)?;
                }
                #[cfg(test)]
                RequestBehavior::StaleHeaderReplay => {
                    for message in [headers_reply(node.chain_height, 0), SimMessage::BlockInv] {
                        self.schedule_after(
                            STALE_HEADER_REPLAY_DELAY,
                            NetworkEvent::DeliverToManager { peer, message },
                        )?;
                    }
                }
            },
            NodeRequest::GetData(request) => match behavior {
                RequestBehavior::InvalidBlock => {
                    for &height in request.heights() {
                        self.reply_to_manager(peer, SimMessage::InvalidBlock { height })?;
                    }
                }
                RequestBehavior::MutatedBlock => {
                    for &height in request.heights() {
                        self.reply_to_manager(peer, SimMessage::MutatedBlock { height })?;
                    }
                }
                RequestBehavior::InvalidHeaders
                | RequestBehavior::Stall(StallKind::Blocks | StallKind::HeadersAndBlocks) => {}
                RequestBehavior::Honest
                | RequestBehavior::Sybil
                | RequestBehavior::Stall(StallKind::Headers | StallKind::TrickleHeaders) => {
                    self.reply_blocks(peer, node.chain_height, request)?;
                }
                #[cfg(test)]
                RequestBehavior::EclipseFlood { .. } => {
                    self.reply_blocks(peer, node.chain_height, request)?;
                }
                #[cfg(test)]
                RequestBehavior::StaleHeaderReplay => {}
            },
            NodeRequest::Ping(nonce) => match behavior {
                RequestBehavior::Honest
                | RequestBehavior::Sybil
                | RequestBehavior::Stall(
                    StallKind::Headers
                    | StallKind::TrickleHeaders
                    | StallKind::Blocks
                    | StallKind::HeadersAndBlocks,
                )
                | RequestBehavior::InvalidHeaders
                | RequestBehavior::InvalidBlock
                | RequestBehavior::MutatedBlock => {
                    self.reply_to_manager(peer, SimMessage::Pong(nonce))?;
                }
                #[cfg(test)]
                RequestBehavior::EclipseFlood { .. } => {
                    self.reply_to_manager(peer, SimMessage::Pong(nonce))?;
                }
                #[cfg(test)]
                RequestBehavior::StaleHeaderReplay => {
                    self.reply_to_manager(peer, SimMessage::Pong(nonce))?;
                }
            },
            NodeRequest::GetAddr => match behavior {
                #[cfg(test)]
                RequestBehavior::EclipseFlood {
                    prefixes,
                    reachable,
                } => {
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
                RequestBehavior::Honest
                | RequestBehavior::Sybil
                | RequestBehavior::Stall(
                    StallKind::Headers
                    | StallKind::TrickleHeaders
                    | StallKind::Blocks
                    | StallKind::HeadersAndBlocks,
                )
                | RequestBehavior::InvalidHeaders
                | RequestBehavior::InvalidBlock
                | RequestBehavior::MutatedBlock => {}
                #[cfg(test)]
                RequestBehavior::StaleHeaderReplay => {}
            },
        }
        Ok(())
    }

    fn reply_blocks(
        &mut self,
        peer: PeerId,
        chain_height: u64,
        request: BlockRequest,
    ) -> Result<(), SimError> {
        assert!(self.connections.contains_key(&peer));
        assert!(!request.heights().is_empty());
        for &height in request.heights() {
            if height <= chain_height {
                self.reply_to_manager(peer, SimMessage::Block { height })?;
            }
        }
        Ok(())
    }

    fn sample_latency_for_peer(&mut self, peer: PeerId) -> SimDuration {
        #[cfg(test)]
        if let Some(conn) = self.connections.get(&peer)
            && let Some(node) = self.nodes.get(conn.node_index)
            && let Some(&latency) = self.node_latencies.get(&node.addr)
        {
            return latency;
        }
        #[cfg(not(test))]
        let _ = peer;
        self.sample_latency()
    }

    fn reply_to_manager(&mut self, peer: PeerId, message: SimMessage) -> Result<(), SimError> {
        if self.rng.chance_bps(self.config.drop_bps) {
            return Ok(());
        }
        let latency = self.sample_latency_for_peer(peer);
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

    fn verify_discourage_policy(
        &self,
        ip: std::net::IpAddr,
        role: PeerRole,
        violation: crate::misbehavior::Violation,
        was_discouraged: bool,
    ) -> Result<(), SimError> {
        assert!(self.discouraged_ips.len() <= NODES_MAX);
        let canonical = ip.to_canonical();
        let should_discourage = should_discourage_violation(role, violation);
        let now_discouraged = self.manager.is_discouraged(canonical);
        if should_discourage {
            assert!(self.discouraged_ips.contains(&canonical));
            if !now_discouraged {
                return Err(SimError::Invariant(
                    InvariantViolation::MisbehavingPeerNotDiscouraged {
                        ip: canonical,
                        violation,
                    },
                ));
            }
        } else if was_discouraged {
            if !now_discouraged {
                return Err(SimError::Invariant(
                    InvariantViolation::MisbehavingPeerNotDiscouraged {
                        ip: canonical,
                        violation,
                    },
                ));
            }
        } else if now_discouraged {
            return Err(SimError::Invariant(
                InvariantViolation::PeerImproperlyDiscouraged {
                    ip: canonical,
                    violation,
                },
            ));
        }
        Ok(())
    }

    fn apply_action(&mut self, action: PeerAction) -> Result<(), SimError> {
        match action {
            PeerAction::Dial { addr, role } => {
                let canonical_ip = addr.ip().to_canonical();
                if role != PeerRole::Manual
                    && (self.discouraged_ips.contains(&canonical_ip)
                        || self.manager.is_discouraged(canonical_ip))
                {
                    return Err(SimError::Invariant(
                        InvariantViolation::DiscouragedPeerDialed { addr, role },
                    ));
                }
                self.trace.mix_u8(10);
                let latency = self.sample_latency();
                self.schedule_after(latency, NetworkEvent::DialResult { addr, role })?;
            }
            PeerAction::Send { peer, message } => {
                self.trace.mix_u8(11);
                self.trace.mix_u64(peer.get());
                if let Some(conn) = self.connections.get_mut(&peer) {
                    match message {
                        SimMessage::GetAddr => {
                            conn.getaddr_sent.get_or_insert(self.now);
                        }
                        SimMessage::GetHeaders { .. } => {
                            conn.headers_pending_since.get_or_insert(self.now);
                        }
                        SimMessage::GetData(request) => {
                            PendingBlocks::record(&mut conn.pending_blocks, request, self.now);
                        }
                        SimMessage::Headers { .. }
                        | SimMessage::InvalidHeaders
                        | SimMessage::Block { .. }
                        | SimMessage::InvalidBlock { .. }
                        | SimMessage::MutatedBlock { .. }
                        | SimMessage::OversizedFrame(_)
                        | SimMessage::Ping(_)
                        | SimMessage::Pong(_)
                        | SimMessage::Addr(_) => {}
                        #[cfg(test)]
                        SimMessage::BlockInv => {}
                    }
                }
                if self.connections.contains_key(&peer)
                    && !self.rng.chance_bps(self.config.drop_bps)
                {
                    let latency = self.sample_latency_for_peer(peer);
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
        let mut inbound_count = 0_usize;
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
                PeerRole::Inbound => inbound_count = inbound_count.saturating_add(1),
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
        if inbound_count > self.config.bounds.max_inbound_peers {
            return Err(SimError::Invariant(
                InvariantViolation::TooManyInboundPeers {
                    count: inbound_count,
                    limit: self.config.bounds.max_inbound_peers,
                },
            ));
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

        let headers_stall_limit = HEADERS_TIMEOUT.saturating_add(self.config.tick_interval);
        let block_stall_limit = BLOCK_TIMEOUT.saturating_add(self.config.tick_interval);
        for (&peer, conn) in &self.connections {
            if let Some(since) = conn.headers_pending_since {
                assert!(since <= self.now);
                let stalled_for = self.now.saturating_sub(since);
                if stalled_for > headers_stall_limit {
                    return Err(SimError::Invariant(InvariantViolation::HeadersStallKept {
                        peer,
                        stalled_for,
                    }));
                }
            }
            if let Some(pending) = &conn.pending_blocks {
                let since = pending.oldest_since();
                assert!(since <= self.now);
                let stalled_for = self.now.saturating_sub(since);
                if stalled_for > block_stall_limit {
                    return Err(SimError::Invariant(InvariantViolation::BlockStallKept {
                        peer,
                        stalled_for,
                    }));
                }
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

fn message_invalid_data_violation(message: SimMessage) -> Option<crate::misbehavior::Violation> {
    match message {
        SimMessage::InvalidHeaders => Some(crate::misbehavior::Violation::InvalidHeader),
        SimMessage::Headers { count, .. } if count > HEADERS_PER_MESSAGE_MAX => {
            Some(crate::misbehavior::Violation::OversizedHeadersMessage)
        }
        SimMessage::InvalidBlock { .. } => Some(crate::misbehavior::Violation::InvalidBlock),
        SimMessage::MutatedBlock { .. } => Some(crate::misbehavior::Violation::MutatedBlock),
        SimMessage::OversizedFrame(_) => Some(crate::misbehavior::Violation::OversizedMessage),
        SimMessage::GetHeaders { .. }
        | SimMessage::Headers { .. }
        | SimMessage::GetData(_)
        | SimMessage::Block { .. }
        | SimMessage::Ping(_)
        | SimMessage::Pong(_)
        | SimMessage::GetAddr
        | SimMessage::Addr(_) => None,
        #[cfg(test)]
        SimMessage::BlockInv => None,
    }
}

fn should_discourage_violation(role: PeerRole, violation: crate::misbehavior::Violation) -> bool {
    role != PeerRole::Manual
        && violation.penalty() == crate::misbehavior::Penalty::DisconnectAndDiscourage
}

fn validate_frame_payload_len(payload_len: u32) -> Result<(), crate::misbehavior::Violation> {
    let mut header = [0_u8; crate::transport::MESSAGE_HEADER_SIZE];
    header[..4].copy_from_slice(&ADDR_NETWORK.magic());
    header[4..16].copy_from_slice(crate::protocol::PING.as_bytes());
    header[16..20].copy_from_slice(&payload_len.to_le_bytes());
    match crate::transport::decode_header(ADDR_NETWORK, &header) {
        Ok(decoded) => {
            assert!(payload_len <= crate::transport::PAYLOAD_LENGTH_MAX);
            let expected_len =
                usize::try_from(payload_len).expect("valid payload length fits in usize");
            assert_eq!(decoded.payload_length(), expected_len);
            Ok(())
        }
        Err(error) => {
            assert!(payload_len > crate::transport::PAYLOAD_LENGTH_MAX);
            let violation =
                crate::misbehavior::Violation::of_run(&crate::net::RunError::Transport(error))
                    .expect("oversized v1 header maps to OversizedMessage");
            assert_eq!(violation, crate::misbehavior::Violation::OversizedMessage);
            Err(violation)
        }
    }
}

fn classify_oversized_frame(payload_len: OversizedPayloadLen) -> crate::misbehavior::Violation {
    let violation = validate_frame_payload_len(payload_len.get())
        .expect_err("oversized frame payload exceeds transport bound");
    assert_eq!(violation, crate::misbehavior::Violation::OversizedMessage);
    violation
}

fn check_pre_handshake_message(
    addr: std::net::SocketAddr,
    now_secs: u64,
    nonce: u64,
) -> crate::misbehavior::Violation {
    let timestamp = i64::try_from(now_secs).unwrap_or(i64::MAX);
    let (machine, _) = crate::net_processing::HandshakeMachine::begin(
        addr,
        timestamp,
        nonce,
        crate::tx_relay::Relay::Transactions,
    );
    let frame = crate::transport::encode(ADDR_NETWORK, crate::protocol::PING, &0_u64.to_le_bytes());
    let (header, payload) = frame.split_first_chunk().expect("a frame holds a header");
    let header =
        crate::transport::decode_header(ADDR_NETWORK, header).expect("encoded ping header decodes");
    let message = crate::transport::check_payload(header, payload.to_vec())
        .expect("encoded ping checksum matches");
    let error = machine
        .receive(&message)
        .expect_err("ping before version fails handshake");
    let violation = crate::misbehavior::Violation::of_handshake(
        &crate::net::HandshakeError::NetProcessing(error),
    )
    .expect("pre-handshake error maps to violation");
    assert_eq!(
        violation,
        crate::misbehavior::Violation::PreHandshakeMessage
    );
    violation
}

fn classify_invalid_header() -> crate::misbehavior::Violation {
    let violation = crate::misbehavior::Violation::of_run(&crate::net::RunError::NetProcessing(
        crate::net_processing::PeerError::Extend(crate::chain::ExtendError::ProofOfWork),
    ))
    .expect("invalid header maps to violation");
    assert_eq!(violation, crate::misbehavior::Violation::InvalidHeader);
    violation
}

fn classify_invalid_block() -> crate::misbehavior::Violation {
    let violation = crate::misbehavior::Violation::of_run(&crate::net::RunError::NetProcessing(
        crate::net_processing::PeerError::BlockInvalid(crate::block::BlockError::Transaction(
            crate::transaction::TransactionError::OutputsEmpty,
        )),
    ))
    .expect("invalid block maps to violation");
    assert_eq!(violation, crate::misbehavior::Violation::InvalidBlock);
    violation
}

fn classify_mutated_block() -> crate::misbehavior::Violation {
    let violation = crate::misbehavior::Violation::of_run(&crate::net::RunError::NetProcessing(
        crate::net_processing::PeerError::BlockMutation(crate::block::MutationError::MerkleRoot),
    ))
    .expect("mutated block maps to violation");
    assert_eq!(violation, crate::misbehavior::Violation::MutatedBlock);
    violation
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
    if config.bounds.max_inbound_peers > crate::p2p_bounds::PEERS_COUNT_MAX - MANUAL_PEERS_MAX
        || config.bounds.max_inbound_peers > config.bounds.max_total_peers
    {
        return Err(SimConfigError::InvalidBounds);
    }
    if config.bounds.max_automatic_outbound > OUTBOUND_AUTOMATIC_MAX {
        return Err(SimConfigError::InvalidBounds);
    }
    let total_limit = TOTAL_PEERS_MAX
        .saturating_add(config.bounds.max_inbound_peers)
        .min(crate::p2p_bounds::PEERS_COUNT_MAX);
    if config.bounds.max_total_peers > total_limit {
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
    best_height: Option<u64>,
    headers_requested_at: Option<SimTime>,
    pending_ping: Option<(u64, SimTime)>,
    headers_sync: SimHeadersSync,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimHeadersSync {
    Waiting,
    Initial(SimHeadersSyncTimer),
    Open,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SimHeadersSyncTimer {
    deadline: SimTime,
    window_deadline: SimTime,
    window_headers: usize,
}

impl SimHeadersSyncTimer {
    fn start(now: SimTime) -> Self {
        Self {
            deadline: now.saturating_add(HEADERS_SYNC_TIMEOUT_BASE),
            window_deadline: now.saturating_add(HEADERS_SYNC_PROGRESS_WINDOW),
            window_headers: 0,
        }
    }

    fn tick(self, now: SimTime) -> Option<Self> {
        if now >= self.deadline {
            None
        } else if self.window_headers >= HEADERS_SYNC_HEADERS_PER_WINDOW_MIN {
            Some(Self {
                window_deadline: now.saturating_add(HEADERS_SYNC_PROGRESS_WINDOW),
                window_headers: 0,
                ..self
            })
        } else {
            (now < self.window_deadline).then_some(self)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SimDownloadCandidate {
    peer: PeerId,
    best_height: Option<u64>,
    is_inbound: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimWindowSlot {
    Unassigned,
    InFlight { peer: PeerId },
    Buffered { peer: PeerId },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SimPeerInFlight {
    heights: Vec<u64>,
    oldest_since: SimTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SimWindowStall {
    peer: PeerId,
    blocking_height: u64,
    since: SimTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SimDownloadWindow {
    base_height: u64,
    slots: std::collections::VecDeque<SimWindowSlot>,
    peers: std::collections::BTreeMap<PeerId, SimPeerInFlight>,
    buffered_count: usize,
    active_stall: Option<SimWindowStall>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StallDisconnect {
    WindowStall(SimDuration),
    BlockTimeout,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SimAcceptOutcome {
    Ignored,
    Buffered,
    Connected {
        new_connected: u64,
        peers: Vec<PeerId>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SimCandidateTier {
    AtTip,
    Unknown,
    Behind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SimBlockDownloader {
    window: Option<SimDownloadWindow>,
    stalling_timeout: SimDuration,
    block_timeout: SimDuration,
    released_heights: std::collections::BTreeSet<u64>,
    blocks_reassigned: u64,
}

impl SimBlockDownloader {
    fn new() -> Self {
        Self {
            window: None,
            stalling_timeout: BLOCK_STALLING_TIMEOUT_DEFAULT,
            block_timeout: BLOCK_TIMEOUT,
            released_heights: std::collections::BTreeSet::new(),
            blocks_reassigned: 0,
        }
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self, connected_height: u64) {
        assert!(self.stalling_timeout >= BLOCK_STALLING_TIMEOUT_DEFAULT);
        assert!(self.stalling_timeout <= BLOCK_STALLING_TIMEOUT_MAX);
        assert!(self.block_timeout.as_millis() > 0);
        let window_limit = connected_height
            .saturating_add(u64::try_from(BLOCK_DOWNLOAD_WINDOW).expect("window size fits in u64"));
        assert!(self.released_heights.len() <= BLOCK_DOWNLOAD_WINDOW);
        for &height in &self.released_heights {
            assert!(height > connected_height);
            assert!(height <= window_limit);
            assert!(!self.is_slot_occupied(connected_height, height));
        }
        let Some(window) = &self.window else {
            return;
        };
        assert_eq!(window.base_height, connected_height.saturating_add(1));
        assert!(!window.slots.is_empty());
        assert!(window.slots.len() <= BLOCK_DOWNLOAD_WINDOW);
        assert!(!matches!(
            window.slots.front(),
            Some(SimWindowSlot::Buffered { .. })
        ));
        assert!(!matches!(
            window.slots.back(),
            Some(SimWindowSlot::Unassigned)
        ));

        let mut seen_buffered = 0_usize;
        let mut seen_in_flight = 0_usize;
        for (offset, &slot) in window.slots.iter().enumerate() {
            let height = window
                .base_height
                .checked_add(u64::try_from(offset).expect("window offset fits in u64"))
                .expect("window height overflow");
            match slot {
                SimWindowSlot::Unassigned => {}
                SimWindowSlot::InFlight { peer } => {
                    seen_in_flight += 1;
                    let entry = window
                        .peers
                        .get(&peer)
                        .expect("in-flight slot peer must be tracked");
                    assert!(entry.heights.contains(&height));
                }
                SimWindowSlot::Buffered { .. } => {
                    seen_buffered += 1;
                }
            }
        }
        assert_eq!(seen_buffered, window.buffered_count);

        let mut peer_in_flight_sum = 0_usize;
        for (&peer, entry) in &window.peers {
            assert!(!entry.heights.is_empty());
            assert!(entry.heights.len() <= IN_FLIGHT_PER_PEER_MAX);
            let mut prev = 0_u64;
            for &height in &entry.heights {
                assert!(height > prev);
                prev = height;
                let offset = usize::try_from(
                    height
                        .checked_sub(window.base_height)
                        .expect("in-flight height at or above base"),
                )
                .expect("window offset fits in usize");
                assert_eq!(
                    window.slots.get(offset),
                    Some(&SimWindowSlot::InFlight { peer })
                );
            }
            peer_in_flight_sum += entry.heights.len();
        }
        assert_eq!(peer_in_flight_sum, seen_in_flight);

        if let Some(stall) = window.active_stall {
            assert_eq!(stall.blocking_height, window.base_height);
            assert!(window.peers.contains_key(&stall.peer));
            assert_eq!(
                window.slots.front(),
                Some(&SimWindowSlot::InFlight { peer: stall.peer })
            );
        }
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_peers_tracked(&self, sync: &std::collections::BTreeMap<PeerId, SimPeerSync>) {
        if let Some(window) = &self.window {
            for peer in window.peers.keys() {
                assert!(sync.contains_key(peer));
            }
        }
    }

    fn peer_in_flight_count(&self, peer: PeerId) -> usize {
        let count = self
            .window
            .as_ref()
            .and_then(|window| window.peers.get(&peer))
            .map_or(0, |entry| entry.heights.len());
        assert!(count <= IN_FLIGHT_PER_PEER_MAX);
        count
    }

    #[cfg(test)]
    fn buffered_count(&self) -> usize {
        let count = self
            .window
            .as_ref()
            .map_or(0, |window| window.buffered_count);
        assert!(count < BLOCK_DOWNLOAD_WINDOW);
        count
    }

    #[cfg(test)]
    fn stalling_timeout(&self) -> SimDuration {
        self.stalling_timeout
    }

    #[cfg(test)]
    fn blocks_reassigned(&self) -> u64 {
        self.blocks_reassigned
    }

    fn assign_blocks(
        &mut self,
        connected_height: u64,
        tip_height: u64,
        candidates: &[SimDownloadCandidate],
        preferred: Option<PeerId>,
        now: SimTime,
    ) -> Vec<(PeerId, BlockRequest)> {
        self.assert_invariants(connected_height);
        if connected_height >= tip_height {
            if let Some(window) = self.window.as_mut() {
                window.active_stall = None;
            }
            self.assert_invariants(connected_height);
            return Vec::new();
        }

        let has_tip_or_unknown = candidates.iter().any(|candidate| {
            sim_candidate_tier(*candidate, tip_height) != SimCandidateTier::Behind
        });

        let mut ordered = candidates.to_vec();
        ordered.sort_by_key(|candidate| {
            let tier = sim_candidate_tier(*candidate, tip_height);
            let not_preferred = preferred != Some(candidate.peer);
            let in_flight = self.peer_in_flight_count(candidate.peer);
            (
                tier,
                candidate.is_inbound,
                not_preferred,
                in_flight,
                candidate.peer,
            )
        });

        let window_start = connected_height.saturating_add(1);
        let window_end = tip_height.min(connected_height.saturating_add(
            u64::try_from(BLOCK_DOWNLOAD_WINDOW).expect("window size fits in u64"),
        ));

        let mut requests = Vec::new();
        for candidate in &ordered {
            let already = self.peer_in_flight_count(candidate.peer);
            let free = IN_FLIGHT_PER_PEER_MAX - already;
            if free == 0 {
                continue;
            }
            let mut picked = Vec::with_capacity(free);
            let mut height = window_start;
            while height <= window_end && picked.len() < free {
                if !self.is_slot_occupied(connected_height, height)
                    && (!has_tip_or_unknown || sim_candidate_can_serve(*candidate, height))
                {
                    picked.push(height);
                }
                let Some(next_height) = height.checked_add(1) else {
                    break;
                };
                height = next_height;
            }
            if picked.is_empty() {
                continue;
            }
            for &assigned_height in &picked {
                self.mark_in_flight(connected_height, assigned_height, candidate.peer, now);
            }
            requests.push((candidate.peer, BlockRequest::new(&picked)));
        }

        assert!(requests.len() <= candidates.len());
        self.refresh_window_stall(connected_height, tip_height, &ordered, now);
        self.assert_invariants(connected_height);
        requests
    }

    fn accept_block(
        &mut self,
        connected_height: u64,
        tip_height: u64,
        peer: PeerId,
        height: u64,
        now: SimTime,
    ) -> SimAcceptOutcome {
        self.assert_invariants(connected_height);
        let expected = connected_height.saturating_add(1);
        if height < expected {
            return SimAcceptOutcome::Ignored;
        }
        let Ok(offset) = usize::try_from(height - expected) else {
            return SimAcceptOutcome::Ignored;
        };
        let matches_slot = self.window.as_ref().is_some_and(|window| {
            window.slots.get(offset) == Some(&SimWindowSlot::InFlight { peer })
        });
        if !matches_slot {
            return SimAcceptOutcome::Ignored;
        }

        self.clear_peer_in_flight_height(peer, height, now);
        if height > expected {
            let window = self.window.as_mut().expect("in-flight block has window");
            window.slots[offset] = SimWindowSlot::Buffered { peer };
            window.buffered_count += 1;
            self.assert_invariants(connected_height);
            return SimAcceptOutcome::Buffered;
        }

        assert_eq!(height, expected);
        let (new_connected, connected_peers) = {
            let window = self.window.as_mut().expect("oldest block is in window");
            let oldest = window.slots.pop_front().expect("oldest slot present");
            assert_eq!(oldest, SimWindowSlot::InFlight { peer });
            let mut connected_peers = vec![peer];
            while let Some(&SimWindowSlot::Buffered {
                peer: buffered_peer,
            }) = window.slots.front()
            {
                let popped = window.slots.pop_front();
                assert_eq!(
                    popped,
                    Some(SimWindowSlot::Buffered {
                        peer: buffered_peer,
                    })
                );
                assert!(window.buffered_count >= 1);
                window.buffered_count -= 1;
                connected_peers.push(buffered_peer);
            }
            let connected_count =
                u64::try_from(connected_peers.len()).expect("connected batch fits in u64");
            let new_connected = connected_height
                .checked_add(connected_count)
                .expect("connected height overflow");
            window.base_height = new_connected.saturating_add(1);
            window.active_stall = None;
            (new_connected, connected_peers)
        };
        self.trim_window();
        if new_connected >= tip_height {
            self.stalling_timeout = BLOCK_STALLING_TIMEOUT_DEFAULT;
        } else {
            self.stalling_timeout =
                SimDuration::from_std(crate::block_download::decay_stalling_timeout(
                    self.stalling_timeout.to_std(),
                    connected_peers.len(),
                ));
        }
        self.assert_invariants(new_connected);
        SimAcceptOutcome::Connected {
            new_connected,
            peers: connected_peers,
        }
    }

    fn remove_peer(&mut self, peer: PeerId, connected_height: u64) {
        self.assert_invariants(connected_height);
        if let Some(window) = self.window.as_mut() {
            if window.active_stall.is_some_and(|stall| stall.peer == peer) {
                window.active_stall = None;
            }
            if let Some(entry) = window.peers.remove(&peer) {
                for height in entry.heights {
                    let offset = usize::try_from(
                        height
                            .checked_sub(window.base_height)
                            .expect("in-flight height at or above base"),
                    )
                    .expect("window offset fits in usize");
                    assert_eq!(
                        window.slots.get(offset),
                        Some(&SimWindowSlot::InFlight { peer })
                    );
                    window.slots[offset] = SimWindowSlot::Unassigned;
                    self.released_heights.insert(height);
                }
                self.trim_window();
            }
        }
        self.assert_invariants(connected_height);
    }

    fn tick(&mut self, now: SimTime, connected_height: u64) -> Vec<(PeerId, StallDisconnect)> {
        self.assert_invariants(connected_height);
        let mut disconnects = Vec::new();
        let Some(window) = self.window.as_mut() else {
            return disconnects;
        };
        let mut stalled_peer = None;

        if let Some(stall) = window.active_stall {
            assert!(stall.since <= now);
            if now.saturating_sub(stall.since) >= self.stalling_timeout {
                let used = self.stalling_timeout;
                self.stalling_timeout =
                    SimDuration::from_millis(self.stalling_timeout.as_millis().saturating_mul(2))
                        .min(BLOCK_STALLING_TIMEOUT_MAX);
                window.active_stall = None;
                stalled_peer = Some(stall.peer);
                disconnects.push((stall.peer, StallDisconnect::WindowStall(used)));
            }
        }

        for (&peer, entry) in &window.peers {
            if stalled_peer == Some(peer) {
                continue;
            }
            assert!(entry.oldest_since <= now);
            if now.saturating_sub(entry.oldest_since) >= self.block_timeout {
                disconnects.push((peer, StallDisconnect::BlockTimeout));
            }
        }

        self.assert_invariants(connected_height);
        disconnects
    }

    fn is_slot_occupied(&self, connected_height: u64, height: u64) -> bool {
        let Some(window) = &self.window else {
            return false;
        };
        assert_eq!(window.base_height, connected_height.saturating_add(1));
        let offset = usize::try_from(
            height
                .checked_sub(window.base_height)
                .expect("height is within download window"),
        )
        .expect("window offset fits in usize");
        matches!(
            window.slots.get(offset),
            Some(SimWindowSlot::InFlight { .. } | SimWindowSlot::Buffered { .. })
        )
    }

    fn mark_in_flight(&mut self, connected_height: u64, height: u64, peer: PeerId, now: SimTime) {
        let base_height = connected_height.saturating_add(1);
        let offset = usize::try_from(
            height
                .checked_sub(base_height)
                .expect("assigned block is above connected height"),
        )
        .expect("window offset fits in usize");
        assert!(offset < BLOCK_DOWNLOAD_WINDOW);
        let window = self.window.get_or_insert_with(|| SimDownloadWindow {
            base_height,
            slots: std::collections::VecDeque::new(),
            peers: std::collections::BTreeMap::new(),
            buffered_count: 0,
            active_stall: None,
        });
        assert_eq!(window.base_height, base_height);
        while window.slots.len() <= offset {
            window.slots.push_back(SimWindowSlot::Unassigned);
        }
        assert_eq!(window.slots[offset], SimWindowSlot::Unassigned);
        if self.released_heights.remove(&height) {
            self.blocks_reassigned = self.blocks_reassigned.saturating_add(1);
        }
        window.slots[offset] = SimWindowSlot::InFlight { peer };

        let entry = window.peers.entry(peer).or_insert_with(|| SimPeerInFlight {
            heights: Vec::with_capacity(IN_FLIGHT_PER_PEER_MAX),
            oldest_since: now,
        });
        assert!(entry.heights.len() < IN_FLIGHT_PER_PEER_MAX);
        let insert_at = entry
            .heights
            .binary_search(&height)
            .expect_err("duplicate in-flight height for peer");
        entry.heights.insert(insert_at, height);
    }

    fn clear_peer_in_flight_height(&mut self, peer: PeerId, height: u64, now: SimTime) {
        let window = self.window.as_mut().expect("in-flight block has window");
        let remove_peer = {
            let entry = window
                .peers
                .get_mut(&peer)
                .expect("accepted block must be in flight on peer");
            assert!(entry.heights.len() <= IN_FLIGHT_PER_PEER_MAX);
            let index = entry
                .heights
                .iter()
                .position(|&existing| existing == height)
                .expect("accepted block height must exist for peer");
            entry.heights.remove(index);
            assert!(!entry.heights.contains(&height));
            if entry.heights.is_empty() {
                true
            } else {
                if index == 0 {
                    entry.oldest_since = now;
                }
                false
            }
        };
        if remove_peer {
            window.peers.remove(&peer);
        }
    }

    fn trim_window(&mut self) {
        let is_empty = if let Some(window) = self.window.as_mut() {
            while matches!(window.slots.back(), Some(SimWindowSlot::Unassigned)) {
                window.slots.pop_back();
            }
            if window.slots.is_empty() {
                assert!(window.peers.is_empty());
                assert_eq!(window.buffered_count, 0);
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

    fn refresh_window_stall(
        &mut self,
        connected_height: u64,
        tip_height: u64,
        candidates: &[SimDownloadCandidate],
        now: SimTime,
    ) {
        let Some((holder, base_height)) = self.window.as_ref().and_then(|window| {
            let SimWindowSlot::InFlight { peer } = *window.slots.front()? else {
                return None;
            };
            Some((peer, window.base_height))
        }) else {
            if let Some(window) = self.window.as_mut() {
                window.active_stall = None;
            }
            return;
        };

        let window_limit = connected_height
            .saturating_add(u64::try_from(BLOCK_DOWNLOAD_WINDOW).expect("window size fits in u64"));
        let blocked_height = if tip_height <= window_limit {
            base_height
        } else {
            let next = window_limit.saturating_add(1);
            assert!(next > base_height);
            assert!(next <= tip_height);
            next
        };

        let has_waiting_peer = candidates.iter().any(|candidate| {
            candidate.peer != holder
                && self.peer_in_flight_count(candidate.peer) < IN_FLIGHT_PER_PEER_MAX
                && sim_candidate_can_serve(*candidate, blocked_height)
        });
        let window = self.window.as_mut().expect("active window exists");
        if !has_waiting_peer {
            window.active_stall = None;
            return;
        }
        assert!(connected_height < tip_height);
        assert_eq!(base_height, connected_height.saturating_add(1));
        assert_eq!(
            window.slots.front(),
            Some(&SimWindowSlot::InFlight { peer: holder })
        );
        if blocked_height > base_height {
            assert_eq!(window.slots.len(), BLOCK_DOWNLOAD_WINDOW);
            assert!(
                !window
                    .slots
                    .iter()
                    .any(|slot| matches!(slot, SimWindowSlot::Unassigned))
            );
        } else {
            assert!(tip_height <= window_limit);
        }

        match window.active_stall {
            Some(stall) => {
                assert_eq!(stall.peer, holder);
                assert_eq!(stall.blocking_height, base_height);
            }
            None => {
                window.active_stall = Some(SimWindowStall {
                    peer: holder,
                    blocking_height: base_height,
                    since: now,
                });
            }
        }
    }
}

fn sim_candidate_tier(candidate: SimDownloadCandidate, tip_height: u64) -> SimCandidateTier {
    match candidate.best_height {
        Some(best) if best >= tip_height => SimCandidateTier::AtTip,
        None => SimCandidateTier::Unknown,
        Some(_) => SimCandidateTier::Behind,
    }
}

fn sim_candidate_can_serve(candidate: SimDownloadCandidate, height: u64) -> bool {
    assert!(height >= 1);
    candidate.best_height.is_none_or(|best| height <= best)
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StallStats {
    pub(crate) headers_timeouts: u64,
    pub(crate) headers_sync_timeouts: u64,
    pub(crate) block_timeouts: u64,
    pub(crate) window_stall_timeouts: u64,
    pub(crate) blocks_reassigned: u64,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct InvalidDataStats {
    pub(crate) invalid_headers: u64,
    pub(crate) oversized_headers: u64,
    pub(crate) invalid_blocks: u64,
    pub(crate) mutated_blocks: u64,
    pub(crate) pre_handshake_messages: u64,
    pub(crate) oversized_frames: u64,
}

pub(crate) struct SimPeerManager {
    config: crate::peer_manager::PeerManagerConfig,
    inner: crate::peer_manager::PeerManager<SimGroupMapper>,
    sync: std::collections::BTreeMap<PeerId, SimPeerSync>,
    peer_timeout: SimDuration,
    headers_timeout: SimDuration,
    poll_interval: SimDuration,
    work_min_height: u64,
    headers_tip_height: u64,
    connected_height: u64,
    downloader: SimBlockDownloader,
    next_ping_nonce: u64,
    #[cfg(test)]
    stall_stats: StallStats,
    #[cfg(test)]
    invalid_data_stats: InvalidDataStats,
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
        (Self::with_addrman(config, addrman), seeded_groups)
    }

    pub(crate) fn with_addrman(
        config: crate::peer_manager::PeerManagerConfig,
        addrman: crate::addrman::AddrMan<SimGroupMapper>,
    ) -> Self {
        Self {
            inner: crate::peer_manager::PeerManager::new(config.clone(), addrman),
            config,
            sync: std::collections::BTreeMap::new(),
            peer_timeout: DEFAULT_PEER_TIMEOUT,
            headers_timeout: HEADERS_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            work_min_height: 0,
            headers_tip_height: 0,
            connected_height: 0,
            downloader: SimBlockDownloader::new(),
            next_ping_nonce: 1,
            #[cfg(test)]
            stall_stats: StallStats::default(),
            #[cfg(test)]
            invalid_data_stats: InvalidDataStats::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_work_min_height(mut self, work_min_height: u64) -> Self {
        self.work_min_height = work_min_height;
        self
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &crate::peer_manager::PeerManager<SimGroupMapper> {
        &self.inner
    }

    #[cfg(test)]
    pub(crate) fn stall_stats(&self) -> StallStats {
        StallStats {
            blocks_reassigned: self.downloader.blocks_reassigned(),
            ..self.stall_stats
        }
    }

    #[cfg(test)]
    pub(crate) fn invalid_data_stats(&self) -> InvalidDataStats {
        self.invalid_data_stats
    }

    #[cfg(test)]
    fn record_invalid_data_violation(&mut self, violation: crate::misbehavior::Violation) {
        match violation {
            crate::misbehavior::Violation::InvalidHeader => {
                self.invalid_data_stats.invalid_headers =
                    self.invalid_data_stats.invalid_headers.saturating_add(1);
            }
            crate::misbehavior::Violation::OversizedHeadersMessage => {
                self.invalid_data_stats.oversized_headers =
                    self.invalid_data_stats.oversized_headers.saturating_add(1);
            }
            crate::misbehavior::Violation::InvalidBlock => {
                self.invalid_data_stats.invalid_blocks =
                    self.invalid_data_stats.invalid_blocks.saturating_add(1);
            }
            crate::misbehavior::Violation::MutatedBlock => {
                self.invalid_data_stats.mutated_blocks =
                    self.invalid_data_stats.mutated_blocks.saturating_add(1);
            }
            crate::misbehavior::Violation::PreHandshakeMessage => {
                self.invalid_data_stats.pre_handshake_messages = self
                    .invalid_data_stats
                    .pre_handshake_messages
                    .saturating_add(1);
            }
            crate::misbehavior::Violation::OversizedMessage => {
                self.invalid_data_stats.oversized_frames =
                    self.invalid_data_stats.oversized_frames.saturating_add(1);
            }
            crate::misbehavior::Violation::UnconnectedHeaders
            | crate::misbehavior::Violation::UnsolicitedBlockFlood
            | crate::misbehavior::Violation::OversizedAddrMessage
            | crate::misbehavior::Violation::OversizedInvMessage
            | crate::misbehavior::Violation::InvalidCompactBlock
            | crate::misbehavior::Violation::OversizedCompactBlockMessage
            | crate::misbehavior::Violation::InvalidPackageRelay
            | crate::misbehavior::Violation::InvalidBlockFilterRequest
            | crate::misbehavior::Violation::InvalidUtreexoProofRequest
            | crate::misbehavior::Violation::InvalidBlockSpentRequest
            | crate::misbehavior::Violation::InvalidBlockSpentReply
            | crate::misbehavior::Violation::InvalidSpentCoins
            | crate::misbehavior::Violation::BlockStall
            | crate::misbehavior::Violation::HeadersTimeout
            | crate::misbehavior::Violation::HeadersSyncTimeout
            | crate::misbehavior::Violation::PartialFrameTimeout => {}
        }
    }

    #[cfg(test)]
    pub(crate) fn headers_tip_height(&self) -> u64 {
        self.headers_tip_height
    }

    #[cfg(test)]
    pub(crate) fn stalling_timeout(&self) -> SimDuration {
        self.downloader.stalling_timeout()
    }

    #[cfg(test)]
    pub(crate) fn buffered_blocks(&self) -> usize {
        self.downloader.buffered_count()
    }

    fn assign_blocks(
        &mut self,
        preferred: Option<PeerId>,
        now: SimTime,
        actions: &mut Vec<PeerAction>,
    ) {
        let candidates: Vec<SimDownloadCandidate> = self
            .sync
            .iter()
            .map(|(&peer, sync)| SimDownloadCandidate {
                peer,
                best_height: sync.best_height,
                is_inbound: self
                    .inner
                    .peer(peer)
                    .is_some_and(|info| info.role() == PeerRole::Inbound),
            })
            .collect();
        let requests = self.downloader.assign_blocks(
            self.connected_height,
            self.headers_tip_height,
            &candidates,
            preferred,
            now,
        );
        for (peer, request) in requests {
            actions.push(PeerAction::Send {
                peer,
                message: SimMessage::GetData(request),
            });
        }
    }

    fn report_misbehavior(
        &mut self,
        peer: PeerId,
        violation: crate::misbehavior::Violation,
        now: SimTime,
        rng: &mut SimRng,
        actions: &mut Vec<PeerAction>,
    ) {
        assert!(self.sync.contains_key(&peer));
        #[cfg(test)]
        self.record_invalid_data_violation(violation);
        let mut pm_actions = Vec::new();
        self.inner.handle(
            crate::peer_manager::PeerEvent::Misbehavior { peer, violation },
            rng,
            &mut pm_actions,
        );
        assert!(self.inner.peer(peer).is_none());
        self.translate_actions(&pm_actions, actions);
        assert!(!self.sync.contains_key(&peer));
        assert_eq!(self.downloader.peer_in_flight_count(peer), 0);
        self.assign_blocks(None, now, actions);
    }

    fn initial_sync_timer(&self) -> Option<(PeerId, SimHeadersSyncTimer)> {
        self.sync
            .iter()
            .find_map(|(&peer, sync)| match sync.headers_sync {
                SimHeadersSync::Initial(timer) => Some((peer, timer)),
                SimHeadersSync::Waiting | SimHeadersSync::Open => None,
            })
    }

    fn request_headers(
        &mut self,
        peer: PeerId,
        headers_sync: SimHeadersSync,
        now: SimTime,
        actions: &mut Vec<PeerAction>,
    ) {
        assert_ne!(headers_sync, SimHeadersSync::Waiting);
        let sync = self
            .sync
            .get_mut(&peer)
            .expect("peer that syncs headers is tracked");
        sync.headers_sync = headers_sync;
        sync.headers_requested_at = Some(now);
        actions.push(PeerAction::Send {
            peer,
            message: SimMessage::GetHeaders {
                from_height: self.headers_tip_height,
            },
        });
    }

    fn start_waiting_headers_sync(&mut self, now: SimTime, actions: &mut Vec<PeerAction>) {
        if self.headers_tip_height >= self.work_min_height {
            let waiting: Vec<PeerId> = self
                .sync
                .iter()
                .filter_map(|(&peer, sync)| {
                    (sync.headers_sync == SimHeadersSync::Waiting).then_some(peer)
                })
                .collect();
            for peer in waiting {
                self.request_headers(peer, SimHeadersSync::Open, now, actions);
            }
        } else if self.initial_sync_timer().is_none() {
            let next = self.sync.iter().find_map(|(&peer, sync)| {
                let role = self.inner.peer(peer)?.role();
                (sync.headers_sync == SimHeadersSync::Waiting && role != PeerRole::Inbound)
                    .then_some(peer)
            });
            if let Some(peer) = next {
                let timer = SimHeadersSyncTimer::start(now);
                self.request_headers(peer, SimHeadersSync::Initial(timer), now, actions);
            }
        }
    }

    fn disconnect_peer(
        &mut self,
        peer: PeerId,
        now: SimTime,
        rng: &mut SimRng,
        pm_actions: &mut Vec<crate::peer_manager::PeerAction>,
        actions: &mut Vec<PeerAction>,
    ) {
        let removed = self.sync.remove(&peer);
        assert!(removed.is_some());
        self.downloader.remove_peer(peer, self.connected_height);
        self.inner.handle(
            crate::peer_manager::PeerEvent::Disconnected {
                peer,
                now_secs: now.as_secs(),
            },
            rng,
            pm_actions,
        );
        assert!(self.inner.peer(peer).is_none());
        assert_eq!(self.downloader.peer_in_flight_count(peer), 0);
        actions.push(PeerAction::Disconnect { peer });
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
                    if let Some(socket) = addr.socket_addr() {
                        actions.push(PeerAction::Dial { addr: socket, role });
                    }
                }
                crate::peer_manager::PeerAction::SendGetAddr { peer } => {
                    actions.push(PeerAction::Send {
                        peer,
                        message: SimMessage::GetAddr,
                    });
                }
                crate::peer_manager::PeerAction::Disconnect { peer, .. } => {
                    self.sync.remove(&peer);
                    self.downloader.remove_peer(peer, self.connected_height);
                    actions.push(PeerAction::Disconnect { peer });
                }
            }
        }
    }
}

impl PeerManager for SimPeerManager {
    fn restart(&mut self, nodes: &[SimNodeConfig]) {
        let anchors = self.inner.block_relay_only_addrs();
        let saved = self.inner.addrman().encode();
        let addrman = crate::addrman::AddrMan::decode(
            ADDR_NETWORK,
            SimGroupMapper::from_nodes(nodes),
            &saved,
        )
        .expect("saved address table decodes");
        assert_eq!(addrman.encode(), saved);
        let config = self
            .config
            .clone()
            .with_recovered_anchors(ADDR_NETWORK, &anchors);
        self.inner = crate::peer_manager::PeerManager::new(config, addrman);
        self.sync.clear();
        self.headers_tip_height = self.connected_height;
        self.downloader = SimBlockDownloader::new();
        self.next_ping_nonce = 1;
    }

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
                if role == PeerRole::Inbound {
                    self.inner.handle(
                        crate::peer_manager::PeerEvent::InboundConnected {
                            peer,
                            addr: addr.into(),
                            addr_format: crate::addr_relay::AddrFormat::V1,
                            relay_txs: true,
                            relevant_services: true,
                            origin: crate::net_permissions::NetPermissions::NONE.into(),
                            now_secs: now.as_secs(),
                        },
                        rng,
                        &mut pm_actions,
                    );
                } else {
                    self.inner.handle(
                        crate::peer_manager::PeerEvent::Connected {
                            peer,
                            addr: addr.into(),
                            role,
                            now_secs: now.as_secs(),
                        },
                        rng,
                        &mut pm_actions,
                    );
                }
                if self.inner.peer(peer).is_some() {
                    let previous = self.sync.insert(
                        peer,
                        SimPeerSync {
                            last_activity: now,
                            last_poll: now,
                            next_poll: PollKind::Ping,
                            best_height: None,
                            headers_requested_at: None,
                            pending_ping: None,
                            headers_sync: SimHeadersSync::Waiting,
                        },
                    );
                    assert!(previous.is_none());
                    self.start_waiting_headers_sync(now, actions);
                }
                self.translate_actions(&pm_actions, actions);
                self.assign_blocks(None, now, actions);
            }
            PeerEvent::DialFailed { addr, role, now } => {
                self.inner.handle(
                    crate::peer_manager::PeerEvent::DialFailed {
                        addr: addr.into(),
                        role,
                        now_secs: now.as_secs(),
                    },
                    rng,
                    &mut pm_actions,
                );
                self.translate_actions(&pm_actions, actions);
            }
            PeerEvent::PreHandshakeMessage { addr, role, now } => {
                let violation =
                    check_pre_handshake_message(addr, now.as_secs(), self.next_ping_nonce);
                #[cfg(test)]
                self.record_invalid_data_violation(violation);
                self.inner.record_dial_misbehavior(addr, role, violation);
                self.inner.handle(
                    crate::peer_manager::PeerEvent::DialFailed {
                        addr: addr.into(),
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
                            self.report_misbehavior(
                                peer,
                                crate::misbehavior::Violation::OversizedHeadersMessage,
                                now,
                                rng,
                                actions,
                            );
                        } else if sync.headers_sync != SimHeadersSync::Waiting {
                            sync.headers_requested_at = None;
                            let is_inbound = self
                                .inner
                                .peer(peer)
                                .is_some_and(|info| info.role() == PeerRole::Inbound);
                            let preferred = if count > 0 {
                                sync.best_height = Some(
                                    sync.best_height
                                        .map_or(tip_height, |prev| prev.max(tip_height)),
                                );
                                self.headers_tip_height = self.headers_tip_height.max(tip_height);
                                let is_below_work_min =
                                    self.headers_tip_height < self.work_min_height;
                                if let SimHeadersSync::Initial(timer) = &mut sync.headers_sync {
                                    if is_below_work_min {
                                        timer.window_headers += usize::from(count);
                                    } else {
                                        sync.headers_sync = SimHeadersSync::Open;
                                    }
                                }
                                let headers_sync = sync.headers_sync;
                                if count == HEADERS_PER_MESSAGE_MAX || is_below_work_min {
                                    self.request_headers(peer, headers_sync, now, actions);
                                }
                                (!is_inbound).then_some(peer)
                            } else {
                                None
                            };
                            self.start_waiting_headers_sync(now, actions);
                            self.assign_blocks(preferred, now, actions);
                        }
                    }
                    SimMessage::InvalidHeaders => {
                        let violation = classify_invalid_header();
                        self.report_misbehavior(peer, violation, now, rng, actions);
                    }
                    SimMessage::Block { height } => match self.downloader.accept_block(
                        self.connected_height,
                        self.headers_tip_height,
                        peer,
                        height,
                        now,
                    ) {
                        SimAcceptOutcome::Ignored => {}
                        SimAcceptOutcome::Buffered => {
                            self.assign_blocks(Some(peer), now, actions);
                        }
                        SimAcceptOutcome::Connected {
                            new_connected,
                            peers: connected_peers,
                        } => {
                            assert!(new_connected > self.connected_height);
                            assert!(new_connected <= self.headers_tip_height);
                            self.connected_height = new_connected;
                            for block_peer in connected_peers {
                                self.inner.handle(
                                    crate::peer_manager::PeerEvent::NewBlock {
                                        peer: block_peer,
                                        now_secs: now.as_secs(),
                                    },
                                    rng,
                                    &mut pm_actions,
                                );
                            }
                            self.translate_actions(&pm_actions, actions);
                            self.assign_blocks(Some(peer), now, actions);
                        }
                    },
                    SimMessage::InvalidBlock { .. } => {
                        let violation = classify_invalid_block();
                        self.report_misbehavior(peer, violation, now, rng, actions);
                    }
                    SimMessage::MutatedBlock { .. } => {
                        let violation = classify_mutated_block();
                        self.report_misbehavior(peer, violation, now, rng, actions);
                    }
                    SimMessage::OversizedFrame(payload_len) => {
                        let violation = classify_oversized_frame(payload_len);
                        self.report_misbehavior(peer, violation, now, rng, actions);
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
                    SimMessage::Pong(nonce) => {
                        if let Some((expected, sent_at)) = sync.pending_ping
                            && expected == nonce
                        {
                            sync.pending_ping = None;
                            let rtt_us = now
                                .saturating_sub(sent_at)
                                .as_millis()
                                .saturating_mul(1_000);
                            self.inner.record_ping_sample(peer, rtt_us);
                        }
                    }
                    SimMessage::GetHeaders { .. }
                    | SimMessage::GetData(_)
                    | SimMessage::GetAddr => {}
                    #[cfg(test)]
                    SimMessage::BlockInv => {}
                }
            }
            PeerEvent::Tick { now } => {
                let headers_stalled: Vec<PeerId> = self
                    .sync
                    .iter()
                    .filter_map(|(&peer, sync)| {
                        sync.headers_requested_at
                            .is_some_and(|since| now.saturating_sub(since) >= self.headers_timeout)
                            .then_some(peer)
                    })
                    .collect();
                for peer in headers_stalled {
                    #[cfg(test)]
                    {
                        self.stall_stats.headers_timeouts =
                            self.stall_stats.headers_timeouts.saturating_add(1);
                    }
                    self.report_misbehavior(
                        peer,
                        crate::misbehavior::Violation::HeadersTimeout,
                        now,
                        rng,
                        actions,
                    );
                }

                if let Some((sync_peer, timer)) = self.initial_sync_timer() {
                    if let Some(next) = timer.tick(now) {
                        let sync = self
                            .sync
                            .get_mut(&sync_peer)
                            .expect("initial sync peer is tracked");
                        sync.headers_sync = SimHeadersSync::Initial(next);
                    } else {
                        #[cfg(test)]
                        {
                            self.stall_stats.headers_sync_timeouts =
                                self.stall_stats.headers_sync_timeouts.saturating_add(1);
                        }
                        self.report_misbehavior(
                            sync_peer,
                            crate::misbehavior::Violation::HeadersSyncTimeout,
                            now,
                            rng,
                            actions,
                        );
                    }
                }

                let block_disconnects = self.downloader.tick(now, self.connected_height);
                for (peer, reason) in block_disconnects {
                    assert!(self.sync.contains_key(&peer));
                    #[cfg(test)]
                    match reason {
                        StallDisconnect::WindowStall(_) => {
                            self.stall_stats.window_stall_timeouts =
                                self.stall_stats.window_stall_timeouts.saturating_add(1);
                        }
                        StallDisconnect::BlockTimeout => {
                            self.stall_stats.block_timeouts =
                                self.stall_stats.block_timeouts.saturating_add(1);
                        }
                    }
                    #[cfg(not(test))]
                    let _ = reason;
                    self.report_misbehavior(
                        peer,
                        crate::misbehavior::Violation::BlockStall,
                        now,
                        rng,
                        actions,
                    );
                }

                let stale: Vec<PeerId> = self
                    .sync
                    .iter()
                    .filter_map(|(&peer, sync)| {
                        (now.saturating_sub(sync.last_activity) >= self.peer_timeout)
                            .then_some(peer)
                    })
                    .collect();
                for peer in stale {
                    self.disconnect_peer(peer, now, rng, &mut pm_actions, actions);
                }

                self.start_waiting_headers_sync(now, actions);

                let poll_peers: Vec<(PeerId, PollKind, Option<u64>)> = self
                    .sync
                    .iter_mut()
                    .filter_map(|(&peer, sync)| {
                        if now.saturating_sub(sync.last_poll) >= self.poll_interval {
                            sync.last_poll = now;
                            let kind = if sync.headers_sync == SimHeadersSync::Waiting {
                                PollKind::Ping
                            } else {
                                let kind = sync.next_poll;
                                sync.next_poll = match kind {
                                    PollKind::GetHeaders => PollKind::Ping,
                                    PollKind::Ping => PollKind::GetHeaders,
                                };
                                kind
                            };
                            if kind == PollKind::GetHeaders {
                                if sync.headers_requested_at.is_some() {
                                    return None;
                                }
                                sync.headers_requested_at = Some(now);
                            }
                            Some((peer, kind, sync.best_height))
                        } else {
                            None
                        }
                    })
                    .collect();
                for (peer, kind, best_height) in poll_peers {
                    let message = match kind {
                        PollKind::GetHeaders => SimMessage::GetHeaders {
                            from_height: match best_height {
                                Some(best) if best < self.headers_tip_height => best,
                                _ => self.headers_tip_height,
                            },
                        },
                        PollKind::Ping => {
                            let nonce = self.next_ping_nonce;
                            let sync = self.sync.get_mut(&peer).expect("polled peer is connected");
                            if self
                                .inner
                                .peer(peer)
                                .is_some_and(|active| active.role() == PeerRole::Inbound)
                            {
                                if sync.pending_ping.is_some_and(|(_, sent)| {
                                    now.saturating_sub(sent) < self.peer_timeout
                                }) {
                                    continue;
                                }
                                sync.pending_ping = Some((nonce, now));
                            }
                            self.next_ping_nonce =
                                nonce.checked_add(1).expect("ping nonce overflow");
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
                self.assign_blocks(None, now, actions);
            }
            PeerEvent::Disconnected { peer, now } => {
                self.sync.remove(&peer);
                self.downloader.remove_peer(peer, self.connected_height);
                self.inner.handle(
                    crate::peer_manager::PeerEvent::Disconnected {
                        peer,
                        now_secs: now.as_secs(),
                    },
                    rng,
                    &mut pm_actions,
                );
                self.translate_actions(&pm_actions, actions);
                self.assign_blocks(None, now, actions);
            }
        }
        self.downloader.assert_invariants(self.connected_height);
        self.downloader.assert_peers_tracked(&self.sync);
        assert!(self.connected_height <= self.headers_tip_height);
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
                in_flight: self.downloader.peer_in_flight_count(peer.peer()),
            })
            .collect();
        ManagerSnapshot {
            peers,
            best_tip_height: self.connected_height,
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

    fn is_discouraged(&self, ip: std::net::IpAddr) -> bool {
        self.inner.discouraged().contains(ip)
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
            PeerRole::Feeler | PeerRole::Inbound => None,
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
    headers_requested_at: Option<SimTime>,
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
                        headers_requested_at: Some(now),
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
                        active.headers_requested_at = None;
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
                    SimMessage::InvalidHeaders
                    | SimMessage::InvalidBlock { .. }
                    | SimMessage::MutatedBlock { .. }
                    | SimMessage::OversizedFrame(_) => {
                        self.peers.remove(&peer);
                        actions.push(PeerAction::Disconnect { peer });
                    }
                    SimMessage::GetHeaders { .. }
                    | SimMessage::GetData(_)
                    | SimMessage::Block { .. }
                    | SimMessage::Pong(_)
                    | SimMessage::GetAddr => {}
                    #[cfg(test)]
                    SimMessage::BlockInv => {}
                }
            }
            PeerEvent::Tick { now } => {
                let stale: Vec<PeerId> = self
                    .peers
                    .iter()
                    .filter_map(|(&peer, active)| {
                        let inactive =
                            now.saturating_sub(active.last_activity) >= self.peer_timeout;
                        let headers_stalled = active
                            .headers_requested_at
                            .is_some_and(|since| now.saturating_sub(since) >= HEADERS_TIMEOUT);
                        (inactive || headers_stalled).then_some(peer)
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
                            if kind == PollKind::GetHeaders {
                                active.headers_requested_at.get_or_insert(now);
                            }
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
            PeerEvent::DialFailed { .. } | PeerEvent::PreHandshakeMessage { .. } => {}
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

#[cfg(any(test, fuzzing))]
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
        cursor = cursor.saturating_add(1);
        let stall_headers_mask = data.get(cursor).copied().unwrap_or(0);
        cursor = cursor.saturating_add(1);
        let stall_blocks_mask = data.get(cursor).copied().unwrap_or(0);
        cursor = cursor.saturating_add(1);
        let invalid_data_mask = data.get(cursor).copied().unwrap_or(0);
        cursor = cursor.saturating_add(1);
        let invalid_data_kind_byte = data.get(cursor).copied().unwrap_or(0);
        let restarts = data.iter().skip(cursor + 1).take(3);

        for (index, node) in nodes.iter_mut().enumerate().take(u8::BITS as usize) {
            if flood_mask & (1 << index) != 0 {
                node.behavior = super::NodeBehavior::AddrFlood;
            }
            let stall_headers = stall_headers_mask & (1 << index) != 0;
            let stall_blocks = stall_blocks_mask & (1 << index) != 0;
            match (stall_headers, stall_blocks) {
                (true, true) => {
                    node.behavior = super::NodeBehavior::Stall(super::StallKind::HeadersAndBlocks);
                }
                (true, false) => {
                    let kind = if index.is_multiple_of(2) {
                        super::StallKind::Headers
                    } else {
                        super::StallKind::TrickleHeaders
                    };
                    node.behavior = super::NodeBehavior::Stall(kind);
                }
                (false, true) => {
                    node.behavior = super::NodeBehavior::Stall(super::StallKind::Blocks);
                }
                (false, false) => {}
            }
            if invalid_data_mask & (1 << index) != 0 {
                let kind_index = (usize::from(invalid_data_kind_byte) + index)
                    % super::InvalidDataKind::ALL.len();
                node.behavior =
                    super::NodeBehavior::InvalidData(super::InvalidDataKind::ALL[kind_index]);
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
                    manual_peers: manual_peers.into_iter().map(Into::into).collect(),
                    anchors: anchors.into_iter().map(Into::into).collect(),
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
            for &time in restarts.clone() {
                sim.schedule_restart(super::SimTime::from_millis(u64::from(time) * 100))
                    .expect("initial queue accepts forced restart");
            }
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
        fuzz_package_relay(data);
    }

    fn fuzz_package_relay(data: &[u8]) {
        use crate::serialize::Encode;
        let now = std::time::Instant::now();
        let mut relay = crate::tx_relay::TxRelay::new(now);
        let peer_a = crate::p2p_bounds::PeerId::new(1);
        let peer_b = crate::p2p_bounds::PeerId::new(2);
        relay.add_peer(
            peer_a,
            crate::tx_relay::PeerProtocol::WtxidPackagesV1,
            crate::tx_relay::PeerDirection::Outbound,
            now,
        );
        relay.add_peer(
            peer_b,
            crate::tx_relay::PeerProtocol::Wtxid,
            crate::tx_relay::PeerDirection::Outbound,
            now,
        );

        if let Ok(msg) = crate::protocol::SendPackages::from_bytes(data) {
            let mut encoded = Vec::new();
            msg.encode(&mut encoded);
            assert_eq!(encoded, data);
        }
        if let Ok(msg) = crate::protocol::AncPkgInfo::from_bytes(data) {
            let mut encoded = Vec::new();
            msg.encode(&mut encoded);
            assert_eq!(encoded, data);
        }

        let peer_addr = crate::net::RemoteAddr::Socket("127.0.0.1:8333".parse().unwrap());
        let (machine, _) = crate::net_processing::HandshakeMachine::begin(
            peer_addr.clone(),
            1_700_000_000,
            1,
            crate::tx_relay::Relay::Transactions,
        );
        let their_ver = crate::net_processing::our_version(
            peer_addr,
            1_700_000_000,
            2,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            0,
        );
        let mut ver_payload = Vec::new();
        their_ver.encode(&mut ver_payload);
        let decode_frame = |msg_type: crate::protocol::MessageType, payload: &[u8]| {
            let frame =
                crate::transport::encode(crate::chainparams::Network::Regtest, msg_type, payload);
            let (header, rest) = frame.split_first_chunk().expect("encoded frame has header");
            let header =
                crate::transport::decode_header(crate::chainparams::Network::Regtest, header)
                    .expect("encoded header decodes");
            crate::transport::check_payload(header, rest.to_vec()).expect("encoded payload valid")
        };
        let ver_msg = decode_frame(crate::protocol::VERSION, &ver_payload);
        if let Ok(crate::net_processing::HandshakeMachineStep::Reply(machine, _)) =
            machine.receive(&ver_msg)
        {
            let wtxid_msg = decode_frame(crate::protocol::WTXIDRELAY, &[]);
            if let Ok(crate::net_processing::HandshakeMachineStep::Wait(machine)) =
                machine.receive(&wtxid_msg)
            {
                let sp_slice = &data[..data.len().min(16)];
                let expected_package_relay = crate::protocol::SendPackages::from_bytes(sp_slice)
                    .is_ok_and(|sp| sp.version >= crate::protocol::SENDPACKAGES_VERSION_1);
                let sp_msg = decode_frame(crate::protocol::SENDPACKAGES, sp_slice);
                if let Ok(crate::net_processing::HandshakeMachineStep::Wait(machine)) =
                    machine.receive(&sp_msg)
                {
                    let verack_msg = decode_frame(crate::protocol::VERACK, &[]);
                    let Ok(crate::net_processing::HandshakeMachineStep::Done { tx_relay, .. }) =
                        machine.receive(&verack_msg)
                    else {
                        panic!("verack completes handshake");
                    };
                    assert_eq!(tx_relay.supports_package_relay(), expected_package_relay);
                }
            }
        }

        for (index, chunk) in data.chunks(32).take(128).enumerate() {
            let mut bytes = [0_u8; 32];
            bytes[..chunk.len()].copy_from_slice(chunk);
            bytes[0] ^= u8::try_from(index & 0xff).unwrap_or(0);
            let wtxid = bitcoin_hashes::sha256d::Hash::from_byte_array(bytes);
            let target = if index.is_multiple_of(2) {
                peer_a
            } else {
                peer_b
            };
            relay.receive_ancpkginfo(target, crate::protocol::AncPkgInfo::new(wtxid), now);
        }

        let parent_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let child_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]);
        relay.receive_fee_filter(peer_a, 1_000);
        relay.announce(crate::tx_relay::Announcement {
            txid: child_hash,
            wtxid: child_hash,
            fee_sats: 1_000,
            virtual_size: 200,
            package_parent: Some(crate::tx_relay::PackageParent {
                txid: parent_hash,
                wtxid: parent_hash,
                fee_sats: 0,
                virtual_size: 200,
            }),
        });
        let conditions = crate::tx_relay::Conditions {
            now,
            is_initial_download: false,
            min_sat_per_kvb: 1_000,
        };
        let outbounds = relay.tick(&conditions, || 0);
        assert!(
            outbounds
                .iter()
                .filter(|(_, out)| matches!(out, crate::tx_relay::Outbound::AncPkgInfo(_)))
                .count()
                <= crate::p2p_bounds::PACKAGE_ANNOUNCE_QUEUE_MAX
        );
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
            (
                "stalling-peers",
                include_bytes!("../fuzz/corpus/simulator/stalling-peers").as_slice(),
            ),
            (
                "forced-restarts",
                include_bytes!("../fuzz/corpus/simulator/forced-restarts").as_slice(),
            ),
            (
                "invalid-data",
                include_bytes!("../fuzz/corpus/simulator/invalid-data").as_slice(),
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
    fn inbound_bounds_cover_the_full_standalone_capacity() {
        let mut config = base_config(vec![honest_node(1, 1, 0)]);
        let standalone = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Standalone,
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_max_connections(crate::p2p_bounds::PEERS_COUNT_MAX);
        let mut rng = super::SimRng::new(73);
        let (manager, _) =
            super::SimPeerManager::new(standalone, &config.nodes, &[], [0x5a; 32], &mut rng);
        let slots = manager.inner().inbound_slots_limit();
        config.bounds.max_total_peers = slots;
        config.bounds.max_inbound_peers = slots;
        assert_eq!(super::validate_config(&config), Ok(()));
        config.bounds.max_total_peers -= 1;
        assert_eq!(
            super::validate_config(&config),
            Err(super::SimConfigError::InvalidBounds)
        );
        config.bounds.max_total_peers = crate::p2p_bounds::PEERS_COUNT_MAX;
        config.bounds.max_inbound_peers += 1;
        assert_eq!(
            super::validate_config(&config),
            Err(super::SimConfigError::InvalidBounds)
        );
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
                        | super::SimMessage::InvalidHeaders
                        | super::SimMessage::GetData(_)
                        | super::SimMessage::Block { .. }
                        | super::SimMessage::InvalidBlock { .. }
                        | super::SimMessage::MutatedBlock { .. }
                        | super::SimMessage::OversizedFrame(_)
                        | super::SimMessage::Ping(_)
                        | super::SimMessage::GetAddr
                        | super::SimMessage::Addr(_)
                        | super::SimMessage::BlockInv => {}
                    },
                    super::PeerEvent::DialFailed { .. }
                    | super::PeerEvent::PreHandshakeMessage { .. } => {}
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
                    super::PeerEvent::Message { .. }
                    | super::PeerEvent::DialFailed { .. }
                    | super::PeerEvent::PreHandshakeMessage { .. } => {}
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
                    super::PeerEvent::Message { .. }
                    | super::PeerEvent::DialFailed { .. }
                    | super::PeerEvent::PreHandshakeMessage { .. } => {}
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
                super::PeerEvent::DialFailed { .. }
                | super::PeerEvent::PreHandshakeMessage { .. } => {}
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

        let too_many_inbound = BrokenManager {
            actions: Vec::new(),
            snapshot: super::ManagerSnapshot {
                peers: vec![super::ConnectedPeerView {
                    peer: super::PeerId::new(1),
                    group: super::NetGroup::Asn(1),
                    role: super::PeerRole::Inbound,
                    in_flight: 0,
                }],
                best_tip_height: 5,
            },
        };
        let mut sim = super::Simulation::new(1, cfg.clone(), too_many_inbound).unwrap();
        assert_eq!(
            sim.step(),
            Err(super::SimError::Invariant(
                super::InvariantViolation::TooManyInboundPeers { count: 1, limit: 0 }
            ))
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
                inbound: 0,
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
            max_inbound_peers: 0,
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
                inbound: 0,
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
    fn forced_restarts_recover_live_anchors_and_sync_with_one_honest_peer() {
        let run = || {
            let honest = honest_node(1, 101, 32);
            let staller = super::SimNodeConfig {
                behavior: super::NodeBehavior::Stall(super::StallKind::Headers),
                ..honest_node(2, 102, 0)
            };
            let flood = flood_node(3, 103);
            let mut config = base_config(vec![honest, staller, flood]);
            config.latency_min = super::SimDuration::from_millis(100);
            config.latency_max = config.latency_min;
            config.block_interval = Some(super::SimDuration::from_secs(15));
            config.liveness_bound = super::SimDuration::from_secs(14);
            let policy = crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 0,
                block_relay_slots: 2,
                manual_peers: vec![flood.addr.into()],
                anchors: Vec::new(),
            };
            let pm = crate::peer_manager::PeerManagerConfig::new(policy, 30).unwrap();
            let mut sim = build_peer_manager_sim(184, config, pm, &[honest, staller]);
            let at = super::SimTime::from_millis;
            sim.schedule_restart(at(1_550)).unwrap();
            sim.schedule_disconnect(at(1_600), super::PeerId::new(1))
                .unwrap();
            sim.schedule_restart(at(16_500)).unwrap();
            sim.schedule_reachability(at(16_600), staller.addr, false)
                .unwrap();
            let before = sim.run_until(at(1_500), 1000).unwrap();
            assert_eq!(before.best_tip_height, 16);
            assert!(
                sim.manager()
                    .snapshot()
                    .peers
                    .iter()
                    .any(|peer| peer.in_flight > 0)
            );
            let anchors = sim.manager().inner().block_relay_only_addrs();
            assert_eq!(anchors.len(), 2);
            assert!(anchors.contains(&honest.addr.into()));
            assert!(anchors.contains(&staller.addr.into()));
            let table = sim.manager().inner().addrman();
            assert_eq!(table.tried_len(), 2);
            assert!(table.new_len() > 0);
            let saved = table.encode();

            let restarted = sim.run_until(at(1_600), 100).unwrap();
            assert_eq!(restarted.end_time, at(1_550));
            assert_eq!(restarted.connections_closed, before.connections_opened);
            assert_eq!(restarted.best_tip_height, before.best_tip_height);
            assert_eq!(sim.manager().headers_tip_height(), before.best_tip_height);
            assert!(sim.manager().snapshot().peers.is_empty());
            assert_eq!(sim.manager().inner().addrman().encode(), saved);
            assert!(!sim.manager().inner().addrman().is_dirty());
            sim.run_until(at(2_100), 1000).unwrap();
            assert_eq!(sim.manager().inner().block_relay_only_addrs(), anchors);
            assert_eq!(sim.manager().inner().slot_counts().manual, 1);
            let synced = sim.run_until(at(14_000), 10_000).unwrap();
            assert_eq!(synced.best_tip_height, 32);
            let second = sim.run_until(at(16_500), 10_000).unwrap();
            assert_eq!(second.connections_opened, second.connections_closed);
            let outcome = sim.run_until(at(44_000), 10_000).unwrap();
            assert_eq!(outcome.best_tip_height, 34);
            assert_eq!(
                sim.manager().inner().block_relay_only_addrs(),
                vec![honest.addr]
            );
            outcome
        };
        assert_eq!(run(), run());
    }

    #[test]
    fn forced_restarts_do_not_reset_the_honest_tip_deadline() {
        let honest = honest_node(1, 101, 12);
        let mut config = base_config(vec![honest]);
        config.liveness_bound = super::SimDuration::from_secs(2);
        let pm = crate::peer_manager::PeerManagerConfig::default_automatic();
        let mut sim = build_peer_manager_sim(186, config, pm, &[honest]);
        for time in [1_001, 2_001, 3_001] {
            sim.schedule_restart(super::SimTime::from_millis(time))
                .unwrap();
        }
        assert_eq!(
            violation(sim.run_until(super::SimTime::from_millis(3_001), 100)),
            super::InvariantViolation::HonestTipStale {
                expected_height: 12,
                observed_height: 0,
                stalled_for: super::SimDuration::from_millis(2_001),
            }
        );
    }

    #[test]
    fn forced_restart_cancels_pending_dials_but_keeps_future_disconnects_in_connect_only() {
        let honest = honest_node(1, 101, 12);
        let second = honest_node(2, 102, 12);
        let mut config = base_config(vec![honest, second]);
        config.latency_min = super::SimDuration::from_millis(100);
        config.latency_max = config.latency_min;
        let policy = crate::peer_manager::PeerPolicy::connect_only(vec![honest.addr, second.addr]);
        let pm = crate::peer_manager::PeerManagerConfig::new(policy, 30).unwrap();
        let mut sim = build_peer_manager_sim(185, config, pm, &[]);
        let at = super::SimTime::from_millis;
        sim.schedule_restart(at(1_050)).unwrap();
        sim.schedule_disconnect(at(3_100), super::PeerId::new(1))
            .unwrap();
        sim.schedule_disconnect(at(3_200), super::PeerId::new(2))
            .unwrap();
        sim.run_until(at(1_000), 10).unwrap();
        assert_eq!(sim.manager().inner().pending_dial_count(), 2);
        let restarted = sim.run_until(at(1_999), 10).unwrap();
        assert_eq!(restarted.connections_opened, 0);
        assert_eq!(sim.manager().inner().pending_dial_count(), 0);
        let outcome = sim.run_until(at(3_000), 100).unwrap();
        assert_eq!(outcome.connections_opened, 2);
        assert_eq!(outcome.best_tip_height, 12);
        assert!(sim.manager().inner().is_connect_only());
        let disconnected = sim.run_until(at(3_100), 100).unwrap();
        assert_eq!(disconnected.connections_closed, 1);
        let both_disconnected = sim.run_until(at(3_200), 100).unwrap();
        assert_eq!(both_disconnected.connections_closed, 2);
        assert!(sim.manager().snapshot().peers.is_empty());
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
                anchors: vec![anchor_1.into(), anchor_2.into()],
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
        assert!(initial_br.contains(&anchor_1.into()));
        assert!(initial_br.contains(&anchor_2.into()));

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
                .contains(&anchor_2.into())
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
        assert_eq!(mgr.headers_tip_height(), 0);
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
        let expected_heights: Vec<u64> =
            (1..=u64::try_from(super::IN_FLIGHT_PER_PEER_MAX).unwrap()).collect();
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Send {
                    peer: super::PeerId::new(1),
                    message: super::SimMessage::GetHeaders { from_height: 2_000 },
                },
                super::PeerAction::Send {
                    peer: super::PeerId::new(1),
                    message: super::SimMessage::GetData(super::BlockRequest::new(
                        &expected_heights
                    )),
                },
            ]
        );
        assert_eq!(mgr.headers_tip_height(), 2_000);
        assert_eq!(mgr.snapshot().best_tip_height, 0);
        assert_eq!(
            mgr.snapshot().peers[0].in_flight,
            super::IN_FLIGHT_PER_PEER_MAX
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: super::PeerId::new(1),
                message: super::SimMessage::Block { height: 1 },
                now: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.snapshot().best_tip_height, 1);
        assert_eq!(
            actions,
            vec![super::PeerAction::Send {
                peer: super::PeerId::new(1),
                message: super::SimMessage::GetData(super::BlockRequest::new(&[17])),
            }]
        );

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
        entry.addr.ip().is_some_and(is_eclipse_attacker_ip)
            || entry.source.as_ip().is_some_and(is_eclipse_attacker_ip)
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
        .unwrap()
        .with_feeler_interval_secs(2);
        let manager = super::SimPeerManager::with_addrman(pm_config, addrman);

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
        let unreachable_attacker_share = final_addrman.table_share(|entry| {
            entry
                .addr
                .ip()
                .is_some_and(is_eclipse_unreachable_attacker_ip)
        });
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
        let manager = super::SimPeerManager::with_addrman(pm_config, addrman);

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
                .any(|peer| *peer.addr() == honest_live)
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

    const HEILMAN_HONEST_TRIED_COUNT: u8 = 48;
    const HEILMAN_HONEST_NEW_REACHABLE_COUNT: u8 = 32;
    const HEILMAN_HONEST_NEW_ASN_BASE: u32 = 100;
    const HEILMAN_BOTNET_ASN_BASE: u32 = 65_000;
    const HEILMAN_FLOOD_CYCLES_MAX: u64 = 64;
    const HEILMAN_TICK_INTERVAL: super::SimDuration = super::SimDuration::from_secs(10);
    const HEILMAN_RECONNECT_DOWN_DURATION: super::SimDuration = super::SimDuration::from_secs(20);
    const HEILMAN_WARMUP_DURATION: super::SimDuration = super::SimDuration::from_mins(2);
    const HEILMAN_BLOCK_INTERVAL: super::SimDuration = super::SimDuration::from_mins(10);
    const HEILMAN_LIVENESS_BOUND: super::SimDuration = super::SimDuration::from_mins(15);
    const HEILMAN_POST_RESTART_WINDOW: super::SimDuration = super::SimDuration::from_mins(30);
    const HEILMAN_MAX_STEPS_PER_PHASE: u64 = 2_000_000;
    const HEILMAN_HONEST_NEW_RETENTION_BPS_MIN: u16 = 9_000;

    const _: () = assert!(
        (HEILMAN_HONEST_TRIED_COUNT as usize)
            + (HEILMAN_HONEST_NEW_REACHABLE_COUNT as usize)
            + super::MANUAL_PEERS_MAX
            < super::NODES_MAX
    );
    const _: () = assert!((HEILMAN_HONEST_TRIED_COUNT as u32) < HEILMAN_HONEST_NEW_ASN_BASE);
    const _: () = assert!(
        HEILMAN_HONEST_NEW_ASN_BASE + (HEILMAN_HONEST_NEW_REACHABLE_COUNT as u32)
            < ECLIPSE_ATTACKER_ASN_BASE
    );
    const _: () = assert!(
        ECLIPSE_ATTACKER_ASN_BASE + (super::MANUAL_PEERS_MAX as u32) < HEILMAN_BOTNET_ASN_BASE
    );
    const _: () = assert!(
        (HEILMAN_FLOOD_CYCLES_MAX as usize) * super::MANUAL_PEERS_MAX * 2
            <= super::EVENTS_QUEUE_MAX / 2
    );
    const _: () = assert!(HEILMAN_HONEST_NEW_RETENTION_BPS_MIN <= super::BPS_SCALE);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum AttackerAsLayout {
        PerSource,
        DistinctPerSybil,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum AnchorRestartMode {
        KeepLive,
        OfflineAtRestart,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct HeilmanAttackConfig {
        attacker_sources: std::num::NonZeroU8,
        reachable_per_source: std::num::NonZeroU8,
        as_layout: AttackerAsLayout,
        anchor_mode: AnchorRestartMode,
        attack_duration: super::SimDuration,
        flood_cycles: std::num::NonZeroU64,
    }

    impl HeilmanAttackConfig {
        fn new(
            attacker_sources: u8,
            reachable_per_source: u8,
            as_layout: AttackerAsLayout,
            anchor_mode: AnchorRestartMode,
            attack_duration: super::SimDuration,
            flood_cycles: u64,
        ) -> Self {
            let attacker_sources =
                std::num::NonZeroU8::new(attacker_sources).expect("attacker sources is positive");
            let reachable_per_source = std::num::NonZeroU8::new(reachable_per_source)
                .expect("reachable attacker addresses per source is positive");
            let flood_cycles =
                std::num::NonZeroU64::new(flood_cycles).expect("flood cycles is positive");
            assert!(usize::from(attacker_sources.get()) <= super::MANUAL_PEERS_MAX);
            assert!(u16::from(reachable_per_source.get()) <= super::ADDR_COUNT_MAX);
            assert!(reachable_per_source.get() <= 253);
            assert!(flood_cycles.get() <= HEILMAN_FLOOD_CYCLES_MAX);
            assert!(attack_duration.as_millis() > 0);
            assert!(
                attack_duration
                    .as_millis()
                    .is_multiple_of(HEILMAN_TICK_INTERVAL.as_millis())
            );
            let intervals = flood_cycles
                .get()
                .checked_add(1)
                .expect("flood cycle interval count fits in u64");
            let step_ms = attack_duration.as_millis() / intervals;
            let min_step_ms = HEILMAN_RECONNECT_DOWN_DURATION
                .as_millis()
                .saturating_add(HEILMAN_TICK_INTERVAL.as_millis() * 2);
            assert!(step_ms >= min_step_ms);
            let total_nodes = usize::from(HEILMAN_HONEST_TRIED_COUNT)
                + usize::from(HEILMAN_HONEST_NEW_REACHABLE_COUNT)
                + usize::from(attacker_sources.get())
                    * (1 + usize::from(reachable_per_source.get()));
            assert!(total_nodes <= super::NODES_MAX);
            Self {
                attacker_sources,
                reachable_per_source,
                as_layout,
                anchor_mode,
                attack_duration,
                flood_cycles,
            }
        }

        fn attacker_group_count(self) -> usize {
            let count = match self.as_layout {
                AttackerAsLayout::PerSource => usize::from(self.attacker_sources.get()),
                AttackerAsLayout::DistinctPerSybil => {
                    usize::from(self.attacker_sources.get())
                        * usize::from(self.reachable_per_source.get())
                }
            };
            assert!(count >= 1);
            count
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct OutboundSlotShare {
        honest_full: usize,
        attacker_full: usize,
        honest_block_relay: usize,
        attacker_block_relay: usize,
        recovered_anchors: usize,
    }

    impl OutboundSlotShare {
        const fn total_full(self) -> usize {
            self.honest_full + self.attacker_full
        }

        const fn total_block_relay(self) -> usize {
            self.honest_block_relay + self.attacker_block_relay
        }

        const fn total_automatic(self) -> usize {
            self.total_full() + self.total_block_relay()
        }

        const fn attacker_automatic(self) -> usize {
            self.attacker_full + self.attacker_block_relay
        }

        const fn honest_automatic(self) -> usize {
            self.honest_full + self.honest_block_relay
        }
    }

    fn measure_outbound_slot_share(
        pm: &crate::peer_manager::PeerManager<super::SimGroupMapper>,
        pre_restart_anchors: &[crate::net::NetSocketAddr],
    ) -> OutboundSlotShare {
        assert!(pre_restart_anchors.len() <= super::BLOCK_RELAY_ONLY_MAX);
        let mut share = OutboundSlotShare {
            honest_full: 0,
            attacker_full: 0,
            honest_block_relay: 0,
            attacker_block_relay: 0,
            recovered_anchors: 0,
        };
        for peer in pm.peers() {
            let attacker = peer
                .addr()
                .socket_addr()
                .is_some_and(|sock| is_eclipse_attacker_ip(sock.ip()));
            match peer.role() {
                super::PeerRole::OutboundFull => {
                    if attacker {
                        share.attacker_full += 1;
                    } else {
                        share.honest_full += 1;
                    }
                }
                super::PeerRole::BlockRelayOnly => {
                    if attacker {
                        share.attacker_block_relay += 1;
                    } else {
                        share.honest_block_relay += 1;
                    }
                    if peer
                        .addr()
                        .net_socket_addr()
                        .is_some_and(|sock| pre_restart_anchors.contains(&sock))
                    {
                        share.recovered_anchors += 1;
                    }
                }
                super::PeerRole::Manual | super::PeerRole::Feeler | super::PeerRole::Inbound => {}
            }
        }
        assert!(share.recovered_anchors <= share.total_block_relay());
        assert!(share.recovered_anchors <= pre_restart_anchors.len());
        assert!(share.total_full() <= super::OUTBOUND_FULL_MAX);
        assert!(share.total_block_relay() <= super::BLOCK_RELAY_ONLY_MAX);
        assert!(share.total_automatic() <= super::OUTBOUND_AUTOMATIC_MAX);
        share
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct HeilmanAttackReport {
        outcome: super::SimOutcome,
        before_honest_tried: usize,
        before_honest_new: usize,
        pre_restart_attacker_share: crate::addrman::TableShare,
        post_restart_attacker_share: crate::addrman::TableShare,
        post_restart_unreachable_share: crate::addrman::TableShare,
        post_restart_honest_share: crate::addrman::TableShare,
        outbound: OutboundSlotShare,
    }

    struct HeilmanSimRig {
        sim: super::Simulation<super::SimPeerManager>,
        attacker_sources: Vec<std::net::SocketAddr>,
        before_honest_tried: usize,
        before_honest_new: usize,
        steps_executed: u64,
    }

    impl HeilmanSimRig {
        fn run_until_bounded(
            &mut self,
            end_time: super::SimTime,
            max_steps: u64,
            exact_end: bool,
        ) -> super::SimOutcome {
            assert!(end_time >= self.sim.now());
            assert!(max_steps > 0);
            let outcome = self
                .sim
                .run_until(end_time, max_steps)
                .expect("simulation phase obeys all invariants");
            let steps_used = outcome
                .steps
                .checked_sub(self.steps_executed)
                .expect("simulation step count is monotonic");
            assert!(
                steps_used < max_steps,
                "phase hit max_steps={max_steps} at {}ms before target {}ms",
                outcome.end_time.as_millis(),
                end_time.as_millis(),
            );
            assert!(outcome.end_time <= end_time);
            if exact_end {
                assert_eq!(outcome.end_time, end_time);
            } else {
                assert!(
                    end_time.saturating_sub(outcome.end_time) < HEILMAN_TICK_INTERVAL,
                    "phase ended early at {}ms before target {}ms",
                    outcome.end_time.as_millis(),
                    end_time.as_millis(),
                );
            }
            self.steps_executed = outcome.steps;
            outcome
        }

        fn warmup_and_enable_attackers(&mut self) -> super::SimTime {
            assert_eq!(self.sim.now(), super::SimTime::ZERO);
            let warmup_end = super::SimTime::ZERO.saturating_add(HEILMAN_WARMUP_DURATION);
            let _ = self.run_until_bounded(warmup_end, HEILMAN_MAX_STEPS_PER_PHASE, false);
            assert_eq!(
                self.sim.manager().inner().slot_counts().automatic(),
                super::OUTBOUND_AUTOMATIC_MAX
            );
            for &source_addr in &self.attacker_sources {
                self.sim
                    .schedule_reachability(warmup_end, source_addr, true)
                    .expect("attacker source activation fits in queue");
            }
            warmup_end
        }

        fn run_attack_phase_and_restart(
            &mut self,
            phase_start: super::SimTime,
            attack: HeilmanAttackConfig,
        ) -> (super::SimTime, HeilmanAttackReport) {
            assert!(phase_start >= self.sim.now());
            let phase_end = phase_start.saturating_add(attack.attack_duration);
            schedule_heilman_flood_cycles(
                &mut self.sim,
                &self.attacker_sources,
                phase_start,
                attack.attack_duration,
                attack.flood_cycles,
            );

            let before_restart =
                self.run_until_bounded(phase_end, HEILMAN_MAX_STEPS_PER_PHASE, false);
            assert_eq!(
                self.sim.manager().inner().slot_counts().automatic(),
                super::OUTBOUND_AUTOMATIC_MAX
            );
            let pre_restart_anchors = self.sim.manager().inner().block_relay_only_addrs();
            assert_eq!(pre_restart_anchors.len(), super::BLOCK_RELAY_ONLY_MAX);
            assert!(
                pre_restart_anchors
                    .iter()
                    .all(|addr| !addr.ip().is_some_and(is_eclipse_attacker_ip))
            );
            let saved_addrman = self.sim.manager().inner().addrman().encode();
            let pre_restart_attacker_share = self
                .sim
                .manager()
                .inner()
                .addrman()
                .table_share(is_eclipse_attacker_entry);

            let restart_at = phase_end.saturating_add(super::SimDuration::from_millis(1));
            self.sim
                .schedule_restart(restart_at)
                .expect("restart event fits in queue");
            let restarted = self.run_until_bounded(restart_at, 1_000, true);
            assert!(restarted.connections_opened >= before_restart.connections_opened);
            assert_eq!(restarted.connections_closed, restarted.connections_opened);
            assert!(self.sim.manager().snapshot().peers.is_empty());
            assert_eq!(self.sim.manager().inner().addrman().encode(), saved_addrman);
            assert!(!self.sim.manager().inner().addrman().is_dirty());

            if attack.anchor_mode == AnchorRestartMode::OfflineAtRestart {
                for &anchor_addr in &pre_restart_anchors {
                    self.sim
                        .schedule_reachability(
                            restart_at,
                            anchor_addr.socket_addr().expect("sim anchor is ip"),
                            false,
                        )
                        .expect("anchor offline event fits in queue");
                }
            }

            let post_restart_end = restart_at.saturating_add(HEILMAN_POST_RESTART_WINDOW);
            let outcome =
                self.run_until_bounded(post_restart_end, HEILMAN_MAX_STEPS_PER_PHASE, false);

            let final_pm = self.sim.manager().inner();
            let final_addrman = final_pm.addrman();
            let post_restart_attacker_share = final_addrman.table_share(is_eclipse_attacker_entry);
            let post_restart_unreachable_share = final_addrman.table_share(|entry| {
                entry
                    .addr
                    .ip()
                    .is_some_and(is_eclipse_unreachable_attacker_ip)
            });
            let post_restart_honest_share =
                final_addrman.table_share(|entry| !is_eclipse_attacker_entry(entry));
            assert_eq!(
                post_restart_attacker_share.new_matching + post_restart_honest_share.new_matching,
                post_restart_attacker_share.new_entries
            );
            assert_eq!(
                post_restart_attacker_share.tried_matching
                    + post_restart_honest_share.tried_matching,
                post_restart_attacker_share.tried_entries
            );

            let outbound = measure_outbound_slot_share(final_pm, &pre_restart_anchors);
            assert_eq!(outbound.total_automatic(), super::OUTBOUND_AUTOMATIC_MAX);
            assert_eq!(outbound.total_full(), super::OUTBOUND_FULL_MAX);
            assert_eq!(outbound.total_block_relay(), super::BLOCK_RELAY_ONLY_MAX);

            let report = HeilmanAttackReport {
                outcome,
                before_honest_tried: self.before_honest_tried,
                before_honest_new: self.before_honest_new,
                pre_restart_attacker_share,
                post_restart_attacker_share,
                post_restart_unreachable_share,
                post_restart_honest_share,
                outbound,
            };
            (post_restart_end, report)
        }
    }

    fn build_heilman_sim_rig(seed: u64, attack: HeilmanAttackConfig) -> HeilmanSimRig {
        let sources = usize::from(attack.attacker_sources.get());
        let per_source = usize::from(attack.reachable_per_source.get());
        let total_nodes = usize::from(HEILMAN_HONEST_TRIED_COUNT)
            + usize::from(HEILMAN_HONEST_NEW_REACHABLE_COUNT)
            + sources * (1 + per_source);
        assert!(total_nodes <= super::NODES_MAX);

        let mut nodes = Vec::with_capacity(total_nodes);
        let mut honest_tried_nodes = Vec::with_capacity(usize::from(HEILMAN_HONEST_TRIED_COUNT));
        for index in 1_u8..=HEILMAN_HONEST_TRIED_COUNT {
            let node = super::SimNodeConfig {
                addr: v4(23, index, 0, 1),
                group: super::NetGroup::Asn(u32::from(index)),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            };
            honest_tried_nodes.push(node);
            nodes.push(node);
        }

        let mut honest_new_nodes =
            Vec::with_capacity(usize::from(HEILMAN_HONEST_NEW_REACHABLE_COUNT));
        for index in 1_u8..=HEILMAN_HONEST_NEW_REACHABLE_COUNT {
            let node = super::SimNodeConfig {
                addr: v4(26, index, 0, 1),
                group: super::NetGroup::Asn(HEILMAN_HONEST_NEW_ASN_BASE + u32::from(index)),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 10,
            };
            honest_new_nodes.push(node);
            nodes.push(node);
        }

        let flood_prefix_count = std::num::NonZeroU8::new(ECLIPSE_ATTACKER_FLOOD_PREFIX_COUNT)
            .expect("attacker flood prefix count is positive");
        let mut attacker_sources = Vec::with_capacity(sources);
        for source_index in 0..sources {
            let source_octet =
                u8::try_from(source_index).expect("attacker source index fits in u8");
            let source_asn = ECLIPSE_ATTACKER_ASN_BASE + u32::from(source_octet);
            let source_addr = v4(ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, source_octet, 0, 1);
            attacker_sources.push(source_addr);
            nodes.push(super::SimNodeConfig {
                addr: source_addr,
                group: super::NetGroup::Asn(source_asn),
                behavior: super::NodeBehavior::EclipseFlood {
                    prefixes: Some(super::EclipsePrefixFlood {
                        prefix_first: ECLIPSE_ATTACKER_FLOOD_PREFIX_FIRST,
                        prefix_count: flood_prefix_count,
                    }),
                    reachable: super::EclipseReachableFlood::new(
                        [ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST, source_octet],
                        2,
                        u16::from(attack.reachable_per_source.get()),
                    ),
                },
                reachable: false,
                initial_height: 5,
            });
            for host_offset in 0..per_source {
                let host =
                    u8::try_from(host_offset + 2).expect("attacker sybil host octet fits in u8");
                let sybil_asn = match attack.as_layout {
                    AttackerAsLayout::PerSource => source_asn,
                    AttackerAsLayout::DistinctPerSybil => {
                        let ordinal = u32::try_from(source_index * per_source + host_offset)
                            .expect("attacker sybil ordinal fits in u32");
                        HEILMAN_BOTNET_ASN_BASE + ordinal
                    }
                };
                nodes.push(super::SimNodeConfig {
                    addr: v4(
                        ECLIPSE_ATTACKER_REACHABLE_PREFIX_FIRST,
                        source_octet,
                        0,
                        host,
                    ),
                    group: super::NetGroup::Asn(sybil_asn),
                    behavior: super::NodeBehavior::Sybil,
                    reachable: true,
                    initial_height: 5,
                });
            }
        }
        assert_eq!(nodes.len(), total_nodes);

        let mapper = super::SimGroupMapper::from_nodes(&nodes);
        let mut key = [0_u8; 32];
        for chunk in key.as_chunks_mut::<8>().0 {
            *chunk = seed.to_le_bytes();
        }
        let mut addrman = crate::addrman::AddrMan::new(key, super::ADDR_NETWORK, mapper.clone());
        let mut seed_rng = super::SimRng::new(seed ^ 0x1850_1850_a55a_5aa5);
        let expected_seeded_groups = usize::from(HEILMAN_HONEST_TRIED_COUNT)
            + usize::from(HEILMAN_HONEST_NEW_REACHABLE_COUNT)
            + usize::from(ECLIPSE_HONEST_SEED_SOURCES) * usize::from(ECLIPSE_HONEST_SEED_PREFIXES);
        let mut seeded_groups = Vec::with_capacity(expected_seeded_groups);

        for node in &honest_tried_nodes {
            let source = node.addr.ip();
            assert!(addrman.add(node.addr, 1, 0, source, 0, 0, &mut seed_rng));
            assert!(addrman.good(node.addr, false, 0));
            let group = crate::netgroup::GroupMapper::group(&mapper, node.addr.ip());
            seeded_groups.push((group, group));
        }

        for (index, node) in honest_new_nodes.iter().enumerate() {
            let source_octet = u8::try_from((index % usize::from(ECLIPSE_HONEST_SEED_SOURCES)) + 1)
                .expect("honest seed source fits in u8");
            let source_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(24, source_octet, 0, 1));
            let source_group = crate::netgroup::GroupMapper::group(&mapper, source_ip);
            let addr_group = crate::netgroup::GroupMapper::group(&mapper, node.addr.ip());
            assert!(addrman.add(node.addr, 1, 0, source_ip, 0, 0, &mut seed_rng));
            seeded_groups.push((addr_group, source_group));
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
        assert_eq!(seeded_groups.len(), expected_seeded_groups);

        let before_honest_tried = addrman.tried_len();
        let before_honest_new = addrman.new_len();
        assert!(before_honest_tried >= usize::from(HEILMAN_HONEST_TRIED_COUNT) - 2);
        assert!(before_honest_tried <= usize::from(HEILMAN_HONEST_TRIED_COUNT));
        assert!(before_honest_new > 6_000);

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::automatic_with_manual(attacker_sources.clone()),
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .expect("peer manager config is valid")
        .with_feeler_interval_secs(10);
        let manager = super::SimPeerManager::with_addrman(pm_config, addrman);

        let mut sim_config = base_config(nodes);
        sim_config.tick_interval = HEILMAN_TICK_INTERVAL;
        sim_config.block_interval = Some(HEILMAN_BLOCK_INTERVAL);
        sim_config.liveness_bound = HEILMAN_LIVENESS_BOUND;

        let mut sim =
            super::Simulation::new(seed, sim_config, manager).expect("simulation config is valid");
        for (addr_group, source_group) in seeded_groups {
            sim.record_seeded_address(addr_group, source_group);
        }

        HeilmanSimRig {
            sim,
            attacker_sources,
            before_honest_tried,
            before_honest_new,
            steps_executed: 0,
        }
    }

    fn schedule_heilman_flood_cycles(
        sim: &mut super::Simulation<super::SimPeerManager>,
        attacker_sources: &[std::net::SocketAddr],
        window_start: super::SimTime,
        window_duration: super::SimDuration,
        cycles: std::num::NonZeroU64,
    ) {
        assert!(!attacker_sources.is_empty());
        assert!(attacker_sources.len() <= super::MANUAL_PEERS_MAX);
        assert!(window_start >= sim.now());
        let cycle_count = cycles.get();
        assert!(cycle_count <= HEILMAN_FLOOD_CYCLES_MAX);
        let intervals = cycle_count
            .checked_add(1)
            .expect("flood cycle interval count fits in u64");
        let step_ms = window_duration.as_millis() / intervals;
        let min_step_ms = HEILMAN_RECONNECT_DOWN_DURATION
            .as_millis()
            .saturating_add(HEILMAN_TICK_INTERVAL.as_millis() * 2);
        assert!(step_ms >= min_step_ms);
        let window_end = window_start.saturating_add(window_duration);
        for cycle in 1..=cycle_count {
            let offset_ms = cycle
                .checked_mul(step_ms)
                .expect("flood cycle offset fits in u64");
            let down_at = window_start.saturating_add(super::SimDuration::from_millis(offset_ms));
            let up_at = down_at.saturating_add(HEILMAN_RECONNECT_DOWN_DURATION);
            assert!(up_at < window_end);
            for &source_addr in attacker_sources {
                sim.schedule_reachability(down_at, source_addr, false)
                    .expect("flood cycle down event fits in queue");
                sim.schedule_reachability(up_at, source_addr, true)
                    .expect("flood cycle up event fits in queue");
            }
        }
    }

    fn run_heilman_attack_and_restart(
        seed: u64,
        attack: HeilmanAttackConfig,
    ) -> HeilmanAttackReport {
        let mut rig = build_heilman_sim_rig(seed, attack);
        let warmup_end = rig.warmup_and_enable_attackers();
        let (_, report) = rig.run_attack_phase_and_restart(warmup_end, attack);
        report
    }

    fn assert_share_bps_le(label: &str, part: usize, total: usize, max_bps: u16) {
        assert!(total > 0, "{label}: denominator must be positive");
        assert!(part <= total, "{label}: part {part} exceeds total {total}");
        assert!(
            max_bps <= super::BPS_SCALE,
            "{label}: bound {max_bps} exceeds BPS_SCALE {}",
            super::BPS_SCALE,
        );
        let lhs = u128::try_from(part)
            .expect("part fits in u128")
            .checked_mul(u128::from(super::BPS_SCALE))
            .expect("bps numerator fits in u128");
        let rhs = u128::from(max_bps)
            .checked_mul(u128::try_from(total).expect("total fits in u128"))
            .expect("bps denominator fits in u128");
        assert!(
            lhs <= rhs,
            "{label}: {part}/{total} ({} bps) exceeds {max_bps} bps",
            lhs.div_ceil(u128::try_from(total).expect("total fits in u128")),
        );
    }

    fn assert_retained_bps_ge(label: &str, after: usize, before: usize, min_bps: u16) {
        assert!(before > 0, "{label}: baseline must be positive");
        assert!(
            min_bps <= super::BPS_SCALE,
            "{label}: bound {min_bps} exceeds BPS_SCALE {}",
            super::BPS_SCALE,
        );
        let lhs = u128::try_from(after)
            .expect("after fits in u128")
            .checked_mul(u128::from(super::BPS_SCALE))
            .expect("retention numerator fits in u128");
        let rhs = u128::from(min_bps)
            .checked_mul(u128::try_from(before).expect("before fits in u128"))
            .expect("retention denominator fits in u128");
        assert!(
            lhs >= rhs,
            "{label}: {after}/{before} ({} bps) is below {min_bps} bps",
            lhs / u128::try_from(before).expect("before fits in u128"),
        );
    }

    #[derive(Clone, Copy)]
    struct HeilmanBotnetBounds {
        per_seed_tried_entry_bps_max: u16,
        mean_tried_entry_bps_max: u16,
        per_seed_tried_bucket_bps_max: u16,
        per_seed_outbound_attacker_max: usize,
        mean_outbound_bps_max: u16,
        mean_full_bps_max: u16,
    }

    fn run_heilman_botnet_sweep(mode: AnchorRestartMode, bounds: HeilmanBotnetBounds) {
        const TRIAL_SEEDS: [u64; 6] = [185_201, 185_202, 185_203, 185_204, 185_205, 185_206];
        const BOTNET_SOURCES: u8 = 4;
        const BOTNET_REACHABLE_PER_SOURCE: u8 = 16;

        assert!(bounds.per_seed_tried_entry_bps_max <= super::BPS_SCALE);
        assert!(bounds.mean_tried_entry_bps_max <= bounds.per_seed_tried_entry_bps_max);
        assert!(bounds.per_seed_tried_bucket_bps_max <= super::BPS_SCALE);
        assert!(bounds.per_seed_outbound_attacker_max < super::OUTBOUND_AUTOMATIC_MAX);
        assert!(bounds.mean_outbound_bps_max <= super::BPS_SCALE);
        assert!(bounds.mean_full_bps_max <= super::BPS_SCALE);

        let attack = HeilmanAttackConfig::new(
            BOTNET_SOURCES,
            BOTNET_REACHABLE_PER_SOURCE,
            AttackerAsLayout::DistinctPerSybil,
            mode,
            super::SimDuration::from_hours(6),
            12,
        );
        assert!(
            attack.attack_duration.as_millis()
                > super::SimDuration::from_secs(crate::addrman::REPLACEMENT_SECS).as_millis()
        );
        assert!(attack.attacker_group_count() > super::OUTBOUND_AUTOMATIC_MAX);
        let new_bucket_cap =
            usize::from(BOTNET_SOURCES) * super::NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT;
        let new_entry_cap = new_bucket_cap * crate::addrman::BUCKET_SIZE;

        let mut total_tried_attacker = 0_usize;
        let mut total_tried_entries = 0_usize;
        let mut total_outbound_attacker = 0_usize;
        let mut total_outbound_slots = 0_usize;
        let mut total_full_attacker = 0_usize;
        let mut total_full_slots = 0_usize;

        for (index, &seed) in TRIAL_SEEDS.iter().enumerate() {
            let report = run_heilman_attack_and_restart(seed, attack);
            if index == 0 && mode == AnchorRestartMode::KeepLive {
                let replay = run_heilman_attack_and_restart(seed, attack);
                assert_eq!(report, replay);
            }

            assert!(report.outcome.best_tip_height >= 48);
            assert!(report.pre_restart_attacker_share.tried_matching > 0);
            assert!(report.post_restart_attacker_share.tried_matching > 0);
            assert_eq!(report.post_restart_unreachable_share.tried_matching, 0);
            assert!(report.post_restart_attacker_share.new_buckets_matching <= new_bucket_cap);
            assert!(report.post_restart_attacker_share.new_matching <= new_entry_cap);
            assert_share_bps_le(
                "botnet tried entry share",
                report.post_restart_attacker_share.tried_matching,
                report.post_restart_attacker_share.tried_entries,
                bounds.per_seed_tried_entry_bps_max,
            );
            assert_share_bps_le(
                "botnet tried bucket share",
                report.post_restart_attacker_share.tried_buckets_matching,
                report.post_restart_attacker_share.tried_buckets_used,
                bounds.per_seed_tried_bucket_bps_max,
            );
            assert!(report.post_restart_honest_share.tried_matching >= report.before_honest_tried);
            assert_retained_bps_ge(
                "botnet honest new retention",
                report.post_restart_honest_share.new_matching,
                report.before_honest_new,
                HEILMAN_HONEST_NEW_RETENTION_BPS_MIN,
            );
            assert!(
                report.outbound.attacker_automatic() <= bounds.per_seed_outbound_attacker_max,
                "seed={seed} mode={mode:?}: attacker automatic outbound {}/{} exceeds {}",
                report.outbound.attacker_automatic(),
                report.outbound.total_automatic(),
                bounds.per_seed_outbound_attacker_max,
            );
            assert!(
                report.outbound.honest_automatic()
                    >= super::OUTBOUND_AUTOMATIC_MAX - bounds.per_seed_outbound_attacker_max
            );
            match mode {
                AnchorRestartMode::KeepLive => {
                    assert_eq!(report.outbound.attacker_block_relay, 0);
                    assert_eq!(
                        report.outbound.recovered_anchors,
                        super::BLOCK_RELAY_ONLY_MAX
                    );
                }
                AnchorRestartMode::OfflineAtRestart => {
                    assert_eq!(report.outbound.recovered_anchors, 0);
                }
            }

            total_tried_attacker += report.post_restart_attacker_share.tried_matching;
            total_tried_entries += report.post_restart_attacker_share.tried_entries;
            total_outbound_attacker += report.outbound.attacker_automatic();
            total_outbound_slots += report.outbound.total_automatic();
            total_full_attacker += report.outbound.attacker_full;
            total_full_slots += report.outbound.total_full();
        }

        assert_eq!(
            total_outbound_slots,
            TRIAL_SEEDS.len() * super::OUTBOUND_AUTOMATIC_MAX
        );
        assert_eq!(
            total_full_slots,
            TRIAL_SEEDS.len() * super::OUTBOUND_FULL_MAX
        );
        assert_share_bps_le(
            "botnet aggregate tried entry share",
            total_tried_attacker,
            total_tried_entries,
            bounds.mean_tried_entry_bps_max,
        );
        assert_share_bps_le(
            "botnet aggregate automatic outbound share",
            total_outbound_attacker,
            total_outbound_slots,
            bounds.mean_outbound_bps_max,
        );
        assert_share_bps_le(
            "botnet aggregate full outbound share",
            total_full_attacker,
            total_full_slots,
            bounds.mean_full_bps_max,
        );
    }

    #[test]
    fn heilman_eclipse_infrastructure_attack_after_restart_bounds_tried_and_outbound_share() {
        #[derive(Clone, Copy)]
        struct InfraCase {
            sources: u8,
            reachable_per_source: u8,
            new_entry_bps_max: u16,
            new_bucket_bps_max: u16,
            tried_entry_bps_max: u16,
            tried_bucket_bps_max: u16,
            outbound_attacker_max: usize,
        }

        let cases = [
            InfraCase {
                sources: 1,
                reachable_per_source: 32,
                new_entry_bps_max: 3_500,
                new_bucket_bps_max: 1_800,
                tried_entry_bps_max: 1_800,
                tried_bucket_bps_max: 1_500,
                outbound_attacker_max: 1,
            },
            InfraCase {
                sources: 2,
                reachable_per_source: 32,
                new_entry_bps_max: 5_200,
                new_bucket_bps_max: 3_000,
                tried_entry_bps_max: 2_200,
                tried_bucket_bps_max: 2_000,
                outbound_attacker_max: 2,
            },
            InfraCase {
                sources: 4,
                reachable_per_source: 32,
                new_entry_bps_max: 6_800,
                new_bucket_bps_max: 4_500,
                tried_entry_bps_max: 3_000,
                tried_bucket_bps_max: 2_500,
                outbound_attacker_max: 4,
            },
        ];

        let mut reports = Vec::with_capacity(cases.len());
        for case in cases {
            let seed = 185_100 + u64::from(case.sources);
            let attack = HeilmanAttackConfig::new(
                case.sources,
                case.reachable_per_source,
                AttackerAsLayout::PerSource,
                AnchorRestartMode::KeepLive,
                super::SimDuration::from_hours(6),
                12,
            );
            assert!(
                attack.attack_duration.as_millis()
                    > super::SimDuration::from_secs(crate::addrman::REPLACEMENT_SECS).as_millis()
            );
            assert_eq!(case.outbound_attacker_max, attack.attacker_group_count());
            let report = run_heilman_attack_and_restart(seed, attack);
            if case.sources == 1 {
                let replay = run_heilman_attack_and_restart(seed, attack);
                assert_eq!(report, replay);
            }

            let new_bucket_cap =
                usize::from(case.sources) * super::NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT;
            let new_entry_cap = new_bucket_cap * crate::addrman::BUCKET_SIZE;
            let tried_bucket_cap = attack.attacker_group_count()
                * usize::try_from(crate::addrman::TRIED_BUCKETS_PER_GROUP)
                    .expect("tried bucket cap per group fits in usize");
            let tried_entry_cap = tried_bucket_cap * crate::addrman::BUCKET_SIZE;

            assert!(report.outcome.best_tip_height >= 48);
            assert!(report.pre_restart_attacker_share.tried_matching > 0);
            assert!(report.post_restart_attacker_share.tried_matching > 0);
            assert!(
                report.post_restart_attacker_share.new_matching > usize::from(case.sources) * 1_500
            );
            assert_eq!(report.post_restart_unreachable_share.tried_matching, 0);

            assert!(report.post_restart_attacker_share.new_buckets_matching <= new_bucket_cap);
            assert!(report.post_restart_attacker_share.new_matching <= new_entry_cap);
            assert_share_bps_le(
                "infra new entry share",
                report.post_restart_attacker_share.new_matching,
                report.post_restart_attacker_share.new_entries,
                case.new_entry_bps_max,
            );
            assert_share_bps_le(
                "infra new bucket share",
                report.post_restart_attacker_share.new_buckets_matching,
                report.post_restart_attacker_share.new_buckets_used,
                case.new_bucket_bps_max,
            );

            assert!(report.post_restart_attacker_share.tried_buckets_matching <= tried_bucket_cap);
            assert!(report.post_restart_attacker_share.tried_matching <= tried_entry_cap);
            assert_share_bps_le(
                "infra tried entry share",
                report.post_restart_attacker_share.tried_matching,
                report.post_restart_attacker_share.tried_entries,
                case.tried_entry_bps_max,
            );
            assert_share_bps_le(
                "infra tried bucket share",
                report.post_restart_attacker_share.tried_buckets_matching,
                report.post_restart_attacker_share.tried_buckets_used,
                case.tried_bucket_bps_max,
            );

            assert!(report.post_restart_honest_share.tried_matching >= report.before_honest_tried);
            assert_retained_bps_ge(
                "infra honest new retention",
                report.post_restart_honest_share.new_matching,
                report.before_honest_new,
                HEILMAN_HONEST_NEW_RETENTION_BPS_MIN,
            );
            assert!(report.outbound.attacker_automatic() <= case.outbound_attacker_max);
            assert!(report.outbound.attacker_full <= case.outbound_attacker_max);
            assert_eq!(report.outbound.attacker_block_relay, 0);
            assert_eq!(
                report.outbound.recovered_anchors,
                super::BLOCK_RELAY_ONLY_MAX
            );
            assert!(
                report.outbound.honest_automatic()
                    >= super::OUTBOUND_AUTOMATIC_MAX - case.outbound_attacker_max
            );
            reports.push(report);
        }

        assert!(
            reports[0].post_restart_attacker_share.new_buckets_matching
                < reports[1].post_restart_attacker_share.new_buckets_matching
        );
        assert!(
            reports[1].post_restart_attacker_share.new_buckets_matching
                < reports[2].post_restart_attacker_share.new_buckets_matching
        );
        assert!(
            reports[0].post_restart_attacker_share.new_matching
                < reports[1].post_restart_attacker_share.new_matching
        );
        assert!(
            reports[1].post_restart_attacker_share.new_matching
                < reports[2].post_restart_attacker_share.new_matching
        );
    }

    #[test]
    fn heilman_eclipse_botnet_attack_after_restart_bounds_tried_and_outbound_share() {
        run_heilman_botnet_sweep(
            AnchorRestartMode::KeepLive,
            HeilmanBotnetBounds {
                per_seed_tried_entry_bps_max: 4_200,
                mean_tried_entry_bps_max: 3_600,
                per_seed_tried_bucket_bps_max: 4_500,
                per_seed_outbound_attacker_max: 5,
                mean_outbound_bps_max: 2_800,
                mean_full_bps_max: 3_500,
            },
        );
    }

    #[test]
    fn heilman_eclipse_botnet_attack_without_anchors_after_restart_bounds_outbound_share() {
        run_heilman_botnet_sweep(
            AnchorRestartMode::OfflineAtRestart,
            HeilmanBotnetBounds {
                per_seed_tried_entry_bps_max: 4_200,
                mean_tried_entry_bps_max: 3_600,
                per_seed_tried_bucket_bps_max: 4_500,
                per_seed_outbound_attacker_max: 6,
                mean_outbound_bps_max: 3_500,
                mean_full_bps_max: 3_500,
            },
        );
    }

    #[test]
    fn heilman_eclipse_sustained_multi_day_flood_and_repeated_restarts() {
        const RESTARTS: u64 = 4;
        const PHASE_HOURS: u64 = 12;
        const MULTIDAY_SOURCES: u8 = 4;
        const MULTIDAY_REACHABLE_PER_SOURCE: u8 = 16;
        const MULTIDAY_TRIED_ENTRY_BPS_MAX: u16 = 4_500;
        const MULTIDAY_TRIED_BUCKET_BPS_MAX: u16 = 4_800;
        const MULTIDAY_NEW_ENTRY_BPS_MAX: u16 = 7_000;
        const MULTIDAY_OUTBOUND_ATTACKER_MAX: usize = 5;

        let attack = HeilmanAttackConfig::new(
            MULTIDAY_SOURCES,
            MULTIDAY_REACHABLE_PER_SOURCE,
            AttackerAsLayout::DistinctPerSybil,
            AnchorRestartMode::KeepLive,
            super::SimDuration::from_hours(PHASE_HOURS),
            8,
        );
        assert!(
            attack.attack_duration.as_millis()
                > super::SimDuration::from_secs(crate::addrman::REPLACEMENT_SECS).as_millis()
        );
        let new_bucket_cap =
            usize::from(MULTIDAY_SOURCES) * super::NEW_BUCKETS_PER_SOURCE_GROUP_LIMIT;
        let new_entry_cap = new_bucket_cap * crate::addrman::BUCKET_SIZE;

        let mut rig = build_heilman_sim_rig(185_301, attack);
        let mut cursor = rig.warmup_and_enable_attackers();
        let mut previous_tip = rig.sim.manager().snapshot().best_tip_height;

        for _round in 1..=RESTARTS {
            let (refill_end, report) = rig.run_attack_phase_and_restart(cursor, attack);

            assert!(report.outcome.best_tip_height >= previous_tip + 70);
            assert!(report.pre_restart_attacker_share.tried_matching > 0);
            assert!(report.post_restart_attacker_share.tried_matching > 0);
            assert_eq!(report.post_restart_unreachable_share.tried_matching, 0);
            assert!(report.post_restart_attacker_share.new_buckets_matching <= new_bucket_cap);
            assert!(report.post_restart_attacker_share.new_matching <= new_entry_cap);
            assert_share_bps_le(
                "multiday tried entry share",
                report.post_restart_attacker_share.tried_matching,
                report.post_restart_attacker_share.tried_entries,
                MULTIDAY_TRIED_ENTRY_BPS_MAX,
            );
            assert_share_bps_le(
                "multiday tried bucket share",
                report.post_restart_attacker_share.tried_buckets_matching,
                report.post_restart_attacker_share.tried_buckets_used,
                MULTIDAY_TRIED_BUCKET_BPS_MAX,
            );
            assert_share_bps_le(
                "multiday new entry share",
                report.post_restart_attacker_share.new_matching,
                report.post_restart_attacker_share.new_entries,
                MULTIDAY_NEW_ENTRY_BPS_MAX,
            );
            assert!(report.post_restart_honest_share.tried_matching >= report.before_honest_tried);
            assert_retained_bps_ge(
                "multiday honest new retention",
                report.post_restart_honest_share.new_matching,
                report.before_honest_new,
                HEILMAN_HONEST_NEW_RETENTION_BPS_MIN,
            );
            assert!(report.outbound.attacker_automatic() <= MULTIDAY_OUTBOUND_ATTACKER_MAX);
            assert_eq!(report.outbound.attacker_block_relay, 0);
            assert_eq!(
                report.outbound.recovered_anchors,
                super::BLOCK_RELAY_ONLY_MAX
            );
            assert!(
                report.outbound.honest_automatic()
                    >= super::OUTBOUND_AUTOMATIC_MAX - MULTIDAY_OUTBOUND_ATTACKER_MAX
            );

            previous_tip = report.outcome.best_tip_height;
            cursor = refill_end;
        }
        assert!(cursor >= super::SimTime::ZERO.saturating_add(super::SimDuration::from_days(2)));
    }

    fn stalling_node(
        octet: u8,
        asn: u32,
        kind: super::StallKind,
        height: u64,
    ) -> super::SimNodeConfig {
        super::SimNodeConfig {
            addr: v4(198, 51, 101, octet),
            group: super::NetGroup::Asn(asn),
            behavior: super::NodeBehavior::Stall(kind),
            reachable: true,
            initial_height: height,
        }
    }

    #[test]
    fn stalling_headers_peer_answers_pings_times_out_and_reaches_honest_tip() {
        let mut nodes = Vec::new();
        for i in 1_u8..=4 {
            nodes.push(stalling_node(
                i,
                30_000 + u32::from(i),
                super::StallKind::Headers,
                20,
            ));
        }
        let honest = honest_node(1, 40_001, 20);
        nodes.push(honest);

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 4,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.bounds = super::PeerBounds {
            max_full_outbound: 4,
            max_block_relay_only: 0,
            max_manual_peers: 0,
            max_inbound_peers: 0,
            max_automatic_outbound: 4,
            max_total_peers: 4,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.block_interval = Some(super::SimDuration::from_mins(10));
        config.liveness_bound = super::SimDuration::from_mins(10);

        let run = |seed: u64| {
            let mut sim = build_peer_manager_sim(seed, config.clone(), pm_config.clone(), &nodes);
            sim.schedule_reachability(super::SimTime::ZERO, honest.addr, false)
                .unwrap();
            let before_timeout = super::SimTime::ZERO
                .saturating_add(super::DEFAULT_PEER_TIMEOUT)
                .saturating_add(super::SimDuration::from_secs(30));
            let mid = sim.run_until(before_timeout, 100_000).unwrap();
            assert_eq!(mid.connections_closed, 0);
            assert_eq!(mid.best_tip_height, 0);
            assert_eq!(sim.manager().snapshot().peers.len(), 4);
            assert_eq!(sim.manager().stall_stats().headers_timeouts, 0);

            sim.schedule_reachability(
                before_timeout.saturating_add(super::SimDuration::from_secs(1)),
                honest.addr,
                true,
            )
            .unwrap();
            let outcome = sim
                .run_until(
                    super::SimTime::ZERO.saturating_add(super::SimDuration::from_hours(1)),
                    1_000_000,
                )
                .unwrap();
            (outcome, sim.manager().stall_stats())
        };

        let (first, stats) = run(182_001);
        let (replay, replay_stats) = run(182_001);
        assert_eq!(first, replay);
        assert_eq!(stats, replay_stats);
        assert!(stats.headers_timeouts >= 4);
        assert_eq!(stats.block_timeouts, 0);
        assert!(first.connections_closed >= 4);
        assert!(first.best_tip_height >= 25);
    }

    #[test]
    fn stalling_blocks_peer_times_out_disconnects_and_reassigns_to_honest_peer() {
        let staller = stalling_node(1, 31_001, super::StallKind::Blocks, 24);
        let mut honest = honest_node(2, 41_001, 24);
        honest.reachable = false;
        let nodes = vec![staller, honest];

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.bounds = super::PeerBounds {
            max_full_outbound: 2,
            max_block_relay_only: 0,
            max_manual_peers: 0,
            max_inbound_peers: 0,
            max_automatic_outbound: 2,
            max_total_peers: 2,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.block_interval = None;
        config.liveness_bound = super::SimDuration::from_mins(15);

        let mut sim = build_peer_manager_sim(182_002, config, pm_config, &nodes);
        sim.schedule_reachability(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(3)),
            honest.addr,
            true,
        )
        .unwrap();

        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(30)),
                200_000,
            )
            .unwrap();
        let stats = sim.manager().stall_stats();
        assert_eq!(outcome.best_tip_height, 24);
        assert_eq!(sim.manager().buffered_blocks(), 0);
        assert_eq!(stats.headers_timeouts, 0);
        assert_eq!(stats.block_timeouts, 0);
        assert_eq!(stats.window_stall_timeouts, 1);
        assert_eq!(
            stats.blocks_reassigned,
            u64::try_from(super::IN_FLIGHT_PER_PEER_MAX).unwrap()
        );
        assert!(outcome.connections_closed >= 1);
    }

    #[test]
    fn stalling_blocks_peer_window_stall_reassigns_quickly_and_reaches_honest_tip() {
        let chain_height =
            u64::try_from(super::BLOCK_DOWNLOAD_WINDOW + super::IN_FLIGHT_PER_PEER_MAX).unwrap();
        let staller = stalling_node(1, 32_001, super::StallKind::Blocks, chain_height);
        let mut honest = honest_node(2, 42_001, chain_height);
        honest.reachable = false;
        let nodes = vec![staller, honest];

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.latency_min = super::SimDuration::from_millis(5);
        config.latency_max = super::SimDuration::from_millis(15);
        config.tick_interval = super::SimDuration::from_millis(500);
        config.block_interval = None;
        config.liveness_bound = super::SimDuration::from_secs(30);

        let mut sim = build_peer_manager_sim(182_003, config, pm_config, &nodes);
        sim.schedule_reachability(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(1)),
            honest.addr,
            true,
        )
        .unwrap();

        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(20)),
                500_000,
            )
            .unwrap();
        let stats = sim.manager().stall_stats();
        assert_eq!(outcome.best_tip_height, chain_height);
        assert_eq!(sim.manager().buffered_blocks(), 0);
        assert_eq!(stats.headers_timeouts, 0);
        assert_eq!(stats.block_timeouts, 0);
        assert!(stats.window_stall_timeouts >= 1);
        assert!(stats.blocks_reassigned >= u64::try_from(super::IN_FLIGHT_PER_PEER_MAX).unwrap());
        assert_eq!(
            sim.manager().stalling_timeout(),
            super::BLOCK_STALLING_TIMEOUT_DEFAULT
        );
    }

    #[test]
    fn sim_peer_manager_stall_timeout_boundaries_backoff_decay_and_reassignment() {
        let mut nodes = Vec::new();
        for i in 1_u8..=12 {
            nodes.push(honest_node(i, u32::from(i), 0));
        }
        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: super::OUTBOUND_FULL_MAX,
                block_relay_slots: super::BLOCK_RELAY_ONLY_MAX,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut rng = super::SimRng::new(182_004);
        let (mut mgr, _) = super::SimPeerManager::new(pm_config, &nodes, &[], [0x42; 32], &mut rng);
        let mut actions = Vec::new();

        let t0 = super::SimTime::from_millis(1_000);
        let p_headers = super::PeerId::new(1);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: p_headers,
                addr: nodes[0].addr,
                group: nodes[0].group,
                role: super::PeerRole::OutboundFull,
                now: t0,
            },
            &mut rng,
            &mut actions,
        );

        let before_headers =
            super::SimTime::from_millis(t0.saturating_add(super::HEADERS_TIMEOUT).as_millis() - 1);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: p_headers,
                message: super::SimMessage::Pong(1),
                now: before_headers,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::Tick {
                now: before_headers,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.inner().peer(p_headers).is_some());
        assert_eq!(mgr.stall_stats().headers_timeouts, 0);

        let at_headers = t0.saturating_add(super::HEADERS_TIMEOUT);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now: at_headers },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.inner().peer(p_headers).is_none());
        assert_eq!(mgr.stall_stats().headers_timeouts, 1);
        assert!(actions.contains(&super::PeerAction::Disconnect { peer: p_headers }));

        let p_block = super::PeerId::new(2);
        let p_honest = super::PeerId::new(1_000);
        let t1 = at_headers.saturating_add(super::SimDuration::from_secs(1));
        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: p_block,
                addr: nodes[1].addr,
                group: nodes[1].group,
                role: super::PeerRole::OutboundFull,
                now: t1,
            },
            &mut rng,
            &mut actions,
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: p_block,
                message: super::SimMessage::Headers {
                    tip_height: 4,
                    count: 4,
                },
                now: t1,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Send {
                peer: p_block,
                message: super::SimMessage::GetData(super::BlockRequest::new(&[1, 2, 3, 4])),
            }]
        );

        let t_out_of_order = t1.saturating_add(super::SimDuration::from_secs(10));
        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: p_block,
                message: super::SimMessage::Block { height: 2 },
                now: t_out_of_order,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.buffered_blocks(), 1);

        let before_block_timeout =
            super::SimTime::from_millis(t1.saturating_add(super::BLOCK_TIMEOUT).as_millis() - 1);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: p_block,
                message: super::SimMessage::Pong(2),
                now: before_block_timeout,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::Tick {
                now: before_block_timeout,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.inner().peer(p_block).is_some());
        assert_eq!(mgr.stall_stats().block_timeouts, 0);

        let at_block_timeout = t1.saturating_add(super::BLOCK_TIMEOUT);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now: at_block_timeout,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.inner().peer(p_block).is_none());
        assert_eq!(mgr.stall_stats().block_timeouts, 1);
        assert!(actions.contains(&super::PeerAction::Disconnect { peer: p_block }));

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: p_honest,
                addr: nodes[2].addr,
                group: nodes[2].group,
                role: super::PeerRole::OutboundFull,
                now: at_block_timeout,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.stall_stats().blocks_reassigned, 3);
        assert!(actions.contains(&super::PeerAction::Send {
            peer: p_honest,
            message: super::SimMessage::GetData(super::BlockRequest::new(&[1, 3, 4])),
        }));

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: p_honest,
                message: super::SimMessage::Block { height: 999 },
                now: at_block_timeout,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.snapshot().best_tip_height, 0);
        for height in [1_u64, 3, 4] {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Message {
                    peer: p_honest,
                    message: super::SimMessage::Block { height },
                    now: at_block_timeout,
                },
                &mut rng,
                &mut actions,
            );
        }
        assert_eq!(mgr.snapshot().best_tip_height, 4);
        assert_eq!(mgr.buffered_blocks(), 0);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: p_honest,
                message: super::SimMessage::Headers {
                    tip_height: 4,
                    count: 4,
                },
                now: at_block_timeout,
            },
            &mut rng,
            &mut actions,
        );

        let mut now = at_block_timeout.saturating_add(super::SimDuration::from_secs(1));
        let tip = 4 + u64::try_from(super::BLOCK_DOWNLOAD_WINDOW).unwrap() + 16;
        let first_staller = super::PeerId::new(10);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: first_staller,
                addr: nodes[3].addr,
                group: nodes[3].group,
                role: super::PeerRole::OutboundFull,
                now,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: first_staller,
                message: super::SimMessage::Headers {
                    tip_height: tip,
                    count: u16::try_from(tip - 4).unwrap(),
                },
                now,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: p_honest,
                message: super::SimMessage::Headers {
                    tip_height: tip,
                    count: u16::try_from(tip - 4).unwrap(),
                },
                now,
            },
            &mut rng,
            &mut actions,
        );
        loop {
            let mut delivered = false;
            let sent = std::mem::take(&mut actions);
            for action in sent {
                if let super::PeerAction::Send {
                    peer,
                    message: super::SimMessage::GetData(request),
                } = action
                    && peer == p_honest
                {
                    for &height in request.heights() {
                        delivered = true;
                        mgr.handle(
                            super::PeerEvent::Message {
                                peer: p_honest,
                                message: super::SimMessage::Block { height },
                                now,
                            },
                            &mut rng,
                            &mut actions,
                        );
                    }
                }
            }
            if !delivered {
                break;
            }
        }
        assert_eq!(
            mgr.buffered_blocks(),
            super::BLOCK_DOWNLOAD_WINDOW - super::IN_FLIGHT_PER_PEER_MAX
        );
        assert_eq!(
            mgr.stalling_timeout(),
            super::BLOCK_STALLING_TIMEOUT_DEFAULT
        );

        let before_stall = super::SimTime::from_millis(
            now.saturating_add(super::BLOCK_STALLING_TIMEOUT_DEFAULT)
                .as_millis()
                - 1,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now: before_stall },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.inner().peer(first_staller).is_some());
        assert_eq!(mgr.stall_stats().window_stall_timeouts, 0);

        let expected_secs = [2_u64, 4, 8, 16, 32, 64, 64];
        let mut current_staller = first_staller;
        for (step, &secs) in expected_secs.iter().enumerate() {
            assert_eq!(mgr.stalling_timeout(), super::SimDuration::from_secs(secs));
            now = now.saturating_add(super::SimDuration::from_secs(secs));
            actions.clear();
            mgr.handle(
                super::PeerEvent::Message {
                    peer: current_staller,
                    message: super::SimMessage::Pong(100 + u64::try_from(step).unwrap()),
                    now,
                },
                &mut rng,
                &mut actions,
            );
            mgr.handle(
                super::PeerEvent::Message {
                    peer: p_honest,
                    message: super::SimMessage::Pong(200 + u64::try_from(step).unwrap()),
                    now,
                },
                &mut rng,
                &mut actions,
            );
            mgr.handle(
                super::PeerEvent::Message {
                    peer: current_staller,
                    message: super::SimMessage::Headers {
                        tip_height: tip,
                        count: 0,
                    },
                    now,
                },
                &mut rng,
                &mut actions,
            );
            mgr.handle(
                super::PeerEvent::Message {
                    peer: p_honest,
                    message: super::SimMessage::Headers {
                        tip_height: tip,
                        count: 0,
                    },
                    now,
                },
                &mut rng,
                &mut actions,
            );
            actions.clear();
            let next_staller = super::PeerId::new(20 + u64::try_from(step).unwrap());
            let node_idx = 4 + (step % 8);
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: next_staller,
                    addr: nodes[node_idx].addr,
                    group: nodes[node_idx].group,
                    role: super::PeerRole::OutboundFull,
                    now,
                },
                &mut rng,
                &mut actions,
            );
            mgr.handle(
                super::PeerEvent::Message {
                    peer: next_staller,
                    message: super::SimMessage::Headers {
                        tip_height: tip,
                        count: 1,
                    },
                    now,
                },
                &mut rng,
                &mut actions,
            );
            let old_staller = current_staller;
            actions.clear();
            mgr.handle(super::PeerEvent::Tick { now }, &mut rng, &mut actions);
            assert!(mgr.inner().peer(old_staller).is_none());
            assert_eq!(
                mgr.stall_stats().window_stall_timeouts,
                u64::try_from(step + 1).unwrap()
            );
            assert!(actions.contains(&super::PeerAction::Disconnect { peer: old_staller }));
            let assigned_to_next = actions.iter().any(|action| {
                matches!(
                    action,
                    super::PeerAction::Send {
                        peer,
                        message: super::SimMessage::GetData(_),
                    } if *peer == next_staller
                )
            });
            assert!(assigned_to_next);
            current_staller = next_staller;
        }
        assert_eq!(mgr.stalling_timeout(), super::BLOCK_STALLING_TIMEOUT_MAX);
        assert_eq!(mgr.stall_stats().window_stall_timeouts, 7);

        let before_decay = mgr.stalling_timeout();
        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: current_staller,
                message: super::SimMessage::Block { height: 5 },
                now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.snapshot().best_tip_height, 5);
        assert!(mgr.stalling_timeout() < before_decay);
        assert!(mgr.stalling_timeout() > super::BLOCK_STALLING_TIMEOUT_DEFAULT);

        for height in 6..=20_u64 {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Message {
                    peer: current_staller,
                    message: super::SimMessage::Block { height },
                    now,
                },
                &mut rng,
                &mut actions,
            );
        }
        assert_eq!(
            mgr.snapshot().best_tip_height,
            4 + u64::try_from(super::BLOCK_DOWNLOAD_WINDOW).unwrap()
        );
        for height in (5 + u64::try_from(super::BLOCK_DOWNLOAD_WINDOW).unwrap())..=tip {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Message {
                    peer: p_honest,
                    message: super::SimMessage::Block { height },
                    now,
                },
                &mut rng,
                &mut actions,
            );
            mgr.handle(
                super::PeerEvent::Message {
                    peer: current_staller,
                    message: super::SimMessage::Block { height },
                    now,
                },
                &mut rng,
                &mut actions,
            );
        }
        assert_eq!(mgr.snapshot().best_tip_height, tip);
        assert_eq!(
            mgr.stalling_timeout(),
            super::BLOCK_STALLING_TIMEOUT_DEFAULT
        );
    }

    #[test]
    fn stall_invariants_catch_manager_keeping_headers_or_block_staller() {
        struct StallKeeper {
            request_headers: bool,
            request_blocks: Option<super::BlockRequest>,
            dialed: bool,
            peer: Option<super::PeerId>,
            pongs: u64,
            headers: u64,
            blocks: Vec<u64>,
        }

        impl super::PeerManager for StallKeeper {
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
                                addr: v4(198, 51, 101, 1),
                                role: super::PeerRole::OutboundFull,
                            });
                        } else if let Some(peer) = self.peer {
                            actions.push(super::PeerAction::Send {
                                peer,
                                message: super::SimMessage::Ping(7),
                            });
                        }
                    }
                    super::PeerEvent::Connected { peer, .. } => {
                        self.peer = Some(peer);
                        if self.request_headers {
                            actions.push(super::PeerAction::Send {
                                peer,
                                message: super::SimMessage::GetHeaders { from_height: 0 },
                            });
                        }
                        if let Some(request) = self.request_blocks {
                            actions.push(super::PeerAction::Send {
                                peer,
                                message: super::SimMessage::GetData(request),
                            });
                        }
                    }
                    super::PeerEvent::Message { message, .. } => match message {
                        super::SimMessage::Pong(_) => self.pongs += 1,
                        super::SimMessage::Headers { .. } => self.headers += 1,
                        super::SimMessage::Block { height } => self.blocks.push(height),
                        super::SimMessage::GetHeaders { .. }
                        | super::SimMessage::InvalidHeaders
                        | super::SimMessage::GetData(_)
                        | super::SimMessage::InvalidBlock { .. }
                        | super::SimMessage::MutatedBlock { .. }
                        | super::SimMessage::OversizedFrame(_)
                        | super::SimMessage::Ping(_)
                        | super::SimMessage::GetAddr
                        | super::SimMessage::Addr(_)
                        | super::SimMessage::BlockInv => {}
                    },
                    super::PeerEvent::DialFailed { .. }
                    | super::PeerEvent::PreHandshakeMessage { .. }
                    | super::PeerEvent::Disconnected { .. } => {}
                }
            }

            fn snapshot(&self) -> super::ManagerSnapshot {
                super::ManagerSnapshot {
                    peers: Vec::new(),
                    best_tip_height: 0,
                }
            }

            fn addresses(&self) -> super::AddressView {
                super::AddressView::default()
            }
        }

        let make_cfg = |kind: super::StallKind| {
            let mut cfg = base_config(vec![stalling_node(1, 1, kind, 5)]);
            cfg.latency_min = super::SimDuration::from_millis(10);
            cfg.latency_max = super::SimDuration::from_millis(10);
            cfg.tick_interval = super::SimDuration::from_secs(1);
            cfg.block_interval = None;
            cfg
        };

        let mut hdr_sim = super::Simulation::new(
            1,
            make_cfg(super::StallKind::Headers),
            StallKeeper {
                request_headers: true,
                request_blocks: Some(super::BlockRequest::new(&[1, 2])),
                dialed: false,
                peer: None,
                pongs: 0,
                headers: 0,
                blocks: Vec::new(),
            },
        )
        .unwrap();
        let connected_at = super::SimTime::from_millis(1_010);
        let at_hdr_limit = connected_at
            .saturating_add(super::HEADERS_TIMEOUT)
            .saturating_add(super::SimDuration::from_secs(1));
        assert!(hdr_sim.run_until(at_hdr_limit, 10_000).is_ok());
        assert!(hdr_sim.manager().pongs > 0);
        assert_eq!(hdr_sim.manager().headers, 0);
        assert_eq!(hdr_sim.manager().blocks, vec![1, 2]);
        let hdr_err = violation(hdr_sim.run_until(
            at_hdr_limit.saturating_add(super::SimDuration::from_secs(2)),
            10_000,
        ));
        assert!(matches!(
            hdr_err,
            super::InvariantViolation::HeadersStallKept {
                peer,
                stalled_for,
            } if peer == super::PeerId::new(1)
                && stalled_for > super::HEADERS_TIMEOUT.saturating_add(super::SimDuration::from_secs(1))
        ));

        let mut blk_sim = super::Simulation::new(
            2,
            make_cfg(super::StallKind::Blocks),
            StallKeeper {
                request_headers: true,
                request_blocks: Some(super::BlockRequest::new(&[1, 2])),
                dialed: false,
                peer: None,
                pongs: 0,
                headers: 0,
                blocks: Vec::new(),
            },
        )
        .unwrap();
        let at_blk_limit = connected_at
            .saturating_add(super::BLOCK_TIMEOUT)
            .saturating_add(super::SimDuration::from_secs(1));
        assert!(blk_sim.run_until(at_blk_limit, 10_000).is_ok());
        assert!(blk_sim.manager().pongs > 0);
        assert_eq!(blk_sim.manager().headers, 1);
        assert!(blk_sim.manager().blocks.is_empty());
        let blk_err = violation(blk_sim.run_until(
            at_blk_limit.saturating_add(super::SimDuration::from_secs(2)),
            10_000,
        ));
        assert!(matches!(
            blk_err,
            super::InvariantViolation::BlockStallKept {
                peer,
                stalled_for,
            } if peer == super::PeerId::new(1)
                && stalled_for > super::BLOCK_TIMEOUT.saturating_add(super::SimDuration::from_secs(1))
        ));

        let mut both_sim = super::Simulation::new(
            3,
            make_cfg(super::StallKind::HeadersAndBlocks),
            StallKeeper {
                request_headers: true,
                request_blocks: Some(super::BlockRequest::new(&[1])),
                dialed: false,
                peer: None,
                pongs: 0,
                headers: 0,
                blocks: Vec::new(),
            },
        )
        .unwrap();
        assert!(
            both_sim
                .run_until(super::SimTime::from_millis(5_000), 1_000)
                .is_ok()
        );
        assert!(both_sim.manager().pongs > 0);
        assert_eq!(both_sim.manager().headers, 0);
        assert!(both_sim.manager().blocks.is_empty());

        struct OldestResetKeeper {
            dialed: bool,
            requested_oldest: bool,
            peer: Option<super::PeerId>,
            blocks: Vec<u64>,
        }

        impl super::PeerManager for OldestResetKeeper {
            fn handle(
                &mut self,
                event: super::PeerEvent,
                _rng: &mut super::SimRng,
                actions: &mut Vec<super::PeerAction>,
            ) {
                match event {
                    super::PeerEvent::Tick { now } => {
                        if !self.dialed {
                            self.dialed = true;
                            actions.push(super::PeerAction::Dial {
                                addr: addr(1),
                                role: super::PeerRole::OutboundFull,
                            });
                        } else if !self.requested_oldest
                            && now >= super::SimTime::from_millis(10_000)
                            && let Some(peer) = self.peer
                        {
                            self.requested_oldest = true;
                            actions.push(super::PeerAction::Send {
                                peer,
                                message: super::SimMessage::GetData(super::BlockRequest::new(&[1])),
                            });
                        }
                    }
                    super::PeerEvent::Connected { peer, .. } => {
                        self.peer = Some(peer);
                        actions.push(super::PeerAction::Send {
                            peer,
                            message: super::SimMessage::GetData(super::BlockRequest::new(&[2, 3])),
                        });
                    }
                    super::PeerEvent::Message {
                        message: super::SimMessage::Block { height },
                        ..
                    } => {
                        self.blocks.push(height);
                    }
                    super::PeerEvent::Message { .. }
                    | super::PeerEvent::DialFailed { .. }
                    | super::PeerEvent::PreHandshakeMessage { .. }
                    | super::PeerEvent::Disconnected { .. } => {}
                }
            }

            fn snapshot(&self) -> super::ManagerSnapshot {
                super::ManagerSnapshot {
                    peers: self
                        .peer
                        .iter()
                        .map(|&peer| super::ConnectedPeerView {
                            peer,
                            group: super::NetGroup::Asn(1),
                            role: super::PeerRole::OutboundFull,
                            in_flight: 0,
                        })
                        .collect(),
                    best_tip_height: 1,
                }
            }

            fn addresses(&self) -> super::AddressView {
                super::AddressView::default()
            }
        }

        let mut oldest_cfg = base_config(vec![honest_node(1, 1, 1)]);
        oldest_cfg.latency_min = super::SimDuration::from_millis(10);
        oldest_cfg.latency_max = super::SimDuration::from_millis(10);
        oldest_cfg.tick_interval = super::SimDuration::from_secs(1);
        oldest_cfg.block_interval = None;
        let mut oldest_sim = super::Simulation::new(
            4,
            oldest_cfg,
            OldestResetKeeper {
                dialed: false,
                requested_oldest: false,
                peer: None,
                blocks: Vec::new(),
            },
        )
        .unwrap();
        assert!(
            oldest_sim
                .run_until(
                    at_blk_limit.saturating_add(super::SimDuration::from_secs(5)),
                    10_000,
                )
                .is_ok()
        );
        assert_eq!(oldest_sim.manager().blocks, vec![1]);
        assert!(matches!(
            violation(oldest_sim.run_until(
                at_blk_limit.saturating_add(super::SimDuration::from_secs(15)),
                10_000,
            )),
            super::InvariantViolation::BlockStallKept { .. }
        ));
    }

    #[test]
    fn mixed_stalling_fleet_over_hours_reaches_honest_tip_and_replays_deterministically() {
        let mut nodes = Vec::new();
        for i in 1_u8..=4 {
            nodes.push(stalling_node(
                i,
                33_000 + u32::from(i),
                super::StallKind::Headers,
                20,
            ));
        }
        for i in 5_u8..=8 {
            nodes.push(stalling_node(
                i,
                33_000 + u32::from(i),
                super::StallKind::Blocks,
                20,
            ));
        }
        for i in 9_u8..=12 {
            nodes.push(stalling_node(
                i,
                33_000 + u32::from(i),
                super::StallKind::HeadersAndBlocks,
                20,
            ));
        }
        for i in 13_u8..=14 {
            nodes.push(super::SimNodeConfig {
                addr: v4(198, 51, 101, i),
                group: super::NetGroup::Asn(33_000 + u32::from(i)),
                behavior: super::NodeBehavior::Silent,
                reachable: true,
                initial_height: 20,
            });
        }
        nodes.push(honest_node(1, 43_001, 20));
        nodes.push(honest_node(2, 43_002, 20));

        let pm_config = crate::peer_manager::PeerManagerConfig::default_automatic();
        let mut config = base_config(nodes.clone());
        config.tick_interval = super::SimDuration::from_secs(5);
        config.block_interval = Some(super::SimDuration::from_mins(10));
        let duration = super::SimDuration::from_hours(4);
        let baseline = pm_config
            .clone()
            .with_feeler_interval_secs(duration.to_std().as_secs() + 1);
        for (policy, bound_minutes) in [(baseline, 30), (pm_config, 45)] {
            config.liveness_bound = super::SimDuration::from_mins(bound_minutes);
            let run = |seed: u64| {
                let mut sim = build_peer_manager_sim(seed, config.clone(), policy.clone(), &nodes);
                let outcome = sim
                    .run_until(super::SimTime::ZERO.saturating_add(duration), 2_000_000)
                    .unwrap();
                let stall_blocks_height = sim.nodes[4].chain_height;
                (outcome, sim.manager().stall_stats(), stall_blocks_height)
            };

            let (first, stats, stall_blocks_height) = run(182_005);
            let (replay, replay_stats, replay_height) = run(182_005);
            assert_eq!(first, replay);
            assert_eq!(stats, replay_stats);
            assert_eq!(stall_blocks_height, replay_height);
            assert!(first.best_tip_height >= 43);
            assert_eq!(stall_blocks_height, 44);
            assert!(stats.headers_timeouts >= 1);
            assert!(stats.block_timeouts + stats.window_stall_timeouts >= 1);
            assert!(stats.blocks_reassigned >= 1);
            assert!(
                first.connections_closed
                    >= stats.headers_timeouts + stats.block_timeouts + stats.window_stall_timeouts
            );
        }
    }

    #[test]
    fn tip_stall_inbound_peer_disconnects_discourages_and_connects_via_honest_outbound() {
        let initial_height = 20_u64;
        let mut nodes = Vec::new();
        for index in 1_u8..=4 {
            nodes.push(honest_node(
                index,
                50_000 + u32::from(index),
                initial_height,
            ));
        }
        let mut inbound_staller =
            stalling_node(10, 60_001, super::StallKind::Blocks, initial_height);
        inbound_staller.addr = v4(198, 51, 109, 10);
        nodes.push(inbound_staller);

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 4,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_inbound_slots(4)
        .unwrap();

        let mut config = base_config(nodes.clone());
        config.latency_min = super::SimDuration::from_millis(120);
        config.latency_max = super::SimDuration::from_millis(160);
        config.tick_interval = super::SimDuration::from_secs(1);
        config.block_interval = None;
        config.liveness_bound = super::SimDuration::from_secs(94);
        config.bounds = super::PeerBounds {
            max_full_outbound: 4,
            max_block_relay_only: 0,
            max_manual_peers: 0,
            max_automatic_outbound: 4,
            max_inbound_peers: 4,
            max_total_peers: 8,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };

        let mut sim = build_peer_manager_sim(182_099, config, pm_config, &nodes[..4]);
        sim.set_node_latency(inbound_staller.addr, super::SimDuration::from_millis(5));
        sim.schedule_inbound_connect(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(10)),
            inbound_staller.addr,
        )
        .unwrap();

        let synced = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(20)),
                200_000,
            )
            .unwrap();
        assert_eq!(synced.best_tip_height, initial_height);

        let mine_at = super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(21));
        sim.schedule_mine_block(mine_at).unwrap();
        sim.schedule_mine_block(mine_at.saturating_add(super::SimDuration::from_secs(2)))
            .unwrap();

        let deadline = mine_at
            .saturating_add(super::BLOCK_STALLING_TIMEOUT_MAX)
            .saturating_add(super::SimDuration::from_secs(30));
        let after = sim.run_until(deadline, 400_000).unwrap();
        assert!(after.best_tip_height > initial_height);
        assert_eq!(after.best_tip_height, initial_height + 2);
        assert!(sim.manager().stall_stats().window_stall_timeouts >= 1);
        assert!(sim.manager().is_discouraged(inbound_staller.addr.ip()));
    }

    #[test]
    fn skeleton_manager_disconnects_headers_staller_at_headers_timeout() {
        let staller = stalling_node(1, 34_001, super::StallKind::Headers, 5);
        let honest = honest_node(2, 44_001, 5);
        let nodes = vec![staller, honest];
        let candidates = candidates_of(&nodes);
        let mut config = base_config(nodes);
        config.block_interval = None;
        config.liveness_bound = super::SimDuration::from_mins(5);

        let mgr = super::SkeletonPeerManager::new(candidates, 2);
        let mut sim = super::Simulation::new(182_006, config, mgr).unwrap();
        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(5)),
                200_000,
            )
            .unwrap();
        assert_eq!(outcome.best_tip_height, 5);
        assert!(outcome.connections_closed >= 2);
    }

    #[test]
    fn trickle_headers_initial_sync_peer_rotates_and_reaches_honest_tip_within_five_minutes() {
        let tip_height: u64 = 20;
        let trickler = stalling_node(1, 35_001, super::StallKind::TrickleHeaders, tip_height);
        let honest_peers = [
            honest_node(1, 45_001, tip_height),
            honest_node(2, 45_002, tip_height),
            honest_node(3, 45_003, tip_height),
        ];
        let mut nodes = vec![trickler];
        nodes.extend(honest_peers);

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 4,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.bounds = super::PeerBounds {
            max_full_outbound: 4,
            max_block_relay_only: 0,
            max_manual_peers: 0,
            max_inbound_peers: 0,
            max_automatic_outbound: 4,
            max_total_peers: 4,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.tick_interval = super::SimDuration::from_secs(1);
        config.block_interval = None;
        config.liveness_bound = super::SimDuration::from_mins(5);

        let run = |seed: u64| {
            let mut rng = super::SimRng::new(seed);
            let mut address_key = [0_u8; 32];
            for chunk in address_key.as_chunks_mut::<8>().0 {
                *chunk = rng.next_u64().to_le_bytes();
            }
            let (mgr, seeded_groups) = super::SimPeerManager::new(
                pm_config.clone(),
                &nodes,
                &nodes,
                address_key,
                &mut rng,
            );
            let mgr = mgr.with_work_min_height(tip_height);
            let mut sim = super::Simulation::new(seed, config.clone(), mgr).unwrap();
            for (addr_group, source_group) in seeded_groups {
                sim.record_seeded_address(addr_group, source_group);
            }
            for honest in &honest_peers {
                sim.schedule_reachability(super::SimTime::ZERO, honest.addr, false)
                    .unwrap();
                sim.schedule_reachability(
                    super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(2)),
                    honest.addr,
                    true,
                )
                .unwrap();
            }
            let outcome = sim
                .run_until(
                    super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(5)),
                    500_000,
                )
                .unwrap();
            let trickler_discouraged = sim.manager().is_discouraged(trickler.addr.ip());
            let honest_discouraged: Vec<bool> = honest_peers
                .iter()
                .map(|node| sim.manager().is_discouraged(node.addr.ip()))
                .collect();
            (
                outcome,
                sim.manager().stall_stats(),
                trickler_discouraged,
                honest_discouraged,
            )
        };

        let (first, stats, trickler_discouraged, honest_discouraged) = run(182_007);
        let (replay, replay_stats, replay_trickler, replay_honest) = run(182_007);
        assert_eq!(first, replay);
        assert_eq!(stats, replay_stats);
        assert_eq!(trickler_discouraged, replay_trickler);
        assert_eq!(honest_discouraged, replay_honest);
        assert_eq!(first.best_tip_height, tip_height);
        assert!(stats.headers_sync_timeouts >= 1);
        assert!(trickler_discouraged);
        assert!(honest_discouraged.into_iter().all(|flag| !flag));
    }

    #[test]
    fn initial_headers_sync_moves_to_a_waiting_peer_when_its_peer_disconnects() {
        let nodes = [
            honest_node(1, 46_001, 20),
            honest_node(2, 46_002, 20),
            honest_node(3, 46_003, 20),
        ];
        let mut rng = super::SimRng::new(182_008);
        let (mgr, _) = super::SimPeerManager::new(
            crate::peer_manager::PeerManagerConfig::default_automatic(),
            &nodes,
            &[],
            [0x43; 32],
            &mut rng,
        );
        let mut mgr = mgr.with_work_min_height(20);
        let mut actions = Vec::new();
        let start = super::SimTime::from_millis(1_000);
        let peers = [1, 2, 3].map(super::PeerId::new);
        for (peer, node) in peers.into_iter().zip(nodes) {
            mgr.handle(
                super::PeerEvent::Connected {
                    peer,
                    addr: node.addr,
                    group: node.group,
                    role: super::PeerRole::OutboundFull,
                    now: start,
                },
                &mut rng,
                &mut actions,
            );
        }
        let get_headers = |actions: &[super::PeerAction]| -> Vec<(super::PeerId, u64)> {
            actions
                .iter()
                .filter_map(|action| match action {
                    super::PeerAction::Send {
                        peer,
                        message: super::SimMessage::GetHeaders { from_height },
                    } => Some((*peer, *from_height)),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(get_headers(&actions), [(peers[0], 0)]);

        actions.clear();
        for (peer, tip_height) in [(peers[2], 20), (peers[0], 7)] {
            mgr.handle(
                super::PeerEvent::Message {
                    peer,
                    message: super::SimMessage::Headers {
                        tip_height,
                        count: 7,
                    },
                    now: start,
                },
                &mut rng,
                &mut actions,
            );
        }
        assert_eq!(mgr.headers_tip_height(), 7);
        assert_eq!(get_headers(&actions), [(peers[0], 7)]);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: peers[0],
                now: start,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::Tick {
                now: start.saturating_add(super::SimDuration::from_secs(1)),
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(get_headers(&actions), [(peers[1], 7)]);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Message {
                peer: peers[1],
                message: super::SimMessage::Headers {
                    tip_height: 20,
                    count: 13,
                },
                now: start.saturating_add(super::SimDuration::from_secs(2)),
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.headers_tip_height(), 20);
        assert_eq!(get_headers(&actions), [(peers[2], 20)]);
    }

    #[test]
    fn sim_block_downloader_tiers_eligibility_and_bystander_disconnect() {
        let p_low = super::PeerId::new(1);
        let p_unknown = super::PeerId::new(2);
        let p_tip = super::PeerId::new(3);
        let p_bystander = super::PeerId::new(4);
        let t0 = super::SimTime::from_millis(1_000);

        let mut downloader = super::SimBlockDownloader::new();
        let candidates = [
            super::SimDownloadCandidate {
                peer: p_low,
                best_height: Some(5),
                is_inbound: false,
            },
            super::SimDownloadCandidate {
                peer: p_unknown,
                best_height: None,
                is_inbound: false,
            },
            super::SimDownloadCandidate {
                peer: p_tip,
                best_height: Some(20),
                is_inbound: false,
            },
        ];
        let reqs = downloader.assign_blocks(0, 20, &candidates, None, t0);
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].0, p_tip);
        assert_eq!(reqs[0].1.heights(), &(1..=16).collect::<Vec<_>>());
        assert_eq!(reqs[1].0, p_unknown);
        assert_eq!(reqs[1].1.heights(), &[17, 18, 19, 20]);
        assert_eq!(downloader.peer_in_flight_count(p_low), 0);

        let mut tier2_only = super::SimBlockDownloader::new();
        let reqs_low_with_tip = tier2_only.assign_blocks(
            0,
            20,
            &[
                super::SimDownloadCandidate {
                    peer: p_tip,
                    best_height: Some(20),
                    is_inbound: false,
                },
                super::SimDownloadCandidate {
                    peer: p_low,
                    best_height: Some(5),
                    is_inbound: false,
                },
            ],
            None,
            t0,
        );
        assert_eq!(reqs_low_with_tip.len(), 1);
        assert_eq!(reqs_low_with_tip[0].0, p_tip);
        assert_eq!(tier2_only.peer_in_flight_count(p_low), 0);

        let mut fallback = super::SimBlockDownloader::new();
        let reqs_fallback = fallback.assign_blocks(
            0,
            20,
            &[super::SimDownloadCandidate {
                peer: p_low,
                best_height: Some(5),
                is_inbound: false,
            }],
            None,
            t0,
        );
        assert_eq!(reqs_fallback.len(), 1);
        assert_eq!(reqs_fallback[0].0, p_low);
        assert_eq!(reqs_fallback[0].1.heights(), &(1..=16).collect::<Vec<_>>());

        let mut uncontested = super::SimBlockDownloader::new();
        let behind = [
            super::SimDownloadCandidate {
                peer: p_low,
                best_height: Some(5),
                is_inbound: false,
            },
            super::SimDownloadCandidate {
                peer: p_tip,
                best_height: Some(5),
                is_inbound: false,
            },
        ];
        let assigned = uncontested.assign_blocks(5, 6, &behind, None, t0);
        assert_eq!(assigned.len(), 1);
        assert!(
            uncontested
                .tick(t0.saturating_add(super::BLOCK_STALLING_TIMEOUT_DEFAULT), 5)
                .is_empty()
        );

        let mut mixed_low = super::SimBlockDownloader::new();
        let _ = mixed_low.assign_blocks(
            0,
            20,
            &[super::SimDownloadCandidate {
                peer: p_tip,
                best_height: Some(20),
                is_inbound: false,
            }],
            None,
            t0,
        );
        let reqs_mixed_low = mixed_low.assign_blocks(
            0,
            20,
            &[
                super::SimDownloadCandidate {
                    peer: p_tip,
                    best_height: Some(20),
                    is_inbound: false,
                },
                super::SimDownloadCandidate {
                    peer: p_low,
                    best_height: Some(18),
                    is_inbound: false,
                },
            ],
            None,
            t0,
        );
        assert_eq!(reqs_mixed_low.len(), 1);
        assert_eq!(reqs_mixed_low[0].0, p_low);
        assert_eq!(reqs_mixed_low[0].1.heights(), &[17, 18]);

        let tip = u64::try_from(super::BLOCK_DOWNLOAD_WINDOW + 16).unwrap();
        let mut stall_dl = super::SimBlockDownloader::new();
        let stall_candidates = [
            super::SimDownloadCandidate {
                peer: p_low,
                best_height: Some(tip),
                is_inbound: false,
            },
            super::SimDownloadCandidate {
                peer: p_tip,
                best_height: Some(tip),
                is_inbound: false,
            },
            super::SimDownloadCandidate {
                peer: p_bystander,
                best_height: Some(tip),
                is_inbound: false,
            },
        ];
        let mut reqs = stall_dl.assign_blocks(0, tip, &stall_candidates, Some(p_low), t0);
        loop {
            let mut progressed = false;
            for (peer, req) in reqs {
                if peer != p_low {
                    for &height in req.heights() {
                        progressed = true;
                        let out = stall_dl.accept_block(0, tip, peer, height, t0);
                        assert_eq!(out, super::SimAcceptOutcome::Buffered);
                    }
                }
            }
            if !progressed {
                break;
            }
            reqs = stall_dl.assign_blocks(0, tip, &stall_candidates, Some(p_low), t0);
        }
        assert_eq!(
            stall_dl.accept_block(0, tip, p_low, 0, t0),
            super::SimAcceptOutcome::Ignored
        );
        assert_eq!(
            stall_dl.accept_block(0, tip, p_tip, 1, t0),
            super::SimAcceptOutcome::Ignored
        );
        assert_eq!(
            stall_dl.accept_block(0, tip, p_low, tip + 1, t0),
            super::SimAcceptOutcome::Ignored
        );
        stall_dl.remove_peer(p_bystander, 0);
        let disconnected =
            stall_dl.tick(t0.saturating_add(super::BLOCK_STALLING_TIMEOUT_DEFAULT), 0);
        assert_eq!(
            disconnected,
            vec![(
                p_low,
                super::StallDisconnect::WindowStall(super::BLOCK_STALLING_TIMEOUT_DEFAULT),
            )]
        );
    }

    fn invalid_data_node(
        octet: u8,
        asn: u32,
        kind: super::InvalidDataKind,
        height: u64,
    ) -> super::SimNodeConfig {
        super::SimNodeConfig {
            addr: v4(198, 51, 102, octet),
            group: super::NetGroup::Asn(asn),
            behavior: super::NodeBehavior::InvalidData(kind),
            reachable: true,
            initial_height: height,
        }
    }

    #[test]
    fn invalid_data_helpers_and_frame_boundaries_match_production_policy() {
        assert_eq!(
            super::OversizedPayloadLen::new(crate::transport::PAYLOAD_LENGTH_MAX),
            None
        );
        let min_oversized =
            super::OversizedPayloadLen::new(crate::transport::PAYLOAD_LENGTH_MAX + 1).unwrap();
        assert_eq!(min_oversized, super::OversizedPayloadLen::MIN);
        assert_eq!(
            min_oversized.get(),
            crate::transport::PAYLOAD_LENGTH_MAX + 1
        );

        assert_eq!(super::validate_frame_payload_len(0), Ok(()));
        assert_eq!(
            super::validate_frame_payload_len(crate::transport::PAYLOAD_LENGTH_MAX),
            Ok(())
        );
        assert_eq!(
            super::validate_frame_payload_len(crate::transport::PAYLOAD_LENGTH_MAX + 1),
            Err(crate::misbehavior::Violation::OversizedMessage)
        );
        assert_eq!(
            super::validate_frame_payload_len(u32::MAX),
            Err(crate::misbehavior::Violation::OversizedMessage)
        );

        assert_eq!(
            super::check_pre_handshake_message(addr(1), 100, 7),
            crate::misbehavior::Violation::PreHandshakeMessage
        );
        assert_eq!(
            super::classify_invalid_header(),
            crate::misbehavior::Violation::InvalidHeader
        );
        assert_eq!(
            super::classify_invalid_block(),
            crate::misbehavior::Violation::InvalidBlock
        );
        assert_eq!(
            super::classify_mutated_block(),
            crate::misbehavior::Violation::MutatedBlock
        );
        assert_eq!(
            super::classify_oversized_frame(super::OversizedPayloadLen::MIN),
            crate::misbehavior::Violation::OversizedMessage
        );

        assert_eq!(
            super::message_invalid_data_violation(super::SimMessage::InvalidHeaders),
            Some(crate::misbehavior::Violation::InvalidHeader)
        );
        assert_eq!(
            super::message_invalid_data_violation(super::SimMessage::Headers {
                tip_height: 2_000,
                count: super::HEADERS_PER_MESSAGE_MAX,
            }),
            None
        );
        assert_eq!(
            super::message_invalid_data_violation(super::SimMessage::Headers {
                tip_height: 2_001,
                count: super::HEADERS_PER_MESSAGE_MAX + 1,
            }),
            Some(crate::misbehavior::Violation::OversizedHeadersMessage)
        );
        assert_eq!(
            super::message_invalid_data_violation(super::SimMessage::InvalidBlock { height: 1 }),
            Some(crate::misbehavior::Violation::InvalidBlock)
        );
        assert_eq!(
            super::message_invalid_data_violation(super::SimMessage::MutatedBlock { height: 1 }),
            Some(crate::misbehavior::Violation::MutatedBlock)
        );
        assert_eq!(
            super::message_invalid_data_violation(super::SimMessage::OversizedFrame(
                super::OversizedPayloadLen::MIN
            )),
            Some(crate::misbehavior::Violation::OversizedMessage)
        );
        assert_eq!(
            super::message_invalid_data_violation(super::SimMessage::Block { height: 1 }),
            None
        );
        assert_eq!(
            super::message_invalid_data_violation(super::SimMessage::Ping(1)),
            None
        );

        for role in [
            super::PeerRole::OutboundFull,
            super::PeerRole::BlockRelayOnly,
            super::PeerRole::Feeler,
        ] {
            for violation in [
                crate::misbehavior::Violation::InvalidHeader,
                crate::misbehavior::Violation::OversizedHeadersMessage,
                crate::misbehavior::Violation::InvalidBlock,
                crate::misbehavior::Violation::PreHandshakeMessage,
                crate::misbehavior::Violation::OversizedMessage,
            ] {
                assert!(super::should_discourage_violation(role, violation));
            }
            assert!(!super::should_discourage_violation(
                role,
                crate::misbehavior::Violation::MutatedBlock
            ));
        }
        for violation in [
            crate::misbehavior::Violation::InvalidHeader,
            crate::misbehavior::Violation::OversizedHeadersMessage,
            crate::misbehavior::Violation::InvalidBlock,
            crate::misbehavior::Violation::MutatedBlock,
            crate::misbehavior::Violation::PreHandshakeMessage,
            crate::misbehavior::Violation::OversizedMessage,
        ] {
            assert!(!super::should_discourage_violation(
                super::PeerRole::Manual,
                violation
            ));
        }
    }

    #[test]
    fn invalid_headers_and_oversized_frame_peers_are_disconnected_and_discouraged() {
        let bad_headers = invalid_data_node(1, 50_001, super::InvalidDataKind::InvalidHeaders, 50);
        let bad_frame = invalid_data_node(2, 50_002, super::InvalidDataKind::OversizedFrame, 50);
        let honest = honest_node(3, 50_003, 12);
        let nodes = vec![bad_headers, bad_frame, honest];

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 3,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.tick_interval = super::SimDuration::from_secs(5);
        config.bounds = super::PeerBounds {
            max_full_outbound: 3,
            max_block_relay_only: 0,
            max_manual_peers: 0,
            max_inbound_peers: 0,
            max_automatic_outbound: 3,
            max_total_peers: 3,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.block_interval = Some(super::SimDuration::from_mins(2));
        config.liveness_bound = super::SimDuration::from_mins(2);

        let mut sim = build_peer_manager_sim(183_001, config, pm_config, &nodes);
        let outcome = sim
            .run_until(
                super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_mins(10))
                    .saturating_add(super::SimDuration::from_secs(15)),
                500_000,
            )
            .unwrap();

        let stats = sim.manager().invalid_data_stats();
        assert_eq!(stats.invalid_headers, 1);
        assert_eq!(stats.oversized_frames, 1);
        assert_eq!(stats.invalid_blocks, 0);
        assert_eq!(stats.mutated_blocks, 0);
        assert_eq!(stats.pre_handshake_messages, 0);
        assert!(sim.manager().is_discouraged(bad_headers.addr.ip()));
        assert!(sim.manager().is_discouraged(bad_frame.addr.ip()));
        assert!(!sim.manager().is_discouraged(honest.addr.ip()));
        assert_eq!(outcome.connections_opened, 3);
        assert_eq!(outcome.connections_closed, 2);
        assert_eq!(outcome.best_tip_height, 17);
        assert_eq!(sim.manager().headers_tip_height(), 17);
        assert_eq!(sim.manager().snapshot().peers.len(), 1);
    }

    #[test]
    fn invalid_block_peer_discourages_and_reassigns_while_mutated_block_only_disconnects() {
        let bad_block = invalid_data_node(1, 51_001, super::InvalidDataKind::InvalidBlock, 24);
        let mutated_block = invalid_data_node(2, 51_002, super::InvalidDataKind::MutatedBlock, 24);
        let mut honest = honest_node(3, 51_003, 24);
        honest.reachable = false;
        let nodes = vec![bad_block, mutated_block, honest];

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 3,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.tick_interval = super::SimDuration::from_secs(5);
        config.bounds = super::PeerBounds {
            max_full_outbound: 3,
            max_block_relay_only: 0,
            max_manual_peers: 0,
            max_inbound_peers: 0,
            max_automatic_outbound: 3,
            max_total_peers: 3,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.block_interval = Some(super::SimDuration::from_mins(2));
        config.liveness_bound = super::SimDuration::from_mins(5);

        let mut sim = build_peer_manager_sim(183_002, config, pm_config, &nodes);
        sim.schedule_reachability(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(8)),
            honest.addr,
            true,
        )
        .unwrap();

        let outcome = sim
            .run_until(
                super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_mins(10))
                    .saturating_add(super::SimDuration::from_secs(15)),
                500_000,
            )
            .unwrap();

        let stats = sim.manager().invalid_data_stats();
        let stall = sim.manager().stall_stats();
        assert_eq!(stats.invalid_blocks, 1);
        assert!(stats.mutated_blocks >= 2);
        assert!(outcome.connections_opened >= 4);
        assert!(stall.blocks_reassigned >= 1);
        assert!(sim.manager().is_discouraged(bad_block.addr.ip()));
        assert!(!sim.manager().is_discouraged(mutated_block.addr.ip()));
        assert!(!sim.manager().is_discouraged(honest.addr.ip()));
        assert_eq!(outcome.best_tip_height, 29);
        assert_eq!(sim.manager().buffered_blocks(), 0);
    }

    #[test]
    fn pre_handshake_message_discourages_automatic_and_feeler_without_connecting() {
        let bad_auto =
            invalid_data_node(1, 52_001, super::InvalidDataKind::PreHandshakeMessage, 10);
        let bad_feeler =
            invalid_data_node(2, 52_002, super::InvalidDataKind::PreHandshakeMessage, 10);
        let honest = honest_node(3, 52_003, 10);
        let nodes = vec![bad_auto, bad_feeler, honest];

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 1,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_feeler_interval_secs(5);
        let mut config = base_config(nodes.clone());
        config.bounds = super::PeerBounds {
            max_full_outbound: 1,
            max_block_relay_only: 0,
            max_manual_peers: 0,
            max_inbound_peers: 0,
            max_automatic_outbound: 1,
            max_total_peers: 1,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.block_interval = None;
        config.liveness_bound = super::SimDuration::from_mins(5);

        let mut rng = super::SimRng::new(183_003);
        let (manager, seeded_groups) =
            super::SimPeerManager::new(pm_config, &nodes, &nodes, [183; 32], &mut rng);
        let mut sim = super::Simulation::new(183_003, config, manager).unwrap();
        for (addr_group, source_group) in seeded_groups {
            sim.record_seeded_address(addr_group, source_group);
        }

        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(3)),
                200_000,
            )
            .unwrap();

        let stats = sim.manager().invalid_data_stats();
        assert_eq!(stats.pre_handshake_messages, 2);
        assert!(sim.manager().is_discouraged(bad_auto.addr.ip()));
        assert!(sim.manager().is_discouraged(bad_feeler.addr.ip()));
        assert!(!sim.manager().is_discouraged(honest.addr.ip()));
        assert_eq!(outcome.connections_opened, 1);
        assert_eq!(outcome.connections_closed, 0);
        assert_eq!(outcome.best_tip_height, 10);
    }

    #[test]
    fn manual_invalid_data_peers_disconnect_without_being_discouraged() {
        let manual_headers =
            invalid_data_node(1, 53_001, super::InvalidDataKind::InvalidHeaders, 15);
        let manual_block = invalid_data_node(2, 53_002, super::InvalidDataKind::InvalidBlock, 15);
        let manual_mutated = invalid_data_node(3, 53_003, super::InvalidDataKind::MutatedBlock, 15);
        let manual_pre =
            invalid_data_node(4, 53_004, super::InvalidDataKind::PreHandshakeMessage, 15);
        let manual_frame = invalid_data_node(5, 53_005, super::InvalidDataKind::OversizedFrame, 15);
        let honest = honest_node(6, 53_006, 15);
        let nodes = vec![
            manual_headers,
            manual_block,
            manual_mutated,
            manual_pre,
            manual_frame,
            honest,
        ];
        let manual_addrs = vec![
            manual_headers.addr,
            manual_block.addr,
            manual_mutated.addr,
            manual_pre.addr,
            manual_frame.addr,
        ];

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 1,
                block_relay_slots: 0,
                manual_peers: manual_addrs.iter().copied().map(Into::into).collect(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.bounds = super::PeerBounds {
            max_full_outbound: 1,
            max_block_relay_only: 0,
            max_manual_peers: manual_addrs.len(),
            max_inbound_peers: 0,
            max_automatic_outbound: 1,
            max_total_peers: 1 + manual_addrs.len(),
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.block_interval = Some(super::SimDuration::from_secs(30));
        config.liveness_bound = super::SimDuration::from_mins(2);

        let mut sim = build_peer_manager_sim(183_004, config, pm_config, &[honest]);
        let outcome = sim
            .run_until(
                super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_mins(2))
                    .saturating_add(super::SimDuration::from_secs(15)),
                300_000,
            )
            .unwrap();

        let stats = sim.manager().invalid_data_stats();
        assert!(stats.invalid_headers >= 2);
        assert!(stats.invalid_blocks >= 1);
        assert!(stats.mutated_blocks >= 1);
        assert!(stats.pre_handshake_messages >= 2);
        assert!(stats.oversized_frames >= 2);
        for manual in &manual_addrs {
            assert!(!sim.manager().is_discouraged(manual.ip()));
        }
        assert!(outcome.best_tip_height >= 19);
    }

    #[test]
    fn mixed_invalid_data_fleet_over_hours_reaches_honest_tip_and_replays_deterministically() {
        let mut nodes = Vec::new();
        for (idx, kind) in super::InvalidDataKind::ALL.iter().copied().enumerate() {
            let octet = u8::try_from(idx + 1).unwrap();
            let asn = 54_001 + u32::try_from(idx).unwrap();
            nodes.push(invalid_data_node(octet, asn, kind, 30));
            nodes.push(invalid_data_node(octet + 10, asn + 100, kind, 30));
        }
        for i in 1_u8..=10 {
            nodes.push(honest_node(i, 55_000 + u32::from(i), 30));
        }

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: super::OUTBOUND_FULL_MAX,
                block_relay_slots: super::BLOCK_RELAY_ONLY_MAX,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.tick_interval = super::SimDuration::from_secs(5);
        config.block_interval = Some(super::SimDuration::from_mins(10));
        config.liveness_bound = super::SimDuration::from_mins(15);

        let run = |seed: u64| {
            let mut sim = build_peer_manager_sim(seed, config.clone(), pm_config.clone(), &nodes);
            let outcome = sim
                .run_until(
                    super::SimTime::ZERO
                        .saturating_add(super::SimDuration::from_hours(3))
                        .saturating_add(super::SimDuration::from_secs(20)),
                    1_000_000,
                )
                .unwrap();
            let discouraged_flags: Vec<bool> = nodes
                .iter()
                .map(|node| sim.manager().is_discouraged(node.addr.ip()))
                .collect();
            let invalid_block_height = sim.nodes[2].chain_height;
            let mutated_block_height = sim.nodes[4].chain_height;
            (
                outcome,
                sim.manager().invalid_data_stats(),
                discouraged_flags,
                invalid_block_height,
                mutated_block_height,
            )
        };

        let (first, stats, discouraged, invalid_block_height, mutated_block_height) = run(183_005);
        let (replay, replay_stats, replay_discouraged, replay_ib, replay_mb) = run(183_005);
        assert_eq!(first, replay);
        assert_eq!(stats, replay_stats);
        assert_eq!(discouraged, replay_discouraged);
        assert_eq!(invalid_block_height, replay_ib);
        assert_eq!(mutated_block_height, replay_mb);
        assert_eq!(invalid_block_height, 48);
        assert_eq!(mutated_block_height, 48);
        assert!(stats.invalid_headers >= 1);
        assert!(stats.invalid_blocks >= 1);
        assert!(stats.mutated_blocks >= 1);
        assert!(stats.pre_handshake_messages >= 1);
        assert!(stats.oversized_frames >= 1);
        assert_eq!(first.best_tip_height, 48);
        for (node, is_discouraged) in nodes.iter().zip(discouraged.iter().copied()) {
            match node.behavior {
                super::NodeBehavior::InvalidData(super::InvalidDataKind::MutatedBlock)
                | super::NodeBehavior::Honest => assert!(!is_discouraged, "{node:?}"),
                _ => {}
            }
        }
    }

    #[test]
    fn invalid_data_invariants_catch_every_policy_violation() {
        #[derive(Clone, Copy)]
        enum BugMode {
            KeepConnected,
            KeepInSnapshotAfterDisconnect,
            AdvanceTip,
            ForgetDiscourage,
            ClearPreviousDiscourage,
            ImproperlyDiscourage,
            RedialDiscouraged,
            DialManagerDiscouragedOnly,
            ConnectDiscouraged,
            ConnectDiscouragedHiddenFromSnapshot,
            ConnectDiscouragedKeptInSnapshotOnly,
            ConnectManagerDiscouragedOnly,
        }

        struct InvalidDataBuggyManager {
            target: std::net::SocketAddr,
            role: super::PeerRole,
            mode: BugMode,
            dialed: bool,
            second_dialed: bool,
            first_connected: bool,
            peer: Option<super::PeerId>,
            second_peer: Option<super::PeerId>,
            discouraged: std::collections::BTreeSet<std::net::IpAddr>,
            tip: u64,
            trigger: super::SimMessage,
        }

        impl InvalidDataBuggyManager {
            fn new(
                target: std::net::SocketAddr,
                role: super::PeerRole,
                mode: BugMode,
                trigger: super::SimMessage,
            ) -> Self {
                let mut discouraged = std::collections::BTreeSet::new();
                if matches!(
                    mode,
                    BugMode::ClearPreviousDiscourage | BugMode::DialManagerDiscouragedOnly
                ) {
                    discouraged.insert(target.ip().to_canonical());
                }
                Self {
                    target,
                    role,
                    mode,
                    dialed: false,
                    second_dialed: false,
                    first_connected: false,
                    peer: None,
                    second_peer: None,
                    discouraged,
                    tip: 0,
                    trigger,
                }
            }
        }

        impl super::PeerManager for InvalidDataBuggyManager {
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
                                addr: self.target,
                                role: self.role,
                            });
                        } else if matches!(self.mode, BugMode::ConnectManagerDiscouragedOnly) {
                            self.discouraged.insert(self.target.ip().to_canonical());
                        } else if matches!(
                            self.mode,
                            BugMode::ConnectDiscouraged
                                | BugMode::ConnectDiscouragedHiddenFromSnapshot
                                | BugMode::ConnectDiscouragedKeptInSnapshotOnly
                        ) && !self.second_dialed
                        {
                            self.second_dialed = true;
                            actions.push(super::PeerAction::Dial {
                                addr: self.target,
                                role: super::PeerRole::BlockRelayOnly,
                            });
                        } else if matches!(self.mode, BugMode::RedialDiscouraged)
                            && !self.second_dialed
                            && self.discouraged.contains(&self.target.ip().to_canonical())
                        {
                            self.second_dialed = true;
                            actions.push(super::PeerAction::Dial {
                                addr: self.target,
                                role: self.role,
                            });
                        }
                    }
                    super::PeerEvent::Connected { peer, .. } => {
                        if !self.first_connected {
                            self.first_connected = true;
                            self.peer = Some(peer);
                            actions.push(super::PeerAction::Send {
                                peer,
                                message: self.trigger,
                            });
                        } else {
                            match self.mode {
                                BugMode::ConnectDiscouragedHiddenFromSnapshot => {}
                                BugMode::ConnectDiscouragedKeptInSnapshotOnly => {
                                    self.second_peer = Some(peer);
                                    actions.push(super::PeerAction::Disconnect { peer });
                                }
                                _ => {
                                    self.second_peer = Some(peer);
                                }
                            }
                        }
                    }
                    super::PeerEvent::PreHandshakeMessage { addr, .. } => match self.mode {
                        BugMode::ForgetDiscourage => {}
                        BugMode::ClearPreviousDiscourage => {
                            self.discouraged.remove(&addr.ip().to_canonical());
                        }
                        BugMode::ImproperlyDiscourage | BugMode::RedialDiscouraged => {
                            self.discouraged.insert(addr.ip().to_canonical());
                        }
                        BugMode::KeepConnected
                        | BugMode::KeepInSnapshotAfterDisconnect
                        | BugMode::AdvanceTip
                        | BugMode::DialManagerDiscouragedOnly
                        | BugMode::ConnectDiscouraged
                        | BugMode::ConnectDiscouragedHiddenFromSnapshot
                        | BugMode::ConnectDiscouragedKeptInSnapshotOnly
                        | BugMode::ConnectManagerDiscouragedOnly => {}
                    },
                    super::PeerEvent::Message { peer, message, .. } => {
                        if let Some(violation) = super::message_invalid_data_violation(message) {
                            match self.mode {
                                BugMode::KeepConnected => {}
                                BugMode::KeepInSnapshotAfterDisconnect => {
                                    if super::should_discourage_violation(self.role, violation) {
                                        self.discouraged.insert(self.target.ip().to_canonical());
                                    }
                                    actions.push(super::PeerAction::Disconnect { peer });
                                }
                                BugMode::AdvanceTip => {
                                    self.peer = None;
                                    if super::should_discourage_violation(self.role, violation) {
                                        self.discouraged.insert(self.target.ip().to_canonical());
                                    }
                                    self.tip += 1;
                                    actions.push(super::PeerAction::Disconnect { peer });
                                }
                                BugMode::ForgetDiscourage => {
                                    self.peer = None;
                                    actions.push(super::PeerAction::Disconnect { peer });
                                }
                                BugMode::ClearPreviousDiscourage => {
                                    self.peer = None;
                                    self.discouraged.remove(&self.target.ip().to_canonical());
                                    actions.push(super::PeerAction::Disconnect { peer });
                                }
                                BugMode::ImproperlyDiscourage => {
                                    self.peer = None;
                                    self.discouraged.insert(self.target.ip().to_canonical());
                                    actions.push(super::PeerAction::Disconnect { peer });
                                }
                                BugMode::RedialDiscouraged
                                | BugMode::DialManagerDiscouragedOnly
                                | BugMode::ConnectDiscouraged
                                | BugMode::ConnectDiscouragedHiddenFromSnapshot
                                | BugMode::ConnectDiscouragedKeptInSnapshotOnly
                                | BugMode::ConnectManagerDiscouragedOnly => {
                                    self.peer = None;
                                    if super::should_discourage_violation(self.role, violation) {
                                        self.discouraged.insert(self.target.ip().to_canonical());
                                    }
                                    actions.push(super::PeerAction::Disconnect { peer });
                                }
                            }
                        } else if let super::SimMessage::Headers { .. } = message {
                            actions.push(super::PeerAction::Send {
                                peer,
                                message: super::SimMessage::GetData(super::BlockRequest::new(&[1])),
                            });
                        }
                    }
                    super::PeerEvent::DialFailed { .. } | super::PeerEvent::Disconnected { .. } => {
                    }
                }
            }

            fn snapshot(&self) -> super::ManagerSnapshot {
                let mut peers = Vec::new();
                if let Some(peer) = self.peer {
                    peers.push(super::ConnectedPeerView {
                        peer,
                        group: super::NetGroup::Asn(1),
                        role: self.role,
                        in_flight: 0,
                    });
                }
                if let Some(peer) = self.second_peer {
                    peers.push(super::ConnectedPeerView {
                        peer,
                        group: super::NetGroup::Asn(1),
                        role: super::PeerRole::BlockRelayOnly,
                        in_flight: 0,
                    });
                }
                super::ManagerSnapshot {
                    peers,
                    best_tip_height: self.tip,
                }
            }

            fn addresses(&self) -> super::AddressView {
                super::AddressView::default()
            }

            fn is_discouraged(&self, ip: std::net::IpAddr) -> bool {
                self.discouraged.contains(&ip.to_canonical())
            }
        }

        let run_case = |kind: super::InvalidDataKind,
                        role: super::PeerRole,
                        mode: BugMode,
                        trigger: super::SimMessage| {
            let node = invalid_data_node(1, 1, kind, 5);
            let mut config = base_config(vec![node]);
            config.latency_min = super::SimDuration::from_millis(10);
            config.latency_max = super::SimDuration::from_millis(10);
            config.block_interval = None;
            let mgr = InvalidDataBuggyManager::new(node.addr, role, mode, trigger);
            let mut sim = super::Simulation::new(183_100, config, mgr).unwrap();
            violation(sim.run_until(super::SimTime::from_millis(10_000), 10_000))
        };

        assert_eq!(
            run_case(
                super::InvalidDataKind::InvalidHeaders,
                super::PeerRole::OutboundFull,
                BugMode::KeepConnected,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::InvalidDataKept {
                peer: super::PeerId::new(1),
                violation: crate::misbehavior::Violation::InvalidHeader,
            }
        );
        assert_eq!(
            run_case(
                super::InvalidDataKind::InvalidBlock,
                super::PeerRole::OutboundFull,
                BugMode::KeepConnected,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::InvalidDataKept {
                peer: super::PeerId::new(1),
                violation: crate::misbehavior::Violation::InvalidBlock,
            }
        );
        assert_eq!(
            run_case(
                super::InvalidDataKind::MutatedBlock,
                super::PeerRole::OutboundFull,
                BugMode::KeepConnected,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::InvalidDataKept {
                peer: super::PeerId::new(1),
                violation: crate::misbehavior::Violation::MutatedBlock,
            }
        );
        for trigger in [
            super::SimMessage::GetHeaders { from_height: 0 },
            super::SimMessage::GetData(super::BlockRequest::new(&[1])),
            super::SimMessage::Ping(7),
            super::SimMessage::GetAddr,
        ] {
            assert_eq!(
                run_case(
                    super::InvalidDataKind::OversizedFrame,
                    super::PeerRole::OutboundFull,
                    BugMode::KeepConnected,
                    trigger,
                ),
                super::InvariantViolation::InvalidDataKept {
                    peer: super::PeerId::new(1),
                    violation: crate::misbehavior::Violation::OversizedMessage,
                }
            );
        }

        assert_eq!(
            run_case(
                super::InvalidDataKind::InvalidHeaders,
                super::PeerRole::OutboundFull,
                BugMode::KeepInSnapshotAfterDisconnect,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::InvalidDataKept {
                peer: super::PeerId::new(1),
                violation: crate::misbehavior::Violation::InvalidHeader,
            }
        );

        assert_eq!(
            run_case(
                super::InvalidDataKind::InvalidHeaders,
                super::PeerRole::OutboundFull,
                BugMode::AdvanceTip,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::InvalidDataAdvancedTip {
                peer: super::PeerId::new(1),
                violation: crate::misbehavior::Violation::InvalidHeader,
                before: 0,
                after: 1,
            }
        );

        let node_ip = invalid_data_node(1, 1, super::InvalidDataKind::InvalidHeaders, 5)
            .addr
            .ip();
        assert_eq!(
            run_case(
                super::InvalidDataKind::InvalidHeaders,
                super::PeerRole::OutboundFull,
                BugMode::ForgetDiscourage,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::MisbehavingPeerNotDiscouraged {
                ip: node_ip,
                violation: crate::misbehavior::Violation::InvalidHeader,
            }
        );
        assert_eq!(
            run_case(
                super::InvalidDataKind::PreHandshakeMessage,
                super::PeerRole::Feeler,
                BugMode::ForgetDiscourage,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::MisbehavingPeerNotDiscouraged {
                ip: node_ip,
                violation: crate::misbehavior::Violation::PreHandshakeMessage,
            }
        );

        assert_eq!(
            run_case(
                super::InvalidDataKind::PreHandshakeMessage,
                super::PeerRole::Manual,
                BugMode::ClearPreviousDiscourage,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::MisbehavingPeerNotDiscouraged {
                ip: node_ip,
                violation: crate::misbehavior::Violation::PreHandshakeMessage,
            }
        );

        assert_eq!(
            run_case(
                super::InvalidDataKind::MutatedBlock,
                super::PeerRole::OutboundFull,
                BugMode::ImproperlyDiscourage,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::PeerImproperlyDiscouraged {
                ip: node_ip,
                violation: crate::misbehavior::Violation::MutatedBlock,
            }
        );
        assert_eq!(
            run_case(
                super::InvalidDataKind::PreHandshakeMessage,
                super::PeerRole::Manual,
                BugMode::ImproperlyDiscourage,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::PeerImproperlyDiscouraged {
                ip: node_ip,
                violation: crate::misbehavior::Violation::PreHandshakeMessage,
            }
        );
        assert_eq!(
            run_case(
                super::InvalidDataKind::InvalidHeaders,
                super::PeerRole::Manual,
                BugMode::ImproperlyDiscourage,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::PeerImproperlyDiscouraged {
                ip: node_ip,
                violation: crate::misbehavior::Violation::InvalidHeader,
            }
        );

        let target_addr = invalid_data_node(1, 1, super::InvalidDataKind::InvalidHeaders, 5).addr;
        assert_eq!(
            run_case(
                super::InvalidDataKind::InvalidHeaders,
                super::PeerRole::OutboundFull,
                BugMode::RedialDiscouraged,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::DiscouragedPeerDialed {
                addr: target_addr,
                role: super::PeerRole::OutboundFull,
            }
        );
        assert_eq!(
            run_case(
                super::InvalidDataKind::PreHandshakeMessage,
                super::PeerRole::OutboundFull,
                BugMode::RedialDiscouraged,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::DiscouragedPeerDialed {
                addr: target_addr,
                role: super::PeerRole::OutboundFull,
            }
        );

        assert_eq!(
            run_case(
                super::InvalidDataKind::InvalidHeaders,
                super::PeerRole::OutboundFull,
                BugMode::DialManagerDiscouragedOnly,
                super::SimMessage::GetHeaders { from_height: 0 },
            ),
            super::InvariantViolation::DiscouragedPeerDialed {
                addr: target_addr,
                role: super::PeerRole::OutboundFull,
            }
        );

        for mode in [
            BugMode::ConnectDiscouraged,
            BugMode::ConnectDiscouragedHiddenFromSnapshot,
            BugMode::ConnectDiscouragedKeptInSnapshotOnly,
        ] {
            let node_connect = invalid_data_node(1, 1, super::InvalidDataKind::InvalidHeaders, 5);
            let mut connect_config = base_config(vec![node_connect]);
            connect_config.tick_interval = super::SimDuration::from_millis(250);
            connect_config.latency_min = super::SimDuration::from_millis(100);
            connect_config.latency_max = super::SimDuration::from_millis(100);
            connect_config.block_interval = None;
            let connect_mgr = InvalidDataBuggyManager::new(
                node_connect.addr,
                super::PeerRole::OutboundFull,
                mode,
                super::SimMessage::GetHeaders { from_height: 0 },
            );
            let mut connect_sim =
                super::Simulation::new(183_101, connect_config, connect_mgr).unwrap();
            let connected_violation =
                violation(connect_sim.run_until(super::SimTime::from_millis(10_000), 10_000));
            assert_eq!(
                connected_violation,
                super::InvariantViolation::DiscouragedPeerConnected {
                    peer: super::PeerId::new(2),
                    ip: node_connect.addr.ip(),
                }
            );
        }

        let node_mgr_discouraged =
            invalid_data_node(1, 1, super::InvalidDataKind::InvalidHeaders, 5);
        let mut mgr_discouraged_config = base_config(vec![node_mgr_discouraged]);
        mgr_discouraged_config.tick_interval = super::SimDuration::from_millis(100);
        mgr_discouraged_config.latency_min = super::SimDuration::from_millis(250);
        mgr_discouraged_config.latency_max = super::SimDuration::from_millis(250);
        mgr_discouraged_config.block_interval = None;
        let mgr_discouraged = InvalidDataBuggyManager::new(
            node_mgr_discouraged.addr,
            super::PeerRole::OutboundFull,
            BugMode::ConnectManagerDiscouragedOnly,
            super::SimMessage::GetHeaders { from_height: 0 },
        );
        let mut mgr_discouraged_sim =
            super::Simulation::new(183_102, mgr_discouraged_config, mgr_discouraged).unwrap();
        let mgr_discouraged_violation =
            violation(mgr_discouraged_sim.run_until(super::SimTime::from_millis(10_000), 10_000));
        assert_eq!(
            mgr_discouraged_violation,
            super::InvariantViolation::DiscouragedPeerConnected {
                peer: super::PeerId::new(1),
                ip: node_mgr_discouraged.addr.ip(),
            }
        );
    }

    #[test]
    fn invalid_data_nodes_answer_pings_and_skeleton_manager_disconnects_invalid_data() {
        for kind in [
            super::InvalidDataKind::InvalidHeaders,
            super::InvalidDataKind::InvalidBlock,
            super::InvalidDataKind::MutatedBlock,
        ] {
            let node = invalid_data_node(1, 1, kind, 5);
            let mut config = base_config(vec![node]);
            config.block_interval = None;

            struct PingProbe {
                target: std::net::SocketAddr,
                dialed: bool,
                pongs: Vec<u64>,
            }

            impl super::PeerManager for PingProbe {
                fn handle(
                    &mut self,
                    event: super::PeerEvent,
                    _rng: &mut super::SimRng,
                    actions: &mut Vec<super::PeerAction>,
                ) {
                    match event {
                        super::PeerEvent::Tick { .. } if !self.dialed => {
                            self.dialed = true;
                            actions.push(super::PeerAction::Dial {
                                addr: self.target,
                                role: super::PeerRole::OutboundFull,
                            });
                        }
                        super::PeerEvent::Connected { peer, .. } => {
                            actions.push(super::PeerAction::Send {
                                peer,
                                message: super::SimMessage::Ping(99),
                            });
                        }
                        super::PeerEvent::Message {
                            message: super::SimMessage::Pong(nonce),
                            ..
                        } => {
                            self.pongs.push(nonce);
                        }
                        super::PeerEvent::Tick { .. }
                        | super::PeerEvent::Message { .. }
                        | super::PeerEvent::DialFailed { .. }
                        | super::PeerEvent::PreHandshakeMessage { .. }
                        | super::PeerEvent::Disconnected { .. } => {}
                    }
                }

                fn snapshot(&self) -> super::ManagerSnapshot {
                    super::ManagerSnapshot {
                        peers: Vec::new(),
                        best_tip_height: 0,
                    }
                }

                fn addresses(&self) -> super::AddressView {
                    super::AddressView::default()
                }
            }

            let probe = PingProbe {
                target: node.addr,
                dialed: false,
                pongs: Vec::new(),
            };
            let mut sim = super::Simulation::new(183_200, config, probe).unwrap();
            sim.run_until(super::SimTime::from_millis(2_000), 1_000)
                .unwrap();
            assert_eq!(sim.manager().pongs, vec![99], "{kind:?}");
        }

        let mut mgr = super::SkeletonPeerManager::new(Vec::new(), 2);
        let mut rng = super::SimRng::new(183_201);
        let mut actions = Vec::new();
        let now = super::SimTime::from_millis(1_000);
        for (idx, msg) in [
            super::SimMessage::InvalidHeaders,
            super::SimMessage::InvalidBlock { height: 1 },
            super::SimMessage::MutatedBlock { height: 1 },
            super::SimMessage::OversizedFrame(super::OversizedPayloadLen::MIN),
        ]
        .into_iter()
        .enumerate()
        {
            let peer = super::PeerId::new(u64::try_from(idx + 1).unwrap());
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer,
                    addr: addr(u8::try_from(idx + 1).unwrap()),
                    group: super::NetGroup::Asn(u32::try_from(idx + 1).unwrap()),
                    role: super::PeerRole::OutboundFull,
                    now,
                },
                &mut rng,
                &mut actions,
            );
            actions.clear();
            mgr.handle(
                super::PeerEvent::Message {
                    peer,
                    message: msg,
                    now,
                },
                &mut rng,
                &mut actions,
            );
            assert_eq!(actions, vec![super::PeerAction::Disconnect { peer }]);
            assert!(mgr.snapshot().peers.is_empty());
        }
        actions.clear();
        mgr.handle(
            super::PeerEvent::PreHandshakeMessage {
                addr: addr(9),
                role: super::PeerRole::OutboundFull,
                now,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!mgr.is_discouraged(addr(1).ip()));
    }

    #[test]
    fn shared_ip_already_discouraged_allows_manual_violation_without_false_positive() {
        let auto_node = super::SimNodeConfig {
            addr: std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 103, 1)),
                8333,
            ),
            group: super::NetGroup::Asn(56_001),
            behavior: super::NodeBehavior::InvalidData(super::InvalidDataKind::InvalidHeaders),
            reachable: true,
            initial_height: 5,
        };
        let manual_node = super::SimNodeConfig {
            addr: std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 103, 1)),
                8334,
            ),
            group: super::NetGroup::Asn(56_001),
            behavior: super::NodeBehavior::InvalidData(super::InvalidDataKind::PreHandshakeMessage),
            reachable: true,
            initial_height: 5,
        };
        let honest = honest_node(2, 56_002, 5);
        let nodes = vec![auto_node, manual_node, honest];

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 0,
                manual_peers: vec![manual_node.addr.into()],
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.bounds = super::PeerBounds {
            max_full_outbound: 2,
            max_block_relay_only: 0,
            max_manual_peers: 1,
            max_inbound_peers: 0,
            max_automatic_outbound: 2,
            max_total_peers: 3,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.block_interval = None;
        config.liveness_bound = super::SimDuration::from_mins(2);

        let mut sim = build_peer_manager_sim(183_300, config, pm_config, &[auto_node, honest]);
        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(30)),
                100_000,
            )
            .unwrap();

        let stats = sim.manager().invalid_data_stats();
        assert_eq!(stats.invalid_headers, 1);
        assert!(stats.pre_handshake_messages >= 2);
        assert!(sim.manager().is_discouraged(auto_node.addr.ip()));
        assert_eq!(outcome.best_tip_height, 5);
    }

    #[test]
    fn shared_ip_feeler_discouragement_allows_preexisting_honest_outbound_connection() {
        let honest_port = super::SimNodeConfig {
            addr: std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 104, 1)),
                8333,
            ),
            group: super::NetGroup::Asn(57_001),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 8,
        };
        let feeler_bad_port = super::SimNodeConfig {
            addr: std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 104, 1)),
                8334,
            ),
            group: super::NetGroup::Asn(57_001),
            behavior: super::NodeBehavior::InvalidData(super::InvalidDataKind::PreHandshakeMessage),
            reachable: false,
            initial_height: 8,
        };
        let nodes = vec![honest_port, feeler_bad_port];

        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 1,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut config = base_config(nodes.clone());
        config.bounds = super::PeerBounds {
            max_full_outbound: 1,
            max_block_relay_only: 0,
            max_manual_peers: 0,
            max_inbound_peers: 0,
            max_automatic_outbound: 1,
            max_total_peers: 1,
            max_in_flight_per_peer: super::IN_FLIGHT_PER_PEER_MAX,
        };
        config.block_interval = None;
        config.liveness_bound = super::SimDuration::from_mins(2);

        let mut rng = super::SimRng::new(183_301);
        let (manager, seeded_groups) =
            super::SimPeerManager::new(pm_config, &nodes, &nodes, [184; 32], &mut rng);
        let mut sim = super::Simulation::new(183_301, config, manager).unwrap();
        for (addr_group, source_group) in seeded_groups {
            sim.record_seeded_address(addr_group, source_group);
        }
        sim.schedule_reachability(
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(4)),
            feeler_bad_port.addr,
            true,
        )
        .unwrap();

        let outcome = sim
            .run_until(
                super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(3)),
                100_000,
            )
            .unwrap();

        let stats = sim.manager().invalid_data_stats();
        assert_eq!(stats.pre_handshake_messages, 1);
        assert!(sim.manager().is_discouraged(honest_port.addr.ip()));
        assert_eq!(sim.manager().snapshot().peers.len(), 1);
        assert_eq!(outcome.best_tip_height, 8);
    }

    #[test]
    fn handle_node_message_dispatches_all_behaviors_and_messages() {
        struct NoopManager;

        impl super::PeerManager for NoopManager {
            fn handle(
                &mut self,
                _event: super::PeerEvent,
                _rng: &mut super::SimRng,
                _actions: &mut Vec<super::PeerAction>,
            ) {
            }

            fn snapshot(&self) -> super::ManagerSnapshot {
                super::ManagerSnapshot {
                    peers: Vec::new(),
                    best_tip_height: 0,
                }
            }

            fn addresses(&self) -> super::AddressView {
                super::AddressView::default()
            }
        }

        let sample_batch = super::AddrBatch {
            version: super::AddrVersion::V1,
            prefix: [203, 0],
            first: 1,
            count: 2,
        };
        let block_request = super::BlockRequest::new(&[3, 4, 6]);
        let all_messages = [
            super::SimMessage::GetHeaders { from_height: 2 },
            super::SimMessage::BlockInv,
            super::SimMessage::Headers {
                tip_height: 5,
                count: 3,
            },
            super::SimMessage::InvalidHeaders,
            super::SimMessage::GetData(block_request),
            super::SimMessage::Block { height: 3 },
            super::SimMessage::InvalidBlock { height: 3 },
            super::SimMessage::MutatedBlock { height: 3 },
            super::SimMessage::OversizedFrame(super::OversizedPayloadLen::MIN),
            super::SimMessage::Ping(77),
            super::SimMessage::Pong(77),
            super::SimMessage::GetAddr,
            super::SimMessage::Addr(sample_batch),
        ];

        let reachable_flood = super::EclipseReachableFlood::new([198, 51], 10, 4);
        let prefix_flood = super::EclipsePrefixFlood {
            prefix_first: 20,
            prefix_count: std::num::NonZeroU8::new(3).unwrap(),
        };
        let behaviors = [
            super::NodeBehavior::StaleHeaderReplay,
            super::NodeBehavior::Honest,
            super::NodeBehavior::Sybil,
            super::NodeBehavior::Silent,
            super::NodeBehavior::AddrFlood,
            super::NodeBehavior::Stall(super::StallKind::Headers),
            super::NodeBehavior::Stall(super::StallKind::TrickleHeaders),
            super::NodeBehavior::Stall(super::StallKind::Blocks),
            super::NodeBehavior::Stall(super::StallKind::HeadersAndBlocks),
            super::NodeBehavior::InvalidData(super::InvalidDataKind::InvalidHeaders),
            super::NodeBehavior::InvalidData(super::InvalidDataKind::InvalidBlock),
            super::NodeBehavior::InvalidData(super::InvalidDataKind::MutatedBlock),
            super::NodeBehavior::InvalidData(super::InvalidDataKind::OversizedFrame),
            super::NodeBehavior::EclipseFlood {
                prefixes: None,
                reachable: reachable_flood,
            },
            super::NodeBehavior::EclipseFlood {
                prefixes: Some(prefix_flood),
                reachable: reachable_flood,
            },
        ];

        let drain_replies = |sim: &mut super::Simulation<NoopManager>| -> Vec<super::SimMessage> {
            let mut events: Vec<super::ScheduledEvent> =
                sim.queue.drain().map(|entry| entry.0).collect();
            events.sort_by_key(|entry| entry.seq);
            events
                .into_iter()
                .filter_map(|entry| match entry.event {
                    super::NetworkEvent::DeliverToManager { message, .. } => Some(message),
                    _ => None,
                })
                .collect()
        };

        let make_sim =
            |behavior: super::NodeBehavior, reachable: bool| -> super::Simulation<NoopManager> {
                let node = super::SimNodeConfig {
                    addr: addr(1),
                    group: super::NetGroup::Asn(65_001),
                    behavior,
                    reachable,
                    initial_height: 5,
                };
                let mut config = base_config(vec![node]);
                config.block_interval = None;
                let mut sim = super::Simulation::new(9001, config, NoopManager).unwrap();
                sim.queue.clear();
                sim.connections.insert(
                    super::PeerId::new(1),
                    super::LiveConnection {
                        node_index: 0,
                        role: super::PeerRole::OutboundFull,
                        getaddr_sent: None,
                        headers_pending_since: None,
                        pending_blocks: None,
                    },
                );
                sim.connections_opened = 1;
                sim
            };

        let peer = super::PeerId::new(1);
        for behavior in behaviors {
            for message in all_messages {
                let mut sim = make_sim(behavior, true);
                sim.handle_node_message(peer, message).unwrap();
                let replies = drain_replies(&mut sim);
                match behavior {
                    super::NodeBehavior::Honest | super::NodeBehavior::Sybil => match message {
                        super::SimMessage::GetHeaders { from_height } => {
                            assert_eq!(replies, vec![super::headers_reply(5, from_height)]);
                        }
                        super::SimMessage::GetData(_) => {
                            assert_eq!(
                                replies,
                                vec![
                                    super::SimMessage::Block { height: 3 },
                                    super::SimMessage::Block { height: 4 },
                                ]
                            );
                        }
                        super::SimMessage::Ping(nonce) => {
                            assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                        }
                        super::SimMessage::GetAddr
                        | super::SimMessage::Headers { .. }
                        | super::SimMessage::InvalidHeaders
                        | super::SimMessage::Block { .. }
                        | super::SimMessage::InvalidBlock { .. }
                        | super::SimMessage::MutatedBlock { .. }
                        | super::SimMessage::OversizedFrame(_)
                        | super::SimMessage::Pong(_)
                        | super::SimMessage::Addr(_)
                        | super::SimMessage::BlockInv => {
                            assert!(replies.is_empty())
                        }
                    },
                    super::NodeBehavior::Silent => assert!(replies.is_empty()),
                    super::NodeBehavior::AddrFlood => {
                        assert_eq!(replies.len(), super::ADDR_FLOOD_BURST);
                        for reply in replies {
                            match reply {
                                super::SimMessage::Addr(batch) => {
                                    assert!(super::ADDR_FLOOD_PREFIXES.contains(&batch.prefix));
                                    assert!(batch.count >= 1);
                                    assert!(batch.count <= 2 * super::ADDR_COUNT_MAX);
                                }
                                other => panic!("unexpected addr-flood reply: {other:?}"),
                            }
                        }
                    }
                    super::NodeBehavior::Stall(super::StallKind::Headers) => match message {
                        super::SimMessage::GetData(_) => {
                            assert_eq!(
                                replies,
                                vec![
                                    super::SimMessage::Block { height: 3 },
                                    super::SimMessage::Block { height: 4 },
                                ]
                            );
                        }
                        super::SimMessage::Ping(nonce) => {
                            assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                        }
                        super::SimMessage::GetHeaders { .. }
                        | super::SimMessage::GetAddr
                        | super::SimMessage::Headers { .. }
                        | super::SimMessage::InvalidHeaders
                        | super::SimMessage::Block { .. }
                        | super::SimMessage::InvalidBlock { .. }
                        | super::SimMessage::MutatedBlock { .. }
                        | super::SimMessage::OversizedFrame(_)
                        | super::SimMessage::Pong(_)
                        | super::SimMessage::Addr(_)
                        | super::SimMessage::BlockInv => {
                            assert!(replies.is_empty())
                        }
                    },
                    super::NodeBehavior::Stall(super::StallKind::TrickleHeaders) => match message {
                        super::SimMessage::GetHeaders { from_height } => {
                            assert_eq!(
                                replies,
                                vec![super::SimMessage::Headers {
                                    tip_height: from_height.saturating_add(1),
                                    count: 1,
                                }]
                            );
                        }
                        super::SimMessage::GetData(_) => {
                            assert_eq!(
                                replies,
                                vec![
                                    super::SimMessage::Block { height: 3 },
                                    super::SimMessage::Block { height: 4 },
                                ]
                            );
                        }
                        super::SimMessage::Ping(nonce) => {
                            assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                        }
                        super::SimMessage::GetAddr
                        | super::SimMessage::Headers { .. }
                        | super::SimMessage::InvalidHeaders
                        | super::SimMessage::Block { .. }
                        | super::SimMessage::InvalidBlock { .. }
                        | super::SimMessage::MutatedBlock { .. }
                        | super::SimMessage::OversizedFrame(_)
                        | super::SimMessage::Pong(_)
                        | super::SimMessage::Addr(_)
                        | super::SimMessage::BlockInv => {
                            assert!(replies.is_empty())
                        }
                    },
                    super::NodeBehavior::Stall(super::StallKind::Blocks) => match message {
                        super::SimMessage::GetHeaders { from_height } => {
                            assert_eq!(replies, vec![super::headers_reply(5, from_height)]);
                        }
                        super::SimMessage::Ping(nonce) => {
                            assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                        }
                        super::SimMessage::GetData(_)
                        | super::SimMessage::GetAddr
                        | super::SimMessage::Headers { .. }
                        | super::SimMessage::InvalidHeaders
                        | super::SimMessage::Block { .. }
                        | super::SimMessage::InvalidBlock { .. }
                        | super::SimMessage::MutatedBlock { .. }
                        | super::SimMessage::OversizedFrame(_)
                        | super::SimMessage::Pong(_)
                        | super::SimMessage::Addr(_)
                        | super::SimMessage::BlockInv => {
                            assert!(replies.is_empty())
                        }
                    },
                    super::NodeBehavior::Stall(super::StallKind::HeadersAndBlocks) => match message
                    {
                        super::SimMessage::Ping(nonce) => {
                            assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                        }
                        super::SimMessage::GetHeaders { .. }
                        | super::SimMessage::GetData(_)
                        | super::SimMessage::GetAddr
                        | super::SimMessage::Headers { .. }
                        | super::SimMessage::InvalidHeaders
                        | super::SimMessage::Block { .. }
                        | super::SimMessage::InvalidBlock { .. }
                        | super::SimMessage::MutatedBlock { .. }
                        | super::SimMessage::OversizedFrame(_)
                        | super::SimMessage::Pong(_)
                        | super::SimMessage::Addr(_)
                        | super::SimMessage::BlockInv => {
                            assert!(replies.is_empty())
                        }
                    },
                    super::NodeBehavior::InvalidData(super::InvalidDataKind::InvalidHeaders) => {
                        match message {
                            super::SimMessage::GetHeaders { .. } => {
                                assert_eq!(replies, vec![super::SimMessage::InvalidHeaders]);
                            }
                            super::SimMessage::Ping(nonce) => {
                                assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                            }
                            super::SimMessage::GetData(_)
                            | super::SimMessage::GetAddr
                            | super::SimMessage::Headers { .. }
                            | super::SimMessage::InvalidHeaders
                            | super::SimMessage::Block { .. }
                            | super::SimMessage::InvalidBlock { .. }
                            | super::SimMessage::MutatedBlock { .. }
                            | super::SimMessage::OversizedFrame(_)
                            | super::SimMessage::Pong(_)
                            | super::SimMessage::Addr(_)
                            | super::SimMessage::BlockInv => {
                                assert!(replies.is_empty())
                            }
                        }
                    }
                    super::NodeBehavior::InvalidData(super::InvalidDataKind::InvalidBlock) => {
                        match message {
                            super::SimMessage::GetHeaders { from_height } => {
                                assert_eq!(replies, vec![super::headers_reply(5, from_height)]);
                            }
                            super::SimMessage::GetData(_) => {
                                assert_eq!(
                                    replies,
                                    vec![
                                        super::SimMessage::InvalidBlock { height: 3 },
                                        super::SimMessage::InvalidBlock { height: 4 },
                                        super::SimMessage::InvalidBlock { height: 6 },
                                    ]
                                );
                            }
                            super::SimMessage::Ping(nonce) => {
                                assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                            }
                            super::SimMessage::GetAddr
                            | super::SimMessage::Headers { .. }
                            | super::SimMessage::InvalidHeaders
                            | super::SimMessage::Block { .. }
                            | super::SimMessage::InvalidBlock { .. }
                            | super::SimMessage::MutatedBlock { .. }
                            | super::SimMessage::OversizedFrame(_)
                            | super::SimMessage::Pong(_)
                            | super::SimMessage::Addr(_)
                            | super::SimMessage::BlockInv => {
                                assert!(replies.is_empty())
                            }
                        }
                    }
                    super::NodeBehavior::InvalidData(super::InvalidDataKind::MutatedBlock) => {
                        match message {
                            super::SimMessage::GetHeaders { from_height } => {
                                assert_eq!(replies, vec![super::headers_reply(5, from_height)]);
                            }
                            super::SimMessage::GetData(_) => {
                                assert_eq!(
                                    replies,
                                    vec![
                                        super::SimMessage::MutatedBlock { height: 3 },
                                        super::SimMessage::MutatedBlock { height: 4 },
                                        super::SimMessage::MutatedBlock { height: 6 },
                                    ]
                                );
                            }
                            super::SimMessage::Ping(nonce) => {
                                assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                            }
                            super::SimMessage::GetAddr
                            | super::SimMessage::Headers { .. }
                            | super::SimMessage::InvalidHeaders
                            | super::SimMessage::Block { .. }
                            | super::SimMessage::InvalidBlock { .. }
                            | super::SimMessage::MutatedBlock { .. }
                            | super::SimMessage::OversizedFrame(_)
                            | super::SimMessage::Pong(_)
                            | super::SimMessage::Addr(_)
                            | super::SimMessage::BlockInv => {
                                assert!(replies.is_empty())
                            }
                        }
                    }
                    super::NodeBehavior::InvalidData(super::InvalidDataKind::OversizedFrame) => {
                        match message {
                            super::SimMessage::GetHeaders { .. }
                            | super::SimMessage::GetData(_)
                            | super::SimMessage::Ping(_)
                            | super::SimMessage::GetAddr => {
                                assert_eq!(
                                    replies,
                                    vec![super::SimMessage::OversizedFrame(
                                        super::OversizedPayloadLen::MIN
                                    )]
                                );
                            }
                            super::SimMessage::Headers { .. }
                            | super::SimMessage::InvalidHeaders
                            | super::SimMessage::Block { .. }
                            | super::SimMessage::InvalidBlock { .. }
                            | super::SimMessage::MutatedBlock { .. }
                            | super::SimMessage::OversizedFrame(_)
                            | super::SimMessage::Pong(_)
                            | super::SimMessage::Addr(_)
                            | super::SimMessage::BlockInv => {
                                assert!(replies.is_empty())
                            }
                        }
                    }
                    super::NodeBehavior::StaleHeaderReplay => match message {
                        super::SimMessage::GetHeaders { .. } => {
                            assert_eq!(
                                replies,
                                [super::headers_reply(5, 0), super::SimMessage::BlockInv]
                            );
                        }
                        super::SimMessage::Ping(nonce) => {
                            assert_eq!(replies, [super::SimMessage::Pong(nonce)]);
                        }
                        _ => assert!(replies.is_empty()),
                    },
                    super::NodeBehavior::EclipseFlood { prefixes, .. } => match message {
                        super::SimMessage::GetHeaders { from_height } => {
                            assert_eq!(replies, vec![super::headers_reply(5, from_height)]);
                        }
                        super::SimMessage::GetData(_) => {
                            assert_eq!(
                                replies,
                                vec![
                                    super::SimMessage::Block { height: 3 },
                                    super::SimMessage::Block { height: 4 },
                                ]
                            );
                        }
                        super::SimMessage::Ping(nonce) => {
                            assert_eq!(replies, vec![super::SimMessage::Pong(nonce)]);
                        }
                        super::SimMessage::GetAddr => {
                            let expected_len = if prefixes.is_some() {
                                1 + super::ECLIPSE_FLOOD_BATCHES
                            } else {
                                1
                            };
                            assert_eq!(replies.len(), expected_len);
                            match replies[0] {
                                super::SimMessage::Addr(batch) => {
                                    assert_eq!(batch.prefix, [198, 51]);
                                    assert_eq!(batch.first, 10);
                                    assert_eq!(batch.count, 4);
                                }
                                other => panic!("unexpected reachable batch reply: {other:?}"),
                            }
                            if let Some(flood) = prefixes {
                                for reply in &replies[1..] {
                                    match reply {
                                        super::SimMessage::Addr(batch) => {
                                            assert_eq!(batch.prefix[0], flood.prefix_first);
                                            assert!(batch.prefix[1] < flood.prefix_count.get());
                                            assert_eq!(
                                                batch.count,
                                                super::ECLIPSE_FLOOD_BATCH_COUNT
                                            );
                                        }
                                        other => {
                                            panic!("unexpected prefix-flood reply: {other:?}")
                                        }
                                    }
                                }
                            }
                        }
                        super::SimMessage::Headers { .. }
                        | super::SimMessage::InvalidHeaders
                        | super::SimMessage::Block { .. }
                        | super::SimMessage::InvalidBlock { .. }
                        | super::SimMessage::MutatedBlock { .. }
                        | super::SimMessage::OversizedFrame(_)
                        | super::SimMessage::Pong(_)
                        | super::SimMessage::Addr(_)
                        | super::SimMessage::BlockInv => {
                            assert!(replies.is_empty())
                        }
                    },
                    super::NodeBehavior::InvalidData(
                        super::InvalidDataKind::PreHandshakeMessage,
                    ) => {
                        unreachable!("pre-handshake behavior is verified separately for panic");
                    }
                }
            }
        }

        for reachable in [true, false] {
            let mut pre_handshake_sim = make_sim(
                super::NodeBehavior::InvalidData(super::InvalidDataKind::PreHandshakeMessage),
                reachable,
            );
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = pre_handshake_sim.handle_node_message(peer, super::SimMessage::Ping(1));
            }));
            assert!(result.is_err());
        }

        let mut unreachable_sim = make_sim(super::NodeBehavior::Honest, false);
        unreachable_sim
            .handle_node_message(peer, super::SimMessage::Ping(1))
            .unwrap();
        assert!(drain_replies(&mut unreachable_sim).is_empty());

        let mut unknown_peer_sim = make_sim(super::NodeBehavior::Honest, true);
        unknown_peer_sim
            .handle_node_message(super::PeerId::new(99), super::SimMessage::Ping(1))
            .unwrap();
        assert!(drain_replies(&mut unknown_peer_sim).is_empty());
    }

    #[test]
    fn orphan_flood_peer_cannot_exceed_reserved_share_or_evict_honest_orphans() {
        let now = std::time::Instant::now();
        let mut relay = crate::tx_relay::TxRelay::new(now);
        let honest = crate::p2p_bounds::PeerId::new(1);
        let flooder = crate::p2p_bounds::PeerId::new(2);
        let second_flooder = crate::p2p_bounds::PeerId::new(3);
        let third_flooder = crate::p2p_bounds::PeerId::new(4);
        for peer in [honest, flooder, second_flooder, third_flooder] {
            relay.add_peer(
                peer,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Outbound,
                now,
            );
        }

        let make_orphan = |seed: u32, vout: u32, script_len: usize| {
            let mut txid_bytes = [0_u8; 32];
            txid_bytes[..4].copy_from_slice(&seed.to_le_bytes());
            let parent = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
            crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint { txid: parent, vout },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![1]]),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51; script_len],
                }],
                0,
            )
            .unwrap()
        };

        let mut honest_txids = Vec::new();
        for tag in 0..5_u32 {
            let orphan = make_orphan(1, tag, 100);
            honest_txids.push(orphan.txid());
            relay.keep_orphan_for_test(honest, orphan, now);
        }
        let honest_weight_before = relay.peer_orphan_weight(honest);
        assert!(honest_weight_before > 0);
        assert!(honest_weight_before <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER);

        for (peer_index, flood_peer) in [flooder, second_flooder, third_flooder]
            .into_iter()
            .enumerate()
        {
            let seed = u32::try_from(peer_index + 10).unwrap();
            for tag in 0..1_200_u32 {
                let orphan = make_orphan(seed, tag, 50);
                relay.keep_orphan_for_test(flood_peer, orphan, now);
            }
            assert!(
                relay.peer_orphan_weight(flood_peer)
                    <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER
            );
        }

        assert_eq!(relay.peer_orphan_weight(honest), honest_weight_before);
        let infos = relay.orphan_infos(
            1_700_000_000,
            now,
            crate::tx_relay::OrphanVerbosity::Metadata,
        );
        assert!(infos.len() <= crate::p2p_bounds::ORPHAN_LATENCY_SCORE_MAX);
        for txid in &honest_txids {
            assert!(
                infos.iter().any(|info| info.txid == *txid),
                "honest orphan evicted by flooder"
            );
        }
    }

    #[test]
    fn inbound_orphan_parent_lookup_is_bounded_with_full_orphanage_and_fee_rejects() {
        let now = std::time::Instant::now();
        let mut relay = crate::tx_relay::TxRelay::new(now);
        let peer_count = 12_u64;
        let inputs_per_orphan = 2_400_usize;
        let peers: Vec<crate::p2p_bounds::PeerId> = (1..=peer_count)
            .map(crate::p2p_bounds::PeerId::new)
            .collect();
        for &peer in &peers {
            relay.add_peer(
                peer,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Inbound,
                now,
            );
        }

        let parent_txid = |seed: u32, index: u32| {
            let mut bytes = [0_u8; 32];
            bytes[..4].copy_from_slice(&seed.to_le_bytes());
            bytes[4..8].copy_from_slice(&index.to_le_bytes());
            bitcoin_hashes::sha256d::Hash::from_byte_array(bytes)
        };
        let make_many_input_orphan = |seed: u32| {
            let inputs: Vec<crate::transaction::TxIn> = (0..inputs_per_orphan)
                .map(|index| crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: parent_txid(seed, u32::try_from(index).unwrap()),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                })
                .collect();
            crate::transaction::Transaction::new(
                2,
                inputs,
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap()
        };

        let first_peer = peers[0];
        let evicted_orphan = make_many_input_orphan(100);
        assert!(evicted_orphan.weight() <= crate::policy::STANDARD_TX_WEIGHT_MAX);
        relay.keep_orphan_for_test(first_peer, evicted_orphan, now);
        assert_eq!(relay.peer_offer_count(first_peer), inputs_per_orphan);

        let retained_first = make_many_input_orphan(101);
        relay.keep_orphan_for_test(first_peer, retained_first, now);
        assert_eq!(relay.orphan_count(), 1);
        assert_eq!(relay.peer_offer_count(first_peer), 2 * inputs_per_orphan);

        for (offset, &peer) in peers.iter().skip(1).enumerate() {
            let seed = u32::try_from(200 + offset).unwrap();
            let orphan = make_many_input_orphan(seed);
            relay.keep_orphan_for_test(peer, orphan, now);
        }
        assert_eq!(relay.orphan_count(), usize::try_from(peer_count).unwrap());

        let immediate = crate::tx_relay::Conditions {
            now,
            is_initial_download: false,
            min_sat_per_kvb: 0,
        };
        assert!(relay.next_job(&immediate).is_none());

        for index in 0..inputs_per_orphan {
            relay.insert_fee_reject_for_test(crate::protocol::TxHash::Txid(parent_txid(
                100,
                u32::try_from(index).unwrap(),
            )));
        }

        let delay = crate::tx_relay::nonpreferred_request_delay();
        let after_delay = crate::tx_relay::Conditions {
            now: now + delay,
            is_initial_download: false,
            min_sat_per_kvb: 0,
        };
        let job = relay.next_job(&after_delay);
        assert_eq!(
            relay.peer_offer_count(first_peer),
            inputs_per_orphan - crate::p2p_bounds::TX_REQUEST_BATCH_MAX
        );

        let Some(crate::tx_relay::Job::FindUnknown { peer, hashes }) = job else {
            panic!("expected retained orphan parent request after evicted fee-rejected offers");
        };
        assert_eq!(peer, first_peer);
        let retained_parents: std::collections::BTreeSet<crate::protocol::TxHash> = (0
            ..inputs_per_orphan)
            .map(|index| {
                crate::protocol::TxHash::Txid(parent_txid(101, u32::try_from(index).unwrap()))
            })
            .collect();
        let expected_hashes: Vec<crate::protocol::TxHash> = retained_parents
            .into_iter()
            .take(crate::p2p_bounds::TX_REQUEST_BATCH_MAX)
            .collect();
        assert_eq!(hashes, expected_hashes);

        let fee_rejected_orphan = make_many_input_orphan(100);
        let offers_before = relay.peer_offer_count(first_peer);
        relay.keep_orphan_for_test(first_peer, fee_rejected_orphan, now + delay);
        assert_eq!(relay.peer_offer_count(first_peer), offers_before);
    }

    #[test]
    fn hostile_outbound_peer_cannot_stall_honest_inbound_tx_relay() {
        let make_tx = |seed: u32, vout: u32| {
            let mut txid_bytes = [0_u8; 32];
            txid_bytes[..4].copy_from_slice(&seed.to_le_bytes());
            let parent = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
            crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint { txid: parent, vout },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![1]]),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap()
        };

        let now = std::time::Instant::now();
        let hostile = crate::p2p_bounds::PeerId::new(1);
        let honest = crate::p2p_bounds::PeerId::new(2);

        {
            let mut relay = crate::tx_relay::TxRelay::new(now);
            relay.add_peer(
                hostile,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Outbound,
                now,
            );
            relay.add_peer(
                honest,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Inbound,
                now,
            );

            let tx_list: Vec<crate::transaction::Transaction> =
                (0..100_u32).map(|tag| make_tx(1, tag)).collect();
            let entries: Vec<crate::protocol::TxEntry> = tx_list
                .iter()
                .map(|tx| crate::protocol::TxEntry::Wtxid(tx.wtxid()))
                .collect();
            let txs: std::collections::HashMap<
                crate::protocol::TxHash,
                crate::transaction::Transaction,
            > = tx_list
                .into_iter()
                .map(|tx| (crate::protocol::TxHash::Wtxid(tx.wtxid()), tx))
                .collect();
            relay.receive_inv(hostile, &entries, now);
            relay.receive_inv(honest, &entries, now);
            relay.tick(
                &crate::tx_relay::Conditions {
                    now,
                    is_initial_download: false,
                    min_sat_per_kvb: 0,
                },
                || u64::MAX,
            );

            let mut clock = now;
            let end =
                now + crate::p2p_bounds::TX_REQUEST_TIMEOUT + std::time::Duration::from_secs(10);
            let early_deadline = now + std::time::Duration::from_secs(5);
            let mut accepted = std::collections::HashSet::new();
            let mut early_accepted = 0_usize;
            let mut hostile_requests: std::collections::HashMap<crate::protocol::TxHash, usize> =
                std::collections::HashMap::new();

            for _ in 0..5_000 {
                let conditions = crate::tx_relay::Conditions {
                    now: clock,
                    is_initial_download: false,
                    min_sat_per_kvb: 0,
                };
                match relay.next_job(&conditions) {
                    Some(crate::tx_relay::Job::FindUnknown { peer, hashes }) => {
                        let unknown: Vec<crate::protocol::TxHash> = hashes
                            .iter()
                            .copied()
                            .filter(|hash| !accepted.contains(hash))
                            .collect();
                        let done = crate::tx_relay::JobDone::FoundUnknown {
                            peer,
                            hashes,
                            unknown: unknown.clone(),
                        };
                        let outbounds = relay.finish_job(done, clock).unwrap();
                        if !outbounds.is_empty() {
                            if peer == hostile {
                                for hash in &unknown {
                                    let count = hostile_requests.entry(*hash).or_insert(0);
                                    *count += 1;
                                    assert_eq!(*count, 1);
                                }
                            } else {
                                assert_eq!(peer, honest);
                                for hash in &unknown {
                                    let tx = txs.get(hash).unwrap().clone();
                                    relay.receive_transaction(honest, tx, None);
                                }
                            }
                        }
                    }
                    Some(crate::tx_relay::Job::Accept(received)) => {
                        let hash = crate::protocol::TxHash::Wtxid(received.wtxid());
                        let done = crate::tx_relay::JobDone::Accepted(received, Ok(()));
                        relay.finish_job(done, clock).unwrap();
                        accepted.insert(hash);
                        if clock <= early_deadline {
                            early_accepted = accepted.len();
                        }
                    }
                    Some(_) => {}
                    None => {
                        if accepted.len() == txs.len() {
                            break;
                        }
                        if clock >= now + crate::p2p_bounds::TX_REQUEST_TIMEOUT {
                            relay.receive_inv(hostile, &entries, clock);
                        }
                        let Some(next) = relay.next_wake(clock, crate::tx_relay::ActiveJobs::NONE)
                        else {
                            break;
                        };
                        if next > end {
                            break;
                        }
                        clock = next.max(clock + std::time::Duration::from_millis(1));
                    }
                }
            }

            assert!(early_accepted >= 95);
            assert_eq!(accepted.len(), 100);
        }

        {
            let mut relay = crate::tx_relay::TxRelay::new(now);
            relay.add_peer(
                hostile,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Outbound,
                now,
            );
            relay.add_peer(
                honest,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Inbound,
                now,
            );

            let tx_list: Vec<crate::transaction::Transaction> =
                (0..60_u32).map(|tag| make_tx(2, tag)).collect();
            let entries: Vec<crate::protocol::TxEntry> = tx_list
                .iter()
                .map(|tx| crate::protocol::TxEntry::Wtxid(tx.wtxid()))
                .collect();
            let txs: std::collections::HashMap<
                crate::protocol::TxHash,
                crate::transaction::Transaction,
            > = tx_list
                .into_iter()
                .map(|tx| (crate::protocol::TxHash::Wtxid(tx.wtxid()), tx))
                .collect();
            relay.receive_inv(hostile, &entries, now);
            relay.receive_inv(honest, &entries, now);
            relay.tick(
                &crate::tx_relay::Conditions {
                    now,
                    is_initial_download: false,
                    min_sat_per_kvb: 0,
                },
                || u64::MAX,
            );

            let mut clock = now;
            let end = now + std::time::Duration::from_secs(10);
            let mut accepted = std::collections::HashSet::new();
            let mut hostile_requests: std::collections::HashMap<crate::protocol::TxHash, usize> =
                std::collections::HashMap::new();

            for _ in 0..5_000 {
                let conditions = crate::tx_relay::Conditions {
                    now: clock,
                    is_initial_download: false,
                    min_sat_per_kvb: 0,
                };
                match relay.next_job(&conditions) {
                    Some(crate::tx_relay::Job::FindUnknown { peer, hashes }) => {
                        let unknown: Vec<crate::protocol::TxHash> = hashes
                            .iter()
                            .copied()
                            .filter(|hash| !accepted.contains(hash))
                            .collect();
                        let done = crate::tx_relay::JobDone::FoundUnknown {
                            peer,
                            hashes,
                            unknown: unknown.clone(),
                        };
                        let outbounds = relay.finish_job(done, clock).unwrap();
                        if !outbounds.is_empty() {
                            if peer == hostile {
                                let nf_entries: Vec<crate::protocol::TxEntry> = unknown
                                    .iter()
                                    .filter_map(|hash| match hash {
                                        crate::protocol::TxHash::Wtxid(wtxid) => {
                                            Some(crate::protocol::TxEntry::Wtxid(*wtxid))
                                        }
                                        crate::protocol::TxHash::Txid(_) => None,
                                    })
                                    .collect();
                                for hash in &unknown {
                                    let count = hostile_requests.entry(*hash).or_insert(0);
                                    *count += 1;
                                    assert_eq!(*count, 1);
                                }
                                relay.receive_not_found(hostile, &nf_entries, clock);
                                relay.receive_inv(hostile, &nf_entries, clock);
                            } else {
                                assert_eq!(peer, honest);
                                for hash in &unknown {
                                    let tx = txs.get(hash).unwrap().clone();
                                    relay.receive_transaction(honest, tx, None);
                                }
                            }
                        }
                    }
                    Some(crate::tx_relay::Job::Accept(received)) => {
                        let hash = crate::protocol::TxHash::Wtxid(received.wtxid());
                        let done = crate::tx_relay::JobDone::Accepted(received, Ok(()));
                        relay.finish_job(done, clock).unwrap();
                        accepted.insert(hash);
                    }
                    Some(_) => {}
                    None => {
                        if accepted.len() == txs.len() {
                            break;
                        }
                        let Some(next) = relay.next_wake(clock, crate::tx_relay::ActiveJobs::NONE)
                        else {
                            break;
                        };
                        if next > end {
                            break;
                        }
                        clock = next.max(clock + std::time::Duration::from_millis(1));
                    }
                }
            }

            assert_eq!(accepted.len(), 60);
            assert!(clock <= end);
        }
    }

    #[test]
    fn repeated_inv_of_stripped_reject_and_evicted_orphans_are_ignored() {
        let make_tx = |seed: u32, vout: u32, script_len: usize, with_witness: bool| {
            let mut txid_bytes = [0_u8; 32];
            txid_bytes[..4].copy_from_slice(&seed.to_le_bytes());
            let parent = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
            let witness = if with_witness {
                crate::mempool_accept::support::witness(&[vec![1]])
            } else {
                crate::mempool_accept::support::witness(&[])
            };
            crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint { txid: parent, vout },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness,
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51; script_len],
                }],
                0,
            )
            .unwrap()
        };

        let now = std::time::Instant::now();
        let peer = crate::p2p_bounds::PeerId::new(1);
        let mut relay = crate::tx_relay::TxRelay::new(now);
        relay.add_peer(
            peer,
            crate::tx_relay::PeerProtocol::Wtxid,
            crate::tx_relay::PeerDirection::Outbound,
            now,
        );

        let stripped = make_tx(10, 0, 10, false);
        assert_eq!(stripped.txid(), stripped.wtxid());
        let orphan_a = make_tx(11, 0, 62_450, true);
        let orphan_b = make_tx(12, 0, 62_450, true);
        assert!(orphan_a.weight() >= 250_000);
        assert!(orphan_b.weight() >= 250_000);
        assert!(
            orphan_a.weight() + orphan_b.weight()
                > crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER
        );
        assert!(orphan_a.weight() <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER);
        assert!(orphan_b.weight() <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER);

        let mut clock = now;
        let step_relay = |relay: &mut crate::tx_relay::TxRelay,
                          tx_by_hash: &std::collections::HashMap<
            crate::protocol::TxHash,
            crate::transaction::Transaction,
        >,
                          result_by_wtxid: &std::collections::HashMap<
            bitcoin_hashes::sha256d::Hash,
            Result<(), crate::mempool_accept::Error>,
        >,
                          clock: &mut std::time::Instant|
         -> (usize, usize) {
            let mut getdata_count = 0_usize;
            let mut accept_count = 0_usize;
            for _ in 0..64 {
                let conditions = crate::tx_relay::Conditions {
                    now: *clock,
                    is_initial_download: false,
                    min_sat_per_kvb: 0,
                };
                match relay.next_job(&conditions) {
                    Some(crate::tx_relay::Job::FindUnknown { peer, hashes }) => {
                        let done = crate::tx_relay::JobDone::FoundUnknown {
                            peer,
                            hashes: hashes.clone(),
                            unknown: hashes.clone(),
                        };
                        let outbounds = relay.finish_job(done, *clock).unwrap();
                        let has_getdata = outbounds.iter().any(|(_, outbound)| {
                            matches!(outbound, crate::tx_relay::Outbound::GetData(_))
                        });
                        if has_getdata {
                            let mut missing = Vec::new();
                            for hash in &hashes {
                                if let Some(tx) = tx_by_hash.get(hash) {
                                    getdata_count += 1;
                                    relay.receive_transaction(peer, tx.clone(), None);
                                } else {
                                    let entry = match *hash {
                                        crate::protocol::TxHash::Wtxid(wtxid) => {
                                            crate::protocol::TxEntry::Wtxid(wtxid)
                                        }
                                        crate::protocol::TxHash::Txid(txid) => {
                                            crate::protocol::TxEntry::Txid(
                                                txid,
                                                crate::protocol::TxEncoding::Witness,
                                            )
                                        }
                                    };
                                    missing.push(entry);
                                }
                            }
                            if !missing.is_empty() {
                                relay.receive_not_found(peer, &missing, *clock);
                            }
                        }
                    }
                    Some(crate::tx_relay::Job::Accept(received)) => {
                        accept_count += 1;
                        let outcome = result_by_wtxid
                            .get(&received.wtxid())
                            .copied()
                            .unwrap_or(Ok(()));
                        let done = crate::tx_relay::JobDone::Accepted(received, outcome);
                        relay.finish_job(done, *clock).unwrap();
                    }
                    Some(_) => {}
                    None => break,
                }
            }
            (getdata_count, accept_count)
        };

        let mut tx_by_hash = std::collections::HashMap::new();
        tx_by_hash.insert(
            crate::protocol::TxHash::Wtxid(stripped.wtxid()),
            stripped.clone(),
        );
        tx_by_hash.insert(
            crate::protocol::TxHash::Wtxid(orphan_a.wtxid()),
            orphan_a.clone(),
        );
        tx_by_hash.insert(
            crate::protocol::TxHash::Wtxid(orphan_b.wtxid()),
            orphan_b.clone(),
        );

        let mut result_by_wtxid = std::collections::HashMap::new();
        result_by_wtxid.insert(
            stripped.wtxid(),
            Err(crate::mempool_accept::Error::Reject(
                crate::mempool_accept::Reject::Rule(
                    crate::mempool_accept::Rule::NonStandardWitness,
                ),
            )),
        );
        result_by_wtxid.insert(
            orphan_a.wtxid(),
            Err(crate::mempool_accept::Error::Reject(
                crate::mempool_accept::Reject::Rule(crate::mempool_accept::Rule::MissingInputs),
            )),
        );
        result_by_wtxid.insert(
            orphan_b.wtxid(),
            Err(crate::mempool_accept::Error::Reject(
                crate::mempool_accept::Reject::Rule(crate::mempool_accept::Rule::MissingInputs),
            )),
        );

        let stripped_inv = [crate::protocol::TxEntry::Wtxid(stripped.wtxid())];
        relay.receive_inv(peer, &stripped_inv, clock);
        assert_eq!(
            step_relay(&mut relay, &tx_by_hash, &result_by_wtxid, &mut clock),
            (1, 1)
        );

        clock += crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        for _ in 0..5 {
            clock += std::time::Duration::from_millis(10);
            relay.receive_inv(peer, &stripped_inv, clock);
            assert_eq!(
                step_relay(&mut relay, &tx_by_hash, &result_by_wtxid, &mut clock),
                (0, 0)
            );
        }

        let orphan_a_inv = [crate::protocol::TxEntry::Wtxid(orphan_a.wtxid())];
        let orphan_b_inv = [crate::protocol::TxEntry::Wtxid(orphan_b.wtxid())];
        clock += std::time::Duration::from_millis(10);
        relay.receive_inv(peer, &orphan_a_inv, clock);
        assert_eq!(
            step_relay(&mut relay, &tx_by_hash, &result_by_wtxid, &mut clock),
            (1, 1)
        );

        clock += std::time::Duration::from_millis(10);
        relay.receive_inv(peer, &orphan_b_inv, clock);
        let (getdata_b, accept_b) =
            step_relay(&mut relay, &tx_by_hash, &result_by_wtxid, &mut clock);
        assert_eq!(accept_b, 1);
        assert!(getdata_b >= 1);
        assert!(
            relay.peer_orphan_weight(peer) <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER
        );

        for _ in 0..5 {
            clock += std::time::Duration::from_millis(10);
            relay.receive_inv(peer, &orphan_a_inv, clock);
            assert_eq!(
                step_relay(&mut relay, &tx_by_hash, &result_by_wtxid, &mut clock),
                (0, 0)
            );

            clock += std::time::Duration::from_millis(10);
            relay.receive_inv(peer, &orphan_b_inv, clock);
            assert_eq!(
                step_relay(&mut relay, &tx_by_hash, &result_by_wtxid, &mut clock),
                (0, 0)
            );
        }
    }

    #[test]
    fn fast_invalid_inbound_peers_cannot_starve_serving_or_honest_tx_relay() {
        let make_tx = |seed: u32, vout: u32| {
            let mut txid_bytes = [0_u8; 32];
            txid_bytes[..4].copy_from_slice(&seed.to_le_bytes());
            let parent = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
            crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint { txid: parent, vout },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![1]]),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap()
        };

        let now = std::time::Instant::now();
        let mut relay = crate::tx_relay::TxRelay::new(now);
        let invalid_peers = [
            crate::p2p_bounds::PeerId::new(1),
            crate::p2p_bounds::PeerId::new(2),
            crate::p2p_bounds::PeerId::new(3),
            crate::p2p_bounds::PeerId::new(4),
        ];
        let honest_announcer = crate::p2p_bounds::PeerId::new(5);
        let honest_requester = crate::p2p_bounds::PeerId::new(6);

        for peer in invalid_peers {
            relay.add_peer(
                peer,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Inbound,
                now,
            );
        }
        relay.add_peer(
            honest_announcer,
            crate::tx_relay::PeerProtocol::Wtxid,
            crate::tx_relay::PeerDirection::Inbound,
            now,
        );
        relay.add_peer(
            honest_requester,
            crate::tx_relay::PeerProtocol::Wtxid,
            crate::tx_relay::PeerDirection::Outbound,
            now,
        );

        let mut invalid_txs: std::collections::HashMap<
            crate::protocol::TxHash,
            crate::transaction::Transaction,
        > = std::collections::HashMap::new();
        for (idx, &peer) in invalid_peers.iter().enumerate() {
            let seed = u32::try_from(100 + idx).unwrap();
            let mut entries = Vec::with_capacity(64);
            for vout in 0..64_u32 {
                let tx = make_tx(seed, vout);
                let hash = crate::protocol::TxHash::Wtxid(tx.wtxid());
                entries.push(crate::protocol::TxEntry::Wtxid(tx.wtxid()));
                invalid_txs.insert(hash, tx);
            }
            relay.receive_inv(peer, &entries, now);
        }

        let honest_tx_list: Vec<crate::transaction::Transaction> =
            (0..20_u32).map(|vout| make_tx(200, vout)).collect();
        let honest_entries: Vec<crate::protocol::TxEntry> = honest_tx_list
            .iter()
            .map(|tx| crate::protocol::TxEntry::Wtxid(tx.wtxid()))
            .collect();
        let honest_txs: std::collections::HashMap<
            crate::protocol::TxHash,
            crate::transaction::Transaction,
        > = honest_tx_list
            .into_iter()
            .map(|tx| (crate::protocol::TxHash::Wtxid(tx.wtxid()), tx))
            .collect();
        relay.receive_inv(honest_announcer, &honest_entries, now);

        let mempool_entries: Vec<crate::protocol::TxEntry> = (0..16_u32)
            .map(|vout| crate::protocol::TxEntry::Wtxid(make_tx(300, vout).wtxid()))
            .collect();
        relay.receive_get_data(honest_requester, mempool_entries.clone());

        relay.tick(
            &crate::tx_relay::Conditions {
                now,
                is_initial_download: false,
                min_sat_per_kvb: 0,
            },
            || u64::MAX,
        );

        let mut clock = now;
        let window_end = now + std::time::Duration::from_secs(10);
        let serve_deadline = now + std::time::Duration::from_secs(5);
        let accept_deadline = now + std::time::Duration::from_secs(10);
        let mut served_count = 0_usize;
        let mut last_served_at = now;
        let mut accepted_honest = std::collections::HashSet::new();
        let mut last_honest_accepted_at = now;
        let mut invalid_requests_per_peer: std::collections::HashMap<
            crate::p2p_bounds::PeerId,
            usize,
        > = std::collections::HashMap::new();
        let mut invalid_rejected = 0_usize;
        let mut first_honest_after_invalid = None;

        for _ in 0..5_000 {
            if let Some(serve) = relay.next_serve_job(|_| true) {
                assert_eq!(serve.peer, honest_requester);
                assert!(serve.hidden.is_empty());
                let transactions = serve
                    .entries
                    .into_iter()
                    .map(|entry| (entry, Some(vec![1_u8])))
                    .collect();
                let outbounds = crate::tx_relay::ServeDone {
                    peer: serve.peer,
                    transactions,
                }
                .into_outbounds();
                served_count += outbounds.len();
                last_served_at = clock;
            }

            let conditions = crate::tx_relay::Conditions {
                now: clock,
                is_initial_download: false,
                min_sat_per_kvb: 0,
            };
            match relay.next_job(&conditions) {
                Some(crate::tx_relay::Job::FindUnknown { peer, hashes }) => {
                    let unknown: Vec<crate::protocol::TxHash> = hashes
                        .iter()
                        .copied()
                        .filter(|hash| !accepted_honest.contains(hash))
                        .collect();
                    let outbounds = relay
                        .finish_job(
                            crate::tx_relay::JobDone::FoundUnknown {
                                peer,
                                hashes,
                                unknown: unknown.clone(),
                            },
                            clock,
                        )
                        .unwrap();
                    if !outbounds.is_empty() {
                        if peer == honest_announcer {
                            for hash in &unknown {
                                let tx = honest_txs.get(hash).unwrap().clone();
                                relay.receive_transaction(honest_announcer, tx, None);
                            }
                        } else {
                            *invalid_requests_per_peer.entry(peer).or_insert(0) += unknown.len();
                            for hash in &unknown {
                                let tx = invalid_txs.get(hash).unwrap().clone();
                                relay.receive_transaction(peer, tx, None);
                            }
                        }
                    }
                    clock += std::time::Duration::from_millis(1);
                }
                Some(crate::tx_relay::Job::Accept(received)) => {
                    let from = received.from;
                    let hash = crate::protocol::TxHash::Wtxid(received.wtxid());
                    if from == honest_announcer {
                        relay
                            .finish_job(crate::tx_relay::JobDone::Accepted(received, Ok(())), clock)
                            .unwrap();
                        accepted_honest.insert(hash);
                        last_honest_accepted_at = clock;
                        if first_honest_after_invalid.is_none() {
                            first_honest_after_invalid = Some(invalid_rejected);
                        }
                    } else {
                        let reject = Err(crate::mempool_accept::Error::Reject(
                            crate::mempool_accept::Reject::Rule(
                                crate::mempool_accept::Rule::TxSize,
                            ),
                        ));
                        relay
                            .finish_job(crate::tx_relay::JobDone::Accepted(received, reject), clock)
                            .unwrap();
                        invalid_rejected += 1;
                    }
                    clock += std::time::Duration::from_millis(5);
                }
                Some(_) => {}
                None => {
                    if served_count == mempool_entries.len()
                        && accepted_honest.len() == honest_txs.len()
                    {
                        break;
                    }
                    let Some(next) = relay.next_wake(clock, crate::tx_relay::ActiveJobs::NONE)
                    else {
                        break;
                    };
                    if next > window_end {
                        break;
                    }
                    clock = next.max(clock + std::time::Duration::from_millis(1));
                }
            }
        }

        assert_eq!(served_count, mempool_entries.len());
        assert!(last_served_at <= serve_deadline);
        assert_eq!(accepted_honest.len(), honest_txs.len());
        assert!(last_honest_accepted_at <= accept_deadline);
        assert!(
            first_honest_after_invalid.unwrap()
                <= invalid_peers.len() * crate::p2p_bounds::TX_REQUEST_BATCH_MAX,
            "honest transaction waited behind excessive invalid peer validations"
        );
        for peer in invalid_peers {
            let count = invalid_requests_per_peer.get(&peer).copied().unwrap_or(0);
            assert!(
                count <= crate::p2p_bounds::TX_REQUEST_BATCH_MAX * 6,
                "invalid peer {peer:?} bypassed rejection pacing with {count} requests"
            );
        }
    }

    #[test]
    fn ancpkginfo_ignores_fee_rejected_tx_and_unsolicited_notfound_preserves_quota() {
        let now = std::time::Instant::now();
        let mut relay = crate::tx_relay::TxRelay::new(now);
        let peer = crate::p2p_bounds::PeerId::new(1);
        relay.add_peer(
            peer,
            crate::tx_relay::PeerProtocol::WtxidPackagesV1,
            crate::tx_relay::PeerDirection::Outbound,
            now,
        );

        let parent = bitcoin_hashes::sha256d::Hash::from_byte_array([0x33; 32]);
        let low_fee_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(&[vec![1]]),
            }],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let low_fee_wtxid = low_fee_tx.wtxid();
        let conditions = crate::tx_relay::Conditions {
            now,
            is_initial_download: false,
            min_sat_per_kvb: 0,
        };

        relay.receive_ancpkginfo(peer, crate::protocol::AncPkgInfo::new(low_fee_wtxid), now);
        let Some(crate::tx_relay::Job::FindUnknown {
            peer: req_peer,
            hashes,
        }) = relay.next_job(&conditions)
        else {
            panic!("expected FindUnknown for initial ancpkginfo");
        };
        assert_eq!(req_peer, peer);
        assert_eq!(hashes, vec![crate::protocol::TxHash::Wtxid(low_fee_wtxid)]);
        let outbounds = relay
            .finish_job(
                crate::tx_relay::JobDone::FoundUnknown {
                    peer: req_peer,
                    hashes: hashes.clone(),
                    unknown: hashes,
                },
                now,
            )
            .unwrap();
        assert_eq!(outbounds.len(), 1);

        relay.receive_transaction(peer, low_fee_tx, None);
        let Some(crate::tx_relay::Job::Accept(received)) = relay.next_job(&conditions) else {
            panic!("expected Accept job for delivered transaction");
        };
        let fee_reject = Err(crate::mempool_accept::Error::Reject(
            crate::mempool_accept::Reject::Detailed(
                crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                    fee_sats: 0,
                    fee_sats_min: 100,
                },
            ),
        ));
        relay
            .finish_job(
                crate::tx_relay::JobDone::Accepted(received, fee_reject),
                now,
            )
            .unwrap();

        relay.receive_ancpkginfo(peer, crate::protocol::AncPkgInfo::new(low_fee_wtxid), now);
        assert!(relay.next_job(&conditions).is_none());

        let tracked_wtxid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x44; 32]);
        relay.receive_ancpkginfo(peer, crate::protocol::AncPkgInfo::new(tracked_wtxid), now);
        assert_eq!(relay.peer_package_info_request_count(peer), 1);

        relay.receive_not_found(peer, &[crate::protocol::TxEntry::Wtxid(tracked_wtxid)], now);
        assert_eq!(relay.peer_package_info_request_count(peer), 1);
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SwiftSyncSimBehavior {
        Honest,
        StallBlocks,
        StallSpent,
        LyingSpentDetectable,
        LyingSpentStealthy,
        MalformedSpent,
        PrunedBelow(usize),
    }

    #[derive(Clone, Copy, Debug)]
    struct SwiftSyncSimPeer {
        id: super::PeerId,
        behavior: SwiftSyncSimBehavior,
        leave_at_ms: Option<u64>,
        connected: bool,
        discouraged: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum SwiftSyncSimReply {
        Block {
            peer: super::PeerId,
            height: usize,
            hash: bitcoin_hashes::sha256d::Hash,
            raw_block: Vec<u8>,
        },
        Spent {
            peer: super::PeerId,
            height: usize,
            hash: bitcoin_hashes::sha256d::Hash,
            payload: Vec<u8>,
            stealthy_lie: bool,
        },
        NotFound {
            peer: super::PeerId,
            hash: bitcoin_hashes::sha256d::Hash,
            kind: crate::swiftsync_download::SwiftSyncHalfKind,
        },
        PeerLeave {
            peer: super::PeerId,
        },
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct SwiftSyncSimOutcome {
        accepted_height: usize,
        accumulator_zero: bool,
        failed_reason: Option<&'static str>,
        stalls_disconnected: usize,
        lies_dropped: usize,
        malformed_dropped: usize,
        not_found_handled: usize,
        peers_left: usize,
        max_waiting_bytes: usize,
    }

    fn run_swiftsync_sim(
        seed: u64,
        stop_height: usize,
        waiting_bytes_max: usize,
        mut peers: Vec<SwiftSyncSimPeer>,
    ) -> SwiftSyncSimOutcome {
        let mut rng = super::SimRng::new(seed);
        let hash_of = |h: usize| bitcoin_hashes::sha256d::Hash::hash(&h.to_le_bytes());
        let honest_block = |h: usize| -> Vec<u8> {
            let mut raw = vec![0xab; 400];
            raw[..size_of::<usize>()].copy_from_slice(&h.to_le_bytes());
            raw
        };
        let honest_spent_coin = |h: usize| -> crate::swiftsync::SpentCoin {
            let coin_h = u32::try_from(h).unwrap();
            crate::swiftsync::SpentCoin::from_raw(
                50_000 + i64::from(coin_h),
                vec![0x51],
                coin_h,
                false,
            )
            .unwrap()
        };
        let lying_detectable_coin = |h: usize| -> crate::swiftsync::SpentCoin {
            let coin_h = u32::try_from(h).unwrap();
            crate::swiftsync::SpentCoin::from_raw(999_999, vec![0x51], coin_h, false).unwrap()
        };
        let encode_spent = |hash: bitcoin_hashes::sha256d::Hash,
                            coins: Vec<crate::swiftsync::SpentCoin>|
         -> Vec<u8> {
            crate::protocol::BlockSpent::new(hash, coins)
                .try_to_bytes()
                .unwrap()
        };

        let mut dl = crate::swiftsync_download::SwiftSyncDownloader::with_limits(
            stop_height,
            waiting_bytes_max,
            64,
            4,
            2_000,
            30_000,
        );
        let mut queue: std::collections::BTreeMap<(u64, u64), SwiftSyncSimReply> =
            std::collections::BTreeMap::new();
        let mut seq: u64 = 0;
        let mut push_event =
            |queue: &mut std::collections::BTreeMap<(u64, u64), SwiftSyncSimReply>,
             at: u64,
             event: SwiftSyncSimReply| {
                seq += 1;
                queue.insert((at, seq), event);
            };

        for peer in &peers {
            if let Some(at_ms) = peer.leave_at_ms {
                push_event(
                    &mut queue,
                    at_ms,
                    SwiftSyncSimReply::PeerLeave { peer: peer.id },
                );
            }
        }

        let mut now_ms: u64 = 0;
        let mut stalls_disconnected = 0usize;
        let mut lies_dropped = 0usize;
        let mut malformed_dropped = 0usize;
        let mut not_found_handled = 0usize;
        let mut peers_left = 0usize;
        let mut max_waiting_bytes = 0usize;
        let mut stealthy_poisoned = false;
        let mut stealthy_peers_for_height: std::collections::BTreeMap<
            (super::PeerId, bitcoin_hashes::sha256d::Hash),
            bool,
        > = std::collections::BTreeMap::new();
        let mut failed_reason: Option<&'static str> = None;

        for _step in 0..50_000 {
            while let Some(ready) = dl.take_next_ready() {
                let expected = honest_spent_coin(ready.height.get());
                if ready.spent_coins != vec![expected] {
                    let blamed = dl.fail_absorb_bad_spent(ready.height, ready.raw_block);
                    if let Some(p) = peers.iter_mut().find(|p| p.id == blamed) {
                        p.connected = false;
                        p.discouraged = true;
                    }
                    lies_dropped += 1;
                } else {
                    if stealthy_peers_for_height
                        .get(&(ready.spent_peer, ready.hash))
                        .copied()
                        .unwrap_or(false)
                    {
                        stealthy_poisoned = true;
                    }
                    dl.finish_absorb_ok(ready.height);
                }
            }
            max_waiting_bytes = max_waiting_bytes.max(dl.waiting_bytes());
            assert!(dl.waiting_bytes() <= dl.waiting_bytes_max());

            if dl.is_complete() {
                break;
            }

            let candidates: Vec<crate::swiftsync_download::SwiftSyncCandidate> = peers
                .iter()
                .filter(|p| p.connected && !p.discouraged)
                .map(|p| crate::swiftsync_download::SwiftSyncCandidate {
                    peer: p.id,
                    best_height: Some(stop_height),
                })
                .collect();

            if !dl.can_progress(&candidates) {
                failed_reason = Some("no_capable_peer");
                break;
            }

            let reqs = dl.assign(stop_height, &candidates, hash_of, now_ms);
            for req in reqs {
                let peer_cfg = peers.iter().find(|p| p.id == req.peer).unwrap();
                let latency = 10 + (rng.next_u64() % 40);
                let deliver_at = now_ms + latency;
                match (req.kind, peer_cfg.behavior) {
                    (
                        crate::swiftsync_download::SwiftSyncHalfKind::Block,
                        SwiftSyncSimBehavior::StallBlocks,
                    )
                    | (
                        crate::swiftsync_download::SwiftSyncHalfKind::Spent,
                        SwiftSyncSimBehavior::StallSpent,
                    ) => {}
                    (crate::swiftsync_download::SwiftSyncHalfKind::Block, _) => {
                        push_event(
                            &mut queue,
                            deliver_at,
                            SwiftSyncSimReply::Block {
                                peer: req.peer,
                                height: req.height.get(),
                                hash: req.hash,
                                raw_block: honest_block(req.height.get()),
                            },
                        );
                    }
                    (
                        crate::swiftsync_download::SwiftSyncHalfKind::Spent,
                        SwiftSyncSimBehavior::PrunedBelow(cutoff),
                    ) if req.height.get() < cutoff => {
                        push_event(
                            &mut queue,
                            deliver_at,
                            SwiftSyncSimReply::NotFound {
                                peer: req.peer,
                                hash: req.hash,
                                kind: crate::swiftsync_download::SwiftSyncHalfKind::Spent,
                            },
                        );
                    }
                    (
                        crate::swiftsync_download::SwiftSyncHalfKind::Spent,
                        SwiftSyncSimBehavior::MalformedSpent,
                    ) => {
                        push_event(
                            &mut queue,
                            deliver_at,
                            SwiftSyncSimReply::Spent {
                                peer: req.peer,
                                height: req.height.get(),
                                hash: req.hash,
                                payload: vec![0xff, 0x01, 0x02],
                                stealthy_lie: false,
                            },
                        );
                    }
                    (
                        crate::swiftsync_download::SwiftSyncHalfKind::Spent,
                        SwiftSyncSimBehavior::LyingSpentDetectable,
                    ) => {
                        push_event(
                            &mut queue,
                            deliver_at,
                            SwiftSyncSimReply::Spent {
                                peer: req.peer,
                                height: req.height.get(),
                                hash: req.hash,
                                payload: encode_spent(
                                    req.hash,
                                    vec![lying_detectable_coin(req.height.get())],
                                ),
                                stealthy_lie: false,
                            },
                        );
                    }
                    (
                        crate::swiftsync_download::SwiftSyncHalfKind::Spent,
                        SwiftSyncSimBehavior::LyingSpentStealthy,
                    ) => {
                        push_event(
                            &mut queue,
                            deliver_at,
                            SwiftSyncSimReply::Spent {
                                peer: req.peer,
                                height: req.height.get(),
                                hash: req.hash,
                                payload: encode_spent(
                                    req.hash,
                                    vec![honest_spent_coin(req.height.get())],
                                ),
                                stealthy_lie: true,
                            },
                        );
                    }
                    (crate::swiftsync_download::SwiftSyncHalfKind::Spent, _) => {
                        push_event(
                            &mut queue,
                            deliver_at,
                            SwiftSyncSimReply::Spent {
                                peer: req.peer,
                                height: req.height.get(),
                                hash: req.hash,
                                payload: encode_spent(
                                    req.hash,
                                    vec![honest_spent_coin(req.height.get())],
                                ),
                                stealthy_lie: false,
                            },
                        );
                    }
                }
            }

            let next_event_ms = queue.keys().next().map(|(at, _)| *at);
            let next_wake_ms = dl.next_wake_ms();
            let next_ms = match (next_event_ms, next_wake_ms) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => {
                    failed_reason = Some("stalled");
                    break;
                }
            };
            now_ms = now_ms.max(next_ms);

            while queue.keys().next().is_some_and(|(at, _)| *at <= now_ms) {
                let ((_, _), event) = queue.pop_first().unwrap();
                match event {
                    SwiftSyncSimReply::PeerLeave { peer } => {
                        if let Some(p) = peers.iter_mut().find(|p| p.id == peer)
                            && p.connected
                        {
                            p.connected = false;
                            dl.remove_peer(peer);
                            peers_left += 1;
                        }
                    }
                    SwiftSyncSimReply::Block {
                        peer,
                        hash,
                        raw_block,
                        ..
                    } => {
                        if peers.iter().any(|p| p.id == peer && p.connected) {
                            dl.receive_block(peer, hash, raw_block);
                        }
                    }
                    SwiftSyncSimReply::Spent {
                        peer,
                        payload,
                        stealthy_lie,
                        ..
                    } => {
                        if !peers.iter().any(|p| p.id == peer && p.connected) {
                            continue;
                        }
                        match crate::protocol::BlockSpent::from_bytes(&payload) {
                            Ok(msg) => {
                                let (msg_hash, coins) = msg.into_parts();
                                stealthy_peers_for_height.insert((peer, msg_hash), stealthy_lie);
                                dl.receive_spent(peer, msg_hash, coins);
                            }
                            Err(_) => {
                                if let Some(p) = peers.iter_mut().find(|p| p.id == peer) {
                                    p.connected = false;
                                    p.discouraged = true;
                                }
                                dl.remove_peer(peer);
                                malformed_dropped += 1;
                            }
                        }
                    }
                    SwiftSyncSimReply::NotFound { peer, hash, kind } => {
                        if peers.iter().any(|p| p.id == peer && p.connected)
                            && dl.on_not_found(peer, hash, kind)
                        {
                            not_found_handled += 1;
                        }
                    }
                }
                max_waiting_bytes = max_waiting_bytes.max(dl.waiting_bytes());
                assert!(dl.waiting_bytes() <= dl.waiting_bytes_max());
            }

            let candidates_after: Vec<crate::swiftsync_download::SwiftSyncCandidate> = peers
                .iter()
                .filter(|p| p.connected && !p.discouraged)
                .map(|p| crate::swiftsync_download::SwiftSyncCandidate {
                    peer: p.id,
                    best_height: Some(stop_height),
                })
                .collect();
            let ticked = dl.tick(&candidates_after, now_ms);
            for (peer, _reason) in ticked.disconnects {
                if let Some(p) = peers.iter_mut().find(|p| p.id == peer) {
                    p.connected = false;
                }
                stalls_disconnected += 1;
            }
        }

        if failed_reason.is_some() || !dl.is_complete() {
            SwiftSyncSimOutcome {
                accepted_height: 0,
                accumulator_zero: false,
                failed_reason: failed_reason.or(Some("incomplete")),
                stalls_disconnected,
                lies_dropped,
                malformed_dropped,
                not_found_handled,
                peers_left,
                max_waiting_bytes,
            }
        } else if stealthy_poisoned {
            SwiftSyncSimOutcome {
                accepted_height: 0,
                accumulator_zero: false,
                failed_reason: Some("nonzero_accumulator"),
                stalls_disconnected,
                lies_dropped,
                malformed_dropped,
                not_found_handled,
                peers_left,
                max_waiting_bytes,
            }
        } else {
            SwiftSyncSimOutcome {
                accepted_height: stop_height,
                accumulator_zero: true,
                failed_reason: None,
                stalls_disconnected,
                lies_dropped,
                malformed_dropped,
                not_found_handled,
                peers_left,
                max_waiting_bytes,
            }
        }
    }

    #[test]
    fn swiftsync_simulator_handles_stalling_lying_pruned_and_leaving_peers() {
        let stall_spent_peers = vec![
            SwiftSyncSimPeer {
                id: super::PeerId::new(1),
                behavior: SwiftSyncSimBehavior::StallSpent,
                leave_at_ms: None,
                connected: true,
                discouraged: false,
            },
            SwiftSyncSimPeer {
                id: super::PeerId::new(2),
                behavior: SwiftSyncSimBehavior::StallBlocks,
                leave_at_ms: None,
                connected: true,
                discouraged: false,
            },
            SwiftSyncSimPeer {
                id: super::PeerId::new(3),
                behavior: SwiftSyncSimBehavior::Honest,
                leave_at_ms: None,
                connected: true,
                discouraged: false,
            },
        ];
        let stall_a = run_swiftsync_sim(764_001, 24, 4_096, stall_spent_peers.clone());
        let stall_b = run_swiftsync_sim(764_001, 24, 4_096, stall_spent_peers);
        assert_eq!(stall_a, stall_b);
        assert_eq!(stall_a.accepted_height, 24);
        assert!(stall_a.accumulator_zero);
        assert_eq!(stall_a.failed_reason, None);
        assert!(stall_a.stalls_disconnected >= 1);
        assert!(stall_a.max_waiting_bytes <= 4_096);

        let lying_detectable_peers = vec![
            SwiftSyncSimPeer {
                id: super::PeerId::new(1),
                behavior: SwiftSyncSimBehavior::LyingSpentDetectable,
                leave_at_ms: None,
                connected: true,
                discouraged: false,
            },
            SwiftSyncSimPeer {
                id: super::PeerId::new(2),
                behavior: SwiftSyncSimBehavior::MalformedSpent,
                leave_at_ms: None,
                connected: true,
                discouraged: false,
            },
            SwiftSyncSimPeer {
                id: super::PeerId::new(3),
                behavior: SwiftSyncSimBehavior::Honest,
                leave_at_ms: None,
                connected: true,
                discouraged: false,
            },
        ];
        let lying = run_swiftsync_sim(764_002, 20, 4_096, lying_detectable_peers);
        assert_eq!(lying.accepted_height, 20);
        assert!(lying.accumulator_zero);
        assert_eq!(lying.failed_reason, None);
        assert!(lying.lies_dropped >= 1);
        assert!(lying.malformed_dropped >= 1);
        assert!(lying.max_waiting_bytes <= 4_096);

        let lying_stealthy_only = vec![SwiftSyncSimPeer {
            id: super::PeerId::new(1),
            behavior: SwiftSyncSimBehavior::LyingSpentStealthy,
            leave_at_ms: None,
            connected: true,
            discouraged: false,
        }];
        let stealthy = run_swiftsync_sim(764_003, 12, 4_096, lying_stealthy_only);
        assert_eq!(stealthy.accepted_height, 0);
        assert!(!stealthy.accumulator_zero);
        assert_eq!(stealthy.failed_reason, Some("nonzero_accumulator"));

        let leaving_peers = vec![
            SwiftSyncSimPeer {
                id: super::PeerId::new(1),
                behavior: SwiftSyncSimBehavior::Honest,
                leave_at_ms: Some(75),
                connected: true,
                discouraged: false,
            },
            SwiftSyncSimPeer {
                id: super::PeerId::new(2),
                behavior: SwiftSyncSimBehavior::PrunedBelow(10),
                leave_at_ms: None,
                connected: true,
                discouraged: false,
            },
            SwiftSyncSimPeer {
                id: super::PeerId::new(3),
                behavior: SwiftSyncSimBehavior::Honest,
                leave_at_ms: None,
                connected: true,
                discouraged: false,
            },
        ];
        let leaving = run_swiftsync_sim(764_004, 30, 4_096, leaving_peers);
        assert_eq!(leaving.accepted_height, 30);
        assert!(leaving.accumulator_zero);
        assert_eq!(leaving.failed_reason, None);
        assert_eq!(leaving.peers_left, 1);
        assert!(leaving.not_found_handled >= 1);
        assert!(leaving.max_waiting_bytes <= 4_096);
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct OutboundBudgetSimOutcome {
        stalled_blocks_queued: usize,
        stalled_blocks_skipped: usize,
        stalled_peak_bytes: usize,
        global_peak_bytes: usize,
        stalled_disconnected: bool,
        honest_blocks_delivered: usize,
        final_global_bytes: usize,
    }

    fn run_outbound_budget_sim(seed: u64) -> OutboundBudgetSimOutcome {
        let mut rng = super::SimRng::new(seed);
        let budget = crate::net::OutboundSendBudget::new();
        let stalled_peer = super::PeerId::new(1);
        let honest_peer = super::PeerId::new(2);
        let block_size = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
        let send_timeout_ms = 20 * 60 * 1_000_u64;

        let mut stalled_queue: std::collections::VecDeque<crate::net::OutboundQueuedPermit> =
            std::collections::VecDeque::new();
        let mut stalled_send_started_ms: Option<u64> = None;
        let mut stalled_connected = true;
        let mut stalled_blocks_queued = 0usize;
        let mut stalled_blocks_skipped = 0usize;
        let mut stalled_peak_bytes = 0usize;
        let mut global_peak_bytes = 0usize;
        let mut honest_blocks_delivered = 0usize;

        let mut now_ms = 0_u64;
        for burst in 0..4_u64 {
            now_ms = burst * 1_000 + (rng.next_u64() % 100);
            for _ in 0..crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX {
                if stalled_connected {
                    if let Some(permit) = budget.try_acquire(stalled_peer, block_size) {
                        stalled_queue.push_back(permit);
                        if stalled_send_started_ms.is_none() {
                            stalled_send_started_ms = Some(now_ms);
                        }
                        stalled_blocks_queued += 1;
                    } else {
                        stalled_blocks_skipped += 1;
                    }
                }
                let stalled_bytes = budget.peer_queued_bytes(stalled_peer);
                let global_bytes = budget.global_queued_bytes();
                assert!(stalled_bytes <= crate::net::OUTBOUND_QUEUED_BYTES_PER_PEER_MAX);
                assert!(global_bytes <= crate::net::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX);
                assert!(global_bytes <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);
                stalled_peak_bytes = stalled_peak_bytes.max(stalled_bytes);
                global_peak_bytes = global_peak_bytes.max(global_bytes);
            }

            let honest_permit = budget
                .try_acquire(honest_peer, block_size)
                .expect("honest peer acquires outbound budget during stall");
            let global_bytes = budget.global_queued_bytes();
            assert!(global_bytes <= crate::net::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX);
            assert!(global_bytes <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);
            global_peak_bytes = global_peak_bytes.max(global_bytes);
            drop(honest_permit);
            assert_eq!(budget.peer_queued_bytes(honest_peer), 0);
            honest_blocks_delivered += 1;
        }

        if let Some(started) = stalled_send_started_ms {
            now_ms = now_ms.max(started + send_timeout_ms);
            if now_ms >= started + send_timeout_ms {
                stalled_queue.clear();
                stalled_connected = false;
            }
        }
        assert_eq!(budget.peer_queued_bytes(stalled_peer), 0);
        let final_global_bytes = budget.global_queued_bytes();

        OutboundBudgetSimOutcome {
            stalled_blocks_queued,
            stalled_blocks_skipped,
            stalled_peak_bytes,
            global_peak_bytes,
            stalled_disconnected: !stalled_connected,
            honest_blocks_delivered,
            final_global_bytes,
        }
    }

    #[test]
    fn outbound_byte_budget_simulator_caps_stalled_peer_and_serves_honest_peer() {
        let run_a = run_outbound_budget_sim(910_001);
        let run_b = run_outbound_budget_sim(910_001);
        assert_eq!(run_a, run_b);
        assert_eq!(
            run_a.stalled_blocks_queued,
            crate::net::OUTBOUND_QUEUED_BYTES_PER_PEER_MAX
                / (crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize)
        );
        assert_eq!(
            run_a.stalled_blocks_queued + run_a.stalled_blocks_skipped,
            4 * crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
        );
        assert!(run_a.stalled_blocks_skipped > 0);
        assert!(run_a.stalled_peak_bytes <= crate::net::OUTBOUND_QUEUED_BYTES_PER_PEER_MAX);
        assert!(run_a.global_peak_bytes <= crate::net::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX);
        assert!(run_a.global_peak_bytes <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);
        assert!(run_a.stalled_disconnected);
        assert_eq!(run_a.honest_blocks_delivered, 4);
        assert_eq!(run_a.final_global_bytes, 0);
    }

    #[test]
    fn inbound_ping_sample_requires_the_outstanding_nonce_even_after_another_poll() {
        let node = honest_node(1, 1, 0);
        let mut config = base_config(vec![node]);
        config.bounds.max_inbound_peers = 1;
        let policy = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Standalone,
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_inbound_slots(1)
        .unwrap();
        let mut sim = build_peer_manager_sim(394_002, config, policy, &[]);
        sim.set_node_latency(node.addr, super::SimDuration::from_secs(6));
        sim.schedule_inbound_connect(super::SimTime::ZERO, node.addr)
            .unwrap();
        sim.run_until(super::SimTime::from_millis(15_500), 100)
            .unwrap();
        let peer = super::PeerId::new(1);
        let pending = sim.manager.sync[&peer].pending_ping;
        assert_eq!(pending, Some((1, super::SimTime::from_millis(5_000))));
        sim.dispatch_to_manager(super::PeerEvent::Message {
            peer,
            message: super::SimMessage::Pong(2),
            now: sim.now,
        })
        .unwrap();
        assert_eq!(sim.manager.sync[&peer].pending_ping, pending);
        sim.run_until(super::SimTime::from_millis(17_500), 100)
            .unwrap();
        assert_eq!(sim.manager.sync[&peer].pending_ping, None);
        assert_eq!(sim.manager.inner.min_ping_us(peer), Some(12_000_000));

        sim.run_until(super::SimTime::from_millis(34_500), 100)
            .unwrap();
        assert_eq!(
            sim.manager.sync[&peer].pending_ping,
            Some((2, super::SimTime::from_millis(25_000)))
        );
        sim.manager.peer_timeout = super::SimDuration::from_secs(10);
        sim.run_until(super::SimTime::from_millis(37_500), 100)
            .unwrap();
        assert_eq!(
            sim.manager.sync[&peer].pending_ping,
            Some((3, super::SimTime::from_millis(35_000)))
        );
    }

    #[test]
    fn inbound_sybil_flood_preserves_honest_inbound_peers() {
        let run_once = |seed: u64| {
            let honest_count = 16_usize;
            let sybil_count = 80_usize;
            let inbound_slots = 40_usize;

            let mut nodes = Vec::with_capacity(honest_count + sybil_count);
            let mut honest_groups = std::collections::BTreeSet::new();
            for index in 0..honest_count {
                let octet = u8::try_from(index + 1).unwrap();
                let group = super::NetGroup::Asn(u32::try_from(index + 1).unwrap());
                honest_groups.insert(group);
                nodes.push(super::SimNodeConfig {
                    addr: std::net::SocketAddr::from(([11, octet, 0, 1], 40_000)),
                    group,
                    behavior: super::NodeBehavior::Honest,
                    reachable: true,
                    initial_height: 4,
                });
            }
            for index in 0..sybil_count {
                let group_idx = u32::try_from(index % 2).unwrap();
                let host_hi = u8::try_from(index / 200).unwrap();
                let host_lo = u8::try_from((index % 200) + 1).unwrap();
                nodes.push(super::SimNodeConfig {
                    addr: std::net::SocketAddr::from((
                        [99, u8::try_from(group_idx + 1).unwrap(), host_hi, host_lo],
                        45_000 + u16::try_from(index).unwrap(),
                    )),
                    group: super::NetGroup::Asn(900 + group_idx),
                    behavior: super::NodeBehavior::Sybil,
                    reachable: true,
                    initial_height: 0,
                });
            }

            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(inbound_slots)
            .unwrap();
            let mut seed_rng = super::SimRng::new(seed);
            let (manager, _) =
                super::SimPeerManager::new(pm_config, &nodes, &[], [0x5a; 32], &mut seed_rng);

            let sim_config = super::SimConfig {
                nodes: nodes.clone(),
                latency_min: super::SimDuration::from_millis(10),
                latency_max: super::SimDuration::from_millis(40),
                tick_interval: super::SimDuration::from_secs(5),
                block_interval: Some(super::SimDuration::from_secs(30)),
                drop_bps: 0,
                bounds: super::PeerBounds {
                    max_inbound_peers: inbound_slots,
                    max_total_peers: inbound_slots,
                    ..super::PeerBounds::DEFAULT
                },
                liveness_bound: super::SimDuration::from_secs(600),
            };
            let mut sim = super::Simulation::new(seed, sim_config, manager).unwrap();

            for (index, node) in nodes.iter().take(honest_count).enumerate() {
                sim.schedule_inbound_connect(
                    super::SimTime::from_millis((1 + u64::try_from(index).unwrap()) * 1_000),
                    node.addr,
                )
                .unwrap();
            }

            sim.run_until(super::SimTime::from_millis(120_000), 50_000)
                .unwrap();

            for (index, node) in nodes.iter().skip(honest_count).enumerate() {
                sim.schedule_inbound_connect(
                    super::SimTime::from_millis((125 + u64::try_from(index).unwrap()) * 1_000),
                    node.addr,
                )
                .unwrap();
            }

            let outcome = sim
                .run_until(super::SimTime::from_millis(300_000), 100_000)
                .unwrap();
            let snapshot = super::PeerManager::snapshot(&sim.manager);
            let surviving_inbound: Vec<_> = snapshot
                .peers
                .iter()
                .filter(|peer| peer.role == super::PeerRole::Inbound)
                .collect();
            assert_eq!(surviving_inbound.len(), inbound_slots);
            let surviving_honest_groups: std::collections::BTreeSet<super::NetGroup> =
                surviving_inbound
                    .iter()
                    .filter(|peer| honest_groups.contains(&peer.group))
                    .map(|peer| peer.group)
                    .collect();
            assert_eq!(surviving_honest_groups.len(), honest_count);
            assert_eq!(
                outcome.connections_opened,
                u64::try_from(nodes.len()).unwrap()
            );
            assert_eq!(
                outcome.connections_closed,
                u64::try_from(nodes.len() - inbound_slots).unwrap()
            );
            assert!(
                sim.connections
                    .values()
                    .any(|connection| connection.node_index == nodes.len() - 1)
            );
            outcome.trace_hash
        };

        let trace_a = run_once(394_001);
        let trace_b = run_once(394_001);
        assert_eq!(trace_a, trace_b);
    }

    #[test]
    fn production_tick_schedules_feelers_and_falls_back_on_ineligible_scan() {
        let mut rng = super::SimRng::new(914_001);
        let secret = [0x61_u8; 32];
        let incumbent = v4(44, 1, 1, 1);
        let source = v4(70, 1, 1, 1).ip();
        let mut nodes = vec![super::SimNodeConfig {
            addr: incumbent,
            group: super::NetGroup::Ipv4Prefix16([44, 1]),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 0,
        }];
        let mut probe_am = crate::addrman::AddrMan::new(
            secret,
            super::ADDR_NETWORK,
            super::SimGroupMapper::from_nodes(&nodes),
        );
        let t0 = 1_000_u64;
        assert!(probe_am.add(incumbent, 1, t0, source, 0, t0, &mut rng));
        assert!(probe_am.good(incumbent, false, t0));
        let target_slot = probe_am.tried_slot(incumbent);
        let mut collider = None;
        for third in 1..=254_u8 {
            for fourth in 1..=254_u8 {
                let candidate = v4(44, 1, third, fourth);
                if candidate != incumbent && probe_am.tried_slot(candidate) == target_slot {
                    collider = Some(candidate);
                    break;
                }
            }
            if collider.is_some() {
                break;
            }
        }
        let collider = collider.expect("found colliding address in tried slot");
        nodes.push(super::SimNodeConfig {
            addr: collider,
            group: super::NetGroup::Ipv4Prefix16([44, 1]),
            behavior: super::NodeBehavior::Honest,
            reachable: true,
            initial_height: 0,
        });
        let mapper = super::SimGroupMapper::from_nodes(&nodes);
        let mut am = crate::addrman::AddrMan::new(secret, super::ADDR_NETWORK, mapper);
        assert!(am.add(incumbent, 1, t0, source, 0, t0, &mut rng));
        assert!(am.good(incumbent, false, t0));
        let pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 0,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut manager = super::SimPeerManager::with_addrman(pm_config, am);
        let mut actions = Vec::new();
        super::PeerManager::handle(
            &mut manager,
            super::PeerEvent::Tick {
                now: super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(t0)),
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let collide_at = t0 + crate::addrman::REPLACEMENT_SECS + 10;
        manager
            .inner
            .record_peer_good(collider, 1, collide_at, &mut rng);
        assert_eq!(manager.inner.addrman().tried_collisions_len(), 1);

        actions.clear();
        super::PeerManager::handle(
            &mut manager,
            super::PeerEvent::Tick {
                now: super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(collide_at)),
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.contains(&super::PeerAction::Dial {
            addr: incumbent,
            role: super::PeerRole::Feeler,
        }));

        actions.clear();
        super::PeerManager::handle(
            &mut manager,
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: incumbent,
                group: super::NetGroup::Ipv4Prefix16([44, 1]),
                role: super::PeerRole::Feeler,
                now: super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_secs(collide_at + 1)),
            },
            &mut rng,
            &mut actions,
        );
        let past_window = collide_at + crate::addrman::TEST_WINDOW_SECS + 1;
        actions.clear();
        super::PeerManager::handle(
            &mut manager,
            super::PeerEvent::Tick {
                now: super::SimTime::ZERO
                    .saturating_add(super::SimDuration::from_secs(past_window)),
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            manager.inner.addrman().get(incumbent).unwrap().table,
            crate::addrman::Table::Tried
        );
        assert_eq!(manager.inner.addrman().tried_collisions_len(), 0);

        let mut promo_nodes = Vec::new();
        for idx in 1..=50_u8 {
            promo_nodes.push(super::SimNodeConfig {
                addr: v4(50, idx, 1, 1),
                group: super::NetGroup::Ipv4Prefix16([50, idx]),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 0,
            });
        }
        let promo_pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 0,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let (mut promo_manager, _) = super::SimPeerManager::new(
            promo_pm_config,
            &promo_nodes,
            &promo_nodes,
            [0x62_u8; 32],
            &mut rng,
        );
        let initial_tried = promo_manager.inner.addrman().tried_len();
        assert_eq!(initial_tried, 0);
        let mut next_peer_id = 10_u64;
        for step in 0..=120_u64 {
            let now = super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(step));
            let mut tick_actions = Vec::new();
            super::PeerManager::handle(
                &mut promo_manager,
                super::PeerEvent::Tick { now },
                &mut rng,
                &mut tick_actions,
            );
            for action in tick_actions {
                if let super::PeerAction::Dial {
                    addr,
                    role: super::PeerRole::Feeler,
                } = action
                {
                    let peer = super::PeerId::new(next_peer_id);
                    next_peer_id += 1;
                    let group = match addr.ip() {
                        std::net::IpAddr::V4(ip) => {
                            let octets = ip.octets();
                            super::NetGroup::Ipv4Prefix16([octets[0], octets[1]])
                        }
                        std::net::IpAddr::V6(_) => unreachable!(),
                    };
                    let mut conn_actions = Vec::new();
                    super::PeerManager::handle(
                        &mut promo_manager,
                        super::PeerEvent::Connected {
                            peer,
                            addr,
                            group,
                            role: super::PeerRole::Feeler,
                            now,
                        },
                        &mut rng,
                        &mut conn_actions,
                    );
                }
            }
        }
        assert!(promo_manager.inner.addrman().tried_len() > initial_tried);

        let mut refill_nodes = Vec::new();
        let mut tried_addrs = Vec::new();
        for idx in 1..=8_u8 {
            let addr = v4(60, idx, 1, 1);
            tried_addrs.push(addr);
            refill_nodes.push(super::SimNodeConfig {
                addr,
                group: super::NetGroup::Ipv4Prefix16([60, idx]),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 0,
            });
        }
        let mut eligible_honest = std::collections::BTreeSet::new();
        for idx in 1..=10_u8 {
            let addr = v4(61, idx, 1, 1);
            eligible_honest.insert(addr);
            refill_nodes.push(super::SimNodeConfig {
                addr,
                group: super::NetGroup::Ipv4Prefix16([61, idx]),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: 0,
            });
        }
        let refill_mapper = super::SimGroupMapper::from_nodes(&refill_nodes);
        let mut refill_am =
            crate::addrman::AddrMan::new([0x63_u8; 32], super::ADDR_NETWORK, refill_mapper);
        let refill_now = 10_000_u64;
        for &addr in &tried_addrs {
            assert!(refill_am.add(addr, 1, refill_now, source, 0, refill_now, &mut rng));
            assert!(refill_am.good(addr, false, refill_now));
        }
        for i in 0..500_u16 {
            let used_prefix = u8::try_from((i % 7) + 2).unwrap();
            let third = u8::try_from((i / 200) + 2).unwrap();
            let fourth = u8::try_from((i % 200) + 2).unwrap();
            let poisoned = v4(60, used_prefix, third, fourth);
            let poison_src = v4(72, u8::try_from((i % 64) + 1).unwrap(), 1, 1).ip();
            refill_am.add(poisoned, 1, refill_now, poison_src, 0, refill_now, &mut rng);
        }
        for &addr in &eligible_honest {
            assert!(refill_am.add(addr, 1, refill_now, source, 0, refill_now, &mut rng));
        }
        let refill_pm_config = crate::peer_manager::PeerManagerConfig::new(
            crate::peer_manager::PeerPolicy::Automatic {
                full_slots: 8,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut refill_manager = super::SimPeerManager::with_addrman(refill_pm_config, refill_am);
        let refill_time =
            super::SimTime::ZERO.saturating_add(super::SimDuration::from_secs(refill_now));
        for (idx, &addr) in tried_addrs.iter().enumerate() {
            let mut conn_actions = Vec::new();
            super::PeerManager::handle(
                &mut refill_manager,
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(u64::try_from(idx + 1).unwrap()),
                    addr,
                    group: super::NetGroup::Ipv4Prefix16([60, u8::try_from(idx + 1).unwrap()]),
                    role: super::PeerRole::OutboundFull,
                    now: refill_time,
                },
                &mut rng,
                &mut conn_actions,
            );
        }
        assert_eq!(refill_manager.inner.slot_counts().full_outbound, 8);

        let mut disc_actions = Vec::new();
        refill_manager.inner.handle(
            crate::peer_manager::PeerEvent::Misbehavior {
                peer: super::PeerId::new(1),
                violation: crate::misbehavior::Violation::InvalidBlock,
            },
            &mut rng,
            &mut disc_actions,
        );
        super::PeerManager::handle(
            &mut refill_manager,
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(1),
                now: refill_time,
            },
            &mut rng,
            &mut Vec::new(),
        );
        assert_eq!(refill_manager.inner.slot_counts().full_outbound, 7);

        let mut refill_actions = Vec::new();
        super::PeerManager::handle(
            &mut refill_manager,
            super::PeerEvent::Tick { now: refill_time },
            &mut rng,
            &mut refill_actions,
        );
        let dialed = refill_actions.iter().find_map(|action| match action {
            super::PeerAction::Dial {
                addr,
                role: super::PeerRole::OutboundFull,
            } => Some(*addr),
            _ => None,
        });
        assert!(
            dialed.is_some_and(|addr| eligible_honest.contains(&addr)),
            "expected eligible honest peer on first tick, got {refill_actions:?}"
        );
    }

    #[test]
    fn inbound_peer_is_discouraged_on_misbehavior_and_oversized_addr() {
        let now_secs = 1_700_000_000_u64;
        let network = crate::chainparams::Network::Mainnet;
        let pm_config = crate::peer_manager::PeerManagerConfig::default_automatic()
            .with_inbound_slots(4)
            .unwrap();
        let addrman = crate::addrman::AddrMan::new(
            [42_u8; 32],
            network,
            crate::netgroup::NetGroupManager::new(None),
        );
        let mut peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
        let mut rng = super::SimRng::new(900_001);
        let mut actions = Vec::new();

        let peer_a_sock: std::net::SocketAddr = "45.10.0.1:41001".parse().unwrap();
        let peer_a_addr = crate::net::NetSocketAddr::from(peer_a_sock);
        let peer_a_ip = peer_a_addr.addr();
        peer_manager.handle(
            crate::peer_manager::PeerEvent::InboundConnected {
                peer: super::PeerId::new(1),
                addr: peer_a_addr,
                addr_format: crate::addr_relay::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        peer_manager.handle(
            crate::peer_manager::PeerEvent::Misbehavior {
                peer: super::PeerId::new(1),
                violation: crate::misbehavior::Violation::InvalidHeader,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![crate::peer_manager::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
                reason: crate::peer_manager::DisconnectReason::Misbehavior(
                    crate::misbehavior::Violation::InvalidHeader,
                ),
            }]
        );
        assert!(
            peer_manager
                .inbound_refusal(
                    peer_a_ip,
                    crate::net_permissions::NetPermissions::NONE.into(),
                    now_secs
                )
                .is_some()
        );

        actions.clear();
        peer_manager.handle(
            crate::peer_manager::PeerEvent::InboundConnected {
                peer: super::PeerId::new(2),
                addr: peer_a_addr,
                addr_format: crate::addr_relay::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now_secs + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![crate::peer_manager::PeerAction::Disconnect {
                peer: super::PeerId::new(2),
                reason: crate::peer_manager::DisconnectReason::Discouraged,
            }]
        );

        let peer_b_sock: std::net::SocketAddr = "45.10.0.2:41002".parse().unwrap();
        let peer_b_addr = crate::net::NetSocketAddr::from(peer_b_sock);
        let peer_b_ip = peer_b_addr.addr();
        actions.clear();
        peer_manager.handle(
            crate::peer_manager::PeerEvent::InboundConnected {
                peer: super::PeerId::new(3),
                addr: peer_b_addr,
                addr_format: crate::addr_relay::AddrFormat::V1,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now_secs + 2,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let mut oversized_payload = Vec::new();
        crate::serialize::write_compact_size(&mut oversized_payload, 1_001);
        for i in 0_u16..1_001 {
            let ip = std::net::Ipv4Addr::new(
                45,
                20,
                u8::try_from(i / 256).unwrap(),
                u8::try_from(i % 256).unwrap(),
            )
            .to_ipv6_mapped();
            oversized_payload.extend_from_slice(&1_700_000_000_u32.to_le_bytes());
            oversized_payload.extend_from_slice(&1_u64.to_le_bytes());
            oversized_payload.extend_from_slice(&ip.octets());
            oversized_payload.extend_from_slice(&8333_u16.to_be_bytes());
        }

        peer_manager.handle(
            crate::peer_manager::PeerEvent::AddrMessage {
                peer: super::PeerId::new(3),
                format: crate::addr_relay::AddrFormat::V1,
                payload: &oversized_payload,
                now_secs: now_secs + 3,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![crate::peer_manager::PeerAction::Disconnect {
                peer: super::PeerId::new(3),
                reason: crate::peer_manager::DisconnectReason::InvalidAddr(
                    crate::addr_relay::AddrError::TooMany(1_001),
                ),
            }]
        );
        assert!(
            peer_manager
                .inbound_refusal(
                    peer_b_ip,
                    crate::net_permissions::NetPermissions::NONE.into(),
                    now_secs + 3
                )
                .is_some()
        );

        actions.clear();
        peer_manager.handle(
            crate::peer_manager::PeerEvent::InboundConnected {
                peer: super::PeerId::new(4),
                addr: peer_b_addr,
                addr_format: crate::addr_relay::AddrFormat::V1,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now_secs + 4,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![crate::peer_manager::PeerAction::Disconnect {
                peer: super::PeerId::new(4),
                reason: crate::peer_manager::DisconnectReason::Discouraged,
            }]
        );
    }

    struct SimTempDir(std::path::PathBuf);

    impl SimTempDir {
        fn new(label: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("elo-sim-{label}-{}-{id}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for SimTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct SimNoopGroup;

    impl crate::netgroup::GroupMapper for SimNoopGroup {
        fn group(&self, ip: std::net::IpAddr) -> crate::netgroup::NetGroup {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    let o = v4.octets();
                    crate::netgroup::NetGroup::Ipv4Prefix16([o[0], o[1]])
                }
                std::net::IpAddr::V6(_) => crate::netgroup::NetGroup::Ipv4Prefix16([0, 0]),
            }
        }
    }

    fn sim_transport_message(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> crate::transport::Message {
        let frame =
            crate::transport::encode(crate::chainparams::Network::Regtest, msg_type, payload);
        let (header, rest) = frame.split_first_chunk().unwrap();
        let header =
            crate::transport::decode_header(crate::chainparams::Network::Regtest, header).unwrap();
        crate::transport::check_payload(header, rest.to_vec()).unwrap()
    }

    #[test]
    fn swiftsync_outbound_only_and_ibd_fallback() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let clock = crate::fixtures::CLOCK;

            let op_true = |value: i64| crate::transaction::TxOut {
                value,
                script_pubkey: vec![0x51],
            };
            let make_block = |height: usize,
                              prev: crate::block::BlockHeader,
                              rest: Vec<crate::transaction::Transaction>|
             -> crate::block::Block {
                let mut script_sig = crate::block::encode_bip34_height(
                    std::num::NonZeroUsize::new(height).unwrap(),
                )
                .as_slice()
                .to_vec();
                script_sig
                    .extend_from_slice(&u32::try_from(height).unwrap().to_le_bytes());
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
                    vec![op_true(5_000_000_000)],
                    0,
                )
                .unwrap();
                let mut txids = Vec::with_capacity(1 + rest.len());
                txids.push(coinbase.txid().to_byte_array());
                for tx in &rest {
                    txids.push(tx.txid().to_byte_array());
                }
                let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    merkle_root: crate::merkle::root(txids).hash,
                    time: prev.time + 1,
                    bits: genesis.bits,
                    nonce: 0,
                });
                crate::block::Block {
                    header,
                    transactions: Some(crate::block::Transactions {
                        first: coinbase,
                        rest,
                    }),
                }
            };

            let mut blocks = Vec::with_capacity(103);
            let mut prev = genesis;
            for height in 1..=101usize {
                let block = make_block(height, prev, Vec::new());
                prev = block.header;
                blocks.push(block);
            }
            let cb1_txid = blocks[0].transactions.as_ref().unwrap().first.txid();
            let tx_102 = crate::transaction::Transaction::new(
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
                vec![op_true(4_999_990_000)],
                0,
            )
            .unwrap();
            let b102 = make_block(102, prev, vec![tx_102.clone()]);
            prev = b102.header;
            blocks.push(b102);

            let tx_103 = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: tx_102.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![op_true(4_999_980_000)],
                0,
            )
            .unwrap();
            let b103 = make_block(103, prev, vec![tx_103]);
            blocks.push(b103);

            let headers: Vec<crate::block::BlockHeader> =
                blocks.iter().map(|b| b.header).collect();
            let mut headers_payload = Vec::new();
            crate::serialize::Encode::encode(
                &crate::fixtures::headers_batch(&headers),
                &mut headers_payload,
            );

            let mut ref_chain = crate::chain::Chain::new(network);
            ref_chain
                .extend(crate::fixtures::headers_batch(&headers), clock)
                .unwrap();
            let mut raw_blocks_by_hash = std::collections::BTreeMap::new();
            let mut checked = Vec::with_capacity(blocks.len());
            for (index, block) in blocks.iter().enumerate() {
                let mut raw = Vec::new();
                crate::serialize::Encode::encode(block, &mut raw);
                let position = ref_chain
                    .block_position(std::num::NonZeroUsize::new(index + 1).unwrap())
                    .unwrap();
                checked.push(crate::block::CheckedBlock::decode_raw(position, &raw).unwrap());
                raw_blocks_by_hash.insert(block.header.hash(), raw);
            }
            let rest: Vec<_> = checked[1..].iter().collect();
            ref_chain.connect_blocks(&checked[0], &rest).unwrap();

            let produced_hints = ref_chain.produce_hintsfile(103).unwrap();
            let mut records = Vec::with_capacity(103);
            for h in 1..=103u32 {
                records.push(
                    produced_hints
                        .block_hints(std::num::NonZeroU32::new(h).unwrap())
                        .unwrap()
                        .clone(),
                );
            }
            let mut bad_records = records.clone();
            bad_records[102] = crate::swiftsync::EliasFano::empty();
            let network_hints =
                crate::swiftsync::Hintsfile::new_for_network(network.magic(), records).unwrap();
            let mut hints_bytes = Vec::new();
            network_hints.encode(&mut hints_bytes);
            let shared_dir = SimTempDir::new("swiftsync-hints");
            let hints_path = shared_dir.0.join("hints-103.bin");
            std::fs::write(&hints_path, &hints_bytes).unwrap();
            let bad_network_hints =
                crate::swiftsync::Hintsfile::new_for_network(network.magic(), bad_records).unwrap();
            let mut bad_hints_bytes = Vec::new();
            bad_network_hints.encode(&mut bad_hints_bytes);
            let bad_hints_path = shared_dir.0.join("bad-hints-103.bin");
            std::fs::write(&bad_hints_path, &bad_hints_bytes).unwrap();

            let mut honest_spent = std::collections::BTreeMap::new();
            for block in &blocks[..101] {
                honest_spent.insert(block.header.hash(), Vec::new());
            }
            honest_spent.insert(
                blocks[101].header.hash(),
                vec![
                    crate::swiftsync::SpentCoin::from_raw(5_000_000_000, vec![0x51], 1, true)
                        .unwrap(),
                ],
            );
            honest_spent.insert(
                blocks[102].header.hash(),
                vec![
                    crate::swiftsync::SpentCoin::from_raw(4_999_990_000, vec![0x51], 102, false)
                        .unwrap(),
                ],
            );
            let mut perturbed_spent = honest_spent.clone();
            perturbed_spent.insert(
                blocks[102].header.hash(),
                vec![
                    crate::swiftsync::SpentCoin::from_raw(4_999_990_000, vec![0x51], 101, false)
                        .unwrap(),
                ],
            );

            let swiftsync_services =
                crate::protocol::ServiceFlags::NETWORK_WITNESS.with(crate::protocol::ServiceFlags::BSPENT);

            {
                let node_dir = SimTempDir::new("swiftsync-outbound-only");
                let chain = crate::chain::Chain::open(
                    network,
                    &node_dir.0,
                    clock,
                    crate::script_pool::ScriptPool::single_thread(),
                )
                .unwrap();
                let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
                let metrics = crate::metrics::Metrics::from_handle(&handle);
                let rpc_peers = crate::node::RpcPeers::default();
                let rpc_stale_tip = crate::node::RpcStaleTip::default();
                let peer_manager = crate::peer_manager::PeerManager::new(
                    crate::peer_manager::PeerManagerConfig::default_automatic()
                        .with_inbound_slots(8)
                        .unwrap(),
                    crate::addrman::AddrMan::new([0x11; 32], network, SimNoopGroup),
                );
                let mut node = crate::node::Node::new_with_handle(
                    handle,
                    peer_manager,
                    super::SimRng::new(0x2222),
                    &crate::node::PeerMode::Automatic {
                        manual_peers: Vec::new(),
                    },
                    crate::net::Transport::V1Only,
                    crate::net::ProxyConfig::default(),
                    &metrics,
                    &rpc_peers,
                    &rpc_stale_tip,
                    None,
                )
                .unwrap()
                .with_swiftsync(crate::node::SwiftSyncRunConfig::new(
                    hints_path.clone(),
                    103,
                    network.magic(),
                ));

                let p_out_1 = super::PeerId::new(1);
                let p_out_2 = super::PeerId::new(2);
                let p_in_3 = super::PeerId::new(3);
                let rx1 = node
                    .attach_test_swiftsync_peer(
                        p_out_1,
                        "1.1.1.1:18444".parse().unwrap(),
                        crate::peer_manager::PeerRole::OutboundFull,
                        swiftsync_services,
                        clock,
                        &headers_payload,
                    )
                    .await;
                let rx2 = node
                    .attach_test_swiftsync_peer(
                        p_out_2,
                        "2.2.2.2:18444".parse().unwrap(),
                        crate::peer_manager::PeerRole::OutboundFull,
                        swiftsync_services,
                        clock,
                        &headers_payload,
                    )
                    .await;
                let rx3 = node
                    .attach_test_swiftsync_peer(
                        p_in_3,
                        "3.3.3.3:41003".parse().unwrap(),
                        crate::peer_manager::PeerRole::Inbound,
                        swiftsync_services,
                        clock,
                        &headers_payload,
                    )
                    .await;
                let mut peer_rxs = [
                    (p_out_1, false, rx1),
                    (p_out_2, false, rx2),
                    (p_in_3, true, rx3),
                ];

                let mut inbound_block_requests = 0usize;
                let mut inbound_bspent_requests = 0usize;
                let mut ignore_log = |_: &crate::logging::Event<'_>| Ok(());
                node.test_drive_swiftsync(&mut ignore_log).await.unwrap();
                for _ in 0..2_000 {
                    let mut progressed = false;
                    for (peer_id, is_inbound, rx) in &mut peer_rxs {
                        while let Ok(cmd) = rx.try_recv() {
                            progressed = true;
                            if let crate::net::OwnerToConn::Send(outbound, _) = cmd {
                                match outbound {
                                    crate::net_processing::PeerOutbound::GetData(get_data) => {
                                        for hash in get_data.hashes() {
                                            if *is_inbound {
                                                inbound_block_requests += 1;
                                            }
                                            let raw = &raw_blocks_by_hash[hash];
                                            node.test_handle_peer_message(
                                                *peer_id,
                                                sim_transport_message(crate::protocol::BLOCK, raw),
                                                &mut ignore_log,
                                            )
                                            .await
                                            .unwrap();
                                        }
                                    }
                                    crate::net_processing::PeerOutbound::GetBlockSpent(req) => {
                                        if *is_inbound {
                                            inbound_bspent_requests += 1;
                                        }
                                        let table = if *is_inbound {
                                            &perturbed_spent
                                        } else {
                                            &honest_spent
                                        };
                                        let coins = table[&req.block_hash()].clone();
                                        let payload =
                                            crate::protocol::BlockSpent::new(req.block_hash(), coins)
                                                .try_to_bytes()
                                                .unwrap();
                                        node.test_handle_peer_message(
                                            *peer_id,
                                            sim_transport_message(
                                                crate::protocol::BSPENT,
                                                &payload,
                                            ),
                                            &mut ignore_log,
                                        )
                                        .await
                                        .unwrap();
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if node.test_step_swiftsync_job(&mut ignore_log).await.unwrap() {
                        progressed = true;
                    }
                    if !node.has_swiftsync() {
                        break;
                    }
                    assert!(progressed, "swiftsync simulation stalled");
                }
                assert_eq!(inbound_block_requests, 0);
                assert_eq!(inbound_bspent_requests, 0);
                assert!(!node.has_swiftsync());
                assert_eq!(node.test_connected_height(), 103);
                drop(node);
                owner.shutdown_without_flush_blocking().unwrap();
            }

            {
                let node_dir = SimTempDir::new("swiftsync-ibd-fallback");
                let chain = crate::chain::Chain::open(
                    network,
                    &node_dir.0,
                    clock,
                    crate::script_pool::ScriptPool::single_thread(),
                )
                .unwrap();
                let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
                let metrics = crate::metrics::Metrics::from_handle(&handle);
                let rpc_peers = crate::node::RpcPeers::default();
                let rpc_stale_tip = crate::node::RpcStaleTip::default();
                let peer_manager = crate::peer_manager::PeerManager::new(
                    crate::peer_manager::PeerManagerConfig::default_automatic(),
                    crate::addrman::AddrMan::new([0x33; 32], network, SimNoopGroup),
                );
                let mut node = crate::node::Node::new_with_handle(
                    handle,
                    peer_manager,
                    super::SimRng::new(0x4444),
                    &crate::node::PeerMode::Automatic {
                        manual_peers: Vec::new(),
                    },
                    crate::net::Transport::V1Only,
                    crate::net::ProxyConfig::default(),
                    &metrics,
                    &rpc_peers,
                    &rpc_stale_tip,
                    None,
                )
                .unwrap()
                .with_swiftsync(crate::node::SwiftSyncRunConfig::new(
                    bad_hints_path,
                    103,
                    network.magic(),
                ));

                let p_out = super::PeerId::new(1);
                let mut rx = node
                    .attach_test_swiftsync_peer(
                        p_out,
                        "4.4.4.4:18444".parse().unwrap(),
                        crate::peer_manager::PeerRole::OutboundFull,
                        swiftsync_services,
                        clock,
                        &headers_payload,
                    )
                    .await;

                let mut end_reasons = Vec::new();
                let mut record_log = |event: &crate::logging::Event<'_>| {
                    if let crate::logging::Event::End { reason, .. } = event {
                        end_reasons.push(format!("{reason}"));
                    }
                    Ok(())
                };
                node.test_drive_swiftsync(&mut record_log).await.unwrap();
                let mut outbound_queue = std::collections::VecDeque::new();
                for _ in 0..2_000 {
                    let mut progressed = false;
                    while let Ok(cmd) = rx.try_recv() {
                        outbound_queue.push_back(cmd);
                    }
                    if let Some(cmd) = outbound_queue.pop_front() {
                        progressed = true;
                        if let crate::net::OwnerToConn::Send(outbound, _) = cmd {
                            match outbound {
                                crate::net_processing::PeerOutbound::GetData(get_data) => {
                                    for hash in get_data.hashes() {
                                        let raw = &raw_blocks_by_hash[hash];
                                        node.test_handle_peer_message(
                                            p_out,
                                            sim_transport_message(crate::protocol::BLOCK, raw),
                                            &mut record_log,
                                        )
                                        .await
                                        .unwrap();
                                        while let Ok(next_cmd) = rx.try_recv() {
                                            outbound_queue.push_back(next_cmd);
                                        }
                                    }
                                }
                                crate::net_processing::PeerOutbound::GetBlockSpent(req) => {
                                    let coins = honest_spent[&req.block_hash()].clone();
                                    let payload =
                                        crate::protocol::BlockSpent::new(req.block_hash(), coins)
                                            .try_to_bytes()
                                            .unwrap();
                                    node.test_handle_peer_message(
                                        p_out,
                                        sim_transport_message(crate::protocol::BSPENT, &payload),
                                        &mut record_log,
                                    )
                                    .await
                                    .unwrap();
                                }
                                _ => {}
                            }
                        }
                    }
                    if node.test_step_swiftsync_job(&mut record_log).await.unwrap() {
                        progressed = true;
                    }
                    if !node.has_swiftsync() {
                        break;
                    }
                    assert!(
                        progressed,
                        "swiftsync fallback phase stalled: rx={:?} ends={end_reasons:?} has_swiftsync={} connected_height={}",
                        rx.try_recv(),
                        node.has_swiftsync(),
                        node.test_connected_height()
                    );
                }

                assert!(!node.has_swiftsync());
                assert_eq!(node.test_connected_height(), 0);

                let mut fallback_block_requests = 0usize;
                for _ in 0..2_000 {
                    let mut progressed = false;
                    while let Ok(cmd) = rx.try_recv() {
                        outbound_queue.push_back(cmd);
                    }
                    if let Some(cmd) = outbound_queue.pop_front() {
                        progressed = true;
                        if let crate::net::OwnerToConn::Send(
                            crate::net_processing::PeerOutbound::GetData(get_data),
                            _,
                        ) = cmd
                        {
                            for hash in get_data.hashes() {
                                fallback_block_requests += 1;
                                let raw = &raw_blocks_by_hash[hash];
                                node.test_handle_peer_message(
                                    p_out,
                                    sim_transport_message(crate::protocol::BLOCK, raw),
                                    &mut record_log,
                                )
                                .await
                                .unwrap();
                                while let Ok(next_cmd) = rx.try_recv() {
                                    outbound_queue.push_back(next_cmd);
                                }
                            }
                        }
                    }
                    if node.test_finish_in_flight_connect().await.unwrap() {
                        progressed = true;
                    }
                    if node.test_connected_height() == 103 {
                        break;
                    }
                    assert!(progressed, "standard ibd fallback stalled");
                }
                assert!(fallback_block_requests >= 103);
                assert_eq!(node.test_connected_height(), 103);
                drop(node);
                owner.shutdown_without_flush_blocking().unwrap();
            }

            for (label, fatal_err) in [
                (
                    "swiftsync-storage-fatal",
                    crate::swiftsync_ingest::SwiftSyncIngestError::from(
                        crate::swiftsync_ingest::SwiftSyncIngestErrorKind::Storage(
                            crate::storage::StorageError::Io {
                                file: crate::storage::FileId::BlockMeta,
                                operation: crate::storage::Operation::Write,
                                kind: std::io::ErrorKind::StorageFull,
                                os_code: None,
                            },
                        ),
                    ),
                ),
                (
                    "swiftsync-runsort-storage-fatal",
                    crate::swiftsync_ingest::SwiftSyncIngestError::from(
                        crate::swiftsync_ingest::SwiftSyncIngestErrorKind::RunSort(
                            crate::swiftsync_ingest::RunSortError::Storage(
                                crate::storage::StorageError::Io {
                                    file: crate::storage::FileId::SwiftSyncRun(1),
                                    operation: crate::storage::Operation::Write,
                                    kind: std::io::ErrorKind::StorageFull,
                                    os_code: None,
                                },
                            ),
                        ),
                    ),
                ),
                (
                    "swiftsync-runsort-corrupt-fatal",
                    crate::swiftsync_ingest::SwiftSyncIngestError::from(
                        crate::swiftsync_ingest::SwiftSyncIngestErrorKind::RunSort(
                            crate::swiftsync_ingest::RunSortError::CorruptRun(1),
                        ),
                    ),
                ),
            ] {
                let node_dir = SimTempDir::new(label);
                let chain = crate::chain::Chain::open(
                    network,
                    &node_dir.0,
                    clock,
                    crate::script_pool::ScriptPool::single_thread(),
                )
                .unwrap();
                let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
                let metrics = crate::metrics::Metrics::from_handle(&handle);
                let rpc_peers = crate::node::RpcPeers::default();
                let rpc_stale_tip = crate::node::RpcStaleTip::default();
                let peer_manager = crate::peer_manager::PeerManager::new(
                    crate::peer_manager::PeerManagerConfig::default_automatic(),
                    crate::addrman::AddrMan::new([0x55; 32], network, SimNoopGroup),
                );
                let mut node = crate::node::Node::new_with_handle(
                    handle,
                    peer_manager,
                    super::SimRng::new(0x6666),
                    &crate::node::PeerMode::Automatic {
                        manual_peers: Vec::new(),
                    },
                    crate::net::Transport::V1Only,
                    crate::net::ProxyConfig::default(),
                    &metrics,
                    &rpc_peers,
                    &rpc_stale_tip,
                    None,
                )
                .unwrap()
                .with_swiftsync(crate::node::SwiftSyncRunConfig::new(
                    hints_path.clone(),
                    103,
                    network.magic(),
                ));

                let stop = node
                    .test_inject_swiftsync_finish_error(fatal_err)
                    .await
                    .unwrap_err();
                assert!(matches!(stop, crate::node::RunStop::Fatal(_)));
                assert!(!node.has_swiftsync());
                drop(node);
                owner.shutdown_without_flush_blocking().unwrap();
            }
        });
    }

    #[test]
    fn segwit_orphan_parent_txid_request_survives_rejected_witness_variant() {
        let mut coin_bytes = [0_u8; 32];
        coin_bytes[0] = 0x55;
        let coin_txid = bitcoin_hashes::sha256d::Hash::from_byte_array(coin_bytes);
        let coin_value = 10_000_000_i64;
        let witness_script = vec![crate::mempool_accept::support::OP_TRUE];
        let p2wsh = crate::mempool_accept::support::witness_script_hash(&witness_script);
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::chain_at(
                &[1],
                vec![(
                    crate::transaction::OutPoint {
                        txid: coin_txid,
                        vout: 0,
                    },
                    crate::mempool_accept::support::coin(p2wsh.clone(), coin_value, 1, false),
                )],
            ),
        );
        let handle = chain.handle.clone();
        let now = std::time::Instant::now();
        let mut relay = crate::tx_relay::TxRelay::new(now);
        let honest = crate::p2p_bounds::PeerId::new(1);
        let other = crate::p2p_bounds::PeerId::new(2);
        for peer in [honest, other] {
            relay.add_peer(
                peer,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Outbound,
                now,
            );
        }

        let parent = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: coin_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(std::slice::from_ref(
                    &witness_script,
                )),
            }],
            vec![crate::transaction::TxOut {
                value: coin_value - 1_000,
                script_pubkey: p2wsh.clone(),
            }],
            0,
        )
        .unwrap();
        let mut bad_inputs = parent.inputs().to_vec();
        bad_inputs[0].witness = crate::mempool_accept::support::witness(&[vec![0x00]]);
        let parent_bad =
            crate::transaction::Transaction::new(2, bad_inputs, parent.outputs().to_vec(), 0)
                .unwrap();
        assert_eq!(parent_bad.txid(), parent.txid());
        assert_ne!(parent_bad.wtxid(), parent.wtxid());

        let child = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(&[witness_script]),
            }],
            vec![crate::transaction::TxOut {
                value: coin_value - 2_000,
                script_pubkey: p2wsh,
            }],
            0,
        )
        .unwrap();

        let conditions = crate::tx_relay::Conditions {
            now,
            is_initial_download: false,
            min_sat_per_kvb: 0,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let child_entry = crate::protocol::TxEntry::Wtxid(child.wtxid());
            relay.receive_inv(honest, &[child_entry], now);
            let job = relay.next_job(&conditions).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            let outbounds = relay.finish_job(done, now).unwrap();
            assert_eq!(
                outbounds,
                vec![(
                    honest,
                    crate::tx_relay::Outbound::GetData(crate::protocol::TxEntries::request(
                        [crate::protocol::TxHash::Wtxid(child.wtxid())].into_iter(),
                    )),
                )]
            );

            assert!(
                relay
                    .receive_transaction(honest, child.clone(), None)
                    .is_some()
            );
            let job = relay.next_job(&conditions).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();
            assert_eq!(relay.orphan_count(), 1);

            let parent_txid_hash = crate::protocol::TxHash::Txid(parent.txid());
            let job = relay.next_job(&conditions).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            let outbounds = relay.finish_job(done, now).unwrap();
            assert_eq!(
                outbounds,
                vec![(
                    honest,
                    crate::tx_relay::Outbound::GetData(crate::protocol::TxEntries::request(
                        [parent_txid_hash].into_iter(),
                    )),
                )]
            );
            assert!(relay.peer_has_in_flight(honest, parent_txid_hash));

            let bad_entry = crate::protocol::TxEntry::Wtxid(parent_bad.wtxid());
            relay.receive_inv(other, &[bad_entry], now);
            let job = relay.next_job(&conditions).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            let outbounds = relay.finish_job(done, now).unwrap();
            assert_eq!(
                outbounds,
                vec![(
                    other,
                    crate::tx_relay::Outbound::GetData(crate::protocol::TxEntries::request(
                        [crate::protocol::TxHash::Wtxid(parent_bad.wtxid())].into_iter(),
                    )),
                )]
            );

            assert!(
                relay
                    .receive_transaction(other, parent_bad.clone(), None)
                    .is_some()
            );
            let job = relay.next_job(&conditions).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();

            assert!(relay.peer_has_in_flight(honest, parent_txid_hash));
            assert!(
                relay
                    .receive_transaction(honest, parent.clone(), None)
                    .is_some()
            );
            let job = relay.next_job(&conditions).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();

            let job = relay.next_job(&conditions).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();

            let txids = handle.mempool_txids().await.unwrap().unwrap();
            assert!(txids.contains(&parent.txid()));
            assert!(txids.contains(&child.txid()));
            assert_eq!(relay.orphan_count(), 0);
        });
    }

    fn sim_headers_message(headers: &[crate::block::BlockHeader]) -> crate::transport::Message {
        sim_transport_message(
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(headers),
        )
    }

    fn sim_pong_message(nonce: u64) -> crate::transport::Message {
        sim_transport_message(crate::protocol::PONG, &nonce.to_le_bytes())
    }

    struct ChainSyncSimManager {
        inner: crate::peer_manager::PeerManager<super::SimGroupMapper>,
        chain: crate::chain::Chain,
        all_headers: Vec<crate::block::BlockHeader>,
        blocks: crate::net_processing::Blocks,
        base_instant: std::time::Instant,
        peers: std::collections::BTreeMap<
            super::PeerId,
            (std::net::SocketAddr, crate::net_processing::SyncedState),
        >,
        honest_addrs: std::collections::BTreeSet<std::net::SocketAddr>,
        disconnect_errors: Vec<(
            super::PeerId,
            std::net::SocketAddr,
            super::SimTime,
            crate::net_processing::PeerError,
        )>,
        next_nonce: u64,
    }

    impl ChainSyncSimManager {
        fn new(
            nodes: &[super::SimNodeConfig],
            initial_height: usize,
            total_headers: usize,
        ) -> Self {
            assert!(initial_height < total_headers);
            let all_headers = crate::fixtures::headers_on_genesis(total_headers);
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            for batch in crate::protocol::Headers::batches(all_headers[..initial_height].to_vec()) {
                chain
                    .extend(batch, crate::fixtures::CLOCK)
                    .expect("initial headers extend");
            }
            assert_eq!(chain.tip().height(), initial_height);
            let mut addrman = crate::addrman::AddrMan::new(
                [1; 32],
                super::ADDR_NETWORK,
                super::SimGroupMapper::from_nodes(nodes),
            );
            let mut rng = super::SimRng::new(900_001);
            for node in nodes {
                addrman.add(node.addr, 0, 0, node.addr.ip(), 0, 0, &mut rng);
            }
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::automatic_with_manual(std::iter::empty::<
                    std::net::SocketAddr,
                >()),
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .expect("valid peer manager config");
            let inner = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let honest_addrs = nodes
                .iter()
                .filter(|node| node.behavior == super::NodeBehavior::Honest)
                .map(|node| node.addr)
                .collect();
            Self {
                inner,
                chain,
                all_headers,
                blocks: crate::net_processing::Blocks::new(),
                base_instant: std::time::Instant::now(),
                peers: std::collections::BTreeMap::new(),
                honest_addrs,
                disconnect_errors: Vec::new(),
                next_nonce: 1,
            }
        }

        fn instant_at(&self, now: super::SimTime) -> std::time::Instant {
            self.base_instant + std::time::Duration::from_millis(now.as_millis())
        }

        fn make_synced_peer(&mut self, now: super::SimTime) -> crate::net_processing::SyncedState {
            let instant = self.instant_at(now);
            let work_min = crate::pow::chain_work_min(self.chain.network());
            let salt = crate::headerssync::Salt::new([7, 11], 0);
            let syncing = crate::net_processing::SyncingState::new(
                &self.chain,
                work_min,
                salt,
                i64::try_from(crate::fixtures::CLOCK).expect("clock fits in i64"),
            );
            let nonce = self.next_nonce;
            self.next_nonce += 1;
            let (syncing, _, _) = syncing
                .tick(&self.chain, instant, nonce)
                .expect("initial syncing tick succeeds");
            let pong = sim_pong_message(nonce);
            let syncing = match syncing
                .receive_step(
                    &mut self.chain,
                    Some(&mut self.blocks),
                    &pong,
                    crate::fixtures::CLOCK,
                    instant,
                )
                .expect("initial pong succeeds")
            {
                crate::net_processing::SyncingStateStep::Done(
                    crate::net_processing::SyncingStateReceived::NoReply(state),
                ) => state,
                other => panic!("unexpected pong outcome: {other:?}"),
            };
            let empty = sim_headers_message(&[]);
            match syncing
                .receive_step(
                    &mut self.chain,
                    Some(&mut self.blocks),
                    &empty,
                    crate::fixtures::CLOCK,
                    instant,
                )
                .expect("empty headers transitions to synced")
            {
                crate::net_processing::SyncingStateStep::Done(
                    crate::net_processing::SyncingStateReceived::Synced(state, _),
                ) => *state,
                other => panic!("unexpected syncing outcome: {other:?}"),
            }
        }

        fn translate_pm_actions(
            &mut self,
            pm_actions: &[crate::peer_manager::PeerAction],
            actions: &mut Vec<super::PeerAction>,
        ) {
            for action in pm_actions {
                match *action {
                    crate::peer_manager::PeerAction::Dial { addr, role } => {
                        if let Some(socket) = addr.socket_addr() {
                            actions.push(super::PeerAction::Dial { addr: socket, role });
                        }
                    }
                    crate::peer_manager::PeerAction::SendGetAddr { peer } => {
                        actions.push(super::PeerAction::Send {
                            peer,
                            message: super::SimMessage::GetAddr,
                        });
                    }
                    crate::peer_manager::PeerAction::Disconnect { peer, .. } => {
                        self.peers.remove(&peer);
                        actions.push(super::PeerAction::Disconnect { peer });
                    }
                }
            }
        }

        fn disconnect_with_error(
            &mut self,
            peer: super::PeerId,
            addr: std::net::SocketAddr,
            now: super::SimTime,
            err: crate::net_processing::PeerError,
            rng: &mut super::SimRng,
            actions: &mut Vec<super::PeerAction>,
        ) {
            self.disconnect_errors.push((peer, addr, now, err));
            self.peers.remove(&peer);
            let mut pm_actions = Vec::new();
            self.inner.handle(
                crate::peer_manager::PeerEvent::Disconnected {
                    peer,
                    now_secs: now.as_secs(),
                },
                rng,
                &mut pm_actions,
            );
            actions.push(super::PeerAction::Disconnect { peer });
            self.translate_pm_actions(&pm_actions, actions);
        }
    }

    impl super::PeerManager for ChainSyncSimManager {
        fn handle(
            &mut self,
            event: super::PeerEvent,
            rng: &mut super::SimRng,
            actions: &mut Vec<super::PeerAction>,
        ) {
            let mut pm_actions = Vec::new();
            match event {
                super::PeerEvent::Connected {
                    peer,
                    addr,
                    role,
                    now,
                    ..
                } => {
                    self.inner.handle(
                        crate::peer_manager::PeerEvent::Connected {
                            peer,
                            addr: addr.into(),
                            role,
                            now_secs: now.as_secs(),
                        },
                        rng,
                        &mut pm_actions,
                    );
                    if self.inner.peer(peer).is_some() {
                        let state = self.make_synced_peer(now);
                        self.peers.insert(peer, (addr, state));
                    }
                    self.translate_pm_actions(&pm_actions, actions);
                }
                super::PeerEvent::DialFailed { addr, role, now } => {
                    self.inner.handle(
                        crate::peer_manager::PeerEvent::DialFailed {
                            addr: addr.into(),
                            role,
                            now_secs: now.as_secs(),
                        },
                        rng,
                        &mut pm_actions,
                    );
                    self.translate_pm_actions(&pm_actions, actions);
                }
                super::PeerEvent::PreHandshakeMessage { .. } => {}
                super::PeerEvent::Message { peer, message, now } => {
                    let Some((addr, state)) = self.peers.remove(&peer) else {
                        return;
                    };
                    let instant = self.instant_at(now);
                    let wire = match message {
                        super::SimMessage::BlockInv => {
                            assert!(!self.honest_addrs.contains(&addr));
                            Some(sim_transport_message(
                                crate::protocol::INV,
                                &crate::fixtures::inv_payload(&[2]),
                            ))
                        }
                        super::SimMessage::Headers { tip_height, count } => {
                            let end = usize::try_from(tip_height).expect("height fits in usize");
                            let start = end
                                .checked_sub(usize::from(count))
                                .expect("valid header range");
                            assert!(count <= super::HEADERS_PER_MESSAGE_MAX);
                            assert!(end <= self.all_headers.len());
                            Some(sim_headers_message(&self.all_headers[start..end]))
                        }
                        super::SimMessage::Pong(nonce) => Some(sim_pong_message(nonce)),
                        _ => None,
                    };
                    let Some(wire) = wire else {
                        self.peers.insert(peer, (addr, state));
                        return;
                    };
                    match state.receive_step_non_block(
                        &mut self.chain,
                        &mut self.blocks,
                        &wire,
                        crate::fixtures::CLOCK,
                        instant,
                    ) {
                        Ok(crate::net_processing::SyncedStateStep::Done(next_state, _)) => {
                            self.peers.insert(peer, (addr, next_state));
                        }
                        Ok(crate::net_processing::SyncedStateStep::Commit(..)) => {
                            panic!("in-memory chain commits synchronously");
                        }
                        Err(err) => {
                            self.disconnect_with_error(peer, addr, now, err, rng, actions);
                        }
                    }
                }
                super::PeerEvent::Tick { now } => {
                    let instant = self.instant_at(now);
                    let peer_ids: Vec<super::PeerId> = self.peers.keys().copied().collect();
                    for peer in peer_ids {
                        let (addr, mut state) =
                            self.peers.remove(&peer).expect("listed peer is connected");
                        if self.honest_addrs.contains(&addr) && now.as_secs().is_multiple_of(10) {
                            state.request_headers_resync();
                        }
                        let nonce = self.next_nonce;
                        self.next_nonce += 1;
                        match state.tick(&self.chain, None, instant, nonce) {
                            Ok((next_state, outbound, _wake)) => {
                                let (outbounds, _) = outbound.into_parts();
                                for item in outbounds {
                                    match item {
                                        crate::net_processing::PeerOutbound::Ping(n) => {
                                            actions.push(super::PeerAction::Send {
                                                peer,
                                                message: super::SimMessage::Ping(n),
                                            });
                                        }
                                        crate::net_processing::PeerOutbound::GetHeaders(
                                            request,
                                        ) => {
                                            let (_, height) = self
                                                .chain
                                                .header_work_and_height(request.locator()[0])
                                                .expect("locator starts on the simulated chain");
                                            actions.push(super::PeerAction::Send {
                                                peer,
                                                message: super::SimMessage::GetHeaders {
                                                    from_height: u64::try_from(height)
                                                        .expect("height fits in u64"),
                                                },
                                            });
                                        }
                                        crate::net_processing::PeerOutbound::SendHeaders => {}
                                        other => panic!("unexpected outbound: {other:?}"),
                                    }
                                }
                                self.peers.insert(peer, (addr, next_state));
                            }
                            Err(err) => {
                                self.disconnect_with_error(peer, addr, now, err, rng, actions);
                            }
                        }
                    }
                    self.inner.handle(
                        crate::peer_manager::PeerEvent::Tick {
                            now_secs: now.as_secs(),
                        },
                        rng,
                        &mut pm_actions,
                    );
                    self.translate_pm_actions(&pm_actions, actions);
                }
                super::PeerEvent::Disconnected { peer, now } => {
                    self.peers.remove(&peer);
                    self.inner.handle(
                        crate::peer_manager::PeerEvent::Disconnected {
                            peer,
                            now_secs: now.as_secs(),
                        },
                        rng,
                        &mut pm_actions,
                    );
                    self.translate_pm_actions(&pm_actions, actions);
                }
            }
        }

        fn snapshot(&self) -> super::ManagerSnapshot {
            let peers = self
                .inner
                .peers()
                .map(|peer| super::ConnectedPeerView {
                    peer: peer.peer(),
                    group: super::netgroup_to_sim_group(peer.group()),
                    role: peer.role(),
                    in_flight: 0,
                })
                .collect();
            super::ManagerSnapshot {
                peers,
                best_tip_height: u64::try_from(self.chain.tip().height())
                    .expect("height fits in u64"),
            }
        }

        fn addresses(&self) -> super::AddressView {
            super::AddressView::default()
        }
    }

    #[test]
    fn stale_header_replay_peer_disconnects_with_chain_sync_timeout() {
        const INITIAL_HEIGHT: usize = 2_005;
        const TOTAL_HEADERS: usize = 2_100;
        let honest_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 0, 1)),
            8333,
        );
        let stale_addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 2, 0, 1)),
            8333,
        );
        let nodes = vec![
            super::SimNodeConfig {
                addr: honest_addr,
                group: super::NetGroup::Asn(1),
                behavior: super::NodeBehavior::Honest,
                reachable: true,
                initial_height: u64::try_from(INITIAL_HEIGHT).expect("height fits in u64"),
            },
            super::SimNodeConfig {
                addr: stale_addr,
                group: super::NetGroup::Asn(2),
                behavior: super::NodeBehavior::StaleHeaderReplay,
                reachable: true,
                initial_height: u64::try_from(INITIAL_HEIGHT).expect("height fits in u64"),
            },
        ];
        let config = super::SimConfig {
            nodes: nodes.clone(),
            latency_min: super::SimDuration::from_millis(50),
            latency_max: super::SimDuration::from_millis(100),
            tick_interval: super::SimDuration::from_secs(1),
            block_interval: Some(super::SimDuration::from_secs(60)),
            drop_bps: 0,
            bounds: super::PeerBounds::DEFAULT,
            liveness_bound: super::SimDuration::from_mins(5),
        };
        let manager = ChainSyncSimManager::new(&nodes, INITIAL_HEIGHT, TOTAL_HEADERS);
        let mut sim = super::Simulation::new(42_001, config, manager).expect("valid config");
        let limit = super::SimTime::ZERO.saturating_add(super::SimDuration::from_mins(30));
        sim.run_until(super::SimTime::from_millis(5_000), 500)
            .expect("both peers connect");
        let (&stale_peer, _) = sim
            .manager()
            .peers
            .iter()
            .find(|(_, (addr, _))| *addr == stale_addr)
            .expect("stale peer connected");
        let first_request = sim.connections[&stale_peer]
            .headers_pending_since
            .expect("the first tick starts a headers request");
        let grace = first_request.saturating_add(super::SimDuration::from_mins(20));
        let deadline = grace.saturating_add(super::HEADERS_TIMEOUT);
        for at in [grace, super::SimTime::from_millis(deadline.as_millis() - 1)] {
            sim.run_until(at, 50_000)
                .expect("simulation satisfies invariants");
            assert!(sim.manager().disconnect_errors.is_empty());
            let (_, state) = &sim.manager().peers[&stale_peer];
            assert!(sim.connections[&stale_peer].headers_pending_since.is_some());
            assert!(!state.is_synced());
            assert_eq!(
                state.best().unwrap().height(),
                usize::from(super::HEADERS_PER_MESSAGE_MAX)
            );
        }
        let outcome = sim
            .run_until(limit, 50_000)
            .expect("simulation satisfies invariants");
        let [(peer, addr, at, err)] = sim.manager().disconnect_errors.as_slice() else {
            panic!(
                "expected one disconnect: {:?}",
                sim.manager().disconnect_errors
            );
        };
        assert_eq!(*peer, stale_peer);
        assert_eq!(*addr, stale_addr);
        assert_eq!(*at, deadline);
        assert_eq!(*err, crate::net_processing::PeerError::ChainSyncTimeout);
        assert_eq!(outcome.end_time, limit);
        assert!(outcome.best_tip_height >= u64::try_from(INITIAL_HEIGHT + 29).unwrap());
        assert!(
            sim.manager()
                .peers
                .values()
                .any(|(addr, _)| *addr == honest_addr)
        );
    }

    #[test]
    fn historical_serving_gate_enforces_upload_target_and_ibd_across_workers() {
        use crate::serialize::Encode;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let now_secs = crate::net::clock();
            let dir = SimTempDir::new("historical-serving-gate");

            let raw_chain = crate::chain::Chain::open(
                network,
                &dir.0,
                now_secs,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let (chain_owner, chain_handle) =
                crate::chain_owner::ChainOwner::spawn_from_chain(raw_chain);

            let make_block = |height: usize,
                              prev: crate::block::BlockHeader,
                              time: u32|
             -> crate::block::Block {
                let mut script_sig =
                    crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                        .as_slice()
                        .to_vec();
                script_sig.extend_from_slice(&u32::try_from(height).unwrap().to_le_bytes());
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
                        value: 5_000_000_000,
                        script_pubkey: vec![0x51],
                    }],
                    0,
                )
                .unwrap();
                let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                    time,
                    bits: genesis.bits,
                    nonce: 0,
                });
                crate::block::Block {
                    header,
                    transactions: Some(crate::block::Transactions {
                        first: coinbase,
                        rest: Vec::new(),
                    }),
                }
            };

            let mut blocks = Vec::with_capacity(4);
            let mut prev = genesis;
            for height in 1..=3usize {
                let block = make_block(height, prev, prev.time + 1);
                assert!(
                    now_secs.saturating_sub(u64::from(block.header.time))
                        > crate::peer_control::UPLOAD_TARGET_HISTORICAL_BLOCK_AGE_SECS
                );
                let mut raw = Vec::new();
                block.encode(&mut raw);
                assert!(
                    chain_handle
                        .submit_block(raw, now_secs)
                        .await
                        .unwrap()
                        .is_ok()
                );
                prev = block.header;
                blocks.push(block);
            }
            let recent_block = make_block(4, prev, u32::try_from(now_secs).unwrap());
            let mut recent_raw = Vec::new();
            recent_block.encode(&mut recent_raw);
            assert!(
                chain_handle
                    .submit_block(recent_raw, now_secs)
                    .await
                    .unwrap()
                    .is_ok()
            );
            blocks.push(recent_block);

            {
                let mut runner =
                    crate::index::IndexRunner::with_block_filter_handle(chain_handle.clone())
                        .await
                        .unwrap();
                let index_fut = runner.run(|_| Ok::<(), std::io::Error>(()));
                let wait_fut = async {
                    loop {
                        if chain_handle.filter_height().await.unwrap() == Some(4) {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                };
                let mut index_fut = std::pin::pin!(index_fut);
                let mut wait_fut = std::pin::pin!(wait_fut);
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    std::future::poll_fn(|cx| {
                        if wait_fut.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(());
                        }
                        match index_fut.as_mut().poll(cx) {
                            std::task::Poll::Ready(Err(error)) => panic!("index error: {error:?}"),
                            std::task::Poll::Ready(Ok(never)) => match never {},
                            std::task::Poll::Pending => std::task::Poll::Pending,
                        }
                    }),
                )
                .await
                .expect("filter index must reach height 4");
            }

            let (mut bridge_runner, bridge_handle) =
                crate::utreexo_bridge::UtreexoBridgeRunner::open(
                    chain_handle.clone(),
                    dir.0.clone(),
                    1,
                )
                .await
                .unwrap();
            let bridge_task = tokio::spawn(async move {
                let _ = bridge_runner.run(|_| Ok(())).await;
            });
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    let snap = bridge_handle.snapshot();
                    if snap.status == crate::utreexo_bridge::UtreexoBridgeStatus::Running
                        && snap.height == 4
                    {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("utreexo bridge must reach height 4");

            let historical_hash = blocks[0].header.hash();
            let recent_hash = blocks[3].header.hash();
            let manual_addr: std::net::SocketAddr = "127.0.0.212:18444".parse().unwrap();

            let addrman = crate::addrman::AddrMan::new([0x41; 32], network, SimNoopGroup);
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Automatic {
                    full_slots: 8,
                    block_relay_slots: 2,
                    anchors: Vec::new(),
                    manual_peers: vec![crate::net::NetSocketAddr::from(manual_addr)],
                },
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(16)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let listener = crate::net::listen_p2p("127.0.0.1:0".parse().unwrap()).unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&chain_handle)
                .with_utreexo_bridge(bridge_handle.clone());
            let rpc_peers = crate::node::RpcPeers::default();
            let rpc_stale_tip = crate::node::RpcStaleTip::new(false);
            let mode = crate::node::PeerMode::Standalone;
            let limit = crate::peer_control::UploadTargetLimit::from_mib(144).unwrap();
            let services = crate::protocol::ServiceFlags::NETWORK_WITNESS
                .with(crate::protocol::ServiceFlags::COMPACT_FILTERS)
                .with(crate::protocol::ServiceFlags::BSPENT);

            let mut node = crate::node::Node::new_with_handle(
                chain_handle.clone(),
                peer_manager,
                super::SimRng::new(0x5150),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap()
            .with_local_services(services)
            .with_p2p_listener(listener)
            .with_serve_bspent(true)
            .with_utreexo_bridge(bridge_handle.clone())
            .with_max_upload_target(crate::peer_control::UploadTarget::Limited(limit));

            let make_getcfilters = |start_height: u32, stop_hash: bitcoin_hashes::sha256d::Hash| {
                let mut payload = Vec::new();
                crate::protocol::GetCFilters::new(
                    crate::protocol::BlockFilterType::Basic,
                    start_height,
                    stop_hash,
                )
                .encode(&mut payload);
                sim_transport_message(crate::protocol::GETCFILTERS, &payload)
            };
            let make_getcfheaders =
                |start_height: u32, stop_hash: bitcoin_hashes::sha256d::Hash| {
                    let mut payload = Vec::new();
                    crate::protocol::GetCFHeaders::new(
                        crate::protocol::BlockFilterType::Basic,
                        start_height,
                        stop_hash,
                    )
                    .encode(&mut payload);
                    sim_transport_message(crate::protocol::GETCFHEADERS, &payload)
                };
            let make_getcfcheckpt = |stop_hash: bitcoin_hashes::sha256d::Hash| {
                let mut payload = Vec::new();
                crate::protocol::GetCFCheckPt::new(
                    crate::protocol::BlockFilterType::Basic,
                    stop_hash,
                )
                .encode(&mut payload);
                sim_transport_message(crate::protocol::GETCFCHECKPT, &payload)
            };
            let make_getuproof = |block_hash: bitcoin_hashes::sha256d::Hash| {
                let payload = crate::protocol::GetUtreexoProof::all(block_hash).to_bytes();
                sim_transport_message(crate::protocol::GETUPROOF, &payload)
            };
            let make_getbspent = |block_hash: bitcoin_hashes::sha256d::Hash| {
                let payload = crate::protocol::GetBlockSpent::new(block_hash).to_bytes();
                sim_transport_message(crate::protocol::GETBSPENT, &payload)
            };

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let warmup_peer = super::PeerId::new(1);
            let mut warmup_rx = node
                .test_attach_serving_peer(
                    warmup_peer,
                    "127.0.0.210:18444".parse().unwrap(),
                    crate::peer_manager::PeerRole::Inbound,
                    crate::net_permissions::NetPermissions::NONE,
                    services,
                )
                .await;
            let chunk_bytes = usize::try_from(crate::storage::MIB_BYTES).unwrap();
            for _ in 0..limit.mib() {
                node.test_handle_conn_event(
                    crate::net::ConnToOwner::Sent {
                        peer_id: warmup_peer,
                        msg_type: crate::protocol::CFILTER,
                        wire_length: chunk_bytes,
                        traffic: crate::net::ConnTraffic::default(),
                    },
                    &mut on_log,
                )
                .await
                .unwrap();
            }
            let exhausted_stats = node.test_upload_target_stats();
            assert!(exhausted_stats.target_reached);
            assert!(!exhausted_stats.serve_historical_blocks);

            let recent_requests = [
                make_getcfilters(4, recent_hash),
                make_getcfheaders(4, recent_hash),
                make_getcfcheckpt(recent_hash),
                make_getuproof(recent_hash),
                make_getbspent(recent_hash),
            ];
            for request in recent_requests {
                node.test_handle_peer_message(warmup_peer, request, &mut on_log)
                    .await
                    .unwrap();
                let reply =
                    tokio::time::timeout(std::time::Duration::from_secs(5), warmup_rx.recv())
                        .await
                        .expect("recent tip serving timed out")
                        .expect("peer outbox closed unexpectedly");
                assert!(matches!(
                    reply,
                    crate::net::OwnerToConn::Send(
                        crate::net_processing::PeerOutbound::CFilter(_)
                            | crate::net_processing::PeerOutbound::CFHeaders(_)
                            | crate::net_processing::PeerOutbound::CFCheckPt(_)
                            | crate::net_processing::PeerOutbound::UProof(_)
                            | crate::net_processing::PeerOutbound::BlockSpent(_),
                        _
                    )
                ));
                assert!(node.test_is_peer_connected(warmup_peer));
            }

            let exempt_cases = [
                (
                    super::PeerId::new(30),
                    manual_addr,
                    crate::peer_manager::PeerRole::Manual,
                    crate::net_permissions::NetPermissions::NONE,
                ),
                (
                    super::PeerId::new(31),
                    "127.0.0.213:18444".parse().unwrap(),
                    crate::peer_manager::PeerRole::Inbound,
                    crate::net_permissions::NetPermissions::DOWNLOAD,
                ),
            ];
            for (peer_id, addr, role, permissions) in exempt_cases {
                let mut exempt_rx = node
                    .test_attach_serving_peer(peer_id, addr, role, permissions, services)
                    .await;
                let exempt_requests = [
                    make_getcfilters(1, historical_hash),
                    make_getcfheaders(1, historical_hash),
                    make_getcfcheckpt(historical_hash),
                    make_getuproof(historical_hash),
                    make_getbspent(historical_hash),
                ];
                for request in exempt_requests {
                    node.test_handle_peer_message(peer_id, request, &mut on_log)
                        .await
                        .unwrap();
                    let reply =
                        tokio::time::timeout(std::time::Duration::from_secs(5), exempt_rx.recv())
                            .await
                            .expect("exempt historical serving timed out")
                            .expect("exempt outbox closed");
                    assert!(matches!(
                        reply,
                        crate::net::OwnerToConn::Send(
                            crate::net_processing::PeerOutbound::CFilter(_)
                                | crate::net_processing::PeerOutbound::CFHeaders(_)
                                | crate::net_processing::PeerOutbound::CFCheckPt(_)
                                | crate::net_processing::PeerOutbound::UProof(_)
                                | crate::net_processing::PeerOutbound::BlockSpent(_),
                            _
                        )
                    ));
                    assert!(node.test_is_peer_connected(peer_id));
                }
            }

            let hostile_requests = [
                make_getcfilters(1, historical_hash),
                make_getcfilters(1, recent_hash),
                make_getcfheaders(1, historical_hash),
                make_getcfheaders(1, recent_hash),
                make_getcfcheckpt(historical_hash),
                make_getuproof(historical_hash),
                make_getbspent(historical_hash),
            ];
            for (index, request) in hostile_requests.into_iter().enumerate() {
                let peer_id = super::PeerId::new(10 + u64::try_from(index).unwrap());
                let addr: std::net::SocketAddr =
                    format!("127.0.0.{}:18444", 120 + index).parse().unwrap();
                let mut peer_rx = node
                    .test_attach_serving_peer(
                        peer_id,
                        addr,
                        crate::peer_manager::PeerRole::Inbound,
                        crate::net_permissions::NetPermissions::NONE,
                        services,
                    )
                    .await;
                node.test_handle_peer_message(peer_id, request, &mut on_log)
                    .await
                    .unwrap();
                let disconnect = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    loop {
                        let event = node
                            .test_recv_inbox_event()
                            .await
                            .expect("inbox closed unexpectedly");
                        if matches!(event, crate::net::ConnToOwner::DialFailed { .. }) {
                            continue;
                        }
                        break event;
                    }
                })
                .await
                .expect("upload target disconnect timed out");
                assert!(
                    matches!(
                        disconnect,
                        crate::net::ConnToOwner::DisconnectPolicy {
                            peer_id: got_peer,
                            reason: crate::peer_manager::DisconnectReason::UploadTarget,
                        } if got_peer == peer_id
                    ),
                    "unexpected inbox event at index {index} for {peer_id:?}: {disconnect:?}"
                );
                assert!(
                    peer_rx.try_recv().is_err(),
                    "hostile historical request must emit no response frame after quota exhaustion"
                );
                node.test_handle_conn_event(disconnect, &mut on_log)
                    .await
                    .unwrap();
                assert!(!node.test_is_peer_connected(peer_id));
            }

            bridge_task.abort();
            node.test_abort_all_tasks();
            drop(node);
            chain_owner.shutdown_without_flush().await.unwrap();

            let ibd_network = crate::chainparams::Network::Signet;
            let ibd_dir = SimTempDir::new("historical-serving-gate-ibd");
            let ibd_chain = crate::chain::Chain::open(
                ibd_network,
                &ibd_dir.0,
                now_secs,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let (ibd_owner, ibd_handle) =
                crate::chain_owner::ChainOwner::spawn_from_chain(ibd_chain);
            assert!(ibd_handle.snapshot().is_initial_download(now_secs));

            {
                let mut runner =
                    crate::index::IndexRunner::with_block_filter_handle(ibd_handle.clone())
                        .await
                        .unwrap();
                let index_fut = runner.run(|_| Ok::<(), std::io::Error>(()));
                let wait_fut = async {
                    loop {
                        if ibd_handle.filter_height().await.unwrap() == Some(0) {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                };
                let mut index_fut = std::pin::pin!(index_fut);
                let mut wait_fut = std::pin::pin!(wait_fut);
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    std::future::poll_fn(|cx| {
                        if wait_fut.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(());
                        }
                        match index_fut.as_mut().poll(cx) {
                            std::task::Poll::Ready(Err(error)) => panic!("index error: {error:?}"),
                            std::task::Poll::Ready(Ok(never)) => match never {},
                            std::task::Poll::Pending => std::task::Poll::Pending,
                        }
                    }),
                )
                .await
                .expect("signet genesis filter index must initialize");
            }

            let ibd_addrman = crate::addrman::AddrMan::new([0x42; 32], ibd_network, SimNoopGroup);
            let ibd_pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Automatic {
                    full_slots: 8,
                    block_relay_slots: 2,
                    anchors: Vec::new(),
                    manual_peers: Vec::new(),
                },
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(8)
            .unwrap();
            let ibd_peer_manager =
                crate::peer_manager::PeerManager::new(ibd_pm_config, ibd_addrman);
            let ibd_listener = crate::net::listen_p2p("127.0.0.1:0".parse().unwrap()).unwrap();
            let ibd_metrics = crate::metrics::Metrics::from_handle(&ibd_handle);
            let ibd_rpc_peers = crate::node::RpcPeers::default();
            let ibd_rpc_stale_tip = crate::node::RpcStaleTip::new(false);
            let mut ibd_node = crate::node::Node::new_with_handle(
                ibd_handle.clone(),
                ibd_peer_manager,
                super::SimRng::new(0x5151),
                &crate::node::PeerMode::Automatic {
                    manual_peers: Vec::new(),
                },
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &ibd_metrics,
                &ibd_rpc_peers,
                &ibd_rpc_stale_tip,
                None,
            )
            .unwrap()
            .with_local_services(services)
            .with_p2p_listener(ibd_listener)
            .with_serve_bspent(true);

            let ibd_genesis_hash = ibd_network.genesis().hash();
            let encode_signet = |msg_type: crate::protocol::MessageType, payload: &[u8]| {
                let frame = crate::transport::encode(ibd_network, msg_type, payload);
                let (header, rest) = frame.split_first_chunk().unwrap();
                let header = crate::transport::decode_header(ibd_network, header).unwrap();
                crate::transport::check_payload(header, rest.to_vec()).unwrap()
            };
            let make_ibd_requests = || {
                let mut cfilters = Vec::new();
                crate::protocol::GetCFilters::new(
                    crate::protocol::BlockFilterType::Basic,
                    0,
                    ibd_genesis_hash,
                )
                .encode(&mut cfilters);
                let mut cfheaders = Vec::new();
                crate::protocol::GetCFHeaders::new(
                    crate::protocol::BlockFilterType::Basic,
                    0,
                    ibd_genesis_hash,
                )
                .encode(&mut cfheaders);
                let mut cfcheckpt = Vec::new();
                crate::protocol::GetCFCheckPt::new(
                    crate::protocol::BlockFilterType::Basic,
                    ibd_genesis_hash,
                )
                .encode(&mut cfcheckpt);
                let uproof = crate::protocol::GetUtreexoProof::all(ibd_genesis_hash).to_bytes();
                let bspent = crate::protocol::GetBlockSpent::new(ibd_genesis_hash).to_bytes();
                [
                    encode_signet(crate::protocol::GETCFILTERS, &cfilters),
                    encode_signet(crate::protocol::GETCFHEADERS, &cfheaders),
                    encode_signet(crate::protocol::GETCFCHECKPT, &cfcheckpt),
                    encode_signet(crate::protocol::GETUPROOF, &uproof),
                    encode_signet(crate::protocol::GETBSPENT, &bspent),
                ]
            };

            let ibd_unpriv = super::PeerId::new(1);
            let mut ibd_unpriv_rx = ibd_node
                .test_attach_serving_peer(
                    ibd_unpriv,
                    "127.0.0.220:38333".parse().unwrap(),
                    crate::peer_manager::PeerRole::Inbound,
                    crate::net_permissions::NetPermissions::NONE,
                    services,
                )
                .await;
            for request in make_ibd_requests() {
                ibd_node
                    .test_handle_peer_message(ibd_unpriv, request, &mut on_log)
                    .await
                    .unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert!(
                ibd_unpriv_rx.try_recv().is_err(),
                "unprivileged peer must receive no response during IBD"
            );
            assert!(ibd_node.test_is_peer_connected(ibd_unpriv));

            let ibd_malformed = super::PeerId::new(3);
            let _ibd_malformed_rx = ibd_node
                .test_attach_serving_peer(
                    ibd_malformed,
                    "127.0.0.222:38333".parse().unwrap(),
                    crate::peer_manager::PeerRole::Inbound,
                    crate::net_permissions::NetPermissions::NONE,
                    services,
                )
                .await;
            ibd_node
                .test_handle_peer_message(
                    ibd_malformed,
                    encode_signet(crate::protocol::GETCFILTERS, &[0u8; 5]),
                    &mut on_log,
                )
                .await
                .unwrap();
            assert!(
                !ibd_node.test_is_peer_connected(ibd_malformed),
                "malformed BIP157 request must still disconnect peer during IBD"
            );

            let ibd_download = super::PeerId::new(2);
            let mut ibd_download_rx = ibd_node
                .test_attach_serving_peer(
                    ibd_download,
                    "127.0.0.221:38333".parse().unwrap(),
                    crate::peer_manager::PeerRole::Inbound,
                    crate::net_permissions::NetPermissions::DOWNLOAD,
                    services,
                )
                .await;
            for request in make_ibd_requests() {
                ibd_node
                    .test_handle_peer_message(ibd_download, request, &mut on_log)
                    .await
                    .unwrap();
                let reply =
                    tokio::time::timeout(std::time::Duration::from_secs(5), ibd_download_rx.recv())
                        .await
                        .expect("download-permitted peer timed out during IBD")
                        .expect("download-permitted outbox closed");
                assert!(matches!(reply, crate::net::OwnerToConn::Send(_, _)));
                assert!(ibd_node.test_is_peer_connected(ibd_download));
            }

            ibd_node.test_abort_all_tasks();
            drop(ibd_node);
            ibd_owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn stalled_inbound_max_frames_do_not_block_honest_outbound_or_exceed_bounds() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            use crate::bip324::{Bip324Cipher, Role};
            use tokio::io::AsyncWriteExt;

            let network = crate::chainparams::Network::Regtest;
            let budget = crate::net::ReceiveBudget::new();
            let max_payload = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
            let v1_max_frame =
                crate::transport::encode(network, crate::protocol::BLOCK, &vec![0xaa; max_payload]);
            let v1_header = v1_max_frame[..crate::transport::MESSAGE_HEADER_SIZE].to_vec();

            let v2_cipher = |seed: u8, role: Role| {
                crate::transport::V2Transport::new(Bip324Cipher::from_shared_secret(
                    &[seed; crate::bip324::KEY_LEN],
                    network,
                    role,
                ))
            };

            let v1_stalled_count = 18_u64;
            let v2_stalled_count = 18_u64;
            let total_stalled = v1_stalled_count + v2_stalled_count;
            assert!(total_stalled >= 34);

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let mut stalled_remotes = Vec::with_capacity(usize::try_from(total_stalled).unwrap());
            let mut stalled_sockets = Vec::with_capacity(usize::try_from(total_stalled).unwrap());
            for idx in 0..v1_stalled_count {
                let peer_id = super::PeerId::new(1_000 + idx);
                let accept = tokio::spawn({
                    let header = v1_header.clone();
                    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                    async move { (stream, header) }
                });
                let (mut remote, _) = listener.accept().await.unwrap();
                let (client, header) = accept.await.unwrap();
                remote.write_all(&header).await.unwrap();
                let peer_budget = budget
                    .register_peer(peer_id, crate::peer_manager::PeerRole::Inbound)
                    .await;
                let socket = crate::net::PeerSocket::v1(client, network);
                stalled_remotes.push(remote);
                stalled_sockets.push((peer_id, socket, peer_budget));
            }
            for idx in 0..v2_stalled_count {
                let peer_id = super::PeerId::new(2_000 + idx);
                let seed = u8::try_from(idx + 1).unwrap();
                let mut sender = v2_cipher(seed, Role::Responder);
                let v2_frame = sender.encode(crate::protocol::BLOCK, &vec![0xbb; max_payload]);
                let length_prefix = v2_frame[..crate::bip324::LENGTH_LEN].to_vec();
                let client = tokio::net::TcpStream::connect(addr).await.unwrap();
                let (mut remote, _) = listener.accept().await.unwrap();
                remote.write_all(&length_prefix).await.unwrap();
                let peer_budget = budget
                    .register_peer(peer_id, crate::peer_manager::PeerRole::Inbound)
                    .await;
                let socket =
                    crate::net::PeerSocket::v2(client, Box::new(v2_cipher(seed, Role::Initiator)));
                stalled_remotes.push(remote);
                stalled_sockets.push((peer_id, socket, peer_budget));
            }

            tokio::time::pause();
            let mut stalled_tasks = Vec::with_capacity(stalled_sockets.len());
            for (peer_id, mut socket, peer_budget) in stalled_sockets {
                stalled_tasks.push(tokio::spawn(async move {
                    let result = socket.receive_bounded(&peer_budget).await;
                    (peer_id, result)
                }));
            }

            let v1_chunk_max =
                crate::transport::MESSAGE_HEADER_SIZE + crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES;
            let v2_chunk_max =
                crate::bip324::LENGTH_LEN + crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES;
            let expected_inbound_total = usize::try_from(v1_stalled_count).unwrap() * v1_chunk_max
                + usize::try_from(v2_stalled_count).unwrap() * v2_chunk_max;
            for _ in 0..64 {
                if budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Inbound)
                    == expected_inbound_total
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(
                budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Inbound),
                expected_inbound_total
            );
            assert!(
                budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Inbound)
                    <= crate::p2p_bounds::INBOUND_RECEIVE_MEMORY_BYTES_MAX
            );
            assert!(budget.global_receive_bytes() <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);
            for idx in 0..v1_stalled_count {
                assert_eq!(
                    budget.peer_receive_bytes(super::PeerId::new(1_000 + idx)),
                    v1_chunk_max
                );
            }
            for idx in 0..v2_stalled_count {
                assert_eq!(
                    budget.peer_receive_bytes(super::PeerId::new(2_000 + idx)),
                    v2_chunk_max
                );
            }

            let honest_client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (mut honest_remote, _) = listener.accept().await.unwrap();
            let honest_peer = super::PeerId::new(9_001);
            let honest_budget = budget
                .register_peer(honest_peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            let mut honest_socket = crate::net::PeerSocket::v1(honest_client, network);

            let pong_frame =
                crate::transport::encode(network, crate::protocol::PONG, &77_u64.to_le_bytes());
            let headers_frame = crate::transport::encode(network, crate::protocol::HEADERS, &[0u8]);
            let block_frame = v1_max_frame.clone();
            let writer = tokio::spawn(async move {
                honest_remote.write_all(&pong_frame).await.unwrap();
                honest_remote.write_all(&headers_frame).await.unwrap();
                honest_remote.write_all(&block_frame).await.unwrap();
                honest_remote
            });

            let (pong_msg, pong_permit) =
                honest_socket.receive_bounded(&honest_budget).await.unwrap();
            assert_eq!(pong_msg.msg_type(), crate::protocol::PONG);
            assert_eq!(pong_permit.bytes(), pong_msg.wire_length());
            drop(pong_permit);

            let (headers_msg, headers_permit) =
                honest_socket.receive_bounded(&honest_budget).await.unwrap();
            assert_eq!(headers_msg.msg_type(), crate::protocol::HEADERS);
            assert_eq!(headers_permit.bytes(), headers_msg.wire_length());
            drop(headers_permit);

            let (block_msg, block_permit) =
                honest_socket.receive_bounded(&honest_budget).await.unwrap();
            assert_eq!(block_msg.msg_type(), crate::protocol::BLOCK);
            assert_eq!(block_msg.payload().len(), max_payload);
            assert_eq!(block_permit.bytes(), block_msg.wire_length());
            assert!(budget.global_receive_bytes() <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);
            drop(block_permit);
            let _honest_remote = writer.await.unwrap();

            tokio::time::advance(
                crate::net::PARTIAL_FRAME_PROGRESS_TIMEOUT + std::time::Duration::from_secs(1),
            )
            .await;
            let mut discouraged = crate::misbehavior::Discouraged::new();
            for (index, task) in stalled_tasks.into_iter().enumerate() {
                let (_peer_id, result) = task.await.unwrap();
                let err = result.unwrap_err();
                assert!(matches!(err, crate::net::ReceiveError::PartialFrameTimeout));
                let run_err = crate::net::RunError::from(err);
                let violation = crate::misbehavior::Violation::of_run(&run_err);
                assert_eq!(
                    violation,
                    Some(crate::misbehavior::Violation::PartialFrameTimeout)
                );
                let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    198,
                    51,
                    100,
                    u8::try_from(index + 1).unwrap(),
                ));
                discouraged.punish(ip, violation);
                assert!(discouraged.contains(ip));
            }
            drop(stalled_remotes);
            assert_eq!(
                budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Inbound),
                0
            );
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn saturated_inbound_pool_streaming_max_frames_cannot_stall_outbound_reads() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            use tokio::io::AsyncWriteExt;

            let network = crate::chainparams::Network::Regtest;
            let budget = crate::net::ReceiveBudget::new();
            let max_payload = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
            let max_frame =
                crate::transport::encode(network, crate::protocol::BLOCK, &vec![0xcc; max_payload]);

            let inbound_count = 36_u64;
            let mut inbound_budgets = Vec::with_capacity(usize::try_from(inbound_count).unwrap());
            let mut inbound_permits = Vec::new();
            let mut remaining = crate::p2p_bounds::INBOUND_RECEIVE_MEMORY_BYTES_MAX;
            for idx in 0..inbound_count {
                let peer_id = super::PeerId::new(5_000 + idx);
                let peer_budget = budget
                    .register_peer(peer_id, crate::peer_manager::PeerRole::Inbound)
                    .await;
                if remaining > 0 {
                    let take = remaining.min(max_frame.len());
                    inbound_permits.push(peer_budget.acquire(take).await);
                    remaining -= take;
                }
                inbound_budgets.push(peer_budget);
            }
            assert_eq!(
                budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Inbound),
                crate::p2p_bounds::INBOUND_RECEIVE_MEMORY_BYTES_MAX
            );
            assert_eq!(
                budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Outbound),
                0
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (mut remote, _) = listener.accept().await.unwrap();

            let outbound_peer = super::PeerId::new(9_999);
            let outbound_budget = budget
                .register_peer(outbound_peer, crate::peer_manager::PeerRole::BlockRelayOnly)
                .await;
            let mut outbound_socket = crate::net::PeerSocket::v1(client, network);

            let pong_frame =
                crate::transport::encode(network, crate::protocol::PONG, &99_u64.to_le_bytes());
            let headers_frame = crate::transport::encode(network, crate::protocol::HEADERS, &[0u8]);
            let block_frame = max_frame.clone();
            let writer = tokio::spawn(async move {
                remote.write_all(&pong_frame).await.unwrap();
                remote.write_all(&headers_frame).await.unwrap();
                remote.write_all(&block_frame).await.unwrap();
            });

            let (pong, p1) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                outbound_socket.receive_bounded(&outbound_budget),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(pong.msg_type(), crate::protocol::PONG);
            drop(p1);

            let (headers, p2) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                outbound_socket.receive_bounded(&outbound_budget),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(headers.msg_type(), crate::protocol::HEADERS);
            drop(p2);

            let (block, p3) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                outbound_socket.receive_bounded(&outbound_budget),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(block.msg_type(), crate::protocol::BLOCK);
            assert_eq!(block.payload().len(), max_payload);
            assert_eq!(p3.bytes(), max_frame.len());
            assert!(budget.global_receive_bytes() <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);
            drop(p3);
            writer.await.unwrap();

            drop(inbound_permits);
            drop(inbound_budgets);
            drop(outbound_budget);
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn mempool_bounds_replacements_and_verifies_scripts_before_staging() {
        const COIN_VALUE: i64 = 1_000_000;
        let script = crate::mempool_accept::support::witness_script_hash(&[
            crate::mempool_accept::support::OP_TRUE,
        ]);
        let confirmed = |tag: u8| crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([tag; 32]),
            vout: 0,
        };
        let genesis = crate::mempool_accept::support::NETWORK.genesis().time;
        let coins = (1..=4_u8)
            .map(|tag| {
                (
                    confirmed(tag),
                    crate::mempool_accept::support::coin(script.clone(), COIN_VALUE, 1, false),
                )
            })
            .collect();
        let mut chain =
            crate::mempool_accept::support::chain_at(&[genesis + 1, genesis + 2], coins);
        let mut pool =
            crate::mempool::Mempool::new(std::num::NonZeroUsize::new(100_000_000).unwrap(), 7);
        let build_tx =
            |inputs: &[crate::transaction::OutPoint], stack: &[Vec<u8>], output_value: i64| {
                let tx_inputs = inputs
                    .iter()
                    .map(|&previous_output| crate::transaction::TxIn {
                        previous_output,
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::mempool_accept::support::witness(stack),
                    })
                    .collect();
                let outputs = vec![crate::transaction::TxOut {
                    value: output_value,
                    script_pubkey: script.clone(),
                }];
                crate::transaction::Transaction::new(2, tx_inputs, outputs, 0).unwrap()
            };
        let valid_stack = [vec![crate::mempool_accept::support::OP_TRUE]];
        let populate = |pool: &mut crate::mempool::Mempool,
                        chain: &mut crate::chain::ChainInner,
                        root: crate::transaction::OutPoint,
                        count: usize| {
            let mut prev = root;
            let mut value = COIN_VALUE;
            for _ in 0..count {
                value -= 500;
                let tx = build_tx(&[prev], &valid_stack, value);
                assert_eq!(pool.accept(chain, tx.clone(), 0), Ok(()));
                prev = crate::transaction::OutPoint {
                    txid: tx.txid(),
                    vout: 0,
                };
            }
        };

        populate(&mut pool, &mut chain, confirmed(1), 64);
        populate(&mut pool, &mut chain, confirmed(2), 37);
        populate(&mut pool, &mut chain, confirmed(3), 10);

        let before_invalid = pool.staging_activity();
        for round in 0..5_i64 {
            let bad_rbf = build_tx(
                &[confirmed(1), confirmed(3)],
                &[],
                2 * COIN_VALUE - 100_000 - round * 1_000,
            );
            assert!(matches!(
                pool.accept(&mut chain, bad_rbf, 0),
                Err(crate::mempool_accept::Error::Reject(
                    crate::mempool_accept::Reject::PolicyScript(_)
                        | crate::mempool_accept::Reject::ConsensusScript(_)
                ))
            ));
        }
        assert_eq!(pool.staging_activity(), before_invalid);

        let over_limit_single = build_tx(
            &[confirmed(1), confirmed(2)],
            &valid_stack,
            2 * COIN_VALUE - 200_000,
        );
        assert_eq!(
            pool.accept(&mut chain, over_limit_single, 0),
            Err(crate::mempool_accept::Error::Reject(
                crate::mempool_accept::Reject::Rule(
                    crate::mempool_accept::Rule::TooManyReplacements
                )
            ))
        );
        assert_eq!(pool.staging_activity(), before_invalid);

        let over_parent = build_tx(&[confirmed(1)], &valid_stack, COIN_VALUE - 10);
        let over_child = build_tx(
            &[
                crate::transaction::OutPoint {
                    txid: over_parent.txid(),
                    vout: 0,
                },
                confirmed(2),
            ],
            &valid_stack,
            2 * COIN_VALUE - 10 - 200_000,
        );
        let over_pkg = pool
            .accept_package(&mut chain, vec![over_parent, over_child], 0, 0)
            .unwrap();
        assert!(over_pkg.accepted_txids().is_empty());
        assert_eq!(over_pkg.package_msg(), "transaction failed");
        assert_eq!(
            over_pkg.tx_results()[1].outcome,
            crate::mempool_accept::PackageTxOutcome::Rejected(
                crate::mempool_accept::PackageTxReject::Policy(
                    crate::mempool_accept::Reject::Rule(
                        crate::mempool_accept::Rule::TooManyReplacements
                    )
                )
            )
        );
        assert_eq!(pool.staging_activity(), before_invalid);

        let bad_pkg_parent = build_tx(&[confirmed(3)], &valid_stack, COIN_VALUE - 10);
        let bad_pkg_child = build_tx(
            &[crate::transaction::OutPoint {
                txid: bad_pkg_parent.txid(),
                vout: 0,
            }],
            &[],
            COIN_VALUE - 10 - 50_000,
        );
        let bad_pkg = pool
            .accept_package(&mut chain, vec![bad_pkg_parent, bad_pkg_child], 0, 0)
            .unwrap();
        assert!(bad_pkg.accepted_txids().is_empty());
        assert_eq!(pool.staging_activity(), before_invalid);

        let honest = build_tx(&[confirmed(4)], &valid_stack, COIN_VALUE - 1_000);
        assert_eq!(pool.accept(&mut chain, honest.clone(), 0), Ok(()));
        assert!(pool.get(honest.txid()).is_some());

        let valid_rbf = build_tx(&[confirmed(3)], &valid_stack, COIN_VALUE - 50_000);
        assert_eq!(pool.accept(&mut chain, valid_rbf.clone(), 0), Ok(()));
        assert!(pool.get(valid_rbf.txid()).is_some());
        assert!(pool.staging_activity().removes > before_invalid.removes);
        assert!(pool.staging_activity().diagrams > before_invalid.diagrams);
        pool.assert_consistent();
    }

    #[test]
    fn serving_workers_keep_honest_peer_pong_responsive_and_enforce_backpressure_while_connect_paused()
     {
        use crate::serialize::Encode;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let now_secs = crate::net::clock();
            let base_time = u32::try_from(now_secs).unwrap().saturating_sub(30);

            let make_coinbase_block = |height: u32, prev: crate::block::BlockHeader| {
                let mut script_sig = crate::block::encode_bip34_height(
                    std::num::NonZeroUsize::new(usize::try_from(height).unwrap()).unwrap(),
                )
                .as_slice()
                .to_vec();
                script_sig.extend_from_slice(&height.to_le_bytes());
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
                        value: 5_000_000_000,
                        script_pubkey: vec![0x51],
                    }],
                    0,
                )
                .unwrap();
                let merkle_root = crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash;
                let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    merkle_root,
                    time: base_time + height,
                    bits: prev.bits,
                    nonce: 0,
                });
                crate::block::Block {
                    header,
                    transactions: Some(crate::block::Transactions {
                        first: coinbase,
                        rest: Vec::new(),
                    }),
                }
            };

            let mut blocks = Vec::with_capacity(3);
            let mut prev = network.genesis();
            for height in 1..=3u32 {
                let block = make_coinbase_block(height, prev);
                prev = block.header;
                blocks.push(block);
            }

            let headers: Vec<crate::block::BlockHeader> = blocks.iter().map(|b| b.header).collect();
            let mut headers_payload = Vec::new();
            crate::fixtures::headers_batch(&headers).encode(&mut headers_payload);

            let dir = SimTempDir::new("serving-workers-paused-connect");
            let mut chain = crate::chain::Chain::open(
                network,
                &dir.0,
                now_secs,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            chain
                .extend(crate::fixtures::headers_batch(&headers), now_secs)
                .unwrap();
            let mut checked_blocks = Vec::with_capacity(blocks.len());
            for (index, block) in blocks.iter().enumerate() {
                let mut raw = Vec::new();
                block.encode(&mut raw);
                let position = chain
                    .block_position(std::num::NonZeroUsize::new(index + 1).unwrap())
                    .unwrap();
                checked_blocks
                    .push(crate::block::CheckedBlock::decode_raw(position, &raw).unwrap());
            }
            let checked_b1 = checked_blocks.remove(0);
            let checked_b2 = checked_blocks.remove(0);
            let checked_b3 = checked_blocks.remove(0);
            chain.connect_blocks(&checked_b1, &[&checked_b2]).unwrap();

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            {
                let mut runner =
                    crate::index::IndexRunner::with_block_filter_handle(handle.clone())
                        .await
                        .unwrap();
                let index_fut = runner.run(|_| Ok::<(), std::io::Error>(()));
                let wait_fut = async {
                    loop {
                        if handle.filter_height().await.unwrap() == Some(2) {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                };
                let mut index_fut = std::pin::pin!(index_fut);
                let mut wait_fut = std::pin::pin!(wait_fut);
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    std::future::poll_fn(|cx| {
                        if wait_fut.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(());
                        }
                        match index_fut.as_mut().poll(cx) {
                            std::task::Poll::Ready(Err(error)) => panic!("index error: {error:?}"),
                            std::task::Poll::Ready(Ok(never)) => match never {},
                            std::task::Poll::Pending => std::task::Poll::Pending,
                        }
                    }),
                )
                .await
                .expect("filter index must reach height 2");
            }

            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = crate::node::RpcPeers::default();
            let rpc_stale_tip = crate::node::RpcStaleTip::default();
            let peer_manager = crate::peer_manager::PeerManager::new(
                crate::peer_manager::PeerManagerConfig::default_automatic()
                    .with_inbound_slots(8)
                    .unwrap(),
                crate::addrman::AddrMan::new([0x44; 32], network, SimNoopGroup),
            );
            let mut node = crate::node::Node::new_with_handle(
                handle.clone(),
                peer_manager,
                super::SimRng::new(0x5151),
                &crate::node::PeerMode::Automatic {
                    manual_peers: Vec::new(),
                },
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap()
            .with_local_services(
                crate::protocol::ServiceFlags::NETWORK_WITNESS
                    .with(crate::protocol::ServiceFlags::COMPACT_FILTERS),
            );

            let burst_peer = super::PeerId::new(1);
            let honest_peer = super::PeerId::new(2);
            let mut burst_rx = node
                .attach_test_swiftsync_peer(
                    burst_peer,
                    "10.1.0.1:18444".parse().unwrap(),
                    crate::peer_manager::PeerRole::Inbound,
                    crate::protocol::ServiceFlags::NETWORK_WITNESS,
                    now_secs,
                    &headers_payload,
                )
                .await;
            let mut honest_rx = node
                .attach_test_swiftsync_peer(
                    honest_peer,
                    "10.2.0.1:18444".parse().unwrap(),
                    crate::peer_manager::PeerRole::Inbound,
                    crate::protocol::ServiceFlags::NETWORK_WITNESS,
                    now_secs,
                    &headers_payload,
                )
                .await;
            while burst_rx.try_recv().is_ok() {}
            while honest_rx.try_recv().is_ok() {}

            let connect_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle
                .set_connect_pause_gate(Some(connect_gate.clone()))
                .await
                .unwrap();
            let connect_rx = handle
                .start_node_connect_blocks(Box::new(checked_b3), Vec::new())
                .await
                .unwrap();
            assert!(
                connect_gate.wait_until_entered(1, std::time::Duration::from_secs(5)),
                "ChainOwner did not pause inside connect_pause_gate"
            );

            let logged: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
            let mut on_log = |event: &crate::logging::Event<'_>| {
                let mut buf = Vec::new();
                event.write(&mut buf)?;
                logged.borrow_mut().push(String::from_utf8(buf).unwrap());
                Ok::<(), std::io::Error>(())
            };

            let mut getuproof_payload = Vec::new();
            crate::protocol::GetUtreexoProof::all(blocks[1].header.hash())
                .encode(&mut getuproof_payload);
            node.test_handle_peer_message(
                burst_peer,
                sim_transport_message(crate::protocol::GETUPROOF, &getuproof_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(matches!(
                burst_rx.try_recv(),
                Ok(crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::NotFound(_),
                    _
                ))
            ));

            let mut getheaders_payload = Vec::new();
            crate::protocol::GetHeaders::new(vec![network.genesis().hash()])
                .encode(&mut getheaders_payload);
            let burst_start = tokio::time::Instant::now();
            for _ in 0..8 {
                node.test_handle_peer_message(
                    burst_peer,
                    sim_transport_message(crate::protocol::GETHEADERS, &getheaders_payload),
                    &mut on_log,
                )
                .await
                .unwrap();
            }

            let tip_indexed = blocks[1].header.hash();
            let mut getcfilters_payload = Vec::new();
            crate::protocol::GetCFilters::new(
                crate::protocol::BlockFilterType::Basic,
                1,
                tip_indexed,
            )
            .encode(&mut getcfilters_payload);
            let mut getcfheaders_payload = Vec::new();
            crate::protocol::GetCFHeaders::new(
                crate::protocol::BlockFilterType::Basic,
                1,
                tip_indexed,
            )
            .encode(&mut getcfheaders_payload);
            let mut getcfcheckpt_payload = Vec::new();
            crate::protocol::GetCFCheckPt::new(
                crate::protocol::BlockFilterType::Basic,
                tip_indexed,
            )
            .encode(&mut getcfcheckpt_payload);

            node.test_handle_peer_message(
                burst_peer,
                sim_transport_message(crate::protocol::GETCFILTERS, &getcfilters_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            tokio::task::yield_now().await;

            for i in 0..7 {
                let (msg_type, payload) = match i % 3 {
                    0 => (
                        crate::protocol::GETCFHEADERS,
                        getcfheaders_payload.as_slice(),
                    ),
                    1 => (
                        crate::protocol::GETCFCHECKPT,
                        getcfcheckpt_payload.as_slice(),
                    ),
                    _ => (crate::protocol::GETCFILTERS, getcfilters_payload.as_slice()),
                };
                node.test_handle_peer_message(
                    burst_peer,
                    sim_transport_message(msg_type, payload),
                    &mut on_log,
                )
                .await
                .unwrap();
            }

            let ping_nonce = 0x55aa_1234_5678_9abcu64;
            let mut ping_payload = Vec::new();
            ping_nonce.encode(&mut ping_payload);
            node.test_handle_peer_message(
                honest_peer,
                sim_transport_message(crate::protocol::PING, &ping_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            let pong_msg = honest_rx
                .try_recv()
                .expect("honest peer must receive PONG while ChainOwner is paused");
            assert!(matches!(
                pong_msg,
                crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::Pong(nonce),
                    _,
                ) if nonce == ping_nonce
            ));

            let metrics_before_release = metrics.render_for_test();
            assert!(
                metrics_before_release.contains("elo_filter_serve_dropped_total 3\n"),
                "{metrics_before_release}"
            );
            assert!(
                logged
                    .borrow()
                    .iter()
                    .any(|line| line.contains("event=filter_serve_dropped")),
                "{:?}",
                logged.borrow()
            );

            connect_gate.release();
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                assert!(matches!(
                    connect_rx.await.unwrap(),
                    crate::chain_owner::NodeConnectBlocksOutcome::Connected {
                        connected_height: 3,
                        ..
                    }
                ));

                let mut headers_replies = 0usize;
                let mut filter_replies = 0usize;
                for _ in 0..11 {
                    let crate::net::OwnerToConn::Send(outbound, _) =
                        burst_rx.recv().await.expect("burst peer outbox closed")
                    else {
                        panic!("expected a serving reply")
                    };
                    match outbound {
                        crate::net_processing::PeerOutbound::Headers(reply) => {
                            assert_eq!(reply.as_slice(), headers);
                            headers_replies += 1;
                        }
                        crate::net_processing::PeerOutbound::CFilter(_)
                        | crate::net_processing::PeerOutbound::CFHeaders(_)
                        | crate::net_processing::PeerOutbound::CFCheckPt(_) => filter_replies += 1,
                        _ => panic!("unexpected serving reply"),
                    }
                }
                assert_eq!(headers_replies, 4);
                assert_eq!(filter_replies, 7);
            })
            .await
            .expect("serving replies timed out");

            assert!(burst_rx.try_recv().is_err());

            getheaders_payload.clear();
            crate::protocol::GetHeaders::new(vec![blocks[0].header.hash()])
                .encode(&mut getheaders_payload);
            node.test_handle_peer_message(
                burst_peer,
                sim_transport_message(crate::protocol::GETHEADERS, &getheaders_payload),
                &mut on_log,
            )
            .await
            .unwrap();

            let refilled_reply =
                tokio::time::timeout(std::time::Duration::from_secs(5), burst_rx.recv())
                    .await
                    .expect("sequential request lost at the rate limit")
                    .expect("burst peer outbox closed");
            assert!(matches!(
                refilled_reply,
                crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::Headers(reply), _)
                    if reply.as_slice() == &headers[1..]
            ));
            assert!(burst_start.elapsed() >= std::time::Duration::from_millis(500));

            drop(node);
            drop(handle);
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn decode_invalid_fork_rolls_back_and_syncs_honest_chain_while_mutated_peer_is_peer_only() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let clock = u64::from(genesis.time) + 10_000;
            let op_true = |value: i64| crate::transaction::TxOut {
                value,
                script_pubkey: vec![0x51],
            };
            let make_coinbase = |height: usize, tag: u8| {
                let mut script_sig =
                    crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                        .as_slice()
                        .to_vec();
                script_sig.push(tag);
                script_sig.push(0);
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
                    vec![op_true(5_000_000_000)],
                    0,
                )
                .unwrap()
            };
            let make_block =
                |height: usize,
                 prev: crate::block::BlockHeader,
                 tag: u8,
                 rest: Vec<crate::transaction::Transaction>| {
                    let coinbase = make_coinbase(height, tag);
                    let mut txids = Vec::with_capacity(1 + rest.len());
                    txids.push(coinbase.txid().to_byte_array());
                    for tx in &rest {
                        txids.push(tx.txid().to_byte_array());
                    }
                    let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                        version: crate::fixtures::HEADER_VERSION,
                        prev: prev.hash(),
                        merkle_root: crate::merkle::root(txids).hash,
                        time: prev.time + 1,
                        bits: genesis.bits,
                        nonce: 0,
                    });
                    crate::block::Block {
                        header,
                        transactions: Some(crate::block::Transactions {
                            first: coinbase,
                            rest,
                        }),
                    }
                };

            let b1 = make_block(1, genesis, 1, Vec::new());
            let b2 = make_block(2, b1.header, 2, Vec::new());

            let bad3 = make_block(3, b2.header, 13, Vec::new());
            let bad4 = make_block(4, bad3.header, 14, vec![make_coinbase(4, 99)]);
            let bad5 = make_block(5, bad4.header, 15, Vec::new());
            let bad6 = make_block(6, bad5.header, 16, Vec::new());
            let invalid_fork = vec![
                b1.clone(),
                b2.clone(),
                bad3.clone(),
                bad4.clone(),
                bad5.clone(),
                bad6.clone(),
            ];

            let good3 = make_block(3, b2.header, 23, Vec::new());
            let good4 = make_block(4, good3.header, 24, Vec::new());
            let good5 = make_block(5, good4.header, 25, Vec::new());
            let honest_chain = vec![
                b1.clone(),
                b2.clone(),
                good3.clone(),
                good4.clone(),
                good5.clone(),
            ];

            let encode_block = |block: &crate::block::Block| {
                let mut raw = Vec::new();
                crate::serialize::Encode::encode(block, &mut raw);
                raw
            };
            let encode_headers = |blocks: &[crate::block::Block]| {
                let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
                let mut payload = Vec::new();
                crate::serialize::Encode::encode(
                    &crate::fixtures::headers_batch(&headers),
                    &mut payload,
                );
                payload
            };

            let mut invalid_raw = std::collections::BTreeMap::new();
            for block in &invalid_fork {
                invalid_raw.insert(block.header.hash(), encode_block(block));
            }
            let mut honest_raw = std::collections::BTreeMap::new();
            for block in &honest_chain {
                honest_raw.insert(block.header.hash(), encode_block(block));
            }
            let mut mutated_honest_raw = std::collections::BTreeMap::new();
            for (height, block) in [(3usize, &good3), (4, &good4), (5, &good5)] {
                let mutated = crate::block::Block {
                    header: block.header,
                    transactions: Some(crate::block::Transactions {
                        first: make_coinbase(height, 77),
                        rest: Vec::new(),
                    }),
                };
                mutated_honest_raw.insert(block.header.hash(), encode_block(&mutated));
            }

            let invalid_headers_payload = encode_headers(&invalid_fork);
            let honest_headers_payload = encode_headers(&honest_chain);
            let prefix_headers_payload = encode_headers(&[b1.clone(), b2.clone()]);

            let node_dir = SimTempDir::new("decode-invalid-fork-sim");
            let chain = crate::chain::Chain::open(
                network,
                &node_dir.0,
                clock,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = crate::node::RpcPeers::default();
            let rpc_stale_tip = crate::node::RpcStaleTip::default();
            let peer_manager = crate::peer_manager::PeerManager::new(
                crate::peer_manager::PeerManagerConfig::default_automatic(),
                crate::addrman::AddrMan::new([0x41; 32], network, SimNoopGroup),
            );
            let mut node = crate::node::Node::new_with_handle(
                handle,
                peer_manager,
                super::SimRng::new(0x4141),
                &crate::node::PeerMode::Automatic {
                    manual_peers: Vec::new(),
                },
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let p_hostile = super::PeerId::new(1);
            let p_mutated = super::PeerId::new(2);
            let p_honest = super::PeerId::new(3);
            let hostile_addr: std::net::SocketAddr = "1.1.1.1:18444".parse().unwrap();
            let mutated_addr: std::net::SocketAddr = "2.2.2.2:18444".parse().unwrap();
            let honest_addr: std::net::SocketAddr = "3.3.3.3:18444".parse().unwrap();
            let services = crate::protocol::ServiceFlags::NETWORK_WITNESS;

            let mut rx_hostile = node
                .attach_test_swiftsync_peer(
                    p_hostile,
                    hostile_addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    services,
                    clock,
                    &invalid_headers_payload,
                )
                .await;
            let mut rx_mutated = node
                .attach_test_swiftsync_peer(
                    p_mutated,
                    mutated_addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    services,
                    clock,
                    &prefix_headers_payload,
                )
                .await;
            let mut rx_honest = node
                .attach_test_swiftsync_peer(
                    p_honest,
                    honest_addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    services,
                    clock,
                    &prefix_headers_payload,
                )
                .await;

            assert_eq!(node.test_tip().height(), 6);
            assert_eq!(node.test_tip().hash(), bad6.header.hash());

            let mut end_reasons = Vec::new();
            let mut record_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::End {
                    destination,
                    reason,
                    ..
                } = event
                {
                    end_reasons.push(format!("{destination}: {reason}"));
                }
                Ok(())
            };
            node.test_schedule_block_downloads(&mut record_log)
                .await
                .unwrap();

            let mut served_mutated = false;
            for _ in 0..200 {
                let mut progressed = false;

                for _ in 0..rx_hostile.len() {
                    let cmd = rx_hostile.try_recv().unwrap();
                    progressed = true;
                    if let crate::net::OwnerToConn::Send(outbound, _) = cmd
                        && node.test_is_peer_connected(p_hostile)
                    {
                        match outbound {
                            crate::net_processing::PeerOutbound::GetData(get_data) => {
                                for hash in get_data.hashes() {
                                    if let Some(raw) = invalid_raw.get(hash) {
                                        if !node.test_is_peer_connected(p_hostile) {
                                            break;
                                        }
                                        node.test_handle_peer_message(
                                            p_hostile,
                                            sim_transport_message(crate::protocol::BLOCK, raw),
                                            &mut record_log,
                                        )
                                        .await
                                        .unwrap();
                                    }
                                }
                            }
                            crate::net_processing::PeerOutbound::GetHeaders(_) => {
                                node.test_handle_peer_message(
                                    p_hostile,
                                    sim_transport_message(
                                        crate::protocol::HEADERS,
                                        &invalid_headers_payload,
                                    ),
                                    &mut record_log,
                                )
                                .await
                                .unwrap();
                            }
                            _ => {}
                        }
                    }
                }

                for _ in 0..rx_mutated.len() {
                    let cmd = rx_mutated.try_recv().unwrap();
                    progressed = true;
                    if let crate::net::OwnerToConn::Send(outbound, _) = cmd
                        && node.test_is_peer_connected(p_mutated)
                    {
                        match outbound {
                            crate::net_processing::PeerOutbound::GetHeaders(_) => {
                                node.test_handle_peer_message(
                                    p_mutated,
                                    sim_transport_message(
                                        crate::protocol::HEADERS,
                                        &honest_headers_payload,
                                    ),
                                    &mut record_log,
                                )
                                .await
                                .unwrap();
                            }
                            crate::net_processing::PeerOutbound::GetData(get_data) => {
                                for hash in get_data.hashes() {
                                    if !node.test_is_peer_connected(p_mutated) {
                                        break;
                                    }
                                    let raw = if let Some(mutated) = mutated_honest_raw.get(hash) {
                                        served_mutated = true;
                                        Some(mutated)
                                    } else {
                                        honest_raw.get(hash)
                                    };
                                    if let Some(raw) = raw {
                                        node.test_handle_peer_message(
                                            p_mutated,
                                            sim_transport_message(crate::protocol::BLOCK, raw),
                                            &mut record_log,
                                        )
                                        .await
                                        .unwrap();
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }

                for _ in 0..rx_honest.len() {
                    let cmd = rx_honest.try_recv().unwrap();
                    progressed = true;
                    if let crate::net::OwnerToConn::Send(outbound, _) = cmd
                        && node.test_is_peer_connected(p_honest)
                    {
                        match outbound {
                            crate::net_processing::PeerOutbound::GetHeaders(_) => {
                                node.test_handle_peer_message(
                                    p_honest,
                                    sim_transport_message(
                                        crate::protocol::HEADERS,
                                        &honest_headers_payload,
                                    ),
                                    &mut record_log,
                                )
                                .await
                                .unwrap();
                            }
                            crate::net_processing::PeerOutbound::GetData(get_data) => {
                                for hash in get_data.hashes() {
                                    if !node.test_is_peer_connected(p_honest) {
                                        break;
                                    }
                                    if let Some(raw) = honest_raw.get(hash) {
                                        node.test_handle_peer_message(
                                            p_honest,
                                            sim_transport_message(crate::protocol::BLOCK, raw),
                                            &mut record_log,
                                        )
                                        .await
                                        .unwrap();
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }

                if node.test_connected_height() == 5
                    && node.test_tip().hash() == good5.header.hash()
                {
                    break;
                }
                if !progressed {
                    break;
                }
            }

            assert!(!node.test_is_peer_connected(p_hostile), "{end_reasons:?}");
            assert!(
                node.test_is_peer_discouraged(hostile_addr.ip()),
                "{end_reasons:?}"
            );
            assert!(served_mutated, "{end_reasons:?}");
            assert!(!node.test_is_peer_connected(p_mutated), "{end_reasons:?}");
            assert!(
                !node.test_is_peer_discouraged(mutated_addr.ip()),
                "{end_reasons:?}"
            );
            assert!(node.test_is_peer_connected(p_honest), "{end_reasons:?}");
            assert!(!node.test_is_peer_discouraged(honest_addr.ip()));
            assert_eq!(node.test_tip().height(), 5);
            assert_eq!(node.test_tip().hash(), good5.header.hash());
            assert_eq!(node.test_connected_height(), 5);

            drop(node);
            owner.shutdown_without_flush_blocking().unwrap();
        });
    }

    #[test]
    fn hostile_compact_block_and_getblocktxn_pressure_is_bounded_and_tip_cached() {
        use crate::serialize::Encode;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let clock = crate::net::clock();
            let make_message = |msg_type: crate::protocol::MessageType, payload: &[u8]| {
                crate::transport::Message::from_parts(msg_type, payload.to_vec())
            };
            let make_cmpct_getdata = |hash: bitcoin_hashes::sha256d::Hash| {
                let mut payload = Vec::new();
                crate::serialize::write_compact_size(&mut payload, 1);
                crate::protocol::INV_TYPE_CMPCT_BLOCK.encode(&mut payload);
                hash.encode(&mut payload);
                make_message(crate::protocol::GETDATA, &payload)
            };
            let make_getblocktxn = |hash: bitcoin_hashes::sha256d::Hash| {
                let mut payload = Vec::new();
                crate::protocol::GetBlockTxn::new(hash, vec![0]).encode(&mut payload);
                make_message(crate::protocol::GETBLOCKTXN, &payload)
            };

            {
                let network = crate::chainparams::Network::Signet;
                let dir = SimTempDir::new("sim-ibd-getblocktxn");
                let chain = crate::chain::Chain::open(
                    network,
                    &dir.0,
                    clock,
                    crate::script_pool::ScriptPool::single_thread(),
                )
                .unwrap();
                let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
                assert!(handle.snapshot().is_initial_download(clock));
                let metrics = crate::metrics::Metrics::from_handle(&handle);
                let rpc_peers = crate::node::RpcPeers::default();
                let rpc_stale_tip = crate::node::RpcStaleTip::default();
                let peer_manager = crate::peer_manager::PeerManager::new(
                    crate::peer_manager::PeerManagerConfig::default_automatic()
                        .with_inbound_slots(8)
                        .unwrap(),
                    crate::addrman::AddrMan::new([0x31; 32], network, SimNoopGroup),
                );
                let mut node = crate::node::Node::new_with_handle(
                    handle,
                    peer_manager,
                    super::SimRng::new(0x4101),
                    &crate::node::PeerMode::Automatic {
                        manual_peers: Vec::new(),
                    },
                    crate::net::Transport::V1Only,
                    crate::net::ProxyConfig::default(),
                    &metrics,
                    &rpc_peers,
                    &rpc_stale_tip,
                    None,
                )
                .unwrap();
                let gate = crate::block_decode_pool::DecodePauseGate::new_paused();
                node.set_block_read_pause_gate(Some(gate.clone()));
                let hostile_id = super::PeerId::new(1);
                let mut hostile_rx = node
                    .attach_test_inbound_peer(
                        hostile_id,
                        "10.30.0.1:38333".parse().unwrap(),
                        crate::net_permissions::InboundOrigin::Direct(
                            crate::net_permissions::NetPermissions::NONE,
                        ),
                    )
                    .await;
                let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
                let genesis_hash = network.genesis().hash();
                for _ in 0..8 {
                    node.test_handle_peer_message(
                        hostile_id,
                        make_getblocktxn(genesis_hash),
                        &mut on_log,
                    )
                    .await
                    .unwrap();
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                assert!(!gate.wait_until_entered(1, std::time::Duration::ZERO));
                assert_eq!(node.test_block_read_slots().available_permits(), 4);
                assert!(hostile_rx.try_recv().is_err());
                assert!(node.test_is_peer_connected(hostile_id));
                drop(node);
                owner.shutdown_without_flush().await.unwrap();
            }

            {
                let network = crate::chainparams::Network::Regtest;
                let dir = SimTempDir::new("sim-hostile-compact-pressure");
                let chain = crate::chain::Chain::open(
                    network,
                    &dir.0,
                    clock,
                    crate::script_pool::ScriptPool::single_thread(),
                )
                .unwrap();
                let (owner, handle) = crate::chain_owner::ChainOwner::spawn_from_chain(chain);
                let genesis = network.genesis();
                let mut prev = genesis;
                let mut hashes = vec![prev.hash()];
                let mut raw_blocks = Vec::new();
                for height in 1..=12usize {
                    let mut script_sig = crate::block::encode_bip34_height(
                        std::num::NonZeroUsize::new(height).unwrap(),
                    )
                    .as_slice()
                    .to_vec();
                    script_sig.extend_from_slice(&u32::try_from(height).unwrap().to_le_bytes());
                    let coinbase = crate::transaction::Transaction::new(
                        2,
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
                            value: 5_000_000_000,
                            script_pubkey: vec![0x51],
                        }],
                        0,
                    )
                    .unwrap();
                    let merkle_root =
                        crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash;
                    let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                        version: crate::fixtures::HEADER_VERSION,
                        prev: prev.hash(),
                        merkle_root,
                        time: u32::try_from(clock - 20 + u64::try_from(height).unwrap()).unwrap(),
                        bits: genesis.bits,
                        nonce: 0,
                    });
                    let block = crate::block::Block {
                        header,
                        transactions: Some(crate::block::Transactions {
                            first: coinbase,
                            rest: Vec::new(),
                        }),
                    };
                    let mut raw = Vec::new();
                    block.encode(&mut raw);
                    let submitted = handle.submit_block(raw.clone(), clock).await.unwrap();
                    assert!(submitted.is_ok(), "{submitted:?}");
                    prev = block.header;
                    hashes.push(prev.hash());
                    raw_blocks.push(raw);
                }
                let tip_hash = *hashes.last().unwrap();

                let metrics = crate::metrics::Metrics::from_handle(&handle);
                let rpc_peers = crate::node::RpcPeers::default();
                let rpc_stale_tip = crate::node::RpcStaleTip::default();
                let peer_manager = crate::peer_manager::PeerManager::new(
                    crate::peer_manager::PeerManagerConfig::default_automatic()
                        .with_inbound_slots(8)
                        .unwrap(),
                    crate::addrman::AddrMan::new([0x32; 32], network, SimNoopGroup),
                );
                let mut node = crate::node::Node::new_with_handle(
                    handle,
                    peer_manager,
                    super::SimRng::new(0x4102),
                    &crate::node::PeerMode::Automatic {
                        manual_peers: Vec::new(),
                    },
                    crate::net::Transport::V1Only,
                    crate::net::ProxyConfig::default(),
                    &metrics,
                    &rpc_peers,
                    &rpc_stale_tip,
                    None,
                )
                .unwrap();

                let hostile_id = super::PeerId::new(1);
                let mut hostile_rx = node
                    .attach_test_inbound_peer(
                        hostile_id,
                        "10.31.0.1:18444".parse().unwrap(),
                        crate::net_permissions::InboundOrigin::Direct(
                            crate::net_permissions::NetPermissions::NONE,
                        ),
                    )
                    .await;
                let honest_id = super::PeerId::new(2);
                let mut honest_rx = node
                    .attach_test_inbound_peer(
                        honest_id,
                        "10.31.0.2:18444".parse().unwrap(),
                        crate::net_permissions::InboundOrigin::Direct(
                            crate::net_permissions::NetPermissions::NONE,
                        ),
                    )
                    .await;
                let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

                let mut hb_payload = Vec::new();
                crate::protocol::SendCmpct::HIGH_BANDWIDTH_V2.encode(&mut hb_payload);
                node.test_handle_peer_message(
                    honest_id,
                    make_message(crate::protocol::SENDCMPCT, &hb_payload),
                    &mut on_log,
                )
                .await
                .unwrap();
                while honest_rx.try_recv().is_ok() {}
                node.test_announce_tip_to_peers(&mut on_log).await.unwrap();
                let mut saw_announced = false;
                while let Ok(cmd) = honest_rx.try_recv() {
                    if let crate::net::OwnerToConn::Send(
                        crate::net_processing::PeerOutbound::CmpctBlock(cmpct),
                        _,
                    ) = cmd
                    {
                        assert_eq!(cmpct.header().hash(), tip_hash);
                        saw_announced = true;
                    }
                }
                assert!(saw_announced);
                while hostile_rx.try_recv().is_ok() {}

                node.test_handle_peer_message(
                    hostile_id,
                    make_cmpct_getdata(hashes[6]),
                    &mut on_log,
                )
                .await
                .unwrap();
                let fallback =
                    tokio::time::timeout(std::time::Duration::from_secs(5), hostile_rx.recv())
                        .await
                        .expect("depth 6 fallback timed out")
                        .expect("hostile outbox closed");
                let crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::Block(raw),
                    Some(_),
                ) = fallback
                else {
                    panic!("expected depth 6 compact request to fall back to raw witness block");
                };
                assert_eq!(raw, raw_blocks[5]);

                let gate = crate::block_decode_pool::DecodePauseGate::new_paused();
                node.set_block_read_pause_gate(Some(gate.clone()));
                let held_slots = node
                    .test_block_read_slots()
                    .acquire_many_owned(4)
                    .await
                    .unwrap();

                let deep_hostile_id = super::PeerId::new(3);
                let mut deep_hostile_rx = node
                    .attach_test_inbound_peer(
                        deep_hostile_id,
                        "10.31.0.3:18444".parse().unwrap(),
                        crate::net_permissions::InboundOrigin::Direct(
                            crate::net_permissions::NetPermissions::NONE,
                        ),
                    )
                    .await;
                for deep_hash in [hashes[1], hashes[0]] {
                    node.test_handle_peer_message(
                        deep_hostile_id,
                        make_getblocktxn(deep_hash),
                        &mut on_log,
                    )
                    .await
                    .unwrap();
                }

                for _ in 0..4 {
                    node.test_handle_peer_message(
                        honest_id,
                        make_cmpct_getdata(tip_hash),
                        &mut on_log,
                    )
                    .await
                    .unwrap();
                    let cmpct_reply =
                        tokio::time::timeout(std::time::Duration::from_secs(5), honest_rx.recv())
                            .await
                            .expect("cached tip cmpctblock timed out")
                            .expect("honest outbox closed");
                    assert!(matches!(
                        cmpct_reply,
                        crate::net::OwnerToConn::Send(
                            crate::net_processing::PeerOutbound::CmpctBlock(cmpct),
                            Some(_)
                        ) if cmpct.header().hash() == tip_hash
                    ));

                    node.test_handle_peer_message(
                        honest_id,
                        make_getblocktxn(tip_hash),
                        &mut on_log,
                    )
                    .await
                    .unwrap();
                    let txn_reply =
                        tokio::time::timeout(std::time::Duration::from_secs(5), honest_rx.recv())
                            .await
                            .expect("cached tip blocktxn timed out")
                            .expect("honest outbox closed");
                    assert!(matches!(
                        txn_reply,
                        crate::net::OwnerToConn::Send(
                            crate::net_processing::PeerOutbound::BlockTxn(block_txn),
                            Some(_)
                        ) if block_txn.block_hash() == tip_hash
                    ));
                }

                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                assert!(!gate.wait_until_entered(1, std::time::Duration::ZERO));
                assert!(deep_hostile_rx.try_recv().is_err());
                assert!(node.test_is_peer_connected(deep_hostile_id));
                assert!(node.test_is_peer_connected(hostile_id));
                assert!(node.test_is_peer_connected(honest_id));

                drop(held_slots);
                drop(node);
                owner.shutdown_without_flush().await.unwrap();
            }
        });
    }
}

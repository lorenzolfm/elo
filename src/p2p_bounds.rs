const _: () = assert!(usize::BITS >= u32::BITS);

pub(crate) const PAYLOAD_LENGTH_MAX: u32 = 4_000_000;

pub(crate) const RECEIVE_BUFFER_BYTES_MAX: usize = 5_000_000;

pub(crate) const BLOCKS_IN_FLIGHT_MAX: usize = 16;

pub(crate) const BLOCK_DOWNLOAD_WINDOW: usize = 1_024;

pub(crate) const OUT_OF_ORDER_BUFFER_BLOCKS_MAX: usize = BLOCK_DOWNLOAD_WINDOW - 1;

pub(crate) const OUT_OF_ORDER_BUFFER_BYTES_MAX: usize = 64 * 1024 * 1024;

pub(crate) const ADDR_COUNT_MAX: usize = 1_000;

pub(crate) const UNCONNECTED_HEADERS_MESSAGES_MAX: u8 = 10;
pub(crate) const UNSOLICITED_BLOCKS_MAX: u8 = 16;
pub(crate) const UNSOLICITED_BLOCK_INTERVAL: std::time::Duration =
    std::time::Duration::from_mins(1);

const _: () = assert!(UNCONNECTED_HEADERS_MESSAGES_MAX == 10);
const _: () = assert!(UNSOLICITED_BLOCKS_MAX == 16);
const _: () = assert!(UNSOLICITED_BLOCK_INTERVAL.as_secs() == 60);

pub(crate) const INV_COUNT_MAX: usize = 50_000;

pub(crate) const TX_REQUESTS_IN_FLIGHT_MAX: usize = 100;

pub(crate) const TX_REQUEST_BATCH_MAX: usize = 4;

pub(crate) const TX_ACCEPT_QUEUE_PER_PEER_MAX: usize = TX_REQUESTS_IN_FLIGHT_MAX;

pub(crate) const TX_ORPHAN_ACCEPT_QUEUE_MAX: usize = ORPHAN_LATENCY_SCORE_MAX;

pub(crate) const TX_OFFERS_MAX: usize = 5_000;

pub(crate) const TX_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(1);

pub(crate) const OVERLOADED_PEER_TX_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

pub(crate) const TX_ANNOUNCE_QUEUE_MAX: usize = 5_000;

pub(crate) const TX_ANNOUNCE_COUNT_MAX: usize = 1_000;

pub(crate) const TX_SERVE_QUEUE_MAX: usize = 5_000;

pub(crate) const TX_SERVE_BATCH_MAX: usize = 8;

pub(crate) const TX_KNOWN_MAX: usize = 10_000;

pub(crate) const TX_REJECTS_MAX: usize = 50_000;

pub(crate) const ORPHAN_RESERVED_WEIGHT_PER_PEER: usize = 404_000;

pub(crate) const ORPHAN_LATENCY_SCORE_MAX: usize = 3_000;

pub(crate) const PACKAGE_ANNOUNCE_QUEUE_MAX: usize = 64;

pub(crate) const PACKAGE_INFO_REQUESTS_MAX: usize = 64;

pub(crate) const PACKAGE_ACCEPT_QUEUE_MAX: usize = 64;

pub(crate) const COMPACT_BLOCK_SHORT_ID_BYTES: usize = 6;

pub(crate) const COMPACT_BLOCK_TXN_MAX: usize = (u16::MAX as usize) + 1;

pub(crate) const COMPACT_BLOCK_SHORT_IDS_MAX: usize = COMPACT_BLOCK_TXN_MAX;

pub(crate) const COMPACT_BLOCK_PREFILLED_TXS_MAX: usize = COMPACT_BLOCK_TXN_MAX;

pub(crate) const COMPACT_BLOCK_BODY_BYTES_MAX: usize =
    crate::transaction::BLOCK_WEIGHT_MAX - crate::block::BLOCK_HEADER_SIZE;

pub(crate) const COMPACT_BLOCK_IN_FLIGHT_MAX: usize = BLOCKS_IN_FLIGHT_MAX;

pub(crate) const COMPACT_BLOCK_PARTIAL_BYTES_MAX: usize = 16 * 1024 * 1024;

pub(crate) const COMPACT_BLOCK_RECENT_TXS_MAX: usize = 100;

pub(crate) const COMPACT_BLOCK_RECENT_TXS_BYTES_MAX: usize = 4 * 1024 * 1024;

pub(crate) const COMPACT_BLOCK_TXN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(10);

pub(crate) const COMPACT_BLOCK_DEPTH_MAX: usize = 5;

pub(crate) const BLOCK_TXN_DEPTH_MAX: usize = 10;

pub(crate) const HIGH_BANDWIDTH_COMPACT_PEERS_MAX: usize = 3;

pub(crate) const HIGH_BANDWIDTH_DEMOTION_GRACE: std::time::Duration =
    std::time::Duration::from_secs(30);

pub(crate) const TIP_ANNOUNCE_HEADERS_MAX: usize = 8;

pub(crate) const HEADERS_COUNT_MAX: usize = 2_000;

pub(crate) const CFILTERS_COUNT_MAX: usize = 1_000;

pub(crate) const CFHEADERS_COUNT_MAX: usize = 2_000;

pub(crate) const CFCHECKPT_INTERVAL: usize = 1_000;

pub(crate) const CFILTER_BYTES_MAX: usize = PAYLOAD_LENGTH_MAX as usize - 1 - 32 - 5;

pub(crate) const CFCHECKPT_COUNT_MAX: usize = (PAYLOAD_LENGTH_MAX as usize - 1 - 32 - 5) / 32;

pub(crate) const PEERS_COUNT_MAX: usize = 135;

pub(crate) const PENDING_INBOUND_MAX: usize = 32;

pub(crate) const RECEIVE_BUDGET_PEERS_MAX: usize = PEERS_COUNT_MAX + PENDING_INBOUND_MAX + 1;

pub(crate) const GLOBAL_MEMORY_BYTES_MAX: usize = 128 * 1024 * 1024;

pub(crate) const OUTBOUND_RECEIVE_MEMORY_BYTES_MAX: usize = 64 * 1024 * 1024;

pub(crate) const INBOUND_RECEIVE_MEMORY_BYTES_MAX: usize =
    GLOBAL_MEMORY_BYTES_MAX - OUTBOUND_RECEIVE_MEMORY_BYTES_MAX;

pub(crate) const OUTBOUND_QUEUED_BYTES_PER_PEER_MAX: usize = 8 * 1024 * 1024;

pub(crate) const OUTBOUND_QUEUED_BYTES_GLOBAL_MAX: usize = 64 * 1024 * 1024;

pub(crate) const OUTBOUND_REPLY_BYTES_PER_PEER_MAX: usize = 160 * 1024;

pub(crate) const OUTBOUND_REPLY_BYTES_GLOBAL_MAX: usize =
    PEERS_COUNT_MAX * OUTBOUND_REPLY_BYTES_PER_PEER_MAX;

pub(crate) const OUTBOUND_BULK_BYTES_PER_PEER_MAX: usize =
    OUTBOUND_QUEUED_BYTES_PER_PEER_MAX - OUTBOUND_REPLY_BYTES_PER_PEER_MAX;

pub(crate) const OUTBOUND_BULK_BYTES_GLOBAL_MAX: usize =
    OUTBOUND_QUEUED_BYTES_GLOBAL_MAX - OUTBOUND_REPLY_BYTES_GLOBAL_MAX;

pub(crate) const INV_ENTRY_BYTES: usize = size_of::<u32>() + 32;

const MESSAGE_FRAME_BYTES_MAX: usize =
    crate::transport::MESSAGE_HEADER_SIZE + PAYLOAD_LENGTH_MAX as usize;

const V2_FRAME_BYTES_MAX: usize = PAYLOAD_LENGTH_MAX as usize
    + 1
    + crate::protocol::MESSAGE_TYPE_SIZE
    + crate::bip324::PACKET_EXPANSION;

const ADDR_V1_ENTRY_BYTES: usize = size_of::<u32>() + size_of::<u64>() + 16 + size_of::<u16>();

const ADDR_V2_ENTRY_BYTES_MAX: usize = size_of::<u32>() + 9 + 1 + 3 + 512 + size_of::<u16>();

const HEADER_ENTRY_BYTES: usize = crate::block::BLOCK_HEADER_SIZE + 1;

const _: () = assert!(PAYLOAD_LENGTH_MAX == 4_000_000);
const _: () = assert!(PAYLOAD_LENGTH_MAX as usize == crate::transaction::BLOCK_WEIGHT_MAX);

const _: () = assert!(MESSAGE_FRAME_BYTES_MAX == 4_000_024);
const _: () = assert!(V2_FRAME_BYTES_MAX == 4_000_033);
const _: () = assert!(
    V2_FRAME_BYTES_MAX - crate::bip324::PACKET_EXPANSION <= crate::bip324::PACKET_CONTENTS_MAX
);

const _: () = assert!(RECEIVE_BUFFER_BYTES_MAX == 5_000_000);
const _: () = assert!(RECEIVE_BUFFER_BYTES_MAX >= MESSAGE_FRAME_BYTES_MAX);
const _: () = assert!(RECEIVE_BUFFER_BYTES_MAX >= V2_FRAME_BYTES_MAX);
const _: () = assert!(RECEIVE_BUFFER_BYTES_MAX <= GLOBAL_MEMORY_BYTES_MAX);

const _: () = assert!(BLOCKS_IN_FLIGHT_MAX == 16);
const _: () = assert!(BLOCKS_IN_FLIGHT_MAX >= 1);
const _: () = assert!(BLOCKS_IN_FLIGHT_MAX <= INV_COUNT_MAX);

const _: () = assert!(BLOCK_DOWNLOAD_WINDOW == 1_024);
const _: () = assert!(BLOCK_DOWNLOAD_WINDOW >= BLOCKS_IN_FLIGHT_MAX);
const _: () = assert!(BLOCK_DOWNLOAD_WINDOW.is_multiple_of(BLOCKS_IN_FLIGHT_MAX));
const _: () = assert!(OUT_OF_ORDER_BUFFER_BLOCKS_MAX == BLOCK_DOWNLOAD_WINDOW - 1);
const _: () = assert!(OUT_OF_ORDER_BUFFER_BYTES_MAX == 64 * 1024 * 1024);
const _: () =
    assert!(OUT_OF_ORDER_BUFFER_BYTES_MAX >= BLOCKS_IN_FLIGHT_MAX * (PAYLOAD_LENGTH_MAX as usize));
const _: () = assert!(
    OUT_OF_ORDER_BUFFER_BYTES_MAX
        >= OUT_OF_ORDER_BUFFER_BLOCKS_MAX * crate::block::BLOCK_HEADER_SIZE
);
const _: () = assert!(OUT_OF_ORDER_BUFFER_BYTES_MAX <= GLOBAL_MEMORY_BYTES_MAX);

const _: () = assert!(INV_ENTRY_BYTES == 36);

const _: () = assert!(ADDR_COUNT_MAX == 1_000);
const _: () = assert!(ADDR_COUNT_MAX >= 1);
const _: () = assert!(ADDR_V1_ENTRY_BYTES == 30);
const _: () = assert!(ADDR_V2_ENTRY_BYTES_MAX == 531);
const _: () = assert!(3 + ADDR_COUNT_MAX * ADDR_V1_ENTRY_BYTES <= PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(3 + ADDR_COUNT_MAX * ADDR_V2_ENTRY_BYTES_MAX <= PAYLOAD_LENGTH_MAX as usize);

const _: () = assert!(INV_COUNT_MAX == 50_000);
const _: () = assert!(INV_COUNT_MAX >= 1);
const _: () = assert!(3 + INV_COUNT_MAX * INV_ENTRY_BYTES <= PAYLOAD_LENGTH_MAX as usize);

const _: () = assert!(TX_REQUESTS_IN_FLIGHT_MAX >= 1);
const _: () = assert!(TX_REQUESTS_IN_FLIGHT_MAX <= TX_OFFERS_MAX);
const _: () = assert!(TX_REQUEST_BATCH_MAX >= 2);
const _: () = assert!(TX_REQUEST_BATCH_MAX <= TX_REQUESTS_IN_FLIGHT_MAX);
const _: () = assert!(TX_ACCEPT_QUEUE_PER_PEER_MAX >= 1);
const _: () = assert!(TX_ACCEPT_QUEUE_PER_PEER_MAX <= TX_REQUESTS_IN_FLIGHT_MAX);
const _: () = assert!(TX_REQUEST_BATCH_MAX <= TX_ACCEPT_QUEUE_PER_PEER_MAX);
const _: () = assert!(TX_ORPHAN_ACCEPT_QUEUE_MAX >= 1);
const _: () = assert!(TX_ORPHAN_ACCEPT_QUEUE_MAX <= ORPHAN_LATENCY_SCORE_MAX);
const _: () = assert!(TX_OFFERS_MAX <= INV_COUNT_MAX);
const _: () = assert!(OVERLOADED_PEER_TX_DELAY.as_secs() == 2);
const _: () = assert!(OVERLOADED_PEER_TX_DELAY.as_secs() >= 1);
const _: () = assert!(OVERLOADED_PEER_TX_DELAY.as_secs() < TX_REQUEST_TIMEOUT.as_secs());
const _: () = assert!(TX_ANNOUNCE_COUNT_MAX <= TX_ANNOUNCE_QUEUE_MAX);
const _: () = assert!(TX_ANNOUNCE_QUEUE_MAX <= TX_KNOWN_MAX);
const _: () = assert!(TX_ANNOUNCE_COUNT_MAX <= INV_COUNT_MAX);
const _: () = assert!(TX_SERVE_BATCH_MAX >= 1);
const _: () = assert!(TX_SERVE_BATCH_MAX < crate::net::PEER_OUTBOX_CAPACITY / 2);
const _: () = assert!(ORPHAN_RESERVED_WEIGHT_PER_PEER == 404_000);
const _: () = assert!(ORPHAN_RESERVED_WEIGHT_PER_PEER >= crate::policy::STANDARD_TX_WEIGHT_MAX);
const _: () = assert!(ORPHAN_LATENCY_SCORE_MAX == 3_000);
const _: () = assert!(ORPHAN_LATENCY_SCORE_MAX >= 1);
const _: () = assert!(
    ORPHAN_RESERVED_WEIGHT_PER_PEER
        .checked_mul(PEERS_COUNT_MAX)
        .is_some()
);
const _: () = assert!(PACKAGE_ANNOUNCE_QUEUE_MAX == 64);
const _: () = assert!(PACKAGE_ANNOUNCE_QUEUE_MAX >= 1);
const _: () = assert!(PACKAGE_ANNOUNCE_QUEUE_MAX <= TX_ANNOUNCE_QUEUE_MAX);
const _: () = assert!(PACKAGE_INFO_REQUESTS_MAX == 64);
const _: () = assert!(PACKAGE_INFO_REQUESTS_MAX >= 1);
const _: () = assert!(PACKAGE_INFO_REQUESTS_MAX <= TX_OFFERS_MAX);
const _: () = assert!(PACKAGE_ACCEPT_QUEUE_MAX == 64);
const _: () = assert!(PACKAGE_ACCEPT_QUEUE_MAX >= 1);

const _: () = assert!(COMPACT_BLOCK_SHORT_ID_BYTES == 6);
const _: () = assert!(COMPACT_BLOCK_TXN_MAX == (u16::MAX as usize) + 1);
const _: () = assert!(COMPACT_BLOCK_TXN_MAX <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
const _: () = assert!(COMPACT_BLOCK_SHORT_IDS_MAX >= 1);
const _: () = assert!(
    crate::block::BLOCK_HEADER_SIZE
        + size_of::<u64>()
        + 3
        + COMPACT_BLOCK_SHORT_IDS_MAX * COMPACT_BLOCK_SHORT_ID_BYTES
        <= PAYLOAD_LENGTH_MAX as usize
);
const _: () = assert!(COMPACT_BLOCK_PREFILLED_TXS_MAX >= 1);
const _: () = assert!(COMPACT_BLOCK_PREFILLED_TXS_MAX == COMPACT_BLOCK_SHORT_IDS_MAX);
const _: () = assert!(COMPACT_BLOCK_TXN_MAX >= 1);
const _: () = assert!(COMPACT_BLOCK_TXN_MAX == COMPACT_BLOCK_SHORT_IDS_MAX);
const _: () = assert!(
    COMPACT_BLOCK_BODY_BYTES_MAX + crate::block::BLOCK_HEADER_SIZE
        == crate::transaction::BLOCK_WEIGHT_MAX
);
const _: () = assert!(COMPACT_BLOCK_BODY_BYTES_MAX <= COMPACT_BLOCK_PARTIAL_BYTES_MAX);
const _: () = assert!(COMPACT_BLOCK_IN_FLIGHT_MAX >= 1);
const _: () = assert!(COMPACT_BLOCK_IN_FLIGHT_MAX <= BLOCKS_IN_FLIGHT_MAX);
const _: () = assert!(COMPACT_BLOCK_PARTIAL_BYTES_MAX == 16 * 1024 * 1024);
const _: () = assert!(COMPACT_BLOCK_PARTIAL_BYTES_MAX >= PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(COMPACT_BLOCK_PARTIAL_BYTES_MAX <= OUT_OF_ORDER_BUFFER_BYTES_MAX);
const _: () = assert!(COMPACT_BLOCK_RECENT_TXS_MAX == 100);
const _: () = assert!(COMPACT_BLOCK_RECENT_TXS_BYTES_MAX == 4 * 1024 * 1024);
const _: () = assert!(COMPACT_BLOCK_RECENT_TXS_BYTES_MAX >= crate::policy::STANDARD_TX_WEIGHT_MAX);
const _: () = assert!(COMPACT_BLOCK_RECENT_TXS_BYTES_MAX <= COMPACT_BLOCK_PARTIAL_BYTES_MAX);
const _: () = assert!(COMPACT_BLOCK_TXN_TIMEOUT.as_secs() == 10);
const _: () = assert!(
    COMPACT_BLOCK_TXN_TIMEOUT.as_secs() < crate::net_processing::BLOCK_STALL_WARN.as_secs()
);
const _: () = assert!(COMPACT_BLOCK_DEPTH_MAX == 5);
const _: () = assert!(COMPACT_BLOCK_DEPTH_MAX >= 1);
const _: () = assert!(BLOCK_TXN_DEPTH_MAX == 10);
const _: () = assert!(BLOCK_TXN_DEPTH_MAX >= COMPACT_BLOCK_DEPTH_MAX);
const _: () = assert!(HIGH_BANDWIDTH_COMPACT_PEERS_MAX == 3);
const _: () = assert!(HIGH_BANDWIDTH_COMPACT_PEERS_MAX >= 1);
const _: () = assert!(HIGH_BANDWIDTH_COMPACT_PEERS_MAX <= PEERS_COUNT_MAX);
const _: () = assert!(HIGH_BANDWIDTH_DEMOTION_GRACE.as_secs() == 30);
const _: () = assert!(HIGH_BANDWIDTH_DEMOTION_GRACE.as_secs() >= 1);
const _: () =
    assert!(HIGH_BANDWIDTH_DEMOTION_GRACE.as_secs() <= UNSOLICITED_BLOCK_INTERVAL.as_secs());
const _: () = assert!(TIP_ANNOUNCE_HEADERS_MAX == 8);
const _: () = assert!(TIP_ANNOUNCE_HEADERS_MAX >= 1);
const _: () = assert!(TIP_ANNOUNCE_HEADERS_MAX <= HEADERS_COUNT_MAX);

const _: () = assert!(HEADERS_COUNT_MAX == 2_000);
const _: () = assert!(HEADERS_COUNT_MAX >= 1);
const _: () = assert!(HEADER_ENTRY_BYTES == 81);
const _: () = assert!(3 + HEADERS_COUNT_MAX * HEADER_ENTRY_BYTES <= PAYLOAD_LENGTH_MAX as usize);

const _: () = assert!(CFILTERS_COUNT_MAX == 1_000);
const _: () = assert!(CFILTERS_COUNT_MAX >= 1);
const _: () = assert!(CFHEADERS_COUNT_MAX == 2_000);
const _: () = assert!(CFHEADERS_COUNT_MAX >= 1);
const _: () = assert!(CFCHECKPT_INTERVAL == 1_000);
const _: () = assert!(CFCHECKPT_INTERVAL >= 1);
const _: () = assert!(1 + 32 + 32 + 3 + CFHEADERS_COUNT_MAX * 32 <= PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(1 + 32 + 5 + CFILTER_BYTES_MAX == PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(1 + 32 + 5 + CFCHECKPT_COUNT_MAX * 32 <= PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(1 + 32 + 5 + (CFCHECKPT_COUNT_MAX + 1) * 32 > PAYLOAD_LENGTH_MAX as usize);

const _: () = assert!(PEERS_COUNT_MAX == 135);
const _: () = assert!(PEERS_COUNT_MAX >= 12);
const _: () = assert!(PENDING_INBOUND_MAX == 32);
const _: () = assert!(PENDING_INBOUND_MAX >= 1);
const _: () = assert!(RECEIVE_BUDGET_PEERS_MAX == PEERS_COUNT_MAX + PENDING_INBOUND_MAX + 1);
const _: () = assert!(RECEIVE_BUDGET_PEERS_MAX > PEERS_COUNT_MAX);

const _: () = assert!(GLOBAL_MEMORY_BYTES_MAX == 134_217_728);
const _: () = assert!(GLOBAL_MEMORY_BYTES_MAX >= 12 * RECEIVE_BUFFER_BYTES_MAX);
const _: () = assert!(GLOBAL_MEMORY_BYTES_MAX < PEERS_COUNT_MAX * RECEIVE_BUFFER_BYTES_MAX);
const _: () = assert!(OUTBOUND_RECEIVE_MEMORY_BYTES_MAX == 64 * 1024 * 1024);
const _: () = assert!(INBOUND_RECEIVE_MEMORY_BYTES_MAX == 64 * 1024 * 1024);
const _: () = assert!(OUTBOUND_RECEIVE_MEMORY_BYTES_MAX >= RECEIVE_BUFFER_BYTES_MAX);
const _: () = assert!(INBOUND_RECEIVE_MEMORY_BYTES_MAX >= RECEIVE_BUFFER_BYTES_MAX);
const _: () =
    assert!(OUTBOUND_RECEIVE_MEMORY_BYTES_MAX >= BLOCKS_IN_FLIGHT_MAX * V2_FRAME_BYTES_MAX);
const _: () = assert!(
    OUTBOUND_RECEIVE_MEMORY_BYTES_MAX + INBOUND_RECEIVE_MEMORY_BYTES_MAX == GLOBAL_MEMORY_BYTES_MAX
);
const _: () = assert!(
    GLOBAL_MEMORY_BYTES_MAX
        .checked_add(RECEIVE_BUFFER_BYTES_MAX)
        .is_some()
);
const _: () = assert!(
    RECEIVE_BUFFER_BYTES_MAX
        .checked_mul(PEERS_COUNT_MAX)
        .is_some()
);
const _: () = assert!(OUTBOUND_QUEUED_BYTES_PER_PEER_MAX == 8 * 1024 * 1024);
const _: () = assert!(OUTBOUND_QUEUED_BYTES_PER_PEER_MAX > 0);
const _: () = assert!(OUTBOUND_QUEUED_BYTES_PER_PEER_MAX >= PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(OUTBOUND_QUEUED_BYTES_GLOBAL_MAX == 64 * 1024 * 1024);
const _: () = assert!(OUTBOUND_QUEUED_BYTES_GLOBAL_MAX >= OUTBOUND_QUEUED_BYTES_PER_PEER_MAX);
const _: () = assert!(OUTBOUND_QUEUED_BYTES_GLOBAL_MAX <= GLOBAL_MEMORY_BYTES_MAX);
const _: () =
    assert!(OUTBOUND_REPLY_BYTES_PER_PEER_MAX >= 3 + HEADERS_COUNT_MAX * HEADER_ENTRY_BYTES);
const _: () = assert!(OUTBOUND_BULK_BYTES_PER_PEER_MAX >= 2 * PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(OUTBOUND_BULK_BYTES_GLOBAL_MAX >= OUTBOUND_BULK_BYTES_PER_PEER_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(u64);

impl PeerId {
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceivePool {
    Outbound,
    Inbound,
}

impl ReceivePool {
    pub(crate) const fn of_role(role: crate::peer_manager::PeerRole) -> Self {
        match role {
            crate::peer_manager::PeerRole::OutboundFull
            | crate::peer_manager::PeerRole::BlockRelayOnly
            | crate::peer_manager::PeerRole::Manual
            | crate::peer_manager::PeerRole::Feeler => Self::Outbound,
            crate::peer_manager::PeerRole::Inbound => Self::Inbound,
        }
    }

    pub(crate) const fn memory_bytes_max(self) -> usize {
        match self {
            Self::Outbound => OUTBOUND_RECEIVE_MEMORY_BYTES_MAX,
            Self::Inbound => INBOUND_RECEIVE_MEMORY_BYTES_MAX,
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemoryBoundViolation {
    ReceiveBuffer {
        used: usize,
        requested: usize,
    },
    PoolMemory {
        pool: ReceivePool,
        used: usize,
        requested: usize,
    },
    GlobalMemory {
        used: usize,
        requested: usize,
    },
}

impl std::fmt::Display for MemoryBoundViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemoryBoundViolation::ReceiveBuffer { used, requested } => write!(
                f,
                "receive buffer {used} + {requested} bytes exceeds {RECEIVE_BUFFER_BYTES_MAX}"
            ),
            MemoryBoundViolation::PoolMemory {
                pool,
                used,
                requested,
            } => write!(
                f,
                "{} receive pool {used} + {requested} bytes exceeds {}",
                pool.name(),
                pool.memory_bytes_max()
            ),
            MemoryBoundViolation::GlobalMemory { used, requested } => write!(
                f,
                "global p2p memory {used} + {requested} bytes exceeds {GLOBAL_MEMORY_BYTES_MAX}"
            ),
        }
    }
}

impl std::error::Error for MemoryBoundViolation {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegisterError {
    AlreadyTracked(PeerId),
    TooManyPeers,
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegisterError::AlreadyTracked(peer) => write!(f, "peer {} is already tracked", peer.0),
            RegisterError::TooManyPeers => {
                write!(f, "tracked peers reached {PEERS_COUNT_MAX}")
            }
        }
    }
}

impl std::error::Error for RegisterError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerBoundError {
    UnknownPeer(PeerId),
    Cut(MemoryBoundViolation),
}

impl std::fmt::Display for PeerBoundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerBoundError::UnknownPeer(peer) => write!(f, "peer {} is not tracked", peer.0),
            PeerBoundError::Cut(violation) => write!(f, "peer cut: {violation}"),
        }
    }
}

impl std::error::Error for PeerBoundError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseError {
    UnknownPeer(PeerId),
    Underflow { held: usize, released: usize },
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReleaseError::UnknownPeer(peer) => write!(f, "peer {} is not tracked", peer.0),
            ReleaseError::Underflow { held, released } => {
                write!(f, "cannot release {released} when only {held} held")
            }
        }
    }
}

impl std::error::Error for ReleaseError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MessageBoundViolation {
    Addresses { count: usize },
    Inventory { count: usize },
    Headers { count: usize },
    CompactBlockShortIds { count: usize },
    CompactBlockPrefilled { count: usize },
    CompactBlockTxn { count: usize },
    CFilters { count: usize },
    CFHeaders { count: usize },
    CFCheckPt { count: usize },
    CFilterBytes { length: usize },
}

impl std::fmt::Display for MessageBoundViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MessageBoundViolation::Addresses { count } => {
                write!(
                    f,
                    "{count} addresses in one message exceeds {ADDR_COUNT_MAX}"
                )
            }
            MessageBoundViolation::Inventory { count } => {
                write!(
                    f,
                    "{count} inv entries in one message exceeds {INV_COUNT_MAX}"
                )
            }
            MessageBoundViolation::Headers { count } => {
                write!(
                    f,
                    "{count} headers in one message exceeds {HEADERS_COUNT_MAX}"
                )
            }
            MessageBoundViolation::CompactBlockShortIds { count } => {
                write!(
                    f,
                    "{count} compact block short ids exceeds {COMPACT_BLOCK_SHORT_IDS_MAX}"
                )
            }
            MessageBoundViolation::CompactBlockPrefilled { count } => {
                write!(
                    f,
                    "{count} compact block prefilled transactions exceeds {COMPACT_BLOCK_PREFILLED_TXS_MAX}"
                )
            }
            MessageBoundViolation::CompactBlockTxn { count } => {
                write!(
                    f,
                    "{count} compact block transactions exceeds {COMPACT_BLOCK_TXN_MAX}"
                )
            }
            MessageBoundViolation::CFilters { count } => {
                write!(f, "{count} compact filters exceeds {CFILTERS_COUNT_MAX}")
            }
            MessageBoundViolation::CFHeaders { count } => {
                write!(
                    f,
                    "{count} compact filter headers exceeds {CFHEADERS_COUNT_MAX}"
                )
            }
            MessageBoundViolation::CFCheckPt { count } => {
                write!(
                    f,
                    "{count} compact filter checkpoints exceeds {CFCHECKPT_COUNT_MAX}"
                )
            }
            MessageBoundViolation::CFilterBytes { length } => {
                write!(
                    f,
                    "{length} compact filter bytes exceeds {CFILTER_BYTES_MAX}"
                )
            }
        }
    }
}

impl std::error::Error for MessageBoundViolation {}

pub(crate) const fn check_addr_count(count: usize) -> Result<(), MessageBoundViolation> {
    if count <= ADDR_COUNT_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::Addresses { count })
    }
}

pub(crate) const fn check_inv_count(count: usize) -> Result<(), MessageBoundViolation> {
    if count <= INV_COUNT_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::Inventory { count })
    }
}

pub(crate) const fn check_headers_count(count: usize) -> Result<(), MessageBoundViolation> {
    if count <= HEADERS_COUNT_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::Headers { count })
    }
}

pub(crate) const fn check_compact_short_ids_count(
    count: usize,
) -> Result<(), MessageBoundViolation> {
    if count <= COMPACT_BLOCK_SHORT_IDS_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::CompactBlockShortIds { count })
    }
}

pub(crate) const fn check_compact_prefilled_count(
    count: usize,
) -> Result<(), MessageBoundViolation> {
    if count <= COMPACT_BLOCK_PREFILLED_TXS_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::CompactBlockPrefilled { count })
    }
}

pub(crate) const fn check_compact_block_txn_count(
    count: usize,
) -> Result<(), MessageBoundViolation> {
    if count <= COMPACT_BLOCK_TXN_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::CompactBlockTxn { count })
    }
}

pub(crate) const fn check_cfilters_count(count: usize) -> Result<(), MessageBoundViolation> {
    if count <= CFILTERS_COUNT_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::CFilters { count })
    }
}

pub(crate) const fn check_cfheaders_count(count: usize) -> Result<(), MessageBoundViolation> {
    if count <= CFHEADERS_COUNT_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::CFHeaders { count })
    }
}

pub(crate) const fn check_cfcheckpt_count(count: usize) -> Result<(), MessageBoundViolation> {
    if count <= CFCHECKPT_COUNT_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::CFCheckPt { count })
    }
}

pub(crate) const fn check_cfilter_bytes(length: usize) -> Result<(), MessageBoundViolation> {
    if length <= CFILTER_BYTES_MAX {
        Ok(())
    } else {
        Err(MessageBoundViolation::CFilterBytes { length })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerUsage {
    receive_buffer_bytes: usize,
}

impl PeerUsage {
    pub(crate) const fn receive_buffer_bytes(self) -> usize {
        assert!(self.receive_buffer_bytes <= RECEIVE_BUFFER_BYTES_MAX);
        self.receive_buffer_bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrackedPeer {
    pool: ReceivePool,
    usage: PeerUsage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResourceTracker {
    peers: std::collections::BTreeMap<PeerId, TrackedPeer>,
    outbound_memory_bytes: usize,
    inbound_memory_bytes: usize,
    peers_max: usize,
}

impl Default for ResourceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourceTracker {
    pub(crate) fn new() -> Self {
        Self::with_peers_max(PEERS_COUNT_MAX)
    }

    pub(crate) fn with_peers_max(peers_max: usize) -> Self {
        assert!(peers_max > 0);
        Self {
            peers: std::collections::BTreeMap::new(),
            outbound_memory_bytes: 0,
            inbound_memory_bytes: 0,
            peers_max,
        }
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self) {
        assert!(self.peers_max > 0);
        assert!(self.peers.len() <= self.peers_max);
        assert!(self.outbound_memory_bytes <= OUTBOUND_RECEIVE_MEMORY_BYTES_MAX);
        assert!(self.inbound_memory_bytes <= INBOUND_RECEIVE_MEMORY_BYTES_MAX);
        let global_memory_bytes = self.outbound_memory_bytes + self.inbound_memory_bytes;
        assert!(global_memory_bytes <= GLOBAL_MEMORY_BYTES_MAX);
        if self.peers.is_empty() {
            assert_eq!(self.outbound_memory_bytes, 0);
            assert_eq!(self.inbound_memory_bytes, 0);
        }
        debug_assert_eq!(
            self.outbound_memory_bytes,
            self.peers
                .values()
                .filter(|entry| entry.pool == ReceivePool::Outbound)
                .map(|entry| entry.usage.receive_buffer_bytes())
                .sum::<usize>()
        );
        debug_assert_eq!(
            self.inbound_memory_bytes,
            self.peers
                .values()
                .filter(|entry| entry.pool == ReceivePool::Inbound)
                .map(|entry| entry.usage.receive_buffer_bytes())
                .sum::<usize>()
        );
    }

    pub(crate) fn register(
        &mut self,
        peer: PeerId,
        pool: ReceivePool,
    ) -> Result<(), RegisterError> {
        self.assert_invariants();
        if self.peers.contains_key(&peer) {
            return Err(RegisterError::AlreadyTracked(peer));
        }
        if self.peers.len() == self.peers_max {
            return Err(RegisterError::TooManyPeers);
        }
        let previous = self.peers.insert(
            peer,
            TrackedPeer {
                pool,
                usage: PeerUsage::default(),
            },
        );
        assert!(previous.is_none());
        assert!(self.peers.contains_key(&peer));
        self.assert_invariants();
        Ok(())
    }

    pub(crate) fn remove(&mut self, peer: PeerId) -> Option<PeerUsage> {
        self.assert_invariants();
        let entry = self.peers.remove(&peer)?;
        let bytes = entry.usage.receive_buffer_bytes();
        let pool_bytes = self.pool_bytes_mut(entry.pool);
        assert!(*pool_bytes >= bytes);
        *pool_bytes -= bytes;
        assert!(!self.peers.contains_key(&peer));
        self.assert_invariants();
        Some(entry.usage)
    }

    pub(crate) fn peer_resources(&self, peer: PeerId) -> Option<(ReceivePool, PeerUsage)> {
        self.assert_invariants();
        self.peers.get(&peer).map(|entry| (entry.pool, entry.usage))
    }

    #[cfg(test)]
    pub(crate) fn peer_usage(&self, peer: PeerId) -> Option<PeerUsage> {
        self.peer_resources(peer).map(|(_, usage)| usage)
    }

    #[cfg(test)]
    pub(crate) fn peer_count(&self) -> usize {
        assert!(self.peers.len() <= self.peers_max);
        self.peers.len()
    }

    pub(crate) fn pool_memory_bytes(&self, pool: ReceivePool) -> usize {
        let bytes = match pool {
            ReceivePool::Outbound => self.outbound_memory_bytes,
            ReceivePool::Inbound => self.inbound_memory_bytes,
        };
        assert!(bytes <= pool.memory_bytes_max());
        bytes
    }

    fn pool_bytes_mut(&mut self, pool: ReceivePool) -> &mut usize {
        match pool {
            ReceivePool::Outbound => &mut self.outbound_memory_bytes,
            ReceivePool::Inbound => &mut self.inbound_memory_bytes,
        }
    }

    pub(crate) fn global_memory_bytes(&self) -> usize {
        let total = self.outbound_memory_bytes + self.inbound_memory_bytes;
        assert!(total <= GLOBAL_MEMORY_BYTES_MAX);
        total
    }

    fn cut(&mut self, peer: PeerId, violation: MemoryBoundViolation) -> Result<(), PeerBoundError> {
        let removed = self.remove(peer);
        assert!(removed.is_some());
        assert!(!self.peers.contains_key(&peer));
        Err(PeerBoundError::Cut(violation))
    }

    pub(crate) fn charge_receive_buffer(
        &mut self,
        peer: PeerId,
        bytes: usize,
    ) -> Result<(), PeerBoundError> {
        self.assert_invariants();
        let Some(&TrackedPeer { pool, usage }) = self.peers.get(&peer) else {
            return Err(PeerBoundError::UnknownPeer(peer));
        };
        let used = usage.receive_buffer_bytes;
        assert!(used <= RECEIVE_BUFFER_BYTES_MAX);
        let Some(next_bytes) = used
            .checked_add(bytes)
            .filter(|&total| total <= RECEIVE_BUFFER_BYTES_MAX)
        else {
            return self.cut(
                peer,
                MemoryBoundViolation::ReceiveBuffer {
                    used,
                    requested: bytes,
                },
            );
        };
        let global_used = self.global_memory_bytes();
        let Some(next_global) = global_used
            .checked_add(bytes)
            .filter(|&total| total <= GLOBAL_MEMORY_BYTES_MAX)
        else {
            return self.cut(
                peer,
                MemoryBoundViolation::GlobalMemory {
                    used: global_used,
                    requested: bytes,
                },
            );
        };
        let pool_used = self.pool_memory_bytes(pool);
        let Some(next_pool) = pool_used
            .checked_add(bytes)
            .filter(|&total| total <= pool.memory_bytes_max())
        else {
            return self.cut(
                peer,
                MemoryBoundViolation::PoolMemory {
                    pool,
                    used: pool_used,
                    requested: bytes,
                },
            );
        };
        let Some(entry) = self.peers.get_mut(&peer) else {
            unreachable!("peer slot exists");
        };
        entry.usage.receive_buffer_bytes = next_bytes;
        assert!(entry.usage.receive_buffer_bytes <= RECEIVE_BUFFER_BYTES_MAX);
        *self.pool_bytes_mut(pool) = next_pool;
        assert_eq!(self.global_memory_bytes(), next_global);
        assert!(self.pool_memory_bytes(pool) >= next_bytes);
        self.assert_invariants();
        Ok(())
    }

    pub(crate) fn release_receive_buffer(
        &mut self,
        peer: PeerId,
        bytes: usize,
    ) -> Result<(), ReleaseError> {
        self.assert_invariants();
        let Some(&TrackedPeer { pool, usage }) = self.peers.get(&peer) else {
            return Err(ReleaseError::UnknownPeer(peer));
        };
        let held = usage.receive_buffer_bytes;
        assert!(held <= RECEIVE_BUFFER_BYTES_MAX);
        let Some(next_bytes) = held.checked_sub(bytes) else {
            return Err(ReleaseError::Underflow {
                held,
                released: bytes,
            });
        };
        let pool_bytes = self.pool_bytes_mut(pool);
        assert!(*pool_bytes >= bytes);
        *pool_bytes -= bytes;
        let Some(entry) = self.peers.get_mut(&peer) else {
            unreachable!("peer slot exists");
        };
        entry.usage.receive_buffer_bytes = next_bytes;
        assert!(entry.usage.receive_buffer_bytes <= RECEIVE_BUFFER_BYTES_MAX);
        assert!(self.pool_memory_bytes(pool) >= next_bytes);
        self.assert_invariants();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    fn tracker_with(peer: super::PeerId) -> super::ResourceTracker {
        let mut tracker = super::ResourceTracker::new();
        tracker
            .register(peer, super::ReceivePool::Outbound)
            .unwrap();
        tracker
    }

    fn fill_pool_leaving(
        tracker: &mut super::ResourceTracker,
        pool: super::ReceivePool,
        remaining: usize,
        mut id: u64,
    ) -> u64 {
        let mut target = pool.memory_bytes_max() - remaining;
        while target > 0 {
            let peer = super::PeerId::new(id);
            tracker.register(peer, pool).unwrap();
            let recv = target.min(super::RECEIVE_BUFFER_BYTES_MAX);
            tracker.charge_receive_buffer(peer, recv).unwrap();
            target -= recv;
            id += 1;
        }
        assert_eq!(
            tracker.pool_memory_bytes(pool),
            pool.memory_bytes_max() - remaining
        );
        id
    }

    fn fill_global_leaving(tracker: &mut super::ResourceTracker, remaining: usize) -> u64 {
        let inbound_remaining = remaining.min(super::INBOUND_RECEIVE_MEMORY_BYTES_MAX);
        let outbound_remaining = remaining - inbound_remaining;
        let next_id = fill_pool_leaving(tracker, super::ReceivePool::Inbound, inbound_remaining, 1);
        let next_id = fill_pool_leaving(
            tracker,
            super::ReceivePool::Outbound,
            outbound_remaining,
            next_id,
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX - remaining
        );
        next_id
    }

    #[test]
    fn peer_id_round_trips_distinct_values() {
        assert_eq!(super::PeerId::new(0).get(), 0);
        assert_eq!(super::PeerId::new(1).get(), 1);
        assert_eq!(super::PeerId::new(42).get(), 42);
    }

    #[test]
    fn register_and_remove_enforce_uniqueness_and_capacity() {
        let mut tracker = super::ResourceTracker::new();
        assert_eq!(tracker.peer_count(), 0);
        assert_eq!(tracker.global_memory_bytes(), 0);
        assert_eq!(tracker.remove(super::PeerId::new(999)), None);

        for index in 0..super::PEERS_COUNT_MAX {
            let id = super::PeerId::new(u64::try_from(index).unwrap());
            assert_eq!(tracker.register(id, super::ReceivePool::Outbound), Ok(()));
        }
        assert_eq!(tracker.peer_count(), super::PEERS_COUNT_MAX);

        assert_eq!(
            tracker.register(super::PeerId::new(0), super::ReceivePool::Outbound),
            Err(super::RegisterError::AlreadyTracked(super::PeerId::new(0)))
        );
        assert_eq!(
            tracker.register(
                super::PeerId::new(u64::try_from(super::PEERS_COUNT_MAX).unwrap()),
                super::ReceivePool::Outbound
            ),
            Err(super::RegisterError::TooManyPeers)
        );

        let peer = super::PeerId::new(7);
        tracker.charge_receive_buffer(peer, 1_000).unwrap();
        assert_eq!(tracker.global_memory_bytes(), 1_000);

        let removed = tracker.remove(peer).unwrap();
        assert_eq!(removed.receive_buffer_bytes(), 1_000);
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.peer_count(), super::PEERS_COUNT_MAX - 1);
        assert_eq!(tracker.global_memory_bytes(), 0);

        assert_eq!(
            tracker.register(
                super::PeerId::new(u64::try_from(super::PEERS_COUNT_MAX).unwrap()),
                super::ReceivePool::Inbound
            ),
            Ok(())
        );
        assert_eq!(tracker.peer_count(), super::PEERS_COUNT_MAX);
    }

    #[test]
    fn peer_hitting_receive_buffer_bound_is_cut() {
        let peer = super::PeerId::new(1);
        let bystander = super::PeerId::new(2);
        let mut tracker = tracker_with(peer);
        tracker
            .register(bystander, super::ReceivePool::Outbound)
            .unwrap();
        tracker.charge_receive_buffer(bystander, 500).unwrap();

        tracker
            .charge_receive_buffer(peer, super::RECEIVE_BUFFER_BYTES_MAX - 10)
            .unwrap();
        tracker.charge_receive_buffer(peer, 10).unwrap();
        assert_eq!(
            tracker.peer_usage(peer).unwrap().receive_buffer_bytes(),
            super::RECEIVE_BUFFER_BYTES_MAX
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            500 + super::RECEIVE_BUFFER_BYTES_MAX
        );

        assert_eq!(
            tracker.charge_receive_buffer(peer, 1),
            Err(super::PeerBoundError::Cut(
                super::MemoryBoundViolation::ReceiveBuffer {
                    used: super::RECEIVE_BUFFER_BYTES_MAX,
                    requested: 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.peer_count(), 1);
        assert_eq!(tracker.global_memory_bytes(), 500);
        assert_eq!(
            tracker.charge_receive_buffer(peer, 1),
            Err(super::PeerBoundError::UnknownPeer(peer))
        );
    }

    #[test]
    fn receive_buffer_overflow_and_release_bounds() {
        let peer = super::PeerId::new(1);
        let mut tracker = tracker_with(peer);
        tracker.charge_receive_buffer(peer, 100).unwrap();
        tracker.release_receive_buffer(peer, 30).unwrap();
        assert_eq!(tracker.peer_usage(peer).unwrap().receive_buffer_bytes(), 70);
        assert_eq!(tracker.global_memory_bytes(), 70);
        assert_eq!(
            tracker.release_receive_buffer(peer, 71),
            Err(super::ReleaseError::Underflow {
                held: 70,
                released: 71,
            })
        );
        assert_eq!(
            tracker.release_receive_buffer(super::PeerId::new(9), 1),
            Err(super::ReleaseError::UnknownPeer(super::PeerId::new(9)))
        );
        assert_eq!(
            tracker.charge_receive_buffer(peer, usize::MAX),
            Err(super::PeerBoundError::Cut(
                super::MemoryBoundViolation::ReceiveBuffer {
                    used: 70,
                    requested: usize::MAX,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
    }

    #[test]
    fn check_addr_count_accepts_limit_and_rejects_excess() {
        assert_eq!(super::check_addr_count(0), Ok(()));
        assert_eq!(super::check_addr_count(super::ADDR_COUNT_MAX), Ok(()));
        assert_eq!(
            super::check_addr_count(super::ADDR_COUNT_MAX + 1),
            Err(super::MessageBoundViolation::Addresses {
                count: super::ADDR_COUNT_MAX + 1,
            })
        );
    }

    #[test]
    fn check_inv_count_accepts_limit_and_rejects_excess() {
        assert_eq!(super::check_inv_count(0), Ok(()));
        assert_eq!(super::check_inv_count(super::INV_COUNT_MAX), Ok(()));
        assert_eq!(
            super::check_inv_count(super::INV_COUNT_MAX + 1),
            Err(super::MessageBoundViolation::Inventory {
                count: super::INV_COUNT_MAX + 1,
            })
        );
    }

    #[test]
    fn check_headers_count_accepts_limit_and_rejects_excess() {
        assert_eq!(super::check_headers_count(0), Ok(()));
        assert_eq!(super::check_headers_count(super::HEADERS_COUNT_MAX), Ok(()));
        assert_eq!(
            super::check_headers_count(super::HEADERS_COUNT_MAX + 1),
            Err(super::MessageBoundViolation::Headers {
                count: super::HEADERS_COUNT_MAX + 1,
            })
        );
    }

    #[test]
    fn check_bip157_bounds_accept_limits_and_reject_excess() {
        assert_eq!(super::check_cfilters_count(0), Ok(()));
        assert_eq!(
            super::check_cfilters_count(super::CFILTERS_COUNT_MAX),
            Ok(())
        );
        assert_eq!(
            super::check_cfilters_count(super::CFILTERS_COUNT_MAX + 1),
            Err(super::MessageBoundViolation::CFilters {
                count: super::CFILTERS_COUNT_MAX + 1,
            })
        );
        assert_eq!(super::check_cfheaders_count(0), Ok(()));
        assert_eq!(
            super::check_cfheaders_count(super::CFHEADERS_COUNT_MAX),
            Ok(())
        );
        assert_eq!(
            super::check_cfheaders_count(super::CFHEADERS_COUNT_MAX + 1),
            Err(super::MessageBoundViolation::CFHeaders {
                count: super::CFHEADERS_COUNT_MAX + 1,
            })
        );
        assert_eq!(super::check_cfcheckpt_count(0), Ok(()));
        assert_eq!(
            super::check_cfcheckpt_count(super::CFCHECKPT_COUNT_MAX),
            Ok(())
        );
        assert_eq!(
            super::check_cfcheckpt_count(super::CFCHECKPT_COUNT_MAX + 1),
            Err(super::MessageBoundViolation::CFCheckPt {
                count: super::CFCHECKPT_COUNT_MAX + 1,
            })
        );
        assert_eq!(super::check_cfilter_bytes(0), Ok(()));
        assert_eq!(super::check_cfilter_bytes(super::CFILTER_BYTES_MAX), Ok(()));
        assert_eq!(
            super::check_cfilter_bytes(super::CFILTER_BYTES_MAX + 1),
            Err(super::MessageBoundViolation::CFilterBytes {
                length: super::CFILTER_BYTES_MAX + 1,
            })
        );
    }

    #[test]
    fn peer_hitting_global_memory_bound_via_receive_is_cut() {
        let mut tracker = super::ResourceTracker::new();
        let next_id = fill_global_leaving(&mut tracker, 1_000);
        let others_count = tracker.peer_count();
        let others_bytes = tracker.global_memory_bytes();

        let offender = super::PeerId::new(next_id);
        tracker
            .register(offender, super::ReceivePool::Inbound)
            .unwrap();
        tracker.charge_receive_buffer(offender, 1_000).unwrap();
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX
        );

        assert_eq!(
            tracker.charge_receive_buffer(offender, 1),
            Err(super::PeerBoundError::Cut(
                super::MemoryBoundViolation::GlobalMemory {
                    used: super::GLOBAL_MEMORY_BYTES_MAX,
                    requested: 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(offender), None);
        assert_eq!(tracker.peer_count(), others_count);
        assert_eq!(tracker.global_memory_bytes(), others_bytes);
    }

    #[test]
    fn inbound_pool_saturation_does_not_block_outbound_pool() {
        let mut tracker = super::ResourceTracker::new();
        let next_id = fill_pool_leaving(&mut tracker, super::ReceivePool::Inbound, 0, 1);
        assert_eq!(
            tracker.pool_memory_bytes(super::ReceivePool::Inbound),
            super::INBOUND_RECEIVE_MEMORY_BYTES_MAX
        );
        assert_eq!(tracker.pool_memory_bytes(super::ReceivePool::Outbound), 0);

        let extra_inbound = super::PeerId::new(next_id);
        tracker
            .register(extra_inbound, super::ReceivePool::Inbound)
            .unwrap();
        assert_eq!(
            tracker.charge_receive_buffer(extra_inbound, 1),
            Err(super::PeerBoundError::Cut(
                super::MemoryBoundViolation::PoolMemory {
                    pool: super::ReceivePool::Inbound,
                    used: super::INBOUND_RECEIVE_MEMORY_BYTES_MAX,
                    requested: 1,
                }
            ))
        );

        let outbound = super::PeerId::new(next_id + 1);
        tracker
            .register(outbound, super::ReceivePool::Outbound)
            .unwrap();
        tracker
            .charge_receive_buffer(outbound, super::RECEIVE_BUFFER_BYTES_MAX)
            .unwrap();
        assert_eq!(
            tracker.pool_memory_bytes(super::ReceivePool::Outbound),
            super::RECEIVE_BUFFER_BYTES_MAX
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            super::INBOUND_RECEIVE_MEMORY_BYTES_MAX + super::RECEIVE_BUFFER_BYTES_MAX
        );
    }

    #[test]
    fn receive_pool_of_role_isolates_inbound_from_all_outbound_roles() {
        assert_eq!(
            super::ReceivePool::of_role(crate::peer_manager::PeerRole::OutboundFull),
            super::ReceivePool::Outbound
        );
        assert_eq!(
            super::ReceivePool::of_role(crate::peer_manager::PeerRole::BlockRelayOnly),
            super::ReceivePool::Outbound
        );
        assert_eq!(
            super::ReceivePool::of_role(crate::peer_manager::PeerRole::Manual),
            super::ReceivePool::Outbound
        );
        assert_eq!(
            super::ReceivePool::of_role(crate::peer_manager::PeerRole::Feeler),
            super::ReceivePool::Outbound
        );
        assert_eq!(
            super::ReceivePool::of_role(crate::peer_manager::PeerRole::Inbound),
            super::ReceivePool::Inbound
        );
    }

    #[test]
    fn zero_delta_charges_and_releases_succeed_at_saturation() {
        let mut tracker = super::ResourceTracker::new();
        let next_id = fill_global_leaving(&mut tracker, super::RECEIVE_BUFFER_BYTES_MAX);
        let peer = super::PeerId::new(next_id);
        tracker.register(peer, super::ReceivePool::Inbound).unwrap();
        tracker
            .charge_receive_buffer(peer, super::RECEIVE_BUFFER_BYTES_MAX)
            .unwrap();
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX
        );

        assert_eq!(tracker.charge_receive_buffer(peer, 0), Ok(()));
        assert_eq!(tracker.release_receive_buffer(peer, 0), Ok(()));
        assert_eq!(
            tracker.peer_usage(peer).unwrap().receive_buffer_bytes(),
            super::RECEIVE_BUFFER_BYTES_MAX
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX
        );
    }

    #[test]
    fn error_display_messages_include_bounds() {
        assert_eq!(
            super::MemoryBoundViolation::ReceiveBuffer {
                used: super::RECEIVE_BUFFER_BYTES_MAX,
                requested: 1,
            }
            .to_string(),
            "receive buffer 5000000 + 1 bytes exceeds 5000000"
        );
        assert_eq!(
            super::MessageBoundViolation::Addresses { count: 1001 }.to_string(),
            "1001 addresses in one message exceeds 1000"
        );
        assert_eq!(
            super::MessageBoundViolation::Inventory { count: 50_001 }.to_string(),
            "50001 inv entries in one message exceeds 50000"
        );
        assert_eq!(
            super::MessageBoundViolation::Headers { count: 2001 }.to_string(),
            "2001 headers in one message exceeds 2000"
        );
        assert_eq!(
            super::MemoryBoundViolation::PoolMemory {
                pool: super::ReceivePool::Inbound,
                used: super::INBOUND_RECEIVE_MEMORY_BYTES_MAX,
                requested: 1,
            }
            .to_string(),
            format!(
                "inbound receive pool {} + 1 bytes exceeds {}",
                super::INBOUND_RECEIVE_MEMORY_BYTES_MAX,
                super::INBOUND_RECEIVE_MEMORY_BYTES_MAX
            )
        );
        assert_eq!(
            super::MemoryBoundViolation::GlobalMemory {
                used: 134_217_728,
                requested: 1,
            }
            .to_string(),
            "global p2p memory 134217728 + 1 bytes exceeds 134217728"
        );
        assert_eq!(
            super::RegisterError::AlreadyTracked(super::PeerId::new(3)).to_string(),
            "peer 3 is already tracked"
        );
        assert_eq!(
            super::RegisterError::TooManyPeers.to_string(),
            "tracked peers reached 135"
        );
        assert_eq!(
            super::PeerBoundError::UnknownPeer(super::PeerId::new(4)).to_string(),
            "peer 4 is not tracked"
        );
        assert_eq!(
            super::PeerBoundError::Cut(super::MemoryBoundViolation::ReceiveBuffer {
                used: 5_000_000,
                requested: 1
            })
            .to_string(),
            "peer cut: receive buffer 5000000 + 1 bytes exceeds 5000000"
        );
        assert_eq!(
            super::ReleaseError::UnknownPeer(super::PeerId::new(5)).to_string(),
            "peer 5 is not tracked"
        );
        assert_eq!(
            super::ReleaseError::Underflow {
                held: 7,
                released: 9,
            }
            .to_string(),
            "cannot release 9 when only 7 held"
        );
    }
}

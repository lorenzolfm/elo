use std::fmt::Write;

const PATH: &str = "/metrics";

const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const BODY_LENGTH_MAX: usize = 64 * 1024;

const SCRAPE_TIMEOUT_DEFAULT: std::time::Duration = std::time::Duration::from_secs(10);

const _: () =
    assert!(crate::http::EXCHANGE_TIMEOUT.as_millis() < SCRAPE_TIMEOUT_DEFAULT.as_millis());

const COMMAND_OTHER: &str = "other";

const COMMAND_OTHER_INDEX: usize = crate::protocol::MESSAGE_TYPES.len();

const COMMAND_LABELS_COUNT: usize = COMMAND_OTHER_INDEX + 1;

const TIP_HEIGHT: Definition = Definition::gauge(
    "elo_header_tip_height",
    "The height of the tip of the header chain at the end of the last sync, or at the last new tip after it.",
);

const TIP_WORK: Definition = Definition::gauge(
    "elo_header_tip_work",
    "The work of the header chain up to that tip: the expected number of hashes.",
);

const CHAIN_HEIGHT: Definition = Definition::gauge(
    "elo_header_chain_height",
    "The height of the header chain after the last message from the peer, the start of the last handshake or the start of the last wait, also in a sync.",
);

const PRESYNC_HEIGHT: Definition = Definition::gauge(
    "elo_header_presync_height",
    "The height of the last header that the first download of a low-work sync checked and did not put in the chain: 0 when no such download runs.",
);

const REDOWNLOAD_HEIGHT: Definition = Definition::gauge(
    "elo_header_redownload_height",
    "The height of the last header that the second download of a low-work sync checked, or the height where the sync starts before its first header: 0 when no such download runs, and elo_header_low_work_download tells that 0 from a start at height 0.",
);

const LOW_WORK_DOWNLOAD: Definition = Definition::gauge(
    "elo_header_low_work_download",
    "The download of a low-work sync that runs: 1 for it, 0 for each other.",
);

const BLOCK_HEIGHT: Definition = Definition::gauge(
    "elo_block_height",
    "The height of the highest block connected to the UTXO set, or 0 at genesis.",
);

const BLOCKS_CONNECTED: Definition = Definition::counter(
    "elo_blocks_connected_total",
    "The blocks that passed all checks and connected to the UTXO set.",
);

const BLOCKS_DISCONNECTED: Definition = Definition::counter(
    "elo_blocks_disconnected_total",
    "The blocks that a reorg disconnected from the UTXO set.",
);

const CHAIN_REORGS: Definition = Definition::counter(
    "elo_chain_reorgs_total",
    "The reorgs of the header chain, by kind: blocks if the reorg disconnected blocks from the UTXO set, or headers if it did not.",
);

const BLOCKS_IN_FLIGHT: Definition = Definition::gauge(
    "elo_blocks_in_flight",
    "The requested blocks currently in flight from the peer.",
);

const UTXO_COINS: Definition = Definition::gauge(
    "elo_utxo_coins",
    "The unspent transaction outputs in the UTXO set.",
);

const UTXO_NURSERY_BYTES: Definition = Definition::gauge(
    "elo_utxo_nursery_bytes",
    "The estimated bytes held in the UTXO nursery.",
);

const UTXO_PREFETCHES: Definition = Definition::counter(
    "elo_utxo_prefetches_total",
    "The block-batch prefetches executed against the UTXO Coin Forest.",
);

const UTXO_PREFETCH_SECONDS: Definition = Definition::counter(
    "elo_utxo_prefetch_seconds_total",
    "The total seconds spent prefetching block batches from the UTXO Coin Forest.",
);

const UTXO_BLOCK_CONNECTS: Definition = Definition::counter(
    "elo_utxo_block_connects_total",
    "The block connects executed against the UTXO set, excluding prefetch and script waits.",
);

const UTXO_BLOCK_CONNECT_SECONDS: Definition = Definition::counter(
    "elo_utxo_block_connect_seconds_total",
    "The total seconds spent connecting blocks to the UTXO set, excluding prefetch and script waits.",
);

const UTXO_SCRIPT_WAITS: Definition = Definition::counter(
    "elo_utxo_script_waits_total",
    "The waits for block script verification batches to finish.",
);

const UTXO_SCRIPT_WAIT_SECONDS: Definition = Definition::counter(
    "elo_utxo_script_wait_seconds_total",
    "The total seconds spent waiting for block script verification batches to finish.",
);

const UTXO_FLUSHES: Definition = Definition::counter(
    "elo_utxo_flushes_total",
    "The UTXO nursery flushes written to the Coin Forest.",
);

const UTXO_FLUSH_BYTES: Definition = Definition::counter(
    "elo_utxo_flush_bytes_total",
    "The table bytes written by UTXO nursery flushes.",
);

const UTXO_FLUSH_SECONDS: Definition = Definition::counter(
    "elo_utxo_flush_seconds_total",
    "The total seconds spent writing UTXO nursery flushes to the Coin Forest.",
);

const UTXO_COMPACTIONS: Definition = Definition::counter(
    "elo_utxo_compactions_total",
    "The UTXO Coin Forest compaction steps completed.",
);

const UTXO_COMPACTION_BYTES: Definition = Definition::counter(
    "elo_utxo_compaction_bytes_total",
    "The table bytes written by UTXO Coin Forest compactions.",
);

const UTXO_COMPACTION_SECONDS: Definition = Definition::counter(
    "elo_utxo_compaction_seconds_total",
    "The total seconds spent compacting the UTXO Coin Forest.",
);

const UTXO_CHECKPOINTS: Definition = Definition::counter(
    "elo_utxo_checkpoints_total",
    "The UTXO storage checkpoints committed to disk.",
);

const UTXO_CHECKPOINT_SECONDS: Definition = Definition::counter(
    "elo_utxo_checkpoint_seconds_total",
    "The total seconds spent committing UTXO storage checkpoints, from the first write to the last sync.",
);

const UTXO_FOREST_LOOKUPS: Definition = Definition::counter(
    "elo_utxo_forest_lookups_total",
    "The coins looked up in the UTXO Coin Forest.",
);

const UTXO_FOREST_GRID_READS: Definition = Definition::counter(
    "elo_utxo_forest_grid_reads_total",
    "The UTXO grid blocks read for Coin Forest coin lookups.",
);

const UTXO_FOREST_FILTER_FALSE_POSITIVES: Definition = Definition::counter(
    "elo_utxo_forest_filter_false_positives_total",
    "The Coin Forest table lookups that a filter let through but the table did not hold.",
);

const MEMPOOL_TRANSACTIONS: Definition = Definition::gauge(
    "elo_mempool_transactions",
    "The unconfirmed transactions in the mempool.",
);

const MEMPOOL_BYTES: Definition = Definition::gauge(
    "elo_mempool_bytes",
    "The estimated bytes that the mempool holds in memory, at most --mempool-bytes.",
);

const MEMPOOL_MIN_FEE_RATE: Definition = Definition::gauge(
    "elo_mempool_min_fee_rate",
    "The rolling minimum fee rate in satoshis per 1000 virtual bytes, or 0 when no eviction for size holds it up.",
);

const MEMPOOL_EVICTIONS: Definition = Definition::counter(
    "elo_mempool_evictions_total",
    "The transactions evicted from the mempool, by cause.",
);

const MEMPOOL_ACCEPTS: Definition = Definition::counter(
    "elo_mempool_accepts_total",
    "The transactions that passed all checks and entered the mempool.",
);

const MEMPOOL_REJECTS: Definition = Definition::counter(
    "elo_mempool_rejects_total",
    "The transactions that the mempool refused, by reason.",
);

const MEMPOOL_ERRORS: Definition = Definition::counter(
    "elo_mempool_errors_total",
    "The internal storage or mempool errors hit while syncing or accepting transactions, by source.",
);

const TX_RELAY_LAGGED_ANNOUNCEMENTS: Definition = Definition::counter(
    "elo_tx_relay_lagged_announcements_total",
    "The mempool transaction announcements dropped because the relay receiver lagged behind the broadcast channel.",
);

#[cfg(test)]
const UTREEXO_BLOCKS_WAITING_PROOF: Definition = Definition::gauge(
    "elo_utreexo_blocks_waiting_proof",
    "The blocks waiting on a utreexo proof before they can be verified and connected.",
);

const INDEX_ENABLED: Definition = Definition::gauge(
    "elo_index_enabled",
    "Whether each background index is enabled: 1 when enabled, 0 when disabled.",
);

const INDEX_HEIGHT: Definition = Definition::gauge(
    "elo_index_height",
    "The active tip height of each background index, or 0 when disabled, empty or awaiting rewind.",
);

const INDEX_LAG_BLOCKS: Definition = Definition::gauge(
    "elo_index_lag_blocks",
    "The number of connected blocks each enabled background index is behind elo_block_height, or 0 when disabled or caught up.",
);

const FILTER_SERVE_ERRORS: Definition = Definition::counter(
    "elo_filter_serve_errors_total",
    "The storage faults hit while serving BIP157 compact block filters, headers, or checkpoints to peers, by kind.",
);

const FILTER_SERVE_DROPPED: Definition = Definition::counter(
    "elo_filter_serve_dropped_total",
    "The BIP157 compact block filter requests dropped because a peer's filter serve queue was full.",
);

const UTREEXO_BRIDGE_ENABLED: Definition = Definition::gauge(
    "elo_utreexo_bridge_enabled",
    "Whether the Utreexo bridge consumer is enabled: 1 when enabled, 0 when disabled.",
);

const UTREEXO_BRIDGE_HEIGHT: Definition = Definition::gauge(
    "elo_utreexo_bridge_height",
    "The active tip height of the Utreexo bridge forest, or 0 when disabled or at genesis.",
);

const UTREEXO_BRIDGE_BLOCKS_PER_SECOND: Definition = Definition::gauge(
    "elo_utreexo_bridge_blocks_per_second",
    "The processing rate of the Utreexo bridge consumer in blocks per second during its most recent batch, or 0 when disabled or idle.",
);

const UTREEXO_BRIDGE_GRID_BLOCKS: Definition = Definition::gauge(
    "elo_utreexo_bridge_grid_blocks",
    "The Grid blocks currently allocated by the Utreexo bridge forest, or 0 when disabled.",
);

const UTREEXO_BRIDGE_LEAVES: Definition = Definition::gauge(
    "elo_utreexo_bridge_leaves",
    "Total leaves ever added to the Utreexo bridge forest, or 0 when disabled.",
);

const UTREEXO_BRIDGE_PROOF_HEIGHT: Definition = Definition::gauge(
    "elo_utreexo_bridge_proof_height",
    "The highest block height with a stored Utreexo block proof, or 0 when disabled or no proofs are stored.",
);

const UTREEXO_BRIDGE_PROOF_FIRST_HEIGHT: Definition = Definition::gauge(
    "elo_utreexo_bridge_proof_first_height",
    "The lowest block height with a stored Utreexo block proof, or 0 when disabled or no proofs are stored.",
);

const UTREEXO_BRIDGE_PROOF_BYTES: Definition = Definition::gauge(
    "elo_utreexo_bridge_proof_bytes",
    "Total bytes stored on disk by the Utreexo bridge proof segments and index, or 0 when disabled or no proofs are stored.",
);

const UTREEXO_BRIDGE_PROOFS_SERVED: Definition = Definition::counter(
    "elo_utreexo_bridge_proofs_served_total",
    "The Utreexo block proofs served to peers, by transport.",
);

const UTREEXO_BRIDGE_PROOF_BYTES_SERVED: Definition = Definition::counter(
    "elo_utreexo_bridge_proof_bytes_served_total",
    "The Utreexo block proof payload bytes served to peers, by transport.",
);

const UTREEXO_BRIDGE_PROOF_NOTFOUND: Definition = Definition::counter(
    "elo_utreexo_bridge_proof_notfound_total",
    "The notfound replies sent for Utreexo block proof requests, by transport and reason.",
);

const STORAGE_SIZE_BYTES: Definition = Definition::gauge(
    "elo_storage_size_bytes",
    "The estimated bytes used on disk by block and undo storage, or 0 for in-memory storage.",
);

const PRUNE_HEIGHT: Definition = Definition::gauge(
    "elo_prune_height",
    "The height of the highest block pruned from storage, or 0 when unpruned.",
);

const PEER_STATE: Definition = Definition::gauge(
    "elo_peer_state",
    "The step of the connection to the peer: 1 for the step it is in, 0 for each other.",
);

const PEER_TRANSPORT: Definition = Definition::gauge(
    "elo_peer_transport",
    "1 for the highest connected P2P transport version or none when disconnected, 0 for all others.",
);

const PEER_V2_FALLBACKS: Definition = Definition::counter(
    "elo_peer_v2_fallbacks_total",
    "Plaintext v1 retries after a BIP324 v2 handshake, including failed retries.",
);

const PEER_STALL_SECONDS: Definition = Definition::gauge(
    "elo_peer_stall_seconds",
    "The age in seconds of the longest active peer stall warning, or 0 when no stall is active.",
);

const RECONNECTS: Definition = Definition::counter(
    "elo_reconnects_total",
    "Each failed lookup, dial or handshake and each connection that ended, after which elo waits and dials again.",
);

const PEERS_CONNECTED: Definition =
    Definition::gauge("elo_peers_connected", "The connected peers, by role.");

const PEER_OUTBOUND_GROUPS: Definition = Definition::gauge(
    "elo_peer_outbound_groups",
    "The distinct network groups among automatic outbound peers.",
);

const PEER_OUTBOUND_ASNS: Definition = Definition::gauge(
    "elo_peer_outbound_asns",
    "The distinct ASNs mapped by ASMap among automatic outbound peers.",
);

const PEERS_DISCOURAGED: Definition = Definition::gauge(
    "elo_peers_discouraged",
    "The distinct peer IP addresses currently discouraged for misbehavior.",
);

const PEER_CONNECTS: Definition = Definition::counter(
    "elo_peer_connects_total",
    "The peers that completed handshake, by role.",
);

const PEER_DISCONNECTS: Definition = Definition::counter(
    "elo_peer_disconnects_total",
    "The connected peers that disconnected, by cause.",
);

const PEER_MISBEHAVIOR: Definition = Definition::counter(
    "elo_peer_misbehavior_total",
    "The misbehavior violations recorded against peers.",
);

const PEER_STALE_TIP_EVICTIONS: Definition = Definition::counter(
    "elo_peer_stale_tip_evictions_total",
    "The automatic outbound peers evicted during stale-tip recovery.",
);

const PEER_BLOCK_STALL_DISCONNECTS: Definition = Definition::counter(
    "elo_peer_block_stall_disconnects_total",
    "The peers disconnected for stalling block downloads.",
);

const RECEIVED_MESSAGES: Definition = Definition::counter(
    "elo_peer_received_messages_total",
    "The messages from the peer that elo read whole and checked, by command: other for each command that elo does not know.",
);

const RECEIVED_BYTES: Definition = Definition::counter(
    "elo_peer_received_bytes_total",
    "The bytes of the messages from the peer, with their headers, by command.",
);

const SENT_MESSAGES: Definition = Definition::counter(
    "elo_peer_sent_messages_total",
    "The messages to the peer that elo wrote whole, by command.",
);

const SENT_BYTES: Definition = Definition::counter(
    "elo_peer_sent_bytes_total",
    "The bytes of the messages to the peer, with their headers, by command.",
);

const ADDRESSES: Definition = Definition::counter(
    "elo_peer_addresses_total",
    "The addresses in addr and addrv2 messages from the peer, by outcome: accepted under the rate limit, or rate_limited and dropped.",
);

const METRICS_FAILURES: Definition = Definition::counter(
    "elo_metrics_failures_total",
    "The connections to the metrics that failed: an accept error, a read or write error, no answer in time, or a newer connection in its place before its answer.",
);

const RPC_FAILURES: Definition = Definition::counter(
    "elo_rpc_failures_total",
    "The connections to the RPC server that failed: an accept error, a read or write error, no answer in time, or too many connections.",
);

const RPC_DENIALS: Definition = Definition::counter(
    "elo_rpc_denials_total",
    "The RPC and REST requests denied by access control, by reason: allowip, allowip_dropped, whitelist, whitelist_default, or auth.",
);

const ZMQ_CONNECTIONS: Definition = Definition::gauge(
    "elo_zmq_connections",
    "The open ZMQ peer connections, including handshaking and unsubscribed peers.",
);

const ZMQ_SUBSCRIBERS: Definition = Definition::gauge(
    "elo_zmq_subscribers",
    "The active ZMQ subscribers, by topic.",
);

const ZMQ_MESSAGES_SENT: Definition = Definition::counter(
    "elo_zmq_messages_sent_total",
    "The ZMQ messages sent to subscribers, by topic.",
);

const ZMQ_MESSAGES_DROPPED: Definition = Definition::counter(
    "elo_zmq_messages_dropped_total",
    "The ZMQ messages that subscribers lost because a queue was full, by topic.",
);

const ZMQ_FAILURES: Definition = Definition::counter(
    "elo_zmq_failures_total",
    "The ZMQ publisher or subscriber connections that failed: an accept error, a read or write error, or a handshake or unsubscribed timeout.",
);

const ELECTRUM_CONNECTIONS: Definition = Definition::gauge(
    "elo_electrum_connections",
    "The open Electrum client connections.",
);

const ELECTRUM_FAILURES: Definition = Definition::counter(
    "elo_electrum_failures_total",
    "The connections to the Electrum server that failed: an accept error, a read or write error, an idle or write timeout, too many connections, or a per-IP connection limit.",
);

const P2P_INBOUND_FAILURES: Definition = Definition::counter(
    "elo_p2p_inbound_failures_total",
    "The inbound P2P connections that failed before handshake completion: an accept error, a banned or discouraged peer, or a failed handshake.",
);

fn atomic_saturating_add(counter: &std::sync::atomic::AtomicU64, delta: u64) {
    let updated = counter.try_update(
        std::sync::atomic::Ordering::Relaxed,
        std::sync::atomic::Ordering::Relaxed,
        |current| Some(current.saturating_add(delta)),
    );
    assert!(updated.is_ok());
}

#[derive(Debug)]
pub(crate) struct UtreexoServeCounters {
    proofs_served: [std::sync::atomic::AtomicU64; PeerTransport::ALL.len()],
    bytes_served: [std::sync::atomic::AtomicU64; PeerTransport::ALL.len()],
    notfound: [[std::sync::atomic::AtomicU64;
        crate::utreexo_bridge::UProofNotFoundReason::ALL.len()];
        PeerTransport::ALL.len()],
}

impl Default for UtreexoServeCounters {
    fn default() -> Self {
        Self {
            proofs_served: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            bytes_served: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            notfound: std::array::from_fn(|_| {
                std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0))
            }),
        }
    }
}

impl UtreexoServeCounters {
    pub(crate) fn record_served(&self, transport: PeerTransport, payload_bytes: usize) {
        let max_payload = match transport {
            PeerTransport::V1 => crate::transport::PAYLOAD_LENGTH_MAX as usize,
            PeerTransport::V2 => crate::transport::V2_UPROOF_PAYLOAD_LENGTH_MAX,
        };
        assert!(payload_bytes >= crate::utreexo_bridge::PROOF_RAW_SIZE_MIN as usize);
        assert!(payload_bytes <= max_payload);
        let idx = transport.index();
        atomic_saturating_add(&self.proofs_served[idx], 1);
        let bytes = u64::try_from(payload_bytes).expect("payload bytes fit in u64");
        atomic_saturating_add(&self.bytes_served[idx], bytes);
    }

    pub(crate) fn record_notfound(
        &self,
        transport: PeerTransport,
        reason: crate::utreexo_bridge::UProofNotFoundReason,
    ) {
        atomic_saturating_add(&self.notfound[transport.index()][reason.index()], 1);
    }
}

#[derive(Debug)]
pub(crate) struct FilterServeCounters {
    errors: [std::sync::atomic::AtomicU64; FilterServeErrorKind::ALL.len()],
}

impl Default for FilterServeCounters {
    fn default() -> Self {
        Self {
            errors: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
        }
    }
}

impl FilterServeCounters {
    pub(crate) fn record_error(&self, kind: FilterServeErrorKind) {
        let index = kind.index();
        assert!(index < self.errors.len());
        atomic_saturating_add(&self.errors[index], 1);
    }

    fn errors(&self, kind: FilterServeErrorKind) -> u64 {
        let index = kind.index();
        assert!(index < self.errors.len());
        self.errors[index].load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[derive(Debug)]
pub struct Metrics {
    chain_id: crate::chain::ChainId,
    tip: std::cell::Cell<crate::chain::Tip>,
    synced_invalidation_epoch: std::cell::Cell<u64>,
    progress: std::cell::Cell<crate::net_processing::Progress>,
    snapshot: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    mempool: tokio::sync::watch::Receiver<crate::mempool::Stats>,
    tx_relay_lagged_announcements: std::cell::Cell<u64>,
    indexes: crate::index::IndexConfig,
    filter_serve: std::sync::Arc<FilterServeCounters>,
    filter_serve_dropped: std::cell::Cell<u64>,
    utreexo_bridge: Option<crate::utreexo_bridge::UtreexoBridgeHandle>,
    utreexo_serve: std::sync::Arc<UtreexoServeCounters>,
    blocks_disconnected: std::cell::Cell<u64>,
    header_reorgs: std::cell::Cell<u64>,
    block_reorgs: std::cell::Cell<u64>,
    #[cfg(test)]
    utreexo_blocks_waiting_proof: std::cell::Cell<u64>,
    peer: std::cell::Cell<PeerState>,
    peer_transport: std::cell::Cell<Option<PeerTransport>>,
    peer_v2_fallbacks: std::cell::Cell<u64>,
    reconnects: std::cell::Cell<u64>,
    peer_pool: std::cell::Cell<PeerPoolSnapshot>,
    peer_connects: [std::cell::Cell<u64>; crate::peer_manager::PeerRole::ALL.len()],
    peer_disconnects: [std::cell::Cell<u64>; DisconnectCause::ALL.len()],
    peer_misbehavior: std::cell::Cell<u64>,
    received: Traffic,
    sent: Traffic,
    addresses_accepted: std::cell::Cell<u64>,
    addresses_rate_limited: std::cell::Cell<u64>,
    accept_failures: std::cell::Cell<u64>,
    io_failures: std::cell::Cell<u64>,
    timeout_failures: std::cell::Cell<u64>,
    evicted_failures: std::cell::Cell<u64>,
    rpc_accept_failures: std::cell::Cell<u64>,
    rpc_io_failures: std::cell::Cell<u64>,
    rpc_timeout_failures: std::cell::Cell<u64>,
    rpc_busy_failures: std::cell::Cell<u64>,
    rpc_denials: [std::cell::Cell<u64>; crate::rpc::DenialReason::ALL.len()],
    zmq_connections: std::cell::Cell<usize>,
    zmq_subscribers: [std::cell::Cell<usize>; crate::zmq::Topic::ALL.len()],
    zmq_messages_sent: [std::cell::Cell<u64>; crate::zmq::Topic::ALL.len()],
    zmq_messages_dropped: [std::cell::Cell<u64>; crate::zmq::Topic::ALL.len()],
    zmq_failures: [std::cell::Cell<u64>; crate::zmq::Failure::ALL.len()],
    electrum_connections: std::cell::Cell<usize>,
    electrum_failures: [std::cell::Cell<u64>; crate::electrum::Failure::ALL.len()],
    p2p_inbound_failures: [std::cell::Cell<u64>; crate::node::P2pInboundFailure::ALL.len()],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PeerTransport {
    V1,
    V2,
}

impl PeerTransport {
    const ALL: [Self; 2] = [Self::V1, Self::V2];

    const fn index(self) -> usize {
        match self {
            Self::V1 => 0,
            Self::V2 => 1,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
        }
    }
}

const _: () = {
    let mut index = 0;
    while index < PeerTransport::ALL.len() {
        assert!(PeerTransport::ALL[index].index() == index);
        index += 1;
    }
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerPoolSnapshot {
    pub slots: crate::peer_manager::SlotCounts,
    pub outbound_asns: usize,
    pub discouraged: usize,
}

impl PeerPoolSnapshot {
    fn count_for_role(self, role: crate::peer_manager::PeerRole) -> usize {
        match role {
            crate::peer_manager::PeerRole::OutboundFull => self.slots.full_outbound,
            crate::peer_manager::PeerRole::BlockRelayOnly => self.slots.block_relay_only,
            crate::peer_manager::PeerRole::Feeler => 0,
            crate::peer_manager::PeerRole::Manual => self.slots.manual,
            crate::peer_manager::PeerRole::Inbound => self.slots.inbound,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterServeErrorKind {
    Corrupt,
    Io,
}

impl FilterServeErrorKind {
    const ALL: [Self; 2] = [Self::Corrupt, Self::Io];

    const fn index(self) -> usize {
        match self {
            Self::Corrupt => 0,
            Self::Io => 1,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Corrupt => "corrupt",
            Self::Io => "io",
        }
    }
}

const _: () = {
    assert!(FilterServeErrorKind::ALL.len() == 2);
    let mut index = 0;
    while index < FilterServeErrorKind::ALL.len() {
        assert!(FilterServeErrorKind::ALL[index].index() == index);
        index += 1;
    }
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DisconnectCause {
    Remote,
    Io,
    Protocol,
    Misbehavior,
    BlockStall,
    StaleTipEviction,
    FeelerComplete,
    Policy,
    Storage,
}

impl DisconnectCause {
    const ALL: [Self; 9] = [
        Self::Remote,
        Self::Io,
        Self::Protocol,
        Self::Misbehavior,
        Self::BlockStall,
        Self::StaleTipEviction,
        Self::FeelerComplete,
        Self::Policy,
        Self::Storage,
    ];

    const fn index(self) -> usize {
        match self {
            Self::Remote => 0,
            Self::Io => 1,
            Self::Protocol => 2,
            Self::Misbehavior => 3,
            Self::BlockStall => 4,
            Self::StaleTipEviction => 5,
            Self::FeelerComplete => 6,
            Self::Policy => 7,
            Self::Storage => 8,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Io => "io",
            Self::Protocol => "protocol",
            Self::Misbehavior => "misbehavior",
            Self::BlockStall => "block_stall",
            Self::StaleTipEviction => "stale_tip_eviction",
            Self::FeelerComplete => "feeler_complete",
            Self::Policy => "policy",
            Self::Storage => "storage",
        }
    }
}

const fn peer_role_index(role: crate::peer_manager::PeerRole) -> usize {
    match role {
        crate::peer_manager::PeerRole::OutboundFull => 0,
        crate::peer_manager::PeerRole::BlockRelayOnly => 1,
        crate::peer_manager::PeerRole::Feeler => 2,
        crate::peer_manager::PeerRole::Manual => 3,
        crate::peer_manager::PeerRole::Inbound => 4,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerState {
    Dial,
    Sync,
    Synced,
    Wait,
}

impl PeerState {
    const ALL: [PeerState; 4] = [
        PeerState::Dial,
        PeerState::Sync,
        PeerState::Synced,
        PeerState::Wait,
    ];

    fn name(self) -> &'static str {
        match self {
            PeerState::Dial => "dial",
            PeerState::Sync => "sync",
            PeerState::Synced => "synced",
            PeerState::Wait => "wait",
        }
    }
}

impl Metrics {
    pub fn from_handle(handle: &crate::chain::ChainHandle) -> Metrics {
        Self::from_handle_with_indexes(handle, crate::index::IndexConfig::default())
    }

    pub fn from_handle_with_indexes(
        handle: &crate::chain::ChainHandle,
        indexes: crate::index::IndexConfig,
    ) -> Metrics {
        let snapshot = handle.watch_receiver();
        let progress = crate::net_processing::Progress::from_snapshot(*snapshot.borrow(), None);
        Metrics {
            chain_id: progress.chain_id(),
            tip: std::cell::Cell::new(progress.tip()),
            synced_invalidation_epoch: std::cell::Cell::new(progress.invalidation_epoch()),
            progress: std::cell::Cell::new(progress),
            snapshot,
            mempool: handle.watch_mempool(),
            tx_relay_lagged_announcements: std::cell::Cell::new(0),
            indexes,
            filter_serve: std::sync::Arc::new(FilterServeCounters::default()),
            filter_serve_dropped: std::cell::Cell::new(0),
            utreexo_bridge: None,
            utreexo_serve: std::sync::Arc::new(UtreexoServeCounters::default()),
            blocks_disconnected: std::cell::Cell::new(0),
            header_reorgs: std::cell::Cell::new(0),
            block_reorgs: std::cell::Cell::new(0),
            #[cfg(test)]
            utreexo_blocks_waiting_proof: std::cell::Cell::new(0),
            peer: std::cell::Cell::new(PeerState::Dial),
            peer_transport: std::cell::Cell::new(None),
            peer_v2_fallbacks: std::cell::Cell::new(0),
            reconnects: std::cell::Cell::new(0),
            peer_pool: std::cell::Cell::new(PeerPoolSnapshot::default()),
            peer_connects: [const { std::cell::Cell::new(0) };
                crate::peer_manager::PeerRole::ALL.len()],
            peer_disconnects: [const { std::cell::Cell::new(0) }; DisconnectCause::ALL.len()],
            peer_misbehavior: std::cell::Cell::new(0),
            received: Traffic::new(),
            sent: Traffic::new(),
            addresses_accepted: std::cell::Cell::new(0),
            addresses_rate_limited: std::cell::Cell::new(0),
            accept_failures: std::cell::Cell::new(0),
            io_failures: std::cell::Cell::new(0),
            timeout_failures: std::cell::Cell::new(0),
            evicted_failures: std::cell::Cell::new(0),
            rpc_accept_failures: std::cell::Cell::new(0),
            rpc_io_failures: std::cell::Cell::new(0),
            rpc_timeout_failures: std::cell::Cell::new(0),
            rpc_busy_failures: std::cell::Cell::new(0),
            rpc_denials: [const { std::cell::Cell::new(0) }; crate::rpc::DenialReason::ALL.len()],
            zmq_connections: std::cell::Cell::new(0),
            zmq_subscribers: [const { std::cell::Cell::new(0) }; crate::zmq::Topic::ALL.len()],
            zmq_messages_sent: [const { std::cell::Cell::new(0) }; crate::zmq::Topic::ALL.len()],
            zmq_messages_dropped: [const { std::cell::Cell::new(0) }; crate::zmq::Topic::ALL.len()],
            zmq_failures: [const { std::cell::Cell::new(0) }; crate::zmq::Failure::ALL.len()],
            electrum_connections: std::cell::Cell::new(0),
            electrum_failures: [const { std::cell::Cell::new(0) };
                crate::electrum::Failure::ALL.len()],
            p2p_inbound_failures: [const { std::cell::Cell::new(0) };
                crate::node::P2pInboundFailure::ALL.len()],
        }
    }

    #[must_use]
    pub fn with_utreexo_bridge(
        mut self,
        handle: crate::utreexo_bridge::UtreexoBridgeHandle,
    ) -> Self {
        self.utreexo_bridge = Some(handle);
        self
    }

    pub(crate) fn filter_serve_counters(&self) -> std::sync::Arc<FilterServeCounters> {
        std::sync::Arc::clone(&self.filter_serve)
    }

    pub(crate) fn utreexo_serve_counters(&self) -> std::sync::Arc<UtreexoServeCounters> {
        std::sync::Arc::clone(&self.utreexo_serve)
    }

    pub(crate) fn synced(&self) {
        let progress = self.progress.get();
        let tip = progress.tip();
        let epoch = progress.invalidation_epoch();
        let before_epoch = self.synced_invalidation_epoch.get();
        assert!(epoch >= before_epoch);
        if epoch == before_epoch {
            assert!(tip.work() >= self.tip.get().work());
        }
        self.tip.set(tip);
        self.synced_invalidation_epoch.set(epoch);
    }

    pub(crate) fn rolled_back(&self, progress: crate::net_processing::Progress) {
        let before = self.progress.get();
        assert_eq!(progress.chain_id(), self.chain_id);
        progress.forest().assert_monotonic_since(before.forest());
        assert!(progress.invalidation_epoch() >= before.invalidation_epoch());
        assert!(progress.tip().work() <= before.tip().work());
        assert!(progress.tip().height() >= progress.utxo().height());
        let before_height = before.utxo().height();
        let next_height = progress.utxo().height();
        assert!(next_height >= before_height);
        let delta = next_height - before_height;
        assert!(delta <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        let delta = u64::try_from(delta).expect("usize fits in u64");
        assert_eq!(
            before.blocks_connected().saturating_add(delta),
            progress.blocks_connected()
        );
        self.progress.set(progress);
        self.tip.set(progress.tip());
        self.synced_invalidation_epoch
            .set(progress.invalidation_epoch());
    }

    pub(crate) fn progress(&self, progress: crate::net_processing::Progress) {
        let before = self.progress.get();
        assert_eq!(progress.chain_id(), self.chain_id);
        progress.forest().assert_monotonic_since(before.forest());
        assert!(progress.invalidation_epoch() >= before.invalidation_epoch());
        if progress.invalidation_epoch() > before.invalidation_epoch() {
            assert!(progress.blocks_connected() >= before.blocks_connected());
            if progress.tip().work() < self.tip.get().work() {
                self.tip.set(progress.tip());
            }
            self.synced_invalidation_epoch
                .set(progress.invalidation_epoch());
        } else {
            let before_height = before.utxo().height();
            let next_height = progress.utxo().height();
            match next_height.cmp(&before_height) {
                std::cmp::Ordering::Equal => {
                    assert_eq!(progress.utxo(), before.utxo());
                    assert_eq!(progress.blocks_connected(), before.blocks_connected());
                }
                std::cmp::Ordering::Less => {
                    assert!(progress.tip().work() >= before.tip().work());
                    assert_ne!(progress.tip().hash(), before.tip().hash());
                    assert_eq!(progress.blocks_connected(), before.blocks_connected());
                }
                std::cmp::Ordering::Greater => {
                    let delta = next_height - before_height;
                    assert!(delta <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
                    assert_eq!(progress.tip(), before.tip());
                    assert_eq!(progress.low_work_download(), before.low_work_download());
                    let delta = u64::try_from(delta).expect("usize fits in u64");
                    assert_eq!(
                        before.blocks_connected().saturating_add(delta),
                        progress.blocks_connected()
                    );
                }
            }
        }
        self.progress.set(progress);
    }

    pub(crate) fn submitted(
        &self,
        progress: crate::net_processing::Progress,
        blocks_connected: usize,
    ) {
        let before = self.progress.get();
        assert_eq!(progress.chain_id(), self.chain_id);
        assert!(blocks_connected > 0);
        assert!(progress.invalidation_epoch() >= before.invalidation_epoch());
        if progress.invalidation_epoch() == before.invalidation_epoch() {
            assert!(progress.tip().work() >= before.tip().work());
        }
        assert_eq!(
            before
                .blocks_connected()
                .saturating_add(u64::try_from(blocks_connected).expect("usize fits in u64")),
            progress.blocks_connected()
        );
        self.progress.set(progress);
        self.synced();
    }

    pub(crate) fn record_reorg(&self, disconnected: usize) {
        let reorgs = if disconnected == 0 {
            &self.header_reorgs
        } else {
            &self.block_reorgs
        };
        reorgs.set(reorgs.get().saturating_add(1));
        let disconnected = u64::try_from(disconnected).expect("usize fits in u64");
        self.blocks_disconnected
            .set(self.blocks_disconnected.get().saturating_add(disconnected));
    }

    #[cfg(test)]
    pub(crate) fn set_utreexo_blocks_waiting_proof(&self, count: usize) {
        let count = u64::try_from(count).expect("usize fits in u64");
        self.utreexo_blocks_waiting_proof.set(count);
    }

    pub(crate) fn set_peer_state(&self, state: PeerState) {
        self.peer.set(state);
    }

    pub(crate) fn set_peer_transport(&self, transport: Option<PeerTransport>) {
        self.peer_transport.set(transport);
    }

    pub(crate) fn record_v2_fallback(&self) {
        self.peer_v2_fallbacks
            .set(self.peer_v2_fallbacks.get().saturating_add(1));
    }

    pub(crate) fn record_tx_relay_lagged_announcements(&self, skipped: u64) {
        self.tx_relay_lagged_announcements.set(
            self.tx_relay_lagged_announcements
                .get()
                .saturating_add(skipped),
        );
    }

    pub(crate) fn record_filter_serve_dropped(&self) {
        self.filter_serve_dropped
            .set(self.filter_serve_dropped.get().saturating_add(1));
    }

    pub fn rpc_failed(&self, failure: crate::rpc::Failure) {
        let failures = match failure {
            crate::rpc::Failure::Accept => &self.rpc_accept_failures,
            crate::rpc::Failure::Io => &self.rpc_io_failures,
            crate::rpc::Failure::Timeout => &self.rpc_timeout_failures,
            crate::rpc::Failure::Busy => &self.rpc_busy_failures,
        };
        failures.set(failures.get().saturating_add(1));
    }

    pub fn rpc_denied(&self, reason: crate::rpc::DenialReason) {
        let index = reason.index();
        assert!(index < self.rpc_denials.len());
        let denials = &self.rpc_denials[index];
        let before = denials.get();
        denials.set(before.saturating_add(1));
        assert!(denials.get() >= before);
    }

    pub(crate) fn record_reconnect(&self) {
        self.reconnects.set(self.reconnects.get().saturating_add(1));
    }

    pub(crate) fn set_peer_pool(&self, pool: PeerPoolSnapshot) {
        assert!(pool.slots.total() <= crate::peer_manager::PEERS_COUNT_MAX);
        assert!(pool.slots.outbound() <= crate::peer_manager::TOTAL_PEERS_WITH_EXTRA_MAX);
        assert!(pool.outbound_asns <= pool.slots.automatic());
        assert!(pool.discouraged <= crate::misbehavior::DISCOURAGED_MAX);
        self.peer_pool.set(pool);
    }

    pub(crate) fn record_peer_connect(&self, role: crate::peer_manager::PeerRole) {
        let counter = &self.peer_connects[peer_role_index(role)];
        counter.set(counter.get().saturating_add(1));
    }

    pub(crate) fn record_peer_disconnect(&self, cause: DisconnectCause) {
        if cause == DisconnectCause::Misbehavior {
            self.record_peer_misbehavior();
        }
        let counter = &self.peer_disconnects[cause.index()];
        counter.set(counter.get().saturating_add(1));
    }

    pub(crate) fn record_peer_misbehavior(&self) {
        self.peer_misbehavior
            .set(self.peer_misbehavior.get().saturating_add(1));
    }

    pub(crate) fn addresses_counts(&self, accepted: u64, rate_limited: u64) {
        self.addresses_accepted
            .set(self.addresses_accepted.get().saturating_add(accepted));
        self.addresses_rate_limited.set(
            self.addresses_rate_limited
                .get()
                .saturating_add(rate_limited),
        );
    }

    pub(crate) fn received(&self, msg_type: crate::protocol::MessageType, wire_length: usize) {
        self.received.count(msg_type, wire_length);
    }

    pub(crate) fn sent(&self, msg_type: crate::protocol::MessageType, wire_length: usize) {
        self.sent.count(msg_type, wire_length);
    }

    pub(crate) fn total_bytes_recv(&self) -> u64 {
        self.received.total_bytes()
    }

    pub(crate) fn total_bytes_sent(&self) -> u64 {
        self.sent.total_bytes()
    }

    pub(crate) fn set_zmq_connections(&self, count: usize) {
        assert!(count <= crate::zmq::SUBSCRIBERS_MAX);
        self.zmq_connections.set(count);
    }

    pub(crate) fn set_zmq_subscribers(&self, topic: crate::zmq::Topic, count: usize) {
        assert!(count <= crate::zmq::SUBSCRIBERS_MAX);
        self.zmq_subscribers[topic.index()].set(count);
    }

    pub(crate) fn zmq_message_sent(&self, topic: crate::zmq::Topic) {
        let counter = &self.zmq_messages_sent[topic.index()];
        counter.set(counter.get().saturating_add(1));
    }

    pub(crate) fn zmq_messages_dropped(&self, topic: crate::zmq::Topic, count: u32) {
        let counter = &self.zmq_messages_dropped[topic.index()];
        counter.set(counter.get().saturating_add(u64::from(count)));
    }

    pub fn zmq_failed(&self, failure: crate::zmq::Failure) {
        let index = failure.index();
        assert!(index < self.zmq_failures.len());
        let failures = &self.zmq_failures[index];
        let before = failures.get();
        failures.set(before.saturating_add(1));
        assert!(failures.get() >= before);
    }

    pub(crate) fn set_electrum_connections(&self, count: usize) {
        assert!(count <= crate::electrum::CONNECTIONS_MAX);
        self.electrum_connections.set(count);
    }

    pub fn electrum_failed(&self, failure: crate::electrum::Failure) {
        let index = failure.index();
        assert!(index < self.electrum_failures.len());
        let failures = &self.electrum_failures[index];
        let before = failures.get();
        failures.set(before.saturating_add(1));
        assert!(failures.get() >= before);
    }

    pub fn p2p_inbound_failed(&self, failure: crate::node::P2pInboundFailure) {
        let index = failure.index();
        assert!(index < self.p2p_inbound_failures.len());
        let failures = &self.p2p_inbound_failures[index];
        let before = failures.get();
        failures.set(before.saturating_add(1));
        assert!(failures.get() >= before);
    }

    pub fn listen(
        address: std::net::SocketAddr,
    ) -> Result<tokio::net::TcpListener, std::io::Error> {
        crate::http::listen(address)
    }

    pub async fn serve(&self, listener: tokio::net::TcpListener) -> std::convert::Infallible {
        crate::http::serve(
            listener,
            |request| self.answer(request),
            |failure| self.failed(failure),
        )
        .await
    }

    fn failed(&self, failure: crate::http::Failure) {
        let failures = match failure {
            crate::http::Failure::Accept => &self.accept_failures,
            crate::http::Failure::Io => &self.io_failures,
            crate::http::Failure::Timeout => &self.timeout_failures,
            crate::http::Failure::Evicted => &self.evicted_failures,
            crate::http::Failure::Busy => unreachable!("the metrics refuse no connection"),
        };
        failures.set(failures.get().saturating_add(1));
    }

    fn answer(&self, request: crate::http::Request<'_>) -> crate::http::Response {
        if request.target != PATH {
            return crate::http::Response::NotFound;
        }
        if request.method != "GET" {
            return crate::http::Response::MethodNotAllowed { allow: "GET" };
        }
        crate::http::Response::Ok {
            content_type: CONTENT_TYPE,
            body: self.text(),
        }
    }

    pub(crate) fn text(&self) -> String {
        self.text_at(std::time::Instant::now(), crate::net::clock())
    }

    #[cfg(test)]
    pub(crate) fn render_for_test(&self) -> String {
        self.text()
    }

    fn text_at(&self, now: std::time::Instant, clock: u64) -> String {
        let tip = self.tip.get();
        let mut text = Text::new();
        text.family(TIP_HEIGHT).sample(tip.height());
        text.family(TIP_WORK).sample(tip.work().decimal());
        let stored_progress = self.progress.get();
        let snapshot = *self.snapshot.borrow();
        let progress = crate::net_processing::Progress::from_snapshot_with_peer(
            snapshot,
            stored_progress.low_work_download(),
            stored_progress.blocks_in_flight(),
            stored_progress.peer_stall(),
        );
        let heights = snapshot.indexes;
        let mempool = *self.mempool.borrow();
        assert_eq!(progress.chain_id(), self.chain_id);
        text.family(CHAIN_HEIGHT).sample(progress.tip().height());
        let (presync_height, redownload_height) = match progress.low_work_download() {
            Some(crate::net_processing::LowWorkDownload::Presync(height)) => {
                (Some(height.get()), None)
            }
            Some(crate::net_processing::LowWorkDownload::Redownload(height)) => {
                (None, Some(height))
            }
            None => (None, None),
        };
        text.family(PRESYNC_HEIGHT)
            .sample(presync_height.unwrap_or(0));
        text.family(REDOWNLOAD_HEIGHT)
            .sample(redownload_height.unwrap_or(0));
        let mut family = text.family(LOW_WORK_DOWNLOAD);
        for (download, height) in [
            ("presync", presync_height),
            ("redownload", redownload_height),
        ] {
            family.sample_labelled("download", download, u8::from(height.is_some()));
        }
        let utxo = progress.utxo();
        text.family(BLOCK_HEIGHT).sample(utxo.height());
        text.family(BLOCKS_CONNECTED)
            .sample(progress.blocks_connected());
        text.family(BLOCKS_DISCONNECTED)
            .sample(self.blocks_disconnected.get());
        let mut family = text.family(CHAIN_REORGS);
        for (kind, reorgs) in [
            ("headers", &self.header_reorgs),
            ("blocks", &self.block_reorgs),
        ] {
            family.sample_labelled("kind", kind, reorgs.get());
        }
        text.family(BLOCKS_IN_FLIGHT)
            .sample(progress.blocks_in_flight());
        text.family(UTXO_COINS).sample(utxo.coins_count());
        let forest = progress.forest();
        let counters = forest.counters;
        text.family(UTXO_NURSERY_BYTES).sample(forest.nursery_bytes);
        text.family(UTXO_PREFETCHES)
            .sample(counters.prefetches_total);
        text.family(UTXO_PREFETCH_SECONDS)
            .sample(Seconds::from_nanos(counters.prefetch_nanos_total));
        text.family(UTXO_BLOCK_CONNECTS)
            .sample(counters.block_connects_total);
        text.family(UTXO_BLOCK_CONNECT_SECONDS)
            .sample(Seconds::from_nanos(counters.block_connect_nanos_total));
        text.family(UTXO_SCRIPT_WAITS)
            .sample(counters.script_waits_total);
        text.family(UTXO_SCRIPT_WAIT_SECONDS)
            .sample(Seconds::from_nanos(counters.script_wait_nanos_total));
        text.family(UTXO_FLUSHES).sample(counters.flushes_total);
        text.family(UTXO_FLUSH_BYTES)
            .sample(counters.flush_bytes_total);
        text.family(UTXO_FLUSH_SECONDS)
            .sample(Seconds::from_nanos(counters.flush_nanos_total));
        text.family(UTXO_COMPACTIONS)
            .sample(counters.compactions_total);
        text.family(UTXO_COMPACTION_BYTES)
            .sample(counters.compaction_bytes_total);
        text.family(UTXO_COMPACTION_SECONDS)
            .sample(Seconds::from_nanos(counters.compaction_nanos_total));
        text.family(UTXO_CHECKPOINTS)
            .sample(counters.checkpoints_total);
        text.family(UTXO_CHECKPOINT_SECONDS)
            .sample(Seconds::from_nanos(counters.checkpoint_nanos_total));
        text.family(UTXO_FOREST_LOOKUPS)
            .sample(counters.forest_lookups_total);
        text.family(UTXO_FOREST_GRID_READS)
            .sample(counters.forest_grid_reads_total);
        text.family(UTXO_FOREST_FILTER_FALSE_POSITIVES)
            .sample(counters.forest_filter_false_positives_total);
        text.family(MEMPOOL_TRANSACTIONS)
            .sample(mempool.transactions);
        text.family(MEMPOOL_BYTES).sample(mempool.bytes);
        text.family(MEMPOOL_MIN_FEE_RATE)
            .sample(mempool.min_fee.sat_per_kvb(clock));
        let mut family = text.family(MEMPOOL_EVICTIONS);
        for (cause, count) in [
            ("size", mempool.evictions.size),
            ("expiry", mempool.evictions.expiry),
            ("replaced", mempool.evictions.replaced),
            ("conflict", mempool.evictions.conflict),
            ("reorg", mempool.evictions.reorg),
            ("fault", mempool.evictions.fault),
        ] {
            family.sample_labelled("cause", cause, count);
        }
        text.family(MEMPOOL_ACCEPTS).sample(mempool.accepts);
        let mut family = text.family(MEMPOOL_REJECTS);
        for (reason, count) in mempool.rejects.by_reason() {
            family.sample_labelled("reason", reason, count);
        }
        let mut family = text.family(MEMPOOL_ERRORS);
        for (source, count) in [
            ("sync", mempool.errors.sync),
            ("accept", mempool.errors.accept),
        ] {
            family.sample_labelled("source", source, count);
        }
        text.family(TX_RELAY_LAGGED_ANNOUNCEMENTS)
            .sample(self.tx_relay_lagged_announcements.get());
        #[cfg(test)]
        text.family(UTREEXO_BLOCKS_WAITING_PROOF)
            .sample(self.utreexo_blocks_waiting_proof.get());
        let indexes = crate::index::IndexName::ALL.map(|name| {
            let (enabled, height) = match name {
                crate::index::IndexName::BlockFilter => {
                    (self.indexes.blockfilterindex, heights.blockfilter)
                }
                crate::index::IndexName::Txpos => (self.indexes.txindex, heights.txpos),
                crate::index::IndexName::Txid => (self.indexes.txindex, heights.txid),
                crate::index::IndexName::Electrum => (self.indexes.electrumindex, heights.electrum),
            };
            (name.name(), enabled.then_some(height.unwrap_or(0)))
        });
        let mut family = text.family(INDEX_ENABLED);
        for (name, height) in indexes {
            family.sample_labelled("name", name, u8::from(height.is_some()));
        }
        let mut family = text.family(INDEX_HEIGHT);
        for (name, height) in indexes {
            family.sample_labelled("name", name, height.unwrap_or(0));
        }
        let mut family = text.family(INDEX_LAG_BLOCKS);
        for (name, height) in indexes {
            let lag = height.map_or(0, |height| utxo.height().saturating_sub(height));
            family.sample_labelled("name", name, lag);
        }
        let mut family = text.family(FILTER_SERVE_ERRORS);
        for kind in FilterServeErrorKind::ALL {
            family.sample_labelled("kind", kind.name(), self.filter_serve.errors(kind));
        }
        text.family(FILTER_SERVE_DROPPED)
            .sample(self.filter_serve_dropped.get());
        let (
            bridge_enabled,
            bridge_height,
            bridge_bps,
            bridge_grid_blocks,
            bridge_leaves,
            bridge_proof_height,
            bridge_proof_first_height,
            bridge_proof_bytes,
        ) = match &self.utreexo_bridge {
            Some(bridge) => {
                let s = bridge.snapshot();
                let (proof_height, proof_first, proof_bytes) = match s.proofs {
                    Some(stats) => (
                        stats.tip_height.get(),
                        stats.first_height.get(),
                        stats.bytes_stored.get(),
                    ),
                    None => (0u32, 0u32, 0u64),
                };
                (
                    1u8,
                    s.height,
                    s.blocks_per_sec,
                    s.grid_blocks_used,
                    s.num_leaves,
                    proof_height,
                    proof_first,
                    proof_bytes,
                )
            }
            None => (0u8, 0u32, 0.0f64, 0u64, 0u64, 0u32, 0u32, 0u64),
        };
        text.family(UTREEXO_BRIDGE_ENABLED).sample(bridge_enabled);
        text.family(UTREEXO_BRIDGE_HEIGHT)
            .sample(u64::from(bridge_height));
        text.family(UTREEXO_BRIDGE_BLOCKS_PER_SECOND)
            .sample(FixedRate(bridge_bps));
        text.family(UTREEXO_BRIDGE_GRID_BLOCKS)
            .sample(bridge_grid_blocks);
        text.family(UTREEXO_BRIDGE_LEAVES).sample(bridge_leaves);
        text.family(UTREEXO_BRIDGE_PROOF_HEIGHT)
            .sample(u64::from(bridge_proof_height));
        text.family(UTREEXO_BRIDGE_PROOF_FIRST_HEIGHT)
            .sample(u64::from(bridge_proof_first_height));
        text.family(UTREEXO_BRIDGE_PROOF_BYTES)
            .sample(bridge_proof_bytes);
        let mut family = text.family(UTREEXO_BRIDGE_PROOFS_SERVED);
        for transport in PeerTransport::ALL {
            family.sample_labelled(
                "transport",
                transport.name(),
                self.utreexo_serve.proofs_served[transport.index()]
                    .load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        let mut family = text.family(UTREEXO_BRIDGE_PROOF_BYTES_SERVED);
        for transport in PeerTransport::ALL {
            family.sample_labelled(
                "transport",
                transport.name(),
                self.utreexo_serve.bytes_served[transport.index()]
                    .load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        let mut family = text.family(UTREEXO_BRIDGE_PROOF_NOTFOUND);
        for transport in PeerTransport::ALL {
            for reason in crate::utreexo_bridge::UProofNotFoundReason::ALL {
                family.sample_labelled_2(
                    "transport",
                    transport.name(),
                    "reason",
                    reason.name(),
                    self.utreexo_serve.notfound[transport.index()][reason.index()]
                        .load(std::sync::atomic::Ordering::Relaxed),
                );
            }
        }
        text.family(STORAGE_SIZE_BYTES)
            .sample(snapshot.size_on_disk());
        text.family(PRUNE_HEIGHT)
            .sample(snapshot.prune_state().prune_height());
        let mut family = text.family(PEER_STATE);
        let peer = self.peer.get();
        for state in PeerState::ALL {
            family.sample_labelled("state", state.name(), u8::from(state == peer));
        }
        let mut family = text.family(PEER_TRANSPORT);
        let transport = self.peer_transport.get();
        for (name, version) in [
            ("none", None),
            ("v1", Some(PeerTransport::V1)),
            ("v2", Some(PeerTransport::V2)),
        ] {
            family.sample_labelled("version", name, u8::from(version == transport));
        }
        text.family(PEER_V2_FALLBACKS)
            .sample(self.peer_v2_fallbacks.get());
        text.family(PEER_STALL_SECONDS)
            .sample(progress.peer_stall_seconds_at(now));
        text.family(RECONNECTS).sample(self.reconnects.get());
        let pool = self.peer_pool.get();
        let mut family = text.family(PEERS_CONNECTED);
        for role in crate::peer_manager::PeerRole::ALL {
            family.sample_labelled("role", role.name(), pool.count_for_role(role));
        }
        text.family(PEER_OUTBOUND_GROUPS)
            .sample(pool.slots.automatic());
        text.family(PEER_OUTBOUND_ASNS).sample(pool.outbound_asns);
        text.family(PEERS_DISCOURAGED).sample(pool.discouraged);
        let mut family = text.family(PEER_CONNECTS);
        for role in crate::peer_manager::PeerRole::ALL {
            family.sample_labelled(
                "role",
                role.name(),
                self.peer_connects[peer_role_index(role)].get(),
            );
        }
        let mut family = text.family(PEER_DISCONNECTS);
        for cause in DisconnectCause::ALL {
            family.sample_labelled(
                "cause",
                cause.name(),
                self.peer_disconnects[cause.index()].get(),
            );
        }
        text.family(PEER_MISBEHAVIOR)
            .sample(self.peer_misbehavior.get());
        text.family(PEER_STALE_TIP_EVICTIONS)
            .sample(self.peer_disconnects[DisconnectCause::StaleTipEviction.index()].get());
        text.family(PEER_BLOCK_STALL_DISCONNECTS)
            .sample(self.peer_disconnects[DisconnectCause::BlockStall.index()].get());
        for (definition, counts) in [
            (RECEIVED_MESSAGES, &self.received.messages),
            (RECEIVED_BYTES, &self.received.bytes),
            (SENT_MESSAGES, &self.sent.messages),
            (SENT_BYTES, &self.sent.bytes),
        ] {
            let mut family = text.family(definition);
            for (command, count) in command_names().zip(counts) {
                family.sample_labelled("command", command, count.get());
            }
        }
        let mut family = text.family(ADDRESSES);
        for (outcome, count) in [
            ("accepted", &self.addresses_accepted),
            ("rate_limited", &self.addresses_rate_limited),
        ] {
            family.sample_labelled("outcome", outcome, count.get());
        }
        let mut family = text.family(RPC_FAILURES);
        for (kind, failures) in [
            ("accept", &self.rpc_accept_failures),
            ("io", &self.rpc_io_failures),
            ("timeout", &self.rpc_timeout_failures),
            ("busy", &self.rpc_busy_failures),
        ] {
            family.sample_labelled("kind", kind, failures.get());
        }
        let mut family = text.family(RPC_DENIALS);
        for reason in crate::rpc::DenialReason::ALL {
            family.sample_labelled(
                "reason",
                reason.name(),
                self.rpc_denials[reason.index()].get(),
            );
        }
        text.family(ZMQ_CONNECTIONS)
            .sample(self.zmq_connections.get());
        let mut family = text.family(ZMQ_SUBSCRIBERS);
        for topic in crate::zmq::Topic::ALL {
            family.sample_labelled(
                "topic",
                topic.name(),
                self.zmq_subscribers[topic.index()].get(),
            );
        }
        let mut family = text.family(ZMQ_MESSAGES_SENT);
        for topic in crate::zmq::Topic::ALL {
            family.sample_labelled(
                "topic",
                topic.name(),
                self.zmq_messages_sent[topic.index()].get(),
            );
        }
        let mut family = text.family(ZMQ_MESSAGES_DROPPED);
        for topic in crate::zmq::Topic::ALL {
            family.sample_labelled(
                "topic",
                topic.name(),
                self.zmq_messages_dropped[topic.index()].get(),
            );
        }
        let mut family = text.family(ZMQ_FAILURES);
        for failure in crate::zmq::Failure::ALL {
            family.sample_labelled(
                "kind",
                failure.name(),
                self.zmq_failures[failure.index()].get(),
            );
        }
        text.family(ELECTRUM_CONNECTIONS)
            .sample(self.electrum_connections.get());
        let mut family = text.family(ELECTRUM_FAILURES);
        for failure in crate::electrum::Failure::ALL {
            family.sample_labelled(
                "kind",
                failure.name(),
                self.electrum_failures[failure.index()].get(),
            );
        }
        let mut family = text.family(P2P_INBOUND_FAILURES);
        for failure in crate::node::P2pInboundFailure::ALL {
            family.sample_labelled(
                "kind",
                failure.name(),
                self.p2p_inbound_failures[failure.index()].get(),
            );
        }
        let mut family = text.family(METRICS_FAILURES);
        for (kind, failures) in [
            ("accept", &self.accept_failures),
            ("io", &self.io_failures),
            ("timeout", &self.timeout_failures),
            ("evicted", &self.evicted_failures),
        ] {
            family.sample_labelled("kind", kind, failures.get());
        }
        text.end()
    }
}

#[derive(Debug)]
struct Traffic {
    messages: [std::cell::Cell<u64>; COMMAND_LABELS_COUNT],
    bytes: [std::cell::Cell<u64>; COMMAND_LABELS_COUNT],
}

impl Traffic {
    fn new() -> Traffic {
        Traffic {
            messages: [const { std::cell::Cell::new(0) }; COMMAND_LABELS_COUNT],
            bytes: [const { std::cell::Cell::new(0) }; COMMAND_LABELS_COUNT],
        }
    }

    fn count(&self, msg_type: crate::protocol::MessageType, wire_length: usize) {
        let index = crate::protocol::MESSAGE_TYPES
            .iter()
            .position(|(known, _)| *known == msg_type)
            .unwrap_or(COMMAND_OTHER_INDEX);
        const { assert!(usize::BITS <= u64::BITS) };
        let length = wire_length as u64;
        let max_length = if msg_type == crate::protocol::UPROOF {
            crate::transport::V2_UPROOF_WIRE_LEN_MAX as u64
        } else {
            crate::transport::WIRE_MESSAGE_LEN_MAX as u64
        };
        assert!(length <= max_length, "{length}");
        let messages = &self.messages[index];
        messages.set(messages.get().saturating_add(1));
        let bytes = &self.bytes[index];
        bytes.set(bytes.get().saturating_add(length));
    }

    fn total_bytes(&self) -> u64 {
        self.bytes
            .iter()
            .fold(0_u64, |total, counter| total.saturating_add(counter.get()))
    }
}

fn command_names() -> impl Iterator<Item = &'static str> {
    crate::protocol::MESSAGE_TYPES
        .iter()
        .map(|(_, name)| *name)
        .chain([COMMAND_OTHER])
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Gauge,
    Counter,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Gauge => "gauge",
            Kind::Counter => "counter",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Definition {
    name: &'static str,
    kind: Kind,
    help: &'static str,
}

impl Definition {
    const fn gauge(name: &'static str, help: &'static str) -> Definition {
        assert!(!ends_with(name, "_total"));
        Definition::new(name, Kind::Gauge, help)
    }

    const fn counter(name: &'static str, help: &'static str) -> Definition {
        assert!(ends_with(name, "_total"));
        Definition::new(name, Kind::Counter, help)
    }

    const fn new(name: &'static str, kind: Kind, help: &'static str) -> Definition {
        assert!(starts_with(name, "elo_"));
        let name_bytes = name.as_bytes();
        let mut index = 0;
        while index < name_bytes.len() {
            assert!(name_byte(name_bytes[index]));
            index += 1;
        }
        let help_bytes = help.as_bytes();
        let mut index = 0;
        while index < help_bytes.len() {
            assert!(!matches!(help_bytes[index], b'\\' | b'\n'));
            index += 1;
        }
        Definition { name, kind, help }
    }
}

const fn starts_with(text: &str, start: &str) -> bool {
    text.len() >= start.len() && bytes_at(text.as_bytes(), 0, start.as_bytes())
}

const fn ends_with(text: &str, end: &str) -> bool {
    text.len() >= end.len() && bytes_at(text.as_bytes(), text.len() - end.len(), end.as_bytes())
}

const fn bytes_at(text: &[u8], at: usize, part: &[u8]) -> bool {
    let mut index = 0;
    while index < part.len() {
        if text[at + index] != part[index] {
            return false;
        }
        index += 1;
    }
    true
}

trait Value: std::fmt::Display {
    const LENGTH_MAX: usize;
}

impl Value for u64 {
    const LENGTH_MAX: usize = 20;
}

const _: () = assert!(usize::BITS <= u64::BITS);

impl Value for usize {
    const LENGTH_MAX: usize = <u64 as Value>::LENGTH_MAX;
}

impl Value for u8 {
    const LENGTH_MAX: usize = 3;
}

impl Value for crate::pow::Decimal {
    const LENGTH_MAX: usize = crate::pow::Decimal::LENGTH_MAX;
}

struct FixedRate(f64);

impl std::fmt::Display for FixedRate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let clamped = if self.0.is_finite() && self.0 > 0.0 {
            self.0.min(1_000_000_000.0)
        } else {
            0.0
        };
        write!(f, "{clamped:.3}")
    }
}

impl Value for FixedRate {
    const LENGTH_MAX: usize = 14;
}

const NANOS_PER_SECOND: u64 = 1_000_000_000;

const SUBSEC_DIGITS_MAX: usize = 9;

struct Seconds {
    nanos: u64,
}

impl Seconds {
    const fn from_nanos(nanos: u64) -> Seconds {
        Seconds { nanos }
    }
}

impl Value for Seconds {
    const LENGTH_MAX: usize = 21;
}

impl std::fmt::Display for Seconds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secs = self.nanos / NANOS_PER_SECOND;
        let mut subsec = self.nanos % NANOS_PER_SECOND;
        if subsec == 0 {
            return write!(f, "{secs}");
        }
        assert!(subsec < NANOS_PER_SECOND);
        let mut width = SUBSEC_DIGITS_MAX;
        for _ in 0..(SUBSEC_DIGITS_MAX - 1) {
            if !subsec.is_multiple_of(10) {
                break;
            }
            subsec /= 10;
            width -= 1;
        }
        assert!(!subsec.is_multiple_of(10));
        assert!((1..=SUBSEC_DIGITS_MAX).contains(&width));
        write!(f, "{secs}.{subsec:0width$}")
    }
}

struct Text {
    text: String,
    growth: usize,
}

struct Family<'a> {
    text: &'a mut Text,
    name: &'static str,
}

impl Text {
    fn new() -> Text {
        Text {
            text: String::with_capacity(BODY_LENGTH_MAX),
            growth: 0,
        }
    }

    fn family(&mut self, definition: Definition) -> Family<'_> {
        let Definition { name, kind, help } = definition;
        let kind = kind.name();
        let written = write!(self.text, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
        assert!(written.is_ok(), "{name}");
        Family { text: self, name }
    }

    fn value<V: Value>(&mut self, value: V) {
        let start = self.text.len();
        let written = writeln!(self.text, "{value}");
        assert!(written.is_ok());
        let length = self.text.len() - start - 1;
        assert!(length <= V::LENGTH_MAX, "{length}");
        self.growth += V::LENGTH_MAX - length;
    }

    fn end(self) -> String {
        assert!(self.text.ends_with('\n'));
        let length_max = self.text.len() + self.growth;
        assert!(length_max <= BODY_LENGTH_MAX, "{length_max}");
        self.text
    }
}

impl Family<'_> {
    fn sample(&mut self, value: impl Value) {
        let name = self.name;
        let written = write!(self.text.text, "{name} ");
        assert!(written.is_ok(), "{name}");
        self.text.value(value);
    }

    fn sample_labelled(
        &mut self,
        label: &'static str,
        label_value: &'static str,
        value: impl Value,
    ) {
        let name = self.name;
        assert!(!label.is_empty(), "{name}");
        assert!(!label.as_bytes()[0].is_ascii_digit(), "{name}");
        assert!(label.bytes().all(name_byte), "{name}");
        assert!(!label_value.contains(['"', '\\', '\n']), "{name}");
        let written = write!(self.text.text, "{name}{{{label}=\"{label_value}\"}} ");
        assert!(written.is_ok(), "{name}");
        self.text.value(value);
    }

    fn sample_labelled_2(
        &mut self,
        label_1: &'static str,
        value_1: &'static str,
        label_2: &'static str,
        value_2: &'static str,
        value: impl Value,
    ) {
        let name = self.name;
        for (label, label_value) in [(label_1, value_1), (label_2, value_2)] {
            assert!(!label.is_empty(), "{name}");
            assert!(!label.as_bytes()[0].is_ascii_digit(), "{name}");
            assert!(label.bytes().all(name_byte), "{name}");
            assert!(!label_value.contains(['"', '\\', '\n']), "{name}");
        }
        assert_ne!(label_1, label_2, "{name}");
        let written = write!(
            self.text.text,
            "{name}{{{label_1}=\"{value_1}\",{label_2}=\"{value_2}\"}} "
        );
        assert!(written.is_ok(), "{name}");
        self.text.value(value);
    }
}

const fn name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
}

#[cfg(test)]
mod tests {
    const EXPECTED_START: &str = "\
# HELP elo_header_tip_height The height of the tip of the header chain at the end of the last sync, or at the last new tip after it.
# TYPE elo_header_tip_height gauge
elo_header_tip_height 0
# HELP elo_header_tip_work The work of the header chain up to that tip: the expected number of hashes.
# TYPE elo_header_tip_work gauge
elo_header_tip_work 2
# HELP elo_header_chain_height The height of the header chain after the last message from the peer, the start of the last handshake or the start of the last wait, also in a sync.
# TYPE elo_header_chain_height gauge
elo_header_chain_height 0
# HELP elo_header_presync_height The height of the last header that the first download of a low-work sync checked and did not put in the chain: 0 when no such download runs.
# TYPE elo_header_presync_height gauge
elo_header_presync_height 0
# HELP elo_header_redownload_height The height of the last header that the second download of a low-work sync checked, or the height where the sync starts before its first header: 0 when no such download runs, and elo_header_low_work_download tells that 0 from a start at height 0.
# TYPE elo_header_redownload_height gauge
elo_header_redownload_height 0
# HELP elo_header_low_work_download The download of a low-work sync that runs: 1 for it, 0 for each other.
# TYPE elo_header_low_work_download gauge
elo_header_low_work_download{download=\"presync\"} 0
elo_header_low_work_download{download=\"redownload\"} 0
# HELP elo_block_height The height of the highest block connected to the UTXO set, or 0 at genesis.
# TYPE elo_block_height gauge
elo_block_height 0
# HELP elo_blocks_connected_total The blocks that passed all checks and connected to the UTXO set.
# TYPE elo_blocks_connected_total counter
elo_blocks_connected_total 0
# HELP elo_blocks_disconnected_total The blocks that a reorg disconnected from the UTXO set.
# TYPE elo_blocks_disconnected_total counter
elo_blocks_disconnected_total 0
# HELP elo_chain_reorgs_total The reorgs of the header chain, by kind: blocks if the reorg disconnected blocks from the UTXO set, or headers if it did not.
# TYPE elo_chain_reorgs_total counter
elo_chain_reorgs_total{kind=\"headers\"} 0
elo_chain_reorgs_total{kind=\"blocks\"} 0
# HELP elo_blocks_in_flight The requested blocks currently in flight from the peer.
# TYPE elo_blocks_in_flight gauge
elo_blocks_in_flight 0
# HELP elo_utxo_coins The unspent transaction outputs in the UTXO set.
# TYPE elo_utxo_coins gauge
elo_utxo_coins 0
# HELP elo_utxo_nursery_bytes The estimated bytes held in the UTXO nursery.
# TYPE elo_utxo_nursery_bytes gauge
elo_utxo_nursery_bytes 0
# HELP elo_utxo_prefetches_total The block-batch prefetches executed against the UTXO Coin Forest.
# TYPE elo_utxo_prefetches_total counter
elo_utxo_prefetches_total 0
# HELP elo_utxo_prefetch_seconds_total The total seconds spent prefetching block batches from the UTXO Coin Forest.
# TYPE elo_utxo_prefetch_seconds_total counter
elo_utxo_prefetch_seconds_total 0
# HELP elo_utxo_block_connects_total The block connects executed against the UTXO set, excluding prefetch and script waits.
# TYPE elo_utxo_block_connects_total counter
elo_utxo_block_connects_total 0
# HELP elo_utxo_block_connect_seconds_total The total seconds spent connecting blocks to the UTXO set, excluding prefetch and script waits.
# TYPE elo_utxo_block_connect_seconds_total counter
elo_utxo_block_connect_seconds_total 0
# HELP elo_utxo_script_waits_total The waits for block script verification batches to finish.
# TYPE elo_utxo_script_waits_total counter
elo_utxo_script_waits_total 0
# HELP elo_utxo_script_wait_seconds_total The total seconds spent waiting for block script verification batches to finish.
# TYPE elo_utxo_script_wait_seconds_total counter
elo_utxo_script_wait_seconds_total 0
# HELP elo_utxo_flushes_total The UTXO nursery flushes written to the Coin Forest.
# TYPE elo_utxo_flushes_total counter
elo_utxo_flushes_total 0
# HELP elo_utxo_flush_bytes_total The table bytes written by UTXO nursery flushes.
# TYPE elo_utxo_flush_bytes_total counter
elo_utxo_flush_bytes_total 0
# HELP elo_utxo_flush_seconds_total The total seconds spent writing UTXO nursery flushes to the Coin Forest.
# TYPE elo_utxo_flush_seconds_total counter
elo_utxo_flush_seconds_total 0
# HELP elo_utxo_compactions_total The UTXO Coin Forest compaction steps completed.
# TYPE elo_utxo_compactions_total counter
elo_utxo_compactions_total 0
# HELP elo_utxo_compaction_bytes_total The table bytes written by UTXO Coin Forest compactions.
# TYPE elo_utxo_compaction_bytes_total counter
elo_utxo_compaction_bytes_total 0
# HELP elo_utxo_compaction_seconds_total The total seconds spent compacting the UTXO Coin Forest.
# TYPE elo_utxo_compaction_seconds_total counter
elo_utxo_compaction_seconds_total 0
# HELP elo_utxo_checkpoints_total The UTXO storage checkpoints committed to disk.
# TYPE elo_utxo_checkpoints_total counter
elo_utxo_checkpoints_total 0
# HELP elo_utxo_checkpoint_seconds_total The total seconds spent committing UTXO storage checkpoints, from the first write to the last sync.
# TYPE elo_utxo_checkpoint_seconds_total counter
elo_utxo_checkpoint_seconds_total 0
# HELP elo_utxo_forest_lookups_total The coins looked up in the UTXO Coin Forest.
# TYPE elo_utxo_forest_lookups_total counter
elo_utxo_forest_lookups_total 0
# HELP elo_utxo_forest_grid_reads_total The UTXO grid blocks read for Coin Forest coin lookups.
# TYPE elo_utxo_forest_grid_reads_total counter
elo_utxo_forest_grid_reads_total 0
# HELP elo_utxo_forest_filter_false_positives_total The Coin Forest table lookups that a filter let through but the table did not hold.
# TYPE elo_utxo_forest_filter_false_positives_total counter
elo_utxo_forest_filter_false_positives_total 0
# HELP elo_mempool_transactions The unconfirmed transactions in the mempool.
# TYPE elo_mempool_transactions gauge
elo_mempool_transactions 0
# HELP elo_mempool_bytes The estimated bytes that the mempool holds in memory, at most --mempool-bytes.
# TYPE elo_mempool_bytes gauge
elo_mempool_bytes 0
# HELP elo_mempool_min_fee_rate The rolling minimum fee rate in satoshis per 1000 virtual bytes, or 0 when no eviction for size holds it up.
# TYPE elo_mempool_min_fee_rate gauge
elo_mempool_min_fee_rate 0
# HELP elo_mempool_evictions_total The transactions evicted from the mempool, by cause.
# TYPE elo_mempool_evictions_total counter
elo_mempool_evictions_total{cause=\"size\"} 0
elo_mempool_evictions_total{cause=\"expiry\"} 0
elo_mempool_evictions_total{cause=\"replaced\"} 0
elo_mempool_evictions_total{cause=\"conflict\"} 0
elo_mempool_evictions_total{cause=\"reorg\"} 0
elo_mempool_evictions_total{cause=\"fault\"} 0
# HELP elo_mempool_accepts_total The transactions that passed all checks and entered the mempool.
# TYPE elo_mempool_accepts_total counter
elo_mempool_accepts_total 0
# HELP elo_mempool_rejects_total The transactions that the mempool refused, by reason.
# TYPE elo_mempool_rejects_total counter
elo_mempool_rejects_total{reason=\"bad-txns-vin-empty\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-vout-empty\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-oversize\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-vout-negative\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-vout-toolarge\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-txouttotal-toolarge\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-inputs-duplicate\"} 0
elo_mempool_rejects_total{reason=\"bad-cb-length\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-prevout-null\"} 0
elo_mempool_rejects_total{reason=\"coinbase\"} 0
elo_mempool_rejects_total{reason=\"version\"} 0
elo_mempool_rejects_total{reason=\"tx-size\"} 0
elo_mempool_rejects_total{reason=\"scriptsig-size\"} 0
elo_mempool_rejects_total{reason=\"scriptsig-not-pushonly\"} 0
elo_mempool_rejects_total{reason=\"scriptpubkey\"} 0
elo_mempool_rejects_total{reason=\"dust\"} 0
elo_mempool_rejects_total{reason=\"tx-size-small\"} 0
elo_mempool_rejects_total{reason=\"non-final\"} 0
elo_mempool_rejects_total{reason=\"txn-already-in-mempool\"} 0
elo_mempool_rejects_total{reason=\"txn-same-nonwitness-data-in-mempool\"} 0
elo_mempool_rejects_total{reason=\"bip125-replacement-disallowed\"} 0
elo_mempool_rejects_total{reason=\"txn-already-known\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-inputs-missingorspent\"} 0
elo_mempool_rejects_total{reason=\"non-BIP68-final\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-premature-spend-of-coinbase\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-inputvalues-outofrange\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-in-belowout\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-nonstandard-inputs\"} 0
elo_mempool_rejects_total{reason=\"bad-witness-nonstandard\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-too-many-sigops\"} 0
elo_mempool_rejects_total{reason=\"too many potential replacements\"} 0
elo_mempool_rejects_total{reason=\"bad-txns-spends-conflicting-tx\"} 0
elo_mempool_rejects_total{reason=\"too-large-cluster\"} 0
elo_mempool_rejects_total{reason=\"replacement-failed\"} 0
elo_mempool_rejects_total{reason=\"mempool full\"} 0
elo_mempool_rejects_total{reason=\"TRUC-violation\"} 0
elo_mempool_rejects_total{reason=\"missing-ephemeral-spends\"} 0
elo_mempool_rejects_total{reason=\"mempool min fee not met\"} 0
elo_mempool_rejects_total{reason=\"min relay fee not met\"} 0
elo_mempool_rejects_total{reason=\"insufficient fee\"} 0
elo_mempool_rejects_total{reason=\"mempool-script-verify-flag-failed\"} 0
elo_mempool_rejects_total{reason=\"block-script-verify-flag-failed\"} 0
# HELP elo_mempool_errors_total The internal storage or mempool errors hit while syncing or accepting transactions, by source.
# TYPE elo_mempool_errors_total counter
elo_mempool_errors_total{source=\"sync\"} 0
elo_mempool_errors_total{source=\"accept\"} 0
# HELP elo_tx_relay_lagged_announcements_total The mempool transaction announcements dropped because the relay receiver lagged behind the broadcast channel.
# TYPE elo_tx_relay_lagged_announcements_total counter
elo_tx_relay_lagged_announcements_total 0
# HELP elo_utreexo_blocks_waiting_proof The blocks waiting on a utreexo proof before they can be verified and connected.
# TYPE elo_utreexo_blocks_waiting_proof gauge
elo_utreexo_blocks_waiting_proof 0
# HELP elo_index_enabled Whether each background index is enabled: 1 when enabled, 0 when disabled.
# TYPE elo_index_enabled gauge
elo_index_enabled{name=\"blockfilter\"} 0
elo_index_enabled{name=\"txpos\"} 0
elo_index_enabled{name=\"txid\"} 0
elo_index_enabled{name=\"electrum\"} 0
# HELP elo_index_height The active tip height of each background index, or 0 when disabled, empty or awaiting rewind.
# TYPE elo_index_height gauge
elo_index_height{name=\"blockfilter\"} 0
elo_index_height{name=\"txpos\"} 0
elo_index_height{name=\"txid\"} 0
elo_index_height{name=\"electrum\"} 0
# HELP elo_index_lag_blocks The number of connected blocks each enabled background index is behind elo_block_height, or 0 when disabled or caught up.
# TYPE elo_index_lag_blocks gauge
elo_index_lag_blocks{name=\"blockfilter\"} 0
elo_index_lag_blocks{name=\"txpos\"} 0
elo_index_lag_blocks{name=\"txid\"} 0
elo_index_lag_blocks{name=\"electrum\"} 0
# HELP elo_filter_serve_errors_total The storage faults hit while serving BIP157 compact block filters, headers, or checkpoints to peers, by kind.
# TYPE elo_filter_serve_errors_total counter
elo_filter_serve_errors_total{kind=\"corrupt\"} 0
elo_filter_serve_errors_total{kind=\"io\"} 0
# HELP elo_filter_serve_dropped_total The BIP157 compact block filter requests dropped because a peer's filter serve queue was full.
# TYPE elo_filter_serve_dropped_total counter
elo_filter_serve_dropped_total 0
# HELP elo_utreexo_bridge_enabled Whether the Utreexo bridge consumer is enabled: 1 when enabled, 0 when disabled.
# TYPE elo_utreexo_bridge_enabled gauge
elo_utreexo_bridge_enabled 0
# HELP elo_utreexo_bridge_height The active tip height of the Utreexo bridge forest, or 0 when disabled or at genesis.
# TYPE elo_utreexo_bridge_height gauge
elo_utreexo_bridge_height 0
# HELP elo_utreexo_bridge_blocks_per_second The processing rate of the Utreexo bridge consumer in blocks per second during its most recent batch, or 0 when disabled or idle.
# TYPE elo_utreexo_bridge_blocks_per_second gauge
elo_utreexo_bridge_blocks_per_second 0.000
# HELP elo_utreexo_bridge_grid_blocks The Grid blocks currently allocated by the Utreexo bridge forest, or 0 when disabled.
# TYPE elo_utreexo_bridge_grid_blocks gauge
elo_utreexo_bridge_grid_blocks 0
# HELP elo_utreexo_bridge_leaves Total leaves ever added to the Utreexo bridge forest, or 0 when disabled.
# TYPE elo_utreexo_bridge_leaves gauge
elo_utreexo_bridge_leaves 0
# HELP elo_utreexo_bridge_proof_height The highest block height with a stored Utreexo block proof, or 0 when disabled or no proofs are stored.
# TYPE elo_utreexo_bridge_proof_height gauge
elo_utreexo_bridge_proof_height 0
# HELP elo_utreexo_bridge_proof_first_height The lowest block height with a stored Utreexo block proof, or 0 when disabled or no proofs are stored.
# TYPE elo_utreexo_bridge_proof_first_height gauge
elo_utreexo_bridge_proof_first_height 0
# HELP elo_utreexo_bridge_proof_bytes Total bytes stored on disk by the Utreexo bridge proof segments and index, or 0 when disabled or no proofs are stored.
# TYPE elo_utreexo_bridge_proof_bytes gauge
elo_utreexo_bridge_proof_bytes 0
# HELP elo_utreexo_bridge_proofs_served_total The Utreexo block proofs served to peers, by transport.
# TYPE elo_utreexo_bridge_proofs_served_total counter
elo_utreexo_bridge_proofs_served_total{transport=\"v1\"} 0
elo_utreexo_bridge_proofs_served_total{transport=\"v2\"} 0
# HELP elo_utreexo_bridge_proof_bytes_served_total The Utreexo block proof payload bytes served to peers, by transport.
# TYPE elo_utreexo_bridge_proof_bytes_served_total counter
elo_utreexo_bridge_proof_bytes_served_total{transport=\"v1\"} 0
elo_utreexo_bridge_proof_bytes_served_total{transport=\"v2\"} 0
# HELP elo_utreexo_bridge_proof_notfound_total The notfound replies sent for Utreexo block proof requests, by transport and reason.
# TYPE elo_utreexo_bridge_proof_notfound_total counter
elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"unavailable\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"unknown_block\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"above_tip\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"below_first_height\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"too_large\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"busy\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"unavailable\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"unknown_block\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"above_tip\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"below_first_height\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"too_large\"} 0
elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"busy\"} 0
# HELP elo_storage_size_bytes The estimated bytes used on disk by block and undo storage, or 0 for in-memory storage.
# TYPE elo_storage_size_bytes gauge
elo_storage_size_bytes 0
# HELP elo_prune_height The height of the highest block pruned from storage, or 0 when unpruned.
# TYPE elo_prune_height gauge
elo_prune_height 0
# HELP elo_peer_state The step of the connection to the peer: 1 for the step it is in, 0 for each other.
# TYPE elo_peer_state gauge
";

    const EXPECTED_END: &str = "\
# HELP elo_peer_transport 1 for the highest connected P2P transport version or none when disconnected, 0 for all others.
# TYPE elo_peer_transport gauge
elo_peer_transport{version=\"none\"} 1
elo_peer_transport{version=\"v1\"} 0
elo_peer_transport{version=\"v2\"} 0
# HELP elo_peer_v2_fallbacks_total Plaintext v1 retries after a BIP324 v2 handshake, including failed retries.
# TYPE elo_peer_v2_fallbacks_total counter
elo_peer_v2_fallbacks_total 0
# HELP elo_peer_stall_seconds The age in seconds of the longest active peer stall warning, or 0 when no stall is active.
# TYPE elo_peer_stall_seconds gauge
elo_peer_stall_seconds 0
# HELP elo_reconnects_total Each failed lookup, dial or handshake and each connection that ended, after which elo waits and dials again.
# TYPE elo_reconnects_total counter
";

    const EXPECTED_PEER_POOL: &str = "\
# HELP elo_peers_connected The connected peers, by role.
# TYPE elo_peers_connected gauge
elo_peers_connected{role=\"outbound_full\"} 0
elo_peers_connected{role=\"block_relay_only\"} 0
elo_peers_connected{role=\"feeler\"} 0
elo_peers_connected{role=\"manual\"} 0
elo_peers_connected{role=\"inbound\"} 0
# HELP elo_peer_outbound_groups The distinct network groups among automatic outbound peers.
# TYPE elo_peer_outbound_groups gauge
elo_peer_outbound_groups 0
# HELP elo_peer_outbound_asns The distinct ASNs mapped by ASMap among automatic outbound peers.
# TYPE elo_peer_outbound_asns gauge
elo_peer_outbound_asns 0
# HELP elo_peers_discouraged The distinct peer IP addresses currently discouraged for misbehavior.
# TYPE elo_peers_discouraged gauge
elo_peers_discouraged 0
# HELP elo_peer_connects_total The peers that completed handshake, by role.
# TYPE elo_peer_connects_total counter
elo_peer_connects_total{role=\"outbound_full\"} 0
elo_peer_connects_total{role=\"block_relay_only\"} 0
elo_peer_connects_total{role=\"feeler\"} 0
elo_peer_connects_total{role=\"manual\"} 0
elo_peer_connects_total{role=\"inbound\"} 0
# HELP elo_peer_disconnects_total The connected peers that disconnected, by cause.
# TYPE elo_peer_disconnects_total counter
elo_peer_disconnects_total{cause=\"remote\"} 0
elo_peer_disconnects_total{cause=\"io\"} 0
elo_peer_disconnects_total{cause=\"protocol\"} 0
elo_peer_disconnects_total{cause=\"misbehavior\"} 0
elo_peer_disconnects_total{cause=\"block_stall\"} 0
elo_peer_disconnects_total{cause=\"stale_tip_eviction\"} 0
elo_peer_disconnects_total{cause=\"feeler_complete\"} 0
elo_peer_disconnects_total{cause=\"policy\"} 0
elo_peer_disconnects_total{cause=\"storage\"} 0
# HELP elo_peer_misbehavior_total The misbehavior violations recorded against peers.
# TYPE elo_peer_misbehavior_total counter
elo_peer_misbehavior_total 0
# HELP elo_peer_stale_tip_evictions_total The automatic outbound peers evicted during stale-tip recovery.
# TYPE elo_peer_stale_tip_evictions_total counter
elo_peer_stale_tip_evictions_total 0
# HELP elo_peer_block_stall_disconnects_total The peers disconnected for stalling block downloads.
# TYPE elo_peer_block_stall_disconnects_total counter
elo_peer_block_stall_disconnects_total 0
";

    const EXPECTED_ADDRESSES: &str = "\
# HELP elo_peer_addresses_total The addresses in addr and addrv2 messages from the peer, by outcome: accepted under the rate limit, or rate_limited and dropped.
# TYPE elo_peer_addresses_total counter
elo_peer_addresses_total{outcome=\"accepted\"} 0
elo_peer_addresses_total{outcome=\"rate_limited\"} 0
";

    const EXPECTED_FAILURES_HEAD: &str = "\
# HELP elo_metrics_failures_total The connections to the metrics that failed: an accept error, a read or write error, no answer in time, or a newer connection in its place before its answer.
# TYPE elo_metrics_failures_total counter
";

    const EXPECTED_RPC_FAILURES_HEAD: &str = "\
# HELP elo_rpc_failures_total The connections to the RPC server that failed: an accept error, a read or write error, no answer in time, or too many connections.
# TYPE elo_rpc_failures_total counter
";

    const EXPECTED_RPC_DENIALS_HEAD: &str = "\
# HELP elo_rpc_denials_total The RPC and REST requests denied by access control, by reason: allowip, allowip_dropped, whitelist, whitelist_default, or auth.
# TYPE elo_rpc_denials_total counter
";

    const EXPECTED_ZMQ_ZERO: &str = "\
# HELP elo_zmq_connections The open ZMQ peer connections, including handshaking and unsubscribed peers.
# TYPE elo_zmq_connections gauge
elo_zmq_connections 0
# HELP elo_zmq_subscribers The active ZMQ subscribers, by topic.
# TYPE elo_zmq_subscribers gauge
elo_zmq_subscribers{topic=\"rawblock\"} 0
elo_zmq_subscribers{topic=\"hashblock\"} 0
elo_zmq_subscribers{topic=\"rawtx\"} 0
elo_zmq_subscribers{topic=\"hashtx\"} 0
elo_zmq_subscribers{topic=\"sequence\"} 0
# HELP elo_zmq_messages_sent_total The ZMQ messages sent to subscribers, by topic.
# TYPE elo_zmq_messages_sent_total counter
elo_zmq_messages_sent_total{topic=\"rawblock\"} 0
elo_zmq_messages_sent_total{topic=\"hashblock\"} 0
elo_zmq_messages_sent_total{topic=\"rawtx\"} 0
elo_zmq_messages_sent_total{topic=\"hashtx\"} 0
elo_zmq_messages_sent_total{topic=\"sequence\"} 0
# HELP elo_zmq_messages_dropped_total The ZMQ messages that subscribers lost because a queue was full, by topic.
# TYPE elo_zmq_messages_dropped_total counter
elo_zmq_messages_dropped_total{topic=\"rawblock\"} 0
elo_zmq_messages_dropped_total{topic=\"hashblock\"} 0
elo_zmq_messages_dropped_total{topic=\"rawtx\"} 0
elo_zmq_messages_dropped_total{topic=\"hashtx\"} 0
elo_zmq_messages_dropped_total{topic=\"sequence\"} 0
# HELP elo_zmq_failures_total The ZMQ publisher or subscriber connections that failed: an accept error, a read or write error, or a handshake or unsubscribed timeout.
# TYPE elo_zmq_failures_total counter
elo_zmq_failures_total{kind=\"accept\"} 0
elo_zmq_failures_total{kind=\"io\"} 0
elo_zmq_failures_total{kind=\"timeout\"} 0
";

    const EXPECTED_ELECTRUM_ZERO: &str = "\
# HELP elo_electrum_connections The open Electrum client connections.
# TYPE elo_electrum_connections gauge
elo_electrum_connections 0
# HELP elo_electrum_failures_total The connections to the Electrum server that failed: an accept error, a read or write error, an idle or write timeout, too many connections, or a per-IP connection limit.
# TYPE elo_electrum_failures_total counter
elo_electrum_failures_total{kind=\"accept\"} 0
elo_electrum_failures_total{kind=\"io\"} 0
elo_electrum_failures_total{kind=\"timeout\"} 0
elo_electrum_failures_total{kind=\"busy\"} 0
elo_electrum_failures_total{kind=\"ip_limit\"} 0
";

    const EXPECTED_P2P_INBOUND_ZERO: &str = "\
# HELP elo_p2p_inbound_failures_total The inbound P2P connections that failed before handshake completion: an accept error, a banned or discouraged peer, or a failed handshake.
# TYPE elo_p2p_inbound_failures_total counter
elo_p2p_inbound_failures_total{kind=\"accept\"} 0
elo_p2p_inbound_failures_total{kind=\"banned\"} 0
elo_p2p_inbound_failures_total{kind=\"handshake\"} 0
";

    const EXPECTED_TRAFFIC_HEADS: [&str; 4] = [
        "\
# HELP elo_peer_received_messages_total The messages from the peer that elo read whole and checked, by command: other for each command that elo does not know.
# TYPE elo_peer_received_messages_total counter
",
        "\
# HELP elo_peer_received_bytes_total The bytes of the messages from the peer, with their headers, by command.
# TYPE elo_peer_received_bytes_total counter
",
        "\
# HELP elo_peer_sent_messages_total The messages to the peer that elo wrote whole, by command.
# TYPE elo_peer_sent_messages_total counter
",
        "\
# HELP elo_peer_sent_bytes_total The bytes of the messages to the peer, with their headers, by command.
# TYPE elo_peer_sent_bytes_total counter
",
    ];

    const COMMAND_NAMES: [&str; 35] = [
        "version",
        "verack",
        "ping",
        "pong",
        "getheaders",
        "headers",
        "wtxidrelay",
        "sendaddrv2",
        "sendpackages",
        "sendheaders",
        "inv",
        "getdata",
        "block",
        "addr",
        "addrv2",
        "getaddr",
        "tx",
        "ancpkginfo",
        "notfound",
        "feefilter",
        "sendcmpct",
        "cmpctblock",
        "getblocktxn",
        "blocktxn",
        "getcfilters",
        "cfilter",
        "getcfheaders",
        "cfheaders",
        "getcfcheckpt",
        "cfcheckpt",
        "getuproof",
        "uproof",
        "getbspent",
        "bspent",
        "other",
    ];

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
    }

    impl crate::chain_owner::test_support::TestChain {
        fn at(height: usize) -> Self {
            Self::from_chain(chain_at(height))
        }

        fn set_height(&self, height: usize) {
            let high_work = crate::pow::chain_work_min(crate::chainparams::Network::Mainnet);
            self.block_on(self.handle.restart_if_below(high_work))
                .unwrap()
                .unwrap();
            if height > 0 {
                self.extend(&crate::fixtures::headers_on_genesis(height));
            }
        }

        fn extend_on_locator(
            &self,
            headers: &[crate::block::BlockHeader],
            work_min: crate::pow::Work,
        ) -> Result<Option<crate::chain::Extended>, crate::chain::ExtendError> {
            self.block_on(self.handle.extend_on_locator(
                crate::fixtures::headers_batch(headers),
                crate::fixtures::CLOCK,
                work_min,
            ))
            .unwrap()
        }

        fn progress(&self) -> crate::net_processing::Progress {
            self.progress_with(None)
        }

        fn progress_with(
            &self,
            low_work: Option<crate::net_processing::LowWorkDownload>,
        ) -> crate::net_processing::Progress {
            crate::net_processing::Progress::from_snapshot(self.handle.snapshot(), low_work)
        }

        fn progress_with_peer(
            &self,
            low_work: Option<crate::net_processing::LowWorkDownload>,
            blocks_in_flight: usize,
            stall: Option<crate::net_processing::TrackedStall>,
        ) -> crate::net_processing::Progress {
            crate::net_processing::Progress::from_snapshot_with_peer(
                self.handle.snapshot(),
                low_work,
                blocks_in_flight,
                stall,
            )
        }

        fn forest_metrics(&self) -> crate::utxo::UtxoForestMetrics {
            self.handle.snapshot().forest()
        }
    }

    fn metrics() -> super::Metrics {
        let tc = crate::chain_owner::test_support::TestChain::at(0);
        super::Metrics::from_handle(&tc.handle)
    }

    fn chain_at(height: usize) -> crate::chain::Chain {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        set_chain_height(&mut chain, height);
        chain
    }

    fn set_chain_height(chain: &mut crate::chain::Chain, height: usize) {
        let high_work = crate::pow::chain_work_min(crate::chainparams::Network::Mainnet);
        chain.restart_if_below(high_work).unwrap();
        if height > 0 {
            let headers = crate::fixtures::headers_on_genesis(height);
            let extended = chain.extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            );
            assert_eq!(extended, Ok(()));
        }
    }

    fn presync(height: usize) -> Option<crate::net_processing::LowWorkDownload> {
        let height = std::num::NonZeroUsize::new(height).unwrap();
        Some(crate::net_processing::LowWorkDownload::Presync(height))
    }

    fn redownload(height: usize) -> Option<crate::net_processing::LowWorkDownload> {
        Some(crate::net_processing::LowWorkDownload::Redownload(height))
    }

    fn regtest_block(
        height: usize,
        prev: crate::block::BlockHeader,
        tag: u32,
        outputs_count: usize,
    ) -> crate::block::Block {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&tag.to_le_bytes());
        let outputs: Vec<_> = (0..outputs_count)
            .map(|_| crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![0x51],
            })
            .collect();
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

    fn failures(accept: u8, io: u8, timeout: u8, evicted: u8) -> String {
        format!(
            "elo_metrics_failures_total{{kind=\"accept\"}} {accept}\n\
             elo_metrics_failures_total{{kind=\"io\"}} {io}\n\
             elo_metrics_failures_total{{kind=\"timeout\"}} {timeout}\n\
             elo_metrics_failures_total{{kind=\"evicted\"}} {evicted}\n"
        )
    }

    fn rpc_failures(accept: u8, io: u8, timeout: u8, busy: u8) -> String {
        format!(
            "elo_rpc_failures_total{{kind=\"accept\"}} {accept}\n\
             elo_rpc_failures_total{{kind=\"io\"}} {io}\n\
             elo_rpc_failures_total{{kind=\"timeout\"}} {timeout}\n\
             elo_rpc_failures_total{{kind=\"busy\"}} {busy}\n"
        )
    }

    fn rpc_denials(
        allowip: u8,
        allowip_dropped: u8,
        whitelist: u8,
        whitelist_default: u8,
        auth: u8,
    ) -> String {
        format!(
            "elo_rpc_denials_total{{reason=\"allowip\"}} {allowip}\n\
             elo_rpc_denials_total{{reason=\"allowip_dropped\"}} {allowip_dropped}\n\
             elo_rpc_denials_total{{reason=\"whitelist\"}} {whitelist}\n\
             elo_rpc_denials_total{{reason=\"whitelist_default\"}} {whitelist_default}\n\
             elo_rpc_denials_total{{reason=\"auth\"}} {auth}\n"
        )
    }

    fn traffic(family: usize, counts: [u64; COMMAND_NAMES.len()]) -> String {
        let name = [
            "elo_peer_received_messages_total",
            "elo_peer_received_bytes_total",
            "elo_peer_sent_messages_total",
            "elo_peer_sent_bytes_total",
        ][family];
        let mut traffic = String::from(EXPECTED_TRAFFIC_HEADS[family]);
        for (command, count) in COMMAND_NAMES.into_iter().zip(counts) {
            traffic.push_str(&format!("{name}{{command=\"{command}\"}} {count}\n"));
        }
        traffic
    }

    fn message_type(name: &str) -> crate::protocol::MessageType {
        let mut bytes = [0; crate::protocol::MESSAGE_TYPE_SIZE];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        crate::protocol::MessageType::new(bytes).unwrap()
    }

    fn states(dial: u8, sync: u8, synced: u8, wait: u8) -> String {
        format!(
            "elo_peer_state{{state=\"dial\"}} {dial}\nelo_peer_state{{state=\"sync\"}} {sync}\n\
             elo_peer_state{{state=\"synced\"}} {synced}\nelo_peer_state{{state=\"wait\"}} {wait}\n"
        )
    }

    #[test]
    fn text_has_the_zmq_subscribers_and_messages_of_each_topic() {
        let metrics = metrics();
        metrics.set_zmq_connections(5);
        metrics.set_zmq_subscribers(crate::zmq::Topic::RawBlock, 3);
        metrics.set_zmq_subscribers(crate::zmq::Topic::HashBlock, 4);
        metrics.set_zmq_subscribers(crate::zmq::Topic::HashBlock, 2);
        metrics.set_zmq_subscribers(crate::zmq::Topic::RawTx, 1);
        metrics.set_zmq_subscribers(crate::zmq::Topic::HashTx, 5);
        metrics.set_zmq_subscribers(crate::zmq::Topic::Sequence, 4);
        metrics.zmq_message_sent(crate::zmq::Topic::RawBlock);
        metrics.zmq_message_sent(crate::zmq::Topic::RawBlock);
        metrics.zmq_message_sent(crate::zmq::Topic::RawTx);
        metrics.zmq_message_sent(crate::zmq::Topic::Sequence);
        metrics.zmq_messages_dropped(crate::zmq::Topic::HashBlock, 5);
        metrics.zmq_messages_dropped(crate::zmq::Topic::HashBlock, 1);
        metrics.zmq_messages_dropped(crate::zmq::Topic::HashTx, 7);
        metrics.zmq_messages_dropped(crate::zmq::Topic::Sequence, 3);
        metrics.zmq_failed(crate::zmq::Failure::Accept);
        metrics.zmq_failed(crate::zmq::Failure::Io);
        metrics.zmq_failed(crate::zmq::Failure::Io);
        metrics.zmq_failed(crate::zmq::Failure::Timeout);
        metrics.zmq_failed(crate::zmq::Failure::Timeout);
        metrics.zmq_failed(crate::zmq::Failure::Timeout);
        let text = metrics.text();
        for line in [
            "elo_zmq_connections 5\n",
            "elo_zmq_subscribers{topic=\"rawblock\"} 3\n",
            "elo_zmq_subscribers{topic=\"hashblock\"} 2\n",
            "elo_zmq_subscribers{topic=\"rawtx\"} 1\n",
            "elo_zmq_subscribers{topic=\"hashtx\"} 5\n",
            "elo_zmq_subscribers{topic=\"sequence\"} 4\n",
            "elo_zmq_messages_sent_total{topic=\"rawblock\"} 2\n",
            "elo_zmq_messages_sent_total{topic=\"hashblock\"} 0\n",
            "elo_zmq_messages_sent_total{topic=\"rawtx\"} 1\n",
            "elo_zmq_messages_sent_total{topic=\"hashtx\"} 0\n",
            "elo_zmq_messages_sent_total{topic=\"sequence\"} 1\n",
            "elo_zmq_messages_dropped_total{topic=\"rawblock\"} 0\n",
            "elo_zmq_messages_dropped_total{topic=\"hashblock\"} 6\n",
            "elo_zmq_messages_dropped_total{topic=\"rawtx\"} 0\n",
            "elo_zmq_messages_dropped_total{topic=\"hashtx\"} 7\n",
            "elo_zmq_messages_dropped_total{topic=\"sequence\"} 3\n",
            "elo_zmq_failures_total{kind=\"accept\"} 1\n",
            "elo_zmq_failures_total{kind=\"io\"} 2\n",
            "elo_zmq_failures_total{kind=\"timeout\"} 3\n",
        ] {
            assert!(text.contains(line), "{line}");
        }
    }

    #[test]
    fn text_has_the_electrum_connections_and_failures_of_each_kind() {
        let metrics = metrics();
        metrics.set_electrum_connections(12);
        metrics.electrum_failed(crate::electrum::Failure::Accept);
        metrics.electrum_failed(crate::electrum::Failure::Io);
        metrics.electrum_failed(crate::electrum::Failure::Io);
        metrics.electrum_failed(crate::electrum::Failure::Timeout);
        metrics.electrum_failed(crate::electrum::Failure::Timeout);
        metrics.electrum_failed(crate::electrum::Failure::Timeout);
        metrics.electrum_failed(crate::electrum::Failure::Busy);
        metrics.electrum_failed(crate::electrum::Failure::Busy);
        metrics.electrum_failed(crate::electrum::Failure::Busy);
        metrics.electrum_failed(crate::electrum::Failure::Busy);
        for _ in 0..5 {
            metrics.electrum_failed(crate::electrum::Failure::IpLimit);
        }
        let text = metrics.text();
        assert!(text.len() <= super::BODY_LENGTH_MAX);
        for line in [
            "elo_electrum_connections 12\n",
            "elo_electrum_failures_total{kind=\"accept\"} 1\n",
            "elo_electrum_failures_total{kind=\"io\"} 2\n",
            "elo_electrum_failures_total{kind=\"timeout\"} 3\n",
            "elo_electrum_failures_total{kind=\"busy\"} 4\n",
            "elo_electrum_failures_total{kind=\"ip_limit\"} 5\n",
        ] {
            assert!(text.contains(line), "{line}");
        }
    }

    #[test]
    fn text_has_the_p2p_inbound_failures_of_each_kind() {
        let metrics = metrics();
        metrics.p2p_inbound_failed(crate::node::P2pInboundFailure::Accept);
        metrics.p2p_inbound_failed(crate::node::P2pInboundFailure::Banned);
        metrics.p2p_inbound_failed(crate::node::P2pInboundFailure::Banned);
        metrics.p2p_inbound_failed(crate::node::P2pInboundFailure::Handshake);
        metrics.p2p_inbound_failed(crate::node::P2pInboundFailure::Handshake);
        metrics.p2p_inbound_failed(crate::node::P2pInboundFailure::Handshake);
        let text = metrics.text();
        assert!(text.len() <= super::BODY_LENGTH_MAX);
        for line in [
            "elo_p2p_inbound_failures_total{kind=\"accept\"} 1\n",
            "elo_p2p_inbound_failures_total{kind=\"banned\"} 2\n",
            "elo_p2p_inbound_failures_total{kind=\"handshake\"} 3\n",
        ] {
            assert!(text.contains(line), "{line}");
        }
    }

    #[test]
    fn text_has_the_tip_of_the_chain_the_dial_and_no_reconnect_at_start() {
        let expected = format!(
            "{EXPECTED_START}{}{EXPECTED_END}elo_reconnects_total 0\n{EXPECTED_PEER_POOL}{}{}{}{}{EXPECTED_ADDRESSES}{EXPECTED_RPC_FAILURES_HEAD}{}{EXPECTED_RPC_DENIALS_HEAD}{}{EXPECTED_ZMQ_ZERO}{EXPECTED_ELECTRUM_ZERO}{EXPECTED_P2P_INBOUND_ZERO}{EXPECTED_FAILURES_HEAD}{}",
            states(1, 0, 0, 0),
            traffic(0, [0; COMMAND_NAMES.len()]),
            traffic(1, [0; COMMAND_NAMES.len()]),
            traffic(2, [0; COMMAND_NAMES.len()]),
            traffic(3, [0; COMMAND_NAMES.len()]),
            rpc_failures(0, 0, 0, 0),
            rpc_denials(0, 0, 0, 0, 0),
            failures(0, 0, 0, 0)
        );
        assert_eq!(metrics().text(), expected);
    }

    #[test]
    fn text_has_the_last_tip_the_last_state_and_each_reconnect() {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let metrics = super::Metrics::from_handle(&chain.handle);
        chain.set_height(3);
        metrics.progress(chain.progress());
        metrics.synced();
        for (state, reconnected, expected, reconnects) in [
            (super::PeerState::Wait, false, states(0, 0, 0, 1), 0),
            (super::PeerState::Dial, false, states(1, 0, 0, 0), 0),
            (super::PeerState::Wait, true, states(0, 0, 0, 1), 1),
            (super::PeerState::Sync, false, states(0, 1, 0, 0), 1),
            (super::PeerState::Synced, false, states(0, 0, 1, 0), 1),
            (super::PeerState::Synced, true, states(0, 0, 1, 0), 2),
            (super::PeerState::Wait, true, states(0, 0, 0, 1), 3),
        ] {
            metrics.set_peer_state(state);
            if reconnected {
                metrics.record_reconnect();
            }
            let text = metrics.text();
            assert!(text.contains("elo_header_tip_height 3\n"), "{text}");
            assert!(text.contains("elo_header_tip_work 8\n"), "{text}");
            assert!(text.contains(&expected), "{state:?}: {text}");
            let reconnects_line = format!("elo_reconnects_total {reconnects}\n");
            assert!(text.contains(&reconnects_line), "{state:?}: {text}");
        }
    }

    #[test]
    fn text_has_the_height_of_the_chain_and_of_each_download_of_the_last_progress_apart_from_the_tip()
     {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let metrics = super::Metrics::from_handle(&chain.handle);
        for (
            chain_height,
            low_work_download,
            expected_presync_height,
            expected_redownload_height,
            (expected_presync, expected_redownload),
        ) in [
            (0, presync(2_000), 2_000, 0, (1, 0)),
            (0, redownload(0), 0, 0, (0, 1)),
            (983, redownload(8_000), 0, 8_000, (0, 1)),
            (12, None, 0, 0, (0, 0)),
            (5, presync(2_050), 2_050, 0, (1, 0)),
            (5, redownload(2_050), 0, 2_050, (0, 1)),
            (7, None, 0, 0, (0, 0)),
        ] {
            chain.set_height(chain_height);
            metrics.progress(chain.progress_with(low_work_download));
            let text = metrics.text();
            for line in [
                String::from("elo_header_tip_height 0\n"),
                format!("elo_header_chain_height {chain_height}\n"),
                format!("elo_header_presync_height {expected_presync_height}\n"),
                format!("elo_header_redownload_height {expected_redownload_height}\n"),
                format!(
                    "elo_header_low_work_download{{download=\"presync\"}} {expected_presync}\n"
                ),
                format!(
                    "elo_header_low_work_download{{download=\"redownload\"}} {expected_redownload}\n"
                ),
            ] {
                assert!(text.contains(&line), "{line}: {text}");
            }
        }
    }

    #[test]
    fn a_submitted_branch_moves_the_tips_and_adds_its_blocks() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let metrics = super::Metrics::from_handle(&chain.handle);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let ours = regtest_block(1, genesis, 1, 1);
        let first = regtest_block(1, genesis, 2, 1);
        let second = regtest_block(2, first.header, 2, 1);
        let submit = |block: &crate::block::Block| {
            chain
                .block_on(
                    chain
                        .handle
                        .submit_block(crate::mining::encode_block(block), crate::fixtures::CLOCK),
                )
                .unwrap()
        };
        let progress =
            || crate::net_processing::Progress::from_snapshot(chain.handle.snapshot(), None);
        assert_eq!(submit(&ours).unwrap().connected.len(), 1);
        metrics.submitted(progress(), 1);
        assert!(submit(&first).is_err());
        let accepted = submit(&second).unwrap();
        assert_eq!(
            (accepted.fork_height, accepted.connected.len()),
            (Some(0), 2)
        );
        metrics.submitted(progress(), 2);
        let text = metrics.render_for_test();
        for line in [
            "elo_header_tip_height 2\n",
            "elo_header_chain_height 2\n",
            "elo_block_height 2\n",
            "elo_blocks_connected_total 3\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
    }

    #[test]
    fn text_has_the_connected_block_height_the_connected_blocks_count_and_the_utxo_coins() {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let metrics = super::Metrics::from_handle(&chain.handle);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let branch_a = [
            regtest_block(1, genesis, 1, 2),
            regtest_block(2, regtest_block(1, genesis, 1, 2).header, 1, 2),
            regtest_block(
                3,
                regtest_block(2, regtest_block(1, genesis, 1, 2).header, 1, 2).header,
                1,
                1,
            ),
        ];
        let headers_a: Vec<_> = branch_a.iter().map(|block| block.header).collect();
        chain.extend(&headers_a);
        metrics.progress(chain.progress());

        let mut branch_b = Vec::new();
        let mut prev = branch_a[1].header;
        for height in 3..=3 + crate::net_processing::BLOCKS_WINDOW_MAX {
            let outputs_count = if height == 3 { 2 } else { 1 };
            let block = regtest_block(height, prev, 2, outputs_count);
            prev = block.header;
            branch_b.push(block);
        }
        let headers_b: Vec<_> = branch_b.iter().map(|block| block.header).collect();

        let assert_block_metrics =
            |metrics: &super::Metrics, height: usize, connected: usize, coins: usize| {
                let text = metrics.text();
                for line in [
                    format!("elo_block_height {height}\n"),
                    format!("elo_blocks_connected_total {connected}\n"),
                    format!("elo_utxo_coins {coins}\n"),
                ] {
                    assert!(text.contains(&line), "{line}: {text}");
                }
            };

        chain.connect_range(1, &branch_a[..1]);
        metrics.progress(chain.progress());
        assert_block_metrics(&metrics, 1, 1, 2);

        chain.connect_range(2, &branch_a[1..3]);
        metrics.progress(chain.progress());
        assert_block_metrics(&metrics, 3, 3, 5);

        let reorged = chain.extend_on_locator(
            &headers_b,
            crate::pow::chain_work_min(crate::chainparams::Network::Regtest),
        );
        assert_eq!(
            reorged,
            Ok(Some(crate::chain::Extended::Reorged {
                full: false,
                fork_height: 2,
            }))
        );
        metrics.progress(chain.progress());
        assert_block_metrics(&metrics, 2, 3, 4);

        chain.connect_range(3, &branch_b[..1]);
        metrics.progress(chain.progress());
        assert_block_metrics(&metrics, 3, 4, 6);

        chain.connect_range(4, &branch_b[1..]);
        metrics.progress(chain.progress());
        assert_block_metrics(
            &metrics,
            3 + crate::net_processing::BLOCKS_WINDOW_MAX,
            4 + crate::net_processing::BLOCKS_WINDOW_MAX,
            6 + crate::net_processing::BLOCKS_WINDOW_MAX,
        );
    }

    #[test]
    fn text_has_each_message_and_its_bytes_with_the_header_by_its_command_and_other_for_an_unknown_one()
     {
        let metrics = metrics();
        let none = [0; COMMAND_NAMES.len()];
        for (step, received, expected) in [
            (
                (crate::protocol::VERSION, 126),
                true,
                [
                    [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                    [
                        126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                    none,
                    none,
                ],
            ),
            (
                (crate::protocol::SENDCMPCT, 33),
                true,
                [
                    [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                    [
                        126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                    none,
                    none,
                ],
            ),
            (
                (message_type("filterload"), 33),
                true,
                [
                    [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ],
                    [
                        126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33,
                    ],
                    none,
                    none,
                ],
            ),
            (
                (message_type("filteradd"), 32),
                true,
                [
                    [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                    ],
                    [
                        126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 65,
                    ],
                    none,
                    none,
                ],
            ),
            (
                (crate::protocol::INV, 61),
                true,
                [
                    [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                    ],
                    [
                        126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 65,
                    ],
                    none,
                    none,
                ],
            ),
            (
                (crate::protocol::VERSION, 24),
                false,
                [
                    [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                    ],
                    [
                        126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 65,
                    ],
                    [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                    [
                        24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                ],
            ),
            (
                (crate::protocol::GETHEADERS, 1053),
                false,
                [
                    [
                        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                    ],
                    [
                        126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 65,
                    ],
                    [
                        1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                    [
                        24, 0, 0, 0, 1053, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                ],
            ),
            (
                (crate::protocol::VERSION, 126),
                true,
                [
                    [
                        2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                    ],
                    [
                        252, 0, 0, 0, 0, 0, 0, 0, 0, 0, 61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 65,
                    ],
                    [
                        1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                    [
                        24, 0, 0, 0, 1053, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ],
                ],
            ),
        ] {
            let (msg_type, wire_length) = step;
            if received {
                metrics.received(msg_type, wire_length);
            } else {
                metrics.sent(msg_type, wire_length);
            }
            let text = metrics.text();
            let expected: String = (0..4)
                .map(|family| traffic(family, expected[family]))
                .collect();
            assert!(text.contains(&expected), "{msg_type:?}: {text}");
        }
    }

    #[test]
    fn text_has_each_failure_of_its_kind() {
        let metrics = metrics();
        for (failure, expected) in [
            (crate::http::Failure::Timeout, failures(0, 0, 1, 0)),
            (crate::http::Failure::Io, failures(0, 1, 1, 0)),
            (crate::http::Failure::Evicted, failures(0, 1, 1, 1)),
            (crate::http::Failure::Accept, failures(1, 1, 1, 1)),
            (crate::http::Failure::Timeout, failures(1, 1, 2, 1)),
        ] {
            metrics.failed(failure);
            let text = metrics.text();
            assert!(text.ends_with(&expected), "{failure:?}: {text}");
        }
    }

    #[test]
    #[should_panic(expected = "tip.work() >= self.tip.get().work()")]
    fn synced_tip_with_less_work_than_the_last_is_a_bug() {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let metrics = super::Metrics::from_handle(&chain.handle);
        chain.set_height(1);
        metrics.progress(chain.progress());
        metrics.synced();
        chain.set_height(0);
        metrics.progress(chain.progress());
        metrics.synced();
    }

    #[test]
    fn metrics_progress_and_synced_allow_explicit_invalidation_and_equal_work_precious_reorg() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let block_1 = regtest_block(1, genesis, 1, 2);
        let block_2 = regtest_block(2, block_1.header, 2, 1);
        let block_2_alt = regtest_block(2, block_1.header, 3, 1);
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        chain.extend(&[block_1.header, block_2.header]);
        chain.connect_range(1, &[block_1.clone(), block_2.clone()]);
        let metrics = super::Metrics::from_handle(&chain.handle);
        metrics.progress(chain.progress());
        metrics.synced();

        let fork_height = runtime
            .block_on(chain.handle.invalidate_block(block_2.header.hash()))
            .unwrap()
            .unwrap();
        assert_eq!(fork_height, Some(1));
        metrics.progress(chain.progress());
        metrics.synced();

        chain.extend(&[block_2_alt.header]);
        metrics.progress(chain.progress());
        chain.connect_range(2, &[block_2_alt]);
        metrics.progress(chain.progress());
        metrics.synced();

        runtime
            .block_on(chain.handle.reconsider_block(block_2.header.hash()))
            .unwrap()
            .unwrap();
        runtime
            .block_on(chain.handle.precious_block(block_2.header.hash()))
            .unwrap();
        let work_min = crate::pow::chain_work_min(network);
        chain
            .extend_on_locator(&[block_2.header], work_min)
            .unwrap();
        assert_eq!(chain.handle.snapshot().block_count(), 1);
        assert_eq!(chain.handle.snapshot().tip().hash(), block_2.header.hash());
        metrics.progress(chain.progress());
        metrics.synced();
    }

    #[test]
    fn metrics_new_on_a_chain_with_connected_blocks_reflects_its_blocks_and_coins() {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let block_1 = regtest_block(1, genesis, 1, 2);
        chain.extend(&[block_1.header]);
        chain.connect_range(1, &[block_1]);
        let metrics = super::Metrics::from_handle(&chain.handle);
        let text = metrics.text();
        for line in [
            "elo_block_height 1\n",
            "elo_blocks_connected_total 1\n",
            "elo_utxo_coins 2\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
    }

    #[test]
    #[should_panic(expected = "left: ChainId(")]
    fn progress_with_a_different_chain_is_a_bug() {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let metrics = super::Metrics::from_handle(&chain.handle);
        let mainnet_chain = crate::chain_owner::test_support::TestChain::from_chain(
            crate::chain::Chain::new(crate::chainparams::Network::Mainnet),
        );
        metrics.progress(mainnet_chain.progress());
    }

    #[test]
    fn progress_with_skipped_or_inconsistent_block_transitions_is_a_bug() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);

        let over_window_chain = crate::chain_owner::test_support::TestChain::at(0);
        let mut over_window_blocks = Vec::new();
        let mut prev = genesis;
        for height in 1..=crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW + 1 {
            let block = regtest_block(height, prev, 1, 1);
            prev = block.header;
            over_window_blocks.push(block);
        }
        let over_window_headers: Vec<_> = over_window_blocks
            .iter()
            .map(|block| block.header)
            .collect();
        over_window_chain.extend(&over_window_headers);
        let over_window_metrics = super::Metrics::from_handle(&over_window_chain.handle);
        over_window_chain.connect_range(1, &over_window_blocks);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                over_window_metrics.progress(over_window_chain.progress());
            }))
            .is_err()
        );

        let tip_drift_chain = crate::chain_owner::test_support::TestChain::at(0);
        let tip_drift_metrics = super::Metrics::from_handle(&tip_drift_chain.handle);
        let block_1 = regtest_block(1, genesis, 1, 1);
        tip_drift_chain.extend(&[block_1.header]);
        tip_drift_chain.connect_range(1, std::slice::from_ref(&block_1));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tip_drift_metrics.progress(tip_drift_chain.progress());
            }))
            .is_err()
        );

        let download_drift_chain = crate::chain_owner::test_support::TestChain::at(0);
        download_drift_chain.extend(&[block_1.header]);
        let download_drift_metrics = super::Metrics::from_handle(&download_drift_chain.handle);
        download_drift_chain.connect_range(1, std::slice::from_ref(&block_1));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                download_drift_metrics.progress(download_drift_chain.progress_with(presync(2_000)));
            }))
            .is_err()
        );

        let missed_reorg_same_height_chain = crate::chain_owner::test_support::TestChain::at(0);
        missed_reorg_same_height_chain.extend(&[block_1.header]);
        let missed_reorg_same_height_metrics =
            super::Metrics::from_handle(&missed_reorg_same_height_chain.handle);
        missed_reorg_same_height_chain.connect_range(1, std::slice::from_ref(&block_1));
        missed_reorg_same_height_metrics.progress(missed_reorg_same_height_chain.progress());
        let alt_1 = regtest_block(1, genesis, 2, 1);
        let alt_2 = regtest_block(2, alt_1.header, 2, 1);
        missed_reorg_same_height_chain
            .extend_on_locator(&[alt_1.header, alt_2.header], work_min)
            .unwrap();
        missed_reorg_same_height_chain.connect_range(1, std::slice::from_ref(&alt_1));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                missed_reorg_same_height_metrics
                    .progress(missed_reorg_same_height_chain.progress());
            }))
            .is_err()
        );

        let missed_reorg_higher_chain = crate::chain_owner::test_support::TestChain::at(0);
        missed_reorg_higher_chain.extend(&[block_1.header]);
        let missed_reorg_higher_metrics =
            super::Metrics::from_handle(&missed_reorg_higher_chain.handle);
        missed_reorg_higher_chain.connect_range(1, std::slice::from_ref(&block_1));
        missed_reorg_higher_metrics.progress(missed_reorg_higher_chain.progress());
        missed_reorg_higher_chain
            .extend_on_locator(&[alt_1.header, alt_2.header], work_min)
            .unwrap();
        missed_reorg_higher_chain.connect_range(1, &[alt_1, alt_2]);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                missed_reorg_higher_metrics.progress(missed_reorg_higher_chain.progress());
            }))
            .is_err()
        );

        let missed_reorg_lower_chain = crate::chain_owner::test_support::TestChain::at(0);
        let block_2 = regtest_block(2, block_1.header, 1, 1);
        let block_3 = regtest_block(3, block_2.header, 1, 1);
        missed_reorg_lower_chain.extend(&[block_1.header, block_2.header, block_3.header]);
        let missed_reorg_lower_metrics =
            super::Metrics::from_handle(&missed_reorg_lower_chain.handle);
        missed_reorg_lower_chain.connect_range(1, &[block_1.clone(), block_2, block_3]);
        missed_reorg_lower_metrics.progress(missed_reorg_lower_chain.progress());
        let fork_2 = regtest_block(2, block_1.header, 3, 1);
        let fork_3 = regtest_block(3, fork_2.header, 3, 1);
        let fork_4 = regtest_block(4, fork_3.header, 3, 1);
        missed_reorg_lower_chain
            .extend_on_locator(&[fork_2.header, fork_3.header, fork_4.header], work_min)
            .unwrap();
        missed_reorg_lower_chain.connect_range(2, &[fork_2]);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                missed_reorg_lower_metrics.progress(missed_reorg_lower_chain.progress());
            }))
            .is_err()
        );
    }

    #[test]
    fn answer_is_the_text_for_a_get_of_the_path_only() {
        let metrics = metrics();
        let request = |method, target| crate::http::Request {
            method,
            target,
            authorization: None,
            body: &[],
        };
        for (request, expected) in [
            (
                request("GET", "/metrics"),
                crate::http::Response::Ok {
                    content_type: "text/plain; version=0.0.4; charset=utf-8",
                    body: metrics.text(),
                },
            ),
            (
                request("HEAD", "/metrics"),
                crate::http::Response::MethodNotAllowed { allow: "GET" },
            ),
            (request("GET", "/"), crate::http::Response::NotFound),
            (request("GET", "/metrics/"), crate::http::Response::NotFound),
            (
                request("GET", "/metrics?a=b"),
                crate::http::Response::NotFound,
            ),
            (request("POST", "/"), crate::http::Response::NotFound),
        ] {
            assert_eq!(metrics.answer(request), expected, "{request:?}");
        }
    }

    #[test]
    fn longest_text_of_each_value_has_its_maximum_length() {
        use super::Value;
        assert_eq!(u64::MAX.to_string().len(), u64::LENGTH_MAX);
        assert!(usize::MAX.to_string().len() <= usize::LENGTH_MAX);
        assert_eq!(u8::MAX.to_string().len(), u8::LENGTH_MAX);
    }

    #[test]
    fn text_whose_values_can_grow_past_the_maximum_is_a_bug() {
        let text = |samples| {
            let mut text = super::Text::new();
            let mut family = text.family(super::Definition::gauge(
                "elo_a",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ));
            for _ in 0..samples {
                family.sample(0_u64);
            }
            text.end()
        };
        assert_eq!(text(2_425).len() + 2_425 * 19, super::BODY_LENGTH_MAX);
        let ended = std::panic::catch_unwind(|| text(2_426));
        assert!(ended.is_err());
    }

    #[test]
    fn label_of_other_bytes_or_a_label_value_with_a_quote_a_backslash_or_a_newline_is_a_bug() {
        for (label, label_value) in [
            ("b", "a\"b"),
            ("b", "a\\b"),
            ("b", "a\nb"),
            ("", "c"),
            ("B", "c"),
            ("2b", "c"),
            ("b-c", "c"),
        ] {
            let sampled = std::panic::catch_unwind(|| {
                let mut text = super::Text::new();
                text.family(super::Definition::gauge("elo_a", "A."))
                    .sample_labelled(label, label_value, 0_u8);
            });
            assert!(sampled.is_err(), "{label:?} {label_value:?}");
        }
        let mut text = super::Text::new();
        text.family(super::Definition::gauge("elo_a", "A."))
            .sample_labelled("b2", "c_d", 0_u8);
        assert_eq!(
            text.end(),
            "# HELP elo_a A.\n# TYPE elo_a gauge\nelo_a{b2=\"c_d\"} 0\n"
        );
    }

    #[test]
    fn counter_name_ends_with_total_and_a_gauge_name_does_not() {
        for (name, define) in [
            ("elo_a", super::Definition::counter as fn(_, _) -> _),
            ("elo_", super::Definition::counter),
            ("elo_a_total", super::Definition::gauge),
        ] {
            let defined = std::panic::catch_unwind(|| define(name, "A."));
            assert!(defined.is_err(), "{name}");
        }
        let mut text = super::Text::new();
        text.family(super::Definition::counter("elo_a_total", "A."))
            .sample(0_u8);
        assert_eq!(
            text.end(),
            "# HELP elo_a_total A.\n# TYPE elo_a_total counter\nelo_a_total 0\n"
        );
    }

    #[test]
    fn definition_of_a_name_out_of_elo_or_of_other_bytes_or_of_a_help_with_a_backslash_or_a_newline_is_a_bug()
     {
        for (name, help) in [
            ("elo", "A."),
            ("eloa", "A."),
            ("ole_a", "A."),
            ("elo_A", "A."),
            ("elo_a-b", "A."),
            ("elo_a", "A\\."),
            ("elo_a", "A\n."),
        ] {
            let defined = std::panic::catch_unwind(|| super::Definition::gauge(name, help));
            assert!(defined.is_err(), "{name:?} {help:?}");
        }
        let defined = super::Definition::gauge("elo_a_b", "A b.");
        let mut text = super::Text::new();
        text.family(defined).sample(0_u8);
        assert_eq!(
            text.end(),
            "# HELP elo_a_b A b.\n# TYPE elo_a_b gauge\nelo_a_b 0\n"
        );
    }

    #[test]
    fn utxo_forest_metrics_track_nursery_flushes_and_compaction() {
        let network = crate::chainparams::Network::Regtest;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let chain = crate::chain_owner::test_support::TestChain::from_chain(
            crate::chain::Chain::open_with_storage_and_nursery_bytes(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
                std::num::NonZeroUsize::new(256).unwrap(),
            )
            .unwrap(),
        );
        let metrics = super::Metrics::from_handle(&chain.handle);
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=20usize {
            let block = regtest_block(height, prev, 1, 2);
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        chain.extend(&headers);
        metrics.progress(chain.progress());
        let mut saw_nonzero_nursery = false;
        for (index, block) in blocks.iter().enumerate() {
            let height = index + 1;
            chain.connect_range(height, std::slice::from_ref(block));
            metrics.progress(chain.progress());
            let current = chain.forest_metrics();
            if current.nursery_bytes > 0 {
                let mid_text = metrics.text();
                assert!(
                    mid_text.contains(&format!(
                        "elo_utxo_nursery_bytes {}\n",
                        current.nursery_bytes
                    )),
                    "{mid_text}"
                );
                saw_nonzero_nursery = true;
            }
        }
        assert!(saw_nonzero_nursery);
        chain.flush();
        metrics.progress(chain.progress());

        let forest = chain.forest_metrics();
        assert_eq!(forest.nursery_bytes, 0);
        assert!(forest.counters.flushes_total >= 4);
        assert!(forest.counters.flush_bytes_total > 0);
        assert!(forest.counters.compaction_bytes_total > 0);
        let text = metrics.text();
        assert!(
            text.contains(&format!(
                "elo_utxo_nursery_bytes {}\n",
                forest.nursery_bytes
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "elo_utxo_flushes_total {}\n",
                forest.counters.flushes_total
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "elo_utxo_flush_bytes_total {}\n",
                forest.counters.flush_bytes_total
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "elo_utxo_compaction_bytes_total {}\n",
                forest.counters.compaction_bytes_total
            )),
            "{text}"
        );
    }

    #[test]
    fn blocks_in_flight_and_peer_stall_seconds_update_and_reset_on_progress() {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let metrics = super::Metrics::from_handle(&chain.handle);
        let recorded_at = std::time::Instant::now();
        let stall = crate::net_processing::TrackedStall::new(
            crate::net_processing::StallWarning::new(
                crate::net_processing::StallKind::Block,
                std::time::Duration::from_secs(135),
            ),
            recorded_at,
        );
        metrics.progress(chain.progress_with_peer(None, 7, Some(stall)));
        let text = metrics.text_at(recorded_at, 0);
        assert!(text.contains("elo_blocks_in_flight 7\n"), "{text}");
        assert!(text.contains("elo_peer_stall_seconds 135\n"), "{text}");
        assert!(text.len() <= super::BODY_LENGTH_MAX);

        let later = metrics.text_at(recorded_at + std::time::Duration::from_secs(40), 0);
        assert!(later.contains("elo_peer_stall_seconds 175\n"), "{later}");
        assert!(later.len() <= super::BODY_LENGTH_MAX);

        metrics.progress(chain.progress());
        let reset = metrics.text_at(recorded_at + std::time::Duration::from_secs(40), 0);
        assert!(reset.contains("elo_blocks_in_flight 0\n"), "{reset}");
        assert!(reset.contains("elo_peer_stall_seconds 0\n"), "{reset}");
    }

    #[test]
    fn utreexo_blocks_waiting_proof_gauge_updates_and_resets() {
        let metrics = metrics();
        assert!(
            metrics
                .text()
                .contains("elo_utreexo_blocks_waiting_proof 0\n")
        );
        metrics.set_utreexo_blocks_waiting_proof(7);
        assert!(
            metrics
                .text()
                .contains("elo_utreexo_blocks_waiting_proof 7\n")
        );
        metrics.set_utreexo_blocks_waiting_proof(0);
        assert!(
            metrics
                .text()
                .contains("elo_utreexo_blocks_waiting_proof 0\n")
        );
    }

    #[test]
    fn peer_transport_updates_and_resets_to_none() {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let metrics = super::Metrics::from_handle(&chain.handle);
        assert!(metrics.text().contains(
            "elo_peer_transport{version=\"none\"} 1\n\
                 elo_peer_transport{version=\"v1\"} 0\n\
                 elo_peer_transport{version=\"v2\"} 0\n"
        ));
        metrics.set_peer_transport(Some(super::PeerTransport::V2));
        assert!(metrics.text().contains(
            "elo_peer_transport{version=\"none\"} 0\n\
                 elo_peer_transport{version=\"v1\"} 0\n\
                 elo_peer_transport{version=\"v2\"} 1\n"
        ));
        metrics.record_v2_fallback();
        metrics.set_peer_transport(Some(super::PeerTransport::V1));
        let text = metrics.text();
        assert!(
            text.contains(
                "elo_peer_transport{version=\"none\"} 0\n\
                 elo_peer_transport{version=\"v1\"} 1\n\
                 elo_peer_transport{version=\"v2\"} 0\n"
            ),
            "{text}"
        );
        assert!(text.contains("elo_peer_v2_fallbacks_total 1\n"), "{text}");
        metrics.set_peer_transport(None);
        let reset = metrics.text();
        assert!(
            reset.contains(
                "elo_peer_transport{version=\"none\"} 1\n\
                 elo_peer_transport{version=\"v1\"} 0\n\
                 elo_peer_transport{version=\"v2\"} 0\n"
            ),
            "{reset}"
        );
        assert!(reset.contains("elo_peer_v2_fallbacks_total 1\n"), "{reset}");
    }

    #[test]
    fn mempool_metrics_follow_the_last_stats_and_the_clock() {
        let mut min_fee = crate::mempool::MinFee::ZERO;
        min_fee.raise(5_000, 0);
        min_fee.block_connected(crate::mempool::HalfLife::Hours12, 1_000);
        let mut rejects = crate::mempool_accept::Rejects::NONE;
        for reject in [
            crate::mempool_accept::Reject::Rule(crate::mempool_accept::Rule::MissingInputs),
            crate::mempool_accept::Reject::Rule(crate::mempool_accept::Rule::MissingInputs),
            crate::mempool_accept::Reject::Rule(crate::mempool_accept::Rule::MempoolFull),
            crate::mempool_accept::Reject::PolicyScript(crate::script::ScriptError::MinimalData),
            crate::mempool_accept::Reject::ConsensusScript(crate::script::ScriptError::OpReturn),
            crate::mempool_accept::Reject::ConsensusScript(crate::script::ScriptError::EvalFalse),
            crate::mempool_accept::Reject::ConsensusScript(crate::script::ScriptError::EvalFalse),
        ] {
            rejects.count(reject);
        }
        let (sender, receiver) = tokio::sync::watch::channel(crate::mempool::Stats::EMPTY);
        let mut metrics = metrics();
        metrics.mempool = receiver;
        sender.send_replace(crate::mempool::Stats {
            transactions: 3,
            bytes: 4_096,
            min_fee,
            evictions: crate::mempool::Evictions {
                size: 5,
                expiry: 6,
                replaced: 7,
                conflict: 9,
                reorg: 10,
                fault: 11,
            },
            accepts: 8,
            rejects,
            errors: crate::mempool::Errors { sync: 2, accept: 4 },
            updates: 0,
        });
        metrics.record_tx_relay_lagged_announcements(17);
        let now = std::time::Instant::now();
        let text = metrics.text_at(now, 1_000);
        for sample in [
            "elo_mempool_transactions 3\n",
            "elo_mempool_bytes 4096\n",
            "elo_mempool_min_fee_rate 5000\n",
            "elo_mempool_evictions_total{cause=\"size\"} 5\n",
            "elo_mempool_evictions_total{cause=\"expiry\"} 6\n",
            "elo_mempool_evictions_total{cause=\"replaced\"} 7\n",
            "elo_mempool_evictions_total{cause=\"conflict\"} 9\n",
            "elo_mempool_evictions_total{cause=\"reorg\"} 10\n",
            "elo_mempool_evictions_total{cause=\"fault\"} 11\n",
            "elo_mempool_accepts_total 8\n",
            "elo_mempool_rejects_total{reason=\"bad-txns-inputs-missingorspent\"} 2\n",
            "elo_mempool_rejects_total{reason=\"mempool full\"} 1\n",
            "elo_mempool_rejects_total{reason=\"mempool-script-verify-flag-failed\"} 1\n",
            "elo_mempool_rejects_total{reason=\"block-script-verify-flag-failed\"} 3\n",
            "elo_mempool_rejects_total{reason=\"too-large-cluster\"} 0\n",
            "elo_mempool_errors_total{source=\"sync\"} 2\n",
            "elo_mempool_errors_total{source=\"accept\"} 4\n",
            "elo_tx_relay_lagged_announcements_total 17\n",
        ] {
            assert!(text.contains(sample), "{sample} {text}");
        }
        let later = metrics.text_at(now, 44_200);
        assert!(later.contains("elo_mempool_min_fee_rate 2500\n"), "{later}");
    }

    #[test]
    fn a_reorg_counts_by_kind_and_the_counters_stay_at_their_maximum() {
        let metrics = metrics();
        let samples = |headers: u64, blocks: u64, disconnected: u64| {
            [
                format!("elo_blocks_disconnected_total {disconnected}\n"),
                format!(
                    "elo_chain_reorgs_total{{kind=\"headers\"}} {headers}\n\
                     elo_chain_reorgs_total{{kind=\"blocks\"}} {blocks}\n"
                ),
            ]
        };
        for (disconnected, expected) in [
            (0, samples(1, 0, 0)),
            (1, samples(1, 1, 1)),
            (0, samples(2, 1, 1)),
            (6, samples(2, 2, 7)),
        ] {
            metrics.record_reorg(disconnected);
            metrics.record_reconnect();
            let text = metrics.text();
            for sample in expected {
                assert!(text.contains(&sample), "{sample}: {text}");
            }
        }
        for counter in [
            &metrics.header_reorgs,
            &metrics.block_reorgs,
            &metrics.blocks_disconnected,
        ] {
            counter.set(u64::MAX);
        }
        metrics.record_reorg(0);
        metrics.record_reorg(1);
        let text = metrics.text();
        for sample in samples(u64::MAX, u64::MAX, u64::MAX) {
            assert!(text.contains(&sample), "{sample}: {text}");
        }
    }

    #[test]
    fn rpc_failed_increments_each_failure_kind() {
        let metrics = metrics();
        metrics.rpc_failed(crate::rpc::Failure::Accept);
        metrics.rpc_failed(crate::rpc::Failure::Io);
        metrics.rpc_failed(crate::rpc::Failure::Io);
        metrics.rpc_failed(crate::rpc::Failure::Timeout);
        metrics.rpc_failed(crate::rpc::Failure::Timeout);
        metrics.rpc_failed(crate::rpc::Failure::Timeout);
        for _ in 0..4 {
            metrics.rpc_failed(crate::rpc::Failure::Busy);
        }
        let text = metrics.text();
        assert!(text.contains(&rpc_failures(1, 2, 3, 4)), "{text}");
    }

    #[test]
    fn rpc_denied_increments_each_denial_reason() {
        let metrics = metrics();
        metrics.rpc_denied(crate::rpc::DenialReason::AllowIp);
        metrics.rpc_denied(crate::rpc::DenialReason::AllowIpDropped);
        metrics.rpc_denied(crate::rpc::DenialReason::AllowIpDropped);
        metrics.rpc_denied(crate::rpc::DenialReason::Whitelist);
        metrics.rpc_denied(crate::rpc::DenialReason::Whitelist);
        metrics.rpc_denied(crate::rpc::DenialReason::Whitelist);
        for _ in 0..4 {
            metrics.rpc_denied(crate::rpc::DenialReason::WhitelistDefault);
        }
        for _ in 0..5 {
            metrics.rpc_denied(crate::rpc::DenialReason::Auth);
        }
        let text = metrics.text();
        assert!(text.contains(&rpc_denials(1, 2, 3, 4, 5)), "{text}");
        assert!(text.contains(&rpc_failures(0, 0, 0, 0)), "{text}");
    }

    #[test]
    fn multi_peer_pool_gauges_and_enforcement_counters_render_within_body_bound() {
        let metrics = metrics();
        metrics.set_peer_pool(super::PeerPoolSnapshot {
            slots: crate::peer_manager::SlotCounts {
                full_outbound: 6,
                block_relay_only: 2,
                manual: 1,
                inbound: 0,
            },
            outbound_asns: 7,
            discouraged: 3,
        });
        metrics.record_peer_connect(crate::peer_manager::PeerRole::OutboundFull);
        metrics.record_peer_connect(crate::peer_manager::PeerRole::BlockRelayOnly);
        metrics.record_peer_connect(crate::peer_manager::PeerRole::Feeler);
        metrics.record_peer_connect(crate::peer_manager::PeerRole::Manual);
        for cause in super::DisconnectCause::ALL {
            metrics.record_peer_disconnect(cause);
        }
        metrics.record_peer_misbehavior();
        let text = metrics.text();
        assert!(text.len() <= super::BODY_LENGTH_MAX);
        for expected in [
            "elo_peers_connected{role=\"outbound_full\"} 6\n",
            "elo_peers_connected{role=\"block_relay_only\"} 2\n",
            "elo_peers_connected{role=\"feeler\"} 0\n",
            "elo_peers_connected{role=\"manual\"} 1\n",
            "elo_peer_outbound_groups 8\n",
            "elo_peer_outbound_asns 7\n",
            "elo_peers_discouraged 3\n",
            "elo_peer_connects_total{role=\"outbound_full\"} 1\n",
            "elo_peer_connects_total{role=\"block_relay_only\"} 1\n",
            "elo_peer_connects_total{role=\"feeler\"} 1\n",
            "elo_peer_connects_total{role=\"manual\"} 1\n",
            "elo_peer_disconnects_total{cause=\"remote\"} 1\n",
            "elo_peer_disconnects_total{cause=\"io\"} 1\n",
            "elo_peer_disconnects_total{cause=\"protocol\"} 1\n",
            "elo_peer_disconnects_total{cause=\"misbehavior\"} 1\n",
            "elo_peer_disconnects_total{cause=\"block_stall\"} 1\n",
            "elo_peer_disconnects_total{cause=\"stale_tip_eviction\"} 1\n",
            "elo_peer_disconnects_total{cause=\"feeler_complete\"} 1\n",
            "elo_peer_disconnects_total{cause=\"policy\"} 1\n",
            "elo_peer_disconnects_total{cause=\"storage\"} 1\n",
            "elo_peer_misbehavior_total 2\n",
            "elo_peer_stale_tip_evictions_total 1\n",
            "elo_peer_block_stall_disconnects_total 1\n",
        ] {
            assert!(text.contains(expected), "missing {expected} in:\n{text}");
        }
    }

    #[test]
    fn index_metrics_default_to_disabled_and_zero() {
        let chain = crate::chain_owner::test_support::TestChain::at(0);
        let metrics = super::Metrics::from_handle(&chain.handle);
        let text = metrics.text();
        assert!(text.len() <= super::BODY_LENGTH_MAX);
        for expected in [
            "elo_index_enabled{name=\"blockfilter\"} 0\n",
            "elo_index_enabled{name=\"txpos\"} 0\n",
            "elo_index_enabled{name=\"txid\"} 0\n",
            "elo_index_height{name=\"blockfilter\"} 0\n",
            "elo_index_height{name=\"txpos\"} 0\n",
            "elo_index_height{name=\"txid\"} 0\n",
            "elo_index_lag_blocks{name=\"blockfilter\"} 0\n",
            "elo_index_lag_blocks{name=\"txpos\"} 0\n",
            "elo_index_lag_blocks{name=\"txid\"} 0\n",
        ] {
            assert!(text.contains(expected), "missing {expected} in:\n{text}");
        }
    }

    #[test]
    fn index_metrics_initialize_from_chain_and_track_lag_across_updates() {
        let regtest = crate::chainparams::Network::Regtest;
        let dir = std::env::temp_dir().join(format!(
            "elo-metrics-index-{}-{}",
            std::process::id(),
            crate::net::clock()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let now = crate::net::clock();
        let mut chain = crate::chain::Chain::open(
            regtest,
            &dir,
            now,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();

        let genesis = regtest.genesis();
        let mut prev = genesis;
        for height in 1..=2usize {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x00);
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
                merkle_root: *coinbase.txid().as_byte_array(),
                time: prev.time + 1,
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
            chain
                .extend(crate::fixtures::headers_batch(&[header]), now)
                .unwrap();
            let pos = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(&block, &mut raw);
            let checked = crate::block::CheckedBlock::decode_raw(pos, &raw).unwrap();
            chain.connect_blocks(&checked, &[]).unwrap();
            prev = header;
        }

        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);

        let only_filter = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: false,
            electrumindex: false,
        };
        let metrics = super::Metrics::from_handle_with_indexes(&chain.handle, only_filter);
        let initial = metrics.text();
        for expected in [
            "elo_index_enabled{name=\"blockfilter\"} 1\n",
            "elo_index_enabled{name=\"txpos\"} 0\n",
            "elo_index_enabled{name=\"txid\"} 0\n",
            "elo_index_enabled{name=\"electrum\"} 0\n",
            "elo_index_height{name=\"blockfilter\"} 0\n",
            "elo_index_lag_blocks{name=\"blockfilter\"} 2\n",
            "elo_index_lag_blocks{name=\"txpos\"} 0\n",
            "elo_index_lag_blocks{name=\"txid\"} 0\n",
            "elo_index_lag_blocks{name=\"electrum\"} 0\n",
        ] {
            assert!(
                initial.contains(expected),
                "missing {expected} in:\n{initial}"
            );
        }

        let runtime = test_runtime();
        runtime.block_on(async {
            let mut runner =
                crate::index::IndexRunner::open_handle(chain.handle.clone(), only_filter)
                    .await
                    .unwrap();
            runner.run_all_to_height(only_filter, 2).await;
        });

        let caught_up = metrics.text();
        assert!(
            caught_up.contains("elo_index_height{name=\"blockfilter\"} 2\n"),
            "{caught_up}"
        );
        assert!(
            caught_up.contains("elo_index_lag_blocks{name=\"blockfilter\"} 0\n"),
            "{caught_up}"
        );

        let all_enabled = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: true,
            electrumindex: true,
        };
        runtime.block_on(async {
            let mut runner =
                crate::index::IndexRunner::open_handle(chain.handle.clone(), all_enabled)
                    .await
                    .unwrap();
            runner.run_all_to_height(all_enabled, 2).await;
        });

        let reopened_metrics = super::Metrics::from_handle_with_indexes(&chain.handle, all_enabled);
        let synced = reopened_metrics.text();
        for expected in [
            "elo_index_enabled{name=\"blockfilter\"} 1\n",
            "elo_index_enabled{name=\"txpos\"} 1\n",
            "elo_index_enabled{name=\"txid\"} 1\n",
            "elo_index_enabled{name=\"electrum\"} 1\n",
            "elo_index_height{name=\"blockfilter\"} 2\n",
            "elo_index_height{name=\"txpos\"} 2\n",
            "elo_index_height{name=\"txid\"} 2\n",
            "elo_index_height{name=\"electrum\"} 2\n",
            "elo_index_lag_blocks{name=\"blockfilter\"} 0\n",
            "elo_index_lag_blocks{name=\"txpos\"} 0\n",
            "elo_index_lag_blocks{name=\"txid\"} 0\n",
            "elo_index_lag_blocks{name=\"electrum\"} 0\n",
        ] {
            assert!(
                synced.contains(expected),
                "missing {expected} in:\n{synced}"
            );
        }

        let only_tx = crate::index::IndexConfig {
            blockfilterindex: false,
            txindex: true,
            electrumindex: false,
        };
        for (config, filter_height, tx_height) in [(only_filter, 2, 0), (only_tx, 0, 2)] {
            let text = super::Metrics::from_handle_with_indexes(&chain.handle, config).text();
            for (name, height) in [
                ("blockfilter", filter_height),
                ("txpos", tx_height),
                ("txid", tx_height),
            ] {
                let expected = format!("elo_index_height{{name=\"{name}\"}} {height}\n");
                assert!(text.contains(&expected), "missing {expected} in:\n{text}");
            }
        }

        drop(chain);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_pool_accepts_full_inbound_capacity_up_to_peers_count_max() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let metrics = super::Metrics::from_handle(&chain.handle);
        metrics.set_peer_pool(super::PeerPoolSnapshot {
            slots: crate::peer_manager::SlotCounts {
                full_outbound: 8,
                block_relay_only: 2,
                manual: 8,
                inbound: crate::peer_manager::PEERS_COUNT_MAX - 18,
            },
            outbound_asns: 10,
            discouraged: 0,
        });
        let text = metrics.text();
        assert!(text.contains("elo_peers_connected{role=\"inbound\"} 117\n"));
    }

    #[test]
    fn storage_and_prune_gauges_reflect_unpruned_and_pruned_snapshots() {
        let memory_chain = crate::chain_owner::test_support::TestChain::at(0);
        let memory_metrics = super::Metrics::from_handle(&memory_chain.handle);
        let memory_text = memory_metrics.text();
        assert!(memory_text.len() <= super::BODY_LENGTH_MAX);
        assert!(
            memory_text.contains("elo_storage_size_bytes 0\n"),
            "{memory_text}"
        );
        assert!(
            memory_text.contains("elo_prune_height 0\n"),
            "{memory_text}"
        );

        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut prev = genesis;
        let total_blocks = crate::storage::PRUNE_KEEP_BLOCKS + 10;
        let mut blocks = Vec::with_capacity(total_blocks);
        for height in 1..=total_blocks {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x00);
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
                    value: 5_000_000_000_i64 >> (height / 150),
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: *coinbase.txid().as_byte_array(),
                time: prev.time + 1,
                bits: genesis.bits,
                nonce: 0,
            });
            prev = header;
            blocks.push(crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            });
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(prev.time) + 1_000;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            crate::chain::Chain::open_with_storage(regtest, Box::new(shared), clock).unwrap();
        chain.set_segment_sectors_max_for_test(1);
        chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        for (index, block) in blocks.iter().enumerate() {
            let height = std::num::NonZeroUsize::new(index + 1).unwrap();
            let pos = chain.block_position(height).unwrap();
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let checked = crate::block::CheckedBlock::decode_raw(pos, &raw).unwrap();
            chain.connect_blocks(&checked, &[]).unwrap();
        }
        chain.checkpoint_utxo_for_test().unwrap();
        chain.set_prune_mode_for_test(crate::chain::PruneMode::Manual);

        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let metrics = super::Metrics::from_handle(&chain.handle);

        let before_snapshot = chain.handle.snapshot();
        let size_before = before_snapshot.size_on_disk();
        assert!(size_before > 0);
        assert_eq!(before_snapshot.prune_state().prune_height(), 0);
        let before_text = metrics.text();
        assert!(before_text.len() <= super::BODY_LENGTH_MAX);
        assert!(
            before_text.contains(&format!("elo_storage_size_bytes {size_before}\n")),
            "{before_text}"
        );
        assert!(
            before_text.contains("elo_prune_height 0\n"),
            "{before_text}"
        );

        let pruned_height = chain
            .block_on(chain.handle.prune_blockchain(6))
            .unwrap()
            .unwrap();
        assert!(pruned_height > 0);

        let after_snapshot = chain.handle.snapshot();
        let size_after = after_snapshot.size_on_disk();
        assert!(size_after < size_before);
        assert_eq!(after_snapshot.prune_state().prune_height(), pruned_height);
        let after_text = metrics.text();
        assert!(after_text.len() <= super::BODY_LENGTH_MAX);
        assert!(
            after_text.contains(&format!("elo_storage_size_bytes {size_after}\n")),
            "{after_text}"
        );
        assert!(
            after_text.contains(&format!("elo_prune_height {pruned_height}\n")),
            "{after_text}"
        );
    }

    #[test]
    fn filter_serve_counters_start_at_zero_and_increment() {
        let metrics = metrics();
        let before = metrics.text();
        for expected in [
            "elo_filter_serve_errors_total{kind=\"corrupt\"} 0\n",
            "elo_filter_serve_errors_total{kind=\"io\"} 0\n",
            "elo_filter_serve_dropped_total 0\n",
        ] {
            assert!(before.contains(expected), "{expected}: {before}");
        }

        let filter_serve = metrics.filter_serve_counters();
        filter_serve.record_error(super::FilterServeErrorKind::Corrupt);
        filter_serve.record_error(super::FilterServeErrorKind::Corrupt);
        filter_serve.record_error(super::FilterServeErrorKind::Io);
        metrics.record_filter_serve_dropped();
        metrics.record_filter_serve_dropped();
        metrics.record_filter_serve_dropped();

        let after = metrics.text();
        assert!(after.len() <= super::BODY_LENGTH_MAX);
        for expected in [
            "elo_filter_serve_errors_total{kind=\"corrupt\"} 2\n",
            "elo_filter_serve_errors_total{kind=\"io\"} 1\n",
            "elo_filter_serve_dropped_total 3\n",
        ] {
            assert!(after.contains(expected), "{expected}: {after}");
        }
    }

    #[test]
    fn seconds_formatting_covers_zero_fractions_and_max() {
        assert_eq!(super::Seconds::from_nanos(0).to_string(), "0");
        assert_eq!(super::Seconds::from_nanos(1).to_string(), "0.000000001");
        assert_eq!(super::Seconds::from_nanos(1_000).to_string(), "0.000001");
        assert_eq!(super::Seconds::from_nanos(1_500_000_000).to_string(), "1.5");
        assert_eq!(super::Seconds::from_nanos(2_000_000_000).to_string(), "2");
        let max = super::Seconds::from_nanos(u64::MAX).to_string();
        assert_eq!(max, "18446744073.709551615");
        assert_eq!(max.len(), <super::Seconds as super::Value>::LENGTH_MAX);
    }

    #[test]
    fn utxo_storage_timing_and_lookup_counters_for_disk_and_memory_chains() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut prev = genesis;
        let mut blocks = Vec::new();
        let mut first_coinbase_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
        for height in 1..=102usize {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x01);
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
                vec![
                    crate::transaction::TxOut {
                        value: 5_000_000_000,
                        script_pubkey: vec![0x51],
                    },
                    crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![0x51],
                    },
                ],
                0,
            )
            .unwrap();
            if height == 1 {
                first_coinbase_txid = coinbase.txid();
            }
            let rest = if height == 102 {
                vec![
                    crate::transaction::Transaction::new(
                        1,
                        vec![crate::transaction::TxIn {
                            previous_output: crate::transaction::OutPoint {
                                txid: first_coinbase_txid,
                                vout: 0,
                            },
                            script_sig: Vec::new(),
                            sequence: u32::MAX,
                            witness: crate::transaction::Witness::default(),
                        }],
                        vec![crate::transaction::TxOut {
                            value: 5_000_000_000,
                            script_pubkey: vec![0x51],
                        }],
                        0,
                    )
                    .unwrap(),
                ]
            } else {
                Vec::new()
            };
            let mut txids = Vec::with_capacity(1 + rest.len());
            txids.push(coinbase.txid().to_byte_array());
            for tx in &rest {
                txids.push(tx.txid().to_byte_array());
            }
            let merkle_root = crate::merkle::root(txids).hash;
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root,
                time: prev.time + 1,
                bits: genesis.bits,
                nonce: 0,
            });
            prev = header;
            blocks.push(crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            });
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let disk_chain = crate::chain_owner::test_support::TestChain::from_chain(
            crate::chain::Chain::open_with_storage_and_nursery_bytes(
                regtest,
                Box::new(shared),
                crate::fixtures::CLOCK,
                std::num::NonZeroUsize::new(512).unwrap(),
            )
            .unwrap(),
        );
        let disk_metrics = super::Metrics::from_handle(&disk_chain.handle);
        disk_chain.extend(&headers);
        disk_metrics.progress(disk_chain.progress());

        let mut prev_forest = disk_chain.forest_metrics();
        for (index, block) in blocks.iter().enumerate() {
            disk_chain.connect_range(index + 1, std::slice::from_ref(block));
            disk_metrics.progress(disk_chain.progress());
            let current = disk_chain.forest_metrics();
            current.assert_monotonic_since(prev_forest);
            prev_forest = current;
        }
        disk_chain.flush();
        disk_metrics.progress(disk_chain.progress());

        let forest = disk_chain.forest_metrics();
        forest.assert_monotonic_since(prev_forest);
        let counters = forest.counters;
        assert_eq!(counters.prefetches_total, 102);
        assert_eq!(counters.block_connects_total, 102);
        assert_eq!(counters.script_waits_total, 102);
        assert!(counters.flushes_total >= 4, "{counters:?}");
        assert!(counters.compactions_total >= 1, "{counters:?}");
        assert!(
            counters.checkpoints_total >= counters.flushes_total,
            "{counters:?}"
        );
        assert!(counters.forest_lookups_total >= 1, "{counters:?}");
        assert!(counters.forest_grid_reads_total >= 1, "{counters:?}");

        let disk_text = disk_metrics.text();
        assert!(disk_text.len() <= super::BODY_LENGTH_MAX);
        for expected in [
            format!("elo_utxo_prefetches_total {}\n", counters.prefetches_total),
            format!(
                "elo_utxo_prefetch_seconds_total {}\n",
                super::Seconds::from_nanos(counters.prefetch_nanos_total)
            ),
            format!(
                "elo_utxo_block_connects_total {}\n",
                counters.block_connects_total
            ),
            format!(
                "elo_utxo_block_connect_seconds_total {}\n",
                super::Seconds::from_nanos(counters.block_connect_nanos_total)
            ),
            format!(
                "elo_utxo_script_waits_total {}\n",
                counters.script_waits_total
            ),
            format!(
                "elo_utxo_script_wait_seconds_total {}\n",
                super::Seconds::from_nanos(counters.script_wait_nanos_total)
            ),
            format!("elo_utxo_flushes_total {}\n", counters.flushes_total),
            format!(
                "elo_utxo_flush_seconds_total {}\n",
                super::Seconds::from_nanos(counters.flush_nanos_total)
            ),
            format!(
                "elo_utxo_compactions_total {}\n",
                counters.compactions_total
            ),
            format!(
                "elo_utxo_compaction_seconds_total {}\n",
                super::Seconds::from_nanos(counters.compaction_nanos_total)
            ),
            format!(
                "elo_utxo_checkpoints_total {}\n",
                counters.checkpoints_total
            ),
            format!(
                "elo_utxo_checkpoint_seconds_total {}\n",
                super::Seconds::from_nanos(counters.checkpoint_nanos_total)
            ),
            format!(
                "elo_utxo_forest_lookups_total {}\n",
                counters.forest_lookups_total
            ),
            format!(
                "elo_utxo_forest_grid_reads_total {}\n",
                counters.forest_grid_reads_total
            ),
            format!(
                "elo_utxo_forest_filter_false_positives_total {}\n",
                counters.forest_filter_false_positives_total
            ),
        ] {
            assert!(
                disk_text.contains(&expected),
                "missing {expected:?}\n{disk_text}"
            );
        }

        let memory_chain = crate::chain_owner::test_support::TestChain::at(0);
        let memory_metrics = super::Metrics::from_handle(&memory_chain.handle);
        memory_chain.extend(&headers[..10]);
        memory_metrics.progress(memory_chain.progress());
        for (index, block) in blocks[..10].iter().enumerate() {
            memory_chain.connect_range(index + 1, std::slice::from_ref(block));
            memory_metrics.progress(memory_chain.progress());
        }
        memory_chain.flush();
        memory_metrics.progress(memory_chain.progress());

        let mem_counters = memory_chain.forest_metrics().counters;
        assert_eq!(mem_counters.block_connects_total, 10);
        assert_eq!(mem_counters.script_waits_total, 10);
        mem_counters.assert_disk_zero();

        let mem_text = memory_metrics.text();
        assert!(mem_text.len() <= super::BODY_LENGTH_MAX);
        for zero_line in [
            "elo_utxo_prefetches_total 0\n",
            "elo_utxo_prefetch_seconds_total 0\n",
            "elo_utxo_flushes_total 0\n",
            "elo_utxo_flush_bytes_total 0\n",
            "elo_utxo_flush_seconds_total 0\n",
            "elo_utxo_compactions_total 0\n",
            "elo_utxo_compaction_bytes_total 0\n",
            "elo_utxo_compaction_seconds_total 0\n",
            "elo_utxo_checkpoints_total 0\n",
            "elo_utxo_checkpoint_seconds_total 0\n",
            "elo_utxo_forest_lookups_total 0\n",
            "elo_utxo_forest_grid_reads_total 0\n",
            "elo_utxo_forest_filter_false_positives_total 0\n",
        ] {
            assert!(
                mem_text.contains(zero_line),
                "missing {zero_line:?}\n{mem_text}"
            );
        }
    }

    #[test]
    fn utreexo_bridge_serve_counters_render_by_transport_and_reason() {
        let metrics = metrics();
        let counters = metrics.utreexo_serve_counters();
        counters.record_served(super::PeerTransport::V1, 1_200);
        counters.record_served(super::PeerTransport::V2, 4_016_584);
        counters.record_served(super::PeerTransport::V2, 500);
        counters.record_notfound(
            super::PeerTransport::V1,
            crate::utreexo_bridge::UProofNotFoundReason::TooLarge,
        );
        counters.record_notfound(
            super::PeerTransport::V1,
            crate::utreexo_bridge::UProofNotFoundReason::AboveTip,
        );
        counters.record_notfound(
            super::PeerTransport::V2,
            crate::utreexo_bridge::UProofNotFoundReason::UnknownBlock,
        );
        counters.record_notfound(
            super::PeerTransport::V2,
            crate::utreexo_bridge::UProofNotFoundReason::BelowFirstHeight,
        );
        counters.record_notfound(
            super::PeerTransport::V2,
            crate::utreexo_bridge::UProofNotFoundReason::Unavailable,
        );
        counters.record_notfound(
            super::PeerTransport::V2,
            crate::utreexo_bridge::UProofNotFoundReason::Busy,
        );
        let text = metrics.text();
        assert!(text.len() <= super::BODY_LENGTH_MAX);
        for line in [
            "elo_utreexo_bridge_proofs_served_total{transport=\"v1\"} 1\n",
            "elo_utreexo_bridge_proofs_served_total{transport=\"v2\"} 2\n",
            "elo_utreexo_bridge_proof_bytes_served_total{transport=\"v1\"} 1200\n",
            "elo_utreexo_bridge_proof_bytes_served_total{transport=\"v2\"} 4017084\n",
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"too_large\"} 1\n",
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"above_tip\"} 1\n",
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"unknown_block\"} 1\n",
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"below_first_height\"} 1\n",
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"unavailable\"} 1\n",
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"busy\"} 1\n",
        ] {
            assert!(text.contains(line), "missing {line:?}\n{text}");
        }
    }

    #[test]
    fn total_bytes_sums_received_and_sent_across_message_types() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let metrics = super::Metrics::from_handle(&chain.handle);
        assert_eq!(metrics.total_bytes_recv(), 0);
        assert_eq!(metrics.total_bytes_sent(), 0);

        metrics.received(crate::protocol::PING, 32);
        metrics.received(crate::protocol::PONG, 40);
        metrics.received(
            crate::protocol::MessageType::new(*b"unknown\0\0\0\0\0").unwrap(),
            12,
        );
        assert_eq!(metrics.total_bytes_recv(), 84);
        assert_eq!(metrics.total_bytes_sent(), 0);

        metrics.sent(crate::protocol::VERSION, 128);
        metrics.sent(crate::protocol::VERACK, 24);
        assert_eq!(metrics.total_bytes_sent(), 152);
        assert_eq!(metrics.total_bytes_recv(), 84);
    }

    #[test]
    fn rolled_back_accepts_headers_that_stay_above_the_connected_tip() {
        let network = crate::chainparams::Network::Regtest;
        let mut prev = network.genesis();
        let headers: Vec<_> = (1..=3)
            .map(|height| {
                prev = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    merkle_root: [height; 32],
                    time: prev.time + 1,
                    ..prev
                });
                prev
            })
            .collect();
        let clock = u64::from(prev.time);
        let mut raw_chain = crate::chain::Chain::new(network);
        raw_chain
            .extend(crate::fixtures::headers_batch(&headers), clock)
            .unwrap();
        let position = raw_chain
            .block_position(std::num::NonZeroUsize::new(3).unwrap())
            .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(raw_chain);
        let metrics = super::Metrics::from_handle(&chain.handle);
        assert_eq!(metrics.tip.get().height(), 3);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let fork_height = runtime
            .block_on(chain.handle.record_invalid_unconnected_block(position))
            .unwrap()
            .unwrap();
        assert_eq!(fork_height, Some(2));
        metrics.rolled_back(crate::net_processing::Progress::from_snapshot_with_peer(
            chain.handle.snapshot(),
            None,
            0,
            None,
        ));
        assert_eq!(metrics.tip.get().height(), 2);
        assert_eq!(metrics.tip.get().hash(), headers[1].hash());
        assert_eq!(metrics.progress.get().utxo().height(), 0);
        assert_eq!(metrics.synced_invalidation_epoch.get(), 1);
    }
}

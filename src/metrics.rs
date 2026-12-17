use std::fmt::Write;

const PATH: &str = "/metrics";

const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const BODY_LENGTH_MAX: usize = 16 * 1024;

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

const BLOCKS_SCRIPTS_SKIPPED: Definition = Definition::counter(
    "elo_blocks_scripts_skipped_total",
    "The blocks that connected with script checks skipped under assumevalid.",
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

const UTXO_FLUSHES: Definition = Definition::counter(
    "elo_utxo_flushes_total",
    "The UTXO nursery flushes written to the Coin Forest.",
);

const UTXO_FLUSH_BYTES: Definition = Definition::counter(
    "elo_utxo_flush_bytes_total",
    "The table bytes written by UTXO nursery flushes.",
);

const UTXO_COMPACTION_BYTES: Definition = Definition::counter(
    "elo_utxo_compaction_bytes_total",
    "The table bytes written by UTXO Coin Forest compactions.",
);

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
    "The highest block height committed by each background index, or 0 when disabled or not yet indexed.",
);

const INDEX_LAG_BLOCKS: Definition = Definition::gauge(
    "elo_index_lag_blocks",
    "The number of connected blocks each enabled background index is behind elo_block_height, or 0 when disabled or caught up.",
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
    "The connections to the metrics that failed: an accept error, a read or write error, no answer in time, or a newer connection in its place.",
);

const RPC_FAILURES: Definition = Definition::counter(
    "elo_rpc_failures_total",
    "The connections to the RPC server that failed: an accept error, a read or write error, no answer in time, or a newer connection in its place.",
);

#[derive(Debug)]
pub struct Metrics {
    chain_id: crate::chain::ChainId,
    tip: std::cell::Cell<crate::chain::Tip>,
    progress: std::cell::Cell<crate::net_processing::Progress>,
    snapshot: Option<tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>>,
    utreexo_blocks_waiting_proof: std::cell::Cell<u64>,
    index_enabled: [bool; crate::index::IndexName::COUNT],
    index_heights: [std::cell::Cell<usize>; crate::index::IndexName::COUNT],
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
    rpc_evicted_failures: std::cell::Cell<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PeerTransport {
    V1,
    V2,
}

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
        }
    }
}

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
    pub fn new(chain: &crate::chain::Chain) -> Metrics {
        Self::new_with_indexes(chain, crate::index::IndexConfig::default())
    }

    pub fn new_with_indexes(
        chain: &crate::chain::Chain,
        indexes: crate::index::IndexConfig,
    ) -> Metrics {
        let progress = crate::net_processing::Progress::on_chain(chain);
        let index_enabled = [indexes.blockfilterindex, indexes.txindex, indexes.txindex];
        let index_heights = [
            std::cell::Cell::new(if indexes.blockfilterindex {
                chain.filter_height().unwrap_or(0)
            } else {
                0
            }),
            std::cell::Cell::new(if indexes.txindex {
                chain.txpos_height().unwrap_or(0)
            } else {
                0
            }),
            std::cell::Cell::new(if indexes.txindex {
                chain.txid_height().unwrap_or(0)
            } else {
                0
            }),
        ];
        Self::from_progress(progress, None, index_enabled, index_heights)
    }

    pub fn from_handle(handle: &crate::chain::ChainHandle) -> Metrics {
        Self::from_handle_with_indexes(
            handle,
            crate::index::IndexConfig::default(),
            crate::index::IndexHeights::default(),
        )
    }

    pub fn from_handle_with_indexes(
        handle: &crate::chain::ChainHandle,
        indexes: crate::index::IndexConfig,
        heights: crate::index::IndexHeights,
    ) -> Metrics {
        let snapshot = handle.watch_receiver();
        let progress = crate::net_processing::Progress::from_snapshot(*snapshot.borrow(), None);
        let index_enabled = [indexes.blockfilterindex, indexes.txindex, indexes.txindex];
        let index_heights = [
            std::cell::Cell::new(if indexes.blockfilterindex {
                heights.blockfilter.unwrap_or(0)
            } else {
                0
            }),
            std::cell::Cell::new(if indexes.txindex {
                heights.transactions.map_or(0, |tx| tx.txpos)
            } else {
                0
            }),
            std::cell::Cell::new(if indexes.txindex {
                heights.transactions.map_or(0, |tx| tx.txid)
            } else {
                0
            }),
        ];
        Self::from_progress(progress, Some(snapshot), index_enabled, index_heights)
    }

    fn from_progress(
        progress: crate::net_processing::Progress,
        snapshot: Option<tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>>,
        index_enabled: [bool; crate::index::IndexName::COUNT],
        index_heights: [std::cell::Cell<usize>; crate::index::IndexName::COUNT],
    ) -> Metrics {
        Metrics {
            chain_id: progress.chain_id(),
            tip: std::cell::Cell::new(progress.tip()),
            progress: std::cell::Cell::new(progress),
            snapshot,
            utreexo_blocks_waiting_proof: std::cell::Cell::new(0),
            index_enabled,
            index_heights,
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
            rpc_evicted_failures: std::cell::Cell::new(0),
        }
    }

    pub(crate) fn synced(&self) {
        let tip = self.progress.get().tip();
        assert!(tip.work() >= self.tip.get().work());
        self.tip.set(tip);
    }

    pub(crate) fn progress(&self, progress: crate::net_processing::Progress) {
        let before = self.progress.get();
        assert_eq!(progress.chain_id(), self.chain_id);
        assert!(progress.forest().flushes_total >= before.forest().flushes_total);
        assert!(progress.forest().flush_bytes_total >= before.forest().flush_bytes_total);
        assert!(
            progress.forest().flushes_total == before.forest().flushes_total
                || before.forest().flush_bytes_total == u64::MAX
                || progress.forest().flush_bytes_total > before.forest().flush_bytes_total
        );
        assert!(progress.forest().compaction_bytes_total >= before.forest().compaction_bytes_total);
        let before_height = before.utxo().height();
        let next_height = progress.utxo().height();
        match next_height.cmp(&before_height) {
            std::cmp::Ordering::Equal => {
                assert_eq!(progress.utxo(), before.utxo());
                assert_eq!(progress.blocks_connected(), before.blocks_connected());
                assert_eq!(
                    progress.blocks_scripts_skipped(),
                    before.blocks_scripts_skipped()
                );
            }
            std::cmp::Ordering::Less => {
                assert!(progress.tip().work() > before.tip().work());
                assert_ne!(progress.tip().hash(), before.tip().hash());
                assert_eq!(progress.blocks_connected(), before.blocks_connected());
                assert_eq!(
                    progress.blocks_scripts_skipped(),
                    before.blocks_scripts_skipped()
                );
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
                assert!(progress.blocks_scripts_skipped() >= before.blocks_scripts_skipped());
                assert!(
                    progress.blocks_scripts_skipped() - before.blocks_scripts_skipped() <= delta
                );
            }
        }
        self.progress.set(progress);
    }

    pub fn set_utreexo_blocks_waiting_proof(&self, count: usize) {
        let count = u64::try_from(count).expect("usize fits in u64");
        self.utreexo_blocks_waiting_proof.set(count);
    }

    pub fn set_index_height(&self, name: crate::index::IndexName, height: usize) {
        let slot = name.slot();
        assert!(self.index_enabled[slot]);
        self.index_heights[slot].set(height);
    }

    pub fn peer_dial(&self) {
        assert_eq!(self.peer.get(), PeerState::Wait);
        self.peer.set(PeerState::Dial);
    }

    pub fn peer_sync(&self) {
        assert_eq!(self.peer.get(), PeerState::Dial);
        self.peer.set(PeerState::Sync);
    }

    pub fn peer_synced(&self) {
        assert_eq!(self.peer.get(), PeerState::Sync);
        self.peer.set(PeerState::Synced);
    }

    pub fn peer_wait(&self, chain: &crate::chain::Chain) {
        assert_ne!(self.peer.get(), PeerState::Wait);
        let progress = crate::net_processing::Progress::on_chain(chain);
        assert_eq!(progress.chain_id(), self.chain_id);
        assert!(progress.tip().work() >= self.progress.get().tip().work());
        assert!(progress.utxo().height() <= self.progress.get().utxo().height());
        self.peer.set(PeerState::Wait);
        self.peer_transport.set(None);
        self.reconnects.set(self.reconnects.get().saturating_add(1));
        self.progress(progress);
    }

    pub fn peer_wait_handle(&self, handle: &crate::chain::ChainHandle) {
        assert_ne!(self.peer.get(), PeerState::Wait);
        let progress = crate::net_processing::Progress::from_snapshot(handle.snapshot(), None);
        assert_eq!(progress.chain_id(), self.chain_id);
        assert!(progress.tip().work() >= self.progress.get().tip().work());
        self.peer.set(PeerState::Wait);
        self.peer_transport.set(None);
        self.reconnects.set(self.reconnects.get().saturating_add(1));
        self.progress.set(progress);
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

    pub fn rpc_failed(&self, failure: crate::rpc::Failure) {
        let failures = match failure {
            crate::rpc::Failure::Accept => &self.rpc_accept_failures,
            crate::rpc::Failure::Io => &self.rpc_io_failures,
            crate::rpc::Failure::Timeout => &self.rpc_timeout_failures,
            crate::rpc::Failure::Evicted => &self.rpc_evicted_failures,
        };
        failures.set(failures.get().saturating_add(1));
    }

    pub(crate) fn record_reconnect(&self) {
        self.reconnects.set(self.reconnects.get().saturating_add(1));
    }

    pub(crate) fn set_peer_pool(&self, pool: PeerPoolSnapshot) {
        assert!(pool.slots.total() <= crate::peer_manager::TOTAL_PEERS_WITH_EXTRA_MAX);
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
        self.text_at(std::time::Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn render_for_test(&self) -> String {
        self.text()
    }

    fn text_at(&self, now: std::time::Instant) -> String {
        let tip = self.tip.get();
        let mut text = Text::new();
        text.family(TIP_HEIGHT).sample(tip.height());
        text.family(TIP_WORK).sample(tip.work().decimal());
        let stored_progress = self.progress.get();
        let progress = match &self.snapshot {
            Some(snapshot) => crate::net_processing::Progress::from_snapshot_with_peer(
                *snapshot.borrow(),
                stored_progress.low_work_download(),
                stored_progress.blocks_in_flight(),
                stored_progress.peer_stall(),
            ),
            None => stored_progress,
        };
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
        text.family(BLOCKS_SCRIPTS_SKIPPED)
            .sample(progress.blocks_scripts_skipped());
        text.family(BLOCKS_IN_FLIGHT)
            .sample(progress.blocks_in_flight());
        text.family(UTXO_COINS).sample(utxo.coins_count());
        let forest = progress.forest();
        text.family(UTXO_NURSERY_BYTES).sample(forest.nursery_bytes);
        text.family(UTXO_FLUSHES).sample(forest.flushes_total);
        text.family(UTXO_FLUSH_BYTES)
            .sample(forest.flush_bytes_total);
        text.family(UTXO_COMPACTION_BYTES)
            .sample(forest.compaction_bytes_total);
        text.family(UTREEXO_BLOCKS_WAITING_PROOF)
            .sample(self.utreexo_blocks_waiting_proof.get());
        let mut family = text.family(INDEX_ENABLED);
        for name in crate::index::IndexName::ALL {
            family.sample_labelled(
                "name",
                name.name(),
                u8::from(self.index_enabled[name.slot()]),
            );
        }
        let mut family = text.family(INDEX_HEIGHT);
        for name in crate::index::IndexName::ALL {
            let slot = name.slot();
            let height = if self.index_enabled[slot] {
                self.index_heights[slot].get()
            } else {
                0
            };
            family.sample_labelled("name", name.name(), height);
        }
        let mut family = text.family(INDEX_LAG_BLOCKS);
        let block_height = utxo.height();
        for name in crate::index::IndexName::ALL {
            let slot = name.slot();
            let lag = if self.index_enabled[slot] {
                block_height.saturating_sub(self.index_heights[slot].get())
            } else {
                0
            };
            family.sample_labelled("name", name.name(), lag);
        }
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
            ("evicted", &self.rpc_evicted_failures),
        ] {
            family.sample_labelled("kind", kind, failures.get());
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
        assert!(
            length <= crate::transport::WIRE_MESSAGE_LEN_MAX as u64,
            "{length}"
        );
        let messages = &self.messages[index];
        messages.set(messages.get().saturating_add(1));
        let bytes = &self.bytes[index];
        bytes.set(bytes.get().saturating_add(length));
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
# HELP elo_blocks_scripts_skipped_total The blocks that connected with script checks skipped under assumevalid.
# TYPE elo_blocks_scripts_skipped_total counter
elo_blocks_scripts_skipped_total 0
# HELP elo_blocks_in_flight The requested blocks currently in flight from the peer.
# TYPE elo_blocks_in_flight gauge
elo_blocks_in_flight 0
# HELP elo_utxo_coins The unspent transaction outputs in the UTXO set.
# TYPE elo_utxo_coins gauge
elo_utxo_coins 0
# HELP elo_utxo_nursery_bytes The estimated bytes held in the UTXO nursery.
# TYPE elo_utxo_nursery_bytes gauge
elo_utxo_nursery_bytes 0
# HELP elo_utxo_flushes_total The UTXO nursery flushes written to the Coin Forest.
# TYPE elo_utxo_flushes_total counter
elo_utxo_flushes_total 0
# HELP elo_utxo_flush_bytes_total The table bytes written by UTXO nursery flushes.
# TYPE elo_utxo_flush_bytes_total counter
elo_utxo_flush_bytes_total 0
# HELP elo_utxo_compaction_bytes_total The table bytes written by UTXO Coin Forest compactions.
# TYPE elo_utxo_compaction_bytes_total counter
elo_utxo_compaction_bytes_total 0
# HELP elo_utreexo_blocks_waiting_proof The blocks waiting on a utreexo proof before they can be verified and connected.
# TYPE elo_utreexo_blocks_waiting_proof gauge
elo_utreexo_blocks_waiting_proof 0
# HELP elo_index_enabled Whether each background index is enabled: 1 when enabled, 0 when disabled.
# TYPE elo_index_enabled gauge
elo_index_enabled{name=\"blockfilter\"} 0
elo_index_enabled{name=\"txpos\"} 0
elo_index_enabled{name=\"txid\"} 0
# HELP elo_index_height The highest block height committed by each background index, or 0 when disabled or not yet indexed.
# TYPE elo_index_height gauge
elo_index_height{name=\"blockfilter\"} 0
elo_index_height{name=\"txpos\"} 0
elo_index_height{name=\"txid\"} 0
# HELP elo_index_lag_blocks The number of connected blocks each enabled background index is behind elo_block_height, or 0 when disabled or caught up.
# TYPE elo_index_lag_blocks gauge
elo_index_lag_blocks{name=\"blockfilter\"} 0
elo_index_lag_blocks{name=\"txpos\"} 0
elo_index_lag_blocks{name=\"txid\"} 0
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
# HELP elo_metrics_failures_total The connections to the metrics that failed: an accept error, a read or write error, no answer in time, or a newer connection in its place.
# TYPE elo_metrics_failures_total counter
";

    const EXPECTED_RPC_FAILURES_HEAD: &str = "\
# HELP elo_rpc_failures_total The connections to the RPC server that failed: an accept error, a read or write error, no answer in time, or a newer connection in its place.
# TYPE elo_rpc_failures_total counter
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

    const COMMAND_NAMES: [&str; 16] = [
        "version",
        "verack",
        "ping",
        "pong",
        "getheaders",
        "headers",
        "wtxidrelay",
        "sendaddrv2",
        "sendheaders",
        "inv",
        "getdata",
        "block",
        "addr",
        "addrv2",
        "getaddr",
        "other",
    ];

    fn metrics() -> super::Metrics {
        super::Metrics::new(&chain_at(0))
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

    fn move_to(metrics: &super::Metrics, chain: &crate::chain::Chain, state: super::PeerState) {
        match state {
            super::PeerState::Dial => metrics.peer_dial(),
            super::PeerState::Sync => metrics.peer_sync(),
            super::PeerState::Synced => metrics.peer_synced(),
            super::PeerState::Wait => metrics.peer_wait(chain),
        }
    }

    fn presync(height: usize) -> Option<crate::net_processing::LowWorkDownload> {
        let height = std::num::NonZeroUsize::new(height).unwrap();
        Some(crate::net_processing::LowWorkDownload::Presync(height))
    }

    fn redownload(height: usize) -> Option<crate::net_processing::LowWorkDownload> {
        Some(crate::net_processing::LowWorkDownload::Redownload(height))
    }

    fn metrics_in(state: super::PeerState) -> (super::Metrics, crate::chain::Chain) {
        let chain = chain_at(0);
        let metrics = super::Metrics::new(&chain);
        let path: &[super::PeerState] = match state {
            super::PeerState::Dial => &[],
            super::PeerState::Sync => &[super::PeerState::Sync],
            super::PeerState::Synced => &[super::PeerState::Sync, super::PeerState::Synced],
            super::PeerState::Wait => &[super::PeerState::Wait],
        };
        for state in path {
            move_to(&metrics, &chain, *state);
        }
        assert_eq!(metrics.peer.get(), state);
        (metrics, chain)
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

    fn checked_block(
        chain: &crate::chain::Chain,
        height: usize,
        block: &crate::block::Block,
    ) -> crate::block::CheckedBlock {
        let position = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        crate::block::CheckedBlock::from_checked(
            position,
            crate::block::PositionedBlock::new(block.clone(), position.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap()
    }

    fn connect_range(
        chain: &mut crate::chain::Chain,
        start_height: usize,
        blocks: &[crate::block::Block],
    ) {
        let checked: Vec<_> = blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| checked_block(chain, start_height + offset, block))
            .collect();
        let (first, rest) = checked.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();
    }

    fn failures(accept: u8, io: u8, timeout: u8, evicted: u8) -> String {
        format!(
            "elo_metrics_failures_total{{kind=\"accept\"}} {accept}\n\
             elo_metrics_failures_total{{kind=\"io\"}} {io}\n\
             elo_metrics_failures_total{{kind=\"timeout\"}} {timeout}\n\
             elo_metrics_failures_total{{kind=\"evicted\"}} {evicted}\n"
        )
    }

    fn rpc_failures(accept: u8, io: u8, timeout: u8, evicted: u8) -> String {
        format!(
            "elo_rpc_failures_total{{kind=\"accept\"}} {accept}\n\
             elo_rpc_failures_total{{kind=\"io\"}} {io}\n\
             elo_rpc_failures_total{{kind=\"timeout\"}} {timeout}\n\
             elo_rpc_failures_total{{kind=\"evicted\"}} {evicted}\n"
        )
    }

    fn traffic(family: usize, counts: [u64; 16]) -> String {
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
    fn text_has_the_tip_of_the_chain_the_dial_and_no_reconnect_at_start() {
        let expected = format!(
            "{EXPECTED_START}{}{EXPECTED_END}elo_reconnects_total 0\n{EXPECTED_PEER_POOL}{}{}{}{}{EXPECTED_ADDRESSES}{EXPECTED_RPC_FAILURES_HEAD}{}{EXPECTED_FAILURES_HEAD}{}",
            states(1, 0, 0, 0),
            traffic(0, [0; 16]),
            traffic(1, [0; 16]),
            traffic(2, [0; 16]),
            traffic(3, [0; 16]),
            rpc_failures(0, 0, 0, 0),
            failures(0, 0, 0, 0)
        );
        assert_eq!(metrics().text(), expected);
    }

    #[test]
    fn text_has_the_last_tip_the_state_and_each_wait_as_a_reconnect() {
        let mut chain = chain_at(0);
        let metrics = super::Metrics::new(&chain);
        set_chain_height(&mut chain, 3);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        metrics.synced();
        for (state, expected, reconnects) in [
            (super::PeerState::Wait, states(0, 0, 0, 1), 1),
            (super::PeerState::Dial, states(1, 0, 0, 0), 1),
            (super::PeerState::Sync, states(0, 1, 0, 0), 1),
            (super::PeerState::Wait, states(0, 0, 0, 1), 2),
            (super::PeerState::Dial, states(1, 0, 0, 0), 2),
            (super::PeerState::Sync, states(0, 1, 0, 0), 2),
            (super::PeerState::Synced, states(0, 0, 1, 0), 2),
            (super::PeerState::Wait, states(0, 0, 0, 1), 3),
        ] {
            move_to(&metrics, &chain, state);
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
        let mut chain = chain_at(0);
        let metrics = super::Metrics::new(&chain);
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
            set_chain_height(&mut chain, chain_height);
            metrics.progress(crate::net_processing::Progress::from_chain(
                &chain,
                low_work_download,
            ));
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
    fn text_has_the_connected_block_height_the_connected_blocks_count_and_the_utxo_coins() {
        let mut chain = chain_at(0);
        let metrics = super::Metrics::new(&chain);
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
        chain
            .extend(
                crate::fixtures::headers_batch(&headers_a),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));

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

        connect_range(&mut chain, 1, &branch_a[..1]);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        assert_block_metrics(&metrics, 1, 1, 2);

        connect_range(&mut chain, 2, &branch_a[1..3]);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        assert_block_metrics(&metrics, 3, 3, 5);

        let reorged = chain.extend_on_locator(
            crate::fixtures::headers_batch(&headers_b),
            crate::fixtures::CLOCK,
            crate::pow::chain_work_min(crate::chainparams::Network::Regtest),
        );
        assert_eq!(
            reorged,
            Ok(Some(crate::chain::Extended::Reorged {
                full: false,
                fork_height: 2,
            }))
        );
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        assert_block_metrics(&metrics, 2, 3, 4);

        connect_range(&mut chain, 3, &branch_b[..1]);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        assert_block_metrics(&metrics, 3, 4, 6);

        connect_range(&mut chain, 4, &branch_b[1..]);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        assert_block_metrics(
            &metrics,
            3 + crate::net_processing::BLOCKS_WINDOW_MAX,
            4 + crate::net_processing::BLOCKS_WINDOW_MAX,
            6 + crate::net_processing::BLOCKS_WINDOW_MAX,
        );
    }

    #[test]
    fn peer_wait_sets_the_height_of_each_download_to_0_and_the_chain_height_to_the_chain() {
        for low_work_download in [presync(2_000), redownload(2_000)] {
            let (metrics, mut chain) = metrics_in(super::PeerState::Sync);
            set_chain_height(&mut chain, 7);
            metrics.progress(crate::net_processing::Progress::from_chain(
                &chain,
                low_work_download,
            ));
            set_chain_height(&mut chain, 9);
            metrics.peer_wait(&chain);
            let text = metrics.text();
            for line in [
                "elo_header_chain_height 9\n",
                "elo_header_presync_height 0\n",
                "elo_header_redownload_height 0\n",
                "elo_header_low_work_download{download=\"presync\"} 0\n",
                "elo_header_low_work_download{download=\"redownload\"} 0\n",
            ] {
                assert!(text.contains(line), "{low_work_download:?}, {line}: {text}");
            }
        }
    }

    #[test]
    fn text_has_each_message_and_its_bytes_with_the_header_by_its_command_and_other_for_an_unknown_one()
     {
        let metrics = metrics();
        let none = [0; 16];
        for (step, received, expected) in [
            (
                (crate::protocol::VERSION, 126),
                true,
                [
                    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    [126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    none,
                    none,
                ],
            ),
            (
                (message_type("sendcmpct"), 33),
                true,
                [
                    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    [126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33],
                    none,
                    none,
                ],
            ),
            (
                (message_type("feefilter"), 32),
                true,
                [
                    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                    [126, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 65],
                    none,
                    none,
                ],
            ),
            (
                (crate::protocol::INV, 61),
                true,
                [
                    [1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2],
                    [126, 0, 0, 0, 0, 0, 0, 0, 0, 61, 0, 0, 0, 0, 0, 65],
                    none,
                    none,
                ],
            ),
            (
                (crate::protocol::VERSION, 24),
                false,
                [
                    [1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2],
                    [126, 0, 0, 0, 0, 0, 0, 0, 0, 61, 0, 0, 0, 0, 0, 65],
                    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    [24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                ],
            ),
            (
                (crate::protocol::GETHEADERS, 1053),
                false,
                [
                    [1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2],
                    [126, 0, 0, 0, 0, 0, 0, 0, 0, 61, 0, 0, 0, 0, 0, 65],
                    [1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    [24, 0, 0, 0, 1053, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                ],
            ),
            (
                (crate::protocol::VERSION, 126),
                true,
                [
                    [2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2],
                    [252, 0, 0, 0, 0, 0, 0, 0, 0, 61, 0, 0, 0, 0, 0, 65],
                    [1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    [24, 0, 0, 0, 1053, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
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
    fn peer_state_moves_only_on_the_steps_of_a_connection() {
        for before in super::PeerState::ALL {
            for after in super::PeerState::ALL {
                let allowed = matches!(
                    (before, after),
                    (super::PeerState::Dial, super::PeerState::Sync)
                        | (super::PeerState::Sync, super::PeerState::Synced)
                        | (
                            super::PeerState::Dial
                                | super::PeerState::Sync
                                | super::PeerState::Synced,
                            super::PeerState::Wait
                        )
                        | (super::PeerState::Wait, super::PeerState::Dial)
                );
                let (metrics, chain) = metrics_in(before);
                let moved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    move_to(&metrics, &chain, after);
                }));
                assert_eq!(moved.is_ok(), allowed, "{before:?} -> {after:?}");
            }
        }
    }

    #[test]
    #[should_panic(expected = "progress.tip().work() >= self.progress.get().tip().work()")]
    fn peer_wait_with_a_chain_of_less_work_than_the_last_progress_is_a_bug() {
        let (metrics, mut chain) = metrics_in(super::PeerState::Sync);
        set_chain_height(&mut chain, 2);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        set_chain_height(&mut chain, 1);
        metrics.peer_wait(&chain);
    }

    #[test]
    #[should_panic(expected = "tip.work() >= self.tip.get().work()")]
    fn synced_tip_with_less_work_than_the_last_is_a_bug() {
        let mut chain = chain_at(0);
        let metrics = super::Metrics::new(&chain);
        set_chain_height(&mut chain, 1);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        metrics.synced();
        set_chain_height(&mut chain, 0);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        metrics.synced();
    }

    #[test]
    fn metrics_new_on_a_chain_with_connected_blocks_reflects_its_blocks_and_coins() {
        let mut chain = chain_at(0);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let block_1 = regtest_block(1, genesis, 1, 2);
        chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_range(&mut chain, 1, &[block_1]);
        let metrics = super::Metrics::new(&chain);
        let text = metrics.text();
        for line in [
            "elo_block_height 1\n",
            "elo_blocks_connected_total 1\n",
            "elo_blocks_scripts_skipped_total 0\n",
            "elo_utxo_coins 2\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
    }

    #[test]
    fn metrics_tracks_blocks_with_skipped_scripts() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let block_1 = regtest_block(1, genesis, 1, 1);
        let block_2 = regtest_block(2, block_1.header, 1, 1);
        let block_3 = regtest_block(3, block_2.header, 1, 1);
        let mut headers = vec![block_1.header, block_2.header, block_3.header];
        for _ in 4..=2_021 {
            let prev = *headers.last().unwrap();
            headers.push(crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: [0x23; 32],
                time: prev.time + 1,
                ..genesis
            }));
        }
        let mut chain = crate::chain::Chain::with_assume_valid(
            regtest,
            crate::chainparams::AssumeValid::block(block_2.header.hash()),
        );
        let metrics = super::Metrics::new(&chain);
        for chunk in headers.chunks(2_000) {
            chain
                .extend(
                    crate::fixtures::headers_batch(chunk),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
        }
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        assert!(
            metrics
                .text()
                .contains("elo_blocks_scripts_skipped_total 0\n")
        );
        connect_range(&mut chain, 1, &[block_1, block_2]);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        assert!(
            metrics
                .text()
                .contains("elo_blocks_scripts_skipped_total 2\n")
        );

        connect_range(&mut chain, 3, &[block_3]);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        let text = metrics.text();
        assert!(text.contains("elo_blocks_connected_total 3\n"), "{text}");
        assert!(
            text.contains("elo_blocks_scripts_skipped_total 2\n"),
            "{text}"
        );
    }

    #[test]
    fn peer_wait_and_progress_with_a_different_chain_is_a_bug() {
        let mut chain = chain_at(0);
        let metrics = super::Metrics::new(&chain);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let block_1 = regtest_block(1, genesis, 1, 1);
        chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        connect_range(&mut chain, 1, &[block_1]);
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));

        let mainnet_chain = crate::chain::Chain::new(crate::chainparams::Network::Mainnet);
        let wait_other = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            metrics.peer_wait(&mainnet_chain);
        }));
        assert!(wait_other.is_err());

        let progress_other = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            metrics.progress(crate::net_processing::Progress::on_chain(&mainnet_chain));
        }));
        assert!(progress_other.is_err());
    }

    #[test]
    fn peer_wait_with_unobserved_connected_blocks_is_a_bug() {
        let (metrics, mut chain) = metrics_in(super::PeerState::Synced);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let block_1 = regtest_block(1, genesis, 1, 1);
        chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        connect_range(&mut chain, 1, &[block_1]);
        let waited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            metrics.peer_wait(&chain);
        }));
        assert!(waited.is_err());
    }

    #[test]
    fn progress_with_skipped_or_inconsistent_block_transitions_is_a_bug() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);

        let mut over_window_chain = chain_at(0);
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
        over_window_chain
            .extend(
                crate::fixtures::headers_batch(&over_window_headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let over_window_metrics = super::Metrics::new(&over_window_chain);
        connect_range(&mut over_window_chain, 1, &over_window_blocks);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                over_window_metrics.progress(crate::net_processing::Progress::on_chain(
                    &over_window_chain,
                ));
            }))
            .is_err()
        );

        let mut tip_drift_chain = chain_at(0);
        let tip_drift_metrics = super::Metrics::new(&tip_drift_chain);
        let block_1 = regtest_block(1, genesis, 1, 1);
        tip_drift_chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        connect_range(&mut tip_drift_chain, 1, std::slice::from_ref(&block_1));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tip_drift_metrics
                    .progress(crate::net_processing::Progress::on_chain(&tip_drift_chain));
            }))
            .is_err()
        );

        let mut download_drift_chain = chain_at(0);
        download_drift_chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let download_drift_metrics = super::Metrics::new(&download_drift_chain);
        connect_range(&mut download_drift_chain, 1, std::slice::from_ref(&block_1));
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                download_drift_metrics.progress(crate::net_processing::Progress::from_chain(
                    &download_drift_chain,
                    presync(2_000),
                ));
            }))
            .is_err()
        );

        let mut missed_reorg_same_height_chain = chain_at(0);
        missed_reorg_same_height_chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let missed_reorg_same_height_metrics = super::Metrics::new(&missed_reorg_same_height_chain);
        connect_range(
            &mut missed_reorg_same_height_chain,
            1,
            std::slice::from_ref(&block_1),
        );
        missed_reorg_same_height_metrics.progress(crate::net_processing::Progress::on_chain(
            &missed_reorg_same_height_chain,
        ));
        let alt_1 = regtest_block(1, genesis, 2, 1);
        let alt_2 = regtest_block(2, alt_1.header, 2, 1);
        missed_reorg_same_height_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&[alt_1.header, alt_2.header]),
                crate::fixtures::CLOCK,
                work_min,
            )
            .unwrap();
        connect_range(
            &mut missed_reorg_same_height_chain,
            1,
            std::slice::from_ref(&alt_1),
        );
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                missed_reorg_same_height_metrics.progress(
                    crate::net_processing::Progress::on_chain(&missed_reorg_same_height_chain),
                );
            }))
            .is_err()
        );

        let mut missed_reorg_higher_chain = chain_at(0);
        missed_reorg_higher_chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let missed_reorg_higher_metrics = super::Metrics::new(&missed_reorg_higher_chain);
        connect_range(
            &mut missed_reorg_higher_chain,
            1,
            std::slice::from_ref(&block_1),
        );
        missed_reorg_higher_metrics.progress(crate::net_processing::Progress::on_chain(
            &missed_reorg_higher_chain,
        ));
        missed_reorg_higher_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&[alt_1.header, alt_2.header]),
                crate::fixtures::CLOCK,
                work_min,
            )
            .unwrap();
        connect_range(&mut missed_reorg_higher_chain, 1, &[alt_1, alt_2]);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                missed_reorg_higher_metrics.progress(crate::net_processing::Progress::on_chain(
                    &missed_reorg_higher_chain,
                ));
            }))
            .is_err()
        );

        let mut missed_reorg_lower_chain = chain_at(0);
        let block_2 = regtest_block(2, block_1.header, 1, 1);
        let block_3 = regtest_block(3, block_2.header, 1, 1);
        missed_reorg_lower_chain
            .extend(
                crate::fixtures::headers_batch(&[block_1.header, block_2.header, block_3.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let missed_reorg_lower_metrics = super::Metrics::new(&missed_reorg_lower_chain);
        connect_range(
            &mut missed_reorg_lower_chain,
            1,
            &[block_1.clone(), block_2, block_3],
        );
        missed_reorg_lower_metrics.progress(crate::net_processing::Progress::on_chain(
            &missed_reorg_lower_chain,
        ));
        let fork_2 = regtest_block(2, block_1.header, 3, 1);
        let fork_3 = regtest_block(3, fork_2.header, 3, 1);
        let fork_4 = regtest_block(4, fork_3.header, 3, 1);
        missed_reorg_lower_chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&[fork_2.header, fork_3.header, fork_4.header]),
                crate::fixtures::CLOCK,
                work_min,
            )
            .unwrap();
        connect_range(&mut missed_reorg_lower_chain, 2, &[fork_2]);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                missed_reorg_lower_metrics.progress(crate::net_processing::Progress::on_chain(
                    &missed_reorg_lower_chain,
                ));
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
            let mut family = text.family(super::Definition::gauge("elo_a", "AAAAAAAAAAAAAAAA"));
            for _ in 0..samples {
                family.sample(0_u64);
            }
            text.end()
        };
        assert_eq!(text(605).len() + 605 * 19, super::BODY_LENGTH_MAX);
        let ended = std::panic::catch_unwind(|| text(606));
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
        let mut chain = crate::chain::Chain::open_with_storage_and_nursery_bytes(
            network,
            Box::new(shared),
            crate::fixtures::CLOCK,
            std::num::NonZeroUsize::new(256).unwrap(),
        )
        .unwrap();
        let metrics = super::Metrics::new(&chain);
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=20usize {
            let block = regtest_block(height, prev, 1, 2);
            prev = block.header;
            blocks.push(block);
        }
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));
        let mut saw_nonzero_nursery = false;
        for (index, block) in blocks.iter().enumerate() {
            let height = index + 1;
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let position = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            let checked = crate::block::CheckedBlock::decode_raw(position, &raw).unwrap();
            chain.connect_blocks(&checked, &[]).unwrap();
            metrics.progress(crate::net_processing::Progress::on_chain(&chain));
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
        chain.flush().unwrap();
        metrics.progress(crate::net_processing::Progress::on_chain(&chain));

        let forest = chain.forest_metrics();
        assert_eq!(forest.nursery_bytes, 0);
        assert!(forest.flushes_total >= 4);
        assert!(forest.flush_bytes_total > 0);
        assert!(forest.compaction_bytes_total > 0);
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
                forest.flushes_total
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "elo_utxo_flush_bytes_total {}\n",
                forest.flush_bytes_total
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "elo_utxo_compaction_bytes_total {}\n",
                forest.compaction_bytes_total
            )),
            "{text}"
        );
    }

    #[test]
    fn blocks_in_flight_and_peer_stall_seconds_update_and_reset_on_peer_wait() {
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = super::Metrics::new(&chain);
        metrics.peer_sync();
        metrics.peer_synced();
        let recorded_at = std::time::Instant::now();
        let stall = crate::net_processing::TrackedStall::new(
            crate::net_processing::StallWarning::new(
                crate::net_processing::StallKind::Block,
                std::time::Duration::from_secs(135),
            ),
            recorded_at,
        );
        metrics.progress(crate::net_processing::Progress::from_chain_with_peer(
            &chain,
            None,
            7,
            Some(stall),
        ));
        let text = metrics.text_at(recorded_at);
        assert!(text.contains("elo_blocks_in_flight 7\n"), "{text}");
        assert!(text.contains("elo_peer_stall_seconds 135\n"), "{text}");
        assert!(text.len() <= super::BODY_LENGTH_MAX);

        let later = metrics.text_at(recorded_at + std::time::Duration::from_secs(40));
        assert!(later.contains("elo_peer_stall_seconds 175\n"), "{later}");
        assert!(later.len() <= super::BODY_LENGTH_MAX);

        metrics.peer_wait(&chain);
        let reset = metrics.text_at(recorded_at + std::time::Duration::from_secs(40));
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
    fn peer_transport_updates_and_resets_to_none_on_peer_wait() {
        let chain = chain_at(0);
        let metrics = super::Metrics::new(&chain);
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
        metrics.peer_wait(&chain);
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
    fn rpc_failed_increments_each_failure_kind() {
        let metrics = metrics();
        metrics.rpc_failed(crate::rpc::Failure::Accept);
        metrics.rpc_failed(crate::rpc::Failure::Io);
        metrics.rpc_failed(crate::rpc::Failure::Io);
        metrics.rpc_failed(crate::rpc::Failure::Timeout);
        metrics.rpc_failed(crate::rpc::Failure::Timeout);
        metrics.rpc_failed(crate::rpc::Failure::Timeout);
        metrics.rpc_failed(crate::rpc::Failure::Evicted);
        metrics.rpc_failed(crate::rpc::Failure::Evicted);
        metrics.rpc_failed(crate::rpc::Failure::Evicted);
        metrics.rpc_failed(crate::rpc::Failure::Evicted);
        let text = metrics.text();
        assert!(text.contains(&rpc_failures(1, 2, 3, 4)), "{text}");
    }

    #[test]
    fn multi_peer_pool_gauges_and_enforcement_counters_render_within_body_bound() {
        let metrics = metrics();
        metrics.set_peer_pool(super::PeerPoolSnapshot {
            slots: crate::peer_manager::SlotCounts {
                full_outbound: 6,
                block_relay_only: 2,
                manual: 1,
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
        let chain = chain_at(0);
        let metrics = super::Metrics::new(&chain);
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
            regtest.default_assume_valid(),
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

        let only_filter = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: false,
        };
        let metrics = super::Metrics::new_with_indexes(&chain, only_filter);
        let initial = metrics.text();
        for expected in [
            "elo_index_enabled{name=\"blockfilter\"} 1\n",
            "elo_index_enabled{name=\"txpos\"} 0\n",
            "elo_index_enabled{name=\"txid\"} 0\n",
            "elo_index_height{name=\"blockfilter\"} 0\n",
            "elo_index_lag_blocks{name=\"blockfilter\"} 2\n",
            "elo_index_lag_blocks{name=\"txpos\"} 0\n",
            "elo_index_lag_blocks{name=\"txid\"} 0\n",
        ] {
            assert!(
                initial.contains(expected),
                "missing {expected} in:\n{initial}"
            );
        }

        metrics.set_index_height(crate::index::IndexName::BlockFilter, 2);
        let caught_up = metrics.text();
        assert!(
            caught_up.contains("elo_index_height{name=\"blockfilter\"} 2\n"),
            "{caught_up}"
        );
        assert!(
            caught_up.contains("elo_index_lag_blocks{name=\"blockfilter\"} 0\n"),
            "{caught_up}"
        );

        metrics.set_index_height(crate::index::IndexName::BlockFilter, 5);
        let ahead = metrics.text();
        assert!(
            ahead.contains("elo_index_lag_blocks{name=\"blockfilter\"} 0\n"),
            "{ahead}"
        );

        let all_enabled = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: true,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut runner = crate::index::IndexRunner::open(chain.view(), all_enabled).unwrap();
            let mut bf_done = false;
            let mut txpos_done = false;
            let mut txid_done = false;
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                runner.run(|progress| {
                    match progress.name {
                        crate::index::IndexName::BlockFilter if progress.height == 2 => {
                            bf_done = true
                        }
                        crate::index::IndexName::Txpos if progress.height == 2 => txpos_done = true,
                        crate::index::IndexName::Txid if progress.height == 2 => txid_done = true,
                        _ => {}
                    }
                    if bf_done && txpos_done && txid_done {
                        Err(std::io::Error::other("done"))
                    } else {
                        Ok(())
                    }
                }),
            )
            .await;
            runner.drain().await.unwrap();
        });

        let reopened_metrics = super::Metrics::new_with_indexes(&chain, all_enabled);
        let synced = reopened_metrics.text();
        for expected in [
            "elo_index_enabled{name=\"blockfilter\"} 1\n",
            "elo_index_enabled{name=\"txpos\"} 1\n",
            "elo_index_enabled{name=\"txid\"} 1\n",
            "elo_index_height{name=\"blockfilter\"} 2\n",
            "elo_index_height{name=\"txpos\"} 2\n",
            "elo_index_height{name=\"txid\"} 2\n",
            "elo_index_lag_blocks{name=\"blockfilter\"} 0\n",
            "elo_index_lag_blocks{name=\"txpos\"} 0\n",
            "elo_index_lag_blocks{name=\"txid\"} 0\n",
        ] {
            assert!(
                synced.contains(expected),
                "missing {expected} in:\n{synced}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

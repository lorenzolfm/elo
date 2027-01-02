use std::fmt::Write;

const VALUE_LENGTH_MAX: usize = 260;

const _: () = assert!(crate::net::DESTINATION_LENGTH_MAX <= VALUE_LENGTH_MAX);
const _: () = assert!(crate::torcontrol::REASON_BYTES_MAX <= VALUE_LENGTH_MAX);

const CUT_MARK: &str = "...";

const RPC_EXPOSED_REASON: &str = "cleartext HTTP Basic auth on non-loopback address";

const RPC_REST_EXPOSED_REASON: &str =
    "cleartext HTTP Basic auth and unauthenticated GET /rest/ on non-loopback address";

const ZMQ_EXPOSED_REASON: &str = "unauthenticated cleartext ZMTP on non-loopback address";

const ELECTRUM_EXPOSED_REASON: &str =
    "unauthenticated cleartext Electrum protocol on non-loopback address";

const ONION_BOOTSTRAP_REASON: &str = "DNS and clearnet fixed seeds are unavailable under --onlynet onion; pass --peer, --connect, or a populated addrman.dat";

const CUSTOM_SIGNET_BOOTSTRAP_REASON: &str =
    "a custom signet has no built-in seeds; pass --signetseednode, --peer, or --connect";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapWarning {
    Onion,
    CustomSignet,
}

impl BootstrapWarning {
    const fn reason(self) -> &'static str {
        match self {
            BootstrapWarning::Onion => ONION_BOOTSTRAP_REASON,
            BootstrapWarning::CustomSignet => CUSTOM_SIGNET_BOOTSTRAP_REASON,
        }
    }
}

const FIELDS_COUNT_MAX: usize = 12;

const NUMERIC_FIELDS_COUNT_MAX: usize = 24;

const NUMERIC_VALUE_LENGTH_MAX: usize = 20;

const NANOS_PER_MILLI: u64 = 1_000_000;

const KEY_LENGTH_MAX: usize = 18;

const ESCAPE_LENGTH_MAX: usize = 6;

const FIELD_LENGTH_MAX: usize =
    1 + KEY_LENGTH_MAX + 1 + 2 + ESCAPE_LENGTH_MAX * VALUE_LENGTH_MAX + CUT_MARK.len();

const NUMERIC_FIELD_LENGTH_MAX: usize = 1 + KEY_LENGTH_MAX + 1 + NUMERIC_VALUE_LENGTH_MAX;

const PREFIX_LENGTH_MAX: usize = 40;

const LINE_LENGTH_MAX: usize = PREFIX_LENGTH_MAX + (FIELDS_COUNT_MAX - 2) * FIELD_LENGTH_MAX + 1;

const NUMERIC_LINE_LENGTH_MAX: usize =
    PREFIX_LENGTH_MAX + (NUMERIC_FIELDS_COUNT_MAX - 2) * NUMERIC_FIELD_LENGTH_MAX + 1;

const _: () = assert!(LINE_LENGTH_MAX <= 16 * 1024);
const _: () = assert!(NUMERIC_LINE_LENGTH_MAX <= LINE_LENGTH_MAX);

fn nanos_to_millis_floor(nanos: u64) -> u64 {
    nanos / NANOS_PER_MILLI
}

fn duration_millis_floor(elapsed: std::time::Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigSource {
    Cli,
    Auto,
}

impl ConfigSource {
    pub const fn name(self) -> &'static str {
        match self {
            ConfigSource::Cli => "cli",
            ConfigSource::Auto => "auto",
        }
    }
}

#[derive(Clone, Copy)]
pub enum AsmapSource<'a> {
    Embedded,
    File(&'a std::path::Path),
}

#[derive(Clone, Copy)]
pub enum PeerCacheWarning<'a> {
    AddrManSave(&'a std::io::Error),
    AddrManReset,
    AnchorsReset,
    BanListSave(&'a std::io::Error),
    BanListReset,
    MempoolReset(crate::mempool_persist::DecodeError),
    FeeEstimatesReset(crate::fee_persist::ResetReason),
}

#[derive(Clone, Copy)]
pub enum StopTrigger<'a> {
    Signal(&'a dyn std::fmt::Display),
    Rpc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StopPhase {
    Startup,
    IndexDrain,
    UtxoFlush,
    PeerCache,
}

impl StopPhase {
    const fn name(self) -> &'static str {
        match self {
            StopPhase::Startup => "startup",
            StopPhase::IndexDrain => "index_drain",
            StopPhase::UtxoFlush => "utxo_flush",
            StopPhase::PeerCache => "peer_cache",
        }
    }
}

#[derive(Clone, Copy)]
pub enum Event<'a> {
    Start {
        version: &'a str,
        network: crate::chainparams::Network,
        transport: crate::net::Transport,
        script_threads: crate::script_pool::ScriptThreads,
        datadir: Option<&'a std::path::Path>,
        config: Option<(&'a std::path::Path, ConfigSource)>,
    },
    Ready {
        headers: usize,
        blocks: usize,
        hash: bitcoin_hashes::sha256d::Hash,
        elapsed: std::time::Duration,
        indexes: crate::index::IndexHeights,
    },
    Asmap {
        source: AsmapSource<'a>,
        asmap: &'a crate::asmap::Asmap,
    },
    Proxy(crate::net::ProxyConfig),
    Bootstrap(BootstrapWarning),
    Dial {
        destination: &'a dyn std::fmt::Display,
        role: Option<crate::peer_manager::PeerRole>,
        asn: Option<std::num::NonZeroU32>,
        failure: Option<crate::net::DialAttempt<'a>>,
    },
    Version {
        peer: crate::net::RemoteAddrRef<'a>,
        role: crate::peer_manager::PeerRole,
        asn: Option<std::num::NonZeroU32>,
        version: &'a crate::protocol::Version,
        session_id: Option<[u8; crate::bip324::SESSION_ID_LEN]>,
    },
    V2Fallback {
        peer: crate::net::RemoteAddrRef<'a>,
    },
    Sync {
        peer: crate::net::RemoteAddrRef<'a>,
        progress: crate::net::SyncProgress,
    },
    Tip {
        peer: crate::net::RemoteAddrRef<'a>,
        tip: &'a crate::chain::Tip,
    },
    Reorg {
        peer: Option<crate::net::RemoteAddrRef<'a>>,
        fork_height: usize,
        old_tip: &'a crate::chain::Tip,
        new_tip: &'a crate::chain::Tip,
        disconnected: usize,
    },
    Block {
        peer: Option<crate::net::RemoteAddrRef<'a>>,
        block: &'a crate::utxo::ConnectedBlock,
    },
    InitialSync {
        blocks: std::num::NonZeroU64,
        elapsed: std::time::Duration,
        totals: crate::utxo::UtxoForestCounters,
    },
    Stall {
        peer: crate::net::RemoteAddrRef<'a>,
        stall: crate::net::StallWarning,
    },
    StaleTip {
        height: usize,
        tip_age_secs: u64,
    },
    Metrics {
        address: std::net::SocketAddr,
    },
    Rpc {
        address: std::net::SocketAddr,
        cookie: Option<&'a std::path::Path>,
        allow_list: &'a crate::rpc::RpcAllowList,
        whitelist: &'a crate::rpc::RpcWhitelist,
        rest: bool,
    },
    RpcExposed {
        address: std::net::SocketAddr,
        rest: bool,
    },
    RpcFailure {
        kind: crate::rpc::Failure,
    },
    RpcDenied {
        denial: crate::rpc::Denial<'a>,
        suppressed: Option<std::num::NonZeroU64>,
    },
    Zmq {
        topic: crate::zmq::Topic,
        address: &'a crate::zmq::EndpointAddress,
    },
    ZmqExposed {
        address: std::net::SocketAddr,
    },
    ZmqFailure {
        kind: crate::zmq::Failure,
    },
    ZmqSaturated {
        limit: std::num::NonZeroUsize,
    },
    ZmqDropped {
        topic: crate::zmq::Topic,
        reason: crate::zmq::DropReason,
        dropped: std::num::NonZeroU64,
    },
    Electrum {
        address: std::net::SocketAddr,
    },
    ElectrumTls {
        address: std::net::SocketAddr,
    },
    ElectrumWs {
        address: std::net::SocketAddr,
    },
    ElectrumWss {
        address: std::net::SocketAddr,
    },
    ElectrumExposed {
        address: std::net::SocketAddr,
    },
    ElectrumFailure {
        kind: crate::electrum::Failure,
    },
    ElectrumSaturated {
        limit: std::num::NonZeroUsize,
    },
    ElectrumPeerLimited {
        peer: std::net::IpAddr,
        limit: std::num::NonZeroUsize,
        suppressed: Option<std::num::NonZeroU64>,
    },
    P2pListen {
        address: std::net::SocketAddr,
        inbound_slots: std::num::NonZeroUsize,
        max_connections: std::num::NonZeroUsize,
    },
    TorOnion {
        address: crate::net::NetSocketAddr,
        target: std::net::SocketAddr,
        socks: Option<std::net::SocketAddr>,
    },
    TorFailure {
        reason: &'a dyn std::fmt::Display,
        wait: std::time::Duration,
    },
    P2pFailure {
        kind: crate::node::P2pInboundFailure,
    },
    P2pSaturated {
        limit: std::num::NonZeroUsize,
    },
    Index {
        name: &'static str,
        height: usize,
    },
    UtreexoBridge {
        height: u32,
        blocks_per_sec: f64,
        grid_blocks: u64,
    },
    UtreexoRebuild {
        height: u32,
        undo_bound: usize,
        reason: &'static str,
    },
    UtreexoCheckpoint {
        height: u32,
        hash: bitcoin_hashes::sha256d::Hash,
        leaves: u64,
        matched: bool,
    },
    UtreexoStopped {
        height: u32,
        reason: &'a dyn std::fmt::Display,
    },
    SwiftSyncComplete {
        height: usize,
        hash: bitcoin_hashes::sha256d::Hash,
        coins: u64,
        elapsed: std::time::Duration,
    },
    Prune(crate::chain::PruneEvent),
    MempoolWipe {
        evicted: u64,
        height: usize,
        reason: &'a dyn std::fmt::Display,
    },
    MempoolError {
        kind: &'static str,
        reason: &'a dyn std::fmt::Display,
    },
    MempoolReload(crate::mempool_persist::ReloadReport),
    MempoolSave {
        saved: u64,
        omitted: std::num::NonZeroU64,
        bytes: u64,
    },
    FeeEstimatesReload(crate::fee_persist::ReloadReport),
    RelayLag {
        skipped: u64,
    },
    FilterServeError {
        kind: crate::metrics::FilterServeErrorKind,
        reason: &'a dyn std::fmt::Display,
    },
    FilterServeDropped {
        peer: crate::net::RemoteAddrRef<'a>,
        limit: std::num::NonZeroUsize,
    },
    Migrate(crate::storage::MigrationEvent),
    #[cfg(test)]
    ProofFailed {
        peer: crate::net::RemoteAddrRef<'a>,
        height: u32,
        hash: bitcoin_hashes::sha256d::Hash,
        reason: &'a dyn std::fmt::Display,
    },
    PeerCache(PeerCacheWarning<'a>),
    End {
        destination: &'a dyn std::fmt::Display,
        reason: &'a dyn std::fmt::Display,
        wait: std::time::Duration,
    },
    Stopping {
        trigger: StopTrigger<'a>,
        phase: StopPhase,
    },
}

pub enum Last<'a> {
    Exit { reason: &'a dyn std::fmt::Display },
    Stdout { error: &'a std::io::Error },
    Stop { signal: &'a dyn std::fmt::Display },
    StopRpc,
    Panic { reason: &'a dyn std::fmt::Display },
}

fn write_line(out: &mut impl std::io::Write, line: &str) -> Result<(), std::io::Error> {
    out.write_all(line.as_bytes())?;
    out.flush()
}

fn write_line_or_fallback(
    stdout: &mut impl std::io::Write,
    stderr: &mut impl std::io::Write,
    line: &str,
) {
    if write_line(stdout, line).is_err() {
        let _ = write_line(stderr, line);
    }
}

impl Event<'_> {
    pub fn write(&self, out: &mut impl std::io::Write) -> Result<(), std::io::Error> {
        write_line(out, &self.line())
    }

    pub fn write_or_fallback(
        &self,
        stdout: &mut impl std::io::Write,
        stderr: &mut impl std::io::Write,
    ) {
        write_line_or_fallback(stdout, stderr, &self.line());
    }

    fn name(&self) -> &'static str {
        match self {
            Event::Start { .. } => "start",
            Event::Ready { .. } => "ready",
            Event::Asmap { .. } => "asmap",
            Event::Proxy(_) => "proxy",
            Event::Bootstrap(_) => "bootstrap",
            Event::Dial { .. } => "dial",
            Event::Version { .. } => "version",
            Event::V2Fallback { .. } => "v2_fallback",
            Event::Sync { .. } => "sync",
            Event::Tip { .. } => "tip",
            Event::Reorg { .. } => "reorg",
            Event::Block { .. } => "block",
            Event::InitialSync { .. } => "initial_sync",
            Event::Stall { .. } => "stall",
            Event::StaleTip { .. } => "stale_tip",
            Event::Metrics { .. } => "metrics",
            Event::Rpc { .. } => "rpc",
            Event::RpcExposed { .. } => "rpc_exposed",
            Event::RpcFailure { .. } => "rpc_failure",
            Event::RpcDenied { .. } => "rpc_denied",
            Event::Zmq { .. } => "zmq",
            Event::ZmqExposed { .. } => "zmq_exposed",
            Event::ZmqFailure { .. } => "zmq_failure",
            Event::ZmqSaturated { .. } => "zmq_saturated",
            Event::ZmqDropped { .. } => "zmq_dropped",
            Event::Electrum { .. } => "electrum",
            Event::ElectrumTls { .. } => "electrum_tls",
            Event::ElectrumWs { .. } => "electrum_ws",
            Event::ElectrumWss { .. } => "electrum_wss",
            Event::ElectrumExposed { .. } => "electrum_exposed",
            Event::ElectrumFailure { .. } => "electrum_failure",
            Event::ElectrumSaturated { .. } => "electrum_saturated",
            Event::ElectrumPeerLimited { .. } => "electrum_peer_limited",
            Event::P2pListen { .. } => "p2p_listen",
            Event::TorOnion { .. } => "tor_onion",
            Event::TorFailure { .. } => "tor_failure",
            Event::P2pFailure { .. } => "p2p_failure",
            Event::P2pSaturated { .. } => "p2p_saturated",
            Event::Index { .. } => "index",
            Event::UtreexoBridge { .. } => "utreexo_bridge",
            Event::UtreexoRebuild { .. } => "utreexo_rebuild",
            Event::UtreexoCheckpoint { .. } => "utreexo_checkpoint",
            Event::UtreexoStopped { .. } => "utreexo_stopped",
            Event::SwiftSyncComplete { .. } => "swiftsync_complete",
            Event::Prune(_) => "prune",
            Event::MempoolWipe { .. } => "mempool_wipe",
            Event::MempoolError { .. } => "mempool_error",
            Event::MempoolReload(_) => "mempool_reload",
            Event::MempoolSave { .. } => "mempool_save",
            Event::FeeEstimatesReload(_) => "fee_estimates_reload",
            Event::RelayLag { .. } => "relay_lag",
            Event::FilterServeError { .. } => "filter_serve_error",
            Event::FilterServeDropped { .. } => "filter_serve_dropped",
            Event::Migrate(_) => "migrate",
            #[cfg(test)]
            Event::ProofFailed { .. } => "proof_failed",
            Event::PeerCache(_) => "peer_cache",
            Event::End { .. } => "end",
            Event::Stopping { .. } => "stopping",
        }
    }

    fn level(&self) -> Level {
        match self {
            Event::Start { .. }
            | Event::Ready { .. }
            | Event::Asmap { .. }
            | Event::Proxy(_)
            | Event::Dial { .. }
            | Event::Version { .. }
            | Event::Sync { .. }
            | Event::Tip { .. }
            | Event::Block { .. }
            | Event::InitialSync { .. }
            | Event::Metrics { .. }
            | Event::Rpc { .. }
            | Event::Zmq { .. }
            | Event::Electrum { .. }
            | Event::ElectrumTls { .. }
            | Event::ElectrumWs { .. }
            | Event::ElectrumWss { .. }
            | Event::P2pListen { .. }
            | Event::TorOnion { .. }
            | Event::Index { .. }
            | Event::UtreexoBridge { .. }
            | Event::UtreexoCheckpoint { .. }
            | Event::SwiftSyncComplete { .. }
            | Event::Prune(_)
            | Event::MempoolReload(_)
            | Event::FeeEstimatesReload(_)
            | Event::Migrate(_)
            | Event::Stopping { .. } => Level::Info,
            Event::Bootstrap(_)
            | Event::V2Fallback { .. }
            | Event::Reorg { .. }
            | Event::Stall { .. }
            | Event::StaleTip { .. }
            | Event::RpcExposed { .. }
            | Event::RpcFailure { .. }
            | Event::RpcDenied { .. }
            | Event::ZmqExposed { .. }
            | Event::ZmqFailure { .. }
            | Event::ZmqSaturated { .. }
            | Event::ZmqDropped { .. }
            | Event::ElectrumExposed { .. }
            | Event::ElectrumFailure { .. }
            | Event::ElectrumSaturated { .. }
            | Event::ElectrumPeerLimited { .. }
            | Event::TorFailure { .. }
            | Event::P2pFailure { .. }
            | Event::P2pSaturated { .. }
            | Event::MempoolWipe { .. }
            | Event::MempoolError { .. }
            | Event::MempoolSave { .. }
            | Event::RelayLag { .. }
            | Event::FilterServeError { .. }
            | Event::FilterServeDropped { .. }
            | Event::PeerCache(_)
            | Event::End { .. }
            | Event::UtreexoRebuild { .. } => Level::Warn,
            Event::UtreexoStopped { .. } => Level::Error,
            #[cfg(test)]
            Event::ProofFailed { .. } => Level::Warn,
        }
    }

    fn line(&self) -> String {
        let mut line = Line::new(self.level(), self.name());
        match *self {
            Event::Start {
                version,
                network,
                transport,
                script_threads,
                datadir,
                config,
            } => {
                line.field("version", version);
                line.field("network", network.dir_name());
                line.field("transport", transport.name());
                line.field("script_threads", script_threads.get());
                match datadir {
                    Some(datadir) => line.field("datadir", datadir.display()),
                    None => line.field("storage", "memory"),
                }
                if let Some((path, source)) = config {
                    line.field("config", path.display());
                    line.field("config_source", source.name());
                }
            }
            Event::Ready {
                headers,
                blocks,
                hash,
                elapsed,
                indexes,
            } => {
                line.field("headers", headers);
                line.field("blocks", blocks);
                line.field("hash", crate::chain::hash_display(hash));
                line.field("elapsed_ms", elapsed.as_millis());
                if let Some(height) = indexes.blockfilter {
                    line.field("blockfilter", height);
                }
                if let Some(transactions) = indexes.transactions {
                    line.field("txpos", transactions.txpos);
                    line.field("txid", transactions.txid);
                }
                if let Some(height) = indexes.electrum {
                    line.field("electrum", height);
                }
            }
            Event::Asmap { source, asmap } => {
                match source {
                    AsmapSource::Embedded => line.field("source", "embedded"),
                    AsmapSource::File(path) => line.field("source", path.display()),
                }
                line.field("bytes", asmap.byte_len());
                line.field("version", crate::chain::hash_display(asmap.version()));
            }
            Event::Proxy(config) => {
                line.field("onlynet", config.onlynet);
                if let Some(proxy) = config.proxy {
                    line.field("proxy", proxy);
                }
                if let Some(onion) = config.onion {
                    line.field("onion", onion);
                }
            }
            Event::Bootstrap(warning) => {
                line.field("reason", warning.reason());
            }
            Event::Dial {
                destination,
                role,
                asn,
                failure,
            } => {
                line.field("destination", destination);
                if let Some(role) = role {
                    line.field("role", role.name());
                }
                if let Some(asn) = asn {
                    line.field("asn", asn);
                }
                if let Some(failure) = failure {
                    line.field("address", failure.address);
                    line.field("attempt", failure.attempt);
                    line.field("addresses", failure.addresses);
                    line.field("reason", failure.error);
                }
            }
            Event::Version {
                peer,
                role,
                asn,
                version,
                session_id,
            } => {
                line.field("peer", peer);
                line.field("version", version.version());
                line.field("services", format_args!("{:016x}", version.services()));
                line.field("user_agent", version.user_agent());
                line.field("start_height", version.start_height());
                line.field("relay", version.relay());
                line.field("role", role.name());
                if let Some(asn) = asn {
                    line.field("asn", asn);
                }
                match session_id {
                    Some(session_id) => {
                        line.field("transport", "v2");
                        line.field("session_id", SessionIdDisplay(session_id));
                    }
                    None => line.field("transport", "v1"),
                }
            }
            Event::V2Fallback { peer } => line.field("peer", peer),
            Event::Sync { peer, progress } => {
                line.field("peer", peer);
                line.field("phase", progress.phase.name());
                line.field("height", progress.height);
            }
            Event::Tip { peer, tip } => {
                line.field("peer", peer);
                line.field("height", tip.height());
                line.field("hash", tip.hash_display());
                line.field("work", tip.work());
            }
            Event::Reorg {
                peer,
                fork_height,
                old_tip,
                new_tip,
                disconnected,
            } => {
                if let Some(peer) = peer {
                    line.field("peer", peer);
                }
                line.field("fork_height", fork_height);
                line.field("old_height", old_tip.height());
                line.field("new_height", new_tip.height());
                line.field("disconnected", disconnected);
                line.field("old_hash", old_tip.hash_display());
                line.field("new_hash", new_tip.hash_display());
            }
            Event::Block { peer, block } => {
                if let Some(peer) = peer {
                    line.field("peer", peer);
                }
                line.field("height", block.height());
                line.field("hash", block.hash_display());
                line.field("transactions", block.transactions_count());
            }
            Event::InitialSync {
                blocks,
                elapsed,
                totals,
            } => {
                let mut line = line.into_numeric();
                let elapsed_ms = duration_millis_floor(elapsed);
                let prefetch_ms = nanos_to_millis_floor(totals.prefetch_nanos_total);
                let block_connect_ms = nanos_to_millis_floor(totals.block_connect_nanos_total);
                let script_wait_ms = nanos_to_millis_floor(totals.script_wait_nanos_total);
                let flush_ms = nanos_to_millis_floor(totals.flush_nanos_total);
                let compaction_ms = nanos_to_millis_floor(totals.compaction_nanos_total);
                let checkpoint_ms = nanos_to_millis_floor(totals.checkpoint_nanos_total);
                let false_positives = totals.forest_filter_false_positives_total;
                line.field("blocks", blocks.get());
                line.field("elapsed_ms", elapsed_ms);
                line.field("prefetches", totals.prefetches_total);
                line.field("prefetch_ms", prefetch_ms);
                line.field("block_connects", totals.block_connects_total);
                line.field("block_connect_ms", block_connect_ms);
                line.field("script_waits", totals.script_waits_total);
                line.field("script_wait_ms", script_wait_ms);
                line.field("flushes", totals.flushes_total);
                line.field("flush_ms", flush_ms);
                line.field("compactions", totals.compactions_total);
                line.field("compaction_ms", compaction_ms);
                line.field("checkpoints", totals.checkpoints_total);
                line.field("checkpoint_ms", checkpoint_ms);
                line.field("forest_lookups", totals.forest_lookups_total);
                line.field("forest_grid_reads", totals.forest_grid_reads_total);
                line.field("false_positives", false_positives);
                return line.end();
            }
            Event::Stall { peer, stall } => {
                assert!(stall.elapsed() >= stall.kind().warn_after());
                line.field("peer", peer);
                line.field("kind", stall.kind().name());
                line.field("elapsed_s", stall.elapsed().as_secs());
            }
            Event::StaleTip {
                height,
                tip_age_secs,
            } => {
                line.field("height", height);
                line.field("tip_age_s", tip_age_secs);
            }
            Event::Metrics { address } => line.field("address", address),
            Event::Rpc {
                address,
                cookie,
                allow_list,
                whitelist,
                rest,
            } => {
                line.field("address", address);
                if let Some(cookie) = cookie {
                    line.field("cookie", cookie.display());
                }
                if rest {
                    line.field("rest", true);
                }
                line.field("allowip", allow_list.scope().name());
                line.field("allowip_count", allow_list.entry_count());
                line.field("whitelist_rules", whitelist.rule_count());
                line.field("default_allow", whitelist.default_allow());
            }
            Event::RpcExposed { address, rest } => {
                line.field("address", address);
                if rest {
                    line.field("rest", true);
                    line.field("reason", RPC_REST_EXPOSED_REASON);
                } else {
                    line.field("reason", RPC_EXPOSED_REASON);
                }
            }
            Event::RpcFailure { kind } => line.field("kind", kind.name()),
            Event::RpcDenied { denial, suppressed } => {
                line.field("reason", denial.reason().name());
                match denial {
                    crate::rpc::Denial::AllowIp { peer }
                    | crate::rpc::Denial::AllowIpDropped { peer }
                    | crate::rpc::Denial::Auth { peer } => {
                        line.field("peer", peer);
                    }
                    crate::rpc::Denial::Whitelist { user, method }
                    | crate::rpc::Denial::WhitelistDefault { user, method } => {
                        line.field("user", user);
                        line.field("method", method);
                    }
                }
                if let Some(suppressed) = suppressed {
                    line.field("suppressed", suppressed);
                }
            }
            Event::Zmq { topic, address } => {
                line.field("topic", topic.name());
                line.field("address", address);
            }
            Event::ZmqExposed { address } => {
                assert!(!address.ip().to_canonical().is_loopback());
                line.field("address", address);
                line.field("reason", ZMQ_EXPOSED_REASON);
            }
            Event::ZmqFailure { kind } => line.field("kind", kind.name()),
            Event::ZmqSaturated { limit } => {
                line.field("connections", limit);
                line.field("limit", limit);
            }
            Event::ZmqDropped {
                topic,
                reason,
                dropped,
            } => {
                line.field("topic", topic.name());
                line.field("reason", reason.name());
                line.field("dropped", dropped);
            }
            Event::Electrum { address } => line.field("address", address),
            Event::ElectrumTls { address } => line.field("address", address),
            Event::ElectrumWs { address } => line.field("address", address),
            Event::ElectrumWss { address } => line.field("address", address),
            Event::ElectrumExposed { address } => {
                assert!(!address.ip().to_canonical().is_loopback());
                line.field("address", address);
                line.field("reason", ELECTRUM_EXPOSED_REASON);
            }
            Event::ElectrumFailure { kind } => line.field("kind", kind.name()),
            Event::ElectrumSaturated { limit } => {
                line.field("connections", limit);
                line.field("limit", limit);
            }
            Event::ElectrumPeerLimited {
                peer,
                limit,
                suppressed,
            } => {
                assert!(limit.get() <= crate::electrum::CONNECTIONS_MAX);
                line.field("peer", peer.to_canonical());
                line.field("limit", limit);
                if let Some(suppressed) = suppressed {
                    line.field("suppressed", suppressed);
                }
            }
            Event::P2pListen {
                address,
                inbound_slots,
                max_connections,
            } => {
                assert_ne!(address.port(), 0);
                assert!(inbound_slots.get() < max_connections.get());
                assert!(max_connections.get() <= crate::p2p_bounds::PEERS_COUNT_MAX);
                line.field("address", address);
                line.field("inbound_slots", inbound_slots);
                line.field("max_connections", max_connections);
            }
            Event::TorOnion {
                address,
                target,
                socks,
            } => {
                assert!(address.ip().is_none());
                assert_ne!(address.port(), 0);
                line.field("address", address);
                line.field("target", target);
                if let Some(socks) = socks {
                    line.field("socks", socks);
                }
            }
            Event::TorFailure { reason, wait } => {
                line.field("reason", reason);
                line.field("wait_ms", wait.as_millis());
            }
            Event::P2pFailure { kind } => line.field("kind", kind.name()),
            Event::P2pSaturated { limit } => {
                line.field("connections", limit);
                line.field("limit", limit);
            }
            Event::Index { name, height } => {
                line.field("name", name);
                line.field("height", height);
            }
            Event::UtreexoBridge {
                height,
                blocks_per_sec,
                grid_blocks,
            } => {
                line.field("height", height);
                line.field("blocks_per_sec", format_args!("{blocks_per_sec:.1}"));
                line.field("grid_blocks", grid_blocks);
            }
            Event::UtreexoRebuild {
                height,
                undo_bound,
                reason,
            } => {
                line.field("height", height);
                line.field("undo_bound", undo_bound);
                line.field("reason", reason);
            }
            Event::UtreexoCheckpoint {
                height,
                hash,
                leaves,
                matched,
            } => {
                line.field("result", if matched { "match" } else { "mismatch" });
                line.field("height", height);
                line.field("hash", crate::chain::hash_display(hash));
                line.field("leaves", leaves);
            }
            Event::UtreexoStopped { height, reason } => {
                line.field("height", height);
                line.field("reason", reason);
            }
            Event::SwiftSyncComplete {
                height,
                hash,
                coins,
                elapsed,
            } => {
                line.field("height", height);
                line.field("hash", crate::chain::hash_display(hash));
                line.field("coins", coins);
                line.field("elapsed_ms", elapsed.as_millis());
            }
            Event::Prune(event) => {
                line.field("mode", event.mode.name());
                line.field("prune_height", event.prune_height);
                line.field("size_on_disk_bytes", event.size_on_disk_bytes);
            }
            Event::MempoolWipe {
                evicted,
                height,
                reason,
            } => {
                line.field("evicted", evicted);
                line.field("height", height);
                line.field("reason", reason);
            }
            Event::MempoolError { kind, reason } => {
                line.field("kind", kind);
                line.field("reason", reason);
            }
            Event::MempoolReload(report) => {
                line.field("loaded", report.loaded);
                line.field("expired", report.expired);
                line.field("rejected", report.rejected);
                line.field("errors", report.errors);
            }
            Event::MempoolSave {
                saved,
                omitted,
                bytes,
            } => {
                line.field("saved", saved);
                line.field("omitted", omitted);
                line.field("bytes", bytes);
            }
            Event::FeeEstimatesReload(report) => {
                assert!(usize::from(report.gap()) <= crate::fee_estimator::STALE_GAP_MAX);
                assert!(
                    report
                        .best_height()
                        .checked_add(u64::from(report.gap()))
                        .is_some()
                );
                line.field("best_height", report.best_height());
                line.field("gap", report.gap());
            }
            Event::RelayLag { skipped } => line.field("skipped", skipped),
            Event::FilterServeError { kind, reason } => {
                line.field("kind", kind.name());
                line.field("reason", reason);
            }
            Event::FilterServeDropped { peer, limit } => {
                line.field("peer", peer);
                line.field("limit", limit.get());
            }
            Event::Migrate(event) => match event {
                crate::storage::MigrationEvent::Start {
                    from,
                    to,
                    headers,
                    blocks,
                } => {
                    line.field("phase", "start");
                    line.field("from", from);
                    line.field("to", to);
                    line.field("headers", headers);
                    line.field("blocks", blocks);
                }
                crate::storage::MigrationEvent::Replay {
                    from,
                    to,
                    height,
                    blocks,
                } => {
                    line.field("phase", "replay");
                    line.field("from", from);
                    line.field("to", to);
                    line.field("height", height);
                    line.field("blocks", blocks);
                }
                crate::storage::MigrationEvent::Done {
                    from,
                    to,
                    headers,
                    blocks,
                } => {
                    line.field("phase", "done");
                    line.field("from", from);
                    line.field("to", to);
                    line.field("headers", headers);
                    line.field("blocks", blocks);
                }
                crate::storage::MigrationEvent::Recover {
                    from,
                    to,
                    headers,
                    blocks,
                } => {
                    line.field("phase", "recover");
                    line.field("from", from);
                    line.field("to", to);
                    line.field("headers", headers);
                    line.field("blocks", blocks);
                }
            },
            #[cfg(test)]
            Event::ProofFailed {
                peer,
                height,
                hash,
                reason,
            } => {
                line.field("peer", peer);
                line.field("height", height);
                line.field("hash", crate::chain::hash_display(hash));
                line.field("reason", reason);
            }
            Event::PeerCache(warning) => {
                let (file, action) = match warning {
                    PeerCacheWarning::AddrManSave(_) => ("addrman.dat", "save"),
                    PeerCacheWarning::AddrManReset => ("addrman.dat", "reset"),
                    PeerCacheWarning::AnchorsReset => ("anchors.dat", "reset"),
                    PeerCacheWarning::BanListSave(_) => ("banlist.json", "save"),
                    PeerCacheWarning::BanListReset => ("banlist.json", "reset"),
                    PeerCacheWarning::MempoolReset(_) => ("mempool.dat", "reset"),
                    PeerCacheWarning::FeeEstimatesReset(_) => ("fee_estimates.dat", "reset"),
                };
                line.field("file", file);
                line.field("action", action);
                match warning {
                    PeerCacheWarning::AddrManSave(error) | PeerCacheWarning::BanListSave(error) => {
                        line.field("reason", error)
                    }
                    PeerCacheWarning::AddrManReset
                    | PeerCacheWarning::AnchorsReset
                    | PeerCacheWarning::BanListReset => line.field("reason", "corrupt"),
                    PeerCacheWarning::MempoolReset(error) => line.field("reason", error.reason()),
                    PeerCacheWarning::FeeEstimatesReset(reason) => {
                        line.field("reason", reason.reason())
                    }
                }
            }
            Event::End {
                destination,
                reason,
                wait,
            } => {
                line.field("destination", destination);
                line.field("reason", reason);
                line.field("wait_ms", wait.as_millis());
            }
            Event::Stopping { trigger, phase } => {
                match trigger {
                    StopTrigger::Signal(signal) => line.field("signal", signal),
                    StopTrigger::Rpc => line.field("reason", "rpc"),
                }
                line.field("phase", phase.name());
            }
        }
        line.end()
    }
}

impl Last<'_> {
    pub fn write(&self, stdout: &mut impl std::io::Write, stderr: &mut impl std::io::Write) {
        let line = self.line();
        match self {
            Last::Exit { .. } | Last::Stop { .. } | Last::StopRpc | Last::Panic { .. } => {
                write_line_or_fallback(stdout, stderr, &line);
            }
            Last::Stdout { .. } => {
                let _ = write_line(stderr, &line);
            }
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Last::Exit { .. } | Last::Stdout { .. } => "exit",
            Last::Stop { .. } | Last::StopRpc => "stop",
            Last::Panic { .. } => "panic",
        }
    }

    fn level(&self) -> Level {
        match self {
            Last::Stop { .. } | Last::StopRpc => Level::Info,
            Last::Exit { .. } | Last::Stdout { .. } | Last::Panic { .. } => Level::Error,
        }
    }

    fn line(&self) -> String {
        let mut line = Line::new(self.level(), self.name());
        match *self {
            Last::Exit { reason } | Last::Panic { reason } => line.field("reason", reason),
            Last::Stdout { error } => line.field("reason", format_args!("stdout: {error}")),
            Last::Stop { signal } => line.field("signal", signal),
            Last::StopRpc => line.field("reason", "rpc"),
        }
        line.end()
    }
}

pub const DEBUG_CATEGORIES_MAX: usize = 64;

const _: () = assert!(DEBUG_CATEGORIES_MAX == u64::BITS as usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DebugCategory {
    Addrman = 0,
    BlockStorage = 1,
    CmpctBlock = 2,
    EstimateFee = 3,
    Http = 4,
    Mempool = 5,
    MempoolRej = 6,
    Net = 7,
    Proxy = 8,
    Prune = 9,
    Rpc = 10,
    Scan = 11,
    Tor = 12,
    Validation = 13,
    Zmq = 14,
}

impl DebugCategory {
    pub const ALL: &[DebugCategory] = &[
        DebugCategory::Addrman,
        DebugCategory::BlockStorage,
        DebugCategory::CmpctBlock,
        DebugCategory::EstimateFee,
        DebugCategory::Http,
        DebugCategory::Mempool,
        DebugCategory::MempoolRej,
        DebugCategory::Net,
        DebugCategory::Proxy,
        DebugCategory::Prune,
        DebugCategory::Rpc,
        DebugCategory::Scan,
        DebugCategory::Tor,
        DebugCategory::Validation,
        DebugCategory::Zmq,
    ];

    pub const ALL_MASK: u64 = all_debug_categories_mask();

    pub const fn name(self) -> &'static str {
        match self {
            DebugCategory::Addrman => "addrman",
            DebugCategory::BlockStorage => "blockstorage",
            DebugCategory::CmpctBlock => "cmpctblock",
            DebugCategory::EstimateFee => "estimatefee",
            DebugCategory::Http => "http",
            DebugCategory::Mempool => "mempool",
            DebugCategory::MempoolRej => "mempoolrej",
            DebugCategory::Net => "net",
            DebugCategory::Proxy => "proxy",
            DebugCategory::Prune => "prune",
            DebugCategory::Rpc => "rpc",
            DebugCategory::Scan => "scan",
            DebugCategory::Tor => "tor",
            DebugCategory::Validation => "validation",
            DebugCategory::Zmq => "zmq",
        }
    }

    pub const fn bit(self) -> u64 {
        let index = self as usize;
        assert!(index < DebugCategory::ALL.len());
        assert!(index < DEBUG_CATEGORIES_MAX);
        1_u64 << (self as u8)
    }

    pub const fn parse(name: &str) -> Option<DebugCategory> {
        let mut index = 0;
        while index < DebugCategory::ALL.len() {
            let category = DebugCategory::ALL[index];
            if str_eq(category.name(), name) {
                return Some(category);
            }
            index += 1;
        }
        None
    }
}

const fn str_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

const fn is_ascii_lowercase_alnum(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit()) {
            return false;
        }
        index += 1;
    }
    true
}

const fn all_debug_categories_mask() -> u64 {
    assert!(!DebugCategory::ALL.is_empty());
    assert!(DebugCategory::ALL.len() <= DEBUG_CATEGORIES_MAX);
    let mut mask = 0_u64;
    let mut index = 0;
    while index < DebugCategory::ALL.len() {
        let category = DebugCategory::ALL[index];
        assert!(category as usize == index);
        let name = category.name();
        assert!(!name.is_empty());
        assert!(is_ascii_lowercase_alnum(name));
        assert!(!str_eq(name, "all"));
        assert!(!str_eq(name, "1"));
        assert!(!str_eq(name, "none"));
        assert!(!str_eq(name, "0"));
        let bit = category.bit();
        assert!(mask & bit == 0);
        mask |= bit;
        let mut other = 0;
        while other < index {
            assert!(!str_eq(DebugCategory::ALL[other].name(), name));
            other += 1;
        }
        index += 1;
    }
    mask
}

const _: () = assert!(DebugCategory::ALL_MASK != 0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DebugCategories(u64);

impl DebugCategories {
    pub const EMPTY: DebugCategories = DebugCategories(0);
    pub const ALL: DebugCategories = DebugCategories(DebugCategory::ALL_MASK);

    const fn from_masked(raw: u64) -> Self {
        assert!(raw & !DebugCategory::ALL_MASK == 0);
        Self(raw)
    }

    pub const fn is_enabled(self, category: DebugCategory) -> bool {
        assert!(self.0 & !DebugCategory::ALL_MASK == 0);
        (self.0 & category.bit()) != 0
    }

    pub const fn is_empty(self) -> bool {
        assert!(self.0 & !DebugCategory::ALL_MASK == 0);
        self.0 == 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CategorySelection {
    All,
    None,
    Category(DebugCategory),
}

impl CategorySelection {
    pub fn parse(name: &str) -> Option<CategorySelection> {
        match name {
            "all" | "1" => Some(CategorySelection::All),
            "none" | "0" => Some(CategorySelection::None),
            _ => DebugCategory::parse(name).map(CategorySelection::Category),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebugCategoryUpdate {
    keep_mask: u64,
    set_mask: u64,
}

impl DebugCategoryUpdate {
    pub const fn identity() -> Self {
        Self {
            keep_mask: DebugCategory::ALL_MASK,
            set_mask: 0,
        }
    }

    pub const fn is_identity(self) -> bool {
        self.assert_invariants();
        self.keep_mask == DebugCategory::ALL_MASK && self.set_mask == 0
    }

    pub fn include(&mut self, selection: CategorySelection) {
        self.assert_invariants();
        match selection {
            CategorySelection::All => {
                self.keep_mask = 0;
                self.set_mask = DebugCategory::ALL_MASK;
            }
            CategorySelection::None => {
                self.keep_mask = 0;
                self.set_mask = 0;
            }
            CategorySelection::Category(category) => {
                let bit = category.bit();
                self.keep_mask &= !bit;
                self.set_mask |= bit;
            }
        }
        self.assert_invariants();
    }

    pub fn exclude(&mut self, selection: CategorySelection) {
        self.assert_invariants();
        match selection {
            CategorySelection::All => {
                self.keep_mask = 0;
                self.set_mask = 0;
            }
            CategorySelection::None => {
                self.keep_mask = 0;
                self.set_mask = DebugCategory::ALL_MASK;
            }
            CategorySelection::Category(category) => {
                let bit = category.bit();
                self.keep_mask &= !bit;
                self.set_mask &= !bit;
            }
        }
        self.assert_invariants();
    }

    pub const fn apply(self, current: DebugCategories) -> DebugCategories {
        self.assert_invariants();
        assert!(current.0 & !DebugCategory::ALL_MASK == 0);
        DebugCategories::from_masked((current.0 & self.keep_mask) | self.set_mask)
    }

    const fn assert_invariants(self) {
        assert!(self.keep_mask & !DebugCategory::ALL_MASK == 0);
        assert!(self.set_mask & !DebugCategory::ALL_MASK == 0);
        assert!(self.keep_mask & self.set_mask == 0);
    }
}

struct DebugCategoryMask(std::sync::atomic::AtomicU64);

impl DebugCategoryMask {
    const fn new() -> Self {
        Self(std::sync::atomic::AtomicU64::new(0))
    }

    fn is_enabled(&self, category: DebugCategory) -> bool {
        let raw = self.0.load(std::sync::atomic::Ordering::Acquire);
        assert!(raw & !DebugCategory::ALL_MASK == 0);
        (raw & category.bit()) != 0
    }

    fn categories(&self) -> DebugCategories {
        DebugCategories::from_masked(self.0.load(std::sync::atomic::Ordering::Acquire))
    }

    fn apply_update(&self, update: DebugCategoryUpdate) -> DebugCategories {
        if update.is_identity() {
            return self.categories();
        }
        let updated = self.0.try_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |current| Some(update.apply(DebugCategories::from_masked(current)).0),
        );
        let previous = updated.expect("try_update closure always returns Some");
        update.apply(DebugCategories::from_masked(previous))
    }
}

static DEBUG_CATEGORIES: DebugCategoryMask = DebugCategoryMask::new();

pub fn debug_category_enabled(category: DebugCategory) -> bool {
    DEBUG_CATEGORIES.is_enabled(category)
}

pub fn debug_categories() -> DebugCategories {
    DEBUG_CATEGORIES.categories()
}

pub fn update_debug_categories(update: DebugCategoryUpdate) -> DebugCategories {
    DEBUG_CATEGORIES.apply_update(update)
}

pub fn write_debug(
    category: DebugCategory,
    message: &str,
    out: &mut impl std::io::Write,
) -> Result<bool, std::io::Error> {
    if !debug_category_enabled(category) {
        return Ok(false);
    }
    let line = debug_line(category, message);
    write_line(out, &line)?;
    Ok(true)
}

fn debug_line(category: DebugCategory, message: &str) -> String {
    let mut line = Line::new(Level::Debug, "debug");
    line.field("category", category.name());
    line.field("message", message);
    line.end()
}

#[derive(Clone, Copy)]
enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }
}

fn assert_valid_key(key: &'static str) {
    assert!(!key.is_empty());
    assert!(key.len() <= KEY_LENGTH_MAX, "{key}");
    assert!(
        key.bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
        "{key}"
    );
}

struct Line {
    text: String,
    fields_count: usize,
}

impl Line {
    fn new(level: Level, event: &'static str) -> Self {
        let mut line = Self {
            text: String::new(),
            fields_count: 0,
        };
        line.field("level", level.name());
        line.field("event", event);
        assert!(line.text.len() <= PREFIX_LENGTH_MAX, "{event}");
        line
    }

    fn into_numeric(self) -> NumericLine {
        assert_eq!(self.fields_count, 2);
        NumericLine {
            text: self.text,
            fields_count: self.fields_count,
        }
    }

    fn field(&mut self, key: &'static str, value: impl std::fmt::Display) {
        assert!(
            self.fields_count < FIELDS_COUNT_MAX,
            "{key}: too many fields"
        );
        assert_valid_key(key);
        if self.fields_count > 0 {
            self.text.push(' ');
        }
        self.fields_count += 1;
        self.text.push_str(key);
        self.text.push('=');

        let mut capped = Capped::default();
        let written = write!(capped, "{value}");
        assert!(written.is_ok(), "{key}: the value failed to write");
        let Capped {
            text: mut value_text,
            cut,
        } = capped;
        if cut {
            value_text.push_str(CUT_MARK);
        }
        let quoted = value_text.is_empty() || value_text.chars().any(quotes);
        if !quoted {
            self.text.push_str(&value_text);
            return;
        }
        self.text.push('"');
        for character in value_text.chars() {
            match character {
                '"' => self.text.push_str("\\\""),
                '\\' => self.text.push_str("\\\\"),
                '\n' => self.text.push_str("\\n"),
                '\r' => self.text.push_str("\\r"),
                '\t' => self.text.push_str("\\t"),
                character if character.is_control() => {
                    let written = write!(self.text, "\\u{:04x}", u32::from(character));
                    assert!(written.is_ok());
                }
                character => self.text.push(character),
            }
        }
        self.text.push('"');
    }

    fn end(mut self) -> String {
        assert!(self.fields_count >= 2, "{}", self.fields_count);
        assert!(!self.text.contains('\n'), "{:?}", self.text);
        self.text.push('\n');
        assert!(self.text.len() <= LINE_LENGTH_MAX, "{}", self.text.len());
        self.text
    }
}

struct NumericLine {
    text: String,
    fields_count: usize,
}

impl NumericLine {
    fn field(&mut self, key: &'static str, value: u64) {
        assert!(
            self.fields_count < NUMERIC_FIELDS_COUNT_MAX,
            "{key}: too many fields"
        );
        assert_valid_key(key);
        assert!(self.fields_count >= 2);
        self.text.push(' ');
        self.fields_count += 1;
        self.text.push_str(key);
        self.text.push('=');
        let value_start = self.text.len();
        let written = write!(self.text, "{value}");
        assert!(written.is_ok(), "{key}: the value failed to write");
        assert!(
            self.text.len() - value_start <= NUMERIC_VALUE_LENGTH_MAX,
            "{key}: numeric value too long"
        );
    }

    fn end(mut self) -> String {
        assert!(self.fields_count >= 2, "{}", self.fields_count);
        assert!(!self.text.contains('\n'), "{:?}", self.text);
        self.text.push('\n');
        assert!(
            self.text.len() <= NUMERIC_LINE_LENGTH_MAX,
            "{}",
            self.text.len()
        );
        self.text
    }
}

fn quotes(character: char) -> bool {
    match character {
        ' ' | '=' | '"' => true,
        character => character.is_control(),
    }
}

struct SessionIdDisplay([u8; crate::bip324::SESSION_ID_LEN]);

impl std::fmt::Display for SessionIdDisplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Capped {
    text: String,
    cut: bool,
}

impl std::fmt::Write for Capped {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        if self.cut {
            return Ok(());
        }
        for character in text.chars() {
            if self.text.len() + character.len_utf8() <= VALUE_LENGTH_MAX {
                self.text.push(character);
            } else {
                self.cut = true;
                break;
            }
        }
        assert!(self.text.len() <= VALUE_LENGTH_MAX, "{}", self.text.len());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    const PEER: std::net::SocketAddr =
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 18444);

    fn line(event: super::Event<'_>) -> String {
        let mut out = Vec::new();
        event.write(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn last_line(event: super::Last<'_>) -> String {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        event.write(&mut stdout, &mut stderr);
        assert_eq!(stderr, b"");
        String::from_utf8(stdout).unwrap()
    }

    fn value(text: &str) -> String {
        let line = last_line(super::Last::Exit { reason: &text });
        let value = line
            .strip_prefix("level=error event=exit reason=")
            .and_then(|value| value.strip_suffix('\n'));
        value.unwrap().to_owned()
    }

    #[test]
    fn each_event_has_its_level_its_name_and_its_fields() {
        let mut payload: &[u8] = &crate::fixtures::version_payload();
        let version: crate::protocol::Version =
            crate::serialize::Decode::decode(&mut payload).unwrap();
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let tip = chain.tip();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let coinbase = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig: vec![0x51, 0x00],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: Vec::new(),
            }],
            0,
        )
        .unwrap();
        let block_header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase.txid().to_byte_array(),
            time: genesis.time + 1,
            ..genesis
        });
        let raw_block = crate::block::Block {
            header: block_header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        };
        let mut block_bytes = Vec::new();
        crate::serialize::Encode::encode(&raw_block, &mut block_bytes);
        chain
            .extend(
                crate::fixtures::headers_batch(&[block_header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let mut block_input = block_bytes.as_slice();
        let decoded_header: crate::block::BlockHeader =
            crate::serialize::Decode::decode(&mut block_input).unwrap();
        let block_position = chain.block_position(std::num::NonZeroUsize::MIN).unwrap();
        let checked = crate::block::MatchedHeader::new(block_position, decoded_header)
            .unwrap()
            .decode_body(&mut block_input)
            .unwrap()
            .check()
            .unwrap();
        let (block, rest) = chain.connect_blocks(&checked, &[]).unwrap();
        assert!(rest.is_empty());
        let block_expected = format!(
            "level=info event=block peer=127.0.0.1:18444 height=1 hash={} transactions=1",
            block.hash_display()
        );
        let new_tip = chain.tip();
        let reorg_expected = format!(
            "level=warn event=reorg peer=127.0.0.1:18444 fork_height=7 old_height=0 new_height=1 \
             disconnected=2 \
             old_hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206 \
             new_hash={}",
            new_tip.hash_display()
        );
        let embedded_asmap = crate::asmap::Asmap::embedded().unwrap();
        let file_asmap = crate::asmap::Asmap::from_bytes(crate::fixtures::hex(concat!(
            "fb03ec0fb03fc0fe00fb03ec0fb03fc0fe00fb03ec0fb0fffffeff",
            "edb0ffd486e628290000400000400040990100800180040000050006001cf039",
        )))
        .unwrap();
        let asmap_path = std::path::Path::new("/var/lib/elo/ip_asn.dat");
        let destination =
            crate::net::Destination::Address(crate::net::PeerAddress::new(PEER).unwrap());
        let loopback_allow_list = crate::rpc::RpcAllowList::loopback();
        let remote_allow_list = crate::rpc::RpcAllowList::new(vec![
            crate::rpc::RpcAllowIp::parse("127.0.0.1").unwrap(),
            crate::rpc::RpcAllowIp::parse("10.0.0.0/24").unwrap(),
            crate::rpc::RpcAllowIp::parse("::1").unwrap(),
        ]);
        let default_whitelist = crate::rpc::RpcWhitelist::default();
        let strict_whitelist = crate::rpc::RpcWhitelist::new(
            &[
                crate::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap(),
                crate::rpc::RpcWhitelistEntry::parse("bob:").unwrap(),
            ],
            false,
        );
        for (event, expected) in [
            (
                super::Event::Asmap {
                    source: super::AsmapSource::Embedded,
                    asmap: &embedded_asmap,
                },
                "level=info event=asmap source=embedded bytes=1519688 \
                 version=68adb8c892c488e6d6fbd55492a314578ce3ea1376f138fea1ef160fcf6fc049",
            ),
            (
                super::Event::Asmap {
                    source: super::AsmapSource::File(asmap_path),
                    asmap: &file_asmap,
                },
                "level=info event=asmap source=/var/lib/elo/ip_asn.dat bytes=59 \
                 version=bafc9da308f45179443bd1d22325400ac9104f741522d003e3fac86700f68895",
            ),
            (
                super::Event::Dial {
                    destination: &destination,
                    role: Some(crate::peer_manager::PeerRole::OutboundFull),
                    asn: Some(std::num::NonZeroU32::new(13_335).unwrap()),
                    failure: None,
                },
                "level=info event=dial destination=127.0.0.1:18444 role=outbound_full asn=13335",
            ),
            (
                super::Event::Dial {
                    destination: &destination,
                    role: None,
                    asn: None,
                    failure: None,
                },
                "level=info event=dial destination=127.0.0.1:18444",
            ),
            (
                super::Event::Dial {
                    destination: &destination,
                    role: Some(crate::peer_manager::PeerRole::Manual),
                    asn: None,
                    failure: Some(crate::net::DialAttempt {
                        address: PEER.into(),
                        attempt: 1,
                        addresses: 3,
                        error: &crate::net::ConnectError::Timeout,
                    }),
                },
                "level=info event=dial destination=127.0.0.1:18444 role=manual \
                 address=127.0.0.1:18444 attempt=1 addresses=3 reason=\"took longer than 5 s\"",
            ),
            (
                super::Event::Version {
                    peer: PEER.into(),
                    role: crate::peer_manager::PeerRole::OutboundFull,
                    asn: Some(std::num::NonZeroU32::new(13_335).unwrap()),
                    version: &version,
                    session_id: None,
                },
                "level=info event=version peer=127.0.0.1:18444 version=70016 \
                 services=0000000000000c09 user_agent=/Satoshi:31.1.0/ start_height=0 relay=true \
                 role=outbound_full asn=13335 transport=v1",
            ),
            (
                super::Event::Version {
                    peer: PEER.into(),
                    role: crate::peer_manager::PeerRole::BlockRelayOnly,
                    asn: None,
                    version: &version,
                    session_id: None,
                },
                "level=info event=version peer=127.0.0.1:18444 version=70016 \
                 services=0000000000000c09 user_agent=/Satoshi:31.1.0/ start_height=0 relay=true \
                 role=block_relay_only transport=v1",
            ),
            (
                super::Event::Version {
                    peer: PEER.into(),
                    role: crate::peer_manager::PeerRole::OutboundFull,
                    asn: Some(std::num::NonZeroU32::new(13_335).unwrap()),
                    version: &version,
                    session_id: Some([
                        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40,
                        0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0xff,
                        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    ]),
                },
                "level=info event=version peer=127.0.0.1:18444 version=70016 \
                 services=0000000000000c09 user_agent=/Satoshi:31.1.0/ start_height=0 relay=true \
                 role=outbound_full asn=13335 transport=v2 \
                 session_id=0123456789abcdef102030405060708090a0b0c0d0e0f0ff0011223344556677",
            ),
            (
                super::Event::V2Fallback { peer: PEER.into() },
                "level=warn event=v2_fallback peer=127.0.0.1:18444",
            ),
            (
                super::Event::StaleTip {
                    height: 840_000,
                    tip_age_secs: 2_100,
                },
                "level=warn event=stale_tip height=840000 tip_age_s=2100",
            ),
            (
                super::Event::Sync {
                    peer: PEER.into(),
                    progress: crate::net::SyncProgress {
                        phase: crate::net::SyncPhase::Presync,
                        height: 2000,
                    },
                },
                "level=info event=sync peer=127.0.0.1:18444 phase=presync height=2000",
            ),
            (
                super::Event::Sync {
                    peer: PEER.into(),
                    progress: crate::net::SyncProgress {
                        phase: crate::net::SyncPhase::Redownload,
                        height: 4000,
                    },
                },
                "level=info event=sync peer=127.0.0.1:18444 phase=redownload height=4000",
            ),
            (
                super::Event::Sync {
                    peer: PEER.into(),
                    progress: crate::net::SyncProgress {
                        phase: crate::net::SyncPhase::Headers,
                        height: 6000,
                    },
                },
                "level=info event=sync peer=127.0.0.1:18444 phase=headers height=6000",
            ),
            (
                super::Event::Tip {
                    peer: PEER.into(),
                    tip: &tip,
                },
                "level=info event=tip peer=127.0.0.1:18444 height=0 \
                 hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206 \
                 work=0000000000000000000000000000000000000000000000000000000000000002",
            ),
            (
                super::Event::Reorg {
                    peer: Some(PEER.into()),
                    fork_height: 7,
                    old_tip: &tip,
                    new_tip: &new_tip,
                    disconnected: 2,
                },
                reorg_expected.as_str(),
            ),
            (
                super::Event::Block {
                    peer: Some(PEER.into()),
                    block: &block,
                },
                block_expected.as_str(),
            ),
            (
                super::Event::Metrics { address: PEER },
                "level=info event=metrics address=127.0.0.1:18444",
            ),
            (
                super::Event::Electrum { address: PEER },
                "level=info event=electrum address=127.0.0.1:18444",
            ),
            (
                super::Event::ElectrumTls { address: PEER },
                "level=info event=electrum_tls address=127.0.0.1:18444",
            ),
            (
                super::Event::ElectrumWs { address: PEER },
                "level=info event=electrum_ws address=127.0.0.1:18444",
            ),
            (
                super::Event::ElectrumWss { address: PEER },
                "level=info event=electrum_wss address=127.0.0.1:18444",
            ),
            (
                super::Event::Rpc {
                    address: PEER,
                    cookie: Some(std::path::Path::new("/var/lib/elo/regtest/.cookie")),
                    allow_list: &loopback_allow_list,
                    whitelist: &default_whitelist,
                    rest: false,
                },
                "level=info event=rpc address=127.0.0.1:18444 \
                 cookie=/var/lib/elo/regtest/.cookie allowip=loopback allowip_count=2 \
                 whitelist_rules=0 default_allow=true",
            ),
            (
                super::Event::Rpc {
                    address: PEER,
                    cookie: Some(std::path::Path::new("/var/lib/my elo/.cookie")),
                    allow_list: &loopback_allow_list,
                    whitelist: &default_whitelist,
                    rest: false,
                },
                "level=info event=rpc address=127.0.0.1:18444 \
                 cookie=\"/var/lib/my elo/.cookie\" allowip=loopback allowip_count=2 \
                 whitelist_rules=0 default_allow=true",
            ),
            (
                super::Event::Rpc {
                    address: PEER,
                    cookie: None,
                    allow_list: &loopback_allow_list,
                    whitelist: &default_whitelist,
                    rest: false,
                },
                "level=info event=rpc address=127.0.0.1:18444 allowip=loopback allowip_count=2 \
                 whitelist_rules=0 default_allow=true",
            ),
            (
                super::Event::Rpc {
                    address: PEER,
                    cookie: None,
                    allow_list: &remote_allow_list,
                    whitelist: &strict_whitelist,
                    rest: true,
                },
                "level=info event=rpc address=127.0.0.1:18444 rest=true allowip=remote \
                 allowip_count=3 whitelist_rules=2 default_allow=false",
            ),
            (
                super::Event::Rpc {
                    address: PEER,
                    cookie: Some(std::path::Path::new("/var/lib/elo/regtest/.cookie")),
                    allow_list: &remote_allow_list,
                    whitelist: &strict_whitelist,
                    rest: true,
                },
                "level=info event=rpc address=127.0.0.1:18444 \
                 cookie=/var/lib/elo/regtest/.cookie rest=true allowip=remote allowip_count=3 \
                 whitelist_rules=2 default_allow=false",
            ),
            (
                super::Event::RpcExposed {
                    address: std::net::SocketAddr::from(([0, 0, 0, 0], 8332)),
                    rest: false,
                },
                "level=warn event=rpc_exposed address=0.0.0.0:8332 reason=\"cleartext HTTP Basic auth on non-loopback address\"",
            ),
            (
                super::Event::RpcExposed {
                    address: std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 18443)),
                    rest: false,
                },
                "level=warn event=rpc_exposed address=[::]:18443 reason=\"cleartext HTTP Basic auth on non-loopback address\"",
            ),
            (
                super::Event::RpcExposed {
                    address: std::net::SocketAddr::from(([0, 0, 0, 0], 8332)),
                    rest: true,
                },
                "level=warn event=rpc_exposed address=0.0.0.0:8332 rest=true reason=\"cleartext HTTP Basic auth and unauthenticated GET /rest/ on non-loopback address\"",
            ),
            (
                super::Event::RpcExposed {
                    address: std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 18443)),
                    rest: true,
                },
                "level=warn event=rpc_exposed address=[::]:18443 rest=true reason=\"cleartext HTTP Basic auth and unauthenticated GET /rest/ on non-loopback address\"",
            ),
            (
                super::Event::RpcFailure {
                    kind: crate::rpc::Failure::Accept,
                },
                "level=warn event=rpc_failure kind=accept",
            ),
            (
                super::Event::RpcFailure {
                    kind: crate::rpc::Failure::Io,
                },
                "level=warn event=rpc_failure kind=io",
            ),
            (
                super::Event::RpcFailure {
                    kind: crate::rpc::Failure::Timeout,
                },
                "level=warn event=rpc_failure kind=timeout",
            ),
            (
                super::Event::RpcFailure {
                    kind: crate::rpc::Failure::Busy,
                },
                "level=warn event=rpc_failure kind=busy",
            ),
            (
                super::Event::Zmq {
                    topic: crate::zmq::Topic::RawBlock,
                    address: &crate::zmq::EndpointAddress::Tcp(std::net::SocketAddr::from((
                        [127, 0, 0, 1],
                        28332,
                    ))),
                },
                "level=info event=zmq topic=rawblock address=127.0.0.1:28332",
            ),
            (
                super::Event::Zmq {
                    topic: crate::zmq::Topic::RawTx,
                    address: &crate::zmq::EndpointAddress::Ipc(
                        crate::zmq::IpcPath::new("/run/elo/rawtx.sock").unwrap(),
                    ),
                },
                "level=info event=zmq topic=rawtx address=ipc:///run/elo/rawtx.sock",
            ),
            (
                super::Event::ZmqExposed {
                    address: std::net::SocketAddr::from(([0, 0, 0, 0], 28332)),
                },
                "level=warn event=zmq_exposed address=0.0.0.0:28332 reason=\"unauthenticated cleartext ZMTP on non-loopback address\"",
            ),
            (
                super::Event::ZmqExposed {
                    address: std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 28333)),
                },
                "level=warn event=zmq_exposed address=[::]:28333 reason=\"unauthenticated cleartext ZMTP on non-loopback address\"",
            ),
            (
                super::Event::ZmqFailure {
                    kind: crate::zmq::Failure::Accept,
                },
                "level=warn event=zmq_failure kind=accept",
            ),
            (
                super::Event::ZmqFailure {
                    kind: crate::zmq::Failure::Io,
                },
                "level=warn event=zmq_failure kind=io",
            ),
            (
                super::Event::ZmqFailure {
                    kind: crate::zmq::Failure::Timeout,
                },
                "level=warn event=zmq_failure kind=timeout",
            ),
            (
                super::Event::ZmqSaturated {
                    limit: std::num::NonZeroUsize::new(64).unwrap(),
                },
                "level=warn event=zmq_saturated connections=64 limit=64",
            ),
            (
                super::Event::ZmqDropped {
                    topic: crate::zmq::Topic::HashBlock,
                    reason: crate::zmq::DropReason::Channel,
                    dropped: std::num::NonZeroU64::new(3).unwrap(),
                },
                "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=3",
            ),
            (
                super::Event::ZmqDropped {
                    topic: crate::zmq::Topic::RawTx,
                    reason: crate::zmq::DropReason::Queue,
                    dropped: std::num::NonZeroU64::new(12).unwrap(),
                },
                "level=warn event=zmq_dropped topic=rawtx reason=queue dropped=12",
            ),
            (
                super::Event::ElectrumExposed {
                    address: std::net::SocketAddr::from(([0, 0, 0, 0], 50001)),
                },
                "level=warn event=electrum_exposed address=0.0.0.0:50001 reason=\"unauthenticated cleartext Electrum protocol on non-loopback address\"",
            ),
            (
                super::Event::ElectrumExposed {
                    address: std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 50001)),
                },
                "level=warn event=electrum_exposed address=[::]:50001 reason=\"unauthenticated cleartext Electrum protocol on non-loopback address\"",
            ),
            (
                super::Event::ElectrumFailure {
                    kind: crate::electrum::Failure::Accept,
                },
                "level=warn event=electrum_failure kind=accept",
            ),
            (
                super::Event::ElectrumFailure {
                    kind: crate::electrum::Failure::Io,
                },
                "level=warn event=electrum_failure kind=io",
            ),
            (
                super::Event::ElectrumFailure {
                    kind: crate::electrum::Failure::Timeout,
                },
                "level=warn event=electrum_failure kind=timeout",
            ),
            (
                super::Event::ElectrumFailure {
                    kind: crate::electrum::Failure::Busy,
                },
                "level=warn event=electrum_failure kind=busy",
            ),
            (
                super::Event::ElectrumFailure {
                    kind: crate::electrum::Failure::IpLimit,
                },
                "level=warn event=electrum_failure kind=ip_limit",
            ),
            (
                super::Event::ElectrumSaturated {
                    limit: std::num::NonZeroUsize::new(64).unwrap(),
                },
                "level=warn event=electrum_saturated connections=64 limit=64",
            ),
            (
                super::Event::ElectrumPeerLimited {
                    peer: "198.51.100.7".parse().unwrap(),
                    limit: std::num::NonZeroUsize::new(12).unwrap(),
                    suppressed: None,
                },
                "level=warn event=electrum_peer_limited peer=198.51.100.7 limit=12",
            ),
            (
                super::Event::ElectrumPeerLimited {
                    peer: "::ffff:198.51.100.7".parse().unwrap(),
                    limit: std::num::NonZeroUsize::new(12).unwrap(),
                    suppressed: std::num::NonZeroU64::new(9),
                },
                "level=warn event=electrum_peer_limited peer=198.51.100.7 limit=12 suppressed=9",
            ),
            (
                super::Event::ElectrumPeerLimited {
                    peer: "2001:db8::42".parse().unwrap(),
                    limit: std::num::NonZeroUsize::new(64).unwrap(),
                    suppressed: std::num::NonZeroU64::new(u64::MAX),
                },
                "level=warn event=electrum_peer_limited peer=2001:db8::42 limit=64 suppressed=18446744073709551615",
            ),
            (
                super::Event::P2pFailure {
                    kind: crate::node::P2pInboundFailure::Accept,
                },
                "level=warn event=p2p_failure kind=accept",
            ),
            (
                super::Event::P2pFailure {
                    kind: crate::node::P2pInboundFailure::Banned,
                },
                "level=warn event=p2p_failure kind=banned",
            ),
            (
                super::Event::P2pFailure {
                    kind: crate::node::P2pInboundFailure::Handshake,
                },
                "level=warn event=p2p_failure kind=handshake",
            ),
            (
                super::Event::P2pSaturated {
                    limit: std::num::NonZeroUsize::new(32).unwrap(),
                },
                "level=warn event=p2p_saturated connections=32 limit=32",
            ),
            (
                super::Event::Index {
                    name: "blockfilter",
                    height: 7,
                },
                "level=info event=index name=blockfilter height=7",
            ),
            (
                super::Event::PeerCache(super::PeerCacheWarning::AddrManSave(
                    &std::io::Error::other("disk full"),
                )),
                "level=warn event=peer_cache file=addrman.dat action=save reason=\"disk full\"",
            ),
            (
                super::Event::PeerCache(super::PeerCacheWarning::AnchorsReset),
                "level=warn event=peer_cache file=anchors.dat action=reset reason=corrupt",
            ),
            (
                super::Event::PeerCache(super::PeerCacheWarning::BanListSave(
                    &std::io::Error::other("read-only"),
                )),
                "level=warn event=peer_cache file=banlist.json action=save reason=read-only",
            ),
            (
                super::Event::PeerCache(super::PeerCacheWarning::BanListReset),
                "level=warn event=peer_cache file=banlist.json action=reset reason=corrupt",
            ),
            (
                super::Event::MempoolReload(crate::mempool_persist::ReloadReport {
                    loaded: 12,
                    expired: 3,
                    rejected: 2,
                    errors: 1,
                }),
                "level=info event=mempool_reload loaded=12 expired=3 rejected=2 errors=1",
            ),
            (
                super::Event::MempoolSave {
                    saved: 100,
                    omitted: std::num::NonZeroU64::new(5).unwrap(),
                    bytes: 299_999_000,
                },
                "level=warn event=mempool_save saved=100 omitted=5 bytes=299999000",
            ),
            (
                super::Event::FeeEstimatesReload(
                    crate::fee_persist::ReloadReport::new(850_000, 12).unwrap(),
                ),
                "level=info event=fee_estimates_reload best_height=850000 gap=12",
            ),
            (
                super::Event::PeerCache(super::PeerCacheWarning::MempoolReset(
                    crate::mempool_persist::DecodeError::WrongNetwork,
                )),
                "level=warn event=peer_cache file=mempool.dat action=reset reason=wrong_network",
            ),
            (
                super::Event::PeerCache(super::PeerCacheWarning::FeeEstimatesReset(
                    crate::fee_persist::ResetReason::Corrupt(
                        crate::fee_persist::DecodeError::ChecksumMismatch,
                    ),
                )),
                "level=warn event=peer_cache file=fee_estimates.dat action=reset reason=checksum_mismatch",
            ),
            (
                super::Event::PeerCache(super::PeerCacheWarning::FeeEstimatesReset(
                    crate::fee_persist::ResetReason::Stale,
                )),
                "level=warn event=peer_cache file=fee_estimates.dat action=reset reason=stale",
            ),
            (
                super::Event::PeerCache(super::PeerCacheWarning::FeeEstimatesReset(
                    crate::fee_persist::ResetReason::Rollback,
                )),
                "level=warn event=peer_cache file=fee_estimates.dat action=reset reason=rollback",
            ),
            (
                super::Event::End {
                    destination: &crate::net::Destination::Address(
                        crate::net::PeerAddress::new(PEER).unwrap(),
                    ),
                    reason: &"the peer closed the connection",
                    wait: std::time::Duration::from_secs(5),
                },
                "level=warn event=end destination=127.0.0.1:18444 \
                 reason=\"the peer closed the connection\" wait_ms=5000",
            ),
            (
                super::Event::Stopping {
                    trigger: super::StopTrigger::Signal(&"SIGINT"),
                    phase: super::StopPhase::Startup,
                },
                "level=info event=stopping signal=SIGINT phase=startup",
            ),
            (
                super::Event::Stopping {
                    trigger: super::StopTrigger::Signal(&"SIGTERM"),
                    phase: super::StopPhase::IndexDrain,
                },
                "level=info event=stopping signal=SIGTERM phase=index_drain",
            ),
            (
                super::Event::Stopping {
                    trigger: super::StopTrigger::Rpc,
                    phase: super::StopPhase::UtxoFlush,
                },
                "level=info event=stopping reason=rpc phase=utxo_flush",
            ),
            (
                super::Event::Stopping {
                    trigger: super::StopTrigger::Rpc,
                    phase: super::StopPhase::PeerCache,
                },
                "level=info event=stopping reason=rpc phase=peer_cache",
            ),
        ] {
            assert_eq!(line(event), format!("{expected}\n"));
        }
        for (event, expected) in [
            (
                super::Last::Exit {
                    reason: &"runtime: out of memory",
                },
                "level=error event=exit reason=\"runtime: out of memory\"",
            ),
            (
                super::Last::Stop { signal: &"SIGTERM" },
                "level=info event=stop signal=SIGTERM",
            ),
            (super::Last::StopRpc, "level=info event=stop reason=rpc"),
            (
                super::Last::Panic {
                    reason: &"panicked at src/main.rs:1:1:\nboom",
                },
                r#"level=error event=panic reason="panicked at src/main.rs:1:1:\nboom""#,
            ),
        ] {
            assert_eq!(last_line(event), format!("{expected}\n"));
        }
    }

    #[test]
    fn a_value_with_a_space_an_equals_sign_a_quote_or_a_control_character_is_in_quotes() {
        for (text, expected) in [
            ("", r#""""#),
            ("a", "a"),
            (r"a\b", r"a\b"),
            ("/Satoshi:31.1.0/", "/Satoshi:31.1.0/"),
            ("é", "é"),
            ("a b", r#""a b""#),
            ("a=b", r#""a=b""#),
            (r#"a"b"#, r#""a\"b""#),
            (r"a\ b", r#""a\\ b""#),
            ("\n\r\t", r#""\n\r\t""#),
            ("\u{0}", r#""\u0000""#),
            ("\u{1f}", r#""\u001f""#),
            ("\u{7f}", r#""\u007f""#),
            ("\u{9f}", r#""\u009f""#),
            ("\u{a0}", "\u{a0}"),
        ] {
            assert_eq!(value(text), expected, "{text:?}");
        }
    }

    #[test]
    fn a_long_value_is_cut_on_a_whole_character() {
        let fits = "a".repeat(super::VALUE_LENGTH_MAX);
        assert_eq!(value(&fits), fits);

        let long = "a".repeat(super::VALUE_LENGTH_MAX + 1);
        assert_eq!(value(&long), format!("{fits}..."));

        let first = "a".repeat(super::VALUE_LENGTH_MAX - 1);
        assert_eq!(value(&format!("{first}é")), format!("{first}..."));

        let parts = last_line(super::Last::Exit {
            reason: &format_args!("{first}{}{}", 'é', 'b'),
        });
        assert_eq!(parts, format!("level=error event=exit reason={first}...\n"));
    }

    #[test]
    fn the_longest_line_is_the_maximum() {
        let value = "\u{1}".repeat(super::VALUE_LENGTH_MAX + 1);
        let mut line = super::Line::new(super::Level::Error, "abcdefghijklmnopqrstuv");
        for _ in 2..super::FIELDS_COUNT_MAX {
            line.field("abcdefghijklmnopqr", &value);
        }
        let line = line.end();
        let field = format!(
            "abcdefghijklmnopqr=\"{}...\"",
            r"\u0001".repeat(super::VALUE_LENGTH_MAX)
        );
        let fields = vec![field; super::FIELDS_COUNT_MAX - 2];
        assert_eq!(
            line,
            format!(
                "level=error event=abcdefghijklmnopqrstuv {}\n",
                fields.join(" ")
            )
        );
        assert_eq!(line.len(), super::LINE_LENGTH_MAX);
    }

    struct Full;

    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> Result<usize, std::io::Error> {
            Err(std::io::Error::other("full"))
        }
        fn flush(&mut self) -> Result<(), std::io::Error> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_write_is_an_error() {
        let event = super::Event::Metrics { address: PEER };
        assert!(event.write(&mut Full).is_err());
    }

    #[test]
    fn a_stopping_line_goes_to_stderr_only_when_stdout_fails() {
        let expected = b"level=info event=stopping signal=SIGINT phase=utxo_flush\n";
        let event = super::Event::Stopping {
            trigger: super::StopTrigger::Signal(&"SIGINT"),
            phase: super::StopPhase::UtxoFlush,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        event.write_or_fallback(&mut stdout, &mut stderr);
        assert_eq!(stdout, expected);
        assert_eq!(stderr, b"");

        event.write_or_fallback(&mut Full, &mut stderr);
        assert_eq!(stderr, expected);
        event.write_or_fallback(&mut Full, &mut Full);
    }

    #[test]
    fn a_last_line_goes_to_stderr_when_stdout_fails() {
        for (event, expected) in [
            (
                super::Last::Exit {
                    reason: &"runtime: out of memory",
                },
                "level=error event=exit reason=\"runtime: out of memory\"\n",
            ),
            (
                super::Last::Stop { signal: &"SIGTERM" },
                "level=info event=stop signal=SIGTERM\n",
            ),
            (
                super::Last::Panic { reason: &"boom" },
                "level=error event=panic reason=boom\n",
            ),
        ] {
            let mut stderr = Vec::new();
            event.write(&mut Full, &mut stderr);
            assert_eq!(String::from_utf8(stderr).unwrap(), expected);
        }
    }

    #[test]
    fn a_stdout_fault_goes_to_stderr_only() {
        let error = std::io::Error::from_raw_os_error(32);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        super::Last::Stdout { error: &error }.write(&mut stdout, &mut stderr);
        assert_eq!(stdout, b"");
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "level=error event=exit reason=\"stdout: Broken pipe (os error 32)\"\n"
        );
    }

    #[test]
    fn dial_and_sync_events_respect_field_and_line_limits() {
        let label = "a".repeat(63);
        let long_host = [label.as_str(); 4].join(".");
        let longest_host = format!("{}.", &long_host[..253]);
        let destination = crate::net::Destination::Name {
            name: crate::net::Name::new(&longest_host).unwrap(),
            port: std::num::NonZeroU16::new(65535).unwrap(),
        };
        let long_reason = crate::net::ConnectError::Io(std::io::Error::other(
            "r".repeat(super::VALUE_LENGTH_MAX + 50),
        ));
        let dial_line = line(super::Event::Dial {
            destination: &destination,
            role: Some(crate::peer_manager::PeerRole::OutboundFull),
            asn: Some(std::num::NonZeroU32::new(u32::MAX).unwrap()),
            failure: Some(crate::net::DialAttempt {
                address: std::net::SocketAddr::from((
                    std::net::Ipv6Addr::new(
                        0x2001, 0x0db8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                    ),
                    65535,
                ))
                .into(),
                attempt: 255,
                addresses: 256,
                error: &long_reason,
            }),
        });
        assert!(dial_line.len() <= super::LINE_LENGTH_MAX);
        assert!(dial_line.contains(&format!(
            "reason={}...",
            "r".repeat(super::VALUE_LENGTH_MAX)
        )));

        let sync_line = line(super::Event::Sync {
            peer: std::net::SocketAddr::from((
                std::net::Ipv6Addr::new(
                    0x2001, 0x0db8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                ),
                65535,
            ))
            .into(),
            progress: crate::net::SyncProgress {
                phase: crate::net::SyncPhase::Redownload,
                height: usize::MAX,
            },
        });
        assert!(sync_line.len() <= super::LINE_LENGTH_MAX);
        assert!(sync_line.starts_with(
            "level=info event=sync peer=[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535 phase=redownload height="
        ));
    }

    #[test]
    fn stall_event_formats_at_warn_within_limits() {
        let ipv6_peer = std::net::SocketAddr::from((
            std::net::Ipv6Addr::new(
                0x2001, 0x0db8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            65535,
        ));
        for (kind, name, elapsed_s) in [
            (crate::net_processing::StallKind::Block, "block", 60),
            (crate::net_processing::StallKind::Ping, "ping", 125),
            (
                crate::net_processing::StallKind::ChainSync,
                "chain_sync",
                300,
            ),
        ] {
            let formatted = line(super::Event::Stall {
                peer: ipv6_peer.into(),
                stall: crate::net::StallWarning::new(
                    kind,
                    std::time::Duration::from_secs(elapsed_s),
                ),
            });
            assert!(formatted.len() <= super::LINE_LENGTH_MAX);
            assert_eq!(
                formatted,
                format!(
                    "level=warn event=stall peer=[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535 kind={name} elapsed_s={elapsed_s}\n"
                )
            );
        }
    }

    #[test]
    fn migrate_events_format_all_phases() {
        assert_eq!(
            line(super::Event::Migrate(
                crate::storage::MigrationEvent::Start {
                    from: 3,
                    to: 4,
                    headers: 105,
                    blocks: 105,
                }
            )),
            "level=info event=migrate phase=start from=3 to=4 headers=105 blocks=105\n"
        );
        assert_eq!(
            line(super::Event::Migrate(
                crate::storage::MigrationEvent::Replay {
                    from: 3,
                    to: 4,
                    height: 50,
                    blocks: 105,
                }
            )),
            "level=info event=migrate phase=replay from=3 to=4 height=50 blocks=105\n"
        );
        assert_eq!(
            line(super::Event::Migrate(
                crate::storage::MigrationEvent::Done {
                    from: 3,
                    to: 4,
                    headers: 105,
                    blocks: 105,
                }
            )),
            "level=info event=migrate phase=done from=3 to=4 headers=105 blocks=105\n"
        );
        assert_eq!(
            line(super::Event::Migrate(
                crate::storage::MigrationEvent::Recover {
                    from: 3,
                    to: 4,
                    headers: 105,
                    blocks: 105,
                }
            )),
            "level=info event=migrate phase=recover from=3 to=4 headers=105 blocks=105\n"
        );
    }

    #[test]
    fn proof_failed_event_logs_peer_height_hash_and_reason() {
        let peer = std::net::SocketAddr::from(([198, 51, 100, 12], 8333));
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        let written = line(super::Event::ProofFailed {
            peer: peer.into(),
            height: 978_274,
            hash,
            reason: &"disconnected",
        });
        assert_eq!(
            written,
            format!(
                "level=warn event=proof_failed peer=198.51.100.12:8333 height=978274 hash={} reason=disconnected\n",
                crate::fixtures::BLOCK_1_HASH
            )
        );
    }

    #[test]
    fn start_event_formats_memory_datadir_and_config_sources_within_limits() {
        let threads = crate::script_pool::ScriptThreads::new(4).unwrap();
        assert_eq!(
            line(super::Event::Start {
                version: "0.1.0",
                network: crate::chainparams::Network::Regtest,
                transport: crate::net::Transport::V2FallbackV1,
                script_threads: threads,
                datadir: None,
                config: None,
            }),
            "level=info event=start version=0.1.0 network=regtest transport=v2 script_threads=4 storage=memory\n"
        );
        assert_eq!(
            line(super::Event::Start {
                version: "0.1.0",
                network: crate::chainparams::Network::Mainnet,
                transport: crate::net::Transport::V1Only,
                script_threads: threads,
                datadir: Some(std::path::Path::new("/var/lib/elo")),
                config: Some((
                    std::path::Path::new("/var/lib/elo/elo.toml"),
                    super::ConfigSource::Auto,
                )),
            }),
            "level=info event=start version=0.1.0 network=mainnet transport=v1 script_threads=4 \
             datadir=/var/lib/elo config=/var/lib/elo/elo.toml config_source=auto\n"
        );
        let long_dir = format!("/tmp/{}", "d".repeat(super::VALUE_LENGTH_MAX + 32));
        let long_conf = format!(
            "/tmp/my conf/{}.toml",
            "c".repeat(super::VALUE_LENGTH_MAX + 32)
        );
        let bounded = line(super::Event::Start {
            version: "0.1.0",
            network: crate::chainparams::Network::Testnet4,
            transport: crate::net::Transport::V2FallbackV1,
            script_threads: threads,
            datadir: Some(std::path::Path::new(&long_dir)),
            config: Some((std::path::Path::new(&long_conf), super::ConfigSource::Cli)),
        });
        assert!(bounded.len() <= super::LINE_LENGTH_MAX);
        assert_eq!(
            bounded,
            format!(
                "level=info event=start version=0.1.0 network=testnet4 transport=v2 script_threads=4 \
                 datadir={}... config=\"{}...\" config_source=cli\n",
                &long_dir[..super::VALUE_LENGTH_MAX],
                &long_conf[..super::VALUE_LENGTH_MAX]
            )
        );
    }

    #[test]
    fn ready_event_formats_chain_and_optional_indexes_within_limits() {
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        assert_eq!(
            line(super::Event::Ready {
                headers: 0,
                blocks: 0,
                hash,
                elapsed: std::time::Duration::from_millis(12),
                indexes: crate::index::IndexHeights::default(),
            }),
            format!(
                "level=info event=ready headers=0 blocks=0 hash={} elapsed_ms=12\n",
                crate::fixtures::BLOCK_1_HASH
            )
        );
        let with_indexes = line(super::Event::Ready {
            headers: 840_000,
            blocks: 839_995,
            hash,
            elapsed: std::time::Duration::from_millis(4_321),
            indexes: crate::index::IndexHeights {
                blockfilter: Some(839_990),
                transactions: Some(crate::index::TransactionIndexHeights {
                    txpos: 839_995,
                    txid: 839_993,
                }),
                electrum: Some(839_991),
            },
        });
        assert!(with_indexes.len() <= super::LINE_LENGTH_MAX);
        assert_eq!(with_indexes.split_whitespace().count(), 10);
        assert!(with_indexes.split_whitespace().count() <= super::FIELDS_COUNT_MAX);
        assert_eq!(
            with_indexes,
            format!(
                "level=info event=ready headers=840000 blocks=839995 hash={} elapsed_ms=4321 \
                 blockfilter=839990 txpos=839995 txid=839993 electrum=839991\n",
                crate::fixtures::BLOCK_1_HASH
            )
        );
    }

    #[test]
    fn proxy_and_no_bootstrap_peers_events_format_within_limits() {
        let proxy_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9050));
        let onion_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9051));
        let only_ipv4 = line(super::Event::Proxy(crate::net::ProxyConfig {
            proxy: None,
            onion: None,
            onlynet: crate::net::AllowedNetworks {
                ipv4: true,
                ipv6: false,
                onion: false,
            },
        }));
        assert_eq!(only_ipv4, "level=info event=proxy onlynet=ipv4\n");

        let onion_only = line(super::Event::Proxy(crate::net::ProxyConfig {
            proxy: None,
            onion: Some(onion_addr),
            onlynet: crate::net::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        }));
        assert_eq!(
            onion_only,
            "level=info event=proxy onlynet=onion onion=127.0.0.1:9051\n"
        );

        let all_fields = line(super::Event::Proxy(crate::net::ProxyConfig {
            proxy: Some(proxy_addr),
            onion: Some(onion_addr),
            onlynet: crate::net::AllowedNetworks::ALL,
        }));
        assert_eq!(
            all_fields,
            "level=info event=proxy onlynet=all proxy=127.0.0.1:9050 onion=127.0.0.1:9051\n"
        );
        assert!(all_fields.len() <= super::LINE_LENGTH_MAX);
        assert!(all_fields.split_whitespace().count() <= super::FIELDS_COUNT_MAX);

        for (warning, reason) in [
            (
                super::BootstrapWarning::Onion,
                super::ONION_BOOTSTRAP_REASON,
            ),
            (
                super::BootstrapWarning::CustomSignet,
                super::CUSTOM_SIGNET_BOOTSTRAP_REASON,
            ),
        ] {
            let warning = line(super::Event::Bootstrap(warning));
            assert_eq!(
                warning,
                format!("level=warn event=bootstrap reason=\"{reason}\"\n")
            );
            assert!(warning.len() <= super::LINE_LENGTH_MAX);
        }
    }

    #[test]
    fn mempool_fault_and_relay_lag_events_format_at_warn_within_limits() {
        let wipe = line(super::Event::MempoolWipe {
            evicted: 42,
            height: 850_000,
            reason: &"mempool cluster oversized",
        });
        assert_eq!(
            wipe,
            "level=warn event=mempool_wipe evicted=42 height=850000 reason=\"mempool cluster oversized\"\n"
        );
        assert!(wipe.len() <= super::LINE_LENGTH_MAX);

        let error = line(super::Event::MempoolError {
            kind: "storage",
            reason: &"utxo_grid: truncated",
        });
        assert_eq!(
            error,
            "level=warn event=mempool_error kind=storage reason=\"utxo_grid: truncated\"\n"
        );
        assert!(error.len() <= super::LINE_LENGTH_MAX);

        let lag = line(super::Event::RelayLag { skipped: 123 });
        assert_eq!(lag, "level=warn event=relay_lag skipped=123\n");
        assert!(lag.len() <= super::LINE_LENGTH_MAX);
    }

    #[test]
    fn rpc_denied_events_format_at_warn_within_limits() {
        let peer: std::net::SocketAddr = "192.0.2.10:54321".parse().unwrap();
        let allowip = line(super::Event::RpcDenied {
            denial: crate::rpc::Denial::AllowIp { peer },
            suppressed: None,
        });
        assert_eq!(
            allowip,
            "level=warn event=rpc_denied reason=allowip peer=192.0.2.10:54321\n"
        );
        assert!(allowip.len() <= super::LINE_LENGTH_MAX);

        let dropped = line(super::Event::RpcDenied {
            denial: crate::rpc::Denial::AllowIpDropped { peer },
            suppressed: std::num::NonZeroU64::new(17),
        });
        assert_eq!(
            dropped,
            "level=warn event=rpc_denied reason=allowip_dropped peer=192.0.2.10:54321 suppressed=17\n"
        );
        assert!(dropped.len() <= super::LINE_LENGTH_MAX);

        let auth = line(super::Event::RpcDenied {
            denial: crate::rpc::Denial::Auth { peer },
            suppressed: None,
        });
        assert_eq!(
            auth,
            "level=warn event=rpc_denied reason=auth peer=192.0.2.10:54321\n"
        );
        assert!(auth.len() <= super::LINE_LENGTH_MAX);

        let auth_suppressed = line(super::Event::RpcDenied {
            denial: crate::rpc::Denial::Auth { peer },
            suppressed: std::num::NonZeroU64::new(9),
        });
        assert_eq!(
            auth_suppressed,
            "level=warn event=rpc_denied reason=auth peer=192.0.2.10:54321 suppressed=9\n"
        );
        assert!(auth_suppressed.len() <= super::LINE_LENGTH_MAX);

        let whitelist = line(super::Event::RpcDenied {
            denial: crate::rpc::Denial::Whitelist {
                user: "alice",
                method: "stop",
            },
            suppressed: None,
        });
        assert_eq!(
            whitelist,
            "level=warn event=rpc_denied reason=whitelist user=alice method=stop\n"
        );
        assert!(whitelist.len() <= super::LINE_LENGTH_MAX);

        let default_denied = line(super::Event::RpcDenied {
            denial: crate::rpc::Denial::WhitelistDefault {
                user: "bob",
                method: "getblockcount",
            },
            suppressed: std::num::NonZeroU64::new(4),
        });
        assert_eq!(
            default_denied,
            "level=warn event=rpc_denied reason=whitelist_default user=bob method=getblockcount suppressed=4\n"
        );
        assert!(default_denied.len() <= super::LINE_LENGTH_MAX);

        let long_method = "x\n\"=".repeat(200);
        let escaped = line(super::Event::RpcDenied {
            denial: crate::rpc::Denial::Whitelist {
                user: "alice \"admin\"",
                method: &long_method,
            },
            suppressed: None,
        });
        assert!(escaped.starts_with(
            "level=warn event=rpc_denied reason=whitelist user=\"alice \\\"admin\\\"\" method=\""
        ));
        assert!(escaped.ends_with("...\"\n"));
        assert_eq!(escaped.matches('\n').count(), 1);
        assert!(escaped.len() <= super::LINE_LENGTH_MAX);
    }

    #[test]
    fn p2p_listen_event_formats_address_inbound_slots_and_max_connections() {
        let rendered = line(super::Event::P2pListen {
            address: "127.0.0.1:18444".parse().unwrap(),
            inbound_slots: std::num::NonZeroUsize::new(127).unwrap(),
            max_connections: std::num::NonZeroUsize::new(135).unwrap(),
        });
        assert_eq!(
            rendered,
            "level=info event=p2p_listen address=127.0.0.1:18444 inbound_slots=127 max_connections=135\n"
        );
        assert!(rendered.len() <= super::LINE_LENGTH_MAX);
    }

    #[test]
    fn tor_onion_event_names_the_socks_listener_when_tor_has_one() {
        let address = crate::net::NetSocketAddr::tor_v3([0x42; crate::net::TORV3_PUBKEY_LEN], 8333);
        for (socks, field) in [
            (None, ""),
            (
                Some("127.0.0.1:9050".parse().unwrap()),
                " socks=127.0.0.1:9050",
            ),
        ] {
            let rendered = line(super::Event::TorOnion {
                address,
                target: "127.0.0.1:8334".parse().unwrap(),
                socks,
            });
            assert_eq!(
                rendered,
                format!(
                    "level=info event=tor_onion address={address} target=127.0.0.1:8334{field}\n"
                )
            );
        }
    }

    #[test]
    fn fee_estimates_reload_and_reset_reasons_format_all_variants() {
        let reloaded = line(super::Event::FeeEstimatesReload(
            crate::fee_persist::ReloadReport::new(145, 0).unwrap(),
        ));
        assert_eq!(
            reloaded,
            "level=info event=fee_estimates_reload best_height=145 gap=0\n"
        );
        assert!(reloaded.len() <= super::LINE_LENGTH_MAX);

        let reasons = [
            (
                crate::fee_persist::ResetReason::Corrupt(crate::fee_persist::DecodeError::TooShort),
                "too_short",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(crate::fee_persist::DecodeError::TooLarge),
                "too_large",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(crate::fee_persist::DecodeError::BadMagic),
                "bad_magic",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::WrongNetwork,
                ),
                "wrong_network",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::ChecksumMismatch,
                ),
                "checksum_mismatch",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::InvalidState(7),
                ),
                "invalid_state",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::InvalidHeight,
                ),
                "invalid_height",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::BucketCountMismatch(12),
                ),
                "bucket_count_mismatch",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::NonFiniteFloat,
                ),
                "non_finite_float",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::NegativeFloat,
                ),
                "negative_float",
            ),
            (
                crate::fee_persist::ResetReason::Corrupt(
                    crate::fee_persist::DecodeError::TrailingBytes,
                ),
                "trailing_bytes",
            ),
            (crate::fee_persist::ResetReason::Stale, "stale"),
            (crate::fee_persist::ResetReason::Rollback, "rollback"),
        ];
        for (reason, expected) in reasons {
            let formatted = line(super::Event::PeerCache(
                super::PeerCacheWarning::FeeEstimatesReset(reason),
            ));
            assert_eq!(
                formatted,
                format!(
                    "level=warn event=peer_cache file=fee_estimates.dat action=reset reason={expected}\n"
                )
            );
            assert!(formatted.len() <= super::LINE_LENGTH_MAX);
        }
    }

    #[test]
    fn prune_events_format_auto_and_manual_at_info_within_limits() {
        let auto = line(super::Event::Prune(crate::chain::PruneEvent {
            mode: crate::chain::PruneTrigger::Auto,
            prune_height: std::num::NonZeroU64::new(288).unwrap(),
            size_on_disk_bytes: 576_716_800,
        }));
        assert_eq!(
            auto,
            "level=info event=prune mode=auto prune_height=288 size_on_disk_bytes=576716800\n"
        );
        assert!(auto.len() <= super::LINE_LENGTH_MAX);

        let manual = line(super::Event::Prune(crate::chain::PruneEvent {
            mode: crate::chain::PruneTrigger::Manual,
            prune_height: std::num::NonZeroU64::new(500).unwrap(),
            size_on_disk_bytes: 419_430_400,
        }));
        assert_eq!(
            manual,
            "level=info event=prune mode=manual prune_height=500 size_on_disk_bytes=419430400\n"
        );
        assert!(manual.len() <= super::LINE_LENGTH_MAX);

        let max = line(super::Event::Prune(crate::chain::PruneEvent {
            mode: crate::chain::PruneTrigger::Manual,
            prune_height: std::num::NonZeroU64::MAX,
            size_on_disk_bytes: u64::MAX,
        }));
        assert_eq!(
            max,
            format!(
                "level=info event=prune mode=manual prune_height={} size_on_disk_bytes={}\n",
                u64::MAX,
                u64::MAX
            )
        );
        assert!(max.len() <= super::LINE_LENGTH_MAX);
    }

    #[test]
    fn filter_serve_warning_events_format_at_warn_within_limits() {
        let corrupt = line(super::Event::FilterServeError {
            kind: crate::metrics::FilterServeErrorKind::Corrupt,
            reason: &"corrupt block filter at height 7",
        });
        assert_eq!(
            corrupt,
            "level=warn event=filter_serve_error kind=corrupt reason=\"corrupt block filter at height 7\"\n"
        );
        assert!(corrupt.len() <= super::LINE_LENGTH_MAX);

        let io = line(super::Event::FilterServeError {
            kind: crate::metrics::FilterServeErrorKind::Io,
            reason: &"storage I/O failure on filter_meta",
        });
        assert_eq!(
            io,
            "level=warn event=filter_serve_error kind=io reason=\"storage I/O failure on filter_meta\"\n"
        );
        assert!(io.len() <= super::LINE_LENGTH_MAX);

        let dropped = line(super::Event::FilterServeDropped {
            peer: crate::net::RemoteAddrRef::Socket(PEER.into()),
            limit: std::num::NonZeroUsize::new(4).unwrap(),
        });
        assert_eq!(
            dropped,
            "level=warn event=filter_serve_dropped peer=127.0.0.1:18444 limit=4\n"
        );
        assert!(dropped.len() <= super::LINE_LENGTH_MAX);
    }

    #[test]
    fn initial_sync_event_formats_all_fields_within_line_bounds() {
        let summary = line(super::Event::InitialSync {
            blocks: std::num::NonZeroU64::new(120).unwrap(),
            elapsed: std::time::Duration::from_millis(4_321),
            totals: crate::utxo::UtxoForestCounters {
                prefetches_total: 12,
                prefetch_nanos_total: 55_000_000,
                block_connects_total: 120,
                block_connect_nanos_total: 234_000_000,
                script_waits_total: 12,
                script_wait_nanos_total: 78_000_000,
                flushes_total: 5,
                flush_bytes_total: 4096,
                flush_nanos_total: 91_000_000,
                compactions_total: 2,
                compaction_bytes_total: 8192,
                compaction_nanos_total: 102_000_000,
                checkpoints_total: 5,
                checkpoint_nanos_total: 310_000_000,
                forest_lookups_total: 45,
                forest_grid_reads_total: 18,
                forest_filter_false_positives_total: 1,
            },
        });
        assert_eq!(
            summary,
            "level=info event=initial_sync blocks=120 elapsed_ms=4321 prefetches=12 prefetch_ms=55 block_connects=120 block_connect_ms=234 script_waits=12 script_wait_ms=78 flushes=5 flush_ms=91 compactions=2 compaction_ms=102 checkpoints=5 checkpoint_ms=310 forest_lookups=45 forest_grid_reads=18 false_positives=1\n"
        );
        assert!(summary.len() <= super::LINE_LENGTH_MAX);

        let max = line(super::Event::InitialSync {
            blocks: std::num::NonZeroU64::MAX,
            elapsed: std::time::Duration::MAX,
            totals: crate::utxo::UtxoForestCounters {
                prefetches_total: u64::MAX,
                prefetch_nanos_total: u64::MAX,
                block_connects_total: u64::MAX,
                block_connect_nanos_total: u64::MAX,
                script_waits_total: u64::MAX,
                script_wait_nanos_total: u64::MAX,
                flushes_total: u64::MAX,
                flush_bytes_total: u64::MAX,
                flush_nanos_total: u64::MAX,
                compactions_total: u64::MAX,
                compaction_bytes_total: u64::MAX,
                compaction_nanos_total: u64::MAX,
                checkpoints_total: u64::MAX,
                checkpoint_nanos_total: u64::MAX,
                forest_lookups_total: u64::MAX,
                forest_grid_reads_total: u64::MAX,
                forest_filter_false_positives_total: u64::MAX,
            },
        });
        assert!(max.len() <= super::LINE_LENGTH_MAX);
    }

    #[test]
    fn debug_category_selection_and_mask_updates_follow_order() {
        assert_eq!(
            super::CategorySelection::parse("all"),
            Some(super::CategorySelection::All)
        );
        assert_eq!(
            super::CategorySelection::parse("1"),
            Some(super::CategorySelection::All)
        );
        assert_eq!(
            super::CategorySelection::parse("none"),
            Some(super::CategorySelection::None)
        );
        assert_eq!(
            super::CategorySelection::parse("0"),
            Some(super::CategorySelection::None)
        );
        assert_eq!(
            super::CategorySelection::parse("rpc"),
            Some(super::CategorySelection::Category(
                super::DebugCategory::Rpc
            ))
        );
        assert_eq!(super::CategorySelection::parse("unknown_category"), None);

        let mask = super::DebugCategoryMask::new();
        assert!(mask.categories().is_empty());
        assert!(!mask.is_enabled(super::DebugCategory::Rpc));

        let mut update = super::DebugCategoryUpdate::identity();
        assert!(update.is_identity());
        update.include(super::CategorySelection::Category(
            super::DebugCategory::Rpc,
        ));
        update.include(super::CategorySelection::Category(
            super::DebugCategory::Net,
        ));
        assert!(!update.is_identity());
        let updated = mask.apply_update(update);
        assert!(updated.is_enabled(super::DebugCategory::Rpc));
        assert!(updated.is_enabled(super::DebugCategory::Net));
        assert!(!updated.is_enabled(super::DebugCategory::Mempool));
        assert!(mask.is_enabled(super::DebugCategory::Rpc));
        assert!(mask.is_enabled(super::DebugCategory::Net));
        assert!(!mask.is_enabled(super::DebugCategory::Mempool));

        let mut update = super::DebugCategoryUpdate::identity();
        update.include(super::CategorySelection::All);
        update.exclude(super::CategorySelection::Category(
            super::DebugCategory::Net,
        ));
        let updated = mask.apply_update(update);
        assert!(!updated.is_enabled(super::DebugCategory::Net));
        assert!(updated.is_enabled(super::DebugCategory::Rpc));
        assert!(!mask.is_enabled(super::DebugCategory::Net));
        assert!(mask.is_enabled(super::DebugCategory::Rpc));

        let mut update = super::DebugCategoryUpdate::identity();
        update.include(super::CategorySelection::Category(
            super::DebugCategory::Rpc,
        ));
        update.exclude(super::CategorySelection::Category(
            super::DebugCategory::Rpc,
        ));
        assert!(!update.is_identity());
        let updated = mask.apply_update(update);
        assert!(!updated.is_enabled(super::DebugCategory::Rpc));

        let mut update = super::DebugCategoryUpdate::identity();
        update.include(super::CategorySelection::None);
        let updated = mask.apply_update(update);
        assert_eq!(updated, super::DebugCategories::EMPTY);
        assert_eq!(mask.categories(), super::DebugCategories::EMPTY);

        let mut update = super::DebugCategoryUpdate::identity();
        update.exclude(super::CategorySelection::None);
        let updated = mask.apply_update(update);
        assert_eq!(updated, super::DebugCategories::ALL);

        let mut update = super::DebugCategoryUpdate::identity();
        update.exclude(super::CategorySelection::All);
        let updated = mask.apply_update(update);
        assert_eq!(updated, super::DebugCategories::EMPTY);

        let line = super::debug_line(super::DebugCategory::Rpc, "request handled");
        assert_eq!(
            line,
            "level=debug event=debug category=rpc message=\"request handled\"\n"
        );
        assert!(line.len() <= super::LINE_LENGTH_MAX);
    }
}

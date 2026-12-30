pub const RECONNECT_WAIT_MIN: std::time::Duration = std::time::Duration::from_secs(5);

pub const RECONNECT_WAIT_MAX: std::time::Duration = std::time::Duration::from_mins(1);

const MANAGER_TICK_ACTIVE: std::time::Duration = std::time::Duration::from_secs(1);

const MANAGER_TICK_IDLE: std::time::Duration = std::time::Duration::from_secs(5);

const DEFERRED_PEER_MESSAGES_MAX: usize = crate::net::PEER_INBOX_MESSAGES_MAX;

const DEFERRED_CHAIN_WORK_MAX: usize =
    crate::peer_manager::PEERS_COUNT_MAX * (DEFERRED_PEER_MESSAGES_MAX + 1);

const INBOUND_ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

const INBOUND_FAILURE_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const GETDATA_BLOCKS_PER_MESSAGE_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;
const FILTER_SERVE_QUEUE_MAX: usize = 4;
const FILTER_SERVE_CONCURRENCY_MAX: usize = 4;
const UPROOF_IN_FLIGHT_PER_PEER_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;
const UPROOF_SERVE_CONCURRENCY_MAX: usize = crate::utreexo_bridge::PROOF_CONCURRENT_READS_MAX;
const UPROOF_BUDGET_RETRIES_MAX: usize = 2;
const BSPENT_IN_FLIGHT_PER_PEER_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;
const BSPENT_SERVE_CONCURRENCY_MAX: usize = 4;
const BSPENT_BUDGET_RETRIES_MAX: usize = 2;
const BLOCK_ANNOUNCE_HEADERS_MAX: usize = 8;

const _: () = assert!(RECONNECT_WAIT_MIN.as_secs() > 0);
const _: () = assert!(RECONNECT_WAIT_MIN.as_secs() <= RECONNECT_WAIT_MAX.as_secs());
const _: () = assert!(MANAGER_TICK_ACTIVE.as_secs() > 0);
const _: () = assert!(MANAGER_TICK_ACTIVE.as_secs() <= MANAGER_TICK_IDLE.as_secs());
const _: () = assert!(DEFERRED_PEER_MESSAGES_MAX >= 1);
const _: () = assert!(!INBOUND_ACCEPT_BACKOFF.is_zero());
const _: () = assert!(!INBOUND_FAILURE_LOG_INTERVAL.is_zero());
const _: () = assert!(GETDATA_BLOCKS_PER_MESSAGE_MAX >= 1);
const _: () = assert!(GETDATA_BLOCKS_PER_MESSAGE_MAX <= crate::protocol::INV_COUNT_MAX);
const _: () = assert!(FILTER_SERVE_QUEUE_MAX >= 1);
const _: () = assert!(FILTER_SERVE_CONCURRENCY_MAX >= 1);
const _: () = assert!(UPROOF_IN_FLIGHT_PER_PEER_MAX >= 1);
const _: () = assert!(UPROOF_IN_FLIGHT_PER_PEER_MAX <= crate::net::PEER_OUTBOX_CAPACITY);
const _: () = assert!(UPROOF_SERVE_CONCURRENCY_MAX >= 1);
const _: () = assert!(UPROOF_BUDGET_RETRIES_MAX >= 1);
const _: () = assert!(BSPENT_IN_FLIGHT_PER_PEER_MAX >= 1);
const _: () = assert!(BSPENT_IN_FLIGHT_PER_PEER_MAX <= crate::net::PEER_OUTBOX_CAPACITY);
const _: () = assert!(BSPENT_SERVE_CONCURRENCY_MAX >= 1);
const _: () = assert!(BSPENT_BUDGET_RETRIES_MAX >= 1);
const _: () = assert!(BLOCK_ANNOUNCE_HEADERS_MAX >= 1);
const _: () = assert!(BLOCK_ANNOUNCE_HEADERS_MAX <= crate::protocol::HEADERS_COUNT_MAX);
const _: () = {
    let peers = crate::peer_manager::PEERS_COUNT_MAX;
    let messages = peers * crate::net::PEER_INBOX_MESSAGES_MAX;
    assert!(DEFERRED_CHAIN_WORK_MAX - messages == peers);
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReconnectBackoff {
    next: std::time::Duration,
}

impl ReconnectBackoff {
    pub(crate) fn new() -> Self {
        Self {
            next: RECONNECT_WAIT_MIN,
        }
    }

    pub(crate) fn wait_after(&mut self, end: &PeerEnd) -> std::time::Duration {
        match end {
            PeerEnd::Handshake(_) => {}
            PeerEnd::Run(_) | PeerEnd::Disconnect(_) => self.next = RECONNECT_WAIT_MIN,
        }
        self.next_wait()
    }

    fn next_wait(&mut self) -> std::time::Duration {
        let wait = self.next;
        assert!(wait >= RECONNECT_WAIT_MIN, "{wait:?}");
        assert!(wait <= RECONNECT_WAIT_MAX, "{wait:?}");
        self.next = wait.saturating_mul(2).min(RECONNECT_WAIT_MAX);
        wait
    }
}

#[derive(Debug)]
pub(crate) enum PeerEnd {
    Handshake(crate::net::HandshakeError),
    Run(crate::net::RunError),
    Disconnect(crate::peer_manager::DisconnectReason),
}

impl PeerEnd {
    pub(crate) fn retries(&self, exclusive_single_peer: bool) -> bool {
        match self {
            PeerEnd::Handshake(
                crate::net::HandshakeError::Salt(_) | crate::net::HandshakeError::Entropy(_),
            )
            | PeerEnd::Run(crate::net::RunError::Storage(_) | crate::net::RunError::ChainClosed) => {
                false
            }
            PeerEnd::Handshake(
                crate::net::HandshakeError::Transport(crate::net::TransportError::WrongMagic {
                    ..
                })
                | crate::net::HandshakeError::NetProcessing(
                    crate::net::PeerHandshakeError::Obsolete(_)
                    | crate::net::PeerHandshakeError::MissingServices(_),
                )
                | crate::net::HandshakeError::Connect {
                    error:
                        crate::net::ConnectError::NoProxy | crate::net::ConnectError::NetworkDisabled,
                    ..
                },
            ) => !exclusive_single_peer,
            PeerEnd::Handshake(
                crate::net::HandshakeError::Lookup(
                    crate::net::LookupError::Failed(_)
                    | crate::net::LookupError::Timeout { .. }
                    | crate::net::LookupError::Empty
                    | crate::net::LookupError::Banned,
                )
                | crate::net::HandshakeError::Connect {
                    error:
                        crate::net::ConnectError::Io(_)
                        | crate::net::ConnectError::Timeout
                        | crate::net::ConnectError::Socks5(_),
                    ..
                }
                | crate::net::HandshakeError::HandshakeTimeout
                | crate::net::HandshakeError::Io(_)
                | crate::net::HandshakeError::Closed
                | crate::net::HandshakeError::Transport(
                    crate::net::TransportError::InvalidMessageType(_)
                    | crate::net::TransportError::TooLarge(_)
                    | crate::net::TransportError::BadChecksum
                    | crate::net::TransportError::MissingGarbageTerminator
                    | crate::net::TransportError::PacketTooLarge(_)
                    | crate::net::TransportError::DecryptionFailed
                    | crate::net::TransportError::MalformedV2Message,
                )
                | crate::net::HandshakeError::NetProcessing(
                    crate::net::PeerHandshakeError::Version(_)
                    | crate::net::PeerHandshakeError::SelfConnection
                    | crate::net::PeerHandshakeError::PreHandshakeMessage
                    | crate::net::PeerHandshakeError::TooManyMessages,
                ),
            ) => true,
            PeerEnd::Run(
                crate::net::RunError::SendTimeout
                | crate::net::RunError::Io(_)
                | crate::net::RunError::Closed
                | crate::net::RunError::Transport(_)
                | crate::net::RunError::NetProcessing(_),
            )
            | PeerEnd::Disconnect(_) => true,
        }
    }

    fn stop(&self, exclusive_single_peer: bool) -> Option<RunStop> {
        if self.retries(exclusive_single_peer) {
            return None;
        }
        Some(match self {
            PeerEnd::Run(crate::net::RunError::Storage(_)) => RunStop::Storage(self.to_string()),
            _ => RunStop::Fatal(self.to_string()),
        })
    }

    fn record_metrics(&self, metrics: &crate::metrics::Metrics) {
        let cause = match self {
            PeerEnd::Handshake(error) => {
                if crate::misbehavior::Violation::of_handshake(error).is_some() {
                    metrics.record_peer_misbehavior();
                }
                return;
            }
            PeerEnd::Run(error) => match error {
                crate::net::RunError::Closed => crate::metrics::DisconnectCause::Remote,
                crate::net::RunError::SendTimeout | crate::net::RunError::Io(_) => {
                    crate::metrics::DisconnectCause::Io
                }
                crate::net::RunError::Storage(_) | crate::net::RunError::ChainClosed => {
                    crate::metrics::DisconnectCause::Storage
                }
                crate::net::RunError::NetProcessing(
                    crate::net_processing::PeerError::BlockTimeout
                    | crate::net_processing::PeerError::BlockStallTimeout(_),
                ) => crate::metrics::DisconnectCause::BlockStall,
                crate::net::RunError::Transport(_) | crate::net::RunError::NetProcessing(_) => {
                    if crate::misbehavior::Violation::of_run(error).is_some() {
                        crate::metrics::DisconnectCause::Misbehavior
                    } else {
                        crate::metrics::DisconnectCause::Protocol
                    }
                }
            },
            PeerEnd::Disconnect(reason) => match reason {
                crate::peer_manager::DisconnectReason::InvalidAddress
                | crate::peer_manager::DisconnectReason::DuplicateAddress
                | crate::peer_manager::DisconnectReason::SlotsFull
                | crate::peer_manager::DisconnectReason::DuplicateGroup
                | crate::peer_manager::DisconnectReason::Discouraged
                | crate::peer_manager::DisconnectReason::UnconfiguredManual
                | crate::peer_manager::DisconnectReason::ReservedForManual
                | crate::peer_manager::DisconnectReason::ConnectOnlyMode
                | crate::peer_manager::DisconnectReason::Requested
                | crate::peer_manager::DisconnectReason::Banned
                | crate::peer_manager::DisconnectReason::InboundEvicted
                | crate::peer_manager::DisconnectReason::InboundDisabled => {
                    crate::metrics::DisconnectCause::Policy
                }
                crate::peer_manager::DisconnectReason::FeelerComplete => {
                    crate::metrics::DisconnectCause::FeelerComplete
                }
                crate::peer_manager::DisconnectReason::ExtraOutboundEvicted => {
                    crate::metrics::DisconnectCause::StaleTipEviction
                }
                crate::peer_manager::DisconnectReason::InvalidAddr(error) => {
                    if crate::misbehavior::Violation::of_addr(*error).is_some() {
                        crate::metrics::DisconnectCause::Misbehavior
                    } else {
                        crate::metrics::DisconnectCause::Protocol
                    }
                }
                crate::peer_manager::DisconnectReason::Misbehavior(_) => {
                    crate::metrics::DisconnectCause::Misbehavior
                }
            },
        };
        metrics.record_peer_disconnect(cause);
    }
}

impl std::fmt::Display for PeerEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerEnd::Handshake(error) => write!(f, "{error}"),
            PeerEnd::Run(error) => write!(f, "{error}"),
            PeerEnd::Disconnect(reason) => write!(f, "{reason}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    NetworkDisabled,
    OnionNeedsProxy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerTarget {
    Address(crate::net::PeerAddress),
    Name {
        name: crate::net::Name,
        port: std::num::NonZeroU16,
    },
}

impl PeerTarget {
    pub(crate) fn destination(&self) -> crate::net::Destination {
        match self {
            PeerTarget::Address(address) => crate::net::Destination::Address(*address),
            PeerTarget::Name { name, port } => crate::net::Destination::Name {
                name: name.clone(),
                port: *port,
            },
        }
    }

    pub fn check_route(&self, proxy: crate::net::ProxyConfig) -> Result<(), RouteError> {
        let (is_allowed, is_onion) = match self {
            PeerTarget::Address(address) => {
                let addr = address.net_addr();
                (
                    proxy.onlynet.allows_net_addr(addr),
                    matches!(addr, crate::net::NetAddr::TorV3(_)),
                )
            }
            PeerTarget::Name { name, .. } => {
                if crate::net::is_onion_host(name.as_str()) {
                    (proxy.onlynet.onion, true)
                } else {
                    (proxy.onlynet.allows_clearnet(), false)
                }
            }
        };
        if !is_allowed {
            return Err(RouteError::NetworkDisabled);
        }
        if is_onion && proxy.onion_proxy().is_none() {
            return Err(RouteError::OnionNeedsProxy);
        }
        Ok(())
    }

    pub fn canonical_addr(&self) -> Option<crate::net::NetSocketAddr> {
        match self {
            PeerTarget::Address(address) => Some(address.net_socket_addr().to_canonical()),
            PeerTarget::Name { .. } => None,
        }
    }
}

impl std::fmt::Display for PeerTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.destination())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerMode {
    Automatic { manual_peers: Vec<PeerTarget> },
    ConnectOnly { peers: Vec<PeerTarget> },
    Standalone,
}

impl PeerMode {
    pub fn is_connect_only(&self) -> bool {
        matches!(self, PeerMode::ConnectOnly { .. })
    }

    pub fn is_standalone(&self) -> bool {
        matches!(self, PeerMode::Standalone)
    }

    pub fn is_automatic(&self) -> bool {
        matches!(self, PeerMode::Automatic { .. })
    }

    pub const fn reserved_outbound_slots(&self) -> usize {
        let slots = match self {
            PeerMode::Automatic { .. } => crate::peer_manager::TOTAL_PEERS_WITH_EXTRA_MAX,
            PeerMode::ConnectOnly { .. } | PeerMode::Standalone => {
                crate::peer_manager::MANUAL_PEERS_MAX
            }
        };
        assert!(slots > 0);
        assert!(slots < crate::peer_manager::PEERS_COUNT_MAX);
        slots
    }

    pub fn targets(&self) -> &[PeerTarget] {
        match self {
            PeerMode::Automatic { manual_peers } => manual_peers,
            PeerMode::ConnectOnly { peers } => peers,
            PeerMode::Standalone => &[],
        }
    }

    pub fn build_policy(
        &self,
        anchors: Vec<crate::net::PeerAddress>,
    ) -> Result<crate::peer_manager::PeerManagerConfig, crate::peer_manager::ConfigError> {
        let mut static_addrs = Vec::new();
        let mut named_slots = 0_usize;
        for target in self.targets() {
            match target.canonical_addr() {
                Some(addr) => static_addrs.push(addr),
                None => named_slots += 1,
            }
        }
        let policy = match self {
            PeerMode::Automatic { .. } => crate::peer_manager::PeerPolicy::Automatic {
                full_slots: crate::peer_manager::OUTBOUND_FULL_MAX,
                block_relay_slots: crate::peer_manager::BLOCK_RELAY_ONLY_MAX,
                manual_peers: static_addrs,
                anchors: anchors
                    .into_iter()
                    .map(crate::net::PeerAddress::net_socket_addr)
                    .collect(),
            },
            PeerMode::ConnectOnly { .. } => {
                crate::peer_manager::PeerPolicy::connect_only(static_addrs)
            }
            PeerMode::Standalone => crate::peer_manager::PeerPolicy::Standalone,
        };
        crate::peer_manager::PeerManagerConfig::new_with_named_manual(
            policy,
            named_slots,
            crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
        )
    }
}

#[derive(Debug)]
pub enum RunStop {
    Fatal(String),
    Storage(String),
    Stdout(std::io::Error),
}

#[derive(Debug)]
pub enum ShutdownError {
    Storage(crate::storage::StorageError),
    ChainClosed,
    Anchors(std::io::Error),
    AddrMan(std::io::Error),
    BanList(std::io::Error),
    Mempool(std::io::Error),
    FeeEstimates(std::io::Error),
    Stdout(std::io::Error),
}

impl std::fmt::Display for ShutdownError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShutdownError::Storage(error) => write!(f, "storage: {error}"),
            ShutdownError::ChainClosed => write!(f, "chain owner closed"),
            ShutdownError::Anchors(error) => write!(f, "anchors: {error}"),
            ShutdownError::AddrMan(error) => write!(f, "addrman: {error}"),
            ShutdownError::BanList(error) => write!(f, "banlist: {error}"),
            ShutdownError::Mempool(error) => write!(f, "mempool: {error}"),
            ShutdownError::FeeEstimates(error) => write!(f, "fee estimates: {error}"),
            ShutdownError::Stdout(error) => write!(f, "stdout: {error}"),
        }
    }
}

pub type RpcPeers = std::cell::RefCell<
    std::collections::BTreeMap<crate::peer_manager::PeerId, crate::rpc::PeerInfo>,
>;

pub type RpcStaleTip = std::cell::Cell<bool>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManualLifetime {
    Kept,
    UntilDisconnect,
}

enum ManualTargetActivity {
    Idle,
    Active(crate::peer_manager::PeerId),
    Backoff(tokio::time::Instant),
}

struct ManualTargetState {
    target: PeerTarget,
    lifetime: ManualLifetime,
    transport: crate::net::Transport,
    backoff: ReconnectBackoff,
    activity: ManualTargetActivity,
}

impl ManualTargetState {
    fn new(target: PeerTarget, lifetime: ManualLifetime, transport: crate::net::Transport) -> Self {
        Self {
            target,
            lifetime,
            transport,
            backoff: ReconnectBackoff::new(),
            activity: ManualTargetActivity::Idle,
        }
    }

    fn destination(&self) -> crate::net::Destination {
        self.target.destination()
    }

    fn static_addr(&self) -> Option<crate::net::NetSocketAddr> {
        self.target.canonical_addr()
    }

    fn retry_at(&self) -> Option<tokio::time::Instant> {
        match self.activity {
            ManualTargetActivity::Backoff(instant) => Some(instant),
            ManualTargetActivity::Idle | ManualTargetActivity::Active(_) => None,
        }
    }

    fn active_peer(&self) -> Option<crate::peer_manager::PeerId> {
        match self.activity {
            ManualTargetActivity::Active(peer_id) => Some(peer_id),
            ManualTargetActivity::Idle | ManualTargetActivity::Backoff(_) => None,
        }
    }

    fn is_active(&self) -> bool {
        self.active_peer().is_some()
    }

    fn is_idle(&self) -> bool {
        matches!(self.activity, ManualTargetActivity::Idle)
    }
}

#[derive(Default)]
struct ManualTargets {
    slots: [Option<ManualTargetState>; crate::peer_manager::MANUAL_PEERS_MAX],
}

impl ManualTargets {
    fn iter(&self) -> impl Iterator<Item = (usize, &ManualTargetState)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| Some((index, slot.as_ref()?)))
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut ManualTargetState> {
        self.slots.iter_mut().flatten()
    }

    fn len(&self) -> usize {
        self.iter().count()
    }

    fn position(&self, target: &PeerTarget) -> Option<usize> {
        self.iter()
            .find(|(_, state)| state.target == *target)
            .map(|(index, _)| index)
    }

    fn insert(&mut self, state: ManualTargetState) -> bool {
        assert!(self.position(&state.target).is_none());
        let Some(free) = self.slots.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        *free = Some(state);
        true
    }

    fn remove(&mut self, index: usize) {
        let removed = self.slots[index].take();
        assert!(removed.is_some());
    }
}

impl std::ops::Index<usize> for ManualTargets {
    type Output = ManualTargetState;

    fn index(&self, index: usize) -> &ManualTargetState {
        self.slots[index]
            .as_ref()
            .expect("a peer refers to a used manual slot")
    }
}

impl std::ops::IndexMut<usize> for ManualTargets {
    fn index_mut(&mut self, index: usize) -> &mut ManualTargetState {
        self.slots[index]
            .as_mut()
            .expect("a peer refers to a used manual slot")
    }
}

enum SeedActivity {
    Idle,
    InFlight(tokio::task::JoinHandle<()>),
    Backoff(tokio::time::Instant),
}

struct SeedCoordinator {
    fallback: crate::seeds::SeedFallback,
    backoff: ReconnectBackoff,
    activity: SeedActivity,
}

impl SeedCoordinator {
    fn new(fallback: crate::seeds::SeedFallback) -> Self {
        Self {
            fallback,
            backoff: ReconnectBackoff::new(),
            activity: SeedActivity::Idle,
        }
    }

    fn is_in_flight(&self) -> bool {
        matches!(self.activity, SeedActivity::InFlight(_))
    }

    fn retry_at(&self) -> Option<tokio::time::Instant> {
        match self.activity {
            SeedActivity::Backoff(instant) => Some(instant),
            SeedActivity::Idle | SeedActivity::InFlight(_) => None,
        }
    }

    fn take_in_flight(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        match std::mem::replace(&mut self.activity, SeedActivity::Idle) {
            SeedActivity::InFlight(handle) => Some(handle),
            other => {
                self.activity = other;
                None
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SeedRecordCounts {
    added: usize,
    usable: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerTickOutcome {
    Active,
    Dropped,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DriveDialsOutcome {
    NoDrop,
    PeerDropped,
}

const PENDING_INBOUND_MAX: usize = 32;

const PENDING_INBOUND_MAX_NON_ZERO: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(PENDING_INBOUND_MAX).unwrap();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2pInboundFailure {
    Accept,
    Banned,
    Handshake,
}

impl P2pInboundFailure {
    pub(crate) const ALL: [P2pInboundFailure; 3] = [
        P2pInboundFailure::Accept,
        P2pInboundFailure::Banned,
        P2pInboundFailure::Handshake,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            P2pInboundFailure::Accept => "accept",
            P2pInboundFailure::Banned => "banned",
            P2pInboundFailure::Handshake => "handshake",
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            P2pInboundFailure::Accept => 0,
            P2pInboundFailure::Banned => 1,
            P2pInboundFailure::Handshake => 2,
        }
    }
}

const _: () = {
    let mut index = 0;
    while index < P2pInboundFailure::ALL.len() {
        assert!(P2pInboundFailure::ALL[index].index() == index);
        assert!(!P2pInboundFailure::ALL[index].name().is_empty());
        index += 1;
    }
};

#[derive(Default)]
struct InboundFailureLogThrottle {
    last: Option<tokio::time::Instant>,
}

impl InboundFailureLogThrottle {
    fn should_emit(&mut self, now: tokio::time::Instant) -> bool {
        assert!(!INBOUND_FAILURE_LOG_INTERVAL.is_zero());
        let emit = self.last.is_none_or(|last_time| {
            now.saturating_duration_since(last_time) >= INBOUND_FAILURE_LOG_INTERVAL
        });
        if emit {
            self.last = Some(now);
        }
        assert!(self.last.is_some());
        emit
    }
}

struct PendingDialTask {
    destination: crate::net::Destination,
    manual_index: Option<usize>,
    tx: tokio::sync::mpsc::Sender<crate::net::OwnerToConn>,
    handle: tokio::task::JoinHandle<()>,
}

struct PendingInboundTask {
    tx: tokio::sync::mpsc::Sender<crate::net::OwnerToConn>,
    handle: tokio::task::JoinHandle<()>,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingInboundInsert {
    BelowCap,
    ReachedCap,
}

#[derive(Default)]
struct PendingInbounds {
    tasks: std::collections::BTreeMap<crate::peer_manager::PeerId, PendingInboundTask>,
}

impl PendingInbounds {
    fn len(&self) -> usize {
        assert!(self.tasks.len() <= PENDING_INBOUND_MAX);
        self.tasks.len()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn is_full(&self) -> bool {
        self.len() == PENDING_INBOUND_MAX
    }

    fn insert(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        task: PendingInboundTask,
    ) -> PendingInboundInsert {
        assert!(self.tasks.len() < PENDING_INBOUND_MAX);
        let previous = self.tasks.insert(peer_id, task);
        assert!(previous.is_none());
        assert!(self.tasks.len() <= PENDING_INBOUND_MAX);
        if self.tasks.len() == PENDING_INBOUND_MAX {
            PendingInboundInsert::ReachedCap
        } else {
            PendingInboundInsert::BelowCap
        }
    }

    fn remove(&mut self, peer_id: crate::peer_manager::PeerId) -> Option<PendingInboundTask> {
        assert!(self.tasks.len() <= PENDING_INBOUND_MAX);
        let removed = self.tasks.remove(&peer_id);
        if removed.is_some() {
            assert!(self.tasks.len() < PENDING_INBOUND_MAX);
        }
        removed
    }

    fn abort_all(&mut self) {
        assert!(self.tasks.len() <= PENDING_INBOUND_MAX);
        for (_, pending) in std::mem::take(&mut self.tasks) {
            pending.handle.abort();
        }
        assert!(self.tasks.is_empty());
    }
}

enum PeerSync {
    Waiting(crate::net_processing::WaitingState),
    Syncing(crate::net_processing::SyncingState),
    Synced(crate::net_processing::SyncedState),
}

enum FilterServeJob {
    Filters(crate::chain::FilterRangeReadPlan),
    Headers {
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
        plan: crate::chain::FilterHeadersReadPlan,
    },
    Checkpoints {
        stop_hash: bitcoin_hashes::sha256d::Hash,
        plan: crate::chain::FilterCheckpointsReadPlan,
    },
}

struct FilterServeWorker {
    tx: tokio::sync::mpsc::Sender<FilterServeJob>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for FilterServeWorker {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[must_use]
enum FilterReadOutcome<T> {
    Ready(T),
    Skip,
    Shutdown,
}

#[must_use]
struct FilterStateRead<T, S> {
    outcome: FilterReadOutcome<T>,
    state: S,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterReadTask {
    Filter,
    Headers,
    Checkpoints,
}

impl FilterReadTask {
    const fn panic_message(self) -> &'static str {
        match self {
            FilterReadTask::Filter => "filter read task panicked",
            FilterReadTask::Headers => "filter headers read task panicked",
            FilterReadTask::Checkpoints => "filter checkpoints read task panicked",
        }
    }
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterSendOutcome {
    Sent,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterRangeKind {
    Filters,
    Headers,
}

async fn read_filter_with_state_retry<T: Send + 'static, S: Send + 'static, F>(
    chain: &crate::chain_owner::ChainHandle,
    read_slots: &std::sync::Arc<tokio::sync::Semaphore>,
    epoch: crate::storage::FilterReadEpoch,
    task: FilterReadTask,
    state: S,
    blocking_read: impl FnOnce(S) -> (S, Result<Option<T>, crate::index::IndexError>) + Send + 'static,
    fallback: impl FnOnce(std::sync::Arc<tokio::sync::OwnedSemaphorePermit>) -> F,
) -> FilterStateRead<T, S>
where
    F: std::future::Future<Output = Result<Option<T>, crate::chain_owner::ChainCallError>>,
{
    let Ok(permit) = std::sync::Arc::clone(read_slots).acquire_owned().await else {
        return FilterStateRead {
            outcome: FilterReadOutcome::Shutdown,
            state,
        };
    };
    let read_slot = std::sync::Arc::new(permit);
    let slot_for_task = std::sync::Arc::clone(&read_slot);
    let panic_message = task.panic_message();
    let (state, read) = tokio::task::spawn_blocking(move || {
        let _slot = slot_for_task;
        blocking_read(state)
    })
    .await
    .expect(panic_message);
    assert_eq!(std::sync::Arc::strong_count(&read_slot), 1);
    let outcome = match read {
        Ok(Some(value)) => FilterReadOutcome::Ready(value),
        Err(error) if error.is_corrupt() => {
            let Ok(current_epoch) = chain.filter_read_epoch().await else {
                return FilterStateRead {
                    outcome: FilterReadOutcome::Shutdown,
                    state,
                };
            };
            if current_epoch == Some(epoch) {
                FilterReadOutcome::Skip
            } else {
                match fallback(read_slot).await {
                    Ok(Some(value)) => FilterReadOutcome::Ready(value),
                    Ok(None) => FilterReadOutcome::Skip,
                    Err(_) => FilterReadOutcome::Shutdown,
                }
            }
        }
        Ok(None) | Err(_) => FilterReadOutcome::Skip,
    };
    FilterStateRead { outcome, state }
}

async fn read_filter_with_retry<T: Send + 'static, F>(
    chain: &crate::chain_owner::ChainHandle,
    read_slots: &std::sync::Arc<tokio::sync::Semaphore>,
    epoch: crate::storage::FilterReadEpoch,
    task: FilterReadTask,
    blocking_read: impl FnOnce() -> Result<Option<T>, crate::index::IndexError> + Send + 'static,
    fallback: impl FnOnce(std::sync::Arc<tokio::sync::OwnedSemaphorePermit>) -> F,
) -> FilterReadOutcome<T>
where
    F: std::future::Future<Output = Result<Option<T>, crate::chain_owner::ChainCallError>>,
{
    read_filter_with_state_retry(
        chain,
        read_slots,
        epoch,
        task,
        (),
        move |()| ((), blocking_read()),
        fallback,
    )
    .await
    .outcome
}

async fn send_filter_outbound(
    peer_tx: &tokio::sync::mpsc::Sender<crate::net::OwnerToConn>,
    outbound: crate::net_processing::PeerOutbound,
) -> FilterSendOutcome {
    match peer_tx.send(crate::net::OwnerToConn::Send(outbound)).await {
        Ok(()) => FilterSendOutcome::Sent,
        Err(_) => FilterSendOutcome::Closed,
    }
}

struct ProofInFlightPermit {
    counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for ProofInFlightPermit {
    fn drop(&mut self) {
        let prev = self
            .counter
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        assert!(prev >= 1);
        assert!(prev <= UPROOF_IN_FLIGHT_PER_PEER_MAX);
    }
}

struct ProofServeJob {
    request: crate::protocol::GetUtreexoProof,
    _permit: ProofInFlightPermit,
}

struct ProofServeWorker {
    tx: tokio::sync::mpsc::Sender<ProofServeJob>,
    in_flight: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    handle: tokio::task::JoinHandle<()>,
}

impl ProofServeWorker {
    fn try_acquire_in_flight(&self) -> Option<ProofInFlightPermit> {
        self.in_flight
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |current| (current < UPROOF_IN_FLIGHT_PER_PEER_MAX).then_some(current + 1),
            )
            .ok()
            .map(|_| ProofInFlightPermit {
                counter: std::sync::Arc::clone(&self.in_flight),
            })
    }
}

impl Drop for ProofServeWorker {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct BspentInFlightPermit {
    counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for BspentInFlightPermit {
    fn drop(&mut self) {
        let prev = self
            .counter
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        assert!(prev >= 1);
        assert!(prev <= BSPENT_IN_FLIGHT_PER_PEER_MAX);
    }
}

struct BspentServeJob {
    block_hash: bitcoin_hashes::sha256d::Hash,
    _permit: BspentInFlightPermit,
}

struct BspentServeWorker {
    tx: tokio::sync::mpsc::Sender<BspentServeJob>,
    in_flight: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    handle: tokio::task::JoinHandle<()>,
}

impl BspentServeWorker {
    fn try_acquire_in_flight(&self) -> Option<BspentInFlightPermit> {
        self.in_flight
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |current| (current < BSPENT_IN_FLIGHT_PER_PEER_MAX).then_some(current + 1),
            )
            .ok()
            .map(|_| BspentInFlightPermit {
                counter: std::sync::Arc::clone(&self.in_flight),
            })
    }
}

impl Drop for BspentServeWorker {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct BspentServeWorkerConfig {
    peer_id: crate::peer_manager::PeerId,
    chain: crate::chain_owner::ChainHandle,
    peer_tx: tokio::sync::mpsc::Sender<crate::net::OwnerToConn>,
    read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    send_budget: crate::net::ProofSendBudget,
}

enum BspentReadStep {
    Ready(crate::net::QueuedBspent),
    NotFound,
    NeedBudget { bytes: usize },
}

fn read_bspent_outbound_for_peer(
    plan: crate::chain::BlockReadPlan,
    block_hash: bitcoin_hashes::sha256d::Hash,
) -> Option<Vec<u8>> {
    if plan.info().height == 0 {
        return None;
    }
    let (_, spent) = plan
        .read_raw_and_spent(crate::storage::UNDO_RAW_SIZE_MAX_U32)
        .ok()??;
    if spent.len() > crate::transaction::TX_INPUTS_COUNT_MAX {
        return None;
    }
    let mut spent_coins = Vec::with_capacity(spent.len());
    for (_, coin) in &spent {
        let spent_coin = crate::swiftsync::SpentCoin::from_forest_coin(coin).ok()?;
        spent_coins.push(spent_coin);
    }
    let msg = crate::protocol::BlockSpent::new(block_hash, spent_coins);
    msg.try_to_bytes()
}

async fn read_and_budget_bspent(
    config: &BspentServeWorkerConfig,
    block_hash: bitcoin_hashes::sha256d::Hash,
) -> Option<crate::net_processing::PeerOutbound> {
    let mut held_permit: Option<crate::net::ProofQueuedPermit> = None;

    for attempt in 0..=BSPENT_BUDGET_RETRIES_MAX {
        let plan = match config.chain.block_read_plan(block_hash).await {
            Ok(Ok(plan)) if plan.info().height > 0 => plan,
            Ok(Ok(_)) | Ok(Err(_)) => {
                return Some(crate::net_processing::PeerOutbound::NotFound(
                    crate::protocol::NotFound::block_spent(block_hash),
                ));
            }
            Err(_) => return None,
        };
        let Ok(read_permit) = std::sync::Arc::clone(&config.read_slots)
            .acquire_owned()
            .await
        else {
            return None;
        };
        let send_budget = config.send_budget.clone();
        let peer_id = config.peer_id;
        let permit_for_task = held_permit.take();
        let step = tokio::task::spawn_blocking(move || {
            let _slot = read_permit;
            let Some(raw) = read_bspent_outbound_for_peer(plan, block_hash) else {
                drop(permit_for_task);
                return BspentReadStep::NotFound;
            };
            let encoded_size = raw.len();
            assert!(encoded_size >= crate::protocol::BSPENT_PAYLOAD_MIN_BYTES);
            assert!(encoded_size <= crate::transport::PAYLOAD_LENGTH_MAX as usize);
            let permit = match permit_for_task {
                Some(mut permit) if encoded_size <= permit.bytes() => {
                    permit.shrink(encoded_size);
                    permit
                }
                Some(permit) => {
                    drop(permit);
                    match send_budget.try_acquire(peer_id, encoded_size) {
                        Some(permit) => permit,
                        None => {
                            drop(raw);
                            return BspentReadStep::NeedBudget {
                                bytes: encoded_size,
                            };
                        }
                    }
                }
                None => match send_budget.try_acquire(peer_id, encoded_size) {
                    Some(permit) => permit,
                    None => {
                        drop(raw);
                        return BspentReadStep::NeedBudget {
                            bytes: encoded_size,
                        };
                    }
                },
            };
            BspentReadStep::Ready(crate::net::QueuedBspent::new(raw, permit))
        })
        .await
        .expect("bspent read task panicked");

        match step {
            BspentReadStep::Ready(queued) => {
                return Some(crate::net_processing::PeerOutbound::BlockSpent(queued));
            }
            BspentReadStep::NotFound => {
                return Some(crate::net_processing::PeerOutbound::NotFound(
                    crate::protocol::NotFound::block_spent(block_hash),
                ));
            }
            BspentReadStep::NeedBudget { bytes } => {
                assert!(bytes >= crate::protocol::BSPENT_PAYLOAD_MIN_BYTES);
                assert!(bytes <= crate::transport::PAYLOAD_LENGTH_MAX as usize);
                if attempt == BSPENT_BUDGET_RETRIES_MAX {
                    return Some(crate::net_processing::PeerOutbound::NotFound(
                        crate::protocol::NotFound::block_spent(block_hash),
                    ));
                }
                let permit = config
                    .send_budget
                    .acquire_unless_closed(config.peer_id, bytes, &config.peer_tx)
                    .await?;
                held_permit = Some(permit);
            }
        }
    }
    unreachable!("bounded retry loop always returns")
}

async fn run_bspent_serve_worker(
    mut rx: tokio::sync::mpsc::Receiver<BspentServeJob>,
    config: BspentServeWorkerConfig,
) {
    while let Some(job) = rx.recv().await {
        if config.peer_tx.is_closed() {
            return;
        }
        let BspentServeJob {
            block_hash,
            _permit: _in_flight_permit,
        } = job;
        let Some(outbound) = read_and_budget_bspent(&config, block_hash).await else {
            return;
        };
        if config
            .peer_tx
            .send(crate::net::OwnerToConn::Send(outbound))
            .await
            .is_err()
        {
            return;
        }
    }
}

#[derive(Clone, Debug)]
pub struct SwiftSyncRunConfig {
    pub hints_path: std::path::PathBuf,
    pub stop_height: u32,
    pub network_magic: [u8; 4],
    pub ingest_config: crate::swiftsync_ingest::SwiftSyncIngestConfig,
    pub no_peer_timeout: std::time::Duration,
}

impl SwiftSyncRunConfig {
    pub fn new(
        hints_path: std::path::PathBuf,
        stop_height: u32,
        network_magic: [u8; 4],
    ) -> SwiftSyncRunConfig {
        assert!(stop_height >= 1);
        SwiftSyncRunConfig {
            hints_path,
            stop_height,
            network_magic,
            ingest_config: crate::swiftsync_ingest::SwiftSyncIngestConfig::default(),
            no_peer_timeout: crate::swiftsync_download::SWIFTSYNC_NO_PEER_TIMEOUT_DEFAULT,
        }
    }
}

enum SwiftSyncJobDone {
    Absorb {
        height: std::num::NonZeroUsize,
        result: Result<
            Result<(), crate::chain::SwiftSyncAbsorbFailure>,
            crate::chain_owner::ChainCallError,
        >,
    },
    Finish {
        result: Result<
            Result<
                crate::swiftsync_ingest::SwiftSyncIngestInfo,
                crate::swiftsync_ingest::SwiftSyncIngestError,
            >,
            crate::chain_owner::ChainCallError,
        >,
    },
}

struct ActiveSwiftSyncHints {
    reader: Option<crate::swiftsync::HintsfileFileReader<std::io::BufReader<std::fs::File>>>,
    current_hint: Option<(usize, crate::swiftsync::EliasFano)>,
}

struct SwiftSyncRuntime {
    config: SwiftSyncRunConfig,
    started_at: tokio::time::Instant,
    downloader: crate::swiftsync_download::SwiftSyncDownloader,
    active_hints: Option<ActiveSwiftSyncHints>,
    needs_restart: bool,
    in_flight_job: Option<tokio::task::JoinHandle<SwiftSyncJobDone>>,
    no_capable_peer_since: Option<tokio::time::Instant>,
    next_downloader_wake: Option<tokio::time::Instant>,
}

impl SwiftSyncRuntime {
    fn new(config: SwiftSyncRunConfig, now: tokio::time::Instant) -> SwiftSyncRuntime {
        let stop_height = usize::try_from(config.stop_height).expect("u32 fits in usize");
        assert!(stop_height >= 1);
        SwiftSyncRuntime {
            config,
            started_at: now,
            downloader: crate::swiftsync_download::SwiftSyncDownloader::new(stop_height),
            active_hints: None,
            needs_restart: false,
            in_flight_job: None,
            no_capable_peer_since: None,
            next_downloader_wake: None,
        }
    }

    fn is_session_started(&self) -> bool {
        self.active_hints.is_some()
    }

    fn absorbed_count(&self) -> usize {
        self.downloader.next_height() - 1
    }

    fn elapsed_ms(&self, now: tokio::time::Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.started_at).as_millis())
            .unwrap_or(u64::MAX)
    }

    fn abort_job(&mut self) {
        if let Some(handle) = self.in_flight_job.take() {
            handle.abort();
        }
    }

    fn open_hints_reader(
        &self,
    ) -> Result<crate::swiftsync::HintsfileFileReader<std::io::BufReader<std::fs::File>>, String>
    {
        let file = std::fs::File::open(&self.config.hints_path).map_err(|error| {
            format!(
                "swiftsync hintsfile {}: {error}",
                self.config.hints_path.display()
            )
        })?;
        let reader = crate::swiftsync::HintsfileFileReader::open(
            std::io::BufReader::with_capacity(crate::swiftsync::HINTSFILE_WRITE_BUFFER_BYTES, file),
        )
        .map_err(|error| {
            format!(
                "swiftsync hintsfile {}: {error}",
                self.config.hints_path.display()
            )
        })?;
        if reader.network_magic() != Some(self.config.network_magic) {
            return Err(format!(
                "swiftsync hintsfile {} network mismatch",
                self.config.hints_path.display()
            ));
        }
        if reader.stop_height() != self.config.stop_height {
            return Err(format!(
                "swiftsync hintsfile {} stop height changed on disk",
                self.config.hints_path.display()
            ));
        }
        Ok(reader)
    }

    fn start_session(
        &mut self,
        reader: crate::swiftsync::HintsfileFileReader<std::io::BufReader<std::fs::File>>,
    ) {
        assert!(self.active_hints.is_none());
        self.active_hints = Some(ActiveSwiftSyncHints {
            reader: Some(reader),
            current_hint: None,
        });
    }

    fn clear_current_hint(&mut self) {
        if let Some(hints) = self.active_hints.as_mut() {
            hints.current_hint = None;
        }
    }

    fn hint_for_height(&mut self, height: usize) -> Result<crate::swiftsync::EliasFano, String> {
        let hints = self
            .active_hints
            .as_mut()
            .expect("swiftsync session started before absorbing blocks");
        if let Some((cached_height, cached)) = &hints.current_hint {
            assert_eq!(*cached_height, height);
            return Ok(cached.clone());
        }
        let reader = hints
            .reader
            .as_mut()
            .expect("hints reader open while absorbing blocks");
        let hint = reader
            .next_block_hints()
            .map_err(|error| {
                format!(
                    "swiftsync hintsfile {}: {error}",
                    self.config.hints_path.display()
                )
            })?
            .ok_or_else(|| {
                format!(
                    "swiftsync hintsfile {} ended early before height {height}",
                    self.config.hints_path.display()
                )
            })?;
        hints.current_hint = Some((height, hint.clone()));
        Ok(hint)
    }

    fn finish_hints_eof(&mut self) -> Result<(), String> {
        if let Some(hints) = self.active_hints.as_mut()
            && let Some(reader) = hints.reader.take()
        {
            reader.finish_eof().map_err(|error| {
                format!(
                    "swiftsync hintsfile {}: {error}",
                    self.config.hints_path.display()
                )
            })?;
        }
        Ok(())
    }
}

impl Drop for SwiftSyncRuntime {
    fn drop(&mut self) {
        self.abort_job();
    }
}

struct SingleHeightProofLookup {
    reader: crate::utreexo_bridge::UtreexoProofReader,
    expected_hash: bitcoin_hashes::sha256d::Hash,
    height: u32,
}

impl crate::utreexo_bridge::ProofLookup for SingleHeightProofLookup {
    fn lookup_proof(
        &self,
        block_hash: &bitcoin_hashes::sha256d::Hash,
    ) -> Result<
        Option<std::sync::Arc<crate::utreexo_bridge::BlockProof>>,
        crate::utreexo_bridge::ProofLookupError,
    > {
        if *block_hash != self.expected_hash {
            return Ok(None);
        }
        self.reader.read_proof_at_height(self.height, *block_hash)
    }

    fn lookup_proof_outcome(
        &self,
        block_hash: &bitcoin_hashes::sha256d::Hash,
    ) -> Result<crate::utreexo_bridge::ProofLookupOutcome, crate::utreexo_bridge::ProofLookupError>
    {
        if *block_hash != self.expected_hash {
            return Ok(crate::utreexo_bridge::ProofLookupOutcome::NotFound(
                crate::utreexo_bridge::UProofNotFoundReason::UnknownBlock,
            ));
        }
        self.reader
            .read_proof_at_height_outcome(self.height, *block_hash)
    }
}

enum ProofReadStep {
    Ready(crate::net::QueuedUProof),
    NeedBudget {
        bytes: usize,
    },
    NotFound {
        not_found: crate::protocol::NotFound,
        reason: crate::utreexo_bridge::UProofNotFoundReason,
    },
}

enum ServedProofReply {
    Proof(crate::net::QueuedUProof),
    NotFound {
        not_found: crate::protocol::NotFound,
        reason: crate::utreexo_bridge::UProofNotFoundReason,
    },
}

struct ProofServeWorkerConfig {
    peer_id: crate::peer_manager::PeerId,
    transport: crate::metrics::PeerTransport,
    chain: crate::chain_owner::ChainHandle,
    bridge: crate::utreexo_bridge::UtreexoBridgeHandle,
    reader: crate::utreexo_bridge::UtreexoProofReader,
    peer_tx: tokio::sync::mpsc::Sender<crate::net::OwnerToConn>,
    read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    send_budget: crate::net::ProofSendBudget,
    counters: std::sync::Arc<crate::metrics::UtreexoServeCounters>,
}

async fn read_and_budget_proof(
    config: &ProofServeWorkerConfig,
    wire: crate::transport::WireVersion,
    request: &crate::protocol::GetUtreexoProof,
    height: u32,
) -> Option<ServedProofReply> {
    let block_hash = request.block_hash();
    let max_payload_len = wire.max_payload_len(crate::protocol::UPROOF);
    let mut held_permit: Option<crate::net::ProofQueuedPermit> = None;

    for attempt in 0..=UPROOF_BUDGET_RETRIES_MAX {
        let Ok(read_permit) = std::sync::Arc::clone(&config.read_slots)
            .acquire_owned()
            .await
        else {
            return None;
        };
        let reader = config.reader.clone();
        let send_budget = config.send_budget.clone();
        let peer_id = config.peer_id;
        let request_clone = request.clone();
        let permit_for_task = held_permit.take();
        let step = tokio::task::spawn_blocking(move || {
            let _slot = read_permit;
            let lookup = SingleHeightProofLookup {
                reader,
                expected_hash: block_hash,
                height,
            };
            match crate::utreexo_bridge::prepare_getuproof(&lookup, max_payload_len, &request_clone)
            {
                crate::utreexo_bridge::PreparedProof::Ready {
                    proof,
                    encoded_size,
                } => {
                    let permit = match permit_for_task {
                        Some(mut permit) if encoded_size <= permit.bytes() => {
                            permit.shrink(encoded_size);
                            permit
                        }
                        Some(permit) => {
                            drop(permit);
                            match send_budget.try_acquire(peer_id, encoded_size) {
                                Some(permit) => permit,
                                None => {
                                    drop(proof);
                                    return ProofReadStep::NeedBudget {
                                        bytes: encoded_size,
                                    };
                                }
                            }
                        }
                        None => match send_budget.try_acquire(peer_id, encoded_size) {
                            Some(permit) => permit,
                            None => {
                                drop(proof);
                                return ProofReadStep::NeedBudget {
                                    bytes: encoded_size,
                                };
                            }
                        },
                    };
                    let reply = proof.select(&request_clone);
                    let payload = reply.to_bytes();
                    assert_eq!(payload.len(), encoded_size);
                    assert!(payload.len() <= max_payload_len);
                    ProofReadStep::Ready(crate::net::QueuedUProof::new(wire, payload, permit))
                }
                crate::utreexo_bridge::PreparedProof::NotFound(not_found, reason) => {
                    drop(permit_for_task);
                    ProofReadStep::NotFound { not_found, reason }
                }
            }
        })
        .await
        .expect("proof read task panicked");

        match step {
            ProofReadStep::Ready(queued) => return Some(ServedProofReply::Proof(queued)),
            ProofReadStep::NotFound { not_found, reason } => {
                return Some(ServedProofReply::NotFound { not_found, reason });
            }
            ProofReadStep::NeedBudget { bytes } => {
                assert!(bytes >= crate::utreexo_bridge::PROOF_RAW_SIZE_MIN as usize);
                assert!(bytes <= max_payload_len);
                if attempt == UPROOF_BUDGET_RETRIES_MAX {
                    return Some(ServedProofReply::NotFound {
                        not_found: crate::protocol::NotFound::utreexo_proof(block_hash),
                        reason: crate::utreexo_bridge::UProofNotFoundReason::Busy,
                    });
                }
                let permit = config
                    .send_budget
                    .acquire_unless_closed(config.peer_id, bytes, &config.peer_tx)
                    .await?;
                held_permit = Some(permit);
            }
        }
    }
    unreachable!("bounded retry loop always returns")
}

async fn run_proof_serve_worker(
    mut rx: tokio::sync::mpsc::Receiver<ProofServeJob>,
    config: ProofServeWorkerConfig,
) {
    let wire = match config.transport {
        crate::metrics::PeerTransport::V1 => crate::transport::WireVersion::V1,
        crate::metrics::PeerTransport::V2 => crate::transport::WireVersion::V2,
    };
    while let Some(job) = rx.recv().await {
        if config.peer_tx.is_closed() {
            return;
        }
        let ProofServeJob {
            request,
            _permit: _in_flight_permit,
        } = job;
        let block_hash = request.block_hash();
        let reply = if config.bridge.snapshot().status
            != crate::utreexo_bridge::UtreexoBridgeStatus::Running
        {
            ServedProofReply::NotFound {
                not_found: crate::protocol::NotFound::utreexo_proof(block_hash),
                reason: crate::utreexo_bridge::UProofNotFoundReason::Unavailable,
            }
        } else {
            let active_height = match config.chain.active_block_height(block_hash).await {
                Ok(height) => height,
                Err(crate::chain_owner::ChainCallError::Closed) => return,
            };
            match active_height {
                None | Some(0) => ServedProofReply::NotFound {
                    not_found: crate::protocol::NotFound::utreexo_proof(block_hash),
                    reason: crate::utreexo_bridge::UProofNotFoundReason::UnknownBlock,
                },
                Some(height) => {
                    let Some(reply) = read_and_budget_proof(&config, wire, &request, height).await
                    else {
                        return;
                    };
                    reply
                }
            }
        };

        match reply {
            ServedProofReply::Proof(queued) => {
                let payload_len = queued.payload().len();
                if config
                    .peer_tx
                    .send(crate::net::OwnerToConn::Send(
                        crate::net_processing::PeerOutbound::UProof(queued),
                    ))
                    .await
                    .is_err()
                {
                    return;
                }
                config.counters.record_served(config.transport, payload_len);
            }
            ServedProofReply::NotFound { not_found, reason } => {
                if config
                    .peer_tx
                    .send(crate::net::OwnerToConn::Send(
                        crate::net_processing::PeerOutbound::NotFound(not_found),
                    ))
                    .await
                    .is_err()
                {
                    return;
                }
                config.counters.record_notfound(config.transport, reason);
            }
        }
    }
}

async fn run_filter_serve_worker(
    mut rx: tokio::sync::mpsc::Receiver<FilterServeJob>,
    chain: crate::chain_owner::ChainHandle,
    peer_tx: tokio::sync::mpsc::Sender<crate::net::OwnerToConn>,
    read_slots: std::sync::Arc<tokio::sync::Semaphore>,
) {
    use crate::net_processing::PeerOutbound;
    use crate::protocol::{BlockFilterType, CFCheckPt, CFHeaders, CFilter};
    use FilterReadOutcome::{Ready, Shutdown, Skip};

    while let Some(job) = rx.recv().await {
        if peer_tx.is_closed() {
            return;
        }
        match job {
            FilterServeJob::Filters(range_plan) => {
                let plans = range_plan.into_plans();
                assert!(!plans.is_empty());
                assert!(plans.len() <= crate::p2p_bounds::CFILTERS_COUNT_MAX);
                let mut meta_cache = crate::storage::StoredFilterMetaSectorCache::default();
                for plan in plans {
                    if peer_tx.is_closed() {
                        return;
                    }
                    let expected_hash = plan.expected_hash();
                    let FilterStateRead { outcome, state } = read_filter_with_state_retry(
                        &chain,
                        &read_slots,
                        plan.epoch(),
                        FilterReadTask::Filter,
                        meta_cache,
                        move |mut cache| {
                            let read = plan
                                .read_cached(&mut cache)
                                .map(|stored| stored.map(|filter| filter.bytes));
                            (cache, read)
                        },
                        |slot| async {
                            chain
                                .read_filter_by_hash(expected_hash, slot, |stored| stored.bytes)
                                .await
                                .map(Result::ok)
                        },
                    )
                    .await;
                    meta_cache = state;
                    let bytes = match outcome {
                        Ready(bytes) => bytes,
                        Skip => break,
                        Shutdown => return,
                    };
                    let Ok(cfilter) = CFilter::new(BlockFilterType::Basic, expected_hash, bytes)
                    else {
                        break;
                    };
                    if send_filter_outbound(&peer_tx, PeerOutbound::CFilter(cfilter)).await
                        == FilterSendOutcome::Closed
                    {
                        return;
                    }
                }
            }
            FilterServeJob::Headers {
                start_height,
                stop_hash,
                plan,
            } => {
                let result = match read_filter_with_retry(
                    &chain,
                    &read_slots,
                    plan.epoch(),
                    FilterReadTask::Headers,
                    move || plan.read(),
                    |slot| async {
                        chain
                            .read_filter_headers(start_height, stop_hash, slot)
                            .await
                            .map(|result| result.ok().flatten())
                    },
                )
                .await
                {
                    Ready(result) => result,
                    Skip => continue,
                    Shutdown => return,
                };
                assert!(!result.filter_hashes.is_empty());
                assert!(result.filter_hashes.len() <= crate::p2p_bounds::CFHEADERS_COUNT_MAX);
                let cfheaders = CFHeaders::new(
                    BlockFilterType::Basic,
                    stop_hash,
                    result.previous_filter_header,
                    result.filter_hashes,
                )
                .expect("filter headers within BIP157 limit");
                if send_filter_outbound(&peer_tx, PeerOutbound::CFHeaders(cfheaders)).await
                    == FilterSendOutcome::Closed
                {
                    return;
                }
            }
            FilterServeJob::Checkpoints { stop_hash, plan } => {
                let filter_headers = match read_filter_with_retry(
                    &chain,
                    &read_slots,
                    plan.epoch(),
                    FilterReadTask::Checkpoints,
                    move || plan.read(),
                    |slot| async {
                        chain
                            .read_filter_checkpoints(stop_hash, slot)
                            .await
                            .map(|result| result.ok().flatten())
                    },
                )
                .await
                {
                    Ready(filter_headers) => filter_headers,
                    Skip => continue,
                    Shutdown => return,
                };
                let cfcheckpt = CFCheckPt::new(BlockFilterType::Basic, stop_hash, filter_headers)
                    .expect("filter checkpoints within BIP157 limit");
                if send_filter_outbound(&peer_tx, PeerOutbound::CFCheckPt(cfcheckpt)).await
                    == FilterSendOutcome::Closed
                {
                    return;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct AnnouncedBlock {
    height: std::num::NonZeroU32,
    hash: bitcoin_hashes::sha256d::Hash,
}

struct SessionMeta {
    destination: crate::net::Destination,
    address: crate::net::RemoteAddr,
    role: crate::peer_manager::PeerRole,
    services: crate::protocol::ServiceFlags,
    transport: crate::metrics::PeerTransport,
    manual_index: Option<usize>,
    tx: tokio::sync::mpsc::Sender<crate::net::OwnerToConn>,
    handle: tokio::task::JoinHandle<()>,
    filter_worker: Option<FilterServeWorker>,
    proof_worker: Option<ProofServeWorker>,
    bspent_worker: Option<BspentServeWorker>,
    prefers_headers: bool,
    is_utreexo_peer: bool,
    last_announced_block: Option<AnnouncedBlock>,
    sync_throttle: crate::net::SyncProgressThrottle,
    traffic: crate::net::ConnTraffic,
    wake: Option<tokio::time::Instant>,
}

enum DeferredChainWork {
    PeerMessage {
        peer_id: crate::peer_manager::PeerId,
        message: crate::transport::Message,
        permit: Option<crate::net::ReceivePermit>,
    },
    PeerLocatorTick {
        peer_id: crate::peer_manager::PeerId,
    },
}

impl DeferredChainWork {
    fn peer_id(&self) -> crate::peer_manager::PeerId {
        match self {
            DeferredChainWork::PeerMessage { peer_id, .. }
            | DeferredChainWork::PeerLocatorTick { peer_id } => *peer_id,
        }
    }
}

const RELAY_OUTBOX_FREE_MIN: usize = crate::net::PEER_OUTBOX_CAPACITY / 2;

const _: () = assert!(RELAY_OUTBOX_FREE_MIN > crate::p2p_bounds::TX_SERVE_BATCH_MAX);

struct ConnectedSession {
    meta: SessionMeta,
    sync: PeerSync,
}

type RelayJob = std::pin::Pin<
    Box<
        dyn Future<Output = Result<crate::tx_relay::JobDone, crate::chain_owner::ChainCallError>>
            + Send,
    >,
>;

const RELAY_WARNING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Default)]
struct RelayWarningThrottle {
    last: Option<tokio::time::Instant>,
}

impl RelayWarningThrottle {
    fn should_emit(&mut self, now: tokio::time::Instant) -> bool {
        let emit = self.last.is_none_or(|last_time| {
            now.saturating_duration_since(last_time) >= RELAY_WARNING_INTERVAL
        });
        if emit {
            self.last = Some(now);
        }
        emit
    }
}

struct RelayEvents {
    job: Option<RelayJob>,
    announcements: tokio::sync::broadcast::Receiver<crate::tx_relay::Announcement>,
    wipes: tokio::sync::broadcast::Receiver<crate::mempool_follow::Wipe>,
}

#[derive(Debug)]
struct Compaction {
    state: tokio::sync::watch::Receiver<crate::chain_owner::CompactionState>,
    is_running: bool,
}

impl Compaction {
    fn new(chain: &crate::chain_owner::ChainHandle) -> Compaction {
        let mut compaction = Compaction {
            state: chain.watch_compaction(),
            is_running: false,
        };
        compaction.observe_start();
        compaction
    }

    fn observe_start(&mut self) {
        self.is_running |= *self.state.borrow() != crate::chain_owner::CompactionState::Idle;
    }

    async fn next_state(&mut self) -> Option<crate::chain_owner::CompactionState> {
        match self.state.changed().await {
            Ok(()) => Some(*self.state.borrow_and_update()),
            Err(_) if self.is_running => None,
            Err(_) => std::future::pending().await,
        }
    }
}

#[derive(Default)]
struct RpcRequests {
    submissions: Option<crate::submission::BlockSubmissions>,
    peer_commands: Option<crate::peer_control::PeerCommands>,
}

type AddrmanSaveHandle =
    tokio::task::JoinHandle<Result<crate::addrman::SavedGeneration, std::io::Error>>;

type BanListSaveHandle = tokio::task::JoinHandle<std::io::Result<()>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InitialSyncTipSource {
    InitialSynced,
    TipUpdate,
}

#[derive(Clone, Copy, Debug)]
enum InitialSyncTracker {
    Waiting,
    Syncing {
        started_at: tokio::time::Instant,
        start_blocks_connected: u64,
        start_counters: crate::utxo::UtxoForestCounters,
    },
    Logged,
}

pub struct Node<'a, G: crate::netgroup::GroupMapper, R: crate::addrman::AddrRng> {
    chain: crate::chain_owner::ChainHandle,
    synced_connected_height: usize,
    peer_manager: crate::peer_manager::PeerManager<G>,
    rng: R,
    downloader: crate::block_download::BlockDownloader,
    compact_blocks: crate::compact_block::CompactBlockManager,
    window_positions: std::collections::BTreeMap<usize, crate::chain::BlockPosition>,
    bg_in_flight: Option<BackgroundInFlight>,
    decode_pool: Option<crate::block_decode_pool::BlockDecodePool>,
    in_flight_connect:
        Option<tokio::sync::oneshot::Receiver<crate::chain_owner::NodeConnectBlocksOutcome>>,
    compaction: Compaction,
    relay: crate::tx_relay::TxRelay,
    relay_events: RelayEvents,
    relay_tip: bitcoin_hashes::sha256d::Hash,
    mempool_error_throttle: RelayWarningThrottle,
    relay_lag_throttle: RelayWarningThrottle,
    deferred_chain_work: std::collections::VecDeque<DeferredChainWork>,
    draining_deferred_chain_work: bool,
    pending_schedule: bool,
    #[cfg(test)]
    decode_pause_gate: Option<crate::block_decode_pool::DecodePauseGate>,
    #[cfg(test)]
    mempool_file_bytes_max: Option<usize>,
    initial_sync_peer: Option<crate::peer_manager::PeerId>,
    initial_sync_tracker: InitialSyncTracker,
    transport: crate::net::Transport,
    proxy: crate::net::ProxyConfig,
    work_min: crate::pow::Work,
    metrics: &'a crate::metrics::Metrics,
    rpc_peers: &'a RpcPeers,
    rpc_stale_tip: &'a RpcStaleTip,
    manual_targets: ManualTargets,
    is_single_connect: bool,
    is_connect_only: bool,
    connect_only_count: usize,
    p2p_listener: Option<tokio::net::TcpListener>,
    accept_backoff_until: Option<tokio::time::Instant>,
    inbound_accept_failure_throttle: InboundFailureLogThrottle,
    local_services: crate::protocol::ServiceFlags,
    serve_bspent: bool,
    swiftsync: Option<SwiftSyncRuntime>,
    pending_dials: std::collections::BTreeMap<crate::peer_manager::PeerId, PendingDialTask>,
    pending_inbounds: PendingInbounds,
    connected: std::collections::BTreeMap<crate::peer_manager::PeerId, ConnectedSession>,
    seed: Option<SeedCoordinator>,
    block_throttle: crate::net::BlockProgressThrottle,
    last_logged_tip: Option<crate::chain::Tip>,
    next_peer_id: u64,
    inbox_tx: tokio::sync::mpsc::Sender<crate::net::ConnToOwner>,
    inbox_rx: tokio::sync::mpsc::Receiver<crate::net::ConnToOwner>,
    receive_budget: crate::net::ReceiveBudget,
    filter_read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    proof_read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    bspent_read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    proof_send_budget: crate::net::ProofSendBudget,
    bspent_send_budget: crate::net::ProofSendBudget,
    utreexo_bridge: Option<crate::utreexo_bridge::UtreexoBridgeHandle>,
    bridge_watch:
        Option<tokio::sync::watch::Receiver<crate::utreexo_bridge::UtreexoBridgeSnapshot>>,
    network_dir: Option<std::path::PathBuf>,
    in_flight_addrman_save: Option<AddrmanSaveHandle>,
    in_flight_banlist_save: Option<BanListSaveHandle>,
    next_addrman_save: Option<tokio::time::Instant>,
    next_manager_tick: tokio::time::Instant,
    start_instant: tokio::time::Instant,
    start_unix_secs: u64,
    wall_clock: fn() -> u64,
    standalone: bool,
    network_active: bool,
    rpc_requests: RpcRequests,
    _peers_guard: tokio::sync::OwnedMutexGuard<()>,
}

impl<G: crate::netgroup::GroupMapper, R: crate::addrman::AddrRng> Drop for Node<'_, G, R> {
    fn drop(&mut self) {
        self.abort_all_tasks();
    }
}

impl<'a, G: crate::netgroup::GroupMapper, R: crate::addrman::AddrRng> Node<'a, G, R> {
    #[expect(
        clippy::too_many_arguments,
        reason = "node owner task coordinates chain handle, peer manager, rng, transport, proxy, targets, metrics, rpc peers, and addrman persistence"
    )]
    pub fn new_with_handle(
        chain: crate::chain_owner::ChainHandle,
        peer_manager: crate::peer_manager::PeerManager<G>,
        mut rng: R,
        mode: &PeerMode,
        transport: crate::net::Transport,
        proxy: crate::net::ProxyConfig,
        metrics: &'a crate::metrics::Metrics,
        rpc_peers: &'a RpcPeers,
        rpc_stale_tip: &'a RpcStaleTip,
        network_dir: Option<std::path::PathBuf>,
    ) -> Result<Node<'a, G, R>, tokio::sync::TryLockError> {
        let peers_guard = chain.peers.clone().try_lock_owned()?;
        let network = chain.network();
        if mode.is_standalone() {
            assert_eq!(network, crate::chainparams::Network::Regtest);
        }
        let work_min = crate::pow::chain_work_min(network);
        let now_secs = crate::net::clock();
        let now_instant = tokio::time::Instant::now();
        let seed = if mode.is_automatic()
            && (!network.seeds().is_empty() || !network.fixed_seeds().is_empty())
        {
            Some(SeedCoordinator::new(
                crate::seeds::SeedFallback::new_with_dns_allowed(
                    network,
                    now_secs,
                    rng.next_u64(),
                    proxy.allows_dns_seeds(),
                ),
            ))
        } else {
            None
        };
        let mut manual_targets = ManualTargets::default();
        for target in mode.targets() {
            let inserted = manual_targets.insert(ManualTargetState::new(
                target.clone(),
                ManualLifetime::Kept,
                transport,
            ));
            assert!(inserted);
        }
        let (inbox_tx, inbox_rx) = tokio::sync::mpsc::channel(crate::net::OWNER_INBOX_CAPACITY);
        let receive_budget = crate::net::ReceiveBudget::new();
        let next_addrman_save = network_dir
            .as_ref()
            .map(|_| now_instant + crate::addrman::SAVE_INTERVAL);
        let synced_connected_height = chain.snapshot().block_count();
        let relay_events = RelayEvents {
            job: None,
            announcements: chain.watch_announcements(),
            wipes: chain.watch_mempool_wipes(),
        };
        let relay_tip = chain.snapshot().best_block_hash();
        let compaction = Compaction::new(&chain);
        Ok(Self {
            chain,
            synced_connected_height,
            peer_manager,
            rng,
            downloader: crate::block_download::BlockDownloader::new(),
            compact_blocks: crate::compact_block::CompactBlockManager::new(),
            window_positions: std::collections::BTreeMap::new(),
            bg_in_flight: None,
            decode_pool: None,
            in_flight_connect: None,
            compaction,
            relay: crate::tx_relay::TxRelay::new(now_instant.into_std()),
            relay_events,
            relay_tip,
            mempool_error_throttle: RelayWarningThrottle::default(),
            relay_lag_throttle: RelayWarningThrottle::default(),
            deferred_chain_work: std::collections::VecDeque::new(),
            draining_deferred_chain_work: false,
            pending_schedule: false,
            #[cfg(test)]
            decode_pause_gate: None,
            #[cfg(test)]
            mempool_file_bytes_max: None,
            initial_sync_peer: None,
            initial_sync_tracker: InitialSyncTracker::Waiting,
            transport,
            proxy,
            work_min,
            metrics,
            rpc_peers,
            rpc_stale_tip,
            manual_targets,
            is_single_connect: mode.is_connect_only() && mode.targets().len() == 1,
            is_connect_only: mode.is_connect_only(),
            connect_only_count: if mode.is_connect_only() {
                mode.targets().len()
            } else {
                0
            },
            p2p_listener: None,
            accept_backoff_until: None,
            inbound_accept_failure_throttle: InboundFailureLogThrottle::default(),
            local_services: crate::protocol::ServiceFlags::NONE,
            serve_bspent: false,
            swiftsync: None,
            pending_dials: std::collections::BTreeMap::new(),
            pending_inbounds: PendingInbounds::default(),
            connected: std::collections::BTreeMap::new(),
            seed,
            block_throttle: crate::net::BlockProgressThrottle::default(),
            last_logged_tip: None,
            next_peer_id: 0,
            inbox_tx,
            inbox_rx,
            receive_budget,
            filter_read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(
                FILTER_SERVE_CONCURRENCY_MAX,
            )),
            proof_read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(
                UPROOF_SERVE_CONCURRENCY_MAX,
            )),
            bspent_read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(
                BSPENT_SERVE_CONCURRENCY_MAX,
            )),
            proof_send_budget: crate::net::ProofSendBudget::new(),
            bspent_send_budget: crate::net::ProofSendBudget::new(),
            utreexo_bridge: None,
            bridge_watch: None,
            network_dir,
            in_flight_addrman_save: None,
            in_flight_banlist_save: None,
            next_addrman_save,
            next_manager_tick: now_instant,
            start_instant: now_instant,
            start_unix_secs: now_secs,
            wall_clock: crate::net::clock,
            standalone: mode.is_standalone(),
            network_active: true,
            rpc_requests: RpcRequests::default(),
            _peers_guard: peers_guard,
        })
    }

    pub fn with_submissions(mut self, submissions: crate::submission::BlockSubmissions) -> Self {
        assert!(self.rpc_requests.submissions.is_none());
        self.rpc_requests.submissions = Some(submissions);
        self
    }

    pub fn with_peer_commands(mut self, commands: crate::peer_control::PeerCommands) -> Self {
        assert!(self.rpc_requests.peer_commands.is_none());
        self.rpc_requests.peer_commands = Some(commands);
        self
    }

    pub fn with_p2p_listener(mut self, listener: tokio::net::TcpListener) -> Self {
        assert!(self.p2p_listener.is_none());
        self.p2p_listener = Some(listener);
        self
    }

    pub fn with_local_services(mut self, services: crate::protocol::ServiceFlags) -> Self {
        self.local_services = services;
        self
    }

    pub fn with_serve_bspent(mut self, serve_bspent: bool) -> Self {
        self.serve_bspent = serve_bspent;
        self
    }

    pub fn with_swiftsync(mut self, config: SwiftSyncRunConfig) -> Self {
        assert!(self.swiftsync.is_none());
        self.swiftsync = Some(SwiftSyncRuntime::new(config, tokio::time::Instant::now()));
        self
    }

    pub fn with_utreexo_bridge(
        mut self,
        bridge: crate::utreexo_bridge::UtreexoBridgeHandle,
    ) -> Self {
        assert!(self.utreexo_bridge.is_none());
        let mut watch = bridge.watch_snapshot();
        let _ = watch.borrow_and_update();
        self.utreexo_bridge = Some(bridge);
        self.bridge_watch = Some(watch);
        self
    }

    fn effective_local_services(&self) -> crate::protocol::ServiceFlags {
        let chain_snapshot = self.chain.snapshot();
        let utreexo = crate::utreexo_bridge::UtreexoBridgeHandle::advertised_service_flags(
            self.utreexo_bridge.as_ref(),
            &chain_snapshot,
            self.p2p_listener.is_some(),
        );
        self.local_services.with(utreexo)
    }

    fn announced_bridge_tip_for(
        &self,
        snap: &crate::utreexo_bridge::UtreexoBridgeSnapshot,
    ) -> Option<AnnouncedBlock> {
        self.p2p_listener.as_ref()?;
        let bridge = self.utreexo_bridge.as_ref()?;
        let reader = bridge.proof_reader()?;
        if snap.status != crate::utreexo_bridge::UtreexoBridgeStatus::Running {
            return None;
        }
        let height = std::num::NonZeroU32::new(snap.height)?;
        let chain_snapshot = self.chain.snapshot();
        if !chain_snapshot.has_minimum_work() {
            return None;
        }
        let connected_height = chain_snapshot.block_count();
        if connected_height != chain_snapshot.tip().height() {
            return None;
        }
        if usize::try_from(height.get()) != Ok(connected_height) {
            return None;
        }
        if snap.block_hash != chain_snapshot.best_block_hash() {
            return None;
        }
        if reader.committed_tip() != Some((height.get(), snap.block_hash)) {
            return None;
        }
        let proof_ready = height.get() < snap.first_proof_height.get()
            || snap
                .proofs
                .is_some_and(|stats| stats.tip_height.get() == height.get());
        proof_ready.then_some(AnnouncedBlock {
            height,
            hash: snap.block_hash,
        })
    }

    fn current_announced_bridge_tip(&self) -> Option<AnnouncedBlock> {
        let bridge = self.utreexo_bridge.as_ref()?;
        let snap = bridge.snapshot();
        self.announced_bridge_tip_for(&snap)
    }

    pub fn with_signet_seed_nodes(mut self, seeds: Vec<crate::net::SeedNode>) -> Self {
        assert!(seeds.len() <= crate::seeds::SIGNET_SEED_NODES_MAX);
        if seeds.is_empty() || self.standalone || self.peer_manager.is_connect_only() {
            return self;
        }
        let network = self.chain.network();
        assert!(network.signet_challenge().is_some());
        self.seed = Some(SeedCoordinator::new(
            crate::seeds::SeedFallback::with_seed_nodes(
                network,
                seeds,
                self.start_unix_secs,
                self.rng.next_u64(),
                self.proxy.allows_dns_seeds(),
            ),
        ));
        self
    }

    fn now_secs(&self, now_instant: tokio::time::Instant) -> u64 {
        let mono_secs = self.start_unix_secs.saturating_add(
            now_instant
                .saturating_duration_since(self.start_instant)
                .as_secs(),
        );
        let now_secs = (self.wall_clock)().max(mono_secs);
        assert!(now_secs >= self.start_unix_secs);
        assert!(now_secs >= mono_secs);
        now_secs
    }

    fn tip(&self) -> crate::chain::Tip {
        self.chain.snapshot().tip()
    }

    fn tip_time(&self) -> u32 {
        self.chain.snapshot().tip_time()
    }

    fn connected_height(&self) -> usize {
        self.chain.snapshot().block_count()
    }

    fn progress_with_peer(
        &self,
        low_work_download: Option<crate::net_processing::LowWorkDownload>,
        blocks_in_flight: usize,
        stall: Option<crate::net_processing::TrackedStall>,
    ) -> crate::net_processing::Progress {
        crate::net_processing::Progress::from_snapshot_with_peer(
            self.chain.snapshot(),
            low_work_download,
            blocks_in_flight,
            stall,
        )
    }

    #[cfg(test)]
    fn peer_manager(&self) -> &crate::peer_manager::PeerManager<G> {
        &self.peer_manager
    }

    #[cfg(test)]
    fn connected_count(&self) -> usize {
        self.connected.len()
    }

    #[cfg(test)]
    fn receive_budget(&self) -> &crate::net::ReceiveBudget {
        &self.receive_budget
    }

    fn abort_all_tasks(&mut self) {
        for (_, pending) in std::mem::take(&mut self.pending_dials) {
            pending.handle.abort();
        }
        self.pending_inbounds.abort_all();
        for (_, session) in std::mem::take(&mut self.connected) {
            session.meta.handle.abort();
        }
        if let Some(seed) = self.seed.as_mut()
            && let Some(handle) = seed.take_in_flight()
        {
            handle.abort();
        }
        self.rpc_peers.borrow_mut().clear();
        self.rpc_stale_tip.set(false);
        self.initial_sync_peer = None;
        self.downloader.clear();
        self.compact_blocks.clear();
        self.window_positions.clear();
        self.deferred_chain_work.clear();
        self.draining_deferred_chain_work = false;
        self.pending_schedule = false;
        self.decode_pool = None;
        if let Some(swiftsync) = self.swiftsync.as_mut() {
            swiftsync.abort_job();
        }
    }

    async fn drain_in_flight_connect(&mut self) -> Result<(), ShutdownError> {
        let Some(in_flight) = self.in_flight_connect.take() else {
            return Ok(());
        };
        self.downloader.clear();
        self.compact_blocks.clear();
        let outcome = in_flight.await;
        self.synced_connected_height = self.connected_height();
        match outcome {
            Ok(
                crate::chain_owner::NodeConnectBlocksOutcome::Connected { .. }
                | crate::chain_owner::NodeConnectBlocksOutcome::OldestInvalid { .. }
                | crate::chain_owner::NodeConnectBlocksOutcome::BufferedInvalid { .. },
            ) => Ok(()),
            Ok(crate::chain_owner::NodeConnectBlocksOutcome::Storage { error, .. }) => {
                Err(ShutdownError::Storage(error))
            }
            Err(_) => Err(ShutdownError::ChainClosed),
        }
    }

    async fn drain_connect_and_flush(&mut self) -> Result<(), ShutdownError> {
        let connected = self.drain_in_flight_connect().await;
        let flushed = self.flush().await;
        connected.and(flushed)
    }

    pub async fn drain_background(&mut self) {
        self.abort_all_tasks();
        if self.swiftsync.take().is_some() {
            let _ = self.chain.swiftsync_abort().await;
        }
        let _ = self.drain_in_flight_connect().await;
        if let Some(handle) = self.in_flight_addrman_save.take() {
            let _ = handle.await;
        }
        if let Some(handle) = self.in_flight_banlist_save.take() {
            let _ = handle.await;
        }
    }

    async fn flush(&mut self) -> Result<(), ShutdownError> {
        match self.chain.flush().await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(ShutdownError::Storage(error)),
            Err(crate::chain_owner::ChainCallError::Closed) => Err(ShutdownError::ChainClosed),
        }
    }

    #[cfg(test)]
    pub(crate) async fn shutdown(
        &mut self,
        anchors_dir: Option<&std::path::Path>,
    ) -> Result<(), ShutdownError> {
        self.shutdown_with_log(anchors_dir, |_| {}, |_| Ok(()))
            .await
    }

    pub async fn shutdown_with_log(
        &mut self,
        anchors_dir: Option<&std::path::Path>,
        on_phase: impl Fn(crate::logging::StopPhase),
        mut on_log: impl FnMut(&crate::logging::Event<'_>) -> std::io::Result<()>,
    ) -> Result<(), ShutdownError> {
        let now = self.now_secs(tokio::time::Instant::now());
        let block_relay_addrs = self.peer_manager.block_relay_only_addrs();
        let connected_addrs: Vec<crate::net::NetSocketAddr> = self
            .connected
            .values()
            .filter_map(|session| session.meta.address.net_socket_addr())
            .collect();
        on_phase(crate::logging::StopPhase::UtxoFlush);
        self.abort_all_tasks();
        if self.swiftsync.take().is_some() {
            let _ = self.chain.swiftsync_abort().await;
        }
        if let Err(error) = self.drain_connect_and_flush().await {
            if let Some(handle) = self.in_flight_addrman_save.take() {
                let _ = handle.await;
            }
            if let Some(handle) = self.in_flight_banlist_save.take() {
                let _ = handle.await;
            }
            return Err(error);
        }
        if anchors_dir.is_some() || self.network_dir.is_some() {
            on_phase(crate::logging::StopPhase::PeerCache);
        }
        if let Some(dir) = anchors_dir {
            let dir = dir.to_path_buf();
            let network = self.chain.network();
            let saved = tokio::task::spawn_blocking(move || {
                crate::anchors::save(&dir, network, &block_relay_addrs)
            })
            .await
            .expect("anchors save task panicked");
            if let Err(error) = saved {
                if let Some(handle) = self.in_flight_addrman_save.take() {
                    let _ = handle.await;
                }
                if let Some(handle) = self.in_flight_banlist_save.take() {
                    let _ = handle.await;
                }
                return Err(ShutdownError::Anchors(error));
            }
        }
        for addr in connected_addrs {
            self.peer_manager.record_peer_connected(addr, now);
        }
        let mut warning = if let Some(handle) = self.in_flight_addrman_save.take() {
            let result = handle.await.expect("addrman save task panicked");
            self.handle_addrman_saved(result, &mut on_log)
        } else {
            Ok(())
        };
        if let Some(handle) = self.in_flight_banlist_save.take() {
            let saved = handle.await.expect("banlist save task panicked");
            if let Err(error) = saved {
                let logged = on_log(&crate::logging::Event::PeerCache(
                    crate::logging::PeerCacheWarning::BanListSave(&error),
                ));
                warning = warning.and(logged);
            }
        }
        if let Some(dir) = &self.network_dir
            && let Some(snapshot) = self.peer_manager.addrman().snapshot_if_dirty()
        {
            let dir = dir.clone();
            let saved = tokio::task::spawn_blocking(move || snapshot.write(&dir))
                .await
                .expect("addrman save task panicked")
                .map_err(ShutdownError::AddrMan)?;
            self.peer_manager.mark_addrman_saved(saved);
        }
        if let Some(dir) = &self.network_dir {
            let entries = match self.chain.mempool_snapshot().await {
                Ok(Ok(entries)) => entries,
                Ok(Err(error)) => {
                    return Err(ShutdownError::Mempool(std::io::Error::other(
                        error.to_string(),
                    )));
                }
                Err(crate::chain_owner::ChainCallError::Closed) => {
                    return Err(ShutdownError::ChainClosed);
                }
            };
            let mempool_dir = dir.clone();
            let network = self.chain.network();
            #[cfg(test)]
            let mempool_file_bytes_max = self.mempool_file_bytes_max;
            let report = tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                if let Some(len_max) = mempool_file_bytes_max {
                    return crate::mempool_persist::save_within(
                        &mempool_dir,
                        network,
                        &entries,
                        len_max,
                    );
                }
                crate::mempool_persist::save(&mempool_dir, network, &entries)
            })
            .await
            .expect("mempool save task panicked")
            .map_err(ShutdownError::Mempool)?;
            if let Some(omitted) = std::num::NonZeroU64::new(report.omitted) {
                let logged = on_log(&crate::logging::Event::MempoolSave {
                    saved: report.saved,
                    omitted,
                    bytes: report.bytes,
                });
                warning = warning.and(logged);
            }

            let fee_snapshot = match self.chain.fee_estimator_snapshot().await {
                Ok(snapshot) => snapshot,
                Err(crate::chain_owner::ChainCallError::Closed) => {
                    return Err(ShutdownError::ChainClosed);
                }
            };
            let fee_dir = dir.clone();
            let network = self.chain.network();
            tokio::task::spawn_blocking(move || {
                crate::fee_persist::save(&fee_dir, network, &fee_snapshot)
            })
            .await
            .expect("fee estimates save task panicked")
            .map_err(ShutdownError::FeeEstimates)?;

            assert!(self.in_flight_banlist_save.is_none());
            let ban_dir = dir.clone();
            let bans = self.peer_manager.bans(now).clone();
            tokio::task::spawn_blocking(move || crate::ban::save(&ban_dir, &bans))
                .await
                .expect("banlist save task panicked")
                .map_err(ShutdownError::BanList)?;
        }
        warning.map_err(ShutdownError::Stdout)
    }

    #[cfg(test)]
    pub(crate) fn set_decode_pause_gate(
        &mut self,
        gate: Option<crate::block_decode_pool::DecodePauseGate>,
    ) {
        self.decode_pause_gate = gate.clone();
        if let Some(pool) = self.decode_pool.as_ref() {
            pool.set_pause_gate(gate);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_mempool_file_bytes_max(&mut self, len_max: usize) {
        self.mempool_file_bytes_max = Some(len_max);
    }

    #[cfg(test)]
    pub(crate) fn decode_in_flight_bytes(&self) -> usize {
        self.decode_pool.as_ref().map_or(
            0,
            crate::block_decode_pool::BlockDecodePool::in_flight_bytes,
        )
    }

    #[cfg(test)]
    pub(crate) fn downloader_buffered_bytes(&self) -> usize {
        self.downloader.buffered_and_connecting_bytes()
    }

    fn ensure_decode_pool(&mut self) -> Result<(), String> {
        if self.decode_pool.is_none() {
            match crate::block_decode_pool::BlockDecodePool::spawn_default() {
                Ok(pool) => {
                    #[cfg(test)]
                    if let Some(gate) = self.decode_pause_gate.clone() {
                        pool.set_pause_gate(Some(gate));
                    }
                    self.decode_pool = Some(pool);
                }
                Err(error) => return Err(format!("block decode pool: {error}")),
            }
        }
        Ok(())
    }

    pub async fn run(
        &mut self,
        mut on_log: impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> RunStop {
        assert!(self.connected.is_empty());
        if let Err(message) = self.ensure_decode_pool() {
            return RunStop::Fatal(message);
        }
        if self.standalone {
            assert_eq!(self.tip().height(), self.connected_height());
        }
        match self.drive_dials(&mut on_log) {
            Ok(outcome) => assert_eq!(outcome, DriveDialsOutcome::NoDrop),
            Err(stop) => return stop,
        }
        self.refresh_metrics(tokio::time::Instant::now().into_std());

        loop {
            if let Err(stop) = self.drive_relay(&mut on_log).await {
                return stop;
            }
            let now = tokio::time::Instant::now();
            if self.accept_backoff_until.is_some_and(|until| now >= until) {
                self.accept_backoff_until = None;
            }
            let p2p_listener = if self.should_poll_p2p_listener() {
                self.p2p_listener.as_ref()
            } else {
                None
            };
            let next_wake = self.next_wake();
            let swiftsync_job = self
                .swiftsync
                .as_mut()
                .and_then(|s| s.in_flight_job.as_mut());
            let event = next_owner_event_with_swiftsync(
                &mut self.inbox_rx,
                &mut self.in_flight_addrman_save,
                &mut self.in_flight_connect,
                swiftsync_job,
                &mut self.compaction,
                &mut self.relay_events,
                &mut self.decode_pool,
                &mut self.rpc_requests,
                &mut self.bridge_watch,
                p2p_listener,
                next_wake,
            )
            .await;

            match event {
                OwnerLoopEvent::SwiftSyncJobDone(done) => {
                    if let Some(swiftsync) = self.swiftsync.as_mut() {
                        swiftsync.in_flight_job = None;
                    }
                    if let Err(stop) = self.handle_swiftsync_job_done(*done, &mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::InboundAccepted(result) => match result {
                    Ok((stream, addr)) => {
                        if let Err(error) = self.handle_inbound_accepted(stream, addr, &mut on_log)
                        {
                            return RunStop::Stdout(error);
                        }
                    }
                    Err(error) => {
                        if let Err(error) = self.handle_inbound_accept_error(&error, &mut on_log) {
                            return RunStop::Stdout(error);
                        }
                    }
                },
                OwnerLoopEvent::BridgeChanged => {
                    if let Err(stop) = self.handle_bridge_changed(&mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::AddrmanSaved(result) => {
                    if let Err(error) = self.handle_addrman_saved(result, &mut on_log) {
                        return RunStop::Stdout(error);
                    }
                }
                OwnerLoopEvent::BlocksConnected(result) => {
                    if let Err(stop) = self.handle_connect_outcome(result, &mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::CompactionChanged(state) => {
                    if let Err(stop) = self.handle_compaction_state(state, &mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::BlockDecoded(outcome) => {
                    if let Err(stop) = self.handle_decode_outcome(*outcome, &mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::Inbox(message) => {
                    if let Err(stop) = self.handle_conn_event(*message, &mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::BlockSubmitted(submission) => {
                    if let Err(stop) = self.handle_submission(submission, &mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::PeerCommand(command) => {
                    if let Err(stop) = self.handle_peer_command(command, &mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::Relay(event) => {
                    if let Err(stop) = self.handle_relay_event(*event, &mut on_log).await {
                        return stop;
                    }
                }
                OwnerLoopEvent::Timer => {
                    if let Err(stop) = self.handle_timers(&mut on_log).await {
                        return stop;
                    }
                }
            }
        }
    }

    fn handle_addrman_saved(
        &mut self,
        result: Result<crate::addrman::SavedGeneration, std::io::Error>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> std::io::Result<()> {
        self.next_addrman_save = Some(tokio::time::Instant::now() + crate::addrman::SAVE_INTERVAL);
        match result {
            Ok(saved) => {
                self.peer_manager.mark_addrman_saved(saved);
                Ok(())
            }
            Err(error) => on_log(&crate::logging::Event::PeerCache(
                crate::logging::PeerCacheWarning::AddrManSave(&error),
            )),
        }
    }

    fn allocate_peer_id(&mut self) -> crate::peer_manager::PeerId {
        let id = crate::peer_manager::PeerId::new(self.next_peer_id);
        self.next_peer_id = self
            .next_peer_id
            .checked_add(1)
            .expect("peer id counter overflow");
        id
    }

    fn next_wake(&self) -> tokio::time::Instant {
        let mut wake = self.next_manager_tick;
        for session in self.connected.values() {
            if let Some(peer_wake) = session.meta.wake {
                wake = wake.min(peer_wake);
            }
        }
        if self.network_active {
            for (_, target) in self.manual_targets.iter() {
                if let Some(retry_at) = target.retry_at() {
                    wake = wake.min(retry_at);
                }
            }
            if let Some(retry_at) = self.seed.as_ref().and_then(SeedCoordinator::retry_at) {
                wake = wake.min(retry_at);
            }
        }
        if let Some(download_wake) = self.downloader.next_wake() {
            wake = wake.min(tokio::time::Instant::from_std(download_wake));
        }
        if let Some(swiftsync) = &self.swiftsync {
            if let Some(dl_wake) = swiftsync.next_downloader_wake {
                wake = wake.min(dl_wake);
            }
            if let Some(since) = swiftsync.no_capable_peer_since {
                wake = wake.min(since + swiftsync.config.no_peer_timeout);
            }
        }
        if let Some(compact_wake) = self.compact_blocks.next_wake() {
            wake = wake.min(tokio::time::Instant::from_std(compact_wake));
        }
        let now = tokio::time::Instant::now().into_std();
        let has_relay_job = self.relay_events.job.is_some();
        if let Some(relay_wake) = self.relay.next_wake(now, has_relay_job) {
            wake = wake.min(tokio::time::Instant::from_std(relay_wake));
        }
        if let Some(until) = self.accept_backoff_until {
            wake = wake.min(until);
        }
        if self.in_flight_addrman_save.is_none()
            && let Some(save_at) = self.next_addrman_save
        {
            wake = wake.min(save_at);
        }
        wake
    }

    fn aggregate_peer_state(&self) -> crate::metrics::PeerState {
        if self
            .connected
            .values()
            .any(|session| matches!(session.sync, PeerSync::Synced(_)))
        {
            return crate::metrics::PeerState::Synced;
        }
        if !self.connected.is_empty() {
            return crate::metrics::PeerState::Sync;
        }
        if !self.pending_dials.is_empty()
            || self
                .seed
                .as_ref()
                .is_some_and(SeedCoordinator::is_in_flight)
        {
            return crate::metrics::PeerState::Dial;
        }
        crate::metrics::PeerState::Wait
    }

    fn aggregate_progress(&self, now: std::time::Instant) -> crate::net_processing::Progress {
        let tip_height = self.tip().height();
        let low_work_download = self
            .connected
            .values()
            .find_map(|session| match &session.sync {
                PeerSync::Waiting(_) => None,
                PeerSync::Syncing(state) => state.low_work_download_at(tip_height),
                PeerSync::Synced(state) => state.low_work_download_at(tip_height),
            });
        let longest_stall = self
            .connected
            .iter()
            .filter_map(|(&id, session)| {
                let peer_stall = match &session.sync {
                    PeerSync::Waiting(state) => state.active_stall(now),
                    PeerSync::Syncing(state) => state.active_stall(now),
                    PeerSync::Synced(state) => state.active_stall(None, now),
                };
                let block_stall = self.downloader.peer_stall(id, now);
                [peer_stall, block_stall]
                    .into_iter()
                    .flatten()
                    .max_by_key(|stall| stall.elapsed())
            })
            .max_by_key(|stall| stall.elapsed())
            .map(|warning| crate::net_processing::TrackedStall::new(warning, now));
        self.progress_with_peer(
            low_work_download,
            self.downloader.in_flight_count(),
            longest_stall,
        )
    }

    fn refresh_metrics(&self, now: std::time::Instant) {
        let state = self.aggregate_peer_state();
        self.metrics.set_peer_state(state);
        let transport = self
            .connected
            .values()
            .map(|session| session.meta.transport)
            .max();
        self.metrics.set_peer_transport(transport);
        self.metrics
            .set_peer_pool(crate::metrics::PeerPoolSnapshot {
                slots: self.peer_manager.slot_counts(),
                outbound_asns: self.peer_manager.distinct_automatic_asns(),
                discouraged: self.peer_manager.discouraged().len(),
            });
        self.metrics.progress(self.aggregate_progress(now));
    }

    fn update_rpc_stats(&self, peer_id: crate::peer_manager::PeerId, now: std::time::Instant) {
        let Some(session) = self.connected.get(&peer_id) else {
            return;
        };
        let (ping_time, compact_block_v2, in_flight, stall) = match &session.sync {
            PeerSync::Waiting(state) => (
                state.ping_time(),
                state.compact_block_v2(),
                Vec::new(),
                state.active_stall(now),
            ),
            PeerSync::Syncing(state) => (
                state.ping_time(),
                state.compact_block_v2(),
                Vec::new(),
                state.active_stall(now),
            ),
            PeerSync::Synced(state) => {
                let in_flight = self.downloader.peer_in_flight_heights(peer_id);
                let stall = [
                    state.active_stall(None, now),
                    self.downloader.peer_stall(peer_id, now),
                ]
                .into_iter()
                .flatten()
                .max_by_key(|stall| stall.elapsed());
                (
                    state.ping_time(),
                    state.compact_block_v2(),
                    in_flight,
                    stall,
                )
            }
        };
        let stats = crate::net::PeerStats {
            last_send: session.meta.traffic.last_send,
            last_recv: session.meta.traffic.last_recv,
            bytes_sent: session.meta.traffic.bytes_sent,
            bytes_recv: session.meta.traffic.bytes_recv,
            ping_time,
            in_flight,
            stall,
        };
        let min_fee_filter = self.relay.peer_fee_filter(peer_id);
        if let Some(info) = self.rpc_peers.borrow_mut().get_mut(&peer_id) {
            assert_eq!(min_fee_filter.is_some(), info.relays_transactions());
            info.update_stats(stats);
            info.set_compact_block_v2(compact_block_v2);
            if let Some(sat_per_kvb) = min_fee_filter {
                info.set_min_fee_filter(sat_per_kvb);
            }
        }
    }

    fn drive_dials(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<DriveDialsOutcome, RunStop> {
        let now_instant = tokio::time::Instant::now();
        if !self.network_active {
            self.next_manager_tick = now_instant + self.manager_tick_interval();
            return Ok(DriveDialsOutcome::NoDrop);
        }
        let connected_before = self.connected.len();
        let now_secs = self.now_secs(now_instant);

        for target in self.manual_targets.iter_mut() {
            if let Some(retry_at) = target.retry_at()
                && now_instant >= retry_at
            {
                target.activity = ManualTargetActivity::Idle;
                if let Some(addr) = target.static_addr() {
                    self.peer_manager.resume_manual_dial(addr);
                }
            }
        }

        let named_ready: Vec<usize> = self
            .manual_targets
            .iter()
            .filter_map(|(idx, target)| {
                (target.static_addr().is_none() && target.is_idle()).then_some(idx)
            })
            .collect();
        for idx in named_ready {
            let destination = self.manual_targets[idx].destination();
            self.spawn_dial(
                destination,
                crate::peer_manager::PeerRole::Manual,
                Some(idx),
                on_log,
            )?;
        }

        let mut actions = Vec::new();
        self.peer_manager.handle(
            crate::peer_manager::PeerEvent::Tick { now_secs },
            &mut self.rng,
            &mut actions,
        );
        let was_trying_extra = self.peer_manager.is_trying_extra_outbound();
        let tip_time_secs = u64::from(self.tip_time());
        self.peer_manager.handle(
            crate::peer_manager::PeerEvent::CheckStaleTip {
                tip_time_secs,
                blocks_in_flight: self.downloader.in_flight_count(),
                now_secs,
            },
            &mut self.rng,
            &mut actions,
        );
        self.rpc_stale_tip
            .set(self.peer_manager.is_stale_tip() && !self.standalone);
        if !was_trying_extra && self.peer_manager.is_trying_extra_outbound() {
            on_log(&crate::logging::Event::StaleTip {
                height: self.tip().height(),
                tip_age_secs: now_secs.saturating_sub(tip_time_secs),
            })
            .map_err(RunStop::Stdout)?;
        }
        self.execute_peer_actions(actions, on_log)?;

        self.drive_seeds(now_instant, now_secs, on_log)?;

        self.next_manager_tick = now_instant + self.manager_tick_interval();
        assert!(self.connected.len() <= connected_before);
        if self.connected.len() < connected_before {
            Ok(DriveDialsOutcome::PeerDropped)
        } else {
            Ok(DriveDialsOutcome::NoDrop)
        }
    }

    fn manager_tick_interval(&self) -> std::time::Duration {
        let counts = self.peer_manager.slot_counts();
        let slots_full = if self.peer_manager.is_connect_only() {
            counts.manual == self.manual_targets.len()
        } else {
            counts.full_outbound == crate::peer_manager::OUTBOUND_FULL_MAX
                && counts.block_relay_only == crate::peer_manager::BLOCK_RELAY_ONLY_MAX
                && counts.manual == self.manual_targets.len()
        };
        if slots_full && self.pending_dials.is_empty() {
            MANAGER_TICK_IDLE
        } else {
            MANAGER_TICK_ACTIVE
        }
    }

    fn drive_seeds(
        &mut self,
        now_instant: tokio::time::Instant,
        now_secs: u64,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        assert!(self.network_active);
        let Some(seed) = self.seed.as_mut() else {
            return Ok(());
        };
        match seed.activity {
            SeedActivity::InFlight(_) => return Ok(()),
            SeedActivity::Backoff(retry_at) => {
                if now_instant < retry_at {
                    return Ok(());
                }
                seed.activity = SeedActivity::Idle;
            }
            SeedActivity::Idle => {}
        }
        if !self.peer_manager.needs_automatic_peer() {
            return Ok(());
        }
        let table_len = self.peer_manager.reachable_addr_count();
        let has_dialable = self.peer_manager.pending_automatic_dial_count() > 0;
        let action = seed
            .fallback
            .next_action(table_len, || has_dialable.then_some(()), now_secs);
        match action {
            crate::seeds::SeedAction::DialAddrMan(()) => {}
            crate::seeds::SeedAction::QuerySeed(seed) => {
                let seed_dest = seed.destination();
                on_log(&crate::logging::Event::Dial {
                    destination: &seed_dest,
                    role: None,
                    asn: None,
                    failure: None,
                })
                .map_err(RunStop::Stdout)?;
                let handle =
                    crate::net::spawn_seed_lookup(seed, self.proxy.onlynet, self.inbox_tx.clone());
                self.seed
                    .as_mut()
                    .expect("seed coordinator present")
                    .activity = SeedActivity::InFlight(handle);
            }
            crate::seeds::SeedAction::UseFixedSeeds(fixed_seeds) => {
                let mut candidates: Vec<crate::net::PeerAddress> = fixed_seeds
                    .iter()
                    .copied()
                    .filter_map(crate::net::PeerAddress::new)
                    .collect();
                shuffle_candidates(&mut candidates, &mut self.rng);
                self.record_seed_addresses(
                    &candidates,
                    crate::seeds::FIXED_SEED_AGE_SECS,
                    now_secs,
                );
                let mut actions = Vec::new();
                self.peer_manager.handle(
                    crate::peer_manager::PeerEvent::Tick { now_secs },
                    &mut self.rng,
                    &mut actions,
                );
                self.execute_peer_actions(actions, on_log)?;
            }
            crate::seeds::SeedAction::Wait => {
                if self.connected.is_empty() && self.pending_dials.is_empty() {
                    let reason = PeerEnd::Handshake(crate::net::HandshakeError::Lookup(
                        crate::net::LookupError::Empty,
                    ));
                    let seed = self.seed.as_mut().expect("seed coordinator present");
                    let wait = seed.backoff.wait_after(&reason);
                    seed.activity = SeedActivity::Backoff(now_instant + wait);
                    self.metrics.record_reconnect();
                    let dest = seed
                        .fallback
                        .first_seed()
                        .map(crate::net::SeedNode::destination)
                        .or_else(|| {
                            crate::net::Seeds::new(self.chain.network()).map(|seeds| seeds.choose())
                        });
                    if let Some(dest) = dest {
                        on_log(&crate::logging::Event::End {
                            destination: &dest,
                            reason: &reason,
                            wait,
                        })
                        .map_err(RunStop::Stdout)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn record_seed_addresses(
        &mut self,
        addrs: &[crate::net::PeerAddress],
        age_secs: u64,
        now_secs: u64,
    ) -> SeedRecordCounts {
        let source = crate::net::NetAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        let last_seen_secs = now_secs.saturating_sub(age_secs);
        let mut added = 0_usize;
        let mut usable = 0_usize;
        for &peer in addrs {
            let addr = peer.net_socket_addr();
            if self.peer_manager.discouraged().contains(addr.addr())
                || !self.proxy.allows_net_addr(addr.addr())
            {
                continue;
            }
            usable += 1;
            if self.peer_manager.add_addr(
                crate::peer_manager::NewAddr {
                    addr,
                    services: crate::seeds::SEED_SERVICES,
                    last_seen_secs,
                    source,
                    time_penalty_secs: 0,
                },
                now_secs,
                &mut self.rng,
            ) {
                added += 1;
            }
        }
        assert!(added <= usable);
        assert!(usable <= addrs.len());
        SeedRecordCounts { added, usable }
    }

    fn spawn_dial(
        &mut self,
        destination: crate::net::Destination,
        role: crate::peer_manager::PeerRole,
        manual_index: Option<usize>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        assert!(self.network_active);
        let asn = match &destination {
            crate::net::Destination::Address(peer_addr) => {
                self.peer_manager.group(peer_addr.net_addr()).asn()
            }
            crate::net::Destination::Name { .. } | crate::net::Destination::Seed { .. } => None,
        };
        let transport =
            manual_index.map_or(self.transport, |idx| self.manual_targets[idx].transport);
        let banned = match &destination {
            crate::net::Destination::Address(_) => Vec::new(),
            crate::net::Destination::Name { .. } | crate::net::Destination::Seed { .. } => {
                let now_secs = self.now_secs(tokio::time::Instant::now());
                self.peer_manager.bans(now_secs).subnets()
            }
        };
        on_log(&crate::logging::Event::Dial {
            destination: &destination,
            role: Some(role),
            asn,
            failure: None,
        })
        .map_err(RunStop::Stdout)?;
        let peer_id = self.allocate_peer_id();
        let start_height = i32::try_from(self.tip().height()).unwrap_or(i32::MAX);
        let (tx, handle) = crate::net::spawn_connection(
            peer_id,
            destination.clone(),
            role,
            self.chain.network(),
            transport,
            self.proxy,
            self.effective_local_services(),
            start_height,
            banned,
            self.inbox_tx.clone(),
            self.receive_budget.clone(),
        );
        if let Some(idx) = manual_index {
            assert!(self.manual_targets[idx].is_idle());
            self.manual_targets[idx].activity = ManualTargetActivity::Active(peer_id);
        }
        let previous = self.pending_dials.insert(
            peer_id,
            PendingDialTask {
                destination,
                manual_index,
                tx,
                handle,
            },
        );
        assert!(previous.is_none());
        Ok(())
    }

    fn should_poll_p2p_listener(&self) -> bool {
        assert!(self.pending_inbounds.len() <= PENDING_INBOUND_MAX);
        self.network_active
            && self.p2p_listener.is_some()
            && self.accept_backoff_until.is_none()
            && self.peer_manager.inbound_slots_limit() > 0
            && !self.pending_inbounds.is_full()
    }

    fn handle_inbound_accept_error(
        &mut self,
        error: &std::io::Error,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), std::io::Error> {
        assert!(!INBOUND_ACCEPT_BACKOFF.is_zero());
        if matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::Interrupted
        ) {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        self.accept_backoff_until = Some(now + INBOUND_ACCEPT_BACKOFF);
        assert!(self.accept_backoff_until.is_some_and(|until| until > now));
        self.metrics.p2p_inbound_failed(P2pInboundFailure::Accept);
        if self.inbound_accept_failure_throttle.should_emit(now) {
            on_log(&crate::logging::Event::P2pFailure {
                kind: P2pInboundFailure::Accept,
            })?;
        }
        Ok(())
    }

    fn handle_inbound_accepted(
        &mut self,
        stream: tokio::net::TcpStream,
        addr: std::net::SocketAddr,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), std::io::Error> {
        assert!(self.network_active);
        assert!(self.peer_manager.inbound_slots_limit() > 0);
        assert!(!self.pending_inbounds.is_full());
        let now_secs = self.now_secs(tokio::time::Instant::now());
        if self
            .peer_manager
            .is_banned_or_discouraged(crate::net::NetAddr::from(addr.ip()), now_secs)
        {
            self.metrics.p2p_inbound_failed(P2pInboundFailure::Banned);
            return Ok(());
        }
        let peer_id = self.allocate_peer_id();
        let start_height = i32::try_from(self.tip().height()).unwrap_or(i32::MAX);
        let (tx, handle) = crate::net::spawn_inbound_connection(
            peer_id,
            stream,
            addr,
            self.chain.network(),
            self.transport,
            self.effective_local_services(),
            start_height,
            self.inbox_tx.clone(),
            self.receive_budget.clone(),
        );
        match self
            .pending_inbounds
            .insert(peer_id, PendingInboundTask { tx, handle })
        {
            PendingInboundInsert::BelowCap => {}
            PendingInboundInsert::ReachedCap => {
                on_log(&crate::logging::Event::P2pSaturated {
                    limit: PENDING_INBOUND_MAX_NON_ZERO,
                })?;
            }
        }
        Ok(())
    }

    fn execute_peer_actions(
        &mut self,
        actions: Vec<crate::peer_manager::PeerAction>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        for action in actions {
            match action {
                crate::peer_manager::PeerAction::Dial { addr, role } => {
                    let manual_index = if role == crate::peer_manager::PeerRole::Manual {
                        self.manual_targets
                            .iter()
                            .find(|(_, target)| target.static_addr() == Some(addr))
                            .map(|(idx, _)| idx)
                    } else {
                        None
                    };
                    if let Some(idx) = manual_index
                        && self.manual_targets[idx].is_active()
                    {
                        continue;
                    }
                    let destination = if let Some(idx) = manual_index {
                        self.manual_targets[idx].destination()
                    } else {
                        let peer_addr = crate::net::PeerAddress::from_net_socket(addr)
                            .expect("peer manager dials valid peer addresses");
                        crate::net::Destination::Address(peer_addr)
                    };
                    if self
                        .pending_dials
                        .values()
                        .any(|pending| pending.destination == destination)
                    {
                        continue;
                    }
                    self.spawn_dial(destination, role, manual_index, on_log)?;
                }
                crate::peer_manager::PeerAction::SendGetAddr { peer } => {
                    if let Err(error) =
                        self.send_to_peer(peer, crate::net_processing::PeerOutbound::GetAddr)
                    {
                        self.drop_connected_peer(peer, &PeerEnd::Run(error), on_log)?;
                    }
                }
                crate::peer_manager::PeerAction::Disconnect { peer, reason } => {
                    self.drop_connected_peer(peer, &PeerEnd::Disconnect(reason), on_log)?;
                }
            }
        }
        Ok(())
    }

    fn relay_conditions(&self) -> crate::tx_relay::Conditions {
        let clock = crate::net::clock();
        crate::tx_relay::Conditions {
            now: tokio::time::Instant::now().into_std(),
            is_initial_download: self.chain.snapshot().is_initial_download(clock),
            min_sat_per_kvb: self
                .chain
                .watch_mempool()
                .borrow()
                .min_fee
                .sat_per_kvb(clock),
        }
    }

    async fn drive_relay(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let tip = self.chain.snapshot().best_block_hash();
        if self.relay_tip != tip {
            self.relay_tip = tip;
            self.relay.tip_changed();
        }
        let conditions = self.relay_conditions();
        let rng = &mut self.rng;
        let outbounds = self.relay.tick(&conditions, || rng.next_u64());
        self.send_relay(outbounds, on_log).await?;
        if self.relay_events.job.is_none() {
            let connected = &self.connected;
            let can_serve = |peer_id| {
                connected
                    .get(&peer_id)
                    .is_some_and(|session| session.meta.tx.capacity() >= RELAY_OUTBOX_FREE_MIN)
            };
            if let Some(job) = self.relay.next_job(&conditions, can_serve) {
                let job = job.run(self.chain.clone(), crate::net::clock());
                self.relay_events.job = Some(Box::pin(job));
            }
        }
        Ok(())
    }

    async fn handle_relay_event(
        &mut self,
        event: RelayEvent,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let now = tokio::time::Instant::now();
        match event {
            RelayEvent::Announced(announcement) => {
                self.relay.announce(announcement);
                Ok(())
            }
            RelayEvent::AnnouncementsLagged(skipped) => {
                self.metrics.record_tx_relay_lagged_announcements(skipped);
                self.relay.schedule_unbroadcast(now.into_std());
                if self.relay_lag_throttle.should_emit(now) {
                    on_log(&crate::logging::Event::RelayLag { skipped })
                        .map_err(RunStop::Stdout)?;
                }
                Ok(())
            }
            RelayEvent::MempoolWiped(wipe) => on_log(&crate::logging::Event::MempoolWipe {
                evicted: wipe.evicted,
                height: wipe.height,
                reason: &wipe.fault,
            })
            .map_err(RunStop::Stdout),
            RelayEvent::JobDone(done) => {
                let done = done.map_err(|_| chain_closed_stop())?;
                match self.relay.finish_job(done, now.into_std()) {
                    Ok(outbounds) => self.send_relay(outbounds, on_log).await,
                    Err(fault) => {
                        if self.mempool_error_throttle.should_emit(now) {
                            on_log(&crate::logging::Event::MempoolError {
                                kind: fault.kind(),
                                reason: &fault,
                            })
                            .map_err(RunStop::Stdout)?;
                        }
                        Ok(())
                    }
                }
            }
        }
    }

    async fn send_relay(
        &mut self,
        outbounds: Vec<(crate::peer_manager::PeerId, crate::tx_relay::Outbound)>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let mut has_dropped = false;
        for (peer_id, outbound) in outbounds {
            if !self.connected.contains_key(&peer_id) {
                continue;
            }
            let outbound = crate::net_processing::PeerOutbound::Relay(outbound);
            if let Err(error) = self.send_to_peer(peer_id, outbound) {
                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                has_dropped = true;
            }
        }
        if has_dropped {
            self.recover_after_peer_drop(on_log).await?;
        }
        Ok(())
    }

    fn receive_relay_part(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        message: &crate::transport::Message,
    ) -> Result<(), crate::net::RunError> {
        let mut input = message.payload();
        let decode = |input: &mut &[u8]| {
            crate::protocol::TxEntries::decode(input).map_err(|error| {
                crate::net::RunError::from(crate::net_processing::PeerError::Inv(error))
            })
        };
        match message.msg_type() {
            crate::protocol::INV => {
                let entries = decode(&mut input)?;
                let now = tokio::time::Instant::now().into_std();
                self.relay.receive_inv(peer_id, &entries, now);
            }
            crate::protocol::GETDATA => {
                self.relay.receive_get_data(peer_id, decode(&mut input)?);
            }
            crate::protocol::NOTFOUND => {
                let entries = decode(&mut input)?;
                let now = tokio::time::Instant::now().into_std();
                self.relay.receive_not_found(peer_id, &entries, now);
            }
            crate::protocol::FEEFILTER => {
                if let Ok(sat_per_kvb) = crate::serialize::Decode::decode(&mut input) {
                    self.relay.receive_fee_filter(peer_id, sat_per_kvb);
                }
            }
            crate::protocol::ANCPKGINFO => {
                if !self.relay.peer_supports_package_relay(peer_id) {
                    return Ok(());
                }
                let info = crate::protocol::AncPkgInfo::from_bytes(input).map_err(|error| {
                    crate::net::RunError::from(crate::net_processing::PeerError::InvalidAncPkgInfo(
                        error,
                    ))
                })?;
                let now = tokio::time::Instant::now().into_std();
                self.relay.receive_ancpkginfo(peer_id, info, now);
            }
            _ => {}
        }
        Ok(())
    }

    fn send_to_peer(
        &self,
        peer_id: crate::peer_manager::PeerId,
        outbound: crate::net_processing::PeerOutbound,
    ) -> Result<(), crate::net::RunError> {
        let session = self
            .connected
            .get(&peer_id)
            .expect("outbound peer is connected");
        session
            .meta
            .tx
            .try_send(crate::net::OwnerToConn::Send(outbound))
            .map_err(|error| {
                let message = match error {
                    tokio::sync::mpsc::error::TrySendError::Full(_) => "peer send queue full",
                    tokio::sync::mpsc::error::TrySendError::Closed(_) => "peer send queue closed",
                };
                crate::net::RunError::Io(std::io::Error::other(message))
            })
    }

    fn enqueue_filter_serve_job(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        job: FilterServeJob,
    ) {
        let Some(session) = self.connected.get_mut(&peer_id) else {
            return;
        };
        if session
            .meta
            .filter_worker
            .as_ref()
            .is_some_and(|worker| worker.tx.is_closed())
        {
            session.meta.filter_worker = None;
        }
        if session.meta.filter_worker.is_none() {
            let (tx, rx) = tokio::sync::mpsc::channel(FILTER_SERVE_QUEUE_MAX);
            let handle = tokio::spawn(run_filter_serve_worker(
                rx,
                self.chain.clone(),
                session.meta.tx.clone(),
                std::sync::Arc::clone(&self.filter_read_slots),
            ));
            session.meta.filter_worker = Some(FilterServeWorker { tx, handle });
        }
        let worker = session
            .meta
            .filter_worker
            .as_ref()
            .expect("filter worker initialized");
        match worker.tx.try_send(job) {
            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                session.meta.filter_worker = None;
            }
        }
    }

    async fn reject_block_filter_peer(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        error: crate::protocol::BlockFilterError,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let run_error =
            crate::net::RunError::from(crate::net_processing::PeerError::BlockFilter(error));
        self.record_run_misbehavior(peer_id, &run_error);
        self.drop_connected_peer(peer_id, &PeerEnd::Run(run_error), on_log)?;
        self.recover_after_peer_drop(on_log).await
    }

    async fn decode_block_filter_request<T>(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        payload: &[u8],
        decode: fn(&[u8]) -> Result<T, crate::protocol::BlockFilterError>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<Option<T>, RunStop> {
        self.update_rpc_stats(peer_id, tokio::time::Instant::now().into_std());
        if !self
            .local_services
            .has(crate::protocol::ServiceFlags::COMPACT_FILTERS)
        {
            return Ok(None);
        }
        match decode(payload) {
            Ok(request) => Ok(Some(request)),
            Err(error) => {
                self.reject_block_filter_peer(peer_id, error, on_log)
                    .await?;
                assert!(!self.connected.contains_key(&peer_id));
                Ok(None)
            }
        }
    }

    async fn reject_filter_range_error(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        error: crate::chain::FilterRangeError,
        kind: FilterRangeKind,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let block_filter_error = match error {
            crate::chain::FilterRangeError::StartAfterStop {
                start_height,
                stop_height,
            } => {
                assert!(start_height > stop_height);
                crate::protocol::BlockFilterError::StartHeightExceedsStop {
                    start_height,
                    stop_height,
                }
            }
            crate::chain::FilterRangeError::TooMany { count } => match kind {
                FilterRangeKind::Filters => {
                    assert!(count > crate::p2p_bounds::CFILTERS_COUNT_MAX);
                    crate::protocol::BlockFilterError::TooManyFilters(count)
                }
                FilterRangeKind::Headers => {
                    assert!(count > crate::p2p_bounds::CFHEADERS_COUNT_MAX);
                    crate::protocol::BlockFilterError::TooManyFilterHeaders(count)
                }
            },
        };
        self.reject_block_filter_peer(peer_id, block_filter_error, on_log)
            .await?;
        assert!(!self.connected.contains_key(&peer_id));
        Ok(())
    }

    async fn handle_getcfilters(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        payload: &[u8],
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        use crate::protocol::GetCFilters;

        let Some(request) = self
            .decode_block_filter_request(peer_id, payload, GetCFilters::from_bytes, on_log)
            .await?
        else {
            return Ok(());
        };
        let range_plan = match self
            .chain
            .filter_read_plans_range(request.start_height(), request.stop_hash())
            .await
            .map_err(|_| chain_closed_stop())?
        {
            Ok(Some(range_plan)) => range_plan,
            Ok(None) => return Ok(()),
            Err(error) => {
                return self
                    .reject_filter_range_error(peer_id, error, FilterRangeKind::Filters, on_log)
                    .await;
            }
        };
        self.enqueue_filter_serve_job(peer_id, FilterServeJob::Filters(range_plan));
        Ok(())
    }

    async fn handle_getcfheaders(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        payload: &[u8],
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        use crate::protocol::GetCFHeaders;

        let Some(request) = self
            .decode_block_filter_request(peer_id, payload, GetCFHeaders::from_bytes, on_log)
            .await?
        else {
            return Ok(());
        };
        let plan = match self
            .chain
            .filter_headers_read_plan(request.start_height(), request.stop_hash())
            .await
            .map_err(|_| chain_closed_stop())?
        {
            Ok(Some(plan)) => plan,
            Ok(None) => return Ok(()),
            Err(error) => {
                return self
                    .reject_filter_range_error(peer_id, error, FilterRangeKind::Headers, on_log)
                    .await;
            }
        };
        self.enqueue_filter_serve_job(
            peer_id,
            FilterServeJob::Headers {
                start_height: request.start_height(),
                stop_hash: request.stop_hash(),
                plan,
            },
        );
        Ok(())
    }

    async fn handle_getcfcheckpt(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        payload: &[u8],
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        use crate::protocol::GetCFCheckPt;

        let Some(request) = self
            .decode_block_filter_request(peer_id, payload, GetCFCheckPt::from_bytes, on_log)
            .await?
        else {
            return Ok(());
        };
        let Some(plan) = self
            .chain
            .filter_checkpoints_read_plan(request.stop_hash())
            .await
            .map_err(|_| chain_closed_stop())?
        else {
            return Ok(());
        };
        self.enqueue_filter_serve_job(
            peer_id,
            FilterServeJob::Checkpoints {
                stop_hash: request.stop_hash(),
                plan,
            },
        );
        Ok(())
    }

    async fn send_bspent_notfound(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        block_hash: bitcoin_hashes::sha256d::Hash,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let not_found = crate::protocol::NotFound::block_spent(block_hash);
        if let Err(error) = self.send_to_peer(
            peer_id,
            crate::net_processing::PeerOutbound::NotFound(not_found),
        ) {
            self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
            return self.recover_after_peer_drop(on_log).await;
        }
        Ok(())
    }

    async fn handle_getbspent(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        payload: &[u8],
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let now_tokio = tokio::time::Instant::now();
        self.update_rpc_stats(peer_id, now_tokio.into_std());
        let request = match crate::protocol::GetBlockSpent::from_bytes(payload) {
            Ok(request) => request,
            Err(error) => {
                let run_error = crate::net::RunError::from(
                    crate::net_processing::PeerError::GetBlockSpent(error),
                );
                self.record_run_misbehavior(peer_id, &run_error);
                self.drop_connected_peer(peer_id, &PeerEnd::Run(run_error), on_log)?;
                assert!(!self.connected.contains_key(&peer_id));
                return self.recover_after_peer_drop(on_log).await;
            }
        };
        if !self.serve_bspent || self.p2p_listener.is_none() {
            return self
                .send_bspent_notfound(peer_id, request.block_hash(), on_log)
                .await;
        }
        let Some(session) = self.connected.get_mut(&peer_id) else {
            return Ok(());
        };
        if session
            .meta
            .bspent_worker
            .as_ref()
            .is_some_and(|worker| worker.tx.is_closed())
        {
            session.meta.bspent_worker = None;
        }
        if session.meta.bspent_worker.is_none() {
            let (tx, rx) = tokio::sync::mpsc::channel(BSPENT_IN_FLIGHT_PER_PEER_MAX);
            let in_flight = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let config = BspentServeWorkerConfig {
                peer_id,
                chain: self.chain.clone(),
                peer_tx: session.meta.tx.clone(),
                read_slots: std::sync::Arc::clone(&self.bspent_read_slots),
                send_budget: self.bspent_send_budget.clone(),
            };
            let handle = tokio::spawn(run_bspent_serve_worker(rx, config));
            session.meta.bspent_worker = Some(BspentServeWorker {
                tx,
                in_flight,
                handle,
            });
        }
        let worker = session
            .meta
            .bspent_worker
            .as_ref()
            .expect("bspent worker initialized");
        let Some(permit) = worker.try_acquire_in_flight() else {
            return self
                .send_bspent_notfound(peer_id, request.block_hash(), on_log)
                .await;
        };
        match worker.tx.try_send(BspentServeJob {
            block_hash: request.block_hash(),
            _permit: permit,
        }) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                unreachable!("in-flight permit bounds bspent worker channel occupancy")
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(job)) => {
                let block_hash = job.block_hash;
                drop(job);
                session.meta.bspent_worker = None;
                self.send_bspent_notfound(peer_id, block_hash, on_log).await
            }
        }
    }

    async fn handle_bspent(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        payload: &[u8],
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let now_tokio = tokio::time::Instant::now();
        self.update_rpc_stats(peer_id, now_tokio.into_std());
        if self.swiftsync.is_none() {
            return Ok(());
        }
        let header_hash = match crate::protocol::BlockSpent::decode_header(payload) {
            Ok(hash) => hash,
            Err(error) => {
                let run_error =
                    crate::net::RunError::from(crate::net_processing::PeerError::BlockSpent(error));
                self.record_run_misbehavior(peer_id, &run_error);
                self.drop_connected_peer(peer_id, &PeerEnd::Run(run_error), on_log)?;
                assert!(!self.connected.contains_key(&peer_id));
                return self.recover_after_peer_drop(on_log).await;
            }
        };
        let is_expected = self
            .swiftsync
            .as_ref()
            .is_some_and(|s| s.downloader.peer_has_in_flight_spent(peer_id, header_hash));
        if !is_expected {
            return Ok(());
        }
        let reply = match crate::protocol::BlockSpent::from_bytes(payload) {
            Ok(reply) => reply,
            Err(error) => {
                let run_error =
                    crate::net::RunError::from(crate::net_processing::PeerError::BlockSpent(error));
                self.record_run_misbehavior(peer_id, &run_error);
                self.drop_connected_peer(peer_id, &PeerEnd::Run(run_error), on_log)?;
                assert!(!self.connected.contains_key(&peer_id));
                return self.recover_after_peer_drop(on_log).await;
            }
        };
        let (block_hash, spent_coins) = reply.into_parts();
        assert_eq!(block_hash, header_hash);
        if let Some(swiftsync) = self.swiftsync.as_mut() {
            swiftsync
                .downloader
                .receive_spent(peer_id, block_hash, spent_coins);
        }
        if self.drive_swiftsync(on_log).await? {
            self.recover_after_peer_drop(on_log).await?;
        }
        Ok(())
    }

    fn swiftsync_candidates(&self) -> (Vec<crate::swiftsync_download::SwiftSyncCandidate>, usize) {
        let mut synced = Vec::new();
        let mut connected_capable = 0usize;
        for (&id, session) in &self.connected {
            if !session.meta.services.is_plausible_swiftsync() {
                continue;
            }
            connected_capable += 1;
            if let PeerSync::Synced(state) = &session.sync
                && state.is_synced()
                && state.has_sent_headers()
            {
                synced.push(crate::swiftsync_download::SwiftSyncCandidate {
                    peer: id,
                    best_height: state.best().map(|best| best.height()),
                });
            }
        }
        (synced, connected_capable)
    }

    async fn abort_swiftsync_and_fail(&mut self, reason: String) -> RunStop {
        if let Some(mut swiftsync) = self.swiftsync.take() {
            swiftsync.abort_job();
        }
        let _ = self.chain.swiftsync_abort().await;
        RunStop::Fatal(reason)
    }

    async fn check_swiftsync_peer_availability(&mut self) -> Result<(), RunStop> {
        let (synced_candidates, connected_capable) = self.swiftsync_candidates();
        let now = tokio::time::Instant::now();
        let tip = self.tip();
        let tip_height = tip.height();
        let has_work = tip.work() >= self.work_min;
        let all_connected_synced = self
            .connected
            .values()
            .all(|s| matches!(s.sync, PeerSync::Synced(_)));
        let any_capable_syncing = self.connected.values().any(|s| {
            s.meta.services.is_plausible_swiftsync() && !matches!(s.sync, PeerSync::Synced(_))
        });

        let Some(swiftsync) = self.swiftsync.as_mut() else {
            return Ok(());
        };
        let stop_height = usize::try_from(swiftsync.config.stop_height).expect("u32 fits in usize");
        let next_height = swiftsync.downloader.next_height();
        let can_progress = swiftsync.downloader.can_progress(&synced_candidates);
        let in_flight_job = swiftsync.in_flight_job.is_some();
        let is_complete = swiftsync.downloader.is_complete();

        if is_complete || in_flight_job {
            swiftsync.no_capable_peer_since = None;
            return Ok(());
        }

        let connected_outbound = self
            .connected
            .values()
            .filter(|s| s.meta.role != crate::peer_manager::PeerRole::Inbound)
            .count();

        if self.is_connect_only
            && connected_outbound >= self.connect_only_count
            && self.pending_dials.is_empty()
        {
            if connected_capable == 0 {
                return Err(self
                    .abort_swiftsync_and_fail(String::from(
                        "swiftsync failed: no connected peer serves both blocks and spent coins (missing NODE_NETWORK | NODE_WITNESS | NODE_BSPENT); not falling back to normal sync",
                    ))
                    .await);
            }
            if synced_candidates.len() == connected_capable && !can_progress {
                return Err(self
                    .abort_swiftsync_and_fail(format!(
                        "swiftsync failed: no connected peer can serve blocks and spent coins for height {next_height} (pruned or unavailable); not falling back to normal sync"
                    ))
                    .await);
            }
        }

        let blocked_reason: Option<String> = if connected_capable == 0 {
            Some(String::from(
                "swiftsync failed: no connected peer serves both blocks and spent coins (missing NODE_NETWORK | NODE_WITNESS | NODE_BSPENT); not falling back to normal sync",
            ))
        } else if !has_work || tip_height < stop_height {
            if all_connected_synced && self.pending_dials.is_empty() {
                Some(format!(
                    "swiftsync failed: connected peers only reached header height {tip_height}, below hintsfile height {stop_height}; not falling back to normal sync"
                ))
            } else {
                None
            }
        } else if synced_candidates.is_empty() {
            if any_capable_syncing {
                None
            } else {
                Some(String::from(
                    "swiftsync failed: no synced peer serves both blocks and spent coins; not falling back to normal sync",
                ))
            }
        } else if !can_progress {
            Some(format!(
                "swiftsync failed: no connected peer can serve blocks and spent coins for height {next_height} (pruned or unavailable); not falling back to normal sync"
            ))
        } else {
            None
        };

        match blocked_reason {
            None => {
                swiftsync.no_capable_peer_since = None;
                Ok(())
            }
            Some(reason) => {
                let since = *swiftsync.no_capable_peer_since.get_or_insert(now);
                if now.saturating_duration_since(since) >= swiftsync.config.no_peer_timeout {
                    Err(self.abort_swiftsync_and_fail(reason).await)
                } else {
                    Ok(())
                }
            }
        }
    }

    async fn drive_swiftsync(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<bool, RunStop> {
        if self.swiftsync.is_none() {
            return Ok(false);
        }

        let need_restart = self
            .swiftsync
            .as_ref()
            .is_some_and(|s| s.needs_restart && s.in_flight_job.is_none());
        if need_restart {
            let _ = self.chain.swiftsync_abort().await;
            self.window_positions.clear();
            if let Some(swiftsync) = self.swiftsync.as_mut() {
                swiftsync.downloader.reset();
                swiftsync.active_hints = None;
                swiftsync.needs_restart = false;
                swiftsync.next_downloader_wake = None;
            }
        }

        self.check_swiftsync_peer_availability().await?;
        let Some(stop_height) = self
            .swiftsync
            .as_ref()
            .map(|s| usize::try_from(s.config.stop_height).expect("u32 fits in usize"))
        else {
            return Ok(false);
        };
        let tip = self.tip();
        let tip_height = tip.height();
        if tip.work() < self.work_min || tip_height < stop_height {
            return Ok(false);
        }

        let session_started = self
            .swiftsync
            .as_ref()
            .is_some_and(SwiftSyncRuntime::is_session_started);
        if !session_started {
            let (reader, ingest_config) = {
                let swiftsync = self.swiftsync.as_ref().expect("swiftsync active");
                let reader = match swiftsync.open_hints_reader() {
                    Ok(reader) => reader,
                    Err(reason) => return Err(self.abort_swiftsync_and_fail(reason).await),
                };
                (reader, swiftsync.config.ingest_config)
            };
            match self.chain.swiftsync_begin(stop_height, ingest_config).await {
                Ok(Ok(())) => {
                    if let Some(swiftsync) = self.swiftsync.as_mut() {
                        swiftsync.start_session(reader);
                    }
                }
                Ok(Err(error)) => {
                    return Err(self
                        .abort_swiftsync_and_fail(format!("swiftsync failed: {error}"))
                        .await);
                }
                Err(_) => return Err(chain_closed_stop()),
            }
        }

        let mut any_dropped = false;
        let now_tokio = tokio::time::Instant::now();
        let now_std = now_tokio.into_std();
        let (synced_candidates, _) = self.swiftsync_candidates();

        let next_height = self
            .swiftsync
            .as_ref()
            .expect("swiftsync active")
            .downloader
            .next_height();
        if next_height <= stop_height && !synced_candidates.is_empty() {
            self.prune_window_positions_through(next_height - 1);
            let window_end = stop_height.min(
                next_height
                    .saturating_sub(1)
                    .saturating_add(crate::swiftsync_download::SWIFTSYNC_WINDOW_SLOTS_MAX),
            );
            if let Some(start) = self.first_missing_window_height(next_height, window_end) {
                let count = (window_end - start + 1)
                    .min(crate::swiftsync_download::SWIFTSYNC_WINDOW_SLOTS_MAX);
                let non_zero =
                    std::num::NonZeroUsize::new(start).expect("window height is at least 1");
                match self.chain.node_window_positions(non_zero, count).await {
                    Ok(positions) => {
                        for position in positions {
                            let h = position.height().get();
                            assert!(h >= start && h <= window_end);
                            self.window_positions.insert(h, position);
                        }
                    }
                    Err(_) => return Err(chain_closed_stop()),
                }
            }
            let assigned = {
                let swiftsync = self.swiftsync.as_mut().expect("swiftsync active");
                let now_ms = swiftsync.elapsed_ms(now_tokio);
                let window_positions = &self.window_positions;
                let max_loaded = window_positions
                    .last_key_value()
                    .map_or(0, |(&h, _)| h)
                    .min(tip_height);
                let reqs = swiftsync.downloader.assign(
                    max_loaded,
                    &synced_candidates,
                    |h| window_positions[&h].hash(),
                    now_ms,
                );
                swiftsync.next_downloader_wake = swiftsync
                    .downloader
                    .next_wake_ms()
                    .map(|ms| swiftsync.started_at + std::time::Duration::from_millis(ms));
                reqs
            };

            let mut block_batches: std::collections::BTreeMap<
                crate::p2p_bounds::PeerId,
                Vec<bitcoin_hashes::sha256d::Hash>,
            > = std::collections::BTreeMap::new();
            let mut spent_reqs = Vec::new();
            for req in assigned {
                match req.kind {
                    crate::swiftsync_download::SwiftSyncHalfKind::Block => {
                        block_batches.entry(req.peer).or_default().push(req.hash);
                    }
                    crate::swiftsync_download::SwiftSyncHalfKind::Spent => {
                        spent_reqs.push((req.peer, req.hash));
                    }
                }
            }
            for (peer_id, hashes) in block_batches {
                let Some((&first, rest)) = hashes.split_first() else {
                    continue;
                };
                let get_data = crate::protocol::GetData::witness_blocks(first, rest.to_vec());
                let record_result = match self.connected.get_mut(&peer_id) {
                    Some(session) => match &mut session.sync {
                        PeerSync::Synced(state) => state.record_block_request(&get_data),
                        _ => continue,
                    },
                    None => continue,
                };
                if let Err(error) = record_result {
                    let end = PeerEnd::Run(crate::net::RunError::from(error));
                    self.drop_connected_peer(peer_id, &end, on_log)?;
                    any_dropped = true;
                    continue;
                }
                if let Err(error) = self.send_to_peer(
                    peer_id,
                    crate::net_processing::PeerOutbound::GetData(get_data),
                ) {
                    self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                    any_dropped = true;
                    continue;
                }
                self.update_rpc_stats(peer_id, now_std);
            }
            for (peer_id, hash) in spent_reqs {
                if !self.connected.contains_key(&peer_id) {
                    continue;
                }
                let req = crate::protocol::GetBlockSpent::new(hash);
                if let Err(error) = self.send_to_peer(
                    peer_id,
                    crate::net_processing::PeerOutbound::GetBlockSpent(req),
                ) {
                    self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                    any_dropped = true;
                    continue;
                }
                self.update_rpc_stats(peer_id, now_std);
            }
        }

        let job_idle = self
            .swiftsync
            .as_ref()
            .is_some_and(|s| s.in_flight_job.is_none() && !s.needs_restart);
        if job_idle {
            let is_complete = self
                .swiftsync
                .as_ref()
                .expect("swiftsync active")
                .downloader
                .is_complete();
            if is_complete {
                let eof_result = self
                    .swiftsync
                    .as_mut()
                    .expect("swiftsync active")
                    .finish_hints_eof();
                if let Err(reason) = eof_result {
                    return Err(self.abort_swiftsync_and_fail(reason).await);
                }
                let chain = self.chain.clone();
                let handle = tokio::spawn(async move {
                    let result = chain.swiftsync_finish().await;
                    SwiftSyncJobDone::Finish { result }
                });
                self.swiftsync
                    .as_mut()
                    .expect("swiftsync active")
                    .in_flight_job = Some(handle);
            } else if let Some(ready) = self
                .swiftsync
                .as_mut()
                .expect("swiftsync active")
                .downloader
                .take_next_ready()
            {
                let hint = {
                    let swiftsync = self.swiftsync.as_mut().expect("swiftsync active");
                    match swiftsync.hint_for_height(ready.height.get()) {
                        Ok(hint) => hint,
                        Err(reason) => return Err(self.abort_swiftsync_and_fail(reason).await),
                    }
                };
                let chain = self.chain.clone();
                let height = ready.height;
                let hash = ready.hash;
                let raw_block = ready.raw_block;
                let spent_coins = ready.spent_coins;
                let handle = tokio::spawn(async move {
                    let result = chain
                        .swiftsync_absorb_block(height, hash, raw_block, spent_coins, hint)
                        .await;
                    SwiftSyncJobDone::Absorb { height, result }
                });
                self.swiftsync
                    .as_mut()
                    .expect("swiftsync active")
                    .in_flight_job = Some(handle);
            }
        }

        Ok(any_dropped)
    }

    async fn handle_swiftsync_job_done(
        &mut self,
        done: SwiftSyncJobDone,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        match done {
            SwiftSyncJobDone::Absorb { height, result } => {
                let absorb = result.map_err(|_| chain_closed_stop())?;
                if self.swiftsync.as_ref().is_some_and(|s| s.needs_restart) {
                    if let Err(crate::chain::SwiftSyncAbsorbFailure::Fatal(error)) = &absorb
                        && error.is_storage_error()
                    {
                        return Err(self
                            .abort_swiftsync_and_fail(format!("swiftsync failed: {error}"))
                            .await);
                    }
                    if self.drive_swiftsync(on_log).await? {
                        self.recover_after_peer_drop(on_log).await?;
                    }
                    return Ok(());
                }
                match absorb {
                    Ok(()) => {
                        if let Some(swiftsync) = self.swiftsync.as_mut() {
                            swiftsync.downloader.finish_absorb_ok(height);
                            swiftsync.clear_current_hint();
                        }
                        if self.drive_swiftsync(on_log).await? {
                            self.recover_after_peer_drop(on_log).await?;
                        }
                        Ok(())
                    }
                    Err(crate::chain::SwiftSyncAbsorbFailure::BlockPeer { spent_coins }) => {
                        let blamed = self
                            .swiftsync
                            .as_mut()
                            .expect("swiftsync active")
                            .downloader
                            .fail_absorb_invalid_block(height, spent_coins);
                        let run_error =
                            crate::net::RunError::from(crate::net_processing::PeerError::Block(
                                crate::serialize::Error::UnexpectedEnd,
                            ));
                        self.record_run_misbehavior(blamed, &run_error);
                        self.drop_connected_peer(blamed, &PeerEnd::Run(run_error), on_log)?;
                        self.recover_after_peer_drop(on_log).await?;
                        Ok(())
                    }
                    Err(crate::chain::SwiftSyncAbsorbFailure::SpentPeer { raw_block }) => {
                        let blamed = self
                            .swiftsync
                            .as_mut()
                            .expect("swiftsync active")
                            .downloader
                            .fail_absorb_bad_spent(height, raw_block);
                        let run_error = crate::net::RunError::from(
                            crate::net_processing::PeerError::InvalidSpentCoins,
                        );
                        self.record_run_misbehavior(blamed, &run_error);
                        self.drop_connected_peer(blamed, &PeerEnd::Run(run_error), on_log)?;
                        self.recover_after_peer_drop(on_log).await?;
                        Ok(())
                    }
                    Err(crate::chain::SwiftSyncAbsorbFailure::Fatal(error)) => Err(self
                        .abort_swiftsync_and_fail(format!("swiftsync failed: {error}"))
                        .await),
                }
            }
            SwiftSyncJobDone::Finish { result } => {
                let finished = result.map_err(|_| chain_closed_stop())?;
                match finished {
                    Ok(info) => {
                        let elapsed = self
                            .swiftsync
                            .take()
                            .map_or(std::time::Duration::ZERO, |s| s.started_at.elapsed());
                        on_log(&crate::logging::Event::SwiftSyncComplete {
                            height: info.height,
                            hash: info.tip_hash,
                            coins: info.coins_loaded,
                            elapsed,
                        })
                        .map_err(RunStop::Stdout)?;
                        self.sync_connected_height_from_chain();
                        assert_eq!(self.synced_connected_height, info.height);
                        self.window_positions.clear();
                        if self.schedule_block_downloads(None, on_log).await? {
                            self.recover_after_peer_drop(on_log).await?;
                        }
                        Ok(())
                    }
                    Err(error) => {
                        if self.swiftsync.as_ref().is_some_and(|s| s.needs_restart)
                            && !error.is_storage_error()
                        {
                            if self.drive_swiftsync(on_log).await? {
                                self.recover_after_peer_drop(on_log).await?;
                            }
                            return Ok(());
                        }
                        self.swiftsync = None;
                        Err(RunStop::Fatal(format!("swiftsync failed: {error}")))
                    }
                }
            }
        }
    }

    async fn tick_swiftsync(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let now_tokio = tokio::time::Instant::now();
        let (synced_candidates, _) = self.swiftsync_candidates();
        let disconnects = {
            let Some(swiftsync) = self.swiftsync.as_mut() else {
                return Ok(());
            };
            let now_ms = swiftsync.elapsed_ms(now_tokio);
            let ticked = swiftsync.downloader.tick(&synced_candidates, now_ms);
            swiftsync.next_downloader_wake = ticked
                .next_wake_ms
                .map(|ms| swiftsync.started_at + std::time::Duration::from_millis(ms));
            ticked.disconnects
        };
        let mut any_dropped = false;
        for (peer_id, reason) in disconnects {
            let peer_error = match reason {
                crate::swiftsync_download::SwiftSyncDisconnectReason::WindowStall(timeout) => {
                    crate::net_processing::PeerError::BlockStallTimeout(timeout)
                }
                crate::swiftsync_download::SwiftSyncDisconnectReason::RequestTimeout => {
                    crate::net_processing::PeerError::BlockTimeout
                }
            };
            self.drop_connected_peer(
                peer_id,
                &PeerEnd::Run(crate::net::RunError::from(peer_error)),
                on_log,
            )?;
            any_dropped = true;
        }
        if any_dropped || self.drive_swiftsync(on_log).await? {
            self.recover_after_peer_drop(on_log).await?;
        }
        Ok(())
    }

    async fn send_uproof_notfound(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        transport: crate::metrics::PeerTransport,
        block_hash: bitcoin_hashes::sha256d::Hash,
        reason: crate::utreexo_bridge::UProofNotFoundReason,
        counters: &crate::metrics::UtreexoServeCounters,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let not_found = crate::protocol::NotFound::utreexo_proof(block_hash);
        if let Err(error) = self.send_to_peer(
            peer_id,
            crate::net_processing::PeerOutbound::NotFound(not_found),
        ) {
            self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
            return self.recover_after_peer_drop(on_log).await;
        }
        counters.record_notfound(transport, reason);
        Ok(())
    }

    async fn handle_getuproof(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        payload: &[u8],
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let now_tokio = tokio::time::Instant::now();
        self.update_rpc_stats(peer_id, now_tokio.into_std());
        let request = match crate::protocol::GetUtreexoProof::from_bytes(payload) {
            Ok(request) => request,
            Err(error) => {
                let run_error = crate::net::RunError::from(
                    crate::net_processing::PeerError::GetUtreexoProof(error),
                );
                self.record_run_misbehavior(peer_id, &run_error);
                self.drop_connected_peer(peer_id, &PeerEnd::Run(run_error), on_log)?;
                assert!(!self.connected.contains_key(&peer_id));
                return self.recover_after_peer_drop(on_log).await;
            }
        };
        let Some(session) = self.connected.get_mut(&peer_id) else {
            return Ok(());
        };
        session.meta.is_utreexo_peer = true;
        let transport = session.meta.transport;
        let counters = self.metrics.utreexo_serve_counters();

        let bridge_and_reader = self
            .p2p_listener
            .is_some()
            .then_some(self.utreexo_bridge.as_ref())
            .flatten()
            .and_then(|bridge| {
                let running =
                    bridge.snapshot().status == crate::utreexo_bridge::UtreexoBridgeStatus::Running;
                running.then(|| bridge.proof_reader().map(|reader| (bridge.clone(), reader)))?
            });
        let Some((bridge, reader)) = bridge_and_reader else {
            return self
                .send_uproof_notfound(
                    peer_id,
                    transport,
                    request.block_hash(),
                    crate::utreexo_bridge::UProofNotFoundReason::Unavailable,
                    &counters,
                    on_log,
                )
                .await;
        };

        let Some(session) = self.connected.get_mut(&peer_id) else {
            return Ok(());
        };
        if session
            .meta
            .proof_worker
            .as_ref()
            .is_some_and(|worker| worker.tx.is_closed())
        {
            session.meta.proof_worker = None;
        }
        if session.meta.proof_worker.is_none() {
            let (tx, rx) = tokio::sync::mpsc::channel(UPROOF_IN_FLIGHT_PER_PEER_MAX);
            let in_flight = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let config = ProofServeWorkerConfig {
                peer_id,
                transport,
                chain: self.chain.clone(),
                bridge,
                reader,
                peer_tx: session.meta.tx.clone(),
                read_slots: std::sync::Arc::clone(&self.proof_read_slots),
                send_budget: self.proof_send_budget.clone(),
                counters: std::sync::Arc::clone(&counters),
            };
            let handle = tokio::spawn(run_proof_serve_worker(rx, config));
            session.meta.proof_worker = Some(ProofServeWorker {
                tx,
                in_flight,
                handle,
            });
        }
        let worker = session
            .meta
            .proof_worker
            .as_ref()
            .expect("proof worker initialized");
        let Some(permit) = worker.try_acquire_in_flight() else {
            return self
                .send_uproof_notfound(
                    peer_id,
                    transport,
                    request.block_hash(),
                    crate::utreexo_bridge::UProofNotFoundReason::Busy,
                    &counters,
                    on_log,
                )
                .await;
        };
        match worker.tx.try_send(ProofServeJob {
            request,
            _permit: permit,
        }) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                unreachable!("in-flight permit bounds proof worker channel occupancy")
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(job)) => {
                let block_hash = job.request.block_hash();
                drop(job);
                session.meta.proof_worker = None;
                self.send_uproof_notfound(
                    peer_id,
                    transport,
                    block_hash,
                    crate::utreexo_bridge::UProofNotFoundReason::Unavailable,
                    &counters,
                    on_log,
                )
                .await
            }
        }
    }

    async fn handle_bridge_changed(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let Some(watch) = self.bridge_watch.as_mut() else {
            return Ok(());
        };
        let bridge_snap = watch.borrow_and_update().clone();
        let Some(announced) = self.announced_bridge_tip_for(&bridge_snap) else {
            return Ok(());
        };
        let peers_to_announce: Vec<_> = self
            .connected
            .iter()
            .filter_map(|(&peer_id, session)| {
                (session.meta.role == crate::peer_manager::PeerRole::Inbound
                    && session.meta.last_announced_block != Some(announced))
                .then_some((
                    peer_id,
                    session.meta.prefers_headers,
                    session.meta.last_announced_block,
                ))
            })
            .collect();
        assert!(peers_to_announce.len() <= crate::peer_manager::PEERS_COUNT_MAX);
        let mut cached_extensions: std::collections::BTreeMap<
            AnnouncedBlock,
            Option<Vec<crate::block::BlockHeader>>,
        > = std::collections::BTreeMap::new();
        let mut any_dropped = false;
        for (peer_id, prefers_headers, prev_announced) in peers_to_announce {
            let outbound = if prefers_headers
                && let Some(prev) = prev_announced
                && prev.height < announced.height
                && usize::try_from(announced.height.get() - prev.height.get())
                    .is_ok_and(|delta| delta <= BLOCK_ANNOUNCE_HEADERS_MAX)
            {
                let extension = match cached_extensions.get(&prev) {
                    Some(cached) => cached.clone(),
                    None => {
                        let headers = self
                            .chain
                            .headers_for_locator(
                                vec![prev.hash],
                                announced.hash,
                                BLOCK_ANNOUNCE_HEADERS_MAX,
                            )
                            .await
                            .map_err(|_| chain_closed_stop())?;
                        let valid = headers.first().is_some_and(|first| first.prev == prev.hash)
                            && headers
                                .last()
                                .is_some_and(|last| last.hash() == announced.hash);
                        let computed = valid.then_some(headers);
                        cached_extensions.insert(prev, computed.clone());
                        computed
                    }
                };
                match extension {
                    Some(headers) => crate::net_processing::PeerOutbound::Headers(
                        crate::protocol::Headers::new(headers),
                    ),
                    None => crate::net_processing::PeerOutbound::BlockInv(announced.hash),
                }
            } else {
                crate::net_processing::PeerOutbound::BlockInv(announced.hash)
            };
            if !self.connected.contains_key(&peer_id) {
                continue;
            }
            if let Err(error) = self.send_to_peer(peer_id, outbound) {
                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                any_dropped = true;
            } else if let Some(session) = self.connected.get_mut(&peer_id) {
                session.meta.last_announced_block = Some(announced);
            }
        }
        if any_dropped {
            self.recover_after_peer_drop(on_log).await?;
        }
        Ok(())
    }

    async fn handle_conn_event(
        &mut self,
        event: crate::net::ConnToOwner,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        match event {
            crate::net::ConnToOwner::DialAttempt {
                destination,
                role,
                address,
                attempt,
                addresses,
                error,
            } => {
                let asn = self.peer_manager.group(address.addr()).asn();
                on_log(&crate::logging::Event::Dial {
                    destination: &destination,
                    role: Some(role),
                    asn,
                    failure: Some(crate::net::DialAttempt {
                        address,
                        attempt,
                        addresses,
                        error: &error,
                    }),
                })
                .map_err(RunStop::Stdout)?;
            }
            crate::net::ConnToOwner::V2Fallback { address } => {
                self.metrics.record_v2_fallback();
                on_log(&crate::logging::Event::V2Fallback {
                    peer: address.as_ref(),
                })
                .map_err(RunStop::Stdout)?;
            }
            crate::net::ConnToOwner::DialFailed {
                peer_id,
                destination,
                role,
                handshake_sent,
                handshake_received,
                error,
            } => {
                self.record_handshake_traffic(&handshake_sent, &handshake_received);
                let Some(pending) = self.pending_dials.remove(&peer_id) else {
                    return Ok(());
                };
                let now_secs = self.now_secs(tokio::time::Instant::now());
                if let crate::net::Destination::Address(peer_addr) = &destination {
                    if let Some(violation) = crate::misbehavior::Violation::of_handshake(&error) {
                        self.peer_manager.record_dial_misbehavior(
                            peer_addr.net_socket_addr(),
                            role,
                            violation,
                        );
                    }
                    let mut actions = Vec::new();
                    self.peer_manager.handle(
                        crate::peer_manager::PeerEvent::DialFailed {
                            addr: peer_addr.net_socket_addr(),
                            role,
                            now_secs,
                        },
                        &mut self.rng,
                        &mut actions,
                    );
                    assert!(actions.is_empty());
                }
                let end = PeerEnd::Handshake(error);
                end.record_metrics(self.metrics);
                if let Some(stop) = end.stop(self.is_single_connect) {
                    return Err(stop);
                }
                let wait = self.schedule_manual_backoff(pending.manual_index, peer_id, Some(&end));
                self.metrics.record_reconnect();
                self.refresh_metrics(tokio::time::Instant::now().into_std());
                on_log(&crate::logging::Event::End {
                    destination: &pending.destination,
                    reason: &end,
                    wait,
                })
                .map_err(RunStop::Stdout)?;
                if self.swiftsync.is_some() {
                    self.drive_swiftsync(on_log).await?;
                }
            }
            crate::net::ConnToOwner::InboundFailed {
                peer_id,
                handshake_sent,
                handshake_received,
                error,
            } => {
                self.record_handshake_traffic(&handshake_sent, &handshake_received);
                let Some(_pending) = self.pending_inbounds.remove(peer_id) else {
                    return Ok(());
                };
                self.metrics
                    .p2p_inbound_failed(P2pInboundFailure::Handshake);
                let end = PeerEnd::Handshake(error);
                end.record_metrics(self.metrics);
                self.refresh_metrics(tokio::time::Instant::now().into_std());
            }
            crate::net::ConnToOwner::Connected {
                peer_id,
                destination,
                address,
                role,
                version,
                addr_format,
                tx_relay,
                session_id,
                handshake_sent,
                handshake_received,
                traffic,
            } => {
                self.record_handshake_traffic(&handshake_sent, &handshake_received);
                let (pending_destination, pending_manual_index, pending_tx, pending_handle) =
                    if role == crate::peer_manager::PeerRole::Inbound {
                        let Some(pending) = self.pending_inbounds.remove(peer_id) else {
                            return Ok(());
                        };
                        (destination.clone(), None, pending.tx, pending.handle)
                    } else {
                        let Some(pending) = self.pending_dials.remove(&peer_id) else {
                            return Ok(());
                        };
                        (
                            pending.destination,
                            pending.manual_index,
                            pending.tx,
                            pending.handle,
                        )
                    };
                let now_secs = self.now_secs(tokio::time::Instant::now());
                let is_named_manual = pending_manual_index
                    .is_some_and(|idx| self.manual_targets[idx].static_addr().is_none());
                let mut actions = Vec::new();
                let event = if role == crate::peer_manager::PeerRole::Inbound {
                    crate::peer_manager::PeerEvent::InboundConnected {
                        peer: peer_id,
                        addr: address
                            .net_socket_addr()
                            .expect("inbound peer has concrete socket address"),
                        addr_format,
                        now_secs,
                    }
                } else if is_named_manual {
                    crate::peer_manager::PeerEvent::ConnectedNamedManual {
                        peer: peer_id,
                        addr: address.clone(),
                        now_secs,
                    }
                } else {
                    crate::peer_manager::PeerEvent::Connected {
                        peer: peer_id,
                        addr: address
                            .net_socket_addr()
                            .expect("non-named peer has concrete socket address"),
                        role,
                        now_secs,
                    }
                };
                self.peer_manager.handle(event, &mut self.rng, &mut actions);
                self.metrics.record_peer_connect(role);
                assert!(actions.len() <= 1);
                let mut evicted = false;
                if let [crate::peer_manager::PeerAction::Disconnect { peer, reason }] =
                    actions.as_slice()
                {
                    let disconnect_peer = *peer;
                    let disconnect_reason = *reason;
                    if disconnect_peer == peer_id {
                        assert!(self.peer_manager.peer(peer_id).is_none());
                        pending_handle.abort();
                        let end = PeerEnd::Disconnect(disconnect_reason);
                        end.record_metrics(self.metrics);
                        let wait =
                            self.schedule_manual_backoff(pending_manual_index, peer_id, None);
                        self.refresh_metrics(tokio::time::Instant::now().into_std());
                        on_log(&crate::logging::Event::End {
                            destination: &pending_destination,
                            reason: &end,
                            wait,
                        })
                        .map_err(RunStop::Stdout)?;
                        return Ok(());
                    }
                    actions.clear();
                    self.drop_connected_peer(
                        disconnect_peer,
                        &PeerEnd::Disconnect(disconnect_reason),
                        on_log,
                    )?;
                    evicted = true;
                }

                let salt = match tokio::task::spawn_blocking(crate::net::salt)
                    .await
                    .expect("salt task panicked")
                {
                    Ok(salt) => salt,
                    Err(error) => {
                        pending_handle.abort();
                        let mut cleanup = Vec::new();
                        self.peer_manager.handle(
                            crate::peer_manager::PeerEvent::Disconnected {
                                peer: peer_id,
                                now_secs,
                            },
                            &mut self.rng,
                            &mut cleanup,
                        );
                        return Err(RunStop::Fatal(
                            crate::net::HandshakeError::Salt(error).to_string(),
                        ));
                    }
                };

                if role != crate::peer_manager::PeerRole::Inbound
                    && let Some(sock) = address.net_socket_addr()
                {
                    self.peer_manager.record_peer_good(
                        sock,
                        version.service_bits(),
                        now_secs,
                        &mut self.rng,
                    );
                }
                if role.is_automatic_outbound()
                    && let Some(seed) = self.seed.as_mut()
                    && !seed.is_in_flight()
                {
                    seed.fallback.on_connected();
                }

                let peer = self.peer_manager.peer(peer_id).expect("accepted peer");
                assert_eq!(peer.role(), role);
                let asn = peer.group().asn();
                let connection_type = crate::rpc::ConnectionType::from(peer);
                assert_eq!(connection_type.peer_role(), role);
                let rpc_info = crate::rpc::PeerInfo::connected(crate::rpc::PeerInfoInit {
                    id: peer_id.get(),
                    address: address.clone(),
                    version: &version,
                    conntime: now_secs,
                    session_id,
                    connection_type,
                    mapped_as: asn,
                    tx_relay_protocol: tx_relay,
                });
                let previous_rpc = self.rpc_peers.borrow_mut().insert(peer_id, rpc_info);
                assert!(previous_rpc.is_none());
                assert!(self.rpc_peers.borrow().len() <= crate::peer_manager::PEERS_COUNT_MAX);

                let timestamp = crate::net::timestamp();
                let sync = match self.init_peer_sync(peer_id, role, salt, timestamp).await {
                    Ok(sync) => sync,
                    Err(stop) => {
                        pending_handle.abort();
                        let _ = self.rpc_peers.borrow_mut().remove(&peer_id);
                        return Err(stop);
                    }
                };

                let transport = if session_id.is_some() {
                    crate::metrics::PeerTransport::V2
                } else {
                    crate::metrics::PeerTransport::V1
                };
                let last_announced_block = if role == crate::peer_manager::PeerRole::Inbound {
                    self.current_announced_bridge_tip()
                } else {
                    None
                };
                let is_utreexo_peer = version
                    .services()
                    .has(crate::protocol::ServiceFlags::UTREEXO);
                let previous_conn = self.connected.insert(
                    peer_id,
                    ConnectedSession {
                        meta: SessionMeta {
                            destination,
                            address: address.clone(),
                            role,
                            services: version.services(),
                            transport,
                            manual_index: pending_manual_index,
                            tx: pending_tx,
                            handle: pending_handle,
                            filter_worker: None,
                            proof_worker: None,
                            bspent_worker: None,
                            prefers_headers: false,
                            is_utreexo_peer,
                            last_announced_block,
                            sync_throttle: crate::net::SyncProgressThrottle::default(),
                            traffic,
                            wake: None,
                        },
                        sync,
                    },
                );
                assert!(previous_conn.is_none());
                assert!(self.connected.len() <= crate::peer_manager::PEERS_COUNT_MAX);
                let now = tokio::time::Instant::now().into_std();
                if version.relay()
                    && let Some(direction) = role.tx_relay_direction()
                {
                    self.relay.add_peer(peer_id, tx_relay, direction, now);
                }
                assert_eq!(
                    self.relay.has_peer(peer_id),
                    self.rpc_peers.borrow()[&peer_id].relays_transactions()
                );
                self.update_rpc_stats(peer_id, now);
                self.refresh_metrics(now);
                on_log(&crate::logging::Event::Version {
                    peer: address.as_ref(),
                    role,
                    asn,
                    version: &version,
                    session_id,
                })
                .map_err(RunStop::Stdout)?;

                self.execute_peer_actions(actions, on_log)?;
                self.tick_peer(peer_id, on_log).await?;
                if evicted {
                    self.recover_after_peer_drop(on_log).await?;
                }
                if self.swiftsync.is_some() {
                    self.drive_swiftsync(on_log).await?;
                }
            }
            crate::net::ConnToOwner::PongSent {
                peer_id,
                ping_bytes,
                pong_bytes,
                traffic,
            } => {
                self.metrics.received(crate::protocol::PING, ping_bytes);
                self.metrics.sent(crate::protocol::PONG, pong_bytes);
                if let Some(session) = self.connected.get_mut(&peer_id) {
                    session.meta.traffic = traffic;
                    self.update_rpc_stats(peer_id, tokio::time::Instant::now().into_std());
                }
            }
            crate::net::ConnToOwner::Sent {
                peer_id,
                msg_type,
                wire_length,
                traffic,
            } => {
                self.metrics.sent(msg_type, wire_length);
                if let Some(session) = self.connected.get_mut(&peer_id) {
                    session.meta.traffic = traffic;
                    self.update_rpc_stats(peer_id, tokio::time::Instant::now().into_std());
                }
            }
            crate::net::ConnToOwner::Message {
                peer_id,
                message,
                traffic,
                permit,
            } => {
                self.metrics
                    .received(message.msg_type(), message.wire_length());
                let Some(session) = self.connected.get_mut(&peer_id) else {
                    return Ok(());
                };
                session.meta.traffic = traffic;
                self.handle_peer_message_with_permit(peer_id, message, Some(permit), on_log)
                    .await?;
            }
            crate::net::ConnToOwner::Disconnected { peer_id, error } => {
                if !self.connected.contains_key(&peer_id) {
                    return Ok(());
                }
                self.record_run_misbehavior(peer_id, &error);
                let end = PeerEnd::Run(error);
                if let Some(stop) = end.stop(self.is_single_connect) {
                    end.record_metrics(self.metrics);
                    return Err(stop);
                }
                self.drop_connected_peer(peer_id, &end, on_log)?;
                self.recover_after_peer_drop(on_log).await?;
            }
            crate::net::ConnToOwner::SeedLookup { seed, result } => {
                let in_flight = self.seed.as_mut().and_then(SeedCoordinator::take_in_flight);
                if in_flight.is_none() {
                    return Ok(());
                }
                let now_secs = self.now_secs(tokio::time::Instant::now());
                let outcome = match result {
                    Ok(resolved) => {
                        let counts = self.record_seed_addresses(
                            &resolved,
                            crate::seeds::DNS_SEED_AGE_SECS,
                            now_secs,
                        );
                        if let Some(coord) = self.seed.as_mut() {
                            coord.fallback.on_dns_result(counts.usable, now_secs);
                            if self.peer_manager.slot_counts().automatic() > 0 {
                                coord.fallback.on_connected();
                            }
                        }
                        self.drive_dials(on_log)?
                    }
                    Err(error) => {
                        let seed_dest = seed.destination();
                        let reason = PeerEnd::Handshake(crate::net::HandshakeError::Lookup(error));
                        on_log(&crate::logging::Event::End {
                            destination: &seed_dest,
                            reason: &reason,
                            wait: std::time::Duration::ZERO,
                        })
                        .map_err(RunStop::Stdout)?;
                        if let Some(coord) = self.seed.as_mut() {
                            coord.fallback.on_dns_result(0, now_secs);
                            if self.peer_manager.slot_counts().automatic() > 0 {
                                coord.fallback.on_connected();
                            }
                        }
                        self.drive_dials(on_log)?
                    }
                };
                if outcome == DriveDialsOutcome::PeerDropped {
                    self.recover_after_peer_drop(on_log).await?;
                }
                self.refresh_metrics(tokio::time::Instant::now().into_std());
            }
        }
        Ok(())
    }

    fn record_handshake_traffic(
        &self,
        sent: &[(crate::protocol::MessageType, usize)],
        received: &[(crate::protocol::MessageType, usize)],
    ) {
        for &(msg_type, wire_length) in sent {
            self.metrics.sent(msg_type, wire_length);
        }
        for &(msg_type, wire_length) in received {
            self.metrics.received(msg_type, wire_length);
        }
    }

    fn schedule_manual_backoff(
        &mut self,
        manual_index: Option<usize>,
        peer_id: crate::peer_manager::PeerId,
        end: Option<&PeerEnd>,
    ) -> std::time::Duration {
        let Some(idx) = manual_index else {
            return std::time::Duration::ZERO;
        };
        let target = &mut self.manual_targets[idx];
        assert_eq!(target.active_peer(), Some(peer_id));
        if target.lifetime == ManualLifetime::UntilDisconnect {
            self.remove_manual_target(idx);
            return std::time::Duration::ZERO;
        }
        let wait = match end {
            Some(end) => target.backoff.wait_after(end),
            None => target.backoff.next_wait(),
        };
        target.activity = ManualTargetActivity::Backoff(tokio::time::Instant::now() + wait);
        if let Some(addr) = target.static_addr() {
            self.peer_manager.pause_manual_dial(addr);
        }
        wait
    }

    fn remove_manual_target(&mut self, idx: usize) {
        let addr = self.manual_targets[idx].static_addr();
        self.manual_targets.remove(idx);
        self.peer_manager.remove_manual_peer(addr);
        self.assert_manual_slots_match();
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_manual_slots_match(&self) {
        assert_eq!(
            self.manual_targets.len(),
            self.peer_manager.manual_peers().len() + self.peer_manager.named_manual_slots()
        );
    }

    async fn handle_peer_command(
        &mut self,
        command: crate::peer_control::Command,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        use crate::peer_control::{Command, NotFound};

        let now_secs = self.now_secs(tokio::time::Instant::now());
        match command {
            Command::AddNode {
                target,
                mode,
                v2,
                reply,
            } => {
                let added = self.add_node(target, mode, v2, now_secs);
                if added.is_ok() {
                    self.apply_peer_change(&[], on_log).await?;
                }
                reply.send(added);
            }
            Command::RemoveNode { target, reply } => reply.send(self.remove_node(&target)),
            Command::AddedNodes { reply } => reply.send(self.added_nodes()),
            Command::Disconnect { peer, reply } => {
                let Some(peer_id) = self.find_connected(&peer) else {
                    reply.send(Err(NotFound));
                    return Ok(());
                };
                let reason = crate::peer_manager::DisconnectReason::Requested;
                self.apply_peer_change(&[(peer_id, reason)], on_log).await?;
                reply.send(Ok(()));
            }
            Command::Ban {
                target,
                time,
                reply,
            } => {
                let banned = self.peer_manager.ban(target, time, now_secs);
                if banned.is_ok() {
                    let subnet = target.subnet();
                    let reason = crate::peer_manager::DisconnectReason::Banned;
                    let dropped: Vec<_> = self
                        .connected
                        .iter()
                        .filter(|(_, session)| {
                            session
                                .meta
                                .address
                                .net_socket_addr()
                                .is_some_and(|sock| subnet.contains(sock.addr()))
                        })
                        .map(|(&peer_id, _)| (peer_id, reason))
                        .collect();
                    self.apply_peer_change(&dropped, on_log).await?;
                    self.save_bans_or_warn(now_secs, on_log).await?;
                }
                reply.send(banned);
            }
            Command::Unban { target, reply } => {
                let unbanned = self.peer_manager.unban_result(target, now_secs);
                if unbanned.any() {
                    self.apply_peer_change(&[], on_log).await?;
                }
                if unbanned.was_banned {
                    self.save_bans_or_warn(now_secs, on_log).await?;
                }
                reply.send(if unbanned.any() {
                    Ok(())
                } else {
                    Err(NotFound)
                });
            }
            Command::ListBans { reply } => reply.send(crate::peer_control::Bans {
                now_secs,
                bans: self.peer_manager.bans(now_secs).list(),
            }),
            Command::ClearBans { reply } => {
                self.peer_manager.clear_bans();
                self.apply_peer_change(&[], on_log).await?;
                self.save_bans_or_warn(now_secs, on_log).await?;
                reply.send(());
            }
            Command::OrphanTxs { verbosity, reply } => {
                let orphans = self.relay.orphan_infos(
                    now_secs,
                    tokio::time::Instant::now().into_std(),
                    verbosity,
                );
                reply.send(orphans);
            }
            Command::SetNetworkActive { active, reply } => {
                self.set_network_active(active, on_log).await?;
                reply.send(self.network_active);
            }
            Command::NetTotals { reply } => {
                let time_millis = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| {
                        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
                    });
                reply.send(crate::peer_control::NetTotals {
                    total_bytes_recv: self.metrics.total_bytes_recv(),
                    total_bytes_sent: self.metrics.total_bytes_sent(),
                    time_millis,
                });
            }
            Command::NodeAddresses {
                limit,
                network,
                reply,
            } => {
                let addresses = self.peer_manager.addrman().get_node_addresses(
                    limit,
                    network,
                    now_secs,
                    &mut self.rng,
                );
                reply.send(addresses);
            }
            Command::AddrManInfo { reply } => {
                let addrman = self.peer_manager.addrman();
                let counts = |network| {
                    let (new, tried) = addrman.network_counts(network);
                    crate::peer_control::NetworkCounts { new, tried }
                };
                let ipv4 = counts(crate::addr_relay::AddrNetwork::Ipv4);
                let ipv6 = counts(crate::addr_relay::AddrNetwork::Ipv6);
                let onion = counts(crate::addr_relay::AddrNetwork::Onion);
                assert_eq!(
                    u64::from(ipv4.new) + u64::from(ipv6.new) + u64::from(onion.new),
                    u64::try_from(addrman.new_len()).expect("new_len fits in u64")
                );
                assert_eq!(
                    u64::from(ipv4.tried) + u64::from(ipv6.tried) + u64::from(onion.tried),
                    u64::try_from(addrman.tried_len()).expect("tried_len fits in u64")
                );
                reply.send(crate::peer_control::AddrManInfo { ipv4, ipv6, onion });
            }
            Command::Ping { reply } => {
                self.ping_peers(on_log).await?;
                reply.send(());
            }
        }
        Ok(())
    }

    async fn set_network_active(
        &mut self,
        active: bool,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        if self.network_active == active {
            if !active {
                assert!(self.connected.is_empty());
                assert!(self.pending_dials.is_empty());
                assert!(self.pending_inbounds.is_empty());
            }
            return Ok(());
        }
        self.network_active = active;
        if !active {
            for (peer_id, pending) in std::mem::take(&mut self.pending_dials) {
                pending.handle.abort();
                if let Some(idx) = pending.manual_index {
                    let target = &mut self.manual_targets[idx];
                    assert_eq!(target.active_peer(), Some(peer_id));
                    if target.lifetime == ManualLifetime::UntilDisconnect {
                        self.remove_manual_target(idx);
                    } else {
                        target.activity = ManualTargetActivity::Idle;
                    }
                }
            }
            self.peer_manager.clear_pending_dials();
            self.pending_inbounds.abort_all();
            if let Some(seed) = self.seed.as_mut()
                && let Some(handle) = seed.take_in_flight()
            {
                handle.abort();
            }
            let reason = crate::peer_manager::DisconnectReason::Requested;
            let disconnected_kept_manual: Vec<usize> = self
                .connected
                .values()
                .filter_map(|session| {
                    let idx = session.meta.manual_index?;
                    (self.manual_targets[idx].lifetime == ManualLifetime::Kept).then_some(idx)
                })
                .collect();
            let dropped: Vec<_> = self
                .connected
                .keys()
                .copied()
                .map(|peer_id| (peer_id, reason))
                .collect();
            self.apply_peer_change(&dropped, on_log).await?;
            for idx in disconnected_kept_manual {
                let target = &mut self.manual_targets[idx];
                target.backoff = ReconnectBackoff::new();
                target.activity = ManualTargetActivity::Idle;
                if let Some(addr) = target.static_addr() {
                    self.peer_manager.resume_manual_dial(addr);
                }
            }
            assert!(self.connected.is_empty());
            assert!(self.pending_dials.is_empty());
            assert!(self.pending_inbounds.is_empty());
            assert!(
                self.manual_targets
                    .iter()
                    .all(|(_, target)| target.lifetime == ManualLifetime::Kept)
            );
            if let Some(commands) = self.rpc_requests.peer_commands.as_ref() {
                commands.set_network_active(false);
            }
        } else {
            if let Some(commands) = self.rpc_requests.peer_commands.as_ref() {
                commands.set_network_active(true);
            }
            self.apply_peer_change(&[], on_log).await?;
        }
        Ok(())
    }

    async fn ping_peers(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        assert!(self.connected.len() <= crate::peer_manager::PEERS_COUNT_MAX);
        if !self.network_active {
            assert!(self.connected.is_empty());
        }
        let now = tokio::time::Instant::now().into_std();
        let peer_ids: Vec<_> = self.connected.keys().copied().collect();
        assert!(peer_ids.len() <= crate::peer_manager::PEERS_COUNT_MAX);
        let mut dropped = Vec::new();
        for peer_id in peer_ids {
            let nonce = crate::net::nonce();
            let ping = {
                let session = self
                    .connected
                    .get_mut(&peer_id)
                    .expect("peer_id was collected from self.connected");
                let ping = match &mut session.sync {
                    PeerSync::Waiting(state) => state.request_ping(now, nonce),
                    PeerSync::Syncing(state) => state.request_ping(now, nonce),
                    PeerSync::Synced(state) => state.request_ping(now, nonce),
                };
                if let Some((ping_nonce, wake)) = ping {
                    let wake = tokio::time::Instant::from_std(wake);
                    session.meta.wake = Some(
                        session
                            .meta
                            .wake
                            .map_or(wake, |existing| existing.min(wake)),
                    );
                    Some(ping_nonce)
                } else {
                    None
                }
            };
            if let Some(ping_nonce) = ping
                && let Err(error) = self.send_to_peer(
                    peer_id,
                    crate::net_processing::PeerOutbound::Ping(ping_nonce),
                )
            {
                dropped.push((peer_id, error));
            }
        }
        assert!(dropped.len() <= self.connected.len());
        if !dropped.is_empty() {
            for (peer_id, error) in dropped {
                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
            }
            self.recover_after_peer_drop(on_log).await?;
        }
        Ok(())
    }

    async fn save_bans_or_warn(
        &mut self,
        now_secs: u64,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> std::io::Result<()>,
    ) -> Result<(), RunStop> {
        let Some(dir) = self.network_dir.clone() else {
            return Ok(());
        };
        if let Some(handle) = self.in_flight_banlist_save.take() {
            let saved = handle.await.expect("banlist save task panicked");
            if let Err(error) = saved {
                on_log(&crate::logging::Event::PeerCache(
                    crate::logging::PeerCacheWarning::BanListSave(&error),
                ))
                .map_err(RunStop::Stdout)?;
            }
        }
        let bans = self.peer_manager.bans(now_secs).clone();
        self.in_flight_banlist_save = Some(tokio::task::spawn_blocking(move || {
            crate::ban::save(&dir, &bans)
        }));
        let saved = self
            .in_flight_banlist_save
            .as_mut()
            .expect("in-flight banlist save handle was just stored")
            .await
            .expect("banlist save task panicked");
        self.in_flight_banlist_save = None;
        if let Err(error) = saved {
            on_log(&crate::logging::Event::PeerCache(
                crate::logging::PeerCacheWarning::BanListSave(&error),
            ))
            .map_err(RunStop::Stdout)?;
        }
        assert!(self.in_flight_banlist_save.is_none());
        Ok(())
    }

    async fn apply_peer_change(
        &mut self,
        dropped: &[(
            crate::peer_manager::PeerId,
            crate::peer_manager::DisconnectReason,
        )],
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        for &(peer_id, reason) in dropped {
            assert!(self.connected.contains_key(&peer_id));
            self.drop_connected_peer(peer_id, &PeerEnd::Disconnect(reason), on_log)?;
        }
        self.recover_after_peer_drop(on_log).await
    }

    fn add_node(
        &mut self,
        target: PeerTarget,
        mode: crate::peer_control::AddNodeMode,
        v2: Option<bool>,
        now_secs: u64,
    ) -> Result<(), crate::peer_control::AddNodeError> {
        use crate::net::Transport;
        use crate::peer_control::{AddNodeError, AddNodeMode};

        let transport = match (v2, self.transport) {
            (None, transport) => transport,
            (Some(false), _) => Transport::V1Only,
            (Some(true), Transport::V2FallbackV1) => Transport::V2FallbackV1,
            (Some(true), Transport::V1Only) => return Err(AddNodeError::V2Disabled),
        };
        let lifetime = match mode {
            AddNodeMode::Keep => ManualLifetime::Kept,
            AddNodeMode::Once => {
                let is_banned = target
                    .canonical_addr()
                    .is_some_and(|sock| self.peer_manager.bans(now_secs).contains(sock.addr()));
                if is_banned {
                    return Err(AddNodeError::Banned);
                }
                if !self.network_active {
                    return Ok(());
                }
                let selector = crate::peer_control::PeerSelector::Target(target.clone());
                let destination = target.destination();
                let is_dialing = self
                    .pending_dials
                    .values()
                    .any(|pending| pending.destination == destination);
                if is_dialing || self.find_connected(&selector).is_some() {
                    return Ok(());
                }
                ManualLifetime::UntilDisconnect
            }
        };
        if let Some(idx) = self.manual_targets.position(&target) {
            let state = &mut self.manual_targets[idx];
            match (mode, state.lifetime) {
                (AddNodeMode::Keep, ManualLifetime::Kept) => {
                    return Err(AddNodeError::AlreadyAdded);
                }
                (AddNodeMode::Keep, ManualLifetime::UntilDisconnect) => {
                    state.lifetime = ManualLifetime::Kept;
                    state.transport = transport;
                }
                (AddNodeMode::Once, _) => {
                    assert!(!state.is_active());
                    state.activity = ManualTargetActivity::Idle;
                    if let Some(addr) = state.static_addr() {
                        self.peer_manager.resume_manual_dial(addr);
                    }
                }
            }
            return Ok(());
        }
        let addr = target.canonical_addr();
        let state = ManualTargetState::new(target, lifetime, transport);
        if !self.manual_targets.insert(state) {
            return Err(AddNodeError::SlotsFull);
        }
        self.peer_manager.add_manual_peer(addr);
        self.assert_manual_slots_match();
        self.is_single_connect = false;
        Ok(())
    }

    fn remove_node(&mut self, target: &PeerTarget) -> Result<(), crate::peer_control::NotFound> {
        let idx = self
            .manual_targets
            .position(target)
            .filter(|&idx| self.manual_targets[idx].lifetime == ManualLifetime::Kept)
            .ok_or(crate::peer_control::NotFound)?;
        self.is_single_connect = false;
        if self.manual_targets[idx].is_active() {
            self.manual_targets[idx].lifetime = ManualLifetime::UntilDisconnect;
        } else {
            self.remove_manual_target(idx);
        }
        Ok(())
    }

    fn added_nodes(&self) -> Vec<crate::peer_control::AddedNode> {
        self.manual_targets
            .iter()
            .filter(|(_, state)| state.lifetime == ManualLifetime::Kept)
            .map(|(_, state)| {
                let selector = crate::peer_control::PeerSelector::Target(state.target.clone());
                crate::peer_control::AddedNode {
                    target: state.target.clone(),
                    address: self
                        .find_connected(&selector)
                        .map(|peer_id| self.connected[&peer_id].meta.address.clone()),
                }
            })
            .collect()
    }

    fn find_connected(
        &self,
        peer: &crate::peer_control::PeerSelector,
    ) -> Option<crate::peer_manager::PeerId> {
        match peer {
            crate::peer_control::PeerSelector::Id(peer_id) => {
                self.connected.contains_key(peer_id).then_some(*peer_id)
            }
            crate::peer_control::PeerSelector::Target(target) => {
                let destination = target.destination();
                let addr = target.canonical_addr();
                self.connected
                    .iter()
                    .find(|(_, session)| {
                        session.meta.destination == destination
                            || (addr.is_some() && session.meta.address.net_socket_addr() == addr)
                    })
                    .map(|(&peer_id, _)| peer_id)
            }
        }
    }

    async fn init_peer_sync(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        role: crate::peer_manager::PeerRole,
        salt: crate::headerssync::Salt,
        timestamp: i64,
    ) -> Result<PeerSync, RunStop> {
        if role == crate::peer_manager::PeerRole::Inbound {
            if self.tip().work() >= self.work_min {
                return Ok(PeerSync::Synced(
                    crate::net_processing::SyncedState::new_inbound(self.work_min, salt),
                ));
            }
            return Ok(PeerSync::Waiting(crate::net_processing::WaitingState::new(
                salt, timestamp,
            )));
        }
        if self.tip().work() >= self.work_min {
            let state = self.new_syncing_state(salt, timestamp).await?;
            Ok(PeerSync::Syncing(state))
        } else if self.initial_sync_peer.is_none() {
            self.restart_chain_below_work_min().await?;
            let state = self.new_syncing_state(salt, timestamp).await?;
            self.initial_sync_peer = Some(peer_id);
            Ok(PeerSync::Syncing(state))
        } else {
            Ok(PeerSync::Waiting(crate::net_processing::WaitingState::new(
                salt, timestamp,
            )))
        }
    }

    async fn new_syncing_state(
        &self,
        salt: crate::headerssync::Salt,
        timestamp: i64,
    ) -> Result<crate::net_processing::SyncingState, RunStop> {
        self.chain
            .node_new_syncing(self.work_min, salt, timestamp)
            .await
            .map_err(|crate::chain_owner::ChainCallError::Closed| {
                RunStop::Fatal("chain owner closed".to_string())
            })
    }

    async fn waiting_into_syncing(
        &self,
        waiting: crate::net_processing::WaitingState,
    ) -> Result<crate::net_processing::SyncingState, RunStop> {
        self.chain
            .node_waiting_into_syncing(waiting, self.work_min)
            .await
            .map_err(|crate::chain_owner::ChainCallError::Closed| {
                RunStop::Fatal("chain owner closed".to_string())
            })
    }

    async fn restart_chain_below_work_min(&mut self) -> Result<(), RunStop> {
        assert!(self.in_flight_connect.is_none());
        match self.chain.restart_if_below(self.work_min).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(RunStop::Storage(format!("storage: {error}"))),
            Err(crate::chain_owner::ChainCallError::Closed) => {
                return Err(RunStop::Fatal("chain owner closed".to_string()));
            }
        }
        self.synced_connected_height = self.connected_height();
        self.compact_blocks.clear();
        self.window_positions.clear();
        assert!(self.tip().work() >= self.work_min || self.tip().height() == 0);
        Ok(())
    }

    fn deferred_message_count(&self, peer_id: crate::peer_manager::PeerId) -> usize {
        self.deferred_chain_work
            .iter()
            .filter(|item| {
                matches!(
                    item,
                    DeferredChainWork::PeerMessage {
                        peer_id: item_peer,
                        ..
                    } if *item_peer == peer_id
                )
            })
            .count()
    }

    fn has_deferred_message(&self, peer_id: crate::peer_manager::PeerId) -> bool {
        self.deferred_message_count(peer_id) > 0
    }

    fn has_deferred_locator_tick(&self, peer_id: crate::peer_manager::PeerId) -> bool {
        self.deferred_chain_work.iter().any(|item| {
            matches!(
                item,
                DeferredChainWork::PeerLocatorTick { peer_id: item_peer } if *item_peer == peer_id
            )
        })
    }

    fn enqueue_deferred_locator_tick(&mut self, peer_id: crate::peer_manager::PeerId) {
        if self.has_deferred_locator_tick(peer_id) {
            return;
        }
        assert!(self.deferred_chain_work.len() < DEFERRED_CHAIN_WORK_MAX);
        self.deferred_chain_work
            .push_back(DeferredChainWork::PeerLocatorTick { peer_id });
    }

    async fn finish_single_in_flight_connect(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let Some(rx) = self.in_flight_connect.take() else {
            return Ok(());
        };
        let result = rx.await;
        self.handle_connect_outcome(result, on_log).await
    }

    async fn finish_compaction(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        while self.compaction.is_running {
            let state = self.compaction.next_state().await;
            self.handle_compaction_state(state, on_log).await?;
        }
        Ok(())
    }

    async fn handle_compaction_state(
        &mut self,
        state: Option<crate::chain_owner::CompactionState>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        match state {
            Some(crate::chain_owner::CompactionState::Running) => {
                self.compaction.is_running = true;
                Ok(())
            }
            Some(crate::chain_owner::CompactionState::Idle) => {
                let was_running = std::mem::replace(&mut self.compaction.is_running, false);
                if was_running && self.in_flight_connect.is_none() {
                    self.maybe_log_initial_sync(on_log)?;
                    self.resume_chain_work(false, on_log).await?;
                }
                Ok(())
            }
            Some(crate::chain_owner::CompactionState::Failed(error)) => {
                Err(self.storage_stop(error))
            }
            None => Err(chain_closed_stop()),
        }
    }

    fn is_chain_busy(&self) -> bool {
        self.in_flight_connect.is_some() || self.compaction.is_running
    }

    fn next_ready_chain_work(&mut self) -> Option<DeferredChainWork> {
        let index = self.deferred_chain_work.iter().position(|item| {
            !self.compaction.is_running || matches!(item, DeferredChainWork::PeerLocatorTick { .. })
        })?;
        self.deferred_chain_work.remove(index)
    }

    async fn drain_deferred_chain_work(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        assert!(self.in_flight_connect.is_none());
        assert!(!self.draining_deferred_chain_work);
        self.draining_deferred_chain_work = true;
        let result = async {
            while let Some(item) = self.next_ready_chain_work() {
                match item {
                    DeferredChainWork::PeerMessage {
                        peer_id,
                        message,
                        permit,
                    } => {
                        if self.connected.contains_key(&peer_id) {
                            self.handle_deferred_peer_message(peer_id, message, permit, on_log)
                                .await?;
                        }
                    }
                    DeferredChainWork::PeerLocatorTick { peer_id } => {
                        if self.connected.contains_key(&peer_id) {
                            self.tick_peer(peer_id, on_log).await?;
                        }
                    }
                }
            }
            Ok(())
        }
        .await;
        self.draining_deferred_chain_work = false;
        if result.is_ok() && !self.compaction.is_running {
            assert!(self.deferred_chain_work.is_empty());
        }
        result
    }

    async fn start_connect_batch(
        &mut self,
        batch: crate::block_download::PendingConnectBatch,
    ) -> Result<(), RunStop> {
        assert!(self.in_flight_connect.is_none());
        let rx = self
            .chain
            .start_node_connect_blocks(batch.first, batch.rest)
            .await
            .map_err(|crate::chain_owner::ChainCallError::Closed| {
                RunStop::Fatal(crate::net::RunError::ChainClosed.to_string())
            })?;
        self.in_flight_connect = Some(rx);
        Ok(())
    }

    async fn handle_decode_outcome(
        &mut self,
        decoded: Result<
            crate::block_decode_pool::DecodeOutcome,
            crate::block_decode_pool::DecodePanicked,
        >,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let outcome = decoded.map_err(|crate::block_decode_pool::DecodePanicked| {
            RunStop::Fatal("block decode worker panicked".to_string())
        })?;
        match outcome.result {
            Ok(checked) => {
                let buffered = self.downloader.buffer_checked_block(
                    outcome.peer_id,
                    checked,
                    self.synced_connected_height,
                );
                match buffered {
                    crate::block_download::BufferCheckedOutcome::Stale => {}
                    crate::block_download::BufferCheckedOutcome::Buffered => {
                        if self.pending_schedule
                            && self.schedule_block_downloads(None, on_log).await?
                        {
                            self.recover_after_peer_drop(on_log).await?;
                        }
                    }
                    crate::block_download::BufferCheckedOutcome::ShedForBufferCap => {
                        if self.schedule_block_downloads(None, on_log).await? {
                            self.recover_after_peer_drop(on_log).await?;
                        }
                    }
                    crate::block_download::BufferCheckedOutcome::ReadyToConnect(batch) => {
                        self.start_connect_batch(batch).await?;
                    }
                }
            }
            Err(peer_error) => {
                let matched = self.downloader.fail_validation(
                    outcome.peer_id,
                    outcome.position,
                    self.synced_connected_height,
                );
                if matched {
                    let run_error = crate::net::RunError::from(peer_error);
                    if let Some(session) = self.connected.remove(&outcome.peer_id) {
                        self.handle_detached_run_error(
                            outcome.peer_id,
                            session.meta,
                            run_error,
                            on_log,
                        )?;
                        self.recover_after_peer_drop(on_log).await?;
                    } else if self.schedule_block_downloads(None, on_log).await? {
                        self.recover_after_peer_drop(on_log).await?;
                    }
                }
            }
        }
        self.refresh_metrics(tokio::time::Instant::now().into_std());
        self.assert_sync_invariants();
        Ok(())
    }

    async fn handle_connect_outcome(
        &mut self,
        result: Result<
            crate::chain_owner::NodeConnectBlocksOutcome,
            tokio::sync::oneshot::error::RecvError,
        >,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let outcome =
            result.map_err(|_| RunStop::Fatal(crate::net::RunError::ChainClosed.to_string()))?;
        let now_tokio = tokio::time::Instant::now();
        let peer_manager_secs = self.now_secs(now_tokio);
        let fallback_address = crate::net::RemoteAddr::Socket(crate::net::NetSocketAddr::new(
            crate::net::NetAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            0,
        ));
        let mut dropped_culprit = false;
        self.compaction.observe_start();
        match outcome {
            crate::chain_owner::NodeConnectBlocksOutcome::Connected {
                first,
                rest,
                connected_height,
                tip_height,
                unconnected,
            } => {
                let has_deferred = !self.deferred_chain_work.is_empty();
                let (batch, next_batch) = if has_deferred {
                    let batch = self.downloader.finish_connect_success_paused(
                        first,
                        rest,
                        connected_height,
                        tip_height,
                        unconnected,
                    );
                    (batch, None)
                } else {
                    self.downloader.finish_connect_success(
                        first,
                        rest,
                        connected_height,
                        tip_height,
                        unconnected,
                    )
                };
                self.synced_connected_height = connected_height;
                self.compact_blocks.prune_connected(connected_height);
                self.prune_window_positions_through(connected_height);
                self.record_connected_batch(
                    batch,
                    &fallback_address,
                    now_tokio,
                    peer_manager_secs,
                    on_log,
                )?;
                self.maybe_log_initial_sync(on_log)?;
                if let Some(next_batch) = next_batch {
                    self.start_connect_batch(next_batch).await?;
                }
            }
            crate::chain_owner::NodeConnectBlocksOutcome::OldestInvalid { error, unconnected } => {
                let culprit = self
                    .downloader
                    .finish_connect_oldest_invalid(self.synced_connected_height, unconnected);
                let run_error = crate::net::RunError::from(
                    crate::net_processing::PeerError::BlockConnect(error),
                );
                if let Some(session) = self.connected.remove(&culprit) {
                    self.handle_detached_run_error(culprit, session.meta, run_error, on_log)?;
                    dropped_culprit = true;
                }
            }
            crate::chain_owner::NodeConnectBlocksOutcome::BufferedInvalid {
                first,
                rest,
                error,
                connected_height,
                tip_height,
                unconnected_tail,
            } => {
                let (prefix, culprit) = self.downloader.finish_connect_buffered_invalid(
                    first,
                    rest,
                    connected_height,
                    tip_height,
                    unconnected_tail,
                );
                self.synced_connected_height = connected_height;
                self.compact_blocks.prune_connected(connected_height);
                self.prune_window_positions_through(connected_height);
                self.record_connected_batch(
                    prefix,
                    &fallback_address,
                    now_tokio,
                    peer_manager_secs,
                    on_log,
                )?;
                self.maybe_log_initial_sync(on_log)?;
                let run_error = crate::net::RunError::from(
                    crate::net_processing::PeerError::BlockConnect(error),
                );
                if self.connected.contains_key(&culprit) {
                    self.record_run_misbehavior(culprit, &run_error);
                    let end = PeerEnd::Run(run_error);
                    self.drop_connected_peer(culprit, &end, on_log)?;
                    dropped_culprit = true;
                }
            }
            crate::chain_owner::NodeConnectBlocksOutcome::Storage {
                error,
                connected_height,
            } => {
                self.downloader
                    .finish_connect_storage_error(self.synced_connected_height, connected_height);
                self.compact_blocks.clear();
                self.synced_connected_height = connected_height;
                return Err(self.storage_stop(error));
            }
        }
        self.resume_chain_work(dropped_culprit, on_log).await
    }

    async fn resume_chain_work(
        &mut self,
        dropped_culprit: bool,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        if !self.deferred_chain_work.is_empty() {
            self.refresh_metrics(tokio::time::Instant::now().into_std());
            self.drain_deferred_chain_work(on_log).await?;
        }
        if self.downloader.is_connect_paused()
            && self.deferred_chain_work.is_empty()
            && let Some(next_batch) = self
                .downloader
                .resume_connect_batch(self.synced_connected_height)
        {
            self.start_connect_batch(next_batch).await?;
        }
        if dropped_culprit || self.schedule_block_downloads(None, on_log).await? {
            self.recover_after_peer_drop(on_log).await?;
        }
        self.refresh_metrics(tokio::time::Instant::now().into_std());
        self.assert_sync_invariants();
        Ok(())
    }

    #[cfg(test)]
    async fn handle_peer_message(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        message: crate::transport::Message,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        self.ensure_decode_pool().map_err(RunStop::Fatal)?;
        self.handle_peer_message_with_permit(peer_id, message, None, on_log)
            .await?;
        if self.decode_pause_gate.is_none() {
            while self
                .decode_pool
                .as_ref()
                .is_some_and(|pool| pool.in_flight_jobs() > 0)
                || self.is_chain_busy()
            {
                if let Some(rx) = self.in_flight_connect.take() {
                    let outcome = rx.await;
                    self.handle_connect_outcome(outcome, on_log).await?;
                    continue;
                }
                if self.compaction.is_running {
                    self.finish_compaction(on_log).await?;
                    continue;
                }
                let pool = self.decode_pool.as_mut().expect("pool has in-flight jobs");
                let outcome = pool.next_outcome().await;
                self.handle_decode_outcome(outcome, on_log).await?;
            }
        }
        Ok(())
    }

    async fn handle_peer_message_with_permit(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        message: crate::transport::Message,
        permit: Option<crate::net::ReceivePermit>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        if let Some(format) = crate::addr_relay::AddrFormat::from_msg_type(message.msg_type()) {
            let before = self.peer_manager.peer(peer_id);
            let now_tokio = tokio::time::Instant::now();
            let mut actions = Vec::new();
            self.peer_manager.handle(
                crate::peer_manager::PeerEvent::AddrMessage {
                    peer: peer_id,
                    format,
                    payload: message.payload(),
                    now_secs: self.now_secs(now_tokio),
                },
                &mut self.rng,
                &mut actions,
            );
            if let (Some(before), Some(after)) = (before, self.peer_manager.peer(peer_id)) {
                let accepted = after.addr_accepted().saturating_sub(before.addr_accepted());
                let rate_limited = after
                    .addr_rate_limited()
                    .saturating_sub(before.addr_rate_limited());
                self.metrics.addresses_counts(accepted, rate_limited);
            }
            self.update_rpc_stats(peer_id, now_tokio.into_std());
            self.execute_peer_actions(actions, on_log)?;
            if !self.connected.contains_key(&peer_id) {
                self.recover_after_peer_drop(on_log).await?;
            }
            return Ok(());
        }
        if message.msg_type() == crate::protocol::GETADDR {
            let now_tokio = tokio::time::Instant::now();
            let now_secs = self.now_secs(now_tokio);
            let reply = self
                .peer_manager
                .on_getaddr(peer_id, now_secs, &mut self.rng);
            self.update_rpc_stats(peer_id, now_tokio.into_std());
            if let Some(reply) = reply
                && let Err(error) =
                    self.send_to_peer(peer_id, crate::net_processing::PeerOutbound::Addr(reply))
            {
                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                return self.recover_after_peer_drop(on_log).await;
            }
            return Ok(());
        }

        if message.msg_type() == crate::protocol::SENDHEADERS {
            let now_tokio = tokio::time::Instant::now();
            self.update_rpc_stats(peer_id, now_tokio.into_std());
            if let Some(session) = self.connected.get_mut(&peer_id) {
                session.meta.prefers_headers = true;
            }
            return Ok(());
        }

        if message.msg_type() == crate::protocol::GETHEADERS {
            let now_tokio = tokio::time::Instant::now();
            self.update_rpc_stats(peer_id, now_tokio.into_std());
            let mut input = message.payload();
            let Ok(request) = crate::protocol::GetHeaders::decode(&mut input) else {
                return Ok(());
            };
            let mut headers = self
                .chain
                .headers_for_locator(
                    request.locator().to_vec(),
                    request.hash_stop(),
                    crate::protocol::HEADERS_COUNT_MAX,
                )
                .await
                .map_err(|_| chain_closed_stop())?;
            let is_utreexo_peer = self
                .connected
                .get(&peer_id)
                .is_some_and(|session| session.meta.is_utreexo_peer);
            if is_utreexo_peer
                && !headers.is_empty()
                && self.p2p_listener.is_some()
                && let Some(bridge) = &self.utreexo_bridge
                && bridge.snapshot().status == crate::utreexo_bridge::UtreexoBridgeStatus::Running
                && let Some(reader) = bridge.proof_reader()
            {
                match reader.committed_tip() {
                    Some((committed_height, committed_hash)) if committed_height > 0 => {
                        let committed_active = self
                            .chain
                            .active_block_height(committed_hash)
                            .await
                            .map_err(|_| chain_closed_stop())?;
                        if committed_active != Some(committed_height) {
                            headers.clear();
                        } else {
                            let first_height = self
                                .chain
                                .active_block_height(headers[0].hash())
                                .await
                                .map_err(|_| chain_closed_stop())?;
                            match first_height {
                                Some(first_h) if committed_height >= first_h && first_h > 0 => {
                                    let max_len =
                                        usize::try_from(u64::from(committed_height - first_h) + 1)
                                            .unwrap_or(usize::MAX);
                                    if headers.len() >= max_len {
                                        headers.truncate(max_len);
                                        if headers.last().map(crate::block::BlockHeader::hash)
                                            != Some(committed_hash)
                                        {
                                            headers.clear();
                                        }
                                    }
                                }
                                _ => headers.clear(),
                            }
                        }
                    }
                    _ => headers.clear(),
                }
            }
            if !self.connected.contains_key(&peer_id) {
                return Ok(());
            }
            if let Some(last_hash) = headers.last().map(crate::block::BlockHeader::hash)
                && let Some(announced) = self.current_announced_bridge_tip()
                && last_hash == announced.hash
                && let Some(session) = self.connected.get_mut(&peer_id)
                && session.meta.role == crate::peer_manager::PeerRole::Inbound
            {
                session.meta.last_announced_block = Some(announced);
            }
            if let Err(error) = self.send_to_peer(
                peer_id,
                crate::net_processing::PeerOutbound::Headers(crate::protocol::Headers::new(
                    headers,
                )),
            ) {
                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                return self.recover_after_peer_drop(on_log).await;
            }
            return Ok(());
        }

        if message.msg_type() == crate::protocol::GETUPROOF {
            return self
                .handle_getuproof(peer_id, message.payload(), on_log)
                .await;
        }

        if message.msg_type() == crate::protocol::GETBSPENT {
            return self
                .handle_getbspent(peer_id, message.payload(), on_log)
                .await;
        }

        if message.msg_type() == crate::protocol::BSPENT {
            return self.handle_bspent(peer_id, message.payload(), on_log).await;
        }

        if message.msg_type() == crate::protocol::GETCFILTERS {
            return self
                .handle_getcfilters(peer_id, message.payload(), on_log)
                .await;
        }

        if message.msg_type() == crate::protocol::GETCFHEADERS {
            return self
                .handle_getcfheaders(peer_id, message.payload(), on_log)
                .await;
        }

        if message.msg_type() == crate::protocol::GETCFCHECKPT {
            return self
                .handle_getcfcheckpt(peer_id, message.payload(), on_log)
                .await;
        }

        if self.relay.has_peer(peer_id) {
            if let Err(error) = self.receive_relay_part(peer_id, &message) {
                self.record_run_misbehavior(peer_id, &error);
                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                return self.recover_after_peer_drop(on_log).await;
            }
            if message.msg_type() == crate::protocol::TX {
                self.update_rpc_stats(peer_id, tokio::time::Instant::now().into_std());
                if let Some(transaction) = crate::tx_relay::decode_transaction(message.payload())
                    && let Some(received) =
                        self.relay.receive_transaction(peer_id, transaction, permit)
                {
                    let size = received.transaction.size_with_witness();
                    if size <= crate::p2p_bounds::COMPACT_BLOCK_RECENT_TXS_BYTES_MAX {
                        let mut raw = Vec::with_capacity(size);
                        crate::serialize::Encode::encode(&received.transaction, &mut raw);
                        assert_eq!(raw.len(), size);
                        self.compact_blocks.record_recent_tx(received.wtxid(), raw);
                    }
                }
                return Ok(());
            }
        }

        if message.msg_type() == crate::protocol::GETDATA {
            let now_tokio = tokio::time::Instant::now();
            self.update_rpc_stats(peer_id, now_tokio.into_std());
            let mut input = message.payload();
            let items = match crate::protocol::decode_getdata_items(&mut input) {
                Ok(items) => items,
                Err(error) => {
                    let run_error =
                        crate::net::RunError::from(crate::net_processing::PeerError::Inv(error));
                    self.record_run_misbehavior(peer_id, &run_error);
                    self.drop_connected_peer(peer_id, &PeerEnd::Run(run_error), on_log)?;
                    return self.recover_after_peer_drop(on_log).await;
                }
            };
            let has_tx_relay = self.relay.has_peer(peer_id);
            let mut block_requests = Vec::with_capacity(GETDATA_BLOCKS_PER_MESSAGE_MAX);
            let mut not_found = Vec::new();
            for item in items {
                if let Some(request) = BlockRequest::from_inv_item(item) {
                    if block_requests.len() < GETDATA_BLOCKS_PER_MESSAGE_MAX {
                        block_requests.push(request);
                    } else {
                        not_found.push(item);
                    }
                } else if !item.is_tx() || !has_tx_relay {
                    not_found.push(item);
                }
            }
            assert!(block_requests.len() <= GETDATA_BLOCKS_PER_MESSAGE_MAX);
            for request in block_requests {
                let plan = match self
                    .chain
                    .block_read_plan(request.hash)
                    .await
                    .map_err(|_| chain_closed_stop())?
                {
                    Ok(plan) => plan,
                    Err(
                        crate::chain::ReadStoredBlockError::NotFound
                        | crate::chain::ReadStoredBlockError::NoDatadir
                        | crate::chain::ReadStoredBlockError::NotStored
                        | crate::chain::ReadStoredBlockError::Pruned
                        | crate::chain::ReadStoredBlockError::ReadFailed,
                    ) => {
                        if !self.connected.contains_key(&peer_id) {
                            return Ok(());
                        }
                        not_found.push(request.inv_item());
                        continue;
                    }
                };
                if !self.connected.contains_key(&peer_id) {
                    return Ok(());
                }
                let kind = request.kind;
                let read =
                    tokio::task::spawn_blocking(move || read_block_outbound_for_peer(plan, kind))
                        .await
                        .expect("block read task panicked");
                if !self.connected.contains_key(&peer_id) {
                    return Ok(());
                }
                let Some(outbound) = read else {
                    not_found.push(request.inv_item());
                    continue;
                };
                if let Err(error) = self.send_to_peer(peer_id, outbound) {
                    self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                    return self.recover_after_peer_drop(on_log).await;
                }
            }
            assert!(not_found.len() <= crate::protocol::INV_COUNT_MAX);
            if !not_found.is_empty()
                && self.connected.contains_key(&peer_id)
                && let Err(error) = self.send_to_peer(
                    peer_id,
                    crate::net_processing::PeerOutbound::NotFound(crate::protocol::NotFound::new(
                        not_found,
                    )),
                )
            {
                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                return self.recover_after_peer_drop(on_log).await;
            }
            return Ok(());
        }

        if message.msg_type() == crate::protocol::GETBLOCKTXN {
            let now_tokio = tokio::time::Instant::now();
            self.update_rpc_stats(peer_id, now_tokio.into_std());
            let request = match crate::protocol::GetBlockTxn::from_bytes(message.payload()) {
                Ok(request) => request,
                Err(error) => {
                    let run_error = crate::net::RunError::from(
                        crate::net_processing::PeerError::GetBlockTxn(error),
                    );
                    self.record_run_misbehavior(peer_id, &run_error);
                    self.drop_connected_peer(peer_id, &PeerEnd::Run(run_error), on_log)?;
                    return self.recover_after_peer_drop(on_log).await;
                }
            };
            let plan = match self
                .chain
                .block_read_plan(request.block_hash())
                .await
                .map_err(|_| chain_closed_stop())?
            {
                Ok(plan) => plan,
                Err(
                    crate::chain::ReadStoredBlockError::NotFound
                    | crate::chain::ReadStoredBlockError::NoDatadir
                    | crate::chain::ReadStoredBlockError::NotStored
                    | crate::chain::ReadStoredBlockError::Pruned
                    | crate::chain::ReadStoredBlockError::ReadFailed,
                ) => {
                    return Ok(());
                }
            };
            if !self.connected.contains_key(&peer_id) {
                return Ok(());
            }
            let reply =
                tokio::task::spawn_blocking(move || read_block_txn_for_peer(plan, &request))
                    .await
                    .expect("blocktxn read task panicked");
            if !self.connected.contains_key(&peer_id) {
                return Ok(());
            }
            match reply {
                BlockTxnReadOutcome::Ready(block_txn) => {
                    if let Err(error) = self.send_to_peer(
                        peer_id,
                        crate::net_processing::PeerOutbound::BlockTxn(block_txn),
                    ) {
                        self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                        return self.recover_after_peer_drop(on_log).await;
                    }
                }
                BlockTxnReadOutcome::Unavailable => {}
                BlockTxnReadOutcome::InvalidIndex => {
                    let run_error =
                        crate::net::RunError::from(crate::net_processing::PeerError::GetBlockTxn(
                            crate::protocol::GetBlockTxnError::InvalidDiffIndex,
                        ));
                    self.record_run_misbehavior(peer_id, &run_error);
                    self.drop_connected_peer(peer_id, &PeerEnd::Run(run_error), on_log)?;
                    return self.recover_after_peer_drop(on_log).await;
                }
            }
            return Ok(());
        }

        let msg_type = message.msg_type();
        let Some(ConnectedSession { meta, sync }) = self.connected.remove(&peer_id) else {
            return Ok(());
        };
        let address = meta.address.clone();
        let now_tokio = tokio::time::Instant::now();
        let now = now_tokio.into_std();
        let clock_secs = crate::net::clock();
        let peer_manager_secs = self.now_secs(now_tokio);
        let tip_before = self.tip();
        let mut reorg: Option<Reorg> = None;

        enum LocalMessageStep {
            Done(Result<(PeerSync, PeerMessageOutcome), crate::net::RunError>),
            NeedsChain(PeerSync, crate::transport::Message),
        }

        use crate::net_processing::LocalReceive;
        let local_step = if msg_type == crate::protocol::INV
            && self.is_chain_busy()
            && self.has_deferred_message(peer_id)
        {
            let mut input = message.payload();
            match crate::protocol::Inv::decode(&mut input) {
                Ok(inv) if inv.has_block() => LocalMessageStep::NeedsChain(sync, message),
                Ok(_) => {
                    let outcome = match &sync {
                        PeerSync::Syncing(_) => PeerMessageOutcome::SyncProgress(None),
                        PeerSync::Waiting(_) | PeerSync::Synced(_) => PeerMessageOutcome::None,
                    };
                    LocalMessageStep::Done(Ok((sync, outcome)))
                }
                Err(error) => LocalMessageStep::Done(Err(crate::net::RunError::from(
                    crate::net_processing::PeerError::Inv(error),
                ))),
            }
        } else {
            match sync {
                PeerSync::Waiting(state) => match state.receive_local(&message, now) {
                    Ok(LocalReceive::NoReply(next)) => LocalMessageStep::Done(Ok((
                        PeerSync::Waiting(next),
                        PeerMessageOutcome::None,
                    ))),
                    Ok(LocalReceive::Pong(next, nonce)) => LocalMessageStep::Done(Ok((
                        PeerSync::Waiting(next),
                        PeerMessageOutcome::Pong(nonce),
                    ))),
                    Ok(LocalReceive::NeedsChain(state)) => {
                        LocalMessageStep::NeedsChain(PeerSync::Waiting(state), message)
                    }
                    Err(error) => LocalMessageStep::Done(Err(crate::net::RunError::from(error))),
                },
                PeerSync::Syncing(state) => match state.receive_local(&message, now) {
                    Ok(LocalReceive::NoReply(next)) => LocalMessageStep::Done(Ok((
                        PeerSync::Syncing(next),
                        PeerMessageOutcome::SyncProgress(None),
                    ))),
                    Ok(LocalReceive::Pong(next, nonce)) => LocalMessageStep::Done(Ok((
                        PeerSync::Syncing(next),
                        PeerMessageOutcome::Pong(nonce),
                    ))),
                    Ok(LocalReceive::NeedsChain(state)) => {
                        LocalMessageStep::NeedsChain(PeerSync::Syncing(state), message)
                    }
                    Err(error) => LocalMessageStep::Done(Err(crate::net::RunError::from(error))),
                },
                PeerSync::Synced(mut state) => {
                    if msg_type == crate::protocol::BLOCK {
                        LocalMessageStep::Done(
                            match state.receive_block_header(&message, now, |hash| {
                                self.compact_blocks.remove_block(peer_id, hash).is_some()
                            }) {
                                Ok(None) => Ok((PeerSync::Synced(state), PeerMessageOutcome::None)),
                                Ok(Some((header, rest))) => {
                                    if let Some(swiftsync) = self.swiftsync.as_mut()
                                        && swiftsync
                                            .downloader
                                            .peer_has_in_flight_block(peer_id, header.hash())
                                    {
                                        swiftsync.downloader.receive_block(
                                            peer_id,
                                            header.hash(),
                                            message.payload().to_vec(),
                                        );
                                        Ok((
                                            PeerSync::Synced(state),
                                            PeerMessageOutcome::SwiftSyncUpdated,
                                        ))
                                    } else {
                                        let rest_offset = message.payload().len() - rest.len();
                                        match self.downloader.match_block_local(
                                            peer_id,
                                            header,
                                            self.synced_connected_height,
                                        ) {
                                            None => {
                                                let bg_match = self
                                                    .bg_in_flight
                                                    .filter(|in_flight| {
                                                        in_flight.peer == peer_id
                                                            && in_flight.position.hash()
                                                                == header.hash()
                                                    })
                                                    .map(|in_flight| in_flight.position);
                                                if let Some(pos) = bg_match {
                                                    self.bg_in_flight = None;
                                                    if let Some(checked) =
                                                        crate::block::CheckedBlock::decode_raw(
                                                            pos,
                                                            message.payload(),
                                                        )
                                                    {
                                                        Ok((
                                                            PeerSync::Synced(state),
                                                            PeerMessageOutcome::BackgroundBlock(
                                                                Box::new(checked),
                                                            ),
                                                        ))
                                                    } else {
                                                        Err(crate::net::RunError::from(
                                                            crate::net_processing::PeerError::Block(
                                                                crate::serialize::Error::UnexpectedEnd,
                                                            ),
                                                        ))
                                                    }
                                                } else {
                                                    Ok((
                                                        PeerSync::Synced(state),
                                                        PeerMessageOutcome::None,
                                                    ))
                                                }
                                            }
                                            Some(matched) => {
                                                let position = matched.position();
                                                let job_bytes = message.payload().len();
                                                let is_oldest = position.height().get()
                                                    == self.synced_connected_height + 1;
                                                let pool = self
                                                    .decode_pool
                                                    .as_mut()
                                                    .expect("node has active decode pool");
                                                let job = crate::block_decode_pool::DecodeJob {
                                                    peer_id,
                                                    matched,
                                                    message,
                                                    rest_offset,
                                                    bytes: job_bytes,
                                                    priority: is_oldest,
                                                };
                                                match pool.try_submit(job) {
                                                    Ok(()) => {
                                                        self.downloader.begin_validation(
                                                            peer_id,
                                                            position,
                                                            now,
                                                            self.synced_connected_height,
                                                        );
                                                    }
                                                    Err(
                                                        crate::block_decode_pool::DecodeQueueFull,
                                                    ) => {
                                                        self.downloader.shed_in_flight(
                                                            peer_id,
                                                            position,
                                                            now,
                                                            self.synced_connected_height,
                                                        );
                                                    }
                                                }

                                                Ok((
                                                    PeerSync::Synced(state),
                                                    PeerMessageOutcome::BlockQueued,
                                                ))
                                            }
                                        }
                                    }
                                }
                                Err(error) => Err(crate::net::RunError::from(error)),
                            },
                        )
                    } else if msg_type == crate::protocol::CMPCTBLOCK {
                        let outcome = self
                            .handle_compact_block_message(peer_id, &mut state, &message, now)
                            .await;
                        LocalMessageStep::Done(
                            outcome.map(|outcome| (PeerSync::Synced(state), outcome)),
                        )
                    } else if msg_type == crate::protocol::BLOCKTXN {
                        let outcome =
                            self.handle_block_txn_message(peer_id, &mut state, &message, now);
                        LocalMessageStep::Done(
                            outcome.map(|outcome| (PeerSync::Synced(state), outcome)),
                        )
                    } else if msg_type == crate::protocol::NOTFOUND {
                        let outcome = self.handle_compact_not_found(peer_id, &mut state, &message);
                        LocalMessageStep::Done(
                            outcome.map(|outcome| (PeerSync::Synced(state), outcome)),
                        )
                    } else {
                        match state.receive_local_non_block(&message, now) {
                            Ok(LocalReceive::NoReply(next)) => LocalMessageStep::Done(Ok((
                                PeerSync::Synced(next),
                                PeerMessageOutcome::None,
                            ))),
                            Ok(LocalReceive::Pong(next, nonce)) => LocalMessageStep::Done(Ok((
                                PeerSync::Synced(next),
                                PeerMessageOutcome::Pong(nonce),
                            ))),
                            Ok(LocalReceive::NeedsChain(state)) => {
                                LocalMessageStep::NeedsChain(PeerSync::Synced(state), message)
                            }
                            Err(error) => {
                                LocalMessageStep::Done(Err(crate::net::RunError::from(error)))
                            }
                        }
                    }
                }
            }
        };

        let result: Result<(PeerSync, PeerMessageOutcome), crate::net::RunError> = match local_step
        {
            LocalMessageStep::Done(done) => done,
            LocalMessageStep::NeedsChain(sync, message) => {
                if self.is_chain_busy() {
                    let at_cap = self.deferred_message_count(peer_id) >= DEFERRED_PEER_MESSAGES_MAX
                        || self.deferred_chain_work.len() >= DEFERRED_CHAIN_WORK_MAX;
                    self.connected
                        .insert(peer_id, ConnectedSession { meta, sync });
                    if at_cap {
                        self.finish_single_in_flight_connect(on_log).await?;
                        self.finish_compaction(on_log).await?;
                        if !self.connected.contains_key(&peer_id) {
                            return Ok(());
                        }
                        if !self.is_chain_busy() {
                            return self
                                .handle_deferred_peer_message(peer_id, message, permit, on_log)
                                .await;
                        }
                    }
                    assert!(self.deferred_chain_work.len() < DEFERRED_CHAIN_WORK_MAX);
                    self.update_rpc_stats(peer_id, tokio::time::Instant::now().into_std());
                    self.deferred_chain_work
                        .push_back(DeferredChainWork::PeerMessage {
                            peer_id,
                            message,
                            permit,
                        });
                    self.assert_sync_invariants();
                    return Ok(());
                } else {
                    self.execute_chain_peer_message(sync, message, clock_secs, now, &mut reorg)
                        .await
                }
            }
        };

        drop(permit);
        self.finish_peer_message_outcome(
            peer_id,
            meta,
            address,
            now_tokio,
            now,
            peer_manager_secs,
            tip_before,
            reorg,
            result,
            on_log,
        )
        .await
    }

    async fn handle_deferred_peer_message(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        message: crate::transport::Message,
        permit: Option<crate::net::ReceivePermit>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        assert!(self.in_flight_connect.is_none());
        let Some(ConnectedSession { meta, sync }) = self.connected.remove(&peer_id) else {
            return Ok(());
        };
        let address = meta.address.clone();
        let now_tokio = tokio::time::Instant::now();
        let now = now_tokio.into_std();
        let clock_secs = crate::net::clock();
        let peer_manager_secs = self.now_secs(now_tokio);
        let tip_before = self.tip();
        let mut reorg: Option<Reorg> = None;

        let result = self
            .execute_chain_peer_message(sync, message, clock_secs, now, &mut reorg)
            .await;
        drop(permit);

        self.finish_peer_message_outcome(
            peer_id,
            meta,
            address,
            now_tokio,
            now,
            peer_manager_secs,
            tip_before,
            reorg,
            result,
            on_log,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared peer message completion handles reorgs, logs, metrics, ticks, and scheduling"
    )]
    async fn finish_peer_message_outcome(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        mut meta: SessionMeta,
        address: crate::net::RemoteAddr,
        now_tokio: tokio::time::Instant,
        now: std::time::Instant,
        peer_manager_secs: u64,
        tip_before: crate::chain::Tip,
        reorg: Option<Reorg>,
        result: Result<(PeerSync, PeerMessageOutcome), crate::net::RunError>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        if let Some(reorg) = reorg {
            self.rewind_peers_to(reorg.fork_height);
            if let Err(stop) = self.record_reorg(Some(address.as_ref()), reorg, tip_before, on_log)
            {
                meta.handle.abort();
                return Err(stop);
            }
        }

        match result {
            Ok((next_sync, outcome)) => {
                let sync_progress_to_log = match &outcome {
                    PeerMessageOutcome::SyncProgress(Some(progress))
                        if meta.sync_throttle.should_emit(*progress, now_tokio) =>
                    {
                        Some(*progress)
                    }
                    _ => None,
                };
                self.connected.insert(
                    peer_id,
                    ConnectedSession {
                        meta,
                        sync: next_sync,
                    },
                );
                self.refresh_metrics(now);
                self.update_rpc_stats(peer_id, now);

                if let Some(progress) = sync_progress_to_log {
                    on_log(&crate::logging::Event::Sync {
                        peer: address.as_ref(),
                        progress,
                    })
                    .map_err(RunStop::Stdout)?;
                }

                let chain_tip_changed = self.tip() != tip_before;
                if chain_tip_changed {
                    let mut actions = Vec::new();
                    self.peer_manager.handle(
                        crate::peer_manager::PeerEvent::NewBlock {
                            peer: peer_id,
                            now_secs: peer_manager_secs,
                        },
                        &mut self.rng,
                        &mut actions,
                    );
                    assert!(actions.is_empty());
                    self.rpc_stale_tip.set(self.peer_manager.is_stale_tip());
                }
                let mut tip_advanced = chain_tip_changed;
                let mut should_schedule = tip_advanced;
                let mut any_dropped = false;
                let skip_peer_tick = matches!(
                    outcome,
                    PeerMessageOutcome::BlockQueued
                        | PeerMessageOutcome::SwiftSyncUpdated
                        | PeerMessageOutcome::CompactBlockReady(_)
                        | PeerMessageOutcome::GetBlockTxn(_)
                        | PeerMessageOutcome::FallbackGetData(_)
                );
                match outcome {
                    PeerMessageOutcome::None | PeerMessageOutcome::SyncProgress(_) => {}
                    PeerMessageOutcome::BlockQueued | PeerMessageOutcome::SwiftSyncUpdated => {
                        should_schedule = true;
                    }
                    PeerMessageOutcome::BackgroundBlock(checked) => {
                        match self.chain.connect_background_block(*checked).await {
                            Ok(Ok(
                                crate::chain::BackgroundValidationStep::Progress { .. }
                                | crate::chain::BackgroundValidationStep::Completed { .. }
                                | crate::chain::BackgroundValidationStep::NoBackground,
                            )) => {
                                should_schedule = true;
                            }
                            Ok(Ok(crate::chain::BackgroundValidationStep::HashMismatch {
                                expected,
                                actual,
                            })) => {
                                return Err(RunStop::Fatal(format!(
                                    "assumeutxo background validation hash mismatch: expected {}, got {}",
                                    crate::chain::hash_display(expected),
                                    crate::chain::hash_display(actual),
                                )));
                            }
                            Ok(Err(crate::chain::ConnectBlocksError::Storage(error))) => {
                                return Err(RunStop::Storage(format!("storage: {error}")));
                            }
                            Ok(Err(crate::chain::ConnectBlocksError::Block { error, .. })) => {
                                let end = PeerEnd::Run(crate::net::RunError::from(
                                    crate::net_processing::PeerError::BlockConnect(error),
                                ));
                                self.drop_connected_peer(peer_id, &end, on_log)?;
                                self.recover_after_peer_drop(on_log).await?;
                                return Ok(());
                            }
                            Err(crate::chain_owner::ChainCallError::Closed) => {
                                return Err(RunStop::Fatal(
                                    crate::net::RunError::ChainClosed.to_string(),
                                ));
                            }
                        }
                    }
                    PeerMessageOutcome::CompactBlockReady(checked) => {
                        let buffered = self.downloader.buffer_checked_block(
                            peer_id,
                            *checked,
                            self.synced_connected_height,
                        );
                        match buffered {
                            crate::block_download::BufferCheckedOutcome::Stale => {}
                            crate::block_download::BufferCheckedOutcome::Buffered
                            | crate::block_download::BufferCheckedOutcome::ShedForBufferCap => {
                                should_schedule = true;
                            }
                            crate::block_download::BufferCheckedOutcome::ReadyToConnect(batch) => {
                                self.start_connect_batch(batch).await?;
                                should_schedule = true;
                            }
                        }
                    }
                    PeerMessageOutcome::GetBlockTxn(get_block_txn) => {
                        if let Err(error) = self.send_to_peer(
                            peer_id,
                            crate::net_processing::PeerOutbound::GetBlockTxn(get_block_txn),
                        ) {
                            self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                            self.recover_after_peer_drop(on_log).await?;
                            return Ok(());
                        }
                    }
                    PeerMessageOutcome::FallbackGetData(requests) => {
                        for get_data in requests {
                            if let Err(error) = self.send_to_peer(
                                peer_id,
                                crate::net_processing::PeerOutbound::GetData(get_data),
                            ) {
                                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                                self.recover_after_peer_drop(on_log).await?;
                                return Ok(());
                            }
                        }
                    }
                    PeerMessageOutcome::Pong(nonce) => {
                        if let Err(error) = self
                            .send_to_peer(peer_id, crate::net_processing::PeerOutbound::Pong(nonce))
                        {
                            self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                            self.recover_after_peer_drop(on_log).await?;
                            return Ok(());
                        }
                    }
                    PeerMessageOutcome::InitialSynced(tip) => {
                        if let Some(info) = self.rpc_peers.borrow_mut().get_mut(&peer_id) {
                            info.set_synced_headers(tip.height());
                        }
                        self.metrics.synced();
                        self.last_logged_tip = Some(tip);
                        on_log(&crate::logging::Event::Tip {
                            peer: address.as_ref(),
                            tip: &tip,
                        })
                        .map_err(RunStop::Stdout)?;
                        self.observe_initial_sync_tip(tip, InitialSyncTipSource::InitialSynced);
                        tip_advanced = true;
                        should_schedule = true;
                    }
                    PeerMessageOutcome::Tip(tip) => {
                        if let Some(info) = self.rpc_peers.borrow_mut().get_mut(&peer_id) {
                            info.set_synced_headers(tip.height());
                        }
                        let changed = self.last_logged_tip != Some(tip);
                        if changed {
                            self.metrics.synced();
                            self.last_logged_tip = Some(tip);
                            on_log(&crate::logging::Event::Tip {
                                peer: address.as_ref(),
                                tip: &tip,
                            })
                            .map_err(RunStop::Stdout)?;
                            self.observe_initial_sync_tip(tip, InitialSyncTipSource::TipUpdate);
                            tip_advanced = true;
                        }
                        should_schedule = true;
                    }
                }

                if self.tip().work() >= self.work_min {
                    if self.initial_sync_peer.is_some() {
                        self.initial_sync_peer = None;
                    }
                    if self.promote_waiting_peers(on_log).await? {
                        any_dropped = true;
                    }
                }
                if !skip_peer_tick
                    && self.tick_peer_once(peer_id, on_log).await? == PeerTickOutcome::Dropped
                {
                    any_dropped = true;
                }
                if chain_tip_changed && !skip_peer_tick {
                    let other_ids: Vec<crate::peer_manager::PeerId> = self
                        .connected
                        .keys()
                        .copied()
                        .filter(|&id| id != peer_id)
                        .collect();
                    assert!(other_ids.len() < crate::peer_manager::PEERS_COUNT_MAX);
                    for other_id in other_ids {
                        if self.tick_peer_once(other_id, on_log).await? == PeerTickOutcome::Dropped
                        {
                            any_dropped = true;
                        }
                    }
                }
                if should_schedule {
                    let preferred = tip_advanced.then_some(peer_id);
                    if self.schedule_block_downloads(preferred, on_log).await? {
                        any_dropped = true;
                    }
                }
                if any_dropped {
                    self.recover_after_peer_drop(on_log).await?;
                }
                self.assert_sync_invariants();
            }
            Err(error) => {
                self.handle_detached_run_error(peer_id, meta, error, on_log)?;
                self.recover_after_peer_drop(on_log).await?;
            }
        }
        Ok(())
    }

    fn record_reorg(
        &self,
        peer: Option<crate::net::RemoteAddrRef<'_>>,
        reorg: Reorg,
        old_tip: crate::chain::Tip,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let Reorg {
            fork_height,
            disconnected,
        } = reorg;
        let new_tip = self.tip();
        assert!(fork_height < old_tip.height());
        assert!(fork_height < new_tip.height());
        assert!(new_tip.work() > old_tip.work());
        assert!(disconnected <= old_tip.height() - fork_height);
        self.metrics.record_reorg(disconnected);
        on_log(&crate::logging::Event::Reorg {
            peer,
            fork_height,
            old_tip: &old_tip,
            new_tip: &new_tip,
            disconnected,
        })
        .map_err(RunStop::Stdout)
    }

    fn apply_peer_reorg(&mut self, reorg: crate::chain_owner::AppliedReorg) -> Reorg {
        assert!(self.in_flight_connect.is_none());
        self.sync_connected_height_from_chain();
        let crate::chain_owner::AppliedReorg {
            fork_height,
            connected_height,
        } = reorg;
        assert!(connected_height <= self.synced_connected_height);
        let disconnected = self.synced_connected_height - connected_height;
        self.downloader.reorg(fork_height, connected_height);
        self.compact_blocks.reorg(fork_height);
        self.synced_connected_height = connected_height;
        self.window_positions
            .retain(|&height, _| height <= fork_height);
        if let Some(swiftsync) = self.swiftsync.as_mut() {
            let invalidated_progress = swiftsync.downloader.reorg(fork_height);
            if (swiftsync.is_session_started() && fork_height < swiftsync.absorbed_count())
                || invalidated_progress
            {
                swiftsync.needs_restart = true;
            }
        }
        Reorg {
            fork_height,
            disconnected,
        }
    }

    async fn execute_chain_peer_message(
        &mut self,
        sync: PeerSync,
        message: crate::transport::Message,
        clock_secs: u64,
        now: std::time::Instant,
        reorg: &mut Option<Reorg>,
    ) -> Result<(PeerSync, PeerMessageOutcome), crate::net::RunError> {
        assert!(self.in_flight_connect.is_none());
        match sync {
            PeerSync::Waiting(state) => {
                let received = match self.chain.node_waiting_receive(state, message, now).await {
                    Ok(result) => result.map_err(crate::net::RunError::from),
                    Err(crate::chain_owner::ChainCallError::Closed) => {
                        Err(crate::net::RunError::ChainClosed)
                    }
                };
                match received {
                    Ok((next, crate::net_processing::WaitingReceived::NoReply)) => {
                        Ok((PeerSync::Waiting(next), PeerMessageOutcome::None))
                    }
                    Ok((next, crate::net_processing::WaitingReceived::Pong(nonce))) => {
                        Ok((PeerSync::Waiting(next), PeerMessageOutcome::Pong(nonce)))
                    }
                    Err(error) => Err(error),
                }
            }
            PeerSync::Syncing(state) => {
                let received = match self
                    .chain
                    .node_syncing_receive(state, message, clock_secs, now)
                    .await
                {
                    Ok((applied, result)) => {
                        self.compaction.observe_start();
                        *reorg = applied.map(|applied| self.apply_peer_reorg(applied));
                        result.map_err(crate::net::RunError::from)
                    }
                    Err(crate::chain_owner::ChainCallError::Closed) => {
                        Err(crate::net::RunError::ChainClosed)
                    }
                };
                match received {
                    Ok((crate::net_processing::SyncingStateReceived::NoReply(next), progress)) => {
                        let progress = progress.map(crate::net::SyncProgress::from_progress);
                        Ok((
                            PeerSync::Syncing(next),
                            PeerMessageOutcome::SyncProgress(progress),
                        ))
                    }
                    Ok((crate::net_processing::SyncingStateReceived::Pong(next, nonce), _)) => {
                        Ok((PeerSync::Syncing(next), PeerMessageOutcome::Pong(nonce)))
                    }
                    Ok((crate::net_processing::SyncingStateReceived::Synced(synced, tip), _)) => {
                        Ok((
                            PeerSync::Synced(*synced),
                            PeerMessageOutcome::InitialSynced(tip),
                        ))
                    }
                    Err(error) => Err(error),
                }
            }
            PeerSync::Synced(state) => {
                let received = match self
                    .chain
                    .node_synced_receive_non_block(state, message, clock_secs, now)
                    .await
                {
                    Ok((applied, result)) => {
                        self.compaction.observe_start();
                        *reorg = applied.map(|applied| self.apply_peer_reorg(applied));
                        result.map_err(crate::net::RunError::from)
                    }
                    Err(crate::chain_owner::ChainCallError::Closed) => {
                        Err(crate::net::RunError::ChainClosed)
                    }
                };
                match received {
                    Ok((next, crate::net_processing::SyncedReceived::NoReply)) => {
                        Ok((PeerSync::Synced(next), PeerMessageOutcome::None))
                    }
                    Ok((next, crate::net_processing::SyncedReceived::Pong(nonce))) => {
                        Ok((PeerSync::Synced(next), PeerMessageOutcome::Pong(nonce)))
                    }
                    Ok((next, crate::net_processing::SyncedReceived::Tip(tip))) => {
                        Ok((PeerSync::Synced(next), PeerMessageOutcome::Tip(tip)))
                    }
                    #[cfg(any(test, fuzzing))]
                    Ok((_, crate::net_processing::SyncedReceived::Blocks(_))) => {
                        unreachable!("non-block message cannot return connected blocks");
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }

    fn storage_stop(&self, error: crate::storage::StorageError) -> RunStop {
        let end = PeerEnd::Run(crate::net::RunError::Storage(error));
        end.record_metrics(self.metrics);
        end.stop(self.is_single_connect)
            .expect("storage error stops node")
    }

    async fn handle_submission(
        &mut self,
        submission: crate::submission::BlockSubmission,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        self.finish_single_in_flight_connect(on_log).await?;
        self.finish_compaction(on_log).await?;
        if self.in_flight_connect.is_some() || self.swiftsync.is_some() {
            submission.reply(Err(crate::submission::Reject::Inconclusive));
            return Ok(());
        }
        let (payload, reply) = submission.into_parts();
        let clock = crate::net::clock();
        let tip_before = self.tip();
        let submitted = match payload {
            crate::submission::SubmissionPayload::Block(raw) => {
                self.chain.submit_block(raw, clock).await
            }
            crate::submission::SubmissionPayload::Branch(branch) => {
                self.chain.submit_branch(branch, clock).await
            }
        }
        .map_err(|crate::chain_owner::ChainCallError::Closed| chain_closed_stop())?;
        self.compaction.observe_start();
        match submitted {
            Ok(accepted) => {
                reply.send(Ok(()));
                self.finish_accepted_submission(accepted, tip_before, on_log)
                    .await
            }
            Err(crate::submission::SubmitError::Reject(reject)) => {
                reply.send(Err(reject));
                self.assert_sync_invariants();
                Ok(())
            }
            Err(crate::submission::SubmitError::Storage(error)) => Err(self.storage_stop(error)),
        }
    }

    async fn finish_accepted_submission(
        &mut self,
        accepted: crate::submission::Accepted,
        tip_before: crate::chain::Tip,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        assert!(self.in_flight_connect.is_none());
        assert!(self.deferred_chain_work.is_empty());
        self.downloader.clear();
        self.compact_blocks.clear();
        self.window_positions.clear();
        let connected_before = self.synced_connected_height;
        self.synced_connected_height = self.connected_height();
        if let Some(fork_height) = accepted.fork_height {
            self.rewind_peers_to(fork_height);
            assert!(fork_height <= connected_before);
            let reorg = Reorg {
                fork_height,
                disconnected: connected_before - fork_height,
            };
            self.record_reorg(None, reorg, tip_before, on_log)?;
        }
        let now = tokio::time::Instant::now();
        let now_secs = self.now_secs(now);
        self.metrics.submitted(
            self.aggregate_progress(now.into_std()),
            accepted.connected.len(),
        );
        self.peer_manager.record_tip_update(now_secs);
        self.rpc_stale_tip.set(false);
        let tip_height = self.tip().height();
        for block in &accepted.connected {
            if self
                .block_throttle
                .should_emit(block.height().get(), tip_height, now)
            {
                on_log(&crate::logging::Event::Block { peer: None, block })
                    .map_err(RunStop::Stdout)?;
            }
        }
        self.maybe_log_initial_sync(on_log)?;
        let peer_ids: Vec<crate::peer_manager::PeerId> = self.connected.keys().copied().collect();
        assert!(peer_ids.len() <= crate::peer_manager::PEERS_COUNT_MAX);
        let mut any_dropped = false;
        for peer_id in peer_ids {
            any_dropped |= self.tick_peer_once(peer_id, on_log).await? == PeerTickOutcome::Dropped;
        }
        any_dropped |= self.schedule_block_downloads(None, on_log).await?;
        if any_dropped {
            self.recover_after_peer_drop(on_log).await?;
        }
        self.refresh_metrics(now.into_std());
        self.assert_sync_invariants();
        Ok(())
    }

    fn rewind_peers_to(&mut self, fork_height: usize) {
        for session in self.connected.values_mut() {
            match &mut session.sync {
                PeerSync::Synced(state) => state.on_reorg(fork_height),
                PeerSync::Syncing(state) => state.on_reorg(fork_height),
                PeerSync::Waiting(_) => {}
            }
        }
    }

    fn record_connected_batch(
        &mut self,
        batch: crate::block_download::ConnectedBatch,
        fallback_address: &crate::net::RemoteAddr,
        now_tokio: tokio::time::Instant,
        peer_manager_secs: u64,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let (first, rest) = batch.into_parts();
        let tip_height = self.tip().height();
        let mut notified = std::collections::BTreeSet::new();
        for entry in std::iter::once(first).chain(rest) {
            let height = entry.block.height().get();
            assert!(height <= tip_height);
            if let Some(info) = self.rpc_peers.borrow_mut().get_mut(&entry.peer) {
                info.set_synced_blocks(height);
            }
            let peer_address = match self
                .connected
                .get(&entry.peer)
                .map(|session| session.meta.address.clone())
            {
                Some(peer_address) => {
                    if notified.insert(entry.peer) {
                        let mut actions = Vec::new();
                        self.peer_manager.handle(
                            crate::peer_manager::PeerEvent::NewBlock {
                                peer: entry.peer,
                                now_secs: peer_manager_secs,
                            },
                            &mut self.rng,
                            &mut actions,
                        );
                        assert!(actions.is_empty());
                        self.rpc_stale_tip.set(self.peer_manager.is_stale_tip());
                    }
                    peer_address
                }
                None => fallback_address.clone(),
            };
            if self
                .block_throttle
                .should_emit(height, tip_height, now_tokio)
            {
                on_log(&crate::logging::Event::Block {
                    peer: Some(peer_address.as_ref()),
                    block: &entry.block,
                })
                .map_err(RunStop::Stdout)?;
            }
        }
        Ok(())
    }

    fn observe_initial_sync_tip(&mut self, tip: crate::chain::Tip, source: InitialSyncTipSource) {
        assert!(self.in_flight_connect.is_none());
        if !matches!(self.initial_sync_tracker, InitialSyncTracker::Waiting) {
            return;
        }
        if tip.work() < self.work_min {
            return;
        }
        self.sync_connected_height_from_chain();
        if self.synced_connected_height < tip.height() {
            let snapshot = self.chain.snapshot();
            self.initial_sync_tracker = InitialSyncTracker::Syncing {
                started_at: tokio::time::Instant::now(),
                start_blocks_connected: snapshot.blocks_connected(),
                start_counters: snapshot.forest().counters,
            };
        } else if source == InitialSyncTipSource::InitialSynced {
            self.initial_sync_tracker = InitialSyncTracker::Logged;
        }
    }

    fn maybe_log_initial_sync(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let InitialSyncTracker::Syncing {
            started_at,
            start_blocks_connected,
            start_counters,
        } = self.initial_sync_tracker
        else {
            return Ok(());
        };
        if self.in_flight_connect.is_some() || self.compaction.is_running {
            return Ok(());
        }
        let snapshot = self.chain.snapshot();
        let tip = snapshot.tip();
        if tip.work() < self.work_min {
            return Ok(());
        }
        if self.synced_connected_height < tip.height() || snapshot.block_count() < tip.height() {
            return Ok(());
        }
        self.initial_sync_tracker = InitialSyncTracker::Logged;
        let Some(blocks) = std::num::NonZeroU64::new(
            snapshot
                .blocks_connected()
                .saturating_sub(start_blocks_connected),
        ) else {
            return Ok(());
        };
        let elapsed = tokio::time::Instant::now().saturating_duration_since(started_at);
        let totals = snapshot.forest().counters.delta_since(start_counters);
        on_log(&crate::logging::Event::InitialSync {
            blocks,
            elapsed,
            totals,
        })
        .map_err(RunStop::Stdout)
    }

    fn sync_connected_height_from_chain(&mut self) {
        if self.in_flight_connect.is_none() {
            let actual_connected = self.connected_height();
            if actual_connected > self.synced_connected_height {
                self.downloader.clear();
                self.window_positions.clear();
                self.synced_connected_height = actual_connected;
            }
        }
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_sync_invariants(&mut self) {
        self.sync_connected_height_from_chain();
        if self.tip().work() >= self.work_min {
            assert!(self.initial_sync_peer.is_none());
            assert!(
                !self
                    .connected
                    .values()
                    .any(|session| matches!(session.sync, PeerSync::Waiting(_)))
            );
        } else if let Some(sync_id) = self.initial_sync_peer {
            assert!(
                self.connected
                    .get(&sync_id)
                    .is_some_and(|session| matches!(session.sync, PeerSync::Syncing(_)))
            );
        }
        self.downloader
            .assert_invariants(self.synced_connected_height);
        if let Some(pool) = &self.decode_pool {
            assert!(
                pool.in_flight_bytes() + self.downloader.buffered_and_connecting_bytes()
                    <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX
            );
        }
        assert!(self.deferred_chain_work.len() <= DEFERRED_CHAIN_WORK_MAX);
        if !self.draining_deferred_chain_work {
            assert!(!self.downloader.is_connect_paused() || self.compaction.is_running);
            if !self.is_chain_busy() {
                assert!(self.deferred_chain_work.is_empty());
            }
        }
        if self.in_flight_connect.is_none() {
            assert_eq!(self.synced_connected_height, self.connected_height());
        }
        for tracked_peer in self.downloader.tracked_peers() {
            assert!(
                self.connected
                    .get(&tracked_peer)
                    .is_some_and(|session| matches!(session.sync, PeerSync::Synced(_)))
            );
        }
    }

    async fn promote_waiting_peers(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<bool, RunStop> {
        if self.tip().work() < self.work_min {
            return Ok(false);
        }
        let waiting_ids: Vec<crate::peer_manager::PeerId> = self
            .connected
            .iter()
            .filter_map(|(&id, session)| matches!(session.sync, PeerSync::Waiting(_)).then_some(id))
            .collect();
        let mut any_dropped = false;
        for id in waiting_ids {
            let Some(mut session) = self.connected.remove(&id) else {
                continue;
            };
            let PeerSync::Waiting(waiting) = session.sync else {
                self.connected.insert(id, session);
                continue;
            };
            session.sync = if session.meta.role == crate::peer_manager::PeerRole::Inbound {
                PeerSync::Synced(waiting.into_inbound_synced(self.work_min))
            } else {
                PeerSync::Syncing(self.waiting_into_syncing(waiting).await?)
            };
            self.connected.insert(id, session);
            if self.tick_peer_once(id, on_log).await? == PeerTickOutcome::Dropped {
                any_dropped = true;
            }
        }
        Ok(any_dropped)
    }

    fn prune_window_positions_through(&mut self, connected_height: usize) {
        while self
            .window_positions
            .first_key_value()
            .is_some_and(|(&height, _)| height <= connected_height)
        {
            self.window_positions.pop_first();
        }
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_window_positions_contiguous(&self, window_start: usize, window_end: usize) {
        assert!(window_start <= window_end);
        let (Some((&first_height, _)), Some((&last_height, _))) = (
            self.window_positions.first_key_value(),
            self.window_positions.last_key_value(),
        ) else {
            return;
        };
        assert_eq!(first_height, window_start);
        assert!(last_height <= window_end);
        assert_eq!(self.window_positions.len(), last_height - first_height + 1);
        #[cfg(any(debug_assertions, test))]
        {
            for (offset, &height) in self.window_positions.keys().enumerate() {
                assert_eq!(height, window_start + offset);
            }
        }
    }

    fn first_missing_window_height(&self, window_start: usize, window_end: usize) -> Option<usize> {
        self.assert_window_positions_contiguous(window_start, window_end);
        let Some((&last_height, _)) = self.window_positions.last_key_value() else {
            return Some(window_start);
        };
        if last_height < window_end {
            Some(last_height + 1)
        } else {
            None
        }
    }

    async fn schedule_block_downloads(
        &mut self,
        preferred: Option<crate::peer_manager::PeerId>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<bool, RunStop> {
        if self.swiftsync.is_some() {
            return self.drive_swiftsync(on_log).await;
        }
        let mut any_dropped = false;
        let now = tokio::time::Instant::now().into_std();
        for _ in 0..=crate::peer_manager::PEERS_COUNT_MAX {
            let candidates: Vec<crate::block_download::DownloadCandidate> = self
                .connected
                .iter()
                .filter_map(|(&id, session)| match &session.sync {
                    PeerSync::Synced(state)
                        if state.is_synced()
                            && state.has_sent_headers()
                            && session
                                .meta
                                .services
                                .has(crate::protocol::ServiceFlags::NETWORK_WITNESS) =>
                    {
                        Some(crate::block_download::DownloadCandidate {
                            peer: id,
                            best: state.best(),
                            supports_compact_block_v2: state.supports_compact_block_v2(),
                        })
                    }
                    _ => None,
                })
                .collect();
            self.sync_connected_height_from_chain();
            let connected_height = self.synced_connected_height;
            let tip = self.tip();
            let tip_height = tip.height();
            self.prune_window_positions_through(connected_height);
            if connected_height < tip_height && !candidates.is_empty() {
                let window_start = connected_height + 1;
                let window_end = tip_height
                    .min(connected_height.saturating_add(crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW));
                let first_missing = self.first_missing_window_height(window_start, window_end);
                if let Some(start) = first_missing {
                    if self.in_flight_connect.is_none() {
                        let count =
                            (window_end - start + 1).min(crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
                        let non_zero = std::num::NonZeroUsize::new(start)
                            .expect("window height is at least 1");
                        match self.chain.node_window_positions(non_zero, count).await {
                            Ok(positions) => {
                                for position in positions {
                                    self.window_positions
                                        .insert(position.height().get(), position);
                                }
                                assert!(
                                    self.window_positions.len()
                                        <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW
                                );
                                self.assert_window_positions_contiguous(window_start, window_end);
                                self.pending_schedule = false;
                            }
                            Err(crate::chain_owner::ChainCallError::Closed) => {
                                return Err(RunStop::Fatal(
                                    crate::net::RunError::ChainClosed.to_string(),
                                ));
                            }
                        }
                    } else {
                        self.pending_schedule = true;
                    }
                } else {
                    self.pending_schedule = false;
                }
            }
            let allow_compact = !self
                .chain
                .snapshot()
                .is_initial_download(crate::net::clock());
            let assigned = self.downloader.assign_blocks_with_positions(
                connected_height,
                tip,
                &self.window_positions,
                &candidates,
                preferred,
                allow_compact,
                now,
            );
            let mut dropped_in_pass = false;
            for request in assigned {
                let record_result = {
                    let session = self
                        .connected
                        .get_mut(&request.peer)
                        .expect("assigned download peer must be connected");
                    let PeerSync::Synced(state) = &mut session.sync else {
                        unreachable!("assigned download peer must be synced");
                    };
                    state.record_block_request(&request.get_data)
                };
                if let Err(error) = record_result {
                    let end = PeerEnd::Run(crate::net::RunError::from(error));
                    self.drop_connected_peer(request.peer, &end, on_log)?;
                    dropped_in_pass = true;
                    any_dropped = true;
                    continue;
                }
                if let Err(error) = self.send_to_peer(
                    request.peer,
                    crate::net_processing::PeerOutbound::GetData(request.get_data),
                ) {
                    self.drop_connected_peer(request.peer, &PeerEnd::Run(error), on_log)?;
                    dropped_in_pass = true;
                    any_dropped = true;
                    continue;
                }
                self.update_rpc_stats(request.peer, now);
            }
            if !dropped_in_pass {
                if let Some(progress) = self.chain.snapshot().background_validation()
                    && self.in_flight_connect.is_none()
                {
                    let mut timed_out_peer = None;
                    if let Some(in_flight) = self.bg_in_flight {
                        let timed_out = now.saturating_duration_since(in_flight.requested_at)
                            > BACKGROUND_BLOCK_TIMEOUT;
                        if in_flight.position.height().get() <= progress.height
                            || !self.connected.contains_key(&in_flight.peer)
                            || timed_out
                        {
                            if timed_out {
                                timed_out_peer = Some(in_flight.peer);
                            }
                            self.bg_in_flight = None;
                        }
                    }
                    if self.bg_in_flight.is_none()
                        && let Some(candidate) = candidates
                            .iter()
                            .find(|c| {
                                Some(c.peer) != timed_out_peer
                                    && c.best.is_some_and(|b| b.height() > progress.height)
                            })
                            .or_else(|| {
                                candidates
                                    .iter()
                                    .find(|c| c.best.is_some_and(|b| b.height() > progress.height))
                            })
                            .or_else(|| candidates.iter().find(|c| Some(c.peer) != timed_out_peer))
                            .or_else(|| candidates.first())
                        && let Some(next_height) = std::num::NonZeroUsize::new(progress.height + 1)
                        && let Ok(positions) =
                            self.chain.node_window_positions(next_height, 1).await
                        && let Some(pos) = positions.into_iter().next()
                    {
                        let get_data =
                            crate::protocol::GetData::witness_blocks(pos.hash(), Vec::new());
                        let record_result = {
                            let session = self
                                .connected
                                .get_mut(&candidate.peer)
                                .expect("candidate peer must be connected");
                            let PeerSync::Synced(state) = &mut session.sync else {
                                unreachable!("candidate peer must be synced");
                            };
                            state.record_block_request(&get_data)
                        };
                        if record_result.is_ok()
                            && self
                                .send_to_peer(
                                    candidate.peer,
                                    crate::net_processing::PeerOutbound::GetData(get_data),
                                )
                                .is_ok()
                        {
                            self.bg_in_flight = Some(BackgroundInFlight {
                                peer: candidate.peer,
                                position: pos,
                                requested_at: now,
                            });
                            self.update_rpc_stats(candidate.peer, now);
                        }
                    }
                }
                break;
            }
        }
        self.refresh_metrics(tokio::time::Instant::now().into_std());
        Ok(any_dropped)
    }

    fn tick_downloader(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<bool, RunStop> {
        self.sync_connected_height_from_chain();
        let now = tokio::time::Instant::now().into_std();
        let ticked = self.downloader.tick(now, self.synced_connected_height);
        for (peer_id, stall) in ticked.stall_warnings {
            if let Some(session) = self.connected.get(&peer_id) {
                let address = session.meta.address.clone();
                self.update_rpc_stats(peer_id, now);
                on_log(&crate::logging::Event::Stall {
                    peer: address.as_ref(),
                    stall,
                })
                .map_err(RunStop::Stdout)?;
            }
        }
        let mut any_dropped = false;
        for (peer_id, error) in ticked.disconnects {
            assert!(self.connected.contains_key(&peer_id));
            let end = PeerEnd::Run(crate::net::RunError::from(error));
            self.drop_connected_peer(peer_id, &end, on_log)?;
            any_dropped = true;
        }
        self.refresh_metrics(tokio::time::Instant::now().into_std());
        Ok(any_dropped)
    }

    fn fallback_to_witness_block(
        &mut self,
        state: &mut crate::net_processing::SyncedState,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<PeerMessageOutcome, crate::net::RunError> {
        self.downloader.mark_compact_fallback(hash);
        let fallback = crate::protocol::GetData::witness_blocks(hash, Vec::new());
        state.record_block_request(&fallback)?;
        Ok(PeerMessageOutcome::FallbackGetData(vec![fallback]))
    }

    async fn handle_compact_block_message(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        state: &mut crate::net_processing::SyncedState,
        message: &crate::transport::Message,
        now: std::time::Instant,
    ) -> Result<PeerMessageOutcome, crate::net::RunError> {
        assert_eq!(message.msg_type(), crate::protocol::CMPCTBLOCK);
        let cmpct = crate::protocol::CmpctBlock::from_bytes(message.payload())
            .map_err(crate::net_processing::PeerError::CmpctBlock)?;
        if !state.receive_compact_block_header(cmpct.header(), now)? {
            return Ok(PeerMessageOutcome::None);
        }
        let Some(matched) = self.downloader.match_block_local(
            peer_id,
            cmpct.header(),
            self.synced_connected_height,
        ) else {
            return Ok(PeerMessageOutcome::None);
        };
        let position = matched.position();
        let keys = crate::compact_block::siphash_keys(&cmpct.header(), cmpct.nonce());
        let mempool_outcome = self
            .chain
            .match_compact_short_ids(keys, cmpct.short_ids().to_vec())
            .await
            .map_err(|crate::chain_owner::ChainCallError::Closed| {
                crate::net::RunError::ChainClosed
            })?;
        let outcome =
            self.compact_blocks
                .init_compact_block(peer_id, position, &cmpct, mempool_outcome, now);
        match outcome {
            crate::compact_block::InitOutcome::Complete(filled) => {
                self.validate_reconstructed_compact_block(peer_id, state, matched, filled, now)
            }
            crate::compact_block::InitOutcome::NeedTransactions(get_block_txn) => {
                Ok(PeerMessageOutcome::GetBlockTxn(get_block_txn))
            }
            crate::compact_block::InitOutcome::Fallback(_reason) => {
                self.fallback_to_witness_block(state, position.hash())
            }
        }
    }

    fn handle_block_txn_message(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        state: &mut crate::net_processing::SyncedState,
        message: &crate::transport::Message,
        now: std::time::Instant,
    ) -> Result<PeerMessageOutcome, crate::net::RunError> {
        assert_eq!(message.msg_type(), crate::protocol::BLOCKTXN);
        let block_txn = crate::protocol::BlockTxn::from_bytes(message.payload())
            .map_err(crate::net_processing::PeerError::BlockTxn)?;
        let filled = match self
            .compact_blocks
            .fill_block_txn(peer_id, &block_txn)
            .map_err(crate::net_processing::PeerError::BlockTxn)?
        {
            crate::compact_block::FillOutcome::Unknown => return Ok(PeerMessageOutcome::None),
            crate::compact_block::FillOutcome::Fallback(position) => {
                if self
                    .downloader
                    .find_in_flight_position(peer_id, position.hash())
                    .is_some()
                {
                    return self.fallback_to_witness_block(state, position.hash());
                }
                return Ok(PeerMessageOutcome::None);
            }
            crate::compact_block::FillOutcome::Complete(filled) => filled,
        };
        let Some(matched) =
            self.downloader
                .match_block_local(peer_id, filled.header, self.synced_connected_height)
        else {
            return Ok(PeerMessageOutcome::None);
        };
        self.validate_reconstructed_compact_block(peer_id, state, matched, filled, now)
    }

    fn validate_reconstructed_compact_block(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        state: &mut crate::net_processing::SyncedState,
        matched: crate::block::MatchedHeader,
        filled: crate::compact_block::FilledCompactBlock,
        now: std::time::Instant,
    ) -> Result<PeerMessageOutcome, crate::net::RunError> {
        let position = matched.position();
        assert_eq!(position, filled.position);
        let mut body = filled.raw_body.as_slice();
        let checked = matched
            .decode_body(&mut body)
            .ok()
            .filter(|_| body.is_empty())
            .and_then(|downloaded| downloaded.check().ok());
        match checked {
            Some(checked) => {
                self.downloader.begin_validation(
                    peer_id,
                    position,
                    now,
                    self.synced_connected_height,
                );
                Ok(PeerMessageOutcome::CompactBlockReady(Box::new(checked)))
            }
            None => self.fallback_to_witness_block(state, position.hash()),
        }
    }

    fn handle_compact_not_found(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        state: &mut crate::net_processing::SyncedState,
        message: &crate::transport::Message,
    ) -> Result<PeerMessageOutcome, crate::net::RunError> {
        assert_eq!(message.msg_type(), crate::protocol::NOTFOUND);
        let not_found = match crate::protocol::NotFound::from_bytes(message.payload()) {
            Ok(not_found) => not_found,
            Err(crate::protocol::NotFoundError::TooMany(count)) => {
                return Err(crate::net::RunError::from(
                    crate::net_processing::PeerError::Inv(crate::protocol::InvError::TooMany(
                        count,
                    )),
                ));
            }
            Err(_) => return Ok(PeerMessageOutcome::None),
        };
        let mut fallbacks = Vec::new();
        let mut swiftsync_matched = false;
        for item in not_found.items() {
            if let Some(swiftsync) = self.swiftsync.as_mut() {
                if item.is_block_spent() {
                    if swiftsync.downloader.on_not_found(
                        peer_id,
                        item.hash,
                        crate::swiftsync_download::SwiftSyncHalfKind::Spent,
                    ) {
                        swiftsync_matched = true;
                    }
                    continue;
                }
                if item.block_kind().is_some() {
                    let _ = state.take_block_reply(item.hash);
                    if swiftsync.downloader.on_not_found(
                        peer_id,
                        item.hash,
                        crate::swiftsync_download::SwiftSyncHalfKind::Block,
                    ) {
                        swiftsync_matched = true;
                    }
                    continue;
                }
            }
            if item.inv_type != crate::protocol::INV_TYPE_CMPCT_BLOCK {
                continue;
            }
            let had_partial = self
                .compact_blocks
                .remove_block(peer_id, item.hash)
                .is_some();
            let had_pending_compact = state.take_compact_reply(item.hash);
            if (had_partial || had_pending_compact)
                && self
                    .downloader
                    .find_in_flight_position(peer_id, item.hash)
                    .is_some()
            {
                self.downloader.mark_compact_fallback(item.hash);
                let fallback = crate::protocol::GetData::witness_blocks(item.hash, Vec::new());
                state.record_block_request(&fallback)?;
                fallbacks.push(fallback);
            }
        }
        if !fallbacks.is_empty() {
            Ok(PeerMessageOutcome::FallbackGetData(fallbacks))
        } else if swiftsync_matched {
            Ok(PeerMessageOutcome::SwiftSyncUpdated)
        } else {
            Ok(PeerMessageOutcome::None)
        }
    }

    fn tick_compact_blocks(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<bool, RunStop> {
        let now = tokio::time::Instant::now().into_std();
        let timed_out = self.compact_blocks.take_timeouts(now);
        let mut any_dropped = false;
        for (peer_id, position) in timed_out {
            self.downloader.mark_compact_fallback(position.hash());
            if self
                .downloader
                .find_in_flight_position(peer_id, position.hash())
                .is_none()
            {
                continue;
            }
            let fallback = crate::protocol::GetData::witness_blocks(position.hash(), Vec::new());
            let record_result = {
                let Some(session) = self.connected.get_mut(&peer_id) else {
                    continue;
                };
                let PeerSync::Synced(state) = &mut session.sync else {
                    continue;
                };
                state.record_block_request(&fallback)
            };
            if let Err(error) = record_result {
                let end = PeerEnd::Run(crate::net::RunError::from(error));
                self.drop_connected_peer(peer_id, &end, on_log)?;
                any_dropped = true;
                continue;
            }
            if let Err(error) = self.send_to_peer(
                peer_id,
                crate::net_processing::PeerOutbound::GetData(fallback),
            ) {
                self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                any_dropped = true;
            }
        }
        Ok(any_dropped)
    }

    async fn recover_after_peer_drop(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let mut recovered = false;
        for _ in 0..=crate::peer_manager::PEERS_COUNT_MAX {
            let mut dropped_in_pass = false;
            if self.tip().work() >= self.work_min {
                self.initial_sync_peer = None;
                if self.promote_waiting_peers(on_log).await? {
                    dropped_in_pass = true;
                }
            } else if self.initial_sync_peer.is_none() {
                let next_waiting = self.connected.iter().find_map(|(&id, session)| {
                    (session.meta.role != crate::peer_manager::PeerRole::Inbound
                        && matches!(session.sync, PeerSync::Waiting(_)))
                    .then_some(id)
                });
                if let Some(next_id) = next_waiting {
                    self.restart_chain_below_work_min().await?;
                    if let Some(mut session) = self.connected.remove(&next_id) {
                        if let PeerSync::Waiting(waiting) = session.sync {
                            session.sync =
                                PeerSync::Syncing(self.waiting_into_syncing(waiting).await?);
                            self.initial_sync_peer = Some(next_id);
                        }
                        self.connected.insert(next_id, session);
                        if self.tick_peer_once(next_id, on_log).await? == PeerTickOutcome::Dropped {
                            dropped_in_pass = true;
                        }
                    }
                }
            }
            if self.schedule_block_downloads(None, on_log).await? {
                dropped_in_pass = true;
            }
            if !dropped_in_pass {
                if self.drive_dials(on_log)? == DriveDialsOutcome::PeerDropped {
                    continue;
                }
                recovered = true;
                break;
            }
        }
        assert!(recovered);
        self.refresh_metrics(tokio::time::Instant::now().into_std());
        self.assert_sync_invariants();
        Ok(())
    }

    async fn tick_peer(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let mut any_dropped =
            self.tick_peer_once(peer_id, on_log).await? == PeerTickOutcome::Dropped;
        if !any_dropped
            && self.connected.get(&peer_id).is_some_and(|session| {
                matches!(&session.sync, PeerSync::Synced(state) if state.is_synced() && state.has_sent_headers())
            })
            && self.schedule_block_downloads(Some(peer_id), on_log).await?
        {
            any_dropped = true;
        }
        if any_dropped {
            self.recover_after_peer_drop(on_log).await?;
        }
        Ok(())
    }

    async fn tick_peer_once(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<PeerTickOutcome, RunStop> {
        let Some(ConnectedSession { mut meta, sync }) = self.connected.remove(&peer_id) else {
            return Ok(PeerTickOutcome::Active);
        };
        let address = meta.address.clone();
        let now = tokio::time::Instant::now().into_std();
        let nonce = crate::net::nonce();

        let mut outbounds: Vec<crate::net_processing::PeerOutbound> = Vec::new();
        let mut stalls: Vec<crate::net::StallWarning> = Vec::new();
        let tick_result: Result<(PeerSync, std::time::Instant), crate::net::RunError> = match sync {
            PeerSync::Waiting(state) => match state.tick(now, nonce) {
                Ok((next, ping_nonce, wake, stall)) => {
                    if let Some(ping_nonce) = ping_nonce {
                        outbounds.push(crate::net_processing::PeerOutbound::Ping(ping_nonce));
                    }
                    if let Some(stall) = stall {
                        stalls.push(stall);
                    }
                    Ok((PeerSync::Waiting(next), wake))
                }
                Err(error) => Err(crate::net::RunError::from(error)),
            },
            PeerSync::Syncing(state) => match state.tick_local(now, nonce) {
                Ok(crate::net_processing::SyncingLocalTick::Done(next, tick_outbound, wake)) => {
                    let (iter, ping_stall) = tick_outbound.into_parts();
                    outbounds.extend(iter);
                    if let Some(stall) = ping_stall {
                        stalls.push(stall);
                    }
                    Ok((PeerSync::Syncing(next), wake))
                }
                Ok(crate::net_processing::SyncingLocalTick::NeedsChain(state)) => {
                    if self.in_flight_connect.is_some() {
                        meta.wake = None;
                        self.connected.insert(
                            peer_id,
                            ConnectedSession {
                                meta,
                                sync: PeerSync::Syncing(state),
                            },
                        );
                        self.enqueue_deferred_locator_tick(peer_id);
                        self.assert_sync_invariants();
                        return Ok(PeerTickOutcome::Active);
                    }
                    let result = match self.chain.node_syncing_tick(state, now, nonce).await {
                        Ok(result) => result.map_err(crate::net::RunError::from),
                        Err(crate::chain_owner::ChainCallError::Closed) => {
                            Err(crate::net::RunError::ChainClosed)
                        }
                    };
                    match result {
                        Ok((next, tick_outbound, wake)) => {
                            let (iter, ping_stall) = tick_outbound.into_parts();
                            outbounds.extend(iter);
                            if let Some(stall) = ping_stall {
                                stalls.push(stall);
                            }
                            Ok((PeerSync::Syncing(next), wake))
                        }
                        Err(error) => Err(error),
                    }
                }
                Err(error) => Err(crate::net::RunError::from(error)),
            },
            PeerSync::Synced(state) => match state.tick_local(self.tip(), now, nonce) {
                Ok(crate::net_processing::SyncedLocalTick::Done(next, tick_outbound, wake)) => {
                    let (iter, tick_stalls) = tick_outbound.into_parts();
                    outbounds.extend(iter);
                    stalls.extend(tick_stalls.iter());
                    Ok((PeerSync::Synced(next), wake))
                }
                Ok(crate::net_processing::SyncedLocalTick::NeedsChain(state)) => {
                    if self.in_flight_connect.is_some() {
                        meta.wake = None;
                        self.connected.insert(
                            peer_id,
                            ConnectedSession {
                                meta,
                                sync: PeerSync::Synced(state),
                            },
                        );
                        self.enqueue_deferred_locator_tick(peer_id);
                        self.assert_sync_invariants();
                        return Ok(PeerTickOutcome::Active);
                    }
                    let result = match self.chain.node_synced_tick(state, now, nonce).await {
                        Ok(result) => result.map_err(crate::net::RunError::from),
                        Err(crate::chain_owner::ChainCallError::Closed) => {
                            Err(crate::net::RunError::ChainClosed)
                        }
                    };
                    match result {
                        Ok((next, tick_outbound, wake)) => {
                            let (iter, tick_stalls) = tick_outbound.into_parts();
                            outbounds.extend(iter);
                            stalls.extend(tick_stalls.iter());
                            Ok((PeerSync::Synced(next), wake))
                        }
                        Err(error) => Err(error),
                    }
                }
                Err(error) => Err(crate::net::RunError::from(error)),
            },
        };

        match tick_result {
            Ok((next_sync, wake)) => {
                meta.wake = Some(tokio::time::Instant::from_std(wake));
                self.connected.insert(
                    peer_id,
                    ConnectedSession {
                        meta,
                        sync: next_sync,
                    },
                );
                self.refresh_metrics(now);
                self.update_rpc_stats(peer_id, now);
                for stall in stalls {
                    on_log(&crate::logging::Event::Stall {
                        peer: address.as_ref(),
                        stall,
                    })
                    .map_err(RunStop::Stdout)?;
                }
                for outbound in outbounds {
                    if let Err(error) = self.send_to_peer(peer_id, outbound) {
                        self.drop_connected_peer(peer_id, &PeerEnd::Run(error), on_log)?;
                        return Ok(PeerTickOutcome::Dropped);
                    }
                }
                Ok(PeerTickOutcome::Active)
            }
            Err(error) => {
                self.handle_detached_run_error(peer_id, meta, error, on_log)?;
                Ok(PeerTickOutcome::Dropped)
            }
        }
    }

    fn record_run_misbehavior(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        error: &crate::net::RunError,
    ) {
        if let Some(violation) = crate::misbehavior::Violation::of_run(error) {
            let mut actions = Vec::new();
            self.peer_manager.handle(
                crate::peer_manager::PeerEvent::Misbehavior {
                    peer: peer_id,
                    violation,
                },
                &mut self.rng,
                &mut actions,
            );
        }
    }

    fn handle_detached_run_error(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        meta: SessionMeta,
        error: crate::net::RunError,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        self.record_run_misbehavior(peer_id, &error);
        let end = PeerEnd::Run(error);
        if let Some(stop) = end.stop(self.is_single_connect) {
            end.record_metrics(self.metrics);
            meta.handle.abort();
            return Err(stop);
        }
        self.finish_drop_peer(peer_id, meta, &end, on_log)
    }

    fn drop_connected_peer(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        end: &PeerEnd,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let Some(session) = self.connected.remove(&peer_id) else {
            return Ok(());
        };
        self.finish_drop_peer(peer_id, session.meta, end, on_log)
    }

    fn finish_drop_peer(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        meta: SessionMeta,
        end: &PeerEnd,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let _ = meta.tx.try_send(crate::net::OwnerToConn::Disconnect);
        meta.handle.abort();
        let _ = self.rpc_peers.borrow_mut().remove(&peer_id);

        if self.initial_sync_peer == Some(peer_id) {
            self.initial_sync_peer = None;
        }
        self.deferred_chain_work
            .retain(|item| item.peer_id() != peer_id);
        self.relay
            .remove_peer(peer_id, tokio::time::Instant::now().into_std());
        self.downloader
            .remove_peer(peer_id, self.synced_connected_height);
        if let Some(swiftsync) = self.swiftsync.as_mut() {
            swiftsync.downloader.remove_peer(peer_id);
        }
        if self
            .bg_in_flight
            .is_some_and(|in_flight| in_flight.peer == peer_id)
        {
            self.bg_in_flight = None;
        }
        self.compact_blocks.remove_peer(peer_id);

        let now_secs = self.now_secs(tokio::time::Instant::now());
        if meta.role != crate::peer_manager::PeerRole::Inbound
            && self.peer_manager.peer(peer_id).is_some()
            && let Some(sock) = meta.address.net_socket_addr()
        {
            self.peer_manager.record_peer_connected(sock, now_secs);
        }
        let mut actions = Vec::new();
        self.peer_manager.handle(
            crate::peer_manager::PeerEvent::Disconnected {
                peer: peer_id,
                now_secs,
            },
            &mut self.rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        if meta.role.is_automatic_outbound()
            && self.peer_manager.slot_counts().automatic() == 0
            && let Some(seed) = self.seed.as_mut()
        {
            seed.fallback.on_disconnected(now_secs);
        }

        let wait = self.schedule_manual_backoff(meta.manual_index, peer_id, Some(end));

        self.metrics.record_reconnect();
        end.record_metrics(self.metrics);
        self.refresh_metrics(tokio::time::Instant::now().into_std());
        on_log(&crate::logging::Event::End {
            destination: &meta.destination,
            reason: end,
            wait,
        })
        .map_err(RunStop::Stdout)?;
        Ok(())
    }

    async fn handle_timers(
        &mut self,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) -> Result<(), RunStop> {
        let now = tokio::time::Instant::now();

        let due_peers: Vec<crate::peer_manager::PeerId> = self
            .connected
            .iter()
            .filter_map(|(&id, session)| {
                session
                    .meta
                    .wake
                    .is_some_and(|wake| now >= wake)
                    .then_some(id)
            })
            .collect();
        for peer_id in due_peers {
            self.tick_peer(peer_id, on_log).await?;
        }

        let now_std = tokio::time::Instant::now().into_std();
        if self
            .downloader
            .next_wake()
            .is_some_and(|wake| now_std >= wake)
            && self.tick_downloader(on_log)?
        {
            self.recover_after_peer_drop(on_log).await?;
        }
        if self.bg_in_flight.is_some_and(|in_flight| {
            now_std.saturating_duration_since(in_flight.requested_at) > BACKGROUND_BLOCK_TIMEOUT
        }) && self.schedule_block_downloads(None, on_log).await?
        {
            self.recover_after_peer_drop(on_log).await?;
        }
        if self
            .compact_blocks
            .next_wake()
            .is_some_and(|wake| now_std >= wake)
            && self.tick_compact_blocks(on_log)?
        {
            self.recover_after_peer_drop(on_log).await?;
        }
        if self.swiftsync.is_some() {
            self.tick_swiftsync(on_log).await?;
        }

        let any_manual_ready = self.network_active
            && self
                .manual_targets
                .iter()
                .any(|(_, target)| target.retry_at().is_some_and(|retry| now >= retry));
        let seed_retry_ready = self.network_active
            && self
                .seed
                .as_ref()
                .and_then(SeedCoordinator::retry_at)
                .is_some_and(|retry| now >= retry);
        if now >= self.next_manager_tick || any_manual_ready || seed_retry_ready {
            if self.drive_dials(on_log)? == DriveDialsOutcome::PeerDropped {
                self.recover_after_peer_drop(on_log).await?;
            }
            self.refresh_metrics(tokio::time::Instant::now().into_std());
        }

        if self.in_flight_addrman_save.is_none()
            && let Some(save_at) = self.next_addrman_save
            && now >= save_at
            && let Some(dir) = &self.network_dir
        {
            if let Some(snapshot) = self.peer_manager.addrman().snapshot_if_dirty() {
                let save_dir = dir.clone();
                let handle = tokio::task::spawn_blocking(move || snapshot.write(&save_dir));
                self.in_flight_addrman_save = Some(handle);
            } else {
                self.next_addrman_save = Some(now + crate::addrman::SAVE_INTERVAL);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reorg {
    fork_height: usize,
    disconnected: usize,
}

const BACKGROUND_BLOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
struct BackgroundInFlight {
    peer: crate::p2p_bounds::PeerId,
    position: crate::chain::BlockPosition,
    requested_at: std::time::Instant,
}

enum PeerMessageOutcome {
    None,
    BlockQueued,
    SwiftSyncUpdated,
    BackgroundBlock(Box<crate::block::CheckedBlock>),
    CompactBlockReady(Box<crate::block::CheckedBlock>),
    GetBlockTxn(crate::protocol::GetBlockTxn),
    FallbackGetData(Vec<crate::protocol::GetData>),
    SyncProgress(Option<crate::net::SyncProgress>),
    Pong(u64),
    InitialSynced(crate::chain::Tip),
    Tip(crate::chain::Tip),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BlockRequest {
    kind: crate::protocol::BlockInvKind,
    hash: bitcoin_hashes::sha256d::Hash,
}

impl BlockRequest {
    fn from_inv_item(item: crate::protocol::InvItem) -> Option<Self> {
        item.block_kind().map(|kind| Self {
            kind,
            hash: item.hash,
        })
    }

    const fn inv_item(self) -> crate::protocol::InvItem {
        crate::protocol::InvItem {
            inv_type: self.kind.inv_type(),
            hash: self.hash,
        }
    }
}

enum BlockTxnReadOutcome {
    Ready(crate::protocol::BlockTxn),
    Unavailable,
    InvalidIndex,
}

fn read_block_outbound_for_peer(
    plan: crate::chain::BlockReadPlan,
    kind: crate::protocol::BlockInvKind,
) -> Option<crate::net_processing::PeerOutbound> {
    let raw = plan.read_raw().ok()?;
    match kind {
        crate::protocol::BlockInvKind::Witness => {
            Some(crate::net_processing::PeerOutbound::Block(raw))
        }
        crate::protocol::BlockInvKind::Legacy => {
            let block = crate::block::Block::decode_exact(&raw)?;
            assert_eq!(block.header.hash(), plan.info().hash);
            let mut stripped = Vec::with_capacity(block.size_without_witness());
            block.encode_without_witness(&mut stripped);
            assert!(stripped.len() <= raw.len());
            Some(crate::net_processing::PeerOutbound::Block(stripped))
        }
        crate::protocol::BlockInvKind::Compact => {
            let block = crate::block::Block::decode_exact(&raw)?;
            assert_eq!(block.header.hash(), plan.info().hash);
            let nonce = crate::net::nonce();
            let cmpct_block = crate::compact_block::build_compact_block(&block, nonce).ok()?;
            assert_eq!(cmpct_block.header().hash(), plan.info().hash);
            Some(crate::net_processing::PeerOutbound::CmpctBlock(Box::new(
                cmpct_block,
            )))
        }
    }
}

fn read_block_txn_for_peer(
    plan: crate::chain::BlockReadPlan,
    request: &crate::protocol::GetBlockTxn,
) -> BlockTxnReadOutcome {
    assert_eq!(plan.info().hash, request.block_hash());
    let Ok(raw) = plan.read_raw() else {
        return BlockTxnReadOutcome::Unavailable;
    };
    let Some(block) = crate::block::Block::decode_exact(&raw) else {
        return BlockTxnReadOutcome::Unavailable;
    };
    assert_eq!(block.header.hash(), request.block_hash());
    let Some(transactions) = block.transactions.as_ref() else {
        return BlockTxnReadOutcome::Unavailable;
    };
    match crate::compact_block::build_block_txn(&block.header, transactions, request) {
        Some(block_txn) => BlockTxnReadOutcome::Ready(block_txn),
        None => BlockTxnReadOutcome::InvalidIndex,
    }
}

enum OwnerLoopEvent {
    SwiftSyncJobDone(Box<SwiftSyncJobDone>),
    InboundAccepted(std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>),
    BridgeChanged,
    AddrmanSaved(Result<crate::addrman::SavedGeneration, std::io::Error>),
    BlocksConnected(
        Result<
            crate::chain_owner::NodeConnectBlocksOutcome,
            tokio::sync::oneshot::error::RecvError,
        >,
    ),
    CompactionChanged(Option<crate::chain_owner::CompactionState>),
    BlockDecoded(
        Box<
            Result<
                crate::block_decode_pool::DecodeOutcome,
                crate::block_decode_pool::DecodePanicked,
            >,
        >,
    ),
    Inbox(Box<crate::net::ConnToOwner>),
    BlockSubmitted(crate::submission::BlockSubmission),
    PeerCommand(crate::peer_control::Command),
    Relay(Box<RelayEvent>),
    Timer,
}

enum RelayEvent {
    Announced(crate::tx_relay::Announcement),
    AnnouncementsLagged(u64),
    MempoolWiped(crate::mempool_follow::Wipe),
    JobDone(Result<crate::tx_relay::JobDone, crate::chain_owner::ChainCallError>),
}

fn chain_closed_stop() -> RunStop {
    RunStop::Fatal(crate::net::RunError::ChainClosed.to_string())
}

fn shuffle_candidates<T>(items: &mut [T], rng: &mut impl crate::addrman::AddrRng) {
    for i in (1..items.len()).rev() {
        let bound = u64::try_from(i + 1).expect("seed count fits in u64");
        let j = usize::try_from(rng.next_u64() % bound).expect("index fits in usize");
        items.swap(i, j);
    }
}

async fn next_announcement(
    announcements: &mut tokio::sync::broadcast::Receiver<crate::tx_relay::Announcement>,
) -> RelayEvent {
    match announcements.recv().await {
        Ok(announcement) => RelayEvent::Announced(announcement),
        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
            RelayEvent::AnnouncementsLagged(skipped)
        }
        Err(tokio::sync::broadcast::error::RecvError::Closed) => std::future::pending().await,
    }
}

async fn next_mempool_wipe(
    wipes: &mut tokio::sync::broadcast::Receiver<crate::mempool_follow::Wipe>,
) -> crate::mempool_follow::Wipe {
    loop {
        match wipes.recv().await {
            Ok(wipe) => return wipe,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
            Err(tokio::sync::broadcast::error::RecvError::Closed) => std::future::pending().await,
        }
    }
}

async fn next_bridge_change(
    watch: &mut Option<tokio::sync::watch::Receiver<crate::utreexo_bridge::UtreexoBridgeSnapshot>>,
) {
    match watch {
        Some(rx) => {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "the owner loop waits for each event source in one place"
)]
async fn next_owner_event(
    inbox: &mut tokio::sync::mpsc::Receiver<crate::net::ConnToOwner>,
    in_flight_save: &mut Option<AddrmanSaveHandle>,
    in_flight_connect: &mut Option<
        tokio::sync::oneshot::Receiver<crate::chain_owner::NodeConnectBlocksOutcome>,
    >,
    compaction: &mut Compaction,
    relay_events: &mut RelayEvents,
    decode_pool: &mut Option<crate::block_decode_pool::BlockDecodePool>,
    rpc_requests: &mut RpcRequests,
    bridge_watch: &mut Option<
        tokio::sync::watch::Receiver<crate::utreexo_bridge::UtreexoBridgeSnapshot>,
    >,
    p2p_listener: Option<&tokio::net::TcpListener>,
    next_wake: tokio::time::Instant,
) -> OwnerLoopEvent {
    next_owner_event_with_swiftsync(
        inbox,
        in_flight_save,
        in_flight_connect,
        None,
        compaction,
        relay_events,
        decode_pool,
        rpc_requests,
        bridge_watch,
        p2p_listener,
        next_wake,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "the owner loop waits for each event source in one place"
)]
async fn next_owner_event_with_swiftsync(
    inbox: &mut tokio::sync::mpsc::Receiver<crate::net::ConnToOwner>,
    in_flight_save: &mut Option<AddrmanSaveHandle>,
    in_flight_connect: &mut Option<
        tokio::sync::oneshot::Receiver<crate::chain_owner::NodeConnectBlocksOutcome>,
    >,
    in_flight_swiftsync: Option<&mut tokio::task::JoinHandle<SwiftSyncJobDone>>,
    compaction: &mut Compaction,
    relay_events: &mut RelayEvents,
    decode_pool: &mut Option<crate::block_decode_pool::BlockDecodePool>,
    rpc_requests: &mut RpcRequests,
    bridge_watch: &mut Option<
        tokio::sync::watch::Receiver<crate::utreexo_bridge::UtreexoBridgeSnapshot>,
    >,
    p2p_listener: Option<&tokio::net::TcpListener>,
    next_wake: tokio::time::Instant,
) -> OwnerLoopEvent {
    let is_compacting = compaction.is_running;
    let mut compacted = std::pin::pin!(compaction.next_state());
    let mut recv = std::pin::pin!(inbox.recv());
    let mut sleep = std::pin::pin!(tokio::time::sleep_until(next_wake));
    let mut bridge_changed = std::pin::pin!(next_bridge_change(bridge_watch));
    let RelayEvents {
        job,
        announcements,
        wipes,
    } = relay_events;
    let RpcRequests {
        submissions,
        peer_commands,
    } = rpc_requests;
    let mut announced = std::pin::pin!(next_announcement(announcements));
    let mut wiped = std::pin::pin!(next_mempool_wipe(wipes));
    let mut in_flight_swiftsync = in_flight_swiftsync;
    std::future::poll_fn(|context| {
        if let Some(handle) = in_flight_swiftsync.as_deref_mut()
            && let std::task::Poll::Ready(joined) = std::pin::Pin::new(handle).poll(context)
        {
            return std::task::Poll::Ready(OwnerLoopEvent::SwiftSyncJobDone(Box::new(
                joined.expect("swiftsync chain task panicked"),
            )));
        }
        if let Some(handle) = in_flight_save.as_mut()
            && let std::task::Poll::Ready(joined) = std::pin::Pin::new(handle).poll(context)
        {
            let _ = in_flight_save.take();
            return std::task::Poll::Ready(OwnerLoopEvent::AddrmanSaved(
                joined.expect("addrman save task panicked"),
            ));
        }
        if let Some(connect_rx) = in_flight_connect.as_mut()
            && let std::task::Poll::Ready(result) = std::pin::Pin::new(connect_rx).poll(context)
        {
            let _ = in_flight_connect.take();
            return std::task::Poll::Ready(OwnerLoopEvent::BlocksConnected(result));
        }
        if let std::task::Poll::Ready(state) = compacted.as_mut().poll(context) {
            return std::task::Poll::Ready(OwnerLoopEvent::CompactionChanged(state));
        }
        if let Some(pool) = decode_pool.as_mut()
            && let std::task::Poll::Ready(outcome) = pool.poll_outcome(context)
        {
            return std::task::Poll::Ready(OwnerLoopEvent::BlockDecoded(Box::new(outcome)));
        }
        if let std::task::Poll::Ready(message) = recv.as_mut().poll(context) {
            return std::task::Poll::Ready(OwnerLoopEvent::Inbox(Box::new(
                message.expect("owner holds inbox_tx"),
            )));
        }
        if let std::task::Poll::Ready(()) = bridge_changed.as_mut().poll(context) {
            return std::task::Poll::Ready(OwnerLoopEvent::BridgeChanged);
        }
        if !is_compacting
            && let Some(submitted) = submissions.as_mut()
            && let std::task::Poll::Ready(submission) = submitted.poll_next(context)
        {
            match submission {
                Some(submission) => {
                    return std::task::Poll::Ready(OwnerLoopEvent::BlockSubmitted(submission));
                }
                None => *submissions = None,
            }
        }
        if let Some(commands) = peer_commands.as_mut()
            && let std::task::Poll::Ready(command) = commands.poll_next(context)
        {
            match command {
                Some(command) => {
                    return std::task::Poll::Ready(OwnerLoopEvent::PeerCommand(command));
                }
                None => *peer_commands = None,
            }
        }
        if let std::task::Poll::Ready(wipe) = wiped.as_mut().poll(context) {
            return std::task::Poll::Ready(OwnerLoopEvent::Relay(Box::new(
                RelayEvent::MempoolWiped(wipe),
            )));
        }
        if let std::task::Poll::Ready(event) = announced.as_mut().poll(context) {
            return std::task::Poll::Ready(OwnerLoopEvent::Relay(Box::new(event)));
        }
        if let Some(running) = job.as_mut()
            && let std::task::Poll::Ready(done) = running.as_mut().poll(context)
        {
            *job = None;
            return std::task::Poll::Ready(OwnerLoopEvent::Relay(Box::new(RelayEvent::JobDone(
                done,
            ))));
        }
        if let Some(listener) = p2p_listener
            && let std::task::Poll::Ready(accepted) = listener.poll_accept(context)
        {
            return std::task::Poll::Ready(OwnerLoopEvent::InboundAccepted(accepted));
        }
        if let std::task::Poll::Ready(()) = sleep.as_mut().poll(context) {
            return std::task::Poll::Ready(OwnerLoopEvent::Timer);
        }
        std::task::Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper mirrors Node::new_with_handle"
    )]
    fn new_test_node<'a, G: crate::netgroup::GroupMapper, R: crate::addrman::AddrRng>(
        chain: &crate::chain_owner::test_support::TestChain,
        peer_manager: crate::peer_manager::PeerManager<G>,
        rng: R,
        mode: &super::PeerMode,
        transport: crate::net::Transport,
        metrics: &'a crate::metrics::Metrics,
        rpc_peers: &'a super::RpcPeers,
        rpc_stale_tip: &'a super::RpcStaleTip,
        network_dir: Option<std::path::PathBuf>,
    ) -> super::Node<'a, G, R> {
        super::Node::new_with_handle(
            chain.handle.clone(),
            peer_manager,
            rng,
            mode,
            transport,
            crate::net::ProxyConfig::default(),
            metrics,
            rpc_peers,
            rpc_stale_tip,
            network_dir,
        )
        .unwrap()
    }

    fn follow_paused_time_only<G: crate::netgroup::GroupMapper, R: crate::addrman::AddrRng>(
        node: &mut super::Node<'_, G, R>,
    ) {
        node.wall_clock = || 0;
    }

    async fn make_synced_on_handle(
        handle: &crate::chain::ChainHandle,
        work_min: crate::pow::Work,
        salt: crate::headerssync::Salt,
        clock: u64,
        start: std::time::Instant,
    ) -> crate::net_processing::SyncedState {
        let s = handle.node_new_syncing(work_min, salt, 0).await.unwrap();
        let (s, _, _) = handle
            .node_syncing_tick(s, start, 1)
            .await
            .unwrap()
            .unwrap();
        let empty = test_message(crate::protocol::HEADERS, &[0]);
        let (_, res) = handle
            .node_syncing_receive(s, empty, clock, start)
            .await
            .unwrap();
        let (crate::net_processing::SyncingStateReceived::Synced(synced, _), _) = res.unwrap()
        else {
            panic!("expected synced");
        };
        *synced
    }

    struct LoopbackOctetGroup {
        override_ip: Option<(std::net::Ipv4Addr, u32)>,
    }

    impl LoopbackOctetGroup {
        fn distinct() -> Self {
            Self { override_ip: None }
        }

        fn with_override(ip: std::net::Ipv4Addr, group: u32) -> Self {
            Self {
                override_ip: Some((ip, group)),
            }
        }
    }

    impl crate::netgroup::GroupMapper for LoopbackOctetGroup {
        fn group(&self, ip: std::net::IpAddr) -> crate::netgroup::NetGroup {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    let id = if let Some((target, group)) = self.override_ip
                        && v4 == target
                    {
                        group
                    } else {
                        u32::from(v4.octets()[3]).max(1)
                    };
                    crate::netgroup::NetGroup::Asn(std::num::NonZeroU32::new(id).unwrap())
                }
                std::net::IpAddr::V6(_) => crate::netgroup::NetGroup::Local,
            }
        }
    }

    struct DetRng(u64);

    impl crate::addrman::AddrRng for DetRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0
        }
    }

    struct SplitMixRng(u64);

    impl crate::addrman::AddrRng for SplitMixRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("elo-node-test-{label}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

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

    fn encode_headers_payload(headers: &[crate::block::BlockHeader]) -> Vec<u8> {
        let mut out = Vec::new();
        crate::serialize::write_compact_size(&mut out, headers.len());
        for header in headers {
            header.encode(&mut out);
            out.push(0);
        }
        out
    }

    fn encode_block_payload(block: &crate::block::Block) -> Vec<u8> {
        let mut out = Vec::new();
        block.encode(&mut out);
        out
    }

    async fn read_v1_frame(
        stream: &mut tokio::net::TcpStream,
    ) -> Result<(crate::protocol::MessageType, Vec<u8>), std::io::Error> {
        let mut header = [0u8; crate::transport::MESSAGE_HEADER_SIZE];
        stream.read_exact(&mut header).await?;
        let length = u32::from_le_bytes([header[16], header[17], header[18], header[19]]) as usize;
        let mut payload = vec![0u8; length];
        stream.read_exact(&mut payload).await?;
        let mut raw_cmd = [0u8; 12];
        raw_cmd.copy_from_slice(&header[4..16]);
        let msg_type = crate::protocol::MessageType::new(raw_cmd)
            .expect("mock peer received valid v1 command");
        Ok((msg_type, payload))
    }

    async fn write_v1_frame(
        stream: &mut tokio::net::TcpStream,
        network: crate::chainparams::Network,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<(), std::io::Error> {
        let frame = crate::transport::encode(network, msg_type, payload);
        stream.write_all(&frame).await
    }

    #[derive(Clone)]
    struct MockPeerBehavior {
        network: crate::chainparams::Network,
        blocks: Vec<crate::block::Block>,
        drop_after_blocks: Option<usize>,
        post_connect_addr: Option<Vec<u8>>,
        extra_fork: Option<Vec<crate::block::Block>>,
    }

    impl MockPeerBehavior {
        fn idle() -> Self {
            Self {
                network: crate::chainparams::Network::Regtest,
                blocks: Vec::new(),
                drop_after_blocks: None,
                post_connect_addr: None,
                extra_fork: None,
            }
        }
    }

    struct MockPeerMetrics {
        connections: std::sync::atomic::AtomicUsize,
        saw_getaddr: std::sync::atomic::AtomicBool,
    }

    impl MockPeerMetrics {
        fn new() -> Self {
            Self {
                connections: std::sync::atomic::AtomicUsize::new(0),
                saw_getaddr: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    struct MockPeerHandle {
        addr: std::net::SocketAddr,
        metrics: std::sync::Arc<MockPeerMetrics>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockPeerHandle {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_mock_peer(
        advertised_ip: std::net::Ipv4Addr,
        behavior: MockPeerBehavior,
    ) -> std::sync::Arc<MockPeerHandle> {
        let (addr, metrics, _trigger_fork, task) =
            spawn_mock_peer_with_fork(advertised_ip, behavior).await;
        std::sync::Arc::new(MockPeerHandle {
            addr,
            metrics,
            task,
        })
    }

    async fn spawn_mock_peer_with_fork(
        advertised_ip: std::net::Ipv4Addr,
        behavior: MockPeerBehavior,
    ) -> (
        std::net::SocketAddr,
        std::sync::Arc<MockPeerMetrics>,
        std::sync::Arc<tokio::sync::Notify>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr =
            std::net::SocketAddr::from((advertised_ip, listener.local_addr().unwrap().port()));
        let metrics = std::sync::Arc::new(MockPeerMetrics::new());
        let trigger_fork = std::sync::Arc::new(tokio::sync::Notify::new());
        let metrics_clone = std::sync::Arc::clone(&metrics);
        let fork_notify = std::sync::Arc::clone(&trigger_fork);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, peer_addr)) = listener.accept().await else {
                    break;
                };
                metrics_clone
                    .connections
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let behavior = behavior.clone();
                let metrics_conn = std::sync::Arc::clone(&metrics_clone);
                let fork_conn = std::sync::Arc::clone(&fork_notify);
                tokio::spawn(async move {
                    let _ = run_mock_connection(
                        &mut stream,
                        peer_addr,
                        behavior,
                        metrics_conn,
                        fork_conn,
                    )
                    .await;
                });
            }
        });

        (addr, metrics, trigger_fork, task)
    }

    async fn spawn_socks5_proxy(peers: Vec<std::net::SocketAddr>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let peers = peers.clone();
                tokio::spawn(async move {
                    let _ = run_socks5_connection(stream, &peers).await;
                });
            }
        });
        proxy_addr
    }

    async fn run_socks5_connection(
        mut client: tokio::net::TcpStream,
        peers: &[std::net::SocketAddr],
    ) -> Result<(), std::io::Error> {
        let mut greeting = [0u8; 4];
        client.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 2, 2, 0]);
        client.write_all(&[5, 0]).await?;

        let mut request = [0u8; 10];
        client.read_exact(&mut request).await?;
        let [5, 1, 0, 1, a, b, c, d, port_high, port_low] = request else {
            panic!("expected a SOCKS5 IPv4 connect request, got {request:?}");
        };
        let port = u16::from_be_bytes([port_high, port_low]);
        if !peers.contains(&std::net::SocketAddr::from(([a, b, c, d], port))) {
            return client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        }
        let mut peer =
            tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        tokio::io::copy_bidirectional(&mut client, &mut peer).await?;
        Ok(())
    }

    async fn run_mock_connection(
        stream: &mut tokio::net::TcpStream,
        peer_addr: std::net::SocketAddr,
        behavior: MockPeerBehavior,
        metrics: std::sync::Arc<MockPeerMetrics>,
        fork_notify: std::sync::Arc<tokio::sync::Notify>,
    ) -> Result<(), std::io::Error> {
        let (cmd, _payload) = read_v1_frame(stream).await?;
        assert_eq!(cmd, crate::protocol::VERSION);

        let version = crate::protocol::Version {
            version: crate::protocol::PROTOCOL_VERSION,
            services: crate::protocol::ServiceFlags::NETWORK_WITNESS,
            timestamp: 1_700_000_000,
            addr_recv: crate::protocol::Address::new(
                crate::protocol::ServiceFlags::NONE,
                peer_addr,
            ),
            addr_from: crate::protocol::Address::new(
                crate::protocol::ServiceFlags::NETWORK_WITNESS,
                std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            ),
            nonce: crate::net::nonce(),
            user_agent: crate::protocol::UserAgent::elo(),
            start_height: 0,
            relay: false,
        };
        let mut version_payload = Vec::new();
        version.encode(&mut version_payload);
        write_v1_frame(
            stream,
            behavior.network,
            crate::protocol::VERSION,
            &version_payload,
        )
        .await?;
        write_v1_frame(stream, behavior.network, crate::protocol::VERACK, &[]).await?;

        let mut sent_headers = false;
        let mut sent_blocks = 0_usize;
        let mut active_blocks = behavior.blocks.clone();
        let mut fork_pending = behavior.extra_fork.clone();

        if let Some(addr_payload) = &behavior.post_connect_addr {
            write_v1_frame(
                stream,
                behavior.network,
                crate::protocol::ADDR,
                addr_payload,
            )
            .await?;
        }

        loop {
            let fork_fut = fork_notify.notified();
            tokio::pin!(fork_fut);
            let mut header_buf = [0u8; crate::transport::MESSAGE_HEADER_SIZE];
            enum Event {
                Frame(Result<usize, std::io::Error>),
                Fork,
            }
            let event = std::future::poll_fn(|cx| {
                if fork_pending.is_some() && std::pin::Pin::new(&mut fork_fut).poll(cx).is_ready() {
                    return std::task::Poll::Ready(Event::Fork);
                }
                let mut read_buf = tokio::io::ReadBuf::new(&mut header_buf);
                if let std::task::Poll::Ready(res) =
                    std::pin::Pin::new(&mut *stream).poll_read(cx, &mut read_buf)
                {
                    let n = res.map(|()| read_buf.filled().len());
                    return std::task::Poll::Ready(Event::Frame(n));
                }
                std::task::Poll::Pending
            })
            .await;

            match event {
                Event::Fork => {
                    if let Some(fork_blocks) = fork_pending.take() {
                        let headers: Vec<_> = fork_blocks.iter().map(|b| b.header).collect();
                        active_blocks = fork_blocks;
                        sent_headers = false;
                        let payload = encode_headers_payload(&headers);
                        write_v1_frame(
                            stream,
                            behavior.network,
                            crate::protocol::HEADERS,
                            &payload,
                        )
                        .await?;
                    }
                }
                Event::Frame(Ok(0)) => return Ok(()),
                Event::Frame(Err(e)) => return Err(e),
                Event::Frame(Ok(n)) => {
                    if n < header_buf.len() {
                        stream.read_exact(&mut header_buf[n..]).await?;
                    }
                    let length = u32::from_le_bytes([
                        header_buf[16],
                        header_buf[17],
                        header_buf[18],
                        header_buf[19],
                    ]) as usize;
                    let mut payload = vec![0u8; length];
                    stream.read_exact(&mut payload).await?;
                    let mut raw_cmd = [0u8; 12];
                    raw_cmd.copy_from_slice(&header_buf[4..16]);
                    let msg_type =
                        crate::protocol::MessageType::new(raw_cmd).expect("valid v1 cmd");

                    if msg_type == crate::protocol::GETADDR {
                        metrics
                            .saw_getaddr
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                    } else if msg_type == crate::protocol::PING && payload.len() == 8 {
                        write_v1_frame(stream, behavior.network, crate::protocol::PONG, &payload)
                            .await?;
                    } else if msg_type == crate::protocol::GETHEADERS {
                        let headers: Vec<_> = if !sent_headers && !active_blocks.is_empty() {
                            sent_headers = true;
                            active_blocks.iter().map(|b| b.header).collect()
                        } else {
                            Vec::new()
                        };
                        let resp = encode_headers_payload(&headers);
                        write_v1_frame(stream, behavior.network, crate::protocol::HEADERS, &resp)
                            .await?;
                    } else if msg_type == crate::protocol::GETDATA {
                        let mut slice = payload.as_slice();
                        let count = crate::serialize::read_compact_size(&mut slice).unwrap_or(0);
                        for _ in 0..count {
                            if slice.len() < 36 {
                                break;
                            }
                            let mut hash_bytes = [0u8; 32];
                            hash_bytes.copy_from_slice(&slice[4..36]);
                            slice = &slice[36..];
                            let requested =
                                bitcoin_hashes::sha256d::Hash::from_byte_array(hash_bytes);
                            if let Some(limit) = behavior.drop_after_blocks
                                && sent_blocks >= limit
                            {
                                return Ok(());
                            }
                            if let Some(block) =
                                active_blocks.iter().find(|b| b.header.hash() == requested)
                            {
                                let resp = encode_block_payload(block);
                                write_v1_frame(
                                    stream,
                                    behavior.network,
                                    crate::protocol::BLOCK,
                                    &resp,
                                )
                                .await?;
                                sent_blocks += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
    }

    #[test]
    fn reconnect_backoff_peer_end_and_peer_mode_enforce_bounds() {
        let mut backoff = super::ReconnectBackoff::new();
        let closed = super::PeerEnd::Handshake(crate::net::HandshakeError::Closed);
        assert_eq!(backoff.wait_after(&closed), super::RECONNECT_WAIT_MIN);
        assert_eq!(
            backoff.wait_after(&closed),
            std::time::Duration::from_secs(10)
        );
        assert_eq!(
            backoff.wait_after(&closed),
            std::time::Duration::from_secs(20)
        );
        assert_eq!(
            backoff.wait_after(&closed),
            std::time::Duration::from_secs(40)
        );
        assert_eq!(backoff.wait_after(&closed), super::RECONNECT_WAIT_MAX);
        assert_eq!(backoff.wait_after(&closed), super::RECONNECT_WAIT_MAX);

        let run_closed = super::PeerEnd::Run(crate::net::RunError::Closed);
        assert_eq!(backoff.wait_after(&run_closed), super::RECONNECT_WAIT_MIN);
        assert!(!format!("{closed}").is_empty());
        assert!(!format!("{run_closed}").is_empty());

        let wrong_magic = super::PeerEnd::Handshake(crate::net::HandshakeError::Transport(
            crate::net::TransportError::WrongMagic {
                expected: crate::chainparams::Network::Regtest,
                found: [0, 0, 0, 0],
            },
        ));
        assert!(!wrong_magic.retries(true));
        assert!(wrong_magic.retries(false));

        let obsolete = super::PeerEnd::Handshake(crate::net::HandshakeError::NetProcessing(
            crate::net::PeerHandshakeError::Obsolete(60000),
        ));
        assert!(!obsolete.retries(true));
        assert!(obsolete.retries(false));

        let no_proxy = super::PeerEnd::Handshake(crate::net::HandshakeError::Connect {
            address: std::net::SocketAddr::from(([127, 0, 0, 1], 18444)).into(),
            addresses_count: 1,
            error: crate::net::ConnectError::NoProxy,
        });
        assert!(!no_proxy.retries(true));
        assert!(no_proxy.retries(false));

        let network_disabled = super::PeerEnd::Handshake(crate::net::HandshakeError::Connect {
            address: std::net::SocketAddr::from(([127, 0, 0, 1], 18444)).into(),
            addresses_count: 1,
            error: crate::net::ConnectError::NetworkDisabled,
        });
        assert!(!network_disabled.retries(true));
        assert!(network_disabled.retries(false));

        let salt_err = super::PeerEnd::Handshake(crate::net::HandshakeError::Salt(
            std::io::Error::other("entropy"),
        ));
        assert!(!salt_err.retries(true));
        assert!(!salt_err.retries(false));
        assert!(closed.retries(true));
        assert!(run_closed.retries(true));

        let mapped: std::net::SocketAddr = "[::ffff:203.0.113.5]:8333".parse().unwrap();
        let target_addr = super::PeerTarget::Address(crate::net::PeerAddress::new(mapped).unwrap());
        assert_eq!(target_addr.to_string(), "203.0.113.5:8333");
        assert_eq!(
            target_addr.canonical_addr(),
            Some("203.0.113.5:8333".parse().unwrap())
        );
        let target_name = super::PeerTarget::Name {
            name: crate::net::Name::new("localhost").unwrap(),
            port: std::num::NonZeroU16::new(18444).unwrap(),
        };
        assert_eq!(target_name.to_string(), "localhost:18444");
        assert_eq!(target_name.canonical_addr(), None);

        let mode_auto = super::PeerMode::Automatic {
            manual_peers: vec![target_addr.clone(), target_name.clone()],
        };
        assert!(!mode_auto.is_connect_only());
        assert_eq!(mode_auto.targets().len(), 2);
        let cfg_auto = mode_auto.build_policy(Vec::new()).unwrap();
        let mgr_auto = crate::peer_manager::PeerManager::new(
            cfg_auto,
            crate::addrman::AddrMan::new(
                [0u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            ),
        );
        assert_eq!(mgr_auto.named_manual_slots(), 1);
        assert_eq!(
            mode_auto.reserved_outbound_slots(),
            crate::peer_manager::TOTAL_PEERS_WITH_EXTRA_MAX
        );
        let auto_reserved = mode_auto.reserved_outbound_slots();
        let auto_zero = crate::peer_manager::PeerManager::new(
            mode_auto
                .build_policy(Vec::new())
                .unwrap()
                .with_max_connections(auto_reserved),
            crate::addrman::AddrMan::new(
                [0u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            ),
        );
        assert_eq!(auto_zero.inbound_slots_limit(), 0);
        let auto_one = crate::peer_manager::PeerManager::new(
            mode_auto
                .build_policy(Vec::new())
                .unwrap()
                .with_max_connections(auto_reserved + 1),
            crate::addrman::AddrMan::new(
                [0u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            ),
        );
        assert_eq!(auto_one.inbound_slots_limit(), 1);

        let mode_conn = super::PeerMode::ConnectOnly {
            peers: vec![target_addr, target_name],
        };
        assert!(mode_conn.is_connect_only());
        assert_eq!(
            mode_conn.reserved_outbound_slots(),
            crate::peer_manager::MANUAL_PEERS_MAX
        );
        let conn_reserved = mode_conn.reserved_outbound_slots();
        let conn_zero = crate::peer_manager::PeerManager::new(
            mode_conn
                .build_policy(Vec::new())
                .unwrap()
                .with_max_connections(conn_reserved),
            crate::addrman::AddrMan::new(
                [0u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            ),
        );
        assert_eq!(conn_zero.inbound_slots_limit(), 0);
        let conn_one = crate::peer_manager::PeerManager::new(
            mode_conn
                .build_policy(Vec::new())
                .unwrap()
                .with_max_connections(conn_reserved + 1),
            crate::addrman::AddrMan::new(
                [0u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            ),
        );
        assert_eq!(conn_one.inbound_slots_limit(), 1);
        let cfg_conn = mode_conn.build_policy(Vec::new()).unwrap();
        let mgr_conn = crate::peer_manager::PeerManager::new(
            cfg_conn,
            crate::addrman::AddrMan::new(
                [0u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            ),
        );
        assert_eq!(mgr_conn.named_manual_slots(), 1);

        let mode_standalone = super::PeerMode::Standalone;
        assert!(mode_standalone.is_standalone());
        assert!(!mode_standalone.is_automatic());
        assert!(!mode_standalone.is_connect_only());
        assert_eq!(mode_standalone.targets(), &[]);
        assert_eq!(
            mode_standalone.reserved_outbound_slots(),
            crate::peer_manager::MANUAL_PEERS_MAX
        );
        let standalone_reserved = mode_standalone.reserved_outbound_slots();
        let standalone_zero = crate::peer_manager::PeerManager::new(
            mode_standalone
                .build_policy(Vec::new())
                .unwrap()
                .with_max_connections(standalone_reserved),
            crate::addrman::AddrMan::new(
                [0u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            ),
        );
        assert_eq!(standalone_zero.inbound_slots_limit(), 0);
        let standalone_one = crate::peer_manager::PeerManager::new(
            mode_standalone
                .build_policy(Vec::new())
                .unwrap()
                .with_max_connections(standalone_reserved + 1),
            crate::addrman::AddrMan::new(
                [0u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            ),
        );
        assert_eq!(standalone_one.inbound_slots_limit(), 1);
        let cfg_standalone = mode_standalone.build_policy(Vec::new()).unwrap();
        let mut addrman = crate::addrman::AddrMan::new(
            [0u8; 32],
            crate::chainparams::Network::Regtest,
            LoopbackOctetGroup::distinct(),
        );
        let mut rng = DetRng(1);
        assert!(addrman.add(
            std::net::SocketAddr::from(([1, 2, 3, 4], 18_444)),
            0b1001,
            1,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
            0,
            1,
            &mut rng,
        ));
        let mut mgr_standalone = crate::peer_manager::PeerManager::new(cfg_standalone, addrman);
        let mut actions = Vec::new();
        for now_secs in [1, 1_000, 1_000_000] {
            mgr_standalone.handle(
                crate::peer_manager::PeerEvent::Tick { now_secs },
                &mut rng,
                &mut actions,
            );
        }
        assert_eq!(actions, Vec::new());

        let shut_anchors = super::ShutdownError::Anchors(std::io::Error::other("disk"));
        let shut_addrman = super::ShutdownError::AddrMan(std::io::Error::other("disk"));
        let shut_bans = super::ShutdownError::BanList(std::io::Error::other("disk"));
        let shut_fees = super::ShutdownError::FeeEstimates(std::io::Error::other("disk"));
        assert!(format!("{shut_anchors}").starts_with("anchors:"));
        assert!(format!("{shut_addrman}").starts_with("addrman:"));
        assert!(format!("{shut_bans}").starts_with("banlist:"));
        assert!(format!("{shut_fees}").starts_with("fee estimates:"));
    }

    #[test]
    fn automatic_mode_fills_eight_full_two_block_relay_anchors_and_manual_peer() {
        runtime().block_on(async {
            let mut anchors = Vec::new();
            let mut full_peers = Vec::new();
            for octet in 2_u8..=3 {
                anchors.push(
                    spawn_mock_peer(
                        std::net::Ipv4Addr::new(127, 0, 0, octet),
                        MockPeerBehavior::idle(),
                    )
                    .await,
                );
            }
            let addr_entry = crate::addr_relay::WireAddr {
                addr: "127.0.0.99:18444".parse().unwrap(),
                services: crate::protocol::ServiceFlags::NETWORK_WITNESS.bits(),
                time: u32::try_from(crate::net::clock()).unwrap(),
            };
            let valid_addr_payload = crate::addr_relay::encode_v1(&[addr_entry]).unwrap();

            for octet in 4_u8..=11 {
                let mut behavior = MockPeerBehavior::idle();
                if octet == 4 {
                    behavior.post_connect_addr = Some(valid_addr_payload.clone());
                }
                full_peers.push(
                    spawn_mock_peer(std::net::Ipv4Addr::new(127, 0, 0, octet), behavior).await,
                );
            }
            let manual_peer = spawn_mock_peer(
                std::net::Ipv4Addr::new(127, 0, 0, 13),
                MockPeerBehavior::idle(),
            )
            .await;

            let dir = TempDir::new("auto-8-2");
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();

            let mut rng = SplitMixRng(42);
            let now_secs = crate::net::clock();
            let addrman = (0_u8..=u8::MAX)
                .find_map(|key| {
                    let mut candidate = crate::addrman::AddrMan::new(
                        [key; 32],
                        crate::chainparams::Network::Regtest,
                        LoopbackOctetGroup::with_override(
                            std::net::Ipv4Addr::new(127, 0, 0, 13),
                            4,
                        ),
                    );
                    full_peers
                        .iter()
                        .all(|peer| {
                            candidate.add(
                                peer.addr,
                                crate::protocol::ServiceFlags::NETWORK_WITNESS.bits(),
                                now_secs,
                                std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                                0,
                                now_secs,
                                &mut rng,
                            )
                        })
                        .then_some(candidate)
                })
                .expect("some key gives every ephemeral port its own new-table slot");
            let anchor_addrs: Vec<_> = anchors
                .iter()
                .map(|p| crate::net::PeerAddress::new(p.addr).unwrap())
                .collect();
            let mode = super::PeerMode::Automatic {
                manual_peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(manual_peer.addr).unwrap(),
                )],
            };
            let proxy_addr = spawn_socks5_proxy(
                anchors
                    .iter()
                    .chain(&full_peers)
                    .chain([&manual_peer])
                    .map(|peer| peer.addr)
                    .collect(),
            )
            .await;
            let proxy = crate::net::ProxyConfig {
                proxy: Some(proxy_addr),
                ..crate::net::ProxyConfig::default()
            };
            let policy = mode.build_policy(anchor_addrs).unwrap().with_proxy(proxy);
            let peer_manager = crate::peer_manager::PeerManager::new(policy, addrman);

            let mut node = super::Node::new_with_handle(
                chain.handle.clone(),
                peer_manager,
                rng,
                &mode,
                crate::net::Transport::V1Only,
                proxy,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                Some(dir.path().to_path_buf()),
            )
            .unwrap();

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            loop {
                let counts = node.peer_manager().slot_counts();
                let all_getaddr = full_peers
                    .iter()
                    .filter(|p| {
                        p.metrics
                            .saw_getaddr
                            .load(std::sync::atomic::Ordering::SeqCst)
                    })
                    .count()
                    >= crate::peer_manager::OUTBOUND_FULL_MAX
                    && manual_peer
                        .metrics
                        .saw_getaddr
                        .load(std::sync::atomic::Ordering::SeqCst);
                let got_addr_entry = node
                    .peer_manager()
                    .addrman()
                    .get(
                        "127.0.0.99:18444"
                            .parse::<crate::net::NetSocketAddr>()
                            .unwrap(),
                    )
                    .is_some();
                if counts.full_outbound == crate::peer_manager::OUTBOUND_FULL_MAX
                    && counts.block_relay_only == crate::peer_manager::BLOCK_RELAY_ONLY_MAX
                    && counts.manual == 1
                    && all_getaddr
                    && got_addr_entry
                {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out filling 8+2+1 slots: counts={counts:?} got_addr_entry={got_addr_entry} \
                     manual_getaddr={} silent_full_peers={:?}",
                    manual_peer
                        .metrics
                        .saw_getaddr
                        .load(std::sync::atomic::Ordering::SeqCst),
                    full_peers
                        .iter()
                        .filter(|p| {
                            !p.metrics
                                .saw_getaddr
                                .load(std::sync::atomic::Ordering::SeqCst)
                        })
                        .map(|p| p.addr)
                        .collect::<Vec<_>>()
                );
                let wake = node.next_wake().min(deadline);
                let event = super::next_owner_event(
                    &mut node.inbox_rx,
                    &mut node.in_flight_addrman_save,
                    &mut node.in_flight_connect,
                    &mut node.compaction,
                    &mut node.relay_events,
                    &mut node.decode_pool,
                    &mut super::RpcRequests::default(),
                    &mut None,
                    None,
                    wake,
                )
                .await;
                match event {
                    super::OwnerLoopEvent::Inbox(msg) => {
                        node.handle_conn_event(*msg, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockSubmitted(_)
                    | super::OwnerLoopEvent::PeerCommand(_) => unreachable!(),
                    super::OwnerLoopEvent::Relay(event) => {
                        node.handle_relay_event(*event, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::Timer => {
                        node.handle_timers(&mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::AddrmanSaved(res) => {
                        node.peer_manager.mark_addrman_saved(res.unwrap());
                    }
                    super::OwnerLoopEvent::CompactionChanged(state) => {
                        node
                            .handle_compaction_state(state, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::BlocksConnected(res) => {
                        node.handle_connect_outcome(res, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockDecoded(outcome) => {
                        node.handle_decode_outcome(*outcome, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::InboundAccepted(_)
                    | super::OwnerLoopEvent::BridgeChanged
                    | super::OwnerLoopEvent::SwiftSyncJobDone(_) => {}
                }
            }

            assert_eq!(node.connected_count(), 11);
            assert_eq!(rpc_peers.borrow().len(), 11);
            for anchor in &anchors {
                assert!(
                    !anchor
                        .metrics
                        .saw_getaddr
                        .load(std::sync::atomic::Ordering::SeqCst)
                );
            }

            let expected_anchors = node.peer_manager().block_relay_only_addrs();
            assert_eq!(expected_anchors.len(), 2);
            let phases = std::cell::RefCell::new(Vec::new());
            let on_phase = |phase| {
                assert!(!dir.path().join("anchors.dat").exists());
                assert!(!dir.path().join("addrman.dat").exists());
                phases.borrow_mut().push(phase);
            };
            node.shutdown_with_log(Some(dir.path()), on_phase, |_| Ok(()))
                .await
                .unwrap();
            assert_eq!(
                phases.into_inner(),
                [
                    crate::logging::StopPhase::UtxoFlush,
                    crate::logging::StopPhase::PeerCache,
                ]
            );

            let loaded_anchors =
                crate::anchors::load(dir.path(), crate::chainparams::Network::Regtest).unwrap();
            let loaded_sockets: Vec<_> = loaded_anchors
                .into_iter()
                .map(crate::net::PeerAddress::net_socket_addr)
                .collect();
            assert_eq!(loaded_sockets, expected_anchors);
            assert!(dir.path().join("addrman.dat").exists());
        });
    }

    #[test]
    fn connect_only_mode_is_exclusive_supports_named_peer_and_skips_anchors() {
        runtime().block_on(async {
            let static_peer =
                spawn_mock_peer(std::net::Ipv4Addr::LOCALHOST, MockPeerBehavior::idle()).await;
            let named_peer =
                spawn_mock_peer(std::net::Ipv4Addr::LOCALHOST, MockPeerBehavior::idle()).await;
            let unconfigured_peer =
                spawn_mock_peer(std::net::Ipv4Addr::LOCALHOST, MockPeerBehavior::idle()).await;

            let dir = TempDir::new("connect-only");
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();

            let mut rng = DetRng(99);
            let now_secs = crate::net::clock();
            let mut addrman = crate::addrman::AddrMan::new(
                [9u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            addrman.add(
                unconfigured_peer.addr,
                crate::protocol::ServiceFlags::NETWORK_WITNESS.bits(),
                now_secs,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                0,
                now_secs,
                &mut rng,
            );

            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(
                        crate::net::PeerAddress::new(static_peer.addr).unwrap(),
                    ),
                    super::PeerTarget::Name {
                        name: crate::net::Name::new("localhost").unwrap(),
                        port: std::num::NonZeroU16::new(named_peer.addr.port()).unwrap(),
                    },
                ],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(policy, addrman);

            let mut node = new_test_node(
                &chain,
                peer_manager,
                rng,
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            loop {
                let counts = node.peer_manager().slot_counts();
                if counts.manual == 2 {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                let wake = node.next_wake().min(deadline);
                let event = super::next_owner_event(
                    &mut node.inbox_rx,
                    &mut node.in_flight_addrman_save,
                    &mut node.in_flight_connect,
                    &mut node.compaction,
                    &mut node.relay_events,
                    &mut node.decode_pool,
                    &mut super::RpcRequests::default(),
                    &mut None,
                    None,
                    wake,
                )
                .await;
                match event {
                    super::OwnerLoopEvent::Inbox(msg) => {
                        node.handle_conn_event(*msg, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockSubmitted(_)
                    | super::OwnerLoopEvent::PeerCommand(_) => unreachable!(),
                    super::OwnerLoopEvent::Relay(event) => {
                        node.handle_relay_event(*event, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::Timer => {
                        node.handle_timers(&mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::InboundAccepted(_)
                    | super::OwnerLoopEvent::BridgeChanged
                    | super::OwnerLoopEvent::SwiftSyncJobDone(_)
                    | super::OwnerLoopEvent::AddrmanSaved(_) => {}
                    super::OwnerLoopEvent::CompactionChanged(state) => {
                        node.handle_compaction_state(state, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::BlocksConnected(res) => {
                        node.handle_connect_outcome(res, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockDecoded(outcome) => {
                        node.handle_decode_outcome(*outcome, &mut on_log)
                            .await
                            .unwrap();
                    }
                }
            }

            let counts = node.peer_manager().slot_counts();
            assert_eq!(counts.full_outbound, 0);
            assert_eq!(counts.block_relay_only, 0);
            assert_eq!(counts.manual, 2);
            assert_eq!(
                unconfigured_peer
                    .metrics
                    .connections
                    .load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert!(
                !static_peer
                    .metrics
                    .saw_getaddr
                    .load(std::sync::atomic::Ordering::SeqCst)
            );
            assert!(
                !named_peer
                    .metrics
                    .saw_getaddr
                    .load(std::sync::atomic::Ordering::SeqCst)
            );

            let phases = std::cell::RefCell::new(Vec::new());
            node.shutdown_with_log(None, |phase| phases.borrow_mut().push(phase), |_| Ok(()))
                .await
                .unwrap();
            assert_eq!(phases.into_inner(), [crate::logging::StopPhase::UtxoFlush]);
            assert!(!dir.path().join("anchors.dat").exists());
        });
    }

    #[test]
    fn multi_peer_block_download_failover_and_reorg_connect_winning_branch() {
        runtime().block_on(async {
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let chain_a = mine_regtest_chain(genesis, 1, 3, 1);
            let chain_b = mine_regtest_chain(genesis, 1, 4, 2);

            let mut behavior_a = MockPeerBehavior::idle();
            behavior_a.blocks = chain_a.clone();
            behavior_a.drop_after_blocks = Some(1);
            let peer_a = spawn_mock_peer(std::net::Ipv4Addr::LOCALHOST, behavior_a).await;

            let mut behavior_b = MockPeerBehavior::idle();
            behavior_b.blocks = chain_a.clone();
            behavior_b.extra_fork = Some(chain_b.clone());
            let (peer_b_addr, _peer_b_metrics, fork_notify, peer_b_task) =
                spawn_mock_peer_with_fork(std::net::Ipv4Addr::LOCALHOST, behavior_b).await;

            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();

            let rng = DetRng(7);
            let addrman = crate::addrman::AddrMan::new(
                [3u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(peer_a.addr).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(peer_b_addr).unwrap()),
                ],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(policy, addrman);

            let mut node = new_test_node(
                &chain,
                peer_manager,
                rng,
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            node.ensure_decode_pool().unwrap();
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut fork_triggered = false;
            loop {
                if !fork_triggered && node.connected_height() == 3 {
                    assert_eq!(node.tip().hash(), chain_a[2].header.hash());
                    fork_notify.notify_one();
                    fork_triggered = true;
                }
                if fork_triggered && node.connected_height() == 4 {
                    assert_eq!(node.tip().hash(), chain_b[3].header.hash());
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for failover/reorg: connected={} tip={}",
                    node.connected_height(),
                    node.tip().height()
                );
                let wake = node.next_wake().min(deadline);
                let event = super::next_owner_event(
                    &mut node.inbox_rx,
                    &mut node.in_flight_addrman_save,
                    &mut node.in_flight_connect,
                    &mut node.compaction,
                    &mut node.relay_events,
                    &mut node.decode_pool,
                    &mut super::RpcRequests::default(),
                    &mut None,
                    None,
                    wake,
                )
                .await;
                match event {
                    super::OwnerLoopEvent::Inbox(msg) => {
                        node.handle_conn_event(*msg, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockSubmitted(_)
                    | super::OwnerLoopEvent::PeerCommand(_) => unreachable!(),
                    super::OwnerLoopEvent::Relay(event) => {
                        node.handle_relay_event(*event, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::Timer => {
                        node.handle_timers(&mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::InboundAccepted(_)
                    | super::OwnerLoopEvent::BridgeChanged
                    | super::OwnerLoopEvent::SwiftSyncJobDone(_)
                    | super::OwnerLoopEvent::AddrmanSaved(_) => {}
                    super::OwnerLoopEvent::CompactionChanged(state) => {
                        node.handle_compaction_state(state, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::BlocksConnected(res) => {
                        node.handle_connect_outcome(res, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockDecoded(outcome) => {
                        node.handle_decode_outcome(*outcome, &mut on_log)
                            .await
                            .unwrap();
                    }
                }
            }

            node.drain_background().await;
            peer_b_task.abort();
        });
    }

    #[test]
    fn single_connect_wrong_magic_stops_fatally_while_multi_peer_retries() {
        runtime().block_on(async {
            let mut wrong_behavior = MockPeerBehavior::idle();
            wrong_behavior.network = crate::chainparams::Network::Mainnet;
            let wrong_peer = spawn_mock_peer(std::net::Ipv4Addr::LOCALHOST, wrong_behavior).await;

            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(wrong_peer.addr).unwrap(),
                )],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [1u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(1),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );
            let stop =
                tokio::time::timeout(std::time::Duration::from_secs(5), node.run(|_| Ok(())))
                    .await
                    .expect("single wrong-magic peer stops promptly");
            assert!(
                matches!(stop, super::RunStop::Fatal(ref msg) if msg.contains("wrong network")),
                "expected fatal wrong-network stop, got {stop:?}"
            );

            let good_peer =
                spawn_mock_peer(std::net::Ipv4Addr::LOCALHOST, MockPeerBehavior::idle()).await;
            let chain2 = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain2 = crate::chain_owner::test_support::TestChain::from_chain(chain2);
            let metrics2 = crate::metrics::Metrics::from_handle(&chain2.handle);
            let rpc_peers2 = super::RpcPeers::default();
            let rpc_peers2_stale = super::RpcStaleTip::default();
            let mode2 = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(
                        crate::net::PeerAddress::new(wrong_peer.addr).unwrap(),
                    ),
                    super::PeerTarget::Address(
                        crate::net::PeerAddress::new(good_peer.addr).unwrap(),
                    ),
                ],
            };
            let policy2 = mode2.build_policy(Vec::new()).unwrap();
            let addrman2 = crate::addrman::AddrMan::new(
                [2u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node2 = new_test_node(
                &chain2,
                crate::peer_manager::PeerManager::new(policy2, addrman2),
                DetRng(2),
                &mode2,
                crate::net::Transport::V1Only,
                &metrics2,
                &rpc_peers2,
                &rpc_peers2_stale,
                None,
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                node2.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut saw_wrong_magic_retry = false;
            loop {
                if node2.connected_count() == 1 && saw_wrong_magic_retry {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                let wake = node2.next_wake().min(deadline);
                let event = super::next_owner_event(
                    &mut node2.inbox_rx,
                    &mut node2.in_flight_addrman_save,
                    &mut node2.in_flight_connect,
                    &mut node2.compaction,
                    &mut node2.relay_events,
                    &mut node2.decode_pool,
                    &mut super::RpcRequests::default(),
                    &mut None,
                    None,
                    wake,
                )
                .await;
                match event {
                    super::OwnerLoopEvent::Inbox(msg) => {
                        if matches!(*msg, crate::net::ConnToOwner::DialFailed { .. }) {
                            saw_wrong_magic_retry = true;
                        }
                        node2.handle_conn_event(*msg, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockSubmitted(_)
                    | super::OwnerLoopEvent::PeerCommand(_) => unreachable!(),
                    super::OwnerLoopEvent::Relay(event) => {
                        node2.handle_relay_event(*event, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::Timer => {
                        node2.handle_timers(&mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::InboundAccepted(_)
                    | super::OwnerLoopEvent::BridgeChanged
                    | super::OwnerLoopEvent::SwiftSyncJobDone(_)
                    | super::OwnerLoopEvent::AddrmanSaved(_) => {}
                    super::OwnerLoopEvent::CompactionChanged(state) => {
                        node2
                            .handle_compaction_state(state, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::BlocksConnected(res) => {
                        node2
                            .handle_connect_outcome(res, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::BlockDecoded(outcome) => {
                        node2
                            .handle_decode_outcome(*outcome, &mut on_log)
                            .await
                            .unwrap();
                    }
                }
            }
            node2.drain_background().await;
        });
    }

    #[test]
    fn invalid_addr_message_disconnects_offending_peer_only() {
        runtime().block_on(async {
            let mut bad_behavior = MockPeerBehavior::idle();
            bad_behavior.post_connect_addr = Some(vec![0xff]);
            let bad_peer = spawn_mock_peer(std::net::Ipv4Addr::LOCALHOST, bad_behavior).await;
            let good_peer =
                spawn_mock_peer(std::net::Ipv4Addr::LOCALHOST, MockPeerBehavior::idle()).await;

            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: vec![
                    super::PeerTarget::Address(
                        crate::net::PeerAddress::new(bad_peer.addr).unwrap(),
                    ),
                    super::PeerTarget::Address(
                        crate::net::PeerAddress::new(good_peer.addr).unwrap(),
                    ),
                ],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [5u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(5),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );
            let saw_addr_disconnect = std::cell::Cell::new(false);
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::End {
                    destination,
                    reason,
                    ..
                } = event
                    && destination.to_string() == bad_peer.addr.to_string()
                    && reason.to_string().contains("addr")
                {
                    saw_addr_disconnect.set(true);
                }
                Ok(())
            };
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if saw_addr_disconnect.get() && node.connected_count() == 1 {
                    break;
                }
                assert!(tokio::time::Instant::now() < deadline);
                let wake = node.next_wake().min(deadline);
                let event = super::next_owner_event(
                    &mut node.inbox_rx,
                    &mut node.in_flight_addrman_save,
                    &mut node.in_flight_connect,
                    &mut node.compaction,
                    &mut node.relay_events,
                    &mut node.decode_pool,
                    &mut super::RpcRequests::default(),
                    &mut None,
                    None,
                    wake,
                )
                .await;
                match event {
                    super::OwnerLoopEvent::Inbox(msg) => {
                        node.handle_conn_event(*msg, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockSubmitted(_)
                    | super::OwnerLoopEvent::PeerCommand(_) => unreachable!(),
                    super::OwnerLoopEvent::Relay(event) => {
                        node.handle_relay_event(*event, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::Timer => {
                        node.handle_timers(&mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::InboundAccepted(_)
                    | super::OwnerLoopEvent::BridgeChanged
                    | super::OwnerLoopEvent::SwiftSyncJobDone(_)
                    | super::OwnerLoopEvent::AddrmanSaved(_) => {}
                    super::OwnerLoopEvent::CompactionChanged(state) => {
                        node.handle_compaction_state(state, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::BlocksConnected(res) => {
                        node.handle_connect_outcome(res, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockDecoded(outcome) => {
                        node.handle_decode_outcome(*outcome, &mut on_log)
                            .await
                            .unwrap();
                    }
                }
            }
            let far_tick = tokio::time::Instant::now() + std::time::Duration::from_hours(1);
            let good_id = *node.connected.keys().next().unwrap();
            node.next_manager_tick = far_tick;
            let ok_addr = test_message(crate::protocol::ADDR, &[0]);
            node.handle_peer_message(good_id, ok_addr, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.next_manager_tick, far_tick);

            let bad_addr = test_message(crate::protocol::ADDR, &[0xff]);
            node.handle_peer_message(good_id, bad_addr, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_count(), 0);
            assert!(node.next_manager_tick < far_tick);

            node.drain_background().await;
        });
    }

    fn test_message(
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

    fn work_u128(value: u128) -> crate::pow::Work {
        let mut bytes = [0u8; 32];
        bytes[16..].copy_from_slice(&value.to_be_bytes());
        crate::pow::Work::from_be_bytes(bytes)
    }

    fn fake_version() -> crate::protocol::Version {
        crate::protocol::Version {
            version: crate::protocol::PROTOCOL_VERSION,
            services: crate::protocol::ServiceFlags::NETWORK_WITNESS,
            timestamp: 1_700_000_000,
            addr_recv: crate::protocol::Address::new(
                crate::protocol::ServiceFlags::NONE,
                "127.0.0.1:18444".parse().unwrap(),
            ),
            addr_from: crate::protocol::Address::new(
                crate::protocol::ServiceFlags::NETWORK_WITNESS,
                "127.0.0.1:18444".parse().unwrap(),
            ),
            nonce: 1,
            user_agent: crate::protocol::UserAgent::elo(),
            start_height: 0,
            relay: false,
        }
    }

    fn insert_synthetic_peer<G: crate::netgroup::GroupMapper, R: crate::addrman::AddrRng>(
        node: &mut super::Node<'_, G, R>,
        peer_id: crate::peer_manager::PeerId,
        addr: std::net::SocketAddr,
        role: crate::peer_manager::PeerRole,
        manual_index: Option<usize>,
        sync: super::PeerSync,
    ) -> tokio::sync::mpsc::Receiver<crate::net::OwnerToConn> {
        let (tx, rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
        let handle = tokio::spawn(std::future::pending::<()>());
        let peer_addr = crate::net::PeerAddress::new(addr).unwrap();
        let destination = crate::net::Destination::Address(peer_addr);
        let now_secs = node.now_secs(tokio::time::Instant::now());
        let mut actions = Vec::new();
        node.peer_manager.handle(
            crate::peer_manager::PeerEvent::Connected {
                peer: peer_id,
                addr: addr.into(),
                role,
                now_secs,
            },
            &mut node.rng,
            &mut actions,
        );
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, crate::peer_manager::PeerAction::Disconnect { .. })),
            "unexpected disconnect inserting synthetic peer: {actions:?}"
        );
        let peer = node.peer_manager.peer(peer_id).unwrap();
        let asn = peer.group().asn();
        let mut rpc_info = crate::rpc::PeerInfo::outbound(
            peer_id.get(),
            addr,
            &fake_version(),
            now_secs,
            None,
            crate::rpc::ConnectionType::from(peer),
            asn,
        );
        if matches!(sync, super::PeerSync::Synced(_)) {
            rpc_info.set_synced_headers(node.tip().height());
        }
        node.rpc_peers.borrow_mut().insert(peer_id, rpc_info);
        if let Some(idx) = manual_index {
            node.manual_targets[idx].activity = super::ManualTargetActivity::Active(peer_id);
        }
        node.connected.insert(
            peer_id,
            super::ConnectedSession {
                meta: super::SessionMeta {
                    destination,
                    address: addr.into(),
                    role,
                    services: crate::protocol::ServiceFlags::NETWORK_WITNESS,
                    transport: crate::metrics::PeerTransport::V1,
                    manual_index,
                    tx,
                    handle,
                    filter_worker: None,
                    proof_worker: None,
                    bspent_worker: None,
                    prefers_headers: false,
                    is_utreexo_peer: false,
                    last_announced_block: None,
                    sync_throttle: crate::net::SyncProgressThrottle::default(),
                    traffic: crate::net::ConnTraffic::default(),
                    wake: None,
                },
                sync,
            },
        );
        rx
    }

    #[test]
    fn one_chain_handle_drives_one_node_at_a_time() {
        runtime().block_on(async {
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new("127.0.0.1:18444".parse().unwrap()).unwrap(),
                )],
            };
            let open = || {
                let addrman = crate::addrman::AddrMan::new(
                    [7u8; 32],
                    crate::chainparams::Network::Regtest,
                    LoopbackOctetGroup::distinct(),
                );
                super::Node::new_with_handle(
                    handle.clone(),
                    crate::peer_manager::PeerManager::new(
                        mode.build_policy(Vec::new()).unwrap(),
                        addrman,
                    ),
                    DetRng(7),
                    &mode,
                    crate::net::Transport::V1Only,
                    crate::net::ProxyConfig::default(),
                    &metrics,
                    &rpc_peers,
                    &rpc_stale_tip,
                    None,
                )
            };
            let first = open().unwrap();
            assert!(open().is_err());
            drop(first);
            drop(open().unwrap());
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn node_drop_drain_metrics_rpc_and_manager_tick_intervals() {
        runtime().block_on(async {
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let blocks_mined = mine_regtest_chain(genesis, 1, 2, 11);
            let headers_payload =
                encode_headers_payload(&[blocks_mined[0].header, blocks_mined[1].header]);
            let clock = u64::from(blocks_mined[1].header.time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut headers_payload.as_slice()).unwrap(),
                    clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let addr_a: std::net::SocketAddr = "127.0.0.60:18444".parse().unwrap();
            let addr_b: std::net::SocketAddr = "127.0.0.61:18444".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_a).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_b).unwrap()),
                ],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [10u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(10),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            assert_eq!(node.aggregate_peer_state(), crate::metrics::PeerState::Wait);
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_ACTIVE);

            let (pend_tx, _pend_rx) = tokio::sync::mpsc::channel(4);
            node.pending_dials.insert(
                crate::peer_manager::PeerId::new(99),
                super::PendingDialTask {
                    destination: crate::net::Destination::Address(
                        crate::net::PeerAddress::new(addr_a).unwrap(),
                    ),
                    manual_index: Some(0),
                    tx: pend_tx,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            assert_eq!(node.aggregate_peer_state(), crate::metrics::PeerState::Dial);
            node.pending_dials.clear();
            assert_eq!(node.aggregate_peer_state(), crate::metrics::PeerState::Wait);

            let start = std::time::Instant::now();
            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let state_no_best = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([1, 2], 0),
                clock,
                start,
            )
            .await;
            let state_with_best = {
                let synced = make_synced_on_handle(
                    &node.chain,
                    work_min,
                    crate::headerssync::Salt::new([1, 2], 0),
                    clock,
                    start,
                )
                .await;
                let h3 = mine_regtest_block(3, blocks_mined[1].header, 11);
                let p3 = encode_headers_payload(&[h3.header]);
                let msg3 = test_message(crate::protocol::HEADERS, &p3);
                let (_, res) = node
                    .chain
                    .node_synced_receive_non_block(synced, msg3, u64::from(h3.header.time), start)
                    .await
                    .unwrap();
                let (synced, _) = res.unwrap();
                synced
            };
            assert!(state_no_best.best_work().is_none());
            assert_eq!(state_with_best.best_work(), Some(node.tip().work()));

            let id_a = crate::peer_manager::PeerId::new(1);
            let id_b = crate::peer_manager::PeerId::new(2);
            let mut rx_a = insert_synthetic_peer(
                &mut node,
                id_a,
                addr_a,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Synced(state_no_best),
            );
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_ACTIVE);
            let mut rx_b = insert_synthetic_peer(
                &mut node,
                id_b,
                addr_b,
                crate::peer_manager::PeerRole::Manual,
                Some(1),
                super::PeerSync::Synced(state_with_best),
            );
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_IDLE);

            let (dummy_tx, _dummy_rx) = tokio::sync::mpsc::channel(1);
            node.pending_dials.insert(
                crate::peer_manager::PeerId::new(77),
                super::PendingDialTask {
                    destination: crate::net::Destination::Address(
                        crate::net::PeerAddress::new(addr_a).unwrap(),
                    ),
                    manual_index: None,
                    tx: dummy_tx,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_ACTIVE);
            node.pending_dials.clear();

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            tokio::time::pause();
            let now_before_stall = tokio::time::Instant::now();
            node.tick_peer(id_b, &mut on_log).await.unwrap();
            assert!(node.downloader.in_flight_count() > 0);
            node.update_rpc_stats(id_a, now_before_stall.into_std());
            node.update_rpc_stats(id_b, now_before_stall.into_std());
            let snap_a = format!("{:?}", rpc_peers.borrow().get(&id_a).unwrap());
            let snap_b = format!("{:?}", rpc_peers.borrow().get(&id_b).unwrap());
            assert!(snap_a.contains("in_flight: []"), "{snap_a}");
            assert!(!snap_b.contains("in_flight: []"), "{snap_b}");

            let pong_msg = test_message(crate::protocol::PONG, &1_u64.to_le_bytes());
            node.handle_peer_message(id_b, pong_msg, &mut on_log)
                .await
                .unwrap();
            tokio::time::advance(std::time::Duration::from_secs(65)).await;
            let block_stall_time = tokio::time::Instant::now().into_std();
            assert!(!node.tick_downloader(&mut on_log).unwrap());
            let progress_with_bp = node.aggregate_progress(block_stall_time);
            assert!(progress_with_bp.peer_stall_seconds_at(block_stall_time) > 0);
            let _ = rx_b.try_recv();

            let wake_b_before = node.connected.get(&id_b).unwrap().meta.wake;
            while rx_b.try_recv().is_ok() {}
            let h3_header = mine_regtest_block(3, blocks_mined[1].header, 11).header;
            let h4 = mine_regtest_block(4, h3_header, 11);
            let msg4 = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[h4.header]),
            );
            node.handle_peer_message(id_a, msg4, &mut on_log)
                .await
                .unwrap();
            let mut a_requested = false;
            while let Ok(cmd) = rx_a.try_recv() {
                if matches!(
                    cmd,
                    crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::GetData(_))
                ) {
                    a_requested = true;
                }
            }
            assert!(a_requested || !node.downloader.peer_in_flight_heights(id_b).is_empty());
            while rx_b.try_recv().is_ok() {}
            let wake_b_after_h4 = node.connected.get(&id_b).unwrap().meta.wake;
            let _ = wake_b_before;
            node.drop_connected_peer(
                id_a,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            tokio::time::advance(std::time::Duration::from_secs(2)).await;
            node.recover_after_peer_drop(&mut on_log).await.unwrap();
            assert_eq!(
                node.connected.get(&id_b).unwrap().meta.wake,
                wake_b_after_h4
            );
            assert!(
                matches!(
                    rx_b.try_recv(),
                    Ok(crate::net::OwnerToConn::Send(
                        crate::net_processing::PeerOutbound::GetData(_)
                    ))
                ),
                "dropping peer A must immediately reassign its in-flight block to peer B"
            );
            while rx_b.try_recv().is_ok() {}

            let state_c = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([1, 2], 0),
                clock,
                start,
            )
            .await;
            let id_c = crate::peer_manager::PeerId::new(10);
            let mut rx_c = insert_synthetic_peer(
                &mut node,
                id_c,
                addr_a,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Synced(state_c),
            );
            node.tick_peer(id_c, &mut on_log).await.unwrap();
            while rx_c.try_recv().is_ok() {}
            let before_drop_b = tokio::time::Instant::now();
            node.drop_connected_peer(
                id_b,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            assert_eq!(node.downloader.in_flight_count(), 0);
            assert!(node.manual_targets[1].retry_at().unwrap() > before_drop_b);
            node.recover_after_peer_drop(&mut on_log).await.unwrap();
            assert!(node.downloader.peer_in_flight_count(id_c) > 0);
            assert!(rx_c.try_recv().is_ok());

            let invalid_addr_msg = test_message(crate::protocol::ADDR, &[0xff]);
            node.handle_peer_message(id_c, invalid_addr_msg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_count(), 1);

            node.drop_connected_peer(
                id_c,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();

            let save_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let save_done_clone = std::sync::Arc::clone(&save_done);
            node.in_flight_addrman_save = Some(tokio::spawn(async move {
                save_done_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                Err(std::io::Error::other("test"))
            }));
            node.drain_background().await;
            assert!(save_done.load(std::sync::atomic::Ordering::SeqCst));
            assert!(node.in_flight_addrman_save.is_none());
            assert!(rpc_peers.borrow().is_empty());

            let _rx_drop = insert_synthetic_peer(
                &mut node,
                crate::peer_manager::PeerId::new(3),
                addr_a,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                )),
            );
            assert_eq!(rpc_peers.borrow().len(), 1);
            drop(node);
            assert!(rpc_peers.borrow().is_empty());
        });
    }

    #[test]
    fn automatic_tick_interval_and_sync_progress_logging_and_retry_at() {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let manual_addr: std::net::SocketAddr = "127.0.0.80:18444".parse().unwrap();
            let named_port = std::num::NonZeroU16::new(18445).unwrap();
            let mode = super::PeerMode::Automatic {
                manual_peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(manual_addr).unwrap()),
                    super::PeerTarget::Name {
                        name: crate::net::Name::new("localhost").unwrap(),
                        port: named_port,
                    },
                ],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [12u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(12),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let before = tokio::time::Instant::now();
            let (tx_fail, _rx_fail) = tokio::sync::mpsc::channel(4);
            let fail_id = crate::peer_manager::PeerId::new(100);
            node.manual_targets[0].activity = super::ManualTargetActivity::Active(fail_id);
            node.pending_dials.insert(
                fail_id,
                super::PendingDialTask {
                    destination: crate::net::Destination::Address(
                        crate::net::PeerAddress::new(manual_addr).unwrap(),
                    ),
                    manual_index: Some(0),
                    tx: tx_fail,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            node.handle_conn_event(
                crate::net::ConnToOwner::DialFailed {
                    peer_id: fail_id,
                    destination: crate::net::Destination::Address(
                        crate::net::PeerAddress::new(manual_addr).unwrap(),
                    ),
                    role: crate::peer_manager::PeerRole::Manual,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    error: crate::net::HandshakeError::Closed,
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(node.manual_targets[0].retry_at().unwrap() > before);

            let named_id = crate::peer_manager::PeerId::new(102);
            let (tx, _rx) = tokio::sync::mpsc::channel(4);
            node.manual_targets[1].activity = super::ManualTargetActivity::Active(named_id);
            node.pending_dials.insert(
                named_id,
                super::PendingDialTask {
                    destination: node.manual_targets[1].destination(),
                    manual_index: Some(1),
                    tx,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::DialFailed {
                    peer_id: named_id,
                    destination: node.manual_targets[1].destination(),
                    role: crate::peer_manager::PeerRole::Manual,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    error: crate::net::HandshakeError::NetProcessing(
                        crate::net_processing::HandshakeError::PreHandshakeMessage,
                    ),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            let scraped = metrics.render_for_test();
            assert!(scraped.contains("elo_peer_misbehavior_total 1\n"));
            assert!(scraped.contains("elo_peer_disconnects_total{cause=\"misbehavior\"} 0\n"));
            assert!(scraped.contains("elo_peers_discouraged 0\n"));

            let (tx_rej, _rx_rej) = tokio::sync::mpsc::channel(4);
            let rej_id = crate::peer_manager::PeerId::new(101);
            node.manual_targets[1].activity = super::ManualTargetActivity::Active(rej_id);
            node.pending_dials.insert(
                rej_id,
                super::PendingDialTask {
                    destination: node.manual_targets[1].destination(),
                    manual_index: Some(1),
                    tx: tx_rej,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            let before_rej = tokio::time::Instant::now();
            node.handle_conn_event(
                crate::net::ConnToOwner::Connected {
                    peer_id: rej_id,
                    destination: node.manual_targets[1].destination(),
                    address: manual_addr.into(),
                    role: crate::peer_manager::PeerRole::Manual,
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    version: fake_version(),
                    addr_format: crate::addr_relay::AddrFormat::V1,
                    session_id: None,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    traffic: crate::net::ConnTraffic::default(),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(
                node.manual_targets[1].retry_at().unwrap()
                    >= before_rej + 2 * super::RECONNECT_WAIT_MIN
            );
            let scraped = metrics.render_for_test();
            assert!(scraped.contains("elo_peer_connects_total{role=\"manual\"} 1\n"));
            assert!(scraped.contains("elo_peers_connected{role=\"manual\"} 0\n"));
            assert!(scraped.contains("elo_peer_disconnects_total{cause=\"policy\"} 1\n"));
            assert!(!node.manual_targets[1].is_active());

            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert!(!node.manual_targets[1].is_active());

            let make_waiting = || {
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                ))
            };
            let mut next_id = 1_u64;
            for octet in 10_u8..18 {
                let addr = std::net::SocketAddr::from(([127, 0, 0, octet], 18444));
                let _ = insert_synthetic_peer(
                    &mut node,
                    crate::peer_manager::PeerId::new(next_id),
                    addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    make_waiting(),
                );
                next_id += 1;
            }
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_ACTIVE);
            for octet in 20_u8..22 {
                let addr = std::net::SocketAddr::from(([127, 0, 0, octet], 18444));
                let _ = insert_synthetic_peer(
                    &mut node,
                    crate::peer_manager::PeerId::new(next_id),
                    addr,
                    crate::peer_manager::PeerRole::BlockRelayOnly,
                    None,
                    make_waiting(),
                );
                next_id += 1;
            }
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_ACTIVE);
            let _ = insert_synthetic_peer(
                &mut node,
                crate::peer_manager::PeerId::new(next_id),
                manual_addr,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                make_waiting(),
            );
            next_id += 1;
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_ACTIVE);

            let named_id = crate::peer_manager::PeerId::new(next_id);
            let named_addr: std::net::SocketAddr = "127.0.0.81:18444".parse().unwrap();
            let mut actions = Vec::new();
            node.peer_manager.handle(
                crate::peer_manager::PeerEvent::ConnectedNamedManual {
                    peer: named_id,
                    addr: named_addr.into(),
                    now_secs: crate::net::clock(),
                },
                &mut node.rng,
                &mut actions,
            );
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_IDLE);

            node.peer_manager.handle(
                crate::peer_manager::PeerEvent::Disconnected {
                    peer: crate::peer_manager::PeerId::new(1),
                    now_secs: crate::net::clock(),
                },
                &mut node.rng,
                &mut actions,
            );
            assert_eq!(node.manager_tick_interval(), super::MANAGER_TICK_ACTIVE);

            let sync_id = crate::peer_manager::PeerId::new(200);
            let sync_addr: std::net::SocketAddr = "127.0.0.82:18444".parse().unwrap();
            let syncing = node
                .chain
                .node_new_syncing(node.work_min, crate::headerssync::Salt::new([7, 8], 0), 0)
                .await
                .unwrap();
            let _rx_sync = insert_synthetic_peer(
                &mut node,
                sync_id,
                sync_addr,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Syncing(syncing),
            );
            node.tick_peer(sync_id, &mut on_log).await.unwrap();
            let sync_events = std::cell::Cell::new(0_usize);
            let mut count_sync = |ev: &crate::logging::Event<'_>| {
                if matches!(ev, crate::logging::Event::Sync { .. }) {
                    sync_events.set(sync_events.get() + 1);
                }
                Ok(())
            };
            let inv_empty = test_message(crate::protocol::INV, &[0]);
            node.handle_peer_message(sync_id, inv_empty, &mut count_sync)
                .await
                .unwrap();
            assert_eq!(sync_events.get(), 0);

            let full_headers =
                crate::fixtures::headers_on_genesis(crate::protocol::HEADERS_COUNT_MAX);
            let full_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&full_headers),
            );
            node.handle_peer_message(sync_id, full_msg, &mut count_sync)
                .await
                .unwrap();
            assert_eq!(sync_events.get(), 1);

            let mut next_batch = Vec::with_capacity(crate::protocol::HEADERS_COUNT_MAX);
            let mut prev_h = *full_headers.last().unwrap();
            for step in 0..crate::protocol::HEADERS_COUNT_MAX {
                let mut mr = [0u8; 32];
                mr[..4].copy_from_slice(&u32::try_from(step + 1).unwrap().to_le_bytes());
                mr[4] = 0x55;
                let h = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev_h.hash(),
                    merkle_root: mr,
                    time: prev_h.time + 1,
                    ..crate::chainparams::Network::Regtest.genesis()
                });
                prev_h = h;
                next_batch.push(h);
            }
            let next_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&next_batch),
            );
            node.handle_peer_message(sync_id, next_msg, &mut count_sync)
                .await
                .unwrap();
            assert_eq!(sync_events.get(), 1);

            node.drain_background().await;
        });
    }

    #[test]
    fn seed_fallback_drives_dns_fixed_seeds_and_wait_backoff() {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Signet);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [13u8; 32],
                crate::chainparams::Network::Signet,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(13),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            struct ConstRng(u64);
            impl crate::addrman::AddrRng for ConstRng {
                fn next_u64(&mut self) -> u64 {
                    self.0
                }
            }
            let mut pair = [10_u32, 20_u32];
            super::shuffle_candidates(&mut pair, &mut ConstRng(1));
            assert_eq!(pair, [10, 20]);
            let mut pair2 = [10_u32, 20_u32];
            super::shuffle_candidates(&mut pair2, &mut ConstRng(0));
            assert_eq!(pair2, [20, 10]);

            let now_secs = crate::net::clock();
            let a1 = crate::net::PeerAddress::new("23.1.0.1:38333".parse().unwrap()).unwrap();
            let a2 = crate::net::PeerAddress::new("23.2.0.1:38333".parse().unwrap()).unwrap();
            let a3 = crate::net::PeerAddress::new("23.3.0.1:38333".parse().unwrap()).unwrap();
            assert_eq!(
                node.record_seed_addresses(&[], 0, now_secs),
                super::SeedRecordCounts {
                    added: 0,
                    usable: 0
                }
            );
            assert_eq!(
                node.record_seed_addresses(&[a1], 0, now_secs),
                super::SeedRecordCounts {
                    added: 1,
                    usable: 1
                }
            );
            assert_eq!(
                node.record_seed_addresses(&[a2, a3], 0, now_secs),
                super::SeedRecordCounts {
                    added: 2,
                    usable: 2
                }
            );
            assert_eq!(
                node.record_seed_addresses(&[a1, a2], 0, now_secs),
                super::SeedRecordCounts {
                    added: 0,
                    usable: 2
                }
            );

            let now_instant = tokio::time::Instant::now();
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            node.seed.as_mut().unwrap().activity =
                super::SeedActivity::Backoff(now_instant + std::time::Duration::from_secs(10));
            node.drive_seeds(now_instant, now_secs, &mut on_log)
                .unwrap();
            assert!(!node.seed.as_ref().unwrap().is_in_flight());
            assert!(node.seed.as_ref().unwrap().retry_at().is_some());

            node.seed.as_mut().unwrap().activity = super::SeedActivity::Backoff(now_instant);
            node.drive_seeds(now_instant, now_secs, &mut on_log)
                .unwrap();
            assert!(node.seed.as_ref().unwrap().retry_at().is_none());
            assert!(node.seed.as_ref().unwrap().is_in_flight());
            assert_eq!(node.aggregate_peer_state(), crate::metrics::PeerState::Dial);
            node.seed
                .as_mut()
                .unwrap()
                .take_in_flight()
                .unwrap()
                .abort();
            assert_eq!(node.aggregate_peer_state(), crate::metrics::PeerState::Wait);

            let auto_id_1 = crate::peer_manager::PeerId::new(1);
            let auto_id_2 = crate::peer_manager::PeerId::new(2);
            let make_waiting = || {
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                ))
            };
            let _rx_auto_1 = insert_synthetic_peer(
                &mut node,
                auto_id_1,
                "23.10.0.10:38333".parse().unwrap(),
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                make_waiting(),
            );
            let _rx_auto_2 = insert_synthetic_peer(
                &mut node,
                auto_id_2,
                "23.11.0.11:38333".parse().unwrap(),
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                make_waiting(),
            );
            node.seed.as_mut().unwrap().activity =
                super::SeedActivity::InFlight(tokio::spawn(std::future::pending::<()>()));
            let seed = crate::net::SeedNode::from_static(
                crate::chainparams::Network::Signet.seeds()[0],
                crate::chainparams::Network::Signet.default_port(),
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::SeedLookup {
                    seed: seed.clone(),
                    result: Ok(vec![
                        crate::net::PeerAddress::new("23.20.0.1:38333".parse().unwrap()).unwrap(),
                    ]),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            let future_secs = now_secs + crate::seeds::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS + 10;
            assert!(
                !node
                    .seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );

            node.seed.as_mut().unwrap().fallback =
                crate::seeds::SeedFallback::new(crate::chainparams::Network::Signet, now_secs, 0);
            node.drive_seeds(now_instant, now_secs, &mut on_log)
                .unwrap();
            node.handle_conn_event(
                crate::net::ConnToOwner::SeedLookup {
                    seed: seed.clone(),
                    result: Err(crate::net::LookupError::Empty),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(
                !node
                    .seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );

            node.drop_connected_peer(
                auto_id_1,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            assert!(
                !node
                    .seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );

            node.drop_connected_peer(
                auto_id_2,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            assert!(
                node.seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );

            node.abort_all_tasks();
            let mut full_ids = Vec::new();
            let mut full_rxs = Vec::new();
            for i in 0..8_u8 {
                let id = crate::peer_manager::PeerId::new(10 + u64::from(i));
                full_ids.push(id);
                full_rxs.push(insert_synthetic_peer(
                    &mut node,
                    id,
                    std::net::SocketAddr::from(([23, 30, 0, 30 + i], 38333)),
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    make_waiting(),
                ));
            }
            for i in 0..2_u8 {
                let id = crate::peer_manager::PeerId::new(20 + u64::from(i));
                full_ids.push(id);
                full_rxs.push(insert_synthetic_peer(
                    &mut node,
                    id,
                    std::net::SocketAddr::from(([23, 40, 0, 40 + i], 38333)),
                    crate::peer_manager::PeerRole::BlockRelayOnly,
                    None,
                    make_waiting(),
                ));
            }
            let _ = &full_rxs;
            node.seed.as_mut().unwrap().fallback =
                crate::seeds::SeedFallback::new(crate::chainparams::Network::Signet, now_secs, 0);
            node.drive_seeds(now_instant, now_secs, &mut on_log)
                .unwrap();
            assert!(!node.seed.as_ref().unwrap().is_in_flight());

            for id in full_ids {
                node.drop_connected_peer(
                    id,
                    &super::PeerEnd::Run(crate::net::RunError::Closed),
                    &mut on_log,
                )
                .unwrap();
            }
            node.abort_all_tasks();

            let chain_empty = crate::chain::Chain::new(crate::chainparams::Network::Signet);
            let chain_empty = crate::chain_owner::test_support::TestChain::from_chain(chain_empty);
            let metrics_empty = crate::metrics::Metrics::from_handle(&chain_empty.handle);
            let rpc_empty = super::RpcPeers::default();
            let rpc_empty_stale = super::RpcStaleTip::default();
            let addrman_empty = crate::addrman::AddrMan::new(
                [14u8; 32],
                crate::chainparams::Network::Signet,
                LoopbackOctetGroup::distinct(),
            );
            let mut node2 = new_test_node(
                &chain_empty,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman_empty,
                ),
                DetRng(14),
                &mode,
                crate::net::Transport::V1Only,
                &metrics_empty,
                &rpc_empty,
                &rpc_empty_stale,
                None,
            );

            let seeds_count = crate::chainparams::Network::Signet.seeds().len();
            node2
                .drive_seeds(now_instant, now_secs, &mut on_log)
                .unwrap();
            node2
                .handle_conn_event(
                    crate::net::ConnToOwner::SeedLookup {
                        seed: seed.clone(),
                        result: Ok(vec![a1]),
                    },
                    &mut on_log,
                )
                .await
                .unwrap();
            assert!(
                node2
                    .seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );
            node2.abort_all_tasks();
            let chain2b = crate::chain::Chain::new(crate::chainparams::Network::Signet);
            let chain2b = crate::chain_owner::test_support::TestChain::from_chain(chain2b);
            let metrics2b = crate::metrics::Metrics::from_handle(&chain2b.handle);
            let rpc2b = super::RpcPeers::default();
            let rpc2b_stale = super::RpcStaleTip::default();
            let mut node2 = new_test_node(
                &chain2b,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [14u8; 32],
                        crate::chainparams::Network::Signet,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(14),
                &mode,
                crate::net::Transport::V1Only,
                &metrics2b,
                &rpc2b,
                &rpc2b_stale,
                None,
            );
            for _ in 0..seeds_count {
                if !node2.seed.as_ref().unwrap().is_in_flight() {
                    node2
                        .drive_seeds(now_instant, now_secs, &mut on_log)
                        .unwrap();
                }
                assert!(node2.seed.as_ref().unwrap().is_in_flight());
                node2
                    .handle_conn_event(
                        crate::net::ConnToOwner::SeedLookup {
                            seed: seed.clone(),
                            result: Err(crate::net::LookupError::Empty),
                        },
                        &mut on_log,
                    )
                    .await
                    .unwrap();
            }
            assert!(!node2.peer_manager().addrman().is_empty());
            node2.abort_all_tasks();

            let before_wait = tokio::time::Instant::now();
            let chain3 = crate::chain::Chain::new(crate::chainparams::Network::Signet);
            let chain3 = crate::chain_owner::test_support::TestChain::from_chain(chain3);
            let metrics3 = crate::metrics::Metrics::from_handle(&chain3.handle);
            let rpc3 = super::RpcPeers::default();
            let rpc3_stale = super::RpcStaleTip::default();
            let mut node3 = new_test_node(
                &chain3,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [15u8; 32],
                        crate::chainparams::Network::Signet,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(15),
                &mode,
                crate::net::Transport::V1Only,
                &metrics3,
                &rpc3,
                &rpc3_stale,
                None,
            );
            for &fixed in crate::chainparams::Network::Signet.fixed_seeds() {
                node3.peer_manager.record_dial_misbehavior(
                    fixed,
                    crate::peer_manager::PeerRole::OutboundFull,
                    crate::misbehavior::Violation::PreHandshakeMessage,
                );
            }
            for _ in 0..seeds_count {
                if !node3.seed.as_ref().unwrap().is_in_flight() {
                    node3
                        .drive_seeds(before_wait, now_secs, &mut on_log)
                        .unwrap();
                }
                node3
                    .handle_conn_event(
                        crate::net::ConnToOwner::SeedLookup {
                            seed: seed.clone(),
                            result: Err(crate::net::LookupError::Empty),
                        },
                        &mut on_log,
                    )
                    .await
                    .unwrap();
            }
            assert!(
                node3
                    .seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );
            assert!(node3.seed.as_ref().unwrap().retry_at().is_none());

            let (p_tx, _p_rx) = tokio::sync::mpsc::channel(1);
            node3.pending_dials.insert(
                crate::peer_manager::PeerId::new(999),
                super::PendingDialTask {
                    destination: crate::net::Destination::Address(a1),
                    manual_index: None,
                    tx: p_tx,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node3
                .drive_seeds(before_wait, now_secs, &mut on_log)
                .unwrap();
            assert!(node3.seed.as_ref().unwrap().retry_at().is_none());
            node3.pending_dials.clear();

            node3
                .drive_seeds(before_wait, now_secs, &mut on_log)
                .unwrap();
            assert!(node3.seed.as_ref().unwrap().retry_at().unwrap() > before_wait);

            let chain4 = crate::chain::Chain::new(crate::chainparams::Network::Signet);
            let chain4 = crate::chain_owner::test_support::TestChain::from_chain(chain4);
            let metrics4 = crate::metrics::Metrics::from_handle(&chain4.handle);
            let rpc4 = super::RpcPeers::default();
            let rpc4_stale = super::RpcStaleTip::default();
            let mut am4 = crate::addrman::AddrMan::new(
                [18u8; 32],
                crate::chainparams::Network::Signet,
                LoopbackOctetGroup::distinct(),
            );
            let mut rng4 = DetRng(18);
            let mut idx = 0_usize;
            while am4.len() < crate::seeds::TABLE_SMALL_THRESHOLD {
                let a = u8::try_from((idx / 60_000) + 23).unwrap();
                let b = u8::try_from((idx / 250) % 240 + 1).unwrap();
                let c = u8::try_from((idx % 250) + 1).unwrap();
                let ip = std::net::Ipv4Addr::new(a, b, 1, c);
                am4.add(
                    std::net::SocketAddr::from((ip, 38333)),
                    crate::seeds::SEED_SERVICES,
                    now_secs,
                    std::net::IpAddr::V4(ip),
                    0,
                    now_secs,
                    &mut rng4,
                );
                idx += 1;
            }
            assert!(am4.len() >= crate::seeds::TABLE_SMALL_THRESHOLD);
            let mut node4 = new_test_node(
                &chain4,
                crate::peer_manager::PeerManager::new(mode.build_policy(Vec::new()).unwrap(), am4),
                rng4,
                &mode,
                crate::net::Transport::V1Only,
                &metrics4,
                &rpc4,
                &rpc4_stale,
                None,
            );
            assert_eq!(node4.peer_manager().pending_dial_count(), 0);
            let am4_len_before = node4.peer_manager().addrman().len();
            let mut tick_actions = Vec::new();
            node4.peer_manager.handle(
                crate::peer_manager::PeerEvent::Tick { now_secs },
                &mut node4.rng,
                &mut tick_actions,
            );
            assert!(node4.peer_manager().pending_dial_count() > 0);
            node4
                .drive_seeds(before_wait, now_secs, &mut on_log)
                .unwrap();
            assert_eq!(node4.peer_manager().addrman().len(), am4_len_before);
            node4.peer_manager.handle(
                crate::peer_manager::PeerEvent::Tick {
                    now_secs: now_secs + 120,
                },
                &mut node4.rng,
                &mut tick_actions,
            );
            assert!(node4.peer_manager().pending_dial_count() > 0);
            for action in tick_actions {
                if let crate::peer_manager::PeerAction::Dial { addr, role } = action {
                    let mut empty = Vec::new();
                    node4.peer_manager.handle(
                        crate::peer_manager::PeerEvent::DialFailed {
                            addr,
                            role,
                            now_secs: now_secs + 120,
                        },
                        &mut node4.rng,
                        &mut empty,
                    );
                }
            }
            assert_eq!(node4.peer_manager().pending_dial_count(), 0);
            node4
                .drive_seeds(before_wait, now_secs, &mut on_log)
                .unwrap();
            assert!(node4.peer_manager().addrman().len() > am4_len_before);
            node4.drain_background().await;
            node.drain_background().await;
            node2.drain_background().await;
            node3.drain_background().await;
        });
    }

    #[test]
    fn low_work_initial_sync_waits_restarts_and_promotes_peers() {
        runtime().block_on(async {
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let mined = mine_regtest_chain(genesis, 1, 5, 21);
            let h1_payload = encode_headers_payload(&[mined[0].header]);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut h1_payload.as_slice()).unwrap(),
                    u64::from(mined[0].header.time),
                )
                .unwrap();
            assert_eq!(chain.tip().height(), 1);

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let addr1: std::net::SocketAddr = "127.0.0.90:18444".parse().unwrap();
            let addr2: std::net::SocketAddr = "127.0.0.91:18444".parse().unwrap();
            let addr3: std::net::SocketAddr = "127.0.0.92:18444".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr1).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr2).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr3).unwrap()),
                ],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [16u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(16),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );
            node.work_min = work_u128(10);

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let connect_peer = |node: &mut super::Node<'_, LoopbackOctetGroup, DetRng>,
                                id: u64,
                                addr: std::net::SocketAddr,
                                idx: usize| {
                let peer_id = crate::peer_manager::PeerId::new(id);
                let (tx, rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
                let dest =
                    crate::net::Destination::Address(crate::net::PeerAddress::new(addr).unwrap());
                node.manual_targets[idx].activity = super::ManualTargetActivity::Active(peer_id);
                node.pending_dials.insert(
                    peer_id,
                    super::PendingDialTask {
                        destination: dest.clone(),
                        manual_index: Some(idx),
                        tx,
                        handle: tokio::spawn(std::future::pending::<()>()),
                    },
                );
                (
                    rx,
                    crate::net::ConnToOwner::Connected {
                        peer_id,
                        destination: dest,
                        address: addr.into(),
                        role: crate::peer_manager::PeerRole::Manual,
                        tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                        version: fake_version(),
                        addr_format: crate::addr_relay::AddrFormat::V1,
                        session_id: None,
                        handshake_sent: Vec::new(),
                        handshake_received: Vec::new(),
                        traffic: crate::net::ConnTraffic::default(),
                    },
                )
            };

            let (_rx1, ev1) = connect_peer(&mut node, 1, addr1, 0);
            node.handle_conn_event(ev1, &mut on_log).await.unwrap();
            assert_eq!(node.tip().height(), 0);
            assert_eq!(
                node.initial_sync_peer,
                Some(crate::peer_manager::PeerId::new(1))
            );
            assert!(matches!(
                node.connected
                    .get(&crate::peer_manager::PeerId::new(1))
                    .unwrap()
                    .sync,
                super::PeerSync::Syncing(_)
            ));

            let (_rx2, ev2) = connect_peer(&mut node, 2, addr2, 1);
            node.handle_conn_event(ev2, &mut on_log).await.unwrap();
            assert!(matches!(
                node.connected
                    .get(&crate::peer_manager::PeerId::new(2))
                    .unwrap()
                    .sync,
                super::PeerSync::Waiting(_)
            ));

            node.promote_waiting_peers(&mut on_log).await.unwrap();
            assert!(matches!(
                node.connected
                    .get(&crate::peer_manager::PeerId::new(2))
                    .unwrap()
                    .sync,
                super::PeerSync::Waiting(_)
            ));

            node.chain
                .extend_headers(
                    crate::protocol::Headers::decode(&mut h1_payload.as_slice()).unwrap(),
                    u64::from(mined[0].header.time),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(node.tip().height(), 1);

            node.drop_connected_peer(
                crate::peer_manager::PeerId::new(1),
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            assert_eq!(node.initial_sync_peer, None);
            node.recover_after_peer_drop(&mut on_log).await.unwrap();
            assert_eq!(node.tip().height(), 0);
            assert_eq!(
                node.initial_sync_peer,
                Some(crate::peer_manager::PeerId::new(2))
            );
            assert!(matches!(
                node.connected
                    .get(&crate::peer_manager::PeerId::new(2))
                    .unwrap()
                    .sync,
                super::PeerSync::Syncing(_)
            ));

            let (_rx3, ev3) = connect_peer(&mut node, 3, addr3, 2);
            node.handle_conn_event(ev3, &mut on_log).await.unwrap();
            assert!(matches!(
                node.connected
                    .get(&crate::peer_manager::PeerId::new(3))
                    .unwrap()
                    .sync,
                super::PeerSync::Waiting(_)
            ));

            let exact_headers: Vec<_> = mined[..4].iter().map(|b| b.header).collect();
            let exact_payload = encode_headers_payload(&exact_headers);
            let exact_msg = test_message(crate::protocol::HEADERS, &exact_payload);
            node.handle_peer_message(crate::peer_manager::PeerId::new(2), exact_msg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.tip().work(), node.work_min);
            assert_eq!(node.initial_sync_peer, None);
            assert!(matches!(
                node.connected
                    .get(&crate::peer_manager::PeerId::new(2))
                    .unwrap()
                    .sync,
                super::PeerSync::Synced(_)
            ));
            assert!(matches!(
                node.connected
                    .get(&crate::peer_manager::PeerId::new(3))
                    .unwrap()
                    .sync,
                super::PeerSync::Syncing(_)
            ));

            node.connected
                .get_mut(&crate::peer_manager::PeerId::new(3))
                .unwrap()
                .sync = super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                crate::headerssync::Salt::new([9, 9], 0),
                0,
            ));
            node.recover_after_peer_drop(&mut on_log).await.unwrap();
            assert_eq!(node.tip().height(), 4);
            assert_eq!(node.initial_sync_peer, None);
            assert!(matches!(
                node.connected
                    .get(&crate::peer_manager::PeerId::new(3))
                    .unwrap()
                    .sync,
                super::PeerSync::Syncing(_)
            ));

            node.drain_background().await;
        });
    }

    #[test]
    fn handle_timers_and_addrman_save_respect_deadlines() {
        runtime().block_on(async {
            let dir = TempDir::new("timers-addrman");
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Signet);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let manual_addr: std::net::SocketAddr = "127.0.0.95:38333".parse().unwrap();
            let mode = super::PeerMode::Automatic {
                manual_peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(manual_addr).unwrap(),
                )],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [17u8; 32],
                crate::chainparams::Network::Signet,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(17),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                Some(dir.path().to_path_buf()),
            );

            let peer_id = crate::peer_manager::PeerId::new(1);
            let _rx = insert_synthetic_peer(
                &mut node,
                peer_id,
                manual_addr,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                )),
            );

            let now = tokio::time::Instant::now();
            let far = now + std::time::Duration::from_hours(1);
            node.connected.get_mut(&peer_id).unwrap().meta.wake = Some(far);
            node.manual_targets[0].activity = super::ManualTargetActivity::Backoff(far);
            node.seed.as_mut().unwrap().activity = super::SeedActivity::Backoff(far);
            node.next_manager_tick = far;
            node.next_addrman_save = Some(far);

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            node.handle_timers(&mut on_log).await.unwrap();
            assert_eq!(node.connected.get(&peer_id).unwrap().meta.wake, Some(far));
            assert_eq!(node.manual_targets[0].retry_at(), Some(far));
            assert_eq!(node.seed.as_ref().unwrap().retry_at(), Some(far));
            assert!(node.in_flight_addrman_save.is_none());

            node.connected.get_mut(&peer_id).unwrap().meta.wake = Some(now);
            node.handle_timers(&mut on_log).await.unwrap();
            assert!(node.connected.get(&peer_id).unwrap().meta.wake.unwrap() > now);

            node.manual_targets[0].activity = super::ManualTargetActivity::Backoff(now);
            node.handle_timers(&mut on_log).await.unwrap();
            assert!(node.manual_targets[0].retry_at().is_none());

            node.next_manager_tick = far;
            node.seed.as_mut().unwrap().activity = super::SeedActivity::Backoff(now);
            node.handle_timers(&mut on_log).await.unwrap();
            assert!(node.seed.as_ref().unwrap().retry_at().is_none());
            assert!(node.seed.as_ref().unwrap().is_in_flight());
            node.seed
                .as_mut()
                .unwrap()
                .take_in_flight()
                .unwrap()
                .abort();

            node.next_manager_tick = far;
            node.next_addrman_save = Some(now);
            node.handle_timers(&mut on_log).await.unwrap();
            let handle = node.in_flight_addrman_save.take().unwrap();
            let saved = handle.await.unwrap();
            let before_saved = tokio::time::Instant::now();
            node.handle_addrman_saved(saved, &mut on_log).unwrap();
            assert!(node.next_addrman_save.unwrap() > before_saved);
            assert!(node.peer_manager().addrman().snapshot_if_dirty().is_none());

            node.next_manager_tick = far;
            node.next_addrman_save = Some(now);
            node.handle_timers(&mut on_log).await.unwrap();
            assert!(node.in_flight_addrman_save.is_none());
            assert!(node.next_addrman_save.unwrap() > now);

            let dirty_addr: std::net::SocketAddr = "203.0.113.10:38333".parse().unwrap();
            node.peer_manager.record_peer_good(
                dirty_addr,
                1 | (1 << 3),
                crate::fixtures::CLOCK,
                &mut node.rng,
            );
            assert!(node.peer_manager().addrman().snapshot_if_dirty().is_some());

            let mut logged = Vec::new();
            let mut capture_log = |event: &crate::logging::Event<'_>| {
                let mut buf = Vec::new();
                event.write(&mut buf).unwrap();
                logged.push(String::from_utf8(buf).unwrap());
                Ok(())
            };
            tokio::time::pause();
            let before_err = tokio::time::Instant::now();
            node.handle_addrman_saved(Err(std::io::Error::other("disk full")), &mut capture_log)
                .unwrap();
            assert_eq!(node.next_addrman_save, Some(before_err + crate::addrman::SAVE_INTERVAL));
            assert!(node.peer_manager().addrman().snapshot_if_dirty().is_some());
            assert_eq!(
                logged,
                vec![
                    "level=warn event=peer_cache file=addrman.dat action=save reason=\"disk full\"\n"
                ]
            );

            let mut failing_log =
                |_: &crate::logging::Event<'_>| Err(std::io::Error::other("broken pipe"));
            let stdout_err =
                node.handle_addrman_saved(Err(std::io::Error::other("io")), &mut failing_log);
            assert_eq!(stdout_err.unwrap_err().to_string(), "broken pipe");

            node.drain_background().await;
        });
    }

    #[test]
    fn shutdown_retries_a_failed_periodic_save_and_requires_the_final_write() {
        runtime().block_on(async {
            let dir = TempDir::new("shutdown-addrman");
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain::Chain::new(network);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let blocked = dir.path().join("addrman.dat.tmp");
            for (recover, stdout_fails) in [(true, false), (false, false), (true, true)] {
                let addrman =
                    crate::addrman::AddrMan::new([17; 32], network, LoopbackOctetGroup::distinct());
                let mut node = new_test_node(
                    &chain,
                    crate::peer_manager::PeerManager::new(
                        mode.build_policy(Vec::new()).unwrap(),
                        addrman,
                    ),
                    DetRng(17),
                    &mode,
                    crate::net::Transport::V1Only,
                    &metrics,
                    &rpc_peers,
                    &rpc_peers_stale,
                    Some(dir.path().to_path_buf()),
                );
                node.peer_manager.record_peer_good(
                    "203.0.113.10:38333"
                        .parse::<std::net::SocketAddr>()
                        .unwrap(),
                    crate::seeds::SEED_SERVICES,
                    crate::fixtures::CLOCK,
                    &mut node.rng,
                );
                let snapshot = node.peer_manager.addrman().snapshot_if_dirty().unwrap();
                std::fs::create_dir(&blocked).unwrap();
                let result = snapshot.write(dir.path());
                assert!(result.is_err());
                node.in_flight_addrman_save = Some(tokio::spawn(async move { result }));
                if recover {
                    std::fs::remove_dir(&blocked).unwrap();
                }
                let mut warnings = 0;
                let shutdown = node
                    .shutdown_with_log(
                        None,
                        |_| {},
                        |event| {
                            assert!(matches!(
                                event,
                                crate::logging::Event::PeerCache(
                                    crate::logging::PeerCacheWarning::AddrManSave(_)
                                )
                            ));
                            warnings += 1;
                            if stdout_fails {
                                return Err(std::io::Error::other("broken pipe"));
                            }
                            Ok(())
                        },
                    )
                    .await;
                assert_eq!(warnings, 1);
                assert!(node.in_flight_addrman_save.is_none());
                assert_eq!(node.peer_manager.addrman().is_dirty(), !recover);
                if recover {
                    let path = dir.path().join("addrman.dat");
                    assert_eq!(std::fs::read(&path).unwrap(), snapshot.encode());
                    std::fs::remove_file(path).unwrap();
                    if stdout_fails {
                        assert!(matches!(shutdown, Err(super::ShutdownError::Stdout(_))));
                    } else {
                        shutdown.unwrap();
                    }
                } else {
                    assert!(matches!(shutdown, Err(super::ShutdownError::AddrMan(_))));
                    std::fs::remove_dir(&blocked).unwrap();
                }
            }
        });
    }

    #[test]
    fn shutdown_warns_when_mempool_save_truncates() {
        runtime().block_on(async {
            let dir = TempDir::new("shutdown-mempool-truncate");
            let chain = crate::mempool_accept::support::core_chain();
            let network = chain.snapshot().network();
            let chain = crate::chain_owner::test_support::TestChain::from_inner(chain);
            let mut accepted = 0_u64;
            for (_, hex, expected) in crate::fixtures::mempool_accept::TRANSACTIONS {
                if expected != "ok" {
                    continue;
                }
                let transaction = crate::fixtures::transaction(hex);
                let sent = chain
                    .handle
                    .send_transaction(transaction, 0, 7)
                    .await
                    .unwrap();
                if matches!(sent, Ok(crate::mempool_accept::Sent::Accepted)) {
                    accepted += 1;
                    if accepted == 2 {
                        break;
                    }
                }
            }
            assert_eq!(accepted, 2);

            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let make_node = || {
                let addrman =
                    crate::addrman::AddrMan::new([19; 32], network, LoopbackOctetGroup::distinct());
                new_test_node(
                    &chain,
                    crate::peer_manager::PeerManager::new(
                        mode.build_policy(Vec::new()).unwrap(),
                        addrman,
                    ),
                    DetRng(19),
                    &mode,
                    crate::net::Transport::V1Only,
                    &metrics,
                    &rpc_peers,
                    &rpc_peers_stale,
                    Some(dir.path().to_path_buf()),
                )
            };

            let mut full_events = Vec::new();
            {
                let mut node = make_node();
                node.shutdown_with_log(
                    None,
                    |_| {},
                    |event| {
                        let mut buf = Vec::new();
                        event.write(&mut buf).unwrap();
                        full_events.push(String::from_utf8(buf).unwrap());
                        Ok(())
                    },
                )
                .await
                .unwrap();
            }
            assert!(full_events.is_empty(), "{full_events:?}");
            let full_len = std::fs::metadata(dir.path().join("mempool.dat"))
                .unwrap()
                .len() as usize;

            let mut truncated_events = Vec::new();
            {
                let mut node = make_node();
                node.set_mempool_file_bytes_max(full_len - 1);
                node.shutdown_with_log(
                    None,
                    |_| {},
                    |event| {
                        let mut buf = Vec::new();
                        event.write(&mut buf).unwrap();
                        truncated_events.push(String::from_utf8(buf).unwrap());
                        Ok(())
                    },
                )
                .await
                .unwrap();
            }
            let truncated_len = std::fs::metadata(dir.path().join("mempool.dat"))
                .unwrap()
                .len();
            assert_eq!(
                truncated_events,
                vec![format!(
                    "level=warn event=mempool_save saved=1 omitted=1 bytes={truncated_len}\n"
                )]
            );
            let crate::mempool_persist::LoadResult::Loaded(reloaded) =
                crate::mempool_persist::load(dir.path(), network).unwrap()
            else {
                panic!("truncated mempool.dat must decode cleanly");
            };
            assert_eq!(reloaded.len(), 1);

            let fee_path = dir.path().join("fee_estimates.dat");
            std::fs::remove_file(&fee_path).unwrap();
            {
                let mut node = make_node();
                node.set_mempool_file_bytes_max(full_len - 1);
                let err = node
                    .shutdown_with_log(None, |_| {}, |_| Err(std::io::Error::other("broken pipe")))
                    .await;
                assert!(matches!(err, Err(super::ShutdownError::Stdout(_))));
            }
            assert!(fee_path.exists());
        });
    }

    #[test]
    fn drain_and_flush_flushes_nursery_without_writing_anchors() {
        runtime().block_on(async {
            let dir = TempDir::new("drain-and-flush");
            let network = crate::chainparams::Network::Regtest;
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let mut chain =
                crate::chain::Chain::open(network, dir.path(), crate::fixtures::CLOCK, script_pool)
                    .unwrap();
            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 1, 7);
            chain
                .extend(
                    crate::fixtures::headers_batch(&[blocks[0].header]),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let mut block_bytes = Vec::new();
            crate::serialize::Encode::encode(&blocks[0], &mut block_bytes);
            let mut input = block_bytes.as_slice();
            let decoded_header: crate::block::BlockHeader =
                crate::serialize::Decode::decode(&mut input).unwrap();
            let pos = chain.block_position(std::num::NonZeroUsize::MIN).unwrap();
            let checked = crate::block::MatchedHeader::new(pos, decoded_header)
                .unwrap()
                .decode_body(&mut input)
                .unwrap()
                .check()
                .unwrap();
            let (_, rest) = chain.connect_blocks(&checked, &[]).unwrap();
            assert!(rest.is_empty());
            assert!(chain.forest_metrics().nursery_bytes > 0);
            assert_eq!(chain.forest_metrics().counters.flushes_total, 0);

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman =
                crate::addrman::AddrMan::new([19u8; 32], network, LoopbackOctetGroup::distinct());
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(19),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                Some(dir.path().to_path_buf()),
            );

            let phases = std::cell::RefCell::new(Vec::new());
            let on_phase = |phase| {
                let flushed = chain.handle.snapshot().forest().nursery_bytes == 0;
                phases.borrow_mut().push((phase, flushed));
            };
            node.shutdown_with_log(None, on_phase, |_| Ok(()))
                .await
                .unwrap();
            assert_eq!(
                phases.into_inner(),
                [
                    (crate::logging::StopPhase::UtxoFlush, false),
                    (crate::logging::StopPhase::PeerCache, true),
                ]
            );
            assert_eq!(node.chain.snapshot().forest().nursery_bytes, 0);
            assert!(node.chain.snapshot().forest().counters.flushes_total > 0);
            assert!(!dir.path().join("anchors.dat").exists());
        });
    }

    #[test]
    fn a_fault_of_this_host_ends_elo_and_a_failed_connect_or_lookup_retries() {
        for (end, retries_exclusive_single, retries_multi_or_auto) in [
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::Salt(std::io::Error::other(
                    "salt",
                ))),
                false,
                false,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::Entropy(
                    std::io::Error::other("entropy"),
                )),
                false,
                false,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::Connect {
                    address: std::net::SocketAddr::from(([127, 0, 0, 1], 1)).into(),
                    addresses_count: 1,
                    error: crate::net::ConnectError::Timeout,
                }),
                true,
                true,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::Lookup(
                    crate::net::LookupError::Timeout {
                        host: String::from("localhost"),
                    },
                )),
                true,
                true,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::Transport(
                    crate::net::TransportError::WrongMagic {
                        expected: crate::chainparams::Network::Regtest,
                        found: [0, 0, 0, 0],
                    },
                )),
                false,
                true,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::NetProcessing(
                    crate::net::PeerHandshakeError::Obsolete(70015),
                )),
                false,
                true,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::Connect {
                    address: std::net::SocketAddr::from(([127, 0, 0, 1], 18444)).into(),
                    addresses_count: 1,
                    error: crate::net::ConnectError::NoProxy,
                }),
                false,
                true,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::Connect {
                    address: std::net::SocketAddr::from(([127, 0, 0, 1], 18444)).into(),
                    addresses_count: 1,
                    error: crate::net::ConnectError::NetworkDisabled,
                }),
                false,
                true,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::NetProcessing(
                    crate::net::PeerHandshakeError::SelfConnection,
                )),
                true,
                true,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::Transport(
                    crate::net::TransportError::BadChecksum,
                )),
                true,
                true,
            ),
            (
                super::PeerEnd::Handshake(crate::net::HandshakeError::NetProcessing(
                    crate::net::PeerHandshakeError::TooManyMessages,
                )),
                true,
                true,
            ),
        ] {
            assert_eq!(end.retries(true), retries_exclusive_single, "{end} single");
            assert_eq!(end.retries(false), retries_multi_or_auto, "{end} auto");
        }
    }

    #[test]
    fn reconnect_backoff_doubles_to_cap_and_resets_after_handshake() {
        let handshake = super::PeerEnd::Handshake(crate::net::HandshakeError::Closed);
        let run = super::PeerEnd::Run(crate::net::RunError::Closed);
        let mut backoff = super::ReconnectBackoff::new();
        for expected_secs in [5, 10, 20, 40, 60, 60] {
            assert_eq!(
                backoff.wait_after(&handshake),
                std::time::Duration::from_secs(expected_secs)
            );
        }
        for (end, expected_secs) in [(&run, 5), (&handshake, 10), (&handshake, 20), (&run, 5)] {
            assert_eq!(
                backoff.wait_after(end),
                std::time::Duration::from_secs(expected_secs)
            );
        }
    }

    #[test]
    fn peer_end_stops_on_storage_errors_even_with_multiple_peers() {
        let storage_error = crate::storage::StorageError::from_io(
            crate::storage::FileId::Superblock,
            crate::storage::Operation::Write,
            &std::io::Error::other("io"),
        );
        let storage_run = super::PeerEnd::Run(crate::net::RunError::Storage(storage_error));
        assert!(matches!(
            storage_run.stop(false),
            Some(super::RunStop::Storage(_))
        ));

        let non_storage = super::PeerEnd::Handshake(crate::net::HandshakeError::Salt(
            std::io::Error::other("urandom"),
        ));
        assert!(matches!(
            non_storage.stop(false),
            Some(super::RunStop::Fatal(_))
        ));
        assert!(
            super::PeerEnd::Run(crate::net::RunError::Closed)
                .stop(true)
                .is_none()
        );
    }

    #[test]
    fn block_peer_switches_on_idle_tip_advance_and_updates_peer_synced_headers() {
        runtime().block_on(async {
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let blocks_mined = mine_regtest_chain(genesis, 1, 4, 31);
            let h12 = [blocks_mined[0].header, blocks_mined[1].header];
            let p12 = encode_headers_payload(&h12);
            let clock = u64::from(h12[1].time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut p12.as_slice()).unwrap(),
                    clock,
                )
                .unwrap();
            let h1_pos = chain
                .block_position(std::num::NonZeroUsize::new(1).unwrap())
                .unwrap();
            let h2_pos = chain
                .block_position(std::num::NonZeroUsize::new(2).unwrap())
                .unwrap();
            let p1 = encode_block_payload(&blocks_mined[0]);
            let p2 = encode_block_payload(&blocks_mined[1]);
            let b1 = crate::block::MatchedHeader::new(h1_pos, blocks_mined[0].header)
                .unwrap()
                .decode_body(&mut p1[80..].as_ref())
                .unwrap()
                .check()
                .unwrap();
            let b2 = crate::block::MatchedHeader::new(h2_pos, blocks_mined[1].header)
                .unwrap()
                .decode_body(&mut p2[80..].as_ref())
                .unwrap()
                .check()
                .unwrap();
            chain.connect_blocks(&b1, &[&b2]).unwrap();
            assert_eq!(chain.connected_height(), 2);

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let addr_a: std::net::SocketAddr = "127.0.0.60:18444".parse().unwrap();
            let addr_b: std::net::SocketAddr = "127.0.0.61:18444".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_a).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_b).unwrap()),
                ],
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [31u8; 32],
                        crate::chainparams::Network::Regtest,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(31),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let start = std::time::Instant::now();
            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let id_a = crate::peer_manager::PeerId::new(1);
            let id_b = crate::peer_manager::PeerId::new(2);
            let state_a = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([1, 2], 0),
                clock,
                start,
            )
            .await;
            let state_b = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([1, 2], 0),
                clock,
                start,
            )
            .await;
            let mut rx_a = insert_synthetic_peer(
                &mut node,
                id_a,
                addr_a,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Synced(state_a),
            );
            let mut rx_b = insert_synthetic_peer(
                &mut node,
                id_b,
                addr_b,
                crate::peer_manager::PeerRole::Manual,
                Some(1),
                super::PeerSync::Synced(state_b),
            );

            assert_eq!(node.downloader.in_flight_count(), 0);

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let far_tick = tokio::time::Instant::now() + std::time::Duration::from_hours(1);
            node.next_manager_tick = far_tick;
            let ping_msg = test_message(crate::protocol::PING, &42_u64.to_le_bytes());
            assert!(node.connected.get(&id_a).unwrap().meta.wake.is_none());
            node.handle_peer_message(id_b, ping_msg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.next_manager_tick, far_tick);
            assert!(node.connected.get(&id_a).unwrap().meta.wake.is_none());
            assert!(rx_a.try_recv().is_err());
            while rx_b.try_recv().is_ok() {}

            node.tick_peer(id_a, &mut on_log).await.unwrap();
            assert_eq!(node.next_manager_tick, far_tick);
            while rx_a.try_recv().is_ok() {}
            while rx_b.try_recv().is_ok() {}

            let msg3 = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[blocks_mined[2].header]),
            );
            node.handle_peer_message(id_b, msg3, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.next_manager_tick, far_tick);
            assert_eq!(node.downloader.peer_in_flight_heights(id_b), vec![3]);
            let mut b_requested_block = false;
            while let Ok(cmd) = rx_b.try_recv() {
                if matches!(
                    cmd,
                    crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::GetData(_))
                ) {
                    b_requested_block = true;
                }
            }
            assert!(b_requested_block);
            assert!(rx_a.try_recv().is_err());

            let msg3_dup = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[blocks_mined[2].header]),
            );
            node.handle_peer_message(id_a, msg3_dup, &mut on_log)
                .await
                .unwrap();
            let empty_after_dup = test_message(crate::protocol::HEADERS, &[0]);
            node.handle_peer_message(id_a, empty_after_dup, &mut on_log)
                .await
                .unwrap();
            let snap_a = format!("{:?}", rpc_peers.borrow().get(&id_a).unwrap());
            assert!(snap_a.contains("synced_headers: Some(3)"), "{snap_a}");

            let msg4 = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[blocks_mined[3].header]),
            );
            node.handle_peer_message(id_a, msg4, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.downloader.peer_in_flight_heights(id_b), vec![3]);
            assert_eq!(node.downloader.peer_in_flight_heights(id_a), vec![4]);
            while rx_a.try_recv().is_ok() {}
            while rx_b.try_recv().is_ok() {}

            let blk3_msg = test_message(
                crate::protocol::BLOCK,
                &encode_block_payload(&blocks_mined[2]),
            );
            node.handle_peer_message(id_b, blk3_msg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_height(), 3);
            let blk4_msg = test_message(
                crate::protocol::BLOCK,
                &encode_block_payload(&blocks_mined[3]),
            );
            node.handle_peer_message(id_a, blk4_msg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_height(), 4);
            assert_eq!(node.downloader.in_flight_count(), 0);

            let blocks_extra = mine_regtest_chain(blocks_mined[3].header, 5, 2, 41);
            let msg5 = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[blocks_extra[0].header]),
            );
            node.handle_peer_message(id_b, msg5, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.downloader.peer_in_flight_heights(id_b), vec![5]);
            assert_eq!(node.downloader.in_flight_count(), 1);
            let msg6 = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[blocks_extra[1].header]),
            );
            node.handle_peer_message(id_a, msg6, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.downloader.peer_in_flight_heights(id_a), vec![6]);
            assert_eq!(node.downloader.in_flight_count(), 2);
            while rx_a.try_recv().is_ok() {}
            let blk5 = test_message(
                crate::protocol::BLOCK,
                &encode_block_payload(&blocks_extra[0]),
            );
            let blk6 = test_message(
                crate::protocol::BLOCK,
                &encode_block_payload(&blocks_extra[1]),
            );
            node.handle_peer_message(id_b, blk5, &mut on_log)
                .await
                .unwrap();
            node.handle_peer_message(id_a, blk6, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_height(), 6);

            let blocks_drain = mine_regtest_chain(blocks_extra[1].header, 7, 1, 51);
            let msg7 = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[blocks_drain[0].header]),
            );
            node.downloader.clear();
            node.handle_peer_message(id_a, msg7, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.downloader.peer_in_flight_heights(id_a), vec![7]);
            let mut a_requested_after_switch = false;
            while let Ok(cmd) = rx_a.try_recv() {
                if matches!(
                    cmd,
                    crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::GetData(_))
                ) {
                    a_requested_after_switch = true;
                }
            }
            assert!(a_requested_after_switch);

            let window_blocks = mine_regtest_chain(blocks_drain[0].header, 8, 17, 61);
            let first_16_headers: Vec<_> = window_blocks[..16].iter().map(|b| b.header).collect();
            let msg_16 = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&first_16_headers),
            );
            node.handle_peer_message(id_a, msg_16, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.downloader.peer_in_flight_count(id_a), 16);
            assert_eq!(node.downloader.in_flight_count(), 16);
            while rx_b.try_recv().is_ok() {}
            let msg_17 = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[window_blocks[16].header]),
            );
            node.handle_peer_message(id_b, msg_17, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.downloader.peer_in_flight_count(id_a), 16);
            assert_eq!(node.downloader.peer_in_flight_heights(id_b), vec![23, 24]);
            assert_eq!(node.downloader.in_flight_count(), 18);
            let mut b_requested_parallel = false;
            while let Ok(cmd) = rx_b.try_recv() {
                if matches!(
                    cmd,
                    crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::GetData(_))
                ) {
                    b_requested_parallel = true;
                }
            }
            assert!(b_requested_parallel);

            for blk in &window_blocks[..15] {
                let blk_msg = test_message(crate::protocol::BLOCK, &encode_block_payload(blk));
                node.handle_peer_message(id_a, blk_msg, &mut on_log)
                    .await
                    .unwrap();
            }
            let blk7_msg = test_message(
                crate::protocol::BLOCK,
                &encode_block_payload(&blocks_drain[0]),
            );
            node.handle_peer_message(id_a, blk7_msg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_height(), 22);
            for blk in &window_blocks[15..17] {
                let blk_msg = test_message(crate::protocol::BLOCK, &encode_block_payload(blk));
                node.handle_peer_message(id_b, blk_msg, &mut on_log)
                    .await
                    .unwrap();
            }
            assert_eq!(node.connected_height(), 24);
            assert_eq!(node.downloader.in_flight_count(), 0);

            node.drain_background().await;
        });
    }

    #[test]
    fn discouraged_seed_results_rotate_and_misbehavior_drop_does_not_refresh_addrman() {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Signet);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let manual_addr: std::net::SocketAddr = "127.0.0.65:38333".parse().unwrap();
            let mode = super::PeerMode::Automatic {
                manual_peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(manual_addr).unwrap(),
                )],
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [32u8; 32],
                        crate::chainparams::Network::Signet,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(32),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let bad_seed_addr =
                crate::net::PeerAddress::new("23.88.0.1:38333".parse().unwrap()).unwrap();
            node.peer_manager.record_dial_misbehavior(
                bad_seed_addr.net_socket_addr(),
                crate::peer_manager::PeerRole::OutboundFull,
                crate::misbehavior::Violation::PreHandshakeMessage,
            );

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let now_instant = tokio::time::Instant::now();
            let now_secs = crate::net::clock();
            node.drive_seeds(now_instant, now_secs, &mut on_log)
                .unwrap();
            assert!(node.seed.as_ref().unwrap().is_in_flight());

            let seed = crate::net::SeedNode::from_static(
                crate::chainparams::Network::Signet.seeds()[0],
                crate::chainparams::Network::Signet.default_port(),
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::SeedLookup {
                    seed: seed.clone(),
                    result: Ok(vec![bad_seed_addr]),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(node.seed.as_ref().unwrap().is_in_flight());

            let auto_during_seed_id = crate::peer_manager::PeerId::new(40);
            let auto_during_seed_addr: std::net::SocketAddr = "23.87.0.1:38333".parse().unwrap();
            let (s_tx, _s_rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            let s_dest = crate::net::Destination::Address(
                crate::net::PeerAddress::new(auto_during_seed_addr).unwrap(),
            );
            node.pending_dials.insert(
                auto_during_seed_id,
                super::PendingDialTask {
                    destination: s_dest.clone(),
                    manual_index: None,
                    tx: s_tx,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::Connected {
                    peer_id: auto_during_seed_id,
                    destination: s_dest,
                    address: auto_during_seed_addr.into(),
                    role: crate::peer_manager::PeerRole::OutboundFull,
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    version: fake_version(),
                    addr_format: crate::addr_relay::AddrFormat::V1,
                    session_id: None,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    traffic: crate::net::ConnTraffic::default(),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            node.handle_conn_event(
                crate::net::ConnToOwner::SeedLookup {
                    seed: seed.clone(),
                    result: Ok(vec![bad_seed_addr]),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(!node.seed.as_ref().unwrap().is_in_flight());
            let future_secs = now_secs + crate::seeds::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS + 10;
            assert!(
                !node
                    .seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );
            node.drop_connected_peer(
                auto_during_seed_id,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            assert!(
                node.seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );

            let auto_idle_id = crate::peer_manager::PeerId::new(41);
            let auto_idle_addr: std::net::SocketAddr = "23.86.0.1:38333".parse().unwrap();
            let (i_tx, _i_rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            let i_dest = crate::net::Destination::Address(
                crate::net::PeerAddress::new(auto_idle_addr).unwrap(),
            );
            node.pending_dials.insert(
                auto_idle_id,
                super::PendingDialTask {
                    destination: i_dest.clone(),
                    manual_index: None,
                    tx: i_tx,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::Connected {
                    peer_id: auto_idle_id,
                    destination: i_dest,
                    address: auto_idle_addr.into(),
                    role: crate::peer_manager::PeerRole::OutboundFull,
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    version: fake_version(),
                    addr_format: crate::addr_relay::AddrFormat::V1,
                    session_id: None,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    traffic: crate::net::ConnTraffic::default(),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(
                !node
                    .seed
                    .as_ref()
                    .unwrap()
                    .fallback
                    .is_dns_eligible(crate::seeds::TABLE_SMALL_THRESHOLD, future_secs)
            );
            node.drop_connected_peer(
                auto_idle_id,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();

            node.pending_dials.clear();
            let active_manual_id = crate::peer_manager::PeerId::new(42);
            let _manual_rx = insert_synthetic_peer(
                &mut node,
                active_manual_id,
                manual_addr,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                )),
            );
            assert_eq!(node.pending_dials.len(), 0);
            node.execute_peer_actions(
                vec![crate::peer_manager::PeerAction::Dial {
                    addr: manual_addr.into(),
                    role: crate::peer_manager::PeerRole::Manual,
                }],
                &mut on_log,
            )
            .unwrap();
            assert_eq!(node.pending_dials.len(), 0);
            node.drop_connected_peer(
                active_manual_id,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();

            let misbehaving_addr: std::net::SocketAddr = "23.89.0.1:38333".parse().unwrap();
            let old_time = now_secs.saturating_sub(10_000);
            node.peer_manager
                .record_peer_good(misbehaving_addr, 9, old_time, &mut node.rng);
            let peer_id = crate::peer_manager::PeerId::new(50);
            let mut connect_actions = Vec::new();
            node.peer_manager.handle(
                crate::peer_manager::PeerEvent::Connected {
                    peer: peer_id,
                    addr: misbehaving_addr.into(),
                    role: crate::peer_manager::PeerRole::OutboundFull,
                    now_secs: old_time,
                },
                &mut node.rng,
                &mut connect_actions,
            );
            let (mis_tx, _mis_rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            let mis_dest = crate::net::Destination::Address(
                crate::net::PeerAddress::new(misbehaving_addr).unwrap(),
            );
            node.connected.insert(
                peer_id,
                super::ConnectedSession {
                    meta: super::SessionMeta {
                        destination: mis_dest,
                        address: misbehaving_addr.into(),
                        role: crate::peer_manager::PeerRole::OutboundFull,
                        services: crate::protocol::ServiceFlags::NETWORK_WITNESS,
                        transport: crate::metrics::PeerTransport::V1,
                        manual_index: None,
                        tx: mis_tx,
                        handle: tokio::spawn(std::future::pending::<()>()),
                        filter_worker: None,
                        proof_worker: None,
                        bspent_worker: None,
                        prefers_headers: false,
                        is_utreexo_peer: false,
                        last_announced_block: None,
                        sync_throttle: crate::net::SyncProgressThrottle::default(),
                        traffic: crate::net::ConnTraffic::default(),
                        wake: None,
                    },
                    sync: super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                        crate::headerssync::Salt::new([1, 2], 0),
                        0,
                    )),
                },
            );
            let before_last_seen = node
                .peer_manager
                .addrman()
                .get(misbehaving_addr)
                .unwrap()
                .last_seen;
            assert_eq!(before_last_seen, old_time);

            node.handle_conn_event(
                crate::net::ConnToOwner::Disconnected {
                    peer_id,
                    error: crate::net::RunError::Transport(crate::net::TransportError::TooLarge(
                        10_000_000,
                    )),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(
                node.peer_manager
                    .discouraged()
                    .contains(misbehaving_addr.ip())
            );
            assert_eq!(
                node.peer_manager
                    .addrman()
                    .get(misbehaving_addr)
                    .unwrap()
                    .last_seen,
                before_last_seen
            );

            let pending_dest = crate::net::Destination::Address(
                crate::net::PeerAddress::new("23.90.0.1:38333".parse().unwrap()).unwrap(),
            );
            let (dup_tx, _dup_rx) = tokio::sync::mpsc::channel(1);
            node.pending_dials.insert(
                crate::peer_manager::PeerId::new(700),
                super::PendingDialTask {
                    destination: pending_dest,
                    manual_index: None,
                    tx: dup_tx,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            let pending_before = node.pending_dials.len();
            node.execute_peer_actions(
                vec![crate::peer_manager::PeerAction::Dial {
                    addr: "23.90.0.1:38333".parse().unwrap(),
                    role: crate::peer_manager::PeerRole::OutboundFull,
                }],
                &mut on_log,
            )
            .unwrap();
            assert_eq!(node.pending_dials.len(), pending_before);

            node.drain_background().await;
        });
    }

    #[test]
    fn chained_peer_drops_during_recovery_unwind_iteratively() {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let addr1: std::net::SocketAddr = "127.0.0.70:18444".parse().unwrap();
            let addr2: std::net::SocketAddr = "127.0.0.71:18444".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr1).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr2).unwrap()),
                ],
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [33u8; 32],
                        crate::chainparams::Network::Regtest,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(33),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );
            node.work_min = work_u128(10);

            let id1 = crate::peer_manager::PeerId::new(1);
            let id2 = crate::peer_manager::PeerId::new(2);
            let rx1 = insert_synthetic_peer(
                &mut node,
                id1,
                addr1,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                )),
            );
            let rx2 = insert_synthetic_peer(
                &mut node,
                id2,
                addr2,
                crate::peer_manager::PeerRole::Manual,
                Some(1),
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([3, 4], 0),
                    0,
                )),
            );
            for _ in 0..crate::net::PEER_OUTBOX_CAPACITY {
                node.send_to_peer(id1, crate::net_processing::PeerOutbound::GetAddr)
                    .unwrap();
            }
            drop(rx2);
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            node.recover_after_peer_drop(&mut on_log).await.unwrap();
            drop(rx1);
            let scraped = metrics.render_for_test();
            assert!(scraped.contains("elo_peer_disconnects_total{cause=\"io\"} 2\n"));
            assert!(scraped.contains("elo_peer_disconnects_total{cause=\"remote\"} 0\n"));
            assert_eq!(node.connected_count(), 0);
            assert_eq!(node.initial_sync_peer, None);

            node.work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let start = std::time::Instant::now();
            let work_min = node.work_min;
            let s1 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([5, 6], 0),
                0,
                start,
            )
            .await;
            let s2 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([5, 6], 0),
                0,
                start,
            )
            .await;
            let id3 = crate::peer_manager::PeerId::new(3);
            let id4 = crate::peer_manager::PeerId::new(4);
            let rx3 = insert_synthetic_peer(
                &mut node,
                id3,
                addr1,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Synced(s1),
            );
            let rx4 = insert_synthetic_peer(
                &mut node,
                id4,
                addr2,
                crate::peer_manager::PeerRole::Manual,
                Some(1),
                super::PeerSync::Synced(s2),
            );
            drop(rx3);
            drop(rx4);
            node.recover_after_peer_drop(&mut on_log).await.unwrap();
            assert_eq!(node.connected_count(), 2);
            node.tick_peer(id3, &mut on_log).await.unwrap();
            node.tick_peer(id4, &mut on_log).await.unwrap();
            assert_eq!(node.connected_count(), 0);
            assert_eq!(node.downloader.in_flight_count(), 0);

            let id5 = crate::peer_manager::PeerId::new(5);
            let _rx5 = insert_synthetic_peer(
                &mut node,
                id5,
                addr1,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([7, 8], 0),
                    0,
                )),
            );
            let dropped_none = node.promote_waiting_peers(&mut on_log).await.unwrap();
            assert!(!dropped_none);
            let id6 = crate::peer_manager::PeerId::new(6);
            let rx6 = insert_synthetic_peer(
                &mut node,
                id6,
                addr2,
                crate::peer_manager::PeerRole::Manual,
                Some(1),
                super::PeerSync::Waiting(crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([9, 10], 0),
                    0,
                )),
            );
            drop(rx6);
            let dropped_one = node.promote_waiting_peers(&mut on_log).await.unwrap();
            assert!(dropped_one);

            let far_tick = tokio::time::Instant::now() + std::time::Duration::from_hours(1);
            node.next_manager_tick = far_tick;
            let ping_id = crate::peer_manager::PeerId::new(7);
            let s7 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([5, 6], 0),
                0,
                start,
            )
            .await;
            let rx7 = insert_synthetic_peer(
                &mut node,
                ping_id,
                addr2,
                crate::peer_manager::PeerRole::Manual,
                Some(1),
                super::PeerSync::Synced(s7),
            );
            let headers =
                mine_regtest_chain(crate::chainparams::Network::Regtest.genesis(), 1, 19, 88);
            let first_17: Vec<_> = headers[..17].iter().map(|b| b.header).collect();
            let h1_msg = test_message(crate::protocol::HEADERS, &encode_headers_payload(&first_17));
            node.handle_peer_message(id5, h1_msg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.downloader.peer_in_flight_count(id5), 16);
            node.tick_peer(ping_id, &mut on_log).await.unwrap();
            assert_eq!(node.downloader.peer_in_flight_heights(ping_id), vec![17]);
            drop(rx7);
            node.next_manager_tick = far_tick;
            let h2_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[headers[17].header]),
            );
            node.handle_peer_message(id5, h2_msg, &mut on_log)
                .await
                .unwrap();
            assert!(node.next_manager_tick < far_tick);
            assert!(!node.connected.contains_key(&ping_id));
            assert_eq!(node.downloader.peer_in_flight_count(id5), 16);

            for block in &headers[..3] {
                let blk_msg = test_message(crate::protocol::BLOCK, &encode_block_payload(block));
                node.handle_peer_message(id5, blk_msg, &mut on_log)
                    .await
                    .unwrap();
            }
            drop(_rx5);
            node.next_manager_tick = far_tick;
            let h3_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[headers[18].header]),
            );
            node.handle_peer_message(id5, h3_msg, &mut on_log)
                .await
                .unwrap();
            assert!(node.next_manager_tick < far_tick);
            assert!(!node.connected.contains_key(&id5));

            node.drain_background().await;
        });
    }

    #[test]
    fn fixed_seeds_respect_onlynet_proxy_filter_in_drive_seeds() {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Mainnet);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [17u8; 32],
                crate::chainparams::Network::Mainnet,
                LoopbackOctetGroup::distinct(),
            );
            let proxy = crate::net::ProxyConfig {
                proxy: None,
                onion: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050))),
                onlynet: crate::net::AllowedNetworks {
                    ipv4: false,
                    ipv6: false,
                    onion: true,
                },
            };
            let mut node = super::Node::new_with_handle(
                chain.handle.clone(),
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(17),
                &mode,
                crate::net::Transport::V1Only,
                proxy,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let now_instant = tokio::time::Instant::now();
            let now_secs = crate::net::clock();
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            node.drive_seeds(now_instant, now_secs, &mut on_log)
                .unwrap();
            assert_eq!(node.peer_manager.addrman().len(), 0);
            node.drain_background().await;
        });
    }

    #[test]
    fn proxied_named_manual_peers_stay_distinct_and_do_not_pollute_addrman() {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let port = std::num::NonZeroU16::new(18444).unwrap();
            let name_a = crate::net::Name::new("alpha.example.invalid").unwrap();
            let name_b = crate::net::Name::new("beta.example.invalid").unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Name {
                        name: name_a.clone(),
                        port,
                    },
                    super::PeerTarget::Name {
                        name: name_b.clone(),
                        port,
                    },
                ],
            };
            let proxy = crate::net::ProxyConfig {
                proxy: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050))),
                onion: None,
                onlynet: crate::net::AllowedNetworks::ALL,
            };
            let policy = mode.build_policy(Vec::new()).unwrap().with_proxy(proxy);
            let addrman = crate::addrman::AddrMan::new(
                [19u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = super::Node::new_with_handle(
                chain.handle.clone(),
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(19),
                &mode,
                crate::net::Transport::V1Only,
                proxy,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            for (idx, name) in [name_a, name_b].into_iter().enumerate() {
                let peer_id = node.allocate_peer_id();
                let dest = crate::net::Destination::Name {
                    name: name.clone(),
                    port,
                };
                let (tx, _rx) = tokio::sync::mpsc::channel(4);
                let handle = tokio::spawn(std::future::pending::<()>());
                node.manual_targets[idx].activity = super::ManualTargetActivity::Active(peer_id);
                node.pending_dials.insert(
                    peer_id,
                    super::PendingDialTask {
                        destination: dest.clone(),
                        manual_index: Some(idx),
                        tx,
                        handle,
                    },
                );
                let remote = crate::net::RemoteAddr::domain(&name, port);
                node.handle_conn_event(
                    crate::net::ConnToOwner::Connected {
                        peer_id,
                        destination: dest,
                        address: remote,
                        role: crate::peer_manager::PeerRole::Manual,
                        tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                        version: fake_version(),
                        addr_format: crate::addr_relay::AddrFormat::V1,
                        session_id: None,
                        handshake_sent: Vec::new(),
                        handshake_received: Vec::new(),
                        traffic: crate::net::ConnTraffic::default(),
                    },
                    &mut on_log,
                )
                .await
                .unwrap();
            }

            assert_eq!(node.connected.len(), 2);
            assert_eq!(node.peer_manager.slot_counts().manual, 2);
            assert_eq!(node.peer_manager.addrman().len(), 0);
            assert_eq!(rpc_peers.borrow().len(), 2);

            node.shutdown(None).await.unwrap();
            assert_eq!(node.peer_manager.addrman().len(), 0);
        });
    }

    #[test]
    fn node_stale_tip_opens_extra_outbound_peer_and_evicts_least_recent_block_peer() {
        runtime().block_on(async {
            tokio::time::pause();
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let mut mined = mine_regtest_chain(genesis, 1, 2, 198);
            let initial_headers = encode_headers_payload(&[mined[0].header, mined[1].header]);
            let initial_clock = u64::from(mined[1].header.time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut initial_headers.as_slice()).unwrap(),
                    initial_clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let mut addrman = crate::addrman::AddrMan::new(
                [198u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut seed_rng = DetRng(198);
            let addrs: Vec<std::net::SocketAddr> = (10_u8..=20)
                .map(|octet| format!("127.0.0.{octet}:18444").parse().unwrap())
                .collect();
            let init_secs = crate::net::clock();
            for &addr in &addrs {
                addrman.add(addr, 9, init_secs, addr.ip(), 0, init_secs, &mut seed_rng);
            }
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(1980),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );
            follow_paused_time_only(&mut node);

            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let start = tokio::time::Instant::now().into_std();
            let mut rxs = std::collections::BTreeMap::new();
            for (i, &addr) in addrs
                .iter()
                .enumerate()
                .take(crate::peer_manager::OUTBOUND_FULL_MAX)
            {
                let id = crate::peer_manager::PeerId::new((i + 1) as u64);
                let state = make_synced_on_handle(
                    &node.chain,
                    work_min,
                    crate::headerssync::Salt::new([1, 2], 0),
                    initial_clock,
                    start,
                )
                .await;
                let rx = insert_synthetic_peer(
                    &mut node,
                    id,
                    addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    super::PeerSync::Synced(state),
                );
                rxs.insert(id, rx);
            }
            for i in 0..crate::peer_manager::BLOCK_RELAY_ONLY_MAX {
                let id = crate::peer_manager::PeerId::new(
                    (crate::peer_manager::OUTBOUND_FULL_MAX + i + 1) as u64,
                );
                let state = make_synced_on_handle(
                    &node.chain,
                    work_min,
                    crate::headerssync::Salt::new([1, 2], 0),
                    initial_clock,
                    start,
                )
                .await;
                let rx = insert_synthetic_peer(
                    &mut node,
                    id,
                    addrs[crate::peer_manager::OUTBOUND_FULL_MAX + i],
                    crate::peer_manager::PeerRole::BlockRelayOnly,
                    None,
                    super::PeerSync::Synced(state),
                );
                rxs.insert(id, rx);
            }
            node.next_peer_id = 100;
            assert_eq!(node.peer_manager.slot_counts().full_outbound, 8);
            assert_eq!(node.peer_manager.slot_counts().block_relay_only, 2);

            let mut evicted_logs = Vec::new();
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::End { reason, .. } = event {
                    evicted_logs.push(reason.to_string());
                }
                Ok(())
            };

            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert!(node.pending_dials.is_empty());
            assert!(!node.peer_manager.is_trying_extra_outbound());

            tokio::time::advance(std::time::Duration::from_secs(
                crate::peer_manager::STALE_CHECK_INTERVAL_SECS - 1,
            ))
            .await;
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert!(node.pending_dials.is_empty());

            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert!(node.peer_manager.is_trying_extra_outbound());
            assert_eq!(node.pending_dials.len(), 1);
            let (&extra_id, extra_pending) = node.pending_dials.iter().next().unwrap();
            let extra_addr = match extra_pending.destination {
                crate::net::Destination::Address(peer_addr) => peer_addr.socket_addr().unwrap(),
                ref other => panic!("expected address destination, got {other:?}"),
            };
            assert_eq!(extra_addr, addrs[10]);

            let extra_state = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([1, 2], 0),
                initial_clock,
                start,
            )
            .await;
            let pending_task = node.pending_dials.remove(&extra_id).unwrap();
            pending_task.handle.abort();
            let rx_extra = insert_synthetic_peer(
                &mut node,
                extra_id,
                extra_addr,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(extra_state),
            );
            rxs.insert(extra_id, rx_extra);
            assert_eq!(node.peer_manager.slot_counts().full_outbound, 9);
            assert!(!node.peer_manager.is_trying_extra_outbound());

            for i in [1_u64, 2, 4, 5, 6, 7, 8] {
                let mut tmp = Vec::new();
                let now_secs = node.now_secs(tokio::time::Instant::now());
                node.peer_manager.handle(
                    crate::peer_manager::PeerEvent::NewBlock {
                        peer: crate::peer_manager::PeerId::new(i),
                        now_secs,
                    },
                    &mut node.rng,
                    &mut tmp,
                );
                assert!(tmp.is_empty());
            }

            let h3 = mine_regtest_block(3, mined[1].header, 198);
            mined.push(h3);
            let h3_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[mined[2].header]),
            );
            node.handle_peer_message(extra_id, h3_msg, &mut on_log)
                .await
                .unwrap();
            assert!(
                node.peer_manager
                    .peer(extra_id)
                    .unwrap()
                    .last_block_at_secs()
                    .is_some()
            );

            let victim_id = crate::peer_manager::PeerId::new(3);
            assert_eq!(
                node.peer_manager
                    .peer(victim_id)
                    .unwrap()
                    .last_block_at_secs(),
                None
            );
            node.downloader.clear();

            tokio::time::advance(std::time::Duration::from_secs(
                crate::peer_manager::EXTRA_PEER_CHECK_INTERVAL_SECS - 1,
            ))
            .await;
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert_eq!(node.peer_manager.slot_counts().full_outbound, 9);
            assert!(node.connected.contains_key(&victim_id));

            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            node.next_manager_tick = tokio::time::Instant::now();
            node.handle_timers(&mut on_log).await.unwrap();
            assert_eq!(node.peer_manager.slot_counts().full_outbound, 8);
            assert!(!node.connected.contains_key(&victim_id));
            assert!(node.connected.contains_key(&extra_id));
            assert!(!node.peer_manager.discouraged().contains(addrs[2].ip()));
            assert!(
                evicted_logs
                    .iter()
                    .any(|msg| msg == "evicted extra outbound peer"),
                "{evicted_logs:?}"
            );
            assert_eq!(node.downloader.peer_in_flight_count(victim_id), 0);

            node.drain_background().await;
        });
    }

    #[test]
    fn node_chain_sync_timeout_arms_on_tip_advance_sends_getheaders_and_replaces_lagging_peer() {
        runtime().block_on(async {
            tokio::time::pause();
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let mined = mine_regtest_chain(genesis, 1, 3, 298);
            let initial_headers = encode_headers_payload(&[mined[0].header]);
            let initial_clock = u64::from(mined[0].header.time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut initial_headers.as_slice()).unwrap(),
                    initial_clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Automatic {
                    full_slots: 3,
                    block_relay_slots: 0,
                    manual_peers: Vec::new(),
                    anchors: Vec::new(),
                },
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap();
            let mut addrman = crate::addrman::AddrMan::new(
                [202u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut seed_rng = DetRng(202);
            let addr_fast: std::net::SocketAddr = "127.0.0.30:18444".parse().unwrap();
            let addr_lagging: std::net::SocketAddr = "127.0.0.31:18444".parse().unwrap();
            let addr_recovering: std::net::SocketAddr = "127.0.0.32:18444".parse().unwrap();
            let addr_replacement: std::net::SocketAddr = "127.0.0.33:18444".parse().unwrap();
            let init_secs = crate::net::clock();
            for addr in [addr_fast, addr_lagging, addr_recovering, addr_replacement] {
                addrman.add(addr, 9, init_secs, addr.ip(), 0, init_secs, &mut seed_rng);
            }
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(2020),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let start = tokio::time::Instant::now().into_std();
            let state_fast = {
                let s = node
                    .chain
                    .node_new_syncing(work_min, crate::headerssync::Salt::new([3, 4], 0), 0)
                    .await
                    .unwrap();
                let (s, _, _) = node
                    .chain
                    .node_syncing_tick(s, start, 1)
                    .await
                    .unwrap()
                    .unwrap();
                let pong = test_message(crate::protocol::PONG, &1_u64.to_le_bytes());
                let (_, res) = node
                    .chain
                    .node_syncing_receive(s, pong, u64::from(mined[1].header.time), start)
                    .await
                    .unwrap();
                let (crate::net_processing::SyncingStateReceived::NoReply(s), _) = res.unwrap()
                else {
                    panic!("expected syncing after pong");
                };
                let h2_payload = encode_headers_payload(&[mined[1].header]);
                let h2_msg = test_message(crate::protocol::HEADERS, &h2_payload);
                let (_, res) = node
                    .chain
                    .node_syncing_receive(s, h2_msg, u64::from(mined[1].header.time), start)
                    .await
                    .unwrap();
                let (crate::net_processing::SyncingStateReceived::Synced(synced, _), _) =
                    res.unwrap()
                else {
                    panic!("expected synced");
                };
                *synced
            };
            let make_synced_same_tip = async |handle: &crate::chain::ChainHandle| {
                let s = handle
                    .node_new_syncing(work_min, crate::headerssync::Salt::new([5, 6], 0), 0)
                    .await
                    .unwrap();
                let (s, _, _) = handle
                    .node_syncing_tick(s, start, 1)
                    .await
                    .unwrap()
                    .unwrap();
                let pong = test_message(crate::protocol::PONG, &1_u64.to_le_bytes());
                let (_, res) = handle
                    .node_syncing_receive(s, pong, u64::from(mined[1].header.time), start)
                    .await
                    .unwrap();
                let (crate::net_processing::SyncingStateReceived::NoReply(s), _) = res.unwrap()
                else {
                    panic!("expected syncing after pong");
                };
                let empty = test_message(crate::protocol::HEADERS, &[0]);
                let (_, res) = handle
                    .node_syncing_receive(s, empty, u64::from(mined[1].header.time), start)
                    .await
                    .unwrap();
                let (crate::net_processing::SyncingStateReceived::Synced(synced, _), _) =
                    res.unwrap()
                else {
                    panic!("expected synced");
                };
                let h2_msg = test_message(
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&[mined[1].header]),
                );
                let (_, res) = handle
                    .node_synced_receive_non_block(
                        *synced,
                        h2_msg,
                        u64::from(mined[1].header.time),
                        start,
                    )
                    .await
                    .unwrap();
                let (synced, _) = res.unwrap();
                let (synced, _, _) = handle
                    .node_synced_tick(synced, start, 2)
                    .await
                    .unwrap()
                    .unwrap();
                let empty = test_message(crate::protocol::HEADERS, &[0]);
                let (_, res) = handle
                    .node_synced_receive_non_block(
                        synced,
                        empty,
                        u64::from(mined[1].header.time),
                        start,
                    )
                    .await
                    .unwrap();
                let (synced, _) = res.unwrap();
                synced
            };
            let state_lagging = make_synced_same_tip(&node.chain).await;
            let state_recovering = make_synced_same_tip(&node.chain).await;
            assert_eq!(state_fast.best_work(), Some(node.tip().work()));
            assert_eq!(state_lagging.best_work(), Some(node.tip().work()));
            assert_eq!(state_recovering.best_work(), Some(node.tip().work()));

            let id_fast = crate::peer_manager::PeerId::new(1);
            let id_lagging = crate::peer_manager::PeerId::new(2);
            let id_recovering = crate::peer_manager::PeerId::new(3);
            let mut rx_fast = insert_synthetic_peer(
                &mut node,
                id_fast,
                addr_fast,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(state_fast),
            );
            let mut rx_lagging = insert_synthetic_peer(
                &mut node,
                id_lagging,
                addr_lagging,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(state_lagging),
            );
            let mut rx_recovering = insert_synthetic_peer(
                &mut node,
                id_recovering,
                addr_recovering,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(state_recovering),
            );
            node.next_peer_id = 10;

            let chain_sync_stalls = std::cell::RefCell::new(Vec::new());
            let mut end_reasons = Vec::new();
            let mut on_log = |event: &crate::logging::Event<'_>| {
                match event {
                    crate::logging::Event::Stall { peer, stall }
                        if stall.kind() == crate::net_processing::StallKind::ChainSync =>
                    {
                        chain_sync_stalls.borrow_mut().push(peer.to_owned_addr());
                    }
                    crate::logging::Event::End {
                        destination,
                        reason,
                        ..
                    } => {
                        end_reasons.push((destination.to_string(), reason.to_string()));
                    }
                    _ => {}
                }
                Ok(())
            };

            let drain_outbound = |rx: &mut tokio::sync::mpsc::Receiver<crate::net::OwnerToConn>| {
                let mut pongs = Vec::new();
                let mut getheaders = Vec::new();
                while let Ok(msg) = rx.try_recv() {
                    match msg {
                        crate::net::OwnerToConn::Send(
                            crate::net_processing::PeerOutbound::Ping(nonce),
                        ) => pongs.push(nonce),
                        crate::net::OwnerToConn::Send(
                            crate::net_processing::PeerOutbound::GetHeaders(gh),
                        ) => getheaders.push(gh),
                        _ => {}
                    }
                }
                (pongs, getheaders)
            };

            for id in [id_fast, id_lagging, id_recovering] {
                node.tick_peer(id, &mut on_log).await.unwrap();
            }
            for (id, rx) in [
                (id_fast, &mut rx_fast),
                (id_lagging, &mut rx_lagging),
                (id_recovering, &mut rx_recovering),
            ] {
                let (pongs, _) = drain_outbound(rx);
                for nonce in pongs {
                    let msg = test_message(crate::protocol::PONG, &nonce.to_le_bytes());
                    node.handle_peer_message(id, msg, &mut on_log)
                        .await
                        .unwrap();
                }
            }

            let before_h3 = tokio::time::Instant::now();
            let h3_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[mined[2].header]),
            );
            node.handle_peer_message(id_fast, h3_msg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.tip().height(), 3);
            assert!(
                node.connected.get(&id_lagging).unwrap().meta.wake.is_some(),
                "tip advance must immediately arm chain sync wake on other synced peers"
            );
            assert!(
                node.connected.get(&id_lagging).unwrap().meta.wake.unwrap()
                    <= before_h3 + std::time::Duration::from_mins(5)
            );
            for (idx, blk) in mined.iter().enumerate() {
                let height = idx + 1;
                let owner = [id_fast, id_lagging, id_recovering]
                    .into_iter()
                    .find(|&id| node.downloader.peer_in_flight_heights(id).contains(&height));
                if let Some(owner_id) = owner {
                    let blk_msg = test_message(crate::protocol::BLOCK, &encode_block_payload(blk));
                    node.handle_peer_message(owner_id, blk_msg, &mut on_log)
                        .await
                        .unwrap();
                }
            }
            assert_eq!(node.connected_height(), 3);
            assert_eq!(node.downloader.in_flight_count(), 0);

            let mut lagging_got_getheaders = false;
            let mut recovering_got_getheaders = false;
            for minute in 1..=22 {
                tokio::time::advance(std::time::Duration::from_mins(1)).await;
                node.next_manager_tick =
                    tokio::time::Instant::now() + std::time::Duration::from_hours(1);
                node.handle_timers(&mut on_log).await.unwrap();
                for (id, rx) in [
                    (id_fast, &mut rx_fast),
                    (id_lagging, &mut rx_lagging),
                    (id_recovering, &mut rx_recovering),
                ] {
                    if !node.connected.contains_key(&id) {
                        continue;
                    }
                    let (pongs, getheaders) = drain_outbound(rx);
                    for nonce in pongs {
                        let msg = test_message(crate::protocol::PONG, &nonce.to_le_bytes());
                        node.handle_peer_message(id, msg, &mut on_log)
                            .await
                            .unwrap();
                    }
                    for _ in getheaders {
                        if id == id_lagging {
                            lagging_got_getheaders = true;
                            let empty = test_message(crate::protocol::HEADERS, &[0]);
                            node.handle_peer_message(id, empty, &mut on_log)
                                .await
                                .unwrap();
                        } else if id == id_recovering {
                            recovering_got_getheaders = true;
                            let catchup = test_message(
                                crate::protocol::HEADERS,
                                &encode_headers_payload(&[mined[2].header]),
                            );
                            node.handle_peer_message(id, catchup, &mut on_log)
                                .await
                                .unwrap();
                        }
                    }
                }
                if minute == 5 {
                    assert!(
                        chain_sync_stalls
                            .borrow()
                            .contains(&crate::net::RemoteAddr::from(addr_lagging)),
                        "expected chain sync stall warning at minute 5"
                    );
                }
                if minute == 20 {
                    assert!(lagging_got_getheaders, "expected getheaders at minute 20");
                    assert!(
                        recovering_got_getheaders,
                        "expected recovering peer getheaders at minute 20"
                    );
                    assert!(node.connected.contains_key(&id_lagging));
                }
            }

            assert!(
                chain_sync_stalls
                    .borrow()
                    .contains(&crate::net::RemoteAddr::from(addr_lagging)),
                "{:?}",
                chain_sync_stalls.borrow()
            );
            assert!(lagging_got_getheaders);
            assert!(recovering_got_getheaders);
            assert!(!node.connected.contains_key(&id_lagging));
            assert!(node.connected.contains_key(&id_fast));
            assert!(node.connected.contains_key(&id_recovering));
            assert!(!node.peer_manager.discouraged().contains(addr_lagging.ip()));
            assert!(
                end_reasons.iter().any(|(dest, reason)| {
                    dest == &addr_lagging.to_string()
                        && reason == "peer: best header below our tip after 1200 s and a getheaders"
                }),
                "{end_reasons:?}"
            );
            assert!(
                node.pending_dials.values().any(|pending| {
                    pending.destination
                        == crate::net::Destination::Address(
                            crate::net::PeerAddress::new(addr_replacement).unwrap(),
                        )
                }),
                "evicting lagging peer must dial a replacement outbound peer"
            );

            node.drain_background().await;
        });
    }

    #[test]
    fn node_recover_after_peer_drop_re_recovers_if_drive_dials_evicts_selected_block_peer() {
        runtime().block_on(async {
            tokio::time::pause();
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let mined = mine_regtest_chain(genesis, 1, 2, 299);
            let initial_headers = encode_headers_payload(&[mined[0].header, mined[1].header]);
            let initial_clock = u64::from(mined[1].header.time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut initial_headers.as_slice()).unwrap(),
                    initial_clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Automatic {
                    full_slots: 2,
                    block_relay_slots: 1,
                    manual_peers: Vec::new(),
                    anchors: Vec::new(),
                },
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap();
            let mut addrman = crate::addrman::AddrMan::new(
                [203u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut seed_rng = DetRng(203);
            let addrs: Vec<std::net::SocketAddr> = (40_u8..=45)
                .map(|octet| format!("127.0.0.{octet}:18444").parse().unwrap())
                .collect();
            let init_secs = crate::net::clock();
            for &addr in &addrs {
                addrman.add(addr, 9, init_secs, addr.ip(), 0, init_secs, &mut seed_rng);
            }
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(2030),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );
            follow_paused_time_only(&mut node);

            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let start = tokio::time::Instant::now().into_std();
            let id_victim = crate::peer_manager::PeerId::new(1);
            let id_fresh = crate::peer_manager::PeerId::new(2);
            let id_block_relay = crate::peer_manager::PeerId::new(10);
            let state_victim = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                initial_clock,
                start,
            )
            .await;
            let _rx_victim = insert_synthetic_peer(
                &mut node,
                id_victim,
                addrs[0],
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(state_victim),
            );
            let state_fresh = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                initial_clock,
                start,
            )
            .await;
            let _rx_fresh = insert_synthetic_peer(
                &mut node,
                id_fresh,
                addrs[1],
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(state_fresh),
            );
            let state_br = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                initial_clock,
                start,
            )
            .await;
            let _rx_br = insert_synthetic_peer(
                &mut node,
                id_block_relay,
                addrs[2],
                crate::peer_manager::PeerRole::BlockRelayOnly,
                None,
                super::PeerSync::Synced(state_br),
            );
            node.next_peer_id = 20;

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            tokio::time::advance(std::time::Duration::from_secs(
                crate::peer_manager::STALE_CHECK_INTERVAL_SECS,
            ))
            .await;
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert!(node.peer_manager.is_trying_extra_outbound());
            let (&extra_id, extra_pending) = node.pending_dials.iter().next().unwrap();
            let extra_addr = match extra_pending.destination {
                crate::net::Destination::Address(peer_addr) => peer_addr.socket_addr().unwrap(),
                ref other => panic!("expected address destination, got {other:?}"),
            };
            let pending_task = node.pending_dials.remove(&extra_id).unwrap();
            pending_task.handle.abort();
            let state_extra = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                initial_clock,
                start,
            )
            .await;
            let _rx_extra = insert_synthetic_peer(
                &mut node,
                extra_id,
                extra_addr,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(state_extra),
            );
            assert_eq!(node.peer_manager.slot_counts().full_outbound, 3);

            let now_secs = node.now_secs(tokio::time::Instant::now());
            for id in [id_fresh, extra_id] {
                let mut tmp = Vec::new();
                node.peer_manager.handle(
                    crate::peer_manager::PeerEvent::NewBlock { peer: id, now_secs },
                    &mut node.rng,
                    &mut tmp,
                );
                assert!(tmp.is_empty());
            }
            node.downloader.clear();

            tokio::time::advance(std::time::Duration::from_secs(
                crate::peer_manager::EXTRA_PEER_CHECK_INTERVAL_SECS,
            ))
            .await;

            node.drop_connected_peer(
                id_block_relay,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            node.recover_after_peer_drop(&mut on_log).await.unwrap();

            assert!(!node.connected.contains_key(&id_victim));
            assert_eq!(node.peer_manager.slot_counts().full_outbound, 2);
            assert_eq!(node.downloader.peer_in_flight_count(id_victim), 0);
            assert_eq!(node.downloader.peer_in_flight_count(id_block_relay), 0);

            node.drain_background().await;
        });
    }

    #[test]
    fn multi_peer_parallel_block_download_exceeds_16_and_connects_out_of_order() {
        runtime().block_on(async {
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let mined = mine_regtest_chain(genesis, 1, 48, 701);
            let headers: Vec<_> = mined.iter().map(|block| block.header).collect();
            let payload = encode_headers_payload(&headers);
            let clock = u64::from(headers.last().unwrap().time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut payload.as_slice()).unwrap(),
                    clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let addrs: Vec<std::net::SocketAddr> = (0..3)
                .map(|idx| format!("127.0.0.{}:18444", 120 + idx).parse().unwrap())
                .collect();
            let mode = super::PeerMode::ConnectOnly {
                peers: addrs
                    .iter()
                    .map(|&addr| {
                        super::PeerTarget::Address(crate::net::PeerAddress::new(addr).unwrap())
                    })
                    .collect(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [71u8; 32],
                        crate::chainparams::Network::Regtest,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(71),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let start = std::time::Instant::now();
            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let block_logs = std::cell::RefCell::new(Vec::<usize>::new());
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::Block { block, .. } = event {
                    block_logs.borrow_mut().push(block.height().get());
                }
                Ok(())
            };
            let ids = [
                crate::peer_manager::PeerId::new(1),
                crate::peer_manager::PeerId::new(2),
                crate::peer_manager::PeerId::new(3),
            ];
            let mut rxs = Vec::new();
            for (idx, &id) in ids.iter().enumerate() {
                let state = make_synced_on_handle(
                    &node.chain,
                    work_min,
                    crate::headerssync::Salt::new([1, 2], 0),
                    clock,
                    start,
                )
                .await;
                let rx = insert_synthetic_peer(
                    &mut node,
                    id,
                    addrs[idx],
                    crate::peer_manager::PeerRole::Manual,
                    Some(idx),
                    super::PeerSync::Synced(state),
                );
                rxs.push(rx);
            }
            for &id in &ids {
                node.tick_peer(id, &mut on_log).await.unwrap();
            }

            assert_eq!(node.downloader.in_flight_count(), 48);
            for (idx, &id) in ids.iter().enumerate() {
                let expected: Vec<usize> = ((idx * 16 + 1)..=((idx + 1) * 16)).collect();
                assert_eq!(node.downloader.peer_in_flight_heights(id), expected);
                let snap = format!("{:?}", rpc_peers.borrow().get(&id).unwrap());
                assert!(snap.contains(&format!("in_flight: {expected:?}")), "{snap}");
            }
            assert_eq!(
                node.aggregate_progress(std::time::Instant::now())
                    .blocks_in_flight(),
                48
            );

            for (idx, block) in mined.iter().enumerate().take(48).skip(16) {
                let owner = if idx < 32 { ids[1] } else { ids[2] };
                let msg = test_message(crate::protocol::BLOCK, &encode_block_payload(block));
                node.handle_peer_message(owner, msg, &mut on_log)
                    .await
                    .unwrap();
            }
            assert_eq!(node.connected_height(), 0);
            assert_eq!(node.downloader.buffered_count(), 32);
            assert_eq!(node.downloader.in_flight_count(), 16);

            for block in &mined[..16] {
                let msg = test_message(crate::protocol::BLOCK, &encode_block_payload(block));
                node.handle_peer_message(ids[0], msg, &mut on_log)
                    .await
                    .unwrap();
            }
            assert_eq!(node.connected_height(), 48);
            assert_eq!(node.downloader.in_flight_count(), 0);
            assert_eq!(node.downloader.buffered_count(), 0);
            assert_eq!(node.downloader.buffered_bytes(), 0);
            assert!(!block_logs.borrow().is_empty());
            for (idx, &id) in ids.iter().enumerate() {
                let expected_synced = (idx + 1) * 16;
                let snap = format!("{:?}", rpc_peers.borrow().get(&id).unwrap());
                assert!(
                    snap.contains(&format!("synced_blocks: Some({expected_synced})")),
                    "{snap}"
                );
            }

            drop(rxs);
            node.drain_background().await;
        });
    }

    #[test]
    fn node_block_stall_timeout_disconnects_doubles_and_reassigns_preserving_buffer() {
        runtime().block_on(async {
            tokio::time::pause();
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let total = crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW + 16;
            let mined = mine_regtest_chain(genesis, 1, total, 702);
            let headers: Vec<_> = mined.iter().map(|block| block.header).collect();
            let payload = encode_headers_payload(&headers);
            let clock = u64::from(headers.last().unwrap().time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut payload.as_slice()).unwrap(),
                    clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let addr_s1: std::net::SocketAddr = "127.0.0.130:18444".parse().unwrap();
            let addr_fast: std::net::SocketAddr = "127.0.0.131:18444".parse().unwrap();
            let addr_s2: std::net::SocketAddr = "127.0.0.132:18444".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: [addr_s1, addr_fast, addr_s2]
                    .iter()
                    .map(|&addr| {
                        super::PeerTarget::Address(crate::net::PeerAddress::new(addr).unwrap())
                    })
                    .collect(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [72u8; 32],
                        crate::chainparams::Network::Regtest,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(72),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let start = tokio::time::Instant::now().into_std();
            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let end_reasons = std::cell::RefCell::new(Vec::<(String, String)>::new());
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::End {
                    destination,
                    reason,
                    ..
                } = event
                {
                    end_reasons
                        .borrow_mut()
                        .push((destination.to_string(), reason.to_string()));
                }
                Ok(())
            };

            let id_s1 = crate::peer_manager::PeerId::new(1);
            let id_fast = crate::peer_manager::PeerId::new(2);
            let id_s2 = crate::peer_manager::PeerId::new(3);
            let s1 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([3, 4], 0),
                clock,
                start,
            )
            .await;
            let s_fast = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([3, 4], 0),
                clock,
                start,
            )
            .await;
            let mut _rx_s1 = insert_synthetic_peer(
                &mut node,
                id_s1,
                addr_s1,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Synced(s1),
            );
            let mut rx_fast = insert_synthetic_peer(
                &mut node,
                id_fast,
                addr_fast,
                crate::peer_manager::PeerRole::Manual,
                Some(1),
                super::PeerSync::Synced(s_fast),
            );

            node.tick_peer(id_s1, &mut on_log).await.unwrap();
            node.tick_peer(id_fast, &mut on_log).await.unwrap();
            assert_eq!(
                node.downloader.peer_in_flight_heights(id_s1),
                (1..=16).collect::<Vec<_>>()
            );

            loop {
                while rx_fast.try_recv().is_ok() {}
                let heights = node.downloader.peer_in_flight_heights(id_fast);
                if heights.is_empty() {
                    break;
                }
                for height in heights {
                    let msg = test_message(
                        crate::protocol::BLOCK,
                        &encode_block_payload(&mined[height - 1]),
                    );
                    node.handle_peer_message(id_fast, msg, &mut on_log)
                        .await
                        .unwrap();
                }
            }
            assert_eq!(
                node.downloader.buffered_count(),
                crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW - 16
            );
            assert_eq!(node.downloader.active_stalling_peer(), Some(id_s1));

            let now = tokio::time::Instant::now();
            node.next_manager_tick = now + std::time::Duration::from_hours(1);
            assert!(node.next_wake() <= now + std::time::Duration::from_secs(2));

            tokio::time::advance(std::time::Duration::from_millis(1_999)).await;
            node.handle_timers(&mut on_log).await.unwrap();
            assert!(node.connected.contains_key(&id_s1));

            let s2 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([3, 4], 0),
                clock,
                start,
            )
            .await;
            let mut _rx_s2 = insert_synthetic_peer(
                &mut node,
                id_s2,
                addr_s2,
                crate::peer_manager::PeerRole::Manual,
                Some(2),
                super::PeerSync::Synced(s2),
            );
            node.tick_peer(id_s2, &mut on_log).await.unwrap();

            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            node.handle_timers(&mut on_log).await.unwrap();
            assert!(!node.connected.contains_key(&id_s1));
            assert!(!node.peer_manager.discouraged().contains(addr_s1.ip()));
            assert!(
                end_reasons.borrow().iter().any(|(dest, reason)| {
                    dest == &addr_s1.to_string() && reason == "peer: stalled block download for 2 s"
                }),
                "{:?}",
                end_reasons.borrow()
            );
            assert_eq!(
                node.downloader.buffered_count(),
                crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW - 16
            );
            assert_eq!(
                node.downloader.stalling_timeout(),
                std::time::Duration::from_secs(4)
            );

            let reassigned_holder = node
                .downloader
                .active_stalling_peer()
                .expect("new staller holds oldest block");
            assert_ne!(reassigned_holder, id_s1);
            assert_eq!(
                node.downloader.peer_in_flight_heights(reassigned_holder),
                (1..=16).collect::<Vec<_>>()
            );

            tokio::time::advance(std::time::Duration::from_millis(3_999)).await;
            node.handle_timers(&mut on_log).await.unwrap();
            assert!(node.connected.contains_key(&reassigned_holder));

            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            node.handle_timers(&mut on_log).await.unwrap();
            assert!(!node.connected.contains_key(&reassigned_holder));
            let scraped = metrics.render_for_test();
            assert!(scraped.contains("elo_peer_disconnects_total{cause=\"block_stall\"} 2\n"));
            assert!(scraped.contains("elo_peer_block_stall_disconnects_total 2\n"));
            assert_eq!(
                node.downloader.stalling_timeout(),
                std::time::Duration::from_secs(8)
            );

            let survivor = if reassigned_holder == id_fast {
                id_s2
            } else {
                id_fast
            };
            assert_eq!(
                node.downloader.peer_in_flight_heights(survivor),
                (1..=16).collect::<Vec<_>>()
            );
            for height in 1..=16 {
                let msg = test_message(
                    crate::protocol::BLOCK,
                    &encode_block_payload(&mined[height - 1]),
                );
                node.handle_peer_message(survivor, msg, &mut on_log)
                    .await
                    .unwrap();
            }
            assert_eq!(
                node.connected_height(),
                crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW
            );
            assert_eq!(node.downloader.buffered_count(), 0);
            assert_eq!(
                node.downloader.peer_in_flight_heights(survivor),
                ((crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW + 1)..=total).collect::<Vec<_>>()
            );
            for height in (crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW + 1)..=total {
                let msg = test_message(
                    crate::protocol::BLOCK,
                    &encode_block_payload(&mined[height - 1]),
                );
                node.handle_peer_message(survivor, msg, &mut on_log)
                    .await
                    .unwrap();
            }
            assert_eq!(node.connected_height(), total);
            assert_eq!(node.downloader.in_flight_count(), 0);
            assert_eq!(
                node.downloader.stalling_timeout(),
                crate::block_download::BLOCK_STALLING_TIMEOUT_DEFAULT
            );

            node.drain_background().await;
        });
    }

    #[test]
    fn node_logs_v2_fallback_and_version_transport_and_updates_metrics() {
        runtime().block_on(async {
            let addr1: std::net::SocketAddr = "127.0.0.71:18451".parse().unwrap();
            let addr2: std::net::SocketAddr = "127.0.0.72:18452".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr1).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr2).unwrap()),
                ],
            };
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let config = mode.build_policy(Vec::new()).unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(
                config,
                crate::addrman::AddrMan::new(
                    [7u8; 32],
                    crate::chainparams::Network::Regtest,
                    LoopbackOctetGroup::distinct(),
                ),
            );
            let mut node = new_test_node(
                &chain,
                peer_manager,
                DetRng(7),
                &mode,
                crate::net::Transport::V2FallbackV1,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );

            let logs: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
            let mut on_log = |event: &crate::logging::Event<'_>| {
                let mut buf = Vec::new();
                event.write(&mut buf)?;
                logs.borrow_mut().push(String::from_utf8(buf).unwrap());
                Ok(())
            };

            let id1 = crate::peer_manager::PeerId::new(1);
            let dest1 =
                crate::net::Destination::Address(crate::net::PeerAddress::new(addr1).unwrap());
            let (tx1, _rx1) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            node.manual_targets[0].activity = super::ManualTargetActivity::Active(id1);
            node.pending_dials.insert(
                id1,
                super::PendingDialTask {
                    destination: dest1.clone(),
                    manual_index: Some(0),
                    tx: tx1,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::V2Fallback {
                    address: addr1.into(),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(metrics.text().contains("elo_peer_v2_fallbacks_total 1\n"));
            node.handle_conn_event(
                crate::net::ConnToOwner::Connected {
                    peer_id: id1,
                    destination: dest1,
                    address: addr1.into(),
                    role: crate::peer_manager::PeerRole::Manual,
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    version: fake_version(),
                    addr_format: crate::addr_relay::AddrFormat::V1,
                    session_id: None,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    traffic: crate::net::ConnTraffic::default(),
                },
                &mut on_log,
            )
            .await
            .unwrap();

            assert!(
                logs.borrow()
                    .iter()
                    .any(|line| line == "level=warn event=v2_fallback peer=127.0.0.71:18451\n"),
                "{:?}",
                logs.borrow()
            );
            assert!(
                logs.borrow().iter().any(|line| {
                    line.contains("event=version peer=127.0.0.71:18451")
                        && line.contains("transport=v1")
                        && !line.contains("session_id=")
                }),
                "{:?}",
                logs.borrow()
            );
            let m1 = metrics.text();
            assert!(
                m1.contains(
                    "elo_peer_transport{version=\"none\"} 0\n\
                     elo_peer_transport{version=\"v1\"} 1\n\
                     elo_peer_transport{version=\"v2\"} 0\n"
                ),
                "{m1}"
            );
            assert!(m1.contains("elo_peer_v2_fallbacks_total 1\n"), "{m1}");

            logs.borrow_mut().clear();
            let sid = [0xab_u8; crate::bip324::SESSION_ID_LEN];
            let id2 = crate::peer_manager::PeerId::new(2);
            let dest2 =
                crate::net::Destination::Address(crate::net::PeerAddress::new(addr2).unwrap());
            let (tx2, _rx2) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            node.manual_targets[1].activity = super::ManualTargetActivity::Active(id2);
            node.pending_dials.insert(
                id2,
                super::PendingDialTask {
                    destination: dest2.clone(),
                    manual_index: Some(1),
                    tx: tx2,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::Connected {
                    peer_id: id2,
                    destination: dest2,
                    address: addr2.into(),
                    role: crate::peer_manager::PeerRole::Manual,
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    version: fake_version(),
                    addr_format: crate::addr_relay::AddrFormat::V1,
                    session_id: Some(sid),
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    traffic: crate::net::ConnTraffic::default(),
                },
                &mut on_log,
            )
            .await
            .unwrap();

            assert!(
                !logs
                    .borrow()
                    .iter()
                    .any(|line| line.contains("event=v2_fallback")),
                "{:?}",
                logs.borrow()
            );
            let expected_sid = "ab".repeat(crate::bip324::SESSION_ID_LEN);
            assert!(
                logs.borrow().iter().any(|line| {
                    line.contains("event=version peer=127.0.0.72:18452")
                        && line.contains("transport=v2")
                        && line.contains(&format!("session_id={expected_sid}"))
                }),
                "{:?}",
                logs.borrow()
            );
            let m2 = metrics.text();
            assert!(
                m2.contains(
                    "elo_peer_transport{version=\"none\"} 0\n\
                     elo_peer_transport{version=\"v1\"} 0\n\
                     elo_peer_transport{version=\"v2\"} 1\n"
                ),
                "{m2}"
            );
            assert!(m2.contains("elo_peer_v2_fallbacks_total 1\n"), "{m2}");

            node.drop_connected_peer(
                id2,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            assert!(
                metrics
                    .text()
                    .contains("elo_peer_transport{version=\"v1\"} 1\n")
            );
            node.drop_connected_peer(
                id1,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            let m3 = metrics.text();
            assert!(
                m3.contains(
                    "elo_peer_transport{version=\"none\"} 1\n\
                     elo_peer_transport{version=\"v1\"} 0\n\
                     elo_peer_transport{version=\"v2\"} 0\n"
                ),
                "{m3}"
            );

            node.drain_background().await;
        });
    }

    #[test]
    fn node_invalid_buffered_block_discourages_culprit_and_preserves_honest_peer() {
        runtime().block_on(async {
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let mut mined = mine_regtest_chain(genesis, 1, 17, 703);

            let prev = mined[16].header;
            let height_nz = std::num::NonZeroUsize::new(18).unwrap();
            let mut script_sig = crate::block::encode_bip34_height(height_nz)
                .as_slice()
                .to_vec();
            script_sig.extend_from_slice(&703_u32.to_le_bytes());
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
            let bad_spend = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x55; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let mut pair = [0u8; 64];
            pair[..32].copy_from_slice(coinbase.txid().as_ref());
            pair[32..].copy_from_slice(bad_spend.txid().as_ref());
            let bad_merkle = bitcoin_hashes::sha256d::Hash::hash(&pair).to_byte_array();
            let bad_header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: bad_merkle,
                time: prev.time + 1,
                ..genesis
            });
            mined.push(crate::block::Block {
                header: bad_header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: vec![bad_spend],
                }),
            });

            let headers: Vec<_> = mined.iter().map(|block| block.header).collect();
            let payload = encode_headers_payload(&headers);
            let clock = u64::from(headers.last().unwrap().time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut payload.as_slice()).unwrap(),
                    clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let addr_honest: std::net::SocketAddr = "127.0.0.140:18444".parse().unwrap();
            let addr_evil: std::net::SocketAddr = "127.0.0.141:18444".parse().unwrap();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [73u8; 32],
                        crate::chainparams::Network::Regtest,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(73),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let start = std::time::Instant::now();
            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let id_honest = crate::peer_manager::PeerId::new(1);
            let id_evil = crate::peer_manager::PeerId::new(2);
            let s_honest = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([5, 6], 0),
                clock,
                start,
            )
            .await;
            let s_evil = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([5, 6], 0),
                clock,
                start,
            )
            .await;
            let mut _rx_honest = insert_synthetic_peer(
                &mut node,
                id_honest,
                addr_honest,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s_honest),
            );
            let mut _rx_evil = insert_synthetic_peer(
                &mut node,
                id_evil,
                addr_evil,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s_evil),
            );
            node.tick_peer(id_honest, &mut on_log).await.unwrap();
            node.tick_peer(id_evil, &mut on_log).await.unwrap();
            assert_eq!(
                node.downloader.peer_in_flight_heights(id_honest),
                (1..=16).collect::<Vec<_>>()
            );
            assert_eq!(
                node.downloader.peer_in_flight_heights(id_evil),
                vec![17, 18]
            );

            for height in [17, 18] {
                let msg = test_message(
                    crate::protocol::BLOCK,
                    &encode_block_payload(&mined[height - 1]),
                );
                node.handle_peer_message(id_evil, msg, &mut on_log)
                    .await
                    .unwrap();
            }
            assert_eq!(node.downloader.buffered_count(), 2);

            for height in 1..=16 {
                let msg = test_message(
                    crate::protocol::BLOCK,
                    &encode_block_payload(&mined[height - 1]),
                );
                node.handle_peer_message(id_honest, msg, &mut on_log)
                    .await
                    .unwrap();
            }

            assert_eq!(node.connected_height(), 17);
            assert!(node.connected.contains_key(&id_honest));
            assert!(!node.connected.contains_key(&id_evil));
            assert!(!node.peer_manager.discouraged().contains(addr_honest.ip()));
            assert!(node.peer_manager.discouraged().contains(addr_evil.ip()));

            node.drain_background().await;
        });
    }

    #[test]
    fn node_self_culprit_schedule_drop_failover_and_live_reorg_clear_old_fork() {
        runtime().block_on(async {
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let make_bad_block = |prev: crate::block::BlockHeader, height: usize, tag: u32| {
                let height_nz = std::num::NonZeroUsize::new(height).unwrap();
                let mut script_sig = crate::block::encode_bip34_height(height_nz)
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
                let bad_spend = crate::transaction::Transaction::new(
                    1,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x44; 32]),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![crate::transaction::TxOut {
                        value: 1_000,
                        script_pubkey: vec![0x51],
                    }],
                    0,
                )
                .unwrap();
                let mut pair = [0u8; 64];
                pair[..32].copy_from_slice(coinbase.txid().as_ref());
                pair[32..].copy_from_slice(bad_spend.txid().as_ref());
                let bad_merkle = bitcoin_hashes::sha256d::Hash::hash(&pair).to_byte_array();
                let bad_header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    merkle_root: bad_merkle,
                    time: prev.time + 1,
                    ..genesis
                });
                crate::block::Block {
                    header: bad_header,
                    transactions: Some(crate::block::Transactions {
                        first: coinbase,
                        rest: vec![bad_spend],
                    }),
                }
            };

            let b1 = mine_regtest_block(1, genesis, 801);
            let b2_bad = make_bad_block(b1.header, 2, 801);
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let payload = encode_headers_payload(&[b1.header, b2_bad.header]);
            let clock = u64::from(b2_bad.header.time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut payload.as_slice()).unwrap(),
                    clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_peers_stale = super::RpcStaleTip::default();
            let addr1: std::net::SocketAddr = "127.0.0.150:18444".parse().unwrap();
            let addr2: std::net::SocketAddr = "127.0.0.151:18444".parse().unwrap();
            let addr3: std::net::SocketAddr = "127.0.0.152:18444".parse().unwrap();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [74u8; 32],
                        crate::chainparams::Network::Regtest,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(74),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_peers_stale,
                None,
            );

            let start = std::time::Instant::now();
            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let id1 = crate::peer_manager::PeerId::new(1);
            let id2 = crate::peer_manager::PeerId::new(2);
            let id3 = crate::peer_manager::PeerId::new(3);
            let s1 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                clock,
                start,
            )
            .await;
            let s2 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                clock,
                start,
            )
            .await;
            let rx1 = insert_synthetic_peer(
                &mut node,
                id1,
                addr1,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s1),
            );
            let _rx2 = insert_synthetic_peer(
                &mut node,
                id2,
                addr2,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s2),
            );
            assert!(
                node.tick_peer_once(id1, &mut on_log).await.unwrap()
                    == super::PeerTickOutcome::Active
            );
            assert!(
                node.tick_peer_once(id2, &mut on_log).await.unwrap()
                    == super::PeerTickOutcome::Active
            );
            drop(rx1);
            assert!(
                node.schedule_block_downloads(Some(id1), &mut on_log)
                    .await
                    .unwrap()
            );
            assert!(!node.connected.contains_key(&id1));
            assert_eq!(node.downloader.peer_in_flight_heights(id2), vec![1, 2]);

            let msg_b2 = test_message(crate::protocol::BLOCK, &encode_block_payload(&b2_bad));
            node.handle_peer_message(id2, msg_b2, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.downloader.buffered_count(), 1);
            let msg_b1 = test_message(crate::protocol::BLOCK, &encode_block_payload(&b1));
            node.handle_peer_message(id2, msg_b1, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_height(), 1);
            assert!(!node.connected.contains_key(&id2));
            assert!(node.peer_manager.discouraged().contains(addr2.ip()));

            let s3 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                clock,
                start,
            )
            .await;
            let _rx3 = insert_synthetic_peer(
                &mut node,
                id3,
                addr3,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s3),
            );
            node.tick_peer(id3, &mut on_log).await.unwrap();
            assert_eq!(node.downloader.peer_in_flight_heights(id3), vec![2]);

            let fork_blocks = mine_regtest_chain(b1.header, 2, 2, 999);
            let fork_hdrs = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[fork_blocks[0].header, fork_blocks[1].header]),
            );
            node.handle_peer_message(id3, fork_hdrs, &mut on_log)
                .await
                .unwrap();
            let empty_after_fork = test_message(crate::protocol::HEADERS, &[0]);
            node.handle_peer_message(id3, empty_after_fork, &mut on_log)
                .await
                .unwrap();
            let fork_hdrs_answer = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[fork_blocks[0].header, fork_blocks[1].header]),
            );
            let id4 = crate::peer_manager::PeerId::new(4);
            let addr4: std::net::SocketAddr = "127.0.0.153:18444".parse().unwrap();
            let s4 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                clock,
                start,
            )
            .await;
            let _rx4 = insert_synthetic_peer(
                &mut node,
                id4,
                addr4,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s4),
            );
            node.tick_peer(id4, &mut on_log).await.unwrap();
            node.handle_peer_message(id4, fork_hdrs_answer, &mut on_log)
                .await
                .unwrap();
            let fork_hdrs_reorg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[fork_blocks[0].header, fork_blocks[1].header]),
            );
            node.handle_peer_message(id4, fork_hdrs_reorg, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.tip().height(), 3);
            assert_eq!(
                node.chain
                    .block_position(std::num::NonZeroUsize::new(2).unwrap())
                    .await
                    .unwrap()
                    .unwrap()
                    .hash(),
                fork_blocks[0].header.hash()
            );
            assert!(
                node.downloader
                    .match_block_local(id3, b2_bad.header, node.synced_connected_height)
                    .is_none()
            );

            node.drain_background().await;
        });
    }

    #[test]
    fn a_chain_handle_serves_one_node_at_a_time() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let open = || {
                super::Node::new_with_handle(
                    chain.handle.clone(),
                    crate::peer_manager::PeerManager::new(
                        mode.build_policy(Vec::new()).unwrap(),
                        crate::addrman::AddrMan::new(
                            [56; 32],
                            network,
                            LoopbackOctetGroup::distinct(),
                        ),
                    ),
                    DetRng(560),
                    &mode,
                    crate::net::Transport::V1Only,
                    crate::net::ProxyConfig::default(),
                    &metrics,
                    &rpc_peers,
                    &rpc_stale_tip,
                    None,
                )
            };
            let first = open().unwrap();
            assert!(open().is_err());
            drop(first);
            assert!(open().is_ok());
        });
    }

    #[test]
    fn decode_panic_is_fatal_and_a_drained_connect_reports_its_storage_error() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = super::Node::new_with_handle(
                chain.handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new([57; 32], network, LoopbackOctetGroup::distinct()),
                ),
                DetRng(570),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let stop = node
                .handle_decode_outcome(
                    Err(crate::block_decode_pool::DecodePanicked),
                    &mut |_: &crate::logging::Event<'_>| Ok(()),
                )
                .await
                .unwrap_err();
            assert!(matches!(
                stop,
                super::RunStop::Fatal(message) if message == "block decode worker panicked"
            ));

            let (reply, in_flight) = tokio::sync::oneshot::channel();
            let sent = reply.send(crate::chain_owner::NodeConnectBlocksOutcome::Storage {
                error: crate::storage::StorageError::from_io(
                    crate::storage::FileId::Superblock,
                    crate::storage::Operation::Write,
                    &std::io::Error::other("io"),
                ),
                connected_height: 0,
            });
            assert!(sent.is_ok());
            node.in_flight_connect = Some(in_flight);
            assert!(matches!(
                node.shutdown(None).await,
                Err(super::ShutdownError::Storage(_))
            ));
            assert!(node.in_flight_connect.is_none());
            node.shutdown(None).await.unwrap();
        });
    }

    #[test]
    fn handle_submission_rejects_stale_branch_without_committing_and_accepts_valid_branch() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let (submitter, mut submissions) = crate::submission::channel();
            let mut node = super::Node::new_with_handle(
                chain.handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new([58; 32], network, LoopbackOctetGroup::distinct()),
                ),
                DetRng(580),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let clock = crate::net::clock();
            let base0 = chain.handle.mining_base(clock).await.unwrap();
            let mut tries = 10_000;
            let peer_block = crate::mining::Template::new(base0, vec![0x51], Vec::new())
                .mine(crate::transaction::Amount::ZERO, &mut tries)
                .unwrap();
            let peer_payload = crate::submission::SubmissionPayload::Block(
                crate::mining::encode_block(&peer_block),
            );
            let mut stale_base = base0;
            let mut stale_branch = Vec::with_capacity(3);
            for _ in 0..3 {
                let mut tries = 10_000;
                let block = crate::mining::Template::new(stale_base, vec![0x52], Vec::new())
                    .mine(crate::transaction::Amount::ZERO, &mut tries)
                    .unwrap();
                stale_base = stale_base.advance_regtest(&block.header, clock);
                stale_branch.push(crate::mining::encode_block(&block));
            }

            let submit_peer = {
                let submitter = submitter.clone();
                tokio::spawn(async move { submitter.submit(peer_payload).await })
            };
            let submission = std::future::poll_fn(|context| submissions.poll_next(context))
                .await
                .unwrap();
            node.handle_submission(submission, &mut |_: &crate::logging::Event<'_>| Ok(()))
                .await
                .unwrap();
            assert_eq!(submit_peer.await.unwrap(), Some(Ok(())));
            assert_eq!(node.connected_height(), 1);
            let tip_after_peer = chain.handle.snapshot().best_block_hash();

            let stale_payload = crate::submission::SubmissionPayload::Branch(
                crate::submission::RawBranch::new(stale_branch).unwrap(),
            );
            let submit_stale = {
                let submitter = submitter.clone();
                tokio::spawn(async move { submitter.submit(stale_payload).await })
            };
            let submission = std::future::poll_fn(|context| submissions.poll_next(context))
                .await
                .unwrap();
            node.handle_submission(submission, &mut |_: &crate::logging::Event<'_>| Ok(()))
                .await
                .unwrap();
            assert_eq!(
                submit_stale.await.unwrap(),
                Some(Err(crate::submission::Reject::Inconclusive))
            );
            assert_eq!(node.connected_height(), 1);
            assert_eq!(chain.handle.snapshot().best_block_hash(), tip_after_peer);

            let mut fresh_base = chain.handle.mining_base(clock).await.unwrap();
            let mut fresh_branch = Vec::with_capacity(3);
            let mut expected_tip = tip_after_peer;
            for _ in 0..3 {
                let mut tries = 10_000;
                let block = crate::mining::Template::new(fresh_base, vec![0x51], Vec::new())
                    .mine(crate::transaction::Amount::ZERO, &mut tries)
                    .unwrap();
                expected_tip = block.header.hash();
                fresh_base = fresh_base.advance_regtest(&block.header, clock);
                fresh_branch.push(crate::mining::encode_block(&block));
            }

            let fresh_payload = crate::submission::SubmissionPayload::Branch(
                crate::submission::RawBranch::new(fresh_branch).unwrap(),
            );
            let submit_fresh = tokio::spawn(async move { submitter.submit(fresh_payload).await });
            let submission = std::future::poll_fn(|context| submissions.poll_next(context))
                .await
                .unwrap();
            node.handle_submission(submission, &mut |_: &crate::logging::Event<'_>| Ok(()))
                .await
                .unwrap();
            assert_eq!(submit_fresh.await.unwrap(), Some(Ok(())));
            assert_eq!(node.connected_height(), 4);
            assert_eq!(chain.handle.snapshot().tip().height(), 4);
            assert_eq!(chain.handle.snapshot().best_block_hash(), expected_tip);
            node.shutdown(None).await.unwrap();
        });
    }

    fn reorg_line(
        peer: Option<std::net::SocketAddr>,
        fork_height: usize,
        [old_height, new_height]: [usize; 2],
        disconnected: usize,
        [old, new]: [&crate::block::Block; 2],
    ) -> String {
        let peer = peer.map_or(String::new(), |peer| format!("peer={peer} "));
        format!(
            "level=warn event=reorg {peer}fork_height={fork_height} old_height={old_height} \
             new_height={new_height} disconnected={disconnected} old_hash={} new_hash={}\n",
            crate::chain::hash_display(old.header.hash()),
            crate::chain::hash_display(new.header.hash()),
        )
    }

    fn push_reorg_line(lines: &mut Vec<String>, event: &crate::logging::Event<'_>) {
        if matches!(event, crate::logging::Event::Reorg { .. }) {
            let mut line = Vec::new();
            event.write(&mut line).unwrap();
            lines.push(String::from_utf8(line).unwrap());
        }
    }

    fn assert_reorg_counters(
        metrics: &crate::metrics::Metrics,
        headers: usize,
        blocks: usize,
        disconnected: usize,
    ) {
        let text = metrics.render_for_test();
        for line in [
            format!("elo_chain_reorgs_total{{kind=\"headers\"}} {headers}\n"),
            format!("elo_chain_reorgs_total{{kind=\"blocks\"}} {blocks}\n"),
            format!("elo_blocks_disconnected_total {disconnected}\n"),
        ] {
            assert!(text.contains(&line), "{line}: {text}");
        }
    }

    #[test]
    fn a_reorg_from_a_peer_logs_one_line_and_counts_by_the_blocks_it_disconnects() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let branch_a = mine_regtest_chain(network.genesis(), 1, 4, 701);
            let branch_b = mine_regtest_chain(branch_a[2].header, 4, 2, 702);
            let branch_c = mine_regtest_chain(branch_a[0].header, 2, 5, 703);
            let clock = u64::from(branch_c[4].header.time);

            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let headers_a: Vec<_> = branch_a.iter().map(|block| block.header).collect();
            chain
                .handle
                .extend_headers(crate::fixtures::headers_batch(&headers_a), clock)
                .await
                .unwrap()
                .unwrap();
            chain.handle.connect_range(1, &branch_a[..3]).await;
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new([70; 32], network, LoopbackOctetGroup::distinct()),
                ),
                DetRng(700),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let id = crate::peer_manager::PeerId::new(1);
            let addr: std::net::SocketAddr = "127.0.0.170:18444".parse().unwrap();
            let synced = make_synced_on_handle(
                &node.chain,
                crate::pow::chain_work_min(network),
                crate::headerssync::Salt::new([7, 0], 0),
                clock,
                std::time::Instant::now(),
            )
            .await;
            let _rx = insert_synthetic_peer(
                &mut node,
                id,
                addr,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced),
            );

            let mut lines = Vec::new();
            let mut on_log = |event: &crate::logging::Event<'_>| {
                push_reorg_line(&mut lines, event);
                Ok(())
            };
            let headers = |blocks: &[crate::block::Block]| {
                let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
                test_message(crate::protocol::HEADERS, &encode_headers_payload(&headers))
            };
            for _announcement_then_answer in 0..2 {
                assert_reorg_counters(&metrics, 0, 0, 0);
                node.handle_peer_message(id, headers(&branch_b), &mut on_log)
                    .await
                    .unwrap();
            }
            assert_eq!((node.tip().height(), node.connected_height()), (5, 3));
            for _announcement_then_answer in 0..2 {
                assert_reorg_counters(&metrics, 1, 0, 0);
                node.handle_peer_message(id, headers(&branch_c), &mut on_log)
                    .await
                    .unwrap();
            }
            assert_eq!((node.tip().height(), node.connected_height()), (6, 1));
            assert_reorg_counters(&metrics, 1, 1, 2);
            assert_eq!(
                lines,
                [
                    reorg_line(Some(addr), 3, [4, 5], 0, [&branch_a[3], &branch_b[1]]),
                    reorg_line(Some(addr), 1, [5, 6], 2, [&branch_b[1], &branch_c[4]]),
                ]
            );
            node.shutdown(None).await.unwrap();
        });
    }

    #[test]
    fn a_reorg_line_that_fails_to_write_stops_the_node_and_aborts_the_peer_task() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let branch_a = mine_regtest_chain(network.genesis(), 1, 1, 721);
            let branch_b = mine_regtest_chain(network.genesis(), 1, 2, 722);
            let clock = u64::from(branch_b[1].header.time);

            let chain = crate::chain_owner::test_support::TestChain::new(network);
            chain
                .handle
                .extend_headers(crate::fixtures::headers_batch(&[branch_a[0].header]), clock)
                .await
                .unwrap()
                .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new([72; 32], network, LoopbackOctetGroup::distinct()),
                ),
                DetRng(720),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let id = crate::peer_manager::PeerId::new(1);
            let synced = make_synced_on_handle(
                &node.chain,
                crate::pow::chain_work_min(network),
                crate::headerssync::Salt::new([7, 0], 0),
                clock,
                std::time::Instant::now(),
            )
            .await;
            let _rx = insert_synthetic_peer(
                &mut node,
                id,
                "127.0.0.172:18444".parse().unwrap(),
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced),
            );
            let (task_guard, task_end) = tokio::sync::oneshot::channel::<()>();
            let meta = &mut node.connected.get_mut(&id).unwrap().meta;
            meta.handle.abort();
            meta.handle = tokio::spawn(async move {
                let _guard = task_guard;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;

            let mut on_log = |event: &crate::logging::Event<'_>| match event {
                crate::logging::Event::Reorg { .. } => {
                    Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
                }
                _ => Ok(()),
            };
            let payload = encode_headers_payload(&[branch_b[0].header, branch_b[1].header]);
            let headers = || test_message(crate::protocol::HEADERS, &payload);
            node.handle_peer_message(id, headers(), &mut on_log)
                .await
                .unwrap();
            assert_reorg_counters(&metrics, 0, 0, 0);
            let stop = node
                .handle_peer_message(id, headers(), &mut on_log)
                .await
                .unwrap_err();
            assert!(matches!(stop, super::RunStop::Stdout(_)));
            assert_reorg_counters(&metrics, 1, 0, 0);
            assert!(task_end.await.is_err());
        });
    }

    #[test]
    fn a_reorg_from_a_submitted_block_logs_one_line_with_no_peer_and_counts_its_blocks() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let branch_a = mine_regtest_chain(network.genesis(), 1, 3, 711);
            let branch_b = mine_regtest_chain(branch_a[0].header, 2, 3, 712);

            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new([71; 32], network, LoopbackOctetGroup::distinct()),
                ),
                DetRng(710),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );

            let (submitter, mut submissions) = crate::submission::channel();
            let mut lines = Vec::new();
            let mut on_log = |event: &crate::logging::Event<'_>| {
                push_reorg_line(&mut lines, event);
                Ok(())
            };
            let kept = Some(Err(crate::submission::Reject::Inconclusive));
            for (block, expected) in branch_a.iter().chain(&branch_b).zip([
                Some(Ok(())),
                Some(Ok(())),
                Some(Ok(())),
                kept,
                kept,
                Some(Ok(())),
            ]) {
                assert_reorg_counters(&metrics, 0, 0, 0);
                let payload =
                    crate::submission::SubmissionPayload::Block(crate::mining::encode_block(block));
                let submitter = submitter.clone();
                let reply = tokio::spawn(async move { submitter.submit(payload).await });
                let submission = std::future::poll_fn(|context| submissions.poll_next(context))
                    .await
                    .unwrap();
                node.handle_submission(submission, &mut on_log)
                    .await
                    .unwrap();
                assert_eq!(reply.await.unwrap(), expected);
            }
            assert_eq!((node.tip().height(), node.connected_height()), (4, 4));
            assert_reorg_counters(&metrics, 0, 1, 2);
            assert_eq!(
                lines,
                [reorg_line(None, 1, [3, 4], 2, [&branch_a[2], &branch_b[2]])]
            );
            node.shutdown(None).await.unwrap();
        });
    }

    #[test]
    fn run_errors_count_each_disconnect_once_and_separate_block_timeouts_from_protocol_errors() {
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
        for error in [
            crate::net::RunError::Closed,
            crate::net::RunError::NetProcessing(crate::net_processing::PeerError::BlockTimeout),
            crate::net::RunError::NetProcessing(crate::net_processing::PeerError::PingTimeout),
            crate::net::RunError::NetProcessing(
                crate::net_processing::PeerError::UnconnectedHeaders,
            ),
        ] {
            super::PeerEnd::Run(error).record_metrics(&metrics);
        }
        let scraped = metrics.render_for_test();
        for cause in ["remote", "block_stall", "protocol", "misbehavior"] {
            assert!(scraped.contains(&format!(
                "elo_peer_disconnects_total{{cause=\"{cause}\"}} 1\n"
            )));
        }
        assert!(scraped.contains("elo_peer_block_stall_disconnects_total 1\n"));
        assert!(scraped.contains("elo_peer_misbehavior_total 1\n"));
    }

    #[test]
    fn execute_peer_actions_maps_all_fourteen_disconnect_reasons_and_updates_metrics() {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [55u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(550),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let reasons = [
                crate::peer_manager::DisconnectReason::InvalidAddress,
                crate::peer_manager::DisconnectReason::DuplicateAddress,
                crate::peer_manager::DisconnectReason::SlotsFull,
                crate::peer_manager::DisconnectReason::DuplicateGroup,
                crate::peer_manager::DisconnectReason::Discouraged,
                crate::peer_manager::DisconnectReason::UnconfiguredManual,
                crate::peer_manager::DisconnectReason::ReservedForManual,
                crate::peer_manager::DisconnectReason::ConnectOnlyMode,
                crate::peer_manager::DisconnectReason::FeelerComplete,
                crate::peer_manager::DisconnectReason::ExtraOutboundEvicted,
                crate::peer_manager::DisconnectReason::Requested,
                crate::peer_manager::DisconnectReason::Banned,
                crate::peer_manager::DisconnectReason::InvalidAddr(
                    crate::addr_relay::AddrError::TooMany(1001),
                ),
                crate::peer_manager::DisconnectReason::Misbehavior(
                    crate::misbehavior::Violation::InvalidBlock,
                ),
            ];
            let mut logged_reasons = Vec::new();
            for (index, reason) in reasons.into_iter().enumerate() {
                let id = crate::peer_manager::PeerId::new((index + 1) as u64);
                let addr: std::net::SocketAddr =
                    format!("127.0.0.{}:18444", index + 20).parse().unwrap();
                let state = crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                );
                let _rx = insert_synthetic_peer(
                    &mut node,
                    id,
                    addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    super::PeerSync::Waiting(state),
                );
                let mut on_log = |event: &crate::logging::Event<'_>| {
                    if let crate::logging::Event::End {
                        reason: end_reason, ..
                    } = event
                    {
                        logged_reasons.push(end_reason.to_string());
                    }
                    Ok(())
                };
                node.execute_peer_actions(
                    vec![crate::peer_manager::PeerAction::Disconnect { peer: id, reason }],
                    &mut on_log,
                )
                .unwrap();
            }
            assert_eq!(logged_reasons.len(), 14);
            let unique: std::collections::BTreeSet<&str> =
                logged_reasons.iter().map(String::as_str).collect();
            assert_eq!(unique.len(), 14);
            for text in &logged_reasons {
                assert_ne!(text, "the peer closed the connection");
            }
            let scraped = metrics.render_for_test();
            assert!(scraped.contains("elo_peer_disconnects_total{cause=\"policy\"} 10\n"));
            assert!(scraped.contains("elo_peer_disconnects_total{cause=\"feeler_complete\"} 1\n"));
            assert!(
                scraped.contains("elo_peer_disconnects_total{cause=\"stale_tip_eviction\"} 1\n")
            );
            assert!(scraped.contains("elo_peer_disconnects_total{cause=\"misbehavior\"} 2\n"));
            assert!(scraped.contains("elo_peer_misbehavior_total 2\n"));
            assert!(scraped.contains("elo_peer_stale_tip_evictions_total 1\n"));
            node.drain_background().await;
        });
    }

    #[test]
    fn node_logs_role_asn_and_single_stale_tip_transition_and_exports_pool_metrics() {
        runtime().block_on(async {
            tokio::time::pause();
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let mapper = crate::netgroup::NetGroupManager::embedded().unwrap();
            let mut addrman = crate::addrman::AddrMan::new(
                [88u8; 32],
                crate::chainparams::Network::Mainnet,
                mapper,
            );
            let cloudflare: std::net::SocketAddr = "1.1.1.1:8333".parse().unwrap();
            let google: std::net::SocketAddr = "8.8.8.8:8333".parse().unwrap();
            let quad9: std::net::SocketAddr = "9.9.9.9:8333".parse().unwrap();
            let mut seed_rng = DetRng(88);
            let init_secs = crate::net::clock();
            for addr in [cloudflare, google, quad9] {
                addrman.add(addr, 9, init_secs, addr.ip(), 0, init_secs, &mut seed_rng);
            }
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(880),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );

            let mut dial_logs = Vec::new();
            {
                let mut on_log = |event: &crate::logging::Event<'_>| {
                    if let crate::logging::Event::Dial { role, asn, .. } = *event {
                        dial_logs.push((role, asn));
                    }
                    Ok(())
                };
                node.spawn_dial(
                    crate::net::Destination::Address(
                        crate::net::PeerAddress::new(cloudflare).unwrap(),
                    ),
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    &mut on_log,
                )
                .unwrap();
            }
            assert_eq!(
                dial_logs,
                vec![(
                    Some(crate::peer_manager::PeerRole::OutboundFull),
                    Some(std::num::NonZeroU32::new(13_335).unwrap()),
                )]
            );
            for (_, pending) in std::mem::take(&mut node.pending_dials) {
                pending.handle.abort();
            }

            let full_addrs: [std::net::SocketAddr; 8] = [
                "1.1.1.1:8333".parse().unwrap(),
                "8.8.8.8:8333".parse().unwrap(),
                "9.9.9.9:8333".parse().unwrap(),
                "4.2.2.1:8333".parse().unwrap(),
                "208.67.222.222:8333".parse().unwrap(),
                "64.6.64.6:8333".parse().unwrap(),
                "76.76.2.0:8333".parse().unwrap(),
                "94.140.14.14:8333".parse().unwrap(),
            ];
            let mut rxs = Vec::new();
            for (index, addr) in full_addrs.into_iter().enumerate() {
                let id = crate::peer_manager::PeerId::new((index + 1) as u64);
                let state = crate::net_processing::WaitingState::new(
                    crate::headerssync::Salt::new([1, 2], 0),
                    0,
                );
                rxs.push(insert_synthetic_peer(
                    &mut node,
                    id,
                    addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    super::PeerSync::Waiting(state),
                ));
            }
            node.refresh_metrics(tokio::time::Instant::now().into_std());
            let scraped = metrics.render_for_test();
            assert!(scraped.contains("elo_peers_connected{role=\"outbound_full\"} 8\n"));
            assert!(scraped.contains("elo_peer_outbound_groups 8\n"));
            assert!(scraped.contains("elo_peer_outbound_asns 8\n"));
            assert!(scraped.contains("elo_peers_discouraged 0\n"));

            let stale_tip_logs = std::cell::RefCell::new(Vec::new());
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::StaleTip {
                    height,
                    tip_age_secs,
                } = *event
                {
                    stale_tip_logs.borrow_mut().push((height, tip_age_secs));
                }
                Ok(())
            };
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert!(stale_tip_logs.borrow().is_empty());

            tokio::time::advance(std::time::Duration::from_secs(
                crate::peer_manager::STALE_TIP_AGE_SECS + 1,
            ))
            .await;
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert_eq!(stale_tip_logs.borrow().len(), 1);
            assert!(node.peer_manager.is_trying_extra_outbound());

            tokio::time::advance(std::time::Duration::from_secs(
                crate::peer_manager::STALE_CHECK_INTERVAL_SECS,
            ))
            .await;
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert_eq!(stale_tip_logs.borrow().len(), 1);
            drop(rxs);
            node.drain_background().await;
        });
    }

    #[test]
    fn flooding_4mb_noop_frames_respects_receive_bound_and_does_not_starve_other_peer_ping() {
        let dir = TempDir::new("flood-noop-bounds");
        async fn read_until(
            stream: &mut tokio::net::TcpStream,
            expected: crate::protocol::MessageType,
        ) -> Vec<u8> {
            for _ in 0..crate::net::PEER_OUTBOX_CAPACITY {
                let (command, payload) = read_v1_frame(stream).await.unwrap();
                if command == expected {
                    return payload;
                }
            }
            panic!("missing {expected:?}");
        }

        async fn handshake(listener: tokio::net::TcpListener, nonce: u64) -> tokio::net::TcpStream {
            let network = crate::chainparams::Network::Regtest;
            let (mut stream, _) = listener.accept().await.unwrap();
            let (command, _) = read_v1_frame(&mut stream).await.unwrap();
            assert_eq!(command, crate::protocol::VERSION);
            let version = crate::protocol::Version {
                nonce,
                ..fake_version()
            };
            let mut payload = Vec::new();
            version.encode(&mut payload);
            write_v1_frame(&mut stream, network, crate::protocol::VERSION, &payload)
                .await
                .unwrap();
            write_v1_frame(&mut stream, network, crate::protocol::SENDADDRV2, &[])
                .await
                .unwrap();
            write_v1_frame(&mut stream, network, crate::protocol::VERACK, &[])
                .await
                .unwrap();
            assert!(
                read_until(&mut stream, crate::protocol::VERACK)
                    .await
                    .is_empty()
            );
            stream
        }

        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let blocks = mine_regtest_chain(network.genesis(), 1, 20, 77);
            let headers: Vec<crate::block::BlockHeader> =
                blocks.iter().map(|block| block.header).collect();
            let headers_payload = encode_headers_payload(&headers);

            let flood_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let flood_addr = flood_listener.local_addr().unwrap();
            let flood_task = tokio::spawn(async move {
                let mut stream = handshake(flood_listener, 901).await;
                read_until(&mut stream, crate::protocol::GETHEADERS).await;
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &headers_payload,
                )
                .await
                .unwrap();
                let noop = crate::protocol::MessageType::from_name("noop");
                let noop_frame = crate::transport::encode(
                    network,
                    noop,
                    &vec![0u8; crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize],
                );
                for _ in 0..6 {
                    if stream.write_all(&noop_frame).await.is_err() {
                        break;
                    }
                }
                std::future::pending::<()>().await;
            });

            let ping_nonce = 0x1122_3344_5566_7788_u64;
            let start_ping = std::sync::Arc::new(tokio::sync::Notify::new());
            let wait_for_flood = start_ping.clone();
            let honest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let honest_addr = honest_listener.local_addr().unwrap();
            let honest_task = tokio::spawn(async move {
                let mut stream = handshake(honest_listener, 902).await;
                wait_for_flood.notified().await;
                let mut ping_payload = Vec::new();
                ping_nonce.encode(&mut ping_payload);
                write_v1_frame(&mut stream, network, crate::protocol::PING, &ping_payload)
                    .await
                    .unwrap();
                read_until(&mut stream, crate::protocol::PONG).await
            });

            let chain = crate::chain::Chain::open(
                network,
                dir.path(),
                crate::net::clock(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(flood_addr).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(honest_addr).unwrap()),
                ],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman =
                crate::addrman::AddrMan::new([204u8; 32], network, LoopbackOctetGroup::distinct());
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(2040),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut held_frame = None;
            while !honest_task.is_finished() {
                assert!(tokio::time::Instant::now() < deadline);
                for &peer_id in node.connected.keys() {
                    assert!(
                        node.receive_budget().peer_receive_bytes(peer_id)
                            <= crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX
                    );
                }
                assert!(
                    node.receive_budget().global_receive_bytes()
                        <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX
                );
                let next_wake = node
                    .next_wake()
                    .min(tokio::time::Instant::now() + std::time::Duration::from_millis(50));
                match super::next_owner_event(
                    &mut node.inbox_rx,
                    &mut node.in_flight_addrman_save,
                    &mut node.in_flight_connect,
                    &mut node.compaction,
                    &mut node.relay_events,
                    &mut node.decode_pool,
                    &mut super::RpcRequests::default(),
                    &mut None,
                    None,
                    next_wake,
                )
                .await
                {
                    super::OwnerLoopEvent::Inbox(message) => {
                        if let crate::net::ConnToOwner::Message {
                            peer_id,
                            message: frame,
                            ..
                        } = &*message
                            && frame.msg_type() == crate::protocol::MessageType::from_name("noop")
                        {
                            assert_eq!(
                                frame.payload().len(),
                                crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize
                            );
                            assert_eq!(
                                node.receive_budget().peer_receive_bytes(*peer_id),
                                frame.wire_length()
                            );
                            assert!(held_frame.is_none());
                            held_frame = Some(message);
                            start_ping.notify_one();
                            continue;
                        }
                        node.handle_conn_event(*message, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockSubmitted(_)
                    | super::OwnerLoopEvent::PeerCommand(_) => unreachable!(),
                    super::OwnerLoopEvent::Relay(event) => {
                        node.handle_relay_event(*event, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::Timer => {
                        node.handle_timers(&mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::AddrmanSaved(result) => {
                        node.handle_addrman_saved(result, &mut on_log).unwrap();
                    }
                    super::OwnerLoopEvent::CompactionChanged(state) => {
                        node.handle_compaction_state(state, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::BlocksConnected(res) => {
                        node.handle_connect_outcome(res, &mut on_log).await.unwrap();
                    }
                    super::OwnerLoopEvent::BlockDecoded(outcome) => {
                        node.handle_decode_outcome(*outcome, &mut on_log)
                            .await
                            .unwrap();
                    }
                    super::OwnerLoopEvent::InboundAccepted(_)
                    | super::OwnerLoopEvent::BridgeChanged
                    | super::OwnerLoopEvent::SwiftSyncJobDone(_) => {}
                }
            }
            let mut expected_pong = Vec::new();
            ping_nonce.encode(&mut expected_pong);
            assert_eq!(honest_task.await.unwrap(), expected_pong);
            drop(held_frame.expect("flood frame stays charged through pong"));
            assert_eq!(node.tip().height(), 20);

            let receive_budget = node.receive_budget().clone();
            node.drain_background().await;
            drop(node);
            for _ in 0..8 {
                if receive_budget.tracked_peers() == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(receive_budget.global_receive_bytes(), 0);
            assert_eq!(receive_budget.tracked_peers(), 0);

            flood_task.abort();
        });
    }

    #[test]
    fn node_stale_tip_flag_activates_and_clears_on_new_block() {
        runtime().block_on(async {
            tokio::time::pause();
            let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let mined = mine_regtest_chain(genesis, 1, 3, 211);
            let initial_headers = encode_headers_payload(&[mined[0].header, mined[1].header]);
            let initial_clock = u64::from(mined[1].header.time);
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut initial_headers.as_slice()).unwrap(),
                    initial_clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let manual_addr: std::net::SocketAddr = "127.0.0.10:18444".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(manual_addr).unwrap(),
                )],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [211u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(2110),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            follow_paused_time_only(&mut node);

            let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
            let start = tokio::time::Instant::now().into_std();
            let synced = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([1, 2], 0),
                initial_clock,
                start,
            )
            .await;
            let peer_id = crate::peer_manager::PeerId::new(1);
            let _rx = insert_synthetic_peer(
                &mut node,
                peer_id,
                manual_addr,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Synced(synced),
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            assert!(!rpc_stale_tip.get());
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert!(!rpc_stale_tip.get());

            tokio::time::advance(std::time::Duration::from_secs(
                crate::peer_manager::STALE_CHECK_INTERVAL_SECS,
            ))
            .await;
            assert_eq!(
                node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );
            assert!(rpc_stale_tip.get());
            assert!(node.peer_manager.is_stale_tip());

            let next_header_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[mined[2].header]),
            );
            node.handle_peer_message(peer_id, next_header_msg, &mut on_log)
                .await
                .unwrap();
            assert!(!rpc_stale_tip.get());
            assert!(!node.peer_manager.is_stale_tip());

            node.drain_background().await;
        });
    }

    #[test]
    fn node_rpc_peers_reports_manual_roles_and_asmap_mapped_as() {
        runtime().block_on(async {
            tokio::time::pause();
            let dir = TempDir::new("rpc-manual-asmap");
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let manual_addr: std::net::SocketAddr = "1.1.1.1:8333".parse().unwrap();
            let full_addr: std::net::SocketAddr = "8.8.8.8:8333".parse().unwrap();
            let block_relay_addr: std::net::SocketAddr = "127.0.0.1:8333".parse().unwrap();
            let feeler_addr: std::net::SocketAddr = "9.9.9.9:8333".parse().unwrap();

            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = std::rc::Rc::new(super::RpcPeers::default());
            let rpc_stale_tip = std::rc::Rc::new(super::RpcStaleTip::default());
            let peer_view = std::rc::Rc::clone(&rpc_peers);
            let stale_view = std::rc::Rc::clone(&rpc_stale_tip);
            let server = crate::rpc::Server::start_with_handle(
                chain.handle.clone(),
                dir.path().join(".cookie-asmap"),
                std::time::Instant::now(),
                move || peer_view.borrow().values().cloned().collect(),
                move || stale_view.get(),
            )
            .unwrap();

            let mode = super::PeerMode::Automatic {
                manual_peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(manual_addr).unwrap(),
                )],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [212u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::embedded().unwrap(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(2120),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );

            for (raw_id, addr, role, manual_index) in [
                (
                    1_u64,
                    manual_addr,
                    crate::peer_manager::PeerRole::Manual,
                    Some(0),
                ),
                (
                    2_u64,
                    full_addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                ),
                (
                    3_u64,
                    block_relay_addr,
                    crate::peer_manager::PeerRole::BlockRelayOnly,
                    None,
                ),
                (
                    4_u64,
                    feeler_addr,
                    crate::peer_manager::PeerRole::Feeler,
                    None,
                ),
            ] {
                let peer_id = crate::peer_manager::PeerId::new(raw_id);
                let (tx, _rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
                let dest =
                    crate::net::Destination::Address(crate::net::PeerAddress::new(addr).unwrap());
                if let Some(idx) = manual_index {
                    node.manual_targets[idx].activity =
                        super::ManualTargetActivity::Active(peer_id);
                }
                node.pending_dials.insert(
                    peer_id,
                    super::PendingDialTask {
                        destination: dest.clone(),
                        manual_index,
                        tx,
                        handle: tokio::spawn(std::future::pending::<()>()),
                    },
                );
                node.handle_conn_event(
                    crate::net::ConnToOwner::Connected {
                        peer_id,
                        destination: dest,
                        address: addr.into(),
                        role,
                        tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                        version: fake_version(),
                        addr_format: crate::addr_relay::AddrFormat::V1,
                        session_id: None,
                        handshake_sent: Vec::new(),
                        handshake_received: Vec::new(),
                        traffic: crate::net::ConnTraffic::default(),
                    },
                    &mut on_log,
                )
                .await
                .unwrap();
            }

            let peers_value = server.get_peer_info();
            let crate::json::Value::Array(ref peers_json) = peers_value else {
                panic!("expected peer array");
            };
            assert_eq!(peers_json.len(), 3);
            fn find_field<'a>(
                obj: &'a crate::json::Value,
                key: &str,
            ) -> Option<&'a crate::json::Value> {
                let crate::json::Value::Object(entries) = obj else {
                    panic!("expected peer object");
                };
                entries
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, value)| value)
            }
            assert_eq!(
                find_field(&peers_json[0], "addr").and_then(crate::json::Value::as_str),
                Some("1.1.1.1:8333")
            );
            assert_eq!(
                find_field(&peers_json[0], "connection_type").and_then(crate::json::Value::as_str),
                Some("manual")
            );
            assert_eq!(
                find_field(&peers_json[0], "mapped_as").and_then(crate::json::Value::as_i64),
                Some(13_335)
            );
            assert_eq!(
                find_field(&peers_json[1], "addr").and_then(crate::json::Value::as_str),
                Some("8.8.8.8:8333")
            );
            assert_eq!(
                find_field(&peers_json[1], "connection_type").and_then(crate::json::Value::as_str),
                Some("outbound-full-relay")
            );
            assert_eq!(
                find_field(&peers_json[1], "mapped_as").and_then(crate::json::Value::as_i64),
                Some(15_169)
            );
            assert_eq!(
                find_field(&peers_json[2], "addr").and_then(crate::json::Value::as_str),
                Some("127.0.0.1:8333")
            );
            assert_eq!(
                find_field(&peers_json[2], "connection_type").and_then(crate::json::Value::as_str),
                Some("block-relay-only")
            );
            assert_eq!(find_field(&peers_json[2], "mapped_as"), None);
            node.drain_background().await;

            let chain_no_asmap = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain_no_asmap =
                crate::chain_owner::test_support::TestChain::from_chain(chain_no_asmap);
            let metrics_no_asmap = crate::metrics::Metrics::from_handle(&chain_no_asmap.handle);
            let rpc_peers_no_asmap = std::rc::Rc::new(super::RpcPeers::default());
            let rpc_stale_no_asmap = std::rc::Rc::new(super::RpcStaleTip::default());
            let peer_view_no_asmap = std::rc::Rc::clone(&rpc_peers_no_asmap);
            let stale_view_no_asmap = std::rc::Rc::clone(&rpc_stale_no_asmap);
            let server_no_asmap = crate::rpc::Server::start_with_handle(
                chain_no_asmap.handle.clone(),
                dir.path().join(".cookie-no-asmap"),
                std::time::Instant::now(),
                move || peer_view_no_asmap.borrow().values().cloned().collect(),
                move || stale_view_no_asmap.get(),
            )
            .unwrap();
            let connect_mode = super::PeerMode::ConnectOnly {
                peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(manual_addr).unwrap(),
                )],
            };
            let connect_policy = connect_mode.build_policy(Vec::new()).unwrap();
            let addrman_disabled = crate::addrman::AddrMan::new(
                [213u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            );
            let mut node_no_asmap = new_test_node(
                &chain_no_asmap,
                crate::peer_manager::PeerManager::new(connect_policy, addrman_disabled),
                DetRng(2130),
                &connect_mode,
                crate::net::Transport::V1Only,
                &metrics_no_asmap,
                &rpc_peers_no_asmap,
                &rpc_stale_no_asmap,
                None,
            );
            let peer_id = crate::peer_manager::PeerId::new(1);
            let (tx, _rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            let dest = crate::net::Destination::Address(
                crate::net::PeerAddress::new(manual_addr).unwrap(),
            );
            node_no_asmap.manual_targets[0].activity = super::ManualTargetActivity::Active(peer_id);
            node_no_asmap.pending_dials.insert(
                peer_id,
                super::PendingDialTask {
                    destination: dest.clone(),
                    manual_index: Some(0),
                    tx,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node_no_asmap
                .handle_conn_event(
                    crate::net::ConnToOwner::Connected {
                        peer_id,
                        destination: dest,
                        address: manual_addr.into(),
                        role: crate::peer_manager::PeerRole::Manual,
                        tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                        version: fake_version(),
                        addr_format: crate::addr_relay::AddrFormat::V1,
                        session_id: None,
                        handshake_sent: Vec::new(),
                        handshake_received: Vec::new(),
                        traffic: crate::net::ConnTraffic::default(),
                    },
                    &mut on_log,
                )
                .await
                .unwrap();
            let no_asmap_value = server_no_asmap.get_peer_info();
            let crate::json::Value::Array(ref no_asmap_json) = no_asmap_value else {
                panic!("expected peer array");
            };
            assert_eq!(no_asmap_json.len(), 1);
            assert_eq!(
                find_field(&no_asmap_json[0], "connection_type")
                    .and_then(crate::json::Value::as_str),
                Some("manual")
            );
            assert_eq!(find_field(&no_asmap_json[0], "mapped_as"), None);
            node_no_asmap.drain_background().await;
        });
    }

    #[test]
    fn node_rpc_peers_reports_capabilities_and_live_sendcmpct_feefilter_updates() {
        runtime().block_on(async {
            tokio::time::pause();
            let dir = TempDir::new("rpc-capabilities");
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let full_wtxid_addr: std::net::SocketAddr = "1.1.1.1:18444".parse().unwrap();
            let full_pkg_addr: std::net::SocketAddr = "8.8.8.8:18444".parse().unwrap();
            let block_relay_addr: std::net::SocketAddr = "9.9.9.9:18444".parse().unwrap();
            let no_relay_addr: std::net::SocketAddr = "4.2.2.1:18444".parse().unwrap();

            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = std::rc::Rc::new(super::RpcPeers::default());
            let rpc_stale_tip = std::rc::Rc::new(super::RpcStaleTip::default());
            let peer_view = std::rc::Rc::clone(&rpc_peers);
            let stale_view = std::rc::Rc::clone(&rpc_stale_tip);
            let server = crate::rpc::Server::start_with_handle(
                chain.handle.clone(),
                dir.path().join(".cookie-capabilities"),
                std::time::Instant::now(),
                move || peer_view.borrow().values().cloned().collect(),
                move || stale_view.get(),
            )
            .unwrap();

            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = mode
                .build_policy(Vec::new())
                .unwrap()
                .with_inbound_slots(4)
                .unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [214u8; 32],
                crate::chainparams::Network::Regtest,
                crate::netgroup::NetGroupManager::disabled(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(2140),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );

            let mut relay_version = fake_version();
            relay_version.relay = true;
            let no_relay_version = fake_version();

            for (raw_id, addr, role, tx_relay, version) in [
                (
                    1_u64,
                    full_wtxid_addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    crate::tx_relay::PeerProtocol::Wtxid,
                    relay_version.clone(),
                ),
                (
                    2_u64,
                    full_pkg_addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    crate::tx_relay::PeerProtocol::WtxidPackagesV1,
                    relay_version.clone(),
                ),
                (
                    3_u64,
                    block_relay_addr,
                    crate::peer_manager::PeerRole::BlockRelayOnly,
                    crate::tx_relay::PeerProtocol::WtxidPackagesV1,
                    relay_version,
                ),
                (
                    4_u64,
                    no_relay_addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    crate::tx_relay::PeerProtocol::Wtxid,
                    no_relay_version,
                ),
            ] {
                let peer_id = crate::peer_manager::PeerId::new(raw_id);
                let (tx, _rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
                let dest =
                    crate::net::Destination::Address(crate::net::PeerAddress::new(addr).unwrap());
                node.pending_dials.insert(
                    peer_id,
                    super::PendingDialTask {
                        destination: dest.clone(),
                        manual_index: None,
                        tx,
                        handle: tokio::spawn(std::future::pending::<()>()),
                    },
                );
                node.handle_conn_event(
                    crate::net::ConnToOwner::Connected {
                        peer_id,
                        destination: dest,
                        address: addr.into(),
                        role,
                        tx_relay,
                        version,
                        addr_format: crate::addr_relay::AddrFormat::V1,
                        session_id: None,
                        handshake_sent: Vec::new(),
                        handshake_received: Vec::new(),
                        traffic: crate::net::ConnTraffic::default(),
                    },
                    &mut on_log,
                )
                .await
                .unwrap();
            }

            fn peer_by_id(peers: &crate::json::Value, id: i64) -> &crate::json::Value {
                let crate::json::Value::Array(entries) = peers else {
                    panic!("expected peer array");
                };
                entries
                    .iter()
                    .find(|entry| {
                        let crate::json::Value::Object(fields) = entry else {
                            panic!("expected peer object");
                        };
                        fields
                            .iter()
                            .find(|(k, _)| k == "id")
                            .and_then(|(_, v)| v.as_i64())
                            == Some(id)
                    })
                    .unwrap_or_else(|| panic!("missing peer {id}"))
            }

            fn find_field<'a>(
                obj: &'a crate::json::Value,
                key: &str,
            ) -> Option<&'a crate::json::Value> {
                let crate::json::Value::Object(entries) = obj else {
                    panic!("expected peer object");
                };
                entries
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, value)| value)
            }

            let initial = server.get_peer_info();
            let p1 = peer_by_id(&initial, 1);
            assert_eq!(
                find_field(p1, "bip152_hb_to").and_then(crate::json::Value::as_bool),
                Some(false)
            );
            assert_eq!(
                find_field(p1, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                Some(false)
            );
            assert_eq!(
                find_field(p1, "compact_block_v2").and_then(crate::json::Value::as_str),
                Some("unsupported")
            );
            assert_eq!(
                find_field(p1, "minfeefilter").map(crate::json::Value::to_json),
                Some(String::from("0.00000000"))
            );
            assert_eq!(
                find_field(p1, "tx_relay_protocol").and_then(crate::json::Value::as_str),
                Some("wtxid")
            );

            let p2 = peer_by_id(&initial, 2);
            assert_eq!(
                find_field(p2, "tx_relay_protocol").and_then(crate::json::Value::as_str),
                Some("wtxid-packages-v1")
            );
            assert_eq!(
                find_field(p2, "minfeefilter").map(crate::json::Value::to_json),
                Some(String::from("0.00000000"))
            );

            for non_relay_id in [3, 4] {
                let p = peer_by_id(&initial, non_relay_id);
                assert_eq!(
                    find_field(p, "relaytxes").and_then(crate::json::Value::as_bool),
                    Some(false)
                );
                assert_eq!(
                    find_field(p, "bip152_hb_to").and_then(crate::json::Value::as_bool),
                    Some(false)
                );
                assert_eq!(
                    find_field(p, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                    Some(false)
                );
                assert_eq!(
                    find_field(p, "compact_block_v2").and_then(crate::json::Value::as_str),
                    Some("unsupported")
                );
                assert_eq!(find_field(p, "minfeefilter"), None);
                assert_eq!(find_field(p, "tx_relay_protocol"), None);
            }

            assert!(matches!(
                node.connected[&crate::peer_manager::PeerId::new(1)].sync,
                super::PeerSync::Syncing(_)
            ));

            let mut low_bw_bytes = Vec::new();
            crate::protocol::SendCmpct::LOW_BANDWIDTH_V2.encode(&mut low_bw_bytes);
            node.handle_peer_message(
                crate::peer_manager::PeerId::new(1),
                test_message(crate::protocol::SENDCMPCT, &low_bw_bytes),
                &mut on_log,
            )
            .await
            .unwrap();

            let mut high_bw_bytes = Vec::new();
            crate::protocol::SendCmpct {
                announce: true,
                version: crate::protocol::COMPACT_BLOCK_VERSION_2,
            }
            .encode(&mut high_bw_bytes);
            node.handle_peer_message(
                crate::peer_manager::PeerId::new(2),
                test_message(crate::protocol::SENDCMPCT, &high_bw_bytes),
                &mut on_log,
            )
            .await
            .unwrap();

            let mut v1_high_bw_bytes = Vec::new();
            crate::protocol::SendCmpct {
                announce: true,
                version: 1,
            }
            .encode(&mut v1_high_bw_bytes);
            node.handle_peer_message(
                crate::peer_manager::PeerId::new(3),
                test_message(crate::protocol::SENDCMPCT, &v1_high_bw_bytes),
                &mut on_log,
            )
            .await
            .unwrap();

            let mut feefilter_bytes = Vec::new();
            2_500_u64.encode(&mut feefilter_bytes);
            node.handle_peer_message(
                crate::peer_manager::PeerId::new(1),
                test_message(crate::protocol::FEEFILTER, &feefilter_bytes),
                &mut on_log,
            )
            .await
            .unwrap();
            node.handle_peer_message(
                crate::peer_manager::PeerId::new(3),
                test_message(crate::protocol::FEEFILTER, &feefilter_bytes),
                &mut on_log,
            )
            .await
            .unwrap();

            let after_updates = server.get_peer_info();
            let p1 = peer_by_id(&after_updates, 1);
            assert_eq!(
                find_field(p1, "bip152_hb_to").and_then(crate::json::Value::as_bool),
                Some(false)
            );
            assert_eq!(
                find_field(p1, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                Some(false)
            );
            assert_eq!(
                find_field(p1, "compact_block_v2").and_then(crate::json::Value::as_str),
                Some("low-bandwidth")
            );
            assert_eq!(
                find_field(p1, "minfeefilter").map(crate::json::Value::to_json),
                Some(String::from("0.00002500"))
            );

            let p2 = peer_by_id(&after_updates, 2);
            assert_eq!(
                find_field(p2, "bip152_hb_to").and_then(crate::json::Value::as_bool),
                Some(false)
            );
            assert_eq!(
                find_field(p2, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                Some(true)
            );
            assert_eq!(
                find_field(p2, "compact_block_v2").and_then(crate::json::Value::as_str),
                Some("high-bandwidth")
            );

            node.handle_peer_message(
                crate::peer_manager::PeerId::new(2),
                test_message(crate::protocol::SENDCMPCT, &low_bw_bytes),
                &mut on_log,
            )
            .await
            .unwrap();
            let after_downgrade = server.get_peer_info();
            let p2_downgraded = peer_by_id(&after_downgrade, 2);
            assert_eq!(
                find_field(p2_downgraded, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                Some(false)
            );
            assert_eq!(
                find_field(p2_downgraded, "compact_block_v2").and_then(crate::json::Value::as_str),
                Some("low-bandwidth")
            );

            let inbound_id = crate::peer_manager::PeerId::new(7);
            let inbound_addr: std::net::SocketAddr = "7.7.7.7:41007".parse().unwrap();
            let (inbound_tx, _inbound_rx) =
                tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            let inbound_dest = crate::net::Destination::Address(
                crate::net::PeerAddress::new(inbound_addr).unwrap(),
            );
            assert_eq!(
                node.pending_inbounds.insert(
                    inbound_id,
                    super::PendingInboundTask {
                        tx: inbound_tx,
                        handle: tokio::spawn(std::future::pending::<()>()),
                    },
                ),
                super::PendingInboundInsert::BelowCap
            );
            let mut inbound_relay_version = fake_version();
            inbound_relay_version.relay = true;
            node.handle_conn_event(
                crate::net::ConnToOwner::Connected {
                    peer_id: inbound_id,
                    destination: inbound_dest,
                    address: inbound_addr.into(),
                    role: crate::peer_manager::PeerRole::Inbound,
                    tx_relay: crate::tx_relay::PeerProtocol::WtxidPackagesV1,
                    version: inbound_relay_version,
                    addr_format: crate::addr_relay::AddrFormat::V2,
                    session_id: None,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    traffic: crate::net::ConnTraffic::default(),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            node.handle_peer_message(
                inbound_id,
                test_message(crate::protocol::SENDCMPCT, &high_bw_bytes),
                &mut on_log,
            )
            .await
            .unwrap();
            node.handle_peer_message(
                inbound_id,
                test_message(crate::protocol::FEEFILTER, &feefilter_bytes),
                &mut on_log,
            )
            .await
            .unwrap();
            let after_inbound = server.get_peer_info();
            let p7 = peer_by_id(&after_inbound, 7);
            assert_eq!(
                find_field(p7, "inbound").and_then(crate::json::Value::as_bool),
                Some(true)
            );
            assert_eq!(
                find_field(p7, "connection_type").and_then(crate::json::Value::as_str),
                Some("inbound")
            );
            assert_eq!(
                find_field(p7, "relaytxes").and_then(crate::json::Value::as_bool),
                Some(true)
            );
            assert_eq!(
                find_field(p7, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                Some(true)
            );
            assert_eq!(
                find_field(p7, "compact_block_v2").and_then(crate::json::Value::as_str),
                Some("high-bandwidth")
            );
            assert_eq!(
                find_field(p7, "minfeefilter").map(crate::json::Value::to_json),
                Some(String::from("0.00002500"))
            );
            assert_eq!(
                find_field(p7, "tx_relay_protocol").and_then(crate::json::Value::as_str),
                Some("wtxid-packages-v1")
            );

            let p3 = peer_by_id(&after_updates, 3);
            assert_eq!(
                find_field(p3, "compact_block_v2").and_then(crate::json::Value::as_str),
                Some("unsupported")
            );
            assert_eq!(
                find_field(p3, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                Some(false)
            );
            assert_eq!(find_field(p3, "minfeefilter"), None);
            assert_eq!(find_field(p3, "tx_relay_protocol"), None);

            let peer5 = crate::peer_manager::PeerId::new(5);
            let addr5: std::net::SocketAddr = "5.5.5.5:18444".parse().unwrap();
            let synced5 = make_synced_on_handle(
                &node.chain,
                crate::pow::Work::ZERO,
                crate::headerssync::Salt::new([5, 6], 0),
                1_700_000_000,
                tokio::time::Instant::now().into_std(),
            )
            .await;
            let _rx5 = insert_synthetic_peer(
                &mut node,
                peer5,
                addr5,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced5),
            );
            node.handle_peer_message(
                peer5,
                test_message(crate::protocol::SENDCMPCT, &high_bw_bytes),
                &mut on_log,
            )
            .await
            .unwrap();
            let after_synced = server.get_peer_info();
            let p5 = peer_by_id(&after_synced, 5);
            assert_eq!(
                find_field(p5, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                Some(true)
            );
            assert_eq!(
                find_field(p5, "compact_block_v2").and_then(crate::json::Value::as_str),
                Some("high-bandwidth")
            );

            let peer6 = crate::peer_manager::PeerId::new(6);
            let addr6: std::net::SocketAddr = "6.6.6.6:18444".parse().unwrap();
            let waiting6 = crate::net_processing::WaitingState::new(
                crate::headerssync::Salt::new([7, 8], 0),
                1_700_000_000,
            );
            let _rx6 = insert_synthetic_peer(
                &mut node,
                peer6,
                addr6,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Waiting(waiting6),
            );
            node.handle_peer_message(
                peer6,
                test_message(crate::protocol::SENDCMPCT, &low_bw_bytes),
                &mut on_log,
            )
            .await
            .unwrap();
            let after_waiting = server.get_peer_info();
            let p6 = peer_by_id(&after_waiting, 6);
            assert_eq!(
                find_field(p6, "bip152_hb_from").and_then(crate::json::Value::as_bool),
                Some(false)
            );
            assert_eq!(
                find_field(p6, "compact_block_v2").and_then(crate::json::Value::as_str),
                Some("low-bandwidth")
            );

            node.drain_background().await;
        });
    }

    #[test]
    fn manual_backoff_and_reconnect_metrics_distinguish_immediate_disconnect_from_dial_fail_and_drop()
     {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let addr_a: std::net::SocketAddr = "127.0.0.70:18444".parse().unwrap();
            let addr_b: std::net::SocketAddr = "127.0.0.71:18444".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_a).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_b).unwrap()),
                ],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [70u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(700),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let dest_a =
                crate::net::Destination::Address(crate::net::PeerAddress::new(addr_a).unwrap());
            let logged_waits = std::cell::RefCell::new(Vec::new());
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::End { wait, .. } = event {
                    logged_waits.borrow_mut().push(*wait);
                }
                Ok(())
            };

            let dial_fail_peer = crate::peer_manager::PeerId::new(1);
            let (tx1, _rx1) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            node.manual_targets[0].activity = super::ManualTargetActivity::Active(dial_fail_peer);
            node.pending_dials.insert(
                dial_fail_peer,
                super::PendingDialTask {
                    destination: dest_a.clone(),
                    manual_index: Some(0),
                    tx: tx1,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::DialFailed {
                    peer_id: dial_fail_peer,
                    destination: dest_a.clone(),
                    role: crate::peer_manager::PeerRole::Manual,
                    handshake_sent: vec![(crate::protocol::VERSION, 111)],
                    handshake_received: vec![(crate::protocol::VERACK, 24)],
                    error: crate::net::HandshakeError::Closed,
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert_eq!(*logged_waits.borrow(), vec![super::RECONNECT_WAIT_MIN]);
            let after_dial_fail = metrics.render_for_test();
            assert!(after_dial_fail.contains("elo_reconnects_total 1\n"));
            assert!(
                after_dial_fail.contains("elo_peer_sent_messages_total{command=\"version\"} 1\n")
            );
            assert!(
                after_dial_fail.contains("elo_peer_sent_bytes_total{command=\"version\"} 111\n")
            );
            assert!(
                after_dial_fail
                    .contains("elo_peer_received_messages_total{command=\"verack\"} 1\n")
            );
            assert!(
                after_dial_fail.contains("elo_peer_received_bytes_total{command=\"verack\"} 24\n")
            );

            let existing_peer = crate::peer_manager::PeerId::new(2);
            let now_secs = node.now_secs(tokio::time::Instant::now());
            let mut setup_actions = Vec::new();
            node.peer_manager.handle(
                crate::peer_manager::PeerEvent::Connected {
                    peer: existing_peer,
                    addr: addr_a.into(),
                    role: crate::peer_manager::PeerRole::Manual,
                    now_secs,
                },
                &mut node.rng,
                &mut setup_actions,
            );
            assert!(setup_actions.is_empty());

            let dup_peer = crate::peer_manager::PeerId::new(3);
            let (tx3, _rx3) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            node.manual_targets[0].activity = super::ManualTargetActivity::Active(dup_peer);
            node.pending_dials.insert(
                dup_peer,
                super::PendingDialTask {
                    destination: dest_a.clone(),
                    manual_index: Some(0),
                    tx: tx3,
                    handle: tokio::spawn(std::future::pending::<()>()),
                },
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::Connected {
                    peer_id: dup_peer,
                    destination: dest_a.clone(),
                    address: addr_a.into(),
                    role: crate::peer_manager::PeerRole::Manual,
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    version: fake_version(),
                    addr_format: crate::addr_relay::AddrFormat::V1,
                    session_id: None,
                    handshake_sent: vec![(crate::protocol::VERSION, 111)],
                    handshake_received: vec![(crate::protocol::VERACK, 24)],
                    traffic: crate::net::ConnTraffic::default(),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert_eq!(
                *logged_waits.borrow(),
                vec![super::RECONNECT_WAIT_MIN, super::RECONNECT_WAIT_MIN * 2]
            );
            assert_eq!(
                node.manual_targets[0].backoff.next,
                super::RECONNECT_WAIT_MIN * 4
            );
            let after_immediate_disconnect = metrics.render_for_test();
            assert!(after_immediate_disconnect.contains("elo_reconnects_total 1\n"));
            assert!(
                after_immediate_disconnect
                    .contains("elo_peer_sent_messages_total{command=\"version\"} 2\n")
            );
            assert!(
                after_immediate_disconnect
                    .contains("elo_peer_received_messages_total{command=\"verack\"} 2\n")
            );

            node.peer_manager.handle(
                crate::peer_manager::PeerEvent::Disconnected {
                    peer: existing_peer,
                    now_secs,
                },
                &mut node.rng,
                &mut setup_actions,
            );

            let live_peer = crate::peer_manager::PeerId::new(4);
            let state = crate::net_processing::WaitingState::new(
                crate::headerssync::Salt::new([1, 2], 0),
                0,
            );
            let _rx4 = insert_synthetic_peer(
                &mut node,
                live_peer,
                addr_a,
                crate::peer_manager::PeerRole::Manual,
                Some(0),
                super::PeerSync::Waiting(state),
            );
            node.handle_conn_event(
                crate::net::ConnToOwner::Disconnected {
                    peer_id: live_peer,
                    error: crate::net::RunError::Closed,
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert_eq!(
                *logged_waits.borrow(),
                vec![
                    super::RECONNECT_WAIT_MIN,
                    super::RECONNECT_WAIT_MIN * 2,
                    super::RECONNECT_WAIT_MIN,
                ]
            );
            let after_drop = metrics.render_for_test();
            assert!(after_drop.contains("elo_reconnects_total 2\n"));
            node.drain_background().await;
        });
    }

    #[test]
    fn run_error_handlers_preserve_fatal_stop_abort_and_misbehavior_semantics() {
        runtime().block_on(async {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [71u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(710),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let peer_fatal_detached = crate::peer_manager::PeerId::new(1);
            let addr1: std::net::SocketAddr = "127.0.0.81:18444".parse().unwrap();
            let state1 = crate::net_processing::WaitingState::new(
                crate::headerssync::Salt::new([1, 2], 0),
                0,
            );
            let _rx1 = insert_synthetic_peer(
                &mut node,
                peer_fatal_detached,
                addr1,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Waiting(state1),
            );
            let detached1 = node.connected.remove(&peer_fatal_detached).unwrap();
            let (drop_tx1, drop_rx1) = tokio::sync::oneshot::channel::<()>();
            let mut meta1 = detached1.meta;
            meta1.handle.abort();
            meta1.handle = tokio::spawn(async move {
                let _guard = drop_tx1;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            let stop = node
                .handle_detached_run_error(
                    peer_fatal_detached,
                    meta1,
                    crate::net::RunError::ChainClosed,
                    &mut on_log,
                )
                .unwrap_err();
            assert!(matches!(stop, super::RunStop::Fatal(_)));
            assert!(drop_rx1.await.is_err());

            let peer_misbehavior = crate::peer_manager::PeerId::new(2);
            let addr2: std::net::SocketAddr = "127.0.0.82:18444".parse().unwrap();
            let state2 = crate::net_processing::WaitingState::new(
                crate::headerssync::Salt::new([3, 4], 0),
                0,
            );
            let _rx2 = insert_synthetic_peer(
                &mut node,
                peer_misbehavior,
                addr2,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Waiting(state2),
            );
            let detached2 = node.connected.remove(&peer_misbehavior).unwrap();
            let (drop_tx2, drop_rx2) = tokio::sync::oneshot::channel::<()>();
            let mut meta2 = detached2.meta;
            meta2.handle.abort();
            meta2.handle = tokio::spawn(async move {
                let _guard = drop_tx2;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            node.handle_detached_run_error(
                peer_misbehavior,
                meta2,
                crate::net::RunError::NetProcessing(
                    crate::net_processing::PeerError::UnconnectedHeaders,
                ),
                &mut on_log,
            )
            .unwrap();
            assert!(drop_rx2.await.is_err());
            assert!(node.peer_manager.peer(peer_misbehavior).is_none());
            let scraped = metrics.render_for_test();
            assert!(scraped.contains("elo_peer_misbehavior_total 1\n"));
            assert!(scraped.contains("elo_reconnects_total 1\n"));

            let peer_fatal_disconnected = crate::peer_manager::PeerId::new(3);
            let addr3: std::net::SocketAddr = "127.0.0.83:18444".parse().unwrap();
            let state3 = crate::net_processing::WaitingState::new(
                crate::headerssync::Salt::new([5, 6], 0),
                0,
            );
            let _rx3 = insert_synthetic_peer(
                &mut node,
                peer_fatal_disconnected,
                addr3,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Waiting(state3),
            );
            let (drop_tx3, mut drop_rx3) = tokio::sync::oneshot::channel::<()>();
            let session3 = node.connected.get_mut(&peer_fatal_disconnected).unwrap();
            session3.meta.handle.abort();
            session3.meta.handle = tokio::spawn(async move {
                let _guard = drop_tx3;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            let stop = node
                .handle_conn_event(
                    crate::net::ConnToOwner::Disconnected {
                        peer_id: peer_fatal_disconnected,
                        error: crate::net::RunError::ChainClosed,
                    },
                    &mut on_log,
                )
                .await
                .unwrap_err();
            assert!(matches!(stop, super::RunStop::Fatal(_)));
            tokio::task::yield_now().await;
            assert!(matches!(
                drop_rx3.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ));
            node.drain_background().await;
        });
    }

    #[test]
    fn connected_chain_init_error_cleans_up_rpc_peer_and_handle_without_peer_manager_disconnect() {
        runtime().block_on(async {
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let addr: std::net::SocketAddr = "127.0.0.84:18444".parse().unwrap();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(addr).unwrap(),
                )],
            };
            let policy = mode.build_policy(Vec::new()).unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [72u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = super::Node::new_with_handle(
                handle,
                crate::peer_manager::PeerManager::new(policy, addrman),
                DetRng(720),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();
            owner.shutdown_without_flush().await.unwrap();

            let peer_id = crate::peer_manager::PeerId::new(1);
            let dest =
                crate::net::Destination::Address(crate::net::PeerAddress::new(addr).unwrap());
            let (tx, _rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
            let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
            let pending_handle = tokio::spawn(async move {
                let _guard = drop_tx;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            node.manual_targets[0].activity = super::ManualTargetActivity::Active(peer_id);
            node.pending_dials.insert(
                peer_id,
                super::PendingDialTask {
                    destination: dest.clone(),
                    manual_index: Some(0),
                    tx,
                    handle: pending_handle,
                },
            );

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let stop = node
                .handle_conn_event(
                    crate::net::ConnToOwner::Connected {
                        peer_id,
                        destination: dest,
                        address: addr.into(),
                        role: crate::peer_manager::PeerRole::Manual,
                        tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                        version: fake_version(),
                        addr_format: crate::addr_relay::AddrFormat::V1,
                        session_id: None,
                        handshake_sent: Vec::new(),
                        handshake_received: Vec::new(),
                        traffic: crate::net::ConnTraffic::default(),
                    },
                    &mut on_log,
                )
                .await
                .unwrap_err();
            assert!(matches!(stop, super::RunStop::Fatal(_)));
            assert!(drop_rx.await.is_err());
            assert!(!rpc_peers.borrow().contains_key(&peer_id));
            assert!(node.peer_manager.peer(peer_id).is_some());
            node.drain_background().await;
        });
    }

    async fn read_until_command(
        stream: &mut tokio::net::TcpStream,
        expected: crate::protocol::MessageType,
    ) -> Vec<u8> {
        for _ in 0..crate::net::PEER_OUTBOX_CAPACITY {
            let (command, payload) = read_v1_frame(stream).await.unwrap();
            if command == expected {
                return payload;
            }
        }
        panic!("missing {expected:?}");
    }

    async fn handshake_v1_peer(
        listener: tokio::net::TcpListener,
        nonce: u64,
    ) -> tokio::net::TcpStream {
        let network = crate::chainparams::Network::Regtest;
        let (mut stream, _) = listener.accept().await.unwrap();
        let (command, _) = read_v1_frame(&mut stream).await.unwrap();
        assert_eq!(command, crate::protocol::VERSION);
        let version = crate::protocol::Version {
            nonce,
            ..fake_version()
        };
        let mut payload = Vec::new();
        version.encode(&mut payload);
        write_v1_frame(&mut stream, network, crate::protocol::VERSION, &payload)
            .await
            .unwrap();
        write_v1_frame(&mut stream, network, crate::protocol::SENDADDRV2, &[])
            .await
            .unwrap();
        write_v1_frame(&mut stream, network, crate::protocol::VERACK, &[])
            .await
            .unwrap();
        assert!(
            read_until_command(&mut stream, crate::protocol::VERACK)
                .await
                .is_empty()
        );
        stream
    }

    async fn step_handle_node_until<G: crate::netgroup::GroupMapper, R: crate::addrman::AddrRng>(
        node: &mut super::Node<'_, G, R>,
        deadline: tokio::time::Instant,
        done: impl FnMut(&super::Node<'_, G, R>) -> bool,
    ) {
        let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
        step_handle_node_until_with_log(node, deadline, done, &mut on_log).await;
    }

    async fn step_handle_node_until_with_log<
        G: crate::netgroup::GroupMapper,
        R: crate::addrman::AddrRng,
    >(
        node: &mut super::Node<'_, G, R>,
        deadline: tokio::time::Instant,
        mut done: impl FnMut(&super::Node<'_, G, R>) -> bool,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
    ) {
        node.ensure_decode_pool().unwrap();
        while !done(node) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out driving Node: connected_peers={} synced_height={} tip_height={} decode_in_flight={} buffered={}",
                node.connected_count(),
                node.synced_connected_height,
                node.tip().height(),
                node.decode_in_flight_bytes(),
                node.downloader_buffered_bytes(),
            );
            let wake = node
                .next_wake()
                .min(tokio::time::Instant::now() + std::time::Duration::from_millis(10))
                .min(deadline);
            let event = super::next_owner_event(
                &mut node.inbox_rx,
                &mut node.in_flight_addrman_save,
                &mut node.in_flight_connect,
                &mut node.compaction,
                &mut node.relay_events,
                &mut node.decode_pool,
                &mut super::RpcRequests::default(),
                &mut None,
                None,
                wake,
            )
            .await;
            match event {
                super::OwnerLoopEvent::Inbox(msg) => {
                    node.handle_conn_event(*msg, on_log).await.unwrap();
                }
                super::OwnerLoopEvent::BlockSubmitted(_)
                | super::OwnerLoopEvent::PeerCommand(_) => unreachable!(),
                super::OwnerLoopEvent::Relay(event) => {
                    node.handle_relay_event(*event, on_log).await.unwrap();
                }
                super::OwnerLoopEvent::Timer => {
                    node.handle_timers(on_log).await.unwrap();
                }
                super::OwnerLoopEvent::AddrmanSaved(res) => {
                    node.handle_addrman_saved(res, on_log).unwrap();
                }
                super::OwnerLoopEvent::CompactionChanged(state) => {
                    node.handle_compaction_state(state, on_log).await.unwrap();
                }
                super::OwnerLoopEvent::BlocksConnected(res) => {
                    node.handle_connect_outcome(res, on_log).await.unwrap();
                }
                super::OwnerLoopEvent::BlockDecoded(outcome) => {
                    node.handle_decode_outcome(*outcome, on_log).await.unwrap();
                }
                super::OwnerLoopEvent::InboundAccepted(_)
                | super::OwnerLoopEvent::BridgeChanged
                | super::OwnerLoopEvent::SwiftSyncJobDone(_) => {}
            }
        }
    }

    fn mine_regtest_block_with_txs(
        prev: crate::block::BlockHeader,
        transactions: crate::block::Transactions,
    ) -> crate::block::Block {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut txids = Vec::with_capacity(1 + transactions.rest.len());
        txids.push(transactions.first.txid().to_byte_array());
        for tx in &transactions.rest {
            txids.push(tx.txid().to_byte_array());
        }
        let merkle_root = crate::merkle::root(txids).hash;
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root,
            time: prev.time + 1,
            ..genesis
        });
        crate::block::Block {
            header,
            transactions: Some(transactions),
        }
    }

    #[test]
    fn async_pipeline_keeps_peer_b_ping_and_headers_responsive_during_gated_decode_and_connect() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 5, 901);

            let listener_a = tokio::net::TcpListener::bind("127.0.0.101:0")
                .await
                .unwrap();
            let addr_a = listener_a.local_addr().unwrap();
            let listener_b = tokio::net::TcpListener::bind("127.0.0.102:0")
                .await
                .unwrap();
            let addr_b = listener_b.local_addr().unwrap();

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_a).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_b).unwrap()),
                ],
            };
            let addrman =
                crate::addrman::AddrMan::new([11u8; 32], network, LoopbackOctetGroup::distinct());
            let mut handle_node = super::Node::new_with_handle(
                handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(901),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let decode_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle_node.set_decode_pause_gate(Some(decode_gate.clone()));

            let peer_a_blocks = blocks.clone();
            let (a_send_b2_tx, a_send_b2_rx) = tokio::sync::oneshot::channel::<()>();
            let (a_send_b3_tx, a_send_b3_rx) = tokio::sync::oneshot::channel::<()>();
            let peer_a_task = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener_a, 1001).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                let headers_1_3 = encode_headers_payload(&[
                    peer_a_blocks[0].header,
                    peer_a_blocks[1].header,
                    peer_a_blocks[2].header,
                ]);
                write_v1_frame(&mut stream, network, crate::protocol::HEADERS, &headers_1_3)
                    .await
                    .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                let mut b1_payload = Vec::new();
                peer_a_blocks[0].encode(&mut b1_payload);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b1_payload)
                    .await
                    .unwrap();
                a_send_b2_rx.await.unwrap();
                let mut b2_payload = Vec::new();
                peer_a_blocks[1].encode(&mut b2_payload);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b2_payload)
                    .await
                    .unwrap();
                a_send_b3_rx.await.unwrap();
                let mut b3_payload = Vec::new();
                peer_a_blocks[2].encode(&mut b3_payload);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b3_payload)
                    .await
                    .unwrap();
                stream
            });

            let peer_b_blocks = blocks.clone();
            let (b_start_phase1_tx, b_start_phase1_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_phase1_done_tx, b_phase1_done_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_start_phase2_tx, b_start_phase2_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_phase2_pong_tx, b_phase2_pong_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_send_rest_tx, b_send_rest_rx) = tokio::sync::oneshot::channel::<()>();
            let peer_b_task = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener_b, 2002).await;
                b_start_phase1_rx.await.unwrap();
                let ping1: u64 = 0x1122_3344_5566_7788;
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::PING,
                    &ping1.to_le_bytes(),
                )
                .await
                .unwrap();
                let pong1 = read_until_command(&mut stream, crate::protocol::PONG).await;
                assert_eq!(pong1, ping1.to_le_bytes());
                let headers_4_5 =
                    encode_headers_payload(&[peer_b_blocks[3].header, peer_b_blocks[4].header]);
                write_v1_frame(&mut stream, network, crate::protocol::HEADERS, &headers_4_5)
                    .await
                    .unwrap();
                b_phase1_done_tx.send(()).unwrap();

                b_start_phase2_rx.await.unwrap();
                let ping2: u64 = 0x99aa_bbcc_ddee_ff01;
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::PING,
                    &ping2.to_le_bytes(),
                )
                .await
                .unwrap();
                let pong2 = read_until_command(&mut stream, crate::protocol::PONG).await;
                assert_eq!(pong2, ping2.to_le_bytes());
                b_phase2_pong_tx.send(()).unwrap();

                b_send_rest_rx.await.unwrap();
                for block in &peer_b_blocks[3..5] {
                    let mut payload = Vec::new();
                    block.encode(&mut payload);
                    write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &payload)
                        .await
                        .unwrap();
                }
                stream
            });

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                handle_node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.connected_count() == 2 && n.decode_in_flight_bytes() > 0
            })
            .await;
            assert!(
                tokio::task::spawn_blocking({
                    let gate = decode_gate.clone();
                    move || gate.wait_until_entered(1, std::time::Duration::from_secs(5))
                })
                .await
                .unwrap()
            );
            assert_eq!(handle_node.receive_budget().global_receive_bytes(), 0);

            b_start_phase1_tx.send(()).unwrap();
            let mut b_phase1_done_rx = Some(b_phase1_done_rx);
            step_handle_node_until(&mut handle_node, deadline, |_| {
                if let Some(rx) = b_phase1_done_rx.as_mut()
                    && rx.try_recv().is_ok()
                {
                    b_phase1_done_rx = None;
                }
                b_phase1_done_rx.is_none() && handle.snapshot().tip().height() == 5
            })
            .await;
            assert_eq!(handle_node.connected_height(), 0);
            assert!(handle_node.decode_in_flight_bytes() > 0);

            decode_gate.release();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.synced_connected_height == 1
            })
            .await;

            let connect_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle
                .set_connect_pause_gate(Some(connect_gate.clone()))
                .await
                .unwrap();
            a_send_b2_tx.send(()).unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.in_flight_connect.is_some()
            })
            .await;
            assert!(
                tokio::task::spawn_blocking({
                    let gate = connect_gate.clone();
                    move || gate.wait_until_entered(1, std::time::Duration::from_secs(5))
                })
                .await
                .unwrap()
            );

            b_start_phase2_tx.send(()).unwrap();
            a_send_b3_tx.send(()).unwrap();
            let mut b_phase2_pong_rx = Some(b_phase2_pong_rx);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                if let Some(rx) = b_phase2_pong_rx.as_mut()
                    && rx.try_recv().is_ok()
                {
                    b_phase2_pong_rx = None;
                }
                b_phase2_pong_rx.is_none() && n.downloader_buffered_bytes() > 0
            })
            .await;
            assert_eq!(handle_node.receive_budget().global_receive_bytes(), 0);
            assert_eq!(handle_node.synced_connected_height, 1);

            connect_gate.release();
            b_send_rest_tx.send(()).unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.synced_connected_height == 5
            })
            .await;
            assert_eq!(handle_node.decode_in_flight_bytes(), 0);
            assert_eq!(handle_node.downloader_buffered_bytes(), 0);

            handle_node.shutdown(None).await.unwrap();
            let _ = peer_a_task.await.unwrap();
            let _ = peer_b_task.await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn async_pipeline_releases_receive_permit_immediately_and_bounds_queued_memory() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 4, 902);

            let listener = tokio::net::TcpListener::bind("127.0.0.103:0")
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(addr).unwrap(),
                )],
            };
            let addrman =
                crate::addrman::AddrMan::new([12u8; 32], network, LoopbackOctetGroup::distinct());
            let mut handle_node = super::Node::new_with_handle(
                handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(902),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let decode_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle_node.set_decode_pause_gate(Some(decode_gate.clone()));

            let peer_blocks = blocks.clone();
            let peer_task = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener, 3003).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                let headers: Vec<_> = peer_blocks.iter().map(|b| b.header).collect();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&headers),
                )
                .await
                .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                for block in &peer_blocks {
                    let mut payload = Vec::new();
                    block.encode(&mut payload);
                    write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &payload)
                        .await
                        .unwrap();
                }
                stream
            });

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                handle_node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.decode_pool
                    .as_ref()
                    .is_some_and(|p| p.in_flight_jobs() == 4)
            })
            .await;

            assert_eq!(handle_node.receive_budget().global_receive_bytes(), 0);
            assert!(handle_node.decode_in_flight_bytes() > 0);
            assert!(
                handle_node.decode_in_flight_bytes() + handle_node.downloader_buffered_bytes()
                    <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX
            );

            decode_gate.release();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.synced_connected_height == 4
            })
            .await;
            assert_eq!(handle_node.receive_budget().global_receive_bytes(), 0);
            assert_eq!(handle_node.decode_in_flight_bytes(), 0);
            assert_eq!(handle_node.downloader_buffered_bytes(), 0);

            handle_node.shutdown(None).await.unwrap();
            let _ = peer_task.await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn async_pipeline_fault_injection_mutated_invalid_and_buffered_invalid_blocks() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let valid_blocks = mine_regtest_chain(genesis, 1, 4, 903);

            let mut mutated_b1 = valid_blocks[0].clone();
            let dup_tx = mutated_b1.transactions.as_ref().unwrap().first.clone();
            mutated_b1.transactions.as_mut().unwrap().rest.push(dup_tx);

            let bad_spend_tx = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x77; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let buffered_bad_b4 = mine_regtest_block_with_txs(
                valid_blocks[2].header,
                crate::block::Transactions {
                    first: valid_blocks[3].transactions.as_ref().unwrap().first.clone(),
                    rest: vec![bad_spend_tx],
                },
            );

            let bad_cb = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig: vec![0x01, 0x7f],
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
            let invalid_b5 = mine_regtest_block_with_txs(
                buffered_bad_b4.header,
                crate::block::Transactions {
                    first: bad_cb,
                    rest: Vec::new(),
                },
            );

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();

            let addr_honest: std::net::SocketAddr = "127.0.0.104:18444".parse().unwrap();
            let addr_evil1: std::net::SocketAddr = "127.0.0.105:18444".parse().unwrap();
            let addr_evil2: std::net::SocketAddr = "127.0.0.106:18444".parse().unwrap();
            let addr_evil3: std::net::SocketAddr = "127.0.0.107:18444".parse().unwrap();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let addrman =
                crate::addrman::AddrMan::new([13u8; 32], network, LoopbackOctetGroup::distinct());
            let mut handle_node = super::Node::new_with_handle(
                handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(903),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            handle_node.ensure_decode_pool().unwrap();
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let now = tokio::time::Instant::now().into_std();
            let clock = u64::from(invalid_b5.header.time) + 10;
            let work_min = crate::pow::chain_work_min(network);
            let mut tmp_chain = crate::chain::Chain::new(network);
            let mut make_synced = || {
                let s = crate::net_processing::SyncingState::new(
                    &tmp_chain,
                    work_min,
                    crate::headerssync::Salt::new([5, 6], 0),
                    0,
                );
                let (s, _, _) = s.tick(&tmp_chain, now, 1).unwrap();
                let empty = test_message(crate::protocol::HEADERS, &[0]);
                let crate::net_processing::SyncingStateStep::Done(
                    crate::net_processing::SyncingStateReceived::Synced(synced, _),
                ) = s
                    .receive_step(&mut tmp_chain, None, &empty, clock, now)
                    .unwrap()
                else {
                    panic!("expected synced");
                };
                *synced
            };

            let id_honest = crate::peer_manager::PeerId::new(1);
            let id_evil1 = crate::peer_manager::PeerId::new(2);
            let id_evil2 = crate::peer_manager::PeerId::new(3);
            let id_evil3 = crate::peer_manager::PeerId::new(4);
            let s_honest = make_synced();
            let s_evil1 = make_synced();
            let s_evil2 = make_synced();
            let s_evil3 = make_synced();
            let _rx_honest = insert_synthetic_peer(
                &mut handle_node,
                id_honest,
                addr_honest,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s_honest),
            );
            let _rx_evil1 = insert_synthetic_peer(
                &mut handle_node,
                id_evil1,
                addr_evil1,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s_evil1),
            );
            let _rx_evil2 = insert_synthetic_peer(
                &mut handle_node,
                id_evil2,
                addr_evil2,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s_evil2),
            );
            let _rx_evil3 = insert_synthetic_peer(
                &mut handle_node,
                id_evil3,
                addr_evil3,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s_evil3),
            );
            for peer_id in [id_honest, id_evil1, id_evil2, id_evil3] {
                handle_node.tick_peer(peer_id, &mut on_log).await.unwrap();
            }

            let h1_payload = encode_headers_payload(&[valid_blocks[0].header]);
            handle_node
                .handle_peer_message(
                    id_evil1,
                    test_message(crate::protocol::HEADERS, &h1_payload),
                    &mut on_log,
                )
                .await
                .unwrap();

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut mutated_payload = Vec::new();
            mutated_b1.encode(&mut mutated_payload);
            handle_node
                .handle_peer_message(
                    id_evil1,
                    test_message(crate::protocol::BLOCK, &mutated_payload),
                    &mut on_log,
                )
                .await
                .unwrap();

            step_handle_node_until(&mut handle_node, deadline, |n| {
                !n.connected.contains_key(&id_evil1)
            })
            .await;
            assert!(handle_node.connected.contains_key(&id_honest));
            assert!(
                !handle_node
                    .peer_manager()
                    .discouraged()
                    .contains(addr_evil1.ip())
            );
            assert_eq!(
                handle_node.downloader.peer_in_flight_heights(id_honest),
                vec![1]
            );

            let mut valid_b1_payload = Vec::new();
            valid_blocks[0].encode(&mut valid_b1_payload);
            handle_node
                .handle_peer_message(
                    id_honest,
                    test_message(crate::protocol::BLOCK, &valid_b1_payload),
                    &mut on_log,
                )
                .await
                .unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.synced_connected_height == 1
            })
            .await;

            let headers_2_3_bad4 = encode_headers_payload(&[
                valid_blocks[1].header,
                valid_blocks[2].header,
                buffered_bad_b4.header,
            ]);
            handle_node
                .handle_peer_message(
                    id_evil3,
                    test_message(crate::protocol::HEADERS, &headers_2_3_bad4),
                    &mut on_log,
                )
                .await
                .unwrap();
            assert_eq!(handle.snapshot().tip().height(), 4);
            assert_eq!(
                handle_node.downloader.peer_in_flight_heights(id_evil3),
                vec![2, 3, 4]
            );
            let mut bad_b4_payload = Vec::new();
            buffered_bad_b4.encode(&mut bad_b4_payload);
            handle_node
                .handle_peer_message(
                    id_evil3,
                    test_message(crate::protocol::BLOCK, &bad_b4_payload),
                    &mut on_log,
                )
                .await
                .unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.downloader_buffered_bytes() > 0 && n.decode_in_flight_bytes() == 0
            })
            .await;

            handle_node
                .handle_peer_message(
                    id_evil3,
                    test_message(
                        crate::protocol::BLOCK,
                        &encode_block_payload(&valid_blocks[1]),
                    ),
                    &mut on_log,
                )
                .await
                .unwrap();
            handle_node
                .handle_peer_message_with_permit(
                    id_evil3,
                    test_message(
                        crate::protocol::BLOCK,
                        &encode_block_payload(&valid_blocks[2]),
                    ),
                    None,
                    &mut on_log,
                )
                .await
                .unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.in_flight_connect.is_some()
            })
            .await;
            handle_node
                .handle_peer_message_with_permit(
                    id_honest,
                    test_message(crate::protocol::HEADERS, &[0]),
                    None,
                    &mut on_log,
                )
                .await
                .unwrap();
            assert_eq!(handle_node.deferred_message_count(id_honest), 1);
            let syncing_id = crate::peer_manager::PeerId::new(5);
            let syncing = crate::net_processing::SyncingState::new(
                &tmp_chain,
                work_min,
                crate::headerssync::Salt::new([7, 8], 0),
                0,
            );
            let _rx_syncing = insert_synthetic_peer(
                &mut handle_node,
                syncing_id,
                "127.0.0.108:18444".parse().unwrap(),
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Syncing(syncing),
            );
            for _ in 0..2 {
                handle_node
                    .tick_peer(syncing_id, &mut on_log)
                    .await
                    .unwrap();
                assert!(handle_node.connected[&syncing_id].meta.wake.is_none());
                assert!(handle_node.has_deferred_locator_tick(syncing_id));
                assert_eq!(handle_node.deferred_chain_work.len(), 2);
            }
            let mut block_inv = vec![1];
            block_inv.extend_from_slice(&2u32.to_le_bytes());
            block_inv.extend_from_slice(invalid_b5.header.hash().as_ref());
            for (message, queued) in [
                (test_message(crate::protocol::INV, &block_inv), 0),
                (test_message(crate::protocol::HEADERS, &[0]), 1),
                (test_message(crate::protocol::INV, &[0]), 1),
                (test_message(crate::protocol::INV, &block_inv), 2),
            ] {
                handle_node
                    .handle_peer_message_with_permit(syncing_id, message, None, &mut on_log)
                    .await
                    .unwrap();
                assert_eq!(handle_node.deferred_message_count(syncing_id), queued);
                assert_eq!(handle_node.deferred_chain_work.len(), 2 + queued);
            }
            assert_eq!(
                handle_node.deferred_message_count(syncing_id),
                super::DEFERRED_PEER_MESSAGES_MAX
            );
            handle_node
                .handle_peer_message_with_permit(
                    syncing_id,
                    test_message(crate::protocol::HEADERS, &[0]),
                    None,
                    &mut on_log,
                )
                .await
                .unwrap();
            assert!(handle_node.in_flight_connect.is_none());
            assert!(!handle_node.connected.contains_key(&id_evil3));
            assert!(matches!(
                &handle_node.connected[&syncing_id].sync,
                super::PeerSync::Synced(state) if state.is_synced()
            ));
            assert!(handle_node.connected[&syncing_id].meta.wake.is_some());
            assert!(handle_node.deferred_chain_work.is_empty());
            assert_eq!(handle_node.synced_connected_height, 3);
            assert!(handle_node.connected.contains_key(&id_honest));
            assert!(
                handle_node
                    .peer_manager()
                    .discouraged()
                    .contains(addr_evil3.ip())
            );

            let h5_invalid_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&[invalid_b5.header]),
            );
            handle_node
                .handle_peer_message(id_evil2, h5_invalid_msg, &mut on_log)
                .await
                .unwrap();
            let mut invalid_b5_payload = Vec::new();
            invalid_b5.encode(&mut invalid_b5_payload);
            handle_node
                .handle_peer_message(
                    id_evil2,
                    test_message(crate::protocol::BLOCK, &invalid_b5_payload),
                    &mut on_log,
                )
                .await
                .unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                !n.connected.contains_key(&id_evil2)
            })
            .await;
            assert_eq!(handle_node.synced_connected_height, 3);
            assert!(handle_node.connected.contains_key(&id_honest));
            assert!(
                handle_node
                    .peer_manager()
                    .discouraged()
                    .contains(addr_evil2.ip())
            );

            handle_node.shutdown(None).await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn async_pipeline_keeps_a_decode_job_free_for_the_oldest_block() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let blocks = mine_regtest_chain(
                network.genesis(),
                1,
                crate::block_decode_pool::DECODE_QUEUE_BLOCKS_MAX,
                906,
            );
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = super::Node::new_with_handle(
                chain.handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new([16; 32], network, LoopbackOctetGroup::distinct()),
                ),
                DetRng(906),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();
            node.set_decode_pause_gate(Some(
                crate::block_decode_pool::DecodePauseGate::new_paused(),
            ));

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let now = tokio::time::Instant::now().into_std();
            let mut synced_chain = crate::chain::Chain::new(network);
            let peers = [1, 2].map(crate::peer_manager::PeerId::new);
            let mut receivers = Vec::new();
            for (peer_id, address) in peers.into_iter().zip(["127.0.0.109", "127.0.0.110"]) {
                let syncing = crate::net_processing::SyncingState::new(
                    &synced_chain,
                    crate::pow::chain_work_min(network),
                    crate::headerssync::Salt::new([5, 6], 0),
                    0,
                );
                let (syncing, _, _) = syncing.tick(&synced_chain, now, 1).unwrap();
                let crate::net_processing::SyncingStateStep::Done(
                    crate::net_processing::SyncingStateReceived::Synced(synced, _),
                ) = syncing
                    .receive_step(
                        &mut synced_chain,
                        None,
                        &test_message(crate::protocol::HEADERS, &[0]),
                        u64::from(blocks[0].header.time) + 10,
                        now,
                    )
                    .unwrap()
                else {
                    panic!("expected synced");
                };
                receivers.push(insert_synthetic_peer(
                    &mut node,
                    peer_id,
                    std::net::SocketAddr::new(address.parse().unwrap(), 18444),
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    super::PeerSync::Synced(*synced),
                ));
                node.tick_peer(peer_id, &mut on_log).await.unwrap();
            }
            let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
            node.handle_peer_message(
                peers[0],
                test_message(crate::protocol::HEADERS, &encode_headers_payload(&headers)),
                &mut on_log,
            )
            .await
            .unwrap();

            let oldest_peer = peers
                .into_iter()
                .find(|&peer| node.downloader.peer_in_flight_heights(peer).contains(&1))
                .unwrap();
            for peer in peers {
                for height in node.downloader.peer_in_flight_heights(peer) {
                    if height > 1 {
                        let mut payload = Vec::new();
                        blocks[height - 1].encode(&mut payload);
                        node.handle_peer_message(
                            peer,
                            test_message(crate::protocol::BLOCK, &payload),
                            &mut on_log,
                        )
                        .await
                        .unwrap();
                    }
                }
            }
            let jobs =
                |node: &super::Node<'_, _, _>| node.decode_pool.as_ref().unwrap().in_flight_jobs();
            assert_eq!(
                jobs(&node),
                crate::block_decode_pool::DECODE_QUEUE_HIGH_WATER_BLOCKS
            );

            let mut payload = Vec::new();
            blocks[0].encode(&mut payload);
            node.handle_peer_message(
                oldest_peer,
                test_message(crate::protocol::BLOCK, &payload),
                &mut on_log,
            )
            .await
            .unwrap();
            assert_eq!(
                jobs(&node),
                crate::block_decode_pool::DECODE_QUEUE_BLOCKS_MAX
            );
            assert_eq!(node.downloader.in_flight_count(), 0);
            node.drain_background().await;
        });
    }

    #[test]
    fn async_pipeline_clean_shutdown_with_in_flight_decode_and_connect_jobs() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 3, 904);

            let listener = tokio::net::TcpListener::bind("127.0.0.108:0")
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(addr).unwrap(),
                )],
            };
            let addrman =
                crate::addrman::AddrMan::new([14u8; 32], network, LoopbackOctetGroup::distinct());
            let mut handle_node = super::Node::new_with_handle(
                handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(904),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let connect_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle
                .set_connect_pause_gate(Some(connect_gate.clone()))
                .await
                .unwrap();

            let peer_blocks = blocks.clone();
            let (send_b2_tx, send_b2_rx) = tokio::sync::oneshot::channel::<()>();
            let peer_task = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener, 4004).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                let headers: Vec<_> = peer_blocks.iter().map(|b| b.header).collect();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&headers),
                )
                .await
                .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                let mut b1_payload = Vec::new();
                peer_blocks[0].encode(&mut b1_payload);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b1_payload)
                    .await
                    .unwrap();
                send_b2_rx.await.unwrap();
                let mut b2_payload = Vec::new();
                peer_blocks[1].encode(&mut b2_payload);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b2_payload)
                    .await
                    .unwrap();
                stream
            });

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                handle_node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.in_flight_connect.is_some()
            })
            .await;

            let decode_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle_node.set_decode_pause_gate(Some(decode_gate.clone()));
            send_b2_tx.send(()).unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.decode_in_flight_bytes() > 0
            })
            .await;

            let releaser = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                connect_gate.release();
            });
            handle_node.shutdown(None).await.unwrap();
            releaser.join().unwrap();
            let _ = peer_task.await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn async_pipeline_respects_nursery_budget_and_triggers_compaction_on_batched_sync() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 120, 905);

            let listener = tokio::net::TcpListener::bind("127.0.0.106:0")
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();

            let dir = std::env::temp_dir().join(format!(
                "elo-async-nursery-compaction-{}-{}",
                std::process::id(),
                addr.port()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();

            let (owner, handle) = crate::chain_owner::ChainOwner::open_with_nursery_bytes(
                network,
                dir.clone(),
                crate::fixtures::CLOCK,
                std::num::NonZeroUsize::new(2048).unwrap(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![super::PeerTarget::Address(
                    crate::net::PeerAddress::new(addr).unwrap(),
                )],
            };
            let addrman =
                crate::addrman::AddrMan::new([15u8; 32], network, LoopbackOctetGroup::distinct());
            let mut handle_node = super::Node::new_with_handle(
                handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(905),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let peer_blocks = blocks.clone();
            let peer_task = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener, 3006).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                let headers: Vec<_> = peer_blocks.iter().map(|b| b.header).collect();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&headers),
                )
                .await
                .unwrap();
                let mut by_hash = std::collections::HashMap::with_capacity(peer_blocks.len());
                for block in &peer_blocks {
                    by_hash.insert(block.header.hash(), block);
                }
                while let Ok((command, payload)) = read_v1_frame(&mut stream).await {
                    if command != crate::protocol::GETDATA {
                        continue;
                    }
                    let mut slice = payload.as_slice();
                    let count = usize::from(slice[0]);
                    slice = &slice[1..];
                    for _ in 0..count {
                        let _inv_type = u32::from_le_bytes(slice[..4].try_into().unwrap());
                        let mut hash_bytes = [0u8; 32];
                        hash_bytes.copy_from_slice(&slice[4..36]);
                        slice = &slice[36..];
                        if let Some(block) = by_hash.get(&hash_bytes) {
                            let mut raw = Vec::new();
                            block.encode(&mut raw);
                            write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &raw)
                                .await
                                .unwrap();
                        }
                    }
                }
            });

            let mut initial_sync_logs: Vec<(
                std::num::NonZeroU64,
                crate::utxo::UtxoForestCounters,
            )> = Vec::new();
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::InitialSync { blocks, totals, .. } = event {
                    initial_sync_logs.push((*blocks, *totals));
                }
                Ok(())
            };
            assert_eq!(
                handle_node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            step_handle_node_until_with_log(
                &mut handle_node,
                deadline,
                |n| n.synced_connected_height == 120 && !n.compaction.is_running,
                &mut on_log,
            )
            .await;

            let counters = handle.snapshot().forest().counters;
            assert!(counters.prefetches_total > 0, "{counters:?}");
            assert_eq!(counters.block_connects_total, 120, "{counters:?}");
            assert!(counters.script_waits_total > 0, "{counters:?}");
            assert!(counters.flushes_total > 0, "{counters:?}");
            assert!(counters.flush_bytes_total > 0, "{counters:?}");
            assert!(counters.compactions_total > 0, "{counters:?}");
            assert!(counters.compaction_bytes_total > 0, "{counters:?}");
            assert!(counters.checkpoints_total > 0, "{counters:?}");
            assert_eq!(initial_sync_logs.len(), 1, "{initial_sync_logs:?}");
            assert_eq!(initial_sync_logs[0].0.get(), 120);
            assert_eq!(initial_sync_logs[0].1, counters);

            handle_node.shutdown(None).await.unwrap();
            peer_task.await.unwrap();
            owner.shutdown().await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn paused_connect_handles_chain_free_messages_and_ticks_locally_and_defers_chain_work() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 6, 906);

            let listener_a = tokio::net::TcpListener::bind("127.0.0.109:0")
                .await
                .unwrap();
            let addr_a = listener_a.local_addr().unwrap();
            let listener_b = tokio::net::TcpListener::bind("127.0.0.110:0")
                .await
                .unwrap();
            let addr_b = listener_b.local_addr().unwrap();

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_a).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_b).unwrap()),
                ],
            };
            let addrman =
                crate::addrman::AddrMan::new([16u8; 32], network, LoopbackOctetGroup::distinct());
            let mut handle_node = super::Node::new_with_handle(
                handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(906),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let connect_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle
                .set_connect_pause_gate(Some(connect_gate.clone()))
                .await
                .unwrap();

            let (a_start_paused_tx, a_start_paused_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_start_paused_tx, b_start_paused_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_pong_seen_tx, b_pong_seen_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_getheaders_after_inv_tx, b_getheaders_after_inv_rx) =
                tokio::sync::oneshot::channel::<()>();

            let (b_ready_tx, b_ready_rx) = tokio::sync::oneshot::channel::<()>();
            let blocks_a = blocks.clone();
            let peer_a = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener_a, 5001).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                let init_headers: Vec<_> = blocks_a[..4].iter().map(|b| b.header).collect();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&init_headers),
                )
                .await
                .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                b_ready_rx.await.unwrap();
                let mut b1 = Vec::new();
                blocks_a[0].encode(&mut b1);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b1)
                    .await
                    .unwrap();

                a_start_paused_rx.await.unwrap();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&[blocks_a[4].header]),
                )
                .await
                .unwrap();
                let mut b2 = Vec::new();
                blocks_a[1].encode(&mut b2);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b2)
                    .await
                    .unwrap();
                let mut b3 = Vec::new();
                blocks_a[2].encode(&mut b3);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b3)
                    .await
                    .unwrap();
                let mut b4 = Vec::new();
                blocks_a[3].encode(&mut b4);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b4)
                    .await
                    .unwrap();
                loop {
                    let payload = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                    let mut slice = payload.as_slice();
                    let count = usize::from(slice[0]);
                    slice = &slice[1..];
                    for _ in 0..count {
                        let mut hash_bytes = [0u8; 32];
                        hash_bytes.copy_from_slice(&slice[4..36]);
                        slice = &slice[36..];
                        if let Some(block) = blocks_a.iter().find(|b| {
                            AsRef::<[u8]>::as_ref(&b.header.hash()) == hash_bytes.as_slice()
                        }) {
                            let mut raw = Vec::new();
                            block.encode(&mut raw);
                            write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &raw)
                                .await
                                .unwrap();
                        }
                    }
                }
            });

            let blocks_b = blocks.clone();
            let peer_b = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener_b, 5002).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&[]),
                )
                .await
                .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::SENDHEADERS).await;
                b_ready_tx.send(()).unwrap();

                b_start_paused_rx.await.unwrap();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::MessageType::from_name("feefilter"),
                    &1000u64.to_le_bytes(),
                )
                .await
                .unwrap();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::MessageType::from_name("sendcmpct"),
                    &[0u8; 9],
                )
                .await
                .unwrap();
                write_v1_frame(&mut stream, network, crate::protocol::GETDATA, &[0u8])
                    .await
                    .unwrap();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::MessageType::from_name("tx"),
                    &[0u8; 4],
                )
                .await
                .unwrap();
                let mut tx_inv = Vec::new();
                tx_inv.push(1u8);
                tx_inv.extend_from_slice(&1u32.to_le_bytes());
                tx_inv.extend_from_slice(&[0x11u8; 32]);
                write_v1_frame(&mut stream, network, crate::protocol::INV, &tx_inv)
                    .await
                    .unwrap();
                let mut block_inv = Vec::new();
                block_inv.push(1u8);
                block_inv.extend_from_slice(&2u32.to_le_bytes());
                block_inv.extend_from_slice(blocks_b[5].header.hash().as_ref());
                write_v1_frame(&mut stream, network, crate::protocol::INV, &block_inv)
                    .await
                    .unwrap();
                let ping_nonce = 0xfeed_beef_u64;
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::PING,
                    &ping_nonce.to_le_bytes(),
                )
                .await
                .unwrap();
                let pong = read_until_command(&mut stream, crate::protocol::PONG).await;
                assert_eq!(pong, ping_nonce.to_le_bytes());
                b_pong_seen_tx.send(()).unwrap();

                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                b_getheaders_after_inv_tx.send(()).unwrap();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&[blocks_b[5].header]),
                )
                .await
                .unwrap();
                loop {
                    let payload = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                    let mut slice = payload.as_slice();
                    let count = usize::from(slice[0]);
                    slice = &slice[1..];
                    for _ in 0..count {
                        let mut hash_bytes = [0u8; 32];
                        hash_bytes.copy_from_slice(&slice[4..36]);
                        slice = &slice[36..];
                        if let Some(block) = blocks_b.iter().find(|b| {
                            AsRef::<[u8]>::as_ref(&b.header.hash()) == hash_bytes.as_slice()
                        }) {
                            let mut raw = Vec::new();
                            block.encode(&mut raw);
                            write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &raw)
                                .await
                                .unwrap();
                        }
                    }
                }
            });

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                handle_node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.in_flight_connect.is_some()
                    && n.connected.len() == 2
                    && n.connected.values().all(
                        |s| matches!(&s.sync, super::PeerSync::Synced(st) if st.has_sent_headers()),
                    )
            })
            .await;
            assert!(
                tokio::task::spawn_blocking({
                    let gate = connect_gate.clone();
                    move || gate.wait_until_entered(1, std::time::Duration::from_secs(5))
                })
                .await
                .unwrap()
            );

            b_start_paused_tx.send(()).unwrap();
            a_start_paused_tx.send(()).unwrap();
            let mut b_pong_seen_rx = Some(b_pong_seen_rx);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                if let Some(rx) = b_pong_seen_rx.as_mut()
                    && rx.try_recv().is_ok()
                {
                    b_pong_seen_rx = None;
                }
                b_pong_seen_rx.is_none()
                    && n.downloader_buffered_bytes() > 0
                    && n.deferred_chain_work.len() == 2
            })
            .await;
            assert_eq!(handle_node.synced_connected_height, 0);
            assert!(handle_node.in_flight_connect.is_some());

            let now = tokio::time::Instant::now();
            for session in handle_node.connected.values_mut() {
                session.meta.wake = Some(now);
            }
            handle_node.handle_timers(&mut on_log).await.unwrap();
            assert!(handle_node.in_flight_connect.is_some());
            assert_eq!(handle_node.deferred_chain_work.len(), 2);

            connect_gate.release();
            let mut b_getheaders_rx = Some(b_getheaders_after_inv_rx);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                if let Some(rx) = b_getheaders_rx.as_mut()
                    && rx.try_recv().is_ok()
                {
                    b_getheaders_rx = None;
                }
                b_getheaders_rx.is_none() && n.synced_connected_height == 6
            })
            .await;
            assert!(handle_node.deferred_chain_work.is_empty());
            assert_eq!(handle_node.receive_budget().global_receive_bytes(), 0);
            assert_eq!(handle.snapshot().tip().height(), 6);

            peer_a.abort();
            peer_b.abort();
            handle_node.shutdown(None).await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn deferred_chain_work_drops_entries_and_releases_permits_on_peer_disconnect() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 4, 907);

            let listener_a = tokio::net::TcpListener::bind("127.0.0.111:0")
                .await
                .unwrap();
            let addr_a = listener_a.local_addr().unwrap();
            let listener_b = tokio::net::TcpListener::bind("127.0.0.112:0")
                .await
                .unwrap();
            let addr_b = listener_b.local_addr().unwrap();

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_a).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_b).unwrap()),
                ],
            };
            let addrman =
                crate::addrman::AddrMan::new([17u8; 32], network, LoopbackOctetGroup::distinct());
            let mut handle_node = super::Node::new_with_handle(
                handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(907),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let connect_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle
                .set_connect_pause_gate(Some(connect_gate.clone()))
                .await
                .unwrap();

            let (b_send_deferred_tx, b_send_deferred_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_send_late_wtxid_tx, b_send_late_wtxid_rx) =
                tokio::sync::oneshot::channel::<()>();

            let (b_ready_tx, b_ready_rx) = tokio::sync::oneshot::channel::<()>();
            let blocks_a = blocks.clone();
            let peer_a = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener_a, 5011).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                let init_headers: Vec<_> = blocks_a[..2].iter().map(|b| b.header).collect();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&init_headers),
                )
                .await
                .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                b_ready_rx.await.unwrap();
                let mut b1 = Vec::new();
                blocks_a[0].encode(&mut b1);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b1)
                    .await
                    .unwrap();
                stream
            });

            let blocks_b = blocks.clone();
            let peer_b = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener_b, 5012).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&[]),
                )
                .await
                .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::SENDHEADERS).await;
                b_ready_tx.send(()).unwrap();

                b_send_deferred_rx.await.unwrap();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&[blocks_b[2].header]),
                )
                .await
                .unwrap();

                b_send_late_wtxid_rx.await.unwrap();
                write_v1_frame(&mut stream, network, crate::protocol::WTXIDRELAY, &[])
                    .await
                    .unwrap();
                stream
            });

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                handle_node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.in_flight_connect.is_some()
                    && n.connected.len() == 2
                    && n.connected.values().all(
                        |s| matches!(&s.sync, super::PeerSync::Synced(st) if st.has_sent_headers()),
                    )
            })
            .await;
            assert!(
                tokio::task::spawn_blocking({
                    let gate = connect_gate.clone();
                    move || gate.wait_until_entered(1, std::time::Duration::from_secs(5))
                })
                .await
                .unwrap()
            );

            b_send_deferred_tx.send(()).unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.deferred_chain_work.len() == 1
            })
            .await;
            assert!(handle_node.receive_budget().global_receive_bytes() > 0);

            b_send_late_wtxid_tx.send(()).unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| n.connected.len() == 1).await;
            assert!(handle_node.in_flight_connect.is_some());
            assert!(handle_node.deferred_chain_work.is_empty());
            assert_eq!(handle_node.receive_budget().global_receive_bytes(), 0);

            connect_gate.release();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.synced_connected_height == 1
            })
            .await;
            assert_eq!(handle.snapshot().tip().height(), 2);

            handle_node.shutdown(None).await.unwrap();
            let _ = peer_a.await.unwrap();
            let _ = peer_b.await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn deferred_headers_reorg_applies_before_starting_next_buffered_batch() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let branch_a = mine_regtest_chain(genesis, 1, 3, 908);
            let fork_tail = mine_regtest_chain(branch_a[0].header, 2, 3, 909);

            let listener_a = tokio::net::TcpListener::bind("127.0.0.113:0")
                .await
                .unwrap();
            let addr_a = listener_a.local_addr().unwrap();
            let listener_b = tokio::net::TcpListener::bind("127.0.0.114:0")
                .await
                .unwrap();
            let addr_b = listener_b.local_addr().unwrap();

            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_a).unwrap()),
                    super::PeerTarget::Address(crate::net::PeerAddress::new(addr_b).unwrap()),
                ],
            };
            let addrman =
                crate::addrman::AddrMan::new([18u8; 32], network, LoopbackOctetGroup::distinct());
            let mut handle_node = super::Node::new_with_handle(
                handle.clone(),
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(908),
                &mode,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap();

            let connect_gate = crate::block_decode_pool::DecodePauseGate::new_paused();
            handle
                .set_connect_pause_gate(Some(connect_gate.clone()))
                .await
                .unwrap();

            let (a_send_b1_tx, a_send_b1_rx) = tokio::sync::oneshot::channel::<()>();
            let (a_send_b2_tx, a_send_b2_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_got_getheaders_tx, b_got_getheaders_rx) = tokio::sync::oneshot::channel::<()>();
            let (b_send_fork_tx, b_send_fork_rx) = tokio::sync::oneshot::channel::<()>();

            let peer_a_blocks = branch_a.clone();
            let peer_a = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener_a, 5021).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                let init_headers: Vec<_> = peer_a_blocks.iter().map(|b| b.header).collect();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&init_headers),
                )
                .await
                .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                a_send_b1_rx.await.unwrap();
                let mut b1 = Vec::new();
                peer_a_blocks[0].encode(&mut b1);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b1)
                    .await
                    .unwrap();

                a_send_b2_rx.await.unwrap();
                let mut b2 = Vec::new();
                peer_a_blocks[1].encode(&mut b2);
                write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &b2)
                    .await
                    .unwrap();
                stream
            });

            let peer_b_fork = fork_tail.clone();
            let peer_b = tokio::spawn(async move {
                let mut stream = handshake_v1_peer(listener_b, 5022).await;
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&[]),
                )
                .await
                .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::SENDHEADERS).await;

                let mut fork_inv = Vec::new();
                fork_inv.push(1u8);
                fork_inv.extend_from_slice(&2u32.to_le_bytes());
                fork_inv.extend_from_slice(peer_b_fork[2].header.hash().as_ref());
                write_v1_frame(&mut stream, network, crate::protocol::INV, &fork_inv)
                    .await
                    .unwrap();
                let _ = read_until_command(&mut stream, crate::protocol::GETHEADERS).await;
                b_got_getheaders_tx.send(()).unwrap();

                b_send_fork_rx.await.unwrap();
                let fork_headers: Vec<_> = peer_b_fork.iter().map(|b| b.header).collect();
                write_v1_frame(
                    &mut stream,
                    network,
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&fork_headers),
                )
                .await
                .unwrap();
                loop {
                    let payload = read_until_command(&mut stream, crate::protocol::GETDATA).await;
                    let mut slice = payload.as_slice();
                    let count = usize::from(slice[0]);
                    slice = &slice[1..];
                    for _ in 0..count {
                        let mut hash_bytes = [0u8; 32];
                        hash_bytes.copy_from_slice(&slice[4..36]);
                        slice = &slice[36..];
                        if let Some(block) = peer_b_fork.iter().find(|b| {
                            AsRef::<[u8]>::as_ref(&b.header.hash()) == hash_bytes.as_slice()
                        }) {
                            let mut raw = Vec::new();
                            block.encode(&mut raw);
                            write_v1_frame(&mut stream, network, crate::protocol::BLOCK, &raw)
                                .await
                                .unwrap();
                        }
                    }
                }
            });

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            assert_eq!(
                handle_node.drive_dials(&mut on_log).unwrap(),
                super::DriveDialsOutcome::NoDrop
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut b_ready_rx = Some(b_got_getheaders_rx);
            step_handle_node_until(&mut handle_node, deadline, |n| {
                if let Some(rx) = b_ready_rx.as_mut()
                    && rx.try_recv().is_ok()
                {
                    b_ready_rx = None;
                }
                b_ready_rx.is_none() && n.connected.len() == 2 && n.tip().height() == 3
            })
            .await;

            a_send_b1_tx.send(()).unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.in_flight_connect.is_some()
            })
            .await;
            assert!(
                tokio::task::spawn_blocking({
                    let gate = connect_gate.clone();
                    move || gate.wait_until_entered(1, std::time::Duration::from_secs(5))
                })
                .await
                .unwrap()
            );

            a_send_b2_tx.send(()).unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.downloader_buffered_bytes() > 0
            })
            .await;

            b_send_fork_tx.send(()).unwrap();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.deferred_chain_work.len() == 1
            })
            .await;

            connect_gate.release();
            step_handle_node_until(&mut handle_node, deadline, |n| {
                n.synced_connected_height == 4
            })
            .await;
            assert_eq!(handle.snapshot().tip().height(), 4);
            assert_eq!(handle.snapshot().tip().hash(), fork_tail[2].header.hash());
            assert!(handle_node.deferred_chain_work.is_empty());

            peer_b.abort();
            handle_node.shutdown(None).await.unwrap();
            let _ = peer_a.await.unwrap();
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn node_answers_peers_and_holds_chain_messages_while_a_compaction_is_paused() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let blocks = mine_regtest_chain(network.genesis(), 1, 21, 921);
            let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
            let (storage, chain) = crate::chain_owner::test_support::chain_before_first_compaction(
                &blocks[..20],
                &headers[..20],
            );
            let compacting_height = chain.connected_height() + 1;
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [92u8; 32],
                        network,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(92),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            node.ensure_decode_pool().unwrap();

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let peer = crate::peer_manager::PeerId::new(1);
            let synced = make_synced_on_handle(
                &node.chain,
                crate::pow::chain_work_min(network),
                crate::headerssync::Salt::new([9, 2], 0),
                crate::fixtures::CLOCK,
                std::time::Instant::now(),
            )
            .await;
            let mut outbox = insert_synthetic_peer(
                &mut node,
                peer,
                "127.0.0.162:18444".parse().unwrap(),
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced),
            );
            node.tick_peer(peer, &mut on_log).await.unwrap();
            let in_flight = node.downloader.peer_in_flight_heights(peer);
            assert!(in_flight.starts_with(&[compacting_height, compacting_height + 1]));

            let lost = crate::peer_manager::PeerId::new(2);
            let syncing = node
                .chain
                .node_new_syncing(
                    crate::pow::chain_work_min(network),
                    crate::headerssync::Salt::new([9, 3], 0),
                    0,
                )
                .await
                .unwrap();

            let commit = storage.pause_next(
                crate::storage::FileId::Superblock,
                crate::storage::Operation::Sync,
            );
            let block_message = |height: usize| {
                let mut payload = Vec::new();
                blocks[height - 1].encode(&mut payload);
                test_message(crate::protocol::BLOCK, &payload)
            };
            node.handle_peer_message_with_permit(
                peer,
                block_message(compacting_height),
                None,
                &mut on_log,
            )
            .await
            .unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
            step_handle_node_until(&mut node, deadline, |node| node.in_flight_connect.is_some())
                .await;
            let held_commit = commit.wait();
            node.handle_peer_message_with_permit(
                peer,
                test_message(
                    crate::protocol::HEADERS,
                    &encode_headers_payload(&headers[20..]),
                ),
                None,
                &mut on_log,
            )
            .await
            .unwrap();
            assert_eq!(node.deferred_chain_work.len(), 1);

            let lost_outbox = insert_synthetic_peer(
                &mut node,
                lost,
                "127.0.0.163:18444".parse().unwrap(),
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Syncing(syncing),
            );
            drop(lost_outbox);
            node.handle_peer_message_with_permit(
                lost,
                test_message(crate::protocol::HEADERS, &[0]),
                None,
                &mut on_log,
            )
            .await
            .unwrap();
            node.tick_peer(lost, &mut on_log).await.unwrap();
            assert_eq!(node.deferred_message_count(lost), 1);
            assert!(node.has_deferred_locator_tick(lost));

            let paused = storage.pause_next(
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Sync,
            );
            drop(held_commit);
            step_handle_node_until(&mut node, deadline, |node| {
                node.synced_connected_height == compacting_height
            })
            .await;
            let held_compaction = paused.wait();
            assert!(node.in_flight_connect.is_none());
            assert!(node.compaction.is_running);
            assert!(node.downloader.is_connect_paused());
            assert!(!node.connected.contains_key(&lost));
            assert_eq!(node.deferred_message_count(peer), 1);
            assert_eq!(node.deferred_chain_work.len(), 1);
            assert_eq!(node.tip().height(), 20);

            while outbox.try_recv().is_ok() {}
            let nonce = 0x0102_0304_0506_0708_u64;
            for message in [
                block_message(compacting_height + 1),
                test_message(crate::protocol::PING, &nonce.to_le_bytes()),
            ] {
                node.handle_peer_message_with_permit(peer, message, None, &mut on_log)
                    .await
                    .unwrap();
            }
            assert!(matches!(
                outbox.try_recv(),
                Ok(crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::Pong(answered)
                )) if answered == nonce
            ));
            step_handle_node_until(&mut node, deadline, |node| {
                node.downloader.buffered_count() == 1
            })
            .await;
            assert!(node.in_flight_connect.is_none());
            assert_eq!(node.synced_connected_height, compacting_height);

            drop(held_compaction);
            step_handle_node_until(&mut node, deadline, |node| {
                node.synced_connected_height == compacting_height + 1 && !node.compaction.is_running
            })
            .await;
            assert_eq!(node.tip().height(), 21);
            assert!(node.deferred_chain_work.is_empty());
            assert!(!node.downloader.is_connect_paused());
            node.shutdown(None).await.unwrap();
        });
    }

    #[test]
    fn a_failed_compaction_stops_the_node() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let blocks = mine_regtest_chain(network.genesis(), 1, 20, 922);
            let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
            let (storage, chain) =
                crate::chain_owner::test_support::chain_before_first_compaction(&blocks, &headers);
            let height = std::num::NonZeroUsize::new(chain.connected_height() + 1).unwrap();
            let position = chain.block_position(height).unwrap();
            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [93u8; 32],
                        network,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(93),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let commit = storage.pause_next(
                crate::storage::FileId::Superblock,
                crate::storage::Operation::Sync,
            );
            let mut raw = Vec::new();
            blocks[height.get() - 1].encode(&mut raw);
            let checked = crate::block::CheckedBlock::decode_raw(position, &raw).unwrap();
            let connected = node
                .chain
                .start_node_connect_blocks(Box::new(checked), Vec::new())
                .await
                .unwrap();
            let held_commit = commit.wait();
            storage.fail_next(
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Sync,
            );
            drop(held_commit);
            assert!(matches!(
                connected.await.unwrap(),
                crate::chain_owner::NodeConnectBlocksOutcome::Connected { .. }
            ));
            node.synced_connected_height = node.connected_height();

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let stop =
                tokio::time::timeout(std::time::Duration::from_secs(10), node.run(&mut on_log))
                    .await
                    .expect("the node must stop");
            assert!(matches!(stop, super::RunStop::Storage(_)));
            node.drain_background().await;
        });
    }

    #[test]
    fn window_positions_stay_contiguous_across_connect_partial_invalid_and_reorg() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let b1 = mine_regtest_block(1, genesis, 911);
            let b2 = mine_regtest_block(2, b1.header, 912);
            let bad_spend = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x55; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let b3_valid_template = mine_regtest_block(3, b2.header, 913);
            let b3_bad = mine_regtest_block_with_txs(
                b2.header,
                crate::block::Transactions {
                    first: b3_valid_template
                        .transactions
                        .as_ref()
                        .unwrap()
                        .first
                        .clone(),
                    rest: vec![bad_spend],
                },
            );
            let b4 = mine_regtest_block(4, b3_bad.header, 914);

            let mut chain = crate::chain::Chain::new(network);
            let payload = encode_headers_payload(&[b1.header, b2.header, b3_bad.header, b4.header]);
            let clock = u64::from(b4.header.time) + 10;
            chain
                .extend(
                    crate::protocol::Headers::decode(&mut payload.as_slice()).unwrap(),
                    clock,
                )
                .unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    crate::addrman::AddrMan::new(
                        [91u8; 32],
                        network,
                        LoopbackOctetGroup::distinct(),
                    ),
                ),
                DetRng(91),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );

            let start = std::time::Instant::now();
            let work_min = crate::pow::chain_work_min(network);
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            let id1 = crate::peer_manager::PeerId::new(1);
            let addr1: std::net::SocketAddr = "127.0.0.161:18444".parse().unwrap();
            let s1 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([9, 1], 0),
                clock,
                start,
            )
            .await;
            let _rx1 = insert_synthetic_peer(
                &mut node,
                id1,
                addr1,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s1),
            );
            assert_eq!(
                node.tick_peer_once(id1, &mut on_log).await.unwrap(),
                super::PeerTickOutcome::Active
            );
            assert_eq!(node.first_missing_window_height(1, 4), Some(1));
            assert!(
                !node
                    .schedule_block_downloads(None, &mut on_log)
                    .await
                    .unwrap()
            );
            assert_eq!(
                node.window_positions.keys().copied().collect::<Vec<_>>(),
                vec![1, 2, 3, 4]
            );
            assert_eq!(node.first_missing_window_height(1, 4), None);
            assert_eq!(node.first_missing_window_height(1, 6), Some(5));
            assert!(!node.pending_schedule);

            assert!(
                !node
                    .schedule_block_downloads(None, &mut on_log)
                    .await
                    .unwrap()
            );
            assert_eq!(
                node.window_positions.keys().copied().collect::<Vec<_>>(),
                vec![1, 2, 3, 4]
            );

            let msg_b1 = test_message(crate::protocol::BLOCK, &encode_block_payload(&b1));
            node.handle_peer_message(id1, msg_b1, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_height(), 1);
            assert_eq!(
                node.window_positions.keys().copied().collect::<Vec<_>>(),
                vec![2, 3, 4]
            );
            assert_eq!(node.first_missing_window_height(2, 4), None);

            let msg_b3 = test_message(crate::protocol::BLOCK, &encode_block_payload(&b3_bad));
            node.handle_peer_message(id1, msg_b3, &mut on_log)
                .await
                .unwrap();
            let msg_b4 = test_message(crate::protocol::BLOCK, &encode_block_payload(&b4));
            node.handle_peer_message(id1, msg_b4, &mut on_log)
                .await
                .unwrap();
            let msg_b2 = test_message(crate::protocol::BLOCK, &encode_block_payload(&b2));
            node.handle_peer_message(id1, msg_b2, &mut on_log)
                .await
                .unwrap();
            assert_eq!(node.connected_height(), 2);
            assert!(!node.connected.contains_key(&id1));
            assert_eq!(
                node.window_positions.keys().copied().collect::<Vec<_>>(),
                vec![3, 4]
            );
            assert_eq!(node.first_missing_window_height(3, 4), None);

            let id2 = crate::peer_manager::PeerId::new(2);
            let addr2: std::net::SocketAddr = "127.0.0.162:18444".parse().unwrap();
            let s2 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([9, 2], 0),
                clock,
                start,
            )
            .await;
            let _rx2 = insert_synthetic_peer(
                &mut node,
                id2,
                addr2,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s2),
            );
            node.tick_peer(id2, &mut on_log).await.unwrap();

            let fork_blocks = mine_regtest_chain(b2.header, 3, 3, 991);
            let fork_headers = [
                fork_blocks[0].header,
                fork_blocks[1].header,
                fork_blocks[2].header,
            ];
            let fork_msg = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&fork_headers),
            );
            node.handle_peer_message(id2, fork_msg, &mut on_log)
                .await
                .unwrap();
            let empty_hdrs = test_message(crate::protocol::HEADERS, &[0]);
            node.handle_peer_message(id2, empty_hdrs, &mut on_log)
                .await
                .unwrap();
            let id3 = crate::peer_manager::PeerId::new(3);
            let addr3: std::net::SocketAddr = "127.0.0.163:18444".parse().unwrap();
            let s3 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([9, 3], 0),
                clock,
                start,
            )
            .await;
            let _rx3 = insert_synthetic_peer(
                &mut node,
                id3,
                addr3,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(s3),
            );
            node.tick_peer(id3, &mut on_log).await.unwrap();
            let fork_msg_a = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&fork_headers),
            );
            node.handle_peer_message(id3, fork_msg_a, &mut on_log)
                .await
                .unwrap();
            let fork_msg_b = test_message(
                crate::protocol::HEADERS,
                &encode_headers_payload(&fork_headers),
            );
            node.handle_peer_message(id3, fork_msg_b, &mut on_log)
                .await
                .unwrap();

            assert_eq!(node.tip().height(), 5);
            assert_eq!(node.connected_height(), 2);
            assert_eq!(
                node.window_positions.keys().copied().collect::<Vec<_>>(),
                vec![3, 4, 5]
            );
            assert_eq!(node.first_missing_window_height(3, 5), None);
            assert_eq!(
                node.window_positions.get(&3).unwrap().hash(),
                fork_blocks[0].header.hash()
            );
            assert_eq!(
                node.window_positions.get(&5).unwrap().hash(),
                fork_blocks[2].header.hash()
            );

            node.prune_window_positions_through(4);
            assert_eq!(
                node.window_positions.keys().copied().collect::<Vec<_>>(),
                vec![5]
            );
            assert_eq!(node.first_missing_window_height(5, 5), None);
            node.prune_window_positions_through(5);
            assert!(node.window_positions.is_empty());
            assert_eq!(node.first_missing_window_height(6, 8), Some(6));
        });
    }

    #[test]
    fn a_signet_seed_node_address_goes_to_addrman_only_in_automatic_mode() {
        runtime().block_on(async {
            let network = crate::fixtures::mutinynet();
            let chain = crate::chain_owner::test_support::TestChain::from_chain(
                crate::chain::Chain::new(network),
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::default();
            let seed = crate::config::signet_seed_node("45.79.52.207:39000").unwrap();
            let target = crate::config::peer_target("127.0.0.1", network).unwrap();
            for (mode, seeded) in [
                (
                    super::PeerMode::ConnectOnly {
                        peers: vec![target],
                    },
                    false,
                ),
                (
                    super::PeerMode::Automatic {
                        manual_peers: Vec::new(),
                    },
                    true,
                ),
            ] {
                let addrman =
                    crate::addrman::AddrMan::new([18; 32], network, LoopbackOctetGroup::distinct());
                let policy = mode.build_policy(Vec::new()).unwrap();
                let mut node = new_test_node(
                    &chain,
                    crate::peer_manager::PeerManager::new(policy, addrman),
                    DetRng(18),
                    &mode,
                    crate::net::Transport::V1Only,
                    &metrics,
                    &rpc_peers,
                    &rpc_stale_tip,
                    None,
                )
                .with_signet_seed_nodes(Vec::new());
                assert!(node.seed.is_none());
                node = node.with_signet_seed_nodes(vec![seed.clone()]);
                assert_eq!(node.seed.is_some(), seeded);
                if seeded {
                    let mut destinations = Vec::new();
                    let mut on_log = |event: &crate::logging::Event<'_>| {
                        if let crate::logging::Event::Dial { destination, .. } = event {
                            destinations.push(destination.to_string());
                        }
                        Ok(())
                    };
                    node.drive_seeds(
                        tokio::time::Instant::now(),
                        crate::net::clock(),
                        &mut on_log,
                    )
                    .unwrap();
                    let event = node.inbox_rx.recv().await.unwrap();
                    node.handle_conn_event(event, &mut on_log).await.unwrap();
                    assert_eq!(destinations[0], "45.79.52.207:39000");
                    let address = "45.79.52.207:39000"
                        .parse::<std::net::SocketAddr>()
                        .unwrap();
                    assert!(node.peer_manager.addrman().get(address).is_some());
                }
                node.drain_background().await;
            }
        });
    }

    #[derive(Default)]
    struct ControlState {
        rpc_peers: super::RpcPeers,
        rpc_stale_tip: super::RpcStaleTip,
        logged: std::cell::RefCell<Vec<String>>,
    }

    impl ControlState {
        fn log(&self, event: &crate::logging::Event<'_>) -> Result<(), std::io::Error> {
            let line = match event {
                crate::logging::Event::Dial {
                    destination, role, ..
                } => {
                    let role = role.map_or("seed", crate::peer_manager::PeerRole::name);
                    format!("dial {destination} {role}")
                }
                crate::logging::Event::End {
                    destination,
                    reason,
                    wait,
                } => format!("end {destination} {reason} {}", wait.as_secs()),
                _ => return Ok(()),
            };
            self.logged.borrow_mut().push(line);
            Ok(())
        }

        fn take_log(&self) -> Vec<String> {
            std::mem::take(&mut *self.logged.borrow_mut())
        }
    }

    type ControlledNode<'a> = super::Node<'a, LoopbackOctetGroup, DetRng>;

    fn controlled_node<'a>(
        chain: &crate::chain_owner::test_support::TestChain,
        metrics: &'a crate::metrics::Metrics,
        state: &'a ControlState,
        mode: &super::PeerMode,
        transport: crate::net::Transport,
    ) -> ControlledNode<'a> {
        let addrman = crate::addrman::AddrMan::new(
            [55u8; 32],
            crate::chainparams::Network::Regtest,
            LoopbackOctetGroup::distinct(),
        );
        new_test_node(
            chain,
            crate::peer_manager::PeerManager::new(mode.build_policy(Vec::new()).unwrap(), addrman),
            DetRng(550),
            mode,
            transport,
            metrics,
            &state.rpc_peers,
            &state.rpc_stale_tip,
            None,
        )
    }

    async fn command<T: Send + 'static>(
        node: &mut ControlledNode<'_>,
        state: &ControlState,
        make: impl FnOnce(crate::peer_control::Reply<T>) -> crate::peer_control::Command
        + Send
        + 'static,
    ) -> T {
        let (controller, mut commands) = crate::peer_control::channel();
        let call = tokio::spawn(async move { controller.call(make).await });
        let command = std::future::poll_fn(|context| commands.poll_next(context))
            .await
            .unwrap();
        node.handle_peer_command(command, &mut |event| state.log(event))
            .await
            .unwrap();
        call.await.unwrap().unwrap()
    }

    async fn add_node(
        node: &mut ControlledNode<'_>,
        state: &ControlState,
        text: &str,
        mode: crate::peer_control::AddNodeMode,
        v2: Option<bool>,
    ) -> Result<(), crate::peer_control::AddNodeError> {
        let target = peer_target(text);
        command(node, state, move |reply| {
            crate::peer_control::Command::AddNode {
                target,
                mode,
                v2,
                reply,
            }
        })
        .await
    }

    async fn remove_node(
        node: &mut ControlledNode<'_>,
        state: &ControlState,
        text: &str,
    ) -> Result<(), crate::peer_control::NotFound> {
        let target = peer_target(text);
        command(node, state, move |reply| {
            crate::peer_control::Command::RemoveNode { target, reply }
        })
        .await
    }

    async fn added_nodes(
        node: &mut ControlledNode<'_>,
        state: &ControlState,
    ) -> Vec<(String, Option<String>)> {
        command(node, state, |reply| {
            crate::peer_control::Command::AddedNodes { reply }
        })
        .await
        .into_iter()
        .map(|added| {
            (
                added.target.to_string(),
                added.address.map(|address| address.to_string()),
            )
        })
        .collect()
    }

    async fn disconnect(
        node: &mut ControlledNode<'_>,
        state: &ControlState,
        peer: crate::peer_control::PeerSelector,
    ) -> Result<(), crate::peer_control::NotFound> {
        command(node, state, move |reply| {
            crate::peer_control::Command::Disconnect { peer, reply }
        })
        .await
    }

    async fn ban(
        node: &mut ControlledNode<'_>,
        state: &ControlState,
        text: &str,
    ) -> Result<(), crate::ban::BanError> {
        let target = crate::ban::BanTarget::parse(text).unwrap();
        command(node, state, move |reply| {
            crate::peer_control::Command::Ban {
                target,
                time: crate::ban::BanTime::default(),
                reply,
            }
        })
        .await
    }

    async fn unban(
        node: &mut ControlledNode<'_>,
        state: &ControlState,
        text: &str,
    ) -> Result<(), crate::peer_control::NotFound> {
        let target = crate::ban::BanTarget::parse(text).unwrap();
        command(node, state, move |reply| {
            crate::peer_control::Command::Unban { target, reply }
        })
        .await
    }

    fn peer_target(text: &str) -> super::PeerTarget {
        crate::config::peer_target(text, crate::chainparams::Network::Regtest).unwrap()
    }

    fn connect_dialed(
        node: &mut ControlledNode<'_>,
        text: &str,
        role: crate::peer_manager::PeerRole,
    ) -> (
        crate::peer_manager::PeerId,
        tokio::sync::mpsc::Receiver<crate::net::OwnerToConn>,
    ) {
        let destination = peer_target(text).destination();
        let peer_id = *node
            .pending_dials
            .iter()
            .find(|(_, pending)| pending.destination == destination)
            .unwrap()
            .0;
        let pending = node.pending_dials.remove(&peer_id).unwrap();
        pending.handle.abort();
        let salt = crate::headerssync::Salt::new([1, 2], 0);
        let waiting = crate::net_processing::WaitingState::new(salt, 0);
        let rx = insert_synthetic_peer(
            node,
            peer_id,
            text.parse().unwrap(),
            role,
            pending.manual_index,
            super::PeerSync::Waiting(waiting),
        );
        (peer_id, rx)
    }

    async fn fail_dial(node: &mut ControlledNode<'_>, state: &ControlState, text: &str) {
        let destination = peer_target(text).destination();
        let (&peer_id, pending) = node
            .pending_dials
            .iter()
            .find(|(_, pending)| pending.destination == destination)
            .unwrap();
        pending.handle.abort();
        node.handle_conn_event(
            crate::net::ConnToOwner::DialFailed {
                peer_id,
                destination,
                role: crate::peer_manager::PeerRole::Manual,
                handshake_sent: Vec::new(),
                handshake_received: Vec::new(),
                error: crate::net::HandshakeError::Closed,
            },
            &mut |event| state.log(event),
        )
        .await
        .unwrap();
    }

    const KEEP: crate::peer_control::AddNodeMode = crate::peer_control::AddNodeMode::Keep;
    const ONCE: crate::peer_control::AddNodeMode = crate::peer_control::AddNodeMode::Once;
    const MANUAL: crate::peer_manager::PeerRole = crate::peer_manager::PeerRole::Manual;

    #[test]
    fn an_added_node_is_dialed_kept_after_a_disconnect_and_removed() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let state = ControlState::default();
            let mode = super::PeerMode::Standalone;
            let v2 = crate::net::Transport::V2FallbackV1;
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v2);
            let node = &mut node;
            let text = "127.0.0.1:1";
            assert_eq!(added_nodes(node, &state).await, []);
            assert_eq!(add_node(node, &state, text, KEEP, None).await, Ok(()));
            assert_eq!(state.take_log(), ["dial 127.0.0.1:1 manual"]);
            assert_eq!(
                added_nodes(node, &state).await,
                [(String::from(text), None)]
            );
            assert_eq!(
                add_node(node, &state, text, KEEP, None).await,
                Err(crate::peer_control::AddNodeError::AlreadyAdded)
            );

            let (peer_id, _outbox) = connect_dialed(node, text, MANUAL);
            assert_eq!(
                added_nodes(node, &state).await,
                [(String::from(text), Some(String::from(text)))]
            );
            let unknown = crate::peer_manager::PeerId::new(peer_id.get() + 1);
            for selector in [
                crate::peer_control::PeerSelector::Id(unknown),
                crate::peer_control::PeerSelector::Target(peer_target("127.0.0.1:2")),
                crate::peer_control::PeerSelector::Target(peer_target("localhost:1")),
            ] {
                assert_eq!(
                    disconnect(node, &state, selector).await,
                    Err(crate::peer_control::NotFound)
                );
            }
            assert_eq!(node.connected_count(), 1);
            let selector = crate::peer_control::PeerSelector::Id(peer_id);
            assert_eq!(disconnect(node, &state, selector.clone()).await, Ok(()));
            assert_eq!(
                state.take_log(),
                ["end 127.0.0.1:1 disconnect requested over RPC 5"]
            );
            assert!(state.rpc_peers.borrow().is_empty());
            assert_eq!(
                disconnect(node, &state, selector).await,
                Err(crate::peer_control::NotFound)
            );
            assert!(node.manual_targets[0].retry_at().is_some());

            assert_eq!(add_node(node, &state, text, ONCE, None).await, Ok(()));
            assert_eq!(state.take_log(), ["dial 127.0.0.1:1 manual"]);
            fail_dial(node, &state, text).await;
            assert_eq!(added_nodes(node, &state).await.len(), 1);

            assert_eq!(remove_node(node, &state, text).await, Ok(()));
            assert_eq!(
                remove_node(node, &state, text).await,
                Err(crate::peer_control::NotFound)
            );
            assert_eq!(added_nodes(node, &state).await, []);
            assert!(node.peer_manager.manual_peers().is_empty());
            state.take_log();
            let outcome = node.drive_dials(&mut |event| state.log(event)).unwrap();
            assert_eq!(outcome, super::DriveDialsOutcome::NoDrop);
            assert_eq!(state.take_log(), Vec::<String>::new());
        });
    }

    #[test]
    fn setnetworkactive_toggles_flag_disconnects_peers_aborts_dials_and_resumes() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let state = ControlState::default();
            let mode = super::PeerMode::Standalone;
            let v1 = crate::net::Transport::V1Only;
            let (controller, commands) = crate::peer_control::channel();
            let mut node =
                controlled_node(&chain, &metrics, &state, &mode, v1).with_peer_commands(commands);
            let node = &mut node;

            assert!(controller.is_network_active());
            assert_eq!(
                add_node(node, &state, "127.0.0.1:1", KEEP, None).await,
                Ok(())
            );
            let (_peer_id, _outbox) = connect_dialed(node, "127.0.0.1:1", MANUAL);
            assert_eq!(
                add_node(node, &state, "127.0.0.1:2", KEEP, None).await,
                Ok(())
            );
            assert_eq!(
                add_node(node, &state, "127.0.0.1:3", ONCE, None).await,
                Ok(())
            );
            assert_eq!(node.connected_count(), 1);
            assert_eq!(node.pending_dials.len(), 2);

            let (inbound_tx, _inbound_rx) = tokio::sync::mpsc::channel(1);
            let inbound_id = node.allocate_peer_id();
            assert_eq!(
                node.pending_inbounds.insert(
                    inbound_id,
                    super::PendingInboundTask {
                        tx: inbound_tx,
                        handle: tokio::spawn(std::future::pending()),
                    },
                ),
                super::PendingInboundInsert::BelowCap
            );
            state.take_log();

            let active = command(node, &state, |reply| {
                crate::peer_control::Command::SetNetworkActive {
                    active: false,
                    reply,
                }
            })
            .await;
            assert!(!active);
            assert!(!controller.is_network_active());
            assert_eq!(node.connected_count(), 0);
            assert!(node.pending_dials.is_empty());
            assert!(node.pending_inbounds.is_empty());
            assert_eq!(added_nodes(node, &state).await.len(), 2);
            assert_eq!(node.manual_targets.len(), 2);
            assert!(
                node.manual_targets
                    .iter()
                    .all(|(_, target)| target.is_idle())
            );

            assert_eq!(
                add_node(node, &state, "127.0.0.1:4", ONCE, None).await,
                Ok(())
            );
            assert_eq!(node.manual_targets.len(), 2);
            assert!(node.pending_dials.is_empty());

            let active_again = command(node, &state, |reply| {
                crate::peer_control::Command::SetNetworkActive {
                    active: false,
                    reply,
                }
            })
            .await;
            assert!(!active_again);

            let past_backoff = tokio::time::Instant::now() - std::time::Duration::from_secs(1);
            let idx = node
                .manual_targets
                .iter()
                .next()
                .map(|(idx, _)| idx)
                .unwrap();
            node.manual_targets[idx].activity = super::ManualTargetActivity::Backoff(past_backoff);
            let wake_while_inactive = node.next_wake();
            assert!(
                wake_while_inactive > past_backoff,
                "inactive node must not wake on elapsed manual backoff"
            );
            node.manual_targets[idx].activity = super::ManualTargetActivity::Idle;

            state.take_log();
            let outcome = node.drive_dials(&mut |event| state.log(event)).unwrap();
            assert_eq!(outcome, super::DriveDialsOutcome::NoDrop);
            assert!(node.pending_dials.is_empty());
            assert_eq!(state.take_log(), Vec::<String>::new());

            let active = command(node, &state, |reply| {
                crate::peer_control::Command::SetNetworkActive {
                    active: true,
                    reply,
                }
            })
            .await;
            assert!(active);
            assert!(controller.is_network_active());
            assert_eq!(node.pending_dials.len(), 2);
            node.abort_all_tasks();

            let inbound_chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let inbound_metrics = crate::metrics::Metrics::from_handle(&inbound_chain.handle);
            let node_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addrman = crate::addrman::AddrMan::new(
                [56u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(4)
            .unwrap();
            let mut inbound_node = new_test_node(
                &inbound_chain,
                crate::peer_manager::PeerManager::new(pm_config, addrman),
                DetRng(551),
                &mode,
                v1,
                &inbound_metrics,
                &state.rpc_peers,
                &state.rpc_stale_tip,
                None,
            )
            .with_p2p_listener(node_listener);
            assert!(inbound_node.should_poll_p2p_listener());
            let active = command(&mut inbound_node, &state, |reply| {
                crate::peer_control::Command::SetNetworkActive {
                    active: false,
                    reply,
                }
            })
            .await;
            assert!(!active);
            assert!(!inbound_node.should_poll_p2p_listener());
            let active = command(&mut inbound_node, &state, |reply| {
                crate::peer_control::Command::SetNetworkActive {
                    active: true,
                    reply,
                }
            })
            .await;
            assert!(active);
            assert!(inbound_node.should_poll_p2p_listener());
        });
    }

    #[test]
    fn telemetry_and_ping_commands_query_metrics_addrman_and_ping_idle_peers() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            metrics.received(crate::protocol::PING, 32);
            metrics.sent(crate::protocol::PONG, 48);

            let state = ControlState::default();
            let mode = super::PeerMode::Standalone;
            let v1 = crate::net::Transport::V1Only;
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);
            let node = &mut node;

            let totals = command(node, &state, |reply| {
                crate::peer_control::Command::NetTotals { reply }
            })
            .await;
            assert_eq!(totals.total_bytes_recv, 32);
            assert_eq!(totals.total_bytes_sent, 48);
            assert!(totals.time_millis > 0);

            let now_secs = node.now_secs(tokio::time::Instant::now());
            let v4: std::net::SocketAddr = "127.0.0.1:8333".parse().unwrap();
            let v6: std::net::SocketAddr = "[::1]:8333".parse().unwrap();
            let onion =
                crate::net::NetSocketAddr::new(crate::net::NetAddr::TorV3([5_u8; 32]), 8333);
            let source =
                crate::net::NetAddr::from(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            for addr in [
                crate::net::NetSocketAddr::from(v4),
                crate::net::NetSocketAddr::from(v6),
                onion,
            ] {
                assert!(node.peer_manager.add_addr(
                    crate::peer_manager::NewAddr {
                        addr,
                        services: 1,
                        last_seen_secs: now_secs,
                        source,
                        time_penalty_secs: 0,
                    },
                    now_secs,
                    &mut node.rng,
                ));
            }

            let info = command(node, &state, |reply| {
                crate::peer_control::Command::AddrManInfo { reply }
            })
            .await;
            assert_eq!(
                info.ipv4,
                crate::peer_control::NetworkCounts { new: 1, tried: 0 }
            );
            assert_eq!(
                info.ipv6,
                crate::peer_control::NetworkCounts { new: 1, tried: 0 }
            );
            assert_eq!(
                info.onion,
                crate::peer_control::NetworkCounts { new: 1, tried: 0 }
            );

            let all = command(node, &state, |reply| {
                crate::peer_control::Command::NodeAddresses {
                    limit: crate::peer_control::NodeAddressLimit::All,
                    network: None,
                    reply,
                }
            })
            .await;
            assert_eq!(all.len(), 3);

            let only_v4 = command(node, &state, |reply| {
                crate::peer_control::Command::NodeAddresses {
                    limit: crate::peer_control::NodeAddressLimit::All,
                    network: Some(crate::addr_relay::AddrNetwork::Ipv4),
                    reply,
                }
            })
            .await;
            assert_eq!(only_v4.len(), 1);
            assert_eq!(only_v4[0].addr, crate::net::NetSocketAddr::from(v4));

            let limited = command(node, &state, |reply| {
                crate::peer_control::Command::NodeAddresses {
                    limit: crate::peer_control::NodeAddressLimit::Max(
                        std::num::NonZeroU32::new(2).unwrap(),
                    ),
                    network: None,
                    reply,
                }
            })
            .await;
            assert_eq!(limited.len(), 2);

            assert_eq!(
                add_node(node, &state, "127.0.0.1:11", KEEP, None).await,
                Ok(())
            );
            let (_peer_id, mut outbox) = connect_dialed(node, "127.0.0.1:11", MANUAL);
            while outbox.try_recv().is_ok() {}

            command(node, &state, |reply| crate::peer_control::Command::Ping {
                reply,
            })
            .await;
            let sent = outbox.try_recv().unwrap();
            assert!(matches!(
                sent,
                crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::Ping(_))
            ));

            command(node, &state, |reply| crate::peer_control::Command::Ping {
                reply,
            })
            .await;
            assert!(outbox.try_recv().is_err());
        });
    }

    #[test]
    fn a_peer_dialed_by_name_is_found_by_its_name_and_by_its_address() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let mode = super::PeerMode::Standalone;
            let v1 = crate::net::Transport::V1Only;
            let (name, address) = ("name.test:1", "127.0.0.1:1");
            for selected in [name, address] {
                let state = ControlState::default();
                let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);
                let node = &mut node;
                assert_eq!(add_node(node, &state, address, ONCE, None).await, Ok(()));
                let (peer_id, _outbox) = connect_dialed(node, address, MANUAL);
                let session = node.connected.get_mut(&peer_id).unwrap();
                session.meta.destination = peer_target(name).destination();
                for other in ["other.test:1", "127.0.0.1:2"] {
                    let selector = crate::peer_control::PeerSelector::Target(peer_target(other));
                    assert_eq!(
                        disconnect(node, &state, selector).await,
                        Err(crate::peer_control::NotFound)
                    );
                }
                let selector = crate::peer_control::PeerSelector::Target(peer_target(selected));
                assert_eq!(disconnect(node, &state, selector).await, Ok(()));
                assert_eq!(node.connected_count(), 0);
            }
        });
    }

    #[test]
    fn a_onetry_or_removed_peer_leaves_its_slot_when_it_disconnects() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let state = ControlState::default();
            let mode = super::PeerMode::Standalone;
            let v1 = crate::net::Transport::V1Only;
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);
            let node = &mut node;
            let text = "127.0.0.1:1";
            assert_eq!(add_node(node, &state, text, ONCE, None).await, Ok(()));
            assert_eq!(add_node(node, &state, text, ONCE, None).await, Ok(()));
            assert_eq!(state.take_log(), ["dial 127.0.0.1:1 manual"]);
            assert_eq!(added_nodes(node, &state).await, []);
            fail_dial(node, &state, text).await;
            assert_eq!(
                state.take_log(),
                ["end 127.0.0.1:1 the peer closed the connection 0"]
            );
            assert_eq!(node.manual_targets.len(), 0);

            assert_eq!(add_node(node, &state, text, ONCE, None).await, Ok(()));
            let (peer_id, _outbox) = connect_dialed(node, text, MANUAL);
            assert_eq!(add_node(node, &state, text, ONCE, None).await, Ok(()));
            assert_eq!(
                remove_node(node, &state, text).await,
                Err(crate::peer_control::NotFound)
            );
            assert_eq!(add_node(node, &state, text, KEEP, None).await, Ok(()));
            assert_eq!(added_nodes(node, &state).await.len(), 1);
            assert_eq!(remove_node(node, &state, text).await, Ok(()));
            assert_eq!(added_nodes(node, &state).await, []);
            assert_eq!(node.connected_count(), 1);
            let selector = crate::peer_control::PeerSelector::Id(peer_id);
            assert_eq!(disconnect(node, &state, selector).await, Ok(()));
            assert_eq!(node.manual_targets.len(), 0);

            state.take_log();
            assert_eq!(
                add_node(node, &state, "name.test:1", ONCE, None).await,
                Ok(())
            );
            assert_eq!(state.take_log(), ["dial name.test:1 manual"]);
            assert_eq!(node.peer_manager.named_manual_slots(), 1);
            fail_dial(node, &state, "name.test:1").await;
            assert_eq!(node.peer_manager.named_manual_slots(), 0);
            assert_eq!(node.manual_targets.len(), 0);

            for port in 1..=crate::peer_manager::MANUAL_PEERS_MAX {
                let text = format!("127.0.0.2:{port}");
                assert_eq!(add_node(node, &state, &text, KEEP, None).await, Ok(()));
            }
            for mode in [KEEP, ONCE] {
                assert_eq!(
                    add_node(node, &state, text, mode, None).await,
                    Err(crate::peer_control::AddNodeError::SlotsFull)
                );
            }
        });
    }

    #[test]
    fn v2transport_sets_the_transport_of_one_added_node() {
        use crate::net::Transport::{V1Only, V2FallbackV1};
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            for (node_transport, v2, expected) in [
                (V2FallbackV1, None, Some(V2FallbackV1)),
                (V2FallbackV1, Some(true), Some(V2FallbackV1)),
                (V2FallbackV1, Some(false), Some(V1Only)),
                (V1Only, None, Some(V1Only)),
                (V1Only, Some(false), Some(V1Only)),
                (V1Only, Some(true), None),
            ] {
                let state = ControlState::default();
                let mode = super::PeerMode::Standalone;
                let mut node = controlled_node(&chain, &metrics, &state, &mode, node_transport);
                let added = add_node(&mut node, &state, "127.0.0.1:1", KEEP, v2).await;
                match expected {
                    Some(expected) => {
                        assert_eq!(added, Ok(()));
                        assert_eq!(node.manual_targets[0].transport, expected);
                    }
                    None => {
                        assert_eq!(added, Err(crate::peer_control::AddNodeError::V2Disabled));
                        assert_eq!(node.manual_targets.len(), 0);
                    }
                }
            }
        });
    }

    #[test]
    fn a_ban_drops_the_peers_in_the_subnet_and_stops_their_dials_until_it_is_lifted() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let state = ControlState::default();
            let mode = super::PeerMode::Standalone;
            let v1 = crate::net::Transport::V1Only;
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);
            let node = &mut node;
            let mut outboxes = Vec::new();
            for text in ["127.0.1.1:1", "127.0.1.2:1", "127.0.2.1:1"] {
                assert_eq!(add_node(node, &state, text, KEEP, None).await, Ok(()));
                outboxes.push(connect_dialed(node, text, MANUAL).1);
            }
            state.take_log();
            assert_eq!(ban(node, &state, "127.0.1.0/24").await, Ok(()));
            assert_eq!(
                state.take_log(),
                [
                    "end 127.0.1.1:1 peer address is banned 5",
                    "end 127.0.1.2:1 peer address is banned 5",
                ]
            );
            assert_eq!(node.connected_count(), 1);
            assert_eq!(
                ban(node, &state, "127.0.1.0/24").await,
                Err(crate::ban::BanError::AlreadyBanned)
            );
            assert_eq!(
                add_node(node, &state, "127.0.1.3:1", ONCE, None).await,
                Err(crate::peer_control::AddNodeError::Banned)
            );
            assert_eq!(
                add_node(node, &state, "127.0.1.3:1", KEEP, None).await,
                Ok(())
            );
            assert_eq!(state.take_log(), Vec::<String>::new());

            assert_eq!(unban(node, &state, "127.0.1.0/24").await, Ok(()));
            assert_eq!(state.take_log(), ["dial 127.0.1.3:1 manual"]);
            assert_eq!(
                unban(node, &state, "127.0.1.0/24").await,
                Err(crate::peer_control::NotFound)
            );

            assert_eq!(ban(node, &state, "127.0.3.1").await, Ok(()));
            assert_eq!(
                add_node(node, &state, "127.0.3.1:1", KEEP, None).await,
                Ok(())
            );
            let listed = command(node, &state, |reply| {
                crate::peer_control::Command::ListBans { reply }
            })
            .await;
            let [entry] = listed.bans.as_slice() else {
                panic!("{listed:?}");
            };
            assert_eq!(entry.subnet.to_string(), "127.0.3.1/32");
            assert_eq!(entry.until_secs - entry.created_secs, 86_400);
            assert!(listed.now_secs >= entry.created_secs);
            command(node, &state, |reply| {
                crate::peer_control::Command::ClearBans { reply }
            })
            .await;
            assert_eq!(state.take_log(), ["dial 127.0.3.1:1 manual"]);
        });
    }

    #[test]
    fn bans_persist_across_mutations_shutdown_and_restart() {
        runtime().block_on(async {
            let dir = TempDir::new("banlist-lifecycle");
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let state = ControlState::default();
            let mode = super::PeerMode::Standalone;
            let v1 = crate::net::Transport::V1Only;
            let addrman = crate::addrman::AddrMan::new(
                [56u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut node = new_test_node(
                &chain,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman,
                ),
                DetRng(551),
                &mode,
                v1,
                &metrics,
                &state.rpc_peers,
                &state.rpc_stale_tip,
                Some(dir.path().to_path_buf()),
            );

            assert_eq!(ban(&mut node, &state, "127.0.1.0/24").await, Ok(()));
            assert_eq!(ban(&mut node, &state, "127.0.2.1").await, Ok(()));
            let crate::ban::LoadOutcome::Loaded(loaded) = crate::ban::load(dir.path(), 0).unwrap()
            else {
                panic!("expected loaded banlist");
            };
            assert_eq!(loaded.list().len(), 2);

            assert_eq!(unban(&mut node, &state, "127.0.2.1").await, Ok(()));
            let crate::ban::LoadOutcome::Loaded(loaded) = crate::ban::load(dir.path(), 0).unwrap()
            else {
                panic!("expected loaded banlist");
            };
            assert_eq!(loaded.list().len(), 1);
            assert_eq!(loaded.list()[0].subnet.to_string(), "127.0.1.0/24");

            let blocked_tmp = dir.path().join("banlist.json.tmp");
            std::fs::create_dir(&blocked_tmp).unwrap();
            let (controller, mut commands) = crate::peer_control::channel();
            let target = crate::ban::BanTarget::parse("127.0.3.1").unwrap();
            let call = tokio::spawn(async move {
                controller
                    .call(move |reply| crate::peer_control::Command::Ban {
                        target,
                        time: crate::ban::BanTime::default(),
                        reply,
                    })
                    .await
            });
            let cmd = std::future::poll_fn(|context| commands.poll_next(context))
                .await
                .unwrap();
            let mut saw_ban_save_warning = false;
            node.handle_peer_command(cmd, &mut |event| {
                if matches!(
                    event,
                    crate::logging::Event::PeerCache(
                        crate::logging::PeerCacheWarning::BanListSave(_)
                    )
                ) {
                    saw_ban_save_warning = true;
                }
                Ok(())
            })
            .await
            .unwrap();
            assert_eq!(call.await.unwrap().unwrap(), Ok(()));
            assert!(saw_ban_save_warning);

            let listed = command(&mut node, &state, |reply| {
                crate::peer_control::Command::ListBans { reply }
            })
            .await;
            assert_eq!(listed.bans.len(), 2);

            let shutdown_err = node.shutdown(None).await;
            assert!(matches!(
                shutdown_err,
                Err(super::ShutdownError::BanList(_))
            ));

            std::fs::remove_dir(&blocked_tmp).unwrap();
            let in_flight_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let in_flight_flag = std::sync::Arc::clone(&in_flight_done);
            node.in_flight_banlist_save = Some(tokio::spawn(async move {
                tokio::task::yield_now().await;
                in_flight_flag.store(true, std::sync::atomic::Ordering::Release);
                Err(std::io::Error::other("stale save"))
            }));
            let mut saw_drained_ban_warning = false;
            node.shutdown_with_log(
                None,
                |_| {},
                |event| {
                    if matches!(
                        event,
                        crate::logging::Event::PeerCache(
                            crate::logging::PeerCacheWarning::BanListSave(_)
                        )
                    ) {
                        saw_drained_ban_warning = true;
                    }
                    Ok(())
                },
            )
            .await
            .unwrap();
            assert!(in_flight_done.load(std::sync::atomic::Ordering::Acquire));
            assert!(node.in_flight_banlist_save.is_none());
            assert!(saw_drained_ban_warning);
            drop(node);

            let crate::ban::LoadOutcome::Loaded(reloaded) =
                crate::ban::load(dir.path(), 0).unwrap()
            else {
                panic!("expected loaded banlist");
            };
            assert_eq!(reloaded.list().len(), 2);

            let chain2 = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics2 = crate::metrics::Metrics::from_handle(&chain2.handle);
            let addrman2 = crate::addrman::AddrMan::new(
                [57u8; 32],
                crate::chainparams::Network::Regtest,
                LoopbackOctetGroup::distinct(),
            );
            let mut restarted = new_test_node(
                &chain2,
                crate::peer_manager::PeerManager::new(
                    mode.build_policy(Vec::new()).unwrap(),
                    addrman2,
                )
                .with_bans(reloaded),
                DetRng(552),
                &mode,
                v1,
                &metrics2,
                &state.rpc_peers,
                &state.rpc_stale_tip,
                Some(dir.path().to_path_buf()),
            );
            let listed_after_restart = command(&mut restarted, &state, |reply| {
                crate::peer_control::Command::ListBans { reply }
            })
            .await;
            assert_eq!(listed_after_restart.bans.len(), 2);
            assert_eq!(
                add_node(&mut restarted, &state, "127.0.1.9:1", ONCE, None).await,
                Err(crate::peer_control::AddNodeError::Banned)
            );

            command(&mut restarted, &state, |reply| {
                crate::peer_control::Command::ClearBans { reply }
            })
            .await;
            let crate::ban::LoadOutcome::Loaded(cleared) = crate::ban::load(dir.path(), 0).unwrap()
            else {
                panic!("expected loaded banlist");
            };
            assert!(cleared.list().is_empty());

            let drain_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let drain_flag = std::sync::Arc::clone(&drain_done);
            restarted.in_flight_banlist_save = Some(tokio::spawn(async move {
                tokio::task::yield_now().await;
                drain_flag.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            }));
            restarted.drain_background().await;
            assert!(drain_done.load(std::sync::atomic::Ordering::Acquire));
            assert!(restarted.in_flight_banlist_save.is_none());
        });
    }

    #[test]
    fn a_failure_of_the_only_connect_peer_is_fatal_until_the_peer_list_changes() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let mode = super::PeerMode::ConnectOnly {
                peers: vec![peer_target("127.0.0.1:1")],
            };
            let v1 = crate::net::Transport::V1Only;
            let state = ControlState::default();
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);
            assert!(node.is_single_connect);
            assert_eq!(remove_node(&mut node, &state, "127.0.0.1:1").await, Ok(()));
            assert!(!node.is_single_connect);
            drop(node);

            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);
            assert_eq!(
                add_node(&mut node, &state, "127.0.0.1:2", ONCE, None).await,
                Ok(())
            );
            assert!(!node.is_single_connect);
            drop(node);

            let mode = super::PeerMode::Standalone;
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);
            assert_eq!(
                add_node(&mut node, &state, "127.0.0.1:1", KEEP, None).await,
                Ok(())
            );
            assert!(!node.is_single_connect);
        });
    }

    #[test]
    fn a_relay_lag_is_counted_logged_once_per_interval_and_schedules_recovery() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let mode = super::PeerMode::Standalone;
            let v1 = crate::net::Transport::V1Only;
            let state = ControlState::default();
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);
            let peer_id = crate::peer_manager::PeerId::new(1);
            node.relay.add_peer(
                peer_id,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Outbound,
                tokio::time::Instant::now().into_std(),
            );

            let sender = chain.handle.announcements_sender();
            let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]);
            let announcement = crate::tx_relay::Announcement {
                txid: hash,
                wtxid: hash,
                fee_sats: 1_000,
                virtual_size: 200,
                package_parent: None,
            };
            let mut lines = Vec::new();
            let mut on_log = |event: &crate::logging::Event<'_>| {
                let mut buf = Vec::new();
                event.write(&mut buf)?;
                lines.push(String::from_utf8(buf).unwrap());
                Ok(())
            };
            for sent in [4_096 + 15, 7] {
                for _ in 0..sent {
                    assert!(sender.send(announcement).is_ok());
                }
                let event = super::next_owner_event(
                    &mut node.inbox_rx,
                    &mut node.in_flight_addrman_save,
                    &mut node.in_flight_connect,
                    &mut node.compaction,
                    &mut node.relay_events,
                    &mut node.decode_pool,
                    &mut node.rpc_requests,
                    &mut node.bridge_watch,
                    None,
                    tokio::time::Instant::now() + std::time::Duration::from_secs(60),
                )
                .await;
                let super::OwnerLoopEvent::Relay(relay_event) = event else {
                    panic!("expected relay lag event");
                };
                node.handle_relay_event(*relay_event, &mut on_log)
                    .await
                    .unwrap();
            }

            assert_eq!(lines, ["level=warn event=relay_lag skipped=15\n"]);
            assert!(
                metrics
                    .text()
                    .contains("elo_tx_relay_lagged_announcements_total 22\n")
            );
            let job = node.relay.next_job(&node.relay_conditions(), |_| true);
            assert!(matches!(
                job,
                Some(crate::tx_relay::Job::AnnounceUnbroadcast)
            ));
        });
    }

    #[test]
    fn mempool_wipe_and_throttled_accept_fault_emit_warn_logs() {
        runtime().block_on(async {
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let mode = super::PeerMode::Standalone;
            let v1 = crate::net::Transport::V1Only;
            let state = ControlState::default();
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);

            let wipe_sender = chain.handle.mempool_wipes_sender();
            let _ = wipe_sender.send(crate::mempool_follow::Wipe {
                evicted: 7,
                height: 100,
                fault: crate::mempool_accept::Fault::Mempool(crate::mempool::Error::Oversized),
            });

            let event = super::next_owner_event(
                &mut node.inbox_rx,
                &mut node.in_flight_addrman_save,
                &mut node.in_flight_connect,
                &mut node.compaction,
                &mut node.relay_events,
                &mut node.decode_pool,
                &mut node.rpc_requests,
                &mut node.bridge_watch,
                None,
                tokio::time::Instant::now() + std::time::Duration::from_secs(60),
            )
            .await;
            let super::OwnerLoopEvent::Relay(relay_event) = event else {
                panic!("expected mempool wipe event");
            };
            let mut lines = Vec::new();
            let mut on_log = |event: &crate::logging::Event<'_>| {
                let mut buf = Vec::new();
                event.write(&mut buf)?;
                lines.push(String::from_utf8(buf).unwrap());
                Ok(())
            };
            node.handle_relay_event(*relay_event, &mut on_log)
                .await
                .unwrap();
            assert_eq!(
                lines,
                vec![
                    "level=warn event=mempool_wipe evicted=7 height=100 reason=\"mempool cluster oversized\"\n"
                ]
            );

            let mut error_lines = Vec::new();
            let mut on_error_log = |event: &crate::logging::Event<'_>| {
                let mut buf = Vec::new();
                event.write(&mut buf)?;
                error_lines.push(String::from_utf8(buf).unwrap());
                Ok(())
            };
            let peer_id = crate::peer_manager::PeerId::new(1);
            let now = tokio::time::Instant::now().into_std();
            node.relay.add_peer(
                peer_id,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Outbound,
                now,
            );
            let tx = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let conditions = crate::tx_relay::Conditions {
                now,
                is_initial_download: false,
                min_sat_per_kvb: crate::policy::MIN_RELAY_FEE_SAT_PER_KVB,
            };
            let wtxid = crate::protocol::TxEntry::Wtxid(tx.wtxid());
            for _ in 0..2 {
                node.relay.receive_inv(peer_id, &[wtxid], now);
                let Some(crate::tx_relay::Job::FindUnknown { peer, hashes }) =
                    node.relay.next_job(&conditions, |_| true)
                else {
                    panic!("missing find_unknown job");
                };
                let requested = node.relay.finish_job(
                    crate::tx_relay::JobDone::FoundUnknown {
                        peer,
                        hashes: hashes.clone(),
                        unknown: hashes,
                    },
                    now,
                );
                assert_eq!(requested.unwrap().len(), 1);
                node.relay.receive_transaction(peer_id, tx.clone(), None);
                let Some(crate::tx_relay::Job::Accept(received)) =
                    node.relay.next_job(&conditions, |_| true)
                else {
                    panic!("missing accept job");
                };
                node.handle_relay_event(
                    super::RelayEvent::JobDone(Ok(crate::tx_relay::JobDone::Accepted(
                        received,
                        Err(crate::mempool::Error::Oversized.into()),
                    ))),
                    &mut on_error_log,
                )
                .await
                .unwrap();
            }
            assert_eq!(
                error_lines,
                vec![
                    "level=warn event=mempool_error kind=mempool reason=\"mempool cluster oversized\"\n"
                ]
            );
        });
    }

    #[test]
    fn inbound_v1_and_v2_peers_handshake_and_serve_headers_blocks_notfound_and_getaddr() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("elo-inbound-e2e-{}-{unique}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();

            let chain = crate::chain::Chain::open(
                network,
                &dir,
                crate::net::clock(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let (chain_owner, chain_handle) =
                crate::chain_owner::ChainOwner::spawn_from_chain(chain);

            let genesis = network.genesis();
            let block1 = mine_regtest_chain(genesis, 1, 1, 904).pop().unwrap();
            let block1_hash = block1.header.hash();
            let mut raw_block1 = Vec::new();
            block1.header.encode(&mut raw_block1);
            let txs = block1.transactions.as_ref().unwrap();
            crate::serialize::write_compact_u64(&mut raw_block1, (1 + txs.rest.len()) as u64);
            txs.first.encode(&mut raw_block1);
            for tx in &txs.rest {
                tx.encode(&mut raw_block1);
            }
            let submitted = chain_handle
                .submit_block(raw_block1.clone(), crate::net::clock())
                .await
                .unwrap();
            assert!(submitted.is_ok(), "{submitted:?}");

            let mut addrman_rng = DetRng(12345);
            let mut addrman =
                crate::addrman::AddrMan::new([5_u8; 32], network, LoopbackOctetGroup::distinct());
            let seed_source = crate::net::NetAddr::from(std::net::Ipv4Addr::new(9, 9, 9, 9));
            let now = crate::net::clock();
            let mut known_addrs = Vec::new();
            for octet in 1_u8..=10 {
                let addr = crate::net::NetSocketAddr::from(std::net::SocketAddr::from((
                    std::net::Ipv4Addr::new(23, octet, 0, 1),
                    18444,
                )));
                addrman.add(addr, 9, now, seed_source, 0, now, &mut addrman_rng);
                known_addrs.push(addr);
            }

            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(8)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);

            let listener = crate::net::listen_p2p("127.0.0.1:0".parse().unwrap()).unwrap();
            let listen_addr = listener.local_addr().unwrap();
            let local_services = crate::protocol::ServiceFlags::NETWORK_WITNESS
                .with(crate::protocol::ServiceFlags::P2P_V2);
            let metrics = crate::metrics::Metrics::from_handle(&chain_handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let mut node = super::Node::new_with_handle(
                chain_handle.clone(),
                peer_manager,
                DetRng(99),
                &super::PeerMode::Standalone,
                crate::net::Transport::V2FallbackV1,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap()
            .with_local_services(local_services)
            .with_p2p_listener(listener);

            let client_task = tokio::spawn(async move {
                use crate::serialize::Decode;
                let mut v1_stream = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
                let mut v1_framing = crate::transport::PeerFraming::v1(network);
                let mut client_version = crate::net_processing::our_version(
                    crate::net::NetSocketAddr::from(listen_addr),
                    crate::net::timestamp(),
                    0x1122_3344_5566_7788,
                    crate::tx_relay::Relay::Transactions,
                    crate::protocol::ServiceFlags::NETWORK_WITNESS,
                    0,
                );
                client_version.start_height = 0;
                let mut ver_payload = Vec::new();
                client_version.encode(&mut ver_payload);
                v1_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::VERSION,
                        &ver_payload,
                    ))
                    .await
                    .unwrap();
                v1_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::SENDADDRV2,
                        &[],
                    ))
                    .await
                    .unwrap();

                let mut v1_peer_version = None;
                let mut got_verack = false;
                while v1_peer_version.is_none() || !got_verack {
                    let msg = read_framed_message_async(&mut v1_stream, &mut v1_framing).await;
                    if msg.msg_type() == crate::protocol::VERSION {
                        let mut input = msg.payload();
                        v1_peer_version =
                            Some(crate::protocol::Version::decode(&mut input).unwrap());
                    } else if msg.msg_type() == crate::protocol::VERACK {
                        got_verack = true;
                    }
                }
                let server_ver = v1_peer_version.unwrap();
                assert_eq!(server_ver.start_height, 1);
                assert_eq!(server_ver.services, local_services);

                v1_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::VERACK,
                        &[],
                    ))
                    .await
                    .unwrap();

                let mut getheaders_payload = Vec::new();
                crate::protocol::GetHeaders::new(vec![genesis.hash()])
                    .encode(&mut getheaders_payload);
                v1_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::GETHEADERS,
                        &getheaders_payload,
                    ))
                    .await
                    .unwrap();
                let headers_msg = loop {
                    let msg = read_framed_message_async(&mut v1_stream, &mut v1_framing).await;
                    if msg.msg_type() == crate::protocol::HEADERS {
                        break msg;
                    }
                };
                let mut h_in = headers_msg.payload();
                let headers = crate::protocol::Headers::decode(&mut h_in)
                    .unwrap()
                    .into_vec();
                assert_eq!(headers, vec![block1.header]);

                let missing_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0xaa; 32]);
                let mut getdata_payload = Vec::new();
                crate::protocol::GetData::witness_blocks(block1_hash, vec![missing_hash])
                    .encode(&mut getdata_payload);
                v1_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::GETDATA,
                        &getdata_payload,
                    ))
                    .await
                    .unwrap();
                let mut got_block = None;
                let mut got_notfound = None;
                while got_block.is_none() || got_notfound.is_none() {
                    let msg = read_framed_message_async(&mut v1_stream, &mut v1_framing).await;
                    if msg.msg_type() == crate::protocol::BLOCK {
                        got_block = Some(msg.payload().to_vec());
                    } else if msg.msg_type() == crate::protocol::NOTFOUND {
                        let mut nf_in = msg.payload();
                        got_notfound =
                            Some(crate::protocol::decode_getdata_items(&mut nf_in).unwrap());
                    }
                }
                assert_eq!(got_block.unwrap(), raw_block1);
                let notfound_items = got_notfound.unwrap();
                assert_eq!(notfound_items.len(), 1);
                assert_eq!(notfound_items[0].hash, missing_hash);

                v1_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::GETADDR,
                        &[],
                    ))
                    .await
                    .unwrap();
                let addrv2_msg = loop {
                    let msg = read_framed_message_async(&mut v1_stream, &mut v1_framing).await;
                    if msg.msg_type() == crate::protocol::ADDRV2 {
                        break msg;
                    }
                };
                let mut a_in = addrv2_msg.payload();
                let decoded_addrs = crate::addr_relay::decode_v2(&mut a_in).unwrap();
                assert!(!decoded_addrs.is_empty());
                assert!(
                    decoded_addrs
                        .iter()
                        .all(|entry| known_addrs.contains(&entry.addr))
                );

                v1_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::GETADDR,
                        &[],
                    ))
                    .await
                    .unwrap();
                let ping_nonce = 0xfeed_face_cafe_babe_u64;
                let mut ping_payload = Vec::new();
                ping_nonce.encode(&mut ping_payload);
                v1_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::PING,
                        &ping_payload,
                    ))
                    .await
                    .unwrap();
                loop {
                    let msg = read_framed_message_async(&mut v1_stream, &mut v1_framing).await;
                    assert_ne!(msg.msg_type(), crate::protocol::ADDRV2);
                    assert_ne!(msg.msg_type(), crate::protocol::ADDR);
                    if msg.msg_type() == crate::protocol::PONG {
                        assert_eq!(msg.payload(), ping_payload.as_slice());
                        break;
                    }
                }

                let mut v2_stream = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
                let mut v2_framing = v2_initiator_handshake_async(&mut v2_stream, network).await;
                let mut v2_ver_payload = Vec::new();
                let v2_ver = crate::net_processing::our_version(
                    crate::net::NetSocketAddr::from(listen_addr),
                    crate::net::timestamp(),
                    0x9988_7766_5544_3322,
                    crate::tx_relay::Relay::Transactions,
                    crate::protocol::ServiceFlags::NONE,
                    0,
                );
                v2_ver.encode(&mut v2_ver_payload);
                let frame = v2_framing.encode(crate::protocol::VERSION, &v2_ver_payload);
                v2_stream.write_all(&frame).await.unwrap();
                let mut v2_server_ver = None;
                let mut v2_got_verack = false;
                while v2_server_ver.is_none() || !v2_got_verack {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    if msg.msg_type() == crate::protocol::VERSION {
                        let mut input = msg.payload();
                        v2_server_ver = Some(crate::protocol::Version::decode(&mut input).unwrap());
                    } else if msg.msg_type() == crate::protocol::VERACK {
                        v2_got_verack = true;
                    }
                }
                assert_eq!(v2_server_ver.unwrap().start_height, 1);
                let verack_frame = v2_framing.encode(crate::protocol::VERACK, &[]);
                v2_stream.write_all(&verack_frame).await.unwrap();

                let mut legacy_getdata = Vec::new();
                crate::serialize::write_compact_size(&mut legacy_getdata, 1);
                2_u32.encode(&mut legacy_getdata);
                block1_hash.encode(&mut legacy_getdata);
                let frame = v2_framing.encode(crate::protocol::GETDATA, &legacy_getdata);
                v2_stream.write_all(&frame).await.unwrap();
                let legacy_block_msg = loop {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    if msg.msg_type() == crate::protocol::BLOCK {
                        break msg;
                    }
                };
                let mut expected_stripped = Vec::new();
                block1.encode_without_witness(&mut expected_stripped);
                assert_eq!(legacy_block_msg.payload(), expected_stripped.as_slice());

                drop(v2_stream);
                drop(v1_stream);
            });

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            {
                let mut client = std::pin::pin!(client_task);
                let mut node_run = std::pin::pin!(node.run(&mut on_log));
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    std::future::poll_fn(|cx| {
                        if let std::task::Poll::Ready(result) = client.as_mut().poll(cx) {
                            return std::task::Poll::Ready(result);
                        }
                        let _ = node_run.as_mut().poll(cx);
                        std::task::Poll::Pending
                    }),
                )
                .await
                .expect("inbound e2e timed out")
                .unwrap();
            }
            node.drain_background().await;
            drop(node);
            chain_owner.shutdown_without_flush().await.unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        });
    }

    #[test]
    fn inbound_eviction_drops_victim_before_inserting_newcomer_and_caps_getdata_blocks() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let addrman =
                crate::addrman::AddrMan::new([6_u8; 32], network, LoopbackOctetGroup::distinct());
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(2)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let mut node = new_test_node(
                &chain,
                peer_manager,
                DetRng(77),
                &super::PeerMode::Standalone,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let addrs: [std::net::SocketAddr; 3] = [
                "127.0.0.1:41001".parse().unwrap(),
                "127.0.0.1:41002".parse().unwrap(),
                "127.0.0.2:41003".parse().unwrap(),
            ];
            let mut peer_rxs = Vec::new();
            for (idx, addr) in addrs.into_iter().enumerate() {
                let peer_id = crate::peer_manager::PeerId::new(u64::try_from(idx + 1).unwrap());
                let (tx, rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
                let handle = tokio::spawn(std::future::pending::<()>());
                assert_eq!(
                    node.pending_inbounds
                        .insert(peer_id, super::PendingInboundTask { tx, handle }),
                    super::PendingInboundInsert::BelowCap
                );
                let net_sock = crate::net::NetSocketAddr::from(addr);
                let peer_addr = crate::net::PeerAddress::from_net_socket(net_sock).unwrap();
                node.handle_conn_event(
                    crate::net::ConnToOwner::Connected {
                        peer_id,
                        destination: crate::net::Destination::Address(peer_addr),
                        address: crate::net::RemoteAddr::Socket(net_sock),
                        role: crate::peer_manager::PeerRole::Inbound,
                        version: fake_version(),
                        addr_format: crate::addr_relay::AddrFormat::V2,
                        tx_relay: crate::tx_relay::PeerProtocol::Txid,
                        session_id: None,
                        handshake_sent: Vec::new(),
                        handshake_received: Vec::new(),
                        traffic: crate::net::ConnTraffic::default(),
                    },
                    &mut on_log,
                )
                .await
                .unwrap();
                assert!(node.connected.len() <= 2);
                assert!(rpc_peers.borrow().len() <= 2);
                peer_rxs.push((peer_id, rx));
            }

            assert_eq!(node.connected.len(), 2);
            assert_eq!(rpc_peers.borrow().len(), 2);
            assert!(
                node.connected
                    .contains_key(&crate::peer_manager::PeerId::new(1))
            );
            assert!(
                !node
                    .connected
                    .contains_key(&crate::peer_manager::PeerId::new(2))
            );
            assert!(
                node.connected
                    .contains_key(&crate::peer_manager::PeerId::new(3))
            );

            let survivor = crate::peer_manager::PeerId::new(3);
            let mut survivor_rx = peer_rxs.pop().unwrap().1;
            while survivor_rx.try_recv().is_ok() {}

            let genesis_hash = network.genesis().hash();
            let total_blocks = super::GETDATA_BLOCKS_PER_MESSAGE_MAX + 3;
            let mut payload = Vec::new();
            crate::protocol::GetData::witness_blocks(
                genesis_hash,
                vec![genesis_hash; total_blocks - 1],
            )
            .encode(&mut payload);
            let frame = crate::transport::encode(network, crate::protocol::GETDATA, &payload);
            let (header_bytes, body) = frame.split_first_chunk().unwrap();
            let header = crate::transport::decode_header(network, header_bytes).unwrap();
            let getdata_msg = crate::transport::check_payload(header, body.to_vec()).unwrap();
            node.handle_peer_message(survivor, getdata_msg, &mut on_log)
                .await
                .unwrap();

            let mut blocks_sent = 0;
            let mut notfound_count = 0;
            while let Ok(crate::net::OwnerToConn::Send(outbound)) = survivor_rx.try_recv() {
                match outbound {
                    crate::net_processing::PeerOutbound::Block(_) => blocks_sent += 1,
                    crate::net_processing::PeerOutbound::NotFound(not_found) => {
                        notfound_count += not_found.items().len();
                    }
                    _ => {}
                }
            }
            assert_eq!(blocks_sent, super::GETDATA_BLOCKS_PER_MESSAGE_MAX);
            assert_eq!(notfound_count, 3);

            let bad_frame =
                crate::transport::encode(network, crate::protocol::GETDATA, &[0xfe, 0xff]);
            let (bad_header_bytes, bad_body) = bad_frame.split_first_chunk().unwrap();
            let bad_header = crate::transport::decode_header(network, bad_header_bytes).unwrap();
            let bad_msg = crate::transport::check_payload(bad_header, bad_body.to_vec()).unwrap();
            node.handle_peer_message(survivor, bad_msg, &mut on_log)
                .await
                .unwrap();
            assert!(!node.connected.contains_key(&survivor));
            node.drain_background().await;
        });
    }

    async fn v2_initiator_handshake_async(
        stream: &mut tokio::net::TcpStream,
        network: crate::chainparams::Network,
    ) -> crate::transport::PeerFraming {
        let secret_key = secp256k1::SecretKey::from_secret_bytes([0x11_u8; 32]).unwrap();
        let key_pair = crate::bip324::KeyPair::new(secret_key, [0x22_u8; 32]);
        let (mut handshake, initial) =
            crate::transport::V2Handshake::start(network, key_pair, Vec::new());
        stream.write_all(&initial).await.unwrap();
        let mut buf = [0_u8; crate::transport::V2_READ_BUF_LEN];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            let mut slice = &buf[..n];
            while !slice.is_empty() {
                match handshake.feed(&mut slice).unwrap() {
                    crate::transport::V2HandshakeStep::NeedMore(next) => {
                        handshake = next;
                    }
                    crate::transport::V2HandshakeStep::KeyReceived(key) => {
                        let (reply, next) = key.derive_reply();
                        stream.write_all(&reply).await.unwrap();
                        handshake = next;
                    }
                    crate::transport::V2HandshakeStep::Ready(mut transport) => {
                        transport.push_unread(slice);
                        return crate::transport::PeerFraming::v2(transport);
                    }
                }
            }
        }
    }

    async fn read_framed_message_async(
        stream: &mut tokio::net::TcpStream,
        framing: &mut crate::transport::PeerFraming,
    ) -> crate::transport::Message {
        std::future::poll_fn(|cx| framing.poll_read_message(stream, cx, 16))
            .await
            .unwrap()
    }

    #[test]
    fn compact_block_notfound_dedup_reconstruction_fallback_and_tx_canonical_recent_pool() {
        use crate::serialize::Encode;

        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let now_secs = crate::net::clock();
            let mut b0 = mine_regtest_chain(network.genesis(), 1, 1, 5)
                .pop()
                .unwrap();
            b0.header.time = u32::try_from(now_secs - 2).unwrap();
            b0.header = crate::pow::mined_for_regtest(b0.header);
            chain
                .handle
                .extend_headers(crate::fixtures::headers_batch(&[b0.header]), now_secs)
                .await
                .unwrap()
                .unwrap();
            let b0_pos = chain
                .handle
                .block_position(std::num::NonZeroUsize::new(1).unwrap())
                .await
                .unwrap()
                .unwrap();
            let b0_checked =
                crate::block::CheckedBlock::decode_raw(b0_pos, &encode_block_payload(&b0)).unwrap();
            chain
                .handle
                .connect_blocks(b0_checked, Vec::new())
                .await
                .unwrap()
                .unwrap();

            let mut b1 = mine_regtest_chain(b0.header, 2, 1, 10).pop().unwrap();
            b1.header.time = u32::try_from(now_secs - 1).unwrap();
            b1.header = crate::pow::mined_for_regtest(b1.header);
            let h1_hash = b1.header.hash();
            chain
                .handle
                .extend_headers(crate::fixtures::headers_batch(&[b1.header]), now_secs)
                .await
                .unwrap()
                .unwrap();

            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let v1 = crate::net::Transport::V1Only;
            let state = ControlState::default();
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);

            let peer_id = crate::peer_manager::PeerId::new(1);
            let addr: std::net::SocketAddr = "127.0.0.180:18444".parse().unwrap();
            let start = tokio::time::Instant::now().into_std();
            let work_min = crate::pow::Work::ZERO;
            let synced = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([1, 2], 0),
                now_secs,
                start,
            )
            .await;
            let mut rx = insert_synthetic_peer(
                &mut node,
                peer_id,
                addr,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced),
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let mut sendcmpct_bytes = Vec::new();
            crate::protocol::SendCmpct::LOW_BANDWIDTH_V2.encode(&mut sendcmpct_bytes);
            node.handle_peer_message(
                peer_id,
                test_message(crate::protocol::SENDCMPCT, &sendcmpct_bytes),
                &mut on_log,
            )
            .await
            .unwrap();

            node.tick_peer(peer_id, &mut on_log).await.unwrap();
            let mut requested_compact = false;
            while let Ok(cmd) = rx.try_recv() {
                if let crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::GetData(req),
                ) = cmd
                {
                    assert!(req.is_compact());
                    requested_compact = true;
                }
            }
            assert!(requested_compact);

            let mut dup_notfound = Vec::new();
            crate::serialize::write_compact_size(&mut dup_notfound, 4);
            for _ in 0..4 {
                crate::protocol::INV_TYPE_CMPCT_BLOCK.encode(&mut dup_notfound);
                h1_hash.encode(&mut dup_notfound);
            }
            node.handle_peer_message(
                peer_id,
                test_message(crate::protocol::NOTFOUND, &dup_notfound),
                &mut on_log,
            )
            .await
            .unwrap();
            let mut fallback_count = 0usize;
            while let Ok(cmd) = rx.try_recv() {
                if let crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::GetData(req),
                ) = cmd
                {
                    assert!(!req.is_compact());
                    fallback_count += 1;
                }
            }
            assert_eq!(fallback_count, 1);

            node.handle_peer_message(
                peer_id,
                test_message(crate::protocol::NOTFOUND, &dup_notfound),
                &mut on_log,
            )
            .await
            .unwrap();
            let mut second_fallback_count = 0usize;
            while let Ok(cmd) = rx.try_recv() {
                if let crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::GetData(_),
                ) = cmd
                {
                    second_fallback_count += 1;
                }
            }
            assert_eq!(second_fallback_count, 0);

            let mut b2 = mine_regtest_chain(b1.header, 3, 1, 20).pop().unwrap();
            b2.header.time = u32::try_from(now_secs).unwrap();
            b2.header = crate::pow::mined_for_regtest(b2.header);
            let h2_hash = b2.header.hash();
            chain
                .handle
                .extend_headers(crate::fixtures::headers_batch(&[b2.header]), now_secs + 1)
                .await
                .unwrap()
                .unwrap();

            let peer2 = crate::peer_manager::PeerId::new(2);
            let addr2: std::net::SocketAddr = "127.0.0.181:18444".parse().unwrap();
            let synced2 = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([3, 4], 0),
                now_secs + 1,
                start,
            )
            .await;
            let mut rx2 = insert_synthetic_peer(
                &mut node,
                peer2,
                addr2,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced2),
            );
            let mut peer2_version = fake_version();
            peer2_version.relay = true;
            let mut peer2_rpc = crate::rpc::PeerInfo::connected(crate::rpc::PeerInfoInit {
                id: peer2.get(),
                address: addr2.into(),
                version: &peer2_version,
                conntime: now_secs + 1,
                session_id: None,
                connection_type: crate::rpc::ConnectionType::OutboundFullRelay,
                mapped_as: None,
                tx_relay_protocol: crate::tx_relay::PeerProtocol::Wtxid,
            });
            peer2_rpc.set_synced_headers(node.tip().height());
            node.rpc_peers.borrow_mut().insert(peer2, peer2_rpc);
            node.relay.add_peer(
                peer2,
                crate::tx_relay::PeerProtocol::Wtxid,
                crate::tx_relay::PeerDirection::Outbound,
                start,
            );
            node.handle_peer_message(
                peer2,
                test_message(crate::protocol::SENDCMPCT, &sendcmpct_bytes),
                &mut on_log,
            )
            .await
            .unwrap();

            let mut tx_with_trailing = Vec::new();
            let sample_tx = b1.transactions.as_ref().unwrap().first.clone();
            sample_tx.encode(&mut tx_with_trailing);
            tx_with_trailing.push(0xff);
            node.handle_peer_message(
                peer2,
                test_message(crate::protocol::TX, &tx_with_trailing),
                &mut on_log,
            )
            .await
            .unwrap();

            node.tick_peer(peer2, &mut on_log).await.unwrap();
            let mut requested_h2_compact = false;
            while let Ok(cmd) = rx2.try_recv() {
                if let crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::GetData(req),
                ) = cmd
                {
                    assert!(req.is_compact());
                    assert_eq!(req.hashes().copied().collect::<Vec<_>>(), vec![h2_hash]);
                    requested_h2_compact = true;
                }
            }
            assert!(requested_h2_compact);

            let bad_cmpct = crate::protocol::CmpctBlock::new(
                b2.header,
                77,
                Vec::new(),
                vec![crate::protocol::PrefilledTransaction::new(0, sample_tx)],
            )
            .unwrap();
            let mut cmpct_bytes = Vec::new();
            bad_cmpct.encode(&mut cmpct_bytes);
            node.handle_peer_message(
                peer2,
                test_message(crate::protocol::CMPCTBLOCK, &cmpct_bytes),
                &mut on_log,
            )
            .await
            .unwrap();

            assert!(node.connected.contains_key(&peer2));
            assert!(!node.peer_manager.discouraged().contains(addr2.ip()));
            let mut fell_back_to_witness = false;
            while let Ok(cmd) = rx2.try_recv() {
                if let crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::GetData(req),
                ) = cmd
                {
                    assert!(!req.is_compact());
                    assert_eq!(req.hashes().copied().collect::<Vec<_>>(), vec![h2_hash]);
                    fell_back_to_witness = true;
                }
            }
            assert!(fell_back_to_witness);

            node.handle_peer_message(
                peer2,
                test_message(crate::protocol::CMPCTBLOCK, &cmpct_bytes),
                &mut on_log,
            )
            .await
            .unwrap();
            let mut ping_pong_count = 0usize;
            while let Ok(cmd) = rx2.try_recv() {
                if let crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::GetData(_),
                ) = cmd
                {
                    ping_pong_count += 1;
                }
            }
            assert_eq!(ping_pong_count, 0);
        });
    }

    #[test]
    fn inbound_peer_tx_relay_honors_version_frelay_and_getdata() {
        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let addrman =
                crate::addrman::AddrMan::new([7_u8; 32], network, LoopbackOctetGroup::distinct());
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(4)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let mut node = new_test_node(
                &chain,
                peer_manager,
                DetRng(78),
                &super::PeerMode::Standalone,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let relaying_id = crate::peer_manager::PeerId::new(1);
            let blocks_only_id = crate::peer_manager::PeerId::new(2);
            let mut rxs = std::collections::BTreeMap::new();
            for (peer_id, port, nonce, relay_mode) in [
                (
                    relaying_id,
                    42001_u16,
                    1_u64,
                    crate::tx_relay::Relay::Transactions,
                ),
                (
                    blocks_only_id,
                    42002_u16,
                    2_u64,
                    crate::tx_relay::Relay::BlocksOnly,
                ),
            ] {
                let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
                let net_sock = crate::net::NetSocketAddr::from(addr);
                let peer_addr = crate::net::PeerAddress::from_net_socket(net_sock).unwrap();
                let (tx, rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
                let handle = tokio::spawn(std::future::pending::<()>());
                assert_eq!(
                    node.pending_inbounds
                        .insert(peer_id, super::PendingInboundTask { tx, handle }),
                    super::PendingInboundInsert::BelowCap
                );
                let version = crate::net_processing::our_version(
                    crate::net::RemoteAddr::Socket(net_sock),
                    1_700_000_000,
                    nonce,
                    relay_mode,
                    crate::protocol::ServiceFlags::NETWORK_WITNESS,
                    0,
                );
                node.handle_conn_event(
                    crate::net::ConnToOwner::Connected {
                        peer_id,
                        destination: crate::net::Destination::Address(peer_addr),
                        address: crate::net::RemoteAddr::Socket(net_sock),
                        role: crate::peer_manager::PeerRole::Inbound,
                        version,
                        addr_format: crate::addr_relay::AddrFormat::V2,
                        tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                        session_id: None,
                        handshake_sent: Vec::new(),
                        handshake_received: Vec::new(),
                        traffic: crate::net::ConnTraffic::default(),
                    },
                    &mut on_log,
                )
                .await
                .unwrap();
                rxs.insert(peer_id, rx);
            }

            assert!(node.relay.has_peer(relaying_id));
            assert!(!node.relay.has_peer(blocks_only_id));

            let unknown_tx = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
            let getdata = crate::protocol::TxEntries::request(
                [crate::protocol::TxHash::Wtxid(unknown_tx)].into_iter(),
            );
            let mut getdata_payload = Vec::new();
            getdata.encode(&mut getdata_payload);

            node.handle_peer_message(
                blocks_only_id,
                test_message(crate::protocol::GETDATA, &getdata_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            let mut blocks_only_notfound = false;
            let blocks_only_rx = rxs.get_mut(&blocks_only_id).unwrap();
            while let Ok(cmd) = blocks_only_rx.try_recv() {
                if let crate::net::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::NotFound(_),
                ) = cmd
                {
                    blocks_only_notfound = true;
                }
            }
            assert!(blocks_only_notfound);

            node.handle_peer_message(
                relaying_id,
                test_message(crate::protocol::GETDATA, &getdata_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            node.drive_relay(&mut on_log).await.unwrap();
            let job = node
                .relay_events
                .job
                .take()
                .expect("relaying inbound peer queues serve job");
            let done = job.await.unwrap();
            let outbounds = node
                .relay
                .finish_job(done, tokio::time::Instant::now().into_std())
                .unwrap();
            assert_eq!(
                outbounds,
                vec![(
                    relaying_id,
                    crate::tx_relay::Outbound::NotFound(crate::protocol::TxEntries::new(vec![
                        crate::protocol::TxEntry::Wtxid(unknown_tx),
                    ])),
                )]
            );

            let sample_tx = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x55; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let mut sample_tx_payload = Vec::new();
            sample_tx.encode(&mut sample_tx_payload);
            node.handle_peer_message(
                relaying_id,
                test_message(crate::protocol::TX, &sample_tx_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            assert_eq!(node.compact_blocks.recent_tx_count(), 0);

            let offer_time = tokio::time::Instant::now().into_std();
            node.relay.receive_inv(
                relaying_id,
                &[crate::protocol::TxEntry::Wtxid(sample_tx.wtxid())],
                offer_time,
            );
            let ready_conditions = crate::tx_relay::Conditions {
                now: offer_time + std::time::Duration::from_secs(3),
                is_initial_download: false,
                min_sat_per_kvb: 0,
            };
            let request_job = node
                .relay
                .next_job(&ready_conditions, |_| true)
                .expect("inbound offer becomes requestable after non-preferred delay");
            let request_done = request_job.run(chain.handle.clone(), 0).await.unwrap();
            let request_outbounds = node
                .relay
                .finish_job(request_done, ready_conditions.now)
                .unwrap();
            assert_eq!(request_outbounds.len(), 1);
            node.handle_peer_message(
                relaying_id,
                test_message(crate::protocol::TX, &sample_tx_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            assert_eq!(node.compact_blocks.recent_tx_count(), 1);
        });
    }

    #[test]
    fn getdata_compact_block_serves_stored_returns_notfound_and_enforces_budget() {
        use crate::serialize::Encode;

        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("elo-serve-cmpct-{}-{unique}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();

            let raw_chain = crate::chain::Chain::open(
                network,
                &dir,
                crate::net::clock(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let chain = crate::chain_owner::test_support::TestChain::from_chain(raw_chain);
            let now_secs = crate::net::clock();
            let block1 = mine_regtest_chain(network.genesis(), 1, 1, 905)
                .pop()
                .unwrap();
            let block1_hash = block1.header.hash();
            let submitted = chain
                .handle
                .submit_block(encode_block_payload(&block1), now_secs)
                .await
                .unwrap();
            assert!(submitted.is_ok(), "{submitted:?}");

            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let v1 = crate::net::Transport::V1Only;
            let state = ControlState::default();
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);

            let peer_id = crate::peer_manager::PeerId::new(1);
            let addr: std::net::SocketAddr = "127.0.0.182:18444".parse().unwrap();
            let start = tokio::time::Instant::now().into_std();
            let synced = make_synced_on_handle(
                &node.chain,
                crate::pow::Work::ZERO,
                crate::headerssync::Salt::new([5, 6], 0),
                now_secs,
                start,
            )
            .await;
            let mut rx = insert_synthetic_peer(
                &mut node,
                peer_id,
                addr,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced),
            );
            while rx.try_recv().is_ok() {}
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let missing_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0xab; 32]);
            let mut getdata_payload = Vec::new();
            crate::serialize::write_compact_size(&mut getdata_payload, 2);
            crate::protocol::INV_TYPE_CMPCT_BLOCK.encode(&mut getdata_payload);
            block1_hash.encode(&mut getdata_payload);
            crate::protocol::INV_TYPE_CMPCT_BLOCK.encode(&mut getdata_payload);
            missing_hash.encode(&mut getdata_payload);
            node.handle_peer_message(
                peer_id,
                test_message(crate::protocol::GETDATA, &getdata_payload),
                &mut on_log,
            )
            .await
            .unwrap();

            let mut served_cmpct = Vec::new();
            let mut not_found_items = Vec::new();
            while let Ok(crate::net::OwnerToConn::Send(outbound)) = rx.try_recv() {
                match outbound {
                    crate::net_processing::PeerOutbound::CmpctBlock(cmpct) => {
                        served_cmpct.push(*cmpct);
                    }
                    crate::net_processing::PeerOutbound::NotFound(not_found) => {
                        not_found_items.extend_from_slice(not_found.items());
                    }
                    _ => {}
                }
            }
            assert_eq!(served_cmpct.len(), 1);
            assert_eq!(served_cmpct[0].header(), block1.header);
            assert_eq!(served_cmpct[0].prefilled_txns().len(), 1);
            assert_eq!(served_cmpct[0].prefilled_txns()[0].index(), 0);
            assert_eq!(
                served_cmpct[0].prefilled_txns()[0].transaction(),
                &block1.transactions.as_ref().unwrap().first
            );
            assert!(served_cmpct[0].short_ids().is_empty());
            assert_eq!(
                not_found_items,
                vec![crate::protocol::InvItem {
                    inv_type: crate::protocol::INV_TYPE_CMPCT_BLOCK,
                    hash: missing_hash,
                }]
            );

            let total_blocks = super::GETDATA_BLOCKS_PER_MESSAGE_MAX + 3;
            let mut mixed_payload = Vec::new();
            crate::serialize::write_compact_size(&mut mixed_payload, total_blocks);
            for index in 0..total_blocks {
                let inv_type = if index % 2 == 0 {
                    crate::protocol::INV_TYPE_CMPCT_BLOCK
                } else {
                    0x4000_0002_u32
                };
                inv_type.encode(&mut mixed_payload);
                block1_hash.encode(&mut mixed_payload);
            }
            node.handle_peer_message(
                peer_id,
                test_message(crate::protocol::GETDATA, &mixed_payload),
                &mut on_log,
            )
            .await
            .unwrap();

            let mut cmpct_sent = 0usize;
            let mut full_sent = 0usize;
            let mut excess_not_found = 0usize;
            while let Ok(crate::net::OwnerToConn::Send(outbound)) = rx.try_recv() {
                match outbound {
                    crate::net_processing::PeerOutbound::CmpctBlock(_) => cmpct_sent += 1,
                    crate::net_processing::PeerOutbound::Block(_) => full_sent += 1,
                    crate::net_processing::PeerOutbound::NotFound(not_found) => {
                        excess_not_found += not_found.items().len();
                    }
                    _ => {}
                }
            }
            assert_eq!(
                cmpct_sent + full_sent,
                super::GETDATA_BLOCKS_PER_MESSAGE_MAX
            );
            assert!(cmpct_sent > 0);
            assert!(full_sent > 0);
            assert_eq!(excess_not_found, 3);

            node.drain_background().await;
            drop(node);
            drop(chain);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn getblocktxn_serves_requested_txs_ignores_unknown_and_disconnects_on_invalid() {
        use crate::serialize::Encode;

        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "elo-serve-blocktxn-{}-{unique}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();

            let raw_chain = crate::chain::Chain::open(
                network,
                &dir,
                crate::net::clock(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let chain = crate::chain_owner::test_support::TestChain::from_chain(raw_chain);
            let now_secs = crate::net::clock();
            let block1 = mine_regtest_chain(network.genesis(), 1, 1, 906)
                .pop()
                .unwrap();
            let block1_hash = block1.header.hash();
            let submitted = chain
                .handle
                .submit_block(encode_block_payload(&block1), now_secs)
                .await
                .unwrap();
            assert!(submitted.is_ok(), "{submitted:?}");

            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let v1 = crate::net::Transport::V1Only;
            let state = ControlState::default();
            let mut node = controlled_node(&chain, &metrics, &state, &mode, v1);

            let start = tokio::time::Instant::now().into_std();
            let peer1 = crate::peer_manager::PeerId::new(1);
            let addr1: std::net::SocketAddr = "127.0.0.183:18444".parse().unwrap();
            let synced1 = make_synced_on_handle(
                &node.chain,
                crate::pow::Work::ZERO,
                crate::headerssync::Salt::new([7, 8], 0),
                now_secs,
                start,
            )
            .await;
            let mut rx1 = insert_synthetic_peer(
                &mut node,
                peer1,
                addr1,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced1),
            );
            while rx1.try_recv().is_ok() {}
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let valid_req = crate::protocol::GetBlockTxn::new(block1_hash, vec![0]);
            let mut valid_payload = Vec::new();
            valid_req.encode(&mut valid_payload);
            node.handle_peer_message(
                peer1,
                test_message(crate::protocol::GETBLOCKTXN, &valid_payload),
                &mut on_log,
            )
            .await
            .unwrap();

            let mut replies = Vec::new();
            while let Ok(crate::net::OwnerToConn::Send(outbound)) = rx1.try_recv() {
                if let crate::net_processing::PeerOutbound::BlockTxn(block_txn) = outbound {
                    replies.push(block_txn);
                }
            }
            assert_eq!(replies.len(), 1);
            assert_eq!(replies[0].block_hash(), block1_hash);
            assert_eq!(
                replies[0].transactions(),
                std::slice::from_ref(&block1.transactions.as_ref().unwrap().first)
            );

            let unknown_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0xcd; 32]);
            let unknown_req = crate::protocol::GetBlockTxn::new(unknown_hash, vec![0]);
            let mut unknown_payload = Vec::new();
            unknown_req.encode(&mut unknown_payload);
            node.handle_peer_message(
                peer1,
                test_message(crate::protocol::GETBLOCKTXN, &unknown_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(node.connected.contains_key(&peer1));
            assert!(!node.peer_manager.discouraged().contains(addr1.ip()));
            assert!(rx1.try_recv().is_err());

            let oob_req = crate::protocol::GetBlockTxn::new(block1_hash, vec![1]);
            let mut oob_payload = Vec::new();
            oob_req.encode(&mut oob_payload);
            node.handle_peer_message(
                peer1,
                test_message(crate::protocol::GETBLOCKTXN, &oob_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(!node.connected.contains_key(&peer1));
            assert!(node.peer_manager.discouraged().contains(addr1.ip()));

            let peer2 = crate::peer_manager::PeerId::new(2);
            let addr2: std::net::SocketAddr = "127.0.0.184:18444".parse().unwrap();
            let synced2 = make_synced_on_handle(
                &node.chain,
                crate::pow::Work::ZERO,
                crate::headerssync::Salt::new([9, 10], 0),
                now_secs,
                start,
            )
            .await;
            let _rx2 = insert_synthetic_peer(
                &mut node,
                peer2,
                addr2,
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced2),
            );
            let mut empty_indexes_payload = Vec::new();
            block1_hash.encode(&mut empty_indexes_payload);
            0u8.encode(&mut empty_indexes_payload);
            node.handle_peer_message(
                peer2,
                test_message(crate::protocol::GETBLOCKTXN, &empty_indexes_payload),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(!node.connected.contains_key(&peer2));
            assert!(node.peer_manager.discouraged().contains(addr2.ip()));

            node.drain_background().await;
            drop(node);
            drop(chain);
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn bip157_serving_enforces_limits_tip_cap_genesis_prev_header_and_misbehavior() {
        use crate::serialize::Encode;

        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let dir = TempDir::new("bip157-node");
            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 5, 11);
            let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
            let clock = u64::from(headers.last().unwrap().time) + 10;

            let (_owner, handle) = crate::chain_owner::ChainOwner::open_with_nursery_bytes(
                network,
                dir.path().to_path_buf(),
                clock,
                std::num::NonZeroUsize::new(64 * 1024).unwrap(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();

            handle
                .extend_headers(crate::fixtures::headers_batch(&headers[..4]), clock)
                .await
                .unwrap()
                .unwrap();
            for (index, block) in blocks[..4].iter().enumerate() {
                let height = std::num::NonZeroUsize::new(index + 1).unwrap();
                let pos = handle.block_position(height).await.unwrap().unwrap();
                let checked =
                    crate::block::CheckedBlock::decode_raw(pos, &encode_block_payload(block))
                        .unwrap();
                handle
                    .connect_blocks(checked, Vec::new())
                    .await
                    .unwrap()
                    .unwrap();
            }

            {
                let mut runner =
                    crate::index::IndexRunner::with_block_filter_handle(handle.clone())
                        .await
                        .unwrap();
                let index_fut = runner.run(|_| Ok::<(), std::io::Error>(()));
                let wait_fut = async {
                    loop {
                        if handle.filter_height().await.unwrap() == Some(4) {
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

            handle
                .extend_headers(crate::fixtures::headers_batch(&headers[4..]), clock)
                .await
                .unwrap()
                .unwrap();
            let pos5 = handle
                .block_position(std::num::NonZeroUsize::new(5).unwrap())
                .await
                .unwrap()
                .unwrap();
            let checked5 =
                crate::block::CheckedBlock::decode_raw(pos5, &encode_block_payload(&blocks[4]))
                    .unwrap();
            handle
                .connect_blocks(checked5, Vec::new())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(handle.filter_height().await.unwrap(), Some(4));

            let mut stored_filters = Vec::with_capacity(5);
            for height in 0..=4 {
                stored_filters.push(
                    handle
                        .read_block_filter(height)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap(),
                );
            }

            let make_node = |services: crate::protocol::ServiceFlags| {
                let net_group = crate::netgroup::NetGroupManager::new(None);
                let addrman = crate::addrman::AddrMan::new([7u8; 32], network, net_group);
                let pm_config = crate::peer_manager::PeerManagerConfig::new(
                    crate::peer_manager::PeerPolicy::Automatic {
                        full_slots: 8,
                        block_relay_slots: 2,
                        manual_peers: Vec::new(),
                        anchors: Vec::new(),
                    },
                    crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
                )
                .unwrap()
                .with_inbound_slots(8)
                .unwrap();
                let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
                let metrics = Box::leak(Box::new(crate::metrics::Metrics::from_handle(&handle)));
                let rpc_peers = Box::leak(Box::new(super::RpcPeers::default()));
                let rpc_stale_tip = Box::leak(Box::new(super::RpcStaleTip::new(false)));
                super::Node::new_with_handle(
                    handle.clone(),
                    peer_manager,
                    DetRng(42),
                    &super::PeerMode::Standalone,
                    crate::net::Transport::V1Only,
                    crate::net::ProxyConfig::default(),
                    metrics,
                    rpc_peers,
                    rpc_stale_tip,
                    None,
                )
                .unwrap()
                .with_local_services(services)
            };

            async fn attach_peer(
                node: &mut super::Node<'_, crate::netgroup::NetGroupManager, DetRng>,
                id: u64,
                octet: u8,
                clock: u64,
            ) -> (
                crate::peer_manager::PeerId,
                std::net::SocketAddr,
                tokio::sync::mpsc::Receiver<crate::net::OwnerToConn>,
            ) {
                let peer_id = crate::peer_manager::PeerId::new(id);
                let addr: std::net::SocketAddr =
                    format!("{}.1.0.1:18444", 11 + octet).parse().unwrap();
                let synced = make_synced_on_handle(
                    &node.chain,
                    crate::pow::Work::ZERO,
                    crate::headerssync::Salt::new([1, 2], usize::try_from(id).unwrap()),
                    clock,
                    tokio::time::Instant::now().into_std(),
                )
                .await;
                let rx = insert_synthetic_peer(
                    node,
                    peer_id,
                    addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    super::PeerSync::Synced(synced),
                );
                (peer_id, addr, rx)
            }

            let mut on_log = |_event: &crate::logging::Event<'_>| Ok::<(), std::io::Error>(());

            {
                let mut node_off = make_node(crate::protocol::ServiceFlags::NETWORK_WITNESS);
                let (peer_off, _, mut rx_off) = attach_peer(&mut node_off, 1, 1, clock).await;
                let mut req_bytes = Vec::new();
                crate::protocol::GetCFHeaders::new(
                    crate::protocol::BlockFilterType::Basic,
                    0,
                    blocks[3].header.hash(),
                )
                .encode(&mut req_bytes);
                node_off
                    .handle_peer_message(
                        peer_off,
                        test_message(crate::protocol::GETCFHEADERS, &req_bytes),
                        &mut on_log,
                    )
                    .await
                    .unwrap();
                assert!(node_off.connected.contains_key(&peer_off));
                assert!(rx_off.try_recv().is_err());
                node_off.drain_background().await;
            }

            let mut node = make_node(
                crate::protocol::ServiceFlags::NETWORK_WITNESS
                    .with(crate::protocol::ServiceFlags::COMPACT_FILTERS),
            );
            let (peer, _, mut rx) = attach_peer(&mut node, 2, 2, clock).await;

            async fn recv_outbound(
                rx: &mut tokio::sync::mpsc::Receiver<crate::net::OwnerToConn>,
            ) -> crate::net::OwnerToConn {
                tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                    .await
                    .expect("filter worker response timed out")
                    .expect("peer outbox closed unexpectedly")
            }

            let mut getcfheaders_0 = Vec::new();
            crate::protocol::GetCFHeaders::new(
                crate::protocol::BlockFilterType::Basic,
                0,
                blocks[3].header.hash(),
            )
            .encode(&mut getcfheaders_0);
            node.handle_peer_message(
                peer,
                test_message(crate::protocol::GETCFHEADERS, &getcfheaders_0),
                &mut on_log,
            )
            .await
            .unwrap();
            let crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::CFHeaders(
                cfheaders_0,
            )) = recv_outbound(&mut rx).await
            else {
                panic!("expected cfheaders");
            };
            assert_eq!(
                cfheaders_0.previous_filter_header(),
                crate::blockfilter::GENESIS_PREV_FILTER_HEADER
            );
            assert_eq!(cfheaders_0.stop_hash(), blocks[3].header.hash());
            let expected_hashes: Vec<_> = stored_filters.iter().map(|f| f.filter_hash).collect();
            assert_eq!(cfheaders_0.filter_hashes(), expected_hashes.as_slice());

            let mut getcfheaders_2 = Vec::new();
            crate::protocol::GetCFHeaders::new(
                crate::protocol::BlockFilterType::Basic,
                2,
                blocks[3].header.hash(),
            )
            .encode(&mut getcfheaders_2);
            node.handle_peer_message(
                peer,
                test_message(crate::protocol::GETCFHEADERS, &getcfheaders_2),
                &mut on_log,
            )
            .await
            .unwrap();
            let crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::CFHeaders(
                cfheaders_2,
            )) = recv_outbound(&mut rx).await
            else {
                panic!("expected cfheaders");
            };
            assert_eq!(
                cfheaders_2.previous_filter_header(),
                stored_filters[1].filter_header
            );
            assert_eq!(cfheaders_2.filter_hashes(), &expected_hashes[2..=4]);

            let mut getcfcheckpt = Vec::new();
            crate::protocol::GetCFCheckPt::new(
                crate::protocol::BlockFilterType::Basic,
                blocks[3].header.hash(),
            )
            .encode(&mut getcfcheckpt);
            node.handle_peer_message(
                peer,
                test_message(crate::protocol::GETCFCHECKPT, &getcfcheckpt),
                &mut on_log,
            )
            .await
            .unwrap();
            let crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::CFCheckPt(
                cfcheckpt,
            )) = recv_outbound(&mut rx).await
            else {
                panic!("expected cfcheckpt");
            };
            assert_eq!(cfcheckpt.stop_hash(), blocks[3].header.hash());
            assert!(cfcheckpt.filter_headers().is_empty());

            let mut getcfilters = Vec::new();
            crate::protocol::GetCFilters::new(
                crate::protocol::BlockFilterType::Basic,
                0,
                blocks[3].header.hash(),
            )
            .encode(&mut getcfilters);
            node.handle_peer_message(
                peer,
                test_message(crate::protocol::GETCFILTERS, &getcfilters),
                &mut on_log,
            )
            .await
            .unwrap();
            for stored in &stored_filters {
                let crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::CFilter(
                    cfilter,
                )) = recv_outbound(&mut rx).await
                else {
                    panic!("expected cfilter");
                };
                assert_eq!(
                    cfilter.filter_type(),
                    crate::protocol::BlockFilterType::Basic
                );
                assert_eq!(cfilter.block_hash(), stored.block_hash);
                assert_eq!(cfilter.filter_bytes(), stored.bytes.as_slice());
            }
            assert!(rx.try_recv().is_err());

            let mut unindexed_req = Vec::new();
            crate::protocol::GetCFilters::new(
                crate::protocol::BlockFilterType::Basic,
                0,
                blocks[4].header.hash(),
            )
            .encode(&mut unindexed_req);
            node.handle_peer_message(
                peer,
                test_message(crate::protocol::GETCFILTERS, &unindexed_req),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(node.connected.contains_key(&peer));
            assert!(rx.try_recv().is_err());

            let unknown_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0xee; 32]);
            let mut unknown_req = Vec::new();
            crate::protocol::GetCFCheckPt::new(
                crate::protocol::BlockFilterType::Basic,
                unknown_hash,
            )
            .encode(&mut unknown_req);
            node.handle_peer_message(
                peer,
                test_message(crate::protocol::GETCFCHECKPT, &unknown_req),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(node.connected.contains_key(&peer));
            assert!(rx.try_recv().is_err());

            let (bad_type_peer, bad_type_addr, _rx) = attach_peer(&mut node, 3, 3, clock).await;
            let mut bad_type_req = Vec::with_capacity(37);
            1u8.encode(&mut bad_type_req);
            0u32.encode(&mut bad_type_req);
            blocks[3].header.hash().encode(&mut bad_type_req);
            node.handle_peer_message(
                bad_type_peer,
                test_message(crate::protocol::GETCFILTERS, &bad_type_req),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(!node.connected.contains_key(&bad_type_peer));
            assert!(node.peer_manager.discouraged().contains(bad_type_addr.ip()));

            let (bad_range_peer, bad_range_addr, _rx) = attach_peer(&mut node, 4, 4, clock).await;
            let mut bad_range_req = Vec::new();
            crate::protocol::GetCFHeaders::new(
                crate::protocol::BlockFilterType::Basic,
                4,
                blocks[2].header.hash(),
            )
            .encode(&mut bad_range_req);
            node.handle_peer_message(
                bad_range_peer,
                test_message(crate::protocol::GETCFHEADERS, &bad_range_req),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(!node.connected.contains_key(&bad_range_peer));
            assert!(
                node.peer_manager
                    .discouraged()
                    .contains(bad_range_addr.ip())
            );

            let (malformed_peer, malformed_addr, _rx) = attach_peer(&mut node, 5, 5, clock).await;
            node.handle_peer_message(
                malformed_peer,
                test_message(crate::protocol::GETCFCHECKPT, &[0u8; 5]),
                &mut on_log,
            )
            .await
            .unwrap();
            assert!(!node.connected.contains_key(&malformed_peer));
            assert!(
                node.peer_manager
                    .discouraged()
                    .contains(malformed_addr.ip())
            );

            node.drain_background().await;
        });
    }

    #[test]
    fn bip157_serving_streams_beyond_outbox_capacity_without_blocking_node_or_other_peers() {
        use crate::serialize::Encode;

        runtime().block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let dir = TempDir::new("bip157-backpressure");
            let genesis = network.genesis();
            let block_count = crate::net::PEER_OUTBOX_CAPACITY + 12;
            let blocks = mine_regtest_chain(genesis, 1, block_count, 29);
            let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
            let clock = u64::from(headers.last().unwrap().time) + 10;

            let (_owner, handle) = crate::chain_owner::ChainOwner::open_with_nursery_bytes(
                network,
                dir.path().to_path_buf(),
                clock,
                std::num::NonZeroUsize::new(64 * 1024).unwrap(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .await
            .unwrap();

            handle
                .extend_headers(crate::fixtures::headers_batch(&headers), clock)
                .await
                .unwrap()
                .unwrap();
            for (index, block) in blocks.iter().enumerate() {
                let height = std::num::NonZeroUsize::new(index + 1).unwrap();
                let pos = handle.block_position(height).await.unwrap().unwrap();
                let checked =
                    crate::block::CheckedBlock::decode_raw(pos, &encode_block_payload(block))
                        .unwrap();
                handle
                    .connect_blocks(checked, Vec::new())
                    .await
                    .unwrap()
                    .unwrap();
            }
            handle.flush().await.unwrap().unwrap();

            {
                let mut runner =
                    crate::index::IndexRunner::with_block_filter_handle(handle.clone())
                        .await
                        .unwrap();
                let index_fut = runner.run(|_| Ok::<(), std::io::Error>(()));
                let wait_fut = async {
                    loop {
                        if handle.filter_height().await.unwrap() == Some(block_count) {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                };
                let mut index_fut = std::pin::pin!(index_fut);
                let mut wait_fut = std::pin::pin!(wait_fut);
                tokio::time::timeout(
                    std::time::Duration::from_secs(15),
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
                .expect("filter index must reach tip");
            }
            handle.flush().await.unwrap().unwrap();

            let mut expected_filters = Vec::with_capacity(block_count + 1);
            for height in 0..=block_count {
                expected_filters.push(
                    handle
                        .read_block_filter(height)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap(),
                );
            }

            let net_group = crate::netgroup::NetGroupManager::new(None);
            let addrman = crate::addrman::AddrMan::new([9u8; 32], network, net_group);
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Automatic {
                    full_slots: 8,
                    block_relay_slots: 2,
                    manual_peers: Vec::new(),
                    anchors: Vec::new(),
                },
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(8)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = Box::leak(Box::new(crate::metrics::Metrics::from_handle(&handle)));
            let rpc_peers = Box::leak(Box::new(super::RpcPeers::default()));
            let rpc_stale_tip = Box::leak(Box::new(super::RpcStaleTip::new(false)));
            let mut node = super::Node::new_with_handle(
                handle.clone(),
                peer_manager,
                DetRng(99),
                &super::PeerMode::Standalone,
                crate::net::Transport::V1Only,
                crate::net::ProxyConfig::default(),
                metrics,
                rpc_peers,
                rpc_stale_tip,
                None,
            )
            .unwrap()
            .with_local_services(
                crate::protocol::ServiceFlags::NETWORK_WITNESS
                    .with(crate::protocol::ServiceFlags::COMPACT_FILTERS),
            );

            async fn attach_peer(
                node: &mut super::Node<'_, crate::netgroup::NetGroupManager, DetRng>,
                id: u64,
                octet: u8,
                clock: u64,
            ) -> (
                crate::peer_manager::PeerId,
                tokio::sync::mpsc::Receiver<crate::net::OwnerToConn>,
            ) {
                let peer_id = crate::peer_manager::PeerId::new(id);
                let addr: std::net::SocketAddr =
                    format!("{}.2.0.1:18444", 11 + octet).parse().unwrap();
                let synced = make_synced_on_handle(
                    &node.chain,
                    crate::pow::Work::ZERO,
                    crate::headerssync::Salt::new([3, 4], usize::try_from(id).unwrap()),
                    clock,
                    tokio::time::Instant::now().into_std(),
                )
                .await;
                let rx = insert_synthetic_peer(
                    node,
                    peer_id,
                    addr,
                    crate::peer_manager::PeerRole::OutboundFull,
                    None,
                    super::PeerSync::Synced(synced),
                );
                (peer_id, rx)
            }

            let (slow_peer, mut slow_rx) = attach_peer(&mut node, 1, 1, clock).await;
            let (fast_peer, mut fast_rx) = attach_peer(&mut node, 2, 2, clock).await;
            let (drop_peer, _drop_rx) = attach_peer(&mut node, 3, 3, clock).await;
            let mut on_log = |_event: &crate::logging::Event<'_>| Ok::<(), std::io::Error>(());

            let tip_hash = blocks[block_count - 1].header.hash();
            let mut full_range = Vec::new();
            crate::protocol::GetCFilters::new(crate::protocol::BlockFilterType::Basic, 0, tip_hash)
                .encode(&mut full_range);

            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                node.handle_peer_message(
                    slow_peer,
                    test_message(crate::protocol::GETCFILTERS, &full_range),
                    &mut on_log,
                ),
            )
            .await
            .expect("getcfilters must return immediately without blocking node")
            .unwrap();

            let mut headers_req = Vec::new();
            crate::protocol::GetCFHeaders::new(
                crate::protocol::BlockFilterType::Basic,
                1,
                tip_hash,
            )
            .encode(&mut headers_req);
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                node.handle_peer_message(
                    fast_peer,
                    test_message(crate::protocol::GETCFHEADERS, &headers_req),
                    &mut on_log,
                ),
            )
            .await
            .expect("second peer must not be blocked by slow peer")
            .unwrap();

            let crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::CFHeaders(
                cfheaders,
            )) = tokio::time::timeout(std::time::Duration::from_secs(5), fast_rx.recv())
                .await
                .expect("fast peer cfheaders timed out")
                .expect("fast peer channel closed")
            else {
                panic!("expected cfheaders");
            };
            assert_eq!(
                cfheaders.previous_filter_header(),
                expected_filters[0].filter_header
            );
            let expected_hashes: Vec<_> = expected_filters[1..]
                .iter()
                .map(|stored| stored.filter_hash)
                .collect();
            assert_eq!(cfheaders.filter_hashes(), expected_hashes.as_slice());

            for expected in &expected_filters {
                let crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::CFilter(
                    cfilter,
                )) = tokio::time::timeout(std::time::Duration::from_secs(5), slow_rx.recv())
                    .await
                    .expect("slow peer cfilter timed out")
                    .expect("slow peer channel closed")
                else {
                    panic!("expected cfilter");
                };
                assert_eq!(cfilter.block_hash(), expected.block_hash);
                assert_eq!(cfilter.filter_bytes(), expected.bytes.as_slice());
            }
            assert!(slow_rx.try_recv().is_err());

            node.handle_peer_message(
                drop_peer,
                test_message(crate::protocol::GETCFILTERS, &full_range),
                &mut on_log,
            )
            .await
            .unwrap();
            node.drop_connected_peer(
                drop_peer,
                &super::PeerEnd::Run(crate::net::RunError::Closed),
                &mut on_log,
            )
            .unwrap();
            assert!(!node.connected.contains_key(&drop_peer));

            node.drain_background().await;
        });
    }

    #[test]
    fn utreexo_bridge_service_bits_and_proof_serving_notfound_announcements_and_misbehavior() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("elo-uproof-node-{}-{unique}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();

            let chain = crate::chain::Chain::open(
                network,
                &dir,
                crate::net::clock(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let (chain_owner, chain_handle) =
                crate::chain_owner::ChainOwner::spawn_from_chain(chain);

            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 6, 950);
            let mut raw_blocks = Vec::with_capacity(blocks.len());
            for block in &blocks {
                let mut raw = Vec::new();
                block.header.encode(&mut raw);
                let txs = block.transactions.as_ref().unwrap();
                crate::serialize::write_compact_u64(&mut raw, (1 + txs.rest.len()) as u64);
                txs.first.encode(&mut raw);
                for tx in &txs.rest {
                    tx.encode(&mut raw);
                }
                raw_blocks.push(raw);
            }
            for raw in &raw_blocks[..5] {
                let submitted = chain_handle
                    .submit_block(raw.clone(), crate::net::clock())
                    .await
                    .unwrap();
                assert!(submitted.is_ok(), "{submitted:?}");
            }

            let (mut bridge_runner, bridge_handle) =
                crate::utreexo_bridge::UtreexoBridgeRunner::open(
                    chain_handle.clone(),
                    dir.clone(),
                    3,
                )
                .await
                .unwrap();

            let base_services = crate::protocol::ServiceFlags::NETWORK_WITNESS
                .with(crate::protocol::ServiceFlags::P2P_V2);
            let snapshot_at_5 = chain_handle.snapshot();
            assert_eq!(
                crate::utreexo_bridge::UtreexoBridgeHandle::advertised_service_flags(
                    None,
                    &snapshot_at_5,
                    true,
                ),
                crate::protocol::ServiceFlags::NONE
            );
            assert_eq!(
                crate::utreexo_bridge::UtreexoBridgeHandle::advertised_service_flags(
                    Some(&bridge_handle),
                    &snapshot_at_5,
                    false,
                ),
                crate::protocol::ServiceFlags::NONE
            );
            assert_eq!(
                crate::utreexo_bridge::UtreexoBridgeHandle::advertised_service_flags(
                    Some(&bridge_handle),
                    &snapshot_at_5,
                    true,
                ),
                crate::protocol::ServiceFlags::NONE
            );

            let addrman = crate::addrman::AddrMan::new(
                [9_u8; 32],
                network,
                LoopbackOctetGroup::distinct(),
            );
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(8)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let listener = crate::net::listen_p2p("127.0.0.1:0".parse().unwrap()).unwrap();
            let listen_addr = listener.local_addr().unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&chain_handle)
                .with_utreexo_bridge(bridge_handle.clone());
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let (submitter, submissions) = crate::submission::channel();
            let mut node = super::Node::new_with_handle(
                chain_handle.clone(),
                peer_manager,
                DetRng(77),
                &super::PeerMode::Standalone,
                crate::net::Transport::V2FallbackV1,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap()
            .with_submissions(submissions)
            .with_local_services(base_services)
            .with_p2p_listener(listener)
            .with_utreexo_bridge(bridge_handle.clone());

            let block_hashes: Vec<_> = blocks.iter().map(|b| b.header.hash()).collect();
            let block6_raw = raw_blocks[5].clone();
            let bridge_for_client = bridge_handle.clone();
            let (start_bridge_tx, start_bridge_rx) = tokio::sync::oneshot::channel::<()>();

            let bridge_task = tokio::spawn(async move {
                let _ = start_bridge_rx.await;
                let _ = bridge_runner.run(|_| Ok(())).await;
            });

            let client_task = tokio::spawn(async move {
                use crate::serialize::Decode;
                let mut catchup_stream = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
                let mut catchup_framing = crate::transport::PeerFraming::v1(network);
                let mut ver_payload = Vec::new();
                crate::net_processing::our_version(
                    crate::net::NetSocketAddr::from(listen_addr),
                    crate::net::timestamp(),
                    0x1001,
                    crate::tx_relay::Relay::Transactions,
                    crate::protocol::ServiceFlags::NONE,
                    0,
                )
                .encode(&mut ver_payload);
                catchup_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::VERSION,
                        &ver_payload,
                    ))
                    .await
                    .unwrap();
                let mut server_ver = None;
                let mut got_verack = false;
                while server_ver.is_none() || !got_verack {
                    let msg =
                        read_framed_message_async(&mut catchup_stream, &mut catchup_framing).await;
                    if msg.msg_type() == crate::protocol::VERSION {
                        let mut input = msg.payload();
                        server_ver = Some(crate::protocol::Version::decode(&mut input).unwrap());
                    } else if msg.msg_type() == crate::protocol::VERACK {
                        got_verack = true;
                    }
                }
                let catchup_services = server_ver.unwrap().services;
                assert!(!catchup_services.has(crate::protocol::ServiceFlags::UTREEXO));
                assert!(!catchup_services.has(crate::protocol::ServiceFlags::UTREEXO_ARCHIVE));
                catchup_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::VERACK,
                        &[],
                    ))
                    .await
                    .unwrap();
                catchup_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::SENDHEADERS,
                        &[],
                    ))
                    .await
                    .unwrap();

                let above_tip_req = crate::protocol::GetUtreexoProof::all(block_hashes[4]);
                catchup_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::GETUPROOF,
                        &above_tip_req.to_bytes(),
                    ))
                    .await
                    .unwrap();
                let above_reply = loop {
                    let msg =
                        read_framed_message_async(&mut catchup_stream, &mut catchup_framing).await;
                    if msg.msg_type() == crate::protocol::NOTFOUND {
                        break msg;
                    }
                };
                assert_eq!(
                    crate::protocol::NotFound::from_bytes(above_reply.payload()),
                    Ok(crate::protocol::NotFound::utreexo_proof(block_hashes[4]))
                );

                let _ = start_bridge_tx.send(());
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                while bridge_for_client.snapshot().height < 5 {
                    assert!(tokio::time::Instant::now() < deadline);
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }

                let mut v2_stream = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
                let mut v2_framing = v2_initiator_handshake_async(&mut v2_stream, network).await;
                let mut v2_ver_payload = Vec::new();
                crate::net_processing::our_version(
                    crate::net::NetSocketAddr::from(listen_addr),
                    crate::net::timestamp(),
                    0x2002,
                    crate::tx_relay::Relay::Transactions,
                    crate::protocol::ServiceFlags::NONE,
                    0,
                )
                .encode(&mut v2_ver_payload);
                let frame = v2_framing.encode(crate::protocol::VERSION, &v2_ver_payload);
                v2_stream.write_all(&frame).await.unwrap();
                let mut v2_server_ver = None;
                let mut v2_got_verack = false;
                while v2_server_ver.is_none() || !v2_got_verack {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    if msg.msg_type() == crate::protocol::VERSION {
                        let mut input = msg.payload();
                        v2_server_ver = Some(crate::protocol::Version::decode(&mut input).unwrap());
                    } else if msg.msg_type() == crate::protocol::VERACK {
                        v2_got_verack = true;
                    }
                }
                let tip_services = v2_server_ver.unwrap().services;
                assert!(tip_services.has(crate::protocol::ServiceFlags::UTREEXO));
                assert!(!tip_services.has(crate::protocol::ServiceFlags::UTREEXO_ARCHIVE));
                let verack_frame = v2_framing.encode(crate::protocol::VERACK, &[]);
                v2_stream.write_all(&verack_frame).await.unwrap();

                let below_req = crate::protocol::GetUtreexoProof::all(block_hashes[0]);
                let frame = v2_framing.encode(crate::protocol::GETUPROOF, &below_req.to_bytes());
                v2_stream.write_all(&frame).await.unwrap();
                let below_reply = loop {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    if msg.msg_type() == crate::protocol::NOTFOUND {
                        break msg;
                    }
                };
                assert_eq!(
                    crate::protocol::NotFound::from_bytes(below_reply.payload()),
                    Ok(crate::protocol::NotFound::utreexo_proof(block_hashes[0]))
                );

                let unknown_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0xee; 32]);
                let unknown_req = crate::protocol::GetUtreexoProof::all(unknown_hash);
                let frame = v2_framing.encode(crate::protocol::GETUPROOF, &unknown_req.to_bytes());
                v2_stream.write_all(&frame).await.unwrap();
                let unknown_reply = loop {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    if msg.msg_type() == crate::protocol::NOTFOUND {
                        break msg;
                    }
                };
                assert_eq!(
                    crate::protocol::NotFound::from_bytes(unknown_reply.payload()),
                    Ok(crate::protocol::NotFound::utreexo_proof(unknown_hash))
                );

                let valid_req = crate::protocol::GetUtreexoProof::all(block_hashes[4]);
                let frame = v2_framing.encode(crate::protocol::GETUPROOF, &valid_req.to_bytes());
                v2_stream.write_all(&frame).await.unwrap();
                let valid_reply = loop {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    if msg.msg_type() == crate::protocol::UPROOF {
                        break msg;
                    }
                };
                let decoded =
                    crate::protocol::UtreexoProofMessage::from_bytes(valid_reply.payload())
                        .unwrap();
                assert_eq!(decoded.block_hash(), block_hashes[4]);

                let submitted = submitter
                    .submit(crate::submission::SubmissionPayload::Block(block6_raw))
                    .await
                    .unwrap();
                assert!(submitted.is_ok(), "{submitted:?}");

                let inv_msg = loop {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    if msg.msg_type() == crate::protocol::INV {
                        break msg;
                    }
                };
                let mut inv_in = inv_msg.payload();
                let inv_items = crate::protocol::decode_getdata_items(&mut inv_in).unwrap();
                assert_eq!(inv_items.len(), 1);
                assert_eq!(inv_items[0].hash, block_hashes[5]);

                let catchup_inv = loop {
                    let msg =
                        read_framed_message_async(&mut catchup_stream, &mut catchup_framing).await;
                    if msg.msg_type() == crate::protocol::INV {
                        break msg;
                    }
                };
                let mut catchup_inv_in = catchup_inv.payload();
                let catchup_inv_items =
                    crate::protocol::decode_getdata_items(&mut catchup_inv_in).unwrap();
                assert_eq!(catchup_inv_items.len(), 1);
                assert_eq!(catchup_inv_items[0].hash, block_hashes[4]);

                let catchup_headers = loop {
                    let msg =
                        read_framed_message_async(&mut catchup_stream, &mut catchup_framing).await;
                    if msg.msg_type() == crate::protocol::HEADERS {
                        break msg;
                    }
                };
                let mut hdr_in = catchup_headers.payload();
                let announced_headers =
                    crate::protocol::Headers::decode(&mut hdr_in).unwrap();
                assert_eq!(announced_headers.as_slice().len(), 1);
                assert_eq!(announced_headers.as_slice()[0].hash(), block_hashes[5]);

                let req6 = crate::protocol::GetUtreexoProof::all(block_hashes[5]);
                let frame = v2_framing.encode(crate::protocol::GETUPROOF, &req6.to_bytes());
                v2_stream.write_all(&frame).await.unwrap();
                let reply6 = loop {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    assert_ne!(msg.msg_type(), crate::protocol::NOTFOUND);
                    if msg.msg_type() == crate::protocol::UPROOF {
                        break msg;
                    }
                };
                let decoded6 =
                    crate::protocol::UtreexoProofMessage::from_bytes(reply6.payload()).unwrap();
                assert_eq!(decoded6.block_hash(), block_hashes[5]);

                let mut bad_stream = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
                let mut bad_framing = crate::transport::PeerFraming::v1(network);
                let mut bad_ver = Vec::new();
                crate::net_processing::our_version(
                    crate::net::NetSocketAddr::from(listen_addr),
                    crate::net::timestamp(),
                    0x3003,
                    crate::tx_relay::Relay::Transactions,
                    crate::protocol::ServiceFlags::NONE,
                    0,
                )
                .encode(&mut bad_ver);
                bad_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::VERSION,
                        &bad_ver,
                    ))
                    .await
                    .unwrap();
                let mut bad_verack = false;
                while !bad_verack {
                    let msg = read_framed_message_async(&mut bad_stream, &mut bad_framing).await;
                    if msg.msg_type() == crate::protocol::VERACK {
                        bad_verack = true;
                    }
                }
                bad_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::VERACK,
                        &[],
                    ))
                    .await
                    .unwrap();
                bad_stream
                    .write_all(&crate::transport::encode(
                        network,
                        crate::protocol::GETUPROOF,
                        &[0xaa; 5],
                    ))
                    .await
                    .unwrap();
                let mut disconnected = false;
                for _ in 0..16 {
                    match bad_framing.read_message(&mut bad_stream).await {
                        Ok(_) => {}
                        Err(
                            crate::transport::ReadError::Closed
                            | crate::transport::ReadError::Io(_),
                        ) => {
                            disconnected = true;
                            break;
                        }
                        Err(other) => panic!("unexpected read error: {other:?}"),
                    }
                }
                assert!(disconnected);

                let ping_nonce = 0x55aa_1122_u64;
                let frame = v2_framing.encode(crate::protocol::PING, &ping_nonce.to_le_bytes());
                v2_stream.write_all(&frame).await.unwrap();
                loop {
                    let msg = read_framed_message_async(&mut v2_stream, &mut v2_framing).await;
                    if msg.msg_type() == crate::protocol::PONG {
                        assert_eq!(msg.payload(), &ping_nonce.to_le_bytes());
                        break;
                    }
                }

                drop(v2_stream);
                drop(catchup_stream);
            });

            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            {
                let mut client = std::pin::pin!(client_task);
                let mut node_run = std::pin::pin!(node.run(&mut on_log));
                tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    std::future::poll_fn(|cx| {
                        if let std::task::Poll::Ready(result) = client.as_mut().poll(cx) {
                            return std::task::Poll::Ready(result);
                        }
                        let _ = node_run.as_mut().poll(cx);
                        std::task::Poll::Pending
                    }),
                )
                .await
                .expect("utreexo bridge node test timed out")
                .unwrap();
            }

            let scraped = metrics.render_for_test();
            assert!(
                scraped.contains("elo_utreexo_bridge_proofs_served_total{transport=\"v2\"} 2\n")
                    && scraped.contains(
                        "elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"above_tip\"} 1\n"
                    )
                    && scraped.contains(
                        "elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"below_first_height\"} 1\n"
                    )
                    && scraped.contains(
                        "elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"unknown_block\"} 1\n"
                    )
                    && scraped.contains("elo_peer_misbehavior_total 1\n"),
                "{scraped}"
            );

            bridge_task.abort();
            node.drain_background().await;
            drop(node);
            chain_owner.shutdown_without_flush().await.unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        });
    }

    #[test]
    fn utreexo_bridge_requires_listener_and_budgets_contended_proof_reads() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("elo-uproof-gate-{}-{unique}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();

            let chain = crate::chain::Chain::open(
                network,
                &dir,
                crate::net::clock(),
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let (chain_owner, chain_handle) =
                crate::chain_owner::ChainOwner::spawn_from_chain(chain);

            let genesis = network.genesis();
            let blocks = mine_regtest_chain(genesis, 1, 2, 950);
            for block in &blocks {
                let mut raw = Vec::new();
                block.header.encode(&mut raw);
                let txs = block.transactions.as_ref().unwrap();
                crate::serialize::write_compact_u64(&mut raw, (1 + txs.rest.len()) as u64);
                txs.first.encode(&mut raw);
                for tx in &txs.rest {
                    tx.encode(&mut raw);
                }
                let submitted = chain_handle
                    .submit_block(raw, crate::net::clock())
                    .await
                    .unwrap();
                assert!(submitted.is_ok(), "{submitted:?}");
            }

            let (mut bridge_runner, bridge_handle) =
                crate::utreexo_bridge::UtreexoBridgeRunner::open(
                    chain_handle.clone(),
                    dir.clone(),
                    0,
                )
                .await
                .unwrap();
            let bridge_task = tokio::spawn(async move {
                let _ = bridge_runner.run(|_| Ok(())).await;
            });
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            while bridge_handle.snapshot().height < 2 {
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }

            let addrman =
                crate::addrman::AddrMan::new([5_u8; 32], network, LoopbackOctetGroup::distinct());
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
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = crate::metrics::Metrics::from_handle(&chain_handle)
                .with_utreexo_bridge(bridge_handle.clone());
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let mut node = super::Node::new_with_handle(
                chain_handle.clone(),
                peer_manager,
                DetRng(88),
                &super::PeerMode::Standalone,
                crate::net::Transport::V2FallbackV1,
                crate::net::ProxyConfig::default(),
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .unwrap()
            .with_utreexo_bridge(bridge_handle.clone());

            let peer_id = crate::peer_manager::PeerId::new(1);
            let work_min = crate::pow::chain_work_min(network);
            let synced = make_synced_on_handle(
                &node.chain,
                work_min,
                crate::headerssync::Salt::new([1, 2], 0),
                crate::net::clock(),
                std::time::Instant::now(),
            )
            .await;
            let mut rx = insert_synthetic_peer(
                &mut node,
                peer_id,
                "127.0.0.1:18444".parse().unwrap(),
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced),
            );
            let tx = node.connected[&peer_id].meta.tx.clone();
            node.connected.get_mut(&peer_id).unwrap().meta.transport =
                crate::metrics::PeerTransport::V2;
            node.connected
                .get_mut(&peer_id)
                .unwrap()
                .meta
                .is_utreexo_peer = true;

            let block_hash = blocks[1].header.hash();
            let req = crate::protocol::GetUtreexoProof::all(block_hash);
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());
            node.handle_getuproof(peer_id, &req.to_bytes(), &mut on_log)
                .await
                .unwrap();
            let outbound = rx.try_recv().expect("notfound queued immediately");
            assert!(matches!(
                outbound,
                crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::NotFound(nf))
                    if nf == crate::protocol::NotFound::utreexo_proof(block_hash)
            ));
            assert!(node.connected[&peer_id].meta.proof_worker.is_none());

            let budget = crate::net::ProofSendBudget::new();
            let mut blockers = Vec::new();
            let slots = crate::net::UPROOF_QUEUED_BYTES_GLOBAL_MAX
                / crate::net::UPROOF_QUEUED_BYTES_PER_PEER_MAX;
            for idx in 0..slots {
                let blocker_peer = crate::peer_manager::PeerId::new(100 + idx as u64);
                let (btx, _brx) = tokio::sync::mpsc::channel(1);
                let permit = budget
                    .acquire_unless_closed(
                        blocker_peer,
                        crate::net::UPROOF_QUEUED_BYTES_PER_PEER_MAX,
                        &btx,
                    )
                    .await
                    .unwrap();
                blockers.push((permit, _brx));
            }
            let config = super::ProofServeWorkerConfig {
                peer_id,
                transport: crate::metrics::PeerTransport::V2,
                chain: chain_handle.clone(),
                bridge: bridge_handle.clone(),
                reader: bridge_handle.proof_reader().unwrap(),
                peer_tx: tx.clone(),
                read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(
                    super::UPROOF_SERVE_CONCURRENCY_MAX,
                )),
                send_budget: budget.clone(),
                counters: metrics.utreexo_serve_counters(),
            };
            let task = tokio::spawn(async move {
                super::read_and_budget_proof(&config, crate::transport::WireVersion::V2, &req, 2)
                    .await
            });
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            assert!(!task.is_finished());
            assert_eq!(budget.peer_queued_bytes(peer_id), 0);

            drop(blockers);
            let reply = task
                .await
                .unwrap()
                .expect("proof served after budget freed");
            let super::ServedProofReply::Proof(queued) = reply else {
                panic!("expected proof reply after budget release");
            };
            assert_eq!(queued.wire(), crate::transport::WireVersion::V2);
            assert_eq!(budget.peer_queued_bytes(peer_id), queued.payload().len());
            drop(queued);
            assert_eq!(budget.peer_queued_bytes(peer_id), 0);
            assert_eq!(budget.global_queued_bytes(), 0);

            bridge_task.abort();
            node.drain_background().await;
            drop(node);
            chain_owner.shutdown_without_flush().await.unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
        });
    }

    #[test]
    fn inbound_accept_error_counts_and_throttles_logs() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let addrman =
                crate::addrman::AddrMan::new([9_u8; 32], network, LoopbackOctetGroup::distinct());
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(4)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let mut node = new_test_node(
                &chain,
                peer_manager,
                DetRng(91),
                &super::PeerMode::Standalone,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );

            let failure_logs = std::cell::RefCell::new(Vec::new());
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::P2pFailure { kind } = *event {
                    failure_logs.borrow_mut().push(kind);
                }
                Ok(())
            };

            for kind in [
                std::io::ErrorKind::ConnectionAborted,
                std::io::ErrorKind::ConnectionReset,
                std::io::ErrorKind::Interrupted,
            ] {
                let err = std::io::Error::new(kind, "transient");
                node.handle_inbound_accept_error(&err, &mut on_log).unwrap();
            }
            assert!(node.accept_backoff_until.is_none());
            assert!(failure_logs.borrow().is_empty());
            assert!(
                metrics
                    .text()
                    .contains("elo_p2p_inbound_failures_total{kind=\"accept\"} 0\n")
            );

            let emfile = std::io::Error::from_raw_os_error(24);
            node.handle_inbound_accept_error(&emfile, &mut on_log)
                .unwrap();
            assert!(node.accept_backoff_until.is_some());
            assert_eq!(
                *failure_logs.borrow(),
                vec![super::P2pInboundFailure::Accept]
            );
            assert!(
                metrics
                    .text()
                    .contains("elo_p2p_inbound_failures_total{kind=\"accept\"} 1\n")
            );

            tokio::time::advance(std::time::Duration::from_secs(4)).await;
            node.handle_inbound_accept_error(&emfile, &mut on_log)
                .unwrap();
            assert_eq!(failure_logs.borrow().len(), 1);
            assert!(
                metrics
                    .text()
                    .contains("elo_p2p_inbound_failures_total{kind=\"accept\"} 2\n")
            );

            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            node.handle_inbound_accept_error(&emfile, &mut on_log)
                .unwrap();
            assert_eq!(
                *failure_logs.borrow(),
                vec![
                    super::P2pInboundFailure::Accept,
                    super::P2pInboundFailure::Accept,
                ]
            );
            assert!(
                metrics
                    .text()
                    .contains("elo_p2p_inbound_failures_total{kind=\"accept\"} 3\n")
            );
        });
    }

    #[test]
    fn inbound_saturation_logs_once_per_episode_and_pauses_listener_until_slot_frees() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let addrman =
                crate::addrman::AddrMan::new([10_u8; 32], network, LoopbackOctetGroup::distinct());
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(4)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let node_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut node = new_test_node(
                &chain,
                peer_manager,
                DetRng(92),
                &super::PeerMode::Standalone,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .with_p2p_listener(node_listener);

            for i in 1..super::PENDING_INBOUND_MAX {
                let peer_id = crate::peer_manager::PeerId::new(u64::try_from(i).unwrap());
                let (tx, _rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
                let handle = tokio::spawn(std::future::pending::<()>());
                assert_eq!(
                    node.pending_inbounds
                        .insert(peer_id, super::PendingInboundTask { tx, handle }),
                    super::PendingInboundInsert::BelowCap
                );
            }
            node.next_peer_id = u64::try_from(super::PENDING_INBOUND_MAX).unwrap();
            assert!(node.should_poll_p2p_listener());

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_addr = listener.local_addr().unwrap();

            let saturated_limits = std::cell::RefCell::new(Vec::new());
            let mut on_log = |event: &crate::logging::Event<'_>| {
                if let crate::logging::Event::P2pSaturated { limit } = *event {
                    saturated_limits.borrow_mut().push(limit.get());
                }
                Ok(())
            };

            let _client1 = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
            let (server1, addr1) = listener.accept().await.unwrap();
            node.handle_inbound_accepted(server1, addr1, &mut on_log)
                .unwrap();
            assert_eq!(node.pending_inbounds.len(), super::PENDING_INBOUND_MAX);
            assert!(!node.should_poll_p2p_listener());
            assert_eq!(*saturated_limits.borrow(), vec![super::PENDING_INBOUND_MAX]);

            node.handle_conn_event(
                crate::net::ConnToOwner::InboundFailed {
                    peer_id: crate::peer_manager::PeerId::new(1),
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    error: crate::net::HandshakeError::Closed,
                },
                &mut on_log,
            )
            .await
            .unwrap();
            assert_eq!(node.pending_inbounds.len(), super::PENDING_INBOUND_MAX - 1);
            assert!(node.should_poll_p2p_listener());
            assert!(
                metrics
                    .text()
                    .contains("elo_p2p_inbound_failures_total{kind=\"handshake\"} 1\n")
            );

            let _client2 = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
            let (server2, addr2) = listener.accept().await.unwrap();
            node.handle_inbound_accepted(server2, addr2, &mut on_log)
                .unwrap();
            assert_eq!(node.pending_inbounds.len(), super::PENDING_INBOUND_MAX);
            assert!(!node.should_poll_p2p_listener());
            assert_eq!(
                *saturated_limits.borrow(),
                vec![super::PENDING_INBOUND_MAX, super::PENDING_INBOUND_MAX]
            );

            node.abort_all_tasks();
            assert!(node.pending_inbounds.is_empty());
            assert!(node.should_poll_p2p_listener());
        });
    }

    #[test]
    fn inbound_banned_and_discouraged_drops_increment_banned_counter() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let addrman =
                crate::addrman::AddrMan::new([11_u8; 32], network, LoopbackOctetGroup::distinct());
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(4)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let mut node = new_test_node(
                &chain,
                peer_manager,
                DetRng(93),
                &super::PeerMode::Standalone,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );

            let now_secs = node.now_secs(tokio::time::Instant::now());
            node.peer_manager
                .ban(
                    crate::ban::BanTarget::parse("127.0.0.1").unwrap(),
                    crate::ban::BanTime::default(),
                    now_secs,
                )
                .unwrap();

            let discouraged_addr: std::net::SocketAddr = "127.0.0.2:41002".parse().unwrap();
            node.peer_manager.record_dial_misbehavior(
                crate::net::NetSocketAddr::from(discouraged_addr),
                crate::peer_manager::PeerRole::OutboundFull,
                crate::misbehavior::Violation::PreHandshakeMessage,
            );
            assert!(
                node.peer_manager
                    .discouraged()
                    .contains(crate::net::NetAddr::from(discouraged_addr.ip()))
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_addr = listener.local_addr().unwrap();
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            let _client1 = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
            let (server1, banned_addr) = listener.accept().await.unwrap();
            node.handle_inbound_accepted(server1, banned_addr, &mut on_log)
                .unwrap();
            assert!(node.pending_inbounds.is_empty());
            assert!(
                metrics
                    .text()
                    .contains("elo_p2p_inbound_failures_total{kind=\"banned\"} 1\n")
            );

            let _client2 = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
            let (server2, _) = listener.accept().await.unwrap();
            node.handle_inbound_accepted(server2, discouraged_addr, &mut on_log)
                .unwrap();
            assert!(node.pending_inbounds.is_empty());
            assert!(
                metrics
                    .text()
                    .contains("elo_p2p_inbound_failures_total{kind=\"banned\"} 2\n")
            );
        });
    }

    #[test]
    fn inbound_failed_increments_handshake_counter_alongside_misbehavior() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let addrman =
                crate::addrman::AddrMan::new([12_u8; 32], network, LoopbackOctetGroup::distinct());
            let pm_config = crate::peer_manager::PeerManagerConfig::new(
                crate::peer_manager::PeerPolicy::Standalone,
                crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(4)
            .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let mut node = new_test_node(
                &chain,
                peer_manager,
                DetRng(94),
                &super::PeerMode::Standalone,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            );
            let mut on_log = |_: &crate::logging::Event<'_>| Ok(());

            node.handle_conn_event(
                crate::net::ConnToOwner::InboundFailed {
                    peer_id: crate::peer_manager::PeerId::new(99),
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    error: crate::net::HandshakeError::NetProcessing(
                        crate::net::PeerHandshakeError::PreHandshakeMessage,
                    ),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            let text = metrics.text();
            assert!(text.contains("elo_p2p_inbound_failures_total{kind=\"handshake\"} 0\n"));
            assert!(text.contains("elo_peer_misbehavior_total 0\n"));

            for id in [1_u64, 2_u64] {
                let peer_id = crate::peer_manager::PeerId::new(id);
                let (tx, _rx) = tokio::sync::mpsc::channel(crate::net::PEER_OUTBOX_CAPACITY);
                let handle = tokio::spawn(std::future::pending::<()>());
                assert_eq!(
                    node.pending_inbounds
                        .insert(peer_id, super::PendingInboundTask { tx, handle }),
                    super::PendingInboundInsert::BelowCap
                );
            }

            node.handle_conn_event(
                crate::net::ConnToOwner::InboundFailed {
                    peer_id: crate::peer_manager::PeerId::new(1),
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    error: crate::net::HandshakeError::Closed,
                },
                &mut on_log,
            )
            .await
            .unwrap();
            let text = metrics.text();
            assert!(text.contains("elo_p2p_inbound_failures_total{kind=\"handshake\"} 1\n"));
            assert!(text.contains("elo_peer_misbehavior_total 0\n"));

            node.handle_conn_event(
                crate::net::ConnToOwner::InboundFailed {
                    peer_id: crate::peer_manager::PeerId::new(2),
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    error: crate::net::HandshakeError::NetProcessing(
                        crate::net::PeerHandshakeError::PreHandshakeMessage,
                    ),
                },
                &mut on_log,
            )
            .await
            .unwrap();
            let text = metrics.text();
            assert!(text.contains("elo_p2p_inbound_failures_total{kind=\"handshake\"} 2\n"));
            assert!(text.contains("elo_peer_misbehavior_total 1\n"));
            assert!(node.pending_inbounds.is_empty());
        });
    }

    #[test]
    fn getbspent_serves_unpruned_refuses_pruned_and_disabled_with_notfound_and_drops_malformed() {
        let regtest = crate::chainparams::Network::Regtest;
        let total_blocks = crate::storage::PRUNE_KEEP_BLOCKS + 10;
        let blocks = mine_regtest_chain(regtest.genesis(), 1, total_blocks, 764);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(headers.last().unwrap().time) + 1_000;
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
        let test_chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let pruned_height = test_chain
            .block_on(test_chain.handle.prune_blockchain(6))
            .unwrap()
            .unwrap();
        assert!(pruned_height >= 1);
        let pruned_hash = headers[0].hash();
        let unpruned_hash = headers.last().unwrap().hash();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let addrman =
                crate::addrman::AddrMan::new([14_u8; 32], regtest, LoopbackOctetGroup::distinct());
            let mode = super::PeerMode::Automatic {
                manual_peers: Vec::new(),
            };
            let pm_config = mode
                .build_policy(Vec::new())
                .unwrap()
                .with_inbound_slots(4)
                .unwrap();
            let peer_manager = crate::peer_manager::PeerManager::new(pm_config, addrman);
            let metrics = crate::metrics::Metrics::from_handle(&test_chain.handle);
            let rpc_peers = super::RpcPeers::default();
            let rpc_stale_tip = super::RpcStaleTip::new(false);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut node = new_test_node(
                &test_chain,
                peer_manager,
                DetRng(95),
                &mode,
                crate::net::Transport::V1Only,
                &metrics,
                &rpc_peers,
                &rpc_stale_tip,
                None,
            )
            .with_p2p_listener(listener)
            .with_serve_bspent(false);
            let mut on_log = |_event: &crate::logging::Event<'_>| Ok(());
            let start = tokio::time::Instant::now().into_std();
            let synced = make_synced_on_handle(
                &node.chain,
                crate::pow::chain_work_min(regtest),
                crate::headerssync::Salt::new([3, 4], 0),
                clock,
                start,
            )
            .await;
            let peer_id = crate::peer_manager::PeerId::new(1);
            let mut rx = insert_synthetic_peer(
                &mut node,
                peer_id,
                std::net::SocketAddr::from(([127, 0, 0, 1], 19001)),
                crate::peer_manager::PeerRole::OutboundFull,
                None,
                super::PeerSync::Synced(synced),
            );

            let req_unpruned = crate::protocol::GetBlockSpent::new(unpruned_hash);
            node.handle_getbspent(peer_id, &req_unpruned.to_bytes(), &mut on_log)
                .await
                .unwrap();
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::NotFound(
                    nf,
                )) => {
                    assert_eq!(nf, crate::protocol::NotFound::block_spent(unpruned_hash));
                }
                other => panic!("expected notfound when serve_bspent is off, got {other:?}"),
            }

            node.serve_bspent = true;
            node.handle_getbspent(peer_id, &req_unpruned.to_bytes(), &mut on_log)
                .await
                .unwrap();
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::BlockSpent(
                    queued,
                )) => {
                    let decoded =
                        crate::protocol::BlockSpent::from_bytes(queued.payload()).unwrap();
                    let (hash, coins) = decoded.into_parts();
                    assert_eq!(hash, unpruned_hash);
                    assert!(coins.is_empty());
                }
                other => panic!("expected bspent for unpruned block, got {other:?}"),
            }

            let req_pruned = crate::protocol::GetBlockSpent::new(pruned_hash);
            node.handle_getbspent(peer_id, &req_pruned.to_bytes(), &mut on_log)
                .await
                .unwrap();
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                crate::net::OwnerToConn::Send(crate::net_processing::PeerOutbound::NotFound(
                    nf,
                )) => {
                    assert_eq!(nf, crate::protocol::NotFound::block_spent(pruned_hash));
                }
                other => panic!("expected notfound for pruned block, got {other:?}"),
            }

            node.handle_getbspent(peer_id, &[2, 0, 1], &mut on_log)
                .await
                .unwrap();
            assert!(!node.connected.contains_key(&peer_id));
        });
    }
}

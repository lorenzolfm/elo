pub use crate::addr_relay::AddrFormat;
pub use crate::p2p_bounds::PeerId;

pub const PEERS_COUNT_MAX: usize = crate::p2p_bounds::PEERS_COUNT_MAX;

pub const OUTBOUND_FULL_MAX: usize = 8;

pub const BLOCK_RELAY_ONLY_MAX: usize = 2;

pub const OUTBOUND_AUTOMATIC_MAX: usize = OUTBOUND_FULL_MAX + BLOCK_RELAY_ONLY_MAX;

pub const MANUAL_PEERS_MAX: usize = 8;

pub const TOTAL_PEERS_MAX: usize = OUTBOUND_AUTOMATIC_MAX + MANUAL_PEERS_MAX;

pub const EXTRA_OUTBOUND_FULL_MAX: usize = 1;

pub const OUTBOUND_FULL_WITH_EXTRA_MAX: usize = OUTBOUND_FULL_MAX + EXTRA_OUTBOUND_FULL_MAX;

pub const OUTBOUND_AUTOMATIC_WITH_EXTRA_MAX: usize =
    OUTBOUND_AUTOMATIC_MAX + EXTRA_OUTBOUND_FULL_MAX;

pub const TOTAL_PEERS_WITH_EXTRA_MAX: usize = TOTAL_PEERS_MAX + EXTRA_OUTBOUND_FULL_MAX;

pub const INBOUND_PEERS_MAX: usize =
    crate::p2p_bounds::PEERS_COUNT_MAX - TOTAL_PEERS_WITH_EXTRA_MAX;

pub const DIAL_TIMEOUT_SECS_DEFAULT: u64 = 65;

pub const STALE_CHECK_INTERVAL_SECS: u64 = 10 * 60;

pub const EXTRA_PEER_CHECK_INTERVAL_SECS: u64 = 45;

pub const FEELER_INTERVAL_SECS: u64 = 2 * 60;

const FEELER_INTERVAL_SECS_NON_ZERO: std::num::NonZeroU64 =
    match std::num::NonZeroU64::new(FEELER_INTERVAL_SECS) {
        Some(value) => value,
        None => unreachable!(),
    };

pub const STALE_TIP_AGE_SECS: u64 = 3 * crate::pow::TARGET_SPACING_SECONDS;

const _: () = assert!(OUTBOUND_FULL_MAX == 8);
const _: () = assert!(BLOCK_RELAY_ONLY_MAX == 2);
const _: () = assert!(OUTBOUND_AUTOMATIC_MAX == 10);
const _: () = assert!(MANUAL_PEERS_MAX == 8);
const _: () = assert!(TOTAL_PEERS_MAX == 18);
const _: () = assert!(EXTRA_OUTBOUND_FULL_MAX == 1);
const _: () = assert!(OUTBOUND_FULL_WITH_EXTRA_MAX == 9);
const _: () = assert!(OUTBOUND_AUTOMATIC_WITH_EXTRA_MAX == 11);
const _: () = assert!(TOTAL_PEERS_WITH_EXTRA_MAX == 19);
const _: () = assert!(TOTAL_PEERS_WITH_EXTRA_MAX <= crate::p2p_bounds::PEERS_COUNT_MAX);
const _: () = assert!(DIAL_TIMEOUT_SECS_DEFAULT > 0);
const _: () = assert!(STALE_CHECK_INTERVAL_SECS == 600);
const _: () = assert!(EXTRA_PEER_CHECK_INTERVAL_SECS == 45);
const _: () = assert!(FEELER_INTERVAL_SECS == 120);
const _: () = assert!(FEELER_INTERVAL_SECS > 0);
const _: () = assert!(STALE_TIP_AGE_SECS == 1800);
const _: () = assert!(EXTRA_PEER_CHECK_INTERVAL_SECS < STALE_CHECK_INTERVAL_SECS);
const _: () = assert!(STALE_CHECK_INTERVAL_SECS <= STALE_TIP_AGE_SECS);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerRole {
    OutboundFull,
    BlockRelayOnly,
    Feeler,
    Manual,
    Inbound,
}

impl PeerRole {
    pub const ALL: [Self; 5] = [
        Self::OutboundFull,
        Self::BlockRelayOnly,
        Self::Feeler,
        Self::Manual,
        Self::Inbound,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::OutboundFull => "outbound_full",
            Self::BlockRelayOnly => "block_relay_only",
            Self::Feeler => "feeler",
            Self::Manual => "manual",
            Self::Inbound => "inbound",
        }
    }

    pub const fn is_automatic_outbound(self) -> bool {
        matches!(self, Self::OutboundFull | Self::BlockRelayOnly)
    }

    pub(crate) const fn tx_relay_direction(self) -> Option<crate::tx_relay::PeerDirection> {
        match self {
            Self::OutboundFull | Self::Manual => Some(crate::tx_relay::PeerDirection::Outbound),
            Self::Inbound => Some(crate::tx_relay::PeerDirection::Inbound),
            Self::BlockRelayOnly | Self::Feeler => None,
        }
    }

    pub(crate) const fn relay_for(
        self,
        local_relay: crate::tx_relay::Relay,
    ) -> crate::tx_relay::Relay {
        match (local_relay, self.tx_relay_direction()) {
            (crate::tx_relay::Relay::Transactions, Some(_)) => crate::tx_relay::Relay::Transactions,
            (crate::tx_relay::Relay::Transactions, None)
            | (crate::tx_relay::Relay::BlocksOnly, _) => crate::tx_relay::Relay::BlocksOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum AutomaticRole {
    OutboundFull,
    BlockRelayOnly,
}

impl AutomaticRole {
    const fn to_peer_role(self) -> PeerRole {
        match self {
            Self::OutboundFull => PeerRole::OutboundFull,
            Self::BlockRelayOnly => PeerRole::BlockRelayOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ActiveRole {
    Automatic(AutomaticRole),
    Manual,
    NamedManual,
    Inbound,
    InboundOnion,
}

impl ActiveRole {
    const fn to_peer_role(self) -> PeerRole {
        match self {
            Self::Automatic(role) => role.to_peer_role(),
            Self::Manual | Self::NamedManual => PeerRole::Manual,
            Self::Inbound | Self::InboundOnion => PeerRole::Inbound,
        }
    }

    const fn is_inbound(self) -> bool {
        matches!(self, Self::Inbound | Self::InboundOnion)
    }

    const fn is_automatic_outbound(self) -> bool {
        matches!(self, Self::Automatic(_))
    }

    const fn is_discourageable(self) -> bool {
        matches!(self, Self::Automatic(_) | Self::Inbound)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerPolicy {
    Automatic {
        full_slots: usize,
        block_relay_slots: usize,
        manual_peers: Vec<crate::net::NetSocketAddr>,
        anchors: Vec<crate::net::NetSocketAddr>,
    },
    ConnectOnly {
        peers: Vec<crate::net::NetSocketAddr>,
    },
    Standalone,
}

impl PeerPolicy {
    #[cfg(test)]
    pub(crate) fn default_automatic() -> Self {
        Self::Automatic {
            full_slots: OUTBOUND_FULL_MAX,
            block_relay_slots: BLOCK_RELAY_ONLY_MAX,
            manual_peers: Vec::new(),
            anchors: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn automatic_with_manual(
        manual_peers: impl IntoIterator<Item = impl Into<crate::net::NetSocketAddr>>,
    ) -> Self {
        Self::Automatic {
            full_slots: OUTBOUND_FULL_MAX,
            block_relay_slots: BLOCK_RELAY_ONLY_MAX,
            manual_peers: manual_peers.into_iter().map(Into::into).collect(),
            anchors: Vec::new(),
        }
    }

    pub fn connect_only(
        peers: impl IntoIterator<Item = impl Into<crate::net::NetSocketAddr>>,
    ) -> Self {
        Self::ConnectOnly {
            peers: peers.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    TooManyFullSlots { count: usize, limit: usize },
    TooManyBlockRelaySlots { count: usize, limit: usize },
    TooManyManualPeers { count: usize, limit: usize },
    TooManyAnchors { count: usize, limit: usize },
    TooManyInboundSlots { count: usize, limit: usize },
    EmptyConnectPeers,
    InvalidAddress(crate::net::NetSocketAddr),
    DuplicateManualPeer(crate::net::NetSocketAddr),
    DuplicateAnchor(crate::net::NetSocketAddr),
    ZeroDialTimeout,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyFullSlots { count, limit } => {
                write!(f, "{count} full outbound slots exceeds {limit}")
            }
            Self::TooManyBlockRelaySlots { count, limit } => {
                write!(f, "{count} block-relay-only slots exceeds {limit}")
            }
            Self::TooManyManualPeers { count, limit } => {
                write!(f, "{count} user-specified peers exceeds {limit}")
            }
            Self::TooManyAnchors { count, limit } => {
                write!(f, "{count} anchors exceeds {limit}")
            }
            Self::TooManyInboundSlots { count, limit } => {
                write!(f, "{count} inbound slots exceeds {limit}")
            }
            Self::EmptyConnectPeers => {
                write!(f, "connect-only mode requires at least one peer")
            }
            Self::InvalidAddress(addr) => write!(f, "invalid peer address {addr}"),
            Self::DuplicateManualPeer(addr) => write!(f, "duplicate user-specified peer {addr}"),
            Self::DuplicateAnchor(addr) => write!(f, "duplicate anchor {addr}"),
            Self::ZeroDialTimeout => write!(f, "dial timeout must be positive"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ValidatedPolicy {
    Automatic {
        full_slots: usize,
        block_relay_slots: usize,
        manual_peers: Vec<crate::net::NetSocketAddr>,
        named_manual_slots: usize,
        anchors: Vec<crate::net::NetSocketAddr>,
        feeler_interval_secs: std::num::NonZeroU64,
    },
    ConnectOnly {
        peers: Vec<crate::net::NetSocketAddr>,
        named_manual_slots: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerManagerConfig {
    policy: ValidatedPolicy,
    inbound_slots: usize,
    dial_timeout_secs: std::num::NonZeroU64,
    proxy: crate::net::ProxyConfig,
    whitelist: Vec<crate::net_permissions::WhitelistEntry>,
}

impl PeerManagerConfig {
    fn max_outbound_with_extra(&self) -> usize {
        let count = match &self.policy {
            ValidatedPolicy::Automatic {
                full_slots,
                block_relay_slots,
                ..
            } => {
                let extra = if *full_slots > 0 {
                    EXTRA_OUTBOUND_FULL_MAX
                } else {
                    0
                };
                full_slots + extra + block_relay_slots + MANUAL_PEERS_MAX
            }
            ValidatedPolicy::ConnectOnly { .. } => MANUAL_PEERS_MAX,
        };
        assert!(count <= TOTAL_PEERS_WITH_EXTRA_MAX);
        count
    }

    pub fn with_inbound_slots(mut self, inbound_slots: usize) -> Result<Self, ConfigError> {
        let reserved = self.max_outbound_with_extra();
        let limit = crate::p2p_bounds::PEERS_COUNT_MAX - reserved;
        if inbound_slots > limit {
            return Err(ConfigError::TooManyInboundSlots {
                count: inbound_slots,
                limit,
            });
        }
        self.inbound_slots = inbound_slots;
        assert!(reserved + self.inbound_slots <= crate::p2p_bounds::PEERS_COUNT_MAX);
        Ok(self)
    }

    pub fn with_max_connections(self, max_connections: usize) -> Self {
        let reserved = self.max_outbound_with_extra();
        let limit = crate::p2p_bounds::PEERS_COUNT_MAX - reserved;
        let inbound_slots = max_connections.saturating_sub(reserved).min(limit);
        let configured = self
            .with_inbound_slots(inbound_slots)
            .expect("clamped inbound slots fit within PEERS_COUNT_MAX");
        assert!(reserved + configured.inbound_slots <= crate::p2p_bounds::PEERS_COUNT_MAX);
        configured
    }
    #[cfg(any(test, fuzzing))]
    pub(crate) fn with_recovered_anchors(
        mut self,
        network: crate::chainparams::Network,
        live: &[crate::net::NetSocketAddr],
    ) -> Self {
        let recovered = crate::anchors::round_trip(network, live);
        match &mut self.policy {
            ValidatedPolicy::Automatic { anchors, .. } => *anchors = recovered,
            ValidatedPolicy::ConnectOnly { .. } => assert!(recovered.is_empty()),
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn default_automatic() -> Self {
        Self {
            policy: ValidatedPolicy::Automatic {
                full_slots: OUTBOUND_FULL_MAX,
                block_relay_slots: BLOCK_RELAY_ONLY_MAX,
                manual_peers: Vec::new(),
                named_manual_slots: 0,
                anchors: Vec::new(),
                feeler_interval_secs: FEELER_INTERVAL_SECS_NON_ZERO,
            },
            inbound_slots: 0,
            dial_timeout_secs: std::num::NonZeroU64::new(DIAL_TIMEOUT_SECS_DEFAULT)
                .expect("default dial timeout is positive"),
            proxy: crate::net::ProxyConfig::default(),
            whitelist: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_feeler_interval_secs(mut self, interval_secs: u64) -> Self {
        let interval =
            std::num::NonZeroU64::new(interval_secs).expect("feeler interval is positive");
        match &mut self.policy {
            ValidatedPolicy::Automatic {
                feeler_interval_secs,
                ..
            } => *feeler_interval_secs = interval,
            ValidatedPolicy::ConnectOnly { .. } => {
                panic!("feeler interval is only valid in automatic mode")
            }
        }
        self
    }

    pub fn with_proxy(mut self, proxy: crate::net::ProxyConfig) -> Self {
        self.proxy = proxy;
        self
    }

    pub fn with_whitelist(
        mut self,
        whitelist: Vec<crate::net_permissions::WhitelistEntry>,
    ) -> Self {
        assert!(whitelist.len() <= crate::net_permissions::P2P_WHITELIST_MAX);
        self.whitelist = whitelist;
        self
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn new(policy: PeerPolicy, dial_timeout_secs: u64) -> Result<Self, ConfigError> {
        Self::new_with_named_manual(policy, 0, dial_timeout_secs)
    }

    pub fn new_with_named_manual(
        policy: PeerPolicy,
        named_manual_slots: usize,
        dial_timeout_secs: u64,
    ) -> Result<Self, ConfigError> {
        let Some(dial_timeout_secs) = std::num::NonZeroU64::new(dial_timeout_secs) else {
            return Err(ConfigError::ZeroDialTimeout);
        };
        let validated = match policy {
            PeerPolicy::Automatic {
                full_slots,
                block_relay_slots,
                manual_peers,
                anchors,
            } => {
                if full_slots > OUTBOUND_FULL_MAX {
                    return Err(ConfigError::TooManyFullSlots {
                        count: full_slots,
                        limit: OUTBOUND_FULL_MAX,
                    });
                }
                if block_relay_slots > BLOCK_RELAY_ONLY_MAX {
                    return Err(ConfigError::TooManyBlockRelaySlots {
                        count: block_relay_slots,
                        limit: BLOCK_RELAY_ONLY_MAX,
                    });
                }
                let manual_total = manual_peers.len().saturating_add(named_manual_slots);
                if manual_total > MANUAL_PEERS_MAX {
                    return Err(ConfigError::TooManyManualPeers {
                        count: manual_total,
                        limit: MANUAL_PEERS_MAX,
                    });
                }
                let manual_peers = validate_unique_addrs(
                    &manual_peers,
                    MANUAL_PEERS_MAX,
                    |count, limit| ConfigError::TooManyManualPeers { count, limit },
                    ConfigError::DuplicateManualPeer,
                )?;
                let anchors = validate_unique_addrs(
                    &anchors,
                    BLOCK_RELAY_ONLY_MAX,
                    |count, limit| ConfigError::TooManyAnchors { count, limit },
                    ConfigError::DuplicateAnchor,
                )?;
                ValidatedPolicy::Automatic {
                    full_slots,
                    block_relay_slots,
                    manual_peers,
                    named_manual_slots,
                    anchors,
                    feeler_interval_secs: FEELER_INTERVAL_SECS_NON_ZERO,
                }
            }
            PeerPolicy::ConnectOnly { peers } => {
                let manual_total = peers.len().saturating_add(named_manual_slots);
                if manual_total == 0 {
                    return Err(ConfigError::EmptyConnectPeers);
                }
                if manual_total > MANUAL_PEERS_MAX {
                    return Err(ConfigError::TooManyManualPeers {
                        count: manual_total,
                        limit: MANUAL_PEERS_MAX,
                    });
                }
                let peers = validate_unique_addrs(
                    &peers,
                    MANUAL_PEERS_MAX,
                    |count, limit| ConfigError::TooManyManualPeers { count, limit },
                    ConfigError::DuplicateManualPeer,
                )?;
                ValidatedPolicy::ConnectOnly {
                    peers,
                    named_manual_slots,
                }
            }
            PeerPolicy::Standalone => {
                assert_eq!(named_manual_slots, 0);
                ValidatedPolicy::ConnectOnly {
                    peers: Vec::new(),
                    named_manual_slots,
                }
            }
        };
        Ok(Self {
            policy: validated,
            inbound_slots: 0,
            dial_timeout_secs,
            proxy: crate::net::ProxyConfig::default(),
            whitelist: Vec::new(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisconnectReason {
    InvalidAddress,
    DuplicateAddress,
    SlotsFull,
    DuplicateGroup,
    Discouraged,
    UnconfiguredManual,
    ReservedForManual,
    ConnectOnlyMode,
    FeelerComplete,
    ExtraOutboundEvicted,
    InboundEvicted,
    InboundDisabled,
    Requested,
    Banned,
    UploadTarget,
    InvalidAddr(crate::addr_relay::AddrError),
    Misbehavior(crate::misbehavior::Violation),
}

impl std::fmt::Display for DisconnectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidAddress => f.write_str("invalid peer address"),
            Self::DuplicateAddress => f.write_str("duplicate peer address"),
            Self::SlotsFull => f.write_str("outbound peer slots full"),
            Self::DuplicateGroup => f.write_str("duplicate outbound network group"),
            Self::Discouraged => f.write_str("peer address is discouraged"),
            Self::UnconfiguredManual => f.write_str("unconfigured manual peer"),
            Self::ReservedForManual => f.write_str("peer address reserved for manual slot"),
            Self::ConnectOnlyMode => f.write_str("connect-only mode rejects automatic peer"),
            Self::FeelerComplete => f.write_str("feeler connection complete"),
            Self::ExtraOutboundEvicted => f.write_str("evicted extra outbound peer"),
            Self::InboundEvicted => f.write_str("evicted inbound peer"),
            Self::InboundDisabled => f.write_str("inbound connections are disabled"),
            Self::Requested => f.write_str("disconnect requested over RPC"),
            Self::Banned => f.write_str("peer address is banned"),
            Self::UploadTarget => f.write_str("upload target reached"),
            Self::InvalidAddr(error) => write!(f, "peer: {error}"),
            Self::Misbehavior(violation) => write!(f, "misbehavior: {violation}"),
        }
    }
}

#[derive(Clone, Debug)]
pub enum PeerEvent<'a> {
    Connected {
        peer: PeerId,
        addr: crate::net::NetSocketAddr,
        role: PeerRole,
        now_secs: u64,
    },
    ConnectedNamedManual {
        peer: PeerId,
        addr: crate::net::RemoteAddr,
        now_secs: u64,
    },
    InboundConnected {
        peer: PeerId,
        addr: crate::net::NetSocketAddr,
        addr_format: AddrFormat,
        relay_txs: bool,
        relevant_services: bool,
        origin: crate::net_permissions::InboundOrigin,
        now_secs: u64,
    },
    DialFailed {
        addr: crate::net::NetSocketAddr,
        role: PeerRole,
        now_secs: u64,
    },
    AddrMessage {
        peer: PeerId,
        format: AddrFormat,
        payload: &'a [u8],
        now_secs: u64,
    },
    NewBlock {
        peer: PeerId,
        now_secs: u64,
    },
    CheckStaleTip {
        tip_time_secs: u64,
        blocks_in_flight: usize,
        now_secs: u64,
    },
    Misbehavior {
        peer: PeerId,
        violation: crate::misbehavior::Violation,
    },
    Tick {
        now_secs: u64,
    },
    Disconnected {
        peer: PeerId,
        now_secs: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerAction {
    Dial {
        addr: crate::net::NetSocketAddr,
        role: PeerRole,
    },
    SendGetAddr {
        peer: PeerId,
    },
    Disconnect {
        peer: PeerId,
        reason: DisconnectReason,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotCounts {
    pub full_outbound: usize,
    pub block_relay_only: usize,
    pub manual: usize,
    pub inbound: usize,
}

impl SlotCounts {
    pub const fn automatic(self) -> usize {
        self.full_outbound + self.block_relay_only
    }

    pub const fn outbound(self) -> usize {
        self.full_outbound + self.block_relay_only + self.manual
    }

    pub const fn total(self) -> usize {
        self.full_outbound + self.block_relay_only + self.manual + self.inbound
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewAddr {
    pub addr: crate::net::NetSocketAddr,
    pub services: u64,
    pub last_seen_secs: u64,
    pub source: crate::net::NetAddr,
    pub time_penalty_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectedPeer {
    peer: PeerId,
    addr: crate::net::RemoteAddr,
    group: crate::netgroup::NetGroup,
    role: ActiveRole,
    connected_at_secs: u64,
    last_block_at_secs: Option<u64>,
    addr_accepted: u64,
    addr_rate_limited: u64,
    permissions: crate::net_permissions::NetPermissions,
}

impl ConnectedPeer {
    pub const fn permissions(&self) -> crate::net_permissions::NetPermissions {
        self.permissions
    }
    #[cfg(any(test, fuzzing))]
    pub(crate) const fn peer(&self) -> PeerId {
        self.peer
    }

    #[cfg(test)]
    pub(crate) fn addr(&self) -> &crate::net::RemoteAddr {
        &self.addr
    }

    pub const fn group(&self) -> crate::netgroup::NetGroup {
        self.group
    }

    pub const fn role(&self) -> PeerRole {
        self.role.to_peer_role()
    }

    pub(crate) const fn active_role(&self) -> ActiveRole {
        self.role
    }

    #[cfg(test)]
    pub(crate) const fn connected_at_secs(&self) -> u64 {
        self.connected_at_secs
    }

    #[cfg(test)]
    pub(crate) const fn last_block_at_secs(&self) -> Option<u64> {
        self.last_block_at_secs
    }

    pub const fn addr_accepted(&self) -> u64 {
        self.addr_accepted
    }

    pub const fn addr_rate_limited(&self) -> u64 {
        self.addr_rate_limited
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AddrRelay {
    relay: crate::addr_relay::PeerAddrRelay,
    accepted: u64,
    rate_limited: u64,
}

fn addr_rate_limit(
    permissions: crate::net_permissions::NetPermissions,
) -> crate::addr_relay::AddrRateLimit {
    if permissions.has(crate::net_permissions::NetPermissions::ADDR) {
        crate::addr_relay::AddrRateLimit::Bypassed
    } else {
        crate::addr_relay::AddrRateLimit::Enforced
    }
}

impl AddrRelay {
    fn outbound(
        peer_network: crate::addr_relay::AddrNetwork,
        now_secs: u64,
        rate_limit: crate::addr_relay::AddrRateLimit,
    ) -> Self {
        Self {
            relay: crate::addr_relay::PeerAddrRelay::outbound_full_with_limit(
                peer_network,
                now_secs,
                rate_limit,
            ),
            accepted: 0,
            rate_limited: 0,
        }
    }

    fn inbound(
        peer_network: crate::addr_relay::AddrNetwork,
        format: AddrFormat,
        now_secs: u64,
        rate_limit: crate::addr_relay::AddrRateLimit,
    ) -> Self {
        Self {
            relay: crate::addr_relay::PeerAddrRelay::inbound_with_limit(
                peer_network,
                format,
                now_secs,
                rate_limit,
            ),
            accepted: 0,
            rate_limited: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActivePeer {
    addr: crate::net::RemoteAddr,
    group: crate::netgroup::NetGroup,
    role: ActiveRole,
    connected_at_secs: u64,
    last_block_at_secs: Option<u64>,
    last_tx_at_secs: Option<u64>,
    min_ping_us: Option<u64>,
    relay_txs: bool,
    relevant_services: bool,
    addr_relay: Option<AddrRelay>,
    permissions: crate::net_permissions::NetPermissions,
}

enum ValidatedRemoteAddr {
    Socket(crate::net::PeerAddress),
    Domain {
        host: String,
        port: std::num::NonZeroU16,
    },
}

enum AdmittedPeer {
    Automatic {
        addr: crate::net::PeerAddress,
        group: crate::netgroup::NetGroup,
        role: AutomaticRole,
    },
    Manual {
        addr: crate::net::PeerAddress,
        group: crate::netgroup::NetGroup,
    },
    NamedManualSocket {
        addr: crate::net::PeerAddress,
        group: crate::netgroup::NetGroup,
    },
    NamedManualDomain {
        host: String,
        port: std::num::NonZeroU16,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TipStaleness {
    last_tip_update_secs: u64,
    next_check_secs: u64,
    stale: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ExtraOutboundState {
    #[default]
    Idle,
    Trying,
    PendingEviction {
        check_at_secs: u64,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct StaleTipState {
    staleness: Option<TipStaleness>,
    extra: ExtraOutboundState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingDial {
    role: ActiveRole,
    group: crate::netgroup::NetGroup,
    started_at_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingFeeler {
    addr: crate::net::PeerAddress,
    started_at_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FeelerSchedule {
    Uninitialized,
    Scheduled {
        next_at_secs: u64,
        pending: Option<PendingFeeler>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FeelerState {
    interval_secs: std::num::NonZeroU64,
    schedule: FeelerSchedule,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RuntimePolicy {
    Automatic {
        full_slots: usize,
        block_relay_slots: usize,
        manual_peers: Vec<crate::net::NetSocketAddr>,
        named_manual_slots: usize,
        pending_anchors: std::collections::VecDeque<crate::net::NetSocketAddr>,
        feeler: FeelerState,
    },
    ConnectOnly {
        peers: Vec<crate::net::NetSocketAddr>,
        named_manual_slots: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnbanResult {
    pub(crate) was_banned: bool,
    pub(crate) was_discouraged: bool,
}

impl UnbanResult {
    pub(crate) fn any(self) -> bool {
        self.was_banned || self.was_discouraged
    }
}

pub struct PeerManager<G: crate::netgroup::GroupMapper> {
    policy: RuntimePolicy,
    inbound_slots: usize,
    dial_timeout_secs: std::num::NonZeroU64,
    proxy: crate::net::ProxyConfig,
    peers: std::collections::BTreeMap<PeerId, ActivePeer>,
    pending_dials: std::collections::BTreeMap<crate::net::NetSocketAddr, PendingDial>,
    paused_manual_dials: std::collections::BTreeSet<crate::net::NetSocketAddr>,
    stale_tip: StaleTipState,
    addrman: crate::addrman::AddrMan<G>,
    eviction_keys: (u64, u64),
    getaddr_cache: crate::addr_relay::GetAddrCache,
    discouraged: crate::misbehavior::Discouraged,
    bans: crate::ban::BanList,
    whitelist: Vec<crate::net_permissions::WhitelistEntry>,
}

impl<G: crate::netgroup::GroupMapper> PeerManager<G> {
    pub fn new(config: PeerManagerConfig, addrman: crate::addrman::AddrMan<G>) -> Self {
        let max_outbound = config.max_outbound_with_extra();
        assert!(max_outbound + config.inbound_slots <= crate::p2p_bounds::PEERS_COUNT_MAX);
        assert!(config.whitelist.len() <= crate::net_permissions::P2P_WHITELIST_MAX);
        let policy = match config.policy {
            ValidatedPolicy::Automatic {
                full_slots,
                block_relay_slots,
                manual_peers,
                named_manual_slots,
                anchors,
                feeler_interval_secs,
            } => {
                assert!(full_slots <= OUTBOUND_FULL_MAX);
                assert!(block_relay_slots <= BLOCK_RELAY_ONLY_MAX);
                assert!(manual_peers.len() + named_manual_slots <= MANUAL_PEERS_MAX);
                assert!(anchors.len() <= BLOCK_RELAY_ONLY_MAX);
                RuntimePolicy::Automatic {
                    full_slots,
                    block_relay_slots,
                    manual_peers,
                    named_manual_slots,
                    pending_anchors: std::collections::VecDeque::from(anchors),
                    feeler: FeelerState {
                        interval_secs: feeler_interval_secs,
                        schedule: FeelerSchedule::Uninitialized,
                    },
                }
            }
            ValidatedPolicy::ConnectOnly {
                peers,
                named_manual_slots,
            } => {
                let total = peers.len() + named_manual_slots;
                assert!(total <= MANUAL_PEERS_MAX);
                RuntimePolicy::ConnectOnly {
                    peers,
                    named_manual_slots,
                }
            }
        };
        let eviction_keys = derive_eviction_keys(addrman.secret_key());
        let manager = Self {
            policy,
            inbound_slots: config.inbound_slots,
            dial_timeout_secs: config.dial_timeout_secs,
            proxy: config.proxy,
            peers: std::collections::BTreeMap::new(),
            pending_dials: std::collections::BTreeMap::new(),
            paused_manual_dials: std::collections::BTreeSet::new(),
            stale_tip: StaleTipState::default(),
            addrman,
            eviction_keys,
            getaddr_cache: crate::addr_relay::GetAddrCache::new(),
            discouraged: crate::misbehavior::Discouraged::new(),
            bans: crate::ban::BanList::default(),
            whitelist: config.whitelist,
        };
        manager.assert_invariants();
        manager
    }

    pub fn with_eviction_keys(mut self, keys: (u64, u64)) -> Self {
        assert!(self.peers.is_empty());
        assert!(self.pending_dials.is_empty());
        self.eviction_keys = keys;
        self.assert_invariants();
        self
    }

    pub fn with_bans(mut self, bans: crate::ban::BanList) -> Self {
        assert!(self.peers.is_empty());
        assert!(self.pending_dials.is_empty());
        bans.assert_invariants();
        self.bans = bans;
        self.assert_invariants();
        self
    }

    pub fn handle(
        &mut self,
        event: PeerEvent<'_>,
        rng: &mut impl crate::addrman::AddrRng,
        actions: &mut Vec<PeerAction>,
    ) {
        self.assert_invariants();
        match event {
            PeerEvent::Connected {
                peer,
                addr,
                role,
                now_secs,
            } => self.admit_connection(peer, now_secs, actions, |manager| {
                manager.prepare_direct_connection(addr, role, now_secs)
            }),
            PeerEvent::ConnectedNamedManual {
                peer,
                addr,
                now_secs,
            } => self.admit_connection(peer, now_secs, actions, |manager| {
                manager.validate_named_manual_connection(addr)
            }),
            PeerEvent::InboundConnected {
                peer,
                addr,
                addr_format,
                relay_txs,
                relevant_services,
                origin,
                now_secs,
            } => self.on_inbound_connected(
                peer,
                addr,
                addr_format,
                relay_txs,
                relevant_services,
                origin,
                now_secs,
                actions,
            ),
            PeerEvent::DialFailed {
                addr,
                role,
                now_secs,
            } => self.on_dial_failed(addr, role, now_secs),
            PeerEvent::AddrMessage {
                peer,
                format,
                payload,
                now_secs,
            } => self.on_addr_message(peer, format, payload, now_secs, rng, actions),
            PeerEvent::NewBlock { peer, now_secs } => self.on_new_block(peer, now_secs),
            PeerEvent::CheckStaleTip {
                tip_time_secs,
                blocks_in_flight,
                now_secs,
            } => self.on_check_stale_tip(tip_time_secs, blocks_in_flight, now_secs, rng, actions),
            PeerEvent::Misbehavior { peer, violation } => {
                self.on_misbehavior(peer, violation, actions);
            }
            PeerEvent::Tick { now_secs } => self.on_tick(now_secs, rng, actions),
            PeerEvent::Disconnected { peer, now_secs } => self.on_disconnected(peer, now_secs),
        }
        self.assert_invariants();
    }

    fn select_feeler_addr(
        &self,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
    ) -> Option<crate::net::NetSocketAddr> {
        self.assert_invariants();
        if self.is_connect_only() {
            return None;
        }
        if let Some(addr) = self.addrman.select_tried_collision(now_secs, rng, |addr| {
            self.is_feeler_candidate_eligible(addr)
        }) {
            return Some(canonical_socket(addr));
        }
        self.addrman
            .select_reachable(self.proxy, true, now_secs, rng, |addr| {
                self.is_feeler_candidate_eligible(addr)
            })
            .map(canonical_socket)
    }

    pub fn peer(&self, peer: PeerId) -> Option<ConnectedPeer> {
        self.peers
            .get(&peer)
            .map(|active| Self::to_connected_peer(peer, active))
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn peers(&self) -> impl Iterator<Item = ConnectedPeer> + '_ {
        self.peers
            .iter()
            .map(|(&peer, active)| Self::to_connected_peer(peer, active))
    }

    pub fn inbound_slots_limit(&self) -> usize {
        self.inbound_slots
    }

    pub fn whitelist_permissions(
        &self,
        addr: crate::net::NetAddr,
    ) -> crate::net_permissions::NetPermissions {
        assert!(self.whitelist.len() <= crate::net_permissions::P2P_WHITELIST_MAX);
        let canonical = addr.to_canonical();
        let mut flags = crate::net_permissions::NetPermissions::NONE;
        for entry in &self.whitelist {
            if entry.matches_addr(canonical) {
                flags = flags.union(entry.permissions());
            }
        }
        flags
    }

    pub(crate) fn effective_origin(
        &self,
        addr: crate::net::NetAddr,
        origin: crate::net_permissions::InboundOrigin,
    ) -> crate::net_permissions::InboundOrigin {
        match origin {
            crate::net_permissions::InboundOrigin::Direct(permissions) => {
                crate::net_permissions::InboundOrigin::Direct(
                    self.whitelist_permissions(addr).union(permissions),
                )
            }
            crate::net_permissions::InboundOrigin::Onion => {
                crate::net_permissions::InboundOrigin::Onion
            }
        }
    }

    pub(crate) fn inbound_refusal(
        &mut self,
        addr: crate::net::NetAddr,
        origin: crate::net_permissions::InboundOrigin,
        now_secs: u64,
    ) -> Option<DisconnectReason> {
        self.bans.drop_expired(now_secs);
        let canonical = addr.to_canonical();
        let origin = self.effective_origin(canonical, origin);
        if origin
            .permissions()
            .has(crate::net_permissions::NetPermissions::NO_BAN)
        {
            return None;
        }
        if self.bans.contains(canonical) {
            return Some(DisconnectReason::Banned);
        }
        if origin.is_discourageable() && self.discouraged.contains(canonical) {
            return Some(DisconnectReason::Discouraged);
        }
        None
    }

    fn is_addr_banned(&self, addr: crate::net::NetAddr) -> bool {
        let canonical = addr.to_canonical();
        !self
            .whitelist_permissions(canonical)
            .has(crate::net_permissions::NetPermissions::NO_BAN)
            && self.bans.contains(canonical)
    }

    fn is_addr_discouraged(&self, addr: crate::net::NetAddr) -> bool {
        let canonical = addr.to_canonical();
        !self
            .whitelist_permissions(canonical)
            .has(crate::net_permissions::NetPermissions::NO_BAN)
            && self.discouraged.contains(canonical)
    }

    pub(crate) fn on_getaddr(
        &mut self,
        peer: PeerId,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
    ) -> Option<crate::addr_relay::AddrReply> {
        self.assert_invariants();
        let active = self.peers.get_mut(&peer)?;
        let relay = active.addr_relay.as_mut()?;
        let reply = relay
            .relay
            .on_getaddr(&mut self.getaddr_cache, &self.addrman, now_secs, rng);
        self.assert_invariants();
        reply
    }

    pub(crate) fn set_peer_addr_format(
        &mut self,
        peer: PeerId,
        format: crate::addr_relay::AddrFormat,
    ) {
        if let Some(active) = self.peers.get_mut(&peer)
            && let Some(relay) = active.addr_relay.as_mut()
        {
            relay.relay.set_format(format);
        }
    }

    pub(crate) fn collect_self_advertisements(
        &mut self,
        now_secs: u64,
        accepts_inbound: bool,
        local_services: u64,
        local_addrs: &[crate::net::LocalAddress],
        rng: &mut impl crate::addrman::AddrRng,
    ) -> Vec<(PeerId, crate::addr_relay::AddrReply)> {
        self.assert_invariants();
        if !accepts_inbound || local_addrs.is_empty() {
            return Vec::new();
        }
        let onlynet = self.proxy.onlynet;
        let mut replies = Vec::new();
        for (&peer_id, active) in &mut self.peers {
            let Some(relay) = active.addr_relay.as_mut() else {
                continue;
            };
            if let Some(reply) = relay.relay.maybe_self_advertise(
                now_secs,
                local_services,
                local_addrs,
                onlynet,
                rng,
            ) {
                replies.push((peer_id, reply));
            }
        }
        assert!(replies.len() <= self.peers.len());
        self.assert_invariants();
        replies
    }

    pub fn slot_counts(&self) -> SlotCounts {
        let mut counts = SlotCounts::default();
        for active in self.peers.values() {
            match active.role {
                ActiveRole::Automatic(AutomaticRole::OutboundFull) => counts.full_outbound += 1,
                ActiveRole::Automatic(AutomaticRole::BlockRelayOnly) => {
                    counts.block_relay_only += 1
                }
                ActiveRole::Manual | ActiveRole::NamedManual => counts.manual += 1,
                ActiveRole::Inbound | ActiveRole::InboundOnion => counts.inbound += 1,
            }
        }
        assert_eq!(counts.total(), self.peers.len());
        counts
    }

    #[cfg(test)]
    pub(crate) fn distinct_automatic_groups(&self) -> usize {
        let groups: std::collections::BTreeSet<crate::netgroup::NetGroup> = self
            .peers
            .values()
            .filter(|active| active.role.is_automatic_outbound())
            .map(|active| active.group)
            .collect();
        assert_eq!(groups.len(), self.slot_counts().automatic());
        groups.len()
    }

    pub fn distinct_automatic_asns(&self) -> usize {
        let count = self
            .peers
            .values()
            .filter(|active| active.role.is_automatic_outbound())
            .filter_map(|active| active.group.asn())
            .count();
        assert!(count <= OUTBOUND_AUTOMATIC_WITH_EXTRA_MAX);
        count
    }

    pub fn reachable_addr_count(&self) -> usize {
        self.addrman.reachable_len(self.proxy)
    }

    pub fn block_relay_only_addrs(&self) -> Vec<crate::net::NetSocketAddr> {
        let addrs: Vec<crate::net::NetSocketAddr> = self
            .peers
            .values()
            .filter(|active| active.role == ActiveRole::Automatic(AutomaticRole::BlockRelayOnly))
            .map(|active| {
                active
                    .addr
                    .net_socket_addr()
                    .expect("block-relay-only peer has concrete socket address")
            })
            .collect();
        assert!(addrs.len() <= BLOCK_RELAY_ONLY_MAX);
        addrs
    }

    #[cfg(test)]
    pub(crate) fn pending_dial_count(&self) -> usize {
        assert!(self.pending_dials.len() <= TOTAL_PEERS_WITH_EXTRA_MAX);
        self.pending_dials.len() + usize::from(self.pending_feeler().is_some())
    }

    pub fn pending_automatic_dial_count(&self) -> usize {
        let count = self.pending_counts().automatic();
        assert!(count <= OUTBOUND_AUTOMATIC_WITH_EXTRA_MAX);
        count
    }

    pub fn is_trying_extra_outbound(&self) -> bool {
        self.stale_tip.extra == ExtraOutboundState::Trying
    }

    pub fn is_stale_tip(&self) -> bool {
        self.stale_tip.staleness.is_some_and(|tip| tip.stale)
    }

    pub fn needs_automatic_peer(&self) -> bool {
        if self.is_connect_only() {
            return false;
        }
        let counts = self.slot_counts();
        counts.full_outbound < self.effective_full_slots_limit()
            || counts.block_relay_only < self.block_relay_slots_limit()
    }

    pub fn is_connect_only(&self) -> bool {
        matches!(self.policy, RuntimePolicy::ConnectOnly { .. })
    }

    pub fn manual_peers(&self) -> &[crate::net::NetSocketAddr] {
        match &self.policy {
            RuntimePolicy::Automatic { manual_peers, .. } => manual_peers,
            RuntimePolicy::ConnectOnly { peers, .. } => peers,
        }
    }

    pub fn named_manual_slots(&self) -> usize {
        match &self.policy {
            RuntimePolicy::Automatic {
                named_manual_slots, ..
            }
            | RuntimePolicy::ConnectOnly {
                named_manual_slots, ..
            } => *named_manual_slots,
        }
    }

    fn manual_peers_mut(&mut self) -> &mut Vec<crate::net::NetSocketAddr> {
        match &mut self.policy {
            RuntimePolicy::Automatic { manual_peers, .. } => manual_peers,
            RuntimePolicy::ConnectOnly { peers, .. } => peers,
        }
    }

    fn named_manual_slots_mut(&mut self) -> &mut usize {
        match &mut self.policy {
            RuntimePolicy::Automatic {
                named_manual_slots, ..
            }
            | RuntimePolicy::ConnectOnly {
                named_manual_slots, ..
            } => named_manual_slots,
        }
    }

    pub(crate) fn add_manual_peer(&mut self, addr: Option<crate::net::NetSocketAddr>) {
        self.assert_invariants();
        assert!(self.manual_peers().len() + self.named_manual_slots() < MANUAL_PEERS_MAX);
        match addr.map(canonical_socket) {
            Some(canonical) => {
                assert!(!self.is_manual_addr(canonical));
                self.manual_peers_mut().push(canonical);
            }
            None => *self.named_manual_slots_mut() += 1,
        }
        self.assert_invariants();
    }

    pub(crate) fn remove_manual_peer(&mut self, addr: Option<crate::net::NetSocketAddr>) {
        self.assert_invariants();
        match addr.map(canonical_socket) {
            Some(canonical) => {
                assert!(self.is_manual_addr(canonical));
                self.manual_peers_mut().retain(|peer| *peer != canonical);
                self.paused_manual_dials.remove(&canonical);
                self.pending_dials.retain(|&pending_addr, pending| {
                    pending_addr != canonical || pending.role != ActiveRole::Manual
                });
            }
            None => {
                assert!(self.named_manual_slots() > 0);
                *self.named_manual_slots_mut() -= 1;
            }
        }
        self.assert_invariants();
    }

    pub(crate) fn ban(
        &mut self,
        target: crate::ban::BanTarget,
        time: crate::ban::BanTime,
        now_secs: u64,
    ) -> Result<(), crate::ban::BanError> {
        self.bans.add(target, time, now_secs)
    }

    pub(crate) fn unban_result(
        &mut self,
        target: crate::ban::BanTarget,
        now_secs: u64,
    ) -> UnbanResult {
        self.assert_invariants();
        self.bans.drop_expired(now_secs);
        let subnet = target.subnet();
        let was_banned = self.bans.remove(subnet);
        let was_discouraged = self.discouraged.remove_within(subnet);
        assert!(!self.bans.contains_subnet(subnet));
        self.assert_invariants();
        UnbanResult {
            was_banned,
            was_discouraged,
        }
    }

    #[cfg(test)]
    pub(crate) fn unban(&mut self, target: crate::ban::BanTarget, now_secs: u64) -> bool {
        self.unban_result(target, now_secs).any()
    }

    pub(crate) fn clear_bans(&mut self) {
        self.bans.clear();
        self.discouraged.clear();
    }

    pub(crate) fn bans(&mut self, now_secs: u64) -> &crate::ban::BanList {
        self.bans.drop_expired(now_secs);
        &self.bans
    }

    #[cfg(test)]
    pub(crate) fn peer_relays_addrs(&self, peer: PeerId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|active| active.addr_relay.is_some())
    }

    pub fn pause_manual_dial(&mut self, addr: impl Into<crate::net::NetSocketAddr>) {
        self.assert_invariants();
        let canonical = canonical_socket(addr);
        assert!(self.is_manual_addr(canonical));
        self.paused_manual_dials.insert(canonical);
        self.assert_invariants();
    }

    pub fn resume_manual_dial(&mut self, addr: impl Into<crate::net::NetSocketAddr>) {
        self.assert_invariants();
        let canonical = canonical_socket(addr);
        self.paused_manual_dials.remove(&canonical);
        self.assert_invariants();
    }

    pub fn mark_addrman_saved(&mut self, saved: crate::addrman::SavedGeneration) {
        self.assert_invariants();
        self.addrman.mark_saved(saved);
        self.assert_invariants();
    }

    pub fn record_peer_good(
        &mut self,
        addr: impl Into<crate::net::NetSocketAddr>,
        services: u64,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
    ) {
        self.assert_invariants();
        let canonical = canonical_socket(addr);
        if self.addrman.get(canonical).is_none() {
            self.addrman.add(
                canonical,
                services,
                now_secs,
                canonical.addr(),
                0,
                now_secs,
                rng,
            );
        } else {
            self.addrman.set_services(canonical, services);
        }
        self.addrman.good(canonical, true, now_secs);
        self.addrman.resolve_collisions(now_secs);
        self.assert_invariants();
    }

    pub fn record_peer_connected(
        &mut self,
        addr: impl Into<crate::net::NetSocketAddr>,
        now_secs: u64,
    ) {
        self.assert_invariants();
        let canonical = canonical_socket(addr);
        self.addrman.connected(canonical, now_secs);
        self.assert_invariants();
    }

    pub fn record_dial_misbehavior(
        &mut self,
        addr: impl Into<crate::net::NetSocketAddr>,
        role: PeerRole,
        violation: crate::misbehavior::Violation,
    ) {
        assert_ne!(role, PeerRole::Inbound);
        self.assert_invariants();
        let canonical = addr.into().addr().to_canonical();
        if role != PeerRole::Manual
            && !self
                .whitelist_permissions(canonical)
                .has(crate::net_permissions::NetPermissions::NO_BAN)
        {
            self.discouraged.punish(canonical, Some(violation));
        }
        self.assert_invariants();
    }

    pub fn record_inbound_handshake_misbehavior(
        &mut self,
        addr: impl Into<crate::net::NetSocketAddr>,
        origin: impl Into<crate::net_permissions::InboundOrigin>,
        violation: crate::misbehavior::Violation,
    ) {
        self.assert_invariants();
        let canonical = addr.into().addr().to_canonical();
        if self
            .effective_origin(canonical, origin.into())
            .is_discourageable()
        {
            self.discouraged.punish(canonical, Some(violation));
        }
        self.assert_invariants();
    }

    pub fn addrman(&self) -> &crate::addrman::AddrMan<G> {
        &self.addrman
    }

    pub(crate) fn clear_pending_dials(&mut self) {
        self.pending_dials.clear();
        self.clear_pending_feeler(None);
        self.assert_invariants();
    }

    pub fn add_addr(
        &mut self,
        entry: NewAddr,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
    ) -> bool {
        self.assert_invariants();
        let added = self.addrman.add(
            entry.addr,
            entry.services,
            entry.last_seen_secs,
            entry.source,
            entry.time_penalty_secs,
            now_secs,
            rng,
        );
        self.assert_invariants();
        added
    }

    pub fn discouraged(&self) -> &crate::misbehavior::Discouraged {
        &self.discouraged
    }

    pub fn discourage_inbound(
        &mut self,
        addr: impl Into<crate::net::NetAddr>,
        origin: impl Into<crate::net_permissions::InboundOrigin>,
    ) {
        self.assert_invariants();
        let canonical = addr.into().to_canonical();
        if self
            .effective_origin(canonical, origin.into())
            .is_discourageable()
        {
            self.discouraged.discourage(canonical);
        }
        self.assert_invariants();
    }

    pub fn group(&self, addr: impl Into<crate::net::NetAddr>) -> crate::netgroup::NetGroup {
        self.addrman.group_net(addr.into())
    }

    fn full_slots_limit(&self) -> usize {
        match self.policy {
            RuntimePolicy::Automatic { full_slots, .. } => full_slots,
            RuntimePolicy::ConnectOnly { .. } => 0,
        }
    }

    fn effective_full_slots_limit(&self) -> usize {
        let target = self.full_slots_limit();
        let limit = match self.stale_tip.extra {
            ExtraOutboundState::Trying => {
                assert!(target > 0);
                target + EXTRA_OUTBOUND_FULL_MAX
            }
            ExtraOutboundState::Idle | ExtraOutboundState::PendingEviction { .. } => target,
        };
        assert!(limit <= OUTBOUND_FULL_WITH_EXTRA_MAX);
        limit
    }

    fn block_relay_slots_limit(&self) -> usize {
        match self.policy {
            RuntimePolicy::Automatic {
                block_relay_slots, ..
            } => block_relay_slots,
            RuntimePolicy::ConnectOnly { .. } => 0,
        }
    }

    fn peer_relays_addresses(&self, role: ActiveRole) -> bool {
        match role {
            ActiveRole::Automatic(AutomaticRole::OutboundFull)
            | ActiveRole::Inbound
            | ActiveRole::InboundOnion => true,
            ActiveRole::Automatic(AutomaticRole::BlockRelayOnly) => false,
            ActiveRole::Manual | ActiveRole::NamedManual => !self.is_connect_only(),
        }
    }

    fn connected_named_manual_count(&self) -> usize {
        self.peers
            .values()
            .filter(|active| active.role == ActiveRole::NamedManual)
            .count()
    }

    fn connected_static_manual_count(&self) -> usize {
        self.peers
            .values()
            .filter(|active| active.role == ActiveRole::Manual)
            .count()
    }

    fn is_manual_addr(&self, addr: crate::net::NetSocketAddr) -> bool {
        self.manual_peers().contains(&addr)
    }

    fn is_addr_connected(&self, addr: crate::net::NetSocketAddr) -> bool {
        self.peers
            .values()
            .any(|active| active.addr.net_socket_addr() == Some(addr))
    }

    fn is_domain_connected(&self, host: &str, port: std::num::NonZeroU16) -> bool {
        self.peers.values().any(|active| {
            matches!(
                &active.addr,
                crate::net::RemoteAddr::Domain {
                    host: active_host,
                    port: active_port,
                } if active_host == host && *active_port == port
            )
        })
    }

    fn is_automatic_group_connected(&self, group: crate::netgroup::NetGroup) -> bool {
        self.peers
            .values()
            .any(|active| active.role.is_automatic_outbound() && active.group == group)
    }

    fn is_automatic_group_in_use(&self, group: crate::netgroup::NetGroup) -> bool {
        self.is_automatic_group_connected(group)
            || self
                .pending_dials
                .values()
                .any(|pending| pending.role.is_automatic_outbound() && pending.group == group)
    }

    fn pending_feeler(&self) -> Option<PendingFeeler> {
        match &self.policy {
            RuntimePolicy::Automatic { feeler, .. } => match feeler.schedule {
                FeelerSchedule::Uninitialized => None,
                FeelerSchedule::Scheduled { pending, .. } => pending,
            },
            RuntimePolicy::ConnectOnly { .. } => None,
        }
    }

    fn clear_pending_feeler(&mut self, expected: Option<crate::net::NetSocketAddr>) -> bool {
        let RuntimePolicy::Automatic { feeler, .. } = &mut self.policy else {
            return false;
        };
        let FeelerSchedule::Scheduled { pending, .. } = &mut feeler.schedule else {
            return false;
        };
        let should_clear = match (*pending, expected) {
            (Some(_), None) => true,
            (Some(active), Some(addr)) => active.addr.net_socket_addr() == addr,
            (None, _) => false,
        };
        if should_clear {
            *pending = None;
        }
        should_clear
    }

    fn is_addr_pending_dial(&self, addr: crate::net::NetSocketAddr) -> bool {
        self.pending_dials.contains_key(&addr)
            || self
                .pending_feeler()
                .is_some_and(|feeler| feeler.addr.net_socket_addr() == addr)
    }

    fn is_feeler_candidate_eligible(&self, addr: crate::net::NetSocketAddr) -> bool {
        let canonical = canonical_socket(addr);
        if crate::net::PeerAddress::from_net_socket(canonical).is_none() {
            return false;
        }
        let network = crate::addr_relay::AddrNetwork::from_net_addr(canonical.addr());
        if !self.proxy.is_network_reachable(network) {
            return false;
        }
        if self.is_addr_discouraged(canonical.addr()) || self.is_addr_banned(canonical.addr()) {
            return false;
        }
        if self.is_manual_addr(canonical) {
            return false;
        }
        if self.is_addr_connected(canonical) || self.is_addr_pending_dial(canonical) {
            return false;
        }
        true
    }

    fn is_automatic_candidate_eligible(&self, addr: crate::net::NetSocketAddr) -> bool {
        let canonical = canonical_socket(addr);
        if !self.is_feeler_candidate_eligible(canonical) {
            return false;
        }
        let group = self.addrman.group_net(canonical.addr());
        !self.is_automatic_group_in_use(group)
    }

    fn pending_counts(&self) -> SlotCounts {
        let mut counts = SlotCounts::default();
        for pending in self.pending_dials.values() {
            match pending.role {
                ActiveRole::Automatic(AutomaticRole::OutboundFull) => counts.full_outbound += 1,
                ActiveRole::Automatic(AutomaticRole::BlockRelayOnly) => {
                    counts.block_relay_only += 1
                }
                ActiveRole::Manual | ActiveRole::NamedManual => counts.manual += 1,
                ActiveRole::Inbound | ActiveRole::InboundOnion => counts.inbound += 1,
            }
        }
        assert_eq!(counts.total(), self.pending_dials.len());
        counts
    }

    fn to_connected_peer(peer: PeerId, active: &ActivePeer) -> ConnectedPeer {
        ConnectedPeer {
            peer,
            addr: active.addr.clone(),
            group: active.group,
            role: active.role,
            connected_at_secs: active.connected_at_secs,
            last_block_at_secs: active.last_block_at_secs,
            addr_accepted: active.addr_relay.map_or(0, |relay| relay.accepted),
            addr_rate_limited: active.addr_relay.map_or(0, |relay| relay.rate_limited),
            permissions: active.permissions,
        }
    }

    fn remove_peer(&mut self, peer: PeerId) -> Option<ActivePeer> {
        let removed = self.peers.remove(&peer)?;
        if removed.role == ActiveRole::Automatic(AutomaticRole::OutboundFull) {
            self.stale_tip.extra = ExtraOutboundState::Idle;
        }
        assert!(!self.peers.contains_key(&peer));
        Some(removed)
    }

    fn cancel_pending_automatic_group(&mut self, group: crate::netgroup::NetGroup) {
        let conflicting: Vec<crate::net::NetSocketAddr> = self
            .pending_dials
            .iter()
            .filter_map(|(&addr, pending)| {
                (pending.role.is_automatic_outbound() && pending.group == group).then_some(addr)
            })
            .collect();
        for addr in conflicting {
            let removed = self.pending_dials.remove(&addr);
            assert!(removed.is_some());
        }
        assert!(
            !self
                .pending_dials
                .values()
                .any(|pending| pending.role.is_automatic_outbound() && pending.group == group)
        );
    }

    fn trim_pending_role(&mut self, role: AutomaticRole) {
        let (connected, limit) = match role {
            AutomaticRole::OutboundFull => (
                self.slot_counts().full_outbound,
                self.effective_full_slots_limit(),
            ),
            AutomaticRole::BlockRelayOnly => (
                self.slot_counts().block_relay_only,
                self.block_relay_slots_limit(),
            ),
        };
        let max_pending = limit.saturating_sub(connected);
        let target_role = ActiveRole::Automatic(role);
        let mut matching: Vec<crate::net::NetSocketAddr> = self
            .pending_dials
            .iter()
            .filter_map(|(&addr, pending)| (pending.role == target_role).then_some(addr))
            .collect();
        assert!(matching.len() <= TOTAL_PEERS_WITH_EXTRA_MAX);
        while matching.len() > max_pending {
            let addr = matching.pop().expect("matching exceeds max_pending");
            let removed = self.pending_dials.remove(&addr);
            assert!(removed.is_some());
        }
    }

    fn admit_connection(
        &mut self,
        peer: PeerId,
        now_secs: u64,
        actions: &mut Vec<PeerAction>,
        admit: impl FnOnce(&mut Self) -> Result<AdmittedPeer, DisconnectReason>,
    ) {
        assert!(!self.peers.contains_key(&peer));
        let actions_before = actions.len();
        self.bans.drop_expired(now_secs);
        match admit(self) {
            Ok(admitted) => {
                self.register_active_peer(peer, admitted, now_secs, actions);
                assert!(self.peers.contains_key(&peer));
                assert!(actions.len() <= actions_before + 1);
            }
            Err(reason) => {
                actions.push(PeerAction::Disconnect { peer, reason });
                assert!(!self.peers.contains_key(&peer));
                assert_eq!(actions.len(), actions_before + 1);
            }
        }
    }

    fn ensure_not_banned(&self, addr: crate::net::NetAddr) -> Result<(), DisconnectReason> {
        if self.is_addr_banned(addr) {
            return Err(DisconnectReason::Banned);
        }
        Ok(())
    }

    fn prepare_direct_connection(
        &mut self,
        addr: crate::net::NetSocketAddr,
        role: PeerRole,
        now_secs: u64,
    ) -> Result<AdmittedPeer, DisconnectReason> {
        let peer_addr = parse_socket_addr(addr)?;
        let canonical = peer_addr.net_socket_addr();

        enum DirectRole {
            Automatic(AutomaticRole),
            Manual,
        }

        let direct_role = match role {
            PeerRole::Feeler => {
                if self.is_connect_only() {
                    return Err(DisconnectReason::ConnectOnlyMode);
                }
                self.clear_pending_feeler(Some(canonical));
                if !self.is_addr_discouraged(peer_addr.net_addr())
                    && !self.is_addr_banned(peer_addr.net_addr())
                {
                    self.addrman.good(canonical, true, now_secs);
                    self.addrman.resolve_collisions(now_secs);
                }
                return Err(DisconnectReason::FeelerComplete);
            }
            PeerRole::OutboundFull => DirectRole::Automatic(AutomaticRole::OutboundFull),
            PeerRole::BlockRelayOnly => DirectRole::Automatic(AutomaticRole::BlockRelayOnly),
            PeerRole::Manual => DirectRole::Manual,
            PeerRole::Inbound => {
                unreachable!("inbound peers use PeerEvent::InboundConnected")
            }
        };

        {
            let expected_pending_role = match direct_role {
                DirectRole::Automatic(auto_role) => ActiveRole::Automatic(auto_role),
                DirectRole::Manual => ActiveRole::Manual,
            };
            if let Some(pending) = self.pending_dials.get(&canonical)
                && pending.role == expected_pending_role
            {
                let removed = self.pending_dials.remove(&canonical);
                assert!(removed.is_some());
            }
        }

        self.ensure_not_banned(peer_addr.net_addr())?;

        if self.is_addr_connected(canonical) {
            return Err(DisconnectReason::DuplicateAddress);
        }

        let group = self.addrman.group_net(peer_addr.net_addr());
        match direct_role {
            DirectRole::Manual => {
                if !self.is_manual_addr(canonical) {
                    return Err(DisconnectReason::UnconfiguredManual);
                }
                assert!(self.is_manual_addr(canonical));
                Ok(AdmittedPeer::Manual {
                    addr: peer_addr,
                    group,
                })
            }
            DirectRole::Automatic(auto_role) => {
                if self.is_connect_only() {
                    return Err(DisconnectReason::ConnectOnlyMode);
                }
                if self.is_manual_addr(canonical) {
                    return Err(DisconnectReason::ReservedForManual);
                }
                if self.is_addr_discouraged(peer_addr.net_addr()) {
                    return Err(DisconnectReason::Discouraged);
                }
                let counts = self.slot_counts();
                let limit_reached = match auto_role {
                    AutomaticRole::OutboundFull => {
                        counts.full_outbound >= self.effective_full_slots_limit()
                    }
                    AutomaticRole::BlockRelayOnly => {
                        counts.block_relay_only >= self.block_relay_slots_limit()
                    }
                };
                if limit_reached {
                    return Err(DisconnectReason::SlotsFull);
                }
                if self.is_automatic_group_connected(group) {
                    return Err(DisconnectReason::DuplicateGroup);
                }
                assert!(!self.is_connect_only());
                assert!(!self.is_automatic_group_connected(group));
                Ok(AdmittedPeer::Automatic {
                    addr: peer_addr,
                    group,
                    role: auto_role,
                })
            }
        }
    }

    fn validate_named_manual_connection(
        &self,
        addr: crate::net::RemoteAddr,
    ) -> Result<AdmittedPeer, DisconnectReason> {
        let parsed = parse_remote_addr(addr)?;
        if self.named_manual_slots() == 0 {
            return Err(DisconnectReason::UnconfiguredManual);
        }
        let admitted = match parsed {
            ValidatedRemoteAddr::Socket(peer_addr) => {
                let canonical = peer_addr.net_socket_addr();
                self.ensure_not_banned(peer_addr.net_addr())?;
                if self.is_addr_connected(canonical) || self.is_manual_addr(canonical) {
                    return Err(DisconnectReason::DuplicateAddress);
                }
                assert!(!self.is_addr_banned(peer_addr.net_addr()));
                let group = self.addrman.group_net(peer_addr.net_addr());
                AdmittedPeer::NamedManualSocket {
                    addr: peer_addr,
                    group,
                }
            }
            ValidatedRemoteAddr::Domain { host, port } => {
                if self.is_domain_connected(&host, port) {
                    return Err(DisconnectReason::DuplicateAddress);
                }
                assert!(!host.is_empty());
                AdmittedPeer::NamedManualDomain { host, port }
            }
        };
        if self.connected_named_manual_count() >= self.named_manual_slots() {
            return Err(DisconnectReason::SlotsFull);
        }
        assert!(self.connected_named_manual_count() < self.named_manual_slots());
        Ok(admitted)
    }

    fn register_active_peer(
        &mut self,
        peer: PeerId,
        admitted: AdmittedPeer,
        now_secs: u64,
        actions: &mut Vec<PeerAction>,
    ) {
        assert!(!self.peers.contains_key(&peer));
        let (addr, group, role, automatic) = match admitted {
            AdmittedPeer::Automatic { addr, group, role } => {
                self.cancel_pending_automatic_group(group);
                let canonical = addr.net_socket_addr();
                self.clear_pending_feeler(Some(canonical));
                assert!(!self.pending_dials.contains_key(&canonical));
                (
                    crate::net::RemoteAddr::Socket(canonical),
                    group,
                    ActiveRole::Automatic(role),
                    Some((role, addr)),
                )
            }
            AdmittedPeer::Manual { addr, group } => {
                let canonical = addr.net_socket_addr();
                assert!(self.is_manual_addr(canonical));
                self.clear_pending_feeler(Some(canonical));
                assert!(!self.pending_dials.contains_key(&canonical));
                (
                    crate::net::RemoteAddr::Socket(canonical),
                    group,
                    ActiveRole::Manual,
                    None,
                )
            }
            AdmittedPeer::NamedManualSocket { addr, group } => {
                let canonical = addr.net_socket_addr();
                if let Some(pending) = self.pending_dials.remove(&canonical) {
                    assert!(pending.role.is_automatic_outbound());
                }
                self.clear_pending_feeler(Some(canonical));
                assert!(!self.pending_dials.contains_key(&canonical));
                (
                    crate::net::RemoteAddr::Socket(canonical),
                    group,
                    ActiveRole::NamedManual,
                    None,
                )
            }
            AdmittedPeer::NamedManualDomain { host, port } => {
                assert!(!host.is_empty());
                (
                    crate::net::RemoteAddr::Domain { host, port },
                    crate::netgroup::NetGroup::Local,
                    ActiveRole::NamedManual,
                    None,
                )
            }
        };
        let permissions = addr
            .net_socket_addr()
            .map_or(crate::net_permissions::NetPermissions::NONE, |sock| {
                self.whitelist_permissions(sock.addr())
            });
        let relays_addresses = self.peer_relays_addresses(role);
        let addr_relay = relays_addresses.then(|| {
            AddrRelay::outbound(
                crate::addr_relay::AddrNetwork::from_remote_addr(&addr),
                now_secs,
                addr_rate_limit(permissions),
            )
        });
        let previous = self.peers.insert(
            peer,
            ActivePeer {
                addr,
                group,
                role,
                connected_at_secs: now_secs,
                last_block_at_secs: None,
                last_tx_at_secs: None,
                min_ping_us: None,
                relay_txs: !matches!(role, ActiveRole::Automatic(AutomaticRole::BlockRelayOnly)),
                relevant_services: true,
                addr_relay,
                permissions,
            },
        );
        assert!(previous.is_none());

        if let Some((auto_role, peer_addr)) = automatic {
            self.on_automatic_peer_registered(auto_role, peer_addr, now_secs);
        }
        if relays_addresses {
            actions.push(PeerAction::SendGetAddr { peer });
        }
        assert!(self.peers.contains_key(&peer));
    }

    fn on_automatic_peer_registered(
        &mut self,
        auto_role: AutomaticRole,
        addr: crate::net::PeerAddress,
        now_secs: u64,
    ) {
        let canonical = addr.net_socket_addr();
        assert!(!self.is_connect_only());
        assert!(self.is_addr_connected(canonical));
        if auto_role == AutomaticRole::OutboundFull
            && self.slot_counts().full_outbound > self.full_slots_limit()
        {
            assert_eq!(self.stale_tip.extra, ExtraOutboundState::Trying);
            self.stale_tip.extra = ExtraOutboundState::PendingEviction {
                check_at_secs: now_secs.saturating_add(EXTRA_PEER_CHECK_INTERVAL_SECS),
            };
        }
        self.trim_pending_role(auto_role);
        self.addrman.good(canonical, true, now_secs);
        self.addrman.connected(canonical, now_secs);
        assert!(self.slot_counts().automatic() <= OUTBOUND_AUTOMATIC_WITH_EXTRA_MAX);
    }

    fn select_inbound_eviction_candidate(&self) -> Option<PeerId> {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        let mut candidates = Vec::with_capacity(self.peers.len());
        for (&peer, active) in &self.peers {
            let connection = match active.role {
                ActiveRole::Inbound => crate::eviction::Connection::Inbound(active.group),
                ActiveRole::InboundOnion => crate::eviction::Connection::InboundOnion,
                ActiveRole::Manual | ActiveRole::NamedManual | ActiveRole::Automatic(_) => {
                    crate::eviction::Connection::Outbound
                }
            };
            candidates.push(crate::eviction::EvictionCandidate {
                peer,
                connected_at_secs: active.connected_at_secs,
                min_ping_us: active.min_ping_us,
                last_block_at_secs: active.last_block_at_secs,
                last_tx_at_secs: active.last_tx_at_secs,
                connection,
                relay_txs: active.relay_txs,
                relevant_services: active.relevant_services,
                eviction_exempt: active
                    .permissions
                    .has(crate::net_permissions::NetPermissions::NO_BAN),
                prefer_evict: false,
            });
        }
        let victim =
            crate::eviction::select_inbound_eviction_candidate(candidates, self.eviction_keys);
        if let Some(peer_id) = victim {
            assert!(self.peers[&peer_id].role.is_inbound());
            assert!(
                !self.peers[&peer_id]
                    .permissions
                    .has(crate::net_permissions::NetPermissions::NO_BAN)
            );
        }
        victim
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "inbound admission carries handshake relay, service, and exemption metadata"
    )]
    fn on_inbound_connected(
        &mut self,
        peer: PeerId,
        addr: crate::net::NetSocketAddr,
        addr_format: AddrFormat,
        relay_txs: bool,
        relevant_services: bool,
        origin: crate::net_permissions::InboundOrigin,
        now_secs: u64,
        actions: &mut Vec<PeerAction>,
    ) {
        assert!(!self.peers.contains_key(&peer));
        if self.inbound_slots == 0 {
            actions.push(PeerAction::Disconnect {
                peer,
                reason: DisconnectReason::InboundDisabled,
            });
            return;
        }
        let canonical = canonical_socket(addr);
        let Some(_) = crate::net::PeerAddress::from_net_socket(canonical) else {
            actions.push(PeerAction::Disconnect {
                peer,
                reason: DisconnectReason::InvalidAddress,
            });
            return;
        };
        if let Some(reason) = self.inbound_refusal(canonical.addr(), origin, now_secs) {
            actions.push(PeerAction::Disconnect { peer, reason });
            return;
        }
        let remote = crate::net::RemoteAddr::Socket(canonical);
        if self.is_addr_connected(canonical) || self.is_addr_pending_dial(canonical) {
            actions.push(PeerAction::Disconnect {
                peer,
                reason: DisconnectReason::DuplicateAddress,
            });
            return;
        }
        let counts = self.slot_counts();
        assert!(counts.inbound <= self.inbound_slots);
        if counts.inbound == self.inbound_slots {
            let Some(victim) = self.select_inbound_eviction_candidate() else {
                actions.push(PeerAction::Disconnect {
                    peer,
                    reason: DisconnectReason::SlotsFull,
                });
                return;
            };
            let removed = self.remove_peer(victim);
            assert!(removed.is_some());
            actions.push(PeerAction::Disconnect {
                peer: victim,
                reason: DisconnectReason::InboundEvicted,
            });
        }
        let group = self.addrman.group_net(canonical.addr());
        let permissions = self
            .effective_origin(canonical.addr(), origin)
            .permissions();
        let (role, peer_network) = match origin {
            crate::net_permissions::InboundOrigin::Direct(_) => (
                ActiveRole::Inbound,
                crate::addr_relay::AddrNetwork::from_net_addr(canonical.addr()),
            ),
            crate::net_permissions::InboundOrigin::Onion => (
                ActiveRole::InboundOnion,
                crate::addr_relay::AddrNetwork::Onion,
            ),
        };
        let inserted = self.peers.insert(
            peer,
            ActivePeer {
                addr: remote,
                group,
                role,
                connected_at_secs: now_secs,
                last_block_at_secs: None,
                last_tx_at_secs: None,
                min_ping_us: None,
                relay_txs,
                relevant_services,
                addr_relay: Some(AddrRelay::inbound(
                    peer_network,
                    addr_format,
                    now_secs,
                    addr_rate_limit(permissions),
                )),
                permissions,
            },
        );
        assert!(inserted.is_none());
        assert!(self.slot_counts().inbound <= self.inbound_slots);
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
    }

    fn on_dial_failed(&mut self, addr: crate::net::NetSocketAddr, role: PeerRole, now_secs: u64) {
        let canonical = canonical_socket(addr);
        if let Some(pending) = self.pending_dials.get(&canonical)
            && pending.role.to_peer_role() == role
        {
            let removed = self.pending_dials.remove(&canonical);
            assert!(removed.is_some());
            if role.is_automatic_outbound() {
                self.addrman.attempt(canonical, true, now_secs);
            }
        } else if role == PeerRole::Feeler && !self.is_connect_only() {
            self.clear_pending_feeler(Some(canonical));
            self.addrman.attempt(canonical, true, now_secs);
        }
    }

    fn on_addr_message(
        &mut self,
        peer: PeerId,
        format: AddrFormat,
        payload: &[u8],
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
        actions: &mut Vec<PeerAction>,
    ) {
        let Some(active) = self.peers.get_mut(&peer) else {
            return;
        };
        let no_ban = active
            .permissions
            .has(crate::net_permissions::NetPermissions::NO_BAN);
        let received = match active.addr_relay.as_mut() {
            Some(relay) => relay
                .relay
                .on_addr_payload(format, payload, now_secs)
                .map(|received| (relay, received)),
            None => match crate::addr_relay::check_ignored_addr_count(payload) {
                Ok(()) => return,
                Err(error) => Err(error),
            },
        };
        let (relay, received) = match received {
            Ok(pair) => pair,
            Err(error) => {
                if no_ban {
                    return;
                }
                if active.role.is_discourageable() {
                    let sock = active
                        .addr
                        .net_socket_addr()
                        .expect("discourageable peer has concrete socket address");
                    self.discouraged
                        .punish(sock.addr(), crate::misbehavior::Violation::of_addr(error));
                }
                let removed = self.remove_peer(peer);
                assert!(removed.is_some());
                actions.push(PeerAction::Disconnect {
                    peer,
                    reason: DisconnectReason::InvalidAddr(error),
                });
                return;
            }
        };
        let accepted =
            u64::try_from(received.accepted().len()).expect("addr message count fits inside u64");
        let rate_limited =
            u64::try_from(received.rate_limited()).expect("rate limited count fits inside u64");
        relay.accepted = relay
            .accepted
            .checked_add(accepted)
            .expect("accepted address count overflow");
        relay.rate_limited = relay
            .rate_limited
            .checked_add(rate_limited)
            .expect("rate limited address count overflow");
        let source = active.addr.source_net_addr();
        for &entry in received.accepted() {
            let last_seen = crate::addrman::sanitize_addr_time(entry.time, now_secs);
            self.addrman.add(
                entry.addr,
                entry.services,
                last_seen,
                source,
                crate::addrman::ADDR_TIME_PENALTY_SECS,
                now_secs,
                rng,
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn min_ping_us(&self, peer: PeerId) -> Option<u64> {
        self.peers.get(&peer)?.min_ping_us
    }

    #[cfg(test)]
    pub(crate) fn last_tx_at_secs(&self, peer: PeerId) -> Option<u64> {
        self.peers.get(&peer)?.last_tx_at_secs
    }

    pub(crate) fn record_ping_sample(&mut self, peer: PeerId, rtt_us: u64) {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        if let Some(active) = self.peers.get_mut(&peer)
            && active.role.is_inbound()
        {
            let min_ping = active.min_ping_us.map_or(rtt_us, |prev| prev.min(rtt_us));
            assert!(min_ping <= rtt_us);
            active.min_ping_us = Some(min_ping);
        }
    }

    pub(crate) fn record_accepted_tx(&mut self, peer: PeerId, now_secs: u64) {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        if let Some(active) = self.peers.get_mut(&peer)
            && active.role.is_inbound()
        {
            let updated = active
                .last_tx_at_secs
                .map_or(now_secs, |prev| prev.max(now_secs));
            assert!(updated >= now_secs);
            active.last_tx_at_secs = Some(updated);
        }
    }

    pub(crate) fn record_header_tip(&mut self, peer: PeerId, now_secs: u64) {
        if self
            .peers
            .get(&peer)
            .is_some_and(|active| active.role.is_inbound())
        {
            self.record_tip_update(now_secs);
        } else {
            self.on_new_block(peer, now_secs);
        }
    }

    fn on_new_block(&mut self, peer: PeerId, now_secs: u64) {
        if let Some(active) = self.peers.get_mut(&peer) {
            let peer_updated = active
                .last_block_at_secs
                .map_or(now_secs, |prev| prev.max(now_secs));
            assert!(peer_updated >= now_secs);
            active.last_block_at_secs = Some(peer_updated);
        }
        self.record_tip_update(now_secs);
    }

    pub(crate) fn record_tip_update(&mut self, now_secs: u64) {
        let tip_updated = self
            .stale_tip
            .staleness
            .map_or(now_secs, |prev| prev.last_tip_update_secs.max(now_secs));
        let next_check_secs = tip_updated.saturating_add(STALE_CHECK_INTERVAL_SECS);
        assert!(next_check_secs >= tip_updated);
        self.stale_tip.staleness = Some(TipStaleness {
            last_tip_update_secs: tip_updated,
            next_check_secs,
            stale: false,
        });
        if self.stale_tip.extra == ExtraOutboundState::Trying {
            self.stale_tip.extra = ExtraOutboundState::Idle;
            self.trim_pending_role(AutomaticRole::OutboundFull);
        }
        assert!(!self.is_trying_extra_outbound());
        assert!(!self.is_stale_tip());
    }

    fn on_check_stale_tip(
        &mut self,
        tip_time_secs: u64,
        blocks_in_flight: usize,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
        actions: &mut Vec<PeerAction>,
    ) {
        let can_try_extra = !self.is_connect_only() && self.full_slots_limit() > 0;
        if can_try_extra {
            self.evict_extra_outbound_if_due(now_secs, actions);
        }
        let Some(staleness) = self.stale_tip.staleness.as_mut() else {
            self.stale_tip.staleness = Some(TipStaleness {
                last_tip_update_secs: now_secs,
                next_check_secs: now_secs.saturating_add(STALE_CHECK_INTERVAL_SECS),
                stale: false,
            });
            return;
        };
        let max_next_check = now_secs.saturating_add(STALE_CHECK_INTERVAL_SECS);
        if now_secs < staleness.next_check_secs {
            staleness.last_tip_update_secs = staleness.last_tip_update_secs.min(now_secs);
            staleness.next_check_secs = staleness.next_check_secs.min(max_next_check);
            return;
        }
        staleness.next_check_secs = max_next_check;
        let silent_secs = now_secs.saturating_sub(staleness.last_tip_update_secs);
        let tip_age_secs = now_secs.saturating_sub(tip_time_secs);
        let tip_is_old =
            silent_secs >= STALE_CHECK_INTERVAL_SECS && tip_age_secs >= STALE_TIP_AGE_SECS;
        let tip_is_silent = silent_secs >= STALE_TIP_AGE_SECS;
        staleness.stale = blocks_in_flight == 0 && (tip_is_old || tip_is_silent);
        if !can_try_extra {
            assert_eq!(self.stale_tip.extra, ExtraOutboundState::Idle);
            return;
        }
        if staleness.stale {
            if self.slot_counts().full_outbound == self.full_slots_limit() {
                self.stale_tip.extra = ExtraOutboundState::Trying;
                self.fill_automatic_slots(AutomaticRole::OutboundFull, now_secs, rng, actions);
            }
        } else if self.stale_tip.extra == ExtraOutboundState::Trying {
            self.stale_tip.extra = ExtraOutboundState::Idle;
            self.trim_pending_role(AutomaticRole::OutboundFull);
        }
    }

    fn evict_extra_outbound_if_due(&mut self, now_secs: u64, actions: &mut Vec<PeerAction>) {
        let ExtraOutboundState::PendingEviction { check_at_secs } = self.stale_tip.extra else {
            assert!(self.slot_counts().full_outbound <= self.full_slots_limit());
            return;
        };
        assert_eq!(
            self.slot_counts().full_outbound,
            self.full_slots_limit() + EXTRA_OUTBOUND_FULL_MAX
        );
        if now_secs < check_at_secs {
            let clamped =
                check_at_secs.min(now_secs.saturating_add(EXTRA_PEER_CHECK_INTERVAL_SECS));
            self.stale_tip.extra = ExtraOutboundState::PendingEviction {
                check_at_secs: clamped,
            };
            return;
        }
        let victim = self
            .peers
            .iter()
            .filter(|(_, active)| active.role == ActiveRole::Automatic(AutomaticRole::OutboundFull))
            .min_by_key(|&(peer, active)| {
                (
                    active.last_block_at_secs,
                    std::cmp::Reverse(active.connected_at_secs),
                    std::cmp::Reverse(*peer),
                )
            })
            .map(|(&peer, _)| peer)
            .expect("over-target full outbound count implies at least one full outbound peer");
        let active = self
            .remove_peer(victim)
            .expect("selected victim peer is connected");
        assert_eq!(self.slot_counts().full_outbound, self.full_slots_limit());
        assert_eq!(self.stale_tip.extra, ExtraOutboundState::Idle);
        let sock = active
            .addr
            .net_socket_addr()
            .expect("evicted full outbound peer has concrete socket address");
        self.addrman.connected(sock, now_secs);
        actions.push(PeerAction::Disconnect {
            peer: victim,
            reason: DisconnectReason::ExtraOutboundEvicted,
        });
    }

    fn on_misbehavior(
        &mut self,
        peer: PeerId,
        violation: crate::misbehavior::Violation,
        actions: &mut Vec<PeerAction>,
    ) {
        let Some(active) = self.peers.get(&peer) else {
            return;
        };
        if active
            .permissions
            .has(crate::net_permissions::NetPermissions::NO_BAN)
        {
            return;
        }
        let active = self.remove_peer(peer).expect("peer checked above");
        if active.role.is_discourageable() {
            let sock = active
                .addr
                .net_socket_addr()
                .expect("discourageable peer has concrete socket address");
            self.discouraged.punish(sock.addr(), Some(violation));
        }
        actions.push(PeerAction::Disconnect {
            peer,
            reason: DisconnectReason::Misbehavior(violation),
        });
    }

    fn on_disconnected(&mut self, peer: PeerId, now_secs: u64) {
        let Some(active) = self.remove_peer(peer) else {
            return;
        };
        if active.role.is_automatic_outbound() {
            let sock = active
                .addr
                .net_socket_addr()
                .expect("automatic peer has concrete socket address");
            self.addrman.connected(sock, now_secs);
        }
    }

    fn on_tick(
        &mut self,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
        actions: &mut Vec<PeerAction>,
    ) {
        self.bans.drop_expired(now_secs);
        self.expire_pending_dials(now_secs);
        self.dial_manual_peers(now_secs, actions);
        if self.is_connect_only() {
            return;
        }
        self.addrman.resolve_collisions(now_secs);
        self.dial_anchors(now_secs, actions);
        self.evict_extra_outbound_if_due(now_secs, actions);
        self.fill_automatic_slots(AutomaticRole::OutboundFull, now_secs, rng, actions);
        self.fill_automatic_slots(AutomaticRole::BlockRelayOnly, now_secs, rng, actions);
        self.dial_feeler_if_due(now_secs, rng, actions);
    }

    fn dial_feeler_if_due(
        &mut self,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
        actions: &mut Vec<PeerAction>,
    ) {
        let RuntimePolicy::Automatic { feeler, .. } = &mut self.policy else {
            return;
        };
        let interval_secs = feeler.interval_secs.get();
        assert!(interval_secs > 0);
        let max_next_secs = now_secs.saturating_add(interval_secs);
        match &mut feeler.schedule {
            FeelerSchedule::Uninitialized => {
                feeler.schedule = FeelerSchedule::Scheduled {
                    next_at_secs: max_next_secs,
                    pending: None,
                };
                return;
            }
            FeelerSchedule::Scheduled {
                next_at_secs,
                pending,
            } => {
                if now_secs < *next_at_secs {
                    *next_at_secs = (*next_at_secs).min(max_next_secs);
                    assert!(*next_at_secs >= now_secs);
                    assert!(*next_at_secs <= max_next_secs);
                    return;
                }
                if pending.is_some() {
                    return;
                }
                *next_at_secs = max_next_secs;
                assert!(*next_at_secs >= now_secs);
            }
        }
        let Some(addr) = self.select_feeler_addr(now_secs, rng) else {
            return;
        };
        let peer_addr = crate::net::PeerAddress::from_net_socket(addr)
            .expect("eligible feeler candidate is a valid peer address");
        let canonical = peer_addr.net_socket_addr();
        assert!(self.is_feeler_candidate_eligible(canonical));
        let RuntimePolicy::Automatic { feeler, .. } = &mut self.policy else {
            unreachable!("automatic policy checked above");
        };
        let FeelerSchedule::Scheduled { pending, .. } = &mut feeler.schedule else {
            unreachable!("feeler schedule initialized above");
        };
        assert!(pending.is_none());
        *pending = Some(PendingFeeler {
            addr: peer_addr,
            started_at_secs: now_secs,
        });
        self.addrman.attempt(canonical, false, now_secs);
        actions.push(PeerAction::Dial {
            addr: canonical,
            role: PeerRole::Feeler,
        });
    }

    fn expire_pending_dials(&mut self, now_secs: u64) {
        let timeout_secs = self.dial_timeout_secs.get();
        let expired: Vec<(crate::net::NetSocketAddr, ActiveRole)> = self
            .pending_dials
            .iter()
            .filter_map(|(&addr, pending)| {
                (now_secs.saturating_sub(pending.started_at_secs) >= timeout_secs)
                    .then_some((addr, pending.role))
            })
            .collect();
        for (addr, role) in expired {
            let removed = self.pending_dials.remove(&addr);
            assert!(removed.is_some());
            if role.is_automatic_outbound() {
                self.addrman.attempt(addr, true, now_secs);
            }
        }
        if let Some(feeler) = self.pending_feeler()
            && now_secs.saturating_sub(feeler.started_at_secs) >= timeout_secs
        {
            let cleared = self.clear_pending_feeler(Some(feeler.addr.net_socket_addr()));
            assert!(cleared);
            self.addrman
                .attempt(feeler.addr.net_socket_addr(), true, now_secs);
        }
    }

    fn dial_manual_peers(&mut self, now_secs: u64, actions: &mut Vec<PeerAction>) {
        let manual_addrs: Vec<crate::net::NetSocketAddr> = self.manual_peers().to_vec();
        for addr in manual_addrs {
            if self.is_addr_connected(addr)
                || self.is_addr_pending_dial(addr)
                || self.paused_manual_dials.contains(&addr)
                || self.is_addr_banned(addr.addr())
            {
                continue;
            }
            let group = self.addrman.group_net(addr.addr());
            let previous = self.pending_dials.insert(
                addr,
                PendingDial {
                    role: ActiveRole::Manual,
                    group,
                    started_at_secs: now_secs,
                },
            );
            assert!(previous.is_none());
            actions.push(PeerAction::Dial {
                addr,
                role: PeerRole::Manual,
            });
        }
    }

    fn dial_anchors(&mut self, now_secs: u64, actions: &mut Vec<PeerAction>) {
        let limit = self.block_relay_slots_limit();
        for _ in 0..BLOCK_RELAY_ONLY_MAX {
            let occupied =
                self.slot_counts().block_relay_only + self.pending_counts().block_relay_only;
            if occupied >= limit {
                break;
            }
            let anchor = match &mut self.policy {
                RuntimePolicy::Automatic {
                    pending_anchors, ..
                } => pending_anchors.pop_front(),
                RuntimePolicy::ConnectOnly { .. } => return,
            };
            let Some(anchor) = anchor else {
                break;
            };
            if !self.is_automatic_candidate_eligible(anchor) {
                continue;
            }
            self.start_automatic_dial(anchor, AutomaticRole::BlockRelayOnly, now_secs, actions);
        }
    }

    fn fill_automatic_slots(
        &mut self,
        role: AutomaticRole,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
        actions: &mut Vec<PeerAction>,
    ) {
        let (occupied, limit) = match role {
            AutomaticRole::OutboundFull => (
                self.slot_counts().full_outbound + self.pending_counts().full_outbound,
                self.effective_full_slots_limit(),
            ),
            AutomaticRole::BlockRelayOnly => (
                self.slot_counts().block_relay_only + self.pending_counts().block_relay_only,
                self.block_relay_slots_limit(),
            ),
        };
        let open_slots = limit.saturating_sub(occupied);
        for _ in 0..open_slots {
            let Some(candidate) = self.select_automatic_candidate(now_secs, rng) else {
                break;
            };
            self.start_automatic_dial(candidate, role, now_secs, actions);
        }
    }

    fn select_automatic_candidate(
        &self,
        now_secs: u64,
        rng: &mut impl crate::addrman::AddrRng,
    ) -> Option<crate::net::NetSocketAddr> {
        self.addrman
            .select_reachable(self.proxy, false, now_secs, rng, |addr| {
                self.is_automatic_candidate_eligible(addr)
            })
            .map(canonical_socket)
    }

    fn start_automatic_dial(
        &mut self,
        addr: crate::net::NetSocketAddr,
        role: AutomaticRole,
        now_secs: u64,
        actions: &mut Vec<PeerAction>,
    ) {
        let canonical = canonical_socket(addr);
        let group = self.addrman.group_net(canonical.addr());
        assert!(!self.is_automatic_group_in_use(group));
        assert!(!self.is_addr_connected(canonical));
        assert!(!self.is_addr_pending_dial(canonical));
        let previous = self.pending_dials.insert(
            canonical,
            PendingDial {
                role: ActiveRole::Automatic(role),
                group,
                started_at_secs: now_secs,
            },
        );
        assert!(previous.is_none());
        self.addrman.attempt(canonical, false, now_secs);
        actions.push(PeerAction::Dial {
            addr: canonical,
            role: role.to_peer_role(),
        });
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self) {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        assert!(self.pending_dials.len() <= TOTAL_PEERS_WITH_EXTRA_MAX);
        assert!(self.whitelist.len() <= crate::net_permissions::P2P_WHITELIST_MAX);
        self.bans.assert_invariants();
        if let RuntimePolicy::Automatic {
            pending_anchors, ..
        } = &self.policy
        {
            assert!(pending_anchors.len() <= BLOCK_RELAY_ONLY_MAX);
        }

        let connected = self.slot_counts();
        let pending = self.pending_counts();
        let static_manual_connected = self.connected_static_manual_count();
        let named_manual_connected = self.connected_named_manual_count();
        assert_eq!(
            static_manual_connected + named_manual_connected,
            connected.manual
        );

        let full_target = self.full_slots_limit();
        let full_with_extra = full_target
            + if full_target > 0 {
                EXTRA_OUTBOUND_FULL_MAX
            } else {
                0
            };
        assert!(connected.full_outbound <= full_with_extra);
        assert!(connected.block_relay_only <= self.block_relay_slots_limit());
        assert!(static_manual_connected <= self.manual_peers().len());
        assert!(named_manual_connected <= self.named_manual_slots());
        assert!(connected.manual <= self.manual_peers().len() + self.named_manual_slots());
        assert!(connected.automatic() <= OUTBOUND_AUTOMATIC_WITH_EXTRA_MAX);
        assert!(connected.outbound() <= TOTAL_PEERS_WITH_EXTRA_MAX);
        assert!(connected.inbound <= self.inbound_slots);
        assert!(connected.total() <= crate::p2p_bounds::PEERS_COUNT_MAX);

        if let Some(staleness) = self.stale_tip.staleness {
            assert!(staleness.next_check_secs >= staleness.last_tip_update_secs);
        }
        match self.stale_tip.extra {
            ExtraOutboundState::Idle => {
                assert!(connected.full_outbound <= full_target);
                assert!(connected.full_outbound + pending.full_outbound <= full_target);
            }
            ExtraOutboundState::Trying => {
                assert!(!self.is_connect_only());
                assert!(full_target > 0);
                assert_eq!(connected.full_outbound, full_target);
                assert!(pending.full_outbound <= EXTRA_OUTBOUND_FULL_MAX);
            }
            ExtraOutboundState::PendingEviction { .. } => {
                assert!(!self.is_connect_only());
                assert!(full_target > 0);
                assert_eq!(connected.full_outbound, full_with_extra);
                assert_eq!(pending.full_outbound, 0);
            }
        }
        assert!(
            connected.block_relay_only + pending.block_relay_only <= self.block_relay_slots_limit()
        );
        assert!(static_manual_connected + pending.manual <= self.manual_peers().len());

        if self.is_connect_only() {
            assert_eq!(connected.automatic(), 0);
            assert_eq!(pending.automatic(), 0);
            assert_eq!(self.stale_tip.extra, ExtraOutboundState::Idle);
        }

        let mut seen_addrs: std::collections::BTreeSet<crate::net::RemoteAddr> =
            std::collections::BTreeSet::new();
        let mut seen_auto_groups = std::collections::BTreeSet::new();
        for active in self.peers.values() {
            assert_eq!(active.addr, active.addr.canonical());
            match &active.addr {
                crate::net::RemoteAddr::Socket(sock) => {
                    assert_eq!(active.group, self.addrman.group_net(sock.addr()));
                }
                crate::net::RemoteAddr::Domain { host, .. } => {
                    assert!(!host.is_empty());
                    assert_eq!(active.role, ActiveRole::NamedManual);
                    assert_eq!(active.group, crate::netgroup::NetGroup::Local);
                }
            }
            assert!(seen_addrs.insert(active.addr.clone()));
            assert_eq!(
                active.addr_relay.is_some(),
                self.peer_relays_addresses(active.role)
            );
            match active.role {
                ActiveRole::Manual => {
                    let sock = active
                        .addr
                        .net_socket_addr()
                        .expect("static manual peer has concrete socket address");
                    assert!(self.is_manual_addr(sock));
                }
                ActiveRole::NamedManual => {}
                ActiveRole::Inbound => {
                    assert!(active.addr.net_socket_addr().is_some());
                }
                ActiveRole::InboundOnion => {
                    assert!(active.addr.net_socket_addr().is_some());
                    assert_eq!(
                        active.permissions,
                        crate::net_permissions::NetPermissions::NONE
                    );
                }
                ActiveRole::Automatic(_) => {
                    assert!(active.addr.net_socket_addr().is_some());
                    assert!(seen_auto_groups.insert(active.group));
                }
            }
        }

        for (&addr, pending_dial) in &self.pending_dials {
            assert_eq!(addr, canonical_socket(addr));
            assert_eq!(pending_dial.group, self.addrman.group_net(addr.addr()));
            assert!(seen_addrs.insert(crate::net::RemoteAddr::Socket(addr)));
            if pending_dial.role == ActiveRole::Manual {
                assert!(self.is_manual_addr(addr));
            } else {
                assert!(seen_auto_groups.insert(pending_dial.group));
            }
        }
        if let Some(pending_feeler) = self.pending_feeler() {
            let feeler_addr = pending_feeler.addr.net_socket_addr();
            assert_eq!(feeler_addr, canonical_socket(feeler_addr));
            assert!(seen_addrs.insert(crate::net::RemoteAddr::Socket(feeler_addr)));
        }
        assert!(self.paused_manual_dials.len() <= self.manual_peers().len());
        for &addr in &self.paused_manual_dials {
            assert_eq!(addr, canonical_socket(addr));
            assert!(self.is_manual_addr(addr));
        }
    }
}

fn canonical_socket(addr: impl Into<crate::net::NetSocketAddr>) -> crate::net::NetSocketAddr {
    addr.into().to_canonical()
}

fn derive_eviction_keys(secret: &[u8; 32]) -> (u64, u64) {
    assert_eq!(secret.len(), 32);
    let k0 = u64::from_le_bytes(secret[0..8].try_into().expect("8 bytes"));
    let k1 = u64::from_le_bytes(secret[8..16].try_into().expect("8 bytes"));
    let derived_k0 =
        bitcoin_hashes::siphash24::Hash::hash_to_u64_with_keys(k0, k1, b"elo-eviction-k0");
    let derived_k1 =
        bitcoin_hashes::siphash24::Hash::hash_to_u64_with_keys(k0, k1, b"elo-eviction-k1");
    (derived_k0, derived_k1)
}

fn parse_socket_addr(
    addr: crate::net::NetSocketAddr,
) -> Result<crate::net::PeerAddress, DisconnectReason> {
    let parsed =
        crate::net::PeerAddress::from_net_socket(addr).ok_or(DisconnectReason::InvalidAddress)?;
    assert_eq!(parsed.net_socket_addr(), canonical_socket(addr));
    assert_ne!(parsed.port(), 0);
    Ok(parsed)
}

fn parse_remote_addr(
    addr: crate::net::RemoteAddr,
) -> Result<ValidatedRemoteAddr, DisconnectReason> {
    match addr.canonical() {
        crate::net::RemoteAddr::Socket(sock) => {
            Ok(ValidatedRemoteAddr::Socket(parse_socket_addr(sock)?))
        }
        crate::net::RemoteAddr::Domain { host, port } => {
            if host.is_empty() {
                return Err(DisconnectReason::InvalidAddress);
            }
            Ok(ValidatedRemoteAddr::Domain { host, port })
        }
    }
}

fn validate_unique_addrs(
    addrs: &[crate::net::NetSocketAddr],
    limit: usize,
    too_many: impl FnOnce(usize, usize) -> ConfigError,
    duplicate: impl Fn(crate::net::NetSocketAddr) -> ConfigError,
) -> Result<Vec<crate::net::NetSocketAddr>, ConfigError> {
    if addrs.len() > limit {
        return Err(too_many(addrs.len(), limit));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut canonical_list = Vec::with_capacity(addrs.len());
    for &addr in addrs {
        let canonical = canonical_socket(addr);
        if crate::net::PeerAddress::from_net_socket(canonical).is_none() {
            return Err(ConfigError::InvalidAddress(addr));
        }
        if !seen.insert(canonical) {
            return Err(duplicate(canonical));
        }
        canonical_list.push(canonical);
    }
    assert_eq!(canonical_list.len(), addrs.len());
    assert!(canonical_list.len() <= limit);
    Ok(canonical_list)
}

#[cfg(test)]
mod tests {
    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
    }

    impl crate::addrman::AddrRng for TestRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> crate::net::NetSocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)),
            port,
        )
        .into()
    }

    fn v4_mapped(a: u8, b: u8, c: u8, d: u8, port: u16) -> crate::net::NetSocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(a, b, c, d).to_ipv6_mapped()),
            port,
        )
        .into()
    }

    fn v6(s0: u16, s1: u16, last: u16, port: u16) -> crate::net::NetSocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(s0, s1, 0, 0, 0, 0, 0, last)),
            port,
        )
        .into()
    }

    fn make_addrman(
        network: crate::chainparams::Network,
        mapper: crate::netgroup::NetGroupManager,
    ) -> crate::addrman::AddrMan<crate::netgroup::NetGroupManager> {
        crate::addrman::AddrMan::new([0x42; 32], network, mapper)
    }

    fn seed_addrs(
        addrman: &mut crate::addrman::AddrMan<crate::netgroup::NetGroupManager>,
        addrs: &[crate::net::NetSocketAddr],
        now_secs: u64,
        rng: &mut TestRng,
    ) {
        for &addr in addrs {
            addrman.add(addr, 1, now_secs, addr.addr(), 0, now_secs, rng);
        }
    }

    fn addr_v1_payload(addrs: &[crate::net::NetSocketAddr]) -> Vec<u8> {
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, addrs.len());
        for &addr in addrs {
            let ip = match addr.ip().unwrap() {
                std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                std::net::IpAddr::V6(ip) => ip,
            };
            payload.extend_from_slice(&1_700_000_000_u32.to_le_bytes());
            payload.extend_from_slice(&1_u64.to_le_bytes());
            payload.extend_from_slice(&ip.octets());
            payload.extend_from_slice(&addr.port().to_be_bytes());
        }
        payload
    }

    #[test]
    fn config_validation_enforces_all_bounds_and_canonical_uniqueness() {
        let default_cfg = super::PeerManagerConfig::default_automatic();
        let mgr = super::PeerManager::new(
            default_cfg.clone(),
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        assert!(!mgr.is_connect_only());
        assert!(mgr.manual_peers().is_empty());
        assert_eq!(
            super::PeerManagerConfig::new(
                super::PeerPolicy::default_automatic(),
                super::DIAL_TIMEOUT_SECS_DEFAULT,
            ),
            Ok(default_cfg)
        );

        let eight_manual: Vec<_> = (1_u8..=8).map(|i| v4(1, i, 0, 1, 8333)).collect();
        let two_anchors = vec![v4(2, 1, 0, 1, 8333), v4(2, 2, 0, 1, 8333)];
        let max_auto = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: super::OUTBOUND_FULL_MAX,
                block_relay_slots: super::BLOCK_RELAY_ONLY_MAX,
                manual_peers: eight_manual.clone(),
                anchors: two_anchors.clone(),
            },
            1,
        )
        .unwrap();
        let mgr = super::PeerManager::new(
            max_auto,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        assert_eq!(mgr.manual_peers(), eight_manual.as_slice());

        let max_connect =
            super::PeerManagerConfig::new(super::PeerPolicy::connect_only(eight_manual.clone()), 1)
                .unwrap();
        let mgr = super::PeerManager::new(
            max_connect,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        assert!(mgr.is_connect_only());
        assert_eq!(mgr.manual_peers(), eight_manual.as_slice());

        let auto_with_manual = super::PeerPolicy::automatic_with_manual(vec![v4(1, 1, 0, 1, 8333)]);
        assert!(super::PeerManagerConfig::new(auto_with_manual, 10).is_ok());

        let cases = [
            (
                super::PeerManagerConfig::new(super::PeerPolicy::default_automatic(), 0),
                super::ConfigError::ZeroDialTimeout,
                "dial timeout must be positive",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::Automatic {
                        full_slots: super::OUTBOUND_FULL_MAX + 1,
                        block_relay_slots: 0,
                        manual_peers: Vec::new(),
                        anchors: Vec::new(),
                    },
                    10,
                ),
                super::ConfigError::TooManyFullSlots {
                    count: super::OUTBOUND_FULL_MAX + 1,
                    limit: super::OUTBOUND_FULL_MAX,
                },
                "9 full outbound slots exceeds 8",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::Automatic {
                        full_slots: 0,
                        block_relay_slots: super::BLOCK_RELAY_ONLY_MAX + 1,
                        manual_peers: Vec::new(),
                        anchors: Vec::new(),
                    },
                    10,
                ),
                super::ConfigError::TooManyBlockRelaySlots {
                    count: super::BLOCK_RELAY_ONLY_MAX + 1,
                    limit: super::BLOCK_RELAY_ONLY_MAX,
                },
                "3 block-relay-only slots exceeds 2",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::automatic_with_manual(
                        (1_u8..=9).map(|i| v4(1, i, 0, 1, 8333)),
                    ),
                    10,
                ),
                super::ConfigError::TooManyManualPeers {
                    count: 9,
                    limit: super::MANUAL_PEERS_MAX,
                },
                "9 user-specified peers exceeds 8",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::connect_only((1_u8..=9).map(|i| v4(1, i, 0, 1, 8333))),
                    10,
                ),
                super::ConfigError::TooManyManualPeers {
                    count: 9,
                    limit: super::MANUAL_PEERS_MAX,
                },
                "9 user-specified peers exceeds 8",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::Automatic {
                        full_slots: 8,
                        block_relay_slots: 2,
                        manual_peers: Vec::new(),
                        anchors: vec![
                            v4(1, 1, 0, 1, 8333),
                            v4(1, 2, 0, 1, 8333),
                            v4(1, 3, 0, 1, 8333),
                        ],
                    },
                    10,
                ),
                super::ConfigError::TooManyAnchors {
                    count: 3,
                    limit: super::BLOCK_RELAY_ONLY_MAX,
                },
                "3 anchors exceeds 2",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::connect_only(Vec::<crate::net::NetSocketAddr>::new()),
                    10,
                ),
                super::ConfigError::EmptyConnectPeers,
                "connect-only mode requires at least one peer",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::connect_only(vec![v4(1, 1, 0, 1, 0)]),
                    10,
                ),
                super::ConfigError::InvalidAddress(v4(1, 1, 0, 1, 0)),
                "invalid peer address 1.1.0.1:0",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::connect_only(vec![v4(0, 0, 0, 0, 8333)]),
                    10,
                ),
                super::ConfigError::InvalidAddress(v4(0, 0, 0, 0, 8333)),
                "invalid peer address 0.0.0.0:8333",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::automatic_with_manual(vec![
                        v4(1, 1, 0, 1, 8333),
                        v4_mapped(1, 1, 0, 1, 8333),
                    ]),
                    10,
                ),
                super::ConfigError::DuplicateManualPeer(v4(1, 1, 0, 1, 8333)),
                "duplicate user-specified peer 1.1.0.1:8333",
            ),
            (
                super::PeerManagerConfig::new(
                    super::PeerPolicy::Automatic {
                        full_slots: 8,
                        block_relay_slots: 2,
                        manual_peers: Vec::new(),
                        anchors: vec![v4(2, 1, 0, 1, 8333), v4_mapped(2, 1, 0, 1, 8333)],
                    },
                    10,
                ),
                super::ConfigError::DuplicateAnchor(v4(2, 1, 0, 1, 8333)),
                "duplicate anchor 2.1.0.1:8333",
            ),
        ];

        for (result, expected, expected_msg) in cases {
            assert_eq!(result, Err(expected));
            assert_eq!(expected.to_string(), expected_msg);
        }
    }

    #[test]
    fn automatic_mode_fills_eight_full_and_two_block_relay_slots_in_distinct_groups() {
        let mut rng = TestRng::new(7);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let candidates: Vec<_> = (1_u8..=14).map(|i| v4(23, i, 0, 1, 8333)).collect();
        seed_addrs(&mut addrman, &candidates, 1_000, &mut rng);

        let mut mgr =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), addrman);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 1_001 },
            &mut rng,
            &mut actions,
        );

        let dials: Vec<_> = actions
            .iter()
            .filter_map(|action| match *action {
                super::PeerAction::Dial { addr, role } => Some((addr, role)),
                _ => None,
            })
            .collect();
        assert_eq!(dials.len(), super::OUTBOUND_AUTOMATIC_MAX);
        assert_eq!(
            dials
                .iter()
                .filter(|&&(_, role)| role == super::PeerRole::OutboundFull)
                .count(),
            super::OUTBOUND_FULL_MAX
        );
        assert_eq!(
            dials
                .iter()
                .filter(|&&(_, role)| role == super::PeerRole::BlockRelayOnly)
                .count(),
            super::BLOCK_RELAY_ONLY_MAX
        );
        assert_eq!(mgr.pending_dial_count(), super::OUTBOUND_AUTOMATIC_MAX);

        let dialed_groups: std::collections::BTreeSet<_> = dials
            .iter()
            .map(|&(addr, _)| mgr.group(addr.addr()))
            .collect();
        assert_eq!(dialed_groups.len(), super::OUTBOUND_AUTOMATIC_MAX);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 1_002 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        for (index, &(addr, role)) in dials.iter().enumerate() {
            actions.clear();
            let peer = super::PeerId::new(u64::try_from(index + 1).unwrap());
            mgr.handle(
                super::PeerEvent::Connected {
                    peer,
                    addr,
                    role,
                    now_secs: 1_002,
                },
                &mut rng,
                &mut actions,
            );
            let expected_actions = if role == super::PeerRole::OutboundFull {
                vec![super::PeerAction::SendGetAddr { peer }]
            } else {
                Vec::new()
            };
            assert_eq!(actions, expected_actions);
            let view = mgr.peer(peer).unwrap();
            assert_eq!(view.peer(), peer);
            assert_eq!(*view.addr(), addr);
            assert_eq!(view.group(), mgr.group(addr.addr()));
            assert_eq!(view.role(), role);
            assert_eq!(view.connected_at_secs(), 1_002);
            assert_eq!(view.addr_accepted(), 0);
        }

        assert_eq!(mgr.pending_dial_count(), 0);
        assert_eq!(
            mgr.slot_counts(),
            super::SlotCounts {
                full_outbound: super::OUTBOUND_FULL_MAX,
                block_relay_only: super::BLOCK_RELAY_ONLY_MAX,
                manual: 0,
                inbound: 0,
            }
        );
        assert_eq!(mgr.slot_counts().automatic(), super::OUTBOUND_AUTOMATIC_MAX);
        assert_eq!(mgr.slot_counts().total(), super::OUTBOUND_AUTOMATIC_MAX);
        assert_eq!(
            mgr.distinct_automatic_groups(),
            super::OUTBOUND_AUTOMATIC_MAX
        );
        assert_eq!(
            mgr.block_relay_only_addrs().len(),
            super::BLOCK_RELAY_ONLY_MAX
        );
        assert_eq!(mgr.addrman().tried_len(), super::OUTBOUND_AUTOMATIC_MAX);

        let extra_full = v4(45, 1, 0, 1, 8333);
        let extra_block = v4(45, 2, 0, 1, 8333);
        for (id, addr, role) in [
            (100, extra_full, super::PeerRole::OutboundFull),
            (101, extra_block, super::PeerRole::BlockRelayOnly),
        ] {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr,
                    role,
                    now_secs: 1_003,
                },
                &mut rng,
                &mut actions,
            );
            assert_eq!(
                actions,
                vec![super::PeerAction::Disconnect {
                    peer: super::PeerId::new(id),
                    reason: super::DisconnectReason::SlotsFull,
                }]
            );
        }
    }

    #[test]
    fn outbound_diversity_enforces_one_automatic_per_group_and_exempts_manual() {
        let mut rng = TestRng::new(11);
        let embedded = crate::netgroup::NetGroupManager::embedded().unwrap();
        let addrman = make_addrman(crate::chainparams::Network::Mainnet, embedded);

        let cf_v4 = v4(1, 1, 1, 1, 8333);
        let cf_v6 = v6(0x2606, 0x4700, 0x1111, 8333);
        let cf_manual_1 = v4(104, 16, 0, 1, 8333);
        let cf_manual_2 = v4(104, 16, 0, 2, 8333);
        let manual_peers: Vec<_> = std::iter::once(cf_manual_1)
            .chain(std::iter::once(cf_manual_2))
            .chain((3_u8..=8).map(|i| v4(104, 16, 0, i, 8333)))
            .collect();

        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::automatic_with_manual(manual_peers.clone()),
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);
        assert_eq!(mgr.group(cf_v4.addr()), mgr.group(cf_v6.addr()));
        assert_eq!(mgr.group(cf_v4.addr()), mgr.group(cf_manual_1.addr()));
        assert_eq!(mgr.group(cf_v4.addr()), mgr.group(cf_manual_2.addr()));

        let mut actions = Vec::new();
        for (i, &addr) in manual_peers.iter().enumerate() {
            let peer = super::PeerId::new(u64::try_from(i + 1).unwrap());
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer,
                    addr,
                    role: super::PeerRole::Manual,
                    now_secs: 100,
                },
                &mut rng,
                &mut actions,
            );
            assert_eq!(actions, vec![super::PeerAction::SendGetAddr { peer }]);
        }
        assert_eq!(mgr.slot_counts().manual, super::MANUAL_PEERS_MAX);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(20),
                addr: cf_v4,
                role: super::PeerRole::OutboundFull,
                now_secs: 100,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::SendGetAddr {
                peer: super::PeerId::new(20),
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(21),
                addr: cf_v6,
                role: super::PeerRole::BlockRelayOnly,
                now_secs: 100,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(21),
                reason: super::DisconnectReason::DuplicateGroup,
            }]
        );

        let other_auto = [
            (22, v4(8, 8, 8, 8, 8333), super::PeerRole::OutboundFull),
            (23, v4(9, 9, 9, 9, 8333), super::PeerRole::OutboundFull),
            (24, v4(4, 2, 2, 1, 8333), super::PeerRole::OutboundFull),
            (
                25,
                v4(208, 67, 222, 222, 8333),
                super::PeerRole::OutboundFull,
            ),
            (26, v4(64, 6, 64, 6, 8333), super::PeerRole::OutboundFull),
            (27, v4(77, 88, 8, 8, 8333), super::PeerRole::OutboundFull),
            (
                28,
                v4(185, 228, 168, 9, 8333),
                super::PeerRole::OutboundFull,
            ),
            (
                29,
                v4(94, 140, 14, 14, 8333),
                super::PeerRole::BlockRelayOnly,
            ),
            (
                30,
                v4(149, 112, 112, 112, 8333),
                super::PeerRole::BlockRelayOnly,
            ),
        ];
        let mut connected_auto = 1_usize;
        for (id, addr, role) in other_auto {
            let group = mgr.group(addr.addr());
            let duplicate = mgr
                .peers()
                .any(|p| p.role().is_automatic_outbound() && p.group() == group);
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr,
                    role,
                    now_secs: 100,
                },
                &mut rng,
                &mut actions,
            );
            if duplicate {
                assert_eq!(
                    actions,
                    vec![super::PeerAction::Disconnect {
                        peer: super::PeerId::new(id),
                        reason: super::DisconnectReason::DuplicateGroup,
                    }]
                );
            } else {
                connected_auto += 1;
            }
        }
        assert_eq!(mgr.slot_counts().automatic(), connected_auto);
        assert_eq!(mgr.distinct_automatic_groups(), connected_auto);
        assert!(connected_auto >= 8);

        let local_addrman = make_addrman(
            crate::chainparams::Network::Regtest,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let mut local_mgr =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), local_addrman);
        actions.clear();
        local_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: v4(127, 0, 0, 1, 18444),
                role: super::PeerRole::BlockRelayOnly,
                now_secs: 10,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        local_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(2),
                addr: v4(10, 0, 0, 1, 18444),
                role: super::PeerRole::OutboundFull,
                now_secs: 10,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(2),
                reason: super::DisconnectReason::DuplicateGroup,
            }]
        );
    }

    #[test]
    fn connect_only_mode_dials_only_configured_peers_and_disables_automatic_and_relay() {
        let mut rng = TestRng::new(23);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Regtest,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let others: Vec<_> = (1_u8..=10).map(|i| v4(23, i, 0, 1, 18444)).collect();
        seed_addrs(&mut addrman, &others, 100, &mut rng);

        let connect_peers = vec![v4(127, 0, 0, 1, 18444), v4(127, 0, 0, 1, 18445)];
        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::connect_only(connect_peers.clone()),
            30,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);
        assert!(mgr.is_connect_only());
        assert_eq!(mgr.select_feeler_addr(101, &mut rng), None);

        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 101 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Dial {
                    addr: connect_peers[0],
                    role: super::PeerRole::Manual,
                },
                super::PeerAction::Dial {
                    addr: connect_peers[1],
                    role: super::PeerRole::Manual,
                },
            ]
        );

        for (index, &addr) in connect_peers.iter().enumerate() {
            actions.clear();
            let peer = super::PeerId::new(u64::try_from(index + 1).unwrap());
            mgr.handle(
                super::PeerEvent::Connected {
                    peer,
                    addr,
                    role: super::PeerRole::Manual,
                    now_secs: 102,
                },
                &mut rng,
                &mut actions,
            );
            assert!(actions.is_empty());
        }
        assert_eq!(mgr.slot_counts().manual, 2);
        assert_eq!(mgr.slot_counts().automatic(), 0);
        assert_eq!(mgr.distinct_automatic_groups(), 0);
        assert!(mgr.block_relay_only_addrs().is_empty());

        let oversized_addrs: Vec<_> = (0_u16..1_001)
            .map(|i| {
                v4(
                    45,
                    7,
                    u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                    18444,
                )
            })
            .collect();
        let oversized = addr_v1_payload(&oversized_addrs);
        actions.clear();
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: super::PeerId::new(1),
                format: super::AddrFormat::V1,
                payload: &oversized,
                now_secs: 103,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
                reason: super::DisconnectReason::InvalidAddr(
                    crate::addr_relay::AddrError::TooMany(1_001)
                ),
            }]
        );
        assert!(mgr.peer(super::PeerId::new(1)).is_none());
        assert!(!mgr.discouraged().contains(connect_peers[0].addr()));

        for (id, role, expected_reason) in [
            (
                10,
                super::PeerRole::OutboundFull,
                super::DisconnectReason::ConnectOnlyMode,
            ),
            (
                11,
                super::PeerRole::BlockRelayOnly,
                super::DisconnectReason::ConnectOnlyMode,
            ),
            (
                12,
                super::PeerRole::Feeler,
                super::DisconnectReason::ConnectOnlyMode,
            ),
            (
                13,
                super::PeerRole::Manual,
                super::DisconnectReason::UnconfiguredManual,
            ),
        ] {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr: others[0],
                    role,
                    now_secs: 104,
                },
                &mut rng,
                &mut actions,
            );
            assert_eq!(
                actions,
                vec![super::PeerAction::Disconnect {
                    peer: super::PeerId::new(id),
                    reason: expected_reason,
                }]
            );
        }

        let before_feeler_fail = mgr.addrman().get(others[0]).unwrap().attempts;
        mgr.handle(
            super::PeerEvent::DialFailed {
                addr: others[0],
                role: super::PeerRole::Feeler,
                now_secs: 105,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            mgr.addrman().get(others[0]).unwrap().attempts,
            before_feeler_fail
        );
    }

    #[test]
    fn anchors_dial_first_respect_diversity_and_fall_back_to_addrman() {
        let mut rng = TestRng::new(31);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let pool: Vec<_> = (1_u8..=12).map(|i| v4(23, i, 0, 1, 8333)).collect();
        seed_addrs(&mut addrman, &pool, 100, &mut rng);

        let anchor_a = v4(45, 1, 0, 1, 8333);
        let anchor_b = v4(45, 1, 0, 2, 8333);
        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 2,
                manual_peers: Vec::new(),
                anchors: vec![anchor_a, anchor_b],
            },
            30,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);

        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 101 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions[0],
            super::PeerAction::Dial {
                addr: anchor_a,
                role: super::PeerRole::BlockRelayOnly,
            }
        );
        assert!(!actions.contains(&super::PeerAction::Dial {
            addr: anchor_b,
            role: super::PeerRole::BlockRelayOnly,
        }));
        assert_eq!(actions.len(), 4);
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(
                    a,
                    super::PeerAction::Dial {
                        role: super::PeerRole::BlockRelayOnly,
                        ..
                    }
                ))
                .count(),
            2
        );
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(
                    a,
                    super::PeerAction::Dial {
                        role: super::PeerRole::OutboundFull,
                        ..
                    }
                ))
                .count(),
            2
        );

        let zero_br_cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 0,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: vec![anchor_a],
            },
            30,
        )
        .unwrap();
        let mut zero_br = super::PeerManager::new(
            zero_br_cfg,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        actions.clear();
        zero_br.handle(
            super::PeerEvent::Tick { now_secs: 101 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let anchor_c = v4(45, 2, 0, 1, 8333);
        let anchor_d = v4(45, 3, 0, 1, 8333);
        let partial_cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 0,
                block_relay_slots: 2,
                manual_peers: Vec::new(),
                anchors: vec![anchor_c, anchor_d],
            },
            30,
        )
        .unwrap();
        let mut partial_mgr = super::PeerManager::new(
            partial_cfg,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        actions.clear();
        partial_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: v4(45, 4, 0, 1, 8333),
                role: super::PeerRole::BlockRelayOnly,
                now_secs: 100,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        partial_mgr.handle(
            super::PeerEvent::Tick { now_secs: 101 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: anchor_c,
                role: super::PeerRole::BlockRelayOnly,
            }]
        );
        assert_eq!(partial_mgr.pending_dial_count(), 1);
    }

    #[test]
    fn pending_dial_timeout_failure_conflict_trim_and_validation_edge_cases() {
        let mut rng = TestRng::new(41);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let manual = v4(23, 1, 0, 1, 8333);
        let auto_1 = v4(23, 2, 0, 1, 8333);
        let auto_1_same_group = v4(23, 2, 0, 2, 8333);
        let auto_2 = v4(23, 3, 0, 1, 8333);
        seed_addrs(&mut addrman, &[auto_1], 100, &mut rng);

        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 1,
                block_relay_slots: 0,
                manual_peers: vec![manual],
                anchors: Vec::new(),
            },
            10,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);
        let mut actions = Vec::new();

        mgr.handle(
            super::PeerEvent::Tick { now_secs: 100 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![
                super::PeerAction::Dial {
                    addr: manual,
                    role: super::PeerRole::Manual,
                },
                super::PeerAction::Dial {
                    addr: auto_1,
                    role: super::PeerRole::OutboundFull,
                },
            ]
        );
        assert_eq!(mgr.pending_dial_count(), 2);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: manual,
                role: super::PeerRole::OutboundFull,
                now_secs: 101,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
                reason: super::DisconnectReason::ReservedForManual,
            }]
        );
        assert_eq!(mgr.pending_dial_count(), 2);

        actions.clear();
        mgr.handle(
            super::PeerEvent::DialFailed {
                addr: auto_1,
                role: super::PeerRole::Manual,
                now_secs: 101,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.pending_dial_count(), 2);

        mgr.handle(
            super::PeerEvent::DialFailed {
                addr: auto_1,
                role: super::PeerRole::OutboundFull,
                now_secs: 101,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.pending_dial_count(), 1);
        assert_eq!(mgr.addrman().get(auto_1).unwrap().attempts, 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 109 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: auto_1,
                role: super::PeerRole::OutboundFull,
            }]
        );
        assert_eq!(mgr.pending_dial_count(), 2);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 110 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: manual,
                role: super::PeerRole::Manual,
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(2),
                addr: auto_1_same_group,
                role: super::PeerRole::OutboundFull,
                now_secs: 111,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::SendGetAddr {
                peer: super::PeerId::new(2),
            }]
        );
        assert_eq!(mgr.pending_dial_count(), 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(3),
                addr: v4_mapped(23, 2, 0, 2, 8333),
                role: super::PeerRole::OutboundFull,
                now_secs: 112,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(3),
                reason: super::DisconnectReason::DuplicateAddress,
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(4),
                addr: v4(23, 2, 0, 9, 0),
                role: super::PeerRole::OutboundFull,
                now_secs: 112,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(4),
                reason: super::DisconnectReason::InvalidAddress,
            }]
        );

        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(2),
                now_secs: 113,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(999),
                now_secs: 113,
            },
            &mut rng,
            &mut actions,
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 120 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.contains(&super::PeerAction::Dial {
            addr: auto_1,
            role: super::PeerRole::OutboundFull,
        }));

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(5),
                addr: auto_2,
                role: super::PeerRole::OutboundFull,
                now_secs: 121,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::SendGetAddr {
                peer: super::PeerId::new(5),
            }]
        );
        assert_eq!(mgr.pending_dial_count(), 1);

        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(5),
                now_secs: 122,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 123 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: auto_1,
                role: super::PeerRole::OutboundFull,
            }]
        );
        let attempts_before_timeout = mgr.addrman().get(auto_1).unwrap().attempts;
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 133 },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.addrman().get(auto_1).unwrap().attempts > attempts_before_timeout);

        let manual_g1 = v4(23, 10, 0, 1, 8333);
        let auto_g1 = v4(23, 10, 0, 2, 8333);
        let auto_g1_br = v4(23, 10, 0, 3, 8333);
        let auto_g2 = v4(23, 11, 0, 1, 8333);
        let mut conflict_addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        seed_addrs(&mut conflict_addrman, &[auto_g1, auto_g2], 100, &mut rng);
        let conflict_cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 1,
                manual_peers: vec![manual_g1],
                anchors: Vec::new(),
            },
            30,
        )
        .unwrap();
        let mut conflict_mgr = super::PeerManager::new(conflict_cfg, conflict_addrman);
        actions.clear();
        conflict_mgr.handle(
            super::PeerEvent::Tick { now_secs: 100 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(conflict_mgr.pending_dial_count(), 3);
        actions.clear();
        conflict_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: auto_g1_br,
                role: super::PeerRole::BlockRelayOnly,
                now_secs: 101,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(conflict_mgr.pending_dial_count(), 2);
        actions.clear();
        conflict_mgr.handle(
            super::PeerEvent::Tick { now_secs: 102 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn addr_relay_misbehavior_discouraged_and_feeler_promotion() {
        let mut rng = TestRng::new(53);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Regtest,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let feeler_addr = v4(23, 9, 0, 1, 18444);
        seed_addrs(&mut addrman, &[feeler_addr], 100, &mut rng);

        let full_addr = v4(23, 1, 0, 1, 18444);
        let br_addr = v4(23, 2, 0, 1, 18444);
        let manual_addr = v4(23, 3, 0, 1, 18444);

        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::automatic_with_manual(vec![manual_addr]),
            30,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);
        let mut actions = Vec::new();

        for (id, addr, role) in [
            (1, full_addr, super::PeerRole::OutboundFull),
            (2, br_addr, super::PeerRole::BlockRelayOnly),
            (3, manual_addr, super::PeerRole::Manual),
        ] {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr,
                    role,
                    now_secs: 200,
                },
                &mut rng,
                &mut actions,
            );
        }

        let valid_v1 = addr_v1_payload(&[v4(45, 1, 0, 1, 18444), v4(45, 2, 0, 1, 18444)]);
        actions.clear();
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: super::PeerId::new(1),
                format: super::AddrFormat::V1,
                payload: &valid_v1,
                now_secs: 201,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.peer(super::PeerId::new(1)).unwrap().addr_accepted(), 2);
        assert!(mgr.addrman().get(v4(45, 1, 0, 1, 18444)).is_some());

        let valid_v2 = crate::addr_relay::encode_v2(&[crate::addr_relay::WireAddr {
            addr: v4(45, 3, 0, 1, 18444),
            services: 1,
            time: 1_700_000_000,
        }])
        .unwrap();
        actions.clear();
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: super::PeerId::new(1),
                format: super::AddrFormat::V2,
                payload: &valid_v2,
                now_secs: 201,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.peer(super::PeerId::new(1)).unwrap().addr_accepted(), 3);
        assert!(mgr.addrman().get(v4(45, 3, 0, 1, 18444)).is_some());

        actions.clear();
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: super::PeerId::new(2),
                format: super::AddrFormat::V1,
                payload: &valid_v1,
                now_secs: 201,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.peer(super::PeerId::new(2)).unwrap().addr_accepted(), 0);

        actions.clear();
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: super::PeerId::new(999),
                format: super::AddrFormat::V1,
                payload: &valid_v1,
                now_secs: 201,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let oversized_addrs: Vec<_> = (0_u16..1_001)
            .map(|i| {
                v4(
                    91,
                    7,
                    u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                    18444,
                )
            })
            .collect();
        let oversized_payload = addr_v1_payload(&oversized_addrs);
        actions.clear();
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: super::PeerId::new(1),
                format: super::AddrFormat::V1,
                payload: &oversized_payload,
                now_secs: 202,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
                reason: super::DisconnectReason::InvalidAddr(
                    crate::addr_relay::AddrError::TooMany(1_001)
                ),
            }]
        );
        assert!(mgr.discouraged().contains(full_addr.addr()));
        assert!(mgr.peer(super::PeerId::new(1)).is_none());

        actions.clear();
        mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: super::PeerId::new(2),
                violation: crate::misbehavior::Violation::InvalidHeader,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(2),
                reason: super::DisconnectReason::Misbehavior(
                    crate::misbehavior::Violation::InvalidHeader,
                ),
            }]
        );
        assert!(mgr.discouraged().contains(br_addr.addr()));

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(20),
                addr: br_addr,
                role: super::PeerRole::BlockRelayOnly,
                now_secs: 203,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(20),
                reason: super::DisconnectReason::Discouraged,
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: super::PeerId::new(3),
                violation: crate::misbehavior::Violation::InvalidHeader,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(3),
                reason: super::DisconnectReason::Misbehavior(
                    crate::misbehavior::Violation::InvalidHeader,
                ),
            }]
        );
        assert!(!mgr.discouraged().contains(manual_addr.addr()));

        let mutated_auto = v4(23, 4, 0, 1, 18444);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(4),
                addr: mutated_auto,
                role: super::PeerRole::OutboundFull,
                now_secs: 204,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: super::PeerId::new(4),
                violation: crate::misbehavior::Violation::MutatedBlock,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(4),
                reason: super::DisconnectReason::Misbehavior(
                    crate::misbehavior::Violation::MutatedBlock,
                ),
            }]
        );
        assert!(!mgr.discouraged().contains(mutated_auto.addr()));

        actions.clear();
        mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: super::PeerId::new(999),
                violation: crate::misbehavior::Violation::InvalidBlock,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let picked = mgr.select_feeler_addr(205, &mut rng);
        assert!(picked.is_some());
        assert_eq!(mgr.addrman().tried_len(), 0);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(30),
                addr: feeler_addr,
                role: super::PeerRole::Feeler,
                now_secs: 206,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(30),
                reason: super::DisconnectReason::FeelerComplete,
            }]
        );
        assert!(mgr.peer(super::PeerId::new(30)).is_none());
        assert_eq!(
            mgr.addrman().get(feeler_addr).unwrap().table,
            crate::addrman::Table::Tried
        );

        assert!(mgr.add_addr(
            super::NewAddr {
                addr: br_addr,
                services: 1,
                last_seen_secs: 200,
                source: br_addr.addr(),
                time_penalty_secs: 0,
            },
            200,
            &mut rng,
        ));
        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(31),
                addr: br_addr,
                role: super::PeerRole::Feeler,
                now_secs: 207,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(31),
                reason: super::DisconnectReason::FeelerComplete,
            }]
        );
        assert_ne!(
            mgr.addrman().get(br_addr).unwrap().table,
            crate::addrman::Table::Tried
        );

        mgr.handle(
            super::PeerEvent::DialFailed {
                addr: v4(45, 1, 0, 1, 18444),
                role: super::PeerRole::Feeler,
                now_secs: 208,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            mgr.addrman().get(v4(45, 1, 0, 1, 18444)).unwrap().attempts,
            1
        );

        let only_manual = v4(23, 50, 0, 1, 18444);
        let mut manual_only_am = make_addrman(
            crate::chainparams::Network::Regtest,
            crate::netgroup::NetGroupManager::disabled(),
        );
        seed_addrs(&mut manual_only_am, &[only_manual], 100, &mut rng);
        let feeler_mgr = super::PeerManager::new(
            super::PeerManagerConfig::new(
                super::PeerPolicy::automatic_with_manual(vec![only_manual]),
                30,
            )
            .unwrap(),
            manual_only_am,
        );
        assert_eq!(feeler_mgr.select_feeler_addr(101, &mut rng), None);

        let single_addr = v4(23, 51, 0, 1, 18444);
        let mut single_am = make_addrman(
            crate::chainparams::Network::Regtest,
            crate::netgroup::NetGroupManager::disabled(),
        );
        seed_addrs(&mut single_am, &[single_addr], 100, &mut rng);
        let mut single_mgr =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), single_am);
        assert_eq!(
            single_mgr.select_feeler_addr(101, &mut rng),
            Some(single_addr)
        );
        actions.clear();
        single_mgr.handle(
            super::PeerEvent::Tick { now_secs: 101 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(single_mgr.select_feeler_addr(102, &mut rng), None);

        actions.clear();
        single_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: single_addr,
                role: super::PeerRole::OutboundFull,
                now_secs: 102,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!single_mgr.add_addr(
            super::NewAddr {
                addr: single_addr,
                services: 1,
                last_seen_secs: 102,
                source: single_addr.addr(),
                time_penalty_secs: 0,
            },
            102,
            &mut rng,
        ));
        assert_eq!(single_mgr.select_feeler_addr(103, &mut rng), None);

        let disc_addr = v4(23, 52, 0, 1, 18444);
        let mut disc_am = make_addrman(
            crate::chainparams::Network::Regtest,
            crate::netgroup::NetGroupManager::disabled(),
        );
        seed_addrs(&mut disc_am, &[disc_addr], 100, &mut rng);
        let mut disc_mgr =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), disc_am);
        actions.clear();
        disc_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: disc_addr,
                role: super::PeerRole::OutboundFull,
                now_secs: 101,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        disc_mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: super::PeerId::new(1),
                violation: crate::misbehavior::Violation::InvalidHeader,
            },
            &mut rng,
            &mut actions,
        );
        let disc_addr_2 = v4(23, 52, 0, 1, 18445);
        assert!(disc_mgr.add_addr(
            super::NewAddr {
                addr: disc_addr_2,
                services: 1,
                last_seen_secs: 102,
                source: disc_addr_2.addr(),
                time_penalty_secs: 0,
            },
            102,
            &mut rng,
        ));
        assert_eq!(disc_mgr.select_feeler_addr(103, &mut rng), None);

        let connected_new_addr = v4(23, 53, 0, 1, 18444);
        let conn_new_am = make_addrman(
            crate::chainparams::Network::Regtest,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let mut conn_new_mgr =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), conn_new_am);
        actions.clear();
        conn_new_mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: connected_new_addr,
                role: super::PeerRole::OutboundFull,
                now_secs: 101,
            },
            &mut rng,
            &mut actions,
        );
        assert!(conn_new_mgr.add_addr(
            super::NewAddr {
                addr: connected_new_addr,
                services: 1,
                last_seen_secs: 102,
                source: connected_new_addr.addr(),
                time_penalty_secs: 0,
            },
            102,
            &mut rng,
        ));
        assert_eq!(conn_new_mgr.select_feeler_addr(103, &mut rng), None);
    }

    #[test]
    fn named_manual_slots_pause_resume_and_daemon_helpers_enforce_bounds() {
        let mut rng = TestRng::new(91);
        let static_addr = v4(23, 1, 0, 1, 8333);
        let named_addr = v4(23, 2, 0, 2, 8333);
        let extra_addr = v4(23, 3, 0, 3, 8333);

        assert_eq!(
            super::PeerManagerConfig::new_with_named_manual(
                super::PeerPolicy::automatic_with_manual(vec![static_addr]),
                super::MANUAL_PEERS_MAX,
                10,
            ),
            Err(super::ConfigError::TooManyManualPeers {
                count: super::MANUAL_PEERS_MAX + 1,
                limit: super::MANUAL_PEERS_MAX,
            })
        );
        assert_eq!(
            super::PeerManagerConfig::new_with_named_manual(
                super::PeerPolicy::connect_only(Vec::<crate::net::NetSocketAddr>::new()),
                0,
                10,
            ),
            Err(super::ConfigError::EmptyConnectPeers)
        );
        assert_eq!(
            super::PeerManagerConfig::new_with_named_manual(
                super::PeerPolicy::connect_only(vec![static_addr]),
                super::MANUAL_PEERS_MAX,
                10,
            ),
            Err(super::ConfigError::TooManyManualPeers {
                count: super::MANUAL_PEERS_MAX + 1,
                limit: super::MANUAL_PEERS_MAX,
            })
        );

        let connect_named_cfg = super::PeerManagerConfig::new_with_named_manual(
            super::PeerPolicy::connect_only(Vec::<crate::net::NetSocketAddr>::new()),
            1,
            10,
        )
        .unwrap();
        let mut connect_mgr = super::PeerManager::new(
            connect_named_cfg,
            make_addrman(
                crate::chainparams::Network::Regtest,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        assert!(connect_mgr.is_connect_only());
        assert_eq!(connect_mgr.named_manual_slots(), 1);
        let mut actions = Vec::new();
        connect_mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(1),
                addr: v4(0, 0, 0, 0, 8333).into(),
                now_secs: 100,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
                reason: super::DisconnectReason::InvalidAddress,
            }]
        );
        actions.clear();
        connect_mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(1),
                addr: named_addr.into(),
                now_secs: 100,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!connect_mgr.peer_relays_addrs(super::PeerId::new(1)));
        assert_eq!(
            crate::rpc::ConnectionType::from(connect_mgr.peer(super::PeerId::new(1)).unwrap()),
            crate::rpc::ConnectionType::Manual
        );
        assert_eq!(connect_mgr.slot_counts().manual, 1);
        actions.clear();
        connect_mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(2),
                addr: extra_addr.into(),
                now_secs: 100,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(2),
                reason: super::DisconnectReason::SlotsFull,
            }]
        );

        let auto_cfg = super::PeerManagerConfig::new_with_named_manual(
            super::PeerPolicy::automatic_with_manual(vec![static_addr]),
            1,
            10,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(
            auto_cfg,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        assert_eq!(mgr.named_manual_slots(), 1);
        mgr.pause_manual_dial(static_addr);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 100 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        mgr.resume_manual_dial(static_addr);
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 101 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: static_addr,
                role: super::PeerRole::Manual,
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(10),
                addr: static_addr.into(),
                now_secs: 102,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(10),
                reason: super::DisconnectReason::DuplicateAddress,
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(11),
                addr: named_addr.into(),
                now_secs: 102,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::SendGetAddr {
                peer: super::PeerId::new(11),
            }]
        );
        assert!(mgr.peer_relays_addrs(super::PeerId::new(11)));
        assert_eq!(
            mgr.peer(super::PeerId::new(11))
                .unwrap()
                .addr_rate_limited(),
            0
        );

        let no_named_mgr_cfg = super::PeerManagerConfig::default_automatic();
        let mut no_named_mgr = super::PeerManager::new(
            no_named_mgr_cfg,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        actions.clear();
        no_named_mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(1),
                addr: named_addr.into(),
                now_secs: 100,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
                reason: super::DisconnectReason::UnconfiguredManual,
            }]
        );

        mgr.record_peer_good(named_addr, 9, 200, &mut rng);
        assert_eq!(mgr.addrman().get(named_addr).unwrap().services, 9);
        assert_eq!(
            mgr.addrman().get(named_addr).unwrap().table,
            crate::addrman::Table::Tried
        );
        mgr.record_peer_good(named_addr, 17, 201, &mut rng);
        assert_eq!(mgr.addrman().get(named_addr).unwrap().services, 17);
        let save_dir =
            std::env::temp_dir().join(format!("elo-pm-save-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&save_dir);
        std::fs::create_dir_all(&save_dir).unwrap();
        let snapshot = mgr.addrman().snapshot_if_dirty().unwrap();
        let saved = snapshot.write(&save_dir).unwrap();
        mgr.mark_addrman_saved(saved);
        assert!(mgr.addrman().snapshot_if_dirty().is_none());
        let later = 201 + 3_600;
        mgr.record_peer_connected(named_addr, later);
        assert_eq!(mgr.addrman().get(named_addr).unwrap().last_seen, later);
        assert!(mgr.addrman().snapshot_if_dirty().is_some());
        let _ = std::fs::remove_dir_all(&save_dir);

        let bad_auto = v4(44, 1, 0, 1, 8333);
        let bad_manual = v4(44, 2, 0, 1, 8333);
        mgr.record_dial_misbehavior(
            bad_manual,
            super::PeerRole::Manual,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(!mgr.discouraged().contains(bad_manual.addr()));
        mgr.record_dial_misbehavior(
            bad_auto,
            super::PeerRole::OutboundFull,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(mgr.discouraged().contains(bad_auto.addr()));
        let bad_feeler = v4(44, 3, 0, 1, 8333);
        mgr.record_dial_misbehavior(
            bad_feeler,
            super::PeerRole::Feeler,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(!mgr.is_feeler_candidate_eligible(bad_feeler));

        let mut flood = Vec::new();
        for i in 1_u16..=1_000 {
            let a = u8::try_from((i >> 8) + 20).unwrap();
            let b = u8::try_from(i & 0xff).unwrap();
            flood.push(v4(a, b, 1, 1, 8333));
        }
        let payload = addr_v1_payload(&flood);
        actions.clear();
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: super::PeerId::new(11),
                format: super::AddrFormat::V1,
                payload: &payload,
                now_secs: 300,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: super::PeerId::new(11),
                format: super::AddrFormat::V1,
                payload: &payload,
                now_secs: 300,
            },
            &mut rng,
            &mut actions,
        );
        let info = mgr.peer(super::PeerId::new(11)).unwrap();
        assert_eq!(info.addr_accepted(), 1_001);
        assert_eq!(info.addr_rate_limited(), 999);
    }

    #[test]
    fn automatic_selection_and_anchors_skip_connected_named_manual_and_count_auto_pending() {
        let mut rng = TestRng::new(107);
        let static_addr = v4(23, 50, 0, 1, 8333);
        let named_addr = v4(23, 51, 0, 2, 8333);
        let auto_addr = v4(23, 52, 0, 3, 8333);

        let cfg = super::PeerManagerConfig::new_with_named_manual(
            super::PeerPolicy::Automatic {
                full_slots: 1,
                block_relay_slots: 1,
                manual_peers: vec![static_addr],
                anchors: vec![named_addr],
            },
            1,
            10,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(
            cfg,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );

        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(1),
                addr: named_addr.into(),
                now_secs: 100,
            },
            &mut rng,
            &mut actions,
        );
        mgr.record_peer_good(named_addr, 9, 100, &mut rng);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 101 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: static_addr,
                role: super::PeerRole::Manual,
            }]
        );
        assert_eq!(mgr.pending_dial_count(), 1);
        assert_eq!(mgr.pending_automatic_dial_count(), 0);

        mgr.record_peer_good(auto_addr, 9, 102, &mut rng);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 102 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: auto_addr,
                role: super::PeerRole::OutboundFull,
            }]
        );
        assert_eq!(mgr.pending_dial_count(), 2);
        assert_eq!(mgr.pending_automatic_dial_count(), 1);
    }

    #[test]
    fn proxy_config_filters_automatic_and_feeler_selection_by_network() {
        let mut rng = TestRng::new(777);
        let now = 1_700_000_000_u64;
        let tor_addr =
            crate::net::NetSocketAddr::tor_v3([0x22_u8; crate::net::TORV3_PUBKEY_LEN], 8333);
        let clear_addr = v4(45, 7, 0, 1, 8333);

        let mut am_no_proxy = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        assert!(am_no_proxy.add(tor_addr, 1, now, tor_addr.addr(), 0, now, &mut rng));
        let mut mgr_no_proxy =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), am_no_proxy);
        let mut actions = Vec::new();
        mgr_no_proxy.handle(
            super::PeerEvent::Tick { now_secs: now },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr_no_proxy.select_feeler_addr(now, &mut rng), None);

        let mut am_onion = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        for octet in 1_u8..=100 {
            let clear = v4(46, octet, 0, 1, 8333);
            assert!(am_onion.add(clear, 1, now, clear.addr(), 0, now, &mut rng));
        }
        assert!(am_onion.add(clear_addr, 1, now, clear_addr.addr(), 0, now, &mut rng));
        assert!(am_onion.add(tor_addr, 1, now, tor_addr.addr(), 0, now, &mut rng));
        let onion_proxy = crate::net::ProxyConfig {
            proxy: None,
            onion: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050))),
            onlynet: crate::net::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        };
        let cfg_onion = super::PeerManagerConfig::default_automatic().with_proxy(onion_proxy);
        let mut mgr_onion = super::PeerManager::new(cfg_onion, am_onion);
        assert_eq!(mgr_onion.reachable_addr_count(), 1);
        assert_eq!(mgr_onion.select_feeler_addr(now, &mut rng), Some(tor_addr));
        actions.clear();
        mgr_onion.handle(
            super::PeerEvent::Tick { now_secs: now },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: tor_addr,
                role: super::PeerRole::OutboundFull,
            }]
        );

        let port = std::num::NonZeroU16::new(8333).unwrap();
        let domain_a =
            crate::net::RemoteAddr::domain(&crate::net::Name::new("a.example.com").unwrap(), port);
        let domain_a_upper = crate::net::RemoteAddr::Domain {
            host: String::from("A.EXAMPLE.COM."),
            port,
        };
        let domain_b =
            crate::net::RemoteAddr::domain(&crate::net::Name::new("b.example.com").unwrap(), port);
        let empty_domain = crate::net::RemoteAddr::Domain {
            host: String::new(),
            port,
        };
        let cfg_domains = super::PeerManagerConfig::new_with_named_manual(
            super::PeerPolicy::connect_only(Vec::<crate::net::NetSocketAddr>::new()),
            2,
            10,
        )
        .unwrap();
        let mut mgr_domains = super::PeerManager::new(
            cfg_domains,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        actions.clear();
        mgr_domains.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(1),
                addr: empty_domain,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
                reason: super::DisconnectReason::InvalidAddress,
            }]
        );
        actions.clear();
        mgr_domains.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(1),
                addr: domain_a.clone(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        mgr_domains.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(2),
                addr: domain_b.clone(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr_domains.slot_counts().manual, 2);
        assert_eq!(
            mgr_domains.peer(super::PeerId::new(1)).unwrap().addr(),
            &domain_a
        );
        assert_eq!(
            mgr_domains.peer(super::PeerId::new(2)).unwrap().addr(),
            &domain_b
        );
        mgr_domains.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: super::PeerId::new(3),
                addr: domain_a_upper,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(3),
                reason: super::DisconnectReason::DuplicateAddress,
            }]
        );
    }

    #[test]
    fn stale_tip_opens_one_extra_outbound_peer_and_evicts_least_recent_block_peer() {
        let mut rng = TestRng::new(1981);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let addrs: Vec<crate::net::NetSocketAddr> =
            (1_u8..=14).map(|i| v4(44, i, 0, 1, 8333)).collect();
        seed_addrs(&mut addrman, &addrs, 10_000, &mut rng);

        let mut mgr =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), addrman);
        let mut actions = Vec::new();
        for (i, &addr) in addrs.iter().enumerate().take(super::OUTBOUND_FULL_MAX) {
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new((i + 1) as u64),
                    addr,
                    role: super::PeerRole::OutboundFull,
                    now_secs: 10_000,
                },
                &mut rng,
                &mut actions,
            );
        }
        for i in 0..super::BLOCK_RELAY_ONLY_MAX {
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new((super::OUTBOUND_FULL_MAX + i + 1) as u64),
                    addr: addrs[super::OUTBOUND_FULL_MAX + i],
                    role: super::PeerRole::BlockRelayOnly,
                    now_secs: 10_000,
                },
                &mut rng,
                &mut actions,
            );
        }
        assert_eq!(mgr.slot_counts().full_outbound, 8);
        assert_eq!(mgr.slot_counts().block_relay_only, 2);
        assert!(!mgr.is_trying_extra_outbound());
        assert!(!mgr.needs_automatic_peer());

        let t0 = 10_000_u64;
        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t0 - 5_000,
                blocks_in_flight: 0,
                now_secs: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!mgr.is_trying_extra_outbound());

        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t0 - 5_000,
                blocks_in_flight: 0,
                now_secs: t0 + super::STALE_CHECK_INTERVAL_SECS - 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!mgr.is_trying_extra_outbound());

        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t0 - 5_000,
                blocks_in_flight: 1,
                now_secs: t0 + super::STALE_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!mgr.is_trying_extra_outbound());

        let t_second_check = t0 + 2 * super::STALE_CHECK_INTERVAL_SECS;
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_second_check - (super::STALE_TIP_AGE_SECS - 1),
                blocks_in_flight: 0,
                now_secs: t_second_check,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!mgr.is_trying_extra_outbound());

        let t_third_check = t0 + super::STALE_TIP_AGE_SECS;
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t0 - 5_000,
                blocks_in_flight: 0,
                now_secs: t_third_check - 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!mgr.is_trying_extra_outbound());

        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_third_check + 3_600,
                blocks_in_flight: 0,
                now_secs: t_third_check,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_trying_extra_outbound());
        assert!(mgr.needs_automatic_peer());
        assert_eq!(actions.len(), 1);
        let extra_addr = match actions[0] {
            super::PeerAction::Dial {
                addr,
                role: super::PeerRole::OutboundFull,
            } => addr,
            other => panic!("expected extra full outbound dial, got {other:?}"),
        };
        assert_eq!(mgr.pending_automatic_dial_count(), 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: t_third_check + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let t_connect = t_third_check + 10;
        let extra_peer = super::PeerId::new(11);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: extra_peer,
                addr: extra_addr,
                role: super::PeerRole::OutboundFull,
                now_secs: t_connect,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.slot_counts().full_outbound, 9);
        assert_eq!(mgr.distinct_automatic_groups(), 11);
        assert!(!mgr.is_trying_extra_outbound());
        assert!(!mgr.needs_automatic_peer());
        assert_eq!(mgr.peer(extra_peer).unwrap().last_block_at_secs(), None);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(12),
                addr: v4(99, 1, 0, 1, 8333),
                role: super::PeerRole::OutboundFull,
                now_secs: t_connect + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(12),
                reason: super::DisconnectReason::SlotsFull,
            }]
        );

        let block_times = [
            (1_u64, t0 + 200),
            (2_u64, t0 + 180),
            (3_u64, t0 + 120),
            (4_u64, t0 + 210),
            (5_u64, t0 + 190),
            (6_u64, t0 + 220),
            (7_u64, t0 + 170),
            (8_u64, t0 + 230),
        ];
        for (id, ts) in block_times {
            actions.clear();
            mgr.handle(
                super::PeerEvent::NewBlock {
                    peer: super::PeerId::new(id),
                    now_secs: ts,
                },
                &mut rng,
                &mut actions,
            );
            assert!(actions.is_empty());
            assert_eq!(
                mgr.peer(super::PeerId::new(id))
                    .unwrap()
                    .last_block_at_secs(),
                Some(ts)
            );
        }
        mgr.handle(
            super::PeerEvent::NewBlock {
                peer: super::PeerId::new(1),
                now_secs: t0 + 10,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            mgr.peer(super::PeerId::new(1))
                .unwrap()
                .last_block_at_secs(),
            Some(t0 + 200)
        );

        mgr.handle(
            super::PeerEvent::NewBlock {
                peer: extra_peer,
                now_secs: t_connect + 5,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            mgr.peer(extra_peer).unwrap().last_block_at_secs(),
            Some(t_connect + 5)
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_connect + 5,
                blocks_in_flight: 0,
                now_secs: t_connect + super::EXTRA_PEER_CHECK_INTERVAL_SECS - 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.slot_counts().full_outbound, 9);

        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: t_connect + super::EXTRA_PEER_CHECK_INTERVAL_SECS - 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_connect + 5,
                blocks_in_flight: 0,
                now_secs: t_connect + super::EXTRA_PEER_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(3),
                reason: super::DisconnectReason::ExtraOutboundEvicted,
            }]
        );
        assert_eq!(mgr.slot_counts().full_outbound, 8);
        assert_eq!(mgr.slot_counts().block_relay_only, 2);
        assert!(mgr.peer(super::PeerId::new(3)).is_none());
        assert!(mgr.peer(extra_peer).is_some());

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: t_connect + super::EXTRA_PEER_CHECK_INTERVAL_SECS + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn stale_tip_eviction_tie_breaking_cancellation_and_policy_boundaries() {
        let mut rng = TestRng::new(1982);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let addrs: Vec<crate::net::NetSocketAddr> =
            (1_u8..=8).map(|i| v4(55, i, 0, 1, 8333)).collect();
        let manual_addr = v4(66, 1, 0, 1, 8333);
        seed_addrs(&mut addrman, &addrs, 20_000, &mut rng);

        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 1,
                manual_peers: vec![manual_addr],
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);
        let mut actions = Vec::new();

        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: addrs[0],
                role: super::PeerRole::OutboundFull,
                now_secs: 20_000,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(90),
                addr: manual_addr,
                role: super::PeerRole::Manual,
                now_secs: 20_000,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(91),
                addr: addrs[5],
                role: super::PeerRole::BlockRelayOnly,
                now_secs: 20_000,
            },
            &mut rng,
            &mut actions,
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 10_000,
                blocks_in_flight: 0,
                now_secs: 20_000,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 10_000,
                blocks_in_flight: 0,
                now_secs: 20_000 + super::STALE_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!mgr.is_trying_extra_outbound());

        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(2),
                addr: addrs[1],
                role: super::PeerRole::OutboundFull,
                now_secs: 20_100,
            },
            &mut rng,
            &mut actions,
        );

        let t_check = 20_000 + 2 * super::STALE_CHECK_INTERVAL_SECS;
        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_check - super::STALE_TIP_AGE_SECS,
                blocks_in_flight: 0,
                now_secs: t_check,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_trying_extra_outbound());
        assert_eq!(actions.len(), 1);
        assert_eq!(mgr.pending_automatic_dial_count(), 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::NewBlock {
                peer: super::PeerId::new(1),
                now_secs: t_check + 10,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!mgr.is_trying_extra_outbound());
        assert_eq!(mgr.pending_automatic_dial_count(), 0);

        let t_after_reset = t_check + 10 + super::STALE_CHECK_INTERVAL_SECS;
        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_after_reset - super::STALE_TIP_AGE_SECS,
                blocks_in_flight: 0,
                now_secs: t_after_reset - 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!mgr.is_trying_extra_outbound());

        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_after_reset - super::STALE_TIP_AGE_SECS,
                blocks_in_flight: 0,
                now_secs: t_after_reset,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_trying_extra_outbound());
        assert_eq!(actions.len(), 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_after_reset,
                blocks_in_flight: 1,
                now_secs: t_after_reset + super::STALE_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!mgr.is_trying_extra_outbound());
        assert_eq!(mgr.pending_automatic_dial_count(), 0);

        let t_extra = t_after_reset + 2 * super::STALE_CHECK_INTERVAL_SECS;
        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_extra - super::STALE_TIP_AGE_SECS,
                blocks_in_flight: 0,
                now_secs: t_extra,
            },
            &mut rng,
            &mut actions,
        );
        let extra_addr_1 = match actions[0] {
            super::PeerAction::Dial {
                addr,
                role: super::PeerRole::OutboundFull,
            } => addr,
            other => panic!("expected extra dial, got {other:?}"),
        };
        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(3),
                addr: extra_addr_1,
                role: super::PeerRole::OutboundFull,
                now_secs: t_extra + 5,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.slot_counts().full_outbound, 3);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: t_extra + 5 + super::EXTRA_PEER_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(3),
                reason: super::DisconnectReason::ExtraOutboundEvicted,
            }]
        );
        assert_eq!(mgr.slot_counts().full_outbound, 2);
        assert!(mgr.peer(super::PeerId::new(90)).is_some());
        assert!(mgr.peer(super::PeerId::new(91)).is_some());

        let t_extra_2 = t_extra + super::STALE_CHECK_INTERVAL_SECS + 1;
        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t_extra_2 - super::STALE_TIP_AGE_SECS,
                blocks_in_flight: 0,
                now_secs: t_extra_2,
            },
            &mut rng,
            &mut actions,
        );
        let extra_addr_2 = match actions[0] {
            super::PeerAction::Dial {
                addr,
                role: super::PeerRole::OutboundFull,
            } => addr,
            other => panic!("expected second extra dial, got {other:?}"),
        };
        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(4),
                addr: extra_addr_2,
                role: super::PeerRole::OutboundFull,
                now_secs: t_extra_2 + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.slot_counts().full_outbound, 3);

        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(91),
                now_secs: t_extra_2 + 5,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.slot_counts().full_outbound, 3);
        assert_eq!(mgr.slot_counts().block_relay_only, 0);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(92),
                addr: addrs[5],
                role: super::PeerRole::BlockRelayOnly,
                now_secs: t_extra_2 + 6,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.slot_counts().block_relay_only, 1);

        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(2),
                now_secs: t_extra_2 + 10,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.slot_counts().full_outbound, 2);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: t_extra_2 + 1 + super::EXTRA_PEER_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.iter().all(|action| matches!(
            action,
            super::PeerAction::Dial {
                role: super::PeerRole::Feeler,
                ..
            }
        )));
        assert_eq!(mgr.slot_counts().full_outbound, 2);

        let connect_only = super::PeerManager::new(
            super::PeerManagerConfig::new(
                super::PeerPolicy::connect_only(vec![manual_addr]),
                super::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap(),
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        assert!(!connect_only.needs_automatic_peer());
        let mut connect_only = connect_only;
        actions.clear();
        connect_only.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 0,
                blocks_in_flight: 0,
                now_secs: 50_000,
            },
            &mut rng,
            &mut actions,
        );
        connect_only.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 0,
                blocks_in_flight: 0,
                now_secs: 50_000 + super::STALE_TIP_AGE_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!connect_only.is_trying_extra_outbound());

        let mut zero_full = super::PeerManager::new(
            super::PeerManagerConfig::new(
                super::PeerPolicy::Automatic {
                    full_slots: 0,
                    block_relay_slots: 1,
                    manual_peers: Vec::new(),
                    anchors: Vec::new(),
                },
                super::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap(),
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        assert!(zero_full.needs_automatic_peer());
        actions.clear();
        zero_full.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 0,
                blocks_in_flight: 0,
                now_secs: 60_000,
            },
            &mut rng,
            &mut actions,
        );
        zero_full.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 0,
                blocks_in_flight: 0,
                now_secs: 60_000 + super::STALE_TIP_AGE_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(zero_full.is_stale_tip());
        assert!(!zero_full.is_trying_extra_outbound());
    }

    #[test]
    fn stale_tip_eviction_breaks_same_timestamp_ties_by_highest_peer_id() {
        let mut rng = TestRng::new(1983);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let addrs: Vec<crate::net::NetSocketAddr> =
            (1_u8..=4).map(|i| v4(77, i, 0, 1, 8333)).collect();
        seed_addrs(&mut addrman, &addrs, 30_000, &mut rng);
        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);
        let mut actions = Vec::new();

        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(10),
                addr: addrs[0],
                role: super::PeerRole::OutboundFull,
                now_secs: 30_000,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(20),
                addr: addrs[1],
                role: super::PeerRole::OutboundFull,
                now_secs: 30_000,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 10_000,
                blocks_in_flight: 0,
                now_secs: 30_000,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 10_000,
                blocks_in_flight: 0,
                now_secs: 30_000 + super::STALE_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        let extra_addr = match actions[0] {
            super::PeerAction::Dial {
                addr,
                role: super::PeerRole::OutboundFull,
            } => addr,
            other => panic!("expected extra dial, got {other:?}"),
        };
        let t_connect = 30_000 + super::STALE_CHECK_INTERVAL_SECS;
        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(30),
                addr: extra_addr,
                role: super::PeerRole::OutboundFull,
                now_secs: t_connect,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::NewBlock {
                peer: super::PeerId::new(30),
                now_secs: t_connect + 1,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: t_connect + super::EXTRA_PEER_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(20),
                reason: super::DisconnectReason::ExtraOutboundEvicted,
            }]
        );
        assert!(mgr.peer(super::PeerId::new(10)).is_some());
        assert!(mgr.peer(super::PeerId::new(20)).is_none());
        assert!(mgr.peer(super::PeerId::new(30)).is_some());
    }

    #[test]
    fn stale_tip_disconnect_while_trying_resets_extra_state_without_extra_dial() {
        let mut rng = TestRng::new(1984);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let addrs: Vec<crate::net::NetSocketAddr> =
            (1_u8..=6).map(|i| v4(88, i, 0, 1, 8333)).collect();
        seed_addrs(&mut addrman, &addrs, 40_000, &mut rng);
        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 1,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);
        let mut actions = Vec::new();

        for (i, &addr) in addrs.iter().enumerate().take(2) {
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new((i + 1) as u64),
                    addr,
                    role: super::PeerRole::OutboundFull,
                    now_secs: 40_000,
                },
                &mut rng,
                &mut actions,
            );
        }
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(10),
                addr: addrs[2],
                role: super::PeerRole::BlockRelayOnly,
                now_secs: 40_000,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 10_000,
                blocks_in_flight: 0,
                now_secs: 40_000,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 10_000,
                blocks_in_flight: 0,
                now_secs: 40_000 + super::STALE_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_trying_extra_outbound());
        assert_eq!(mgr.pending_automatic_dial_count(), 1);
        assert_eq!(actions.len(), 1);

        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(10),
                now_secs: 40_000 + super::STALE_CHECK_INTERVAL_SECS + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_trying_extra_outbound());
        assert_eq!(mgr.slot_counts().full_outbound, 2);
        assert_eq!(mgr.pending_automatic_dial_count(), 1);

        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(1),
                now_secs: 40_000 + super::STALE_CHECK_INTERVAL_SECS + 2,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!mgr.is_trying_extra_outbound());
        assert_eq!(mgr.slot_counts().full_outbound, 1);
        assert_eq!(mgr.pending_automatic_dial_count(), 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: 40_000 + super::STALE_CHECK_INTERVAL_SECS + 3,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            actions[0],
            super::PeerAction::Dial {
                role: super::PeerRole::BlockRelayOnly,
                ..
            }
        ));
        assert_eq!(mgr.pending_automatic_dial_count(), 2);
    }

    #[test]
    fn stale_tip_backward_clock_jump_clamps_check_and_eviction_deadlines() {
        let mut rng = TestRng::new(1985);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let addrs: Vec<crate::net::NetSocketAddr> =
            (1_u8..=6).map(|i| v4(89, i, 0, 1, 8333)).collect();
        seed_addrs(&mut addrman, &addrs, 50_000, &mut rng);
        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 2,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(cfg, addrman);
        let mut actions = Vec::new();

        for (i, &addr) in addrs.iter().enumerate().take(2) {
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new((i + 1) as u64),
                    addr,
                    role: super::PeerRole::OutboundFull,
                    now_secs: 50_000,
                },
                &mut rng,
                &mut actions,
            );
        }

        mgr.handle(
            super::PeerEvent::NewBlock {
                peer: super::PeerId::new(1),
                now_secs: 50_000,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::NewBlock {
                peer: super::PeerId::new(1),
                now_secs: 49_000,
            },
            &mut rng,
            &mut actions,
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 10_000,
                blocks_in_flight: 0,
                now_secs: 20_000,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(!mgr.is_trying_extra_outbound());

        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 10_000,
                blocks_in_flight: 0,
                now_secs: 20_000 + super::STALE_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_trying_extra_outbound());
        let extra_addr = match actions[0] {
            super::PeerAction::Dial {
                addr,
                role: super::PeerRole::OutboundFull,
            } => addr,
            other => panic!("expected extra dial, got {other:?}"),
        };

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(3),
                addr: extra_addr,
                role: super::PeerRole::OutboundFull,
                now_secs: 60_000,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.slot_counts().full_outbound, 3);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 30_000 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.slot_counts().full_outbound, 3);

        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: 30_000 + super::EXTRA_PEER_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(3),
                reason: super::DisconnectReason::ExtraOutboundEvicted,
            }]
        );
        assert_eq!(mgr.slot_counts().full_outbound, 2);
    }

    #[test]
    fn distinct_automatic_asns_and_disconnect_reason_display() {
        let mapper = crate::netgroup::NetGroupManager::embedded().unwrap();
        let addrman =
            crate::addrman::AddrMan::new([7u8; 32], crate::chainparams::Network::Mainnet, mapper);
        let manual_addr: std::net::SocketAddr = "9.9.9.9:8333".parse().unwrap();
        let policy = super::PeerPolicy::Automatic {
            full_slots: 4,
            block_relay_slots: 2,
            manual_peers: vec![manual_addr.into()],
            anchors: Vec::new(),
        };
        let config = super::PeerManagerConfig::new(policy, 65).unwrap();
        let mut mgr = super::PeerManager::new(config, addrman);
        let mut rng = TestRng::new(77);
        let mut actions = Vec::new();

        for (id, addr, role) in [
            (1, "1.1.1.1:8333", super::PeerRole::OutboundFull),
            (2, "8.8.8.8:8333", super::PeerRole::BlockRelayOnly),
            (3, "9.9.9.9:8333", super::PeerRole::Manual),
        ] {
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new(id),
                    addr: addr.parse().unwrap(),
                    role,
                    now_secs: 1_000,
                },
                &mut rng,
                &mut actions,
            );
        }
        assert_eq!(mgr.distinct_automatic_groups(), 2);
        assert_eq!(mgr.distinct_automatic_asns(), 2);

        let all_reasons = [
            super::DisconnectReason::InvalidAddress,
            super::DisconnectReason::DuplicateAddress,
            super::DisconnectReason::SlotsFull,
            super::DisconnectReason::DuplicateGroup,
            super::DisconnectReason::Discouraged,
            super::DisconnectReason::UnconfiguredManual,
            super::DisconnectReason::ReservedForManual,
            super::DisconnectReason::ConnectOnlyMode,
            super::DisconnectReason::FeelerComplete,
            super::DisconnectReason::ExtraOutboundEvicted,
            super::DisconnectReason::UploadTarget,
            super::DisconnectReason::InvalidAddr(crate::addr_relay::AddrError::TooMany(1001)),
            super::DisconnectReason::Misbehavior(crate::misbehavior::Violation::InvalidHeader),
        ];
        let mut texts = std::collections::BTreeSet::new();
        for reason in all_reasons {
            let text = reason.to_string();
            assert!(!text.is_empty());
            assert_ne!(text, "the peer closed the connection");
            assert!(texts.insert(text));
        }
        assert_eq!(texts.len(), 13);
    }

    #[test]
    fn stale_tip_flag_activates_clears_and_tracks_connect_only_without_extra_dials() {
        let mut rng = TestRng::new(2026);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let addrs: Vec<crate::net::NetSocketAddr> =
            (1_u8..=4).map(|i| v4(45, i, 0, 1, 8333)).collect();
        seed_addrs(&mut addrman, &addrs, 10_000, &mut rng);

        let mut mgr = super::PeerManager::new(
            super::PeerManagerConfig::new(
                super::PeerPolicy::Automatic {
                    full_slots: 2,
                    block_relay_slots: 0,
                    manual_peers: Vec::new(),
                    anchors: Vec::new(),
                },
                super::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap(),
            addrman,
        );
        let mut actions = Vec::new();
        for (i, &addr) in addrs.iter().enumerate().take(2) {
            mgr.handle(
                super::PeerEvent::Connected {
                    peer: super::PeerId::new((i + 1) as u64),
                    addr,
                    role: super::PeerRole::OutboundFull,
                    now_secs: 10_000,
                },
                &mut rng,
                &mut actions,
            );
        }
        assert!(!mgr.is_stale_tip());

        let t0 = 10_000_u64;
        actions.clear();
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t0 - super::STALE_TIP_AGE_SECS,
                blocks_in_flight: 0,
                now_secs: t0,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!mgr.is_stale_tip());

        let t1 = t0 + super::STALE_CHECK_INTERVAL_SECS;
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t1 - super::STALE_TIP_AGE_SECS,
                blocks_in_flight: 0,
                now_secs: t1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_stale_tip());

        actions.clear();
        mgr.handle(
            super::PeerEvent::NewBlock {
                peer: super::PeerId::new(1),
                now_secs: t1 + 5,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!mgr.is_stale_tip());

        let t2 = t1 + 5 + super::STALE_CHECK_INTERVAL_SECS;
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t2 - super::STALE_TIP_AGE_SECS,
                blocks_in_flight: 0,
                now_secs: t2,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_stale_tip());

        let t3 = t2 + super::STALE_CHECK_INTERVAL_SECS;
        mgr.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: t3,
                blocks_in_flight: 1,
                now_secs: t3,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!mgr.is_stale_tip());

        let manual_addr = v4(45, 99, 0, 1, 8333);
        let mut connect_only = super::PeerManager::new(
            super::PeerManagerConfig::new(
                super::PeerPolicy::connect_only(vec![manual_addr]),
                super::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap(),
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        assert!(!connect_only.is_stale_tip());
        actions.clear();
        connect_only.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 0,
                blocks_in_flight: 0,
                now_secs: 50_000,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!connect_only.is_stale_tip());
        connect_only.handle(
            super::PeerEvent::CheckStaleTip {
                tip_time_secs: 0,
                blocks_in_flight: 0,
                now_secs: 50_000 + super::STALE_CHECK_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(connect_only.is_stale_tip());
        assert!(!connect_only.is_trying_extra_outbound());
        assert!(actions.is_empty());

        connect_only.handle(
            super::PeerEvent::NewBlock {
                peer: super::PeerId::new(1),
                now_secs: 50_000 + super::STALE_CHECK_INTERVAL_SECS + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!connect_only.is_stale_tip());
    }

    #[test]
    fn onlynet_inline_filtering_skips_empty_and_ineligible_candidates() {
        let now = 50_000_000_u64;
        let mut rng = TestRng::new(909);
        let mut am = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let src = std::net::IpAddr::V4(std::net::Ipv4Addr::new(70, 1, 1, 1));
        for host in 1_u8..=32 {
            am.add(v4(44, host, 1, 1, 8333), 1, now, src, 0, now, &mut rng);
        }
        assert!(am.len() >= 16);

        let proxy_ipv6 = crate::net::ProxyConfig {
            proxy: None,
            onion: None,
            onlynet: crate::net::AllowedNetworks {
                ipv4: false,
                ipv6: true,
                onion: false,
            },
        };
        let cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::default_automatic(),
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_proxy(proxy_ipv6);
        let mut mgr = super::PeerManager::new(cfg, am);
        assert_eq!(mgr.reachable_addr_count(), 0);

        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: now },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.select_feeler_addr(now, &mut rng), None);

        let v6_addr =
            crate::net::NetSocketAddr::from(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 1),
                8333,
                0,
                0,
            )));
        assert!(mgr.add_addr(
            super::NewAddr {
                addr: v6_addr,
                services: 1,
                last_seen_secs: now,
                source: src.into(),
                time_penalty_secs: 0,
            },
            now,
            &mut rng,
        ));
        assert_eq!(mgr.reachable_addr_count(), 1);
        mgr.discouraged.discourage(v6_addr.addr());

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: now + 1 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert_eq!(mgr.select_feeler_addr(now + 1, &mut rng), None);
    }

    fn ban_target(text: &str) -> crate::ban::BanTarget {
        crate::ban::BanTarget::parse(text).unwrap()
    }

    fn ticked(
        mgr: &mut super::PeerManager<crate::netgroup::NetGroupManager>,
        rng: &mut TestRng,
        now_secs: u64,
    ) -> Vec<super::PeerAction> {
        let mut actions = Vec::new();
        mgr.handle(super::PeerEvent::Tick { now_secs }, rng, &mut actions);
        actions
    }

    #[test]
    fn a_banned_address_gets_no_dial_and_no_slot_until_the_ban_ends() {
        let mut rng = TestRng::new(21);
        let automatic = v4(1, 1, 1, 1, 8333);
        let manual = v4(1, 1, 1, 2, 8333);
        let named = v4(1, 1, 1, 3, 8333);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        seed_addrs(&mut addrman, &[automatic], 1_000, &mut rng);
        let config = super::PeerManagerConfig::new_with_named_manual(
            super::PeerPolicy::automatic_with_manual([manual]),
            1,
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(config, addrman);
        let time = crate::ban::BanTime::Lasts(std::num::NonZeroU64::new(100).unwrap());
        assert_eq!(mgr.ban(ban_target("1.1.1.0/24"), time, 1_000), Ok(()));
        assert_eq!(ticked(&mut mgr, &mut rng, 1_099), []);
        assert_eq!(mgr.select_feeler_addr(1_099, &mut rng), None);

        for (id, role, addr) in [
            (1, super::PeerRole::OutboundFull, automatic),
            (2, super::PeerRole::BlockRelayOnly, automatic),
            (3, super::PeerRole::Manual, manual),
        ] {
            let peer = super::PeerId::new(id);
            let mut actions = Vec::new();
            mgr.handle(
                super::PeerEvent::Connected {
                    peer,
                    addr,
                    role,
                    now_secs: 1_099,
                },
                &mut rng,
                &mut actions,
            );
            let reason = super::DisconnectReason::Banned;
            assert_eq!(actions, [super::PeerAction::Disconnect { peer, reason }]);
        }
        let connect_named = |mgr: &mut super::PeerManager<_>, rng: &mut TestRng, now_secs| {
            let mut actions = Vec::new();
            mgr.handle(
                super::PeerEvent::ConnectedNamedManual {
                    peer: super::PeerId::new(4),
                    addr: named.into(),
                    now_secs,
                },
                rng,
                &mut actions,
            );
            actions
        };
        let peer = super::PeerId::new(4);
        assert_eq!(
            connect_named(&mut mgr, &mut rng, 1_099),
            [super::PeerAction::Disconnect {
                peer,
                reason: super::DisconnectReason::Banned
            }]
        );
        assert_eq!(mgr.slot_counts().total(), 0);

        assert_eq!(
            connect_named(&mut mgr, &mut rng, 1_100),
            [super::PeerAction::SendGetAddr { peer }]
        );
        assert_eq!(
            ticked(&mut mgr, &mut rng, 1_100),
            [
                super::PeerAction::Dial {
                    addr: manual,
                    role: super::PeerRole::Manual
                },
                super::PeerAction::Dial {
                    addr: automatic,
                    role: super::PeerRole::OutboundFull
                },
            ]
        );
    }

    #[test]
    fn unban_and_clear_also_end_discouragement() {
        let mut rng = TestRng::new(22);
        let addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        let mut mgr =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), addrman);
        let time = crate::ban::BanTime::default();
        let discourage = |mgr: &mut super::PeerManager<_>, addr| {
            mgr.record_dial_misbehavior(
                addr,
                super::PeerRole::OutboundFull,
                crate::misbehavior::Violation::InvalidBlock,
            );
        };
        let first = v4(1, 1, 1, 1, 8333);
        let second = v4(2, 2, 2, 2, 8333);
        discourage(&mut mgr, first);
        discourage(&mut mgr, second);
        assert_eq!(mgr.ban(ban_target("1.1.1.1"), time, 1_000), Ok(()));
        assert_eq!(mgr.ban(ban_target("3.3.3.3"), time, 1_000), Ok(()));
        assert!(mgr.unban(ban_target("1.1.1.1"), 1_000));
        assert!(!mgr.unban(ban_target("1.1.1.1"), 1_000));
        assert!(!mgr.discouraged().contains(first.addr()));
        assert!(mgr.unban(ban_target("2.2.2.0/24"), 1_000));
        assert!(!mgr.discouraged().contains(second.addr()));
        assert!(!mgr.unban(ban_target("3.3.3.3"), 1_000 + 86_400));

        discourage(&mut mgr, first);
        assert_eq!(mgr.ban(ban_target("3.3.3.3"), time, 1_000), Ok(()));
        mgr.clear_bans();
        assert_eq!(mgr.discouraged().len(), 0);
        assert_eq!(mgr.bans(1_000).list(), []);
        assert_eq!(ticked(&mut mgr, &mut rng, 1_000), []);
    }

    #[test]
    fn a_manual_peer_added_at_an_automatic_peer_is_dialed_after_that_connection() {
        let mut rng = TestRng::new(23);
        let addr = v4(1, 1, 1, 1, 8333);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        seed_addrs(&mut addrman, &[addr], 1_000, &mut rng);
        let mut mgr =
            super::PeerManager::new(super::PeerManagerConfig::default_automatic(), addrman);
        let role = super::PeerRole::OutboundFull;
        let dial = |role| super::PeerAction::Dial { addr, role };
        let manual = super::PeerRole::Manual;
        assert_eq!(ticked(&mut mgr, &mut rng, 1_000), [dial(role)]);
        mgr.add_manual_peer(Some(addr));
        assert_eq!(ticked(&mut mgr, &mut rng, 1_001), []);
        mgr.remove_manual_peer(Some(addr));
        assert_eq!(mgr.pending_dial_count(), 1);
        let peer = super::PeerId::new(1);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Connected {
                peer,
                addr,
                role,
                now_secs: 1_002,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(actions, [super::PeerAction::SendGetAddr { peer }]);
        mgr.add_manual_peer(Some(addr));
        assert_eq!(ticked(&mut mgr, &mut rng, 1_003), []);
        actions.clear();
        mgr.handle(
            super::PeerEvent::Disconnected {
                peer,
                now_secs: 1_004,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(ticked(&mut mgr, &mut rng, 1_005), [dial(manual)]);
        assert_eq!(mgr.pending_dial_count(), 1);
        mgr.remove_manual_peer(Some(addr));
        assert_eq!(mgr.pending_dial_count(), 0);
        assert!(mgr.manual_peers().is_empty());

        mgr.add_manual_peer(None);
        assert_eq!(mgr.named_manual_slots(), 1);
        mgr.remove_manual_peer(None);
        assert_eq!(mgr.named_manual_slots(), 0);
    }

    #[test]
    fn eviction_keys_are_stable_for_replays_and_separate_between_managers() {
        let first = super::derive_eviction_keys(&[3; 32]);
        assert_eq!(first, super::derive_eviction_keys(&[3; 32]));
        assert_ne!(first, super::derive_eviction_keys(&[4; 32]));
        assert_ne!(first.0, first.1);
    }

    #[test]
    fn inbound_netgroup_eviction_targets_largest_subnet_and_preserves_outbound() {
        let mut rng = TestRng::new(91);
        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        let outbound_addr = v4(44, 1, 0, 1, 8333);
        seed_addrs(&mut addrman, &[outbound_addr], 1_000, &mut rng);
        let config = super::PeerManagerConfig::default_automatic()
            .with_inbound_slots(30)
            .unwrap();
        let mut mgr = super::PeerManager::new(config, addrman).with_eviction_keys((11, 22));

        let outbound_peer = super::PeerId::new(1);
        let mut actions = Vec::new();
        assert_eq!(
            ticked(&mut mgr, &mut rng, 1_000),
            [super::PeerAction::Dial {
                addr: outbound_addr,
                role: super::PeerRole::OutboundFull,
            }]
        );
        mgr.handle(
            super::PeerEvent::Connected {
                peer: outbound_peer,
                addr: outbound_addr,
                role: super::PeerRole::OutboundFull,
                now_secs: 1_001,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::SendGetAddr {
                peer: outbound_peer
            }]
        );

        let solo_inbound = super::PeerId::new(2);
        actions.clear();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: solo_inbound,
                addr: v4(88, 20, 0, 1, 40000),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: 1_002,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        for index in 0..29_u64 {
            let peer = super::PeerId::new(3 + index);
            let host = u8::try_from(index + 1).unwrap();
            let port = 40_001 + u16::try_from(index).unwrap();
            actions.clear();
            mgr.handle(
                super::PeerEvent::InboundConnected {
                    peer,
                    addr: v4(77, 10, 0, host, port),
                    addr_format: super::AddrFormat::V1,
                    relay_txs: true,
                    relevant_services: true,
                    origin: crate::net_permissions::NetPermissions::NONE.into(),
                    now_secs: 1_003 + index,
                },
                &mut rng,
                &mut actions,
            );
            assert!(actions.is_empty());
        }
        assert_eq!(mgr.slot_counts().inbound, 30);
        assert_eq!(mgr.slot_counts().full_outbound, 1);

        let newest_flood = super::PeerId::new(3 + 28);
        let newcomer = super::PeerId::new(100);
        actions.clear();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: newcomer,
                addr: v4(99, 30, 0, 1, 40050),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: 2_000,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: newest_flood,
                reason: super::DisconnectReason::InboundEvicted,
            }]
        );
        assert!(mgr.peer(outbound_peer).is_some());
        assert!(mgr.peer(solo_inbound).is_some());
        assert!(mgr.peer(newcomer).is_some());
        assert!(mgr.peer(newest_flood).is_none());
        assert_eq!(mgr.slot_counts().inbound, 30);
        assert_eq!(mgr.slot_counts().outbound(), 1);
    }

    #[test]
    fn inbound_eviction_protects_low_ping_recent_tx_and_exempt_peers() {
        let mut rng = TestRng::new(93);
        let addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        let config = super::PeerManagerConfig::default_automatic()
            .with_inbound_slots(30)
            .unwrap();
        let mut mgr = super::PeerManager::new(config, addrman).with_eviction_keys((55, 66));

        let mut actions = Vec::new();
        for index in 0..27_u64 {
            let peer = super::PeerId::new(1 + index);
            let host = u8::try_from(index + 1).unwrap();
            let port = 41_000 + u16::try_from(index).unwrap();
            actions.clear();
            mgr.handle(
                super::PeerEvent::InboundConnected {
                    peer,
                    addr: v4(77, 10, 0, host, port),
                    addr_format: super::AddrFormat::V1,
                    relay_txs: true,
                    relevant_services: true,
                    origin: crate::net_permissions::NetPermissions::NONE.into(),
                    now_secs: 1_000 + index,
                },
                &mut rng,
                &mut actions,
            );
            assert!(actions.is_empty());
        }

        let fast_ping = super::PeerId::new(50);
        let recent_tx = super::PeerId::new(51);
        let exempt = super::PeerId::new(52);
        for (peer, host, port, is_exempt, connected_at) in [
            (fast_ping, 200_u8, 41_200_u16, false, 5_000_u64),
            (recent_tx, 201, 41_201, false, 5_001),
            (exempt, 202, 41_202, true, 5_002),
        ] {
            actions.clear();
            mgr.handle(
                super::PeerEvent::InboundConnected {
                    peer,
                    addr: v4(77, 10, 0, host, port),
                    addr_format: super::AddrFormat::V2,
                    relay_txs: true,
                    relevant_services: true,
                    origin: if is_exempt {
                        crate::net_permissions::NetPermissions::NO_BAN.into()
                    } else {
                        crate::net_permissions::NetPermissions::NONE.into()
                    },
                    now_secs: connected_at,
                },
                &mut rng,
                &mut actions,
            );
            assert!(actions.is_empty());
        }

        mgr.record_ping_sample(fast_ping, 5_000);
        mgr.record_ping_sample(fast_ping, 20_000);
        assert_eq!(mgr.peers[&fast_ping].min_ping_us, Some(5_000));
        mgr.record_ping_sample(fast_ping, 2_000);
        assert_eq!(mgr.peers[&fast_ping].min_ping_us, Some(2_000));
        mgr.record_accepted_tx(recent_tx, 6_000);
        mgr.record_accepted_tx(recent_tx, 5_500);
        assert_eq!(mgr.peers[&recent_tx].last_tx_at_secs, Some(6_000));

        let newcomer = super::PeerId::new(99);
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: newcomer,
                addr: v4(88, 30, 0, 1, 41_300),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: 7_000,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: super::PeerId::new(27),
                reason: super::DisconnectReason::InboundEvicted,
            }]
        );
        assert!(mgr.peer(fast_ping).is_some());
        assert!(mgr.peer(recent_tx).is_some());
        assert!(mgr.peer(exempt).is_some());
        assert!(mgr.peer(newcomer).is_some());
    }

    #[test]
    fn inbound_rejects_discouraged_and_reserves_manual_slots_under_max_connections() {
        let mut rng = TestRng::new(92);
        let addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        let config = super::PeerManagerConfig::default_automatic()
            .with_max_connections(super::PEERS_COUNT_MAX);
        let mut mgr = super::PeerManager::new(config, addrman);
        assert_eq!(mgr.inbound_slots_limit(), super::INBOUND_PEERS_MAX);

        let bad_addr = v4(77, 10, 0, 9, 41000);
        mgr.discouraged.discourage(bad_addr.addr());
        assert_eq!(
            mgr.inbound_refusal(
                bad_addr.addr(),
                crate::net_permissions::NetPermissions::NONE.into(),
                1_000
            ),
            Some(super::DisconnectReason::Discouraged)
        );
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: super::PeerId::new(1),
                addr: bad_addr,
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: 1_000,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: super::PeerId::new(1),
                reason: super::DisconnectReason::Discouraged,
            }]
        );

        for index in 0..super::INBOUND_PEERS_MAX {
            actions.clear();
            let peer = super::PeerId::new(u64::try_from(index + 10).unwrap());
            let octet_b = u8::try_from(index + 1).unwrap();
            mgr.handle(
                super::PeerEvent::InboundConnected {
                    peer,
                    addr: v4(80, octet_b, 0, 1, 40000),
                    addr_format: super::AddrFormat::V2,
                    relay_txs: true,
                    relevant_services: true,
                    origin: crate::net_permissions::NetPermissions::NONE.into(),
                    now_secs: 1_001 + u64::try_from(index).unwrap(),
                },
                &mut rng,
                &mut actions,
            );
            assert!(actions.is_empty());
        }
        for index in 0..super::MANUAL_PEERS_MAX {
            let addr = v4(90, u8::try_from(index + 1).unwrap(), 0, 1, 8333);
            mgr.add_manual_peer(Some(addr));
            actions.clear();
            let peer = super::PeerId::new(u64::try_from(index + 500).unwrap());
            mgr.handle(
                super::PeerEvent::Connected {
                    peer,
                    addr,
                    role: super::PeerRole::Manual,
                    now_secs: 2_000 + u64::try_from(index).unwrap(),
                },
                &mut rng,
                &mut actions,
            );
            assert_eq!(actions, [super::PeerAction::SendGetAddr { peer }]);
        }
        assert_eq!(mgr.slot_counts().inbound, super::INBOUND_PEERS_MAX);
        assert_eq!(mgr.slot_counts().manual, super::MANUAL_PEERS_MAX);
        assert!(mgr.slot_counts().total() <= super::PEERS_COUNT_MAX);
    }

    #[test]
    fn direct_connection_rejection_precedence_and_pending_dial_cleanup() {
        let mut rng = TestRng::new(24);
        let now = 10_000;
        let manual = v4(1, 1, 1, 1, 8333);
        let invalid = v4(1, 1, 1, 1, 0);
        let other = v4(2, 2, 2, 2, 8333);
        let same_group = v4(2, 2, 2, 3, 8333);
        let ban_time = crate::ban::BanTime::default();

        let connect_only_cfg =
            super::PeerManagerConfig::new(super::PeerPolicy::connect_only([manual]), 65).unwrap();
        let mut connect_only = super::PeerManager::new(
            connect_only_cfg,
            make_addrman(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::new(None),
            ),
        );
        assert_eq!(
            connect_only.ban(ban_target("1.1.1.0/24"), ban_time, now),
            Ok(())
        );
        connect_only.record_dial_misbehavior(
            manual,
            super::PeerRole::OutboundFull,
            crate::misbehavior::Violation::InvalidBlock,
        );
        let mut actions = Vec::new();
        let peer_invalid = super::PeerId::new(1);
        connect_only.handle(
            super::PeerEvent::Connected {
                peer: peer_invalid,
                addr: invalid,
                role: super::PeerRole::Feeler,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_invalid,
                reason: super::DisconnectReason::InvalidAddress,
            }]
        );

        actions.clear();
        let peer_feeler = super::PeerId::new(2);
        connect_only.handle(
            super::PeerEvent::Connected {
                peer: peer_feeler,
                addr: manual,
                role: super::PeerRole::Feeler,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_feeler,
                reason: super::DisconnectReason::ConnectOnlyMode,
            }]
        );

        assert!(connect_only.unban(ban_target("1.1.1.0/24"), now));
        connect_only.record_dial_misbehavior(
            manual,
            super::PeerRole::OutboundFull,
            crate::misbehavior::Violation::InvalidBlock,
        );
        actions.clear();
        let peer_connect_only = super::PeerId::new(3);
        connect_only.handle(
            super::PeerEvent::Connected {
                peer: peer_connect_only,
                addr: manual,
                role: super::PeerRole::OutboundFull,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_connect_only,
                reason: super::DisconnectReason::ConnectOnlyMode,
            }]
        );

        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        seed_addrs(&mut addrman, &[other, same_group], now, &mut rng);
        let auto_cfg = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 1,
                block_relay_slots: 0,
                manual_peers: vec![manual],
                anchors: Vec::new(),
            },
            65,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(auto_cfg, addrman);

        let dial_actions = ticked(&mut mgr, &mut rng, now);
        assert!(dial_actions.contains(&super::PeerAction::Dial {
            addr: manual,
            role: super::PeerRole::Manual,
        }));
        assert!(mgr.pending_dials.contains_key(&manual));
        assert_eq!(mgr.ban(ban_target("1.1.1.1"), ban_time, now), Ok(()));
        actions.clear();
        let peer_banned_manual = super::PeerId::new(10);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: peer_banned_manual,
                addr: manual,
                role: super::PeerRole::Manual,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_banned_manual,
                reason: super::DisconnectReason::Banned,
            }]
        );
        assert!(!mgr.pending_dials.contains_key(&manual));

        assert!(mgr.unban(ban_target("1.1.1.1"), now));
        actions.clear();
        let peer_auto = super::PeerId::new(11);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: peer_auto,
                addr: other,
                role: super::PeerRole::OutboundFull,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::SendGetAddr { peer: peer_auto }]
        );

        assert_eq!(mgr.ban(ban_target("2.2.2.2"), ban_time, now), Ok(()));
        actions.clear();
        let peer_banned_dup = super::PeerId::new(12);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: peer_banned_dup,
                addr: other,
                role: super::PeerRole::Manual,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_banned_dup,
                reason: super::DisconnectReason::Banned,
            }]
        );

        assert!(mgr.unban(ban_target("2.2.2.2"), now));
        actions.clear();
        let peer_dup_unconfigured = super::PeerId::new(13);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: peer_dup_unconfigured,
                addr: other,
                role: super::PeerRole::Manual,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_dup_unconfigured,
                reason: super::DisconnectReason::DuplicateAddress,
            }]
        );

        mgr.record_dial_misbehavior(
            manual,
            super::PeerRole::OutboundFull,
            crate::misbehavior::Violation::InvalidBlock,
        );
        actions.clear();
        let peer_reserved = super::PeerId::new(14);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: peer_reserved,
                addr: manual,
                role: super::PeerRole::OutboundFull,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_reserved,
                reason: super::DisconnectReason::ReservedForManual,
            }]
        );

        mgr.record_dial_misbehavior(
            same_group,
            super::PeerRole::OutboundFull,
            crate::misbehavior::Violation::InvalidBlock,
        );
        actions.clear();
        let peer_discouraged = super::PeerId::new(15);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: peer_discouraged,
                addr: same_group,
                role: super::PeerRole::OutboundFull,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_discouraged,
                reason: super::DisconnectReason::Discouraged,
            }]
        );

        mgr.clear_bans();
        actions.clear();
        let peer_slots_full = super::PeerId::new(16);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: peer_slots_full,
                addr: same_group,
                role: super::PeerRole::OutboundFull,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_slots_full,
                reason: super::DisconnectReason::SlotsFull,
            }]
        );
    }

    #[test]
    fn named_manual_connection_rejection_precedence_and_pending_dial_timing() {
        let mut rng = TestRng::new(25);
        let now = 20_000;
        let static_manual = v4(1, 1, 1, 1, 8333);
        let first_named = v4(2, 2, 2, 2, 8333);
        let pending_auto = v4(3, 3, 3, 3, 8333);
        let invalid_sock = v4(4, 4, 4, 4, 0);
        let ban_time = crate::ban::BanTime::default();

        let mut addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        seed_addrs(&mut addrman, &[pending_auto], now, &mut rng);
        let config = super::PeerManagerConfig::new_with_named_manual(
            super::PeerPolicy::automatic_with_manual([static_manual]),
            0,
            65,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(config, addrman);
        assert_eq!(mgr.ban(ban_target("1.1.1.1"), ban_time, now), Ok(()));

        let mut actions = Vec::new();
        let peer_invalid = super::PeerId::new(1);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_invalid,
                addr: invalid_sock.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_invalid,
                reason: super::DisconnectReason::InvalidAddress,
            }]
        );

        actions.clear();
        let peer_unconfigured = super::PeerId::new(2);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_unconfigured,
                addr: static_manual.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_unconfigured,
                reason: super::DisconnectReason::UnconfiguredManual,
            }]
        );

        mgr.add_manual_peer(None);
        assert_eq!(mgr.named_manual_slots(), 1);

        let dial_actions = ticked(&mut mgr, &mut rng, now);
        assert!(dial_actions.contains(&super::PeerAction::Dial {
            addr: pending_auto,
            role: super::PeerRole::OutboundFull,
        }));
        assert!(mgr.pending_dials.contains_key(&pending_auto));

        actions.clear();
        let peer_named = super::PeerId::new(3);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_named,
                addr: first_named.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::SendGetAddr { peer: peer_named }]
        );

        actions.clear();
        let peer_banned = super::PeerId::new(4);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_banned,
                addr: static_manual.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_banned,
                reason: super::DisconnectReason::Banned,
            }]
        );

        assert!(mgr.unban(ban_target("1.1.1.1"), now));
        actions.clear();
        let peer_dup_static = super::PeerId::new(5);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_dup_static,
                addr: static_manual.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_dup_static,
                reason: super::DisconnectReason::DuplicateAddress,
            }]
        );

        actions.clear();
        let peer_slots_full = super::PeerId::new(6);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_slots_full,
                addr: pending_auto.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_slots_full,
                reason: super::DisconnectReason::SlotsFull,
            }]
        );
        assert!(mgr.pending_dials.contains_key(&pending_auto));

        actions.clear();
        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: peer_named,
                now_secs: now + 1,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        let peer_admitted = super::PeerId::new(7);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_admitted,
                addr: pending_auto.into(),
                now_secs: now + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::SendGetAddr {
                peer: peer_admitted,
            }]
        );
        assert!(!mgr.pending_dials.contains_key(&pending_auto));

        mgr.add_manual_peer(None);
        mgr.add_manual_peer(None);
        let domain_8333 = crate::net::RemoteAddr::domain(
            &crate::net::Name::new("seed.example.com").unwrap(),
            std::num::NonZeroU16::new(8333).unwrap(),
        );
        let domain_8334 = crate::net::RemoteAddr::domain(
            &crate::net::Name::new("seed.example.com").unwrap(),
            std::num::NonZeroU16::new(8334).unwrap(),
        );
        actions.clear();
        let peer_domain_8333 = super::PeerId::new(8);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_domain_8333,
                addr: domain_8333,
                now_secs: now + 2,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::SendGetAddr {
                peer: peer_domain_8333,
            }]
        );
        actions.clear();
        let peer_domain_8334 = super::PeerId::new(9);
        mgr.handle(
            super::PeerEvent::ConnectedNamedManual {
                peer: peer_domain_8334,
                addr: domain_8334,
                now_secs: now + 2,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::SendGetAddr {
                peer: peer_domain_8334,
            }]
        );
    }

    #[test]
    fn inbound_peer_misbehavior_discourages_ip_and_rejects_reconnect() {
        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::default_automatic(),
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_inbound_slots(4)
        .unwrap();
        let addrman = make_addrman(
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        let mut mgr = super::PeerManager::new(config, addrman);
        let mut rng = TestRng::new(99);
        let mut actions = Vec::new();
        let inbound_addr = v4(198, 51, 100, 42, 34_567);
        let peer_first = super::PeerId::new(1);
        let peer_second = super::PeerId::new(2);

        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: peer_first,
                addr: inbound_addr,
                addr_format: crate::addr_relay::AddrFormat::V1,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: 1_000,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(mgr.peer(peer_first).is_some());

        mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: peer_first,
                violation: crate::misbehavior::Violation::BlockStall,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_first,
                reason: super::DisconnectReason::Misbehavior(
                    crate::misbehavior::Violation::BlockStall,
                ),
            }]
        );
        assert!(mgr.discouraged().contains(inbound_addr.addr()));

        actions.clear();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: peer_second,
                addr: inbound_addr,
                addr_format: crate::addr_relay::AddrFormat::V1,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: 1_001,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: peer_second,
                reason: super::DisconnectReason::Discouraged,
            }]
        );
        assert!(mgr.peer(peer_second).is_none());
    }

    #[test]
    fn on_tick_schedules_feeler_after_interval_and_prioritizes_collision() {
        let mut rng = TestRng::new(9_101);
        let secret = [0x91_u8; 32];
        let mapper = crate::netgroup::NetGroupManager::disabled();
        let mut am =
            crate::addrman::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let now = 50_000_000_u64;
        let source = v4(70, 1, 1, 1, 8333).addr();
        let incumbent = v4(44, 1, 1, 1, 8333);
        assert!(am.add(incumbent, 1, now, source, 0, now, &mut rng));
        assert!(am.good(incumbent, false, now));
        let target_slot = am.tried_slot(incumbent);
        let mut collider = None;
        for third in 1..=254_u8 {
            for fourth in 1..=254_u8 {
                let candidate = v4(44, 1, third, fourth, 8333);
                if candidate != incumbent && am.tried_slot(candidate) == target_slot {
                    collider = Some(candidate);
                    break;
                }
            }
            if collider.is_some() {
                break;
            }
        }
        let collider = collider.expect("found colliding address in same tried slot");
        let new_peer = v4(45, 2, 1, 1, 8333);
        assert!(am.add(new_peer, 1, now, source, 0, now, &mut rng));

        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 0,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(config, am);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: now },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: now + super::FEELER_INTERVAL_SECS - 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let t1 = now + super::FEELER_INTERVAL_SECS;
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t1 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: new_peer,
                role: super::PeerRole::Feeler,
            }]
        );

        let after_replacement = t1 + crate::addrman::REPLACEMENT_SECS + 10;
        assert!(mgr.addrman.add(
            collider,
            1,
            after_replacement,
            source,
            0,
            after_replacement,
            &mut rng,
        ));
        assert!(!mgr.addrman.good(collider, true, after_replacement));
        assert_eq!(mgr.addrman().tried_collisions_len(), 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: after_replacement,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: incumbent,
                role: super::PeerRole::Feeler,
            }]
        );
    }

    #[test]
    fn on_tick_does_not_schedule_feeler_in_connect_only_mode() {
        let mut rng = TestRng::new(9_102);
        let now = 50_000_000_u64;
        let manual = v4(44, 1, 1, 1, 8333);
        let extra = v4(45, 2, 1, 1, 8333);
        let mut am = crate::addrman::AddrMan::new(
            [0x92_u8; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        assert!(am.add(
            extra,
            1,
            now,
            v4(70, 1, 1, 1, 8333).addr(),
            0,
            now,
            &mut rng
        ));
        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::ConnectOnly {
                peers: vec![manual],
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(config, am);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: now },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: manual,
                role: super::PeerRole::Manual,
            }]
        );
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: now + super::FEELER_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert!(!actions.iter().any(|action| matches!(
            action,
            super::PeerAction::Dial {
                role: super::PeerRole::Feeler,
                ..
            }
        )));
    }

    #[test]
    fn feeler_candidate_eligibility_rejects_port_zero() {
        let am = crate::addrman::AddrMan::new(
            [0x93_u8; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::default_automatic(),
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mgr = super::PeerManager::new(config, am);
        let zero_port = crate::net::NetSocketAddr::from(std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(44, 1, 1, 1)),
            0,
        ));
        assert!(!mgr.is_feeler_candidate_eligible(zero_port));
    }

    #[test]
    fn in_flight_feeler_prevents_duplicate_dials_and_clears_on_completion_failure_or_timeout() {
        let mut rng = TestRng::new(9_103);
        let now = 50_000_000_u64;
        let peer_a = v4(44, 1, 1, 1, 8333);
        let peer_b = v4(45, 2, 1, 1, 8333);
        let source = v4(70, 1, 1, 1, 8333).addr();
        let mut am = crate::addrman::AddrMan::new(
            [0x94_u8; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        assert!(am.add(peer_a, 1, now, source, 0, now, &mut rng));
        assert!(am.add(peer_b, 1, now, source, 0, now, &mut rng));

        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 1,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            30,
        )
        .unwrap()
        .with_inbound_slots(1)
        .unwrap()
        .with_feeler_interval_secs(10);
        let mut mgr = super::PeerManager::new(config, am);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(1),
                addr: peer_a,
                role: super::PeerRole::OutboundFull,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();

        mgr.handle(
            super::PeerEvent::Tick { now_secs: now },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let t1 = now + 10;
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t1 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: peer_b,
                role: super::PeerRole::Feeler,
            }]
        );
        assert!(!mgr.is_feeler_candidate_eligible(peer_b));
        assert!(!mgr.is_automatic_candidate_eligible(peer_b));

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t1 + 10 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        actions.clear();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: super::PeerId::new(2),
                addr: peer_b,
                addr_format: super::AddrFormat::V1,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: t1 + 11,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(2),
                reason: super::DisconnectReason::DuplicateAddress,
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Disconnected {
                peer: super::PeerId::new(1),
                now_secs: t1 + 12,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t1 + 12 },
            &mut rng,
            &mut actions,
        );
        assert!(!actions.contains(&super::PeerAction::Dial {
            addr: peer_b,
            role: super::PeerRole::OutboundFull,
        }));

        actions.clear();
        mgr.handle(
            super::PeerEvent::DialFailed {
                addr: peer_b,
                role: super::PeerRole::Feeler,
                now_secs: t1 + 13,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.is_feeler_candidate_eligible(peer_b));

        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(3),
                addr: peer_a,
                role: super::PeerRole::OutboundFull,
                now_secs: t1 + 14,
            },
            &mut rng,
            &mut actions,
        );
        actions.clear();
        let t2 = t1 + 20;
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t2 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: peer_b,
                role: super::PeerRole::Feeler,
            }]
        );
        assert!(!mgr.is_feeler_candidate_eligible(peer_b));

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t2 + 30 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: peer_b,
                role: super::PeerRole::Feeler,
            }]
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Connected {
                peer: super::PeerId::new(4),
                addr: peer_b,
                role: super::PeerRole::Feeler,
                now_secs: t2 + 31,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Disconnect {
                peer: super::PeerId::new(4),
                reason: super::DisconnectReason::FeelerComplete,
            }]
        );
        assert!(mgr.is_feeler_candidate_eligible(peer_b));
    }

    #[test]
    fn feeler_schedule_clamps_deadline_on_backward_clock_jump() {
        let mut rng = TestRng::new(9_104);
        let source = v4(70, 1, 1, 1, 8333).addr();
        let peer = v4(45, 2, 1, 1, 8333);
        let mut am = crate::addrman::AddrMan::new(
            [0x95_u8; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        assert!(am.add(peer, 1, 10_000, source, 0, 10_000, &mut rng));
        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 0,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(config, am);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: 50_000 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        mgr.handle(
            super::PeerEvent::Tick { now_secs: 10_000 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: 10_000 + super::FEELER_INTERVAL_SECS - 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        mgr.handle(
            super::PeerEvent::Tick {
                now_secs: 10_000 + super::FEELER_INTERVAL_SECS,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: peer,
                role: super::PeerRole::Feeler,
            }]
        );
    }

    #[test]
    fn stalling_tried_collision_incumbent_is_evicted_instead_of_looping_forever() {
        let mut rng = TestRng::new(9_105);
        let secret = [0x96_u8; 32];
        let mapper = crate::netgroup::NetGroupManager::disabled();
        let mut am =
            crate::addrman::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let t0 = 50_000_000_u64;
        let source = v4(70, 1, 1, 1, 8333).addr();
        let incumbent = v4(44, 1, 1, 1, 8333);
        let new_peer = v4(45, 2, 1, 1, 8333);
        assert!(am.add(incumbent, 1, t0, source, 0, t0, &mut rng));
        assert!(am.good(incumbent, false, t0));
        let target_slot = am.tried_slot(incumbent);
        let mut collider = None;
        for third in 1..=254_u8 {
            for fourth in 1..=254_u8 {
                let candidate = v4(44, 1, third, fourth, 8333);
                if candidate != incumbent && am.tried_slot(candidate) == target_slot {
                    collider = Some(candidate);
                    break;
                }
            }
            if collider.is_some() {
                break;
            }
        }
        let collider = collider.expect("found colliding address in same tried slot");
        assert!(am.add(new_peer, 1, t0, source, 0, t0, &mut rng));

        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 0,
                block_relay_slots: 0,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap();
        let mut mgr = super::PeerManager::new(config, am);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t0 },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let t1 = t0 + crate::addrman::REPLACEMENT_SECS + 10;
        assert!(mgr.addrman.add(collider, 1, t1, source, 0, t1, &mut rng));
        assert!(!mgr.addrman.good(collider, true, t1));
        assert_eq!(mgr.addrman().tried_collisions_len(), 1);

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t1 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![super::PeerAction::Dial {
                addr: incumbent,
                role: super::PeerRole::Feeler,
            }]
        );

        let failed_at = t1 + crate::addrman::COLLISION_TRY_GRACE_SECS;
        actions.clear();
        mgr.handle(
            super::PeerEvent::DialFailed {
                addr: incumbent,
                role: super::PeerRole::Feeler,
                now_secs: failed_at,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let t2 = t1 + super::FEELER_INTERVAL_SECS;
        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t2 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(actions.len(), 1);
        assert!(
            actions[0]
                == super::PeerAction::Dial {
                    addr: new_peer,
                    role: super::PeerRole::Feeler,
                }
                || actions[0]
                    == super::PeerAction::Dial {
                        addr: collider,
                        role: super::PeerRole::Feeler,
                    },
            "expected feeler dial to new table instead of re-dialing incumbent, got {actions:?}"
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Tick { now_secs: t2 + 1 },
            &mut rng,
            &mut actions,
        );
        assert_eq!(mgr.addrman().tried_collisions_len(), 0);
        assert_eq!(
            mgr.addrman().get(collider).unwrap().table,
            crate::addrman::Table::Tried
        );
        assert_ne!(
            mgr.addrman().get(incumbent).unwrap().table,
            crate::addrman::Table::Tried
        );
    }

    #[test]
    fn noban_bypasses_bans_discouragement_eviction_and_misbehavior_and_addr_lifts_rate_limits() {
        let now = 1_700_000_000u64;
        let whitelist_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 10));
        let whitelist_entry =
            crate::net_permissions::WhitelistEntry::parse("noban,addr@198.51.100.10").unwrap();
        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 8,
                block_relay_slots: 2,
                manual_peers: Vec::new(),
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_inbound_slots(22)
        .unwrap()
        .with_whitelist(vec![whitelist_entry]);
        let mut mgr = super::PeerManager::new(
            config,
            crate::addrman::AddrMan::new(
                [1u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        let mut rng = TestRng(42);
        let mut actions = Vec::new();

        mgr.ban(
            ban_target("198.51.100.10"),
            crate::ban::BanTime::Until(now + 3_600),
            now,
        )
        .unwrap();
        let whitelist_net = crate::net::NetAddr::from(whitelist_ip);
        assert_eq!(
            mgr.inbound_refusal(
                whitelist_net,
                crate::net_permissions::NetPermissions::NONE.into(),
                now
            ),
            None
        );
        assert!(
            mgr.whitelist_permissions(whitelist_net)
                .has(crate::net_permissions::NetPermissions::NO_BAN)
        );

        let noban_peer = super::PeerId::new(1);
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: noban_peer,
                addr: v4(198, 51, 100, 10, 41000),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        let connected = mgr
            .peer(noban_peer)
            .expect("noban peer admitted despite ban");
        assert!(
            connected
                .permissions()
                .has(crate::net_permissions::NetPermissions::NO_BAN)
        );
        assert!(
            connected
                .permissions()
                .has(crate::net_permissions::NetPermissions::ADDR)
        );

        actions.clear();
        mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: noban_peer,
                violation: crate::misbehavior::Violation::InvalidBlock,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(mgr.peer(noban_peer).is_some());

        let mut whitebound_noban_peers = Vec::new();
        for index in 0..21_u64 {
            let peer = super::PeerId::new(2 + index);
            let host = u8::try_from(index + 2).unwrap();
            let port = 41_001 + u16::try_from(index).unwrap();
            actions.clear();
            mgr.handle(
                super::PeerEvent::InboundConnected {
                    peer,
                    addr: v4(203, 0, 113, host, port),
                    addr_format: super::AddrFormat::V1,
                    relay_txs: true,
                    relevant_services: true,
                    origin: crate::net_permissions::NetPermissions::NO_BAN.into(),
                    now_secs: now + 2 + index,
                },
                &mut rng,
                &mut actions,
            );
            assert!(actions.is_empty());
            whitebound_noban_peers.push(peer);
        }
        assert_eq!(mgr.slot_counts().inbound, 22);

        let newcomer = super::PeerId::new(100);
        actions.clear();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: newcomer,
                addr: v4(203, 0, 113, 100, 41100),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now + 30,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: newcomer,
                reason: super::DisconnectReason::SlotsFull,
            }]
        );
        assert!(mgr.peer(noban_peer).is_some());
        for &peer in &whitebound_noban_peers {
            assert!(mgr.peer(peer).is_some());
        }

        for (index, &peer) in whitebound_noban_peers.iter().enumerate() {
            actions.clear();
            mgr.handle(
                super::PeerEvent::Disconnected {
                    peer,
                    now_secs: now + 40 + u64::try_from(index).unwrap(),
                },
                &mut rng,
                &mut actions,
            );
        }
        let mut normal_inbounds = Vec::new();
        for index in 0..21_u64 {
            let peer = super::PeerId::new(200 + index);
            let host = u8::try_from(index + 120).unwrap();
            let port = 41_200 + u16::try_from(index).unwrap();
            actions.clear();
            mgr.handle(
                super::PeerEvent::InboundConnected {
                    peer,
                    addr: v4(203, 0, 113, host, port),
                    addr_format: super::AddrFormat::V2,
                    relay_txs: true,
                    relevant_services: true,
                    origin: crate::net_permissions::NetPermissions::NONE.into(),
                    now_secs: now + 70 + index,
                },
                &mut rng,
                &mut actions,
            );
            assert!(actions.is_empty());
            normal_inbounds.push(peer);
        }

        let second_newcomer = super::PeerId::new(300);
        actions.clear();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: second_newcomer,
                addr: v4(203, 0, 113, 250, 41300),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now + 100,
            },
            &mut rng,
            &mut actions,
        );
        assert!(matches!(
            actions.as_slice(),
            [super::PeerAction::Disconnect {
                peer,
                reason: super::DisconnectReason::InboundEvicted,
            }] if normal_inbounds.contains(peer)
        ));
        assert!(mgr.peer(noban_peer).is_some());

        for octet in 1_u8..=10 {
            mgr.addrman.add(
                v4(23, octet, 0, 1, 8333),
                crate::protocol::ServiceFlags::NETWORK_WITNESS.bits(),
                now,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(23, octet, 0, 1)),
                0,
                now,
                &mut rng,
            );
        }
        for _ in 0..2 {
            let reply = mgr.on_getaddr(noban_peer, now + 101, &mut rng);
            assert!(
                reply.is_some(),
                "addr permission must allow repeated getaddr responses"
            );
        }
        assert!(
            mgr.on_getaddr(second_newcomer, now + 101, &mut rng)
                .is_some()
        );
        assert!(
            mgr.on_getaddr(second_newcomer, now + 102, &mut rng)
                .is_none()
        );
    }

    #[test]
    fn noban_whitelist_protects_outbound_manual_and_automatic_peers() {
        let now = 1_700_000_000u64;
        let manual_addr = v4(198, 51, 100, 20, 8333);
        let auto_addr = v4(198, 51, 100, 21, 8333);
        let whitelist_entry =
            crate::net_permissions::WhitelistEntry::parse("noban@198.51.100.0/24").unwrap();
        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::Automatic {
                full_slots: 4,
                block_relay_slots: 0,
                manual_peers: vec![manual_addr],
                anchors: Vec::new(),
            },
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_whitelist(vec![whitelist_entry]);
        let mut mgr = super::PeerManager::new(
            config,
            crate::addrman::AddrMan::new(
                [2u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        let mut rng = TestRng(99);
        let mut actions = Vec::new();

        mgr.ban(
            ban_target("198.51.100.0/24"),
            crate::ban::BanTime::Until(now + 3_600),
            now,
        )
        .unwrap();
        mgr.record_dial_misbehavior(
            auto_addr,
            super::PeerRole::OutboundFull,
            crate::misbehavior::Violation::InvalidHeader,
        );
        assert!(!mgr.discouraged().contains(auto_addr.addr()));
        assert!(mgr.is_automatic_candidate_eligible(auto_addr));

        mgr.handle(
            super::PeerEvent::Tick { now_secs: now },
            &mut rng,
            &mut actions,
        );
        assert!(actions.contains(&super::PeerAction::Dial {
            addr: manual_addr,
            role: super::PeerRole::Manual,
        }));

        actions.clear();
        let manual_peer = super::PeerId::new(10);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: manual_peer,
                addr: manual_addr,
                role: super::PeerRole::Manual,
                now_secs: now + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.peer(manual_peer).is_some());
        assert!(
            mgr.peer(manual_peer)
                .unwrap()
                .permissions()
                .has(crate::net_permissions::NetPermissions::NO_BAN)
        );

        actions.clear();
        let auto_peer = super::PeerId::new(11);
        mgr.handle(
            super::PeerEvent::Connected {
                peer: auto_peer,
                addr: auto_addr,
                role: super::PeerRole::OutboundFull,
                now_secs: now + 2,
            },
            &mut rng,
            &mut actions,
        );
        assert!(mgr.peer(auto_peer).is_some());
    }

    #[test]
    fn inbound_handshake_misbehavior_respects_noban_and_penalty() {
        let whitelist_entry =
            crate::net_permissions::WhitelistEntry::parse("noban@198.51.100.0/24").unwrap();
        let config = super::PeerManagerConfig::default_automatic()
            .with_inbound_slots(4)
            .unwrap()
            .with_whitelist(vec![whitelist_entry]);
        let mut mgr = super::PeerManager::new(
            config,
            crate::addrman::AddrMan::new(
                [3u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );

        let whitelisted = v4(198, 51, 100, 10, 41000);
        mgr.record_inbound_handshake_misbehavior(
            whitelisted,
            crate::net_permissions::NetPermissions::NONE,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(!mgr.discouraged().contains(whitelisted.addr()));

        let whitebound = v4(203, 0, 113, 10, 41001);
        mgr.record_inbound_handshake_misbehavior(
            whitebound,
            crate::net_permissions::NetPermissions::NO_BAN,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(!mgr.discouraged().contains(whitebound.addr()));

        let disconnect_only = v4(203, 0, 113, 11, 41002);
        mgr.record_inbound_handshake_misbehavior(
            disconnect_only,
            crate::net_permissions::NetPermissions::NONE,
            crate::misbehavior::Violation::MutatedBlock,
        );
        assert!(!mgr.discouraged().contains(disconnect_only.addr()));

        let mapped_ipv4 = std::net::Ipv4Addr::new(203, 0, 113, 12);
        let mapped_sock =
            std::net::SocketAddr::new(std::net::IpAddr::V6(mapped_ipv4.to_ipv6_mapped()), 41003);
        mgr.record_inbound_handshake_misbehavior(
            crate::net::NetSocketAddr::from(mapped_sock),
            crate::net_permissions::NetPermissions::RELAY,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(
            mgr.discouraged()
                .contains(crate::net::NetAddr::V4(mapped_ipv4))
        );
    }

    #[test]
    fn inbound_connected_misbehavior_and_addr_errors_respect_noban_and_penalty() {
        let now = 1_700_000_000u64;
        let config = super::PeerManagerConfig::default_automatic()
            .with_inbound_slots(4)
            .unwrap();
        let mut mgr = super::PeerManager::new(
            config,
            crate::addrman::AddrMan::new(
                [4u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        let mut rng = TestRng(77);
        let mut actions = Vec::new();

        let noban_addr = v4(203, 0, 113, 20, 42000);
        let noban_peer = super::PeerId::new(1);
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: noban_peer,
                addr: noban_addr,
                addr_format: super::AddrFormat::V1,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NO_BAN.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());

        let oversized_addrs: Vec<_> = (0_u16..1_001)
            .map(|i| {
                v4(
                    91,
                    8,
                    u8::try_from(i / 256).unwrap(),
                    u8::try_from(i % 256).unwrap(),
                    8333,
                )
            })
            .collect();
        let oversized_payload = addr_v1_payload(&oversized_addrs);
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: noban_peer,
                format: super::AddrFormat::V1,
                payload: &oversized_payload,
                now_secs: now + 1,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(mgr.peer(noban_peer).is_some());
        assert!(!mgr.discouraged().contains(noban_addr.addr()));

        mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: noban_peer,
                violation: crate::misbehavior::Violation::InvalidHeader,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        assert!(mgr.peer(noban_peer).is_some());
        assert!(!mgr.discouraged().contains(noban_addr.addr()));

        let mutated_addr = v4(203, 0, 113, 21, 42001);
        let mutated_peer = super::PeerId::new(2);
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: mutated_peer,
                addr: mutated_addr,
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now + 2,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        mgr.handle(
            super::PeerEvent::Misbehavior {
                peer: mutated_peer,
                violation: crate::misbehavior::Violation::MutatedBlock,
            },
            &mut rng,
            &mut actions,
        );
        assert_eq!(
            actions,
            [super::PeerAction::Disconnect {
                peer: mutated_peer,
                reason: super::DisconnectReason::Misbehavior(
                    crate::misbehavior::Violation::MutatedBlock,
                ),
            }]
        );
        assert!(!mgr.discouraged().contains(mutated_addr.addr()));

        let malformed_addr = v4(203, 0, 113, 22, 42002);
        let malformed_peer = super::PeerId::new(3);
        actions.clear();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: malformed_peer,
                addr: malformed_addr,
                addr_format: super::AddrFormat::V1,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now + 3,
            },
            &mut rng,
            &mut actions,
        );
        assert!(actions.is_empty());
        mgr.handle(
            super::PeerEvent::AddrMessage {
                peer: malformed_peer,
                format: super::AddrFormat::V1,
                payload: &[1_u8, 0_u8],
                now_secs: now + 4,
            },
            &mut rng,
            &mut actions,
        );
        assert!(matches!(
            actions.as_slice(),
            [super::PeerAction::Disconnect {
                peer,
                reason: super::DisconnectReason::InvalidAddr(
                    crate::addr_relay::AddrError::Payload(_),
                ),
            }] if *peer == malformed_peer
        ));
        assert!(!mgr.discouraged().contains(malformed_addr.addr()));
    }

    #[test]
    fn discourage_inbound_and_handshake_misbehavior_respect_noban_permissions() {
        let whitelisted_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 20));
        let whitebind_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 21));
        let normal_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 22));
        let mapped_normal =
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(198, 51, 100, 23).to_ipv6_mapped());
        let whitelist_entry =
            crate::net_permissions::WhitelistEntry::parse("noban@198.51.100.20").unwrap();
        let config = super::PeerManagerConfig::new(
            super::PeerPolicy::Standalone,
            super::DIAL_TIMEOUT_SECS_DEFAULT,
        )
        .unwrap()
        .with_inbound_slots(4)
        .unwrap()
        .with_whitelist(vec![whitelist_entry]);
        let mut mgr = super::PeerManager::new(
            config,
            crate::addrman::AddrMan::new(
                [1u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );

        mgr.discourage_inbound(whitelisted_ip, crate::net_permissions::NetPermissions::NONE);
        mgr.record_inbound_handshake_misbehavior(
            std::net::SocketAddr::new(whitelisted_ip, 41020),
            crate::net_permissions::NetPermissions::NONE,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(!mgr.discouraged().contains(whitelisted_ip));

        mgr.discourage_inbound(whitebind_ip, crate::net_permissions::NetPermissions::NO_BAN);
        mgr.record_inbound_handshake_misbehavior(
            std::net::SocketAddr::new(whitebind_ip, 41021),
            crate::net_permissions::NetPermissions::NO_BAN,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(!mgr.discouraged().contains(whitebind_ip));

        mgr.discourage_inbound(normal_ip, crate::net_permissions::NetPermissions::NONE);
        assert!(mgr.discouraged().contains(normal_ip));

        mgr.record_inbound_handshake_misbehavior(
            std::net::SocketAddr::new(mapped_normal, 41023),
            crate::net_permissions::NetPermissions::NONE,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(
            mgr.discouraged()
                .contains(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    198, 51, 100, 23
                )))
        );
    }

    #[test]
    fn peer_role_relays_transactions_only_when_the_role_and_the_node_do() {
        use crate::tx_relay::Relay;

        for (role, relay) in [
            (super::PeerRole::OutboundFull, Relay::Transactions),
            (super::PeerRole::Manual, Relay::Transactions),
            (super::PeerRole::Inbound, Relay::Transactions),
            (super::PeerRole::BlockRelayOnly, Relay::BlocksOnly),
            (super::PeerRole::Feeler, Relay::BlocksOnly),
        ] {
            assert_eq!(role.relay_for(Relay::from_blocksonly(false)), relay);
            assert_eq!(
                role.relay_for(Relay::from_blocksonly(true)),
                Relay::BlocksOnly
            );
        }
    }

    #[test]
    fn self_advertisement_respects_listen_addrv2_and_onlynet() {
        let mut rng = TestRng(77);
        let mut mgr = super::PeerManager::new(
            super::PeerManagerConfig::new(
                super::PeerPolicy::Standalone,
                super::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(4)
            .unwrap(),
            crate::addrman::AddrMan::new(
                [3_u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        let now = 1_700_000_000;
        let clearnet_peer = super::PeerId::new(1);
        let onion_peer = super::PeerId::new(2);
        let mut actions = Vec::new();
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: clearnet_peer,
                addr: crate::net::NetSocketAddr::from_socket_addr(
                    "198.51.100.1:40001".parse().unwrap(),
                ),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::NetPermissions::NONE.into(),
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: onion_peer,
                addr: crate::net::NetSocketAddr::from_socket_addr(
                    "127.0.0.1:40002".parse().unwrap(),
                ),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::InboundOrigin::Onion,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );

        let onion = crate::net::NetSocketAddr::tor_v3([0x99u8; crate::net::TORV3_PUBKEY_LEN], 8333);
        let local_addrs = vec![crate::net::LocalAddress {
            addr: onion,
            score: crate::net::LocalScore::Onion,
        }];

        assert!(
            mgr.collect_self_advertisements(now, false, 9, &local_addrs, &mut rng)
                .is_empty()
        );

        let adverts = mgr.collect_self_advertisements(now, true, 9, &local_addrs, &mut rng);
        assert_eq!(adverts.len(), 1);
        assert_eq!(adverts[0].0, onion_peer);
        assert_eq!(adverts[0].1.format(), super::AddrFormat::V2);

        let mut ipv4_only_mgr = super::PeerManager::new(
            super::PeerManagerConfig::new(
                super::PeerPolicy::Standalone,
                super::DIAL_TIMEOUT_SECS_DEFAULT,
            )
            .unwrap()
            .with_inbound_slots(4)
            .unwrap()
            .with_proxy(crate::net::ProxyConfig {
                proxy: None,
                onion: None,
                onlynet: crate::net::AllowedNetworks {
                    ipv4: true,
                    ipv6: false,
                    onion: false,
                },
            }),
            crate::addrman::AddrMan::new(
                [4_u8; 32],
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::disabled(),
            ),
        );
        ipv4_only_mgr.handle(
            super::PeerEvent::InboundConnected {
                peer: onion_peer,
                addr: crate::net::NetSocketAddr::from_socket_addr(
                    "127.0.0.1:40002".parse().unwrap(),
                ),
                addr_format: super::AddrFormat::V2,
                relay_txs: true,
                relevant_services: true,
                origin: crate::net_permissions::InboundOrigin::Onion,
                now_secs: now,
            },
            &mut rng,
            &mut actions,
        );
        assert!(
            ipv4_only_mgr
                .collect_self_advertisements(now, true, 9, &local_addrs, &mut rng)
                .is_empty()
        );
    }

    #[test]
    fn onion_peers_do_not_inherit_the_trust_or_the_blame_of_loopback() {
        let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let onion = crate::net_permissions::InboundOrigin::Onion;
        let direct = crate::net_permissions::InboundOrigin::from(
            crate::net_permissions::NetPermissions::NONE,
        );
        let manager = |whitelist: Vec<crate::net_permissions::WhitelistEntry>| {
            super::PeerManager::new(
                super::PeerManagerConfig::new(
                    super::PeerPolicy::Standalone,
                    super::DIAL_TIMEOUT_SECS_DEFAULT,
                )
                .unwrap()
                .with_inbound_slots(4)
                .unwrap()
                .with_whitelist(whitelist),
                crate::addrman::AddrMan::new(
                    [1u8; 32],
                    crate::chainparams::Network::Mainnet,
                    crate::netgroup::NetGroupManager::disabled(),
                ),
            )
        };

        let trusted = manager(vec![
            crate::net_permissions::WhitelistEntry::parse("127.0.0.1").unwrap(),
        ]);
        assert!(
            trusted
                .effective_origin(loopback.into(), direct)
                .permissions()
                .has(crate::net_permissions::NetPermissions::NO_BAN)
        );
        assert_eq!(trusted.effective_origin(loopback.into(), onion), onion);

        let now = 1_700_000_000;
        let mut mgr = manager(Vec::new());
        mgr.discourage_inbound(loopback, onion);
        mgr.record_inbound_handshake_misbehavior(
            std::net::SocketAddr::new(loopback, 41030),
            onion,
            crate::misbehavior::Violation::PreHandshakeMessage,
        );
        assert!(!mgr.discouraged().contains(loopback));

        mgr.discourage_inbound(loopback, direct);
        assert_eq!(
            mgr.inbound_refusal(loopback.into(), direct, now),
            Some(super::DisconnectReason::Discouraged)
        );
        assert_eq!(mgr.inbound_refusal(loopback.into(), onion, now), None);
    }
}

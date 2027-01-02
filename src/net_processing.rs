use crate::chain::ChainAccess;
use crate::serialize::{Decode, Encode};

const PROTOCOL_VERSION_MIN: i32 = 70016;

const _: () = assert!(crate::protocol::PROTOCOL_VERSION >= PROTOCOL_VERSION_MIN);

const MESSAGE_COUNT_MAX: u32 = 16;

const PING_INTERVAL: std::time::Duration = std::time::Duration::from_mins(2);

const PING_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(20);

const _: () = assert!(!PING_TIMEOUT.is_zero());

const PING_STALL_WARN: std::time::Duration = std::time::Duration::from_mins(1);

const _: () = assert!(!PING_STALL_WARN.is_zero());
const _: () = assert!(PING_STALL_WARN.as_secs() < PING_TIMEOUT.as_secs());

pub(crate) const HEADERS_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(2);

const _: () = assert!(!HEADERS_TIMEOUT.is_zero());

pub(crate) const HEADERS_SYNC_TIMEOUT_BASE: std::time::Duration =
    std::time::Duration::from_mins(15);

const HEADERS_SYNC_TIMEOUT_PER_HEADER: std::time::Duration = std::time::Duration::from_millis(1);

pub(crate) const HEADERS_SYNC_PROGRESS_WINDOW: std::time::Duration =
    std::time::Duration::from_mins(3);

pub(crate) const HEADERS_SYNC_HEADERS_PER_WINDOW_MIN: usize = 1_000;

const _: () = assert!(HEADERS_SYNC_TIMEOUT_BASE.as_secs() == 900);
const _: () = assert!(HEADERS_SYNC_TIMEOUT_PER_HEADER.as_millis() == 1);
const _: () = assert!(HEADERS_TIMEOUT.as_secs() < HEADERS_SYNC_TIMEOUT_BASE.as_secs());
const _: () = assert!(HEADERS_TIMEOUT.as_secs() < HEADERS_SYNC_PROGRESS_WINDOW.as_secs());
const _: () = assert!(HEADERS_SYNC_PROGRESS_WINDOW.as_secs() < HEADERS_SYNC_TIMEOUT_BASE.as_secs());
const _: () = assert!(HEADERS_SYNC_HEADERS_PER_WINDOW_MIN > 0);
const _: () = assert!(HEADERS_SYNC_HEADERS_PER_WINDOW_MIN <= crate::protocol::HEADERS_COUNT_MAX);

pub(crate) const BLOCKS_WINDOW_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;

const _: () = assert!(BLOCKS_WINDOW_MAX >= 1);
const _: () = assert!(BLOCKS_WINDOW_MAX <= crate::protocol::INV_COUNT_MAX);
const _: () = assert!(size_of::<crate::chain::BlockPosition>() * BLOCKS_WINDOW_MAX <= 1024);

pub(crate) const BLOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(10);

const _: () = assert!(!BLOCK_TIMEOUT.is_zero());

pub(crate) const BLOCK_STALL_WARN: std::time::Duration = std::time::Duration::from_mins(1);

const _: () = assert!(!BLOCK_STALL_WARN.is_zero());
const _: () = assert!(BLOCK_STALL_WARN.as_secs() < BLOCK_TIMEOUT.as_secs());

const CHAIN_SYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(20);

const _: () = assert!(!CHAIN_SYNC_TIMEOUT.is_zero());

const CHAIN_SYNC_STALL_WARN: std::time::Duration = std::time::Duration::from_mins(5);

const _: () = assert!(!CHAIN_SYNC_STALL_WARN.is_zero());
const _: () = assert!(CHAIN_SYNC_STALL_WARN.as_secs() < CHAIN_SYNC_TIMEOUT.as_secs());

const STALL_KINDS_COUNT: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StallKind {
    Block,
    Ping,
    ChainSync,
}

impl StallKind {
    pub const fn name(self) -> &'static str {
        match self {
            StallKind::Block => "block",
            StallKind::Ping => "ping",
            StallKind::ChainSync => "chain_sync",
        }
    }

    pub const fn warn_after(self) -> std::time::Duration {
        match self {
            StallKind::Block => BLOCK_STALL_WARN,
            StallKind::Ping => PING_STALL_WARN,
            StallKind::ChainSync => CHAIN_SYNC_STALL_WARN,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StallWarning {
    kind: StallKind,
    elapsed: std::time::Duration,
}

impl StallWarning {
    pub fn new(kind: StallKind, elapsed: std::time::Duration) -> StallWarning {
        assert!(elapsed >= kind.warn_after());
        StallWarning { kind, elapsed }
    }

    pub const fn kind(self) -> StallKind {
        self.kind
    }

    pub const fn elapsed(self) -> std::time::Duration {
        self.elapsed
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TrackedStall {
    warning: StallWarning,
    recorded_at: std::time::Instant,
}

impl TrackedStall {
    pub(crate) fn new(warning: StallWarning, recorded_at: std::time::Instant) -> TrackedStall {
        assert!(warning.elapsed() >= warning.kind().warn_after());
        TrackedStall {
            warning,
            recorded_at,
        }
    }

    pub(crate) const fn kind(self) -> StallKind {
        self.warning.kind()
    }

    pub(crate) fn elapsed_at(self, now: std::time::Instant) -> std::time::Duration {
        self.warning
            .elapsed()
            .saturating_add(now.saturating_duration_since(self.recorded_at))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StallWarnings {
    items: [Option<StallWarning>; STALL_KINDS_COUNT],
    len: usize,
}

impl StallWarnings {
    pub(crate) fn push(&mut self, warning: StallWarning) {
        assert!(self.len < STALL_KINDS_COUNT);
        for existing in self.items[..self.len].iter().flatten() {
            assert_ne!(existing.kind(), warning.kind());
        }
        self.items[self.len] = Some(warning);
        self.len += 1;
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = StallWarning> + '_ {
        self.items[..self.len]
            .iter()
            .map(|item| item.expect("populated stall warning slot"))
    }

    #[cfg(test)]
    pub(crate) fn as_vec(self) -> Vec<StallWarning> {
        self.iter().collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    Version(crate::serialize::Error),
    Obsolete(i32),
    SelfConnection,
    MissingServices(crate::protocol::ServiceFlags),
    PreHandshakeMessage,
    TooManyMessages,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Version(error) => write!(f, "version payload: {error}"),
            HandshakeError::Obsolete(version) => {
                write!(
                    f,
                    "protocol version {version} is below {PROTOCOL_VERSION_MIN}"
                )
            }
            HandshakeError::SelfConnection => {
                write!(f, "connected to self: their version has our nonce")
            }
            HandshakeError::MissingServices(services) => {
                let has_network = services.has(crate::protocol::ServiceFlags::NETWORK);
                let has_witness = services.has(crate::protocol::ServiceFlags::WITNESS);
                match (has_network, has_witness) {
                    (false, false) => write!(
                        f,
                        "peer missing required services NODE_NETWORK, NODE_WITNESS (services {services:016x})"
                    ),
                    (false, true) => write!(
                        f,
                        "peer missing required service NODE_NETWORK (services {services:016x})"
                    ),
                    (true, false) => write!(
                        f,
                        "peer missing required service NODE_WITNESS (services {services:016x})"
                    ),
                    (true, true) => write!(
                        f,
                        "peer services {services:016x} do not include required services"
                    ),
                }
            }
            HandshakeError::PreHandshakeMessage => {
                write!(f, "unexpected message before handshake completion")
            }
            HandshakeError::TooManyMessages => {
                write!(
                    f,
                    "the peer sent {MESSAGE_COUNT_MAX} messages without its verack"
                )
            }
        }
    }
}

impl std::error::Error for HandshakeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerError {
    Ping(crate::serialize::Error),
    Pong(crate::serialize::Error),
    UnsolicitedPong,
    PongNonce,
    PingTimeout,
    Inv(crate::protocol::InvError),
    Headers(crate::protocol::HeadersError),
    Extend(crate::chain::ExtendError),
    HeadersSync(crate::headerssync::HeadersSyncError),
    UnsolicitedHeaders,
    UnconnectedHeaders,
    UnsolicitedBlockFlood,
    TooManyPendingBlockReplies,
    HeadersTimeout,
    HeadersSyncTimeout,
    ChainWorkTooLow,
    SecondLowWorkSync,
    Block(crate::serialize::Error),
    BlockMutation(crate::block::MutationError),
    BlockInvalid(crate::block::BlockError),
    BlockConnect(crate::utxo::ConnectError),
    CmpctBlock(crate::protocol::CmpctBlockError),
    GetBlockTxn(crate::protocol::GetBlockTxnError),
    BlockTxn(crate::protocol::BlockTxnError),
    BlockFilter(crate::protocol::BlockFilterError),
    GetUtreexoProof(crate::protocol::GetUtreexoProofError),
    GetBlockSpent(crate::protocol::GetBlockSpentError),
    BlockSpent(crate::protocol::BlockSpentError),
    InvalidSpentCoins,
    BlockTimeout,
    BlockStallTimeout(std::time::Duration),
    ChainSyncTimeout,
    LateWtxidRelay,
    LateSendAddrV2,
    LateSendPackages,
    InvalidAncPkgInfo(crate::serialize::Error),
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerError::Ping(error) => write!(f, "ping payload: {error}"),
            PeerError::Pong(error) => write!(f, "pong payload: {error}"),
            PeerError::UnsolicitedPong => write!(f, "pong without our ping"),
            PeerError::PongNonce => write!(f, "pong nonce is not our ping's"),
            PeerError::PingTimeout => {
                write!(f, "no pong within {} s", PING_TIMEOUT.as_secs())
            }
            PeerError::Inv(error) => write!(f, "{error}"),
            PeerError::Headers(error) => write!(f, "{error}"),
            PeerError::Extend(error) => write!(f, "{error}"),
            PeerError::HeadersSync(error) => write!(f, "low-work sync: {error}"),
            PeerError::UnconnectedHeaders => {
                write!(f, "too many headers messages with unknown parents")
            }
            PeerError::UnsolicitedBlockFlood => {
                write!(f, "too many unsolicited blocks in one minute")
            }
            PeerError::TooManyPendingBlockReplies => {
                write!(
                    f,
                    "too many block requests still awaiting replies after reorganization"
                )
            }
            PeerError::UnsolicitedHeaders => write!(f, "headers before our due getheaders"),
            PeerError::HeadersTimeout => {
                write!(f, "no headers within {} s", HEADERS_TIMEOUT.as_secs())
            }
            PeerError::HeadersSyncTimeout => {
                write!(
                    f,
                    "headers sync not done within {} s plus {} ms a header behind",
                    HEADERS_SYNC_TIMEOUT_BASE.as_secs(),
                    HEADERS_SYNC_TIMEOUT_PER_HEADER.as_millis()
                )
            }
            PeerError::ChainWorkTooLow => {
                write!(f, "the sync ended on a chain below the minimum work")
            }
            PeerError::SecondLowWorkSync => {
                write!(f, "a second low-work sync in one connection")
            }
            PeerError::Block(error) => write!(f, "block payload: {error}"),
            PeerError::BlockMutation(error) => write!(f, "mutated block: {error}"),
            PeerError::BlockInvalid(error) => write!(f, "invalid block: {error}"),
            PeerError::BlockConnect(error) => write!(f, "unconnectable block: {error}"),
            PeerError::CmpctBlock(error) => write!(f, "{error}"),
            PeerError::GetBlockTxn(error) => write!(f, "{error}"),
            PeerError::BlockTxn(error) => write!(f, "{error}"),
            PeerError::BlockFilter(error) => write!(f, "{error}"),
            PeerError::GetUtreexoProof(error) => write!(f, "{error}"),
            PeerError::GetBlockSpent(error) => write!(f, "{error}"),
            PeerError::BlockSpent(error) => write!(f, "{error}"),
            PeerError::InvalidSpentCoins => {
                write!(f, "spent coins failed block verification")
            }
            PeerError::BlockTimeout => {
                write!(f, "no block within {} s", BLOCK_TIMEOUT.as_secs())
            }
            PeerError::BlockStallTimeout(timeout) => {
                assert!(!timeout.is_zero());
                if timeout.subsec_nanos() == 0 {
                    write!(f, "stalled block download for {} s", timeout.as_secs())
                } else {
                    write!(f, "stalled block download for {} ms", timeout.as_millis())
                }
            }
            PeerError::ChainSyncTimeout => write!(
                f,
                "best header below our tip after {} s and a getheaders",
                CHAIN_SYNC_TIMEOUT.as_secs()
            ),
            PeerError::LateWtxidRelay => write!(f, "wtxidrelay after verack"),
            PeerError::LateSendAddrV2 => write!(f, "sendaddrv2 after verack"),
            PeerError::LateSendPackages => write!(f, "sendpackages after verack"),
            PeerError::InvalidAncPkgInfo(error) => write!(f, "ancpkginfo payload: {error}"),
        }
    }
}

impl std::error::Error for PeerError {}

pub(crate) fn our_version(
    peer: impl Into<crate::net::RemoteAddr>,
    timestamp: i64,
    nonce: u64,
    relay: crate::tx_relay::Relay,
    services: crate::protocol::ServiceFlags,
    start_height: i32,
) -> crate::protocol::Version {
    let unspecified = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0));
    let addr_recv = peer.into().socket_addr().unwrap_or(unspecified);
    crate::protocol::Version {
        version: crate::protocol::PROTOCOL_VERSION,
        services,
        timestamp,
        addr_recv: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr_recv),
        addr_from: crate::protocol::Address::new(services, unspecified),
        nonce,
        user_agent: crate::protocol::UserAgent::elo(),
        start_height,
        relay: relay == crate::tx_relay::Relay::Transactions,
    }
}

#[derive(Debug)]
enum HandshakeRole {
    Outbound,
    Inbound(Vec<u8>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackageRelayNegotiation {
    Disabled,
    Offered,
    Negotiated,
}

#[derive(Debug)]
enum State {
    AwaitingVersion {
        nonce: u64,
        relay: crate::tx_relay::Relay,
        role: HandshakeRole,
    },
    AwaitingVerack {
        theirs: crate::protocol::Version,
        relay: crate::tx_relay::Relay,
        addr_format: crate::addr_relay::AddrFormat,
        tx_id_kind: crate::tx_relay::IdKind,
        package_relay: PackageRelayNegotiation,
        messages_left: std::num::NonZeroU32,
    },
}

#[derive(Debug)]
pub(crate) struct HandshakeMachine(State);

#[derive(Debug)]
pub(crate) enum HandshakeMachineStep {
    Wait(HandshakeMachine),
    Reply(HandshakeMachine, HandshakeOutbound),
    Done {
        version: crate::protocol::Version,
        addr_format: crate::addr_relay::AddrFormat,
        tx_relay: crate::tx_relay::PeerProtocol,
    },
}

impl HandshakeMachine {
    pub(crate) const MESSAGE_COUNT_MAX: u32 = MESSAGE_COUNT_MAX;

    pub(crate) const fn relay(&self) -> crate::tx_relay::Relay {
        match &self.0 {
            State::AwaitingVersion { relay, .. } | State::AwaitingVerack { relay, .. } => *relay,
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn begin(
        peer: impl Into<crate::net::RemoteAddr>,
        timestamp: i64,
        nonce: u64,
        relay: crate::tx_relay::Relay,
    ) -> (HandshakeMachine, HandshakeOutbound) {
        Self::begin_with_local(
            peer,
            timestamp,
            nonce,
            relay,
            crate::protocol::ServiceFlags::NONE,
            0,
        )
    }

    pub(crate) fn begin_with_local(
        peer: impl Into<crate::net::RemoteAddr>,
        timestamp: i64,
        nonce: u64,
        relay: crate::tx_relay::Relay,
        services: crate::protocol::ServiceFlags,
        start_height: i32,
    ) -> (HandshakeMachine, HandshakeOutbound) {
        let ours = our_version(peer, timestamp, nonce, relay, services, start_height);
        let mut payload = Vec::new();
        ours.encode(&mut payload);
        let mut input = payload.as_slice();
        assert_eq!(crate::protocol::Version::decode(&mut input), Ok(ours));
        assert!(input.is_empty());
        (
            HandshakeMachine(State::AwaitingVersion {
                nonce,
                relay,
                role: HandshakeRole::Outbound,
            }),
            HandshakeOutbound::Version(payload),
        )
    }

    pub(crate) fn begin_inbound(
        peer: impl Into<crate::net::RemoteAddr>,
        timestamp: i64,
        nonce: u64,
        relay: crate::tx_relay::Relay,
        services: crate::protocol::ServiceFlags,
        start_height: i32,
    ) -> HandshakeMachine {
        let ours = our_version(peer, timestamp, nonce, relay, services, start_height);
        let mut payload = Vec::new();
        ours.encode(&mut payload);
        assert!(!payload.is_empty());
        let mut input = payload.as_slice();
        assert_eq!(crate::protocol::Version::decode(&mut input), Ok(ours));
        assert!(input.is_empty());
        HandshakeMachine(State::AwaitingVersion {
            nonce,
            relay,
            role: HandshakeRole::Inbound(payload),
        })
    }

    pub(crate) fn receive(
        self,
        message: &crate::transport::Message,
    ) -> Result<HandshakeMachineStep, HandshakeError> {
        match self.0 {
            State::AwaitingVersion { nonce, relay, role } => {
                if message.msg_type() != crate::protocol::VERSION {
                    return Err(HandshakeError::PreHandshakeMessage);
                }
                let require_services = matches!(role, HandshakeRole::Outbound);
                let theirs = receive_version(message, nonce, require_services)?;
                let offer_send_packages =
                    relay == crate::tx_relay::Relay::Transactions && theirs.relay();
                let package_relay = if offer_send_packages {
                    PackageRelayNegotiation::Offered
                } else {
                    PackageRelayNegotiation::Disabled
                };
                let machine = HandshakeMachine(State::AwaitingVerack {
                    theirs,
                    relay,
                    addr_format: crate::addr_relay::AddrFormat::V1,
                    tx_id_kind: crate::tx_relay::IdKind::Txid,
                    package_relay,
                    messages_left: const { std::num::NonZeroU32::new(MESSAGE_COUNT_MAX - 1).unwrap() },
                });
                let outbound = match role {
                    HandshakeRole::Inbound(payload) => {
                        assert!(!payload.is_empty());
                        HandshakeOutbound::VersionAndFeaturesAndVerack {
                            payload,
                            send_packages: offer_send_packages,
                        }
                    }
                    HandshakeRole::Outbound => HandshakeOutbound::FeaturesAndVerack {
                        send_packages: offer_send_packages,
                    },
                };
                Ok(HandshakeMachineStep::Reply(machine, outbound))
            }
            State::AwaitingVerack {
                theirs,
                relay,
                mut addr_format,
                mut tx_id_kind,
                mut package_relay,
                messages_left,
            } => {
                match message.msg_type() {
                    crate::protocol::VERACK => {
                        let negotiated_packages =
                            package_relay == PackageRelayNegotiation::Negotiated;
                        if negotiated_packages {
                            assert_eq!(relay, crate::tx_relay::Relay::Transactions);
                            assert!(theirs.relay());
                        }
                        let tx_relay = crate::tx_relay::PeerProtocol::from_negotiated(
                            tx_id_kind,
                            negotiated_packages,
                        );
                        return Ok(HandshakeMachineStep::Done {
                            version: theirs,
                            addr_format,
                            tx_relay,
                        });
                    }
                    crate::protocol::SENDADDRV2 => {
                        addr_format = crate::addr_relay::AddrFormat::V2;
                    }
                    crate::protocol::WTXIDRELAY => tx_id_kind = crate::tx_relay::IdKind::Wtxid,
                    crate::protocol::SENDPACKAGES => {
                        if package_relay == PackageRelayNegotiation::Offered
                            && let Ok(parsed) =
                                crate::protocol::SendPackages::from_bytes(message.payload())
                            && parsed.version >= crate::protocol::SENDPACKAGES_VERSION_1
                        {
                            package_relay = PackageRelayNegotiation::Negotiated;
                        }
                    }
                    crate::protocol::SENDTXRCNCL => {}
                    _ => return Err(HandshakeError::PreHandshakeMessage),
                }
                let messages_left = std::num::NonZeroU32::new(messages_left.get() - 1)
                    .ok_or(HandshakeError::TooManyMessages)?;
                Ok(HandshakeMachineStep::Wait(HandshakeMachine(
                    State::AwaitingVerack {
                        theirs,
                        relay,
                        addr_format,
                        tx_id_kind,
                        package_relay,
                        messages_left,
                    },
                )))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum HandshakeOutbound {
    Version(Vec<u8>),
    FeaturesAndVerack {
        send_packages: bool,
    },
    VersionAndFeaturesAndVerack {
        payload: Vec<u8>,
        send_packages: bool,
    },
}

#[derive(Debug)]
pub(crate) enum PeerOutbound {
    Ping(u64),
    Pong(u64),
    SendHeaders,
    SendCmpct(crate::protocol::SendCmpct),
    GetAddr,
    Addr(crate::addr_relay::AddrReply),
    GetHeaders(crate::protocol::GetHeaders),
    Headers(crate::protocol::Headers),
    BlockInv(bitcoin_hashes::sha256d::Hash),
    Inv(crate::protocol::BlockInv),
    GetData(crate::protocol::GetData),
    Block(Vec<u8>),
    CmpctBlock(std::sync::Arc<crate::protocol::CmpctBlock>),
    NotFound(crate::protocol::NotFound),
    UProof(crate::net::QueuedUProof),
    GetBlockSpent(crate::protocol::GetBlockSpent),
    BlockSpent(crate::net::QueuedBspent),
    GetBlockTxn(crate::protocol::GetBlockTxn),
    BlockTxn(crate::protocol::BlockTxn),
    CFilter(crate::protocol::CFilter),
    CFHeaders(crate::protocol::CFHeaders),
    CFCheckPt(crate::protocol::CFCheckPt),
    Relay(crate::tx_relay::Outbound),
}

impl PeerOutbound {
    pub(crate) fn budgeted_bytes(&self) -> Option<std::num::NonZeroUsize> {
        let bytes = match self {
            PeerOutbound::Ping(_)
            | PeerOutbound::Pong(_)
            | PeerOutbound::SendHeaders
            | PeerOutbound::SendCmpct(_)
            | PeerOutbound::GetAddr
            | PeerOutbound::GetHeaders(_)
            | PeerOutbound::BlockInv(_)
            | PeerOutbound::Inv(_)
            | PeerOutbound::GetData(_)
            | PeerOutbound::GetBlockSpent(_)
            | PeerOutbound::GetBlockTxn(_)
            | PeerOutbound::UProof(_)
            | PeerOutbound::BlockSpent(_) => return None,
            PeerOutbound::Addr(reply) => reply.encoded_size(),
            PeerOutbound::Headers(headers) => headers.encoded_size(),
            PeerOutbound::Block(raw) => raw.len(),
            PeerOutbound::CmpctBlock(cmpct_block) => cmpct_block.encoded_size(),
            PeerOutbound::NotFound(not_found) => not_found.encoded_size(),
            PeerOutbound::BlockTxn(block_txn) => block_txn.encoded_size(),
            PeerOutbound::CFilter(cfilter) => cfilter.encoded_size(),
            PeerOutbound::CFHeaders(cfheaders) => cfheaders.encoded_size(),
            PeerOutbound::CFCheckPt(cfcheckpt) => cfcheckpt.encoded_size(),
            PeerOutbound::Relay(outbound) => return outbound.budgeted_bytes(),
        };
        std::num::NonZeroUsize::new(bytes)
    }
}

#[derive(Debug)]
pub(crate) struct SyncingOutbound {
    ping: Option<u64>,
    get_headers: Option<crate::protocol::GetHeaders>,
    stall: Option<StallWarning>,
}

impl SyncingOutbound {
    pub(crate) fn into_parts(self) -> (impl Iterator<Item = PeerOutbound>, Option<StallWarning>) {
        let ping = self.ping.map(PeerOutbound::Ping);
        let get_headers = self.get_headers.map(PeerOutbound::GetHeaders);
        (ping.into_iter().chain(get_headers), self.stall)
    }
}

#[derive(Debug)]
pub(crate) struct SyncedOutbound {
    ping: Option<u64>,
    action: SyncedAction,
    stalls: StallWarnings,
}

#[derive(Debug)]
enum SyncedAction {
    None,
    GetHeaders(crate::protocol::GetHeaders),
    SendHeaders(Option<crate::protocol::GetData>),
    GetData(crate::protocol::GetData),
}

impl SyncedOutbound {
    pub(crate) fn into_parts(self) -> (impl Iterator<Item = PeerOutbound>, StallWarnings) {
        let ping = self.ping.map(PeerOutbound::Ping);
        let (send_headers, get_headers, get_data) = match self.action {
            SyncedAction::None => (None, None, None),
            SyncedAction::GetHeaders(get_headers) => {
                (None, Some(PeerOutbound::GetHeaders(get_headers)), None)
            }
            SyncedAction::SendHeaders(get_data) => (
                Some(PeerOutbound::SendHeaders),
                None,
                get_data.map(PeerOutbound::GetData),
            ),
            SyncedAction::GetData(get_data) => (None, None, Some(PeerOutbound::GetData(get_data))),
        };
        let outbounds = ping
            .into_iter()
            .chain(send_headers)
            .chain(get_headers)
            .chain(get_data);
        (outbounds, self.stalls)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HighBandwidthReceiveMode {
    Disabled,
    DemotedGrace,
    Active,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompactBlockHeaderReceipt {
    Requested,
    UnsolicitedHighBandwidth,
    DemotedHeaderOnly,
    Ignored,
}

#[derive(Debug)]
pub(crate) enum WaitingReceived {
    NoReply,
    Pong(u64),
}

#[derive(Debug)]
pub(crate) enum LocalReceive<S> {
    NoReply(S),
    Pong(S, u64),
    NeedsChain(S),
}

impl LocalReceive<()> {
    fn with_state<S>(self, state: S) -> LocalReceive<S> {
        match self {
            LocalReceive::NoReply(()) => LocalReceive::NoReply(state),
            LocalReceive::Pong((), nonce) => LocalReceive::Pong(state, nonce),
            LocalReceive::NeedsChain(()) => LocalReceive::NeedsChain(state),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum LocalBlockPolicy {
    Unsolicited,
    NonBlock { block_inv_needs_chain: bool },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum CompactBlockV2Mode {
    #[default]
    Unsupported,
    LowBandwidth,
    HighBandwidth,
}

impl CompactBlockV2Mode {
    pub(crate) const fn is_high_bandwidth(self) -> bool {
        matches!(self, CompactBlockV2Mode::HighBandwidth)
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            CompactBlockV2Mode::Unsupported => "unsupported",
            CompactBlockV2Mode::LowBandwidth => "low-bandwidth",
            CompactBlockV2Mode::HighBandwidth => "high-bandwidth",
        }
    }
}

#[derive(Debug, Default)]
struct PeerActivity {
    ping: PingState,
    unconnected_headers: u8,
    unsolicited_blocks: Option<(std::time::Instant, u8)>,
    compact_block_v2: CompactBlockV2Mode,
    prefers_headers: bool,
    last_announced_tip: Option<bitcoin_hashes::sha256d::Hash>,
}

impl PeerActivity {
    fn compact_block_v2(&self) -> CompactBlockV2Mode {
        self.compact_block_v2
    }

    fn request_ping(
        &mut self,
        now: std::time::Instant,
        nonce: u64,
    ) -> Option<(u64, std::time::Instant)> {
        let (next, ping) = self.ping.request_ping(now, nonce);
        self.ping = next;
        assert!(matches!(
            self.ping,
            PingState::Outstanding { .. } | PingState::Warned { .. }
        ));
        if let Some((sent_nonce, wake)) = ping {
            assert_eq!(sent_nonce, nonce);
            assert!(wake > now);
        }
        ping
    }

    fn supports_compact_block_v2(&self) -> bool {
        matches!(
            self.compact_block_v2,
            CompactBlockV2Mode::LowBandwidth | CompactBlockV2Mode::HighBandwidth
        )
    }

    fn wants_compact_block_announce(&self) -> bool {
        self.compact_block_v2.is_high_bandwidth()
    }

    fn prefers_headers(&self) -> bool {
        self.prefers_headers
    }

    fn last_announced_tip(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.last_announced_tip
    }

    fn record_announced_tip(&mut self, hash: bitcoin_hashes::sha256d::Hash) {
        self.last_announced_tip = Some(hash);
    }

    fn receive_sendcmpct(&mut self, payload: &[u8]) {
        if let Ok(send_cmpct) = crate::protocol::SendCmpct::from_bytes(payload)
            && send_cmpct.version == crate::protocol::COMPACT_BLOCK_VERSION_2
        {
            self.compact_block_v2 = if send_cmpct.announce {
                CompactBlockV2Mode::HighBandwidth
            } else {
                CompactBlockV2Mode::LowBandwidth
            };
        }
    }

    fn check_headers(
        &mut self,
        chain: &impl crate::chain::ChainAccess,
        headers: &crate::protocol::Headers,
        other_parents: &[Option<bitcoin_hashes::sha256d::Hash>],
    ) -> Result<(), PeerError> {
        if let Some(first) = headers.first() {
            if chain.contains_header(first.prev) || other_parents.contains(&Some(first.prev)) {
                self.unconnected_headers = 0;
            } else if self.unconnected_headers
                == crate::p2p_bounds::UNCONNECTED_HEADERS_MESSAGES_MAX
            {
                return Err(PeerError::UnconnectedHeaders);
            } else {
                self.unconnected_headers += 1;
            }
        }
        Ok(())
    }

    fn unsolicited_block(&mut self, now: std::time::Instant) -> Result<(), PeerError> {
        let (start, count) = self.unsolicited_blocks.get_or_insert((now, 0));
        if now.duration_since(*start) >= crate::p2p_bounds::UNSOLICITED_BLOCK_INTERVAL {
            *start = now;
            *count = 0;
        }
        if *count == crate::p2p_bounds::UNSOLICITED_BLOCKS_MAX {
            return Err(PeerError::UnsolicitedBlockFlood);
        }
        *count += 1;
        Ok(())
    }

    fn receive_local(
        &mut self,
        message: &crate::transport::Message,
        now: std::time::Instant,
        block_policy: LocalBlockPolicy,
    ) -> Result<LocalReceive<()>, PeerError> {
        let msg_type = message.msg_type();
        if matches!(block_policy, LocalBlockPolicy::NonBlock { .. }) {
            assert_ne!(msg_type, crate::protocol::BLOCK);
        }
        if msg_type == crate::protocol::PING {
            Ok(LocalReceive::Pong((), PingState::receive_ping(message)?))
        } else if msg_type == crate::protocol::PONG {
            self.ping = self.ping.receive_pong(message, now)?;
            Ok(LocalReceive::NoReply(()))
        } else if msg_type == crate::protocol::HEADERS {
            Ok(LocalReceive::NeedsChain(()))
        } else if msg_type == crate::protocol::BLOCK {
            let mut input = message.payload();
            crate::block::BlockHeader::decode(&mut input).map_err(PeerError::Block)?;
            self.unsolicited_block(now)?;
            Ok(LocalReceive::NoReply(()))
        } else if msg_type == crate::protocol::CMPCTBLOCK {
            self.unsolicited_block(now)?;
            Ok(LocalReceive::NoReply(()))
        } else if msg_type == crate::protocol::INV {
            let mut input = message.payload();
            let inv = crate::protocol::Inv::decode(&mut input).map_err(PeerError::Inv)?;
            match block_policy {
                LocalBlockPolicy::NonBlock {
                    block_inv_needs_chain: true,
                } if inv.has_block() => Ok(LocalReceive::NeedsChain(())),
                LocalBlockPolicy::NonBlock { .. } | LocalBlockPolicy::Unsolicited => {
                    Ok(LocalReceive::NoReply(()))
                }
            }
        } else if msg_type == crate::protocol::SENDCMPCT {
            self.receive_sendcmpct(message.payload());
            Ok(LocalReceive::NoReply(()))
        } else if msg_type == crate::protocol::SENDHEADERS {
            self.prefers_headers = true;
            Ok(LocalReceive::NoReply(()))
        } else if msg_type == crate::protocol::WTXIDRELAY {
            Err(PeerError::LateWtxidRelay)
        } else if msg_type == crate::protocol::SENDADDRV2 {
            Err(PeerError::LateSendAddrV2)
        } else if msg_type == crate::protocol::SENDPACKAGES {
            Err(PeerError::LateSendPackages)
        } else {
            Ok(LocalReceive::NoReply(()))
        }
    }
}

#[derive(Debug)]
pub(crate) struct WaitingState {
    activity: PeerActivity,
    salt: crate::headerssync::Salt,
    timestamp: i64,
}

impl WaitingState {
    pub(crate) fn new(salt: crate::headerssync::Salt, timestamp: i64) -> WaitingState {
        WaitingState {
            activity: PeerActivity::default(),
            salt,
            timestamp,
        }
    }

    pub(crate) fn ping_time(&self) -> Option<std::time::Duration> {
        self.activity.ping.last_rtt()
    }

    pub(crate) fn compact_block_v2(&self) -> CompactBlockV2Mode {
        self.activity.compact_block_v2()
    }

    pub(crate) fn request_ping(
        &mut self,
        now: std::time::Instant,
        nonce: u64,
    ) -> Option<(u64, std::time::Instant)> {
        self.activity.request_ping(now, nonce)
    }

    pub(crate) fn wants_compact_block_announce(&self) -> bool {
        self.activity.wants_compact_block_announce()
    }

    pub(crate) fn prefers_headers(&self) -> bool {
        self.activity.prefers_headers()
    }

    pub(crate) fn last_announced_tip(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.activity.last_announced_tip()
    }

    pub(crate) fn record_announced_tip(&mut self, hash: bitcoin_hashes::sha256d::Hash) {
        self.activity.record_announced_tip(hash);
    }

    pub(crate) fn active_stall(&self, now: std::time::Instant) -> Option<StallWarning> {
        self.activity
            .ping
            .stall_elapsed(now)
            .map(|elapsed| StallWarning::new(StallKind::Ping, elapsed))
    }

    pub(crate) fn into_syncing(
        self,
        chain: &impl crate::chain::ChainAccess,
        work_min: crate::pow::Work,
    ) -> SyncingState {
        SyncingState::with_activity(self.activity, chain, work_min, self.salt, self.timestamp)
    }

    pub(crate) fn into_inbound_synced(self, work_min: crate::pow::Work) -> SyncedState {
        SyncedState {
            activity: self.activity,
            sync: PostSyncState::Synced,
            send_headers: SendHeadersState::Unsent,
            work_min,
            salt: Some(self.salt),
            branch_tip: None,
            chain_sync: ChainSync::passive(),
        }
    }

    pub(crate) fn receive_local(
        mut self,
        message: &crate::transport::Message,
        now: std::time::Instant,
    ) -> Result<LocalReceive<Self>, PeerError> {
        self.activity
            .receive_local(message, now, LocalBlockPolicy::Unsolicited)
            .map(|received| received.with_state(self))
    }

    pub(crate) fn receive(
        self,
        chain: &impl crate::chain::ChainAccess,
        message: &crate::transport::Message,
        now: std::time::Instant,
    ) -> Result<(WaitingState, WaitingReceived), PeerError> {
        match self.receive_local(message, now)? {
            LocalReceive::NoReply(state) => Ok((state, WaitingReceived::NoReply)),
            LocalReceive::Pong(state, nonce) => Ok((state, WaitingReceived::Pong(nonce))),
            LocalReceive::NeedsChain(mut state) => {
                assert_eq!(message.msg_type(), crate::protocol::HEADERS);
                let headers = crate::protocol::Headers::decode(&mut message.payload())
                    .map_err(PeerError::Headers)?;
                state.activity.check_headers(chain, &headers, &[])?;
                Ok((state, WaitingReceived::NoReply))
            }
        }
    }

    pub(crate) fn tick(
        mut self,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<
        (
            WaitingState,
            Option<u64>,
            std::time::Instant,
            Option<StallWarning>,
        ),
        PeerError,
    > {
        let (ping, ping_nonce, wake, stall) = self.activity.ping.tick(now, nonce)?;
        self.activity.ping = ping;
        assert!(wake > now);
        Ok((self, ping_nonce, wake, stall))
    }
}

#[derive(Debug)]
pub(crate) enum SyncingStateReceived {
    NoReply(SyncingState),
    Pong(SyncingState, u64),
    Synced(Box<SyncedState>, crate::chain::Tip),
}

#[derive(Debug)]
pub(crate) enum SyncingLocalTick {
    Done(SyncingState, SyncingOutbound, std::time::Instant),
    NeedsChain(SyncingState),
}

#[derive(Debug)]
pub(crate) enum SyncedLocalTick {
    Done(SyncedState, SyncedOutbound, std::time::Instant),
    NeedsChain(SyncedState),
}

#[derive(Debug)]
pub(crate) enum SyncingStateStep {
    Done(SyncingStateReceived),
    Commit(PendingSyncingStateCommit, crate::chain::StoreCommit),
}

#[derive(Debug)]
enum SyncingCommitKind {
    BelowMinimum {
        token: crate::chain::PendingCommitToken<()>,
        salt: crate::headerssync::Salt,
    },
    RedownloadMore {
        token: crate::chain::PendingCommitToken<()>,
        redownload: Box<crate::headerssync::Redownload>,
    },
    RedownloadDone {
        token: crate::chain::PendingCommitToken<()>,
        full: bool,
    },
    PostSync {
        token: crate::chain::PendingCommitToken<crate::chain::CommittedExtended>,
    },
}

#[derive(Debug)]
pub(crate) struct PendingSyncingStateCommit {
    activity: PeerActivity,
    sync_timer: HeadersSyncTimer,
    work_min: crate::pow::Work,
    salt: Option<crate::headerssync::Salt>,
    branch_tip: Option<crate::chain::BranchTip>,
    best: Option<PeerBest>,
    last: Option<bitcoin_hashes::sha256d::Hash>,
    kind: SyncingCommitKind,
}

impl PendingSyncingStateCommit {
    pub(crate) fn finish(
        mut self,
        chain: &mut impl crate::chain::ChainAccess,
        reorg: Option<&mut dyn BlockReorg>,
        completed: crate::chain::CompletedStoreCommit,
    ) -> Result<SyncingStateReceived, PeerError> {
        let next = match self.kind {
            SyncingCommitKind::BelowMinimum { token, salt } => {
                chain
                    .finish_header_commit(token, completed)
                    .map_err(PeerError::Extend)?;
                assert!(self.salt.replace(salt).is_none());
                if chain.tip().work() >= self.work_min {
                    None
                } else {
                    return Err(PeerError::ChainWorkTooLow);
                }
            }
            SyncingCommitKind::RedownloadMore { token, redownload } => {
                chain
                    .finish_header_commit(token, completed)
                    .map_err(PeerError::Extend)?;
                Some(InitialDownload::Redownload(redownload))
            }
            SyncingCommitKind::RedownloadDone { token, full } => {
                chain
                    .finish_header_commit(token, completed)
                    .map_err(PeerError::Extend)?;
                let next =
                    InitialDownload::PostSync(PostSyncDownload::on_tip(chain, self.work_min));
                full.then_some(next)
            }
            SyncingCommitKind::PostSync { token } => {
                let committed = chain
                    .finish_header_commit(token, completed)
                    .map_err(PeerError::Extend)?;
                if let (crate::chain::CommittedExtended::Reorged { fork_height, .. }, Some(reorg)) =
                    (committed, reorg)
                {
                    reorg.reorg(fork_height, chain.connected_height());
                }
                let next =
                    InitialDownload::PostSync(PostSyncDownload::on_tip(chain, self.work_min));
                committed.is_full().then_some(next)
            }
        };
        let best = best_after(self.best, self.last, chain);
        Ok(finish_syncing_state_headers(
            self.activity,
            self.sync_timer,
            chain,
            self.work_min,
            self.salt,
            self.branch_tip,
            best,
            next,
        ))
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Debug)]
pub(crate) struct ConnectedBlocks {
    first: crate::utxo::ConnectedBlock,
    rest: Vec<crate::utxo::ConnectedBlock>,
}

#[cfg(any(test, fuzzing))]
impl ConnectedBlocks {
    fn iter(&self) -> impl Iterator<Item = crate::utxo::ConnectedBlock> + '_ {
        std::iter::once(self.first).chain(self.rest.iter().copied())
    }
}

#[derive(Debug)]
pub(crate) enum SyncedReceived {
    NoReply,
    Pong(u64),
    Tip(crate::chain::Tip),
    #[cfg(any(test, fuzzing))]
    Blocks(ConnectedBlocks),
}

#[derive(Debug)]
pub(crate) enum SyncedStateStep {
    Done(SyncedState, SyncedReceived),
    Commit(PendingSyncedStateCommit, crate::chain::StoreCommit),
}

#[derive(Debug)]
enum SyncedCommitKind {
    Answer {
        token: crate::chain::PendingCommitToken<crate::chain::CommittedExtended>,
    },
    Announcement {
        token: crate::chain::PendingCommitToken<()>,
        full: bool,
    },
}

#[derive(Debug)]
pub(crate) struct PendingSyncedStateCommit {
    activity: PeerActivity,
    send_headers: SendHeadersState,
    work_min: crate::pow::Work,
    salt: Option<crate::headerssync::Salt>,
    branch_tip: Option<crate::chain::BranchTip>,
    chain_sync: ChainSync,
    last: Option<bitcoin_hashes::sha256d::Hash>,
    kind: SyncedCommitKind,
}

impl PendingSyncedStateCommit {
    pub(crate) fn finish<C: crate::chain::ChainAccess + ChainStore<Chain = C>>(
        self,
        chain: &mut C,
        reorg: &mut dyn BlockReorg,
        completed: crate::chain::CompletedStoreCommit,
    ) -> Result<(SyncedState, SyncedReceived), PeerError> {
        let mut synced_chain = ChainWithOptionalBlocks {
            chain,
            reorg: Some(reorg),
        };
        let next = match self.kind {
            SyncedCommitKind::Answer { token } => {
                let committed = synced_chain
                    .finish_extended(token, completed)
                    .map_err(PeerError::Extend)?;
                let next = PostSyncDownload::on_tip(synced_chain.chain(), self.work_min);
                committed.is_full().then_some(next)
            }
            SyncedCommitKind::Announcement { token, full } => {
                synced_chain
                    .chain
                    .finish_header_commit(token, completed)
                    .map_err(PeerError::Extend)?;
                let next = PostSyncDownload::on_tip(synced_chain.chain(), self.work_min);
                full.then_some(next)
            }
        };
        let chain_sync = ChainSync {
            best: best_after(self.chain_sync.best, self.last, synced_chain.chain()),
            ..self.chain_sync
        };
        Ok(finish_synced_state_headers(
            self.activity,
            self.send_headers,
            synced_chain.chain(),
            self.work_min,
            self.salt,
            self.branch_tip,
            chain_sync,
            next,
        ))
    }
}

fn receive_version(
    message: &crate::transport::Message,
    nonce: u64,
    require_services: bool,
) -> Result<crate::protocol::Version, HandshakeError> {
    assert_eq!(message.msg_type(), crate::protocol::VERSION);

    let mut input = message.payload();
    let theirs = crate::protocol::Version::decode(&mut input).map_err(HandshakeError::Version)?;
    if theirs.version < PROTOCOL_VERSION_MIN {
        Err(HandshakeError::Obsolete(theirs.version))
    } else if theirs.nonce == nonce {
        Err(HandshakeError::SelfConnection)
    } else if require_services
        && !theirs
            .services
            .has(crate::protocol::ServiceFlags::NETWORK_WITNESS)
    {
        Err(HandshakeError::MissingServices(theirs.services))
    } else {
        Ok(theirs)
    }
}

#[derive(Debug)]
pub(crate) struct SyncingState {
    activity: PeerActivity,
    sync: InitialSync,
    sync_timer: HeadersSyncTimer,
    work_min: crate::pow::Work,
    salt: Option<crate::headerssync::Salt>,
    branch_tip: Option<crate::chain::BranchTip>,
    best: Option<PeerBest>,
}

#[derive(Debug)]
pub(crate) struct SyncedState {
    activity: PeerActivity,
    sync: PostSyncState,
    send_headers: SendHeadersState,
    work_min: crate::pow::Work,
    salt: Option<crate::headerssync::Salt>,
    branch_tip: Option<crate::chain::BranchTip>,
    chain_sync: ChainSync,
}

pub(crate) trait BlockReorg {
    fn reorg(&mut self, fork_height: usize, connected_height: usize);
}

struct ChainWithOptionalBlocks<'a, 'b, C> {
    chain: &'a mut C,
    reorg: Option<&'b mut dyn BlockReorg>,
}

#[derive(Debug)]
pub(crate) struct Blocks {
    window: Option<BlockWindow>,
}

#[derive(Debug)]
enum WindowSlot {
    InFlight(#[cfg(any(test, fuzzing))] crate::chain::BlockPosition),
    #[cfg(any(test, fuzzing))]
    Buffered(Box<crate::block::CheckedBlock>),
}

#[derive(Debug)]
struct BlockWindow {
    oldest: crate::chain::BlockPosition,
    above: std::collections::VecDeque<WindowSlot>,
    timer: BlockTimer,
}

#[derive(Clone, Copy, Debug)]
enum BlockTimer {
    #[cfg(any(test, fuzzing))]
    Reset,
    Waiting(std::time::Instant),
    Warned(std::time::Instant),
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum PingState {
    #[default]
    Unsent,
    Outstanding {
        nonce: u64,
        sent: std::time::Instant,
        last_rtt: Option<std::time::Duration>,
    },
    Warned {
        nonce: u64,
        sent: std::time::Instant,
        last_rtt: Option<std::time::Duration>,
    },
    Answered {
        sent: std::time::Instant,
        last_rtt: std::time::Duration,
    },
}

#[derive(Clone, Copy, Debug)]
enum HeadersSyncTimer {
    Unstarted(std::time::Duration),
    Running {
        deadline: std::time::Instant,
        window_deadline: std::time::Instant,
        window_headers: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeerBest {
    work: crate::pow::Work,
    height: usize,
}

impl PeerBest {
    #[cfg(test)]
    pub(crate) const fn for_test(work: crate::pow::Work, height: usize) -> Self {
        Self { work, height }
    }

    pub(crate) const fn work(self) -> crate::pow::Work {
        self.work
    }

    pub(crate) const fn height(self) -> usize {
        self.height
    }
}

#[derive(Clone, Copy, Debug)]
struct ChainSync {
    best: Option<PeerBest>,
    timer: ChainSyncTimer,
}

#[derive(Clone, Copy, Debug)]
enum ChainSyncTimer {
    Passive,
    Off,
    Behind(std::time::Instant),
    BehindWarned(std::time::Instant),
    Grace {
        since: std::time::Instant,
        deadline: std::time::Instant,
        probed: bool,
    },
}

#[derive(Debug)]
enum InitialSync {
    Due(InitialDownload),
    Outstanding {
        download: InitialDownload,
        sent: std::time::Instant,
        tip: bitcoin_hashes::sha256d::Hash,
    },
}

#[derive(Debug)]
enum PostSyncState {
    Due(PostSyncDownload),
    Outstanding {
        download: PostSyncDownload,
        sent: std::time::Instant,
        tip: bitcoin_hashes::sha256d::Hash,
    },
    Synced,
}

#[derive(Debug)]
enum PostSyncTick {
    Outstanding {
        sent: std::time::Instant,
        get_headers: Option<crate::protocol::GetHeaders>,
    },
    Synced(crate::chain::Tip),
}

#[derive(Debug)]
enum Answer<D> {
    Next(Option<D>),
    Skipped(D),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingBlockReply {
    hash: bitcoin_hashes::sha256d::Hash,
    kind: crate::protocol::GetDataKind,
}

#[derive(Debug)]
enum SendHeadersState {
    Unsent,
    Sent {
        pending_replies: Vec<PendingBlockReply>,
    },
}

const PENDING_BLOCK_REPLIES_MAX: usize = 2 * BLOCKS_WINDOW_MAX;

impl SendHeadersState {
    fn is_sent(&self) -> bool {
        matches!(self, Self::Sent { .. })
    }

    fn has_pending_reply(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        matches!(
            self,
            Self::Sent { pending_replies }
                if pending_replies.iter().any(|entry| entry.hash == hash)
        )
    }

    fn record_request(&mut self, request: &crate::protocol::GetData) -> Result<(), PeerError> {
        assert!(request.count() >= 1);
        let Self::Sent { pending_replies } = self else {
            unreachable!("sendheaders must be sent before requesting blocks");
        };
        if pending_replies.len() + request.count() > PENDING_BLOCK_REPLIES_MAX {
            return Err(PeerError::TooManyPendingBlockReplies);
        }
        let kind = request.kind();
        pending_replies.extend(
            request
                .hashes()
                .copied()
                .map(|hash| PendingBlockReply { hash, kind }),
        );
        assert!(pending_replies.len() <= PENDING_BLOCK_REPLIES_MAX);
        Ok(())
    }

    fn request(
        self,
        get_data: Option<crate::protocol::GetData>,
    ) -> Result<(Self, SyncedAction), PeerError> {
        let first = matches!(self, Self::Unsent);
        let mut pending_replies = match self {
            Self::Unsent => Vec::new(),
            Self::Sent { pending_replies } => pending_replies,
        };
        if let Some(request) = &get_data {
            if pending_replies.len() + request.count() > PENDING_BLOCK_REPLIES_MAX {
                return Err(PeerError::TooManyPendingBlockReplies);
            }
            let kind = request.kind();
            pending_replies.extend(
                request
                    .hashes()
                    .copied()
                    .map(|hash| PendingBlockReply { hash, kind }),
            );
        }
        let action = if first {
            SyncedAction::SendHeaders(get_data)
        } else {
            get_data.map_or(SyncedAction::None, SyncedAction::GetData)
        };
        Ok((Self::Sent { pending_replies }, action))
    }

    fn take_reply(&mut self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        let Self::Sent { pending_replies } = self else {
            return false;
        };
        if let Some(index) = pending_replies
            .iter()
            .position(|pending| pending.hash == hash)
        {
            pending_replies.swap_remove(index);
            true
        } else {
            false
        }
    }

    fn take_compact_reply(&mut self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.take_reply_of_kind(hash, crate::protocol::GetDataKind::CompactBlock)
    }

    fn take_reply_of_kind(
        &mut self,
        hash: bitcoin_hashes::sha256d::Hash,
        kind: crate::protocol::GetDataKind,
    ) -> bool {
        let Self::Sent { pending_replies } = self else {
            return false;
        };
        if let Some(index) = pending_replies
            .iter()
            .position(|pending| pending.hash == hash && pending.kind == kind)
        {
            pending_replies.swap_remove(index);
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
enum InitialDownload {
    BelowMinimum(crate::headerssync::Salt),
    Presync(Box<crate::headerssync::Presync>),
    Redownload(Box<crate::headerssync::Redownload>),
    PostSync(PostSyncDownload),
}

#[derive(Debug)]
enum PostSyncDownload {
    Chain,
    Branch(Box<crate::chain::Branch>),
    BranchPresync(Box<BranchPresync>),
    BranchRedownload(Box<BranchRedownload>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Progress {
    chain_id: crate::chain::ChainId,
    tip: crate::chain::Tip,
    low_work_download: Option<LowWorkDownload>,
    utxo: crate::utxo::UtxoSummary,
    forest: crate::utxo::UtxoForestMetrics,
    blocks_connected: u64,
    invalidation_epoch: u64,
    blocks_in_flight: usize,
    peer_stall: Option<TrackedStall>,
}

impl Progress {
    #[cfg(test)]
    pub(crate) fn on_chain(chain: &crate::chain::Chain) -> Progress {
        Progress::from_chain(chain, None)
    }

    pub(crate) fn from_snapshot(
        snapshot: crate::chain::ChainSnapshot,
        low_work_download: Option<LowWorkDownload>,
    ) -> Progress {
        Progress::from_snapshot_with_peer(snapshot, low_work_download, 0, None)
    }

    pub(crate) fn from_snapshot_with_peer(
        snapshot: crate::chain::ChainSnapshot,
        low_work_download: Option<LowWorkDownload>,
        blocks_in_flight: usize,
        peer_stall: Option<TrackedStall>,
    ) -> Progress {
        Progress::new(
            snapshot.chain_id(),
            snapshot.tip(),
            low_work_download,
            snapshot.utxo(),
            snapshot.forest(),
            snapshot.blocks_connected(),
            snapshot.invalidation_epoch(),
            blocks_in_flight,
            peer_stall,
        )
    }

    #[cfg(test)]
    pub(crate) fn from_chain(
        chain: &crate::chain::Chain,
        low_work_download: Option<LowWorkDownload>,
    ) -> Progress {
        Progress::from_chain_with_peer(chain, low_work_download, 0, None)
    }

    #[cfg(test)]
    pub(crate) fn from_chain_with_peer(
        chain: &crate::chain::Chain,
        low_work_download: Option<LowWorkDownload>,
        blocks_in_flight: usize,
        peer_stall: Option<TrackedStall>,
    ) -> Progress {
        Progress::from_chain_access(chain, low_work_download, blocks_in_flight, peer_stall)
    }

    fn from_chain_access(
        chain: &impl crate::chain::ChainAccess,
        low_work_download: Option<LowWorkDownload>,
        blocks_in_flight: usize,
        peer_stall: Option<TrackedStall>,
    ) -> Progress {
        Progress::new(
            chain.id(),
            chain.tip(),
            low_work_download,
            chain.utxo_summary(),
            chain.forest_metrics(),
            chain.blocks_connected(),
            chain.invalidation_epoch(),
            blocks_in_flight,
            peer_stall,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of Progress"
    )]
    fn new(
        chain_id: crate::chain::ChainId,
        tip: crate::chain::Tip,
        low_work_download: Option<LowWorkDownload>,
        utxo: crate::utxo::UtxoSummary,
        forest: crate::utxo::UtxoForestMetrics,
        blocks_connected: u64,
        invalidation_epoch: u64,
        blocks_in_flight: usize,
        peer_stall: Option<TrackedStall>,
    ) -> Progress {
        assert!(utxo.height() <= tip.height());
        assert!(blocks_connected >= u64::try_from(utxo.height()).expect("usize fits in u64"));
        assert!(blocks_in_flight <= crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW);
        forest.counters.assert_invariants();
        if utxo.height() == 0 {
            assert_eq!(forest.nursery_bytes, 0);
        }
        Progress {
            chain_id,
            tip,
            low_work_download,
            utxo,
            forest,
            blocks_connected,
            invalidation_epoch,
            blocks_in_flight,
            peer_stall,
        }
    }

    pub(crate) fn chain_id(self) -> crate::chain::ChainId {
        self.chain_id
    }

    pub(crate) fn tip(self) -> crate::chain::Tip {
        self.tip
    }

    pub(crate) fn low_work_download(self) -> Option<LowWorkDownload> {
        self.low_work_download
    }

    pub(crate) fn utxo(self) -> crate::utxo::UtxoSummary {
        self.utxo
    }

    pub(crate) fn forest(self) -> crate::utxo::UtxoForestMetrics {
        self.forest
    }

    pub(crate) fn blocks_connected(self) -> u64 {
        self.blocks_connected
    }

    pub(crate) fn invalidation_epoch(self) -> u64 {
        self.invalidation_epoch
    }

    pub(crate) fn blocks_in_flight(self) -> usize {
        self.blocks_in_flight
    }

    pub(crate) fn peer_stall(self) -> Option<TrackedStall> {
        self.peer_stall
    }

    pub(crate) fn peer_stall_seconds_at(self, now: std::time::Instant) -> u64 {
        self.peer_stall
            .map_or(0, |stall| stall.elapsed_at(now).as_secs())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LowWorkDownload {
    Presync(std::num::NonZeroUsize),
    Redownload(usize),
}

#[derive(Debug)]
struct BranchPresync {
    start: crate::chain::SyncStart,
    presync: crate::headerssync::Presync,
}

#[derive(Debug)]
struct BranchRedownload {
    start: crate::chain::SyncStart,
    redownload: crate::headerssync::Redownload,
    released: Vec<crate::block::BlockHeader>,
}

fn hash_locator(
    chain: &impl crate::chain::ChainAccess,
    last: bitcoin_hashes::sha256d::Hash,
) -> Vec<bitcoin_hashes::sha256d::Hash> {
    let genesis = chain.network().genesis().hash();
    let mut locator = vec![last];
    if last != genesis {
        locator.push(genesis);
    }
    assert_eq!(locator.first(), Some(&last));
    assert_eq!(locator.last(), Some(&genesis));
    locator
}

impl PostSyncDownload {
    fn on_tip(
        chain: &impl crate::chain::ChainAccess,
        work_min: crate::pow::Work,
    ) -> PostSyncDownload {
        assert!(chain.tip().work() >= work_min);
        PostSyncDownload::Chain
    }

    fn locator(
        &self,
        chain: &impl crate::chain::ChainAccess,
    ) -> Vec<bitcoin_hashes::sha256d::Hash> {
        self.branch_hash()
            .map_or_else(|| chain.locator(), |last| hash_locator(chain, last))
    }

    fn branch_hash(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        match self {
            PostSyncDownload::Chain => None,
            PostSyncDownload::Branch(branch) => Some(branch.last_hash()),
            PostSyncDownload::BranchPresync(sync) => Some(sync.presync.last_hash()),
            PostSyncDownload::BranchRedownload(sync) => Some(sync.redownload.last_hash()),
        }
    }

    fn low_work_download_at(&self, tip_height: usize) -> Option<LowWorkDownload> {
        match self {
            PostSyncDownload::BranchPresync(sync) => {
                if sync.start.height() >= tip_height {
                    return None;
                }
                Some(LowWorkDownload::Presync(sync.presync.height()))
            }
            PostSyncDownload::BranchRedownload(sync) => {
                if sync.start.height() >= tip_height {
                    return None;
                }
                assert_eq!(sync.redownload.released_count(), sync.released.len());
                Some(LowWorkDownload::Redownload(sync.redownload.height()))
            }
            PostSyncDownload::Chain | PostSyncDownload::Branch(_) => None,
        }
    }

    fn is_answered_by(
        &self,
        chain: &impl crate::chain::ChainAccess,
        headers: &crate::protocol::Headers,
    ) -> bool {
        match self {
            PostSyncDownload::Chain => true,
            PostSyncDownload::Branch(_)
            | PostSyncDownload::BranchPresync(_)
            | PostSyncDownload::BranchRedownload(_) => headers
                .first()
                .is_none_or(|first| self.locator(chain).contains(&first.prev)),
        }
    }
}

impl InitialDownload {
    fn locator(
        &self,
        chain: &impl crate::chain::ChainAccess,
    ) -> Vec<bitcoin_hashes::sha256d::Hash> {
        self.branch_hash()
            .map_or_else(|| chain.locator(), |last| hash_locator(chain, last))
    }

    fn branch_hash(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        match self {
            InitialDownload::BelowMinimum(_) => None,
            InitialDownload::Presync(presync) => Some(presync.last_hash()),
            InitialDownload::Redownload(redownload) => Some(redownload.last_hash()),
            InitialDownload::PostSync(download) => download.branch_hash(),
        }
    }

    fn low_work_download_at(&self, tip_height: usize) -> Option<LowWorkDownload> {
        match self {
            InitialDownload::Presync(presync) => {
                assert_eq!(tip_height, presync.start_height());
                Some(LowWorkDownload::Presync(presync.height()))
            }
            InitialDownload::Redownload(redownload) => {
                assert_eq!(tip_height, redownload.released_height());
                Some(LowWorkDownload::Redownload(redownload.height()))
            }
            InitialDownload::BelowMinimum(_) => None,
            InitialDownload::PostSync(download) => download.low_work_download_at(tip_height),
        }
    }

    fn is_answered_by(
        &self,
        chain: &impl crate::chain::ChainAccess,
        headers: &crate::protocol::Headers,
    ) -> bool {
        headers
            .first()
            .is_none_or(|first| self.locator(chain).contains(&first.prev))
    }
}

type BlockRequestTick = (
    Option<crate::protocol::GetData>,
    Option<std::time::Instant>,
    Option<StallWarning>,
);

impl<C: crate::chain::ChainAccess> ChainWithOptionalBlocks<'_, '_, C> {
    fn apply_reorg(&mut self, fork_height: usize) {
        if let Some(reorg) = self.reorg.as_deref_mut() {
            let connected_height = self.chain.connected_height();
            assert!(connected_height <= fork_height);
            reorg.reorg(fork_height, connected_height);
        }
    }

    fn apply_reorg_if_needed(&mut self, extended: &crate::chain::Extended) {
        if let crate::chain::Extended::Reorged { fork_height, .. } = *extended {
            self.apply_reorg(fork_height);
        }
    }
}

pub(crate) trait ChainStore {
    type Chain: crate::chain::ChainAccess;

    fn chain(&self) -> &Self::Chain;

    fn prepare_extend_on_locator(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Option<crate::chain::ExtendStep>, crate::chain::ExtendError>;

    fn prepare_extend_branch(
        &mut self,
        branch: crate::chain::Branch,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<crate::chain::ExtendStep, crate::chain::ExtendError>;

    fn prepare_extend_low_work_branch(
        &mut self,
        start: crate::chain::SyncStart,
        headers: Vec<crate::block::BlockHeader>,
        full: bool,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<crate::chain::ExtendStep, crate::chain::ExtendError>;

    fn finish_extended(
        &mut self,
        token: crate::chain::PendingCommitToken<crate::chain::CommittedExtended>,
        completed: crate::chain::CompletedStoreCommit,
    ) -> Result<crate::chain::CommittedExtended, crate::chain::ExtendError>;
}

#[cfg(test)]
impl ChainStore for crate::chain::Chain {
    type Chain = crate::chain::Chain;
    fn chain(&self) -> &crate::chain::Chain {
        self
    }

    fn prepare_extend_on_locator(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Option<crate::chain::ExtendStep>, crate::chain::ExtendError> {
        crate::chain::Chain::prepare_extend_on_locator(self, headers, clock, work_min)
    }

    fn prepare_extend_branch(
        &mut self,
        branch: crate::chain::Branch,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<crate::chain::ExtendStep, crate::chain::ExtendError> {
        crate::chain::Chain::prepare_extend_branch(self, branch, headers, clock, work_min)
    }

    fn prepare_extend_low_work_branch(
        &mut self,
        start: crate::chain::SyncStart,
        headers: Vec<crate::block::BlockHeader>,
        full: bool,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<crate::chain::ExtendStep, crate::chain::ExtendError> {
        crate::chain::Chain::prepare_extend_low_work_branch(
            self, start, headers, full, clock, work_min,
        )
    }

    fn finish_extended(
        &mut self,
        token: crate::chain::PendingCommitToken<crate::chain::CommittedExtended>,
        completed: crate::chain::CompletedStoreCommit,
    ) -> Result<crate::chain::CommittedExtended, crate::chain::ExtendError> {
        crate::chain::Chain::finish_header_commit(self, token, completed)
    }
}

impl ChainStore for crate::chain::ChainInner {
    type Chain = crate::chain::ChainInner;

    fn chain(&self) -> &crate::chain::ChainInner {
        self
    }

    fn prepare_extend_on_locator(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Option<crate::chain::ExtendStep>, crate::chain::ExtendError> {
        crate::chain::ChainInner::prepare_extend_on_locator(self, headers, clock, work_min)
    }

    fn prepare_extend_branch(
        &mut self,
        branch: crate::chain::Branch,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<crate::chain::ExtendStep, crate::chain::ExtendError> {
        crate::chain::ChainInner::prepare_extend_branch(self, branch, headers, clock, work_min)
    }

    fn prepare_extend_low_work_branch(
        &mut self,
        start: crate::chain::SyncStart,
        headers: Vec<crate::block::BlockHeader>,
        full: bool,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<crate::chain::ExtendStep, crate::chain::ExtendError> {
        crate::chain::ChainInner::prepare_extend_low_work_branch(
            self, start, headers, full, clock, work_min,
        )
    }

    fn finish_extended(
        &mut self,
        token: crate::chain::PendingCommitToken<crate::chain::CommittedExtended>,
        completed: crate::chain::CompletedStoreCommit,
    ) -> Result<crate::chain::CommittedExtended, crate::chain::ExtendError> {
        crate::chain::ChainInner::finish_header_commit(self, token, completed)
    }
}

impl<C: crate::chain::ChainAccess + ChainStore<Chain = C>> ChainStore
    for ChainWithOptionalBlocks<'_, '_, C>
{
    type Chain = C;

    fn chain(&self) -> &C {
        self.chain
    }

    fn prepare_extend_on_locator(
        &mut self,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<Option<crate::chain::ExtendStep>, crate::chain::ExtendError> {
        let step = self
            .chain
            .prepare_extend_on_locator(headers, clock, work_min)?;
        if let Some(crate::chain::ExtendStep::Done(extended)) = &step {
            self.apply_reorg_if_needed(extended);
        }
        Ok(step)
    }

    fn prepare_extend_branch(
        &mut self,
        branch: crate::chain::Branch,
        headers: crate::protocol::Headers,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<crate::chain::ExtendStep, crate::chain::ExtendError> {
        let step = self
            .chain
            .prepare_extend_branch(branch, headers, clock, work_min)?;
        if let crate::chain::ExtendStep::Done(extended) = &step {
            self.apply_reorg_if_needed(extended);
        }
        Ok(step)
    }

    fn prepare_extend_low_work_branch(
        &mut self,
        start: crate::chain::SyncStart,
        headers: Vec<crate::block::BlockHeader>,
        full: bool,
        clock: u64,
        work_min: crate::pow::Work,
    ) -> Result<crate::chain::ExtendStep, crate::chain::ExtendError> {
        let step = self
            .chain
            .prepare_extend_low_work_branch(start, headers, full, clock, work_min)?;
        if let crate::chain::ExtendStep::Done(extended) = &step {
            self.apply_reorg_if_needed(extended);
        }
        Ok(step)
    }

    fn finish_extended(
        &mut self,
        token: crate::chain::PendingCommitToken<crate::chain::CommittedExtended>,
        completed: crate::chain::CompletedStoreCommit,
    ) -> Result<crate::chain::CommittedExtended, crate::chain::ExtendError> {
        let committed = self.chain.finish_header_commit(token, completed)?;
        if let crate::chain::CommittedExtended::Reorged { fork_height, .. } = committed {
            self.apply_reorg(fork_height);
        }
        Ok(committed)
    }
}

impl SyncingState {
    pub(crate) fn take_waiting_state(
        &mut self,
        salt: crate::headerssync::Salt,
        timestamp: i64,
    ) -> WaitingState {
        WaitingState {
            activity: std::mem::take(&mut self.activity),
            salt,
            timestamp,
        }
    }

    pub(crate) fn new(
        chain: &impl crate::chain::ChainAccess,
        work_min: crate::pow::Work,
        salt: crate::headerssync::Salt,
        timestamp: i64,
    ) -> SyncingState {
        Self::with_activity(PeerActivity::default(), chain, work_min, salt, timestamp)
    }

    fn with_activity(
        activity: PeerActivity,
        chain: &impl crate::chain::ChainAccess,
        work_min: crate::pow::Work,
        salt: crate::headerssync::Salt,
        timestamp: i64,
    ) -> SyncingState {
        let (download, salt) = if chain.tip().work() < work_min {
            (InitialDownload::BelowMinimum(salt), None)
        } else {
            (
                InitialDownload::PostSync(PostSyncDownload::on_tip(chain, work_min)),
                Some(salt),
            )
        };
        let sync_timer =
            HeadersSyncTimer::Unstarted(headers_sync_timeout(timestamp, chain.tip_time()));
        SyncingState {
            activity,
            sync: InitialSync::Due(download),
            sync_timer,
            work_min,
            salt,
            branch_tip: None,
            best: None,
        }
    }

    pub(crate) fn low_work_download(
        &self,
        chain: &impl crate::chain::ChainAccess,
    ) -> Option<LowWorkDownload> {
        self.low_work_download_at(chain.tip().height())
    }

    pub(crate) fn low_work_download_at(&self, tip_height: usize) -> Option<LowWorkDownload> {
        match &self.sync {
            InitialSync::Due(download) | InitialSync::Outstanding { download, .. } => {
                download.low_work_download_at(tip_height)
            }
        }
    }

    pub(crate) fn wants_compact_block_announce(&self) -> bool {
        self.activity.wants_compact_block_announce()
    }

    pub(crate) fn prefers_headers(&self) -> bool {
        self.activity.prefers_headers()
    }

    pub(crate) fn last_announced_tip(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.activity.last_announced_tip()
    }

    pub(crate) fn record_announced_tip(&mut self, hash: bitcoin_hashes::sha256d::Hash) {
        self.activity.record_announced_tip(hash);
    }

    pub(crate) fn progress(
        &self,
        chain: &impl crate::chain::ChainAccess,
        now: std::time::Instant,
    ) -> Progress {
        let low_work_download = self.low_work_download(chain);
        let peer_stall = self
            .active_stall(now)
            .map(|warning| TrackedStall::new(warning, std::time::Instant::now()));
        Progress::from_chain_access(chain, low_work_download, 0, peer_stall)
    }

    pub(crate) fn on_reorg(&mut self, fork_height: usize) {
        assert!(fork_height < usize::MAX);
        if let Some(best) = &mut self.best {
            best.height = best.height.min(fork_height);
        }
    }

    pub(crate) fn ping_time(&self) -> Option<std::time::Duration> {
        self.activity.ping.last_rtt()
    }

    pub(crate) fn compact_block_v2(&self) -> CompactBlockV2Mode {
        self.activity.compact_block_v2()
    }

    pub(crate) fn request_ping(
        &mut self,
        now: std::time::Instant,
        nonce: u64,
    ) -> Option<(u64, std::time::Instant)> {
        self.activity.request_ping(now, nonce)
    }

    pub(crate) fn active_stall(&self, now: std::time::Instant) -> Option<StallWarning> {
        self.activity
            .ping
            .stall_elapsed(now)
            .map(|elapsed| StallWarning::new(StallKind::Ping, elapsed))
    }

    pub(crate) fn receive_local(
        mut self,
        message: &crate::transport::Message,
        now: std::time::Instant,
    ) -> Result<LocalReceive<Self>, PeerError> {
        self.activity
            .receive_local(message, now, LocalBlockPolicy::Unsolicited)
            .map(|received| received.with_state(self))
    }

    pub(crate) fn receive_step<C: crate::chain::ChainAccess + ChainStore<Chain = C>>(
        self,
        chain: &mut C,
        reorg: Option<&mut dyn BlockReorg>,
        message: &crate::transport::Message,
        clock: u64,
        now: std::time::Instant,
    ) -> Result<SyncingStateStep, PeerError> {
        match self.receive_local(message, now)? {
            LocalReceive::NoReply(state) => {
                Ok(SyncingStateStep::Done(SyncingStateReceived::NoReply(state)))
            }
            LocalReceive::Pong(state, nonce) => Ok(SyncingStateStep::Done(
                SyncingStateReceived::Pong(state, nonce),
            )),
            LocalReceive::NeedsChain(state) => state.receive_headers(chain, reorg, message, clock),
        }
    }

    fn receive_headers<C: crate::chain::ChainAccess + ChainStore<Chain = C>>(
        self,
        chain: &mut C,
        reorg: Option<&mut dyn BlockReorg>,
        message: &crate::transport::Message,
        clock: u64,
    ) -> Result<SyncingStateStep, PeerError> {
        assert_eq!(message.msg_type(), crate::protocol::HEADERS);

        let mut input = message.payload();
        let headers = crate::protocol::Headers::decode(&mut input).map_err(PeerError::Headers)?;
        let headers_count = headers.as_slice().len();
        let last = headers.last().map(crate::block::BlockHeader::hash);
        let SyncingState {
            mut activity,
            sync,
            mut sync_timer,
            work_min,
            mut salt,
            mut branch_tip,
            best,
        } = self;
        let next = match sync {
            InitialSync::Outstanding {
                download,
                sent,
                tip,
            } => {
                activity.check_headers(
                    chain,
                    &headers,
                    &[
                        Some(tip),
                        branch_tip.map(|t| t.hash()),
                        download.branch_hash(),
                    ],
                )?;
                if chain.tip().hash() != tip {
                    match download {
                        InitialDownload::PostSync(post_download) => {
                            let mut store = ChainWithOptionalBlocks { chain, reorg };
                            let mut context = PostSyncContext {
                                chain: &mut store,
                                work_min,
                                salt: &mut salt,
                                branch_tip: &mut branch_tip,
                            };
                            match context.receive_stale_answer(
                                best,
                                post_download,
                                headers,
                                clock,
                            )? {
                                PostSyncAnswer::Ready(Answer::Next(next)) => {
                                    sync_timer.record_headers(headers_count);
                                    next.map(InitialDownload::PostSync)
                                }
                                PostSyncAnswer::Ready(Answer::Skipped(_)) => {
                                    Some(InitialDownload::PostSync(PostSyncDownload::on_tip(
                                        store.chain(),
                                        work_min,
                                    )))
                                }
                                PostSyncAnswer::Pending(token, commit) => {
                                    sync_timer.record_headers(headers_count);
                                    return Ok(SyncingStateStep::Commit(
                                        PendingSyncingStateCommit {
                                            activity,
                                            sync_timer,
                                            work_min,
                                            salt,
                                            branch_tip,
                                            best,
                                            last,
                                            kind: SyncingCommitKind::PostSync { token },
                                        },
                                        commit,
                                    ));
                                }
                            }
                        }
                        InitialDownload::BelowMinimum(_)
                        | InitialDownload::Presync(_)
                        | InitialDownload::Redownload(_) => {
                            assert_eq!(chain.tip().hash(), tip);
                            unreachable!("initial low-work sync tip matches chain tip");
                        }
                    }
                } else {
                    match receive_initial_answer(
                        chain,
                        reorg,
                        work_min,
                        &mut salt,
                        &mut branch_tip,
                        download,
                        headers,
                        clock,
                    )? {
                        InitialAnswer::Ready(Answer::Next(next)) => {
                            sync_timer.record_headers(headers_count);
                            next
                        }
                        InitialAnswer::Ready(Answer::Skipped(download)) => {
                            let best = best_after(best, last, chain);
                            let state = SyncingState {
                                activity,
                                sync: InitialSync::Outstanding {
                                    download,
                                    sent,
                                    tip,
                                },
                                sync_timer,
                                work_min,
                                salt,
                                branch_tip,
                                best,
                            };
                            return Ok(SyncingStateStep::Done(SyncingStateReceived::NoReply(
                                state,
                            )));
                        }
                        InitialAnswer::Pending(kind, commit) => {
                            sync_timer.record_headers(headers_count);
                            return Ok(SyncingStateStep::Commit(
                                PendingSyncingStateCommit {
                                    activity,
                                    sync_timer,
                                    work_min,
                                    salt,
                                    branch_tip,
                                    best,
                                    last,
                                    kind,
                                },
                                commit,
                            ));
                        }
                    }
                }
            }
            InitialSync::Due(_) => return Err(PeerError::UnsolicitedHeaders),
        };
        let best = best_after(best, last, chain);
        Ok(SyncingStateStep::Done(finish_syncing_state_headers(
            activity, sync_timer, chain, work_min, salt, branch_tip, best, next,
        )))
    }

    pub(crate) fn tick_local(
        self,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<SyncingLocalTick, PeerError> {
        match self.sync {
            InitialSync::Due(_) => Ok(SyncingLocalTick::NeedsChain(self)),
            InitialSync::Outstanding { sent, .. } => {
                let (state, outbound, wake) = self.tick_outstanding(sent, None, now, nonce)?;
                Ok(SyncingLocalTick::Done(state, outbound, wake))
            }
        }
    }

    pub(crate) fn tick(
        self,
        chain: &impl crate::chain::ChainAccess,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<(SyncingState, SyncingOutbound, std::time::Instant), PeerError> {
        match self.sync {
            InitialSync::Due(download) => {
                let tip = chain.tip();
                let locator =
                    if matches!(download, InitialDownload::PostSync(PostSyncDownload::Chain))
                        && is_behind(self.best, tip)
                    {
                        locator_below_tip(chain)
                    } else {
                        download.locator(chain)
                    };
                let get_headers = crate::protocol::GetHeaders::new(locator);
                let state = SyncingState {
                    sync: InitialSync::Outstanding {
                        download,
                        sent: now,
                        tip: tip.hash(),
                    },
                    ..self
                };
                state.tick_outstanding(now, Some(get_headers), now, nonce)
            }
            InitialSync::Outstanding { sent, .. } => self.tick_outstanding(sent, None, now, nonce),
        }
    }

    fn tick_outstanding(
        mut self,
        headers_sent: std::time::Instant,
        get_headers: Option<crate::protocol::GetHeaders>,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<(SyncingState, SyncingOutbound, std::time::Instant), PeerError> {
        assert!(!matches!(self.sync, InitialSync::Due(_)));
        assert!(headers_sent <= now);
        let (ping, ping_nonce, ping_wake, ping_stall) = self.activity.ping.tick(now, nonce)?;
        self.activity.ping = ping;
        let headers_wake = headers_sent + HEADERS_TIMEOUT;
        if now >= headers_wake {
            return Err(PeerError::HeadersTimeout);
        }
        let (sync_timer, sync_wake) = self.sync_timer.tick(now)?;
        self.sync_timer = sync_timer;
        let wake = headers_wake.min(ping_wake).min(sync_wake);
        assert!(wake > now);
        let outbound = SyncingOutbound {
            ping: ping_nonce,
            get_headers,
            stall: ping_stall,
        };
        Ok((self, outbound, wake))
    }
}

impl SyncedState {
    pub(crate) fn take_waiting_state(
        &mut self,
        salt: crate::headerssync::Salt,
        timestamp: i64,
    ) -> WaitingState {
        WaitingState {
            activity: std::mem::take(&mut self.activity),
            salt,
            timestamp,
        }
    }

    pub(crate) fn new_inbound(
        work_min: crate::pow::Work,
        salt: crate::headerssync::Salt,
    ) -> SyncedState {
        SyncedState {
            activity: PeerActivity::default(),
            sync: PostSyncState::Synced,
            send_headers: SendHeadersState::Unsent,
            work_min,
            salt: Some(salt),
            branch_tip: None,
            chain_sync: ChainSync::passive(),
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn low_work_download(
        &self,
        chain: &impl crate::chain::ChainAccess,
    ) -> Option<LowWorkDownload> {
        self.low_work_download_at(chain.tip().height())
    }

    pub(crate) fn low_work_download_at(&self, tip_height: usize) -> Option<LowWorkDownload> {
        match &self.sync {
            PostSyncState::Due(download) | PostSyncState::Outstanding { download, .. } => {
                download.low_work_download_at(tip_height)
            }
            PostSyncState::Synced => None,
        }
    }

    pub(crate) fn best(&self) -> Option<PeerBest> {
        self.chain_sync.best
    }

    #[cfg(test)]
    pub(crate) fn best_work(&self) -> Option<crate::pow::Work> {
        self.chain_sync.best.map(PeerBest::work)
    }

    pub(crate) fn on_reorg(&mut self, fork_height: usize) {
        assert!(fork_height < usize::MAX);
        if let Some(best) = &mut self.chain_sync.best {
            best.height = best.height.min(fork_height);
        }
    }

    pub(crate) fn request_headers_resync(&mut self) {
        if matches!(self.sync, PostSyncState::Synced) {
            self.sync = PostSyncState::Due(PostSyncDownload::Chain);
        }
    }

    pub(crate) fn is_synced(&self) -> bool {
        matches!(self.sync, PostSyncState::Synced)
    }

    pub(crate) fn has_losing_branch_tip(&self) -> bool {
        self.branch_tip.is_some()
    }

    pub(crate) fn has_sent_headers(&self) -> bool {
        self.send_headers.is_sent()
    }

    pub(crate) fn has_pending_block_reply(&self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.send_headers.has_pending_reply(hash)
    }

    pub(crate) fn supports_compact_block_v2(&self) -> bool {
        self.activity.supports_compact_block_v2()
    }

    pub(crate) fn compact_block_v2(&self) -> CompactBlockV2Mode {
        self.activity.compact_block_v2()
    }

    pub(crate) fn wants_compact_block_announce(&self) -> bool {
        self.activity.wants_compact_block_announce()
    }

    pub(crate) fn prefers_headers(&self) -> bool {
        self.activity.prefers_headers()
    }

    pub(crate) fn last_announced_tip(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.activity.last_announced_tip()
    }

    pub(crate) fn record_announced_tip(&mut self, hash: bitcoin_hashes::sha256d::Hash) {
        self.activity.record_announced_tip(hash);
    }

    pub(crate) fn record_block_request(
        &mut self,
        request: &crate::protocol::GetData,
    ) -> Result<(), PeerError> {
        self.send_headers.record_request(request)
    }

    pub(crate) fn take_compact_reply(&mut self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.send_headers.take_compact_reply(hash)
    }

    pub(crate) fn take_witness_reply(&mut self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.send_headers
            .take_reply_of_kind(hash, crate::protocol::GetDataKind::WitnessBlock)
    }

    pub(crate) fn take_block_reply(&mut self, hash: bitcoin_hashes::sha256d::Hash) -> bool {
        self.send_headers.take_reply(hash)
    }

    pub(crate) fn receive_block_header<'m>(
        &mut self,
        message: &'m crate::transport::Message,
        now: std::time::Instant,
        take_compact_partial: impl FnOnce(bitcoin_hashes::sha256d::Hash) -> bool,
    ) -> Result<Option<(crate::block::BlockHeader, &'m [u8])>, PeerError> {
        assert_eq!(message.msg_type(), crate::protocol::BLOCK);
        let mut input = message.payload();
        let header = crate::block::BlockHeader::decode(&mut input).map_err(PeerError::Block)?;
        let hash = header.hash();
        let expected = self.send_headers.take_reply(hash);
        let had_partial = take_compact_partial(hash);
        if !expected && !had_partial {
            self.activity.unsolicited_block(now)?;
            return Ok(None);
        }
        Ok(Some((header, input)))
    }

    pub(crate) fn receive_compact_block_header(
        &mut self,
        header: crate::block::BlockHeader,
        high_bandwidth: HighBandwidthReceiveMode,
        now: std::time::Instant,
    ) -> Result<CompactBlockHeaderReceipt, PeerError> {
        if self.send_headers.take_compact_reply(header.hash()) {
            return Ok(CompactBlockHeaderReceipt::Requested);
        }
        if self.is_synced() && self.activity.supports_compact_block_v2() {
            match high_bandwidth {
                HighBandwidthReceiveMode::Active => {
                    return Ok(CompactBlockHeaderReceipt::UnsolicitedHighBandwidth);
                }
                HighBandwidthReceiveMode::DemotedGrace => {
                    self.activity.unsolicited_block(now)?;
                    return Ok(CompactBlockHeaderReceipt::DemotedHeaderOnly);
                }
                HighBandwidthReceiveMode::Disabled => {}
            }
        }
        self.activity.unsolicited_block(now)?;
        Ok(CompactBlockHeaderReceipt::Ignored)
    }

    pub(crate) fn record_unsolicited_block(
        &mut self,
        now: std::time::Instant,
    ) -> Result<(), PeerError> {
        self.activity.unsolicited_block(now)
    }

    pub(crate) fn ping_time(&self) -> Option<std::time::Duration> {
        self.activity.ping.last_rtt()
    }

    pub(crate) fn request_ping(
        &mut self,
        now: std::time::Instant,
        nonce: u64,
    ) -> Option<(u64, std::time::Instant)> {
        self.activity.request_ping(now, nonce)
    }

    pub(crate) fn active_stall(
        &self,
        blocks: Option<&Blocks>,
        now: std::time::Instant,
    ) -> Option<StallWarning> {
        let candidates = [
            blocks
                .and_then(|blocks| blocks.stall_elapsed(now))
                .map(|elapsed| StallWarning::new(StallKind::Block, elapsed)),
            self.activity
                .ping
                .stall_elapsed(now)
                .map(|elapsed| StallWarning::new(StallKind::Ping, elapsed)),
            self.chain_sync
                .stall_elapsed(now)
                .map(|elapsed| StallWarning::new(StallKind::ChainSync, elapsed)),
        ];
        candidates
            .into_iter()
            .flatten()
            .max_by_key(|stall| stall.elapsed())
    }

    pub(crate) fn receive_local_non_block(
        mut self,
        message: &crate::transport::Message,
        now: std::time::Instant,
    ) -> Result<LocalReceive<Self>, PeerError> {
        let block_policy = LocalBlockPolicy::NonBlock {
            block_inv_needs_chain: matches!(self.sync, PostSyncState::Synced),
        };
        self.activity
            .receive_local(message, now, block_policy)
            .map(|received| received.with_state(self))
    }

    pub(crate) fn receive_step_non_block<C: crate::chain::ChainAccess + ChainStore<Chain = C>>(
        self,
        chain: &mut C,
        reorg: &mut dyn BlockReorg,
        message: &crate::transport::Message,
        clock: u64,
        now: std::time::Instant,
    ) -> Result<SyncedStateStep, PeerError> {
        match self.receive_local_non_block(message, now)? {
            LocalReceive::NoReply(state) => {
                Ok(SyncedStateStep::Done(state, SyncedReceived::NoReply))
            }
            LocalReceive::Pong(state, nonce) => {
                Ok(SyncedStateStep::Done(state, SyncedReceived::Pong(nonce)))
            }
            LocalReceive::NeedsChain(state) => {
                let msg_type = message.msg_type();
                if msg_type == crate::protocol::HEADERS {
                    state.receive_headers(chain, reorg, message, clock)
                } else if msg_type == crate::protocol::INV {
                    assert!(matches!(state.sync, PostSyncState::Synced));
                    let sync = PostSyncState::Due(PostSyncDownload::on_tip(chain, state.work_min));
                    Ok(SyncedStateStep::Done(
                        SyncedState { sync, ..state },
                        SyncedReceived::NoReply,
                    ))
                } else {
                    unreachable!("only headers and block inv require chain access");
                }
            }
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn receive_step<C: crate::chain::ChainAccess + ChainStore<Chain = C>>(
        mut self,
        chain: &mut C,
        blocks: &mut Blocks,
        accept_blocks: bool,
        message: &crate::transport::Message,
        clock: u64,
        now: std::time::Instant,
    ) -> Result<SyncedStateStep, PeerError> {
        let msg_type = message.msg_type();
        if msg_type == crate::protocol::BLOCK {
            let received = receive_block_message(
                chain,
                accept_blocks.then_some(blocks),
                message,
                &mut self.send_headers,
                &mut self.activity,
                now,
            )?;
            Ok(SyncedStateStep::Done(self, received))
        } else {
            self.receive_step_non_block(chain, blocks, message, clock, now)
        }
    }

    fn receive_headers<C: crate::chain::ChainAccess + ChainStore<Chain = C>>(
        self,
        chain: &mut C,
        reorg: &mut dyn BlockReorg,
        message: &crate::transport::Message,
        clock: u64,
    ) -> Result<SyncedStateStep, PeerError> {
        assert_eq!(message.msg_type(), crate::protocol::HEADERS);

        let mut input = message.payload();
        let headers = crate::protocol::Headers::decode(&mut input).map_err(PeerError::Headers)?;
        let last = headers.last().map(crate::block::BlockHeader::hash);
        let SyncedState {
            mut activity,
            sync,
            send_headers,
            work_min,
            mut salt,
            mut branch_tip,
            mut chain_sync,
        } = self;
        let mut synced_chain = ChainWithOptionalBlocks {
            chain,
            reorg: Some(reorg),
        };
        let next = match sync {
            PostSyncState::Outstanding {
                download,
                sent,
                tip,
            } => {
                activity.check_headers(
                    synced_chain.chain(),
                    &headers,
                    &[
                        Some(tip),
                        branch_tip.map(|t| t.hash()),
                        download.branch_hash(),
                    ],
                )?;
                let mut context = PostSyncContext {
                    chain: &mut synced_chain,
                    work_min,
                    salt: &mut salt,
                    branch_tip: &mut branch_tip,
                };
                let answer = if context.chain.chain().tip().hash() != tip {
                    context.receive_stale_answer(chain_sync.best, download, headers, clock)?
                } else {
                    context.receive_answer(download, headers, clock)?
                };
                match answer {
                    PostSyncAnswer::Ready(Answer::Next(next)) => next,
                    PostSyncAnswer::Ready(Answer::Skipped(download)) => {
                        chain_sync.best = best_after(chain_sync.best, last, synced_chain.chain());
                        let state = SyncedState {
                            activity,
                            sync: PostSyncState::Outstanding {
                                download,
                                sent,
                                tip,
                            },
                            send_headers,
                            work_min,
                            salt,
                            branch_tip,
                            chain_sync,
                        };
                        return Ok(SyncedStateStep::Done(state, SyncedReceived::NoReply));
                    }
                    PostSyncAnswer::Pending(token, commit) => {
                        return Ok(SyncedStateStep::Commit(
                            PendingSyncedStateCommit {
                                activity,
                                send_headers,
                                work_min,
                                salt,
                                branch_tip,
                                chain_sync,
                                last,
                                kind: SyncedCommitKind::Answer { token },
                            },
                            commit,
                        ));
                    }
                }
            }
            PostSyncState::Synced => {
                activity.check_headers(
                    synced_chain.chain(),
                    &headers,
                    &[branch_tip.map(|t| t.hash())],
                )?;
                match receive_announcement(
                    synced_chain.chain,
                    work_min,
                    &mut branch_tip,
                    headers,
                    clock,
                )? {
                    AnnouncementStep::Ready(next) => next,
                    AnnouncementStep::Pending {
                        token,
                        commit,
                        full,
                    } => {
                        return Ok(SyncedStateStep::Commit(
                            PendingSyncedStateCommit {
                                activity,
                                send_headers,
                                work_min,
                                salt,
                                branch_tip,
                                chain_sync,
                                last,
                                kind: SyncedCommitKind::Announcement { token, full },
                            },
                            commit,
                        ));
                    }
                }
            }
            PostSyncState::Due(_) => return Err(PeerError::UnsolicitedHeaders),
        };
        chain_sync.best = best_after(chain_sync.best, last, synced_chain.chain());
        let (state, received) = finish_synced_state_headers(
            activity,
            send_headers,
            synced_chain.chain(),
            work_min,
            salt,
            branch_tip,
            chain_sync,
            next,
        );
        Ok(SyncedStateStep::Done(state, received))
    }

    pub(crate) fn tick_local(
        self,
        tip: crate::chain::Tip,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<SyncedLocalTick, PeerError> {
        if tip.work() < self.work_min {
            return Ok(SyncedLocalTick::NeedsChain(self));
        }
        let chain_tick = self.chain_sync.tick(now, tip, self.is_synced());
        let ask = matches!(chain_tick, Ok((_, true, _)));
        let sync_tick = match self.sync {
            PostSyncState::Due(_) => return Ok(SyncedLocalTick::NeedsChain(self)),
            PostSyncState::Synced if ask => return Ok(SyncedLocalTick::NeedsChain(self)),
            PostSyncState::Outstanding { sent, .. } => PostSyncTick::Outstanding {
                sent,
                get_headers: None,
            },
            PostSyncState::Synced => PostSyncTick::Synced(tip),
        };
        let blocks = None::<(&crate::chain::ChainInner, &mut Blocks)>;
        let (state, outbound, wake) =
            self.tick_post_sync(chain_tick, sync_tick, blocks, now, nonce)?;
        Ok(SyncedLocalTick::Done(state, outbound, wake))
    }

    pub(crate) fn tick(
        mut self,
        chain: &impl crate::chain::ChainAccess,
        blocks: Option<&mut Blocks>,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<(SyncedState, SyncedOutbound, std::time::Instant), PeerError> {
        let tip = chain.tip();
        let chain_tick = self.chain_sync.tick(now, tip, self.is_synced());
        let ask = matches!(chain_tick, Ok((_, true, _)));
        let request = |download: PostSyncDownload, locator: Vec<bitcoin_hashes::sha256d::Hash>| {
            let sync = PostSyncState::Outstanding {
                download,
                sent: now,
                tip: tip.hash(),
            };
            let sync_tick = PostSyncTick::Outstanding {
                sent: now,
                get_headers: Some(crate::protocol::GetHeaders::new(locator)),
            };
            (sync, sync_tick)
        };
        let (sync, sync_tick) = match self.sync {
            PostSyncState::Due(download) => {
                let locator = download.locator(chain);
                request(download, locator)
            }
            PostSyncState::Synced if ask => {
                request(PostSyncDownload::Chain, locator_below_tip(chain))
            }
            PostSyncState::Outstanding { sent, .. } => (
                self.sync,
                PostSyncTick::Outstanding {
                    sent,
                    get_headers: None,
                },
            ),
            PostSyncState::Synced => (PostSyncState::Synced, PostSyncTick::Synced(tip)),
        };
        self.sync = sync;
        let blocks = blocks.map(|blocks| (chain, blocks));
        self.tick_post_sync(chain_tick, sync_tick, blocks, now, nonce)
    }

    fn tick_post_sync(
        mut self,
        chain_tick: Result<(ChainSync, bool, Option<StallWarning>), PeerError>,
        sync_tick: PostSyncTick,
        mut blocks: Option<(&impl crate::chain::ChainAccess, &mut Blocks)>,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<(SyncedState, SyncedOutbound, std::time::Instant), PeerError> {
        assert!(!matches!(self.sync, PostSyncState::Due(_)));
        assert_eq!(
            self.is_synced(),
            matches!(sync_tick, PostSyncTick::Synced(_))
        );
        let mut stalls = StallWarnings::default();
        let (ping, ping_nonce, ping_wake, ping_stall) = self.activity.ping.tick(now, nonce)?;
        self.activity.ping = ping;
        if let Some(stall) = ping_stall {
            stalls.push(stall);
        }
        let (chain_sync, ask, chain_sync_stall) = chain_tick?;
        if ask {
            assert!(matches!(
                sync_tick,
                PostSyncTick::Outstanding {
                    get_headers: Some(_),
                    ..
                }
            ));
        }
        self.chain_sync = chain_sync;
        if let Some(stall) = chain_sync_stall {
            stalls.push(stall);
        }
        let (action, sync_wake, block_stall) = match sync_tick {
            PostSyncTick::Outstanding { sent, get_headers } => {
                assert!(sent <= now);
                let headers_wake = sent + HEADERS_TIMEOUT;
                if now >= headers_wake {
                    return Err(PeerError::HeadersTimeout);
                }
                let (blocks_wake, block_stall) = match &mut blocks {
                    Some((chain, blocks)) => blocks.tick_waiting(now, *chain)?,
                    None => (None, None),
                };
                let wake =
                    blocks_wake.map_or(headers_wake, |blocks_wake| blocks_wake.min(headers_wake));
                let action = get_headers.map_or(SyncedAction::None, SyncedAction::GetHeaders);
                (action, Some(wake), block_stall)
            }
            PostSyncTick::Synced(tip) => {
                assert!(tip.work() >= self.work_min);
                let (get_data, blocks_wake, block_stall) = match &mut blocks {
                    Some((chain, blocks)) => blocks.tick_request(now, *chain)?,
                    None => (None, None, None),
                };
                let (send_headers, action) = self.send_headers.request(get_data)?;
                self.send_headers = send_headers;
                (action, blocks_wake, block_stall)
            }
        };
        if let Some(stall) = block_stall {
            stalls.push(stall);
        }
        let wake = sync_wake.map_or(ping_wake, |sync_wake| sync_wake.min(ping_wake));
        let wake = self
            .chain_sync
            .wake(now)
            .map_or(wake, |chain_sync_wake| chain_sync_wake.min(wake));
        #[cfg(any(test, fuzzing))]
        assert!(
            blocks
                .and_then(|(_, blocks)| blocks.window.as_ref())
                .is_none_or(|window| !matches!(window.timer, BlockTimer::Reset))
        );
        assert!(wake > now);
        let outbound = SyncedOutbound {
            ping: ping_nonce,
            action,
            stalls,
        };
        Ok((self, outbound, wake))
    }
}

#[cfg(any(test, fuzzing))]
fn receive_block_message(
    chain: &mut impl crate::chain::ChainAccess,
    blocks: Option<&mut Blocks>,
    message: &crate::transport::Message,
    requests: &mut SendHeadersState,
    activity: &mut PeerActivity,
    now: std::time::Instant,
) -> Result<SyncedReceived, PeerError> {
    assert_eq!(message.msg_type(), crate::protocol::BLOCK);

    let mut input = message.payload();
    let header = crate::block::BlockHeader::decode(&mut input).map_err(PeerError::Block)?;
    if !requests.take_reply(header.hash()) {
        activity.unsolicited_block(now)?;
        return Ok(SyncedReceived::NoReply);
    }
    let Some(blocks) = blocks else {
        return Ok(SyncedReceived::NoReply);
    };
    let Some(matched) = blocks.match_block(chain, header) else {
        return Ok(SyncedReceived::NoReply);
    };
    let block = matched.decode_body(&mut input).map_err(PeerError::Block)?;
    let checked = block.check().map_err(|error| match error {
        crate::block::CheckError::Mutated(error) => PeerError::BlockMutation(error),
        crate::block::CheckError::Invalid(error) => PeerError::BlockInvalid(error),
    })?;
    match blocks
        .accept_block(chain, checked)
        .map_err(PeerError::BlockConnect)?
    {
        Some(connected) => Ok(SyncedReceived::Blocks(connected)),
        None => Ok(SyncedReceived::NoReply),
    }
}

impl BlockReorg for Blocks {
    fn reorg(&mut self, fork_height: usize, connected_height: usize) {
        Blocks::reorg(self, fork_height, connected_height);
    }
}

impl Blocks {
    #[cfg(any(test, fuzzing))]
    pub(crate) fn new() -> Blocks {
        Blocks { window: None }
    }

    #[cfg(any(test, fuzzing))]
    fn match_block(
        &self,
        chain: &impl crate::chain::ChainAccess,
        header: crate::block::BlockHeader,
    ) -> Option<crate::block::MatchedHeader> {
        let matched = self.match_header(header)?;
        assert_eq!(
            chain.block_position(matched.position().height()),
            Some(matched.position())
        );
        Some(matched)
    }

    #[cfg(any(test, fuzzing))]
    fn accept_block(
        &mut self,
        chain: &mut impl crate::chain::ChainAccess,
        block: crate::block::CheckedBlock,
    ) -> Result<Option<ConnectedBlocks>, crate::utxo::ConnectError> {
        let connected_before = chain.connected_height();
        self.assert_window(connected_before);
        let expected = connected_before + 1;
        let position = block.position();
        let height = position.height().get();
        assert!(height >= expected);
        if height > expected {
            assert!(height < expected + BLOCKS_WINDOW_MAX);
            self.buffer(block);
            self.assert_window(connected_before);
            return Ok(None);
        }
        assert_eq!(height, expected);
        let buffered: Vec<_> = self.contiguous_buffered(position).collect();
        let (first, rest) = chain.connect_blocks(&block, &buffered)?;
        assert!(rest.len() < BLOCKS_WINDOW_MAX);
        self.commit_oldest(position, rest.len());
        self.assert_window(chain.connected_height());
        Ok(Some(ConnectedBlocks { first, rest }))
    }

    fn unresolved_len(&self) -> usize {
        let len = self.window.as_ref().map_or(0, BlockWindow::unresolved_len);
        assert!(len <= BLOCKS_WINDOW_MAX);
        len
    }

    fn next_height(&self, connected_height: usize) -> std::num::NonZeroUsize {
        let unresolved = self.unresolved_len();
        assert!(connected_height <= usize::MAX - 1 - unresolved);
        let next = std::num::NonZeroUsize::MIN.saturating_add(connected_height + unresolved);
        if let Some(window) = &self.window {
            assert_eq!(window.oldest.height().get(), connected_height + 1);
            assert_eq!(next.get(), window.oldest.height().get() + unresolved);
        }
        next
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_window(&self, connected_height: usize) {
        if let Some(window) = &self.window {
            assert_eq!(window.oldest.height().get(), connected_height + 1);
            assert!(window.unresolved_len() <= BLOCKS_WINDOW_MAX);
        }
    }

    #[cfg(any(test, fuzzing))]
    fn match_header(
        &self,
        header: crate::block::BlockHeader,
    ) -> Option<crate::block::MatchedHeader> {
        self.window.as_ref()?.match_header(header)
    }

    #[cfg(any(test, fuzzing))]
    fn contiguous_buffered(
        &self,
        expected: crate::chain::BlockPosition,
    ) -> impl Iterator<Item = &crate::block::CheckedBlock> {
        self.window
            .as_ref()
            .expect("oldest block is in window")
            .contiguous_buffered(expected)
    }

    #[cfg(any(test, fuzzing))]
    fn commit_oldest(&mut self, position: crate::chain::BlockPosition, drained_count: usize) {
        let window = self.window.take().expect("oldest block is in window");
        self.window = window.commit_oldest(position, drained_count);
    }

    #[cfg(any(test, fuzzing))]
    fn buffer(&mut self, block: crate::block::CheckedBlock) {
        self.window
            .as_mut()
            .expect("oldest block is still in flight")
            .buffer(block);
    }

    fn reorg(&mut self, fork_height: usize, connected_height: usize) {
        assert!(fork_height < usize::MAX);
        assert!(connected_height <= fork_height);
        self.window = self
            .window
            .take()
            .and_then(|window| window.reorg(fork_height));
        assert!(self.next_height(connected_height).get() <= fork_height + 1);
        self.assert_window(connected_height);
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn in_flight_count(&self) -> usize {
        self.window.as_ref().map_or(0, BlockWindow::in_flight_count)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn in_flight_heights(&self) -> Vec<usize> {
        self.window
            .as_ref()
            .map_or_else(Vec::new, BlockWindow::in_flight_heights)
    }

    fn stall_elapsed(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        self.window
            .as_ref()
            .and_then(|window| window.stall_elapsed(now))
    }

    fn tick_waiting(
        &mut self,
        now: std::time::Instant,
        chain: &impl crate::chain::ChainAccess,
    ) -> Result<(Option<std::time::Instant>, Option<StallWarning>), PeerError> {
        let connected = chain.connected_height();
        assert!(self.next_height(connected).get() <= chain.tip().height() + 1);
        self.assert_window(connected);
        match &mut self.window {
            None => Ok((None, None)),
            Some(window) => {
                let (wake, stall) = window.tick(now)?;
                Ok((Some(wake), stall))
            }
        }
    }

    fn tick_request(
        &mut self,
        now: std::time::Instant,
        chain: &impl crate::chain::ChainAccess,
    ) -> Result<BlockRequestTick, PeerError> {
        let (mut wake, stall) = self.tick_waiting(now, chain)?;
        let connected = chain.connected_height();
        let free = BLOCKS_WINDOW_MAX - self.unresolved_len();
        let mut next_height = self.next_height(connected);
        let mut asked = Vec::with_capacity(free);
        while asked.len() < free
            && let Some(position) = chain.block_position(next_height)
        {
            asked.push(position);
            next_height = next_height.saturating_add(1);
        }
        assert!(next_height.get() <= chain.tip().height() + 1);
        let mut positions = asked.into_iter();
        let Some(first) = positions.next() else {
            return Ok((None, wake, stall));
        };
        let rest_positions: Vec<_> = positions.collect();
        let get_data = crate::protocol::GetData::witness_blocks(
            first.hash(),
            rest_positions
                .iter()
                .map(crate::chain::BlockPosition::hash)
                .collect(),
        );
        match &mut self.window {
            None => {
                self.window = Some(BlockWindow::new(first, rest_positions, now));
                wake = Some(now + BLOCK_STALL_WARN);
            }
            Some(window) => window.push(first, rest_positions),
        }
        assert_eq!(self.next_height(connected), next_height);
        self.assert_window(connected);
        Ok((Some(get_data), wake, stall))
    }
}

impl BlockWindow {
    fn new(
        oldest: crate::chain::BlockPosition,
        rest: Vec<crate::chain::BlockPosition>,
        now: std::time::Instant,
    ) -> BlockWindow {
        assert!(rest.len() < BLOCKS_WINDOW_MAX);
        let mut above = std::collections::VecDeque::with_capacity(rest.len());
        for (offset, position) in rest.into_iter().enumerate() {
            assert_eq!(position.height().get(), oldest.height().get() + 1 + offset);
            #[cfg(any(test, fuzzing))]
            above.push_back(WindowSlot::InFlight(position));
            #[cfg(not(any(test, fuzzing)))]
            above.push_back(WindowSlot::InFlight());
        }
        BlockWindow {
            oldest,
            above,
            timer: BlockTimer::Waiting(now),
        }
    }

    fn unresolved_len(&self) -> usize {
        1 + self.above.len()
    }

    #[cfg(any(test, fuzzing))]
    fn in_flight_count(&self) -> usize {
        let count = 1 + self
            .above
            .iter()
            .filter(|slot| matches!(slot, WindowSlot::InFlight(_)))
            .count();
        assert!(count <= BLOCKS_WINDOW_MAX);
        count
    }

    #[cfg(any(test, fuzzing))]
    fn in_flight_heights(&self) -> Vec<usize> {
        let count = self.in_flight_count();
        let mut heights = Vec::with_capacity(count);
        heights.push(self.oldest.height().get());
        for slot in &self.above {
            if let WindowSlot::InFlight(position) = slot {
                heights.push(position.height().get());
            }
        }
        assert_eq!(heights.len(), count);
        heights
    }

    fn stall_elapsed(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        match self.timer {
            BlockTimer::Warned(since) => {
                assert!(since <= now);
                Some(now.duration_since(since))
            }
            #[cfg(any(test, fuzzing))]
            BlockTimer::Reset => None,
            BlockTimer::Waiting(_) => None,
        }
    }

    fn tick(
        &mut self,
        now: std::time::Instant,
    ) -> Result<(std::time::Instant, Option<StallWarning>), PeerError> {
        match self.timer {
            BlockTimer::Waiting(since) => {
                assert!(since <= now);
                let timeout = since + BLOCK_TIMEOUT;
                if now >= timeout {
                    return Err(PeerError::BlockTimeout);
                }
                let warn_at = since + BLOCK_STALL_WARN;
                if now < warn_at {
                    Ok((warn_at, None))
                } else {
                    self.timer = BlockTimer::Warned(since);
                    Ok((
                        timeout,
                        Some(StallWarning::new(
                            StallKind::Block,
                            now.duration_since(since),
                        )),
                    ))
                }
            }
            BlockTimer::Warned(since) => {
                assert!(since <= now);
                let timeout = since + BLOCK_TIMEOUT;
                if now < timeout {
                    Ok((timeout, None))
                } else {
                    Err(PeerError::BlockTimeout)
                }
            }
            #[cfg(any(test, fuzzing))]
            BlockTimer::Reset => {
                self.timer = BlockTimer::Waiting(now);
                Ok((now + BLOCK_STALL_WARN, None))
            }
        }
    }

    fn push(&mut self, first: crate::chain::BlockPosition, more: Vec<crate::chain::BlockPosition>) {
        #[cfg(any(test, fuzzing))]
        assert!(!matches!(self.timer, BlockTimer::Reset));
        let len_before = self.unresolved_len();
        assert!(len_before < BLOCKS_WINDOW_MAX);
        for position in std::iter::once(first).chain(more) {
            assert_eq!(
                position.height().get(),
                self.oldest.height().get() + 1 + self.above.len()
            );
            assert!(self.unresolved_len() < BLOCKS_WINDOW_MAX);
            #[cfg(any(test, fuzzing))]
            self.above.push_back(WindowSlot::InFlight(position));
            #[cfg(not(any(test, fuzzing)))]
            self.above.push_back(WindowSlot::InFlight());
        }
        assert!(self.unresolved_len() > len_before);
        assert!(self.unresolved_len() <= BLOCKS_WINDOW_MAX);
    }

    #[cfg(any(test, fuzzing))]
    fn match_header(
        &self,
        header: crate::block::BlockHeader,
    ) -> Option<crate::block::MatchedHeader> {
        assert!(self.unresolved_len() <= BLOCKS_WINDOW_MAX);
        let hash = header.hash();
        if let Some(matched) = crate::block::MatchedHeader::new(self.oldest, header) {
            return Some(matched);
        }
        self.above.iter().find_map(|slot| match slot {
            WindowSlot::InFlight(position) if position.hash() == hash => Some(
                crate::block::MatchedHeader::new(*position, header).expect("matched hash in above"),
            ),
            WindowSlot::InFlight(_) | WindowSlot::Buffered(_) => None,
        })
    }

    #[cfg(any(test, fuzzing))]
    fn buffer(&mut self, block: crate::block::CheckedBlock) {
        let len_before = self.unresolved_len();
        let position = block.position();
        let offset = position
            .height()
            .get()
            .checked_sub(self.oldest.height().get() + 1)
            .expect("buffered block is above oldest");
        let slot = self
            .above
            .get_mut(offset)
            .expect("buffered block is within window");
        assert!(matches!(
            slot,
            WindowSlot::InFlight(in_flight) if *in_flight == position
        ));
        *slot = WindowSlot::Buffered(Box::new(block));
        assert_eq!(self.unresolved_len(), len_before);
    }

    #[cfg(any(test, fuzzing))]
    fn contiguous_buffered(
        &self,
        expected: crate::chain::BlockPosition,
    ) -> impl Iterator<Item = &crate::block::CheckedBlock> {
        assert_eq!(self.oldest, expected);
        self.above.iter().map_while(|slot| match slot {
            WindowSlot::Buffered(block) => Some(block.as_ref()),
            WindowSlot::InFlight(_) => None,
        })
    }

    #[cfg(any(test, fuzzing))]
    fn commit_oldest(
        mut self,
        expected: crate::chain::BlockPosition,
        expected_drained: usize,
    ) -> Option<BlockWindow> {
        assert_eq!(self.oldest, expected);
        assert!(self.unresolved_len() <= BLOCKS_WINDOW_MAX);
        let len_before = self.unresolved_len();
        let mut drained_count: usize = 0;
        let next = loop {
            match self.above.pop_front() {
                Some(WindowSlot::Buffered(_)) => drained_count += 1,
                Some(WindowSlot::InFlight(oldest)) => {
                    break Some(BlockWindow {
                        oldest,
                        above: self.above,
                        timer: BlockTimer::Reset,
                    });
                }
                None => break None,
            }
        };
        assert_eq!(drained_count, expected_drained);
        assert_eq!(
            next.as_ref().map_or(0, BlockWindow::unresolved_len) + 1 + drained_count,
            len_before
        );
        next
    }

    fn reorg(mut self, fork_height: usize) -> Option<BlockWindow> {
        assert!(self.unresolved_len() <= BLOCKS_WINDOW_MAX);
        let keep_above = fork_height.checked_sub(self.oldest.height().get())?;
        self.above.truncate(keep_above);
        Some(self)
    }
}

impl PingState {
    pub(crate) fn receive_ping(message: &crate::transport::Message) -> Result<u64, PeerError> {
        assert_eq!(message.msg_type(), crate::protocol::PING);
        let mut input = message.payload();
        u64::decode(&mut input).map_err(PeerError::Ping)
    }

    pub(crate) fn last_rtt(&self) -> Option<std::time::Duration> {
        match *self {
            PingState::Unsent => None,
            PingState::Outstanding { last_rtt, .. } | PingState::Warned { last_rtt, .. } => {
                last_rtt
            }
            PingState::Answered { last_rtt, .. } => Some(last_rtt),
        }
    }

    pub(crate) fn stall_elapsed(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        match *self {
            PingState::Warned { sent, .. } => {
                assert!(sent <= now);
                Some(now.duration_since(sent))
            }
            PingState::Unsent | PingState::Outstanding { .. } | PingState::Answered { .. } => None,
        }
    }

    pub(crate) fn receive_pong(
        self,
        message: &crate::transport::Message,
        now: std::time::Instant,
    ) -> Result<PingState, PeerError> {
        assert_eq!(message.msg_type(), crate::protocol::PONG);

        let mut input = message.payload();
        let theirs = u64::decode(&mut input).map_err(PeerError::Pong)?;
        match self {
            PingState::Outstanding {
                nonce: ours, sent, ..
            }
            | PingState::Warned {
                nonce: ours, sent, ..
            } => {
                assert!(sent <= now);
                if theirs == ours {
                    Ok(PingState::Answered {
                        sent,
                        last_rtt: now.duration_since(sent),
                    })
                } else {
                    Err(PeerError::PongNonce)
                }
            }
            PingState::Unsent | PingState::Answered { .. } => Err(PeerError::UnsolicitedPong),
        }
    }

    pub(crate) fn tick(
        self,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<
        (
            PingState,
            Option<u64>,
            std::time::Instant,
            Option<StallWarning>,
        ),
        PeerError,
    > {
        match self {
            PingState::Unsent => Ok(PingState::send(now, nonce, None)),
            PingState::Outstanding {
                nonce,
                sent,
                last_rtt,
            } => {
                assert!(sent <= now);
                let timeout = sent + PING_TIMEOUT;
                if now >= timeout {
                    return Err(PeerError::PingTimeout);
                }
                let warn_at = sent + PING_STALL_WARN;
                if now < warn_at {
                    Ok((self, None, warn_at, None))
                } else {
                    Ok((
                        PingState::Warned {
                            nonce,
                            sent,
                            last_rtt,
                        },
                        None,
                        timeout,
                        Some(StallWarning::new(StallKind::Ping, now.duration_since(sent))),
                    ))
                }
            }
            PingState::Warned { sent, .. } => {
                assert!(sent <= now);
                let timeout = sent + PING_TIMEOUT;
                if now < timeout {
                    Ok((self, None, timeout, None))
                } else {
                    Err(PeerError::PingTimeout)
                }
            }
            PingState::Answered { sent, last_rtt } => {
                assert!(sent <= now);
                let due = sent + PING_INTERVAL;
                if now < due {
                    Ok((self, None, due, None))
                } else {
                    Ok(PingState::send(now, nonce, Some(last_rtt)))
                }
            }
        }
    }

    pub(crate) fn request_ping(
        self,
        now: std::time::Instant,
        nonce: u64,
    ) -> (PingState, Option<(u64, std::time::Instant)>) {
        match self {
            PingState::Unsent => {
                let (ping, sent_nonce, wake, stall) = PingState::send(now, nonce, None);
                assert_eq!(sent_nonce, Some(nonce));
                assert!(stall.is_none());
                (ping, Some((nonce, wake)))
            }
            PingState::Answered { sent, last_rtt } => {
                assert!(sent <= now);
                let (ping, sent_nonce, wake, stall) = PingState::send(now, nonce, Some(last_rtt));
                assert_eq!(sent_nonce, Some(nonce));
                assert!(stall.is_none());
                (ping, Some((nonce, wake)))
            }
            PingState::Outstanding { sent, .. } | PingState::Warned { sent, .. } => {
                assert!(sent <= now);
                (self, None)
            }
        }
    }

    fn send(
        now: std::time::Instant,
        nonce: u64,
        last_rtt: Option<std::time::Duration>,
    ) -> (
        PingState,
        Option<u64>,
        std::time::Instant,
        Option<StallWarning>,
    ) {
        let ping = PingState::Outstanding {
            nonce,
            sent: now,
            last_rtt,
        };
        (ping, Some(nonce), now + PING_STALL_WARN, None)
    }
}

fn headers_sync_timeout(timestamp: i64, tip_time: u32) -> std::time::Duration {
    let behind_seconds = u64::try_from(timestamp.saturating_sub(i64::from(tip_time))).unwrap_or(0);
    let behind_count =
        u32::try_from(behind_seconds / crate::pow::TARGET_SPACING_SECONDS).unwrap_or(u32::MAX);
    HEADERS_SYNC_TIMEOUT_BASE + HEADERS_SYNC_TIMEOUT_PER_HEADER * behind_count
}

impl HeadersSyncTimer {
    fn record_headers(&mut self, count: usize) {
        assert!(count <= crate::protocol::HEADERS_COUNT_MAX);
        match self {
            HeadersSyncTimer::Unstarted(_) => {
                unreachable!("the first getheaders starts the timer");
            }
            HeadersSyncTimer::Running { window_headers, .. } => {
                assert!(*window_headers < HEADERS_SYNC_HEADERS_PER_WINDOW_MIN);
                *window_headers += count;
            }
        }
    }

    fn tick(
        self,
        now: std::time::Instant,
    ) -> Result<(HeadersSyncTimer, std::time::Instant), PeerError> {
        let (deadline, window_deadline, window_headers) = match self {
            HeadersSyncTimer::Unstarted(timeout) => {
                assert!(timeout >= HEADERS_SYNC_TIMEOUT_BASE);
                (now + timeout, now + HEADERS_SYNC_PROGRESS_WINDOW, 0)
            }
            HeadersSyncTimer::Running {
                deadline,
                window_deadline,
                window_headers,
            } => {
                if now >= deadline {
                    return Err(PeerError::HeadersSyncTimeout);
                }
                if window_headers >= HEADERS_SYNC_HEADERS_PER_WINDOW_MIN {
                    (deadline, now + HEADERS_SYNC_PROGRESS_WINDOW, 0)
                } else if now < window_deadline {
                    (deadline, window_deadline, window_headers)
                } else {
                    return Err(PeerError::HeadersSyncTimeout);
                }
            }
        };
        assert!(window_headers < HEADERS_SYNC_HEADERS_PER_WINDOW_MIN);
        let wake = deadline.min(window_deadline);
        assert!(wake > now);
        let timer = HeadersSyncTimer::Running {
            deadline,
            window_deadline,
            window_headers,
        };
        Ok((timer, wake))
    }
}

impl ChainSync {
    const fn enforced(best: Option<PeerBest>) -> Self {
        Self {
            best,
            timer: ChainSyncTimer::Off,
        }
    }

    const fn passive() -> Self {
        Self {
            best: None,
            timer: ChainSyncTimer::Passive,
        }
    }

    fn stall_elapsed(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        match self.timer {
            ChainSyncTimer::BehindWarned(since) | ChainSyncTimer::Grace { since, .. } => {
                assert!(since <= now);
                Some(now.duration_since(since))
            }
            ChainSyncTimer::Passive | ChainSyncTimer::Off | ChainSyncTimer::Behind(_) => None,
        }
    }

    fn tick(
        self,
        now: std::time::Instant,
        tip: crate::chain::Tip,
        synced: bool,
    ) -> Result<(ChainSync, bool, Option<StallWarning>), PeerError> {
        let mut stall = None;
        let mut timer = match self.timer {
            ChainSyncTimer::Passive => return Ok((self, false, None)),
            _ if !is_behind(self.best, tip) => ChainSyncTimer::Off,
            ChainSyncTimer::Off => ChainSyncTimer::Behind(now),
            ChainSyncTimer::Behind(since) | ChainSyncTimer::BehindWarned(since) => {
                assert!(since <= now);
                let elapsed = now.duration_since(since);
                if elapsed < CHAIN_SYNC_STALL_WARN {
                    assert!(matches!(self.timer, ChainSyncTimer::Behind(_)));
                    ChainSyncTimer::Behind(since)
                } else {
                    if matches!(self.timer, ChainSyncTimer::Behind(_)) {
                        stall = Some(StallWarning::new(StallKind::ChainSync, elapsed));
                    }
                    if elapsed < CHAIN_SYNC_TIMEOUT {
                        ChainSyncTimer::BehindWarned(since)
                    } else {
                        ChainSyncTimer::Grace {
                            since,
                            deadline: now + HEADERS_TIMEOUT,
                            probed: false,
                        }
                    }
                }
            }
            ChainSyncTimer::Grace {
                since, deadline, ..
            } => {
                assert!(since <= now);
                assert!(since < deadline);
                if now >= deadline {
                    return Err(PeerError::ChainSyncTimeout);
                }
                self.timer
            }
        };
        let mut ask = false;
        if let ChainSyncTimer::Grace { probed, .. } = &mut timer {
            ask = synced && !*probed;
            *probed |= ask;
        }
        assert!(!ask || synced);
        Ok((ChainSync { timer, ..self }, ask, stall))
    }

    fn wake(self, now: std::time::Instant) -> Option<std::time::Instant> {
        match self.timer {
            ChainSyncTimer::Passive | ChainSyncTimer::Off => None,
            ChainSyncTimer::Behind(since) => {
                let next = since + CHAIN_SYNC_STALL_WARN;
                assert!(next > now);
                Some(next)
            }
            ChainSyncTimer::BehindWarned(since) => {
                let deadline = since + CHAIN_SYNC_TIMEOUT;
                assert!(deadline > now);
                Some(deadline)
            }
            ChainSyncTimer::Grace { deadline, .. } => {
                assert!(deadline > now);
                Some(deadline)
            }
        }
    }
}

fn is_behind(best: Option<PeerBest>, tip: crate::chain::Tip) -> bool {
    tip.height() > 0 && best.is_none_or(|best| best.work < tip.work())
}

fn best_after(
    best: Option<PeerBest>,
    last: Option<bitcoin_hashes::sha256d::Hash>,
    chain: &impl crate::chain::ChainAccess,
) -> Option<PeerBest> {
    let Some((work, height)) = last.and_then(|hash| chain.header_work_and_height(hash)) else {
        return best;
    };
    if best.is_some_and(|prev| work < prev.work) {
        return best;
    }
    Some(PeerBest { work, height })
}

fn locator_below_tip(chain: &impl crate::chain::ChainAccess) -> Vec<bitcoin_hashes::sha256d::Hash> {
    let mut locator = chain.locator();
    assert!(locator.len() >= 2);
    assert_eq!(locator.first(), Some(&chain.tip().hash()));
    locator.remove(0);
    locator
}

#[expect(
    clippy::too_many_arguments,
    reason = "one argument per field of the peer"
)]
fn finish_syncing_state_headers(
    activity: PeerActivity,
    sync_timer: HeadersSyncTimer,
    chain: &impl crate::chain::ChainAccess,
    work_min: crate::pow::Work,
    salt: Option<crate::headerssync::Salt>,
    branch_tip: Option<crate::chain::BranchTip>,
    best: Option<PeerBest>,
    next: Option<InitialDownload>,
) -> SyncingStateReceived {
    if let Some(download) = next {
        let state = SyncingState {
            activity,
            sync: InitialSync::Due(download),
            sync_timer,
            work_min,
            salt,
            branch_tip,
            best,
        };
        SyncingStateReceived::NoReply(state)
    } else {
        let tip = chain.tip();
        assert!(tip.work() >= work_min);
        let state = SyncedState {
            activity,
            sync: PostSyncState::Synced,
            send_headers: SendHeadersState::Unsent,
            work_min,
            salt,
            branch_tip,
            chain_sync: ChainSync::enforced(best),
        };
        SyncingStateReceived::Synced(Box::new(state), tip)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "one argument per field of the peer"
)]
fn finish_synced_state_headers(
    activity: PeerActivity,
    send_headers: SendHeadersState,
    chain: &impl crate::chain::ChainAccess,
    work_min: crate::pow::Work,
    salt: Option<crate::headerssync::Salt>,
    branch_tip: Option<crate::chain::BranchTip>,
    chain_sync: ChainSync,
    next: Option<PostSyncDownload>,
) -> (SyncedState, SyncedReceived) {
    if let Some(download) = next {
        let state = SyncedState {
            activity,
            sync: PostSyncState::Due(download),
            send_headers,
            work_min,
            salt,
            branch_tip,
            chain_sync,
        };
        (state, SyncedReceived::NoReply)
    } else {
        let tip = chain.tip();
        assert!(tip.work() >= work_min);
        let state = SyncedState {
            activity,
            sync: PostSyncState::Synced,
            send_headers,
            work_min,
            salt,
            branch_tip,
            chain_sync,
        };
        (state, SyncedReceived::Tip(tip))
    }
}

enum PostSyncAnswer {
    Ready(Answer<PostSyncDownload>),
    Pending(
        crate::chain::PendingCommitToken<crate::chain::CommittedExtended>,
        crate::chain::StoreCommit,
    ),
}

enum InitialAnswer {
    Ready(Answer<InitialDownload>),
    Pending(SyncingCommitKind, crate::chain::StoreCommit),
}

enum AnnouncementStep {
    Ready(Option<PostSyncDownload>),
    Pending {
        token: crate::chain::PendingCommitToken<()>,
        commit: crate::chain::StoreCommit,
        full: bool,
    },
}

struct PostSyncContext<'a, C> {
    chain: &'a mut C,
    work_min: crate::pow::Work,
    salt: &'a mut Option<crate::headerssync::Salt>,
    branch_tip: &'a mut Option<crate::chain::BranchTip>,
}

impl<C: ChainStore> PostSyncContext<'_, C> {
    fn receive_stale_answer(
        &mut self,
        best: Option<PeerBest>,
        download: PostSyncDownload,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<PostSyncAnswer, PeerError> {
        if headers.first().is_none() {
            return Ok(PostSyncAnswer::Ready(Answer::Next(None)));
        }
        if let Some(best) = best
            && let Some(work) = active_chain_headers_work(self.chain.chain(), &headers)
            && work <= best.work
        {
            return Ok(PostSyncAnswer::Ready(Answer::Next(None)));
        }
        if matches!(download, PostSyncDownload::Chain) {
            match self.receive_answer(download, headers, clock)? {
                PostSyncAnswer::Ready(Answer::Skipped(_)) => {}
                answer => return Ok(answer),
            }
        }
        let next = PostSyncDownload::on_tip(self.chain.chain(), self.work_min);
        Ok(PostSyncAnswer::Ready(Answer::Next(Some(next))))
    }

    fn receive_answer(
        &mut self,
        download: PostSyncDownload,
        headers: crate::protocol::Headers,
        clock: u64,
    ) -> Result<PostSyncAnswer, PeerError> {
        if !download.is_answered_by(self.chain.chain(), &headers) {
            return Ok(PostSyncAnswer::Ready(Answer::Skipped(download)));
        }
        let full = headers.is_full();
        let next = match download {
            PostSyncDownload::Chain => {
                let Some(step) = self
                    .chain
                    .prepare_extend_on_locator(headers, clock, self.work_min)
                    .map_err(PeerError::Extend)?
                else {
                    return Ok(PostSyncAnswer::Ready(Answer::Skipped(
                        PostSyncDownload::Chain,
                    )));
                };
                match step {
                    crate::chain::ExtendStep::Done(extended) => self.chain_next(extended, clock)?,
                    crate::chain::ExtendStep::Pending(token, commit) => {
                        return Ok(PostSyncAnswer::Pending(token, commit));
                    }
                }
            }
            PostSyncDownload::Branch(branch) => {
                let step = self
                    .chain
                    .prepare_extend_branch(*branch, headers, clock, self.work_min)
                    .map_err(PeerError::Extend)?;
                match step {
                    crate::chain::ExtendStep::Done(extended) => self.chain_next(extended, clock)?,
                    crate::chain::ExtendStep::Pending(token, commit) => {
                        return Ok(PostSyncAnswer::Pending(token, commit));
                    }
                }
            }
            PostSyncDownload::BranchPresync(sync) => {
                let BranchPresync { start, presync } = *sync;
                let step = presync.receive(headers).map_err(PeerError::HeadersSync)?;
                Some(branch_presync_next(start, step))
            }
            PostSyncDownload::BranchRedownload(sync) => {
                let BranchRedownload {
                    start,
                    redownload,
                    mut released,
                } = *sync;
                match redownload
                    .receive(headers)
                    .map_err(PeerError::HeadersSync)?
                {
                    crate::headerssync::RedownloadStep::More(redownload, more) => {
                        keep_released(self.chain.chain().network(), &mut released, more);
                        Some(PostSyncDownload::BranchRedownload(Box::new(
                            BranchRedownload {
                                start,
                                redownload: *redownload,
                                released,
                            },
                        )))
                    }
                    crate::headerssync::RedownloadStep::Done(rest) => {
                        keep_released(self.chain.chain().network(), &mut released, rest);
                        let step = self
                            .chain
                            .prepare_extend_low_work_branch(
                                start,
                                released,
                                full,
                                clock,
                                self.work_min,
                            )
                            .map_err(PeerError::Extend)?;
                        match step {
                            crate::chain::ExtendStep::Done(extended) => {
                                self.chain_next(extended, clock)?
                            }
                            crate::chain::ExtendStep::Pending(token, commit) => {
                                return Ok(PostSyncAnswer::Pending(token, commit));
                            }
                        }
                    }
                }
            }
        };
        Ok(PostSyncAnswer::Ready(Answer::Next(next)))
    }

    fn chain_next(
        &mut self,
        extended: crate::chain::Extended,
        clock: u64,
    ) -> Result<Option<PostSyncDownload>, PeerError> {
        match extended {
            crate::chain::Extended::Tip { full } | crate::chain::Extended::Reorged { full, .. } => {
                let next = PostSyncDownload::on_tip(self.chain.chain(), self.work_min);
                Ok(full.then_some(next))
            }
            crate::chain::Extended::Branch(branch) => {
                assert!(self.chain.chain().tip().work() >= self.work_min);
                Ok(Some(PostSyncDownload::Branch(Box::new(branch))))
            }
            crate::chain::Extended::Kept => {
                assert!(self.chain.chain().tip().work() >= self.work_min);
                Ok(None)
            }
            crate::chain::Extended::KeptOver(tip) => {
                *self.branch_tip = Some(tip);
                Ok(None)
            }
            crate::chain::Extended::BelowMargin {
                start,
                branch_work_min,
                headers,
            } => {
                assert!(self.chain.chain().tip().work() >= self.work_min);
                let salt = self.salt.take().ok_or(PeerError::SecondLowWorkSync)?;
                let presync = crate::headerssync::Presync::new(start, branch_work_min, clock, salt);
                let step = presync.receive(headers).map_err(PeerError::HeadersSync)?;
                Ok(Some(branch_presync_next(start, step)))
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "initial answer threads chain, optional blocks, work_min, salt, branch tip, download, headers, and clock"
)]
fn receive_initial_answer<C: crate::chain::ChainAccess + ChainStore<Chain = C>>(
    chain: &mut C,
    reorg: Option<&mut dyn BlockReorg>,
    work_min: crate::pow::Work,
    salt: &mut Option<crate::headerssync::Salt>,
    branch_tip: &mut Option<crate::chain::BranchTip>,
    download: InitialDownload,
    headers: crate::protocol::Headers,
    clock: u64,
) -> Result<InitialAnswer, PeerError> {
    let full = headers.is_full();
    let next = match download {
        InitialDownload::PostSync(download) => {
            let mut store = ChainWithOptionalBlocks { chain, reorg };
            let mut context = PostSyncContext {
                chain: &mut store,
                work_min,
                salt,
                branch_tip,
            };
            return match context.receive_answer(download, headers, clock)? {
                PostSyncAnswer::Ready(Answer::Next(next)) => Ok(InitialAnswer::Ready(
                    Answer::Next(next.map(InitialDownload::PostSync)),
                )),
                PostSyncAnswer::Ready(Answer::Skipped(download)) => Ok(InitialAnswer::Ready(
                    Answer::Skipped(InitialDownload::PostSync(download)),
                )),
                PostSyncAnswer::Pending(token, commit) => Ok(InitialAnswer::Pending(
                    SyncingCommitKind::PostSync { token },
                    commit,
                )),
            };
        }
        download if !download.is_answered_by(chain, &headers) => {
            return Ok(InitialAnswer::Ready(Answer::Skipped(download)));
        }
        InitialDownload::BelowMinimum(sync_salt) => {
            return receive_below_minimum(chain, work_min, salt, sync_salt, headers, clock);
        }
        InitialDownload::Presync(presync) => {
            let step = presync.receive(headers).map_err(PeerError::HeadersSync)?;
            Some(presync_next(step))
        }
        InitialDownload::Redownload(redownload) => {
            match redownload
                .receive(headers)
                .map_err(PeerError::HeadersSync)?
            {
                crate::headerssync::RedownloadStep::More(redownload, released) => {
                    match prepare_extend_released(chain, released, clock)? {
                        crate::chain::ChainStep::Done(()) => {
                            Some(InitialDownload::Redownload(redownload))
                        }
                        crate::chain::ChainStep::Pending(token, commit) => {
                            return Ok(InitialAnswer::Pending(
                                SyncingCommitKind::RedownloadMore { token, redownload },
                                commit,
                            ));
                        }
                    }
                }
                crate::headerssync::RedownloadStep::Done(released) => {
                    match prepare_extend_released(chain, released, clock)? {
                        crate::chain::ChainStep::Done(()) => {
                            let next = InitialDownload::PostSync(PostSyncDownload::on_tip(
                                chain, work_min,
                            ));
                            full.then_some(next)
                        }
                        crate::chain::ChainStep::Pending(token, commit) => {
                            return Ok(InitialAnswer::Pending(
                                SyncingCommitKind::RedownloadDone { token, full },
                                commit,
                            ));
                        }
                    }
                }
            }
        }
    };
    Ok(InitialAnswer::Ready(Answer::Next(next)))
}

fn receive_below_minimum(
    chain: &mut impl crate::chain::ChainAccess,
    work_min: crate::pow::Work,
    salt_left: &mut Option<crate::headerssync::Salt>,
    salt: crate::headerssync::Salt,
    headers: crate::protocol::Headers,
    clock: u64,
) -> Result<InitialAnswer, PeerError> {
    assert!(chain.tip().work() < work_min);
    if let Some(first) = headers.first()
        && first.prev != chain.tip().hash()
    {
        let (_, height) = chain
            .header_work_and_height(first.prev)
            .expect("the locator contains the fork");
        assert!(height < chain.tip().height());
        let start = chain.sync_start(height);
        let presync = crate::headerssync::Presync::new(start, work_min, clock, salt);
        let step = presync.receive(headers).map_err(PeerError::HeadersSync)?;
        let download = InitialDownload::PostSync(branch_presync_next(start, step));
        return Ok(InitialAnswer::Ready(Answer::Next(Some(download))));
    }
    if headers.is_full() {
        let presync =
            crate::headerssync::Presync::new(chain.sync_start_on_tip(), work_min, clock, salt);
        let step = presync.receive(headers).map_err(PeerError::HeadersSync)?;
        return Ok(InitialAnswer::Ready(Answer::Next(Some(presync_next(step)))));
    }
    match chain
        .prepare_extend(headers, clock)
        .map_err(PeerError::Extend)?
    {
        crate::chain::ChainStep::Done(()) => {
            assert!(salt_left.replace(salt).is_none());
            if chain.tip().work() >= work_min {
                Ok(InitialAnswer::Ready(Answer::Next(None)))
            } else {
                Err(PeerError::ChainWorkTooLow)
            }
        }
        crate::chain::ChainStep::Pending(token, commit) => Ok(InitialAnswer::Pending(
            SyncingCommitKind::BelowMinimum { token, salt },
            commit,
        )),
    }
}

fn active_chain_headers_work(
    chain: &impl crate::chain::ChainAccess,
    headers: &crate::protocol::Headers,
) -> Option<crate::pow::Work> {
    let (work, _) = chain.header_work_and_height(headers.last()?.hash())?;
    headers
        .as_slice()
        .windows(2)
        .all(|pair| pair[1].prev == pair[0].hash())
        .then_some(work)
}

fn receive_announcement<C: crate::chain::ChainAccess>(
    chain: &mut C,
    work_min: crate::pow::Work,
    branch_tip: &mut Option<crate::chain::BranchTip>,
    headers: crate::protocol::Headers,
    clock: u64,
) -> Result<AnnouncementStep, PeerError> {
    let full = headers.is_full();
    let first_prev = headers.first().map(|first| first.prev);
    *branch_tip = branch_tip.and_then(|tip| chain.branch_tip_current(tip));
    if let Some(tip) = *branch_tip
        && first_prev == Some(tip.hash())
    {
        return match chain
            .extend_branch_tip(tip, &headers)
            .map_err(PeerError::Extend)?
        {
            crate::chain::Announced::Kept(tip) => {
                *branch_tip = Some(tip);
                Ok(AnnouncementStep::Ready(None))
            }
            crate::chain::Announced::Ask => {
                *branch_tip = None;
                Ok(AnnouncementStep::Ready(Some(PostSyncDownload::on_tip(
                    chain, work_min,
                ))))
            }
        };
    }
    if !full && active_chain_headers_work(chain, &headers).is_some() {
        assert_ne!(first_prev, Some(chain.tip().hash()));
        return Ok(AnnouncementStep::Ready(None));
    }
    match chain.prepare_extend(headers, clock) {
        Ok(crate::chain::ChainStep::Done(())) => {
            let next = PostSyncDownload::on_tip(chain, work_min);
            Ok(AnnouncementStep::Ready(full.then_some(next)))
        }
        Ok(crate::chain::ChainStep::Pending(token, commit)) => Ok(AnnouncementStep::Pending {
            token,
            commit,
            full,
        }),
        Err(crate::chain::ExtendError::NotOnTip) => Ok(AnnouncementStep::Ready(Some(
            PostSyncDownload::on_tip(chain, work_min),
        ))),
        Err(error) => Err(PeerError::Extend(error)),
    }
}

fn prepare_extend_released(
    chain: &mut impl crate::chain::ChainAccess,
    released: Vec<crate::block::BlockHeader>,
    clock: u64,
) -> Result<crate::chain::ChainStep<()>, PeerError> {
    assert!(
        released.len()
            <= chain.network().redownload_buffer_size() + crate::protocol::HEADERS_COUNT_MAX
    );
    if let Some(first) = released.first() {
        assert_eq!(first.prev, chain.tip().hash());
    }
    chain
        .prepare_extend_headers(released, clock)
        .map_err(PeerError::Extend)
}

fn keep_released(
    network: crate::chainparams::Network,
    released: &mut Vec<crate::block::BlockHeader>,
    more: Vec<crate::block::BlockHeader>,
) {
    assert!(more.len() <= network.redownload_buffer_size() + crate::protocol::HEADERS_COUNT_MAX);
    if let (Some(last), Some(first)) = (released.last(), more.first()) {
        assert_eq!(first.prev, last.hash());
    }
    released.extend(more);
}

fn branch_presync_next(
    start: crate::chain::SyncStart,
    step: crate::headerssync::PresyncStep,
) -> PostSyncDownload {
    match step {
        crate::headerssync::PresyncStep::More(presync) => {
            PostSyncDownload::BranchPresync(Box::new(BranchPresync { start, presync }))
        }
        crate::headerssync::PresyncStep::Redownload(redownload) => {
            assert_eq!(redownload.height(), start.height());
            assert_eq!(redownload.last_hash(), start.hash());
            PostSyncDownload::BranchRedownload(Box::new(BranchRedownload {
                start,
                redownload,
                released: Vec::new(),
            }))
        }
    }
}

fn presync_next(step: crate::headerssync::PresyncStep) -> InitialDownload {
    match step {
        crate::headerssync::PresyncStep::More(presync) => {
            InitialDownload::Presync(Box::new(presync))
        }
        crate::headerssync::PresyncStep::Redownload(redownload) => {
            InitialDownload::Redownload(Box::new(redownload))
        }
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use crate::serialize::{Decode, Encode};

    const FRAME_NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    const PEER_ADDRESS: std::net::SocketAddr =
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 18444);

    const _: () = assert!(super::PROTOCOL_VERSION_MIN == 70016);
    const _: () = assert!(super::MESSAGE_COUNT_MAX == 16);
    const _: () = assert!(super::PING_INTERVAL.as_secs() == 120);
    const _: () = assert!(super::PING_TIMEOUT.as_secs() == 1200);
    const _: () = assert!(super::HEADERS_TIMEOUT.as_secs() == 120);
    const _: () = assert!(super::BLOCKS_WINDOW_MAX == 16);
    const _: () = assert!(super::BLOCK_TIMEOUT.as_secs() == 600);
    const _: () = assert!(super::CHAIN_SYNC_TIMEOUT.as_secs() == 1200);

    const HEADERS_FULL_COUNT: usize = 2000;

    const SCRIPT_HEADERS_COUNT_MAX: usize = 6 * HEADERS_FULL_COUNT;

    const _: () = assert!(SCRIPT_HEADERS_COUNT_MAX >= 4 * HEADERS_FULL_COUNT + 2);

    const _: () = assert!(
        SCRIPT_HEADERS_COUNT_MAX
            >= 2 * 2 * HEADERS_FULL_COUNT
                + (2 * HEADERS_FULL_COUNT - crate::chain::BRANCH_TIP_HEADERS_BEHIND_MAX)
    );

    const _: () = assert!(
        SCRIPT_HEADERS_COUNT_MAX / 2
            <= crate::chainparams::Network::Regtest.redownload_buffer_size()
    );

    const _: () = assert!(crate::chain::BRANCH_TIP_HEADERS_BEHIND_MAX == 144);
    const _: () = assert!(crate::chain::LOCATOR_DENSE_COUNT == 12);
    const _: () = assert!(crate::chainparams::Network::Regtest.commitment_period() == 275);

    const SCRIPT_WORK_MIN_STEP: usize = HEADERS_FULL_COUNT / 16;
    const _: () = assert!(SCRIPT_WORK_MIN_STEP * 16 == HEADERS_FULL_COUNT);

    const SCRIPT_HEADER_BITS: u32 = crate::chainparams::Network::Regtest.genesis().bits;

    const SCRIPT_HEADER_WORK: u128 = 2;

    const SCRIPT_HEADER_VERSION: i32 = 4;
    const _: () =
        assert!(SCRIPT_HEADER_VERSION == crate::chainparams::Network::Regtest.version_min(1));
    const _: () = assert!(
        SCRIPT_HEADER_VERSION == crate::chainparams::Network::Regtest.version_min(usize::MAX)
    );

    fn script_header_time(height: usize) -> u32 {
        assert!((1..=SCRIPT_HEADERS_COUNT_MAX).contains(&height));
        let seconds = u32::try_from(height).unwrap_or(u32::MAX);
        crate::chainparams::Network::Regtest.genesis().time + seconds
    }

    fn script_coinbase_bytes(height: usize, tag: u32, valid: bool) -> Vec<u8> {
        assert!((1..=SCRIPT_HEADERS_COUNT_MAX).contains(&height));
        let height = std::num::NonZeroUsize::new(height).expect("height is at least 1");
        let mut script_sig = crate::block::encode_bip34_height(height)
            .as_slice()
            .to_vec();
        script_sig.extend_from_slice(&tag.to_le_bytes());
        let mut bytes = Vec::with_capacity(67);
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&[0; 32]);
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.push(u8::try_from(script_sig.len()).expect("script_sig fits in one byte"));
        bytes.extend_from_slice(&script_sig);
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        if valid {
            bytes.push(1);
            bytes.extend_from_slice(&0_i64.to_le_bytes());
            bytes.push(0);
        } else {
            bytes.push(0);
        }
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        assert!(bytes.len() <= 67);
        bytes
    }

    fn script_merkle_root(height: usize, tag: u32, valid: bool) -> [u8; 32] {
        bitcoin_hashes::sha256d::Hash::hash(&script_coinbase_bytes(height, tag, valid))
            .to_byte_array()
    }

    const SCRIPT_KEYS: [u64; 2] = [0, 0];

    const SCRIPT_OFFSET: usize = 0;

    const SCRIPT_SALT: crate::headerssync::Salt =
        crate::headerssync::Salt::new(SCRIPT_KEYS, SCRIPT_OFFSET);

    const NONCE_SPREAD: u64 = 0x0123_4567_89ab_cdef;
    const _: () = assert!(NONCE_SPREAD % 2 == 1);
    const _: () = assert!(NONCE_SPREAD != NONCE_SPREAD.swap_bytes());

    const fn pong_flip_bit(byte: u8) -> u8 {
        byte % 64
    }

    const _: () = assert!(pong_flip_bit(63) == 63);
    const _: () = assert!(pong_flip_bit(64) == 0);

    #[derive(Debug)]
    #[expect(dead_code)]
    enum ScriptEnd {
        HandshakeOpen,
        HandshakeRefused(super::HandshakeError),
        PeerOpen { height: usize, synced: bool },
        PeerRefused(super::PeerError),
    }

    #[cfg(test)]
    macro_rules! seed {
        ($name:literal, $end:literal) => {
            (
                $name,
                include_bytes!(concat!("../fuzz/corpus/machines/", $name)).as_slice(),
                $end,
            )
        };
    }

    #[rustfmt::skip]
    #[cfg(test)]
    const SEED_ENDS: &[(&str, &[u8], &str)] = &[
        seed!("announce-after-sync", "PeerOpen { height: 5, synced: true }"),
        seed!("announce-full-after-sync", "PeerOpen { height: 2005, synced: true }"),
        seed!("announce-full-after-sync-headers-timeout", "PeerRefused(HeadersTimeout)"),
        seed!("announce-known-after-sync", "PeerOpen { height: 3, synced: true }"),
        seed!("announce-known-then-new-after-sync", "PeerOpen { height: 2, synced: false }"),
        seed!("announce-on-locator-then-branch", "PeerOpen { height: 7, synced: true }"),
        seed!("block-download-all", "PeerOpen { height: 2, synced: true }"),
        seed!("block-download-cap-and-top-up", "PeerOpen { height: 18, synced: true }"),
        seed!("block-download-oldest-resets-timeout", "PeerOpen { height: 2, synced: true }"),
        seed!("block-download-out-of-order", "PeerOpen { height: 2, synced: true }"),
        seed!("block-download-out-of-order-timeout", "PeerRefused(BlockTimeout)"),
        seed!("block-invalid-outputs-empty", "PeerRefused(BlockInvalid(Transaction(OutputsEmpty)))"),
        seed!("block-mutated-merkle-root", "PeerRefused(BlockMutation(MerkleRoot))"),
        seed!("block-mutated-unexpected-witness", "PeerRefused(BlockMutation(UnexpectedWitness))"),
        seed!("block-reorg-connected", "PeerOpen { height: 4, synced: true }"),
        seed!("block-reorg-in-flight", "PeerOpen { height: 4, synced: true }"),
        seed!("block-truncated-payload", "PeerRefused(Block(UnexpectedEnd))"),
        seed!("block-unsolicited-skipped", "PeerOpen { height: 2, synced: true }"),
        seed!("fork-below-margin-after-our-headers", "PeerOpen { height: 2200, synced: false }"),
        seed!("fork-below-margin-of-the-minimum", "PeerRefused(SecondLowWorkSync)"),
        seed!("fork-below-margin-short-kept", "PeerOpen { height: 2200, synced: true }"),
        seed!("fork-below-margin-short-kept-then-announce-on-tip", "PeerOpen { height: 2147, synced: true }"),
        seed!("fork-full-at-margin-then-more-work", "PeerOpen { height: 2145, synced: true }"),
        seed!("fork-full-in-margin-then-empty", "PeerOpen { height: 2005, synced: true }"),
        seed!("fork-full-in-margin-then-more-work", "PeerOpen { height: 2006, synced: true }"),
        seed!("fork-less-work-kept", "PeerOpen { height: 3, synced: true }"),
        seed!("fork-low-work-sync-after-one-on-genesis", "PeerRefused(SecondLowWorkSync)"),
        seed!("fork-low-work-sync-after-short-batch", "PeerOpen { height: 2252, synced: false }"),
        seed!("fork-low-work-sync-full-then-empty", "PeerOpen { height: 4000, synced: true }"),
        seed!("fork-low-work-sync-less-work-kept", "PeerOpen { height: 2145, synced: true }"),
        seed!("fork-low-work-sync-more-work", "PeerOpen { height: 2146, synced: true }"),
        seed!("fork-low-work-sync-then-branch", "PeerOpen { height: 4001, synced: true }"),
        seed!("fork-low-work-sync-twice", "PeerRefused(SecondLowWorkSync)"),
        seed!("fork-more-work-reorg", "PeerOpen { height: 6, synced: true }"),
        seed!("fork-our-headers-full-then-tip", "PeerOpen { height: 2010, synced: true }"),
        seed!("fork-our-headers-then-branch", "PeerOpen { height: 2006, synced: true }"),
        seed!("fork-same-work-kept", "PeerOpen { height: 3, synced: true }"),
        seed!("handshake-15th-is-version", "HandshakeRefused(PreHandshakeMessage)"),
        seed!("handshake-16th-is-other", "HandshakeRefused(TooManyMessages)"),
        seed!("handshake-16th-is-other-no-version", "HandshakeRefused(PreHandshakeMessage)"),
        seed!("handshake-16th-is-verack", "PeerOpen { height: 0, synced: false }"),
        seed!("handshake-16th-is-version", "HandshakeRefused(PreHandshakeMessage)"),
        seed!("handshake-bytes-after-relay", "PeerOpen { height: 0, synced: false }"),
        seed!("handshake-empty-version", "HandshakeRefused(Version(UnexpectedEnd))"),
        seed!("handshake-missing-services", "HandshakeRefused(MissingServices(ServiceFlags(0)))"),
        seed!("handshake-no-message-kinds", "PeerOpen { height: 0, synced: false }"),
        seed!("handshake-no-messages", "HandshakeOpen"),
        seed!("handshake-no-relay", "PeerOpen { height: 0, synced: false }"),
        seed!("handshake-no-start-height", "HandshakeRefused(Version(UnexpectedEnd))"),
        seed!("handshake-obsolete-and-self-connection", "HandshakeRefused(Obsolete(70015))"),
        seed!("handshake-peer-messages-skipped", "HandshakeRefused(PreHandshakeMessage)"),
        seed!("handshake-protocol-above-min", "PeerOpen { height: 0, synced: false }"),
        seed!("handshake-protocol-below-min", "HandshakeRefused(Obsolete(70015))"),
        seed!("handshake-second-version-is-skipped", "HandshakeRefused(PreHandshakeMessage)"),
        seed!("handshake-self-connection", "HandshakeRefused(SelfConnection)"),
        seed!("handshake-skips-before-and-after-version", "HandshakeRefused(PreHandshakeMessage)"),
        seed!("handshake-version-verack", "PeerOpen { height: 0, synced: false }"),
        seed!("headers-above-full", "PeerRefused(Headers(TooMany(2001)))"),
        seed!("headers-after-sync", "PeerOpen { height: 0, synced: true }"),
        seed!("headers-break-last", "PeerRefused(Extend(NotContinuous))"),
        seed!("headers-break-last-of-full", "PeerRefused(Extend(NotContinuous))"),
        seed!("headers-break-second", "PeerRefused(Extend(NotContinuous))"),
        seed!("headers-budget-ends", "PeerOpen { height: 12000, synced: true }"),
        seed!("headers-bytes-after", "PeerOpen { height: 2, synced: true }"),
        seed!("headers-cut", "PeerRefused(Headers(Payload(UnexpectedEnd)))"),
        seed!("headers-cut-after-sync", "PeerRefused(Headers(Payload(UnexpectedEnd)))"),
        seed!("headers-empty-payload", "PeerRefused(Headers(Payload(UnexpectedEnd)))"),
        seed!("headers-off-tip", "PeerOpen { height: 0, synced: false }"),
        seed!("headers-off-tip-after-full", "PeerOpen { height: 2000, synced: false }"),
        seed!("headers-off-tip-after-sync", "PeerOpen { height: 0, synced: false }"),
        seed!("headers-off-tip-after-sync-then-headers", "PeerOpen { height: 1, synced: true }"),
        seed!("headers-off-tip-after-sync-twice", "PeerOpen { height: 0, synced: false }"),
        seed!("headers-off-tip-after-sync-twice-then-answer", "PeerOpen { height: 1, synced: true }"),
        seed!("headers-wrong-index-past-end", "PeerOpen { height: 2, synced: true }"),
        seed!("inv-block-after-sync", "PeerOpen { height: 2, synced: false }"),
        seed!("inv-block-after-sync-then-headers", "PeerOpen { height: 3, synced: true }"),
        seed!("inv-block-in-sync", "PeerOpen { height: 2, synced: true }"),
        seed!("inv-other-after-sync", "PeerOpen { height: 2, synced: true }"),
        seed!("inv-short-payload", "PeerRefused(Inv(Payload(UnexpectedEnd)))"),
        seed!("mix-long", "PeerRefused(UnsolicitedPong)"),
        seed!("network-mainnet", "PeerRefused(Extend(ProofOfWork))"),
        seed!("network-signet", "PeerRefused(Extend(ProofOfWork))"),
        seed!("network-testnet4", "PeerRefused(Extend(ProofOfWork))"),
        seed!("peer-refuses-wtxidrelay", "PeerRefused(LateWtxidRelay)"),
        seed!("peer-skips-version-and-verack", "PeerOpen { height: 0, synced: false }"),
        seed!("ping-bytes-after", "PeerOpen { height: 0, synced: false }"),
        seed!("ping-cut", "PeerRefused(Ping(UnexpectedEnd))"),
        seed!("ping-empty", "PeerRefused(Ping(UnexpectedEnd))"),
        seed!("ping-gets-pong", "PeerOpen { height: 0, synced: false }"),
        seed!("pong-answers", "PeerOpen { height: 0, synced: false }"),
        seed!("pong-bytes-after", "PeerOpen { height: 0, synced: false }"),
        seed!("pong-cut", "PeerRefused(Pong(UnexpectedEnd))"),
        seed!("pong-cut-after-answer", "PeerRefused(Pong(UnexpectedEnd))"),
        seed!("pong-high-bit", "PeerRefused(PongNonce)"),
        seed!("pong-low-bit", "PeerRefused(PongNonce)"),
        seed!("pong-other-nonce-after-answer", "PeerRefused(UnsolicitedPong)"),
        seed!("pong-twice", "PeerRefused(UnsolicitedPong)"),
        seed!("sync-below-full", "PeerOpen { height: 1999, synced: true }"),
        seed!("sync-empty-batch", "PeerOpen { height: 0, synced: true }"),
        seed!("sync-full-full-empty", "PeerOpen { height: 4000, synced: true }"),
        seed!("sync-full-late-tick-then-empty", "PeerOpen { height: 2000, synced: true }"),
        seed!("sync-full-then-short", "PeerOpen { height: 2002, synced: true }"),
        seed!("sync-longest-short-byte", "PeerOpen { height: 252, synced: true }"),
        seed!("sync-low-work-full-mainnet", "PeerRefused(HeadersSync(ProofOfWork))"),
        seed!("sync-low-work-full-off-tip-signet", "PeerOpen { height: 0, synced: false }"),
        seed!("sync-low-work-mainnet", "PeerRefused(ChainWorkTooLow)"),
        seed!("sync-low-work-regtest", "PeerOpen { height: 4002, synced: true }"),
        seed!("sync-low-work-regtest-at-batch-end", "PeerOpen { height: 2000, synced: true }"),
        seed!("sync-low-work-regtest-first-on-genesis", "PeerRefused(HeadersSync(NotOnLast))"),
        seed!("sync-low-work-regtest-first-short", "PeerRefused(HeadersSync(WorkTooLow))"),
        seed!("sync-low-work-regtest-second-above-first", "PeerOpen { height: 4002, synced: true }"),
        seed!("sync-low-work-regtest-second-break-second", "PeerRefused(HeadersSync(NotContinuous))"),
        seed!("sync-low-work-regtest-second-off-last", "PeerOpen { height: 0, synced: false }"),
        seed!("sync-low-work-regtest-second-other", "PeerRefused(HeadersSync(CommitmentMismatch))"),
        seed!("sync-low-work-regtest-second-short", "PeerRefused(HeadersSync(WorkTooLow))"),
        seed!("sync-low-work-regtest-short-at-min", "PeerOpen { height: 250, synced: true }"),
        seed!("sync-low-work-regtest-short-below-min", "PeerRefused(ChainWorkTooLow)"),
        seed!("sync-low-work-regtest-short-ends", "PeerOpen { height: 2125, synced: true }"),
        seed!("sync-low-work-signet", "PeerRefused(ChainWorkTooLow)"),
        seed!("sync-low-work-testnet4", "PeerRefused(ChainWorkTooLow)"),
        seed!("sync-one-header", "PeerOpen { height: 1, synced: true }"),
        seed!("sync-short-batch", "PeerOpen { height: 2, synced: true }"),
        seed!("sync-then-idle-turns", "PeerOpen { height: 2, synced: true }"),
        seed!("time-after-sync-only-ping-sets-wake", "PeerOpen { height: 2, synced: true }"),
        seed!("time-answered-ping-and-headers-timeout", "PeerRefused(HeadersTimeout)"),
        seed!("time-both-timeouts-ping-first", "PeerRefused(PingTimeout)"),
        seed!("time-headers-timeout-at-wake", "PeerRefused(HeadersTimeout)"),
        seed!("time-headers-timeout-late", "PeerRefused(HeadersTimeout)"),
        seed!("time-headers-timeout-ping-not-due", "PeerRefused(HeadersTimeout)"),
        seed!("time-late-pong-next-ping-at-once", "PeerOpen { height: 0, synced: true }"),
        seed!("time-next-getheaders-before-timeout", "PeerOpen { height: 2000, synced: false }"),
        seed!("time-next-getheaders-restarts-timeout", "PeerRefused(HeadersTimeout)"),
        seed!("time-next-ping-at-interval", "PeerOpen { height: 0, synced: true }"),
        seed!("time-next-ping-before-interval", "PeerOpen { height: 0, synced: true }"),
        seed!("time-no-message-before-headers-timeout", "PeerOpen { height: 0, synced: false }"),
        seed!("time-no-second-ping-while-outstanding", "PeerOpen { height: 0, synced: true }"),
        seed!("time-ping-timeout-at-wake", "PeerRefused(PingTimeout)"),
        seed!("time-ping-timeout-late", "PeerRefused(PingTimeout)"),
        seed!("time-ping-wake-before-headers-wake", "PeerOpen { height: 2000, synced: false }"),
        seed!("time-skipped-message-moves-nothing", "PeerRefused(HeadersTimeout)"),
        seed!("time-their-ping-does-not-move-ours", "PeerRefused(PingTimeout)"),
        seed!("sendheaders-after-sync", "PeerOpen { height: 1, synced: true }"),
        seed!("getheaders-after-sync", "PeerOpen { height: 1, synced: true }"),
        seed!("cmpctblock-high-bandwidth-after-sync", "PeerOpen { height: 1, synced: true }"),
    ];

    pub fn machines(data: &[u8]) {
        machines_run(data);
    }

    fn machines_run(data: &[u8]) -> ScriptEnd {
        let mut script = Script {
            unread: data,
            headers_written_count: 0,
            written_on: std::collections::HashMap::new(),
            header_by_hash: std::collections::HashMap::new(),
            branch_last: 0,
        };
        let (network, work_min, work_min_model) = script_network_work_min(script.byte());
        let nonce = script.nonce();
        let timestamp = nonce.cast_signed();
        let mut chain = crate::chain::ChainInner::new_with_config(
            network,
            crate::script_pool::ScriptPool::single_thread(),
        );
        let (handshake, outbound) = super::HandshakeMachine::begin(
            PEER_ADDRESS,
            timestamp,
            nonce,
            crate::tx_relay::Relay::Transactions,
        );
        machines_start_check(&outbound, timestamp, nonce);
        match handshake_run(&mut script, handshake, nonce) {
            Ok(()) => {
                let peer = super::SyncingState::new(&chain, work_min, SCRIPT_SALT, timestamp);
                peer_run(
                    &mut script,
                    &mut chain,
                    peer,
                    network,
                    work_min_model,
                    timestamp,
                )
            }
            Err(end) => end,
        }
    }

    fn script_network(byte: u8) -> crate::chainparams::Network {
        match byte % 4 {
            0 => crate::chainparams::Network::Regtest,
            1 => crate::chainparams::Network::Mainnet,
            2 => crate::chainparams::Network::Testnet4,
            _ => crate::chainparams::Network::Signet,
        }
    }

    fn script_network_work_min(byte: u8) -> (crate::chainparams::Network, crate::pow::Work, u128) {
        let network = script_network(byte);
        let (work_min, work_min_model) = match network {
            crate::chainparams::Network::Mainnet => (
                crate::pow::chain_work_min(network),
                0x1_1287_50f8_2f4c_3661_53a3_a030,
            ),
            crate::chainparams::Network::Testnet4 => (
                crate::pow::chain_work_min(network),
                0x9a0_fe15_d017_7d08_6304,
            ),
            crate::chainparams::Network::Signet => {
                (crate::pow::chain_work_min(network), 0xb46_3ea0_a4b8)
            }
            crate::chainparams::Network::CustomSignet(_) => {
                unreachable!("scripts choose built-in networks")
            }
            crate::chainparams::Network::Regtest => {
                let step_count = byte / 4;
                let Some(header_work) = crate::pow::work(SCRIPT_HEADER_BITS, network) else {
                    panic!("the script bits {SCRIPT_HEADER_BITS:#x} are not a regtest target");
                };
                let headers_count = usize::from(step_count) * SCRIPT_WORK_MIN_STEP;
                let work_min = (0..headers_count)
                    .fold(header_work, |work, _| work.saturating_add(header_work));
                const { assert!(usize::BITS <= 64) };
                let work_min_model = 2 + u128::from(step_count) * SCRIPT_WORK_MIN_STEP as u128 * 2;
                (work_min, work_min_model)
            }
        };
        (network, work_min, work_min_model)
    }

    fn machines_start_check(outbound: &super::HandshakeOutbound, timestamp: i64, nonce: u64) {
        let super::HandshakeOutbound::Version(payload) = outbound else {
            panic!("the handshake starts with {outbound:?}");
        };
        let ours = match crate::protocol::Version::decode(&mut payload.as_slice()) {
            Ok(ours) => ours,
            Err(error) => panic!("the decode refuses our `version`: {error}"),
        };
        let no_services = crate::protocol::ServiceFlags::NONE;
        let unspecified = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0));
        let user_agent = format!("/elo:{}/", env!("CARGO_PKG_VERSION"));
        assert_eq!(ours.version, crate::protocol::PROTOCOL_VERSION);
        assert_eq!(ours.services, no_services);
        assert_eq!(ours.timestamp, timestamp);
        assert_eq!(
            ours.addr_recv,
            crate::protocol::Address::new(no_services, PEER_ADDRESS)
        );
        assert_eq!(
            ours.addr_from,
            crate::protocol::Address::new(no_services, unspecified)
        );
        assert_eq!(ours.nonce, nonce);
        assert_eq!(ours.user_agent.as_bytes(), user_agent.as_bytes());
        assert_eq!(ours.start_height, 0);
        assert!(ours.relay);
    }

    #[derive(Debug)]
    enum FuzzPeer {
        Syncing(super::SyncingState),
        Synced {
            state: super::SyncedState,
            blocks: super::Blocks,
        },
    }

    impl FuzzPeer {
        fn receive(
            self,
            chain: &mut crate::chain::ChainInner,
            message: &crate::transport::Message,
            clock: u64,
            now: std::time::Instant,
        ) -> Result<(Self, super::SyncedReceived), super::PeerError> {
            match self {
                FuzzPeer::Syncing(state) => {
                    let received = match state.receive_step(chain, None, message, clock, now)? {
                        super::SyncingStateStep::Done(received) => received,
                        super::SyncingStateStep::Commit(pending, commit) => {
                            let completed = commit.run();
                            pending.finish(chain, None, completed)?
                        }
                    };
                    Ok(match received {
                        super::SyncingStateReceived::NoReply(state) => {
                            (FuzzPeer::Syncing(state), super::SyncedReceived::NoReply)
                        }
                        super::SyncingStateReceived::Pong(state, nonce) => {
                            (FuzzPeer::Syncing(state), super::SyncedReceived::Pong(nonce))
                        }
                        super::SyncingStateReceived::Synced(state, tip) => (
                            FuzzPeer::Synced {
                                state: *state,
                                blocks: super::Blocks::new(),
                            },
                            super::SyncedReceived::Tip(tip),
                        ),
                    })
                }
                FuzzPeer::Synced {
                    mut state,
                    mut blocks,
                } => {
                    if message.msg_type() == crate::protocol::CMPCTBLOCK
                        && let Ok(cmpct) =
                            crate::protocol::CmpctBlock::from_bytes(message.payload())
                    {
                        let high_bandwidth = if state.wants_compact_block_announce() {
                            super::HighBandwidthReceiveMode::Active
                        } else {
                            super::HighBandwidthReceiveMode::Disabled
                        };
                        let _ = state.receive_compact_block_header(
                            cmpct.header(),
                            high_bandwidth,
                            now,
                        )?;
                        return Ok((
                            FuzzPeer::Synced { state, blocks },
                            super::SyncedReceived::NoReply,
                        ));
                    }
                    if message.msg_type() == crate::protocol::GETHEADERS
                        && let Ok(request) =
                            crate::protocol::GetHeaders::decode(&mut message.payload())
                    {
                        let headers = chain.headers_for_locator(
                            request.locator(),
                            request.hash_stop(),
                            crate::protocol::HEADERS_COUNT_MAX,
                        );
                        assert!(headers.len() <= crate::protocol::HEADERS_COUNT_MAX);
                    }
                    let (state, received) =
                        match state.receive_step(chain, &mut blocks, true, message, clock, now)? {
                            super::SyncedStateStep::Done(state, received) => (state, received),
                            super::SyncedStateStep::Commit(pending, commit) => {
                                let completed = commit.run();
                                pending.finish(chain, &mut blocks, completed)?
                            }
                        };
                    Ok((FuzzPeer::Synced { state, blocks }, received))
                }
            }
        }

        fn prefers_headers(&self) -> bool {
            match self {
                FuzzPeer::Syncing(state) => state.prefers_headers(),
                FuzzPeer::Synced { state, .. } => state.prefers_headers(),
            }
        }

        fn wants_compact_block_announce(&self) -> bool {
            match self {
                FuzzPeer::Syncing(state) => state.wants_compact_block_announce(),
                FuzzPeer::Synced { state, .. } => state.wants_compact_block_announce(),
            }
        }

        fn progress(
            &self,
            chain: &crate::chain::ChainInner,
            now: std::time::Instant,
        ) -> super::Progress {
            match self {
                FuzzPeer::Syncing(state) => state.progress(chain, now),
                FuzzPeer::Synced { state, blocks } => {
                    let low_work_download = state.low_work_download(chain);
                    let blocks_in_flight = blocks.in_flight_count();
                    let peer_stall = state.active_stall(Some(blocks), now).map(|warning| {
                        super::TrackedStall::new(warning, std::time::Instant::now())
                    });
                    super::Progress::from_chain_access(
                        chain,
                        low_work_download,
                        blocks_in_flight,
                        peer_stall,
                    )
                }
            }
        }
    }

    fn handshake_run(
        script: &mut Script,
        mut handshake: super::HandshakeMachine,
        nonce: u64,
    ) -> Result<(), ScriptEnd> {
        let base = MessageBase {
            our_nonce: nonce,
            ping_nonce: 0,
            last: (bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]), 0),
            locator_below: Vec::new(),
            pending_blocks: Vec::new(),
        };
        let mut model = HandshakeModel {
            nonce,
            theirs: None,
            addr_format: crate::addr_relay::AddrFormat::V1,
            tx_id_kind: crate::tx_relay::IdKind::Txid,
            send_packages: false,
            message_count: 0,
        };
        while !script.unread.is_empty() {
            let unread_count = script.unread.len();
            let message_next = script.message(&base);
            assert!(script.unread.len() < unread_count);
            let Some(message) = message_next else {
                continue;
            };
            match (handshake.receive(&message), model.receive(&message)) {
                (Ok(super::HandshakeMachineStep::Wait(next)), Ok(HandshakeExpected::Wait)) => {
                    handshake = next;
                }
                (
                    Ok(super::HandshakeMachineStep::Reply(
                        next,
                        super::HandshakeOutbound::FeaturesAndVerack { send_packages },
                    )),
                    Ok(HandshakeExpected::Reply {
                        send_packages: expected_send_packages,
                    }),
                ) => {
                    assert_eq!(send_packages, expected_send_packages);
                    handshake = next;
                }
                (
                    Ok(super::HandshakeMachineStep::Done {
                        version,
                        addr_format,
                        tx_relay,
                    }),
                    Ok(HandshakeExpected::Done(expected, expected_format, expected_tx_relay)),
                ) => {
                    assert_eq!(version, expected);
                    assert_eq!(addr_format, expected_format);
                    assert_eq!(tx_relay, expected_tx_relay);
                    return Ok(());
                }
                (Err(error), Err(expected)) => {
                    assert_eq!(error, expected);
                    return Err(ScriptEnd::HandshakeRefused(error));
                }
                (step, expected) => panic!("the handshake gave {step:?}, not {expected:?}"),
            }
        }
        Err(ScriptEnd::HandshakeOpen)
    }

    fn peer_run(
        script: &mut Script,
        chain: &mut crate::chain::ChainInner,
        peer: super::SyncingState,
        network: crate::chainparams::Network,
        work_min: u128,
        timestamp: i64,
    ) -> ScriptEnd {
        let mut peer = FuzzPeer::Syncing(peer);
        let mut now = std::time::Instant::now();
        let clock = u64::from(script_header_time(SCRIPT_HEADERS_COUNT_MAX));
        let mut model = PeerModel::new(now, network, work_min, timestamp);
        while !script.unread.is_empty() {
            let unread_count = script.unread.len();
            let nonce = script.nonce();
            assert!(script.unread.len() < unread_count);
            let (ticked, wake) = match peer_tick(chain, peer, &mut model, now, nonce) {
                Ok(ticked) => ticked,
                Err(error) => return ScriptEnd::PeerRefused(error),
            };
            peer = ticked;
            let base = MessageBase {
                our_nonce: 0,
                ping_nonce: model.ping_nonce,
                last: model.download_last(),
                locator_below: model.locator_below(),
                pending_blocks: model.pending_block_hashes(),
            };
            if let Some(message) = script.message(&base) {
                peer = match peer_receive(chain, peer, &mut model, &message, clock, now) {
                    Ok(received) => received,
                    Err(error) => return ScriptEnd::PeerRefused(error),
                };
                branch_tip_check(chain, &peer, &model);
            }
            now = now_next(script.byte(), now, wake);
            assert!(model.height() <= script.headers_written_count);
        }
        ScriptEnd::PeerOpen {
            height: model.height(),
            synced: model.is_synced(),
        }
    }

    fn peer_tick(
        chain: &crate::chain::ChainInner,
        peer: FuzzPeer,
        model: &mut PeerModel,
        now: std::time::Instant,
        nonce: u64,
    ) -> Result<(FuzzPeer, std::time::Instant), super::PeerError> {
        let actual: Result<
            (
                FuzzPeer,
                Vec<super::PeerOutbound>,
                super::StallWarnings,
                std::time::Instant,
            ),
            _,
        > = match peer {
            FuzzPeer::Syncing(state) => {
                state
                    .tick(chain, now, nonce)
                    .map(|(state, outbound, wake)| {
                        let (outbounds, stall) = outbound.into_parts();
                        let mut stalls = super::StallWarnings::default();
                        if let Some(stall) = stall {
                            stalls.push(stall);
                        }
                        (FuzzPeer::Syncing(state), outbounds.collect(), stalls, wake)
                    })
            }
            FuzzPeer::Synced { state, mut blocks } => state
                .tick(chain, Some(&mut blocks), now, nonce)
                .map(|(state, outbound, wake)| {
                    let (outbounds, stalls) = outbound.into_parts();
                    (
                        FuzzPeer::Synced { state, blocks },
                        outbounds.collect(),
                        stalls,
                        wake,
                    )
                }),
        };
        match (actual, model.tick(now, nonce)) {
            (Ok((peer, outbounds, stalls, wake)), Ok(expected)) => {
                assert_eq!(wake, expected.wake);
                assert_eq!(stalls, expected.stalls);
                if let FuzzPeer::Synced { blocks, .. } = &peer {
                    let expected_in_flight: Vec<usize> = model
                        .blocks_in_flight
                        .iter()
                        .map(|(height, _)| *height)
                        .collect();
                    assert_eq!(blocks.in_flight_heights(), expected_in_flight);
                }
                let mut outbounds = outbounds.into_iter();
                if expected.ping {
                    match outbounds.next() {
                        Some(super::PeerOutbound::Ping(ping_nonce)) => {
                            assert_eq!(ping_nonce, nonce)
                        }
                        other => panic!("{other:?}, not a ping"),
                    }
                }
                if expected.send_headers {
                    match outbounds.next() {
                        Some(super::PeerOutbound::SendHeaders) => {}
                        other => panic!("{other:?}, not a sendheaders"),
                    }
                }
                if let Some(locator) = expected.get_headers {
                    match outbounds.next() {
                        Some(super::PeerOutbound::GetHeaders(get_headers)) => {
                            peer_get_headers_check(get_headers, &locator);
                        }
                        other => panic!("{other:?}, not a getheaders"),
                    }
                }
                if let Some(hashes) = expected.get_data {
                    match outbounds.next() {
                        Some(super::PeerOutbound::GetData(get_data)) => {
                            peer_get_data_check(get_data, &hashes);
                        }
                        other => panic!("{other:?}, not a getdata"),
                    }
                }
                let extra = outbounds.next();
                assert!(extra.is_none(), "{extra:?}");
                Ok((peer, wake))
            }
            (Err(error), Err(expected)) => {
                assert_eq!(error, expected);
                Err(error)
            }
            (ticked, expected) => panic!("the tick gave {ticked:?}, not {expected:?}"),
        }
    }

    fn peer_get_data_check(
        get_data: crate::protocol::GetData,
        hashes: &[bitcoin_hashes::sha256d::Hash],
    ) {
        let mut encoded = Vec::new();
        get_data.encode(&mut encoded);

        let mut expected = Vec::new();
        crate::serialize::write_compact_size(&mut expected, hashes.len());
        for hash in hashes {
            expected.extend_from_slice(&0x4000_0002_u32.to_le_bytes());
            expected.extend_from_slice(hash.as_byte_array());
        }
        assert_eq!(encoded, expected);
    }

    fn peer_get_headers_check(
        get_headers: crate::protocol::GetHeaders,
        locator: &[bitcoin_hashes::sha256d::Hash],
    ) {
        let mut encoded = Vec::new();
        get_headers.encode(&mut encoded);

        let mut expected = Vec::new();
        expected.extend_from_slice(&crate::protocol::PROTOCOL_VERSION.to_le_bytes());
        crate::serialize::write_compact_size(&mut expected, locator.len());
        for hash in locator {
            expected.extend_from_slice(hash.as_byte_array());
        }
        expected.extend_from_slice(&[0; 32]);
        assert_eq!(encoded, expected);
    }

    fn peer_receive(
        chain: &mut crate::chain::ChainInner,
        peer: FuzzPeer,
        model: &mut PeerModel,
        message: &crate::transport::Message,
        clock: u64,
        now: std::time::Instant,
    ) -> Result<FuzzPeer, super::PeerError> {
        let actual = peer.receive(chain, message, clock, now);
        let received = match (actual, model.receive(message, now)) {
            (Ok((peer, super::SyncedReceived::NoReply)), Ok(ReceivedExpected::NoReply)) => {
                assert_eq!(peer.prefers_headers(), model.prefers_headers);
                assert_eq!(
                    peer.wants_compact_block_announce(),
                    model.compact_block_v2 == super::CompactBlockV2Mode::HighBandwidth
                );
                Ok(peer)
            }
            (
                Ok((peer, super::SyncedReceived::Pong(nonce))),
                Ok(ReceivedExpected::Pong(expected)),
            ) => {
                assert_eq!(nonce, expected);
                Ok(peer)
            }
            (Ok((peer, super::SyncedReceived::Tip(tip))), Ok(ReceivedExpected::Synced)) => {
                assert_eq!(tip.hash(), model.tip());
                assert_eq!(tip.height(), model.height());
                assert_eq!(tip.work().to_string(), format!("{:064x}", model.work()));
                Ok(peer)
            }
            (
                Ok((peer, super::SyncedReceived::Blocks(blocks))),
                Ok(ReceivedExpected::Blocks(expected)),
            ) => {
                let actual: Vec<_> = blocks
                    .iter()
                    .map(|block| {
                        (
                            block.height().get(),
                            block.hash(),
                            block.transactions_count(),
                        )
                    })
                    .collect();
                assert_eq!(actual, expected);
                Ok(peer)
            }
            (Err(error), Err(expected)) => {
                assert_eq!(error, expected);
                Err(error)
            }
            (received, expected) => panic!("the peer gave {received:?}, not {expected:?}"),
        };
        received.inspect(|peer| {
            peer.progress(chain, now);
        })
    }

    fn branch_tip_check(chain: &crate::chain::ChainInner, peer: &FuzzPeer, model: &PeerModel) {
        let connected = chain.connected_height();
        assert_eq!(connected, model.connected_height);
        let tip = match peer {
            FuzzPeer::Syncing(state) => state
                .branch_tip
                .and_then(|tip| chain.branch_tip_current(tip)),
            FuzzPeer::Synced { state, .. } => state
                .branch_tip
                .and_then(|tip| chain.branch_tip_current(tip)),
        }
        .map(|tip| (tip.hash(), tip.work_max().to_string()));
        let expected = model
            .branch_tip
            .map(|(hash, work, _)| (hash, format!("{work:064x}")));
        assert_eq!(tip, expected);
    }

    fn now_next(byte: u8, now: std::time::Instant, wake: std::time::Instant) -> std::time::Instant {
        assert!(now < wake);
        let unit_count = u64::from(byte / 4);
        let next = match byte % 4 {
            0 => now + std::time::Duration::from_secs(unit_count),
            1 => wake - std::time::Duration::from_nanos(1),
            2 => wake,
            _ => wake + std::time::Duration::from_mins(unit_count),
        };
        assert!(now <= next);
        next
    }

    struct Script<'a> {
        unread: &'a [u8],
        headers_written_count: usize,
        written_on:
            std::collections::HashMap<bitcoin_hashes::sha256d::Hash, crate::block::BlockHeader>,
        header_by_hash: std::collections::HashMap<
            bitcoin_hashes::sha256d::Hash,
            (crate::block::BlockHeader, usize, u32, bool),
        >,
        branch_last: u32,
    }

    impl Script<'_> {
        fn byte(&mut self) -> u8 {
            let (byte, rest) = self.unread.split_first().unwrap_or((&0, &[]));
            self.unread = rest;
            *byte
        }

        fn signed_byte(&mut self) -> i8 {
            i8::from_le_bytes([self.byte()])
        }

        fn nonce(&mut self) -> u64 {
            u64::from(self.byte()).wrapping_mul(NONCE_SPREAD)
        }

        fn message(&mut self, base: &MessageBase) -> Option<crate::transport::Message> {
            let kind = self.byte();
            let (msg_type, mut payload) = match kind % 8 {
                0 => return None,
                1 => (
                    crate::protocol::VERSION,
                    self.version_payload(base.our_nonce, kind / 8),
                ),
                2 if kind / 8 == 31 => (
                    crate::protocol::HEADERS,
                    self.headers_payload(base.last, false, false),
                ),
                2 if kind / 8 == 30 => (crate::protocol::SENDADDRV2, Vec::new()),
                2 if kind / 8 == 29 => (crate::protocol::SENDTXRCNCL, vec![0; 12]),
                2 if kind / 8 == 28 => (
                    crate::protocol::SENDPACKAGES,
                    u64::from(self.byte() % 3).to_le_bytes().to_vec(),
                ),
                2 if kind / 8 == 27 => (crate::protocol::ANCPKGINFO, vec![self.byte(); 32]),
                2 if kind / 8 == 26 => (crate::protocol::SENDHEADERS, Vec::new()),
                2 if kind / 8 == 25 => (crate::protocol::GETHEADERS, self.getheaders_payload(base)),
                2 if kind / 8 == 24 => (crate::protocol::SENDCMPCT, self.sendcmpct_payload()),
                2 if kind / 8 == 23 => (crate::protocol::CMPCTBLOCK, self.cmpctblock_payload(base)),
                2 => (crate::protocol::VERACK, Vec::new()),
                3 => (crate::protocol::PING, self.nonce().to_le_bytes().to_vec()),
                4 => (crate::protocol::PONG, self.pong_payload(base.ping_nonce)),
                5 => {
                    let payload = match usize::from(kind / 8).checked_sub(1) {
                        None => self.headers_payload(base.last, false, true),
                        Some(index) => self.headers_payload(base.on_locator(index), true, true),
                    };
                    (crate::protocol::HEADERS, payload)
                }
                6 => match usize::from(kind / 8).checked_sub(1) {
                    None => (crate::protocol::WTXIDRELAY, Vec::new()),
                    Some(slot) => (crate::protocol::BLOCK, self.block_payload(base, slot)),
                },
                _ => (crate::protocol::INV, self.inv_payload()),
            };
            let length = payload
                .len()
                .saturating_add_signed(isize::from(self.signed_byte()));
            payload.resize(length, 0xaa);
            Some(message_read(msg_type, &payload))
        }

        fn version_payload(&mut self, our_nonce: u64, services_selector: u8) -> Vec<u8> {
            let their_nonce = our_nonce.wrapping_add(u64::from(self.byte()));
            let their_relay = if (services_selector & 16) == 0 {
                crate::tx_relay::Relay::Transactions
            } else {
                crate::tx_relay::Relay::BlocksOnly
            };
            let mut theirs = super::our_version(
                PEER_ADDRESS,
                0,
                their_nonce,
                their_relay,
                crate::protocol::ServiceFlags::NONE,
                0,
            );
            theirs.version = super::PROTOCOL_VERSION_MIN + i32::from(self.signed_byte());
            theirs.services = match services_selector.checked_sub(1) {
                None => crate::protocol::ServiceFlags::NETWORK_WITNESS,
                Some(bits) => crate::protocol::ServiceFlags::from_bits(u64::from(bits)),
            };
            let mut payload = Vec::new();
            theirs.encode(&mut payload);
            payload
        }

        fn block_payload(&mut self, base: &MessageBase, slot: usize) -> Vec<u8> {
            let mode = self.byte();
            let (header, height, tag, valid) = if mode & 1 == 0
                && !base.pending_blocks.is_empty()
                && let Some(entry) = self
                    .header_by_hash
                    .get(&base.pending_blocks[slot % base.pending_blocks.len()])
            {
                *entry
            } else {
                (FRAME_NETWORK.genesis(), 1, 0, true)
            };
            let mut payload = Vec::new();
            header.encode(&mut payload);
            payload.push(1);
            let mut tx = script_coinbase_bytes(height, tag, valid);
            match (mode >> 1) % 3 {
                0 => payload.extend_from_slice(&tx),
                1 => {
                    tx[42] ^= 1;
                    payload.extend_from_slice(&tx);
                }
                _ => {
                    let lock_time_start = tx.len() - size_of::<u32>();
                    payload.extend_from_slice(&tx[..4]);
                    payload.extend_from_slice(&[0x00, 0x01]);
                    payload.extend_from_slice(&tx[4..lock_time_start]);
                    payload.extend_from_slice(&[0x01, 0x01, 0xaa]);
                    payload.extend_from_slice(&tx[lock_time_start..]);
                }
            }
            payload
        }

        fn inv_payload(&mut self) -> Vec<u8> {
            let mut payload = vec![1];
            payload.extend_from_slice(&u32::from(self.byte()).to_le_bytes());
            payload.extend_from_slice(&[0xbb; 32]);
            payload
        }

        fn getheaders_payload(&mut self, base: &MessageBase) -> Vec<u8> {
            let locator = vec![base.last.0];
            let mut payload = Vec::new();
            crate::protocol::GetHeaders::new(locator).encode(&mut payload);
            payload
        }

        fn sendcmpct_payload(&mut self) -> Vec<u8> {
            let flags = self.byte();
            let announce = (flags & 1) != 0;
            let version = match (flags >> 1) % 3 {
                0 => crate::protocol::COMPACT_BLOCK_VERSION_2,
                1 => 1,
                _ => 3,
            };
            let mut payload = Vec::new();
            crate::protocol::SendCmpct { announce, version }.encode(&mut payload);
            payload
        }

        fn cmpctblock_payload(&mut self, base: &MessageBase) -> Vec<u8> {
            let nonce = self.nonce();
            let header = self
                .header_by_hash
                .get(&base.last.0)
                .map_or_else(|| FRAME_NETWORK.genesis(), |&(header, _, _, _)| header);
            let cmpct = crate::protocol::CmpctBlock::new(
                header,
                nonce,
                vec![crate::protocol::ShortTxId::from_bytes([1; 6])],
                Vec::new(),
            )
            .expect("single-short-id compact block is valid");
            let mut payload = Vec::new();
            cmpct.encode(&mut payload);
            payload
        }

        fn pong_payload(&mut self, ping_nonce: u64) -> Vec<u8> {
            let byte = self.byte();
            let theirs = match byte {
                0 => ping_nonce,
                _ => ping_nonce ^ (1 << pong_flip_bit(byte)),
            };
            assert_eq!(theirs == ping_nonce, byte == 0);
            theirs.to_le_bytes().to_vec()
        }

        fn headers_payload(
            &mut self,
            (last_hash, last_height): (bitcoin_hashes::sha256d::Hash, usize),
            branches: bool,
            valid: bool,
        ) -> Vec<u8> {
            assert!(last_height <= self.headers_written_count);
            let count_asked = count_read(self.byte());
            let count = count_asked.min(SCRIPT_HEADERS_COUNT_MAX - self.headers_written_count);
            assert!(self.headers_written_count + count <= SCRIPT_HEADERS_COUNT_MAX);
            assert!(count <= HEADERS_FULL_COUNT + 1);
            let wrong_prev_index = match self.byte() {
                0 => None,
                255 => count.checked_sub(1),
                byte => Some(usize::from(byte) - 1),
            }
            .filter(|index| *index < count);
            let branch_index = branches
                .then(|| branch_index_read(self.byte()))
                .filter(|index| *index < count);

            let mut payload = Vec::new();
            crate::serialize::write_compact_size(&mut payload, count);
            let mut prev = last_hash;
            for index in 0..count {
                self.headers_written_count += 1;
                let height = last_height + index + 1;
                if Some(index) == branch_index {
                    self.branch_last += 1;
                }
                let header = if Some(index) == wrong_prev_index {
                    script_header_mined(hash_wrong(prev), height, self.branch_last, valid)
                } else {
                    match self.written_on.get(&prev) {
                        Some(written) if valid && Some(index) != branch_index => *written,
                        _ => {
                            let header = script_header_mined(prev, height, self.branch_last, valid);
                            if valid {
                                self.written_on.insert(prev, header);
                            }
                            self.header_by_hash
                                .insert(header.hash(), (header, height, self.branch_last, valid));
                            assert!(self.written_on.len() <= self.headers_written_count);
                            assert!(self.header_by_hash.len() <= self.headers_written_count);
                            header
                        }
                    }
                };
                header.encode(&mut payload);
                crate::serialize::write_compact_size(&mut payload, 0);
                prev = header.hash();
            }
            payload
        }
    }

    fn count_read(byte: u8) -> usize {
        match byte {
            253 => HEADERS_FULL_COUNT + 1,
            254 => HEADERS_FULL_COUNT - 1,
            255 => HEADERS_FULL_COUNT,
            byte => usize::from(byte),
        }
    }

    fn branch_index_read(byte: u8) -> usize {
        count_read(byte)
    }

    fn script_header_mined(
        prev: bitcoin_hashes::sha256d::Hash,
        height: usize,
        tag: u32,
        valid: bool,
    ) -> crate::block::BlockHeader {
        crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: SCRIPT_HEADER_VERSION,
            prev,
            merkle_root: script_merkle_root(height, tag, valid),
            time: script_header_time(height),
            bits: SCRIPT_HEADER_BITS,
            nonce: 0,
        })
    }

    struct MessageBase {
        our_nonce: u64,
        ping_nonce: u64,
        last: (bitcoin_hashes::sha256d::Hash, usize),
        locator_below: Vec<(bitcoin_hashes::sha256d::Hash, usize)>,
        pending_blocks: Vec<bitcoin_hashes::sha256d::Hash>,
    }

    impl MessageBase {
        fn on_locator(&self, index: usize) -> (bitcoin_hashes::sha256d::Hash, usize) {
            let Some(below) = index.checked_sub(1) else {
                return self.last;
            };
            self.locator_below
                .get(below)
                .or(self.locator_below.last())
                .copied()
                .unwrap_or(self.last)
        }
    }

    fn hash_wrong(hash: bitcoin_hashes::sha256d::Hash) -> bitcoin_hashes::sha256d::Hash {
        let mut bytes = hash.to_byte_array();
        bytes[31] ^= 1;
        let wrong = bitcoin_hashes::sha256d::Hash::from_byte_array(bytes);
        assert_ne!(wrong, hash);
        wrong
    }

    fn message_read(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> crate::transport::Message {
        let frame = crate::transport::encode(FRAME_NETWORK, msg_type, payload);
        let Some((header, read_payload)) = frame.split_first_chunk() else {
            panic!("a frame of {} bytes has no header", frame.len());
        };
        let message = crate::transport::decode_header(FRAME_NETWORK, header)
            .and_then(|header| crate::transport::check_payload(header, read_payload.to_vec()));
        match message {
            Ok(message) => {
                assert_eq!(message.msg_type(), msg_type);
                assert_eq!(message.payload(), payload);
                message
            }
            Err(error) => panic!("elo refuses a frame that it wrote: {error}"),
        }
    }

    struct HandshakeModel {
        nonce: u64,
        theirs: Option<crate::protocol::Version>,
        addr_format: crate::addr_relay::AddrFormat,
        tx_id_kind: crate::tx_relay::IdKind,
        send_packages: bool,
        message_count: u32,
    }

    #[derive(Debug)]
    enum HandshakeExpected {
        Wait,
        Reply {
            send_packages: bool,
        },
        Done(
            crate::protocol::Version,
            crate::addr_relay::AddrFormat,
            crate::tx_relay::PeerProtocol,
        ),
    }

    impl HandshakeModel {
        fn receive(
            &mut self,
            message: &crate::transport::Message,
        ) -> Result<HandshakeExpected, super::HandshakeError> {
            assert!(self.message_count < super::MESSAGE_COUNT_MAX);
            self.message_count += 1;
            if let Some(theirs) = &self.theirs {
                assert!(theirs.version >= super::PROTOCOL_VERSION_MIN);
                assert_ne!(theirs.nonce, self.nonce);
            }

            let msg_type = message.msg_type();
            let expected = match &self.theirs {
                None if msg_type == crate::protocol::VERSION => {
                    let theirs = crate::protocol::Version::decode(&mut message.payload())
                        .map_err(super::HandshakeError::Version)?;
                    if theirs.version < super::PROTOCOL_VERSION_MIN {
                        return Err(super::HandshakeError::Obsolete(theirs.version));
                    }
                    if theirs.nonce == self.nonce {
                        return Err(super::HandshakeError::SelfConnection);
                    }
                    if !theirs
                        .services
                        .has(crate::protocol::ServiceFlags::NETWORK_WITNESS)
                    {
                        return Err(super::HandshakeError::MissingServices(theirs.services));
                    }
                    let send_packages = theirs.relay();
                    self.theirs = Some(theirs);
                    HandshakeExpected::Reply { send_packages }
                }
                Some(theirs) if msg_type == crate::protocol::VERACK => {
                    return Ok(HandshakeExpected::Done(
                        theirs.clone(),
                        self.addr_format,
                        crate::tx_relay::PeerProtocol::from_negotiated(
                            self.tx_id_kind,
                            self.send_packages,
                        ),
                    ));
                }
                Some(_) if msg_type == crate::protocol::SENDADDRV2 => {
                    self.addr_format = crate::addr_relay::AddrFormat::V2;
                    HandshakeExpected::Wait
                }
                Some(_) if msg_type == crate::protocol::WTXIDRELAY => {
                    self.tx_id_kind = crate::tx_relay::IdKind::Wtxid;
                    HandshakeExpected::Wait
                }
                Some(theirs) if msg_type == crate::protocol::SENDPACKAGES => {
                    if theirs.relay()
                        && let Ok(parsed) =
                            crate::protocol::SendPackages::from_bytes(message.payload())
                        && parsed.version >= crate::protocol::SENDPACKAGES_VERSION_1
                    {
                        self.send_packages = true;
                    }
                    HandshakeExpected::Wait
                }
                Some(_) if msg_type == crate::protocol::SENDTXRCNCL => HandshakeExpected::Wait,
                _ => return Err(super::HandshakeError::PreHandshakeMessage),
            };
            if self.message_count < super::MESSAGE_COUNT_MAX {
                Ok(expected)
            } else {
                Err(super::HandshakeError::TooManyMessages)
            }
        }
    }

    struct PeerModel {
        unconnected_headers: u8,
        cancelled_block_requests: Vec<bitcoin_hashes::sha256d::Hash>,
        unsolicited_block_deadline: Option<std::time::Instant>,
        unsolicited_blocks: u8,
        prefers_headers: bool,
        compact_block_v2: super::CompactBlockV2Mode,
        ping_deadline: std::time::Instant,
        ping_nonce: u64,
        ping_outstanding: bool,
        ping_warned: bool,
        sync_timer: Option<SyncTimerModel>,
        get_headers: GetHeadersModel,
        send_headers: SendHeadersModel,
        chain: Vec<bitcoin_hashes::sha256d::Hash>,
        network: crate::chainparams::Network,
        work_min: u128,
        salt_left: bool,
        branch_tip: Option<(bitcoin_hashes::sha256d::Hash, u128, usize)>,
        download: DownloadModel,
        connected_height: usize,
        next_block_height: usize,
        blocks_in_flight: Vec<(usize, bitcoin_hashes::sha256d::Hash)>,
        ready_blocks: Vec<(usize, bitcoin_hashes::sha256d::Hash, std::num::NonZeroUsize)>,
        block_deadline: Option<std::time::Instant>,
        block_warned: bool,
        best: Option<u128>,
        chain_sync: ChainSyncModel,
    }

    struct SyncTimerModel {
        deadline: std::time::Instant,
        window_deadline: std::time::Instant,
        window_headers: usize,
    }

    #[derive(Clone, Copy)]
    enum ChainSyncModel {
        Syncing,
        Off,
        Behind {
            since: std::time::Instant,
            deadline: std::time::Instant,
            warned: bool,
        },
        Grace {
            deadline: std::time::Instant,
            probed: bool,
        },
    }

    enum DownloadModel {
        Chain,
        Branch {
            fork: usize,
            hashes: Vec<bitcoin_hashes::sha256d::Hash>,
        },
        Presync {
            start: usize,
            hashes: Vec<bitcoin_hashes::sha256d::Hash>,
        },
        Redownload {
            start: usize,
            presync: Vec<bitcoin_hashes::sha256d::Hash>,
            buffer: Vec<bitcoin_hashes::sha256d::Hash>,
        },
    }

    enum ExtendedModel {
        Taken,
        Kept,
        Branch {
            fork: usize,
            hashes: Vec<bitcoin_hashes::sha256d::Hash>,
        },
        BelowMargin {
            fork: usize,
            hashes: Vec<bitcoin_hashes::sha256d::Hash>,
        },
        KeptOver {
            hash: bitcoin_hashes::sha256d::Hash,
            work_max: u128,
        },
    }

    #[derive(Debug)]
    enum HeaderFault {
        Prev,
        ProofOfWork,
    }

    enum GetHeadersModel {
        Due,
        Outstanding(std::time::Instant),
        Ended,
    }

    #[derive(PartialEq)]
    enum SendHeadersModel {
        Unsent,
        Sent,
    }

    #[derive(Debug)]
    struct TickExpected {
        ping: bool,
        send_headers: bool,
        get_headers: Option<Vec<bitcoin_hashes::sha256d::Hash>>,
        get_data: Option<Vec<bitcoin_hashes::sha256d::Hash>>,
        stalls: super::StallWarnings,
        wake: std::time::Instant,
    }

    #[derive(Debug)]
    enum ReceivedExpected {
        NoReply,
        Pong(u64),
        Synced,
        Blocks(Vec<(usize, bitcoin_hashes::sha256d::Hash, std::num::NonZeroUsize)>),
    }

    impl PeerModel {
        fn new(
            now: std::time::Instant,
            network: crate::chainparams::Network,
            work_min: u128,
            timestamp: i64,
        ) -> PeerModel {
            let genesis_time = i128::from(network.genesis().time);
            let behind_count = (i128::from(timestamp) - genesis_time).max(0) / 600;
            let behind_ms = u64::try_from(behind_count.min(i128::from(u32::MAX))).unwrap();
            let sync_timeout = std::time::Duration::from_millis(900_000 + behind_ms);
            PeerModel {
                unconnected_headers: 0,
                cancelled_block_requests: Vec::new(),
                unsolicited_block_deadline: None,
                unsolicited_blocks: 0,
                prefers_headers: false,
                compact_block_v2: super::CompactBlockV2Mode::Unsupported,
                ping_deadline: now,
                ping_nonce: 0,
                ping_outstanding: false,
                ping_warned: false,
                sync_timer: Some(SyncTimerModel {
                    deadline: now + sync_timeout,
                    window_deadline: now + super::HEADERS_SYNC_PROGRESS_WINDOW,
                    window_headers: 0,
                }),
                get_headers: GetHeadersModel::Due,
                send_headers: SendHeadersModel::Unsent,
                chain: vec![network.genesis().hash()],
                network,
                work_min,
                salt_left: true,
                branch_tip: None,
                download: DownloadModel::Chain,
                connected_height: 0,
                next_block_height: 1,
                blocks_in_flight: Vec::new(),
                ready_blocks: Vec::new(),
                block_deadline: None,
                block_warned: false,
                best: None,
                chain_sync: ChainSyncModel::Syncing,
            }
        }

        fn pending_block_hashes(&self) -> Vec<bitcoin_hashes::sha256d::Hash> {
            self.blocks_in_flight
                .iter()
                .map(|(_, hash)| *hash)
                .chain(self.cancelled_block_requests.iter().copied())
                .collect()
        }

        fn tip(&self) -> bitcoin_hashes::sha256d::Hash {
            self.chain[self.height()]
        }

        fn download_last(&self) -> (bitcoin_hashes::sha256d::Hash, usize) {
            let (start, hashes) = match &self.download {
                DownloadModel::Chain => return (self.tip(), self.height()),
                DownloadModel::Branch { fork, hashes } => (*fork, hashes),
                DownloadModel::Presync { start, hashes, .. } => (*start, hashes),
                DownloadModel::Redownload { start, buffer, .. } => (*start, buffer),
            };
            assert!(start <= self.height());
            let last = hashes.last().copied().unwrap_or(self.chain[start]);
            (last, start + hashes.len())
        }

        fn locator_heights(&self) -> Vec<usize> {
            let mut heights = Vec::new();
            let mut height = self.height();
            let mut step = 1;
            loop {
                heights.push(height);
                if height == 0 {
                    break;
                }
                height = height.saturating_sub(step);
                if heights.len() >= crate::chain::LOCATOR_DENSE_COUNT - 1 {
                    step *= 2;
                }
            }
            heights
        }

        fn locator_below(&self) -> Vec<(bitcoin_hashes::sha256d::Hash, usize)> {
            if !matches!(self.download, DownloadModel::Chain) {
                let (_, height) = self.download_last();
                return if height == 0 {
                    Vec::new()
                } else {
                    vec![(self.chain[0], 0)]
                };
            }
            self.locator_heights()
                .into_iter()
                .skip(1)
                .map(|height| (self.chain[height], height))
                .collect()
        }

        fn locator(&self) -> Vec<bitcoin_hashes::sha256d::Hash> {
            std::iter::once(self.download_last())
                .chain(self.locator_below())
                .map(|(hash, _)| hash)
                .collect()
        }

        fn locator_height(&self, prev: bitcoin_hashes::sha256d::Hash) -> Option<usize> {
            std::iter::once(self.download_last())
                .chain(self.locator_below())
                .find(|(hash, _)| *hash == prev)
                .map(|(_, height)| height)
        }

        fn is_synced(&self) -> bool {
            matches!(self.get_headers, GetHeadersModel::Ended)
        }

        fn is_behind(&self) -> bool {
            self.height() > 0 && self.best.is_none_or(|best| best < self.work())
        }

        fn tick(
            &mut self,
            now: std::time::Instant,
            nonce: u64,
        ) -> Result<TickExpected, super::PeerError> {
            let mut stalls = super::StallWarnings::default();
            let ping = if now < self.ping_deadline {
                let sent = self.ping_deadline - super::PING_TIMEOUT;
                if self.ping_outstanding
                    && !self.ping_warned
                    && now >= sent + super::PING_STALL_WARN
                {
                    self.ping_warned = true;
                    stalls.push(super::StallWarning::new(
                        super::StallKind::Ping,
                        now.duration_since(sent),
                    ));
                }
                false
            } else if self.ping_outstanding {
                return Err(super::PeerError::PingTimeout);
            } else {
                true
            };
            if let Some(timer) = &mut self.sync_timer {
                if let GetHeadersModel::Outstanding(deadline) = self.get_headers
                    && now >= deadline
                {
                    return Err(super::PeerError::HeadersTimeout);
                }
                if now >= timer.deadline {
                    return Err(super::PeerError::HeadersSyncTimeout);
                }
                if timer.window_headers >= super::HEADERS_SYNC_HEADERS_PER_WINDOW_MIN {
                    timer.window_headers = 0;
                    timer.window_deadline = now + super::HEADERS_SYNC_PROGRESS_WINDOW;
                } else if now >= timer.window_deadline {
                    return Err(super::PeerError::HeadersSyncTimeout);
                }
            }
            let (ask, chain_sync_stall) = self.chain_sync_tick(now)?;
            if let Some(stall) = chain_sync_stall {
                stalls.push(stall);
            }
            let probe_below_tip = matches!(self.chain_sync, ChainSyncModel::Syncing)
                && matches!(self.download, DownloadModel::Chain)
                && self.work() >= self.work_min
                && self.is_behind();
            let locator = if ask || probe_below_tip {
                if ask {
                    self.get_headers = GetHeadersModel::Due;
                }
                self.locator_below()
                    .into_iter()
                    .map(|(hash, _)| hash)
                    .collect()
            } else {
                self.locator()
            };
            let (get_headers, headers_deadline) = match self.get_headers {
                GetHeadersModel::Due => (true, Some(now + super::HEADERS_TIMEOUT)),
                GetHeadersModel::Outstanding(deadline) if now < deadline => (false, Some(deadline)),
                GetHeadersModel::Outstanding(_) => return Err(super::PeerError::HeadersTimeout),
                GetHeadersModel::Ended => (false, None),
            };
            if let Some(deadline) = self.block_deadline {
                if now >= deadline {
                    return Err(super::PeerError::BlockTimeout);
                }
                let since = deadline - super::BLOCK_TIMEOUT;
                if !self.block_warned && now >= since + super::BLOCK_STALL_WARN {
                    self.block_warned = true;
                    stalls.push(super::StallWarning::new(
                        super::StallKind::Block,
                        now.duration_since(since),
                    ));
                }
            }

            let synced = matches!(self.get_headers, GetHeadersModel::Ended);
            let send_headers = self.send_headers == SendHeadersModel::Unsent && synced;

            let mut asked = Vec::new();
            if synced {
                while self.blocks_in_flight.len() + self.ready_blocks.len()
                    < super::BLOCKS_WINDOW_MAX
                    && self.next_block_height <= self.height()
                {
                    let hash = self.chain[self.next_block_height];
                    self.blocks_in_flight.push((self.next_block_height, hash));
                    asked.push(hash);
                    self.next_block_height += 1;
                }
            }
            if !self.blocks_in_flight.is_empty() && self.block_deadline.is_none() {
                self.block_deadline = Some(now + super::BLOCK_TIMEOUT);
                self.block_warned = false;
            }
            if self.blocks_in_flight.len() + self.cancelled_block_requests.len()
                > super::PENDING_BLOCK_REPLIES_MAX
            {
                return Err(super::PeerError::TooManyPendingBlockReplies);
            }
            let get_data = (!asked.is_empty()).then_some(asked);

            if ping {
                self.ping_nonce = nonce;
                self.ping_outstanding = true;
                self.ping_warned = false;
                self.ping_deadline = now + super::PING_TIMEOUT;
            }
            if send_headers {
                self.send_headers = SendHeadersModel::Sent;
            }
            self.get_headers =
                headers_deadline.map_or(GetHeadersModel::Ended, GetHeadersModel::Outstanding);
            let ping_wake = if self.ping_outstanding && !self.ping_warned {
                self.ping_deadline - (super::PING_TIMEOUT - super::PING_STALL_WARN)
            } else {
                self.ping_deadline
            };
            let wake = headers_deadline.map_or(ping_wake, |deadline| deadline.min(ping_wake));
            let block_wake = self.block_deadline.map(|deadline| {
                if !self.block_warned {
                    deadline - (super::BLOCK_TIMEOUT - super::BLOCK_STALL_WARN)
                } else {
                    deadline
                }
            });
            let wake = block_wake.map_or(wake, |deadline| deadline.min(wake));
            let wake = self.sync_timer.as_ref().map_or(wake, |timer| {
                timer.deadline.min(timer.window_deadline).min(wake)
            });
            let wake = match self.chain_sync {
                ChainSyncModel::Behind {
                    since,
                    warned: false,
                    ..
                } => (since + super::CHAIN_SYNC_STALL_WARN).min(wake),
                ChainSyncModel::Behind {
                    deadline,
                    warned: true,
                    ..
                } => {
                    assert!(deadline > now);
                    deadline.min(wake)
                }
                ChainSyncModel::Grace { deadline, .. } => deadline.min(wake),
                _ => wake,
            };
            assert!(now < wake);
            Ok(TickExpected {
                ping,
                send_headers,
                get_headers: get_headers.then_some(locator),
                get_data,
                stalls,
                wake,
            })
        }

        fn chain_sync_tick(
            &mut self,
            now: std::time::Instant,
        ) -> Result<(bool, Option<super::StallWarning>), super::PeerError> {
            let behind = self.is_behind();
            let synced = matches!(self.get_headers, GetHeadersModel::Ended);
            let (chain_sync, ask, stall) = match self.chain_sync {
                ChainSyncModel::Syncing => (ChainSyncModel::Syncing, false, None),
                _ if !behind => (ChainSyncModel::Off, false, None),
                ChainSyncModel::Off => (
                    ChainSyncModel::Behind {
                        since: now,
                        deadline: now + super::CHAIN_SYNC_TIMEOUT,
                        warned: false,
                    },
                    false,
                    None,
                ),
                ChainSyncModel::Behind {
                    since,
                    deadline,
                    warned,
                } if now >= deadline => (
                    ChainSyncModel::Grace {
                        deadline: now + super::HEADERS_TIMEOUT,
                        probed: synced,
                    },
                    synced,
                    (!warned).then(|| {
                        super::StallWarning::new(
                            super::StallKind::ChainSync,
                            now.duration_since(since),
                        )
                    }),
                ),
                ChainSyncModel::Behind {
                    since,
                    deadline,
                    warned: false,
                } if now >= since + super::CHAIN_SYNC_STALL_WARN => (
                    ChainSyncModel::Behind {
                        since,
                        deadline,
                        warned: true,
                    },
                    false,
                    Some(super::StallWarning::new(
                        super::StallKind::ChainSync,
                        now.duration_since(since),
                    )),
                ),
                ChainSyncModel::Grace { deadline, .. } if now >= deadline => {
                    return Err(super::PeerError::ChainSyncTimeout);
                }
                ChainSyncModel::Grace {
                    deadline,
                    probed: false,
                } if synced => (
                    ChainSyncModel::Grace {
                        deadline,
                        probed: true,
                    },
                    true,
                    None,
                ),
                chain_sync => (chain_sync, false, None),
            };
            self.chain_sync = chain_sync;
            Ok((ask, stall))
        }

        fn receive(
            &mut self,
            message: &crate::transport::Message,
            now: std::time::Instant,
        ) -> Result<ReceivedExpected, super::PeerError> {
            let msg_type = message.msg_type();
            if msg_type == crate::protocol::PING {
                let nonce = message_nonce(message).map_err(super::PeerError::Ping)?;
                Ok(ReceivedExpected::Pong(nonce))
            } else if msg_type == crate::protocol::PONG {
                let theirs = message_nonce(message).map_err(super::PeerError::Pong)?;
                if !self.ping_outstanding {
                    Err(super::PeerError::UnsolicitedPong)
                } else if theirs != self.ping_nonce {
                    Err(super::PeerError::PongNonce)
                } else {
                    self.ping_outstanding = false;
                    self.ping_warned = false;
                    self.ping_deadline -= super::PING_TIMEOUT - super::PING_INTERVAL;
                    Ok(ReceivedExpected::NoReply)
                }
            } else if msg_type == crate::protocol::HEADERS {
                let received = self.receive_headers(message)?;
                let last = crate::protocol::Headers::decode(&mut message.payload())
                    .ok()
                    .and_then(|headers| headers.last().map(crate::block::BlockHeader::hash));
                if let Some(height) =
                    last.and_then(|hash| self.chain.iter().position(|active| *active == hash))
                {
                    self.best = self.best.max(Some(self.work_at(height)));
                }
                if matches!(received, ReceivedExpected::Synced)
                    && matches!(self.chain_sync, ChainSyncModel::Syncing)
                {
                    self.chain_sync = ChainSyncModel::Off;
                }
                Ok(received)
            } else if msg_type == crate::protocol::BLOCK {
                let mut input = message.payload();
                let header = crate::block::BlockHeader::decode(&mut input)
                    .map_err(super::PeerError::Block)?;
                let hash = header.hash();
                let Some(index) = self
                    .blocks_in_flight
                    .iter()
                    .position(|(_, pending)| *pending == hash)
                else {
                    if let Some(index) = self
                        .cancelled_block_requests
                        .iter()
                        .position(|request| *request == hash)
                    {
                        self.cancelled_block_requests.swap_remove(index);
                        return Ok(ReceivedExpected::NoReply);
                    }
                    if self.unsolicited_block_deadline.is_none_or(|end| now >= end) {
                        self.unsolicited_block_deadline =
                            Some(now + crate::p2p_bounds::UNSOLICITED_BLOCK_INTERVAL);
                        self.unsolicited_blocks = 0;
                    }
                    self.unsolicited_blocks += 1;
                    if self.unsolicited_blocks > crate::p2p_bounds::UNSOLICITED_BLOCKS_MAX {
                        return Err(super::PeerError::UnsolicitedBlockFlood);
                    }
                    return Ok(ReceivedExpected::NoReply);
                };
                let (height, _) = self.blocks_in_flight.remove(index);
                if index == 0 {
                    self.block_deadline = None;
                    self.block_warned = false;
                }
                let block = crate::block::Block::decode(&mut message.payload())
                    .map_err(super::PeerError::Block)?;
                let times_count = height.min(11);
                let median_height = height - times_count + times_count / 2;
                let prev_median_time_past = self.network.genesis().time
                    + u32::try_from(median_height).expect("height fits in u32");
                let position = crate::chain::BlockPosition::new(
                    self.network,
                    std::num::NonZeroUsize::new(height).expect("in-flight block height is nonzero"),
                    hash,
                    prev_median_time_past,
                );
                let checked = crate::block::PositionedBlock::new(block, position.position())
                    .expect("matching header hash")
                    .check()
                    .map_err(|error| match error {
                        crate::block::CheckError::Mutated(error) => {
                            super::PeerError::BlockMutation(error)
                        }
                        crate::block::CheckError::Invalid(error) => {
                            super::PeerError::BlockInvalid(error)
                        }
                    })?;
                let entry = (height, hash, checked.transactions_count());
                if height > self.connected_height + 1 {
                    let position = self
                        .ready_blocks
                        .binary_search_by_key(&height, |(queued, _, _)| *queued)
                        .expect_err("duplicate ready block");
                    self.ready_blocks.insert(position, entry);
                    return Ok(ReceivedExpected::NoReply);
                }
                assert_eq!(height, self.connected_height + 1);
                self.connected_height = height;
                let mut connected = vec![entry];
                while self
                    .ready_blocks
                    .first()
                    .is_some_and(|(queued, _, _)| *queued == self.connected_height + 1)
                {
                    let next = self.ready_blocks.remove(0);
                    self.connected_height = next.0;
                    connected.push(next);
                }
                Ok(ReceivedExpected::Blocks(connected))
            } else if msg_type == crate::protocol::CMPCTBLOCK {
                let accepted_high_bandwidth = self.is_synced()
                    && self.compact_block_v2 == super::CompactBlockV2Mode::HighBandwidth
                    && crate::protocol::CmpctBlock::from_bytes(message.payload()).is_ok();
                if !accepted_high_bandwidth {
                    if self.unsolicited_block_deadline.is_none_or(|end| now >= end) {
                        self.unsolicited_block_deadline =
                            Some(now + crate::p2p_bounds::UNSOLICITED_BLOCK_INTERVAL);
                        self.unsolicited_blocks = 0;
                    }
                    self.unsolicited_blocks += 1;
                    if self.unsolicited_blocks > crate::p2p_bounds::UNSOLICITED_BLOCKS_MAX {
                        return Err(super::PeerError::UnsolicitedBlockFlood);
                    }
                }
                Ok(ReceivedExpected::NoReply)
            } else if msg_type == crate::protocol::SENDHEADERS {
                self.prefers_headers = true;
                Ok(ReceivedExpected::NoReply)
            } else if msg_type == crate::protocol::SENDCMPCT {
                if let Ok(send_cmpct) = crate::protocol::SendCmpct::from_bytes(message.payload())
                    && send_cmpct.version == crate::protocol::COMPACT_BLOCK_VERSION_2
                {
                    self.compact_block_v2 = if send_cmpct.announce {
                        super::CompactBlockV2Mode::HighBandwidth
                    } else {
                        super::CompactBlockV2Mode::LowBandwidth
                    };
                }
                Ok(ReceivedExpected::NoReply)
            } else if msg_type == crate::protocol::INV {
                let has_block = message_inv_has_block(message).map_err(super::PeerError::Inv)?;
                if has_block && matches!(self.get_headers, GetHeadersModel::Ended) {
                    assert!(matches!(self.download, DownloadModel::Chain));
                    self.get_headers = GetHeadersModel::Due;
                }
                Ok(ReceivedExpected::NoReply)
            } else if msg_type == crate::protocol::WTXIDRELAY {
                Err(super::PeerError::LateWtxidRelay)
            } else if msg_type == crate::protocol::SENDADDRV2 {
                Err(super::PeerError::LateSendAddrV2)
            } else if msg_type == crate::protocol::SENDPACKAGES {
                Err(super::PeerError::LateSendPackages)
            } else {
                Ok(ReceivedExpected::NoReply)
            }
        }

        fn receive_headers(
            &mut self,
            message: &crate::transport::Message,
        ) -> Result<ReceivedExpected, super::PeerError> {
            let headers = crate::protocol::Headers::decode(&mut message.payload())
                .map_err(super::PeerError::Headers)?
                .into_vec();
            assert!(headers.len() <= HEADERS_FULL_COUNT);
            let announced = matches!(self.get_headers, GetHeadersModel::Ended);
            if let Some(first) = headers.first() {
                if self.chain.contains(&first.prev)
                    || self.download_last().0 == first.prev
                    || self
                        .branch_tip
                        .is_some_and(|(hash, _, _)| hash == first.prev)
                {
                    self.unconnected_headers = 0;
                } else {
                    self.unconnected_headers += 1;
                    if self.unconnected_headers
                        > crate::p2p_bounds::UNCONNECTED_HEADERS_MESSAGES_MAX
                    {
                        return Err(super::PeerError::UnconnectedHeaders);
                    }
                }
            }
            let mut fork = None;
            match self.get_headers {
                GetHeadersModel::Outstanding(_) => {
                    if let Some(first) = headers.first() {
                        let Some(height) = self.locator_height(first.prev) else {
                            return Ok(ReceivedExpected::NoReply);
                        };
                        fork = Some(height);
                    }
                }
                GetHeadersModel::Ended => {
                    assert!(matches!(self.download, DownloadModel::Chain));
                    if let Some(first) = headers.first()
                        && first.prev != self.tip()
                    {
                        return self.receive_off_tip(first.prev, &headers);
                    }
                }
                GetHeadersModel::Due => return Err(super::PeerError::UnsolicitedHeaders),
            }
            let full = headers.len() == HEADERS_FULL_COUNT;
            let download = std::mem::replace(&mut self.download, DownloadModel::Chain);
            let next = match download {
                DownloadModel::Chain if announced => {
                    let batch =
                        script_hashes(self.network, self.tip(), &headers).map_err(extend_error)?;
                    self.chain.extend(batch);
                    full.then_some(DownloadModel::Chain)
                }
                DownloadModel::Chain if full && self.work() < self.work_min => {
                    assert_eq!(self.height(), 0);
                    let hashes =
                        script_hashes(self.network, self.tip(), &headers).map_err(sync_error)?;
                    self.presync_start(0, hashes, full)?
                }
                DownloadModel::Chain => {
                    let extended = match fork {
                        None => ExtendedModel::Kept,
                        Some(fork) => self.extend_on_locator(fork, &headers)?,
                    };
                    self.chain_next(extended, full)?
                }
                DownloadModel::Branch { fork, hashes } => {
                    let extended = match (headers.first(), hashes.last()) {
                        (None, None) => ExtendedModel::Kept,
                        (None, Some(last)) => ExtendedModel::KeptOver {
                            hash: *last,
                            work_max: self.work_at(fork + hashes.len()),
                        },
                        (Some(first), _) => {
                            let last = hashes.last().copied().unwrap_or(self.chain[fork]);
                            if first.prev != last {
                                return Err(super::PeerError::Extend(
                                    crate::chain::ExtendError::NotOnBranch,
                                ));
                            }
                            let batch = script_hashes(self.network, last, &headers)
                                .map_err(extend_error)?;
                            self.extend_above(fork, hashes, batch, full)
                        }
                    };
                    self.chain_next(extended, full)?
                }
                DownloadModel::Presync { start, hashes } => {
                    let last = hashes.last().copied().unwrap_or(self.chain[start]);
                    script_on_last(last, &headers)?;
                    let batch = script_hashes(self.network, last, &headers).map_err(sync_error)?;
                    self.receive_presync(start, hashes, batch, full)?
                }
                DownloadModel::Redownload {
                    start,
                    presync,
                    buffer,
                } => self.receive_redownload(start, presync, buffer, &headers)?,
            };
            match next {
                Some(download) => {
                    if let Some(timer) = &mut self.sync_timer {
                        timer.window_headers += headers.len();
                    }
                    self.download = download;
                    self.get_headers = GetHeadersModel::Due;
                    Ok(ReceivedExpected::NoReply)
                }
                None if self.work() < self.work_min => Err(super::PeerError::ChainWorkTooLow),
                None => {
                    self.get_headers = GetHeadersModel::Ended;
                    self.sync_timer = None;
                    Ok(ReceivedExpected::Synced)
                }
            }
        }

        fn receive_off_tip(
            &mut self,
            prev: bitcoin_hashes::sha256d::Hash,
            headers: &[crate::block::BlockHeader],
        ) -> Result<ReceivedExpected, super::PeerError> {
            assert!(!headers.is_empty());
            let full = headers.len() == HEADERS_FULL_COUNT;
            if let Some((hash, work, _)) = self.branch_tip
                && hash == prev
            {
                let hashes = script_hashes(self.network, hash, headers).map_err(extend_error)?;
                const { assert!(usize::BITS <= 64) };
                let work = work + hashes.len() as u128 * SCRIPT_HEADER_WORK;
                if full || work > self.work() {
                    self.branch_tip = None;
                    self.get_headers = GetHeadersModel::Due;
                    return Ok(ReceivedExpected::NoReply);
                }
                let Some(last) = hashes.last() else {
                    panic!("an announcement off our tip has no header");
                };
                self.branch_tip = Some((*last, work, self.height()));
                return Ok(ReceivedExpected::Synced);
            }
            let hashes: Vec<_> = headers
                .iter()
                .map(crate::block::BlockHeader::hash)
                .collect();
            if !full && self.chain.windows(hashes.len()).any(|run| run == hashes) {
                return Ok(ReceivedExpected::Synced);
            }
            self.get_headers = GetHeadersModel::Due;
            Ok(ReceivedExpected::NoReply)
        }

        fn extend_on_locator(
            &mut self,
            fork: usize,
            headers: &[crate::block::BlockHeader],
        ) -> Result<ExtendedModel, super::PeerError> {
            assert!(!headers.is_empty());
            assert!(fork <= self.height());
            let batch =
                script_hashes(self.network, self.chain[fork], headers).map_err(extend_error)?;
            if fork == self.height() {
                self.chain.extend(batch);
                return Ok(ExtendedModel::Taken);
            }
            let full = headers.len() == HEADERS_FULL_COUNT;
            Ok(self.extend_above(fork, Vec::new(), batch, full))
        }

        fn extend_above(
            &mut self,
            base: usize,
            branch: Vec<bitcoin_hashes::sha256d::Hash>,
            batch: Vec<bitcoin_hashes::sha256d::Hash>,
            full: bool,
        ) -> ExtendedModel {
            assert!(!batch.is_empty());
            assert!(base < self.height());
            let shared = if branch.is_empty() {
                batch
                    .iter()
                    .zip(&self.chain[base + 1..])
                    .take_while(|(theirs, ours)| theirs == ours)
                    .count()
            } else {
                0
            };
            let fork = base + shared;
            let rest = &batch[shared..];
            if fork == self.height() {
                self.chain.extend_from_slice(rest);
                return ExtendedModel::Taken;
            }
            if rest.is_empty() {
                return ExtendedModel::Branch {
                    fork,
                    hashes: Vec::new(),
                };
            }
            let branch_count = branch.len();
            let mut hashes = branch;
            hashes.extend_from_slice(rest);
            let branch_work = self.work_at(fork + hashes.len());
            if branch_work < self.branch_work_min() {
                assert_eq!(branch_count, 0);
                if !full {
                    let Some(last) = hashes.last() else {
                        panic!("a branch below the margin has no header above the fork");
                    };
                    return ExtendedModel::KeptOver {
                        hash: *last,
                        work_max: self.below_margin_work_max(hashes.len()),
                    };
                }
                return if shared == 0 {
                    ExtendedModel::BelowMargin { fork, hashes }
                } else {
                    ExtendedModel::Branch {
                        fork,
                        hashes: Vec::new(),
                    }
                };
            }
            if branch_work <= self.work() {
                if !full {
                    let Some(last) = hashes.last() else {
                        panic!("a branch with no more work has no header above the fork");
                    };
                    return ExtendedModel::KeptOver {
                        hash: *last,
                        work_max: branch_work,
                    };
                }
                return ExtendedModel::Branch { fork, hashes };
            }
            if let Some((_, _, height)) = self.branch_tip
                && fork < height
            {
                self.branch_tip = None;
            }
            self.chain.truncate(fork + 1);
            self.chain.extend(hashes);
            self.connected_height = self.connected_height.min(fork);
            self.next_block_height = self.next_block_height.min(fork + 1);
            self.cancelled_block_requests.extend(
                self.blocks_in_flight
                    .iter()
                    .filter(|(height, _)| *height > fork)
                    .map(|(_, hash)| *hash),
            );
            self.blocks_in_flight.retain(|(height, _)| *height <= fork);
            self.ready_blocks.retain(|(height, _, _)| *height <= fork);
            if self.blocks_in_flight.is_empty() {
                self.block_deadline = None;
            }
            ExtendedModel::Taken
        }

        fn below_margin_work_max(&self, count: usize) -> u128 {
            const { assert!(usize::BITS <= 64) };
            let work_branch = count as u128 * SCRIPT_HEADER_WORK;
            let work_stop = work_branch + (self.work() - self.branch_work_min());
            let work_above_fork = (work_stop / SCRIPT_HEADER_WORK + 1) * SCRIPT_HEADER_WORK;
            assert!(work_above_fork > work_stop);
            let work = self.work() - work_above_fork + work_branch;
            assert!(work < self.branch_work_min());
            work
        }

        fn branch_work_min(&self) -> u128 {
            const { assert!(usize::BITS <= 64) };
            let behind = SCRIPT_HEADER_WORK * crate::chain::BRANCH_TIP_HEADERS_BEHIND_MAX as u128;
            self.work().saturating_sub(behind).max(self.work_min)
        }

        fn chain_next(
            &mut self,
            extended: ExtendedModel,
            full: bool,
        ) -> Result<Option<DownloadModel>, super::PeerError> {
            match extended {
                ExtendedModel::Taken => Ok(full.then_some(DownloadModel::Chain)),
                ExtendedModel::Kept => Ok(None),
                ExtendedModel::KeptOver { hash, work_max } => {
                    assert!(!full);
                    assert!(work_max <= self.work());
                    self.branch_tip = Some((hash, work_max, self.height()));
                    Ok(None)
                }
                _ if !full => Ok(None),
                ExtendedModel::Branch { fork, hashes } => {
                    Ok(Some(DownloadModel::Branch { fork, hashes }))
                }
                ExtendedModel::BelowMargin { fork, hashes } => {
                    self.presync_start(fork, hashes, full)
                }
            }
        }

        fn presync_start(
            &mut self,
            start: usize,
            batch: Vec<bitcoin_hashes::sha256d::Hash>,
            full: bool,
        ) -> Result<Option<DownloadModel>, super::PeerError> {
            if !self.salt_left {
                return Err(super::PeerError::SecondLowWorkSync);
            }
            self.salt_left = false;
            assert!(self.work_at(start) < self.branch_work_min());
            self.receive_presync(start, Vec::new(), batch, full)
        }

        fn receive_presync(
            &self,
            start: usize,
            mut hashes: Vec<bitcoin_hashes::sha256d::Hash>,
            batch: Vec<bitcoin_hashes::sha256d::Hash>,
            full: bool,
        ) -> Result<Option<DownloadModel>, super::PeerError> {
            hashes.extend(batch);
            if self.work_at(start + hashes.len()) >= self.branch_work_min() {
                Ok(Some(DownloadModel::Redownload {
                    start,
                    presync: hashes,
                    buffer: Vec::new(),
                }))
            } else if full {
                Ok(Some(DownloadModel::Presync { start, hashes }))
            } else {
                Err(super::PeerError::HeadersSync(
                    crate::headerssync::HeadersSyncError::WorkTooLow,
                ))
            }
        }

        fn receive_redownload(
            &mut self,
            start: usize,
            presync: Vec<bitcoin_hashes::sha256d::Hash>,
            mut buffer: Vec<bitcoin_hashes::sha256d::Hash>,
            headers: &[crate::block::BlockHeader],
        ) -> Result<Option<DownloadModel>, super::PeerError> {
            let work_min = self.branch_work_min();
            let period = self.network.commitment_period();
            let mut last = buffer.last().copied().unwrap_or(self.chain[start]);
            script_on_last(last, headers)?;
            for header in headers {
                let hash = script_hash(self.network, last, header).map_err(sync_error)?;
                buffer.push(hash);
                let height = start + buffer.len();
                let below_minimum = self.work_at(height) < work_min;
                let at_commitment = height % period == SCRIPT_OFFSET % period;
                if below_minimum && at_commitment {
                    let Some(first) = presync.get(buffer.len() - 1) else {
                        panic!("the first download has no header at {height}");
                    };
                    if script_commitment(*first) != script_commitment(hash) {
                        return Err(super::PeerError::HeadersSync(
                            crate::headerssync::HeadersSyncError::CommitmentMismatch,
                        ));
                    }
                }
                last = hash;
            }
            let full = headers.len() == HEADERS_FULL_COUNT;
            let on_tip = start == self.height();
            if self.work_at(start + buffer.len()) >= work_min {
                if on_tip {
                    self.chain.extend(buffer);
                    return Ok(full.then_some(DownloadModel::Chain));
                }
                let extended = self.extend_above(start, Vec::new(), buffer, full);
                assert!(!matches!(extended, ExtendedModel::BelowMargin { .. }));
                self.chain_next(extended, full)
            } else if full {
                assert!(buffer.len() <= self.network.redownload_buffer_size());
                Ok(Some(DownloadModel::Redownload {
                    start,
                    presync,
                    buffer,
                }))
            } else {
                Err(super::PeerError::HeadersSync(
                    crate::headerssync::HeadersSyncError::WorkTooLow,
                ))
            }
        }

        fn height(&self) -> usize {
            self.chain.len() - 1
        }

        fn work(&self) -> u128 {
            self.work_at(self.height())
        }

        fn work_at(&self, height: usize) -> u128 {
            let genesis_work: u128 = match self.network {
                crate::chainparams::Network::Mainnet | crate::chainparams::Network::Testnet4 => {
                    0x1_0001_0001
                }
                crate::chainparams::Network::Signet
                | crate::chainparams::Network::CustomSignet(_) => 0x49_d414,
                crate::chainparams::Network::Regtest => 2,
            };
            const { assert!(usize::BITS <= 64) };
            genesis_work + height as u128 * SCRIPT_HEADER_WORK
        }
    }

    fn script_hash(
        network: crate::chainparams::Network,
        below: bitcoin_hashes::sha256d::Hash,
        header: &crate::block::BlockHeader,
    ) -> Result<bitcoin_hashes::sha256d::Hash, HeaderFault> {
        if header.prev != below {
            return Err(HeaderFault::Prev);
        }
        assert_eq!(header.bits, SCRIPT_HEADER_BITS);
        assert_eq!(header.version, SCRIPT_HEADER_VERSION);
        assert!(header.hash().as_byte_array()[31] < 0x7f);
        if network != crate::chainparams::Network::Regtest {
            return Err(HeaderFault::ProofOfWork);
        }
        Ok(header.hash())
    }

    fn script_on_last(
        last: bitcoin_hashes::sha256d::Hash,
        headers: &[crate::block::BlockHeader],
    ) -> Result<(), super::PeerError> {
        match headers.first() {
            Some(first) if first.prev != last => Err(super::PeerError::HeadersSync(
                crate::headerssync::HeadersSyncError::NotOnLast,
            )),
            Some(_) | None => Ok(()),
        }
    }

    fn script_hashes(
        network: crate::chainparams::Network,
        below_first: bitcoin_hashes::sha256d::Hash,
        headers: &[crate::block::BlockHeader],
    ) -> Result<Vec<bitcoin_hashes::sha256d::Hash>, HeaderFault> {
        let mut hashes: Vec<bitcoin_hashes::sha256d::Hash> = Vec::with_capacity(headers.len());
        for header in headers {
            let below = hashes.last().copied().unwrap_or(below_first);
            hashes.push(script_hash(network, below, header)?);
        }
        Ok(hashes)
    }

    fn script_commitment(hash: bitcoin_hashes::sha256d::Hash) -> bool {
        let [key_0, key_1] = SCRIPT_KEYS;
        bitcoin_hashes::siphash24::Hash::hash_to_u64_with_keys(key_0, key_1, hash.as_byte_array())
            .is_multiple_of(2)
    }

    fn extend_error(fault: HeaderFault) -> super::PeerError {
        super::PeerError::Extend(match fault {
            HeaderFault::Prev => crate::chain::ExtendError::NotContinuous,
            HeaderFault::ProofOfWork => crate::chain::ExtendError::ProofOfWork,
        })
    }

    fn sync_error(fault: HeaderFault) -> super::PeerError {
        super::PeerError::HeadersSync(match fault {
            HeaderFault::Prev => crate::headerssync::HeadersSyncError::NotContinuous,
            HeaderFault::ProofOfWork => crate::headerssync::HeadersSyncError::ProofOfWork,
        })
    }

    fn message_nonce(message: &crate::transport::Message) -> Result<u64, crate::serialize::Error> {
        match message.payload().first_chunk() {
            Some(nonce) => Ok(u64::from_le_bytes(*nonce)),
            None => Err(crate::serialize::Error::UnexpectedEnd),
        }
    }

    fn message_inv_has_block(
        message: &crate::transport::Message,
    ) -> Result<bool, crate::protocol::InvError> {
        let mut input = message.payload();
        let count = crate::serialize::read_compact_size(&mut input)
            .map_err(crate::protocol::InvError::Payload)?;
        if count > crate::protocol::INV_COUNT_MAX {
            return Err(crate::protocol::InvError::TooMany(count));
        }
        let Some(entries) = input.get(..count * 36) else {
            return Err(crate::protocol::InvError::Payload(
                crate::serialize::Error::UnexpectedEnd,
            ));
        };
        Ok(entries
            .chunks(36)
            .any(|entry| entry.starts_with(&[2, 0, 0, 0])))
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn chain_sync_timeout_precedes_an_expired_post_sync_request_in_the_model() {
            let start = std::time::Instant::now();
            let network = crate::chainparams::Network::Regtest;
            let mut model = super::PeerModel::new(start, network, 0, 0);
            model
                .chain
                .push(crate::fixtures::headers_on_genesis(1)[0].hash());
            model.sync_timer = None;
            model.chain_sync = super::ChainSyncModel::Off;
            let (ask, stall) = model.chain_sync_tick(start).unwrap();
            assert!(!ask);
            assert!(stall.is_none());

            let due = start + crate::net_processing::CHAIN_SYNC_TIMEOUT;
            let tick = model.tick(due, 1).unwrap();
            assert_eq!(tick.get_headers.unwrap()[0], model.tip());
            assert_eq!(
                model
                    .tick(due + crate::net_processing::HEADERS_TIMEOUT, 2)
                    .unwrap_err(),
                crate::net_processing::PeerError::ChainSyncTimeout
            );
        }

        #[test]
        fn each_seed_has_a_row() {
            let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/machines");
            let no_row: Vec<_> = std::fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .filter(|seed| !super::SEED_ENDS.iter().any(|row| row.0 == seed))
                .collect();
            assert!(no_row.is_empty(), "seeds with no row: {no_row:?}");
        }

        #[test]
        fn each_seed_ends_as_its_row_says() {
            let wrong: Vec<_> = super::SEED_ENDS
                .iter()
                .filter_map(|(name, bytes, expected)| {
                    let end = format!("{:?}", super::machines_run(bytes));
                    (end != *expected).then(|| format!("{name}: {end}, not {expected}"))
                })
                .collect();
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Decode;

    #[derive(Debug)]
    struct TestHandshake<'a> {
        machine: super::HandshakeMachine,
        chain: &'a mut crate::chain::Chain,
        work_min: crate::pow::Work,
        salt: crate::headerssync::Salt,
        timestamp: i64,
    }

    #[derive(Debug)]
    enum TestHandshakeStep<'a> {
        Wait(TestHandshake<'a>),
        Reply(TestHandshake<'a>, super::HandshakeOutbound),
        Done(Box<TestSyncing<'a>>, crate::addr_relay::AddrFormat),
    }

    impl<'a> TestHandshake<'a> {
        fn start(
            peer: std::net::SocketAddr,
            timestamp: i64,
            nonce: u64,
            chain: &'a mut crate::chain::Chain,
            work_min: crate::pow::Work,
            salt: crate::headerssync::Salt,
        ) -> Result<(TestHandshake<'a>, super::HandshakeOutbound), crate::storage::StorageError>
        {
            let (machine, outbound) = super::HandshakeMachine::begin(
                peer,
                timestamp,
                nonce,
                crate::tx_relay::Relay::Transactions,
            );
            if let Some(commit) = chain.prepare_restart_if_below(work_min)? {
                let completed = commit.run();
                chain.finish_restart(completed)?;
            }
            if chain.tip().work() < work_min {
                assert_eq!(chain.tip().height(), 0);
            }
            Ok((
                TestHandshake {
                    machine,
                    chain,
                    work_min,
                    salt,
                    timestamp,
                },
                outbound,
            ))
        }

        fn progress(&self) -> super::Progress {
            super::Progress::on_chain(self.chain)
        }

        fn receive(
            self,
            message: &crate::transport::Message,
        ) -> Result<TestHandshakeStep<'a>, super::HandshakeError> {
            match self.machine.receive(message)? {
                super::HandshakeMachineStep::Wait(machine) => {
                    Ok(TestHandshakeStep::Wait(TestHandshake {
                        machine,
                        chain: self.chain,
                        work_min: self.work_min,
                        salt: self.salt,
                        timestamp: self.timestamp,
                    }))
                }
                super::HandshakeMachineStep::Reply(machine, outbound) => {
                    Ok(TestHandshakeStep::Reply(
                        TestHandshake {
                            machine,
                            chain: self.chain,
                            work_min: self.work_min,
                            salt: self.salt,
                            timestamp: self.timestamp,
                        },
                        outbound,
                    ))
                }
                super::HandshakeMachineStep::Done {
                    version: _,
                    addr_format,
                    tx_relay: _,
                } => {
                    let state = super::SyncingState::new(
                        self.chain,
                        self.work_min,
                        self.salt,
                        self.timestamp,
                    );
                    let peer = TestSyncing {
                        state,
                        chain: self.chain,
                    };
                    Ok(TestHandshakeStep::Done(Box::new(peer), addr_format))
                }
            }
        }
    }

    #[derive(Debug)]
    struct TestSyncing<'a> {
        state: super::SyncingState,
        chain: &'a mut crate::chain::Chain,
    }

    #[derive(Debug)]
    enum TestSyncingReceived<'a> {
        NoReply(Box<TestSyncing<'a>>),
        Pong(u64),
        Synced(Box<TestSynced<'a>>, crate::chain::Tip),
    }

    #[derive(Debug)]
    enum TestSyncingStep<'a> {
        Done(TestSyncingReceived<'a>),
        Commit(Box<TestPendingSyncingCommit<'a>>, crate::chain::StoreCommit),
    }

    #[derive(Debug)]
    struct TestPendingSyncingCommit<'a> {
        pending: super::PendingSyncingStateCommit,
        chain: &'a mut crate::chain::Chain,
    }

    impl<'a> TestPendingSyncingCommit<'a> {
        fn finish(
            self,
            completed: crate::chain::CompletedStoreCommit,
        ) -> Result<TestSyncingReceived<'a>, super::PeerError> {
            let received = self.pending.finish(self.chain, None, completed)?;
            Ok(wrap_test_syncing_received(self.chain, received))
        }
    }

    fn wrap_test_syncing_received<'a>(
        chain: &'a mut crate::chain::Chain,
        received: super::SyncingStateReceived,
    ) -> TestSyncingReceived<'a> {
        match received {
            super::SyncingStateReceived::NoReply(state) => {
                TestSyncingReceived::NoReply(Box::new(TestSyncing { state, chain }))
            }
            super::SyncingStateReceived::Pong(_state, nonce) => TestSyncingReceived::Pong(nonce),
            super::SyncingStateReceived::Synced(state, tip) => TestSyncingReceived::Synced(
                Box::new(TestSynced {
                    state: *state,
                    chain: TestSyncedChain::new(chain),
                }),
                tip,
            ),
        }
    }

    impl<'a> TestSyncing<'a> {
        fn ping_time(&self) -> Option<std::time::Duration> {
            self.state.ping_time()
        }

        fn progress(&self, now: std::time::Instant) -> super::Progress {
            self.state.progress(self.chain, now)
        }

        fn active_stall(&self, now: std::time::Instant) -> Option<super::StallWarning> {
            self.state.active_stall(now)
        }

        fn receive(
            self,
            message: &crate::transport::Message,
            clock: u64,
        ) -> Result<TestSyncingReceived<'a>, super::PeerError> {
            self.receive_at(message, clock, std::time::Instant::now())
        }

        fn receive_at(
            self,
            message: &crate::transport::Message,
            clock: u64,
            now: std::time::Instant,
        ) -> Result<TestSyncingReceived<'a>, super::PeerError> {
            match self.receive_step(message, clock, now)? {
                TestSyncingStep::Done(received) => Ok(received),
                TestSyncingStep::Commit(pending, commit) => {
                    let completed = commit.run();
                    pending.finish(completed)
                }
            }
        }

        fn receive_step(
            self,
            message: &crate::transport::Message,
            clock: u64,
            now: std::time::Instant,
        ) -> Result<TestSyncingStep<'a>, super::PeerError> {
            match self
                .state
                .receive_step(self.chain, None, message, clock, now)?
            {
                super::SyncingStateStep::Done(received) => Ok(TestSyncingStep::Done(
                    wrap_test_syncing_received(self.chain, received),
                )),
                super::SyncingStateStep::Commit(pending, commit) => Ok(TestSyncingStep::Commit(
                    Box::new(TestPendingSyncingCommit {
                        pending,
                        chain: self.chain,
                    }),
                    commit,
                )),
            }
        }

        fn tick(
            self,
            now: std::time::Instant,
            nonce: u64,
        ) -> Result<(TestSyncing<'a>, super::SyncingOutbound, std::time::Instant), super::PeerError>
        {
            let (state, outbound, wake) = self.state.tick(self.chain, now, nonce)?;
            Ok((
                TestSyncing {
                    state,
                    chain: self.chain,
                },
                outbound,
                wake,
            ))
        }
    }

    #[derive(Debug)]
    struct TestSyncedChain<'a> {
        chain: &'a mut crate::chain::Chain,
        blocks: super::Blocks,
    }

    impl<'a> TestSyncedChain<'a> {
        fn new(chain: &'a mut crate::chain::Chain) -> TestSyncedChain<'a> {
            TestSyncedChain {
                chain,
                blocks: super::Blocks::new(),
            }
        }

        fn chain(&self) -> &crate::chain::Chain {
            self.chain
        }

        fn match_block(
            &self,
            header: crate::block::BlockHeader,
        ) -> Option<crate::block::MatchedHeader> {
            self.blocks.match_block(self.chain, header)
        }

        fn accept_block(
            &mut self,
            block: crate::block::CheckedBlock,
        ) -> Result<Option<super::ConnectedBlocks>, crate::utxo::ConnectError> {
            self.blocks.accept_block(self.chain, block)
        }

        fn tick_waiting(
            &mut self,
            now: std::time::Instant,
        ) -> Result<(Option<std::time::Instant>, Option<super::StallWarning>), super::PeerError>
        {
            self.blocks.tick_waiting(now, self.chain)
        }

        fn tick_request(
            &mut self,
            now: std::time::Instant,
        ) -> Result<super::BlockRequestTick, super::PeerError> {
            self.blocks.tick_request(now, self.chain)
        }
    }

    #[derive(Debug)]
    struct TestSynced<'a> {
        state: super::SyncedState,
        chain: TestSyncedChain<'a>,
    }

    #[derive(Debug)]
    enum TestSyncedStep<'a> {
        Done(TestSynced<'a>, super::SyncedReceived),
        Commit(TestPendingSyncedCommit<'a>, crate::chain::StoreCommit),
    }

    #[derive(Debug)]
    struct TestPendingSyncedCommit<'a> {
        pending: super::PendingSyncedStateCommit,
        chain: TestSyncedChain<'a>,
    }

    impl<'a> TestPendingSyncedCommit<'a> {
        fn finish(
            mut self,
            completed: crate::chain::CompletedStoreCommit,
        ) -> Result<(TestSynced<'a>, super::SyncedReceived), super::PeerError> {
            let (state, received) =
                self.pending
                    .finish(self.chain.chain, &mut self.chain.blocks, completed)?;
            Ok((
                TestSynced {
                    state,
                    chain: self.chain,
                },
                received,
            ))
        }
    }

    impl<'a> TestSynced<'a> {
        fn ping_time(&self) -> Option<std::time::Duration> {
            self.state.ping_time()
        }

        fn in_flight_heights(&self) -> Vec<usize> {
            self.chain.blocks.in_flight_heights()
        }

        fn progress(&self, now: std::time::Instant) -> super::Progress {
            let low_work_download = self.state.low_work_download(self.chain.chain);
            let blocks_in_flight = self.chain.blocks.in_flight_count();
            let peer_stall = self
                .active_stall(now)
                .map(|warning| super::TrackedStall::new(warning, std::time::Instant::now()));
            super::Progress::from_chain_with_peer(
                self.chain.chain,
                low_work_download,
                blocks_in_flight,
                peer_stall,
            )
        }

        fn active_stall(&self, now: std::time::Instant) -> Option<super::StallWarning> {
            self.state.active_stall(Some(&self.chain.blocks), now)
        }

        fn receive(
            self,
            message: &crate::transport::Message,
            clock: u64,
        ) -> Result<(TestSynced<'a>, super::SyncedReceived), super::PeerError> {
            self.receive_at(message, clock, std::time::Instant::now())
        }

        fn receive_at(
            self,
            message: &crate::transport::Message,
            clock: u64,
            now: std::time::Instant,
        ) -> Result<(TestSynced<'a>, super::SyncedReceived), super::PeerError> {
            match self.receive_step(message, clock, now)? {
                TestSyncedStep::Done(peer, received) => Ok((peer, received)),
                TestSyncedStep::Commit(pending, commit) => {
                    let completed = commit.run();
                    pending.finish(completed)
                }
            }
        }

        fn receive_step(
            mut self,
            message: &crate::transport::Message,
            clock: u64,
            now: std::time::Instant,
        ) -> Result<TestSyncedStep<'a>, super::PeerError> {
            match self.state.receive_step(
                self.chain.chain,
                &mut self.chain.blocks,
                true,
                message,
                clock,
                now,
            )? {
                super::SyncedStateStep::Done(state, received) => Ok(TestSyncedStep::Done(
                    TestSynced {
                        state,
                        chain: self.chain,
                    },
                    received,
                )),
                super::SyncedStateStep::Commit(pending, commit) => Ok(TestSyncedStep::Commit(
                    TestPendingSyncedCommit {
                        pending,
                        chain: self.chain,
                    },
                    commit,
                )),
            }
        }

        fn tick(
            mut self,
            now: std::time::Instant,
            nonce: u64,
        ) -> Result<(TestSynced<'a>, super::SyncedOutbound, std::time::Instant), super::PeerError>
        {
            let (state, outbound, wake) =
                self.state
                    .tick(self.chain.chain, Some(&mut self.chain.blocks), now, nonce)?;
            Ok((
                TestSynced {
                    state,
                    chain: self.chain,
                },
                outbound,
                wake,
            ))
        }
    }

    fn message(frame: &[u8]) -> crate::transport::Message {
        let (header, payload) = frame.split_first_chunk().unwrap();
        let header =
            crate::transport::decode_header(crate::chainparams::Network::Regtest, header).unwrap();
        crate::transport::check_payload(header, payload.to_vec()).unwrap()
    }

    fn core_message(frame: &str) -> crate::transport::Message {
        message(&crate::fixtures::hex(frame))
    }

    fn version_message(change: impl FnOnce(&mut Vec<u8>)) -> crate::transport::Message {
        let mut payload = crate::fixtures::version_payload();
        change(&mut payload);
        message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERSION,
            &payload,
        ))
    }

    fn ping_message(change: impl FnOnce(&mut Vec<u8>)) -> crate::transport::Message {
        let mut payload = crate::fixtures::hex(crate::fixtures::PING_FRAME)
            .split_off(crate::transport::MESSAGE_HEADER_SIZE);
        change(&mut payload);
        message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::PING,
            &payload,
        ))
    }

    fn pong_message(payload: &[u8]) -> crate::transport::Message {
        message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::PONG,
            payload,
        ))
    }

    fn pong(nonce: u64) -> crate::transport::Message {
        pong_message(&nonce.to_le_bytes())
    }

    fn headers_payload_message(payload: &[u8]) -> crate::transport::Message {
        message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            payload,
        ))
    }

    fn inv_message(types: &[u32]) -> crate::transport::Message {
        inv_payload_message(&crate::fixtures::inv_payload(types))
    }

    fn inv_payload_message(payload: &[u8]) -> crate::transport::Message {
        message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::INV,
            payload,
        ))
    }

    fn headers_message(headers: &[crate::block::BlockHeader]) -> crate::transport::Message {
        headers_payload_message(&crate::fixtures::headers_payload_with(headers))
    }

    fn tip_after(headers: &[crate::block::BlockHeader]) -> crate::chain::Tip {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        for batch in headers.chunks(2_000) {
            chain
                .extend(
                    crate::fixtures::headers_batch(batch),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
        }
        chain.tip()
    }

    fn asked_with(
        chain: &mut crate::chain::Chain,
        work_min: crate::pow::Work,
        now: std::time::Instant,
    ) -> TestSyncing<'_> {
        let handshake = start_with(chain, work_min);
        asked_from(peer_with(handshake), now, 7)
    }

    fn batch_then_tick<'a>(
        peer: TestSyncing<'a>,
        headers: &[crate::block::BlockHeader],
        now: std::time::Instant,
    ) -> (TestSyncing<'a>, crate::protocol::GetHeaders) {
        let peer = accept_syncing(peer, &headers_message(headers));
        match peer.tick(now, 8) {
            Ok((
                peer,
                super::SyncingOutbound {
                    ping: None,
                    get_headers: Some(get_headers),
                    ..
                },
                _,
            )) => (peer, get_headers),
            other => panic!("{other:?}"),
        }
    }

    fn synced_batch_then_tick<'a>(
        peer: TestSynced<'a>,
        headers: &[crate::block::BlockHeader],
        now: std::time::Instant,
    ) -> (TestSynced<'a>, crate::protocol::GetHeaders) {
        let peer = accept(peer, &headers_message(headers));
        match peer.tick(now, 8) {
            Ok((
                peer,
                super::SyncedOutbound {
                    ping: None,
                    action: super::SyncedAction::GetHeaders(get_headers),
                    ..
                },
                _,
            )) => (peer, get_headers),
            other => panic!("{other:?}"),
        }
    }

    fn get_headers_after(header: &crate::block::BlockHeader) -> crate::protocol::GetHeaders {
        let genesis = crate::chainparams::Network::Regtest.genesis().hash();
        let mut locator = vec![header.hash()];
        if header.hash() != genesis {
            locator.push(genesis);
        }
        crate::protocol::GetHeaders::new(locator)
    }

    fn get_headers_on(headers: &[crate::block::BlockHeader]) -> crate::protocol::GetHeaders {
        let mut chain = regtest();
        for batch in headers.chunks(crate::protocol::HEADERS_COUNT_MAX) {
            chain
                .extend(
                    crate::fixtures::headers_batch(batch),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
        }
        crate::protocol::GetHeaders::new(chain.locator())
    }

    fn regtest() -> crate::chain::Chain {
        crate::chain::Chain::new(crate::chainparams::Network::Regtest)
    }

    fn start(chain: &mut crate::chain::Chain) -> TestHandshake<'_> {
        let work_min = crate::pow::chain_work_min(chain.network());
        start_with(chain, work_min)
    }

    fn start_with(
        chain: &mut crate::chain::Chain,
        work_min: crate::pow::Work,
    ) -> TestHandshake<'_> {
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 18444));
        TestHandshake::start(peer, 0, 0, chain, work_min, SALT)
            .unwrap()
            .0
    }

    fn wait(step: Result<TestHandshakeStep<'_>, super::HandshakeError>) -> TestHandshake<'_> {
        match step {
            Ok(TestHandshakeStep::Wait(handshake)) => handshake,
            other => panic!("{other:?}"),
        }
    }

    fn reply(
        step: Result<TestHandshakeStep<'_>, super::HandshakeError>,
    ) -> (TestHandshake<'_>, super::HandshakeOutbound) {
        match step {
            Ok(TestHandshakeStep::Reply(handshake, outbound)) => (handshake, outbound),
            other => panic!("{other:?}"),
        }
    }

    fn peer(chain: &mut crate::chain::Chain) -> TestSyncing<'_> {
        peer_with(start(chain))
    }

    fn peer_with(handshake: TestHandshake<'_>) -> TestSyncing<'_> {
        let (handshake, _) =
            reply(handshake.receive(&core_message(crate::fixtures::VERSION_FRAME)));
        match handshake.receive(&core_message(crate::fixtures::VERACK_FRAME)) {
            Ok(TestHandshakeStep::Done(peer, _)) => *peer,
            other => panic!("{other:?}"),
        }
    }

    fn asked(
        chain: &mut crate::chain::Chain,
        now: std::time::Instant,
        nonce: u64,
    ) -> TestSyncing<'_> {
        asked_from(peer(chain), now, nonce)
    }

    fn asked_from(peer: TestSyncing<'_>, now: std::time::Instant, nonce: u64) -> TestSyncing<'_> {
        match peer.tick(now, nonce) {
            Ok((
                peer,
                super::SyncingOutbound {
                    ping: Some(sent),
                    get_headers: Some(_),
                    ..
                },
                _,
            )) if sent == nonce => peer,
            other => panic!("{other:?}"),
        }
    }

    fn first_get_headers(
        peer: TestSyncing<'_>,
        now: std::time::Instant,
    ) -> (TestSyncing<'_>, crate::protocol::GetHeaders) {
        match peer.tick(now, 7) {
            Ok((
                peer,
                super::SyncingOutbound {
                    ping: Some(_),
                    get_headers: Some(get_headers),
                    ..
                },
                _,
            )) => (peer, get_headers),
            other => panic!("{other:?}"),
        }
    }

    fn pinged(
        chain: &mut crate::chain::Chain,
        now: std::time::Instant,
        nonce: u64,
    ) -> TestSynced<'_> {
        let peer = synced(asked(chain, now, nonce), &[]);
        match peer.tick(now, 0) {
            Ok((
                peer,
                super::SyncedOutbound {
                    ping: None,
                    action: super::SyncedAction::SendHeaders(None),
                    ..
                },
                _,
            )) => peer,
            other => panic!("{other:?}"),
        }
    }

    fn synced<'a>(peer: TestSyncing<'a>, headers: &[crate::block::BlockHeader]) -> TestSynced<'a> {
        match peer.receive(&headers_message(headers), crate::fixtures::CLOCK) {
            Ok(TestSyncingReceived::Synced(peer, _)) => *peer,
            other => panic!("{other:?}"),
        }
    }

    fn announced<'a>(
        peer: TestSynced<'a>,
        headers: &[crate::block::BlockHeader],
    ) -> TestSynced<'a> {
        match peer.receive(&headers_message(headers), crate::fixtures::CLOCK) {
            Ok((peer, super::SyncedReceived::Tip(_))) => peer,
            other => panic!("{other:?}"),
        }
    }

    fn idle_syncing(
        peer: TestSyncing<'_>,
        now: std::time::Instant,
    ) -> (TestSyncing<'_>, std::time::Instant) {
        match peer.tick(now, 0) {
            Ok((
                peer,
                super::SyncingOutbound {
                    ping: None,
                    get_headers: None,
                    ..
                },
                wake,
            )) => (peer, wake),
            other => panic!("{other:?}"),
        }
    }

    fn idle(peer: TestSynced<'_>, now: std::time::Instant) -> (TestSynced<'_>, std::time::Instant) {
        match peer.tick(now, 0) {
            Ok((
                peer,
                super::SyncedOutbound {
                    ping: None,
                    action: super::SyncedAction::None,
                    ..
                },
                wake,
            )) => (peer, wake),
            other => panic!("{other:?}"),
        }
    }

    fn accept_syncing<'a>(
        peer: TestSyncing<'a>,
        message: &crate::transport::Message,
    ) -> TestSyncing<'a> {
        match peer.receive(message, crate::fixtures::CLOCK) {
            Ok(TestSyncingReceived::NoReply(peer)) => *peer,
            other => panic!("{other:?}"),
        }
    }

    fn accept<'a>(peer: TestSynced<'a>, message: &crate::transport::Message) -> TestSynced<'a> {
        accept_at(peer, message, std::time::Instant::now())
    }

    fn accept_at<'a>(
        peer: TestSynced<'a>,
        message: &crate::transport::Message,
        now: std::time::Instant,
    ) -> TestSynced<'a> {
        match peer.receive_at(message, crate::fixtures::CLOCK, now) {
            Ok((peer, super::SyncedReceived::NoReply)) => peer,
            other => panic!("{other:?}"),
        }
    }

    const NANOSECOND: std::time::Duration = std::time::Duration::from_nanos(1);

    const SALT: crate::headerssync::Salt = crate::headerssync::Salt::new([1, 2], 3);

    #[test]
    fn handshake_rejects_messages_out_of_order() {
        let mut chain = regtest();
        let version = core_message(crate::fixtures::VERSION_FRAME);
        let ping = core_message(crate::fixtures::PING_FRAME);
        for message in [
            &core_message(crate::fixtures::VERACK_FRAME),
            &core_message(crate::fixtures::SENDADDRV2_FRAME),
            &ping,
        ] {
            assert_eq!(
                start(&mut chain).receive(message).err(),
                Some(super::HandshakeError::PreHandshakeMessage)
            );
        }
        for message in [&version, &ping] {
            let (handshake, _) = reply(start(&mut chain).receive(&version));
            assert_eq!(
                handshake.receive(message).err(),
                Some(super::HandshakeError::PreHandshakeMessage)
            );
        }
    }

    #[test]
    fn handshake_negotiates_features_between_version_and_verack() {
        let mut chain = regtest();
        for (features, expected) in [
            (vec![], crate::addr_relay::AddrFormat::V1),
            (
                vec![
                    crate::fixtures::WTXIDRELAY_FRAME,
                    crate::fixtures::SENDADDRV2_FRAME,
                ],
                crate::addr_relay::AddrFormat::V2,
            ),
        ] {
            let (mut handshake, _) =
                reply(start(&mut chain).receive(&core_message(crate::fixtures::VERSION_FRAME)));
            for feature in features {
                handshake = wait(handshake.receive(&core_message(feature)));
            }
            handshake = wait(handshake.receive(&message(&crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::SENDTXRCNCL,
                &[0; 12],
            ))));
            match handshake.receive(&core_message(crate::fixtures::VERACK_FRAME)) {
                Ok(TestHandshakeStep::Done(_, format)) => assert_eq!(format, expected),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn peer_without_its_verack_in_message_count_max_is_too_many_messages() {
        let wtxidrelay = core_message(crate::fixtures::WTXIDRELAY_FRAME);
        fn before_the_last<'a>(
            chain: &'a mut crate::chain::Chain,
            wtxidrelay: &crate::transport::Message,
        ) -> TestHandshake<'a> {
            let (mut handshake, _) =
                reply(start(chain).receive(&core_message(crate::fixtures::VERSION_FRAME)));
            for _ in 2..super::MESSAGE_COUNT_MAX {
                handshake = wait(handshake.receive(wtxidrelay));
            }
            handshake
        }

        let verack = core_message(crate::fixtures::VERACK_FRAME);
        let mut chain = regtest();
        let done = before_the_last(&mut chain, &wtxidrelay).receive(&verack);
        assert!(matches!(done, Ok(TestHandshakeStep::Done(..))), "{done:?}");
        let mut chain = regtest();
        let refused = before_the_last(&mut chain, &wtxidrelay)
            .receive(&wtxidrelay)
            .err();
        assert_eq!(refused, Some(super::HandshakeError::TooManyMessages));
    }

    #[test]
    fn their_version_is_at_least_protocol_version_min() {
        let mut chain = regtest();
        for (version, expected) in [
            (super::PROTOCOL_VERSION_MIN, Ok(())),
            (
                super::PROTOCOL_VERSION_MIN - 1,
                Err(super::HandshakeError::Obsolete(
                    super::PROTOCOL_VERSION_MIN - 1,
                )),
            ),
        ] {
            let message = version_message(|payload| {
                payload[..size_of::<i32>()].copy_from_slice(&version.to_le_bytes());
            });
            let outcome = start(&mut chain).receive(&message).map(|step| {
                reply(Ok(step));
            });
            assert_eq!(outcome, expected, "version {version}");
        }
    }

    #[test]
    fn their_version_with_our_nonce_is_self_connection() {
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 18444));
        let mut chain = regtest();
        let (handshake, outbound) = TestHandshake::start(
            peer,
            0,
            0x0123_4567_89ab_cdef,
            &mut chain,
            crate::pow::chain_work_min(crate::chainparams::Network::Regtest),
            SALT,
        )
        .unwrap();
        let super::HandshakeOutbound::Version(payload) = outbound else {
            panic!("{outbound:?}");
        };
        let ours = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERSION,
            &payload,
        ));
        assert_eq!(
            handshake.receive(&ours).err(),
            Some(super::HandshakeError::SelfConnection)
        );
    }

    #[test]
    fn their_version_needs_start_height_and_may_have_bytes_after_relay() {
        let mut chain = regtest();
        let truncated = version_message(|payload| {
            payload.truncate(payload.len() - size_of::<i32>() - size_of::<bool>());
        });
        assert_eq!(
            start(&mut chain).receive(&truncated).err(),
            Some(super::HandshakeError::Version(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let longer = version_message(|payload| payload.push(0xaa));
        reply(start(&mut chain).receive(&longer));
    }

    #[test]
    fn their_ping_gets_a_pong_with_its_nonce() {
        let mut chain = regtest();
        let outbound = peer(&mut chain).receive(
            &core_message(crate::fixtures::PING_FRAME),
            crate::fixtures::CLOCK,
        );
        assert!(
            matches!(
                outbound,
                Ok(TestSyncingReceived::Pong(0x34e9_3229_8920_45d8))
            ),
            "{outbound:?}"
        );
    }

    #[test]
    fn their_ping_needs_a_nonce_and_may_have_bytes_after_it() {
        let mut chain = regtest();
        let short = ping_message(|payload| payload.truncate(size_of::<u64>() - 1));
        assert_eq!(
            peer(&mut chain)
                .receive(&short, crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Ping(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let longer = ping_message(|payload| payload.push(0xaa));
        let outbound = peer(&mut chain).receive(&longer, crate::fixtures::CLOCK);
        assert!(
            matches!(
                outbound,
                Ok(TestSyncingReceived::Pong(0x34e9_3229_8920_45d8))
            ),
            "{outbound:?}"
        );
    }

    #[test]
    fn their_ping_gets_a_pong_while_our_ping_is_outstanding() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let outbound = pinged(&mut chain, start, 7).receive(
            &core_message(crate::fixtures::PING_FRAME),
            crate::fixtures::CLOCK,
        );
        let Ok((peer, super::SyncedReceived::Pong(0x34e9_3229_8920_45d8))) = outbound else {
            panic!("{outbound:?}");
        };
        let ticked = peer.tick(start + super::PING_TIMEOUT, 8).err();
        assert_eq!(ticked, Some(super::PeerError::PingTimeout));
    }

    #[test]
    fn first_tick_sends_a_ping_then_getheaders_from_genesis() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let ticked = peer(&mut chain).tick(start, 7);
        let Ok((_, outbound, wake)) = ticked else {
            panic!("{ticked:?}");
        };
        let (outbounds, stall) = outbound.into_parts();
        assert!(stall.is_none());
        let outbounds: Vec<_> = outbounds.collect();
        let genesis = get_headers_on(&[]);
        assert!(
            matches!(
                &outbounds[..],
                [
                    super::PeerOutbound::Ping(7),
                    super::PeerOutbound::GetHeaders(get_headers),
                ] if *get_headers == genesis
            ),
            "{outbounds:?}"
        );
        assert_eq!(wake, start + super::PING_STALL_WARN);
    }

    #[test]
    fn no_second_ping_while_one_is_outstanding() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let (_, wake) = idle(pinged(&mut chain, start, 7), start + super::PING_INTERVAL);
        assert_eq!(wake, start + super::PING_TIMEOUT);
    }

    #[test]
    fn next_ping_is_due_ping_interval_after_the_last_ping_went() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let due = start + super::PING_INTERVAL;
        let peer = accept(pinged(&mut chain, start, 7), &pong(7));
        let (peer, wake) = idle(peer, due - NANOSECOND);
        assert_eq!(wake, due);
        let ticked = peer.tick(due, 8);
        let Ok((
            _,
            super::SyncedOutbound {
                ping: Some(8),
                action: super::SyncedAction::None,
                ..
            },
            wake,
        )) = ticked
        else {
            panic!("{ticked:?}");
        };
        assert_eq!(wake, due + super::PING_STALL_WARN);

        let late = due + std::time::Duration::from_mins(1);
        let (peer, _) = idle(pinged(&mut chain, start, 7), late);
        let ticked = accept(peer, &pong(7)).tick(late, 8);
        assert!(
            matches!(
                ticked,
                Ok((
                    _,
                    super::SyncedOutbound {
                        ping: Some(8),
                        action: super::SyncedAction::None,
                        ..
                    },
                    _
                ))
            ),
            "{ticked:?}"
        );
    }

    #[test]
    fn ping_without_its_pong_for_ping_timeout_is_ping_timeout() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let timeout = start + super::PING_TIMEOUT;
        let (peer, wake) = idle(pinged(&mut chain, start, 7), timeout - NANOSECOND);
        assert_eq!(wake, timeout);
        assert_eq!(
            peer.tick(timeout, 8).err(),
            Some(super::PeerError::PingTimeout)
        );
    }

    #[test]
    fn their_pong_needs_a_nonce_and_may_have_bytes_after_it() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let short = pong_message(&7_u64.to_le_bytes()[..size_of::<u64>() - 1]);
        assert_eq!(
            peer(&mut regtest())
                .receive(&short, crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Pong(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
        assert_eq!(
            pinged(&mut chain, start, 7)
                .receive(&short, crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Pong(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut longer = 7_u64.to_le_bytes().to_vec();
        longer.push(0xaa);
        accept(pinged(&mut chain, start, 7), &pong_message(&longer));
    }

    #[test]
    fn pong_without_our_ping_is_unsolicited_pong() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let answered = accept(pinged(&mut chain, start, 7), &pong(7));
        assert_eq!(
            peer(&mut regtest())
                .receive(&pong(7), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::UnsolicitedPong)
        );
        assert_eq!(
            answered.receive(&pong(7), crate::fixtures::CLOCK).err(),
            Some(super::PeerError::UnsolicitedPong)
        );
    }

    #[test]
    fn pong_with_another_nonce_is_pong_nonce() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        assert_eq!(
            pinged(&mut chain, start, 7)
                .receive(&pong(8), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::PongNonce)
        );
    }

    #[test]
    fn peer_skips_every_message_but_ping_pong_and_headers() {
        let mut chain = regtest();
        for message in [
            core_message(crate::fixtures::SENDCMPCT_FRAME),
            core_message(crate::fixtures::FEEFILTER_FRAME),
            core_message(crate::fixtures::BLOCK_INV_FRAME),
            core_message(crate::fixtures::GETHEADERS_FRAME),
            version_message(Vec::clear),
            core_message(crate::fixtures::VERACK_FRAME),
        ] {
            let outbound = peer(&mut chain).receive(&message, crate::fixtures::CLOCK);
            assert!(
                matches!(outbound, Ok(TestSyncingReceived::NoReply(_))),
                "{:?}: {outbound:?}",
                message.msg_type()
            );
        }
    }

    #[test]
    fn peer_refuses_wtxidrelay_and_sendaddrv2() {
        let mut chain = regtest();
        for (frame, error) in [
            (
                crate::fixtures::WTXIDRELAY_FRAME,
                super::PeerError::LateWtxidRelay,
            ),
            (
                crate::fixtures::SENDADDRV2_FRAME,
                super::PeerError::LateSendAddrV2,
            ),
        ] {
            let refused = peer(&mut chain)
                .receive(&core_message(frame), crate::fixtures::CLOCK)
                .err();
            assert_eq!(refused, Some(error));
        }
    }

    #[test]
    fn full_batch_makes_the_next_tick_send_getheaders_from_the_new_tip() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2000);
        let peer = accept_syncing(asked(&mut chain, start, 7), &headers_message(&headers));

        let later = start + std::time::Duration::from_mins(1);
        let ticked = peer.tick(later, 8);
        let Ok((
            _,
            super::SyncingOutbound {
                ping: None,
                get_headers: Some(get_headers),
                ..
            },
            wake,
        )) = ticked
        else {
            panic!("{ticked:?}");
        };
        assert_eq!(get_headers, get_headers_on(&headers));
        assert_eq!(wake, later + super::HEADERS_TIMEOUT);
    }

    #[test]
    fn short_batch_ends_the_sync_at_its_last_header() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2);
        let received =
            asked(&mut chain, start, 7).receive(&headers_message(&headers), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn empty_batch_ends_the_sync_at_our_tip() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2000);
        let peer = accept_syncing(asked(&mut chain, start, 7), &headers_message(&headers));
        let ticked = peer.tick(start, 8);
        let Ok((peer, _, _)) = ticked else {
            panic!("{ticked:?}");
        };

        let received = peer.receive(&headers_message(&[]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn next_handshake_on_the_same_chain_syncs_from_its_tip() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = regtest();
        {
            let received = asked(&mut chain, start, 7)
                .receive(&headers_message(&headers), crate::fixtures::CLOCK);
            assert!(
                matches!(received, Ok(TestSyncingReceived::Synced(..))),
                "{received:?}"
            );
        }

        let work_min = chain.tip().work();
        let peer = peer_with(start_with(&mut chain, work_min));
        let (peer, get_headers) = first_get_headers(peer, start);
        assert_eq!(get_headers, get_headers_on(&headers[..headers.len() - 1]));
        let received = peer.receive(&headers_message(&[]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn handshake_on_a_chain_below_the_minimum_starts_it_again_from_genesis() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = regtest();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let work_min = tip_after(&crate::fixtures::headers_on_genesis(4)).work();
        let peer = peer_with(start_with(&mut chain, work_min));
        let (_, get_headers) = first_get_headers(peer, std::time::Instant::now());
        assert_eq!(get_headers, get_headers_on(&[]));
        assert_eq!(chain.tip(), tip_after(&[]));
    }

    #[test]
    fn progress_of_a_handshake_is_the_tip_of_the_chain_after_a_start_again_below_the_minimum() {
        let headers = crate::fixtures::headers_on_genesis(3);
        for (work_min_count, expected) in [(4, tip_after(&[])), (3, tip_after(&headers))] {
            let mut chain = regtest();
            chain
                .extend(
                    crate::fixtures::headers_batch(&headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let work_min = tip_after(&crate::fixtures::headers_on_genesis(work_min_count)).work();
            let progress = start_with(&mut chain, work_min).progress();
            assert_eq!(progress.tip, expected, "{work_min_count}");
            assert_eq!(progress.low_work_download, None, "{work_min_count}");
        }
    }

    #[test]
    fn answer_on_a_header_below_our_tip_with_no_more_work_ends_the_sync_on_our_tip() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let branch = crate::fixtures::branch_on(&headers[0], 2);
        for batch in [&headers[..1], &headers[1..], &branch[..]] {
            let mut chain = regtest();
            chain
                .extend(
                    crate::fixtures::headers_batch(&headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let received = asked(&mut chain, std::time::Instant::now(), 7)
                .receive(&headers_message(batch), crate::fixtures::CLOCK);
            let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
                panic!("{received:?}");
            };
            assert_eq!(tip, tip_after(&headers));
        }
    }

    #[test]
    fn answer_with_a_branch_of_more_work_takes_the_place_of_our_branch() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let branch = crate::fixtures::branch_on(&headers[0], 3);
        let mut chain = regtest();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let received = asked(&mut chain, std::time::Instant::now(), 7)
            .receive(&headers_message(&branch), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        let ours = [headers[0], branch[0], branch[1], branch[2]];
        assert_eq!(tip, tip_after(&ours));
    }

    #[test]
    fn full_answer_with_a_branch_of_more_work_makes_the_next_getheaders_from_its_tip() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let branch =
            crate::fixtures::branch_on(&crate::chainparams::Network::Regtest.genesis(), 2_000);
        let mut chain = regtest();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let (_, get_headers) = batch_then_tick(asked(&mut chain, start, 7), &branch, start);
        assert_eq!(get_headers, get_headers_on(&branch));
    }

    #[test]
    fn full_answer_of_our_headers_below_our_tip_makes_the_next_getheaders_from_its_last_header() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2_001);
        let mut chain = regtest();
        for batch in crate::protocol::Headers::batches(headers.clone()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        let (_, get_headers) =
            batch_then_tick(asked(&mut chain, start, 7), &headers[..2_000], start);
        assert_eq!(get_headers, get_headers_after(&headers[1_999]));
        assert_eq!(chain.tip(), tip_after(&headers));
    }

    fn low_work_sync_on_block_50(
        chain: &mut crate::chain::Chain,
        count: usize,
        start: std::time::Instant,
    ) -> (TestSyncing<'_>, Vec<crate::block::BlockHeader>) {
        let headers = crate::fixtures::headers_on_genesis(2_200);
        let branch = crate::fixtures::branch_on(&headers[49], count);
        for batch in crate::protocol::Headers::batches(headers.clone()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        let ours = chain.tip();
        let mut peer = asked(chain, start, 7);
        let batches = [
            (
                &[&headers[..50], &branch[..1_950]].concat()[..],
                &headers[49],
            ),
            (&branch[..2_000], &branch[1_999]),
            (&branch[2_000..], &headers[49]),
            (&branch[..2_000], &branch[1_999]),
        ];
        for (batch, after) in batches {
            let (next, get_headers) = batch_then_tick(peer, batch, start);
            assert_eq!(get_headers, get_headers_after(after));
            assert_eq!(next.chain.tip(), ours);
            peer = next;
        }
        (peer, [&headers[..50], &branch[..]].concat())
    }

    #[test]
    fn low_work_sync_of_a_branch_below_the_margin_takes_it_only_with_more_work() {
        for (count, taken) in [(2_300, true), (2_100, false)] {
            let mut chain = regtest();
            let (peer, theirs) =
                low_work_sync_on_block_50(&mut chain, count, std::time::Instant::now());
            let ours = peer.chain.tip();
            let received = peer.receive(&headers_message(&theirs[2_050..]), crate::fixtures::CLOCK);
            let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
                panic!("{received:?}");
            };
            let expected = if taken { tip_after(&theirs) } else { ours };
            assert_eq!(tip, expected, "{count}");
        }
    }

    #[test]
    fn low_work_sync_of_a_branch_keeps_the_headers_that_its_second_download_releases() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(9_500);
        let branch =
            crate::fixtures::branch_on(&crate::chainparams::Network::Regtest.genesis(), 9_600);
        let mut chain = regtest();
        for batch in crate::protocol::Headers::batches(headers.clone()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        let ours = chain.tip();
        let mut peer = asked(&mut chain, start, 7);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        for download in 0..2 {
            for first in (0..8_000).step_by(2_000) {
                let batch = &branch[first..first + 2_000];
                let (next, get_headers) = batch_then_tick(peer, batch, start);
                assert_eq!(get_headers, get_headers_after(&branch[first + 1_999]));
                peer = next;
                let expected = if download == 0 {
                    presync(first + 2_000)
                } else {
                    redownload(first + 2_000)
                };
                assert_eq!(heights(&peer), (9_500, expected), "{download}, {first}");
            }
            if download == 0 {
                let (next, get_headers) = batch_then_tick(peer, &branch[8_000..], start);
                assert_eq!(get_headers, get_headers_after(&genesis));
                peer = next;
            }
            assert_eq!(peer.chain.tip(), ours);
        }
        let received = peer.receive(&headers_message(&branch[8_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&branch));
    }

    fn sent_send_headers(peer: TestSynced<'_>, now: std::time::Instant) -> TestSynced<'_> {
        match peer.tick(now, 0) {
            Ok((
                peer,
                super::SyncedOutbound {
                    action: super::SyncedAction::SendHeaders(_),
                    ..
                },
                _,
            )) => peer,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn second_low_work_sync_in_one_connection_ends_it() {
        let start = std::time::Instant::now();
        let mut chain = regtest();
        let (peer, theirs) = low_work_sync_on_block_50(&mut chain, 2_100, start);
        let peer = sent_send_headers(synced(peer, &theirs[2_050..]), start);
        let (peer, get_headers) = synced_batch_then_tick(peer, &theirs[2_149..], start);
        assert_eq!(
            get_headers,
            crate::protocol::GetHeaders::new(peer.chain.chain().locator())
        );
        let (peer, get_headers) = synced_batch_then_tick(peer, &theirs[..2_000], start);
        assert_eq!(get_headers, get_headers_after(&theirs[49]));
        let refused = peer
            .receive(&headers_message(&theirs[50..2_050]), crate::fixtures::CLOCK)
            .err();
        assert_eq!(refused, Some(super::PeerError::SecondLowWorkSync));
    }

    #[test]
    fn announcement_on_a_branch_that_lost_to_ours_asks_for_it_only_with_more_work_than_ours() {
        let start = std::time::Instant::now();
        let mut chain = regtest();
        let (peer, theirs) = low_work_sync_on_block_50(&mut chain, 2_100, start);
        let peer = sent_send_headers(synced(peer, &theirs[2_050..]), start);
        let more = crate::fixtures::headers_on(&theirs[2_149], 52);
        let peer = announced(peer, &more[..25]);
        let (peer, _) = idle(peer, start);
        let ours = crate::fixtures::headers_on_genesis(2_200);
        let peer = announced(peer, &crate::fixtures::headers_on(&ours[2_199], 1));
        let (peer, _) = idle(peer, start);
        let peer = announced(peer, &more[25..51]);
        let (peer, _) = idle(peer, start);
        let (peer, get_headers) = synced_batch_then_tick(peer, &more[51..], start);
        assert_eq!(
            get_headers,
            crate::protocol::GetHeaders::new(peer.chain.chain().locator())
        );
    }

    #[test]
    fn branch_that_lost_to_ours_and_then_took_our_chain_is_no_longer_a_branch_tip() {
        let start = std::time::Instant::now();
        let mut chain = regtest();
        let ours = crate::fixtures::headers_on_genesis(100);
        let work_min = tip_after(&ours[..2]).work();
        let peer = synced(asked_with(&mut chain, work_min, start), &ours);
        let peer = sent_send_headers(peer, start);
        let branch = crate::fixtures::branch_on(&ours[97], 2);
        let (peer, _) = synced_batch_then_tick(peer, &branch, start);
        let peer = announced(peer, &branch);
        let more = crate::fixtures::headers_on(&branch[1], 2);
        let (peer, _) = synced_batch_then_tick(peer, &[branch[1], more[0]], start);
        let peer = announced(peer, &[branch[0], branch[1], more[0]]);
        let theirs = [&ours[..98], &branch[..], &more[..]].concat();
        assert_eq!(peer.chain.chain().tip(), tip_after(&theirs[..101]));
        let peer = announced(peer, &more[..1]);
        let (peer, _) = idle(peer, start);
        let peer = announced(peer, &more[1..]);
        let (peer, _) = idle(peer, start);
        assert_eq!(peer.chain.chain().tip(), tip_after(&theirs));
    }

    #[test]
    fn branch_that_lost_to_ours_stays_a_branch_tip_after_an_answer_that_extends_our_tip() {
        let start = std::time::Instant::now();
        let mut chain = regtest();
        let ours = crate::fixtures::headers_on_genesis(101);
        let work_min = tip_after(&ours[..2]).work();
        let peer = synced(asked_with(&mut chain, work_min, start), &ours[..100]);
        let peer = sent_send_headers(peer, start);
        let branch = crate::fixtures::branch_on(&ours[97], 2);
        let (peer, _) = synced_batch_then_tick(peer, &branch, start);
        let peer = announced(peer, &branch);
        let (peer, _) = synced_batch_then_tick(peer, &ours[99..], start);
        let peer = announced(peer, &ours[100..]);
        assert_eq!(peer.chain.chain().tip(), tip_after(&ours));
        let more = crate::fixtures::headers_on(&branch[1], 2);
        let peer = announced(peer, &more[..1]);
        let (peer, _) = idle(peer, start);
        let (peer, get_headers) = synced_batch_then_tick(peer, &more[1..], start);
        assert_eq!(
            get_headers,
            crate::protocol::GetHeaders::new(peer.chain.chain().locator())
        );
    }

    #[test]
    fn first_batch_on_genesis_that_starts_no_low_work_sync_keeps_the_salt_for_a_branch() {
        let start = std::time::Instant::now();
        let mut chain = regtest();
        let headers = crate::fixtures::headers_on_genesis(3_000);
        let branch =
            crate::fixtures::branch_on(&crate::chainparams::Network::Regtest.genesis(), 2_000);
        let work_min = tip_after(&headers[..2]).work();
        let peer = synced(asked_with(&mut chain, work_min, start), &headers[..1_000]);
        let peer = sent_send_headers(peer, start);
        let (peer, get_headers) = synced_batch_then_tick(peer, &headers[1_000..], start);
        assert_eq!(get_headers, get_headers_on(&headers));
        let (peer, get_headers) = synced_batch_then_tick(peer, &branch, start);
        assert_eq!(get_headers, get_headers_after(&branch[1_999]));
        assert_eq!(peer.chain.chain().tip(), tip_after(&headers));
    }

    #[test]
    fn branch_over_two_batches_with_more_work_takes_the_place_of_our_chain() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2_100);
        let branch =
            crate::fixtures::branch_on(&crate::chainparams::Network::Regtest.genesis(), 2_200);
        let mut chain = regtest();
        for batch in crate::protocol::Headers::batches(headers.clone()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        let (peer, get_headers) =
            batch_then_tick(asked(&mut chain, start, 7), &branch[..2_000], start);
        assert_eq!(get_headers, get_headers_after(&branch[1_999]));
        let received = peer.receive(&headers_message(&branch[2_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&branch));
    }

    #[test]
    fn refused_answer_keeps_the_chain() {
        let headers = crate::fixtures::headers_on_genesis(14);
        let on_tip = crate::fixtures::headers_on(&headers[13], 1);
        let mut unproven = headers[0];
        unproven.nonce = (0..=u32::MAX)
            .find(|nonce| {
                let header = crate::block::BlockHeader {
                    nonce: *nonce,
                    ..unproven
                };
                header.hash().as_byte_array()[31] >= 0x80
            })
            .unwrap();
        for (batch, error) in [
            (vec![unproven], crate::chain::ExtendError::ProofOfWork),
            (
                vec![on_tip[0], on_tip[0]],
                crate::chain::ExtendError::NotContinuous,
            ),
        ] {
            let mut chain = regtest();
            chain
                .extend(
                    crate::fixtures::headers_batch(&headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let refused = asked(&mut chain, std::time::Instant::now(), 7)
                .receive(&headers_message(&batch), crate::fixtures::CLOCK)
                .err();
            assert_eq!(refused, Some(super::PeerError::Extend(error)));
            assert_eq!(chain.tip(), tip_after(&headers), "{error:?}");
        }
    }

    #[test]
    fn announcement_off_our_tip_after_the_sync_makes_the_next_tick_send_getheaders_from_our_tip() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let other = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            time: headers[0].time + 1,
            ..headers[0]
        });
        assert_ne!(other.hash(), headers[0].hash());
        for announced_headers in [&[other][..], &headers[2..]] {
            let mut chain = regtest();
            let peer = announced(pinged(&mut chain, start, 7), &headers[..1]);
            let later = start + std::time::Duration::from_mins(1);
            let (peer, get_headers) = synced_batch_then_tick(peer, announced_headers, later);
            assert_eq!(get_headers, get_headers_on(&headers[..1]));
            let received = peer.receive(&headers_message(&headers[1..]), crate::fixtures::CLOCK);
            let Ok((_, super::SyncedReceived::Tip(tip))) = received else {
                panic!("{received:?}");
            };
            assert_eq!(tip, tip_after(&headers));
        }
    }

    #[test]
    fn known_active_chain_announcements_stay_synced_without_getheaders() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let later = start + std::time::Duration::from_mins(1);
        for batch in [&headers[..1], &headers[..2], &headers[1..3]] {
            let mut chain = regtest();
            chain
                .extend(
                    crate::fixtures::headers_batch(&headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let peer = sent_send_headers(synced(asked(&mut chain, start, 7), &[]), start);
            assert_eq!(peer.state.best(), None);
            let peer = announced(peer, batch);
            assert!(peer.state.is_synced());
            let last_hash = batch.last().unwrap().hash();
            let (expected_work, expected_height) = peer
                .chain
                .chain()
                .header_work_and_height(last_hash)
                .unwrap();
            assert_eq!(
                peer.state.best(),
                Some(super::PeerBest {
                    work: expected_work,
                    height: expected_height,
                })
            );
            let (peer, _) = idle(peer, later);
            assert!(peer.state.is_synced());
        }
    }

    #[test]
    fn back_to_back_known_active_chain_announcements_do_not_error_as_unsolicited() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2);
        let mut chain = regtest();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let peer = sent_send_headers(synced(asked(&mut chain, start, 7), &[]), start);
        let peer = announced(peer, &headers[..1]);
        let peer = announced(peer, &headers[1..2]);
        assert!(peer.state.is_synced());
        assert_eq!(peer.state.best_work(), Some(tip_after(&headers).work()));
        let (peer, _) = idle(peer, start + std::time::Duration::from_mins(1));
        assert!(peer.state.is_synced());
    }

    #[test]
    fn full_known_active_chain_announcement_still_sends_getheaders() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(crate::protocol::HEADERS_COUNT_MAX);
        let mut chain = regtest();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let peer = sent_send_headers(synced(asked(&mut chain, start, 7), &[]), start);
        let later = start + std::time::Duration::from_mins(1);
        let (peer, get_headers) = synced_batch_then_tick(peer, &headers, later);
        assert_eq!(get_headers, get_headers_on(&headers));
        assert_eq!(peer.chain.chain().tip(), tip_after(&headers));
    }

    #[test]
    fn discontinuous_or_extending_announcements_ending_off_tip_still_send_getheaders() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let other = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            time: headers[0].time + 1,
            ..headers[0]
        });
        assert_ne!(other.hash(), headers[0].hash());
        let later = start + std::time::Duration::from_mins(1);
        for (tip_headers, announced_headers) in [
            (&headers[..2], vec![other, headers[1]]),
            (&headers[..3], vec![headers[0], headers[2]]),
            (&headers[..1], vec![headers[0], headers[1]]),
        ] {
            let mut chain = regtest();
            chain
                .extend(
                    crate::fixtures::headers_batch(tip_headers),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let peer = sent_send_headers(synced(asked(&mut chain, start, 7), &[]), start);
            let (peer, get_headers) = synced_batch_then_tick(peer, &announced_headers, later);
            assert_eq!(get_headers, get_headers_on(tip_headers));
            assert_eq!(peer.chain.chain().tip(), tip_after(tip_headers));
        }
    }

    #[test]
    fn sync_that_ends_below_the_minimum_work_ends_the_connection() {
        let start = std::time::Instant::now();
        for (network, expected) in [
            (crate::chainparams::Network::Mainnet, false),
            (crate::chainparams::Network::Testnet4, false),
            (crate::chainparams::Network::Signet, false),
            (crate::chainparams::Network::Regtest, true),
        ] {
            let mut chain = crate::chain::Chain::new(network);
            let received =
                asked(&mut chain, start, 7).receive(&headers_message(&[]), crate::fixtures::CLOCK);
            match received {
                Ok(TestSyncingReceived::Synced(..)) => assert!(expected, "{network:?}"),
                Err(super::PeerError::ChainWorkTooLow) => assert!(!expected, "{network:?}"),
                other => panic!("{network:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn sync_that_ends_at_the_minimum_work_ends_there() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2);
        let work_min = tip_after(&headers).work();
        let received = asked_with(&mut chain, work_min, start)
            .receive(&headers_message(&headers), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn genesis_pending_commit_enforces_minimum_work() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let work_min = tip_after(&headers[..2]).work();

        for (count, expected_synced) in [(1usize, false), (2, true), (3, true)] {
            let mut chain = crate::chain::Chain::open_with_storage_work_min(
                crate::chainparams::Network::Regtest,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    crate::storage::test_support::SimDisk::new(),
                )),
                crate::fixtures::CLOCK,
                work_min,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .unwrap();
            let batch = &headers[..count];
            let step = asked_with(&mut chain, work_min, start)
                .receive_step(&headers_message(batch), crate::fixtures::CLOCK, start)
                .unwrap();
            let TestSyncingStep::Commit(pending, commit) = step else {
                panic!("expected pending commit for count {count}");
            };
            let completed = commit.run();
            let finished = pending.finish(completed);
            match finished {
                Ok(TestSyncingReceived::Synced(_, tip)) => {
                    assert!(expected_synced, "count {count}");
                    assert_eq!(tip, tip_after(batch));
                }
                Err(super::PeerError::ChainWorkTooLow) => {
                    assert!(!expected_synced, "count {count}");
                }
                other => panic!("count {count}: {other:?}"),
            }
        }
    }

    #[test]
    fn full_batch_on_a_chain_at_the_minimum_work_goes_on_the_chain() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2_002);
        let work_min = tip_after(&[]).work();
        let (peer, get_headers) = batch_then_tick(
            asked_with(&mut chain, work_min, start),
            &headers[..2_000],
            start,
        );
        assert_eq!(get_headers, get_headers_on(&headers[..2_000]));
        let received = peer.receive(&headers_message(&headers[2_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn full_batch_below_the_minimum_work_starts_a_sync_that_gets_the_chain_twice() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(12_002);
        let work_min = tip_after(&headers[..11_000]).work();
        let batches: Vec<_> = headers[..12_000].chunks(2_000).collect();
        let mut peer = asked_with(&mut chain, work_min, start);
        for (index, batch) in batches.iter().enumerate() {
            let get_headers;
            (peer, get_headers) = batch_then_tick(peer, batch, start);
            let expected = match batches.get(index + 1) {
                Some(_) => get_headers_after(&batch[1_999]),
                None => get_headers_after(&crate::chainparams::Network::Regtest.genesis()),
            };
            assert_eq!(get_headers, expected, "first download, batch {index}");
        }
        for (index, batch) in batches.iter().enumerate() {
            let get_headers;
            (peer, get_headers) = batch_then_tick(peer, batch, start);
            let expected = match batches.get(index + 1) {
                Some(_) => get_headers_after(&batch[1_999]),
                None => get_headers_on(&headers[..12_000]),
            };
            assert_eq!(get_headers, expected, "second download, batch {index}");
        }
        let received = peer.receive(&headers_message(&headers[12_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    fn heights(peer: &TestSyncing<'_>) -> (usize, Option<super::LowWorkDownload>) {
        let progress = peer.progress(std::time::Instant::now());
        (progress.tip.height(), progress.low_work_download)
    }

    fn synced_heights(peer: &TestSynced<'_>) -> (usize, Option<super::LowWorkDownload>) {
        let progress = peer.progress(std::time::Instant::now());
        (progress.tip.height(), progress.low_work_download)
    }

    fn presync(height: usize) -> Option<super::LowWorkDownload> {
        let height = std::num::NonZeroUsize::new(height).unwrap();
        Some(super::LowWorkDownload::Presync(height))
    }

    fn redownload(height: usize) -> Option<super::LowWorkDownload> {
        Some(super::LowWorkDownload::Redownload(height))
    }

    #[test]
    fn progress_of_a_low_work_sync_is_the_height_of_each_download_then_of_the_chain() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(12_002);
        let work_min = tip_after(&headers[..11_000]).work();
        let mut peer = asked_with(&mut chain, work_min, start);
        assert_eq!(heights(&peer), (0, None));
        let expected = [
            (0, presync(2_000)),
            (0, presync(4_000)),
            (0, presync(6_000)),
            (0, presync(8_000)),
            (0, presync(10_000)),
            (0, redownload(0)),
            (0, redownload(2_000)),
            (0, redownload(4_000)),
            (0, redownload(6_000)),
            (983, redownload(8_000)),
            (2_983, redownload(10_000)),
            (12_000, None),
        ];
        let batches = headers[..12_000].chunks(2_000).cycle();
        for (index, (batch, expected)) in batches.zip(expected).enumerate() {
            (peer, _) = batch_then_tick(peer, batch, start);
            assert_eq!(heights(&peer), expected, "batch {index}");
        }
        let received = peer.receive(&headers_message(&headers[12_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(peer, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(synced_heights(&peer), (12_002, None));
        assert_eq!(peer.progress(start).tip, tip);
    }

    #[test]
    fn progress_of_a_low_work_sync_of_a_branch_has_the_height_of_each_download_and_of_our_chain() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2_200);
        let branch = crate::fixtures::branch_on(&headers[49], 2_300);
        let mut chain = regtest();
        for batch in crate::protocol::Headers::batches(headers.clone()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        let mut peer = asked(&mut chain, start, 7);
        for (batch, expected) in [
            (
                &[&headers[..50], &branch[..1_950]].concat()[..],
                (2_200, None),
            ),
            (&branch[..2_000], (2_200, presync(2_050))),
            (&branch[2_000..], (2_200, redownload(50))),
            (&branch[..2_000], (2_200, redownload(2_050))),
        ] {
            (peer, _) = batch_then_tick(peer, batch, start);
            assert_eq!(heights(&peer), expected, "{}", batch.len());
        }
        let received = peer.receive(&headers_message(&branch[2_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(peer, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(synced_heights(&peer), (2_350, None));
        assert_eq!(peer.progress(start).tip, tip);
    }

    #[test]
    fn low_work_sync_that_reaches_the_minimum_in_a_short_batch_ends_there() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3_500);
        let work_min = tip_after(&headers).work();
        let (peer, _) = batch_then_tick(
            asked_with(&mut chain, work_min, start),
            &headers[..2_000],
            start,
        );
        let (peer, _) = batch_then_tick(peer, &headers[2_000..], start);
        let (peer, _) = batch_then_tick(peer, &headers[..2_000], start);
        let received = peer.receive(&headers_message(&headers[2_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn headers_off_the_locator_of_a_low_work_sync_are_skipped() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3_500);
        let work_min = tip_after(&headers).work();
        let (peer, _) = batch_then_tick(
            asked_with(&mut chain, work_min, start),
            &headers[..2_000],
            start,
        );
        let off_locator = crate::fixtures::branch_on(&headers[1_000], 20);
        let peer = accept_syncing(peer, &headers_message(&off_locator));
        let (peer, _) = batch_then_tick(peer, &headers[2_000..], start);
        let (peer, _) = batch_then_tick(peer, &headers[..2_000], start);
        let received = peer.receive(&headers_message(&headers[2_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn headers_off_the_locator_of_a_branch_download_are_skipped() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2_100);
        let branch =
            crate::fixtures::branch_on(&crate::chainparams::Network::Regtest.genesis(), 2_200);
        let mut chain = regtest();
        for batch in crate::protocol::Headers::batches(headers.clone()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        let (peer, _) = batch_then_tick(asked(&mut chain, start, 7), &branch[..2_000], start);
        let off_locator = crate::fixtures::headers_on(&headers[2_099], 1);
        let peer = accept_syncing(peer, &headers_message(&off_locator));
        let received = peer.receive(&headers_message(&branch[2_000..]), crate::fixtures::CLOCK);
        let Ok(TestSyncingReceived::Synced(_, tip)) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&branch));
    }

    #[test]
    fn low_work_sync_that_refuses_a_batch_ends_the_connection() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2_000);
        let work_min = tip_after(&headers)
            .work()
            .saturating_add(tip_after(&[]).work());
        let (peer, _) = batch_then_tick(asked_with(&mut chain, work_min, start), &headers, start);
        let next = crate::fixtures::headers_on(&headers[1_999], 1);
        assert_eq!(
            peer.receive(
                &headers_message(&[next[0], next[0]]),
                crate::fixtures::CLOCK
            )
            .err(),
            Some(super::PeerError::HeadersSync(
                crate::headerssync::HeadersSyncError::NotContinuous
            ))
        );
    }

    #[test]
    fn low_work_sync_ends_the_connection_at_once_on_an_answer_from_genesis() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2_000);
        let work_min = tip_after(&headers)
            .work()
            .saturating_add(tip_after(&[]).work());
        let (peer, get_headers) =
            batch_then_tick(asked_with(&mut chain, work_min, start), &headers, start);
        assert_eq!(get_headers, get_headers_after(&headers[1_999]));
        let other = crate::fixtures::branch_on(&crate::chainparams::Network::Regtest.genesis(), 1);
        assert_eq!(
            peer.receive(&headers_message(&other), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::HeadersSync(
                crate::headerssync::HeadersSyncError::NotOnLast
            ))
        );
    }

    #[test]
    fn branch_download_ends_the_connection_at_once_on_an_answer_from_genesis() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2_001);
        let mut chain = regtest();
        for batch in crate::protocol::Headers::batches(headers.clone()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        let (peer, get_headers) =
            batch_then_tick(asked(&mut chain, start, 7), &headers[..2_000], start);
        assert_eq!(get_headers, get_headers_after(&headers[1_999]));
        let other = crate::fixtures::branch_on(&crate::chainparams::Network::Regtest.genesis(), 1);
        assert_eq!(
            peer.receive(&headers_message(&other), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Extend(
                crate::chain::ExtendError::NotOnBranch
            ))
        );
    }

    #[test]
    fn each_header_that_a_low_work_sync_releases_goes_through_the_checks_of_the_chain() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let first = crate::fixtures::headers_on_genesis(2_000);
        let below = &first[1_999];
        let old = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: 1,
            prev: below.hash(),
            time: below.time + 1,
            ..*below
        });
        let rest = crate::fixtures::headers_on(&old, 1_999);
        let second = [&[old][..], &rest].concat();
        let work_min = tip_after(&crate::fixtures::headers_on_genesis(3_000)).work();
        let (peer, _) = batch_then_tick(asked_with(&mut chain, work_min, start), &first, start);
        let (peer, _) = batch_then_tick(peer, &second, start);
        let (peer, _) = batch_then_tick(peer, &first, start);
        assert_eq!(
            peer.receive(&headers_message(&second), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Extend(
                crate::chain::ExtendError::VersionTooLow
            ))
        );
    }

    #[test]
    fn no_getheaders_after_the_sync() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let later = start + std::time::Duration::from_mins(10);
        let (_, wake) = idle(pinged(&mut chain, start, 7), later);
        assert_eq!(wake, start + super::PING_TIMEOUT);
    }

    #[test]
    fn headers_before_our_first_getheaders_is_unsolicited_headers() {
        let mut chain = regtest();
        assert_eq!(
            peer(&mut chain)
                .receive(&headers_message(&[]), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::UnsolicitedHeaders)
        );
    }

    #[test]
    fn each_announcement_after_the_sync_goes_on_our_tip_and_ends_a_sync_again() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut peer = pinged(&mut chain, start, 7);
        for (announced_headers, height) in [(&headers[..1], 1), (&headers[1..], 3), (&[][..], 3)] {
            let received =
                peer.receive(&headers_message(announced_headers), crate::fixtures::CLOCK);
            let Ok((next, super::SyncedReceived::Tip(tip))) = received else {
                panic!("{received:?}");
            };
            assert_eq!(tip, tip_after(&headers[..height]));
            peer = next;
        }
        let later = start + std::time::Duration::from_mins(10);
        let ticked = peer.tick(later, 0);
        let Ok((
            _,
            super::SyncedOutbound {
                ping: None,
                action: super::SyncedAction::GetData(get_data),
                ..
            },
            wake,
        )) = ticked
        else {
            panic!("{ticked:?}");
        };
        assert_eq!(
            get_data,
            crate::protocol::GetData::witness_blocks(
                headers[0].hash(),
                headers[1..]
                    .iter()
                    .map(crate::block::BlockHeader::hash)
                    .collect()
            )
        );
        assert_eq!(wake, later + super::BLOCK_STALL_WARN);
    }

    #[test]
    fn block_inv_after_the_sync_makes_the_next_tick_send_getheaders_from_our_tip() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let peer = synced(asked(&mut chain, start, 7), &headers[..2]);
        let peer = match peer.tick(start, 0) {
            Ok((
                peer,
                super::SyncedOutbound {
                    ping: None,
                    action: super::SyncedAction::SendHeaders(Some(_)),
                    ..
                },
                _,
            )) => peer,
            other => panic!("{other:?}"),
        };
        let peer = accept(peer, &inv_message(&[1, 2]));
        let later = start + std::time::Duration::from_mins(1);
        let peer = match peer.tick(later, 0) {
            Ok((
                peer,
                super::SyncedOutbound {
                    ping: None,
                    action: super::SyncedAction::GetHeaders(get_headers),
                    ..
                },
                wake,
            )) => {
                assert_eq!(get_headers, get_headers_on(&headers[..2]));
                assert_eq!(wake, later + super::HEADERS_TIMEOUT);
                peer
            }
            other => panic!("{other:?}"),
        };
        let received = peer.receive(&headers_message(&headers[2..]), crate::fixtures::CLOCK);
        let Ok((_, super::SyncedReceived::Tip(tip))) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn inv_in_the_sync_or_with_no_block_is_skipped() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(1);
        let mut chain = regtest();
        let peer = accept_syncing(asked(&mut chain, start, 7), &inv_message(&[2]));
        synced(peer, &headers);
        assert_eq!(chain.tip(), tip_after(&headers));

        let mut chain = regtest();
        let peer = accept(pinged(&mut chain, start, 7), &inv_message(&[1, 5]));
        let later = start + std::time::Duration::from_mins(1);
        let (_, wake) = idle(peer, later);
        assert_eq!(wake, start + super::PING_TIMEOUT);
    }

    #[test]
    fn inv_that_does_not_decode_ends_the_connection() {
        let mut payload = crate::fixtures::inv_payload(&[2]);
        payload.pop();
        let mut chain = regtest();
        let start = std::time::Instant::now();
        assert_eq!(
            asked(&mut chain, start, 7)
                .receive(&inv_payload_message(&payload), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Inv(crate::protocol::InvError::Payload(
                crate::serialize::Error::UnexpectedEnd
            )))
        );
    }

    #[test]
    fn inv_above_max_count_ends_the_connection() {
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, crate::p2p_bounds::INV_COUNT_MAX + 1);
        let mut chain = regtest();
        let start = std::time::Instant::now();
        assert_eq!(
            asked(&mut chain, start, 7)
                .receive(&inv_payload_message(&payload), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Inv(crate::protocol::InvError::TooMany(
                crate::p2p_bounds::INV_COUNT_MAX + 1
            )))
        );
    }

    #[test]
    fn headers_above_max_count_ends_the_connection() {
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(
            &mut payload,
            crate::p2p_bounds::HEADERS_COUNT_MAX + 1,
        );
        let mut chain = regtest();
        let start = std::time::Instant::now();
        assert_eq!(
            asked(&mut chain, start, 7)
                .receive(&headers_payload_message(&payload), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Headers(
                crate::protocol::HeadersError::TooMany(crate::p2p_bounds::HEADERS_COUNT_MAX + 1)
            ))
        );
    }

    #[test]
    fn full_announcement_after_the_sync_makes_the_next_tick_send_getheaders_from_the_new_tip() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2001);
        let peer = pinged(&mut chain, start, 7);
        let later = start + std::time::Duration::from_mins(1);
        let (peer, get_headers) = synced_batch_then_tick(peer, &headers[..2000], later);
        assert_eq!(get_headers, get_headers_on(&headers[..2000]));
        let received = peer.receive(&headers_message(&headers[2000..]), crate::fixtures::CLOCK);
        let Ok((_, super::SyncedReceived::Tip(tip))) = received else {
            panic!("{received:?}");
        };
        assert_eq!(tip, tip_after(&headers));
    }

    #[test]
    fn their_headers_payload_is_checked_first() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        for peer in [peer(&mut regtest()), asked(&mut chain, start, 7)] {
            assert_eq!(
                peer.receive(&headers_payload_message(&[]), crate::fixtures::CLOCK)
                    .err(),
                Some(super::PeerError::Headers(
                    crate::protocol::HeadersError::Payload(crate::serialize::Error::UnexpectedEnd)
                ))
            );
        }
    }

    #[test]
    fn headers_off_our_locator_while_our_getheaders_is_outstanding_are_skipped() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2);
        let (mut asked_chain, mut announced_chain) = (regtest(), regtest());
        let later = start + std::time::Duration::from_mins(1);
        let peer = accept_syncing(
            asked(&mut asked_chain, start, 7),
            &headers_message(&headers[1..]),
        );
        assert_eq!(peer.chain.tip(), tip_after(&[]));
        synced(peer, &headers);
        let (announced_peer, _) =
            synced_batch_then_tick(pinged(&mut announced_chain, start, 7), &headers[1..], later);
        let announced_peer = accept(announced_peer, &headers_message(&headers[1..]));
        assert_eq!(announced_peer.chain.chain().tip(), tip_after(&[]));
        announced(announced_peer, &headers);
        assert_eq!(asked_chain.tip(), tip_after(&headers));
        assert_eq!(announced_chain.tip(), tip_after(&headers));
    }

    #[test]
    fn unconnected_header_messages_are_bounded_across_sync_transitions() {
        let now = std::time::Instant::now();
        let mut chain = regtest();
        let headers = crate::fixtures::headers_on_genesis(2);
        let unknown = headers_message(&headers[1..]);
        let mut waiting = super::WaitingState::new(SALT, 0);
        for _ in 0..crate::p2p_bounds::UNCONNECTED_HEADERS_MESSAGES_MAX - 1 {
            (waiting, _) = waiting.receive(&chain, &unknown, now).unwrap();
        }
        let syncing = waiting.into_syncing(&chain, chain.tip().work());
        let peer = asked_from(
            TestSyncing {
                state: syncing,
                chain: &mut chain,
            },
            now,
            7,
        );
        let peer = accept_syncing(peer, &unknown);
        let peer = synced(peer, &[]);
        assert_eq!(
            peer.receive(&unknown, crate::fixtures::CLOCK).err(),
            Some(super::PeerError::UnconnectedHeaders)
        );
    }

    #[test]
    fn a_known_parent_resets_the_unconnected_headers_count() {
        let now = std::time::Instant::now();
        let mut chain = regtest();
        let headers = crate::fixtures::headers_on_genesis(3);
        let unknown = headers_message(&headers[2..]);
        let mut peer = asked(&mut chain, now, 7);
        for _ in 0..crate::p2p_bounds::UNCONNECTED_HEADERS_MESSAGES_MAX {
            peer = accept_syncing(peer, &unknown);
        }
        let peer = synced(peer, &headers[..1]);
        let (mut peer, _) = synced_batch_then_tick(peer, &headers[2..], now);
        for _ in 1..crate::p2p_bounds::UNCONNECTED_HEADERS_MESSAGES_MAX {
            peer = accept(peer, &unknown);
        }
        assert_eq!(
            peer.receive(&unknown, crate::fixtures::CLOCK).err(),
            Some(super::PeerError::UnconnectedHeaders)
        );
    }

    #[test]
    fn headers_on_a_header_in_a_gap_of_our_locator_are_skipped() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(14);
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let branch = crate::fixtures::branch_on(&headers[1], 20);
        let mut peer = asked(&mut chain, start, 7);
        let batch = headers_message(&branch);
        for _ in 0..=crate::p2p_bounds::UNCONNECTED_HEADERS_MESSAGES_MAX {
            peer = accept_syncing(peer, &batch);
        }
        assert_eq!(peer.chain.tip(), tip_after(&headers));
    }

    #[test]
    fn headers_off_our_locator_do_not_restart_the_headers_timeout() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2);
        let timeout = start + super::HEADERS_TIMEOUT;
        let (peer, _) = idle_syncing(asked(&mut chain, start, 7), timeout - NANOSECOND);
        let peer = accept_syncing(peer, &headers_message(&headers[1..]));
        assert_eq!(
            peer.tick(timeout, 8).err(),
            Some(super::PeerError::HeadersTimeout)
        );
    }

    #[test]
    fn headers_too_far_after_our_clock_end_the_connection() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(2);
        let clock = u64::from(headers[1].time) - 2 * 60 * 60 - 1;
        assert_eq!(
            asked(&mut chain, start, 7)
                .receive(&headers_message(&headers), clock)
                .err(),
            Some(super::PeerError::Extend(
                crate::chain::ExtendError::TimeTooNew
            ))
        );
    }

    #[test]
    fn getheaders_without_headers_for_headers_timeout_is_headers_timeout() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let timeout = start + super::HEADERS_TIMEOUT;
        let (peer, wake) = idle_syncing(asked(&mut chain, start, 7), timeout - NANOSECOND);
        assert_eq!(wake, timeout);
        assert_eq!(
            peer.tick(timeout, 8).err(),
            Some(super::PeerError::HeadersTimeout)
        );
    }

    #[test]
    fn headers_sync_timeout_is_fifteen_minutes_plus_one_millisecond_a_header_behind() {
        let genesis = i64::from(crate::chainparams::Network::Regtest.genesis().time);
        let tip = crate::chainparams::Network::Regtest.genesis().time;
        let base = std::time::Duration::from_mins(15);
        let ms = std::time::Duration::from_millis;
        assert_eq!(super::headers_sync_timeout(0, tip), base);
        assert_eq!(super::headers_sync_timeout(genesis, tip), base);
        assert_eq!(super::headers_sync_timeout(genesis + 599, tip), base);
        assert_eq!(
            super::headers_sync_timeout(genesis + 600, tip),
            base + ms(1)
        );
        assert_eq!(
            super::headers_sync_timeout(genesis + 600 * 930_000 + 599, tip),
            base + ms(930_000)
        );
        assert_eq!(
            super::headers_sync_timeout(i64::MAX, 0),
            base + ms(u64::from(u32::MAX))
        );
        assert_eq!(super::headers_sync_timeout(i64::MIN, u32::MAX), base);
    }

    #[test]
    fn sync_that_answers_each_getheaders_but_does_not_end_in_its_timeout_is_headers_sync_timeout() {
        let behind_count: u32 = 120_000;
        let timestamp = i64::from(crate::chainparams::Network::Regtest.genesis().time)
            + 600 * i64::from(behind_count);
        let mut chain = regtest();
        let work_min = crate::pow::chain_work_min(chain.network());
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], 18444));
        let (handshake, _) =
            TestHandshake::start(address, timestamp, 0, &mut chain, work_min, SALT).unwrap();
        let start = std::time::Instant::now();
        let mut peer = asked_from(peer_with(handshake), start, 7);
        let headers = crate::fixtures::headers_on_genesis(16_000);
        let answer = super::HEADERS_TIMEOUT - std::time::Duration::from_secs(1);
        let mut now = start;
        let mut wake = start;
        for batch in headers.chunks(crate::protocol::HEADERS_COUNT_MAX) {
            now += answer;
            let peer_next = accept_syncing(peer, &headers_message(batch));
            let ticked = peer_next.tick(now, 8);
            let Ok((
                peer_ticked,
                super::SyncingOutbound {
                    ping: None,
                    get_headers: Some(_),
                    ..
                },
                wake_ticked,
            )) = ticked
            else {
                panic!("{ticked:?}");
            };
            peer = peer_ticked;
            wake = wake_ticked;
        }
        let deadline = start
            + std::time::Duration::from_mins(15)
            + std::time::Duration::from_millis(u64::from(behind_count));
        assert!(now + super::HEADERS_TIMEOUT > deadline);
        assert_eq!(wake, deadline);
        let (peer, wake) = idle_syncing(peer, deadline - NANOSECOND);
        assert_eq!(wake, deadline);
        assert_eq!(
            peer.tick(deadline, 8).err(),
            Some(super::PeerError::HeadersSyncTimeout)
        );
    }

    #[test]
    fn headers_sync_timer_enforces_throughput_floor_and_advances_window() {
        let start = std::time::Instant::now();
        let timeout = super::HEADERS_SYNC_TIMEOUT_BASE + std::time::Duration::from_secs(600);
        let timer = super::HeadersSyncTimer::Unstarted(timeout);
        let (mut timer, wake) = timer.tick(start).unwrap();
        assert_eq!(wake, start + super::HEADERS_SYNC_PROGRESS_WINDOW);

        timer.record_headers(super::HEADERS_SYNC_HEADERS_PER_WINDOW_MIN - 1);
        let before_window = start + super::HEADERS_SYNC_PROGRESS_WINDOW - NANOSECOND;
        let (timer, wake) = timer.tick(before_window).unwrap();
        assert_eq!(wake, start + super::HEADERS_SYNC_PROGRESS_WINDOW);
        assert_eq!(
            timer
                .tick(start + super::HEADERS_SYNC_PROGRESS_WINDOW)
                .err(),
            Some(super::PeerError::HeadersSyncTimeout)
        );

        let (mut timer, _) = super::HeadersSyncTimer::Unstarted(timeout)
            .tick(start)
            .unwrap();
        timer.record_headers(super::HEADERS_SYNC_HEADERS_PER_WINDOW_MIN);
        let progressed = start + std::time::Duration::from_secs(60);
        let (timer, wake) = timer.tick(progressed).unwrap();
        assert_eq!(wake, progressed + super::HEADERS_SYNC_PROGRESS_WINDOW);
        assert_eq!(
            timer
                .tick(progressed + super::HEADERS_SYNC_PROGRESS_WINDOW)
                .err(),
            Some(super::PeerError::HeadersSyncTimeout)
        );
    }

    #[test]
    fn syncing_state_resumes_below_work_min_from_preserved_headers() {
        let headers = crate::fixtures::headers_on_genesis(crate::protocol::HEADERS_COUNT_MAX + 5);
        let mut chain = regtest();
        let work_min = crate::pow::Work::from_be_bytes({
            let mut bytes = [0u8; 32];
            bytes[30] = 0x0f;
            bytes[31] = 0xaa;
            bytes
        });
        assert!(chain.tip().work() < work_min);
        chain
            .extend(
                crate::protocol::Headers::new(headers[..1].to_vec()),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        assert_eq!(chain.tip().height(), 1);
        assert!(chain.tip().work() < work_min);

        let start = std::time::Instant::now();
        let syncing = super::SyncingState::new(&chain, work_min, SALT, 0);
        let (syncing, _, _) = syncing.tick(&chain, start, 1).unwrap();
        let full_batch = headers_message(&headers[1..=crate::protocol::HEADERS_COUNT_MAX]);
        let super::SyncingStateStep::Done(super::SyncingStateReceived::NoReply(syncing)) = syncing
            .receive_step(&mut chain, None, &full_batch, crate::fixtures::CLOCK, start)
            .unwrap()
        else {
            panic!("expected presync transition");
        };
        assert_eq!(
            syncing.low_work_download(&chain),
            Some(super::LowWorkDownload::Presync(
                std::num::NonZeroUsize::new(crate::protocol::HEADERS_COUNT_MAX + 1).unwrap()
            ))
        );
        assert_eq!(chain.tip().height(), 1);
    }

    fn coinbase_script(height: usize, tag: u32) -> Vec<u8> {
        let height = std::num::NonZeroUsize::new(height).unwrap();
        let mut script_sig = crate::block::encode_bip34_height(height)
            .as_slice()
            .to_vec();
        script_sig.extend_from_slice(&tag.to_le_bytes());
        script_sig
    }

    fn coinbase_block(
        header: crate::block::BlockHeader,
        height: usize,
        tag: u32,
    ) -> crate::block::Block {
        let tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig: coinbase_script(height, tag),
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
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            merkle_root: tx.txid().to_byte_array(),
            ..header
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: tx,
                rest: Vec::new(),
            }),
        }
    }

    fn blocks_on(
        below: &crate::block::BlockHeader,
        start_height: usize,
        count: usize,
        tag: u32,
    ) -> Vec<crate::block::Block> {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut prev = *below;
        let mut blocks = Vec::with_capacity(count);
        for index in 0..count {
            let block = coinbase_block(
                crate::block::BlockHeader {
                    version: crate::fixtures::HEADER_VERSION,
                    prev: prev.hash(),
                    time: prev.time + 1,
                    ..genesis
                },
                start_height + index,
                tag,
            );
            prev = block.header;
            blocks.push(block);
        }
        blocks
    }

    fn block_message(block: &crate::block::Block) -> crate::transport::Message {
        let mut payload = Vec::new();
        crate::serialize::Encode::encode(block, &mut payload);
        block_payload_message(&payload)
    }

    fn block_payload_message(payload: &[u8]) -> crate::transport::Message {
        message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::BLOCK,
            payload,
        ))
    }

    fn get_data_for(blocks: &[crate::block::Block]) -> crate::protocol::GetData {
        let (first, rest) = blocks.split_first().unwrap();
        crate::protocol::GetData::witness_blocks(
            first.header.hash(),
            rest.iter().map(|block| block.header.hash()).collect(),
        )
    }

    fn tick_get_data(
        peer: TestSynced<'_>,
        now: std::time::Instant,
    ) -> (TestSynced<'_>, crate::protocol::GetData, std::time::Instant) {
        match peer.tick(now, 0) {
            Ok((
                peer,
                super::SyncedOutbound {
                    ping: None,
                    action:
                        super::SyncedAction::GetData(get_data)
                        | super::SyncedAction::SendHeaders(Some(get_data)),
                    ..
                },
                wake,
            )) => (peer, get_data, wake),
            other => panic!("{other:?}"),
        }
    }

    fn receive_block<'a>(
        peer: TestSynced<'a>,
        block: &crate::block::Block,
    ) -> (TestSynced<'a>, crate::utxo::ConnectedBlock) {
        let (peer, blocks) = receive_blocks(peer, block);
        assert_eq!(blocks.len(), 1);
        (peer, blocks[0])
    }

    fn receive_blocks<'a>(
        peer: TestSynced<'a>,
        block: &crate::block::Block,
    ) -> (TestSynced<'a>, Vec<crate::utxo::ConnectedBlock>) {
        match peer.receive(&block_message(block), crate::fixtures::CLOCK) {
            Ok((peer, super::SyncedReceived::Blocks(blocks))) => (peer, blocks.iter().collect()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn their_version_must_include_network_and_witness_services() {
        for (bits, ok) in [
            (0_u64, false),
            (1, false),
            (8, false),
            (0x0408, false),
            (0x0009, true),
            (0x0c09, true),
        ] {
            let mut chain = regtest();
            let message = version_message(|payload| {
                payload[size_of::<i32>()..size_of::<i32>() + size_of::<u64>()]
                    .copy_from_slice(&bits.to_le_bytes());
            });
            let result = start(&mut chain).receive(&message);
            if ok {
                reply(result);
            } else {
                assert_eq!(
                    result.err(),
                    Some(super::HandshakeError::MissingServices(
                        crate::protocol::ServiceFlags::from_bits(bits)
                    )),
                    "{bits:#x}"
                );
            }
        }
    }

    #[test]
    fn after_sync_getdata_asks_from_height_1_up_to_blocks_in_flight_max_and_tops_up() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = blocks_on(&genesis, 1, super::BLOCKS_WINDOW_MAX + 2, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let peer = synced(asked(&mut chain, start, 7), &headers);

        let (peer, get_data, wake) = tick_get_data(peer, start);
        assert_eq!(get_data, get_data_for(&blocks[..super::BLOCKS_WINDOW_MAX]));
        assert_eq!(wake, start + super::BLOCK_STALL_WARN);
        let (peer, wake) = idle(peer, start);
        assert_eq!(wake, start + super::BLOCK_STALL_WARN);

        let (peer, checked) = receive_block(peer, &blocks[0]);
        assert_eq!(checked.height().get(), 1);
        assert_eq!(checked.hash(), blocks[0].header.hash());
        assert_eq!(checked.transactions_count().get(), 1);

        let later = start + std::time::Duration::from_mins(1);
        let (peer, get_data, wake) = tick_get_data(peer, later);
        assert_eq!(
            get_data,
            get_data_for(&blocks[super::BLOCKS_WINDOW_MAX..super::BLOCKS_WINDOW_MAX + 1])
        );
        assert_eq!(wake, later + super::BLOCK_STALL_WARN);

        let (peer, checked) = receive_block(peer, &blocks[1]);
        assert_eq!(checked.height().get(), 2);
        let (peer, get_data, _) = tick_get_data(peer, later);
        assert_eq!(
            get_data,
            get_data_for(&blocks[super::BLOCKS_WINDOW_MAX + 1..])
        );

        let mut peer = peer;
        for (index, block) in blocks[2..].iter().enumerate() {
            let (next, checked) = receive_block(peer, block);
            assert_eq!(checked.height().get(), index + 3);
            peer = next;
        }
        let (_, wake) = idle(peer, later);
        assert_eq!(wake, start + super::PING_TIMEOUT);
    }

    #[test]
    fn out_of_order_block_keeps_the_oldest_timeout_and_oldest_resets_it() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = blocks_on(&genesis, 1, 2, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let peer = synced(asked(&mut chain, start, 7), &headers);
        let (peer, _, _) = tick_get_data(peer, start);

        let peer = accept(peer, &block_message(&blocks[1]));
        let before = start + super::BLOCK_TIMEOUT - NANOSECOND;
        let (peer, wake) = idle(peer, before);
        assert_eq!(wake, start + super::BLOCK_TIMEOUT);
        assert_eq!(
            peer.tick(start + super::BLOCK_TIMEOUT, 0).err(),
            Some(super::PeerError::BlockTimeout)
        );

        let mut chain = regtest();
        let peer = synced(asked(&mut chain, start, 7), &headers);
        let (peer, _, _) = tick_get_data(peer, start);
        let peer = accept(peer, &block_message(&blocks[1]));
        let (peer, connected) = receive_blocks(peer, &blocks[0]);
        assert_eq!(
            connected
                .iter()
                .map(|block| (block.height().get(), block.hash()))
                .collect::<Vec<_>>(),
            vec![(1, blocks[0].header.hash()), (2, blocks[1].header.hash())]
        );
        let (_, wake) = idle(peer, start);
        assert_eq!(wake, start + super::PING_STALL_WARN);
        assert_eq!(chain.connected_height(), 2);

        let mut chain = regtest();
        let peer = synced(asked(&mut chain, start, 7), &headers);
        let (peer, _, _) = tick_get_data(peer, start);
        let (peer, checked) = receive_block(peer, &blocks[0]);
        assert_eq!(checked.height().get(), 1);
        let mid = start + std::time::Duration::from_mins(5);
        let (peer, wake) = idle(peer, mid);
        assert_eq!(wake, mid + super::BLOCK_STALL_WARN);
        let (peer, wake) = idle(peer, start + super::BLOCK_TIMEOUT);
        assert_eq!(wake, mid + super::BLOCK_TIMEOUT);
        assert_eq!(
            peer.tick(mid + super::BLOCK_TIMEOUT, 0).err(),
            Some(super::PeerError::BlockTimeout)
        );
    }

    #[test]
    fn unsolicited_blocks_share_one_allowance_across_sync_transitions() {
        let now = std::time::Instant::now();
        let mut chain = regtest();
        let genesis = chain.network().genesis();
        let blocks = blocks_on(&genesis, 1, 2, 0);
        let unsolicited = block_message(&blocks[1]);
        let mut waiting = super::WaitingState::new(SALT, 0);
        for _ in 0..crate::p2p_bounds::UNSOLICITED_BLOCKS_MAX - 2 {
            (waiting, _) = waiting.receive(&chain, &unsolicited, now).unwrap();
        }
        let syncing = waiting.into_syncing(&chain, chain.tip().work());
        let peer = asked_from(
            TestSyncing {
                state: syncing,
                chain: &mut chain,
            },
            now,
            7,
        );
        let peer = match peer.receive_at(&unsolicited, crate::fixtures::CLOCK, now) {
            Ok(TestSyncingReceived::NoReply(peer)) => peer,
            other => panic!("{other:?}"),
        };
        let peer = synced(*peer, &[blocks[0].header]);
        let (peer, _, _) = tick_get_data(peer, now);
        let peer = accept_at(peer, &unsolicited, now);
        let (peer, _) = receive_block(peer, &blocks[0]);
        assert_eq!(
            peer.receive_at(&unsolicited, crate::fixtures::CLOCK, now)
                .err(),
            Some(super::PeerError::UnsolicitedBlockFlood)
        );
        assert_eq!(chain.connected_height(), 1);
    }

    #[test]
    fn unsolicited_block_allowance_renews_at_the_start_of_the_next_minute() {
        let start = std::time::Instant::now();
        let chain = regtest();
        let block = block_message(&crate::fixtures::block(
            crate::fixtures::REGTEST_GENESIS_BLOCK,
        ));
        let mut waiting = super::WaitingState::new(SALT, 0);
        for elapsed in [0, 60] {
            let now = start + std::time::Duration::from_secs(elapsed);
            (waiting, _) = waiting.receive(&chain, &block, now).unwrap();
            for _ in 1..crate::p2p_bounds::UNSOLICITED_BLOCKS_MAX {
                (waiting, _) = waiting
                    .receive(&chain, &block, now + std::time::Duration::from_secs(59))
                    .unwrap();
            }
        }
        let end = start + std::time::Duration::from_mins(2);
        assert_eq!(
            waiting.receive(&chain, &block, end - NANOSECOND).err(),
            Some(super::PeerError::UnsolicitedBlockFlood)
        );
    }

    #[test]
    fn unsolicited_block_is_skipped_and_malformed_or_mutated_block_ends_the_connection() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = blocks_on(&genesis, 1, 2, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let peer = asked(&mut chain, start, 7);
        let peer = accept_syncing(peer, &block_message(&blocks[0]));
        let peer = synced(peer, &headers[..1]);
        let (peer, _, _) = tick_get_data(peer, start);

        let peer = accept(peer, &block_message(&blocks[1]));
        let mut unsolicited_header_only = Vec::new();
        crate::serialize::Encode::encode(&blocks[1].header, &mut unsolicited_header_only);
        let peer = accept(peer, &block_payload_message(&unsolicited_header_only));
        let genesis_block = crate::fixtures::block(crate::fixtures::REGTEST_GENESIS_BLOCK);
        let peer = accept(peer, &block_message(&genesis_block));

        let mut mutated = blocks[0].clone();
        mutated.transactions = None;
        assert_eq!(
            peer.receive(&block_message(&mutated), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::BlockMutation(
                crate::block::MutationError::MerkleRoot
            ))
        );

        let mut chain = regtest();
        let peer = synced(asked(&mut chain, start, 7), &headers[..1]);
        let (peer, _, _) = tick_get_data(peer, start);
        let mut requested_header_only = Vec::new();
        crate::serialize::Encode::encode(&blocks[0].header, &mut requested_header_only);
        assert_eq!(
            peer.receive(
                &block_payload_message(&requested_header_only),
                crate::fixtures::CLOCK
            )
            .err(),
            Some(super::PeerError::Block(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut chain = regtest();
        assert_eq!(
            asked(&mut chain, start, 7)
                .receive(&block_payload_message(&[0; 10]), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Block(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut chain = regtest();
        let peer = synced(asked(&mut chain, start, 7), &headers[..1]);
        assert_eq!(
            peer.receive(&block_payload_message(&[0; 10]), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::Block(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut chain = regtest();
        let invalid_tx = crate::transaction::Transaction::new(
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
            Vec::new(),
            0,
        )
        .unwrap();
        let invalid_header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: invalid_tx.txid().to_byte_array(),
            time: genesis.time + 1,
            ..genesis
        });
        let invalid_block = crate::block::Block {
            header: invalid_header,
            transactions: Some(crate::block::Transactions {
                first: invalid_tx,
                rest: Vec::new(),
            }),
        };
        let peer = synced(asked(&mut chain, start, 7), &[invalid_header]);
        let (peer, _, _) = tick_get_data(peer, start);
        assert_eq!(
            peer.receive(&block_message(&invalid_block), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::BlockInvalid(
                crate::block::BlockError::Transaction(
                    crate::transaction::TransactionError::OutputsEmpty
                )
            ))
        );
    }

    #[test]
    fn reorg_drops_stale_in_flight_blocks_and_requests_the_new_branch() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let first = blocks_on(&genesis, 1, 3, 0);
        let first_headers: Vec<_> = first.iter().map(|block| block.header).collect();
        let peer = synced(asked(&mut chain, start, 7), &first_headers);
        let (peer, get_data, _) = tick_get_data(peer, start);
        assert_eq!(get_data, get_data_for(&first));

        let branch = blocks_on(&first[0].header, 2, 3, 1);
        let branch_headers: Vec<_> = branch.iter().map(|block| block.header).collect();
        let (peer, _) = synced_batch_then_tick(peer, &branch_headers, start);
        let peer = announced(peer, &branch_headers);

        let peer = accept(peer, &block_message(&first[1]));
        let (peer, get_data, wake) = tick_get_data(peer, start + std::time::Duration::from_mins(2));
        assert_eq!(get_data, get_data_for(&branch));
        assert_eq!(wake, start + super::BLOCK_TIMEOUT);

        let (peer, checked) = receive_block(peer, &first[0]);
        assert_eq!(checked.height().get(), 1);
        assert_eq!(checked.hash(), first[0].header.hash());
        let mut peer = peer;
        for (index, block) in branch.iter().enumerate() {
            let (next, checked) = receive_block(peer, block);
            assert_eq!(checked.height().get(), index + 2);
            assert_eq!(checked.hash(), block.header.hash());
            peer = next;
        }
        let (_, wake) = idle(peer, start + std::time::Duration::from_mins(2));
        assert_eq!(wake, start + super::PING_TIMEOUT);
    }

    #[test]
    fn reorg_below_oldest_in_flight_clears_the_block_timeout() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let first = blocks_on(&genesis, 1, 2, 0);
        let first_headers: Vec<_> = first.iter().map(|block| block.header).collect();
        let peer = synced(asked(&mut chain, start, 7), &first_headers);
        let (peer, _, _) = tick_get_data(peer, start);

        let branch = blocks_on(&genesis, 1, 3, 1);
        let branch_headers: Vec<_> = branch.iter().map(|block| block.header).collect();
        let (peer, _) = synced_batch_then_tick(peer, &branch_headers, start);
        let peer = announced(peer, &branch_headers);

        let later = start + std::time::Duration::from_mins(5);
        let (peer, get_data, wake) = tick_get_data(peer, later);
        assert_eq!(get_data, get_data_for(&branch));
        assert_eq!(wake, later + super::BLOCK_STALL_WARN);
        let stale = block_message(&first[0]);
        let mut peer = accept_at(peer, &stale, later);
        for _ in 0..crate::p2p_bounds::UNSOLICITED_BLOCKS_MAX {
            peer = accept_at(peer, &stale, later);
        }
        assert_eq!(
            peer.receive_at(&stale, crate::fixtures::CLOCK, later).err(),
            Some(super::PeerError::UnsolicitedBlockFlood)
        );
    }

    #[test]
    fn unanswered_block_requests_are_bounded_across_download_windows() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let headers = crate::fixtures::headers_on(&genesis, super::BLOCKS_WINDOW_MAX);
        let request = get_data_for_headers(&headers);
        let (requests, _) = super::SendHeadersState::Unsent
            .request(Some(request.clone()))
            .unwrap();
        let (mut requests, _) = requests.request(Some(request)).unwrap();
        assert!(requests.take_reply(headers[0].hash()));
        let one = get_data_for_headers(&headers[..1]);
        let (requests, _) = requests.request(Some(one.clone())).unwrap();
        assert_eq!(
            requests.request(Some(one)).err(),
            Some(super::PeerError::TooManyPendingBlockReplies)
        );
    }

    fn get_data_for_headers(headers: &[crate::block::BlockHeader]) -> crate::protocol::GetData {
        let (first, rest) = headers.split_first().unwrap();
        crate::protocol::GetData::witness_blocks(
            first.hash(),
            rest.iter().map(crate::block::BlockHeader::hash).collect(),
        )
    }

    #[test]
    fn branch_over_two_batches_reorg_drops_stale_in_flight_blocks_and_requests_the_new_branch() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let first = blocks_on(&genesis, 1, 2, 0);
        let mut ours = vec![first[0].header, first[1].header];
        ours.extend(crate::fixtures::headers_on(&first[1].header, 2_098));
        let (peer, _) = batch_then_tick(asked(&mut chain, start, 7), &ours[..2_000], start);
        let peer = synced(peer, &ours[2_000..]);
        let (peer, get_data, _) = tick_get_data(peer, start);
        assert_eq!(
            get_data,
            get_data_for_headers(&ours[..super::BLOCKS_WINDOW_MAX])
        );

        let branch = crate::fixtures::branch_on(&first[0].header, 2_200);
        let (peer, _) = synced_batch_then_tick(peer, &branch[..1], start);
        let first_batch = [&[first[0].header][..], &branch[..1_999]].concat();
        let (peer, _) = synced_batch_then_tick(peer, &first_batch, start);
        let peer = announced(peer, &branch[1_999..]);

        let peer = accept(peer, &block_message(&first[1]));
        let (peer, get_data, wake) = tick_get_data(peer, start + std::time::Duration::from_mins(2));
        assert_eq!(
            get_data,
            get_data_for_headers(&branch[..super::BLOCKS_WINDOW_MAX - 1])
        );
        assert_eq!(wake, start + super::BLOCK_TIMEOUT);
        let (_, checked) = receive_block(peer, &first[0]);
        assert_eq!(checked.height().get(), 1);
        assert_eq!(checked.hash(), first[0].header.hash());
    }

    #[test]
    fn low_work_branch_reorg_drops_stale_in_flight_blocks_and_requests_the_new_branch() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let first = blocks_on(&genesis, 1, 2, 0);
        let mut ours = vec![first[0].header, first[1].header];
        ours.extend(crate::fixtures::headers_on(&first[1].header, 2_198));
        let (peer, _) = batch_then_tick(asked(&mut chain, start, 7), &ours[..2_000], start);
        let peer = synced(peer, &ours[2_000..]);
        let (peer, get_data, _) = tick_get_data(peer, start);
        assert_eq!(
            get_data,
            get_data_for_headers(&ours[..super::BLOCKS_WINDOW_MAX])
        );

        let branch = crate::fixtures::branch_on(&first[0].header, 2_300);
        let (peer, _) = synced_batch_then_tick(peer, &branch[..1], start);
        let first_batch = [&[first[0].header][..], &branch[..1_999]].concat();
        let (peer, _) = synced_batch_then_tick(peer, &first_batch, start);
        let (peer, _) = synced_batch_then_tick(peer, &branch[..2_000], start);
        let (peer, _) = synced_batch_then_tick(peer, &branch[2_000..], start);
        let (peer, _) = synced_batch_then_tick(peer, &branch[..2_000], start);
        let peer = announced(peer, &branch[2_000..]);

        let peer = accept(peer, &block_message(&first[1]));
        let (peer, get_data, wake) = tick_get_data(peer, start + std::time::Duration::from_mins(2));
        assert_eq!(
            get_data,
            get_data_for_headers(&branch[..super::BLOCKS_WINDOW_MAX - 1])
        );
        assert_eq!(wake, start + super::BLOCK_TIMEOUT);
        let (_, checked) = receive_block(peer, &first[0]);
        assert_eq!(checked.height().get(), 1);
        assert_eq!(checked.hash(), first[0].header.hash());
    }

    #[test]
    fn out_of_order_ready_blocks_count_against_blocks_window_max() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = blocks_on(&genesis, 1, super::BLOCKS_WINDOW_MAX + 2, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        let peer = synced(asked(&mut chain, start, 7), &headers);

        let (peer, get_data, _) = tick_get_data(peer, start);
        assert_eq!(get_data, get_data_for(&blocks[..super::BLOCKS_WINDOW_MAX]));

        let peer = accept(peer, &block_message(&blocks[1]));
        let peer = accept(peer, &block_message(&blocks[3]));
        let (peer, wake) = idle(peer, start);
        assert_eq!(wake, start + super::BLOCK_STALL_WARN);

        let (peer, connected) = receive_blocks(peer, &blocks[0]);
        assert_eq!(
            connected
                .iter()
                .map(|block| block.height().get())
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        let (peer, get_data, _) = tick_get_data(peer, start);
        assert_eq!(get_data, get_data_for(&blocks[super::BLOCKS_WINDOW_MAX..]));
        let (_, connected) = receive_blocks(peer, &blocks[2]);
        assert_eq!(
            connected
                .iter()
                .map(|block| block.height().get())
                .collect::<Vec<_>>(),
            vec![3, 4]
        );
    }

    #[test]
    fn reorg_disconnects_connected_blocks_and_prunes_ready_buffer() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let first = blocks_on(&genesis, 1, 4, 0);
        let first_headers: Vec<_> = first.iter().map(|block| block.header).collect();
        let peer = synced(asked(&mut chain, start, 7), &first_headers);
        let (peer, _, _) = tick_get_data(peer, start);

        let (peer, _) = receive_block(peer, &first[0]);
        let (peer, _) = receive_block(peer, &first[1]);
        let peer = accept(peer, &block_message(&first[3]));

        let branch = blocks_on(&first[0].header, 2, 4, 1);
        let branch_headers: Vec<_> = branch.iter().map(|block| block.header).collect();
        let (peer, _) = synced_batch_then_tick(peer, &branch_headers, start);
        let peer = announced(peer, &branch_headers);
        let (peer, get_data, _) = tick_get_data(peer, start + std::time::Duration::from_mins(1));
        assert_eq!(get_data, get_data_for(&branch));
        let mut peer = peer;
        for (offset, block) in branch.iter().enumerate() {
            let (next, connected) = receive_block(peer, block);
            assert_eq!(connected.height().get(), offset + 2);
            assert_eq!(connected.hash(), block.header.hash());
            peer = next;
        }
        drop(peer);
        assert_eq!(chain.connected_height(), 5);

        let mut chain = regtest();
        let first = blocks_on(&genesis, 1, 3, 0);
        let first_headers: Vec<_> = first.iter().map(|block| block.header).collect();
        let peer = synced(asked(&mut chain, start, 7), &first_headers);
        let (peer, _, _) = tick_get_data(peer, start);
        let peer = accept(peer, &block_message(&first[1]));
        let peer = accept(peer, &block_message(&first[2]));

        let branch = blocks_on(&first[1].header, 3, 2, 2);
        let branch_headers: Vec<_> = branch.iter().map(|block| block.header).collect();
        let (peer, _) = synced_batch_then_tick(peer, &branch_headers, start);
        let peer = announced(peer, &branch_headers);
        let (peer, get_data, _) = tick_get_data(peer, start + std::time::Duration::from_mins(1));
        assert_eq!(get_data, get_data_for(&branch));
        let (peer, drained) = receive_blocks(peer, &first[0]);
        assert_eq!(
            drained
                .iter()
                .map(|block| (block.height().get(), block.hash()))
                .collect::<Vec<_>>(),
            vec![(1, first[0].header.hash()), (2, first[1].header.hash())]
        );
        let (peer, connected_3) = receive_block(peer, &branch[0]);
        assert_eq!(connected_3.hash(), branch[0].header.hash());
        let (_, connected_4) = receive_block(peer, &branch[1]);
        assert_eq!(connected_4.hash(), branch[1].header.hash());
        assert_eq!(chain.connected_height(), 4);
    }

    #[test]
    fn reconnect_on_same_chain_resumes_block_download_after_connected_height() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = blocks_on(&genesis, 1, 4, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();

        let peer = synced(asked(&mut chain, start, 7), &headers);
        let (peer, _, _) = tick_get_data(peer, start);
        let (peer, _) = receive_block(peer, &blocks[0]);
        let (peer, _) = receive_block(peer, &blocks[1]);
        drop(peer);
        assert_eq!(chain.connected_height(), 2);

        let peer = synced(asked(&mut chain, start, 8), &[]);
        let (peer, get_data, _) = tick_get_data(peer, start);
        assert_eq!(get_data, get_data_for(&blocks[2..]));
        let (peer, connected_3) = receive_block(peer, &blocks[2]);
        assert_eq!(connected_3.height().get(), 3);
        let (_, connected_4) = receive_block(peer, &blocks[3]);
        assert_eq!(connected_4.height().get(), 4);
        assert_eq!(chain.connected_height(), 4);
    }

    #[test]
    fn block_connect_error_ends_connection_directly_and_when_draining_ready_buffer() {
        let start = std::time::Instant::now();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let over_subsidy = |prev: crate::block::BlockHeader, height: usize| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0);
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
                    value: 5_000_000_001,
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
        };

        let bad_1 = over_subsidy(genesis, 1);
        let mut chain = regtest();
        let peer = synced(asked(&mut chain, start, 7), &[bad_1.header]);
        let (peer, _, _) = tick_get_data(peer, start);
        let error = peer
            .receive(&block_message(&bad_1), crate::fixtures::CLOCK)
            .unwrap_err();
        assert_eq!(
            error,
            super::PeerError::BlockConnect(crate::utxo::ConnectError::CoinbaseAmount)
        );
        assert_eq!(
            error.to_string(),
            "unconnectable block: the coinbase pays more than the subsidy plus fees"
        );
        assert_eq!(chain.connected_height(), 0);

        let good_1 = blocks_on(&genesis, 1, 1, 0).pop().unwrap();
        let bad_2 = over_subsidy(good_1.header, 2);
        let mut chain = regtest();
        let peer = synced(asked(&mut chain, start, 7), &[good_1.header, bad_2.header]);
        let (peer, _, _) = tick_get_data(peer, start);
        let peer = accept(peer, &block_message(&bad_2));
        assert_eq!(
            peer.receive(&block_message(&good_1), crate::fixtures::CLOCK)
                .err(),
            Some(super::PeerError::BlockConnect(
                crate::utxo::ConnectError::CoinbaseAmount
            ))
        );
        assert_eq!(chain.connected_height(), 0);

        let mut chain = regtest();
        chain
            .extend(
                crate::fixtures::headers_batch(&[good_1.header, bad_2.header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let mut synced_chain = TestSyncedChain::new(&mut chain);
        let _ = synced_chain.tick_request(start).unwrap();
        let decode_checked = |synced_chain: &TestSyncedChain<'_>, block: &crate::block::Block| {
            let mut body = Vec::new();
            crate::serialize::Encode::encode(block, &mut body);
            let mut input = body.as_slice();
            let header = crate::block::BlockHeader::decode(&mut input).unwrap();
            let matched = synced_chain.match_block(header).unwrap();
            matched.decode_body(&mut input).unwrap().check().unwrap()
        };
        let checked_2 = decode_checked(&synced_chain, &bad_2);
        assert!(synced_chain.accept_block(checked_2).unwrap().is_none());
        let checked_1 = decode_checked(&synced_chain, &good_1);
        assert_eq!(
            synced_chain.accept_block(checked_1).err(),
            Some(crate::utxo::ConnectError::CoinbaseAmount)
        );
        assert_eq!(synced_chain.chain().connected_height(), 0);
        assert!(synced_chain.match_block(good_1.header).is_some());
        assert!(synced_chain.match_block(bad_2.header).is_none());
        assert!(synced_chain.tick_waiting(start).unwrap().0.is_some());
    }

    #[test]
    fn pending_postsync_and_synced_commits_distinguish_full_batches_and_apply_reorg() {
        let start = std::time::Instant::now();
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let full_batch = crate::fixtures::headers_on_genesis(crate::protocol::HEADERS_COUNT_MAX);
        let syncing = asked_with(&mut chain, crate::pow::Work::ZERO, start);
        let step = syncing
            .receive_step(&headers_message(&full_batch), crate::fixtures::CLOCK, start)
            .unwrap();
        let TestSyncingStep::Commit(pending, commit) = step else {
            panic!("expected pending commit for full batch");
        };
        let completed = commit.run();
        let syncing = match pending.finish(completed).unwrap() {
            TestSyncingReceived::NoReply(peer) => peer,
            other => panic!("expected NoReply after full batch: {other:?}"),
        };
        let (syncing, _, _) = syncing.tick(start, 1).unwrap();
        let tail_header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: full_batch.last().unwrap().hash(),
            time: full_batch.last().unwrap().time + 1,
            ..*full_batch.last().unwrap()
        });
        let step = syncing
            .receive_step(
                &headers_message(&[tail_header]),
                crate::fixtures::CLOCK,
                start,
            )
            .unwrap();
        let TestSyncingStep::Commit(pending, commit) = step else {
            panic!("expected pending commit for partial batch");
        };
        let completed = commit.run();
        let peer = match pending.finish(completed).unwrap() {
            TestSyncingReceived::Synced(peer, tip) => {
                assert_eq!(tip.height(), crate::protocol::HEADERS_COUNT_MAX + 1);
                *peer
            }
            other => panic!("expected Synced after partial batch: {other:?}"),
        };

        let (peer, _, _) = peer.tick(start, 2).unwrap();
        let fork_parent = full_batch[full_batch.len() - 2];
        let mut fork_headers = Vec::new();
        let mut prev = fork_parent;
        for step_index in 0..3 {
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                time: prev.time + 2 + step_index,
                ..fork_parent
            });
            prev = header;
            fork_headers.push(header);
        }
        let step = peer
            .receive_step(
                &headers_message(&fork_headers),
                crate::fixtures::CLOCK,
                start,
            )
            .unwrap();
        let peer = match step {
            TestSyncedStep::Done(peer, super::SyncedReceived::NoReply) => peer,
            other => panic!("expected announcement not-on-tip to schedule locator ask: {other:?}"),
        };
        let (peer, _, _) = peer.tick(start, 3).unwrap();
        let step = peer
            .receive_step(
                &headers_message(&fork_headers),
                crate::fixtures::CLOCK,
                start,
            )
            .unwrap();
        let TestSyncedStep::Commit(pending, commit) = step else {
            panic!("expected pending reorg commit");
        };
        let completed = commit.run();
        let (peer, received) = pending.finish(completed).unwrap();
        let reorg_tip = match received {
            super::SyncedReceived::Tip(tip) => tip,
            other => panic!("partial reorg batch finishes synced: {other:?}"),
        };
        drop(peer);
        assert_eq!(reorg_tip, chain.tip());
        assert_eq!(chain.tip().height(), crate::protocol::HEADERS_COUNT_MAX + 2);

        let full_reorg_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(full_reorg_storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let base_headers = crate::fixtures::headers_on_genesis(3);
        let peer = synced(asked(&mut chain, start, 4), &base_headers);
        let (peer, _, _) = peer.tick(start, 5).unwrap();
        let mut long_fork = Vec::with_capacity(crate::protocol::HEADERS_COUNT_MAX);
        let mut prev = base_headers[0];
        for _ in 0..crate::protocol::HEADERS_COUNT_MAX {
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                time: prev.time + 2,
                ..base_headers[0]
            });
            prev = header;
            long_fork.push(header);
        }
        let step = peer
            .receive_step(&headers_message(&long_fork), crate::fixtures::CLOCK, start)
            .unwrap();
        let peer = match step {
            TestSyncedStep::Done(peer, super::SyncedReceived::NoReply) => peer,
            other => panic!("expected announcement to trigger locator ask: {other:?}"),
        };
        let (peer, _, _) = peer.tick(start, 6).unwrap();
        let step = peer
            .receive_step(&headers_message(&long_fork), crate::fixtures::CLOCK, start)
            .unwrap();
        let TestSyncedStep::Commit(pending, commit) = step else {
            panic!("expected pending full reorg commit");
        };
        let completed = commit.run();
        let (peer, received) = pending.finish(completed).unwrap();
        assert!(
            matches!(received, super::SyncedReceived::NoReply),
            "{received:?}"
        );
        drop(peer);
        assert_eq!(chain.tip().height(), crate::protocol::HEADERS_COUNT_MAX + 1);
    }

    fn behind_our_tip(
        chain: &mut crate::chain::Chain,
        start: std::time::Instant,
    ) -> (TestSynced<'_>, Vec<crate::block::BlockHeader>) {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let blocks = blocks_on(&genesis, 1, 2, 0);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        {
            let peer = synced(asked(chain, start, 7), &headers);
            let (mut peer, _, _) = tick_get_data(peer, start);
            for block in &blocks {
                (peer, _) = receive_block(peer, block);
            }
        }
        assert_eq!(chain.connected_height(), 2);
        let (peer, _) = first_get_headers(peer(chain), start);
        let peer = synced(peer, &[]);
        let peer = sent_send_headers(peer, start);
        let peer = match peer.receive(&pong(7), crate::fixtures::CLOCK) {
            Ok((peer, super::SyncedReceived::NoReply)) => peer,
            other => panic!("{other:?}"),
        };
        (peer, headers)
    }

    fn asked_below_tip(
        peer: TestSynced<'_>,
        now: std::time::Instant,
    ) -> (
        TestSynced<'_>,
        crate::protocol::GetHeaders,
        std::time::Instant,
    ) {
        match peer.tick(now, 9) {
            Ok((
                peer,
                super::SyncedOutbound {
                    action: super::SyncedAction::GetHeaders(get_headers),
                    ..
                },
                wake,
            )) => (peer, get_headers, wake),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn peer_behind_our_tip_gets_getheaders_below_our_tip_after_chain_sync_timeout_and_then_ends() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let (peer, headers) = behind_our_tip(&mut chain, start);

        let peer = match peer.tick(start + super::CHAIN_SYNC_TIMEOUT - NANOSECOND, 8) {
            Ok((
                peer,
                super::SyncedOutbound {
                    ping: Some(8),
                    action: super::SyncedAction::None,
                    ..
                },
                wake,
            )) => {
                assert_eq!(wake, start + super::CHAIN_SYNC_TIMEOUT);
                peer
            }
            other => panic!("{other:?}"),
        };

        let asked = start + super::CHAIN_SYNC_TIMEOUT;
        let (peer, get_headers, wake) = asked_below_tip(peer, asked);
        assert_eq!(get_headers, get_headers_after(&headers[0]));
        assert_eq!(wake, asked + super::PING_STALL_WARN - NANOSECOND);

        let peer = match peer.receive(&headers_message(&[]), crate::fixtures::CLOCK) {
            Ok((peer, super::SyncedReceived::Tip(tip))) => {
                assert_eq!(tip, tip_after(&headers));
                peer
            }
            other => panic!("{other:?}"),
        };
        let (peer, wake) = idle(peer, asked + super::HEADERS_TIMEOUT - NANOSECOND);
        assert_eq!(wake, asked + super::HEADERS_TIMEOUT);
        assert_eq!(
            peer.tick(asked + super::HEADERS_TIMEOUT, 0).err(),
            Some(super::PeerError::ChainSyncTimeout)
        );
    }

    #[test]
    fn peer_that_sends_our_tip_stops_the_chain_sync_timeout() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let (peer, headers) = behind_our_tip(&mut chain, start);

        let asked = start + super::CHAIN_SYNC_TIMEOUT;
        let (peer, _, _) = asked_below_tip(peer, asked);
        let peer = match peer.receive(&headers_message(&headers[1..]), crate::fixtures::CLOCK) {
            Ok((peer, super::SyncedReceived::Tip(tip))) => {
                assert_eq!(tip, tip_after(&headers));
                peer
            }
            other => panic!("{other:?}"),
        };
        let (_, wake) = idle(peer, asked + super::HEADERS_TIMEOUT);
        assert_eq!(wake, asked + super::PING_TIMEOUT);
    }

    #[test]
    fn peer_behind_our_tip_gets_no_second_getheaders_while_one_is_outstanding() {
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let (peer, headers) = behind_our_tip(&mut chain, start);

        let before = start + super::CHAIN_SYNC_TIMEOUT - std::time::Duration::from_mins(1);
        let peer = accept(peer, &inv_message(&[2]));
        let (peer, get_headers) = match peer.tick(before, 8) {
            Ok((
                peer,
                super::SyncedOutbound {
                    action: super::SyncedAction::GetHeaders(get_headers),
                    ..
                },
                _,
            )) => (peer, get_headers),
            other => panic!("{other:?}"),
        };
        assert_eq!(get_headers, get_headers_on(&headers));
        let peer = accept(peer, &inv_message(&[2]));

        let deadline = start + super::CHAIN_SYNC_TIMEOUT;
        let (peer, wake) = idle(peer, deadline);
        assert_eq!(wake, before + super::HEADERS_TIMEOUT);

        let peer = match peer.receive(&headers_message(&[]), crate::fixtures::CLOCK) {
            Ok((peer, super::SyncedReceived::Tip(_))) => peer,
            other => panic!("{other:?}"),
        };
        let (_, get_headers, wake) = asked_below_tip(peer, deadline + NANOSECOND);
        assert_eq!(get_headers, get_headers_after(&headers[0]));
        assert_eq!(wake, deadline + super::HEADERS_TIMEOUT);
    }

    #[test]
    fn peer_behind_our_tip_that_announces_a_new_tip_stops_the_chain_sync_timeout() {
        let stored = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            )),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        for mut chain in [regtest(), stored] {
            let start = std::time::Instant::now();
            let (peer, headers) = behind_our_tip(&mut chain, start);

            let next = blocks_on(&headers[1], 3, 1, 0);
            let peer = announced(peer, &[next[0].header]);
            let (peer, get_data, _) =
                tick_get_data(peer, start + std::time::Duration::from_mins(1));
            assert_eq!(get_data, get_data_for(&next));
            let (peer, _) = receive_block(peer, &next[0]);

            let deadline = start + super::CHAIN_SYNC_TIMEOUT;
            match peer.tick(deadline, 9) {
                Ok((
                    _,
                    super::SyncedOutbound {
                        ping: Some(9),
                        action: super::SyncedAction::None,
                        ..
                    },
                    wake,
                )) => assert_eq!(wake, deadline + super::PING_STALL_WARN),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn peer_is_behind_only_with_less_work_than_our_tip_above_genesis() {
        let headers = crate::fixtures::headers_on_genesis(2);
        let tip = tip_after(&headers);
        let below = tip_after(&headers[..1]);
        let genesis = tip_after(&[]);
        let now = std::time::Instant::now();
        for (best, tip, behind) in [
            (None, tip, true),
            (
                Some(super::PeerBest {
                    work: below.work(),
                    height: below.height(),
                }),
                tip,
                true,
            ),
            (
                Some(super::PeerBest {
                    work: tip.work(),
                    height: tip.height(),
                }),
                tip,
                false,
            ),
            (None, genesis, false),
        ] {
            let chain_sync = super::ChainSync::enforced(best);
            let (chain_sync, ask, stall) = chain_sync.tick(now, tip, true).unwrap();
            assert!(!ask);
            assert!(stall.is_none());
            assert_eq!(
                chain_sync.wake(now),
                behind.then_some(now + super::CHAIN_SYNC_STALL_WARN),
                "{best:?} {}",
                tip.height()
            );
        }
    }

    #[test]
    fn handshake_error_missing_services_lists_missing_flags_and_bitmask() {
        assert_eq!(
            super::HandshakeError::MissingServices(crate::protocol::ServiceFlags::NONE).to_string(),
            "peer missing required services NODE_NETWORK, NODE_WITNESS (services 0000000000000000)"
        );
        assert_eq!(
            super::HandshakeError::MissingServices(crate::protocol::ServiceFlags::WITNESS)
                .to_string(),
            "peer missing required service NODE_NETWORK (services 0000000000000008)"
        );
        assert_eq!(
            super::HandshakeError::MissingServices(crate::protocol::ServiceFlags::NETWORK)
                .to_string(),
            "peer missing required service NODE_WITNESS (services 0000000000000001)"
        );
        assert_eq!(
            super::HandshakeError::MissingServices(crate::protocol::ServiceFlags::from_bits(
                crate::protocol::ServiceFlags::NETWORK.bits()
                    | crate::protocol::ServiceFlags::P2P_V2.bits()
            ))
            .to_string(),
            "peer missing required service NODE_WITNESS (services 0000000000000801)"
        );
    }

    #[test]
    fn block_ping_and_chain_sync_timers_emit_stall_warnings_before_disconnect() {
        let start = std::time::Instant::now();

        let headers = crate::fixtures::headers_on_genesis(2);
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let syncing = asked(&mut chain, start, 1);
        assert_eq!(syncing.ping_time(), None);
        assert_eq!(syncing.active_stall(start), None);
        assert_eq!(syncing.progress(start).peer_stall_seconds_at(start), 0);
        let (syncing, sync_outbound, sync_wake) =
            syncing.tick(start + super::PING_STALL_WARN, 100).unwrap();
        let (_, sync_stall) = sync_outbound.into_parts();
        assert_eq!(
            sync_stall,
            Some(super::StallWarning::new(
                super::StallKind::Ping,
                super::PING_STALL_WARN,
            ))
        );
        assert_eq!(sync_wake, start + super::HEADERS_TIMEOUT);
        assert_eq!(
            syncing
                .active_stall(start + super::PING_STALL_WARN + std::time::Duration::from_secs(4)),
            Some(super::StallWarning::new(
                super::StallKind::Ping,
                super::PING_STALL_WARN + std::time::Duration::from_secs(4),
            ))
        );
        let sync_progress =
            syncing.progress(start + super::PING_STALL_WARN + std::time::Duration::from_secs(4));
        assert_eq!(
            sync_progress.peer_stall_seconds_at(
                std::time::Instant::now() + std::time::Duration::from_secs(10)
            ),
            74
        );
        let sync_pong_at = start + super::PING_STALL_WARN + std::time::Duration::from_secs(5);
        let TestSyncingReceived::NoReply(syncing) = syncing
            .receive_at(&pong(1), crate::fixtures::CLOCK, sync_pong_at)
            .unwrap()
        else {
            panic!("expected pong no-reply");
        };
        assert_eq!(
            syncing.ping_time(),
            Some(super::PING_STALL_WARN + std::time::Duration::from_secs(5))
        );
        assert_eq!(syncing.active_stall(sync_pong_at), None);
        drop(syncing);

        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let peer = synced(asked(&mut chain, start, 1), &headers);
        let (peer, outbound, wake) = peer.tick(start, 2).unwrap();
        let (_, stalls) = outbound.into_parts();
        assert!(stalls.as_vec().is_empty());
        assert_eq!(peer.in_flight_heights(), vec![1, 2]);
        assert_eq!(wake, start + super::BLOCK_STALL_WARN);
        assert_eq!(peer.progress(start).blocks_in_flight(), 2);
        assert_eq!(peer.progress(start).peer_stall_seconds_at(start), 0);
        assert!(peer.active_stall(start).is_none());
        assert_eq!(peer.ping_time(), None);

        let before_warn = start + super::BLOCK_STALL_WARN - std::time::Duration::from_millis(1);
        let (peer, outbound, wake) = peer.tick(before_warn, 3).unwrap();
        assert!(outbound.into_parts().1.as_vec().is_empty());
        assert_eq!(wake, start + super::BLOCK_STALL_WARN);
        assert!(peer.active_stall(before_warn).is_none());

        let warn_at = start + super::BLOCK_STALL_WARN;
        let (peer, outbound, wake) = peer.tick(warn_at, 4).unwrap();
        let (_, stalls) = outbound.into_parts();
        assert_eq!(
            stalls.as_vec(),
            vec![
                super::StallWarning::new(super::StallKind::Ping, super::PING_STALL_WARN),
                super::StallWarning::new(super::StallKind::Block, super::BLOCK_STALL_WARN),
            ]
        );
        assert_eq!(wake, start + super::BLOCK_TIMEOUT);
        let active = peer.active_stall(warn_at + std::time::Duration::from_secs(5));
        assert!(matches!(
            active,
            Some(stall) if stall.elapsed() == super::BLOCK_STALL_WARN + std::time::Duration::from_secs(5)
        ));
        let stalled_progress = peer.progress(warn_at + std::time::Duration::from_secs(5));
        assert_eq!(
            stalled_progress.peer_stall_seconds_at(std::time::Instant::now()),
            65
        );
        assert_eq!(
            stalled_progress.peer_stall_seconds_at(
                std::time::Instant::now() + std::time::Duration::from_secs(30)
            ),
            95
        );
        let (peer, outbound, _) = peer
            .tick(warn_at + std::time::Duration::from_secs(5), 5)
            .unwrap();
        assert!(outbound.into_parts().1.as_vec().is_empty());

        let pong_at = start + super::BLOCK_STALL_WARN + std::time::Duration::from_millis(42);
        let (peer, received) = peer
            .receive_at(&pong(1), crate::fixtures::CLOCK, pong_at)
            .unwrap();
        assert!(matches!(received, super::SyncedReceived::NoReply));
        let expected_rtt = super::BLOCK_STALL_WARN + std::time::Duration::from_millis(42);
        assert_eq!(peer.ping_time(), Some(expected_rtt));
        assert_eq!(
            peer.active_stall(pong_at),
            Some(super::StallWarning::new(
                super::StallKind::Block,
                expected_rtt,
            ))
        );
        assert_eq!(
            peer.tick(start + super::BLOCK_TIMEOUT, 6).unwrap_err(),
            super::PeerError::BlockTimeout
        );

        let mut ping_chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let peer = pinged(&mut ping_chain, start, 7);
        assert_eq!(peer.ping_time(), None);
        let (peer, outbound, wake) = peer
            .tick(
                start + super::PING_STALL_WARN - std::time::Duration::from_millis(1),
                8,
            )
            .unwrap();
        assert!(outbound.into_parts().1.as_vec().is_empty());
        assert_eq!(wake, start + super::PING_STALL_WARN);
        assert!(peer.active_stall(start + super::PING_STALL_WARN).is_none());
        let (peer, outbound, wake) = peer.tick(start + super::PING_STALL_WARN, 9).unwrap();
        assert_eq!(
            outbound.into_parts().1.as_vec(),
            vec![super::StallWarning::new(
                super::StallKind::Ping,
                super::PING_STALL_WARN,
            )]
        );
        assert_eq!(wake, start + super::PING_TIMEOUT);
        assert_eq!(
            peer.active_stall(start + super::PING_STALL_WARN + std::time::Duration::from_secs(3)),
            Some(super::StallWarning::new(
                super::StallKind::Ping,
                super::PING_STALL_WARN + std::time::Duration::from_secs(3),
            ))
        );
        let pong_after_stall =
            start + super::PING_STALL_WARN + std::time::Duration::from_millis(123);
        let (peer, received) = peer
            .receive_at(&pong(7), crate::fixtures::CLOCK, pong_after_stall)
            .unwrap();
        assert!(matches!(received, super::SyncedReceived::NoReply));
        let expected_ping_rtt = super::PING_STALL_WARN + std::time::Duration::from_millis(123);
        assert_eq!(peer.ping_time(), Some(expected_ping_rtt));
        let (peer, _, _) = peer.tick(start + super::PING_INTERVAL, 10).unwrap();
        assert_eq!(peer.ping_time(), Some(expected_ping_rtt));
        assert_eq!(
            peer.tick(start + super::PING_INTERVAL + super::PING_TIMEOUT, 11)
                .unwrap_err(),
            super::PeerError::PingTimeout
        );

        let mut sync_chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        sync_chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let tip = sync_chain.tip();
        let chain_sync = super::ChainSync::enforced(None);
        assert_eq!(chain_sync.stall_elapsed(start), None);
        let (chain_sync, ask, stall) = chain_sync.tick(start, tip, true).unwrap();
        assert!(!ask);
        assert!(stall.is_none());
        assert_eq!(chain_sync.stall_elapsed(start), None);
        assert_eq!(
            chain_sync.wake(start),
            Some(start + super::CHAIN_SYNC_STALL_WARN)
        );
        let before_chain_warn =
            start + super::CHAIN_SYNC_STALL_WARN - std::time::Duration::from_millis(1);
        let (chain_sync, ask, stall) = chain_sync.tick(before_chain_warn, tip, true).unwrap();
        assert!(!ask);
        assert!(stall.is_none());
        assert_eq!(chain_sync.stall_elapsed(before_chain_warn), None);
        assert_eq!(
            chain_sync.wake(before_chain_warn),
            Some(start + super::CHAIN_SYNC_STALL_WARN)
        );
        let (unwarned_asked, ask, stall) = chain_sync
            .tick(start + super::CHAIN_SYNC_TIMEOUT, tip, true)
            .unwrap();
        assert!(ask);
        assert_eq!(
            stall,
            Some(super::StallWarning::new(
                super::StallKind::ChainSync,
                super::CHAIN_SYNC_TIMEOUT,
            ))
        );
        assert_eq!(
            unwarned_asked.stall_elapsed(start + super::CHAIN_SYNC_TIMEOUT),
            Some(super::CHAIN_SYNC_TIMEOUT)
        );
        let (chain_sync, ask, stall) = chain_sync
            .tick(start + super::CHAIN_SYNC_STALL_WARN, tip, true)
            .unwrap();
        assert!(!ask);
        assert_eq!(
            stall,
            Some(super::StallWarning::new(
                super::StallKind::ChainSync,
                super::CHAIN_SYNC_STALL_WARN,
            ))
        );
        assert_eq!(
            chain_sync.stall_elapsed(start + super::CHAIN_SYNC_STALL_WARN),
            Some(super::CHAIN_SYNC_STALL_WARN)
        );
        assert_eq!(
            chain_sync.wake(start + super::CHAIN_SYNC_STALL_WARN),
            Some(start + super::CHAIN_SYNC_TIMEOUT)
        );
        let before_chain_timeout =
            start + super::CHAIN_SYNC_TIMEOUT - std::time::Duration::from_millis(1);
        let (chain_sync, ask, stall) = chain_sync.tick(before_chain_timeout, tip, true).unwrap();
        assert!(!ask);
        assert!(stall.is_none());
        assert_eq!(
            chain_sync.wake(before_chain_timeout),
            Some(start + super::CHAIN_SYNC_TIMEOUT)
        );
        let (chain_sync, ask, stall) = chain_sync
            .tick(start + super::CHAIN_SYNC_TIMEOUT, tip, true)
            .unwrap();
        assert!(ask);
        assert!(stall.is_none());
        assert_eq!(
            chain_sync.stall_elapsed(start + super::CHAIN_SYNC_TIMEOUT),
            Some(super::CHAIN_SYNC_TIMEOUT)
        );
        assert_eq!(
            chain_sync
                .tick(
                    start + super::CHAIN_SYNC_TIMEOUT + super::HEADERS_TIMEOUT,
                    tip,
                    true,
                )
                .unwrap_err(),
            super::PeerError::ChainSyncTimeout
        );
    }

    #[test]
    fn waiting_state_and_decoupled_reorg_and_synced_helpers_enforce_invariants() {
        let make_msg = |msg_type: crate::protocol::MessageType, payload: &[u8]| {
            message(&crate::transport::encode(
                crate::chainparams::Network::Regtest,
                msg_type,
                payload,
            ))
        };
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let state = super::WaitingState::new(crate::headerssync::Salt::new([1, 2], 0), 0);
        assert_eq!(state.ping_time(), None);
        assert_eq!(state.active_stall(start), None);

        let (state, ping_nonce, _wake, stall) = state.tick(start, 77).unwrap();
        assert_eq!(ping_nonce, Some(77));
        assert!(stall.is_none());
        let stalled_at = start + super::PING_STALL_WARN;
        let (state, _, _, tick_stall) = state.tick(stalled_at, 78).unwrap();
        assert_eq!(tick_stall.unwrap().kind(), super::StallKind::Ping);
        let stall_warn = state.active_stall(stalled_at).unwrap();
        assert_eq!(stall_warn.kind(), super::StallKind::Ping);

        let ping_msg = make_msg(crate::protocol::PING, &88_u64.to_le_bytes());
        let (state, received) = state.receive(&chain, &ping_msg, start).unwrap();
        assert!(matches!(received, super::WaitingReceived::Pong(88)));

        let pong_at = start + std::time::Duration::from_millis(25);
        let (state, received) = state.receive(&chain, &pong(77), pong_at).unwrap();
        assert!(matches!(received, super::WaitingReceived::NoReply));
        assert_eq!(
            state.ping_time(),
            Some(std::time::Duration::from_millis(25))
        );

        let bad_block = make_msg(crate::protocol::BLOCK, &[0u8; 4]);
        let fresh = || super::WaitingState::new(crate::headerssync::Salt::new([1, 2], 0), 0);
        assert!(matches!(
            fresh().receive(&chain, &bad_block, pong_at),
            Err(super::PeerError::Block(_))
        ));
        let bad_inv = inv_payload_message(&[0xff]);
        assert!(matches!(
            fresh().receive(&chain, &bad_inv, pong_at),
            Err(super::PeerError::Inv(_))
        ));
        let late_wtxid = make_msg(crate::protocol::WTXIDRELAY, &[]);
        assert!(matches!(
            fresh().receive(&chain, &late_wtxid, pong_at),
            Err(super::PeerError::LateWtxidRelay)
        ));
        let late_addrv2 = make_msg(crate::protocol::SENDADDRV2, &[]);
        assert!(matches!(
            fresh().receive(&chain, &late_addrv2, pong_at),
            Err(super::PeerError::LateSendAddrV2)
        ));
        let empty_inv = inv_payload_message(&[0]);
        let (state, received) = state.receive(&chain, &empty_inv, pong_at).unwrap();
        assert!(matches!(received, super::WaitingReceived::NoReply));
        let other_msg = make_msg(crate::protocol::GETADDR, &[]);
        let (state, received) = state.receive(&chain, &other_msg, pong_at).unwrap();
        assert!(matches!(received, super::WaitingReceived::NoReply));

        let encode_headers = |headers: &[crate::block::BlockHeader]| {
            use crate::serialize::Encode;
            let mut out = Vec::new();
            crate::serialize::write_compact_size(&mut out, headers.len());
            for header in headers {
                header.encode(&mut out);
                out.push(0);
            }
            out
        };
        let fork_base = crate::chainparams::Network::Regtest.genesis();
        let short_headers = crate::fixtures::headers_on_genesis(2);
        let clock = u64::from(short_headers.last().unwrap().time);
        chain
            .extend(
                crate::protocol::Headers::decode(&mut encode_headers(&short_headers).as_slice())
                    .unwrap(),
                clock,
            )
            .unwrap();
        assert_eq!(chain.tip().height(), 2);

        let mut blocks = super::Blocks::new();
        let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);
        let synced = super::SyncingState::new(
            &chain,
            work_min,
            crate::headerssync::Salt::new([3, 4], 0),
            0,
        );
        let (synced, _, _) = synced.tick(&chain, start, 1).unwrap();
        let empty_headers = headers_payload_message(&[0]);
        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(synced, _)) = synced
            .receive_step(&mut chain, Some(&mut blocks), &empty_headers, clock, start)
            .unwrap()
        else {
            panic!("expected Synced");
        };
        let (synced, _, _) = synced.tick(&chain, Some(&mut blocks), start, 2).unwrap();
        assert_eq!(blocks.in_flight_count(), 2);
        assert_eq!(synced.low_work_download(&chain), None);
        assert_eq!(synced.best_work(), None);

        let mut long_fork = Vec::new();
        let mut prev = fork_base;
        for step in 1..=3_u32 {
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: [u8::try_from(step + 50).unwrap(); 32],
                time: prev.time + 10,
                ..crate::chainparams::Network::Regtest.genesis()
            });
            prev = header;
            long_fork.push(header);
        }
        let fork_clock = u64::from(long_fork.last().unwrap().time);
        let syncing = state.into_syncing(&chain, work_min);
        let (syncing, _, _) = syncing.tick(&chain, start, 3).unwrap();
        let fork_msg = headers_payload_message(&encode_headers(&long_fork));
        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(_, _)) = syncing
            .receive_step(&mut chain, Some(&mut blocks), &fork_msg, fork_clock, start)
            .unwrap()
        else {
            panic!("expected reorg in SyncingState");
        };
        assert_eq!(chain.tip().height(), 3);
        assert_eq!(blocks.in_flight_count(), 0);

        let next_header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: long_fork.last().unwrap().hash(),
            merkle_root: [99u8; 32],
            time: long_fork.last().unwrap().time + 10,
            ..crate::chainparams::Network::Regtest.genesis()
        });
        let ann_msg = headers_payload_message(&encode_headers(&[next_header]));
        let super::SyncedStateStep::Done(synced, super::SyncedReceived::Tip(new_tip)) = synced
            .receive_step(
                &mut chain,
                &mut blocks,
                true,
                &ann_msg,
                u64::from(next_header.time),
                start,
            )
            .unwrap()
        else {
            panic!("expected Tip announcement");
        };
        assert_eq!(synced.best_work(), Some(new_tip.work()));

        let mut low_work_chain_tall =
            crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let tall_headers =
            crate::fixtures::headers_on_genesis(crate::protocol::HEADERS_COUNT_MAX + 500);
        let tall_clock = u64::from(tall_headers.last().unwrap().time);
        for chunk in tall_headers.chunks(crate::protocol::HEADERS_COUNT_MAX) {
            low_work_chain_tall
                .extend(
                    crate::protocol::Headers::decode(&mut encode_headers(chunk).as_slice())
                        .unwrap(),
                    tall_clock,
                )
                .unwrap();
        }
        let mut lw_blocks = super::Blocks::new();
        let lw_min = crate::pow::Work::from_be_bytes([0u8; 32]);
        let lw_syncing2 = super::SyncingState::new(
            &low_work_chain_tall,
            lw_min,
            crate::headerssync::Salt::new([5, 6], 0),
            0,
        );
        let (lw_syncing2, _, _) = lw_syncing2.tick(&low_work_chain_tall, start, 5).unwrap();
        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(lw_synced2, _)) =
            lw_syncing2
                .receive_step(
                    &mut low_work_chain_tall,
                    Some(&mut lw_blocks),
                    &empty_headers,
                    tall_clock,
                    start,
                )
                .unwrap()
        else {
            panic!("expected lw_synced2");
        };
        let mut low_fork = Vec::with_capacity(crate::protocol::HEADERS_COUNT_MAX);
        let mut prev_lw = crate::chainparams::Network::Regtest.genesis();
        for i in 0..crate::protocol::HEADERS_COUNT_MAX {
            let mut mr = [0u8; 32];
            mr[..4].copy_from_slice(&u32::try_from(i + 1).unwrap().to_le_bytes());
            mr[4] = 0xaa;
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev_lw.hash(),
                merkle_root: mr,
                time: prev_lw.time + 1,
                ..crate::chainparams::Network::Regtest.genesis()
            });
            prev_lw = header;
            low_fork.push(header);
        }
        let low_fork_clock = u64::from(low_fork.last().unwrap().time);
        let ann_low = headers_payload_message(&encode_headers(&low_fork));
        let super::SyncedStateStep::Done(lw_synced2, _) = lw_synced2
            .receive_step(
                &mut low_work_chain_tall,
                &mut lw_blocks,
                false,
                &ann_low,
                low_fork_clock.max(tall_clock),
                start,
            )
            .unwrap()
        else {
            panic!("expected ask for low fork");
        };
        let (lw_synced2, _, _) = lw_synced2
            .tick(&low_work_chain_tall, None, start, 6)
            .unwrap();
        let super::SyncedStateStep::Done(lw_synced2, _) = lw_synced2
            .receive_step(
                &mut low_work_chain_tall,
                &mut lw_blocks,
                false,
                &ann_low,
                low_fork_clock.max(tall_clock),
                start,
            )
            .unwrap()
        else {
            panic!("expected low-work presync start");
        };
        assert!(lw_synced2.low_work_download(&low_work_chain_tall).is_some());
    }

    #[test]
    fn synced_state_helpers_enforce_pending_limit_reorg_clamp_and_late_negotiation() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let headers = crate::fixtures::headers_on_genesis(5);
        let clock = u64::from(headers.last().unwrap().time);
        let now = std::time::Instant::now();
        let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);

        let syncing = super::SyncingState::new(
            &chain,
            work_min,
            crate::headerssync::Salt::new([1, 2], 0),
            0,
        );
        let (syncing, _, _) = syncing.tick(&chain, now, 1).unwrap();
        let hdr_msg = headers_message(&headers);
        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(mut synced, _)) =
            syncing
                .receive_step(&mut chain, None, &hdr_msg, clock, now)
                .unwrap()
        else {
            panic!("expected synced");
        };
        assert_eq!(synced.best().map(super::PeerBest::height), Some(5));
        assert!(synced.is_synced());
        assert!(!synced.has_sent_headers());

        synced.on_reorg(3);
        assert_eq!(synced.best().map(super::PeerBest::height), Some(3));

        let (mut synced, _, _) = synced.tick(&chain, None, now, 2).unwrap();
        assert!(synced.has_sent_headers());

        let hashes: Vec<_> = (0..super::PENDING_BLOCK_REPLIES_MAX)
            .map(|index| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
                bitcoin_hashes::sha256d::Hash::from_byte_array(bytes)
            })
            .collect();
        let full_req = crate::protocol::GetData::witness_blocks(hashes[0], hashes[1..].to_vec());
        assert_eq!(synced.record_block_request(&full_req), Ok(()));
        let extra_req = crate::protocol::GetData::witness_blocks(hashes[0], Vec::new());
        assert_eq!(
            synced.record_block_request(&extra_req),
            Err(super::PeerError::TooManyPendingBlockReplies)
        );

        let mut blocks = super::Blocks::new();
        let inv_payload = {
            let mut out = Vec::new();
            out.push(1);
            out.extend_from_slice(&2_u32.to_le_bytes());
            out.extend_from_slice(&[0xaa; 32]);
            out
        };
        let inv_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::INV,
            &inv_payload,
        ));
        let super::SyncedStateStep::Done(synced_due, super::SyncedReceived::NoReply) = synced
            .receive_step_non_block(&mut chain, &mut blocks, &inv_msg, clock, now)
            .unwrap()
        else {
            panic!("expected due state");
        };
        assert!(!synced_due.is_synced());

        let (synced_out, _, _) = synced_due.tick(&chain, None, now, 3).unwrap();
        assert!(!synced_out.is_synced());
        let wtxid = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::WTXIDRELAY,
            &[],
        ));
        assert_eq!(
            synced_out
                .receive_step_non_block(&mut chain, &mut blocks, &wtxid, clock, now)
                .unwrap_err(),
            super::PeerError::LateWtxidRelay
        );

        let syncing2 = super::SyncingState::new(
            &chain,
            work_min,
            crate::headerssync::Salt::new([3, 4], 0),
            0,
        );
        let (syncing2, _, _) = syncing2.tick(&chain, now, 4).unwrap();
        let empty_hdr = headers_message(&[]);
        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(synced2, _)) =
            syncing2
                .receive_step(&mut chain, None, &empty_hdr, clock, now)
                .unwrap()
        else {
            panic!("expected synced");
        };
        let sendaddrv2 = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDADDRV2,
            &[],
        ));
        assert_eq!(
            synced2
                .receive_step_non_block(&mut chain, &mut blocks, &sendaddrv2, clock, now)
                .unwrap_err(),
            super::PeerError::LateSendAddrV2
        );
    }

    #[test]
    fn syncing_state_on_reorg_clamps_peer_best_and_stall_timeout_display_formats_units() {
        assert_eq!(
            super::PeerError::BlockStallTimeout(std::time::Duration::from_secs(2)).to_string(),
            "stalled block download for 2 s"
        );
        assert_eq!(
            super::PeerError::BlockStallTimeout(std::time::Duration::from_millis(3_400))
                .to_string(),
            "stalled block download for 3400 ms"
        );

        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let headers = crate::fixtures::headers_on_genesis(crate::p2p_bounds::HEADERS_COUNT_MAX);
        let clock = u64::from(headers.last().unwrap().time);
        let now = std::time::Instant::now();
        let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);

        let syncing = super::SyncingState::new(
            &chain,
            work_min,
            crate::headerssync::Salt::new([9, 10], 0),
            0,
        );
        let (syncing, _, _) = syncing.tick(&chain, now, 1).unwrap();
        let full_batch = headers_message(&headers);
        let super::SyncingStateStep::Done(super::SyncingStateReceived::NoReply(mut syncing)) =
            syncing
                .receive_step(&mut chain, None, &full_batch, clock, now)
                .unwrap()
        else {
            panic!("expected syncing after full batch");
        };

        syncing.on_reorg(500);
        let (syncing, _, _) = syncing.tick(&chain, now, 2).unwrap();
        let empty = headers_message(&[]);
        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(synced, _)) = syncing
            .receive_step(&mut chain, None, &empty, clock, now)
            .unwrap()
        else {
            panic!("expected synced after empty batch");
        };
        assert_eq!(synced.best().map(super::PeerBest::height), Some(500));
    }

    #[test]
    fn local_chain_free_messages_and_ticks_avoid_chain_access() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let headers = crate::fixtures::headers_on_genesis(3);
        let clock = u64::from(headers.last().unwrap().time);
        let start = std::time::Instant::now();
        let work_min = crate::pow::chain_work_min(crate::chainparams::Network::Regtest);

        let ping = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::PING,
            &42u64.to_le_bytes(),
        ));
        let feefilter = core_message(crate::fixtures::FEEFILTER_FRAME);
        let sendcmpct = core_message(crate::fixtures::SENDCMPCT_FRAME);
        let tx_inv = inv_message(&[1]);
        let block_inv = inv_message(&[2]);
        let wtxid = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::WTXIDRELAY,
            &[],
        ));
        let sendaddrv2 = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDADDRV2,
            &[],
        ));
        let unsolicited_block = block_message(&crate::fixtures::block(
            crate::fixtures::REGTEST_GENESIS_BLOCK,
        ));
        let hdr_msg = headers_message(&headers);

        let waiting = super::WaitingState::new(crate::headerssync::Salt::new([1, 2], 0), 0);
        let super::LocalReceive::Pong(waiting, 42) = waiting.receive_local(&ping, start).unwrap()
        else {
            panic!("waiting should handle ping locally");
        };
        let super::LocalReceive::NoReply(waiting) =
            waiting.receive_local(&feefilter, start).unwrap()
        else {
            panic!("waiting should ignore feefilter locally");
        };
        let super::LocalReceive::NoReply(waiting) = waiting.receive_local(&tx_inv, start).unwrap()
        else {
            panic!("waiting should handle tx inv locally");
        };
        let super::LocalReceive::NoReply(waiting) =
            waiting.receive_local(&unsolicited_block, start).unwrap()
        else {
            panic!("waiting should ignore unsolicited block locally");
        };
        let super::LocalReceive::NeedsChain(_) = waiting.receive_local(&hdr_msg, start).unwrap()
        else {
            panic!("waiting headers should require chain");
        };
        assert_eq!(
            super::WaitingState::new(crate::headerssync::Salt::new([3, 4], 0), 0)
                .receive_local(&wtxid, start)
                .unwrap_err(),
            super::PeerError::LateWtxidRelay
        );
        assert_eq!(
            super::WaitingState::new(crate::headerssync::Salt::new([5, 6], 0), 0)
                .receive_local(&sendaddrv2, start)
                .unwrap_err(),
            super::PeerError::LateSendAddrV2
        );

        let syncing = super::SyncingState::new(
            &chain,
            work_min,
            crate::headerssync::Salt::new([11, 12], 0),
            0,
        );
        let super::SyncingLocalTick::NeedsChain(syncing) = syncing.tick_local(start, 100).unwrap()
        else {
            panic!("initial syncing tick should require locator");
        };
        let (syncing, outbound, _) = syncing.tick(&chain, start, 100).unwrap();
        assert!(outbound.get_headers.is_some());
        assert_eq!(outbound.ping, Some(100));
        let super::LocalReceive::Pong(syncing, 42) = syncing.receive_local(&ping, start).unwrap()
        else {
            panic!("syncing should handle ping locally");
        };
        let super::LocalReceive::NoReply(syncing) =
            syncing.receive_local(&sendcmpct, start).unwrap()
        else {
            panic!("syncing should handle sendcmpct locally");
        };
        assert!(syncing.activity.supports_compact_block_v2());
        assert!(!syncing.activity.wants_compact_block_announce());
        let mut announce_v2_payload = Vec::new();
        crate::serialize::Encode::encode(
            &crate::protocol::SendCmpct {
                announce: true,
                version: crate::protocol::COMPACT_BLOCK_VERSION_2,
            },
            &mut announce_v2_payload,
        );
        let announce_v2 = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDCMPCT,
            &announce_v2_payload,
        ));
        let super::LocalReceive::NoReply(syncing) =
            syncing.receive_local(&announce_v2, start).unwrap()
        else {
            panic!("syncing should handle sendcmpct v2 announce=true locally");
        };
        assert!(syncing.activity.supports_compact_block_v2());
        assert!(syncing.activity.wants_compact_block_announce());

        let mut announce_v1_payload = Vec::new();
        crate::serialize::Encode::encode(
            &crate::protocol::SendCmpct {
                announce: false,
                version: 1,
            },
            &mut announce_v1_payload,
        );
        let announce_v1 = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDCMPCT,
            &announce_v1_payload,
        ));
        let super::LocalReceive::NoReply(syncing) =
            syncing.receive_local(&announce_v1, start).unwrap()
        else {
            panic!("syncing should ignore sendcmpct v1 locally");
        };
        assert!(syncing.activity.supports_compact_block_v2());
        assert!(syncing.activity.wants_compact_block_announce());

        let mut low_bw_v2_payload = Vec::new();
        crate::serialize::Encode::encode(
            &crate::protocol::SendCmpct::LOW_BANDWIDTH_V2,
            &mut low_bw_v2_payload,
        );
        let low_bw_v2 = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDCMPCT,
            &low_bw_v2_payload,
        ));
        let super::LocalReceive::NoReply(syncing) =
            syncing.receive_local(&low_bw_v2, start).unwrap()
        else {
            panic!("syncing should update announce flag on subsequent sendcmpct v2");
        };
        assert!(syncing.activity.supports_compact_block_v2());
        assert!(!syncing.activity.wants_compact_block_announce());

        let mut v1_only = super::PeerActivity::default();
        let mut v1_high_bw = Vec::new();
        crate::serialize::Encode::encode(
            &crate::protocol::SendCmpct {
                announce: true,
                version: 1,
            },
            &mut v1_high_bw,
        );
        v1_only.receive_sendcmpct(&v1_high_bw);
        assert!(!v1_only.supports_compact_block_v2());
        assert!(!v1_only.wants_compact_block_announce());
        let super::LocalReceive::NoReply(syncing) =
            syncing.receive_local(&unsolicited_block, start).unwrap()
        else {
            panic!("syncing should ignore unsolicited block locally");
        };
        let before_timeout = start + std::time::Duration::from_secs(1);
        let super::SyncingLocalTick::Done(syncing, outbound, _) =
            syncing.tick_local(before_timeout, 101).unwrap()
        else {
            panic!("syncing pre-timeout tick should run locally");
        };
        assert_eq!(outbound.ping, None);
        assert!(outbound.get_headers.is_none());
        let pong_100 = pong_message(&100u64.to_le_bytes());
        let super::LocalReceive::NoReply(syncing) =
            syncing.receive_local(&pong_100, before_timeout).unwrap()
        else {
            panic!("syncing should handle matching pong locally");
        };
        let pong_bad = pong_message(&101u64.to_le_bytes());
        let syncing_bad_pong = super::SyncingState::new(
            &chain,
            work_min,
            crate::headerssync::Salt::new([15, 16], 0),
            0,
        );
        assert_eq!(
            syncing_bad_pong
                .receive_local(&pong_bad, before_timeout)
                .unwrap_err(),
            super::PeerError::UnsolicitedPong
        );
        let super::LocalReceive::NeedsChain(syncing) =
            syncing.receive_local(&hdr_msg, start).unwrap()
        else {
            panic!("syncing headers should require chain");
        };
        let syncing_timeout = super::SyncingState::new(
            &chain,
            work_min,
            crate::headerssync::Salt::new([13, 14], 0),
            0,
        );
        let (syncing_timeout, _, _) = syncing_timeout.tick(&chain, start, 102).unwrap();
        assert_eq!(
            syncing_timeout
                .tick_local(start + super::HEADERS_TIMEOUT, 103)
                .unwrap_err(),
            super::PeerError::HeadersTimeout
        );

        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(synced, _)) = syncing
            .receive_step(&mut chain, None, &hdr_msg, clock, start)
            .unwrap()
        else {
            panic!("expected synced");
        };
        let tip = chain.tip();
        let ping_due = before_timeout + super::PING_INTERVAL;
        let super::SyncedLocalTick::Done(synced, outbound, _) =
            synced.tick_local(tip, before_timeout, 200).unwrap()
        else {
            panic!("synced sendheaders tick should run locally");
        };
        assert!(matches!(
            outbound.action,
            super::SyncedAction::SendHeaders(_)
        ));
        let super::LocalReceive::Pong(synced, 42) = synced
            .receive_local_non_block(&ping, before_timeout)
            .unwrap()
        else {
            panic!("synced should handle ping locally");
        };
        let super::LocalReceive::NoReply(synced) = synced
            .receive_local_non_block(&feefilter, before_timeout)
            .unwrap()
        else {
            panic!("synced should ignore feefilter locally");
        };
        let super::LocalReceive::NoReply(synced) = synced
            .receive_local_non_block(&tx_inv, before_timeout)
            .unwrap()
        else {
            panic!("synced should handle tx-only inv locally");
        };
        let super::SyncedLocalTick::Done(synced, outbound, _) =
            synced.tick_local(tip, ping_due, 201).unwrap()
        else {
            panic!("synced ping tick should run locally");
        };
        assert_eq!(outbound.ping, Some(201));
        let pong_ok = pong_message(&201u64.to_le_bytes());
        let super::LocalReceive::NoReply(synced) =
            synced.receive_local_non_block(&pong_ok, ping_due).unwrap()
        else {
            panic!("synced should handle pong locally");
        };
        let super::LocalReceive::NeedsChain(synced) = synced
            .receive_local_non_block(&block_inv, ping_due)
            .unwrap()
        else {
            panic!("synced block inv should require chain");
        };
        let mut blocks = super::Blocks::new();
        let super::SyncedStateStep::Done(synced, super::SyncedReceived::NoReply) = synced
            .receive_step_non_block(&mut chain, &mut blocks, &block_inv, clock, ping_due)
            .unwrap()
        else {
            panic!("block inv should schedule locator");
        };
        let super::SyncedLocalTick::NeedsChain(_) = synced.tick_local(tip, ping_due, 202).unwrap()
        else {
            panic!("synced locator-due tick should require chain");
        };
    }

    #[test]
    fn synced_tick_local_chain_sync_ask_preserves_ping_state() {
        let headers = crate::fixtures::headers_on_genesis(4);
        let mut chain = regtest_with(&headers[..3]);
        let start = std::time::Instant::now();
        let (syncing, _) = ask_for_headers(syncing_on(&chain), &chain, start);
        let synced = sync_with(syncing, &mut chain, &headers[..3], start);
        chain
            .extend(
                crate::fixtures::headers_batch(&headers[3..]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let tip = chain.tip();

        let super::SyncedLocalTick::Done(synced, outbound, _) =
            synced.tick_local(tip, start, 10).unwrap()
        else {
            panic!("initial behind tick should run locally");
        };
        assert_eq!(outbound.ping, None);

        let ask_at = start + super::CHAIN_SYNC_TIMEOUT;
        let super::SyncedLocalTick::NeedsChain(synced) =
            synced.tick_local(tip, ask_at, 11).unwrap()
        else {
            panic!("chain sync ask should require chain");
        };
        let (_, outbound, _) = synced.tick(&chain, None, ask_at, 12).unwrap();
        assert_eq!(outbound.ping, Some(12));
        assert!(matches!(
            outbound.action,
            super::SyncedAction::GetHeaders(_)
        ));
    }

    #[test]
    fn synced_tick_ping_timeout_precedes_chain_sync_timeout() {
        let headers = crate::fixtures::headers_on_genesis(4);
        let start = std::time::Instant::now();
        let ask_at = start + super::CHAIN_SYNC_TIMEOUT;
        let both_expired = ask_at + super::PING_TIMEOUT;

        let setup_behind_asked = || {
            let mut chain = regtest_with(&headers[..3]);
            let (syncing, _) = ask_for_headers(syncing_on(&chain), &chain, start);
            let synced = sync_with(syncing, &mut chain, &headers[..3], start);
            chain
                .extend(
                    crate::fixtures::headers_batch(&headers[3..]),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let (synced, _, _) = synced.tick(&chain, None, start, 10).unwrap();
            let (synced, outbound, _) = synced.tick(&chain, None, ask_at, 11).unwrap();
            assert_eq!(outbound.ping, Some(11));
            assert!(matches!(
                outbound.action,
                super::SyncedAction::GetHeaders(_)
            ));
            let empty = headers_message(&[]);
            let mut blocks = super::Blocks::new();
            let super::SyncedStateStep::Done(synced, super::SyncedReceived::Tip(_)) = synced
                .receive_step_non_block(
                    &mut chain,
                    &mut blocks,
                    &empty,
                    crate::fixtures::CLOCK,
                    ask_at,
                )
                .unwrap()
            else {
                panic!("empty headers should return peer to synced while chain_sync remains asked");
            };
            (chain, synced)
        };

        let (chain, synced_local) = setup_behind_asked();
        assert_eq!(
            synced_local
                .tick_local(chain.tip(), both_expired, 12)
                .unwrap_err(),
            super::PeerError::PingTimeout
        );

        let (chain, synced_chain) = setup_behind_asked();
        assert_eq!(
            synced_chain
                .tick(&chain, None, both_expired, 12)
                .unwrap_err(),
            super::PeerError::PingTimeout
        );

        let (chain, synced_ponged_local) = setup_behind_asked();
        let super::LocalReceive::NoReply(synced_ponged_local) = synced_ponged_local
            .receive_local_non_block(&pong(11), ask_at)
            .unwrap()
        else {
            panic!("matching pong should clear ping locally");
        };
        assert_eq!(
            synced_ponged_local
                .tick_local(chain.tip(), both_expired, 12)
                .unwrap_err(),
            super::PeerError::ChainSyncTimeout
        );

        let (chain, synced_ponged_chain) = setup_behind_asked();
        let super::LocalReceive::NoReply(synced_ponged_chain) = synced_ponged_chain
            .receive_local_non_block(&pong(11), ask_at)
            .unwrap()
        else {
            panic!("matching pong should clear ping locally");
        };
        assert_eq!(
            synced_ponged_chain
                .tick(&chain, None, both_expired, 12)
                .unwrap_err(),
            super::PeerError::ChainSyncTimeout
        );
    }

    fn regtest_with(headers: &[crate::block::BlockHeader]) -> crate::chain::Chain {
        let mut chain = regtest();
        chain
            .extend(
                crate::fixtures::headers_batch(headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        assert_eq!(chain.tip().height(), headers.len());
        chain
    }

    fn syncing_on(chain: &crate::chain::Chain) -> super::SyncingState {
        super::SyncingState::new(chain, chain.tip().work(), SALT, 0)
    }

    fn ask_for_headers(
        syncing: super::SyncingState,
        chain: &crate::chain::Chain,
        now: std::time::Instant,
    ) -> (super::SyncingState, crate::protocol::GetHeaders) {
        let (syncing, outbound, _) = syncing.tick(chain, now, 1).unwrap();
        let get_headers = outbound.get_headers.unwrap();
        let Some(nonce) = outbound.ping else {
            return (syncing, get_headers);
        };
        let super::LocalReceive::NoReply(syncing) =
            syncing.receive_local(&pong(nonce), now).unwrap()
        else {
            panic!("expected pong handled locally");
        };
        (syncing, get_headers)
    }

    fn sync_with(
        syncing: super::SyncingState,
        chain: &mut crate::chain::Chain,
        headers: &[crate::block::BlockHeader],
        now: std::time::Instant,
    ) -> super::SyncedState {
        let step = syncing
            .receive_step(
                chain,
                None,
                &headers_message(headers),
                crate::fixtures::CLOCK,
                now,
            )
            .unwrap();
        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(synced, tip)) = step
        else {
            panic!("expected synced without a commit: {step:?}");
        };
        assert_eq!(tip, chain.tip());
        *synced
    }

    fn tick_and_pong(
        synced: super::SyncedState,
        chain: &crate::chain::Chain,
        now: std::time::Instant,
    ) -> Result<
        (
            super::SyncedState,
            super::SyncedOutbound,
            std::time::Instant,
        ),
        super::PeerError,
    > {
        let (synced, outbound, wake) = synced.tick(chain, None, now, 1)?;
        let Some(nonce) = outbound.ping else {
            return Ok((synced, outbound, wake));
        };
        let super::LocalReceive::NoReply(synced) =
            synced.receive_local_non_block(&pong(nonce), now)?
        else {
            panic!("expected pong handled locally");
        };
        Ok((synced, outbound, wake))
    }

    fn has_chain_sync_stall(outbound: &super::SyncedOutbound) -> bool {
        outbound
            .stalls
            .iter()
            .any(|stall| stall.kind() == super::StallKind::ChainSync)
    }

    #[test]
    fn tip_peer_proves_tip_in_one_round_trip_without_chain_sync_stalls() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = regtest_with(&headers);
        let tip = chain.tip();
        let start = std::time::Instant::now();
        let (syncing, get_headers) = ask_for_headers(syncing_on(&chain), &chain, start);
        assert_eq!(get_headers, get_headers_on(&headers[..2]));
        let mut synced = sync_with(syncing, &mut chain, &headers[2..], start);
        assert_eq!(
            synced.best(),
            Some(super::PeerBest::for_test(tip.work(), tip.height()))
        );

        let end = start + super::CHAIN_SYNC_TIMEOUT + super::HEADERS_TIMEOUT * 2;
        let mut now = start;
        while now < end {
            let (next, outbound, wake) = tick_and_pong(synced, &chain, now).unwrap();
            assert!(!has_chain_sync_stall(&outbound));
            assert!(!matches!(
                outbound.action,
                super::SyncedAction::GetHeaders(_)
            ));
            assert!(wake > now);
            synced = next;
            now = wake;
        }
    }

    #[test]
    fn initial_sync_on_genesis_asks_from_genesis() {
        let chain = regtest();
        let start = std::time::Instant::now();
        let (_, get_headers) = ask_for_headers(syncing_on(&chain), &chain, start);
        assert_eq!(get_headers, get_headers_on(&[]));
    }

    #[test]
    fn initial_sync_asks_below_the_tip_until_the_peer_has_our_tip() {
        let headers = crate::fixtures::headers_on_genesis(2001);
        let mut chain = regtest_with(&headers[..1]);
        let start = std::time::Instant::now();
        let (syncing, get_headers) = ask_for_headers(syncing_on(&chain), &chain, start);
        assert_eq!(get_headers, get_headers_on(&[]));

        let step = syncing
            .receive_step(
                &mut chain,
                None,
                &headers_message(&headers[..2000]),
                crate::fixtures::CLOCK,
                start,
            )
            .unwrap();
        let super::SyncingStateStep::Done(super::SyncingStateReceived::NoReply(syncing)) = step
        else {
            panic!("expected a full batch to continue the sync: {step:?}");
        };
        assert_eq!(chain.tip().height(), 2000);
        let (syncing, get_headers) = ask_for_headers(syncing, &chain, start);
        assert_eq!(get_headers, get_headers_on(&headers[..2000]));

        let empty = sync_with(syncing, &mut chain, &[], start);
        assert_eq!(empty.best().map(super::PeerBest::height), Some(2000));
    }

    #[test]
    fn initial_sync_asks_below_a_tip_that_moved_past_the_best_of_the_peer() {
        let headers = crate::fixtures::headers_on_genesis(2001);
        let mut chain = regtest();
        let start = std::time::Instant::now();
        let (syncing, _) = ask_for_headers(syncing_on(&chain), &chain, start);
        let step = syncing
            .receive_step(
                &mut chain,
                None,
                &headers_message(&headers[..2000]),
                crate::fixtures::CLOCK,
                start,
            )
            .unwrap();
        let super::SyncingStateStep::Done(super::SyncingStateReceived::NoReply(syncing)) = step
        else {
            panic!("expected a full batch to continue the sync: {step:?}");
        };
        chain
            .extend(
                crate::fixtures::headers_batch(&headers[2000..]),
                crate::fixtures::CLOCK,
            )
            .unwrap();

        let (syncing, get_headers) = ask_for_headers(syncing, &chain, start);
        assert_eq!(
            get_headers,
            crate::protocol::GetHeaders::new(super::locator_below_tip(&chain))
        );
        let synced = sync_with(syncing, &mut chain, &headers[2000..], start);
        assert_eq!(synced.best().map(super::PeerBest::height), Some(2001));
        let (_, outbound, _) = tick_and_pong(synced, &chain, start).unwrap();
        assert!(!has_chain_sync_stall(&outbound));
    }

    #[test]
    fn peer_without_our_tip_is_warned_asked_and_dropped() {
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = regtest_with(&headers);
        let start = std::time::Instant::now();
        let (syncing, get_headers) = ask_for_headers(syncing_on(&chain), &chain, start);
        assert_eq!(get_headers, get_headers_on(&headers[..2]));
        let mut synced = sync_with(syncing, &mut chain, &[], start);
        assert_eq!(synced.best(), None);

        let drop_at = start + super::CHAIN_SYNC_TIMEOUT + super::HEADERS_TIMEOUT;
        let mut warned_at = Vec::new();
        let mut asked_at = Vec::new();
        let mut now = start;
        while now < drop_at {
            let (next, outbound, wake) = tick_and_pong(synced, &chain, now).unwrap();
            if has_chain_sync_stall(&outbound) {
                warned_at.push(now.duration_since(start));
            }
            if let super::SyncedAction::GetHeaders(get_headers) = outbound.action {
                assert_eq!(get_headers, get_headers_on(&headers[..2]));
                asked_at.push(now.duration_since(start));
            }
            assert!(wake > now);
            synced = next;
            now = wake;
        }
        assert_eq!(now, drop_at);
        assert_eq!(warned_at, [super::CHAIN_SYNC_STALL_WARN]);
        assert_eq!(asked_at, [super::CHAIN_SYNC_TIMEOUT]);
        assert_eq!(
            tick_and_pong(synced, &chain, now).err(),
            Some(super::PeerError::ChainSyncTimeout)
        );
    }

    #[test]
    fn best_after_resolves_active_ancestors_monotonically_and_handles_reorg_equal_work() {
        let mut chain = regtest();
        let headers = crate::fixtures::headers_on_genesis(3);
        let clock = u64::from(headers.last().unwrap().time);
        chain
            .extend(crate::fixtures::headers_batch(&headers[..2]), clock)
            .unwrap();
        let tip_2 = chain.tip();
        let start = std::time::Instant::now();

        let syncing = super::SyncingState::new(
            &chain,
            tip_2.work(),
            crate::headerssync::Salt::new([9, 10], 0),
            0,
        );
        let (syncing, outbound, _) = syncing.tick(&chain, start, 1).unwrap();
        assert_eq!(
            outbound.get_headers,
            Some(crate::protocol::GetHeaders::new(super::locator_below_tip(
                &chain
            )))
        );

        chain
            .extend(crate::fixtures::headers_batch(&headers[2..]), clock)
            .unwrap();
        let tip_3 = chain.tip();
        assert_eq!(tip_3.height(), 3);

        let reply_h2 = headers_message(&headers[1..2]);
        let super::SyncingStateStep::Done(super::SyncingStateReceived::Synced(synced, _)) = syncing
            .receive_step(&mut chain, None, &reply_h2, clock, start)
            .unwrap()
        else {
            panic!("expected stale tip reply to complete sync");
        };
        assert_eq!(
            synced.best(),
            Some(super::PeerBest::for_test(tip_2.work(), 2))
        );

        let h1_hash = headers[0].hash();
        let h2_hash = headers[1].hash();
        let genesis_hash = crate::chainparams::Network::Regtest.genesis().hash();
        let unknown_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
        assert_eq!(
            chain.header_work_and_height(genesis_hash).map(|(_, h)| h),
            Some(0)
        );
        assert_eq!(chain.header_work_and_height(unknown_hash), None);
        let (work_1, height_1) = chain.header_work_and_height(h1_hash).unwrap();
        assert_eq!(height_1, 1);
        assert!(work_1 < tip_2.work());

        assert_eq!(
            super::best_after(
                Some(super::PeerBest::for_test(tip_2.work(), 2)),
                None,
                &chain
            ),
            Some(super::PeerBest::for_test(tip_2.work(), 2))
        );
        assert_eq!(
            super::best_after(
                Some(super::PeerBest::for_test(tip_2.work(), 2)),
                Some(unknown_hash),
                &chain
            ),
            Some(super::PeerBest::for_test(tip_2.work(), 2))
        );
        assert_eq!(
            super::best_after(
                Some(super::PeerBest::for_test(tip_2.work(), 2)),
                Some(h1_hash),
                &chain
            ),
            Some(super::PeerBest::for_test(tip_2.work(), 2))
        );
        assert_eq!(
            super::best_after(
                Some(super::PeerBest::for_test(tip_2.work(), 1)),
                Some(h2_hash),
                &chain
            ),
            Some(super::PeerBest::for_test(tip_2.work(), 2))
        );
    }

    #[test]
    fn compact_reply_kind_and_unsolicited_cmpctblock_rules() {
        let start = std::time::Instant::now();
        let h1_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let h2_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]);

        let mut send_headers = super::SendHeadersState::Sent {
            pending_replies: Vec::new(),
        };
        send_headers
            .record_request(&crate::protocol::GetData::witness_blocks(
                h1_hash,
                Vec::new(),
            ))
            .unwrap();
        assert!(!send_headers.take_compact_reply(h1_hash));
        assert!(send_headers.take_reply(h1_hash));

        send_headers
            .record_request(&crate::protocol::GetData::compact_block(h2_hash))
            .unwrap();
        assert!(send_headers.take_reply(h2_hash));

        send_headers
            .record_request(&crate::protocol::GetData::compact_block(h2_hash))
            .unwrap();
        assert!(send_headers.take_compact_reply(h2_hash));
        assert!(!send_headers.take_compact_reply(h2_hash));

        let mut waiting = super::WaitingState::new(crate::headerssync::Salt::new([1, 2], 0), 0);
        let cmpct = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::CMPCTBLOCK,
            &[],
        ));
        for _ in 0..crate::p2p_bounds::UNSOLICITED_BLOCKS_MAX {
            let super::LocalReceive::NoReply(next) = waiting.receive_local(&cmpct, start).unwrap()
            else {
                panic!("expected NoReply");
            };
            waiting = next;
        }
        assert_eq!(
            waiting.receive_local(&cmpct, start).unwrap_err(),
            super::PeerError::UnsolicitedBlockFlood
        );
    }

    #[test]
    fn inbound_handshake_accepts_zero_services_and_passive_sync_does_not_timeout() {
        use crate::serialize::Encode;
        let peer_addr = crate::net::RemoteAddr::Socket("127.0.0.1:41000".parse().unwrap());
        let machine = super::HandshakeMachine::begin_inbound(
            peer_addr.clone(),
            1_700_000_000,
            0xaaaa,
            crate::tx_relay::Relay::BlocksOnly,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            5,
        );
        let client_ver = super::our_version(
            peer_addr,
            1_700_000_000,
            0xbbbb,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NONE,
            0,
        );
        let mut ver_payload = Vec::new();
        client_ver.encode(&mut ver_payload);
        let ver_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERSION,
            &ver_payload,
        ));
        let super::HandshakeMachineStep::Reply(machine, outbound) =
            machine.receive(&ver_msg).unwrap()
        else {
            panic!("expected reply");
        };
        assert!(matches!(
            outbound,
            super::HandshakeOutbound::VersionAndFeaturesAndVerack {
                send_packages: false,
                ..
            }
        ));
        let verack_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERACK,
            &[],
        ));
        let super::HandshakeMachineStep::Done { version, .. } =
            machine.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert_eq!(version.services(), crate::protocol::ServiceFlags::NONE);

        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let headers = crate::fixtures::headers_on_genesis(2);
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let tip = chain.tip();
        let start = std::time::Instant::now();
        let state = super::SyncedState::new_inbound(
            crate::pow::Work::ZERO,
            crate::headerssync::Salt::new([1, 2], 0),
        );
        let later = start + super::CHAIN_SYNC_TIMEOUT * 2 + super::HEADERS_TIMEOUT * 2;
        let super::SyncedLocalTick::Done(state, outbound, _) =
            state.tick_local(tip, later, 1).unwrap()
        else {
            panic!("passive inbound state must not request chain headers");
        };
        let (_, stalls) = outbound.into_parts();
        assert!(
            stalls
                .iter()
                .all(|stall| stall.kind() != super::StallKind::ChainSync)
        );
        assert!(state.is_synced());
    }

    #[test]
    fn handshake_negotiates_sendpackages_v1_with_wtxidrelay_and_rejects_late() {
        use crate::serialize::Encode;
        let peer_addr = crate::net::RemoteAddr::Socket("127.0.0.1:41001".parse().unwrap());
        let their_ver = super::our_version(
            peer_addr.clone(),
            1_700_000_000,
            0x2222,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            0,
        );
        let mut ver_payload = Vec::new();
        their_ver.encode(&mut ver_payload);
        let ver_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERSION,
            &ver_payload,
        ));
        let wtxid_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::WTXIDRELAY,
            &[],
        ));
        let mut sp_v1_payload = Vec::new();
        crate::protocol::SendPackages::V1.encode(&mut sp_v1_payload);
        let sp_v1_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDPACKAGES,
            &sp_v1_payload,
        ));
        let mut sp_v0_payload = Vec::new();
        crate::protocol::SendPackages { version: 0 }.encode(&mut sp_v0_payload);
        let sp_v0_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDPACKAGES,
            &sp_v0_payload,
        ));
        let verack_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERACK,
            &[],
        ));

        let (machine, _) = super::HandshakeMachine::begin(
            peer_addr.clone(),
            1_700_000_000,
            0x1111,
            crate::tx_relay::Relay::Transactions,
        );
        let super::HandshakeMachineStep::Reply(machine, outbound) =
            machine.receive(&ver_msg).unwrap()
        else {
            panic!("expected reply");
        };
        assert!(matches!(
            outbound,
            super::HandshakeOutbound::FeaturesAndVerack {
                send_packages: true
            }
        ));
        let super::HandshakeMachineStep::Wait(machine) = machine.receive(&wtxid_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Wait(machine) = machine.receive(&sp_v1_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Done { tx_relay, .. } =
            machine.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert_eq!(tx_relay, crate::tx_relay::PeerProtocol::WtxidPackagesV1);

        let (machine, _) = super::HandshakeMachine::begin(
            peer_addr.clone(),
            1_700_000_000,
            0x1111,
            crate::tx_relay::Relay::Transactions,
        );
        let super::HandshakeMachineStep::Reply(machine, _) = machine.receive(&ver_msg).unwrap()
        else {
            panic!("expected reply");
        };
        let super::HandshakeMachineStep::Wait(machine) = machine.receive(&sp_v1_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Done { tx_relay, .. } =
            machine.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert_eq!(tx_relay, crate::tx_relay::PeerProtocol::Txid);

        let (machine, _) = super::HandshakeMachine::begin(
            peer_addr.clone(),
            1_700_000_000,
            0x1111,
            crate::tx_relay::Relay::Transactions,
        );
        let super::HandshakeMachineStep::Reply(machine, _) = machine.receive(&ver_msg).unwrap()
        else {
            panic!("expected reply");
        };
        let super::HandshakeMachineStep::Wait(machine) = machine.receive(&wtxid_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Wait(machine) = machine.receive(&sp_v0_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Done { tx_relay, .. } =
            machine.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert_eq!(tx_relay, crate::tx_relay::PeerProtocol::Wtxid);

        let (machine, _) = super::HandshakeMachine::begin(
            peer_addr,
            1_700_000_000,
            0x1111,
            crate::tx_relay::Relay::BlocksOnly,
        );
        let super::HandshakeMachineStep::Reply(machine, outbound) =
            machine.receive(&ver_msg).unwrap()
        else {
            panic!("expected reply");
        };
        assert!(matches!(
            outbound,
            super::HandshakeOutbound::FeaturesAndVerack {
                send_packages: false
            }
        ));
        let super::HandshakeMachineStep::Wait(machine) = machine.receive(&wtxid_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Wait(machine) = machine.receive(&sp_v1_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Done { tx_relay, .. } =
            machine.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert_eq!(tx_relay, crate::tx_relay::PeerProtocol::Wtxid);

        let mut chain = regtest();
        let refused = peer(&mut chain)
            .receive(&sp_v1_msg, crate::fixtures::CLOCK)
            .err();
        assert_eq!(refused, Some(super::PeerError::LateSendPackages));
    }

    #[test]
    fn handshake_omits_sendpackages_when_peer_disables_relay_and_allows_absent_relay() {
        use crate::serialize::Encode;
        let peer_addr = crate::net::RemoteAddr::Socket("127.0.0.1:41002".parse().unwrap());
        let no_relay_ver = super::our_version(
            peer_addr.clone(),
            1_700_000_000,
            0x3333,
            crate::tx_relay::Relay::BlocksOnly,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            0,
        );
        assert!(!no_relay_ver.relay());
        let mut no_relay_payload = Vec::new();
        no_relay_ver.encode(&mut no_relay_payload);
        let no_relay_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERSION,
            &no_relay_payload,
        ));

        let mut absent_relay_payload = no_relay_payload.clone();
        let removed_relay_byte = absent_relay_payload.pop();
        assert_eq!(removed_relay_byte, Some(0));
        let absent_relay_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERSION,
            &absent_relay_payload,
        ));

        let wtxid_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::WTXIDRELAY,
            &[],
        ));
        let mut sp_v1_payload = Vec::new();
        crate::protocol::SendPackages::V1.encode(&mut sp_v1_payload);
        let sp_v1_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDPACKAGES,
            &sp_v1_payload,
        ));
        let verack_msg = message(&crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERACK,
            &[],
        ));

        let inbound = super::HandshakeMachine::begin_inbound(
            peer_addr.clone(),
            1_700_000_000,
            0x1111,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NONE,
            0,
        );
        let super::HandshakeMachineStep::Reply(inbound, outbound) =
            inbound.receive(&no_relay_msg).unwrap()
        else {
            panic!("expected reply");
        };
        assert!(matches!(
            outbound,
            super::HandshakeOutbound::VersionAndFeaturesAndVerack {
                send_packages: false,
                ..
            }
        ));
        let super::HandshakeMachineStep::Wait(inbound) = inbound.receive(&wtxid_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Wait(inbound) = inbound.receive(&sp_v1_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Done {
            version, tx_relay, ..
        } = inbound.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert!(!version.relay());
        assert_eq!(tx_relay, crate::tx_relay::PeerProtocol::Wtxid);

        let (outbound_machine, _) = super::HandshakeMachine::begin(
            peer_addr.clone(),
            1_700_000_000,
            0x1111,
            crate::tx_relay::Relay::Transactions,
        );
        let super::HandshakeMachineStep::Reply(outbound_machine, outbound) =
            outbound_machine.receive(&no_relay_msg).unwrap()
        else {
            panic!("expected reply");
        };
        assert!(matches!(
            outbound,
            super::HandshakeOutbound::FeaturesAndVerack {
                send_packages: false
            }
        ));
        let super::HandshakeMachineStep::Wait(outbound_machine) =
            outbound_machine.receive(&wtxid_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Wait(outbound_machine) =
            outbound_machine.receive(&sp_v1_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Done {
            version, tx_relay, ..
        } = outbound_machine.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert!(!version.relay());
        assert_eq!(tx_relay, crate::tx_relay::PeerProtocol::Wtxid);

        let inbound_absent = super::HandshakeMachine::begin_inbound(
            peer_addr.clone(),
            1_700_000_000,
            0x1111,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NONE,
            0,
        );
        let super::HandshakeMachineStep::Reply(inbound_absent, outbound) =
            inbound_absent.receive(&absent_relay_msg).unwrap()
        else {
            panic!("expected reply");
        };
        assert!(matches!(
            outbound,
            super::HandshakeOutbound::VersionAndFeaturesAndVerack {
                send_packages: true,
                ..
            }
        ));
        let super::HandshakeMachineStep::Wait(inbound_absent) =
            inbound_absent.receive(&wtxid_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Wait(inbound_absent) =
            inbound_absent.receive(&sp_v1_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Done {
            version, tx_relay, ..
        } = inbound_absent.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert!(version.relay());
        assert_eq!(tx_relay, crate::tx_relay::PeerProtocol::WtxidPackagesV1);

        let (outbound_absent, _) = super::HandshakeMachine::begin(
            peer_addr,
            1_700_000_000,
            0x1111,
            crate::tx_relay::Relay::Transactions,
        );
        let super::HandshakeMachineStep::Reply(outbound_absent, outbound) =
            outbound_absent.receive(&absent_relay_msg).unwrap()
        else {
            panic!("expected reply");
        };
        assert!(matches!(
            outbound,
            super::HandshakeOutbound::FeaturesAndVerack {
                send_packages: true
            }
        ));
        let super::HandshakeMachineStep::Wait(outbound_absent) =
            outbound_absent.receive(&wtxid_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Wait(outbound_absent) =
            outbound_absent.receive(&sp_v1_msg).unwrap()
        else {
            panic!("expected wait");
        };
        let super::HandshakeMachineStep::Done {
            version, tx_relay, ..
        } = outbound_absent.receive(&verack_msg).unwrap()
        else {
            panic!("expected done");
        };
        assert!(version.relay());
        assert_eq!(tx_relay, crate::tx_relay::PeerProtocol::WtxidPackagesV1);
    }

    #[test]
    fn request_ping_sends_only_when_idle_and_preserves_last_rtt() {
        let now = std::time::Instant::now();
        let (state, first) = super::PingState::Unsent.request_ping(now, 11);
        assert_eq!(first, Some((11, now + super::PING_STALL_WARN)));

        let (still_outstanding, dup) =
            state.request_ping(now + std::time::Duration::from_secs(1), 22);
        assert_eq!(dup, None);

        let warned_at = now + super::PING_STALL_WARN;
        let (warned, _, _, stall) = still_outstanding.tick(warned_at, 33).unwrap();
        assert!(stall.is_some());
        let (still_warned, dup_warned) = warned.request_ping(warned_at, 44);
        assert_eq!(dup_warned, None);

        let pong_msg = pong(11);
        let pong_at = warned_at + std::time::Duration::from_secs(2);
        let answered = still_warned.receive_pong(&pong_msg, pong_at).unwrap();
        let expected_rtt = pong_at.duration_since(now);
        assert_eq!(answered.last_rtt(), Some(expected_rtt));

        let next_at = pong_at + std::time::Duration::from_secs(1);
        let (resent, second) = answered.request_ping(next_at, 55);
        assert_eq!(second, Some((55, next_at + super::PING_STALL_WARN)));
        assert_eq!(resent.last_rtt(), Some(expected_rtt));

        let timestamp = i64::try_from(crate::fixtures::CLOCK).unwrap();
        let mut waiting =
            super::WaitingState::new(crate::headerssync::Salt::new([1, 2], 0), timestamp);
        assert_eq!(
            waiting.request_ping(now, 71),
            Some((71, now + super::PING_STALL_WARN))
        );
        assert_eq!(waiting.request_ping(now, 72), None);

        let chain = regtest();
        let mut syncing =
            super::WaitingState::new(crate::headerssync::Salt::new([3, 4], 0), timestamp)
                .into_syncing(&chain, crate::pow::Work::ZERO);
        assert_eq!(
            syncing.request_ping(now, 81),
            Some((81, now + super::PING_STALL_WARN))
        );
        assert_eq!(syncing.request_ping(now, 82), None);

        let mut synced =
            super::WaitingState::new(crate::headerssync::Salt::new([5, 6], 0), timestamp)
                .into_inbound_synced(crate::pow::Work::ZERO);
        assert_eq!(
            synced.request_ping(now, 91),
            Some((91, now + super::PING_STALL_WARN))
        );
        assert_eq!(synced.request_ping(now, 92), None);
    }

    #[test]
    fn peer_activity_tracks_sendheaders_last_announced_tip_and_high_bandwidth_cmpct() {
        let now = std::time::Instant::now();
        let waiting = super::WaitingState::new(crate::headerssync::Salt::new([7, 8], 0), 0);
        assert!(!waiting.prefers_headers());
        assert!(!waiting.wants_compact_block_announce());
        assert_eq!(waiting.last_announced_tip(), None);

        let sendheaders =
            crate::transport::Message::from_parts(crate::protocol::SENDHEADERS, Vec::new());
        let super::LocalReceive::NoReply(waiting) =
            waiting.receive_local(&sendheaders, now).unwrap()
        else {
            panic!("expected no reply for sendheaders");
        };
        assert!(waiting.prefers_headers());

        let mut hb_payload = Vec::new();
        crate::serialize::Encode::encode(
            &crate::protocol::SendCmpct::HIGH_BANDWIDTH_V2,
            &mut hb_payload,
        );
        let sendcmpct =
            crate::transport::Message::from_parts(crate::protocol::SENDCMPCT, hb_payload);
        let super::LocalReceive::NoReply(mut waiting) =
            waiting.receive_local(&sendcmpct, now).unwrap()
        else {
            panic!("expected no reply for sendcmpct");
        };
        assert!(waiting.wants_compact_block_announce());

        let tip_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        waiting.record_announced_tip(tip_hash);
        assert_eq!(waiting.last_announced_tip(), Some(tip_hash));

        let mut synced = waiting.into_inbound_synced(crate::pow::Work::ZERO);
        assert!(synced.prefers_headers());
        assert!(synced.wants_compact_block_announce());
        assert_eq!(synced.last_announced_tip(), Some(tip_hash));

        let header = crate::chainparams::Network::Regtest.genesis();
        assert_eq!(
            synced.receive_compact_block_header(
                header,
                super::HighBandwidthReceiveMode::Active,
                now,
            ),
            Ok(super::CompactBlockHeaderReceipt::UnsolicitedHighBandwidth)
        );
        assert_eq!(
            synced.receive_compact_block_header(
                header,
                super::HighBandwidthReceiveMode::DemotedGrace,
                now,
            ),
            Ok(super::CompactBlockHeaderReceipt::DemotedHeaderOnly)
        );
        assert_eq!(
            synced.receive_compact_block_header(
                header,
                super::HighBandwidthReceiveMode::Disabled,
                now,
            ),
            Ok(super::CompactBlockHeaderReceipt::Ignored)
        );
        for _ in 2..crate::p2p_bounds::UNSOLICITED_BLOCKS_MAX {
            assert_eq!(
                synced.receive_compact_block_header(
                    header,
                    super::HighBandwidthReceiveMode::Disabled,
                    now,
                ),
                Ok(super::CompactBlockHeaderReceipt::Ignored)
            );
        }
        assert_eq!(
            synced.receive_compact_block_header(
                header,
                super::HighBandwidthReceiveMode::Disabled,
                now,
            ),
            Err(super::PeerError::UnsolicitedBlockFlood)
        );
    }

    #[test]
    fn chain_sync_grace_runs_while_busy_and_probes_only_once_when_idle() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = regtest();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let tip = chain.tip();

        let chain_sync = super::ChainSync::enforced(None);
        let (behind, ask, stall) = chain_sync.tick(start, tip, false).unwrap();
        assert!(!ask);
        assert!(stall.is_none());

        let at_timeout = start + super::CHAIN_SYNC_TIMEOUT;
        let (grace_from_behind, ask, stall) = behind.tick(at_timeout, tip, false).unwrap();
        assert!(!ask);
        assert_eq!(
            stall,
            Some(super::StallWarning::new(
                super::StallKind::ChainSync,
                super::CHAIN_SYNC_TIMEOUT,
            ))
        );
        assert_eq!(
            grace_from_behind.wake(at_timeout),
            Some(at_timeout + super::HEADERS_TIMEOUT)
        );
        assert_eq!(
            grace_from_behind
                .tick(at_timeout + super::HEADERS_TIMEOUT, tip, false)
                .unwrap_err(),
            super::PeerError::ChainSyncTimeout
        );

        let at_warn = start + super::CHAIN_SYNC_STALL_WARN;
        let (warned, ask, stall) = behind.tick(at_warn, tip, false).unwrap();
        assert!(!ask);
        assert!(stall.is_some());
        assert_eq!(warned.wake(at_warn), Some(at_timeout));

        let (grace_from_warned, ask, stall) = warned.tick(at_timeout, tip, false).unwrap();
        assert!(!ask);
        assert!(stall.is_none());
        let probe_at = at_timeout + NANOSECOND;
        let (probed, ask, stall) = grace_from_warned.tick(probe_at, tip, true).unwrap();
        assert!(ask);
        assert!(stall.is_none());
        let (probed, ask, stall) = probed.tick(probe_at + NANOSECOND, tip, true).unwrap();
        assert!(!ask);
        assert!(stall.is_none());
        assert_eq!(
            probed.wake(probe_at + NANOSECOND),
            Some(at_timeout + super::HEADERS_TIMEOUT)
        );
        assert_eq!(
            probed
                .tick(at_timeout + super::HEADERS_TIMEOUT, tip, true)
                .unwrap_err(),
            super::PeerError::ChainSyncTimeout
        );
        assert_eq!(
            grace_from_warned
                .tick(at_timeout + super::HEADERS_TIMEOUT, tip, false)
                .unwrap_err(),
            super::PeerError::ChainSyncTimeout
        );
    }

    #[test]
    fn synced_state_enforces_chain_sync_timeout_while_post_sync_request_is_active() {
        let start = std::time::Instant::now();
        let headers = crate::fixtures::headers_on_genesis(3);
        let mut chain = regtest_with(&headers);
        let (syncing, _) = ask_for_headers(syncing_on(&chain), &chain, start);
        let synced = sync_with(syncing, &mut chain, &[], start);
        let (state, _, _) = tick_and_pong(synced, &chain, start).unwrap();
        let at_warn = start + super::CHAIN_SYNC_STALL_WARN;
        let (mut state, outbound, _) = tick_and_pong(state, &chain, at_warn).unwrap();
        assert!(has_chain_sync_stall(&outbound));

        state.request_headers_resync();
        let at_timeout = start + super::CHAIN_SYNC_TIMEOUT;
        let (state, outbound, _) = tick_and_pong(state, &chain, at_timeout).unwrap();
        assert!(!has_chain_sync_stall(&outbound));
        let super::SyncedAction::GetHeaders(request) = outbound.action else {
            panic!("expected the pending request");
        };
        assert_eq!(request, get_headers_on(&headers));

        let deadline = at_timeout + super::HEADERS_TIMEOUT;
        let before = deadline - NANOSECOND;
        let mut blocks = super::Blocks::new();
        let super::SyncedStateStep::Done(mut state, super::SyncedReceived::Tip(_)) = state
            .receive_step_non_block(
                &mut chain,
                &mut blocks,
                &headers_message(&[]),
                crate::fixtures::CLOCK,
                before,
            )
            .unwrap()
        else {
            panic!("empty headers should end the request");
        };
        state.request_headers_resync();
        let (state, outbound, wake) = tick_and_pong(state, &chain, before).unwrap();
        assert!(matches!(
            outbound.action,
            super::SyncedAction::GetHeaders(_)
        ));
        assert_eq!(wake, deadline);
        assert_eq!(
            state.tick_local(chain.tip(), deadline, 6).unwrap_err(),
            super::PeerError::ChainSyncTimeout
        );
    }

    #[test]
    fn stale_reply_with_discontinuous_known_headers_still_fails_validation() {
        let headers = crate::fixtures::headers_on_genesis(4);
        let mut chain = regtest_with(&headers[..3]);
        let now = std::time::Instant::now();
        let (syncing, _) = ask_for_headers(syncing_on(&chain), &chain, now);
        let synced = sync_with(syncing, &mut chain, &headers[2..3], now);
        assert_eq!(synced.best().unwrap().height(), 3);
        let mut blocks = super::Blocks::new();
        let super::SyncedStateStep::Done(synced, _) = synced
            .receive_step_non_block(
                &mut chain,
                &mut blocks,
                &inv_message(&[2]),
                crate::fixtures::CLOCK,
                now,
            )
            .unwrap()
        else {
            panic!("inventory never commits");
        };
        let (synced, outbound, _) = tick_and_pong(synced, &chain, now).unwrap();
        assert!(matches!(
            outbound.action,
            super::SyncedAction::GetHeaders(_)
        ));
        chain
            .extend(
                crate::fixtures::headers_batch(&headers[3..]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let reply = headers_message(&[headers[0], headers[2]]);
        assert_eq!(
            synced
                .receive_step_non_block(
                    &mut chain,
                    &mut blocks,
                    &reply,
                    crate::fixtures::CLOCK,
                    now
                )
                .unwrap_err(),
            super::PeerError::Extend(crate::chain::ExtendError::NotContinuous)
        );
        assert_eq!(chain.tip().height(), 4);
    }

    #[test]
    fn stale_branch_answers_stop_only_for_redundant_active_chain_headers() {
        let count = crate::protocol::HEADERS_COUNT_MAX;
        let headers = crate::fixtures::headers_on_genesis(count + 5);
        let fork = crate::fixtures::branch_on(&headers[count - 1], 3);
        let mut chain = regtest();
        for batch in crate::protocol::Headers::batches(headers.clone()) {
            chain.extend(batch, crate::fixtures::CLOCK).unwrap();
        }
        let work_min = crate::pow::chain_work_min(chain.network());
        let best_at = |height: usize| {
            let (work, _) = chain
                .header_work_and_height(headers[height - 1].hash())
                .unwrap();
            Some(super::PeerBest::for_test(work, height))
        };
        let known = &headers[..count];
        let mixed = [fork[0], headers[count - 1]];
        let discontinuous = [headers[0], headers[2]];
        for (best, reply, restart) in [
            (best_at(count), known, false),
            (best_at(count + 2), known, false),
            (best_at(count - 1), known, true),
            (None, known, true),
            (best_at(count + 2), &fork, true),
            (best_at(count + 2), &mixed, true),
            (best_at(count + 2), &discontinuous, true),
            (None, &[], false),
        ] {
            let mut store = super::ChainWithOptionalBlocks {
                chain: &mut chain,
                reorg: None,
            };
            let mut context = super::PostSyncContext {
                chain: &mut store,
                work_min,
                salt: &mut Some(SALT),
                branch_tip: &mut None,
            };
            let super::PostSyncAnswer::Ready(super::Answer::Next(Some(download))) = context
                .receive_answer(
                    super::PostSyncDownload::Chain,
                    crate::fixtures::headers_batch(known),
                    crate::fixtures::CLOCK,
                )
                .unwrap()
            else {
                panic!("expected a branch download");
            };
            assert!(matches!(download, super::PostSyncDownload::Branch(_)));
            let answer = context
                .receive_stale_answer(
                    best,
                    download,
                    crate::fixtures::headers_batch(reply),
                    crate::fixtures::CLOCK,
                )
                .unwrap();
            let super::PostSyncAnswer::Ready(super::Answer::Next(next)) = answer else {
                panic!("stale branch must finish or restart");
            };
            assert_eq!(
                next.is_some(),
                restart,
                "best={best:?}, count={}",
                reply.len()
            );
            assert!(matches!(next, None | Some(super::PostSyncDownload::Chain)));
        }
    }
}

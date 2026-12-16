use crate::serialize::Encode;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

const DIAL_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const SYNC_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const BLOCK_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const _: () = assert!(!BLOCK_PROGRESS_INTERVAL.is_zero());

const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(20);

const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const ADDRESSES_COUNT_MAX: usize = 256;

const SEED_ADDRESSES_COUNT_MAX: usize = 32;

const NAME_LENGTH_MAX: usize = 253;

const LABEL_LENGTH_MAX: usize = 63;

pub(crate) const DESTINATION_LENGTH_MAX: usize = NAME_LENGTH_MAX + ".".len() + ":65535".len();

const V2_READ_BUF_LEN: usize = 4096;

const _: () = assert!(V2_READ_BUF_LEN > 0);
const _: () = assert!(crate::transport::GARBAGE_LEN_MAX <= u16::MAX as usize);

pub use crate::addr_relay::ReceivedAddr;
pub use crate::net_processing::HandshakeError as PeerHandshakeError;
pub use crate::net_processing::{StallKind, StallWarning};
pub use crate::transport::Error as TransportError;
pub use crate::transport::Transport;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncPhase {
    Presync,
    Redownload,
    Headers,
}

impl SyncPhase {
    pub fn name(self) -> &'static str {
        match self {
            SyncPhase::Presync => "presync",
            SyncPhase::Redownload => "redownload",
            SyncPhase::Headers => "headers",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncProgress {
    pub phase: SyncPhase,
    pub height: usize,
}

impl SyncProgress {
    pub(crate) fn from_progress(progress: crate::net_processing::Progress) -> SyncProgress {
        match progress.low_work_download() {
            Some(crate::net_processing::LowWorkDownload::Presync(height)) => SyncProgress {
                phase: SyncPhase::Presync,
                height: height.get(),
            },
            Some(crate::net_processing::LowWorkDownload::Redownload(height)) => SyncProgress {
                phase: SyncPhase::Redownload,
                height,
            },
            None => SyncProgress {
                phase: SyncPhase::Headers,
                height: progress.tip().height(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DialAttempt<'a> {
    pub address: std::net::SocketAddr,
    pub attempt: usize,
    pub addresses: usize,
    pub error: &'a ConnectError,
}

#[derive(Default)]
struct DialProgressThrottle {
    last: Option<tokio::time::Instant>,
}

impl DialProgressThrottle {
    fn should_emit(&mut self, now: tokio::time::Instant) -> bool {
        let emit = match self.last {
            None => true,
            Some(last_time) => now.saturating_duration_since(last_time) >= DIAL_PROGRESS_INTERVAL,
        };
        if emit {
            self.last = Some(now);
        }
        emit
    }
}

#[derive(Default)]
pub(crate) struct SyncProgressThrottle {
    last: Option<(SyncPhase, tokio::time::Instant)>,
}

impl SyncProgressThrottle {
    pub(crate) fn should_emit(
        &mut self,
        progress: SyncProgress,
        now: tokio::time::Instant,
    ) -> bool {
        let emit = match self.last {
            None => true,
            Some((last_phase, last_time)) => {
                progress.phase != last_phase
                    || now.saturating_duration_since(last_time) >= SYNC_PROGRESS_INTERVAL
            }
        };
        if emit {
            self.last = Some((progress.phase, now));
        }
        emit
    }
}

#[derive(Default)]
pub struct BlockProgressThrottle {
    last: Option<tokio::time::Instant>,
}

impl BlockProgressThrottle {
    pub fn should_emit(
        &mut self,
        block_height: usize,
        tip_height: usize,
        now: tokio::time::Instant,
    ) -> bool {
        assert!(block_height >= 1);
        assert!(block_height <= tip_height);
        let emit = block_height == tip_height
            || match self.last {
                None => true,
                Some(last_time) => {
                    now.saturating_duration_since(last_time) >= BLOCK_PROGRESS_INTERVAL
                }
            };
        if emit {
            self.last = Some(now);
        }
        emit
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerStats {
    pub last_send: u64,
    pub last_recv: u64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub ping_time: Option<std::time::Duration>,
    pub in_flight: Vec<usize>,
    pub stall: Option<StallWarning>,
}

#[derive(Clone, Copy, Debug, Default)]
struct PeerTraffic {
    last_send: u64,
    last_recv: u64,
    bytes_sent: u64,
    bytes_recv: u64,
}

impl PeerTraffic {
    fn record_send(&mut self, wire_length: usize, now: u64) {
        const { assert!(usize::BITS <= u64::BITS) };
        assert!(wire_length > 0);
        assert!(wire_length <= crate::transport::WIRE_MESSAGE_LEN_MAX);
        self.bytes_sent = self.bytes_sent.saturating_add(wire_length as u64);
        self.last_send = now;
    }

    fn record_recv(&mut self, wire_length: usize, now: u64) {
        const { assert!(usize::BITS <= u64::BITS) };
        assert!(wire_length > 0);
        assert!(wire_length <= crate::transport::WIRE_MESSAGE_LEN_MAX);
        self.bytes_recv = self.bytes_recv.saturating_add(wire_length as u64);
        self.last_recv = now;
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    Destination(Destination),
    Seeds(Seeds),
}

impl Source {
    pub fn destination(&self) -> std::borrow::Cow<'_, Destination> {
        match self {
            Source::Destination(destination) => std::borrow::Cow::Borrowed(destination),
            Source::Seeds(seeds) => std::borrow::Cow::Owned(seeds.choose()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Seeds {
    first: &'static str,
    rest: &'static [&'static str],
    port: std::num::NonZeroU16,
}

impl Seeds {
    pub fn new(network: crate::chainparams::Network) -> Option<Seeds> {
        let (&first, rest) = network.seeds().split_first()?;
        Some(Seeds {
            first,
            rest,
            port: network.default_port(),
        })
    }

    fn choose(&self) -> Destination {
        let random = std::hash::RandomState::new();
        let first = (random.hash_one(self.first), self.first);
        let (_, seed) = self
            .rest
            .iter()
            .map(|&seed| (random.hash_one(seed), seed))
            .fold(first, std::cmp::min);
        Destination::Seed {
            seed: Seed(seed),
            port: self.port,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed(&'static str);

impl Seed {
    fn services_name(&self) -> String {
        let services = crate::protocol::ServiceFlags::NETWORK_WITNESS;
        format!("x{services:x}.{}", self.0)
    }
}

impl std::fmt::Display for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    Address(PeerAddress),
    Anchor(PeerAddress),
    Name {
        name: Name,
        port: std::num::NonZeroU16,
    },
    Seed {
        seed: Seed,
        port: std::num::NonZeroU16,
    },
}

impl Destination {
    pub fn seed(seed: &'static str, port: std::num::NonZeroU16) -> Destination {
        assert!(!seed.is_empty());
        Destination::Seed {
            seed: Seed(seed),
            port,
        }
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Destination::Address(address) | Destination::Anchor(address) => {
                write!(f, "{}", address.0)
            }
            Destination::Name { name, port } => write!(f, "{name}:{port}"),
            Destination::Seed { seed, port } => write!(f, "{seed}:{port}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PeerAddress(std::net::SocketAddr);

impl PeerAddress {
    pub fn new(address: std::net::SocketAddr) -> Option<PeerAddress> {
        if address.port() == 0 || address.ip().to_canonical().is_unspecified() {
            return None;
        }
        Some(PeerAddress(address))
    }

    pub const fn socket_addr(self) -> std::net::SocketAddr {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(String);

impl Name {
    pub fn new(host: &str) -> Option<Name> {
        let labels = host.strip_suffix('.').unwrap_or(host);
        if labels.len() > NAME_LENGTH_MAX {
            return None;
        }
        if !labels.split('.').all(is_label) {
            return None;
        }
        let last = labels.rsplit_once('.').map_or(labels, |(_, last)| last);
        if is_number(last) {
            return None;
        }
        Some(Name(host.to_owned()))
    }
}

impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn is_reserved_v4(ip: std::net::Ipv4Addr) -> bool {
    let [first, second, third, _] = ip.octets();
    let is_this_network = first == 0;
    let is_shared = first == 100 && (64..=127).contains(&second);
    let is_ietf_protocol = first == 192 && second == 0 && third == 0;
    let is_6to4_relay = first == 192 && second == 88 && third == 99;
    let is_benchmarking = first == 198 && (18..=19).contains(&second);
    let is_reserved_future = first >= 240;
    is_this_network
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || is_shared
        || is_ietf_protocol
        || is_6to4_relay
        || is_benchmarking
        || ip.is_documentation()
        || ip.is_multicast()
        || is_reserved_future
}

fn ipv4_from_segments(high: u16, low: u16) -> std::net::Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    std::net::Ipv4Addr::new(a, b, c, d)
}

enum TransitionIpv4 {
    Direct(std::net::Ipv4Addr),
    Teredo {
        server: std::net::Ipv4Addr,
        client: std::net::Ipv4Addr,
    },
}

fn transition_ipv4(ip: std::net::Ipv6Addr) -> Option<TransitionIpv4> {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = ip.segments();
    assert_ne!([s0, s1, s2, s3, s4, s5], [0, 0, 0, 0, 0, 0xffff]);
    if [s0, s1, s2, s3, s4, s5] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return Some(TransitionIpv4::Direct(ipv4_from_segments(s6, s7)));
    }
    if [s0, s1] == [0x2001, 0] {
        return Some(TransitionIpv4::Teredo {
            server: ipv4_from_segments(s2, s3),
            client: ipv4_from_segments(!s6, !s7),
        });
    }
    if s0 == 0x2002 {
        return Some(TransitionIpv4::Direct(ipv4_from_segments(s1, s2)));
    }
    None
}

fn is_reserved_native_v6(ip: std::net::Ipv6Addr) -> bool {
    let [s0, s1, s2, s3, s4, s5, _, _] = ip.segments();
    let is_ipv4_compatible = [s0, s1, s2, s3, s4, s5] == [0; 6];
    let is_ipv4_translated = [s0, s1, s2, s3, s4, s5] == [0, 0, 0, 0, 0xffff, 0];
    let is_nat64_local = [s0, s1, s2] == [0x0064, 0xff9b, 0x0001];
    let is_discard = [s0, s1, s2, s3] == [0x0100, 0, 0, 0];
    let is_dummy = [s0, s1, s2, s3] == [0x0100, 0, 0, 1];
    let is_benchmarking = [s0, s1, s2] == [0x2001, 0x0002, 0];
    let is_documentation = (s0 == 0x2001 && s1 == 0x0db8) || (s0 == 0x3fff && s1 <= 0x0fff);
    let is_orchid = s0 == 0x2001 && (s1 & 0xfff0 == 0x0010 || s1 & 0xfff0 == 0x0020);
    let is_srv6 = s0 == 0x5f00;
    let is_site_local = s0 & 0xffc0 == 0xfec0;
    is_ipv4_compatible
        || is_ipv4_translated
        || is_nat64_local
        || is_discard
        || is_dummy
        || is_benchmarking
        || is_documentation
        || is_orchid
        || is_srv6
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || is_site_local
        || ip.is_multicast()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoutableIp {
    V4(std::net::Ipv4Addr),
    V6(std::net::Ipv6Addr),
}

impl RoutableIp {
    pub(crate) fn from_ip(ip: std::net::IpAddr) -> Option<Self> {
        match ip.to_canonical() {
            std::net::IpAddr::V4(v4) => {
                if is_reserved_v4(v4) {
                    return None;
                }
                Some(Self::V4(v4))
            }
            std::net::IpAddr::V6(v6) => {
                if let Some(embedded) = transition_ipv4(v6) {
                    let v4 = match embedded {
                        TransitionIpv4::Direct(v4) => v4,
                        TransitionIpv4::Teredo { server, client } => {
                            if is_reserved_v4(server) {
                                return None;
                            }
                            client
                        }
                    };
                    if is_reserved_v4(v4) {
                        return None;
                    }
                    return Some(Self::V4(v4));
                }
                if is_reserved_native_v6(v6) {
                    return None;
                }
                Some(Self::V6(v6))
            }
        }
    }

    pub(crate) const fn as_ip_addr(self) -> std::net::IpAddr {
        match self {
            Self::V4(v4) => std::net::IpAddr::V4(v4),
            Self::V6(v6) => std::net::IpAddr::V6(v6),
        }
    }
}

pub(crate) fn is_reserved(ip: std::net::IpAddr) -> bool {
    RoutableIp::from_ip(ip).is_none()
}

fn is_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.len() > LABEL_LENGTH_MAX {
        return false;
    }
    if label.starts_with('-') || label.ends_with('-') {
        return false;
    }
    label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn is_number(label: &str) -> bool {
    let (digits, radix) = match label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        Some(hex) => (hex, 16),
        None => (label, 10),
    };
    digits.chars().all(|digit| digit.is_digit(radix))
}

#[derive(Debug)]
pub enum LookupError {
    Failed(std::io::Error),
    Timeout { host: String },
    Empty,
}

impl std::fmt::Display for LookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LookupError::Failed(error) => write!(f, "lookup: {error}"),
            LookupError::Timeout { host } => write!(
                f,
                "the lookup of {host} took longer than {} s",
                LOOKUP_TIMEOUT.as_secs()
            ),
            LookupError::Empty => write!(f, "the lookup gave no address"),
        }
    }
}

#[derive(Debug)]
pub enum ConnectError {
    Io(std::io::Error),
    Timeout,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Io(error) => write!(f, "{error}"),
            ConnectError::Timeout => write!(f, "took longer than {} s", CONNECT_TIMEOUT.as_secs()),
        }
    }
}

#[derive(Debug)]
pub enum HandshakeError {
    Lookup(LookupError),
    Connect {
        address: std::net::SocketAddr,
        addresses_count: usize,
        error: ConnectError,
    },
    HandshakeTimeout,
    Io(std::io::Error),
    Closed,
    Transport(crate::transport::Error),
    NetProcessing(crate::net_processing::HandshakeError),
    Salt(std::io::Error),
    Entropy(std::io::Error),
    Storage(crate::storage::StorageError),
    ChainClosed,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Lookup(error) => write!(f, "{error}"),
            HandshakeError::Connect {
                address,
                addresses_count: 1,
                error,
            } => write!(f, "connect to {address}: {error}"),
            HandshakeError::Connect {
                address,
                addresses_count,
                error,
            } => write!(
                f,
                "connect to {address}, the last of {addresses_count} addresses: {error}"
            ),
            HandshakeError::HandshakeTimeout => {
                write!(
                    f,
                    "handshake took longer than {} s",
                    HANDSHAKE_TIMEOUT.as_secs()
                )
            }
            HandshakeError::Io(error) => write!(f, "socket: {error}"),
            HandshakeError::Closed => write!(f, "the peer closed the connection"),
            HandshakeError::Transport(error) => write!(f, "frame: {error}"),
            HandshakeError::NetProcessing(error) => write!(f, "peer: {error}"),
            HandshakeError::Salt(error) => write!(f, "salt: {RANDOM_SOURCE}: {error}"),
            HandshakeError::Entropy(error) => write!(f, "entropy: {RANDOM_SOURCE}: {error}"),
            HandshakeError::Storage(error) => write!(f, "storage: {error}"),
            HandshakeError::ChainClosed => write!(f, "chain owner thread is not running"),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<ReceiveError> for HandshakeError {
    fn from(error: ReceiveError) -> HandshakeError {
        match error {
            ReceiveError::Io(error) => HandshakeError::Io(error),
            ReceiveError::Closed => HandshakeError::Closed,
            ReceiveError::Transport(error) => HandshakeError::Transport(error),
        }
    }
}

#[derive(Debug)]
pub enum RunError {
    SendTimeout,
    Io(std::io::Error),
    Closed,
    Evicted,
    Transport(crate::transport::Error),
    NetProcessing(crate::net_processing::PeerError),
    Addr(crate::addr_relay::AddrError),
    Storage(crate::storage::StorageError),
    ChainClosed,
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::SendTimeout => {
                write!(f, "a send took longer than {} s", SEND_TIMEOUT.as_secs())
            }
            RunError::Io(error) => write!(f, "socket: {error}"),
            RunError::Closed => write!(f, "the peer closed the connection"),
            RunError::Evicted => write!(f, "evicted extra outbound peer"),
            RunError::Transport(error) => write!(f, "frame: {error}"),
            RunError::NetProcessing(error) => write!(f, "peer: {error}"),
            RunError::Addr(error) => write!(f, "peer: {error}"),
            RunError::Storage(error) => write!(f, "storage: {error}"),
            RunError::ChainClosed => write!(f, "chain owner thread is not running"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<crate::net_processing::PeerError> for RunError {
    fn from(error: crate::net_processing::PeerError) -> RunError {
        match error {
            crate::net_processing::PeerError::Extend(crate::chain::ExtendError::Storage(error))
            | crate::net_processing::PeerError::BlockConnect(crate::utxo::ConnectError::Storage(
                error,
            )) => RunError::Storage(error),
            other => RunError::NetProcessing(other),
        }
    }
}

impl From<ReceiveError> for RunError {
    fn from(error: ReceiveError) -> RunError {
        match error {
            ReceiveError::Io(error) => RunError::Io(error),
            ReceiveError::Closed => RunError::Closed,
            ReceiveError::Transport(error) => RunError::Transport(error),
        }
    }
}

#[derive(Debug)]
enum ReceiveError {
    Io(std::io::Error),
    Closed,
    Transport(crate::transport::Error),
}

#[derive(Debug)]
pub struct Connection<'a> {
    socket: Socket<'a>,
    peer: crate::net_processing::SyncingPeer<'a>,
    addr_relay: bool,
    peer_addr_format: crate::addr_relay::AddrFormat,
    address: std::net::SocketAddr,
    misbehavior: Misbehavior<'a>,
}

#[derive(Debug)]
enum Misbehavior<'a> {
    Manual,
    Discouraging {
        ip: std::net::IpAddr,
        discouraged: &'a mut crate::misbehavior::Discouraged,
    },
}

impl Misbehavior<'_> {
    fn handshake(&mut self, error: &HandshakeError) {
        if let Misbehavior::Discouraging { ip, discouraged } = self {
            discouraged.punish(*ip, crate::misbehavior::Violation::of_handshake(error));
        }
    }

    fn run(&mut self, error: &RunError) {
        if let Misbehavior::Discouraging { ip, discouraged } = self {
            discouraged.punish(*ip, crate::misbehavior::Violation::of_run(error));
        }
    }
}

#[derive(Debug)]
enum PendingEvents {
    Empty,
    Blocks(std::collections::VecDeque<crate::utxo::ConnectedBlock>),
    Stalls(crate::net_processing::PendingStalls),
}

#[derive(Debug)]
pub struct Synced<'a> {
    socket: Socket<'a>,
    peer: crate::net_processing::SyncedPeer<'a>,
    addresses: crate::addr_relay::PeerAddrRelay,
    tip: crate::chain::Tip,
    pending: PendingEvents,
    misbehavior: Misbehavior<'a>,
}

#[derive(Debug)]
pub struct HandleConnection<'a> {
    socket: Socket<'a>,
    chain: &'a crate::chain::ChainHandle,
    addr_relay: bool,
    peer_addr_format: crate::addr_relay::AddrFormat,
    address: std::net::SocketAddr,
    misbehavior: Misbehavior<'a>,
}

type SyncedInFlight = (
    crate::protocol::MessageType,
    tokio::sync::oneshot::Receiver<
        Result<crate::net_processing::OwnerSyncedReply, crate::net_processing::PeerError>,
    >,
);

#[derive(Debug)]
pub struct HandleSynced<'a> {
    socket: Socket<'a>,
    chain: &'a crate::chain::ChainHandle,
    ping: crate::net_processing::PingState,
    addresses: crate::addr_relay::PeerAddrRelay,
    tip: crate::chain::Tip,
    pending: PendingEvents,
    in_flight: std::collections::VecDeque<SyncedInFlight>,
    in_flight_heights: Vec<usize>,
    chain_stall: Option<crate::net_processing::TrackedStall>,
    stashed: Option<crate::transport::Message>,
    next_chain_wake: Option<std::time::Instant>,
    need_chain_tick: bool,
    misbehavior: Misbehavior<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Tip(crate::chain::Tip),
    Block(crate::utxo::ConnectedBlock),
    Stall(StallWarning),
}

#[derive(Debug)]
struct Socket<'a> {
    stream: tokio::net::TcpStream,
    framing: Framing,
    metrics: &'a crate::metrics::Metrics,
    traffic: PeerTraffic,
}

#[derive(Debug)]
enum Framing {
    V1 {
        network: crate::chainparams::Network,
        frame: PartialFrame,
    },
    V2(Box<crate::transport::V2Transport>),
}

#[derive(Debug)]
enum PartialFrame {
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

pub async fn handshake<'a>(
    destination: &Destination,
    transport: Transport,
    discouraged: Option<&'a mut crate::misbehavior::Discouraged>,
    chain: &'a mut crate::chain::Chain,
    metrics: &'a crate::metrics::Metrics,
) -> Result<(Connection<'a>, crate::protocol::Version), HandshakeError> {
    let Ok(handshake) =
        handshake_with_progress(destination, transport, discouraged, chain, metrics, |_| {
            Ok::<(), std::convert::Infallible>(())
        })
        .await;
    handshake
}

pub async fn handshake_with_progress<'a, E>(
    destination: &Destination,
    transport: Transport,
    discouraged: Option<&'a mut crate::misbehavior::Discouraged>,
    chain: &'a mut crate::chain::Chain,
    metrics: &'a crate::metrics::Metrics,
    on_dial_failure: impl FnMut(DialAttempt<'_>) -> Result<(), E>,
) -> Result<Result<(Connection<'a>, crate::protocol::Version), HandshakeError>, E> {
    let addresses = match addresses(destination, discouraged.as_deref()).await {
        Ok(addresses) => addresses,
        Err(error) => return Ok(Err(HandshakeError::Lookup(error))),
    };
    let (address, stream) = match connect_first(&addresses, on_dial_failure).await? {
        Ok(connected) => connected,
        Err(error) => return Ok(Err(error)),
    };
    let addr_relay = match destination {
        Destination::Anchor(_) => false,
        Destination::Address(_) | Destination::Name { .. } | Destination::Seed { .. } => true,
    };
    let misbehavior = match discouraged {
        Some(discouraged) => Misbehavior::Discouraging {
            ip: address.0.ip(),
            discouraged,
        },
        None => Misbehavior::Manual,
    };
    Ok(handshake_stream(
        address,
        stream,
        transport,
        None,
        addr_relay,
        misbehavior,
        chain,
        metrics,
    )
    .await)
}

pub async fn handshake_with_handle<'a, E>(
    destination: &Destination,
    transport: Transport,
    discouraged: Option<&'a mut crate::misbehavior::Discouraged>,
    chain: &'a crate::chain::ChainHandle,
    metrics: &'a crate::metrics::Metrics,
    on_dial_failure: impl FnMut(DialAttempt<'_>) -> Result<(), E>,
) -> Result<Result<(HandleConnection<'a>, crate::protocol::Version), HandshakeError>, E> {
    let addresses = match addresses(destination, discouraged.as_deref()).await {
        Ok(addresses) => addresses,
        Err(error) => return Ok(Err(HandshakeError::Lookup(error))),
    };
    let (address, stream) = match connect_first(&addresses, on_dial_failure).await? {
        Ok(connected) => connected,
        Err(error) => return Ok(Err(error)),
    };
    let addr_relay = match destination {
        Destination::Anchor(_) => false,
        Destination::Address(_) | Destination::Name { .. } | Destination::Seed { .. } => true,
    };
    let misbehavior = match discouraged {
        Some(discouraged) => Misbehavior::Discouraging {
            ip: address.0.ip(),
            discouraged,
        },
        None => Misbehavior::Manual,
    };
    Ok(handshake_stream_handle(
        address,
        stream,
        transport,
        None,
        addr_relay,
        misbehavior,
        chain,
        metrics,
    )
    .await)
}

pub async fn lookup_seed(
    seed: &'static str,
    port: std::num::NonZeroU16,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Vec<PeerAddress>, LookupError> {
    assert!(!seed.is_empty());
    lookup_seed_addresses(&Seed(seed), port, discouraged)
        .await
        .map(Addresses::into_vec)
}

async fn lookup_seed_addresses(
    seed: &Seed,
    port: std::num::NonZeroU16,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Addresses, LookupError> {
    lookup_seed_with(seed, port, discouraged, |host, port| async move {
        Ok(lookup(&host, port).await?.collect::<Vec<_>>())
    })
    .await
}

async fn lookup_seed_with<F, Fut, I>(
    seed: &Seed,
    port: std::num::NonZeroU16,
    discouraged: Option<&crate::misbehavior::Discouraged>,
    mut resolver: F,
) -> Result<Addresses, LookupError>
where
    F: FnMut(String, std::num::NonZeroU16) -> Fut,
    Fut: Future<Output = Result<I, LookupError>>,
    I: IntoIterator<Item = std::net::SocketAddr>,
{
    let services_name = seed.services_name();
    let services = resolver(services_name, port).await;
    match services.and_then(|answers| seed_order(answers, discouraged)) {
        Ok(addresses) => Ok(addresses),
        Err(error @ LookupError::Timeout { .. }) => Err(error),
        Err(LookupError::Failed(_) | LookupError::Empty) => {
            seed_order(resolver(seed.0.to_owned(), port).await?, discouraged)
        }
    }
}

async fn addresses(
    destination: &Destination,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Addresses, LookupError> {
    match destination {
        Destination::Address(address) | Destination::Anchor(address) => {
            dial_order::<1>(std::iter::once(*address), discouraged)
        }
        Destination::Name { name, port } => name_order(lookup(&name.0, *port).await?, discouraged),
        Destination::Seed { seed, port } => lookup_seed_addresses(seed, *port, discouraged).await,
    }
}

#[derive(Debug)]
struct Addresses {
    before: Vec<PeerAddress>,
    last: PeerAddress,
}

impl Addresses {
    fn into_vec(mut self) -> Vec<PeerAddress> {
        self.before.push(self.last);
        assert!(!self.before.is_empty());
        assert!(self.before.len() <= ADDRESSES_COUNT_MAX);
        self.before
    }
}

async fn lookup(
    host: &str,
    port: std::num::NonZeroU16,
) -> Result<impl Iterator<Item = std::net::SocketAddr>, LookupError> {
    let answers = tokio::net::lookup_host((host, port.get()));
    match tokio::time::timeout(LOOKUP_TIMEOUT, answers).await {
        Ok(Ok(answers)) => Ok(answers),
        Ok(Err(error)) => Err(LookupError::Failed(error)),
        Err(_elapsed) => Err(LookupError::Timeout {
            host: host.to_owned(),
        }),
    }
}

fn name_order(
    answers: impl IntoIterator<Item = std::net::SocketAddr>,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Addresses, LookupError> {
    let answers = answers.into_iter().filter_map(PeerAddress::new);
    dial_order::<ADDRESSES_COUNT_MAX>(answers, discouraged)
}

fn seed_order(
    answers: impl IntoIterator<Item = std::net::SocketAddr>,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Addresses, LookupError> {
    let routable = answers
        .into_iter()
        .filter_map(PeerAddress::new)
        .filter(|address| !is_reserved(address.0.ip()));
    dial_order::<SEED_ADDRESSES_COUNT_MAX>(routable, discouraged)
}

fn dial_order<const COUNT_MAX: usize>(
    answers: impl Iterator<Item = PeerAddress>,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Addresses, LookupError> {
    const { assert!(COUNT_MAX <= ADDRESSES_COUNT_MAX) };
    let mut before: Vec<PeerAddress> = answers
        .filter(|address| discouraged.is_none_or(|set| !set.contains(address.0.ip())))
        .take(COUNT_MAX)
        .collect();
    before.sort_unstable_by_key(|address| address.0);
    before.dedup();
    let random = std::hash::RandomState::new();
    before.sort_by_cached_key(|address| random.hash_one(address));
    let Some(last) = before.pop() else {
        return Err(LookupError::Empty);
    };
    assert!(before.len() < COUNT_MAX, "{} {COUNT_MAX}", before.len());
    Ok(Addresses { before, last })
}

async fn connect_first<E>(
    addresses: &Addresses,
    mut on_failure: impl FnMut(DialAttempt<'_>) -> Result<(), E>,
) -> Result<Result<(PeerAddress, tokio::net::TcpStream), HandshakeError>, E> {
    let Addresses { before, last } = addresses;
    assert!(before.len() < ADDRESSES_COUNT_MAX, "{}", before.len());
    let addresses_count = before.len() + 1;
    let mut throttle = DialProgressThrottle::default();
    for (index, &address) in before.iter().enumerate() {
        match connect(address).await {
            Ok(stream) => return Ok(Ok((address, stream))),
            Err(error) => {
                if throttle.should_emit(tokio::time::Instant::now()) {
                    on_failure(DialAttempt {
                        address: address.0,
                        attempt: index + 1,
                        addresses: addresses_count,
                        error: &error,
                    })?;
                }
            }
        }
    }
    match connect(*last).await {
        Ok(stream) => Ok(Ok((*last, stream))),
        Err(error) => Ok(Err(HandshakeError::Connect {
            address: last.0,
            addresses_count,
            error,
        })),
    }
}

async fn connect(address: PeerAddress) -> Result<tokio::net::TcpStream, ConnectError> {
    let connect = tokio::net::TcpStream::connect(address.0);
    match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(ConnectError::Io(error)),
        Err(_elapsed) => Err(ConnectError::Timeout),
    }
}

enum V2Attempt {
    Ready(tokio::net::TcpStream, Box<crate::transport::V2Transport>),
    FallbackV1,
}

fn is_peer_disconnect(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
    )
}

fn should_fallback_v1_on_io(
    error: &std::io::Error,
    handshake: &crate::transport::V2Handshake,
    sent: usize,
) -> bool {
    is_peer_disconnect(error) && handshake.should_reconnect_v1(sent)
}

async fn v2_handshake_stream(
    mut stream: tokio::net::TcpStream,
    network: crate::chainparams::Network,
) -> Result<V2Attempt, HandshakeError> {
    let (key_pair, garbage) = v2_entropy().map_err(HandshakeError::Entropy)?;
    let (mut handshake, initial) = crate::transport::V2Handshake::start(network, key_pair, garbage);
    let mut sent = 0;
    while sent < initial.len() {
        match stream.write(&initial[sent..]).await {
            Ok(0) => {
                if handshake.should_reconnect_v1(sent) {
                    return Ok(V2Attempt::FallbackV1);
                }
                return Err(HandshakeError::Closed);
            }
            Ok(written) => sent += written,
            Err(error) => {
                if should_fallback_v1_on_io(&error, &handshake, sent) {
                    return Ok(V2Attempt::FallbackV1);
                }
                return Err(HandshakeError::Io(error));
            }
        }
    }
    assert_eq!(sent, initial.len());
    assert!(sent >= crate::transport::MESSAGE_HEADER_SIZE);

    let mut buf = [0u8; V2_READ_BUF_LEN];
    loop {
        let count = match stream.read(&mut buf).await {
            Ok(0) => {
                if handshake.should_reconnect_v1(sent) {
                    return Ok(V2Attempt::FallbackV1);
                }
                return Err(HandshakeError::Closed);
            }
            Ok(count) => count,
            Err(error) => {
                if should_fallback_v1_on_io(&error, &handshake, sent) {
                    return Ok(V2Attempt::FallbackV1);
                }
                return Err(HandshakeError::Io(error));
            }
        };
        let mut slice = &buf[..count];
        while !slice.is_empty() {
            match handshake
                .feed(&mut slice)
                .map_err(HandshakeError::Transport)?
            {
                crate::transport::V2HandshakeStep::NeedMore(next) => {
                    assert!(slice.is_empty());
                    handshake = next;
                }
                crate::transport::V2HandshakeStep::SendReply { reply, next } => {
                    stream.write_all(&reply).await.map_err(HandshakeError::Io)?;
                    handshake = next;
                }
                crate::transport::V2HandshakeStep::Ready(mut transport) => {
                    transport.push_unread(slice);
                    return Ok(V2Attempt::Ready(stream, transport));
                }
            }
        }
    }
}

pub(crate) async fn run_commit(
    commit: crate::chain::StoreCommit,
) -> crate::chain::CompletedStoreCommit {
    tokio::task::spawn_blocking(move || commit.run())
        .await
        .expect("storage commit task panicked")
}

#[expect(
    clippy::too_many_arguments,
    reason = "addr relay and misbehavior are two choices of the dialer for one connection"
)]
async fn handshake_stream<'a>(
    address: PeerAddress,
    stream: tokio::net::TcpStream,
    transport: Transport,
    peer_services: Option<crate::protocol::ServiceFlags>,
    addr_relay: bool,
    mut misbehavior: Misbehavior<'a>,
    chain: &'a mut crate::chain::Chain,
    metrics: &'a crate::metrics::Metrics,
) -> Result<(Connection<'a>, crate::protocol::Version), HandshakeError> {
    let network = chain.network();
    let work_min = crate::pow::chain_work_min(network);
    let salt = tokio::task::spawn_blocking(salt)
        .await
        .expect("salt task panicked")
        .map_err(HandshakeError::Salt)?;
    let (handshake, outbound) = match crate::net_processing::Handshake::begin(
        address.0,
        timestamp(),
        nonce(),
        chain,
        work_min,
        salt,
    )
    .map_err(HandshakeError::Storage)?
    {
        crate::net_processing::HandshakeStart::Ready(handshake, outbound) => (handshake, outbound),
        crate::net_processing::HandshakeStart::Pending(pending, commit) => {
            let completed = run_commit(commit).await;
            pending.finish(completed).map_err(HandshakeError::Storage)?
        }
    };
    metrics.progress(handshake.progress());
    let try_v2 = crate::transport::should_try_v2(transport, peer_services);
    let exchange = handshake_stream_exchange(
        address, stream, try_v2, network, metrics, handshake, outbound,
    );
    let exchanged = match tokio::time::timeout(HANDSHAKE_TIMEOUT, exchange).await {
        Ok(result) => result,
        Err(_elapsed) => Err(HandshakeError::HandshakeTimeout),
    };
    match exchanged {
        Ok((socket, peer, theirs, peer_addr_format)) => Ok((
            Connection {
                socket,
                peer,
                addr_relay,
                peer_addr_format,
                address: address.0,
                misbehavior,
            },
            theirs,
        )),
        Err(error) => {
            misbehavior.handshake(&error);
            Err(error)
        }
    }
}

async fn handshake_stream_exchange<'a>(
    address: PeerAddress,
    stream: tokio::net::TcpStream,
    try_v2: bool,
    network: crate::chainparams::Network,
    metrics: &'a crate::metrics::Metrics,
    mut handshake: crate::net_processing::Handshake<'a>,
    outbound: crate::net_processing::HandshakeOutbound,
) -> Result<
    (
        Socket<'a>,
        crate::net_processing::SyncingPeer<'a>,
        crate::protocol::Version,
        crate::addr_relay::AddrFormat,
    ),
    HandshakeError,
> {
    let mut socket = if try_v2 {
        match v2_handshake_stream(stream, network).await? {
            V2Attempt::Ready(stream, v2) => Socket::v2(stream, v2, metrics),
            V2Attempt::FallbackV1 => {
                let v1_stream =
                    connect(address)
                        .await
                        .map_err(|error| HandshakeError::Connect {
                            address: address.0,
                            addresses_count: 1,
                            error,
                        })?;
                Socket::v1(v1_stream, network, metrics)
            }
        }
    } else {
        Socket::v1(stream, network, metrics)
    };
    socket
        .send_handshake_outbound(&outbound)
        .await
        .map_err(HandshakeError::Io)?;
    loop {
        let message = socket.receive().await?;
        match handshake
            .receive(&message)
            .map_err(HandshakeError::NetProcessing)?
        {
            crate::net_processing::Step::Wait(next) => handshake = next,
            crate::net_processing::Step::Reply(next, outbound) => {
                socket
                    .send_handshake_outbound(&outbound)
                    .await
                    .map_err(HandshakeError::Io)?;
                handshake = next;
            }
            crate::net_processing::Step::Done(peer, theirs, peer_addr_format) => {
                return Ok((socket, *peer, theirs, peer_addr_format));
            }
        }
    }
}

impl<'a> Connection<'a> {
    pub fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    pub fn addr_relay(&self) -> bool {
        self.addr_relay
    }

    pub const fn peer_addr_format(&self) -> crate::addr_relay::AddrFormat {
        self.peer_addr_format
    }

    pub fn session_id(&self) -> Option<[u8; crate::bip324::SESSION_ID_LEN]> {
        self.socket.session_id()
    }

    pub fn stats(&self) -> PeerStats {
        PeerStats {
            last_send: self.socket.traffic.last_send,
            last_recv: self.socket.traffic.last_recv,
            bytes_sent: self.socket.traffic.bytes_sent,
            bytes_recv: self.socket.traffic.bytes_recv,
            ping_time: None,
            in_flight: Vec::new(),
            stall: None,
        }
    }

    pub async fn sync(self) -> Result<(Synced<'a>, crate::chain::Tip), RunError> {
        let Ok(sync) = self
            .sync_with_progress(|_| Ok::<(), std::convert::Infallible>(()))
            .await;
        sync
    }

    pub async fn sync_with_progress<E>(
        self,
        on_progress: impl FnMut(SyncProgress) -> Result<(), E>,
    ) -> Result<Result<(Synced<'a>, crate::chain::Tip), RunError>, E> {
        self.sync_with_handlers(on_progress, |_| Ok(()), |_| {}, |_| {})
            .await
    }

    pub async fn sync_with_handlers<E>(
        self,
        on_progress: impl FnMut(SyncProgress) -> Result<(), E>,
        on_stall: impl FnMut(StallWarning) -> Result<(), E>,
        on_addresses: impl FnMut(&[ReceivedAddr]),
        on_stats: impl FnMut(PeerStats),
    ) -> Result<Result<(Synced<'a>, crate::chain::Tip), RunError>, E> {
        let Connection {
            socket,
            peer,
            addr_relay,
            peer_addr_format: _,
            address: _,
            mut misbehavior,
        } = self;
        match sync_turns(
            socket,
            peer,
            addr_relay,
            on_progress,
            on_stall,
            on_addresses,
            on_stats,
        )
        .await?
        {
            Ok((socket, peer, addresses, tip)) => Ok(Ok((
                Synced {
                    socket,
                    peer,
                    addresses,
                    tip,
                    pending: PendingEvents::Empty,
                    misbehavior,
                },
                tip,
            ))),
            Err(error) => {
                misbehavior.run(&error);
                Ok(Err(error))
            }
        }
    }
}

fn syncing_stats(
    socket: &Socket<'_>,
    peer: &crate::net_processing::SyncingPeer<'_>,
    now: std::time::Instant,
) -> PeerStats {
    PeerStats {
        last_send: socket.traffic.last_send,
        last_recv: socket.traffic.last_recv,
        bytes_sent: socket.traffic.bytes_sent,
        bytes_recv: socket.traffic.bytes_recv,
        ping_time: peer.ping_time(),
        in_flight: Vec::new(),
        stall: peer.active_stall(now),
    }
}

async fn sync_turns<'a, E>(
    mut socket: Socket<'a>,
    mut peer: crate::net_processing::SyncingPeer<'a>,
    addr_relay: bool,
    mut on_progress: impl FnMut(SyncProgress) -> Result<(), E>,
    mut on_stall: impl FnMut(StallWarning) -> Result<(), E>,
    mut on_addresses: impl FnMut(&[ReceivedAddr]),
    mut on_stats: impl FnMut(PeerStats),
) -> Result<
    Result<
        (
            Socket<'a>,
            crate::net_processing::SyncedPeer<'a>,
            crate::addr_relay::PeerAddrRelay,
            crate::chain::Tip,
        ),
        RunError,
    >,
    E,
> {
    let mut addresses = if addr_relay {
        crate::addr_relay::PeerAddrRelay::outbound_full(clock())
    } else {
        crate::addr_relay::PeerAddrRelay::block_relay_only()
    };
    if addresses.should_send_getaddr()
        && let Err(error) =
            run_send(&mut socket, &crate::net_processing::PeerOutbound::GetAddr).await
    {
        return Ok(Err(error));
    }
    let mut throttle = SyncProgressThrottle::default();
    loop {
        let now = tokio::time::Instant::now().into_std();
        let (ticked, tick_outbound, wake) = match peer.tick(now, nonce()).map_err(RunError::from) {
            Ok(ticked) => ticked,
            Err(error) => return Ok(Err(error)),
        };
        let (outbounds, ping_stall) = tick_outbound.into_parts();
        for outbound in outbounds {
            if let Err(error) = run_send(&mut socket, &outbound).await {
                return Ok(Err(error));
            }
        }
        socket.metrics.progress(ticked.progress(now));
        on_stats(syncing_stats(&socket, &ticked, now));
        if let Some(stall) = ping_stall {
            on_stall(stall)?;
        }
        let receive = socket.receive();
        let message =
            match tokio::time::timeout_at(tokio::time::Instant::from_std(wake), receive).await {
                Ok(Ok(message)) => message,
                Ok(Err(error)) => return Ok(Err(RunError::from(error))),
                Err(_elapsed) => {
                    peer = ticked;
                    continue;
                }
            };
        match receive_addresses(&socket, &mut addresses, &message, &mut on_addresses) {
            Ok(true) => {
                on_stats(syncing_stats(
                    &socket,
                    &ticked,
                    tokio::time::Instant::now().into_std(),
                ));
                peer = ticked;
                continue;
            }
            Ok(false) => {}
            Err(error) => return Ok(Err(error)),
        }
        let receive_now = tokio::time::Instant::now().into_std();
        let received = match ticked
            .receive_step(&message, clock(), receive_now)
            .map_err(RunError::from)
        {
            Ok(crate::net_processing::SyncingStep::Done(received)) => received,
            Ok(crate::net_processing::SyncingStep::Commit(pending, commit)) => {
                let completed = run_commit(commit).await;
                match pending.finish(completed).map_err(RunError::from) {
                    Ok(received) => received,
                    Err(error) => return Ok(Err(error)),
                }
            }
            Err(error) => return Ok(Err(error)),
        };
        match received {
            crate::net_processing::SyncingReceived::NoReply(next) => {
                assert_ne!(message.msg_type(), crate::protocol::PING);
                let progress = next.progress(receive_now);
                socket.metrics.progress(progress);
                on_stats(syncing_stats(&socket, &next, receive_now));
                if message.msg_type() == crate::protocol::HEADERS {
                    let sync_progress = SyncProgress::from_progress(progress);
                    if throttle.should_emit(sync_progress, tokio::time::Instant::now()) {
                        on_progress(sync_progress)?;
                    }
                }
                peer = next;
            }
            crate::net_processing::SyncingReceived::Pong(next, nonce) => {
                assert_eq!(message.msg_type(), crate::protocol::PING);
                socket.metrics.progress(next.progress(receive_now));
                let pong = crate::net_processing::PeerOutbound::Pong(nonce);
                if let Err(error) = run_send(&mut socket, &pong).await {
                    return Ok(Err(error));
                }
                on_stats(syncing_stats(&socket, &next, receive_now));
                peer = next;
            }
            crate::net_processing::SyncingReceived::Synced(synced, tip) => {
                assert_eq!(message.msg_type(), crate::protocol::HEADERS);
                let synced_now = tokio::time::Instant::now().into_std();
                socket.metrics.progress(synced.progress(synced_now));
                socket.metrics.synced();
                return Ok(Ok((socket, *synced, addresses, tip)));
            }
        }
    }
}

enum SyncedTurnEvent {
    Tip(crate::chain::Tip),
    Blocks(crate::net_processing::ConnectedBlocks),
    Stalls(StallWarning, crate::net_processing::PendingStalls),
}

impl<'a> Synced<'a> {
    pub fn stats(&self) -> PeerStats {
        synced_stats(
            &self.socket,
            &self.peer,
            tokio::time::Instant::now().into_std(),
        )
    }

    pub async fn next(self) -> Result<(Synced<'a>, Event), RunError> {
        self.next_with_handlers(|_| {}, |_| {}).await
    }

    pub async fn next_with_addresses(
        self,
        on_addresses: impl FnMut(&[ReceivedAddr]),
    ) -> Result<(Synced<'a>, Event), RunError> {
        self.next_with_handlers(on_addresses, |_| {}).await
    }

    pub async fn next_with_handlers(
        self,
        mut on_addresses: impl FnMut(&[ReceivedAddr]),
        mut on_stats: impl FnMut(PeerStats),
    ) -> Result<(Synced<'a>, Event), RunError> {
        let Synced {
            mut socket,
            mut peer,
            mut addresses,
            tip: previous,
            mut pending,
            mut misbehavior,
        } = self;
        match &mut pending {
            PendingEvents::Empty => {}
            PendingEvents::Stalls(stalls) => {
                let stall = stalls.pop_front().expect("non-empty pending stalls");
                if stalls.is_empty() {
                    pending = PendingEvents::Empty;
                }
                return Ok((
                    Synced {
                        socket,
                        peer,
                        addresses,
                        tip: previous,
                        pending,
                        misbehavior,
                    },
                    Event::Stall(stall),
                ));
            }
            PendingEvents::Blocks(blocks) => {
                let block = blocks.pop_front().expect("non-empty pending blocks");
                assert!(blocks.len() < crate::net_processing::BLOCKS_WINDOW_MAX - 1);
                assert!(block.height().get() <= previous.height());
                if blocks.is_empty() {
                    pending = PendingEvents::Empty;
                }
                return Ok((
                    Synced {
                        socket,
                        peer,
                        addresses,
                        tip: previous,
                        pending,
                        misbehavior,
                    },
                    Event::Block(block),
                ));
            }
        }
        loop {
            assert!(matches!(pending, PendingEvents::Empty));
            let turn = match run_synced_turn(
                &mut socket,
                &mut addresses,
                peer,
                &mut on_addresses,
                &mut on_stats,
            )
            .await
            {
                Ok(turn) => turn,
                Err(error) => {
                    misbehavior.run(&error);
                    return Err(error);
                }
            };
            match turn {
                (next, None) => peer = next,
                (next, Some(SyncedTurnEvent::Tip(tip))) if tip == previous => peer = next,
                (peer, Some(SyncedTurnEvent::Tip(tip))) => {
                    assert!(tip.work() >= previous.work());
                    return Ok((
                        Synced {
                            socket,
                            peer,
                            addresses,
                            tip,
                            pending,
                            misbehavior,
                        },
                        Event::Tip(tip),
                    ));
                }
                (peer, Some(SyncedTurnEvent::Blocks(blocks))) => {
                    let (first, rest) = blocks.into_parts();
                    assert!(first.height().get() <= previous.height());
                    assert!(rest.len() < crate::net_processing::BLOCKS_WINDOW_MAX);
                    if let Some(last) = rest.last() {
                        assert!(last.height().get() <= previous.height());
                    }
                    if !rest.is_empty() {
                        pending = PendingEvents::Blocks(rest.into());
                    }
                    return Ok((
                        Synced {
                            socket,
                            peer,
                            addresses,
                            tip: previous,
                            pending,
                            misbehavior,
                        },
                        Event::Block(first),
                    ));
                }
                (peer, Some(SyncedTurnEvent::Stalls(first, rest))) => {
                    if !rest.is_empty() {
                        pending = PendingEvents::Stalls(rest);
                    }
                    return Ok((
                        Synced {
                            socket,
                            peer,
                            addresses,
                            tip: previous,
                            pending,
                            misbehavior,
                        },
                        Event::Stall(first),
                    ));
                }
            }
        }
    }
}

fn synced_stats(
    socket: &Socket<'_>,
    peer: &crate::net_processing::SyncedPeer<'_>,
    now: std::time::Instant,
) -> PeerStats {
    let in_flight = peer.in_flight_heights();
    assert!(in_flight.len() <= crate::net_processing::BLOCKS_WINDOW_MAX);
    PeerStats {
        last_send: socket.traffic.last_send,
        last_recv: socket.traffic.last_recv,
        bytes_sent: socket.traffic.bytes_sent,
        bytes_recv: socket.traffic.bytes_recv,
        ping_time: peer.ping_time(),
        in_flight,
        stall: peer.active_stall(now),
    }
}

async fn run_synced_turn<'a>(
    socket: &mut Socket<'_>,
    addresses: &mut crate::addr_relay::PeerAddrRelay,
    peer: crate::net_processing::SyncedPeer<'a>,
    on_addresses: &mut impl FnMut(&[ReceivedAddr]),
    on_stats: &mut impl FnMut(PeerStats),
) -> Result<
    (
        crate::net_processing::SyncedPeer<'a>,
        Option<SyncedTurnEvent>,
    ),
    RunError,
> {
    let now = tokio::time::Instant::now().into_std();
    let (peer, tick_outbound, wake) = peer.tick(now, nonce()).map_err(RunError::from)?;
    assert!(wake > now);
    let (outbounds, stalls) = tick_outbound.into_parts();
    for outbound in outbounds {
        run_send(socket, &outbound).await?;
    }
    socket.metrics.progress(peer.progress(now));
    on_stats(synced_stats(socket, &peer, now));
    if let Some((first, rest)) = stalls.into_non_empty() {
        return Ok((peer, Some(SyncedTurnEvent::Stalls(first, rest))));
    }
    let receive = socket.receive();
    match tokio::time::timeout_at(tokio::time::Instant::from_std(wake), receive).await {
        Ok(message) => {
            let message = message?;
            if receive_addresses(socket, addresses, &message, on_addresses)? {
                let now = tokio::time::Instant::now().into_std();
                on_stats(synced_stats(socket, &peer, now));
                Ok((peer, None))
            } else {
                let turn = run_synced_exchange(socket, peer, &message).await?;
                let now = tokio::time::Instant::now().into_std();
                on_stats(synced_stats(socket, &turn.0, now));
                Ok(turn)
            }
        }
        Err(_elapsed) => Ok((peer, None)),
    }
}

fn receive_addresses(
    socket: &Socket<'_>,
    addresses: &mut crate::addr_relay::PeerAddrRelay,
    message: &crate::transport::Message,
    on_addresses: &mut impl FnMut(&[ReceivedAddr]),
) -> Result<bool, RunError> {
    if let Some(format) = crate::addr_relay::AddrFormat::from_msg_type(message.msg_type()) {
        if let Some(received) = addresses
            .on_addr_payload(format, message.payload(), clock())
            .map_err(RunError::Addr)?
        {
            socket.metrics.addresses(&received);
            if !received.accepted().is_empty() {
                on_addresses(received.accepted());
            }
        }
        return Ok(true);
    }
    if message.msg_type() == crate::protocol::GETADDR {
        return Ok(true);
    }
    Ok(false)
}

async fn run_synced_exchange<'a>(
    socket: &mut Socket<'_>,
    peer: crate::net_processing::SyncedPeer<'a>,
    message: &crate::transport::Message,
) -> Result<
    (
        crate::net_processing::SyncedPeer<'a>,
        Option<SyncedTurnEvent>,
    ),
    RunError,
> {
    let now = tokio::time::Instant::now().into_std();
    let (peer, received) = match peer
        .receive_step(message, clock(), now)
        .map_err(RunError::from)?
    {
        crate::net_processing::SyncedStep::Done(peer, received) => (peer, received),
        crate::net_processing::SyncedStep::Commit(pending, commit) => {
            let completed = run_commit(commit).await;
            pending.finish(completed).map_err(RunError::from)?
        }
    };
    socket.metrics.progress(peer.progress(now));
    match received {
        crate::net_processing::SyncedReceived::NoReply => {
            assert_ne!(message.msg_type(), crate::protocol::PING);
            Ok((peer, None))
        }
        crate::net_processing::SyncedReceived::Pong(nonce) => {
            assert_eq!(message.msg_type(), crate::protocol::PING);
            let pong = crate::net_processing::PeerOutbound::Pong(nonce);
            run_send(socket, &pong).await?;
            Ok((peer, None))
        }
        crate::net_processing::SyncedReceived::Tip(tip) => {
            assert_eq!(message.msg_type(), crate::protocol::HEADERS);
            socket.metrics.synced();
            Ok((peer, Some(SyncedTurnEvent::Tip(tip))))
        }
        crate::net_processing::SyncedReceived::Blocks(blocks) => {
            assert_eq!(message.msg_type(), crate::protocol::BLOCK);
            Ok((peer, Some(SyncedTurnEvent::Blocks(blocks))))
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "addr relay and misbehavior are two choices of the dialer for one connection"
)]
async fn handshake_stream_handle<'a>(
    address: PeerAddress,
    stream: tokio::net::TcpStream,
    transport: Transport,
    peer_services: Option<crate::protocol::ServiceFlags>,
    addr_relay: bool,
    mut misbehavior: Misbehavior<'a>,
    chain: &'a crate::chain::ChainHandle,
    metrics: &'a crate::metrics::Metrics,
) -> Result<(HandleConnection<'a>, crate::protocol::Version), HandshakeError> {
    let network = chain.network();
    let work_min = crate::pow::chain_work_min(network);
    let salt = salt().map_err(HandshakeError::Salt)?;
    let (outbound, progress) = chain
        .peer_begin_handshake(address.0, timestamp(), nonce(), work_min, salt)
        .await
        .map_err(|_| HandshakeError::ChainClosed)?
        .map_err(HandshakeError::Storage)?;
    metrics.progress(progress);
    let try_v2 = crate::transport::should_try_v2(transport, peer_services);
    let exchange = handshake_stream_exchange_handle(
        address, stream, try_v2, network, metrics, chain, outbound,
    );
    let exchanged = match tokio::time::timeout(HANDSHAKE_TIMEOUT, exchange).await {
        Ok(result) => result,
        Err(_elapsed) => Err(HandshakeError::HandshakeTimeout),
    };
    match exchanged {
        Ok((socket, theirs, peer_addr_format)) => Ok((
            HandleConnection {
                socket,
                chain,
                addr_relay,
                peer_addr_format,
                address: address.0,
                misbehavior,
            },
            theirs,
        )),
        Err(error) => {
            chain.peer_end().await;
            misbehavior.handshake(&error);
            Err(error)
        }
    }
}

async fn handshake_stream_exchange_handle<'a>(
    address: PeerAddress,
    stream: tokio::net::TcpStream,
    try_v2: bool,
    network: crate::chainparams::Network,
    metrics: &'a crate::metrics::Metrics,
    chain: &'a crate::chain::ChainHandle,
    outbound: crate::net_processing::HandshakeOutbound,
) -> Result<
    (
        Socket<'a>,
        crate::protocol::Version,
        crate::addr_relay::AddrFormat,
    ),
    HandshakeError,
> {
    let mut socket = if try_v2 {
        match v2_handshake_stream(stream, network).await? {
            V2Attempt::Ready(stream, v2) => Socket::v2(stream, v2, metrics),
            V2Attempt::FallbackV1 => {
                let v1_stream =
                    connect(address)
                        .await
                        .map_err(|error| HandshakeError::Connect {
                            address: address.0,
                            addresses_count: 1,
                            error,
                        })?;
                Socket::v1(v1_stream, network, metrics)
            }
        }
    } else {
        Socket::v1(stream, network, metrics)
    };
    socket
        .send_handshake_outbound(&outbound)
        .await
        .map_err(HandshakeError::Io)?;
    loop {
        let message = socket.receive().await?;
        let step = chain
            .peer_handshake_receive(message)
            .await
            .map_err(|_| HandshakeError::ChainClosed)?
            .map_err(HandshakeError::NetProcessing)?;
        match step {
            crate::net_processing::OwnerHandshakeReply::Wait => {}
            crate::net_processing::OwnerHandshakeReply::Reply(outbound) => {
                socket
                    .send_handshake_outbound(&outbound)
                    .await
                    .map_err(HandshakeError::Io)?;
            }
            crate::net_processing::OwnerHandshakeReply::Done(done) => {
                let (version, peer_addr_format, progress) = *done;
                metrics.progress(progress);
                return Ok((socket, version, peer_addr_format));
            }
        }
    }
}

impl<'a> HandleConnection<'a> {
    pub fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    pub fn addr_relay(&self) -> bool {
        self.addr_relay
    }

    pub const fn peer_addr_format(&self) -> crate::addr_relay::AddrFormat {
        self.peer_addr_format
    }

    pub fn session_id(&self) -> Option<[u8; crate::bip324::SESSION_ID_LEN]> {
        self.socket.session_id()
    }

    pub fn stats(&self) -> PeerStats {
        PeerStats {
            last_send: self.socket.traffic.last_send,
            last_recv: self.socket.traffic.last_recv,
            bytes_sent: self.socket.traffic.bytes_sent,
            bytes_recv: self.socket.traffic.bytes_recv,
            ping_time: None,
            in_flight: Vec::new(),
            stall: None,
        }
    }

    pub async fn sync(self) -> Result<(HandleSynced<'a>, crate::chain::Tip), RunError> {
        let Ok(sync) = self
            .sync_with_progress(|_| Ok::<(), std::convert::Infallible>(()))
            .await;
        sync
    }

    pub async fn sync_with_progress<E>(
        self,
        on_progress: impl FnMut(SyncProgress) -> Result<(), E>,
    ) -> Result<Result<(HandleSynced<'a>, crate::chain::Tip), RunError>, E> {
        self.sync_with_handlers(on_progress, |_| Ok(()), |_| {}, |_| {})
            .await
    }

    pub async fn sync_with_handlers<E>(
        self,
        on_progress: impl FnMut(SyncProgress) -> Result<(), E>,
        on_stall: impl FnMut(StallWarning) -> Result<(), E>,
        on_addresses: impl FnMut(&[ReceivedAddr]),
        on_stats: impl FnMut(PeerStats),
    ) -> Result<Result<(HandleSynced<'a>, crate::chain::Tip), RunError>, E> {
        let HandleConnection {
            socket,
            chain,
            addr_relay,
            peer_addr_format: _,
            address: _,
            mut misbehavior,
        } = self;
        match sync_turns_handle(
            socket,
            chain,
            addr_relay,
            on_progress,
            on_stall,
            on_addresses,
            on_stats,
        )
        .await?
        {
            Ok((socket, ping, addresses, tip, stashed)) => Ok(Ok((
                HandleSynced {
                    socket,
                    chain,
                    ping,
                    addresses,
                    tip,
                    pending: PendingEvents::Empty,
                    in_flight: std::collections::VecDeque::with_capacity(
                        crate::net_processing::BLOCKS_WINDOW_MAX,
                    ),
                    in_flight_heights: Vec::new(),
                    chain_stall: None,
                    stashed,
                    next_chain_wake: None,
                    need_chain_tick: true,
                    misbehavior,
                },
                tip,
            ))),
            Err(error) => {
                chain.peer_end().await;
                misbehavior.run(&error);
                Ok(Err(error))
            }
        }
    }
}

fn handle_active_stall(
    ping: &crate::net_processing::PingState,
    chain_stall: Option<crate::net_processing::TrackedStall>,
    now: std::time::Instant,
) -> Option<StallWarning> {
    let ping_stall = ping
        .stall_elapsed(now)
        .map(|elapsed| StallWarning::new(StallKind::Ping, elapsed));
    let chain_stall = chain_stall.map(|stall| {
        let elapsed = stall.elapsed_at(now);
        StallWarning::new(stall.kind(), elapsed)
    });
    [ping_stall, chain_stall]
        .into_iter()
        .flatten()
        .max_by_key(|stall| stall.elapsed())
}

fn handle_progress_with_ping(
    progress: crate::net_processing::Progress,
    ping: &crate::net_processing::PingState,
    now: std::time::Instant,
) -> crate::net_processing::Progress {
    let stall = handle_active_stall(ping, progress.peer_stall(), now)
        .map(|stall| crate::net_processing::TrackedStall::new(stall, now));
    progress.with_peer_state(progress.blocks_in_flight(), stall)
}

fn handle_syncing_stats(
    socket: &Socket<'_>,
    ping: &crate::net_processing::PingState,
    now: std::time::Instant,
) -> PeerStats {
    PeerStats {
        last_send: socket.traffic.last_send,
        last_recv: socket.traffic.last_recv,
        bytes_sent: socket.traffic.bytes_sent,
        bytes_recv: socket.traffic.bytes_recv,
        ping_time: ping.last_rtt(),
        in_flight: Vec::new(),
        stall: handle_active_stall(ping, None, now),
    }
}

fn handle_synced_stats(
    socket: &Socket<'_>,
    ping: &crate::net_processing::PingState,
    in_flight: &[usize],
    chain_stall: Option<crate::net_processing::TrackedStall>,
    now: std::time::Instant,
) -> PeerStats {
    PeerStats {
        last_send: socket.traffic.last_send,
        last_recv: socket.traffic.last_recv,
        bytes_sent: socket.traffic.bytes_sent,
        bytes_recv: socket.traffic.bytes_recv,
        ping_time: ping.last_rtt(),
        in_flight: in_flight.to_vec(),
        stall: handle_active_stall(ping, chain_stall, now),
    }
}

enum ReactorSelect<R> {
    Reply(Result<R, tokio::sync::oneshot::error::RecvError>),
    Message(Result<crate::transport::Message, ReceiveError>),
    Wake,
}

async fn poll_reactor_or_reply<R>(
    socket: &mut Socket<'_>,
    allow_receive: bool,
    reply: Option<&mut tokio::sync::oneshot::Receiver<R>>,
    wake: std::time::Instant,
) -> ReactorSelect<R> {
    let mut sleep = std::pin::pin!(tokio::time::sleep_until(tokio::time::Instant::from_std(
        wake
    )));
    let mut reply = reply;
    let mut receive = std::pin::pin!(async {
        if allow_receive {
            socket.receive().await
        } else {
            std::future::pending().await
        }
    });
    std::future::poll_fn(|context| {
        if let Some(rx) = reply.as_deref_mut()
            && let std::task::Poll::Ready(result) = std::pin::Pin::new(rx).poll(context)
        {
            return std::task::Poll::Ready(ReactorSelect::Reply(result));
        }
        if allow_receive && let std::task::Poll::Ready(message) = receive.as_mut().poll(context) {
            return std::task::Poll::Ready(ReactorSelect::Message(message));
        }
        if sleep.as_mut().poll(context).is_ready() {
            return std::task::Poll::Ready(ReactorSelect::Wake);
        }
        std::task::Poll::Pending
    })
    .await
}

async fn sync_turns_handle<'a, E>(
    mut socket: Socket<'a>,
    chain: &'a crate::chain::ChainHandle,
    addr_relay: bool,
    mut on_progress: impl FnMut(SyncProgress) -> Result<(), E>,
    mut on_stall: impl FnMut(StallWarning) -> Result<(), E>,
    mut on_addresses: impl FnMut(&[ReceivedAddr]),
    mut on_stats: impl FnMut(PeerStats),
) -> Result<
    Result<
        (
            Socket<'a>,
            crate::net_processing::PingState,
            crate::addr_relay::PeerAddrRelay,
            crate::chain::Tip,
            Option<crate::transport::Message>,
        ),
        RunError,
    >,
    E,
> {
    let mut addresses = if addr_relay {
        crate::addr_relay::PeerAddrRelay::outbound_full(clock())
    } else {
        crate::addr_relay::PeerAddrRelay::block_relay_only()
    };
    if addresses.should_send_getaddr()
        && let Err(error) =
            run_send(&mut socket, &crate::net_processing::PeerOutbound::GetAddr).await
    {
        return Ok(Err(error));
    }
    let mut ping = crate::net_processing::PingState::new();
    let mut throttle = SyncProgressThrottle::default();
    let mut last_progress = crate::net_processing::Progress::from_snapshot(chain.snapshot(), None);
    let mut in_flight: Option<(
        crate::protocol::MessageType,
        tokio::sync::oneshot::Receiver<
            Result<crate::net_processing::OwnerSyncingEvent, crate::net_processing::PeerError>,
        >,
    )> = None;
    let mut stashed: Option<crate::transport::Message> = None;
    let mut sync_wake = tokio::time::Instant::now().into_std();
    let mut need_sync_tick = true;

    loop {
        let now = tokio::time::Instant::now().into_std();
        if in_flight.is_none() {
            if need_sync_tick {
                let ticked = match chain.peer_syncing_tick(now).await {
                    Ok(Ok(ticked)) => ticked,
                    Ok(Err(error)) => return Ok(Err(RunError::from(error))),
                    Err(_) => return Ok(Err(RunError::ChainClosed)),
                };
                need_sync_tick = false;
                let (get_headers, next_wake) = ticked;
                sync_wake = next_wake;
                if let Some(get_headers) = get_headers {
                    let outbound = crate::net_processing::PeerOutbound::GetHeaders(get_headers);
                    if let Err(error) = run_send(&mut socket, &outbound).await {
                        return Ok(Err(error));
                    }
                }
            }
            if let Some(message) = stashed.take() {
                let msg_type = message.msg_type();
                match chain.try_send_syncing_receive(message, clock()) {
                    Ok(rx) => in_flight = Some((msg_type, rx)),
                    Err(tokio::sync::mpsc::error::TrySendError::Full(message)) => {
                        stashed = Some(message);
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        return Ok(Err(RunError::ChainClosed));
                    }
                }
            }
        }

        let (next_ping, ping_outbound, ping_wake, ping_stall) =
            match ping.tick(now, nonce()).map_err(RunError::from) {
                Ok(ticked) => ticked,
                Err(error) => return Ok(Err(error)),
            };
        ping = next_ping;
        if let Some(ping_nonce) = ping_outbound {
            let outbound = crate::net_processing::PeerOutbound::Ping(ping_nonce);
            if let Err(error) = run_send(&mut socket, &outbound).await {
                return Ok(Err(error));
            }
        }
        socket
            .metrics
            .progress(handle_progress_with_ping(last_progress, &ping, now));
        on_stats(handle_syncing_stats(&socket, &ping, now));
        if let Some(stall) = ping_stall {
            on_stall(stall)?;
        }

        let wake = if in_flight.is_none() {
            ping_wake.min(sync_wake)
        } else {
            ping_wake
        };
        let allow_receive = stashed.is_none();
        let selected = poll_reactor_or_reply(
            &mut socket,
            allow_receive,
            in_flight.as_mut().map(|(_, rx)| rx),
            wake,
        )
        .await;

        match selected {
            ReactorSelect::Reply(reply) => {
                let Some((msg_type, _)) = in_flight.take() else {
                    unreachable!("reply selected only when in_flight is occupied");
                };
                let event = match reply {
                    Ok(Ok(event)) => event,
                    Ok(Err(error)) => return Ok(Err(RunError::from(error))),
                    Err(_) => return Ok(Err(RunError::ChainClosed)),
                };
                let reply_now = tokio::time::Instant::now().into_std();
                need_sync_tick = true;
                match event {
                    crate::net_processing::OwnerSyncingEvent::NoReply(progress) => {
                        last_progress = progress;
                        let combined = handle_progress_with_ping(progress, &ping, reply_now);
                        socket.metrics.progress(combined);
                        on_stats(handle_syncing_stats(&socket, &ping, reply_now));
                        if msg_type == crate::protocol::HEADERS {
                            let sync_progress = SyncProgress::from_progress(combined);
                            if throttle.should_emit(sync_progress, tokio::time::Instant::now()) {
                                on_progress(sync_progress)?;
                            }
                        }
                    }
                    crate::net_processing::OwnerSyncingEvent::Synced(tip, progress) => {
                        let combined = handle_progress_with_ping(progress, &ping, reply_now);
                        socket.metrics.progress(combined);
                        socket.metrics.synced();
                        return Ok(Ok((socket, ping, addresses, tip, stashed)));
                    }
                }
            }
            ReactorSelect::Message(Err(error)) => return Ok(Err(RunError::from(error))),
            ReactorSelect::Message(Ok(message)) => {
                let receive_now = tokio::time::Instant::now().into_std();
                match receive_addresses(&socket, &mut addresses, &message, &mut on_addresses) {
                    Ok(true) => {
                        on_stats(handle_syncing_stats(&socket, &ping, receive_now));
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => return Ok(Err(error)),
                }
                if message.msg_type() == crate::protocol::PING {
                    let nonce = match crate::net_processing::PingState::receive_ping(&message)
                        .map_err(RunError::from)
                    {
                        Ok(nonce) => nonce,
                        Err(error) => return Ok(Err(error)),
                    };
                    let pong = crate::net_processing::PeerOutbound::Pong(nonce);
                    if let Err(error) = run_send(&mut socket, &pong).await {
                        return Ok(Err(error));
                    }
                    on_stats(handle_syncing_stats(&socket, &ping, receive_now));
                    continue;
                }
                if message.msg_type() == crate::protocol::PONG {
                    ping = match ping
                        .receive_pong(&message, receive_now)
                        .map_err(RunError::from)
                    {
                        Ok(next) => next,
                        Err(error) => return Ok(Err(error)),
                    };
                    socket.metrics.progress(handle_progress_with_ping(
                        last_progress,
                        &ping,
                        receive_now,
                    ));
                    on_stats(handle_syncing_stats(&socket, &ping, receive_now));
                    continue;
                }
                if in_flight.is_none() {
                    let msg_type = message.msg_type();
                    match chain.try_send_syncing_receive(message, clock()) {
                        Ok(rx) => in_flight = Some((msg_type, rx)),
                        Err(tokio::sync::mpsc::error::TrySendError::Full(message)) => {
                            assert!(stashed.is_none());
                            stashed = Some(message);
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                            return Ok(Err(RunError::ChainClosed));
                        }
                    }
                } else {
                    assert!(stashed.is_none());
                    stashed = Some(message);
                }
            }
            ReactorSelect::Wake => {
                need_sync_tick = true;
            }
        }
    }
}

impl<'a> HandleSynced<'a> {
    pub fn stats(&self) -> PeerStats {
        handle_synced_stats(
            &self.socket,
            &self.ping,
            &self.in_flight_heights,
            self.chain_stall,
            tokio::time::Instant::now().into_std(),
        )
    }

    pub async fn next(self) -> Result<(HandleSynced<'a>, Event), RunError> {
        self.next_with_handlers(|_| {}, |_| {}).await
    }

    pub async fn next_with_addresses(
        self,
        on_addresses: impl FnMut(&[ReceivedAddr]),
    ) -> Result<(HandleSynced<'a>, Event), RunError> {
        self.next_with_handlers(on_addresses, |_| {}).await
    }

    pub async fn next_with_handlers(
        self,
        mut on_addresses: impl FnMut(&[ReceivedAddr]),
        mut on_stats: impl FnMut(PeerStats),
    ) -> Result<(HandleSynced<'a>, Event), RunError> {
        let HandleSynced {
            mut socket,
            chain,
            mut ping,
            mut addresses,
            tip: previous,
            mut pending,
            mut in_flight,
            mut in_flight_heights,
            mut chain_stall,
            mut stashed,
            mut next_chain_wake,
            mut need_chain_tick,
            mut misbehavior,
        } = self;

        match &mut pending {
            PendingEvents::Empty => {}
            PendingEvents::Stalls(stalls) => {
                let stall = stalls.pop_front().expect("non-empty pending stalls");
                if stalls.is_empty() {
                    pending = PendingEvents::Empty;
                }
                return Ok((
                    HandleSynced {
                        socket,
                        chain,
                        ping,
                        addresses,
                        tip: previous,
                        pending,
                        in_flight,
                        in_flight_heights,
                        chain_stall,
                        stashed,
                        next_chain_wake,
                        need_chain_tick,
                        misbehavior,
                    },
                    Event::Stall(stall),
                ));
            }
            PendingEvents::Blocks(blocks) => {
                let block = blocks.pop_front().expect("non-empty pending blocks");
                assert!(blocks.len() < crate::net_processing::BLOCKS_WINDOW_MAX - 1);
                assert!(block.height().get() <= previous.height());
                if blocks.is_empty() {
                    pending = PendingEvents::Empty;
                }
                return Ok((
                    HandleSynced {
                        socket,
                        chain,
                        ping,
                        addresses,
                        tip: previous,
                        pending,
                        in_flight,
                        in_flight_heights,
                        chain_stall,
                        stashed,
                        next_chain_wake,
                        need_chain_tick,
                        misbehavior,
                    },
                    Event::Block(block),
                ));
            }
        }

        let has_non_block = |in_flight: &std::collections::VecDeque<SyncedInFlight>| {
            in_flight
                .iter()
                .any(|(msg_type, _)| *msg_type != crate::protocol::BLOCK)
        };
        let mut last_progress =
            crate::net_processing::Progress::from_snapshot(chain.snapshot(), None)
                .with_peer_state(in_flight_heights.len(), chain_stall);
        let outcome: Result<Event, RunError> = loop {
            assert!(matches!(pending, PendingEvents::Empty));
            let now = tokio::time::Instant::now().into_std();
            if in_flight.is_empty() {
                let chain_due = next_chain_wake.is_some_and(|wake| now >= wake);
                if need_chain_tick || chain_due {
                    let ticked = match chain.peer_synced_tick(now).await {
                        Ok(Ok(ticked)) => ticked,
                        Ok(Err(error)) => break Err(RunError::from(error)),
                        Err(_) => break Err(RunError::ChainClosed),
                    };
                    need_chain_tick = false;
                    next_chain_wake = ticked.wake;
                    in_flight_heights = ticked.in_flight;
                    chain_stall = ticked
                        .active_stall
                        .map(|stall| crate::net_processing::TrackedStall::new(stall, now));
                    last_progress = ticked.progress;
                    let mut send_error = None;
                    for outbound in ticked.outbounds {
                        if let Err(error) = run_send(&mut socket, &outbound).await {
                            send_error = Some(error);
                            break;
                        }
                    }
                    if let Some(error) = send_error {
                        break Err(error);
                    }
                    socket
                        .metrics
                        .progress(handle_progress_with_ping(last_progress, &ping, now));
                    on_stats(handle_synced_stats(
                        &socket,
                        &ping,
                        &in_flight_heights,
                        chain_stall,
                        now,
                    ));
                    if let Some((first, rest)) = ticked.stalls.into_non_empty() {
                        if !rest.is_empty() {
                            pending = PendingEvents::Stalls(rest);
                        }
                        break Ok(Event::Stall(first));
                    }
                }
            }

            if !has_non_block(&in_flight)
                && in_flight.len() < crate::net_processing::BLOCKS_WINDOW_MAX
                && let Some(message) = stashed.take()
            {
                let msg_type = message.msg_type();
                match chain.try_send_synced_receive(message, clock()) {
                    Ok(rx) => in_flight.push_back((msg_type, rx)),
                    Err(tokio::sync::mpsc::error::TrySendError::Full(message)) => {
                        stashed = Some(message);
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        break Err(RunError::ChainClosed);
                    }
                }
            }

            let (next_ping, ping_outbound, ping_wake, ping_stall) =
                match ping.tick(now, nonce()).map_err(RunError::from) {
                    Ok(ticked) => ticked,
                    Err(error) => break Err(error),
                };
            ping = next_ping;
            if let Some(ping_nonce) = ping_outbound {
                let outbound = crate::net_processing::PeerOutbound::Ping(ping_nonce);
                if let Err(error) = run_send(&mut socket, &outbound).await {
                    break Err(error);
                }
                on_stats(handle_synced_stats(
                    &socket,
                    &ping,
                    &in_flight_heights,
                    chain_stall,
                    now,
                ));
            }
            if let Some(stall) = ping_stall {
                socket
                    .metrics
                    .progress(handle_progress_with_ping(last_progress, &ping, now));
                on_stats(handle_synced_stats(
                    &socket,
                    &ping,
                    &in_flight_heights,
                    chain_stall,
                    now,
                ));
                break Ok(Event::Stall(stall));
            }

            let wake = if in_flight.is_empty() {
                match next_chain_wake {
                    Some(chain_wake) => ping_wake.min(chain_wake),
                    None => ping_wake,
                }
            } else {
                ping_wake
            };
            let has_non_block_in_flight = has_non_block(&in_flight);
            let allow_receive =
                stashed.is_none() && in_flight.len() < crate::net_processing::BLOCKS_WINDOW_MAX;
            let selected = poll_reactor_or_reply(
                &mut socket,
                allow_receive,
                in_flight.front_mut().map(|(_, rx)| rx),
                wake,
            )
            .await;

            match selected {
                ReactorSelect::Reply(reply) => {
                    let Some((msg_type, _)) = in_flight.pop_front() else {
                        unreachable!("reply selected only when in_flight is non-empty");
                    };
                    let owner_reply = match reply {
                        Ok(Ok(owner_reply)) => owner_reply,
                        Ok(Err(error)) => break Err(RunError::from(error)),
                        Err(_) => break Err(RunError::ChainClosed),
                    };
                    let reply_now = tokio::time::Instant::now().into_std();
                    need_chain_tick = true;
                    in_flight_heights = owner_reply.in_flight;
                    chain_stall = owner_reply
                        .active_stall
                        .map(|stall| crate::net_processing::TrackedStall::new(stall, reply_now));
                    match owner_reply.event {
                        crate::net_processing::OwnerSyncedEvent::NoReply(progress) => {
                            last_progress = progress;
                            socket
                                .metrics
                                .progress(handle_progress_with_ping(progress, &ping, reply_now));
                            on_stats(handle_synced_stats(
                                &socket,
                                &ping,
                                &in_flight_heights,
                                chain_stall,
                                reply_now,
                            ));
                        }
                        crate::net_processing::OwnerSyncedEvent::Tip(tip, progress) => {
                            assert_eq!(msg_type, crate::protocol::HEADERS);
                            last_progress = progress;
                            socket
                                .metrics
                                .progress(handle_progress_with_ping(progress, &ping, reply_now));
                            socket.metrics.synced();
                            on_stats(handle_synced_stats(
                                &socket,
                                &ping,
                                &in_flight_heights,
                                chain_stall,
                                reply_now,
                            ));
                            if tip != previous {
                                assert!(tip.work() >= previous.work());
                                break Ok(Event::Tip(tip));
                            }
                        }
                        crate::net_processing::OwnerSyncedEvent::Blocks(blocks, progress) => {
                            assert_eq!(msg_type, crate::protocol::BLOCK);
                            socket
                                .metrics
                                .progress(handle_progress_with_ping(progress, &ping, reply_now));
                            on_stats(handle_synced_stats(
                                &socket,
                                &ping,
                                &in_flight_heights,
                                chain_stall,
                                reply_now,
                            ));
                            let (first, rest) = blocks.into_parts();
                            assert!(first.height().get() <= previous.height());
                            assert!(rest.len() < crate::net_processing::BLOCKS_WINDOW_MAX);
                            if let Some(last) = rest.last() {
                                assert!(last.height().get() <= previous.height());
                            }
                            if !rest.is_empty() {
                                pending = PendingEvents::Blocks(rest.into());
                            }
                            break Ok(Event::Block(first));
                        }
                    }
                }
                ReactorSelect::Message(Err(error)) => break Err(RunError::from(error)),
                ReactorSelect::Message(Ok(message)) => {
                    let receive_now = tokio::time::Instant::now().into_std();
                    match receive_addresses(&socket, &mut addresses, &message, &mut on_addresses) {
                        Ok(true) => {
                            on_stats(handle_synced_stats(
                                &socket,
                                &ping,
                                &in_flight_heights,
                                chain_stall,
                                receive_now,
                            ));
                            continue;
                        }
                        Ok(false) => {}
                        Err(error) => break Err(error),
                    }
                    if message.msg_type() == crate::protocol::PING {
                        let nonce = match crate::net_processing::PingState::receive_ping(&message)
                            .map_err(RunError::from)
                        {
                            Ok(nonce) => nonce,
                            Err(error) => break Err(error),
                        };
                        let pong = crate::net_processing::PeerOutbound::Pong(nonce);
                        if let Err(error) = run_send(&mut socket, &pong).await {
                            break Err(error);
                        }
                        on_stats(handle_synced_stats(
                            &socket,
                            &ping,
                            &in_flight_heights,
                            chain_stall,
                            receive_now,
                        ));
                        continue;
                    }
                    if message.msg_type() == crate::protocol::PONG {
                        ping = match ping
                            .receive_pong(&message, receive_now)
                            .map_err(RunError::from)
                        {
                            Ok(next) => next,
                            Err(error) => break Err(error),
                        };
                        socket.metrics.progress(handle_progress_with_ping(
                            last_progress,
                            &ping,
                            receive_now,
                        ));
                        on_stats(handle_synced_stats(
                            &socket,
                            &ping,
                            &in_flight_heights,
                            chain_stall,
                            receive_now,
                        ));
                        continue;
                    }
                    if has_non_block_in_flight {
                        assert!(stashed.is_none());
                        stashed = Some(message);
                    } else {
                        let msg_type = message.msg_type();
                        match chain.try_send_synced_receive(message, clock()) {
                            Ok(rx) => in_flight.push_back((msg_type, rx)),
                            Err(tokio::sync::mpsc::error::TrySendError::Full(message)) => {
                                assert!(stashed.is_none());
                                stashed = Some(message);
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                break Err(RunError::ChainClosed);
                            }
                        }
                    }
                }
                ReactorSelect::Wake => {}
            }
        };

        match outcome {
            Ok(event) => {
                let tip = match event {
                    Event::Tip(tip) => tip,
                    Event::Block(_) | Event::Stall(_) => previous,
                };
                Ok((
                    HandleSynced {
                        socket,
                        chain,
                        ping,
                        addresses,
                        tip,
                        pending,
                        in_flight,
                        in_flight_heights,
                        chain_stall,
                        stashed,
                        next_chain_wake,
                        need_chain_tick,
                        misbehavior,
                    },
                    event,
                ))
            }
            Err(error) => {
                chain.peer_end().await;
                misbehavior.run(&error);
                Err(error)
            }
        }
    }
}

async fn run_send(
    socket: &mut Socket<'_>,
    outbound: &crate::net_processing::PeerOutbound,
) -> Result<(), RunError> {
    let send = socket.send_peer_outbound(outbound);
    match tokio::time::timeout(SEND_TIMEOUT, send).await {
        Ok(result) => result.map_err(RunError::Io),
        Err(_elapsed) => Err(RunError::SendTimeout),
    }
}

impl<'a> Socket<'a> {
    fn v1(
        stream: tokio::net::TcpStream,
        network: crate::chainparams::Network,
        metrics: &'a crate::metrics::Metrics,
    ) -> Socket<'a> {
        Socket {
            stream,
            framing: Framing::V1 {
                network,
                frame: PartialFrame::new(),
            },
            metrics,
            traffic: PeerTraffic::default(),
        }
    }

    fn v2(
        stream: tokio::net::TcpStream,
        transport: Box<crate::transport::V2Transport>,
        metrics: &'a crate::metrics::Metrics,
    ) -> Socket<'a> {
        Socket {
            stream,
            framing: Framing::V2(transport),
            metrics,
            traffic: PeerTraffic::default(),
        }
    }

    fn session_id(&self) -> Option<[u8; crate::bip324::SESSION_ID_LEN]> {
        match &self.framing {
            Framing::V1 { .. } => None,
            Framing::V2(transport) => Some(*transport.session_id()),
        }
    }

    async fn send_handshake_outbound(
        &mut self,
        outbound: &crate::net_processing::HandshakeOutbound,
    ) -> Result<(), std::io::Error> {
        match outbound {
            crate::net_processing::HandshakeOutbound::Version(payload) => {
                self.send(crate::protocol::VERSION, payload).await
            }
            crate::net_processing::HandshakeOutbound::SendAddrV2AndVerack => {
                self.send(crate::protocol::SENDADDRV2, &[]).await?;
                self.send(crate::protocol::VERACK, &[]).await
            }
        }
    }

    async fn send_peer_outbound(
        &mut self,
        outbound: &crate::net_processing::PeerOutbound,
    ) -> Result<(), std::io::Error> {
        let (msg_type, payload) = match outbound {
            crate::net_processing::PeerOutbound::Ping(nonce) => {
                (crate::protocol::PING, nonce_payload(*nonce))
            }
            crate::net_processing::PeerOutbound::Pong(nonce) => {
                (crate::protocol::PONG, nonce_payload(*nonce))
            }
            crate::net_processing::PeerOutbound::SendHeaders => {
                (crate::protocol::SENDHEADERS, Vec::new())
            }
            crate::net_processing::PeerOutbound::GetAddr => (crate::protocol::GETADDR, Vec::new()),
            crate::net_processing::PeerOutbound::GetHeaders(get_headers) => {
                let mut payload = Vec::new();
                get_headers.encode(&mut payload);
                (crate::protocol::GETHEADERS, payload)
            }
            crate::net_processing::PeerOutbound::GetData(get_data) => {
                let mut payload = Vec::new();
                get_data.encode(&mut payload);
                (crate::protocol::GETDATA, payload)
            }
        };
        self.send(msg_type, &payload).await
    }

    async fn send(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<(), std::io::Error> {
        let frame = match &mut self.framing {
            Framing::V1 { network, .. } => crate::transport::encode(*network, msg_type, payload),
            Framing::V2(transport) => transport.encode(msg_type, payload),
        };
        self.stream.write_all(&frame).await?;
        self.metrics.sent(msg_type, frame.len());
        self.traffic.record_send(frame.len(), clock());
        Ok(())
    }

    async fn receive(&mut self) -> Result<crate::transport::Message, ReceiveError> {
        let message = match &mut self.framing {
            Framing::V1 { network, frame } => {
                let network = *network;
                loop {
                    if let Some(message) = frame.cut(network).map_err(ReceiveError::Transport)? {
                        assert!(matches!(frame, PartialFrame::Header { filled: 0, .. }));
                        break message;
                    }
                    let (missing, filled) = frame.missing();
                    assert!(!missing.is_empty());
                    let count = self.stream.read(missing).await.map_err(ReceiveError::Io)?;
                    if count == 0 {
                        return Err(ReceiveError::Closed);
                    }
                    *filled += count;
                }
            }
            Framing::V2(transport) => {
                let mut buf = [0u8; V2_READ_BUF_LEN];
                loop {
                    if let Some(message) =
                        transport.next_message().map_err(ReceiveError::Transport)?
                    {
                        break message;
                    }
                    let want = transport.next_read_len().min(buf.len());
                    assert!(want > 0);
                    let count = self
                        .stream
                        .read(&mut buf[..want])
                        .await
                        .map_err(ReceiveError::Io)?;
                    if count == 0 {
                        return Err(ReceiveError::Closed);
                    }
                    let mut slice = &buf[..count];
                    if let Some(message) = transport
                        .feed(&mut slice)
                        .map_err(ReceiveError::Transport)?
                    {
                        assert!(slice.is_empty());
                        break message;
                    }
                    assert!(slice.is_empty());
                }
            }
        };
        self.metrics
            .received(message.msg_type(), message.wire_length());
        self.traffic.record_recv(message.wire_length(), clock());
        Ok(message)
    }
}

impl PartialFrame {
    fn new() -> PartialFrame {
        PartialFrame::Header {
            bytes: [0; crate::transport::MESSAGE_HEADER_SIZE],
            filled: 0,
        }
    }

    fn missing(&mut self) -> (&mut [u8], &mut usize) {
        match self {
            PartialFrame::Header { bytes, filled } => (&mut bytes[*filled..], filled),
            PartialFrame::Payload {
                payload, filled, ..
            } => (&mut payload[*filled..], filled),
        }
    }

    fn cut(
        &mut self,
        network: crate::chainparams::Network,
    ) -> Result<Option<crate::transport::Message>, crate::transport::Error> {
        if let PartialFrame::Header {
            bytes,
            filled: crate::transport::MESSAGE_HEADER_SIZE,
        } = self
        {
            let header = crate::transport::decode_header(network, bytes)?;
            let payload = vec![0; header.payload_length()];
            *self = PartialFrame::Payload {
                header,
                payload,
                filled: 0,
            };
        }
        if let PartialFrame::Payload {
            header,
            payload,
            filled,
        } = self
            && *filled == payload.len()
        {
            let header = *header;
            let payload = std::mem::take(payload);
            *self = PartialFrame::new();
            return crate::transport::check_payload(header, payload).map(Some);
        }
        Ok(None)
    }
}

fn nonce_payload(nonce: u64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(size_of::<u64>());
    nonce.encode(&mut payload);
    assert_eq!(payload.len(), size_of::<u64>());
    payload
}

pub(crate) fn clock() -> u64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(elapsed) => elapsed.as_secs(),
        Err(_before_epoch) => 0,
    }
}

pub(crate) fn timestamp() -> i64 {
    i64::try_from(clock()).unwrap_or(i64::MAX)
}

pub(crate) fn nonce() -> u64 {
    std::hash::RandomState::new().build_hasher().finish()
}

const RANDOM_SOURCE: &str = "/dev/urandom";

const V2_KEY_ATTEMPTS_MAX: usize = 64;

fn v2_entropy() -> std::io::Result<(crate::bip324::KeyPair, Vec<u8>)> {
    let mut source = std::fs::File::open(RANDOM_SOURCE)?;
    let mut secret_key = None;
    for _ in 0..V2_KEY_ATTEMPTS_MAX {
        let mut key_bytes = [0u8; crate::bip324::KEY_LEN];
        source.read_exact(&mut key_bytes)?;
        if let Ok(key) = secp256k1::SecretKey::from_secret_bytes(key_bytes) {
            secret_key = Some(key);
            break;
        }
    }
    let Some(secret_key) = secret_key else {
        return Err(std::io::Error::other("no valid secp256k1 secret key"));
    };
    let mut entropy = [0u8; crate::bip324::KEY_LEN];
    source.read_exact(&mut entropy)?;
    let mut len_bytes = [0u8; size_of::<u16>()];
    source.read_exact(&mut len_bytes)?;
    let garbage_len =
        usize::from(u16::from_le_bytes(len_bytes)) & crate::transport::GARBAGE_LEN_MAX;
    assert!(garbage_len <= crate::transport::GARBAGE_LEN_MAX);
    let mut garbage = vec![0u8; garbage_len];
    source.read_exact(&mut garbage)?;
    Ok((crate::bip324::KeyPair::new(secret_key, entropy), garbage))
}

pub(crate) fn salt() -> std::io::Result<crate::headerssync::Salt> {
    let (keys, offset) = salt_words()?;
    Ok(crate::headerssync::Salt::new(keys, offset))
}

fn salt_words() -> std::io::Result<([u64; 2], usize)> {
    let mut source = std::fs::File::open(RANDOM_SOURCE)?;
    let mut key_0 = [0; size_of::<u64>()];
    let mut key_1 = [0; size_of::<u64>()];
    let mut offset = [0; size_of::<usize>()];
    source.read_exact(&mut key_0)?;
    source.read_exact(&mut key_1)?;
    source.read_exact(&mut offset)?;
    Ok((
        [u64::from_le_bytes(key_0), u64::from_le_bytes(key_1)],
        usize::from_le_bytes(offset),
    ))
}

pub(crate) const OWNER_INBOX_CAPACITY: usize = 256;

pub(crate) const PEER_OUTBOX_CAPACITY: usize = 64;

const _: () = assert!(OWNER_INBOX_CAPACITY >= crate::peer_manager::TOTAL_PEERS_WITH_EXTRA_MAX * 4);
const _: () = assert!(PEER_OUTBOX_CAPACITY >= 16);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ConnTraffic {
    pub(crate) last_send: u64,
    pub(crate) last_recv: u64,
    pub(crate) bytes_sent: u64,
    pub(crate) bytes_recv: u64,
}

impl From<PeerTraffic> for ConnTraffic {
    fn from(traffic: PeerTraffic) -> Self {
        Self {
            last_send: traffic.last_send,
            last_recv: traffic.last_recv,
            bytes_sent: traffic.bytes_sent,
            bytes_recv: traffic.bytes_recv,
        }
    }
}

#[derive(Debug)]
pub(crate) enum OwnerToConn {
    Send(crate::net_processing::PeerOutbound),
    Disconnect,
}

#[derive(Debug)]
pub(crate) enum ConnToOwner {
    DialAttempt {
        destination: Destination,
        address: std::net::SocketAddr,
        attempt: usize,
        addresses: usize,
        error: ConnectError,
    },
    Connected {
        peer_id: crate::peer_manager::PeerId,
        destination: Destination,
        address: std::net::SocketAddr,
        role: crate::peer_manager::PeerRole,
        version: crate::protocol::Version,
        session_id: Option<[u8; crate::bip324::SESSION_ID_LEN]>,
        handshake_sent: Vec<(crate::protocol::MessageType, usize)>,
        handshake_received: Vec<(crate::protocol::MessageType, usize)>,
        traffic: ConnTraffic,
    },
    DialFailed {
        peer_id: crate::peer_manager::PeerId,
        destination: Destination,
        role: crate::peer_manager::PeerRole,
        handshake_sent: Vec<(crate::protocol::MessageType, usize)>,
        handshake_received: Vec<(crate::protocol::MessageType, usize)>,
        error: HandshakeError,
    },
    Sent {
        peer_id: crate::peer_manager::PeerId,
        msg_type: crate::protocol::MessageType,
        wire_length: usize,
        traffic: ConnTraffic,
    },
    Message {
        peer_id: crate::peer_manager::PeerId,
        message: crate::transport::Message,
        traffic: ConnTraffic,
    },
    Disconnected {
        peer_id: crate::peer_manager::PeerId,
        error: RunError,
    },
    SeedLookup {
        seed: &'static str,
        port: std::num::NonZeroU16,
        result: Result<Vec<PeerAddress>, LookupError>,
    },
}

pub(crate) fn spawn_connection(
    peer_id: crate::peer_manager::PeerId,
    destination: Destination,
    role: crate::peer_manager::PeerRole,
    network: crate::chainparams::Network,
    transport: Transport,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
) -> (
    tokio::sync::mpsc::Sender<OwnerToConn>,
    tokio::task::JoinHandle<()>,
) {
    let (from_owner_tx, from_owner_rx) = tokio::sync::mpsc::channel(PEER_OUTBOX_CAPACITY);
    let handle = tokio::spawn(run_connection(
        peer_id,
        destination,
        role,
        network,
        transport,
        to_owner,
        from_owner_rx,
    ));
    (from_owner_tx, handle)
}

pub(crate) fn spawn_seed_lookup(
    seed: &'static str,
    port: std::num::NonZeroU16,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let result = lookup_seed(seed, port, None).await;
        let _ = to_owner
            .send(ConnToOwner::SeedLookup { seed, port, result })
            .await;
    })
}

struct PeerSocket {
    stream: tokio::net::TcpStream,
    framing: Framing,
    traffic: PeerTraffic,
}

impl PeerSocket {
    fn v1(stream: tokio::net::TcpStream, network: crate::chainparams::Network) -> PeerSocket {
        PeerSocket {
            stream,
            framing: Framing::V1 {
                network,
                frame: PartialFrame::new(),
            },
            traffic: PeerTraffic::default(),
        }
    }

    fn v2(
        stream: tokio::net::TcpStream,
        transport: Box<crate::transport::V2Transport>,
    ) -> PeerSocket {
        PeerSocket {
            stream,
            framing: Framing::V2(transport),
            traffic: PeerTraffic::default(),
        }
    }

    fn session_id(&self) -> Option<[u8; crate::bip324::SESSION_ID_LEN]> {
        match &self.framing {
            Framing::V1 { .. } => None,
            Framing::V2(transport) => Some(*transport.session_id()),
        }
    }

    async fn send(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<usize, std::io::Error> {
        let frame = match &mut self.framing {
            Framing::V1 { network, .. } => crate::transport::encode(*network, msg_type, payload),
            Framing::V2(transport) => transport.encode(msg_type, payload),
        };
        let wire_length = frame.len();
        self.stream.write_all(&frame).await?;
        self.traffic.record_send(wire_length, clock());
        Ok(wire_length)
    }

    async fn send_handshake_outbound(
        &mut self,
        outbound: &crate::net_processing::HandshakeOutbound,
        sent: &mut Vec<(crate::protocol::MessageType, usize)>,
    ) -> Result<(), std::io::Error> {
        match outbound {
            crate::net_processing::HandshakeOutbound::Version(payload) => {
                let len = self.send(crate::protocol::VERSION, payload).await?;
                sent.push((crate::protocol::VERSION, len));
                Ok(())
            }
            crate::net_processing::HandshakeOutbound::SendAddrV2AndVerack => {
                let len = self.send(crate::protocol::SENDADDRV2, &[]).await?;
                sent.push((crate::protocol::SENDADDRV2, len));
                let len = self.send(crate::protocol::VERACK, &[]).await?;
                sent.push((crate::protocol::VERACK, len));
                Ok(())
            }
        }
    }

    async fn send_peer_outbound(
        &mut self,
        outbound: &crate::net_processing::PeerOutbound,
    ) -> Result<(crate::protocol::MessageType, usize), RunError> {
        let (msg_type, payload) = match outbound {
            crate::net_processing::PeerOutbound::Ping(nonce) => {
                (crate::protocol::PING, nonce_payload(*nonce))
            }
            crate::net_processing::PeerOutbound::Pong(nonce) => {
                (crate::protocol::PONG, nonce_payload(*nonce))
            }
            crate::net_processing::PeerOutbound::SendHeaders => {
                (crate::protocol::SENDHEADERS, Vec::new())
            }
            crate::net_processing::PeerOutbound::GetAddr => (crate::protocol::GETADDR, Vec::new()),
            crate::net_processing::PeerOutbound::GetHeaders(get_headers) => {
                let mut payload = Vec::new();
                get_headers.encode(&mut payload);
                (crate::protocol::GETHEADERS, payload)
            }
            crate::net_processing::PeerOutbound::GetData(get_data) => {
                let mut payload = Vec::new();
                get_data.encode(&mut payload);
                (crate::protocol::GETDATA, payload)
            }
        };
        let send = self.send(msg_type, &payload);
        match tokio::time::timeout(SEND_TIMEOUT, send).await {
            Ok(Ok(wire_length)) => Ok((msg_type, wire_length)),
            Ok(Err(error)) => Err(RunError::Io(error)),
            Err(_elapsed) => Err(RunError::SendTimeout),
        }
    }

    async fn receive(&mut self) -> Result<crate::transport::Message, ReceiveError> {
        let message = match &mut self.framing {
            Framing::V1 { network, frame } => {
                let network = *network;
                loop {
                    if let Some(message) = frame.cut(network).map_err(ReceiveError::Transport)? {
                        assert!(matches!(frame, PartialFrame::Header { filled: 0, .. }));
                        break message;
                    }
                    let (missing, filled) = frame.missing();
                    assert!(!missing.is_empty());
                    let count = self.stream.read(missing).await.map_err(ReceiveError::Io)?;
                    if count == 0 {
                        return Err(ReceiveError::Closed);
                    }
                    *filled += count;
                }
            }
            Framing::V2(transport) => {
                let mut buf = [0u8; V2_READ_BUF_LEN];
                loop {
                    if let Some(message) =
                        transport.next_message().map_err(ReceiveError::Transport)?
                    {
                        break message;
                    }
                    let want = transport.next_read_len().min(buf.len());
                    assert!(want > 0);
                    let count = self
                        .stream
                        .read(&mut buf[..want])
                        .await
                        .map_err(ReceiveError::Io)?;
                    if count == 0 {
                        return Err(ReceiveError::Closed);
                    }
                    let mut slice = &buf[..count];
                    if let Some(message) = transport
                        .feed(&mut slice)
                        .map_err(ReceiveError::Transport)?
                    {
                        assert!(slice.is_empty());
                        break message;
                    }
                    assert!(slice.is_empty());
                }
            }
        };
        self.traffic.record_recv(message.wire_length(), clock());
        Ok(message)
    }
}

async fn connect_first_for_task(
    destination: &Destination,
    addresses: &Addresses,
    to_owner: &tokio::sync::mpsc::Sender<ConnToOwner>,
) -> Result<(PeerAddress, tokio::net::TcpStream), HandshakeError> {
    let Addresses { before, last } = addresses;
    assert!(before.len() < ADDRESSES_COUNT_MAX, "{}", before.len());
    let addresses_count = before.len() + 1;
    let mut throttle = DialProgressThrottle::default();
    for (index, &address) in before.iter().enumerate() {
        match connect(address).await {
            Ok(stream) => return Ok((address, stream)),
            Err(error) => {
                if throttle.should_emit(tokio::time::Instant::now()) {
                    let _ = to_owner.try_send(ConnToOwner::DialAttempt {
                        destination: destination.clone(),
                        address: address.0,
                        attempt: index + 1,
                        addresses: addresses_count,
                        error,
                    });
                }
            }
        }
    }
    match connect(*last).await {
        Ok(stream) => Ok((*last, stream)),
        Err(error) => Err(HandshakeError::Connect {
            address: last.0,
            addresses_count,
            error,
        }),
    }
}

async fn run_connection_handshake(
    address: PeerAddress,
    stream: tokio::net::TcpStream,
    try_v2: bool,
    network: crate::chainparams::Network,
    sent: &mut Vec<(crate::protocol::MessageType, usize)>,
    received: &mut Vec<(crate::protocol::MessageType, usize)>,
) -> Result<(PeerSocket, crate::protocol::Version), HandshakeError> {
    let mut socket = if try_v2 {
        match v2_handshake_stream(stream, network).await? {
            V2Attempt::Ready(stream, v2) => PeerSocket::v2(stream, v2),
            V2Attempt::FallbackV1 => {
                let v1_stream =
                    connect(address)
                        .await
                        .map_err(|error| HandshakeError::Connect {
                            address: address.0,
                            addresses_count: 1,
                            error,
                        })?;
                PeerSocket::v1(v1_stream, network)
            }
        }
    } else {
        PeerSocket::v1(stream, network)
    };
    let (mut machine, outbound) =
        crate::net_processing::HandshakeMachine::begin(address.0, timestamp(), nonce());
    socket
        .send_handshake_outbound(&outbound, sent)
        .await
        .map_err(HandshakeError::Io)?;
    loop {
        let message = socket.receive().await?;
        received.push((message.msg_type(), message.wire_length()));
        match machine
            .receive(&message)
            .map_err(HandshakeError::NetProcessing)?
        {
            crate::net_processing::HandshakeMachineStep::Wait(next) => machine = next,
            crate::net_processing::HandshakeMachineStep::Reply(next, outbound) => {
                socket
                    .send_handshake_outbound(&outbound, sent)
                    .await
                    .map_err(HandshakeError::Io)?;
                machine = next;
            }
            crate::net_processing::HandshakeMachineStep::Done(theirs, _addr_format) => {
                return Ok((socket, theirs));
            }
        }
    }
}

enum ConnLoopEvent {
    Command(Option<OwnerToConn>),
    Incoming(Result<crate::transport::Message, ReceiveError>),
}

async fn next_conn_event(
    from_owner: &mut tokio::sync::mpsc::Receiver<OwnerToConn>,
    socket: &mut PeerSocket,
) -> ConnLoopEvent {
    if let Ok(command) = from_owner.try_recv() {
        return ConnLoopEvent::Command(Some(command));
    }
    let mut cmd_fut = std::pin::pin!(from_owner.recv());
    let mut recv_fut = std::pin::pin!(socket.receive());
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(command) = cmd_fut.as_mut().poll(context) {
            return std::task::Poll::Ready(ConnLoopEvent::Command(command));
        }
        if let std::task::Poll::Ready(incoming) = recv_fut.as_mut().poll(context) {
            return std::task::Poll::Ready(ConnLoopEvent::Incoming(incoming));
        }
        std::task::Poll::Pending
    })
    .await
}

async fn run_connection(
    peer_id: crate::peer_manager::PeerId,
    destination: Destination,
    role: crate::peer_manager::PeerRole,
    network: crate::chainparams::Network,
    transport: Transport,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
    mut from_owner: tokio::sync::mpsc::Receiver<OwnerToConn>,
) {
    let resolved = match addresses(&destination, None).await {
        Ok(resolved) => resolved,
        Err(error) => {
            let _ = to_owner
                .send(ConnToOwner::DialFailed {
                    peer_id,
                    destination,
                    role,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    error: HandshakeError::Lookup(error),
                })
                .await;
            return;
        }
    };
    let (address, stream) = match connect_first_for_task(&destination, &resolved, &to_owner).await {
        Ok(connected) => connected,
        Err(error) => {
            let _ = to_owner
                .send(ConnToOwner::DialFailed {
                    peer_id,
                    destination,
                    role,
                    handshake_sent: Vec::new(),
                    handshake_received: Vec::new(),
                    error,
                })
                .await;
            return;
        }
    };
    let try_v2 = crate::transport::should_try_v2(transport, None);
    let mut handshake_sent = Vec::new();
    let mut handshake_received = Vec::new();
    let exchanged = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        run_connection_handshake(
            address,
            stream,
            try_v2,
            network,
            &mut handshake_sent,
            &mut handshake_received,
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_elapsed) => Err(HandshakeError::HandshakeTimeout),
    };
    let (mut socket, version) = match exchanged {
        Ok(ready) => ready,
        Err(error) => {
            let _ = to_owner
                .send(ConnToOwner::DialFailed {
                    peer_id,
                    destination,
                    role,
                    handshake_sent,
                    handshake_received,
                    error,
                })
                .await;
            return;
        }
    };
    let session_id = socket.session_id();
    let traffic = ConnTraffic::from(socket.traffic);
    if to_owner
        .send(ConnToOwner::Connected {
            peer_id,
            destination,
            address: address.0,
            role,
            version,
            session_id,
            handshake_sent,
            handshake_received,
            traffic,
        })
        .await
        .is_err()
    {
        return;
    }

    loop {
        match next_conn_event(&mut from_owner, &mut socket).await {
            ConnLoopEvent::Command(Some(OwnerToConn::Disconnect) | None) => return,
            ConnLoopEvent::Command(Some(OwnerToConn::Send(outbound))) => {
                match socket.send_peer_outbound(&outbound).await {
                    Ok((msg_type, wire_length)) => {
                        if to_owner
                            .send(ConnToOwner::Sent {
                                peer_id,
                                msg_type,
                                wire_length,
                                traffic: ConnTraffic::from(socket.traffic),
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(error) => {
                        let _ = to_owner
                            .send(ConnToOwner::Disconnected { peer_id, error })
                            .await;
                        return;
                    }
                }
            }
            ConnLoopEvent::Incoming(Ok(message)) => {
                if to_owner
                    .send(ConnToOwner::Message {
                        peer_id,
                        message,
                        traffic: ConnTraffic::from(socket.traffic),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            ConnLoopEvent::Incoming(Err(error)) => {
                let _ = to_owner
                    .send(ConnToOwner::Disconnected {
                        peer_id,
                        error: RunError::from(error),
                    })
                    .await;
                return;
            }
        }
    }
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    const WRITTEN_PAYLOAD_LENGTH_MAX: usize = 4096;

    #[derive(Debug, PartialEq, Eq)]
    struct FrameRead {
        messages: Vec<crate::transport::Message>,
        end: FrameEnd,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum FrameEnd {
        BytesEnded,
        Refused {
            error: crate::transport::Error,
            unread_count: usize,
        },
    }

    pub fn frame(data: &[u8]) {
        let Some((sizes_count, rest)) = data.split_first() else {
            return;
        };
        let (sizes, stream) = rest.split_at(rest.len().min(usize::from(*sizes_count)));

        let whole = frame_read(stream, std::iter::empty());
        assert_eq!(
            frame_read(stream, std::iter::repeat(std::num::NonZeroUsize::MIN)),
            whole
        );
        let read_sizes = sizes
            .iter()
            .map(|size_byte| std::num::NonZeroUsize::MIN.saturating_add(usize::from(*size_byte)));
        assert_eq!(frame_read(stream, read_sizes.clone()), whole);

        let encoded: Vec<u8> = whole
            .messages
            .iter()
            .flat_map(|message| {
                crate::transport::encode(NETWORK, message.msg_type(), message.payload())
            })
            .collect();
        assert!(stream.starts_with(&encoded));

        let payload = &stream[..stream.len().min(WRITTEN_PAYLOAD_LENGTH_MAX)];
        let written = crate::transport::encode(NETWORK, crate::protocol::VERACK, payload);
        let read = frame_read(&written, read_sizes);
        assert_eq!(read.end, FrameEnd::BytesEnded);
        let [message] = read.messages.as_slice() else {
            panic!("one frame gives {} messages", read.messages.len());
        };
        assert_eq!(message.msg_type(), crate::protocol::VERACK);
        assert_eq!(message.payload(), payload);
    }

    fn frame_read(
        stream: &[u8],
        mut read_sizes: impl Iterator<Item = std::num::NonZeroUsize>,
    ) -> FrameRead {
        let mut frame = super::PartialFrame::new();
        let mut messages = Vec::new();
        let mut unread = stream;
        let end = loop {
            match frame.cut(NETWORK) {
                Ok(Some(message)) => {
                    assert!(matches!(
                        frame,
                        super::PartialFrame::Header { filled: 0, .. }
                    ));
                    messages.push(message);
                }
                Ok(None) if unread.is_empty() => break FrameEnd::BytesEnded,
                Ok(None) => {
                    let (missing, filled) = frame.missing();
                    assert!(!missing.is_empty());
                    let size = read_sizes.next().unwrap_or(std::num::NonZeroUsize::MAX);
                    let count = size.get().min(missing.len()).min(unread.len());
                    let (read, rest) = unread.split_at(count);
                    missing[..count].copy_from_slice(read);
                    *filled += count;
                    unread = rest;
                }
                Err(error) => {
                    break FrameEnd::Refused {
                        error,
                        unread_count: unread.len(),
                    };
                }
            }
        };
        FrameRead { messages, end }
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::{Decode, Encode};
    use std::io::{Read, Write};

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn destination(peer: std::net::SocketAddr) -> super::Destination {
        super::Destination::Address(super::PeerAddress::new(peer).unwrap())
    }

    fn peer_addresses(addresses: &[std::net::SocketAddr]) -> Vec<super::PeerAddress> {
        let peer_address = |address| super::PeerAddress::new(address).unwrap();
        addresses.iter().copied().map(peer_address).collect()
    }

    fn dial(addresses: &[std::net::SocketAddr]) -> super::Addresses {
        let mut before = peer_addresses(addresses);
        let last = before.pop().unwrap();
        super::Addresses { before, last }
    }

    fn dialed(addresses: super::Addresses) -> Vec<super::PeerAddress> {
        let super::Addresses { mut before, last } = addresses;
        before.push(last);
        before
    }

    fn read_frame(stream: &mut std::net::TcpStream) -> Vec<u8> {
        read_frame_on(stream, crate::chainparams::Network::Regtest)
    }

    fn read_frame_on(
        stream: &mut std::net::TcpStream,
        network: crate::chainparams::Network,
    ) -> Vec<u8> {
        let mut frame = vec![0; crate::transport::MESSAGE_HEADER_SIZE];
        stream.read_exact(&mut frame).unwrap();
        let header = frame.first_chunk().unwrap();
        let header = crate::transport::decode_header(network, header).unwrap();
        let mut payload = vec![0; header.payload_length()];
        stream.read_exact(&mut payload).unwrap();
        frame.extend(payload);
        frame
    }

    fn read_message(stream: &mut std::net::TcpStream) -> crate::transport::Message {
        let frame = read_frame(stream);
        let (header, payload) = frame.split_first_chunk().unwrap();
        let header =
            crate::transport::decode_header(crate::chainparams::Network::Regtest, header).unwrap();
        crate::transport::check_payload(header, payload.to_vec()).unwrap()
    }

    fn accept_handshake(listener: &std::net::TcpListener) -> std::net::TcpStream {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        read_frame(&mut stream);
        stream
            .write_all(&crate::fixtures::hex(crate::fixtures::VERSION_FRAME))
            .unwrap();
        read_empty(&mut stream, crate::protocol::SENDADDRV2);
        read_empty(&mut stream, crate::protocol::VERACK);
        stream
            .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
            .unwrap();
        stream
    }

    fn accept_sync(listener: &std::net::TcpListener) -> std::net::TcpStream {
        let mut stream = accept_handshake(listener);
        read_empty(&mut stream, crate::protocol::GETADDR);
        stream
    }

    fn read_empty(stream: &mut std::net::TcpStream, msg_type: crate::protocol::MessageType) {
        let message = read_message(stream);
        assert_eq!(message.msg_type(), msg_type);
        assert!(message.payload().is_empty());
    }

    fn assert_ping(message: &crate::transport::Message) {
        assert_eq!(message.msg_type(), crate::protocol::PING);
        assert_eq!(message.payload().len(), size_of::<u64>());
    }

    fn read_first_get_headers(stream: &mut std::net::TcpStream) {
        assert_eq!(
            read_frame(stream),
            crate::fixtures::hex(crate::fixtures::GETHEADERS_FRAME)
        );
    }

    fn read_send_headers(stream: &mut std::net::TcpStream) {
        let send_headers = read_message(stream);
        assert_eq!(send_headers.msg_type(), crate::protocol::SENDHEADERS);
        assert!(send_headers.payload().is_empty());
    }

    fn empty_headers_frame() -> Vec<u8> {
        crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &[0],
        )
    }

    #[test]
    fn their_version_gets_our_sendaddrv2_and_verack() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_frame(&mut stream);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERSION_FRAME))
                .unwrap();
            read_empty(&mut stream, crate::protocol::SENDADDRV2);
            let verack = read_frame(&mut stream);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
                .unwrap();
            verack
        });

        let result = block_on(super::handshake(
            &destination(peer),
            super::Transport::V1Only,
            None,
            &mut chain,
            &metrics,
        ));
        let verack = peer_thread.join().unwrap();
        assert_eq!(verack, crate::fixtures::hex(crate::fixtures::VERACK_FRAME));
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn our_version_has_the_local_clock_in_seconds() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_message(&mut stream)
        });

        let seconds = || {
            let elapsed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            i64::try_from(elapsed.as_secs()).unwrap()
        };
        let before = seconds();
        let _closed = block_on(super::handshake(
            &destination(peer),
            super::Transport::V1Only,
            None,
            &mut chain,
            &metrics,
        ));
        let after = seconds();
        let message = peer_thread.join().unwrap();
        assert_eq!(message.msg_type(), crate::protocol::VERSION);
        let ours = crate::protocol::Version::decode(&mut message.payload()).unwrap();
        assert!(
            (before..=after).contains(&ours.timestamp),
            "{before} {} {after}",
            ours.timestamp
        );
    }

    #[test]
    fn silent_peer_is_handshake_timeout() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let (result, elapsed) = block_on(async {
            let stream = tokio::net::TcpStream::connect(peer).await.unwrap();
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let result = super::handshake_stream(
                super::PeerAddress::new(peer).unwrap(),
                stream,
                super::Transport::V1Only,
                None,
                true,
                super::Misbehavior::Manual,
                &mut chain,
                &metrics,
            )
            .await;
            (result, start.elapsed())
        });
        assert!(
            matches!(result, Err(super::HandshakeError::HandshakeTimeout)),
            "{result:?}"
        );
        assert_eq!(elapsed.as_secs(), super::HANDSHAKE_TIMEOUT.as_secs());
    }

    #[test]
    fn silent_peer_after_our_getheaders_is_headers_timeout() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            rest
        });

        let (result, elapsed) = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let result = connection.sync().await;
            (result, start.elapsed())
        });
        let rest = peer_thread.join().unwrap();
        assert!(rest.is_empty(), "{rest:?}");
        assert!(
            matches!(
                result,
                Err(super::RunError::NetProcessing(
                    crate::net_processing::PeerError::HeadersTimeout
                ))
            ),
            "{result:?}"
        );
        assert_eq!(
            elapsed.as_secs(),
            std::time::Duration::from_mins(2).as_secs()
        );
    }

    #[test]
    fn header_far_after_the_local_clock_ends_the_connection() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            let genesis = crate::chainparams::Network::Regtest.genesis();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: genesis.hash(),
                time: u32::MAX,
                ..genesis
            });
            let frame = crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::HEADERS,
                &crate::fixtures::headers_payload_with(&[header]),
            );
            stream.write_all(&frame).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
        });

        let result = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            connection.sync().await
        });
        peer_thread.join().unwrap();
        assert!(
            matches!(
                result,
                Err(super::RunError::NetProcessing(
                    crate::net_processing::PeerError::Extend(crate::chain::ExtendError::TimeTooNew)
                ))
            ),
            "{result:?}"
        );
    }

    fn invalid_header_peer(listener: &std::net::TcpListener) {
        let mut stream = accept_sync(listener);
        assert_ping(&read_message(&mut stream));
        read_first_get_headers(&mut stream);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let header = crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            time: genesis.time + 1,
            bits: 0x1d00_ffff,
            ..genesis
        };
        let frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&[header]),
        );
        stream.write_all(&frame).unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
    }

    #[test]
    fn invalid_header_from_a_peer_that_is_not_manual_discourages_its_address() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mut discouraged = crate::misbehavior::Discouraged::new();
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || invalid_header_peer(&listener));

        let result = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                Some(&mut discouraged),
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            connection.sync().await.map(|_synced| ())
        });
        peer_thread.join().unwrap();
        assert!(
            matches!(
                result,
                Err(super::RunError::NetProcessing(
                    crate::net_processing::PeerError::Extend(
                        crate::chain::ExtendError::ProofOfWork
                    )
                ))
            ),
            "{result:?}"
        );
        assert!(discouraged.contains(peer.ip()));
    }

    #[test]
    fn oversized_message_in_the_handshake_discourages_the_address() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let mut discouraged = crate::misbehavior::Discouraged::new();
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_frame(&mut stream);
            let mut frame = crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::PING,
                &[],
            );
            frame[16..20]
                .copy_from_slice(&(crate::transport::PAYLOAD_LENGTH_MAX + 1).to_le_bytes());
            stream.write_all(&frame).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
        });

        let result = block_on(async {
            let stream = tokio::net::TcpStream::connect(peer).await.unwrap();
            super::handshake_stream(
                super::PeerAddress::new(peer).unwrap(),
                stream,
                super::Transport::V1Only,
                None,
                true,
                super::Misbehavior::Discouraging {
                    ip: peer.ip(),
                    discouraged: &mut discouraged,
                },
                &mut chain,
                &metrics,
            )
            .await
            .map(|_connection| ())
        });
        peer_thread.join().unwrap();
        assert!(
            matches!(
                result,
                Err(super::HandshakeError::Transport(
                    crate::transport::Error::TooLarge(_)
                ))
            ),
            "{result:?}"
        );
        assert!(discouraged.contains(peer.ip()));
    }

    #[test]
    fn sync_that_ends_below_the_minimum_of_the_network_ends_the_connection() {
        let network = crate::chainparams::Network::Signet;
        let mut chain = crate::chain::Chain::new(network);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let frame =
                |msg_type, payload: &[u8]| crate::transport::encode(network, msg_type, payload);
            let replies = [
                Some(frame(
                    crate::protocol::VERSION,
                    &crate::fixtures::version_payload(),
                )),
                None,
                Some(frame(crate::protocol::VERACK, &[])),
                None,
                None,
                Some(frame(crate::protocol::HEADERS, &[0])),
            ];
            let mut msg_types = Vec::new();
            for reply in replies {
                let ours = read_frame_on(&mut stream, network);
                let msg_type: [u8; crate::protocol::MESSAGE_TYPE_SIZE] =
                    ours[4..16].try_into().unwrap();
                msg_types.push(msg_type);
                if let Some(reply) = reply {
                    stream.write_all(&reply).unwrap();
                }
            }
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            msg_types
        });

        let result = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            connection.sync().await
        });
        let expected = [
            crate::protocol::VERSION,
            crate::protocol::SENDADDRV2,
            crate::protocol::VERACK,
            crate::protocol::GETADDR,
            crate::protocol::PING,
            crate::protocol::GETHEADERS,
        ]
        .map(|msg_type| *msg_type.as_bytes());
        assert_eq!(peer_thread.join().unwrap(), expected);
        assert!(
            matches!(
                result,
                Err(super::RunError::NetProcessing(
                    crate::net_processing::PeerError::ChainWorkTooLow
                ))
            ),
            "{result:?}"
        );
    }

    fn scrape(metrics: &crate::metrics::Metrics) -> String {
        block_on(async {
            let listener = crate::metrics::Metrics::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let mut serve = std::pin::pin!(metrics.serve(listener));
            let mut client = std::pin::pin!(async {
                let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
                tokio::io::AsyncWriteExt::write_all(
                    &mut client,
                    b"GET /metrics HTTP/1.1\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
                let mut received = String::new();
                tokio::io::AsyncReadExt::read_to_string(&mut client, &mut received)
                    .await
                    .unwrap();
                received
            });
            std::future::poll_fn(|context| {
                if let std::task::Poll::Ready(received) = client.as_mut().poll(context) {
                    return std::task::Poll::Ready(received);
                }
                match serve.as_mut().poll(context) {
                    std::task::Poll::Ready(never) => match never {},
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            })
            .await
        })
    }

    #[test]
    fn handshake_on_a_chain_below_the_minimum_sets_the_chain_height_of_genesis_in_the_metrics() {
        let network = crate::chainparams::Network::Mainnet;
        let mut chain = crate::chain::Chain::new(network);
        let block_1 = crate::fixtures::header(crate::fixtures::MAINNET_BLOCK_1);
        let extended = chain.extend(
            crate::fixtures::headers_batch(&[block_1]),
            crate::fixtures::CLOCK,
        );
        assert_eq!(extended, Ok(()));
        let metrics = crate::metrics::Metrics::new(&chain);
        assert!(scrape(&metrics).contains("elo_header_chain_height 1\n"));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_frame_on(&mut stream, network);
        });

        let result = block_on(super::handshake(
            &destination(peer),
            super::Transport::V1Only,
            None,
            &mut chain,
            &metrics,
        ));
        peer_thread.join().unwrap();
        assert!(result.is_err(), "{result:?}");
        let text = scrape(&metrics);
        assert!(text.contains("elo_header_chain_height 0\n"), "{text}");
        assert!(text.contains("elo_header_presync_height 0\n"), "{text}");
        assert!(text.contains("elo_header_redownload_height 0\n"), "{text}");
        for download in ["presync", "redownload"] {
            let line = format!("elo_header_low_work_download{{download=\"{download}\"}} 0\n");
            assert!(text.contains(&line), "{line}: {text}");
        }
    }

    #[test]
    fn silent_peer_after_our_getdata_is_block_timeout_and_a_valid_block_is_an_event() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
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
        let header_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase.txid().to_byte_array(),
            time: genesis.time + 1,
            ..genesis
        });
        let header_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            prev: header_1.hash(),
            time: header_1.time + 1,
            ..header_1
        });
        let block_1 = crate::block::Block {
            header: header_1,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        };
        let mut block_1_payload = Vec::new();
        crate::serialize::Encode::encode(&block_1, &mut block_1_payload);
        let headers_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&[header_1, header_2]),
        );
        let block_1_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::BLOCK,
            &block_1_payload,
        );
        let expected_getdata = {
            let mut payload = Vec::new();
            crate::protocol::GetData::witness_blocks(header_1.hash(), vec![header_2.hash()])
                .encode(&mut payload);
            crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::GETDATA,
                &payload,
            )
        };

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&headers_frame).unwrap();
            read_send_headers(&mut stream);
            let getdata = read_frame(&mut stream);
            stream.write_all(&block_1_frame).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            (getdata, rest)
        });

        let (event, error, elapsed) = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let (synced, _tip) = connection.sync().await.unwrap();
            let (synced, event) = synced.next().await.unwrap();
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let mut synced = synced;
            let mut saw_block_stall = false;
            let error = loop {
                match synced.next().await {
                    Ok((next, super::Event::Stall(stall))) => {
                        if stall.kind() == super::StallKind::Block {
                            saw_block_stall = true;
                        }
                        synced = next;
                    }
                    Ok((_, other)) => panic!("unexpected event before timeout: {other:?}"),
                    Err(error) => break error,
                }
            };
            assert!(saw_block_stall);
            (event, error, start.elapsed())
        });
        let (getdata, rest) = peer_thread.join().unwrap();
        assert_eq!(getdata, expected_getdata);
        assert!(rest.is_empty(), "{rest:?}");
        let super::Event::Block(block) = event else {
            panic!("{event:?}");
        };
        assert_eq!(block.height(), std::num::NonZeroUsize::MIN);
        assert_eq!(block.hash(), header_1.hash());
        assert_eq!(block.transactions_count().get(), 1);
        assert!(
            matches!(
                error,
                super::RunError::NetProcessing(crate::net_processing::PeerError::BlockTimeout)
            ),
            "{error:?}"
        );
        assert_eq!(
            elapsed.as_secs(),
            std::time::Duration::from_mins(10).as_secs()
        );
    }

    #[test]
    fn silent_peer_after_the_sync_is_ping_timeout() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            let ping = read_message(&mut stream);
            read_first_get_headers(&mut stream);
            stream.write_all(&empty_headers_frame()).unwrap();
            read_send_headers(&mut stream);
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            (ping, rest)
        });

        let (error, elapsed) = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let start = tokio::time::Instant::now();
            let (synced, _tip) = connection.sync().await.unwrap();
            tokio::time::pause();
            let (synced, stall) = synced.next().await.unwrap();
            assert!(
                matches!(
                    stall,
                    super::Event::Stall(warning) if warning.kind() == super::StallKind::Ping
                ),
                "{stall:?}"
            );
            let error = synced.next().await.unwrap_err();
            (error, start.elapsed())
        });
        let (ping, rest) = peer_thread.join().unwrap();
        assert_ping(&ping);
        assert!(rest.is_empty(), "{rest:?}");
        assert!(
            matches!(
                error,
                super::RunError::NetProcessing(crate::net_processing::PeerError::PingTimeout)
            ),
            "{error:?}"
        );
        assert_eq!(
            elapsed.as_secs(),
            std::time::Duration::from_mins(20).as_secs()
        );
    }

    #[test]
    fn empty_announcement_after_the_sync_does_not_give_the_tip_again() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let headers = crate::fixtures::headers_on_genesis(1);
        let announcement = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&headers),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&empty_headers_frame()).unwrap();
            read_send_headers(&mut stream);
            let mut frames = empty_headers_frame();
            frames.extend(announcement);
            stream.write_all(&frames).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            rest
        });

        let (synced_tip, next_tip) = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let (synced, synced_tip) = connection.sync().await.unwrap();
            let (_synced, super::Event::Tip(next_tip)) = synced.next().await.unwrap() else {
                panic!("not a tip");
            };
            (synced_tip, next_tip)
        });
        let rest = peer_thread.join().unwrap();
        assert!(rest.is_empty(), "{rest:?}");
        assert_eq!(synced_tip.height(), 0);
        assert_eq!(next_tip.height(), 1);
        assert_eq!(next_tip.hash(), headers[0].hash());
    }

    #[test]
    fn addresses_in_and_after_the_sync_count_in_the_metrics_until_one_message_has_too_many() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let frame = |msg_type, payload: &[u8]| {
            crate::transport::encode(crate::chainparams::Network::Regtest, msg_type, payload)
        };
        let v1_payload = |count: usize| {
            let mut payload = Vec::new();
            crate::serialize::write_compact_size(&mut payload, count);
            for _ in 0..count {
                payload.extend([0; size_of::<u32>() + size_of::<u64>()]);
                payload.extend(
                    std::net::Ipv4Addr::new(1, 2, 3, 4)
                        .to_ipv6_mapped()
                        .octets(),
                );
                payload.extend(8333_u16.to_be_bytes());
            }
            payload
        };
        let mut addrv2 = vec![3];
        for last in 1..=3 {
            addrv2.extend([0, 0, 0, 0, 1, 1, 4, 1, 2, 3, last, 0x20, 0x8d]);
        }
        let mut in_sync = frame(crate::protocol::ADDR, &v1_payload(1_000));
        in_sync.extend(frame(crate::protocol::ADDRV2, &addrv2));
        in_sync.extend(empty_headers_frame());
        let mut after_sync = frame(crate::protocol::ADDR, &v1_payload(1));
        after_sync.extend(frame(crate::protocol::ADDR, &[0xfd, 0xe9, 0x03]));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&in_sync).unwrap();
            read_send_headers(&mut stream);
            stream.write_all(&after_sync).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            rest
        });

        let mut sync_received = Vec::new();
        let mut after_received = Vec::new();
        let result = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let (synced, _tip) = connection
                .sync_with_handlers(
                    |_| Ok::<(), std::convert::Infallible>(()),
                    |_| Ok(()),
                    |addrs| sync_received.extend_from_slice(addrs),
                    |_| {},
                )
                .await
                .unwrap()
                .unwrap();
            synced
                .next_with_addresses(|addrs| after_received.extend_from_slice(addrs))
                .await
        });
        assert_eq!(sync_received.len(), 1_001);
        assert_eq!(
            sync_received[1_000],
            super::ReceivedAddr {
                addr: std::net::SocketAddr::from(([1, 2, 3, 1], 8333)),
                services: 1,
                time: 0,
            }
        );
        assert!(after_received.is_empty());
        let rest = peer_thread.join().unwrap();
        assert!(rest.is_empty(), "{rest:?}");
        assert!(
            matches!(
                result,
                Err(super::RunError::Addr(
                    crate::addr_relay::AddrError::TooMany(1_001)
                ))
            ),
            "{result:?}"
        );
        let text = scrape(&metrics);
        for line in [
            "elo_peer_addresses_total{outcome=\"accepted\"} 1001\n",
            "elo_peer_addresses_total{outcome=\"rate_limited\"} 3\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
    }

    #[test]
    fn anchor_is_block_relay_only_with_no_getaddr_and_its_addresses_ignored() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let mut discouraged = crate::misbehavior::Discouraged::new();
        let mut frames = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::ADDR,
            &[0],
        );
        frames.extend(crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::ADDRV2,
            &[0xfd, 0xe9, 0x03],
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_handshake(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&frames).unwrap();
        });

        let result = block_on(async {
            let (connection, _theirs) = super::handshake(
                &super::Destination::Anchor(super::PeerAddress::new(peer).unwrap()),
                super::Transport::V1Only,
                Some(&mut discouraged),
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            connection.sync().await.map(|_| ())
        });
        peer_thread.join().unwrap();
        assert!(
            matches!(
                result,
                Err(super::RunError::Addr(
                    crate::addr_relay::AddrError::TooMany(1_001)
                ))
            ),
            "{result:?}"
        );
        assert!(discouraged.contains(peer.ip()));
        let text = scrape(&metrics);
        for line in [
            "elo_peer_received_messages_total{command=\"addr\"} 1\n",
            "elo_peer_sent_messages_total{command=\"getaddr\"} 0\n",
            "elo_peer_addresses_total{outcome=\"accepted\"} 0\n",
            "elo_peer_addresses_total{outcome=\"rate_limited\"} 0\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
    }

    #[test]
    fn handshake_tracks_peer_sendaddrv2_and_outbound_ignores_getaddr() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let getaddr_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::GETADDR,
            &[],
        );
        let sendaddrv2_frame = crate::fixtures::hex(crate::fixtures::SENDADDRV2_FRAME);
        let mut in_sync = getaddr_frame.clone();
        in_sync.extend(empty_headers_frame());
        let ping_nonce = 0x1234_5678_9abc_def0_u64;
        let mut after_sync = getaddr_frame;
        after_sync.extend(crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::PING,
            &ping_nonce.to_le_bytes(),
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_frame(&mut stream);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERSION_FRAME))
                .unwrap();
            stream.write_all(&sendaddrv2_frame).unwrap();
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
                .unwrap();
            read_empty(&mut stream, crate::protocol::SENDADDRV2);
            read_empty(&mut stream, crate::protocol::VERACK);
            read_empty(&mut stream, crate::protocol::GETADDR);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&in_sync).unwrap();
            read_send_headers(&mut stream);
            stream.write_all(&after_sync).unwrap();
            let pong = read_message(&mut stream);
            assert_eq!(pong.msg_type(), crate::protocol::PONG);
            assert_eq!(pong.payload(), ping_nonce.to_le_bytes());
        });

        let result = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            assert_eq!(
                connection.peer_addr_format(),
                crate::addr_relay::AddrFormat::V2
            );
            let (synced, _tip) = connection.sync().await.unwrap();
            synced.next().await
        });
        peer_thread.join().unwrap();
        assert!(matches!(result, Err(super::RunError::Closed)), "{result:?}");

        let text = scrape(&metrics);
        for line in [
            "elo_peer_received_messages_total{command=\"getaddr\"} 2\n",
            "elo_peer_sent_messages_total{command=\"addr\"} 0\n",
            "elo_peer_sent_messages_total{command=\"addrv2\"} 0\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }

        let listener_v1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_v1 = listener_v1.local_addr().unwrap();
        let peer_v1_thread = std::thread::spawn(move || {
            let _stream = accept_handshake(&listener_v1);
        });
        let format_v1 = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer_v1),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            connection.peer_addr_format()
        });
        peer_v1_thread.join().unwrap();
        assert_eq!(format_v1, crate::addr_relay::AddrFormat::V1);
    }

    #[test]
    fn pong_moves_the_next_ping_to_ping_interval_after_the_last() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            let first = read_message(&mut stream);
            read_first_get_headers(&mut stream);
            let mut frames = crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::PONG,
                first.payload(),
            );
            frames.extend(empty_headers_frame());
            stream.write_all(&frames).unwrap();
            read_send_headers(&mut stream);
            let second = read_message(&mut stream);
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            (first, second, rest)
        });

        let (error, elapsed) = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let start = tokio::time::Instant::now();
            let (synced, _tip) = connection.sync().await.unwrap();
            tokio::time::pause();
            let (synced, stall) = synced.next().await.unwrap();
            assert!(
                matches!(
                    stall,
                    super::Event::Stall(warning) if warning.kind() == super::StallKind::Ping
                ),
                "{stall:?}"
            );
            let error = synced.next().await.unwrap_err();
            (error, start.elapsed())
        });
        let (first, second, rest) = peer_thread.join().unwrap();
        assert_ping(&first);
        assert_ping(&second);
        assert_ne!(second.payload(), first.payload());
        assert!(rest.is_empty(), "{rest:?}");
        assert!(
            matches!(
                error,
                super::RunError::NetProcessing(crate::net_processing::PeerError::PingTimeout)
            ),
            "{error:?}"
        );
        assert_eq!(
            elapsed.as_secs(),
            std::time::Duration::from_mins(2 + 20).as_secs()
        );
    }

    #[test]
    fn peer_that_stops_reading_is_send_timeout() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || accept_handshake(&listener));

        let (result, elapsed) = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let _stream = peer_thread.join().unwrap();
            let stream = &connection.socket.stream;
            stream.writable().await.unwrap();
            let filler = [0; 1 << 16];
            let full = loop {
                if let Err(error) = stream.try_write(&filler) {
                    break error;
                }
            };
            assert_eq!(full.kind(), std::io::ErrorKind::WouldBlock);
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let sync = connection.sync();
            let result = tokio::time::timeout(std::time::Duration::from_mins(30), sync).await;
            (result, start.elapsed())
        });
        assert!(
            matches!(result, Ok(Err(super::RunError::SendTimeout))),
            "{result:?}"
        );
        assert_eq!(elapsed.as_secs(), super::SEND_TIMEOUT.as_secs());
    }

    #[test]
    fn peer_that_closes_inside_a_frame_is_closed() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_frame(&mut stream);
            let frame = crate::fixtures::hex(crate::fixtures::VERSION_FRAME);
            stream.write_all(&frame[..frame.len() - 1]).unwrap();
        });

        let result = block_on(super::handshake(
            &destination(peer),
            super::Transport::V1Only,
            None,
            &mut chain,
            &metrics,
        ));
        peer_thread.join().unwrap();
        assert!(
            matches!(result, Err(super::HandshakeError::Closed)),
            "{result:?}"
        );
    }

    #[test]
    fn frame_split_by_a_timeout_is_received_whole() {
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let (first_sent, first_sent_receiver) = std::sync::mpsc::channel();
        let (timed_out, timed_out_receiver) = std::sync::mpsc::channel();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut first = crate::fixtures::hex(crate::fixtures::VERSION_FRAME);
            let rest = first.split_off(first.len() / 2);
            stream.write_all(&first).unwrap();
            first_sent.send(()).unwrap();
            timed_out_receiver.recv().unwrap();
            stream.write_all(&rest).unwrap();
        });

        let (timeout, message) = block_on(async {
            let stream = tokio::net::TcpStream::connect(peer).await.unwrap();
            let mut socket =
                super::Socket::v1(stream, crate::chainparams::Network::Regtest, &metrics);
            first_sent_receiver.recv().unwrap();
            tokio::time::pause();
            let receive = socket.receive();
            let timeout = tokio::time::timeout(std::time::Duration::from_secs(1), receive).await;
            timed_out.send(()).unwrap();
            let message = socket.receive().await;
            (timeout, message)
        });
        peer_thread.join().unwrap();
        assert!(timeout.is_err(), "{timeout:?}");
        let message = message.unwrap();
        assert_eq!(message.msg_type(), crate::protocol::VERSION);
        assert_eq!(message.payload(), crate::fixtures::version_payload());
    }

    #[test]
    fn ping_in_one_write_with_their_verack_gets_a_pong() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_frame(&mut stream);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERSION_FRAME))
                .unwrap();
            read_empty(&mut stream, crate::protocol::SENDADDRV2);
            read_empty(&mut stream, crate::protocol::VERACK);
            let mut frames = crate::fixtures::hex(crate::fixtures::VERACK_FRAME);
            frames.extend(crate::fixtures::hex(crate::fixtures::PING_FRAME));
            stream.write_all(&frames).unwrap();
            read_empty(&mut stream, crate::protocol::GETADDR);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            read_frame(&mut stream)
        });

        let result = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            connection.sync().await
        });
        let pong = peer_thread.join().unwrap();
        let mut expected = crate::fixtures::hex(crate::fixtures::PING_FRAME);
        let msg_type =
            crate::chainparams::MAGIC_SIZE..crate::chainparams::MAGIC_SIZE + "ping".len();
        assert_eq!(&expected[msg_type.clone()], b"ping");
        expected[msg_type].copy_from_slice(b"pong");
        assert_eq!(pong, expected);
        assert!(matches!(result, Err(super::RunError::Closed)), "{result:?}");
    }

    #[test]
    fn refused_connect_is_connect_error() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let peer = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let result = block_on(super::handshake(
            &destination(peer),
            super::Transport::V1Only,
            None,
            &mut chain,
            &metrics,
        ));
        let Err(error) = result else {
            panic!("{result:?}");
        };
        let super::HandshakeError::Connect {
            address,
            addresses_count,
            error: super::ConnectError::Io(io),
        } = &error
        else {
            panic!("{error:?}");
        };
        assert_eq!(io.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(*address, peer);
        assert_eq!(*addresses_count, 1);
        let text = error.to_string();
        assert!(text.starts_with(&format!("connect to {peer}: ")), "{text}");
    }

    #[test]
    fn connect_takes_the_first_address_that_takes_it() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listening = listener.local_addr().unwrap();
        let refused = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        for addresses in [[refused, listening], [listening, refused]] {
            let (address, _stream) = block_on(super::connect_first(&dial(&addresses), |_| {
                Ok::<(), std::io::Error>(())
            }))
            .unwrap()
            .unwrap();
            assert_eq!(address.0, listening, "{addresses:?}");
        }
    }

    #[test]
    fn connect_to_no_address_gives_the_last_one_and_the_count() {
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let last = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addresses = [first.local_addr().unwrap(), last.local_addr().unwrap()];
        drop((first, last));

        let result = block_on(super::connect_first(&dial(&addresses), |_| {
            Ok::<(), std::io::Error>(())
        }))
        .unwrap();
        let Err(error) = result else {
            panic!("{result:?}");
        };
        let super::HandshakeError::Connect {
            address,
            addresses_count,
            error: super::ConnectError::Io(_),
        } = &error
        else {
            panic!("{error:?}");
        };
        assert_eq!(*address, addresses[1]);
        assert_eq!(*addresses_count, 2);
        let text = error.to_string();
        let expected = format!("connect to {}, the last of 2 addresses: ", addresses[1]);
        assert!(text.starts_with(&expected), "{text}");
    }

    #[test]
    fn name_order_drops_the_answers_that_name_no_peer_and_keeps_at_most_the_count_max() {
        let unspecified = [
            std::net::SocketAddr::from(([0, 0, 0, 0], 1)),
            std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 1)),
            std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED.to_ipv6_mapped(), 1)),
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        ];
        let result = super::name_order(unspecified, None);
        assert!(
            matches!(result, Err(super::LookupError::Empty)),
            "{result:?}"
        );

        let answers: Vec<std::net::SocketAddr> = (1..=super::ADDRESSES_COUNT_MAX + 1)
            .map(|port| std::net::SocketAddr::from(([127, 0, 0, 1], u16::try_from(port).unwrap())))
            .collect();
        let kept = super::name_order(unspecified.into_iter().chain(answers.iter().copied()), None);
        let mut kept = dialed(kept.unwrap());
        kept.sort_unstable_by_key(|address| address.0);
        assert_eq!(kept, peer_addresses(&answers[..super::ADDRESSES_COUNT_MAX]));
    }

    #[test]
    fn name_order_keeps_each_address_one_time() {
        let first = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let second = std::net::SocketAddr::from(([127, 0, 0, 1], 2));
        let addresses = super::name_order([first, second, first, first], None).unwrap();
        let mut kept = dialed(addresses);
        kept.sort_unstable_by_key(|address| address.0);
        assert_eq!(kept, peer_addresses(&[first, second]));
    }

    #[test]
    fn lookup_gives_the_addresses_of_a_name_with_the_port() {
        let name = super::Name::new("localhost").unwrap();
        let answers = block_on(super::lookup(&name.0, std::num::NonZeroU16::MIN)).unwrap();
        let addresses = super::name_order(answers, None).unwrap();
        for super::PeerAddress(address) in dialed(addresses) {
            assert!(address.ip().is_loopback(), "{address}");
            assert_eq!(address.port(), 1, "{address}");
        }
    }

    #[test]
    fn seed_order_keeps_at_most_the_seed_count_max_of_the_routable_answers() {
        let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let result = super::seed_order([loopback], None);
        assert!(
            matches!(result, Err(super::LookupError::Empty)),
            "{result:?}"
        );

        let answers: Vec<std::net::SocketAddr> = (1..=super::SEED_ADDRESSES_COUNT_MAX + 1)
            .map(|port| std::net::SocketAddr::from(([1, 1, 1, 1], u16::try_from(port).unwrap())))
            .collect();
        let kept = super::seed_order([loopback].into_iter().chain(answers.iter().copied()), None);
        let mut kept = dialed(kept.unwrap());
        kept.sort_unstable_by_key(|address| address.0);
        assert_eq!(
            kept,
            peer_addresses(&answers[..super::SEED_ADDRESSES_COUNT_MAX])
        );
    }

    #[test]
    fn seed_order_drops_a_discouraged_address() {
        let kept = std::net::SocketAddr::from(([1, 1, 1, 1], 8333));
        let dropped = std::net::SocketAddr::from(([1, 1, 1, 2], 8333));
        let mut discouraged = crate::misbehavior::Discouraged::new();
        discouraged.punish(
            dropped.ip(),
            Some(crate::misbehavior::Violation::InvalidHeader),
        );
        let addresses = super::seed_order([kept, dropped], Some(&discouraged)).unwrap();
        assert_eq!(dialed(addresses), peer_addresses(&[kept]));
        let addresses = super::name_order([kept, dropped], Some(&discouraged)).unwrap();
        assert_eq!(dialed(addresses), peer_addresses(&[kept]));
        let peer = super::PeerAddress::new(dropped).unwrap();
        for destination in [
            super::Destination::Address(peer),
            super::Destination::Anchor(peer),
        ] {
            assert!(matches!(
                block_on(super::addresses(&destination, Some(&discouraged))),
                Err(super::LookupError::Empty)
            ));
            assert_eq!(
                block_on(super::addresses(&destination, None)).unwrap().last,
                peer
            );
        }
        let result = super::seed_order([dropped], Some(&discouraged));
        assert!(
            matches!(result, Err(super::LookupError::Empty)),
            "{result:?}"
        );
    }

    #[test]
    fn routable_is_each_address_but_this_host_private_networks_links_and_test_ranges() {
        let v4 = |a, b, c, d| std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d));
        let v6 = |text: &str| std::net::IpAddr::V6(text.parse().unwrap());
        for (ip, routable) in [
            (v4(0, 0, 0, 1), false),
            (v4(0, 255, 255, 255), false),
            (v4(1, 0, 0, 0), true),
            (v4(9, 255, 255, 255), true),
            (v4(10, 0, 0, 0), false),
            (v4(10, 255, 255, 255), false),
            (v4(11, 0, 0, 0), true),
            (v4(100, 63, 255, 255), true),
            (v4(100, 64, 0, 0), false),
            (v4(100, 127, 255, 255), false),
            (v4(100, 128, 0, 0), true),
            (v4(126, 255, 255, 255), true),
            (v4(127, 0, 0, 0), false),
            (v4(127, 255, 255, 255), false),
            (v4(128, 0, 0, 0), true),
            (v4(169, 253, 255, 255), true),
            (v4(169, 254, 0, 0), false),
            (v4(169, 254, 255, 255), false),
            (v4(169, 255, 0, 0), true),
            (v4(172, 15, 255, 255), true),
            (v4(172, 16, 0, 0), false),
            (v4(172, 31, 255, 255), false),
            (v4(172, 32, 0, 0), true),
            (v4(191, 88, 99, 0), true),
            (v4(191, 255, 255, 255), true),
            (v4(192, 0, 0, 0), false),
            (v4(192, 0, 0, 255), false),
            (v4(192, 0, 1, 0), true),
            (v4(192, 0, 1, 255), true),
            (v4(192, 0, 2, 0), false),
            (v4(192, 0, 2, 255), false),
            (v4(192, 0, 3, 0), true),
            (v4(192, 1, 0, 0), true),
            (v4(192, 87, 99, 0), true),
            (v4(192, 88, 98, 255), true),
            (v4(192, 88, 99, 0), false),
            (v4(192, 88, 99, 255), false),
            (v4(192, 88, 100, 0), true),
            (v4(192, 167, 255, 255), true),
            (v4(192, 168, 0, 0), false),
            (v4(192, 168, 255, 255), false),
            (v4(192, 169, 0, 0), true),
            (v4(198, 17, 255, 255), true),
            (v4(198, 18, 0, 0), false),
            (v4(198, 19, 255, 255), false),
            (v4(198, 20, 0, 0), true),
            (v4(198, 51, 99, 255), true),
            (v4(198, 51, 100, 0), false),
            (v4(198, 51, 100, 255), false),
            (v4(198, 51, 101, 0), true),
            (v4(203, 0, 112, 255), true),
            (v4(203, 0, 113, 0), false),
            (v4(203, 0, 113, 255), false),
            (v4(203, 0, 114, 0), true),
            (v4(223, 255, 255, 255), true),
            (v4(224, 0, 0, 0), false),
            (v4(224, 0, 0, 1), false),
            (v4(239, 255, 255, 255), false),
            (v4(240, 0, 0, 0), false),
            (v4(240, 0, 0, 1), false),
            (v4(241, 0, 0, 0), false),
            (v4(255, 255, 255, 254), false),
            (v4(255, 255, 255, 255), false),
            (v6("::"), false),
            (v6("::1"), false),
            (v6("::2"), false),
            (v6("::ffff:ffff"), false),
            (v6("::1:0:0"), true),
            (v6("::fffe:ffff:ffff:ffff"), true),
            (v6("::ffff:0:0:0"), false),
            (v6("::ffff:0:127.0.0.1"), false),
            (v6("::ffff:0:ffff:ffff"), false),
            (v6("::ffff:1:0:0"), true),
            (v6("::ffff:127.0.0.1"), false),
            (v6("::ffff:10.0.0.1"), false),
            (v6("::ffff:224.0.0.1"), false),
            (v6("::ffff:240.0.0.1"), false),
            (v6("::ffff:1.1.1.1"), true),
            (v6("64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("64:ff9b::"), false),
            (v6("64:ff9b::10.0.0.1"), false),
            (v6("64:ff9b::127.0.0.1"), false),
            (v6("64:ff9b::192.0.0.1"), false),
            (v6("64:ff9b::224.0.0.1"), false),
            (v6("64:ff9b::240.0.0.1"), false),
            (v6("64:ff9b::ffff:ffff"), false),
            (v6("64:ff9b::1.1.1.1"), true),
            (v6("64:ff9b::1.10.0.1"), true),
            (v6("64:ff9b::192.0.1.0"), true),
            (v6("64:ff9b::223.255.255.255"), true),
            (v6("64:ff9b:0:0:0:1:0:0"), true),
            (v6("64:ff9b:0:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("64:ff9b:1::"), false),
            (v6("64:ff9b:1::10.0.0.1"), false),
            (v6("64:ff9b:1::1.1.1.1"), false),
            (v6("64:ff9b:1:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("64:ff9b:2::"), true),
            (v6("ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("100::"), false),
            (v6("100::ffff:ffff:ffff:ffff"), false),
            (v6("100:0:0:1::"), false),
            (v6("100:0:0:1:ffff:ffff:ffff:ffff"), false),
            (v6("100:0:0:2::"), true),
            (v6("2001::1"), false),
            (v6("2001:0:a00:1::fefe:fefe"), false),
            (v6("2001:0:101:101::f5ff:fffe"), false),
            (v6("2001:0:101:101::80ff:fffe"), false),
            (v6("2001:0:101:101::3fff:fdfe"), false),
            (v6("2001:0:4136:e378:8000:63bf:fefe:fefe"), true),
            (v6("2001:0:101:101::fefe:fefe"), true),
            (v6("2001:1:ffff:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("2001:2::"), false),
            (v6("2001:2:0:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("2001:2:1::"), true),
            (v6("2001:f::"), true),
            (v6("2001:10::"), false),
            (v6("2001:2f:ffff:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("2001:30::"), true),
            (v6("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("2001:db8::"), false),
            (v6("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("2001:db9::"), true),
            (v6("2002::1"), false),
            (v6("2002:a00:1::"), false),
            (v6("2002:7f00:1::"), false),
            (v6("2002:a9fe:a9fe::"), false),
            (v6("2002:c000:201::"), false),
            (v6("2002:e000:1::"), false),
            (v6("2002:f000:1::"), false),
            (v6("2002:101:101::1"), true),
            (v6("2002:db8::"), true),
            (v6("2002:dfff:ffff::"), true),
            (v6("2a01::1"), true),
            (v6("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("3fff::"), false),
            (v6("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("3fff:1000::"), true),
            (v6("5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("5f00::"), false),
            (v6("5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("5f01::"), true),
            (v6("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("fc00::"), false),
            (v6("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("fe00::"), true),
            (v6("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), true),
            (v6("fe80::"), false),
            (v6("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("fec0::"), false),
            (v6("fec0::1"), false),
            (v6("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), false),
            (v6("ff00::"), false),
            (v6("ff02::1"), false),
            (v6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), false),
        ] {
            assert_eq!(super::is_reserved(ip), !routable, "{ip}");
        }
    }

    #[test]
    fn each_network_but_regtest_has_seeds_that_are_names_at_its_default_port() {
        assert_eq!(
            super::Seeds::new(crate::chainparams::Network::Regtest),
            None
        );
        for network in [
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
            crate::chainparams::Network::Signet,
        ] {
            let seeds = super::Seeds::new(network).unwrap();
            assert_eq!(seeds.port, network.default_port(), "{network:?}");
            for seed in std::iter::once(seeds.first).chain(seeds.rest.iter().copied()) {
                let seed = super::Seed(seed);
                assert_eq!(seed.services_name(), format!("x9.{seed}"));
                for name in [seed.services_name(), seed.to_string()] {
                    assert!(super::Name::new(&name).is_some(), "{name}");
                }
            }
        }
    }

    #[test]
    fn a_seeds_source_chooses_each_seed_of_the_network() {
        let network = crate::chainparams::Network::Mainnet;
        let source = super::Source::Seeds(super::Seeds::new(network).unwrap());
        let mut chosen = std::collections::BTreeSet::new();
        for _ in 0..1000 {
            let super::Destination::Seed { seed, port } = source.destination().into_owned() else {
                panic!();
            };
            assert_eq!(port, network.default_port());
            chosen.insert(seed.0);
        }
        let seeds: std::collections::BTreeSet<&str> = network.seeds().iter().copied().collect();
        assert_eq!(chosen, seeds);
    }

    #[test]
    fn longest_destination_has_the_length_max() {
        let label = "a".repeat(super::LABEL_LENGTH_MAX);
        let labels = [label.as_str(); 4].join(".");
        let longest = format!("{}.", &labels[..super::NAME_LENGTH_MAX]);
        let destination = super::Destination::Name {
            name: super::Name::new(&longest).unwrap(),
            port: std::num::NonZeroU16::MAX,
        };
        assert_eq!(destination.to_string().len(), super::DESTINATION_LENGTH_MAX);
    }

    #[test]
    fn each_salt_word_is_new() {
        let mut words = Vec::new();
        for (keys, offset) in [super::salt_words().unwrap(), super::salt_words().unwrap()] {
            words.extend(keys);
            words.push(u64::try_from(offset).unwrap());
        }
        let mut distinct = words.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), words.len(), "{words:x?}");
    }

    #[test]
    fn out_of_order_blocks_yield_all_connected_events_in_height_order() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut prev = genesis;
        let mut blocks = Vec::new();
        for height in 1..=3_usize {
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
                    value: 0,
                    script_pubkey: Vec::new(),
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
        let headers_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&headers),
        );
        let block_frames: Vec<_> = blocks
            .iter()
            .map(|block| {
                let mut payload = Vec::new();
                crate::serialize::Encode::encode(block, &mut payload);
                crate::transport::encode(
                    crate::chainparams::Network::Regtest,
                    crate::protocol::BLOCK,
                    &payload,
                )
            })
            .collect();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&headers_frame).unwrap();
            read_send_headers(&mut stream);
            read_frame(&mut stream);
            stream.write_all(&block_frames[2]).unwrap();
            stream.write_all(&block_frames[1]).unwrap();
            stream.write_all(&block_frames[0]).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
        });

        let yielded = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let (mut synced, _tip) = connection.sync().await.unwrap();
            let mut yielded = Vec::new();
            for _ in 0..3 {
                let (next, event) = synced.next().await.unwrap();
                let super::Event::Block(block) = event else {
                    panic!("{event:?}");
                };
                yielded.push((block.height().get(), block.hash()));
                synced = next;
            }
            yielded
        });
        peer_thread.join().unwrap();
        assert_eq!(
            yielded,
            vec![
                (1, headers[0].hash()),
                (2, headers[1].hash()),
                (3, headers[2].hash()),
            ]
        );
        let text = scrape(&metrics);
        for line in [
            "elo_block_height 3\n",
            "elo_blocks_connected_total 3\n",
            "elo_utxo_coins 3\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
    }

    fn v2_responder_handshake(
        stream: &mut std::net::TcpStream,
        network: crate::chainparams::Network,
        resp_garbage: &[u8],
    ) -> crate::bip324::Bip324Cipher {
        let sk = secp256k1::SecretKey::from_secret_bytes([0x77; crate::bip324::KEY_LEN]).unwrap();
        let resp_kp = crate::bip324::KeyPair::new(sk, [0x88; crate::bip324::KEY_LEN]);
        let resp_pub = resp_kp.pubkey();
        let mut init_pub = [0u8; crate::bip324::ELLSWIFT_PUBKEY_LEN];
        stream.read_exact(&mut init_pub).unwrap();
        let mut cipher = resp_kp.derive_cipher(&init_pub, network, crate::bip324::Role::Responder);

        let mut resp_wire = Vec::new();
        resp_wire.extend_from_slice(&resp_pub);
        resp_wire.extend_from_slice(resp_garbage);
        resp_wire.extend_from_slice(cipher.send_garbage_terminator());
        let mut version_pkt = [0u8; crate::bip324::PACKET_EXPANSION];
        cipher
            .encrypt(
                &[],
                resp_garbage,
                crate::bip324::PacketKind::Genuine,
                &mut version_pkt,
            )
            .unwrap();
        resp_wire.extend_from_slice(&version_pkt);
        stream.write_all(&resp_wire).unwrap();

        let term = *cipher.recv_garbage_terminator();
        let mut init_garbage = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).unwrap();
            init_garbage.push(byte[0]);
            if init_garbage.len() >= crate::bip324::GARBAGE_TERMINATOR_LEN
                && init_garbage.ends_with(&term)
            {
                let aad_len = init_garbage.len() - crate::bip324::GARBAGE_TERMINATOR_LEN;
                init_garbage.truncate(aad_len);
                break;
            }
        }
        let mut enc_len = [0u8; crate::bip324::LENGTH_LEN];
        stream.read_exact(&mut enc_len).unwrap();
        let len = cipher.decrypt_length(&enc_len);
        let mut ct = vec![0u8; len + crate::bip324::HEADER_LEN + crate::bip324::TAG_LEN];
        stream.read_exact(&mut ct).unwrap();
        let mut plain = vec![0u8; len];
        assert_eq!(
            cipher.decrypt(&ct, &init_garbage, &mut plain),
            Ok(crate::bip324::PacketKind::Genuine)
        );
        cipher
    }

    fn v2_send(
        stream: &mut std::net::TcpStream,
        cipher: &mut crate::bip324::Bip324Cipher,
        short_id: u8,
        long_type: Option<crate::protocol::MessageType>,
        payload: &[u8],
    ) {
        let mut contents = Vec::new();
        if let Some(msg_type) = long_type {
            contents.push(0);
            contents.extend_from_slice(msg_type.as_bytes());
        } else {
            contents.push(short_id);
        }
        contents.extend_from_slice(payload);
        let mut pkt = vec![0u8; contents.len() + crate::bip324::PACKET_EXPANSION];
        cipher
            .encrypt(&contents, &[], crate::bip324::PacketKind::Genuine, &mut pkt)
            .unwrap();
        stream.write_all(&pkt).unwrap();
    }

    fn v2_recv(
        stream: &mut std::net::TcpStream,
        cipher: &mut crate::bip324::Bip324Cipher,
    ) -> Vec<u8> {
        let mut enc_len = [0u8; crate::bip324::LENGTH_LEN];
        stream.read_exact(&mut enc_len).unwrap();
        let len = cipher.decrypt_length(&enc_len);
        let mut ct = vec![0u8; len + crate::bip324::HEADER_LEN + crate::bip324::TAG_LEN];
        stream.read_exact(&mut ct).unwrap();
        let mut plain = vec![0u8; len];
        assert_eq!(
            cipher.decrypt(&ct, &[], &mut plain),
            Ok(crate::bip324::PacketKind::Genuine)
        );
        plain
    }

    #[test]
    fn v2_handshake_and_sync_work_over_encrypted_transport() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut cipher =
                v2_responder_handshake(&mut stream, crate::chainparams::Network::Regtest, b"garb");
            let expected_sid = *cipher.session_id();
            let version = v2_recv(&mut stream, &mut cipher);
            assert_eq!(version[0], 0);
            assert_eq!(&version[1..13], crate::protocol::VERSION.as_bytes());
            v2_send(
                &mut stream,
                &mut cipher,
                0,
                Some(crate::protocol::VERSION),
                &crate::fixtures::version_payload(),
            );
            for msg_type in [crate::protocol::SENDADDRV2, crate::protocol::VERACK] {
                let message = v2_recv(&mut stream, &mut cipher);
                assert_eq!(message[0], 0);
                assert_eq!(&message[1..], msg_type.as_bytes());
            }
            v2_send(
                &mut stream,
                &mut cipher,
                0,
                Some(crate::protocol::VERACK),
                &[],
            );
            let getaddr = v2_recv(&mut stream, &mut cipher);
            assert_eq!(&getaddr[1..], crate::protocol::GETADDR.as_bytes());

            let ping = v2_recv(&mut stream, &mut cipher);
            assert_eq!(ping[0], 18);
            assert_eq!(ping.len(), 1 + size_of::<u64>());
            let getheaders = v2_recv(&mut stream, &mut cipher);
            assert_eq!(getheaders[0], 12);

            let mut decoy = [0u8; crate::bip324::PACKET_EXPANSION + 3];
            cipher
                .encrypt(b"dec", &[], crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            stream.write_all(&decoy).unwrap();

            v2_send(&mut stream, &mut cipher, 13, None, &[0]);
            expected_sid
        });

        let (session_id, tip) = block_on(async {
            let (connection, version) = super::handshake(
                &destination(peer),
                super::Transport::V2FallbackV1,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            assert_eq!(version.version(), 70016);
            let sid = connection.session_id().unwrap();
            let (_synced, tip) = connection.sync().await.unwrap();
            (sid, tip)
        });
        let expected_sid = peer_thread.join().unwrap();
        assert_eq!(session_id, expected_sid);
        assert_eq!(tip.height(), 0);
    }

    #[test]
    fn v2_falls_back_to_v1_when_peer_closes_before_replying() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            first
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut header = [0u8; crate::transport::MESSAGE_HEADER_SIZE];
            first.read_exact(&mut header).unwrap();
            assert_ne!(&header[..4], &crate::chainparams::Network::Regtest.magic());
            drop(first);

            let mut second = accept_handshake(&listener);
            let mut rest = Vec::new();
            let _ = second.read_to_end(&mut rest);
        });

        let (connection, version) = block_on(super::handshake(
            &destination(peer),
            super::Transport::V2FallbackV1,
            None,
            &mut chain,
            &metrics,
        ))
        .unwrap();
        assert_eq!(connection.session_id(), None);
        assert_eq!(version.version(), 70016);
        drop(connection);
        peer_thread.join().unwrap();
    }

    #[test]
    fn v2_does_not_fall_back_after_receiving_bytes() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut buf = [0u8; 64];
            stream.read_exact(&mut buf).unwrap();
            stream.write_all(&[0x42]).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });

        let result = block_on(super::handshake(
            &destination(peer),
            super::Transport::V2FallbackV1,
            None,
            &mut chain,
            &metrics,
        ));
        peer_thread.join().unwrap();
        assert!(
            matches!(result, Err(super::HandshakeError::Closed)),
            "{result:?}"
        );
    }

    #[test]
    fn peer_without_node_p2p_v2_uses_v1_directly() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || accept_handshake(&listener));

        let (connection, version) = block_on(async {
            let stream = tokio::net::TcpStream::connect(peer).await.unwrap();
            super::handshake_stream(
                super::PeerAddress::new(peer).unwrap(),
                stream,
                super::Transport::V2FallbackV1,
                Some(crate::protocol::ServiceFlags::NETWORK_WITNESS),
                true,
                super::Misbehavior::Manual,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap()
        });
        let _stream = peer_thread.join().unwrap();
        assert_eq!(connection.session_id(), None);
        assert_eq!(version.version(), 70016);
    }

    #[test]
    fn silent_v2_peer_hits_handshake_timeout() {
        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let (result, elapsed) = block_on(async {
            let stream = tokio::net::TcpStream::connect(peer).await.unwrap();
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let result = super::handshake_stream(
                super::PeerAddress::new(peer).unwrap(),
                stream,
                super::Transport::V2FallbackV1,
                Some(crate::protocol::ServiceFlags::P2P_V2),
                true,
                super::Misbehavior::Manual,
                &mut chain,
                &metrics,
            )
            .await;
            (result, start.elapsed())
        });
        assert!(
            matches!(result, Err(super::HandshakeError::HandshakeTimeout)),
            "{result:?}"
        );
        assert_eq!(elapsed.as_secs(), super::HANDSHAKE_TIMEOUT.as_secs());
    }

    #[test]
    fn io_disconnect_fallback_requires_peer_disconnect_and_v1_reconnect_state() {
        let sk = secp256k1::SecretKey::from_secret_bytes([0x41; crate::bip324::KEY_LEN]).unwrap();
        let kp = crate::bip324::KeyPair::new(sk, [0x42; crate::bip324::KEY_LEN]);
        let (handshake, _) = crate::transport::V2Handshake::start(
            crate::chainparams::Network::Regtest,
            kp,
            Vec::new(),
        );

        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let pipe = std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        let timed_out = std::io::Error::from(std::io::ErrorKind::TimedOut);
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);

        assert!(super::is_peer_disconnect(&reset));
        assert!(super::is_peer_disconnect(&pipe));
        assert!(super::is_peer_disconnect(&aborted));
        assert!(!super::is_peer_disconnect(&timed_out));
        assert!(!super::is_peer_disconnect(&refused));

        assert!(super::should_fallback_v1_on_io(&reset, &handshake, 24));
        assert!(!super::should_fallback_v1_on_io(&reset, &handshake, 23));
        assert!(!super::should_fallback_v1_on_io(&timed_out, &handshake, 24));
        assert!(!super::should_fallback_v1_on_io(&timed_out, &handshake, 0));

        let mut one = &[0x01u8][..];
        let crate::transport::V2HandshakeStep::NeedMore(after_one) =
            handshake.feed(&mut one).unwrap()
        else {
            panic!("expected NeedMore");
        };
        assert!(!super::should_fallback_v1_on_io(&reset, &after_one, 64));
    }

    #[derive(Debug)]
    struct GateState {
        armed: bool,
        entered: bool,
        released: bool,
        fail_sync: bool,
    }

    #[derive(Clone, Debug)]
    struct CommitGate {
        state: std::sync::Arc<(std::sync::Mutex<GateState>, std::sync::Condvar)>,
    }

    impl CommitGate {
        fn new() -> CommitGate {
            CommitGate {
                state: std::sync::Arc::new((
                    std::sync::Mutex::new(GateState {
                        armed: false,
                        entered: false,
                        released: false,
                        fail_sync: false,
                    }),
                    std::sync::Condvar::new(),
                )),
            }
        }

        fn arm(&self) {
            let mut state = self.state.0.lock().unwrap();
            state.armed = true;
            state.entered = false;
            state.released = false;
        }

        fn set_fail_sync(&self, fail: bool) {
            let mut state = self.state.0.lock().unwrap();
            state.fail_sync = fail;
        }

        fn wait_entered(&self) {
            let mut state = self.state.0.lock().unwrap();
            let (guard, timeout) = self
                .state
                .1
                .wait_timeout_while(state, std::time::Duration::from_secs(5), |s| !s.entered)
                .unwrap();
            state = guard;
            assert!(!timeout.timed_out(), "timed out waiting for commit gate");
            assert!(state.entered);
        }

        fn release(&self) {
            let mut state = self.state.0.lock().unwrap();
            state.armed = false;
            state.entered = false;
            state.released = true;
            self.state.1.notify_all();
        }

        fn pause_if_armed(&self) {
            let mut state = self.state.0.lock().unwrap();
            if !state.armed {
                return;
            }
            state.entered = true;
            self.state.1.notify_all();
            let (guard, timeout) = self
                .state
                .1
                .wait_timeout_while(state, std::time::Duration::from_secs(5), |s| !s.released)
                .unwrap();
            assert!(!timeout.timed_out(), "timed out waiting for gate release");
            drop(guard);
        }

        fn should_fail_sync(&self) -> bool {
            self.state.0.lock().unwrap().fail_sync
        }
    }

    #[derive(Debug)]
    struct GatedStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        gate: CommitGate,
    }

    impl crate::storage::Storage for GatedStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            if self.gate.should_fail_sync() {
                let io =
                    std::io::Error::new(std::io::ErrorKind::StorageFull, "injected sync error");
                return Err(crate::storage::StorageError::from_io(
                    file,
                    crate::storage::Operation::Sync,
                    &io,
                ));
            }
            self.gate.pause_if_armed();
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }
    }

    fn mine_regtest_headers(
        start: crate::block::BlockHeader,
        count: usize,
    ) -> Vec<crate::block::BlockHeader> {
        let mut prev = start;
        let mut headers = Vec::with_capacity(count);
        for _ in 0..count {
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                time: prev.time + 1,
                ..start
            });
            prev = header;
            headers.push(header);
        }
        headers
    }

    fn http_get_metrics(address: std::net::SocketAddr) -> String {
        let mut stream =
            std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(2))
                .unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    async fn poll_beside<T>(
        background: impl Future<Output = std::convert::Infallible>,
        work: impl Future<Output = T>,
    ) -> T {
        let mut background = std::pin::pin!(background);
        let mut work = std::pin::pin!(work);
        std::future::poll_fn(|context| {
            if let std::task::Poll::Ready(output) = work.as_mut().poll(context) {
                return std::task::Poll::Ready(output);
            }
            match background.as_mut().poll(context) {
                std::task::Poll::Ready(never) => match never {},
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
        .await
    }

    #[test]
    fn metrics_scrapes_succeed_while_storage_commit_blocks_off_runtime() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let gate = CommitGate::new();
        let gated = GatedStorage {
            inner: storage.clone(),
            gate: gate.clone(),
        };
        let clock = super::clock();
        let mut chain = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(gated),
            clock,
        )
        .unwrap();
        let metrics = crate::metrics::Metrics::new(&chain);

        let genesis = crate::chainparams::Network::Regtest.genesis();
        let initial_headers = mine_regtest_headers(genesis, 60);
        let announced = mine_regtest_headers(*initial_headers.last().unwrap(), 1);
        let initial_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&initial_headers),
        );
        let announced_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&announced),
        );

        let peer_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&peer_listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&initial_frame).unwrap();
            read_send_headers(&mut stream);
            read_frame(&mut stream);
            stream.write_all(&announced_frame).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
        });

        let gate_for_scraper = gate.clone();
        let tip = block_on(async {
            let metrics_listener = crate::metrics::Metrics::listen(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            )))
            .unwrap();
            let metrics_addr = metrics_listener.local_addr().unwrap();

            let scraper = std::thread::spawn(move || {
                gate_for_scraper.wait_entered();
                let sync_response = http_get_metrics(metrics_addr);
                assert!(
                    sync_response.starts_with("HTTP/1.1 200 OK\r\n"),
                    "{sync_response}"
                );
                assert!(
                    sync_response.contains("elo_metrics_failures_total{kind=\"timeout\"} 0\n"),
                    "{sync_response}"
                );
                gate_for_scraper.release();

                gate_for_scraper.wait_entered();
                let announced_response = http_get_metrics(metrics_addr);
                assert!(
                    announced_response.starts_with("HTTP/1.1 200 OK\r\n"),
                    "{announced_response}"
                );
                assert!(
                    announced_response.contains("elo_metrics_failures_total{kind=\"timeout\"} 0\n"),
                    "{announced_response}"
                );
                gate_for_scraper.release();
            });

            let tip = poll_beside(metrics.serve(metrics_listener), async {
                let (connection, _version) = super::handshake(
                    &destination(peer_addr),
                    super::Transport::V1Only,
                    None,
                    &mut chain,
                    &metrics,
                )
                .await
                .unwrap();
                gate.arm();
                let (synced, sync_tip) = connection.sync().await.unwrap();
                assert_eq!(sync_tip.height(), 60);
                gate.arm();
                let (_synced, event) = synced.next().await.unwrap();
                match event {
                    super::Event::Tip(tip) => tip,
                    super::Event::Block(block) => panic!("unexpected block: {block:?}"),
                    super::Event::Stall(stall) => panic!("unexpected stall: {stall:?}"),
                }
            })
            .await;

            scraper.join().unwrap();
            tip
        });

        peer_thread.join().unwrap();
        assert_eq!(tip.height(), 61);
        assert_eq!(chain.tip().height(), 61);
        let text = scrape(&metrics);
        assert!(
            text.contains("elo_metrics_failures_total{kind=\"timeout\"} 0\n"),
            "{text}"
        );
    }

    #[test]
    fn cancelling_sync_during_in_flight_commit_keeps_chain_consistent_and_disk_valid() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let gate = CommitGate::new();
        let gated = GatedStorage {
            inner: storage.clone(),
            gate: gate.clone(),
        };
        let clock = super::clock();
        let mut chain = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(gated),
            clock,
        )
        .unwrap();
        let metrics = crate::metrics::Metrics::new(&chain);

        let genesis = crate::chainparams::Network::Regtest.genesis();
        let headers = mine_regtest_headers(genesis, 60);
        let headers_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&headers),
        );

        let peer_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&peer_listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&headers_frame).unwrap();
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });

        let cancelled_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag_for_canceller = std::sync::Arc::clone(&cancelled_flag);
        let gate_for_canceller = gate.clone();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let cancelled = runtime.block_on(async {
            let (connection, _version) = super::handshake(
                &destination(peer_addr),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            gate.arm();
            let canceller = std::thread::spawn(move || {
                gate_for_canceller.wait_entered();
                flag_for_canceller.store(true, std::sync::atomic::Ordering::Release);
            });
            let mut sync_fut = std::pin::pin!(connection.sync());
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(2));
            let was_cancelled = loop {
                let step = std::future::poll_fn(|context| {
                    if cancelled_flag.load(std::sync::atomic::Ordering::Acquire) {
                        return std::task::Poll::Ready(None);
                    }
                    match sync_fut.as_mut().poll(context) {
                        std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    }
                });
                match tokio::time::timeout(std::time::Duration::from_millis(5), step).await {
                    Ok(None) => break true,
                    Ok(Some(result)) => panic!("sync finished before cancellation: {result:?}"),
                    Err(_elapsed) => {
                        tick.tick().await;
                    }
                }
            };
            canceller.join().unwrap();
            was_cancelled
        });
        assert!(cancelled);
        assert_eq!(chain.tip().height(), 0);
        assert_eq!(chain.tip().hash(), genesis.hash());

        gate.release();
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        peer_thread.join().unwrap();

        let rebooted = crate::storage::test_support::SharedSimStorage::new(storage.disk().reboot());
        let reopened = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(rebooted),
            clock,
        )
        .unwrap();
        assert!(reopened.tip().height() == 0 || reopened.tip().height() == 60);
    }

    #[test]
    fn storage_commit_error_injection_preserves_chain_and_maps_errors() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let gate = CommitGate::new();
        let gated = GatedStorage {
            inner: storage.clone(),
            gate: gate.clone(),
        };
        let clock = super::clock();
        let mut chain = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(gated),
            clock,
        )
        .unwrap();
        let metrics = crate::metrics::Metrics::new(&chain);

        let genesis = crate::chainparams::Network::Regtest.genesis();
        let headers = mine_regtest_headers(genesis, 5);
        let headers_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&headers),
        );

        let peer_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&peer_listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&headers_frame).unwrap();
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });

        let result = block_on(async {
            let (connection, _version) = super::handshake(
                &destination(peer_addr),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            gate.set_fail_sync(true);
            connection.sync().await
        });
        peer_thread.join().unwrap();
        assert!(
            matches!(result, Err(super::RunError::Storage(_))),
            "{result:?}"
        );
        assert_eq!(chain.tip().height(), 0);
        assert_eq!(chain.tip().hash(), genesis.hash());

        gate.set_fail_sync(false);
        let batch = crate::protocol::Headers::batches(headers.clone())
            .pop()
            .unwrap();
        assert!(matches!(
            chain.extend(batch, clock),
            Err(crate::chain::ExtendError::Storage(_))
        ));

        let rebooted = crate::storage::test_support::SharedSimStorage::new(storage.disk().reboot());
        let mut recovered = crate::chain::Chain::open_with_storage(
            crate::chainparams::Network::Regtest,
            Box::new(rebooted),
            clock,
        )
        .unwrap();
        if recovered.tip().height() == 0 {
            let batch = crate::protocol::Headers::batches(headers).pop().unwrap();
            recovered.extend(batch, clock).unwrap();
        }
        assert_eq!(recovered.tip().height(), 5);
    }

    #[test]
    fn handshake_restart_storage_error_maps_to_handshake_error_storage() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let gate = CommitGate::new();
        let gated = GatedStorage {
            inner: storage.clone(),
            gate: gate.clone(),
        };
        let clock = super::clock();
        let mut chain = crate::chain::Chain::open_with_storage_work_min(
            crate::chainparams::Network::Regtest,
            Box::new(gated),
            clock,
            crate::pow::Work::ZERO,
            crate::chainparams::Network::Regtest.default_assume_valid(),
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let headers = mine_regtest_headers(genesis, 2);
        let batch = crate::protocol::Headers::batches(headers).pop().unwrap();
        chain.extend(batch, clock).unwrap();
        assert_eq!(chain.tip().height(), 2);

        let high_work_min = chain.tip().work().saturating_add(chain.tip().work());
        gate.set_fail_sync(true);
        let restart = chain
            .prepare_restart_if_below(high_work_min)
            .unwrap()
            .unwrap();
        let completed = restart.run();
        let finished = chain.finish_restart(completed);
        assert!(finished.is_err(), "{finished:?}");
        assert_eq!(chain.tip().height(), 2);

        gate.set_fail_sync(false);
        assert!(chain.prepare_restart_if_below(high_work_min).is_err());

        let rebooted = crate::storage::test_support::SharedSimStorage::new(storage.disk().reboot());
        let mut recovered = crate::chain::Chain::open_with_storage_work_min(
            crate::chainparams::Network::Regtest,
            Box::new(rebooted),
            clock,
            crate::pow::Work::ZERO,
            crate::chainparams::Network::Regtest.default_assume_valid(),
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        if let Some(restart) = recovered.prepare_restart_if_below(high_work_min).unwrap() {
            let completed = restart.run();
            recovered.finish_restart(completed).unwrap();
        }
        assert_eq!(recovered.tip().height(), 0);
    }

    #[test]
    fn dial_progress_throttle_emits_first_and_after_interval() {
        block_on(async {
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let mut throttle = super::DialProgressThrottle::default();
            assert!(throttle.should_emit(start));
            assert!(!throttle.should_emit(start + std::time::Duration::from_secs(4)));
            assert!(!throttle.should_emit(
                start + super::DIAL_PROGRESS_INTERVAL - std::time::Duration::from_millis(1)
            ));
            assert!(throttle.should_emit(start + super::DIAL_PROGRESS_INTERVAL));
            assert!(!throttle.should_emit(
                start + super::DIAL_PROGRESS_INTERVAL + std::time::Duration::from_secs(4)
            ));
            assert!(throttle.should_emit(start + super::DIAL_PROGRESS_INTERVAL * 2));
        });
    }

    #[test]
    fn sync_progress_throttle_throttles_same_phase_and_emits_on_phase_change() {
        block_on(async {
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let mut throttle = super::SyncProgressThrottle::default();
            let presync = |height| super::SyncProgress {
                phase: super::SyncPhase::Presync,
                height,
            };
            let redownload = |height| super::SyncProgress {
                phase: super::SyncPhase::Redownload,
                height,
            };
            let headers = |height| super::SyncProgress {
                phase: super::SyncPhase::Headers,
                height,
            };
            assert!(throttle.should_emit(presync(2000), start));
            assert!(
                !throttle.should_emit(presync(4000), start + std::time::Duration::from_secs(4))
            );
            assert!(!throttle.should_emit(
                presync(4000),
                start + super::SYNC_PROGRESS_INTERVAL - std::time::Duration::from_millis(1),
            ));
            assert!(throttle.should_emit(presync(6000), start + super::SYNC_PROGRESS_INTERVAL));
            let phase_change_at =
                start + super::SYNC_PROGRESS_INTERVAL + std::time::Duration::from_secs(1);
            assert!(throttle.should_emit(redownload(0), phase_change_at));
            assert!(!throttle.should_emit(
                redownload(2000),
                phase_change_at + std::time::Duration::from_secs(1)
            ));
            assert!(throttle.should_emit(
                redownload(4000),
                phase_change_at + super::SYNC_PROGRESS_INTERVAL
            ));
            assert!(throttle.should_emit(
                headers(6000),
                phase_change_at + super::SYNC_PROGRESS_INTERVAL + std::time::Duration::from_secs(1),
            ));
        });
    }

    #[test]
    fn sync_progress_maps_presync_redownload_and_headers_phases() {
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let headers =
            super::SyncProgress::from_progress(crate::net_processing::Progress::on_chain(&chain));
        assert_eq!(
            headers,
            super::SyncProgress {
                phase: super::SyncPhase::Headers,
                height: 0,
            }
        );
        let presync =
            super::SyncProgress::from_progress(crate::net_processing::Progress::from_chain(
                &chain,
                Some(crate::net_processing::LowWorkDownload::Presync(
                    std::num::NonZeroUsize::new(2000).unwrap(),
                )),
            ));
        assert_eq!(
            presync,
            super::SyncProgress {
                phase: super::SyncPhase::Presync,
                height: 2000,
            }
        );
        let redownload =
            super::SyncProgress::from_progress(crate::net_processing::Progress::from_chain(
                &chain,
                Some(crate::net_processing::LowWorkDownload::Redownload(4000)),
            ));
        assert_eq!(
            redownload,
            super::SyncProgress {
                phase: super::SyncPhase::Redownload,
                height: 4000,
            }
        );
    }

    #[test]
    fn connect_first_emits_throttled_dial_progress_updates_for_failed_addresses() {
        let dead_first = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let dead_second = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let alive_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let alive = alive_listener.local_addr().unwrap();
        let addresses = super::Addresses {
            before: vec![
                super::PeerAddress::new(dead_first).unwrap(),
                super::PeerAddress::new(dead_second).unwrap(),
            ],
            last: super::PeerAddress::new(alive).unwrap(),
        };

        let mut failures = Vec::new();
        let connected = block_on(super::connect_first(&addresses, |attempt| {
            failures.push((attempt.address, attempt.attempt, attempt.addresses));
            Ok::<(), std::io::Error>(())
        }))
        .unwrap()
        .unwrap();
        assert_eq!(connected.0.0, alive);
        assert_eq!(failures, vec![(dead_first, 1, 3)]);

        let io_error = block_on(super::connect_first(&addresses, |_attempt| {
            Err(std::io::Error::other("stdout"))
        }))
        .unwrap_err();
        assert_eq!(io_error.to_string(), "stdout");
    }

    #[test]
    fn sync_with_progress_emits_periodic_sync_updates_before_tip() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let headers = mine_regtest_headers(genesis, 2_005);
        let first_batch = crate::transport::encode(
            network,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&headers[..2_000]),
        );
        let second_batch = crate::transport::encode(
            network,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&headers[2_000..]),
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let sendheaders = crate::transport::encode(network, crate::protocol::SENDHEADERS, &[]);
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&sendheaders).unwrap();
            stream.write_all(&first_batch).unwrap();
            let second_request = read_message(&mut stream);
            assert_eq!(second_request.msg_type(), crate::protocol::GETHEADERS);
            stream.write_all(&second_batch).unwrap();
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });

        let mut chain = crate::chain::Chain::new(network);
        let metrics = crate::metrics::Metrics::new(&chain);
        let mut updates = Vec::new();
        let tip = block_on(async {
            let (connection, _version) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let (_synced, tip) = connection
                .sync_with_progress(|progress| {
                    updates.push(progress);
                    Ok::<(), std::io::Error>(())
                })
                .await
                .unwrap()
                .unwrap();
            tip
        });
        peer_thread.join().unwrap();
        assert_eq!(tip.height(), 2_005);
        assert_eq!(
            updates,
            vec![super::SyncProgress {
                phase: super::SyncPhase::Headers,
                height: 2_000,
            }]
        );
    }

    #[test]
    fn block_progress_throttle_limits_ibd_logs_and_bypasses_at_tip() {
        let mut throttle = super::BlockProgressThrottle::default();
        let start = tokio::time::Instant::now();
        assert!(throttle.should_emit(1, 100, start));
        assert!(!throttle.should_emit(2, 100, start + std::time::Duration::from_secs(1)));
        assert!(!throttle.should_emit(
            3,
            100,
            start + super::BLOCK_PROGRESS_INTERVAL - std::time::Duration::from_millis(1)
        ));
        assert!(throttle.should_emit(4, 100, start + super::BLOCK_PROGRESS_INTERVAL));
        assert!(!throttle.should_emit(
            5,
            100,
            start + super::BLOCK_PROGRESS_INTERVAL + std::time::Duration::from_secs(2)
        ));
        assert!(throttle.should_emit(
            6,
            100,
            start + super::BLOCK_PROGRESS_INTERVAL * 2 + std::time::Duration::from_secs(1)
        ));
        assert!(throttle.should_emit(
            100,
            100,
            start + super::BLOCK_PROGRESS_INTERVAL * 2 + std::time::Duration::from_secs(2)
        ));
        assert!(throttle.should_emit(
            101,
            101,
            start + super::BLOCK_PROGRESS_INTERVAL * 2 + std::time::Duration::from_secs(2)
        ));
    }

    #[test]
    fn lookup_seed_helpers_and_post_sync_address_callback_work() {
        let port = std::num::NonZeroU16::new(8333).unwrap();
        let seed_dest = super::Destination::seed("seed.bitcoin.sipa.be.", port);
        assert_eq!(seed_dest.to_string(), "seed.bitcoin.sipa.be.:8333");

        let addr1 = std::net::SocketAddr::from(([1, 1, 1, 1], 8333));
        let addr2 = std::net::SocketAddr::from(([8, 8, 8, 8], 8333));
        let p1 = super::PeerAddress::new(addr1).unwrap();
        let p2 = super::PeerAddress::new(addr2).unwrap();
        assert_eq!(p1.socket_addr(), addr1);
        let list = super::Addresses {
            before: vec![p1],
            last: p2,
        }
        .into_vec();
        assert_eq!(list, vec![p1, p2]);

        let seed = super::Seed("seed.example.");
        let mut queried = Vec::new();
        let ok = block_on(super::lookup_seed_with(&seed, port, None, |host, _| {
            queried.push(host.clone());
            async move {
                if host == "x9.seed.example." {
                    Ok(vec![addr1])
                } else {
                    Ok(vec![addr2])
                }
            }
        }))
        .unwrap();
        assert_eq!(queried, vec!["x9.seed.example."]);
        assert_eq!(ok.into_vec(), vec![p1]);

        let mut queried_fallback = Vec::new();
        let fallback = block_on(super::lookup_seed_with(&seed, port, None, |host, _| {
            queried_fallback.push(host.clone());
            async move {
                if host == "x9.seed.example." {
                    Err(super::LookupError::Empty)
                } else {
                    Ok(vec![addr2])
                }
            }
        }))
        .unwrap();
        assert_eq!(queried_fallback, vec!["x9.seed.example.", "seed.example."]);
        assert_eq!(fallback.into_vec(), vec![p2]);

        let mut queried_timeout = Vec::new();
        let timed_out = block_on(super::lookup_seed_with(&seed, port, None, |host, _| {
            queried_timeout.push(host.clone());
            async move { Err::<Vec<std::net::SocketAddr>, _>(super::LookupError::Timeout { host }) }
        }));
        assert_eq!(queried_timeout, vec!["x9.seed.example."]);
        assert!(matches!(timed_out, Err(super::LookupError::Timeout { .. })));

        let local_seed = block_on(super::lookup_seed("localhost", port, None));
        assert!(local_seed.is_err(), "{local_seed:?}");

        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let frame = |msg_type, payload: &[u8]| {
            crate::transport::encode(crate::chainparams::Network::Regtest, msg_type, payload)
        };
        let mut addrv2 = vec![1];
        addrv2.extend([0x01, 0x02, 0x03, 0x04, 9, 1, 4, 44, 1, 2, 3, 0x20, 0x8d]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let after_sync = frame(crate::protocol::ADDRV2, &addrv2);
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            stream.write_all(&empty_headers_frame()).unwrap();
            read_send_headers(&mut stream);
            stream.write_all(&after_sync).unwrap();
        });
        let mut post_sync = Vec::new();
        let ended = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let (synced, _tip) = connection.sync().await.unwrap();
            synced
                .next_with_addresses(|addrs| post_sync.extend_from_slice(addrs))
                .await
        });
        peer_thread.join().unwrap();
        assert!(matches!(ended, Err(super::RunError::Closed)));
        assert_eq!(
            post_sync,
            vec![super::ReceivedAddr {
                addr: std::net::SocketAddr::from(([44, 1, 2, 3], 8333)),
                services: 9,
                time: 0x0403_0201,
            }]
        );
    }

    #[test]
    fn handle_synced_serializes_stashed_non_block_messages_with_peer_ticks() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let mine_cb = |height: usize, prev: crate::block::BlockHeader| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x51);
            let tx = crate::transaction::Transaction::new(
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
                    script_pubkey: vec![0x6a],
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: *tx.txid().as_byte_array(),
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: tx,
                    rest: Vec::new(),
                }),
            }
        };
        let b0 = mine_cb(1, genesis);
        let b1 = mine_cb(2, b0.header);
        let b2 = mine_cb(3, b1.header);
        let blocks = [b0, b1, b2];
        let frame = |msg_type, payload: &[u8]| crate::transport::encode(network, msg_type, payload);
        let headers_payload =
            |headers: &[crate::block::BlockHeader]| crate::fixtures::headers_payload_with(headers);
        let block_payload = |block: &crate::block::Block| {
            let mut out = Vec::new();
            crate::serialize::Encode::encode(block, &mut out);
            out
        };
        let inv_payload = |hash: bitcoin_hashes::sha256d::Hash| {
            let mut out = vec![1];
            out.extend_from_slice(&2u32.to_le_bytes());
            out.extend_from_slice(hash.as_byte_array());
            out
        };

        let hdr1_frame = frame(
            crate::protocol::HEADERS,
            &headers_payload(&[blocks[0].header]),
        );
        let mut burst = Vec::new();
        burst.extend_from_slice(&frame(crate::protocol::BLOCK, &block_payload(&blocks[0])));
        burst.extend_from_slice(&frame(
            crate::protocol::INV,
            &inv_payload(blocks[1].header.hash()),
        ));
        burst.extend_from_slice(&frame(
            crate::protocol::HEADERS,
            &headers_payload(&[blocks[1].header]),
        ));
        burst.extend_from_slice(&frame(
            crate::protocol::HEADERS,
            &headers_payload(&[blocks[2].header]),
        ));

        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            read_first_get_headers(&mut stream);
            assert_ping(&read_message(&mut stream));
            stream.write_all(&hdr1_frame).unwrap();
            read_send_headers(&mut stream);
            let getdata = read_message(&mut stream);
            assert_eq!(getdata.msg_type(), crate::protocol::GETDATA);
            stream.write_all(&burst).unwrap();
            let mut saw_getheaders = false;
            for _ in 0..4 {
                let msg = read_message(&mut stream);
                if msg.msg_type() == crate::protocol::GETHEADERS {
                    saw_getheaders = true;
                    break;
                }
            }
            assert!(saw_getheaders);
            let _ = done_rx.recv();
        });

        let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
            network,
            crate::chainparams::AssumeValid::disabled(),
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let metrics = crate::metrics::Metrics::from_handle(&handle);
        block_on(async {
            let (connection, _theirs) = super::handshake_with_handle::<std::convert::Infallible>(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &handle,
                &metrics,
                |_| Ok(()),
            )
            .await
            .unwrap()
            .unwrap();
            let (synced, tip1) = connection.sync().await.unwrap();
            assert_eq!(tip1.height(), 1);
            let (synced, ev1) = synced.next().await.unwrap();
            assert!(matches!(ev1, super::Event::Block(b) if b.height().get() == 1));
            let (synced, ev2) = synced.next().await.unwrap();
            assert!(matches!(ev2, super::Event::Tip(t) if t.height() == 2));
            let (_synced, ev3) = synced.next().await.unwrap();
            assert!(matches!(ev3, super::Event::Tip(t) if t.height() == 3));
            let _ = done_tx.send(());
            owner.shutdown().await.unwrap();
        });
        peer_thread.join().unwrap();
    }

    #[test]
    fn sync_turns_handle_emits_progress_only_for_headers() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let h1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0x11; 32],
            time: genesis.time + 1,
            ..genesis
        });
        let sendheaders_frame =
            crate::transport::encode(network, crate::protocol::SENDHEADERS, &[]);
        let hdr1_frame = crate::transport::encode(
            network,
            crate::protocol::HEADERS,
            &crate::fixtures::headers_payload_with(&[h1]),
        );

        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            read_first_get_headers(&mut stream);
            assert_ping(&read_message(&mut stream));
            stream.write_all(&sendheaders_frame).unwrap();
            stream.write_all(&hdr1_frame).unwrap();
            let _ = done_rx.recv();
        });

        let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
            network,
            crate::chainparams::AssumeValid::disabled(),
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let metrics = crate::metrics::Metrics::from_handle(&handle);
        block_on(async {
            let (connection, _theirs) = super::handshake_with_handle::<std::convert::Infallible>(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &handle,
                &metrics,
                |_| Ok(()),
            )
            .await
            .unwrap()
            .unwrap();
            let mut progress_events = Vec::new();
            let (_synced, tip) = connection
                .sync_with_progress(|progress| {
                    progress_events.push(progress);
                    Ok::<(), std::convert::Infallible>(())
                })
                .await
                .unwrap()
                .unwrap();
            assert_eq!(tip.height(), 1);
            assert!(progress_events.is_empty());
            let _ = done_tx.send(());
            owner.shutdown().await.unwrap();
        });
        peer_thread.join().unwrap();
    }

    #[test]
    fn peer_traffic_and_connection_stats_track_bytes_timestamps_and_relay() {
        let mut traffic = super::PeerTraffic::default();
        traffic.record_send(120, 1_700_000_001);
        traffic.record_send(80, 1_700_000_002);
        assert_eq!(traffic.bytes_sent, 200);
        assert_eq!(traffic.last_send, 1_700_000_002);
        assert_eq!(traffic.bytes_recv, 0);
        assert_eq!(traffic.last_recv, 0);

        traffic.record_recv(64, 1_700_000_003);
        traffic.record_recv(36, 1_700_000_004);
        assert_eq!(traffic.bytes_recv, 100);
        assert_eq!(traffic.last_recv, 1_700_000_004);
        assert_eq!(traffic.bytes_sent, 200);
        assert_eq!(traffic.last_send, 1_700_000_002);

        let mut chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::new(&chain);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&listener);
            let ping = read_message(&mut stream);
            assert_ping(&ping);
            let pong = crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::PONG,
                ping.payload(),
            );
            read_first_get_headers(&mut stream);
            stream.write_all(&empty_headers_frame()).unwrap();
            read_send_headers(&mut stream);
            stream.write_all(&pong).unwrap();
        });
        let mut sync_stats = Vec::new();
        let mut observed_stats = Vec::new();
        let (addr_relay, conn_stats, synced_stats, ended) = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            let addr_relay = connection.addr_relay();
            let conn_stats = connection.stats();
            let (synced, _tip) = connection
                .sync_with_handlers(
                    |_| Ok::<(), std::convert::Infallible>(()),
                    |_| Ok(()),
                    |_| {},
                    |stats| sync_stats.push(stats),
                )
                .await
                .unwrap()
                .unwrap();
            let synced_stats = synced.stats();
            let ended = synced
                .next_with_handlers(|_| {}, |stats| observed_stats.push(stats))
                .await;
            (addr_relay, conn_stats, synced_stats, ended)
        });
        peer_thread.join().unwrap();
        assert!(matches!(ended, Err(super::RunError::Closed)));
        assert!(addr_relay);
        assert!(conn_stats.bytes_sent > 0);
        assert!(conn_stats.bytes_recv > 0);
        assert!(conn_stats.last_send > 0);
        assert!(conn_stats.last_recv > 0);
        assert!(conn_stats.ping_time.is_none());
        assert!(conn_stats.in_flight.is_empty());
        assert!(conn_stats.stall.is_none());
        assert!(!sync_stats.is_empty());
        assert!(sync_stats[0].bytes_sent > conn_stats.bytes_sent);
        assert!(synced_stats.bytes_sent > conn_stats.bytes_sent);
        assert!(synced_stats.bytes_recv > conn_stats.bytes_recv);
        assert!(synced_stats.last_send >= conn_stats.last_send);
        assert!(synced_stats.last_recv >= conn_stats.last_recv);
        assert!(observed_stats.len() >= 2);
        assert!(observed_stats[0].bytes_sent > synced_stats.bytes_sent);
        assert!(observed_stats[0].ping_time.is_none());
        let last_stats = observed_stats.last().unwrap();
        assert!(last_stats.bytes_sent >= observed_stats[0].bytes_sent);
        assert!(last_stats.bytes_recv > synced_stats.bytes_recv);
        assert!(last_stats.ping_time.is_some());

        let anchor_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let anchor_peer = anchor_listener.local_addr().unwrap();
        let anchor_thread = std::thread::spawn(move || {
            let _stream = accept_handshake(&anchor_listener);
        });
        let anchor_relay = block_on(async {
            let (connection, _theirs) = super::handshake(
                &super::Destination::Anchor(super::PeerAddress::new(anchor_peer).unwrap()),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            connection.addr_relay()
        });
        anchor_thread.join().unwrap();
        assert!(!anchor_relay);

        let stall_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stall_peer = stall_listener.local_addr().unwrap();
        let stall_thread = std::thread::spawn(move || {
            let mut stream = accept_sync(&stall_listener);
            assert_ping(&read_message(&mut stream));
            read_first_get_headers(&mut stream);
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
        });
        let mut sync_stalls = Vec::new();
        let mut stall_stats = Vec::new();
        let sync_result = block_on(async {
            let (connection, _theirs) = super::handshake(
                &destination(stall_peer),
                super::Transport::V1Only,
                None,
                &mut chain,
                &metrics,
            )
            .await
            .unwrap();
            tokio::time::pause();
            connection
                .sync_with_handlers(
                    |_| Ok::<(), std::convert::Infallible>(()),
                    |stall| {
                        sync_stalls.push(stall);
                        Ok(())
                    },
                    |_| {},
                    |stats| stall_stats.push(stats),
                )
                .await
                .unwrap()
        });
        stall_thread.join().unwrap();
        assert!(matches!(
            sync_result,
            Err(super::RunError::NetProcessing(
                crate::net_processing::PeerError::HeadersTimeout
            ))
        ));
        assert_eq!(sync_stalls.len(), 1);
        assert_eq!(sync_stalls[0].kind(), super::StallKind::Ping);
        assert!(
            stall_stats
                .iter()
                .any(|stats| stats.stall == Some(sync_stalls[0]))
        );
    }

    #[test]
    fn connect_first_for_task_reports_one_based_attempt_before_fallback() {
        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let open_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open_addr = open_listener.local_addr().unwrap();
        let accept_thread = std::thread::spawn(move || {
            let _ = open_listener.accept();
        });

        block_on(async {
            let addresses = super::Addresses {
                before: vec![super::PeerAddress::new(closed_addr).unwrap()],
                last: super::PeerAddress::new(open_addr).unwrap(),
            };
            let dest = super::Destination::Name {
                name: super::Name::new("localhost").unwrap(),
                port: std::num::NonZeroU16::new(open_addr.port()).unwrap(),
            };
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let (connected_addr, _stream) = super::connect_first_for_task(&dest, &addresses, &tx)
                .await
                .unwrap();
            assert_eq!(connected_addr.socket_addr(), open_addr);
            match rx.try_recv().unwrap() {
                super::ConnToOwner::DialAttempt {
                    attempt,
                    addresses: count,
                    address,
                    ..
                } => {
                    assert_eq!(attempt, 1);
                    assert_eq!(count, 2);
                    assert_eq!(address, closed_addr);
                }
                other => panic!("expected DialAttempt, got {other:?}"),
            }
        });
        accept_thread.join().unwrap();
    }
}

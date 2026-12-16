use crate::serialize::{Decode, Encode};

const BIP155_ADDRESS_LENGTH_MAX: usize = 512;

const NETWORK_IPV4: u8 = 1;
const NETWORK_IPV6: u8 = 2;
const NETWORK_TORV3: u8 = 4;
const NETWORK_I2P: u8 = 5;
const NETWORK_CJDNS: u8 = 6;

const IPV4_LENGTH: usize = 4;
const IPV6_LENGTH: usize = 16;
const TORV3_LENGTH: usize = 32;
const I2P_LENGTH: usize = 32;
const CJDNS_LENGTH: usize = 16;

const IPV4_IN_IPV6_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

const ADDR_V1_ENTRY_BYTES: usize = size_of::<u32>() + size_of::<u64>() + 16 + size_of::<u16>();

const ADDR_V2_ENTRY_FIXED_BYTES: usize =
    size_of::<u32>() + size_of::<u8>() + size_of::<u8>() + size_of::<u16>();

const ADDRESS_COST_TENTHS: u64 = 10;

const REFILL_TENTHS_PER_SECOND: u64 = 1;

const TOKENS_TENTHS_MAX: u64 = 10_000;

pub const GETADDR_CACHE_TTL_MIN_SECS: u64 = 21 * 3_600;
pub const GETADDR_CACHE_TTL_JITTER_SECS: u64 = 6 * 3_600;
pub const GETADDR_MAX_ADDRESSES: usize = crate::p2p_bounds::ADDR_COUNT_MAX;
pub const GETADDR_MAX_PCT: u8 = 23;

const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(IPV4_LENGTH == 4);
const _: () = assert!(IPV6_LENGTH == 16);
const _: () = assert!(IPV4_LENGTH < 0xfd);
const _: () = assert!(IPV6_LENGTH < 0xfd);
const _: () = assert!(ADDR_V1_ENTRY_BYTES == 30);
const _: () = assert!(ADDR_V2_ENTRY_FIXED_BYTES == 8);
const _: () = assert!(
    3 + crate::p2p_bounds::ADDR_COUNT_MAX * (ADDR_V2_ENTRY_FIXED_BYTES + 9 + IPV6_LENGTH)
        <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize
);
const _: () =
    assert!(TOKENS_TENTHS_MAX == crate::p2p_bounds::ADDR_COUNT_MAX as u64 * ADDRESS_COST_TENTHS);
const _: () = assert!(REFILL_TENTHS_PER_SECOND * 10 == ADDRESS_COST_TENTHS);
const _: () = assert!(GETADDR_CACHE_TTL_MIN_SECS == 75_600);
const _: () = assert!(GETADDR_CACHE_TTL_JITTER_SECS == 21_600);
const _: () = assert!(GETADDR_CACHE_TTL_MIN_SECS + GETADDR_CACHE_TTL_JITTER_SECS == 27 * 3_600);
const _: () = assert!(GETADDR_MAX_ADDRESSES == crate::p2p_bounds::ADDR_COUNT_MAX);
const _: () = assert!(GETADDR_MAX_PCT == 23);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    Payload(crate::serialize::Error),
    TooMany(usize),
    AddressTooLong(usize),
    AddressLength { network: u8, length: usize },
    TrailingBytes(usize),
}

impl std::fmt::Display for AddrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AddrError::Payload(error) => write!(f, "addr payload: {error}"),
            AddrError::TooMany(count) => write!(
                f,
                "{count} addresses, more than {}",
                crate::p2p_bounds::ADDR_COUNT_MAX
            ),
            AddrError::AddressTooLong(length) => write!(
                f,
                "an address of {length} bytes, more than {BIP155_ADDRESS_LENGTH_MAX}"
            ),
            AddrError::AddressLength { network, length } => {
                write!(f, "an address of network {network} with {length} bytes")
            }
            AddrError::TrailingBytes(remaining) => {
                write!(f, "unexpected payload of {remaining} bytes")
            }
        }
    }
}

impl std::error::Error for AddrError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireAddr {
    pub addr: std::net::SocketAddr,
    pub services: u64,
    pub time: u32,
}

pub type ReceivedAddr = WireAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrFormat {
    V1,
    V2,
}

impl AddrFormat {
    pub(crate) fn from_msg_type(msg_type: crate::protocol::MessageType) -> Option<Self> {
        if msg_type == crate::protocol::ADDR {
            Some(Self::V1)
        } else if msg_type == crate::protocol::ADDRV2 {
            Some(Self::V2)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AddrNetwork {
    Ipv4,
    Ipv6,
}

impl AddrNetwork {
    pub fn from_ip(ip: std::net::IpAddr) -> Self {
        match ip.to_canonical() {
            std::net::IpAddr::V4(_) => Self::Ipv4,
            std::net::IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    accepted: Vec<WireAddr>,
    rate_limited: usize,
}

impl Received {
    pub fn accepted(&self) -> &[WireAddr] {
        assert!(self.accepted.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
        &self.accepted
    }

    pub fn rate_limited(&self) -> usize {
        assert!(self.accepted.len() + self.rate_limited <= crate::p2p_bounds::ADDR_COUNT_MAX);
        self.rate_limited
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddrBucket {
    tokens_tenths: u64,
    updated: u64,
}

impl AddrBucket {
    pub fn new(now: u64) -> AddrBucket {
        AddrBucket {
            tokens_tenths: ADDRESS_COST_TENTHS,
            updated: now,
        }
    }

    pub fn getaddr_sent(now: u64) -> AddrBucket {
        AddrBucket {
            tokens_tenths: ADDRESS_COST_TENTHS + TOKENS_TENTHS_MAX,
            updated: now,
        }
    }

    pub fn receive_payload(
        &mut self,
        format: AddrFormat,
        payload: &[u8],
        now: u64,
    ) -> Result<Received, AddrError> {
        assert!(self.tokens_tenths <= ADDRESS_COST_TENTHS + TOKENS_TENTHS_MAX);
        let mut input = payload;
        let mut accepted = decode(format, &mut input)?;
        let decoded_count = accepted.len();
        assert!(decoded_count <= crate::p2p_bounds::ADDR_COUNT_MAX);

        let elapsed = now.saturating_sub(self.updated);
        let refilled = self
            .tokens_tenths
            .saturating_add(elapsed.saturating_mul(REFILL_TENTHS_PER_SECOND))
            .min(TOKENS_TENTHS_MAX);
        self.tokens_tenths = self.tokens_tenths.max(refilled);
        self.updated = self.updated.max(now);

        let mut kept = 0;
        while kept < accepted.len() && self.tokens_tenths >= ADDRESS_COST_TENTHS {
            self.tokens_tenths -= ADDRESS_COST_TENTHS;
            kept += 1;
        }
        let rate_limited = accepted.len() - kept;
        accepted.truncate(kept);
        assert_eq!(accepted.len() + rate_limited, decoded_count);
        assert!(self.tokens_tenths <= ADDRESS_COST_TENTHS + TOKENS_TENTHS_MAX);
        Ok(Received {
            accepted,
            rate_limited,
        })
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn receive(
        &mut self,
        message: &crate::transport::Message,
        now: u64,
    ) -> Result<Received, AddrError> {
        let format = AddrFormat::from_msg_type(message.msg_type())
            .expect("AddrBucket::receive expects addr or addrv2");
        self.receive_payload(format, message.payload(), now)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CachedReply {
    addresses: Vec<WireAddr>,
    expires_at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GetAddrCache {
    ipv4: Option<CachedReply>,
    ipv6: Option<CachedReply>,
}

impl GetAddrCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn slot(&self, network: AddrNetwork) -> &Option<CachedReply> {
        match network {
            AddrNetwork::Ipv4 => &self.ipv4,
            AddrNetwork::Ipv6 => &self.ipv6,
        }
    }

    fn slot_mut(&mut self, network: AddrNetwork) -> &mut Option<CachedReply> {
        match network {
            AddrNetwork::Ipv4 => &mut self.ipv4,
            AddrNetwork::Ipv6 => &mut self.ipv6,
        }
    }

    pub fn expires_at(&self, network: AddrNetwork) -> Option<u64> {
        self.slot(network).as_ref().map(|entry| entry.expires_at)
    }

    pub fn reply<G: crate::netgroup::GroupMapper>(
        &mut self,
        network: AddrNetwork,
        addrman: &crate::addrman::AddrMan<G>,
        now: u64,
        rng: &mut impl crate::addrman::AddrRng,
    ) -> Vec<WireAddr> {
        let cached = match self.slot_mut(network) {
            Some(entry) if now < entry.expires_at => entry,
            slot => {
                let addresses = addrman.get_addr(GETADDR_MAX_ADDRESSES, GETADDR_MAX_PCT, now, rng);
                assert!(addresses.len() <= GETADDR_MAX_ADDRESSES);
                let jitter = rng.next_u64() % GETADDR_CACHE_TTL_JITTER_SECS;
                let ttl = GETADDR_CACHE_TTL_MIN_SECS + jitter;
                assert!(ttl >= GETADDR_CACHE_TTL_MIN_SECS);
                assert!(ttl < GETADDR_CACHE_TTL_MIN_SECS + GETADDR_CACHE_TTL_JITTER_SECS);
                slot.insert(CachedReply {
                    addresses,
                    expires_at: now.saturating_add(ttl),
                })
            }
        };
        assert!(cached.addresses.len() <= GETADDR_MAX_ADDRESSES);
        let mut reply = cached.addresses.clone();
        shuffle(&mut reply, rng);
        assert!(reply.len() <= GETADDR_MAX_ADDRESSES);
        reply
    }
}

fn shuffle<T>(items: &mut [T], rng: &mut impl crate::addrman::AddrRng) {
    assert!(items.len() <= GETADDR_MAX_ADDRESSES);
    for index in (1..items.len()).rev() {
        let bound = u64::try_from(index + 1).expect("slice length fits in u64");
        let pick = usize::try_from(rng.next_u64() % bound).expect("pick fits in usize");
        assert!(pick <= index);
        items.swap(index, pick);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrReply {
    format: AddrFormat,
    addresses: Vec<WireAddr>,
}

impl AddrReply {
    pub const fn format(&self) -> AddrFormat {
        self.format
    }

    pub fn addresses(&self) -> &[WireAddr] {
        assert!(!self.addresses.is_empty());
        assert!(self.addresses.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
        &self.addresses
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        assert!(!self.addresses.is_empty());
        assert!(self.addresses.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
        let payload = encode(self.format, &self.addresses)
            .expect("AddrReply holds at most ADDR_COUNT_MAX addresses");
        assert!(!payload.is_empty());
        assert!(payload.len() <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
        payload
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InboundGetAddr {
    Ready {
        peer_network: AddrNetwork,
        format: AddrFormat,
    },
    Replied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerAddrKind {
    BlockRelayOnly,
    Outbound {
        bucket: AddrBucket,
    },
    Inbound {
        bucket: AddrBucket,
        getaddr: InboundGetAddr,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerAddrRelay {
    kind: PeerAddrKind,
}

impl PeerAddrRelay {
    pub fn outbound_full(now: u64) -> Self {
        Self {
            kind: PeerAddrKind::Outbound {
                bucket: AddrBucket::getaddr_sent(now),
            },
        }
    }

    pub const fn block_relay_only() -> Self {
        Self {
            kind: PeerAddrKind::BlockRelayOnly,
        }
    }

    pub fn inbound(peer_ip: std::net::IpAddr, format: AddrFormat, now: u64) -> Self {
        Self {
            kind: PeerAddrKind::Inbound {
                bucket: AddrBucket::new(now),
                getaddr: InboundGetAddr::Ready {
                    peer_network: AddrNetwork::from_ip(peer_ip),
                    format,
                },
            },
        }
    }

    pub const fn should_send_getaddr(&self) -> bool {
        matches!(self.kind, PeerAddrKind::Outbound { .. })
    }

    pub fn on_addr_payload(
        &mut self,
        format: AddrFormat,
        payload: &[u8],
        now: u64,
    ) -> Result<Option<Received>, AddrError> {
        match &mut self.kind {
            PeerAddrKind::BlockRelayOnly => check_ignored_addr_count(payload).map(|()| None),
            PeerAddrKind::Outbound { bucket } | PeerAddrKind::Inbound { bucket, .. } => {
                bucket.receive_payload(format, payload, now).map(Some)
            }
        }
    }

    pub fn on_getaddr<G: crate::netgroup::GroupMapper>(
        &mut self,
        cache: &mut GetAddrCache,
        addrman: &crate::addrman::AddrMan<G>,
        now: u64,
        rng: &mut impl crate::addrman::AddrRng,
    ) -> Option<AddrReply> {
        let PeerAddrKind::Inbound { getaddr, .. } = &mut self.kind else {
            return None;
        };
        let InboundGetAddr::Ready {
            peer_network,
            format,
        } = std::mem::replace(getaddr, InboundGetAddr::Replied)
        else {
            return None;
        };
        let addresses = cache.reply(peer_network, addrman, now, rng);
        if addresses.is_empty() {
            return None;
        }
        assert!(!addresses.is_empty());
        assert!(addresses.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
        Some(AddrReply { format, addresses })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddrMessage {
    Addr(Vec<WireAddr>),
    AddrV2(Vec<WireAddr>),
    GetAddr,
    SendAddrV2,
}

impl AddrMessage {
    pub fn encode_payload(&self) -> Result<Vec<u8>, AddrError> {
        match self {
            Self::Addr(addrs) => encode_v1(addrs),
            Self::AddrV2(addrs) => encode_v2(addrs),
            Self::GetAddr | Self::SendAddrV2 => Ok(Vec::new()),
        }
    }

    pub fn encode_frame(&self, network: crate::chainparams::Network) -> Result<Vec<u8>, AddrError> {
        let payload = self.encode_payload()?;
        assert!(payload.len() <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
        Ok(crate::transport::encode(network, self.msg_type(), &payload))
    }

    const fn msg_type(&self) -> crate::protocol::MessageType {
        match self {
            Self::Addr(_) => crate::protocol::ADDR,
            Self::AddrV2(_) => crate::protocol::ADDRV2,
            Self::GetAddr => crate::protocol::GETADDR,
            Self::SendAddrV2 => crate::protocol::SENDADDRV2,
        }
    }
}

pub fn decode_getaddr(input: &[u8]) -> Result<(), AddrError> {
    if input.is_empty() {
        Ok(())
    } else {
        Err(AddrError::TrailingBytes(input.len()))
    }
}

pub fn decode_sendaddrv2(input: &[u8]) -> Result<(), AddrError> {
    if input.is_empty() {
        Ok(())
    } else {
        Err(AddrError::TrailingBytes(input.len()))
    }
}

pub fn encode(format: AddrFormat, addrs: &[WireAddr]) -> Result<Vec<u8>, AddrError> {
    match format {
        AddrFormat::V1 => encode_v1(addrs),
        AddrFormat::V2 => encode_v2(addrs),
    }
}

pub fn decode(format: AddrFormat, input: &mut &[u8]) -> Result<Vec<WireAddr>, AddrError> {
    match format {
        AddrFormat::V1 => decode_v1(input),
        AddrFormat::V2 => decode_v2(input),
    }
}

pub fn encode_v1(addrs: &[WireAddr]) -> Result<Vec<u8>, AddrError> {
    if crate::p2p_bounds::check_addr_count(addrs.len()).is_err() {
        return Err(AddrError::TooMany(addrs.len()));
    }
    assert!(addrs.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
    let count_len = crate::serialize::compact_size_length(addrs.len());
    let expected_len = count_len + addrs.len() * ADDR_V1_ENTRY_BYTES;
    assert!(expected_len <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
    let mut out = Vec::with_capacity(expected_len);
    crate::serialize::write_compact_size(&mut out, addrs.len());
    for entry in addrs {
        entry.time.encode(&mut out);
        entry.services.encode(&mut out);
        let ip = match entry.addr.ip().to_canonical() {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            std::net::IpAddr::V6(v6) => v6.octets(),
        };
        ip.encode(&mut out);
        entry.addr.port().to_be_bytes().encode(&mut out);
    }
    assert_eq!(out.len(), expected_len);
    Ok(out)
}

pub fn encode_v2(addrs: &[WireAddr]) -> Result<Vec<u8>, AddrError> {
    if crate::p2p_bounds::check_addr_count(addrs.len()).is_err() {
        return Err(AddrError::TooMany(addrs.len()));
    }
    assert!(addrs.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
    let mut expected_len = crate::serialize::compact_size_length(addrs.len());
    for entry in addrs {
        let ip_len = match entry.addr.ip().to_canonical() {
            std::net::IpAddr::V4(_) => IPV4_LENGTH,
            std::net::IpAddr::V6(_) => IPV6_LENGTH,
        };
        expected_len += ADDR_V2_ENTRY_FIXED_BYTES
            + crate::serialize::compact_u64_length(entry.services)
            + ip_len;
    }
    assert!(expected_len <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
    let mut out = Vec::with_capacity(expected_len);
    crate::serialize::write_compact_size(&mut out, addrs.len());
    for entry in addrs {
        entry.time.encode(&mut out);
        crate::serialize::write_compact_u64(&mut out, entry.services);
        match entry.addr.ip().to_canonical() {
            std::net::IpAddr::V4(v4) => {
                NETWORK_IPV4.encode(&mut out);
                u8::try_from(IPV4_LENGTH)
                    .expect("IPV4_LENGTH fits in u8")
                    .encode(&mut out);
                v4.octets().encode(&mut out);
            }
            std::net::IpAddr::V6(v6) => {
                NETWORK_IPV6.encode(&mut out);
                u8::try_from(IPV6_LENGTH)
                    .expect("IPV6_LENGTH fits in u8")
                    .encode(&mut out);
                v6.octets().encode(&mut out);
            }
        }
        entry.addr.port().to_be_bytes().encode(&mut out);
    }
    assert_eq!(out.len(), expected_len);
    Ok(out)
}

fn read_count(input: &mut &[u8]) -> Result<usize, AddrError> {
    let count = crate::serialize::read_compact_u64(input)
        .map_err(|error| AddrError::Payload(error.into()))?;
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    crate::p2p_bounds::check_addr_count(count).map_err(|_| AddrError::TooMany(count))?;
    Ok(count)
}

pub(crate) fn check_ignored_addr_count(mut payload: &[u8]) -> Result<(), AddrError> {
    match read_count(&mut payload) {
        Err(error @ AddrError::TooMany(_)) => Err(error),
        _ => Ok(()),
    }
}

fn read_port(input: &mut &[u8]) -> Result<u16, AddrError> {
    let port = <[u8; 2]>::decode(input).map_err(AddrError::Payload)?;
    Ok(u16::from_be_bytes(port))
}

pub fn decode_v1(input: &mut &[u8]) -> Result<Vec<WireAddr>, AddrError> {
    let count = read_count(input)?;
    assert!(count <= crate::p2p_bounds::ADDR_COUNT_MAX);
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        let time = u32::decode(input).map_err(AddrError::Payload)?;
        let services = u64::decode(input).map_err(AddrError::Payload)?;
        let ip = <[u8; 16]>::decode(input).map_err(AddrError::Payload)?;
        let port = read_port(input)?;
        let ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)).to_canonical();
        addresses.push(WireAddr {
            addr: std::net::SocketAddr::new(ip, port),
            services,
            time,
        });
    }
    assert_eq!(addresses.len(), count);
    Ok(addresses)
}

pub fn decode_v2(input: &mut &[u8]) -> Result<Vec<WireAddr>, AddrError> {
    let count = read_count(input)?;
    assert!(count <= crate::p2p_bounds::ADDR_COUNT_MAX);
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        let time = u32::decode(input).map_err(AddrError::Payload)?;
        let services = crate::serialize::read_compact_u64(input)
            .map_err(|error| AddrError::Payload(error.into()))?;
        let network = u8::decode(input).map_err(AddrError::Payload)?;
        let length = crate::serialize::read_compact_size(input).map_err(AddrError::Payload)?;
        if length > BIP155_ADDRESS_LENGTH_MAX {
            return Err(AddrError::AddressTooLong(length));
        }
        let (bytes, rest) = input
            .split_at_checked(length)
            .ok_or(AddrError::Payload(crate::serialize::Error::UnexpectedEnd))?;
        *input = rest;
        let port = read_port(input)?;
        let ip = match network {
            NETWORK_IPV4 => match *bytes {
                [a, b, c, d] => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))),
                _ => return Err(AddrError::AddressLength { network, length }),
            },
            NETWORK_IPV6 => match <[u8; 16]>::try_from(bytes) {
                Ok(octets) if octets[..12] == IPV4_IN_IPV6_PREFIX => None,
                Ok(octets) => Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))),
                Err(_) => return Err(AddrError::AddressLength { network, length }),
            },
            NETWORK_TORV3 if length == TORV3_LENGTH => None,
            NETWORK_I2P if length == I2P_LENGTH => None,
            NETWORK_CJDNS if length == CJDNS_LENGTH => None,
            NETWORK_TORV3 | NETWORK_I2P | NETWORK_CJDNS => {
                return Err(AddrError::AddressLength { network, length });
            }
            _ => None,
        };
        if let Some(ip) = ip {
            addresses.push(WireAddr {
                addr: std::net::SocketAddr::new(ip, port),
                services,
                time,
            });
        }
    }
    assert!(addresses.len() <= count);
    Ok(addresses)
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    const PAYLOAD_MAX: usize = 64 * 1024;

    const SETTINGS_SIZE: usize = 3 * size_of::<u16>() + 2;

    const WRITTEN_ENTRY_SIZE: usize = size_of::<u32>() + 16 + size_of::<u16>();

    const NETWORK_UNASSIGNED: u8 = 0;

    const CLOCK_START: u64 = u64::MAX / 2;

    const KNOWN_LENGTHS: [(u8, usize); 5] = [
        (super::NETWORK_IPV4, super::IPV4_LENGTH),
        (super::NETWORK_IPV6, super::IPV6_LENGTH),
        (super::NETWORK_TORV3, super::TORV3_LENGTH),
        (super::NETWORK_I2P, super::I2P_LENGTH),
        (super::NETWORK_CJDNS, super::CJDNS_LENGTH),
    ];

    const BUCKET_TENTHS_MAX: u64 = super::ADDRESS_COST_TENTHS + super::TOKENS_TENTHS_MAX;

    const _: () = assert!(PAYLOAD_MAX <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
    const _: () = assert!(crate::p2p_bounds::ADDR_COUNT_MAX < u16::MAX as usize);
    const _: () = assert!(BUCKET_TENTHS_MAX < u16::MAX as u64);
    const _: () = assert!(u8::MAX as usize * 2 + 2 == super::BIP155_ADDRESS_LENGTH_MAX);

    struct Session {
        bucket: super::AddrBucket,
        now: u64,
        step: i64,
    }

    impl Session {
        fn receive(
            &mut self,
            msg_type: crate::protocol::MessageType,
            payload: &[u8],
            decoded: Result<Vec<std::net::SocketAddr>, super::AddrError>,
        ) {
            let before = self.bucket;
            assert!(before.tokens_tenths <= BUCKET_TENTHS_MAX);
            let received = self.bucket.receive(&message(msg_type, payload), self.now);
            match (decoded, received) {
                (Ok(addresses), Ok(received)) => {
                    let elapsed = self.now.saturating_sub(before.updated);
                    let refilled = before.tokens_tenths.max(
                        (before.tokens_tenths + elapsed * super::REFILL_TENTHS_PER_SECOND)
                            .min(super::TOKENS_TENTHS_MAX),
                    );
                    let kept = received.accepted().len();
                    assert_eq!(kept + received.rate_limited(), addresses.len());
                    let received_addrs: Vec<std::net::SocketAddr> =
                        received.accepted().iter().map(|entry| entry.addr).collect();
                    assert_eq!(received_addrs, addresses[..kept]);
                    let tokens_count = usize::try_from(refilled / super::ADDRESS_COST_TENTHS)
                        .expect("the bucket holds at most 1001 addresses");
                    assert_eq!(kept, addresses.len().min(tokens_count));
                    let kept_tenths = u64::try_from(kept).expect("kept is at most 1000")
                        * super::ADDRESS_COST_TENTHS;
                    assert_eq!(self.bucket.tokens_tenths, refilled - kept_tenths);
                    assert_eq!(self.bucket.updated, before.updated.max(self.now));
                }
                (Err(decoded), Err(received)) => {
                    assert_eq!(decoded, received);
                    assert_eq!(self.bucket, before);
                }
                (decoded, received) => {
                    panic!("the decode gave {decoded:?}, and the bucket gave {received:?}")
                }
            }
            self.now = self
                .now
                .checked_add_signed(self.step)
                .expect("four steps of 2^15 seconds stay inside the clock");
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Tail {
        None,
        TooMany,
        Dropped { network: u8, length: usize },
        WrongLength { network: u8, length: usize },
        TooLong { network: u8 },
    }

    impl Tail {
        fn new(mode: u8, choice: u8) -> Tail {
            match mode % 4 {
                0 => Tail::None,
                1 => Tail::TooMany,
                2 => match KNOWN_LENGTHS.iter().find(|(network, _)| *network == choice) {
                    Some(&(network, length))
                        if network != super::NETWORK_IPV4 && network != super::NETWORK_IPV6 =>
                    {
                        Tail::Dropped { network, length }
                    }
                    Some(_) => Tail::Dropped {
                        network: NETWORK_UNASSIGNED,
                        length: usize::from(choice),
                    },
                    None => Tail::Dropped {
                        network: choice,
                        length: usize::from(choice) * 2 + 2,
                    },
                },
                _ => match KNOWN_LENGTHS.get(usize::from(choice) % (KNOWN_LENGTHS.len() + 1)) {
                    Some(&(network, length)) => Tail::WrongLength {
                        network,
                        length: if choice < 0x80 {
                            length + 1
                        } else {
                            length - 1
                        },
                    },
                    None => Tail::TooLong { network: choice },
                },
            }
        }

        fn entry(self) -> Option<(u8, usize)> {
            match self {
                Tail::None | Tail::TooMany => None,
                Tail::Dropped { network, length } | Tail::WrongLength { network, length } => {
                    Some((network, length))
                }
                Tail::TooLong { network } => Some((network, super::BIP155_ADDRESS_LENGTH_MAX + 1)),
            }
        }
    }

    pub fn addr(data: &[u8]) {
        let mut settings = [0; SETTINGS_SIZE];
        for (setting, byte) in settings.iter_mut().zip(data) {
            *setting = *byte;
        }
        let [
            count_0,
            count_1,
            tokens_0,
            tokens_1,
            step_0,
            step_1,
            mode,
            choice,
        ] = settings;
        let count = usize::from(u16::from_le_bytes([count_0, count_1]))
            % (crate::p2p_bounds::ADDR_COUNT_MAX + 1);
        let tokens_tenths =
            u64::from(u16::from_le_bytes([tokens_0, tokens_1])) % (BUCKET_TENTHS_MAX + 1);
        let mut session = Session {
            bucket: super::AddrBucket {
                tokens_tenths,
                updated: CLOCK_START,
            },
            now: CLOCK_START,
            step: i64::from(i16::from_le_bytes([step_0, step_1])),
        };

        let payload = &data[..data.len().min(PAYLOAD_MAX)];
        for msg_type in [crate::protocol::ADDR, crate::protocol::ADDRV2] {
            let decoded = decode(msg_type, payload);
            if let Ok(addresses) = &decoded {
                check_addresses(addresses);
            }
            session.receive(msg_type, payload, decoded);
        }

        let addresses = written_addresses(data, count);
        check_addresses(&addresses);
        let tail = Tail::new(mode, choice);

        let v1_count = match tail {
            Tail::TooMany => crate::p2p_bounds::ADDR_COUNT_MAX + 1 + count,
            Tail::None | Tail::Dropped { .. } | Tail::WrongLength { .. } | Tail::TooLong { .. } => {
                count
            }
        };
        let v1_expected = if v1_count > crate::p2p_bounds::ADDR_COUNT_MAX {
            Err(super::AddrError::TooMany(v1_count))
        } else {
            Ok(addresses.clone())
        };

        let v2_count = v1_count + usize::from(tail.entry().is_some());
        let v2_expected = match tail {
            _ if v2_count > crate::p2p_bounds::ADDR_COUNT_MAX => {
                Err(super::AddrError::TooMany(v2_count))
            }
            Tail::WrongLength { network, length } => {
                Err(super::AddrError::AddressLength { network, length })
            }
            Tail::TooLong { .. } => Err(super::AddrError::AddressTooLong(
                super::BIP155_ADDRESS_LENGTH_MAX + 1,
            )),
            Tail::None | Tail::TooMany | Tail::Dropped { .. } => Ok(addresses.clone()),
        };

        for (msg_type, payload, expected) in [
            (
                crate::protocol::ADDR,
                v1_payload(&addresses, v1_count),
                v1_expected,
            ),
            (
                crate::protocol::ADDRV2,
                v2_payload(&addresses, v2_count, tail.entry()),
                v2_expected,
            ),
        ] {
            let decoded = decode(msg_type, &payload);
            assert_eq!(decoded, expected, "{tail:?}");
            session.receive(msg_type, &payload, decoded);
        }

        let wire_entries: Vec<super::WireAddr> = addresses
            .iter()
            .enumerate()
            .map(|(index, &addr)| super::WireAddr {
                addr,
                services: u64::try_from(index).expect("index fits in u64") << (index % 56),
                time: u32::try_from(index).expect("index fits in u32"),
            })
            .collect();
        for format in [super::AddrFormat::V1, super::AddrFormat::V2] {
            let encoded = super::encode(format, &wire_entries)
                .expect("written addresses fit within ADDR_COUNT_MAX");
            let mut cursor = encoded.as_slice();
            let round_tripped =
                super::decode(format, &mut cursor).expect("encoded payload decodes cleanly");
            assert!(cursor.is_empty());
            assert_eq!(round_tripped, wire_entries);
        }
        let getaddr_ok = super::decode_getaddr(payload).is_ok();
        let sendaddrv2_ok = super::decode_sendaddrv2(payload).is_ok();
        assert_eq!(getaddr_ok, payload.is_empty());
        assert_eq!(sendaddrv2_ok, payload.is_empty());
    }

    fn decode(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<Vec<std::net::SocketAddr>, super::AddrError> {
        let mut input = payload;
        let entries = if msg_type == crate::protocol::ADDRV2 {
            super::decode_v2(&mut input)?
        } else {
            assert_eq!(msg_type, crate::protocol::ADDR);
            super::decode_v1(&mut input)?
        };
        Ok(entries.into_iter().map(|entry| entry.addr).collect())
    }

    fn check_addresses(addresses: &[std::net::SocketAddr]) {
        assert!(addresses.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
        for address in addresses {
            match address.ip() {
                std::net::IpAddr::V4(_) => {}
                std::net::IpAddr::V6(ip) => assert_eq!(ip.to_ipv4_mapped(), None, "{address}"),
            }
        }
    }

    fn message(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> crate::transport::Message {
        let frame = crate::transport::encode(NETWORK, msg_type, payload);
        let (header, payload) = frame.split_first_chunk().expect("a frame holds a header");
        let header =
            crate::transport::decode_header(NETWORK, header).expect("the encode writes a header");
        crate::transport::check_payload(header, payload.to_vec())
            .expect("the encode writes the checksum")
    }

    fn written_addresses(data: &[u8], count: usize) -> Vec<std::net::SocketAddr> {
        let mut bytes = data.iter().copied().cycle();
        (0..count)
            .map(|_| {
                let mut entry = [0; WRITTEN_ENTRY_SIZE];
                for (entry_byte, byte) in entry.iter_mut().zip(&mut bytes) {
                    *entry_byte = byte;
                }
                let (_, rest) = entry
                    .split_first_chunk::<4>()
                    .expect("an entry holds a time");
                let (ip, port) = rest
                    .split_first_chunk::<16>()
                    .expect("an entry holds an ip");
                let port = <[u8; 2]>::try_from(port).expect("an entry holds a port");
                let ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*ip)).to_canonical();
                std::net::SocketAddr::new(ip, u16::from_be_bytes(port))
            })
            .collect()
    }

    fn v1_payload(addresses: &[std::net::SocketAddr], count: usize) -> Vec<u8> {
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, count);
        for (index, address) in addresses.iter().enumerate() {
            let ip = match address.ip() {
                std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                std::net::IpAddr::V6(ip) => ip,
            };
            payload.extend(
                u32::try_from(index)
                    .expect("index is at most 1000")
                    .to_le_bytes(),
            );
            payload.extend(u64::MAX.to_le_bytes());
            payload.extend(ip.octets());
            payload.extend(address.port().to_be_bytes());
        }
        payload
    }

    fn v2_payload(
        addresses: &[std::net::SocketAddr],
        count: usize,
        tail: Option<(u8, usize)>,
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, count);
        for (index, address) in addresses.iter().enumerate() {
            payload.extend(
                u32::try_from(index)
                    .expect("index is at most 1000")
                    .to_le_bytes(),
            );
            crate::serialize::write_compact_size(&mut payload, index);
            match address.ip() {
                std::net::IpAddr::V4(ip) => {
                    payload.extend([super::NETWORK_IPV4, 4]);
                    payload.extend(ip.octets());
                }
                std::net::IpAddr::V6(ip) => {
                    payload.extend([super::NETWORK_IPV6, 16]);
                    payload.extend(ip.octets());
                }
            }
            payload.extend(address.port().to_be_bytes());
        }
        if let Some((network, length)) = tail {
            payload.extend(u32::MAX.to_le_bytes());
            crate::serialize::write_compact_size(&mut payload, 0);
            payload.push(network);
            crate::serialize::write_compact_size(&mut payload, length);
            payload.extend(std::iter::repeat_n(network, length));
            payload.extend(u16::MAX.to_be_bytes());
        }
        payload
    }
}

#[cfg(test)]
mod tests {
    const ADDR_V1_CORE_HEX: &str = concat!(
        "03",
        "61bc6649",
        "0000000000000000",
        "00000000000000000000000000000001",
        "0000",
        "79627683",
        "0100000000000000",
        "00000000000000000000000000000001",
        "00f1",
        "ffffffff",
        "4804000000000000",
        "00000000000000000000000000000001",
        "f1f2",
    );

    const ADDR_V2_CORE_HEX: &str = concat!(
        "03",
        "61bc6649",
        "00",
        "02",
        "10",
        "00000000000000000000000000000001",
        "0000",
        "79627683",
        "01",
        "02",
        "10",
        "00000000000000000000000000000001",
        "00f1",
        "ffffffff",
        "fd4804",
        "02",
        "10",
        "00000000000000000000000000000001",
        "f1f2",
    );

    fn message(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> crate::transport::Message {
        let network = crate::chainparams::Network::Regtest;
        let frame = crate::transport::encode(network, msg_type, payload);
        let (header, payload) = frame.split_first_chunk().unwrap();
        let header = crate::transport::decode_header(network, header).unwrap();
        crate::transport::check_payload(header, payload.to_vec()).unwrap()
    }

    fn localhost(port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))
    }

    fn v4(last: u8) -> std::net::SocketAddr {
        std::net::SocketAddr::from(([198, 51, 100, last], 8333))
    }

    fn v1_entry(address: std::net::SocketAddr) -> Vec<u8> {
        let ip = match address.ip() {
            std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            std::net::IpAddr::V6(ip) => ip,
        };
        let mut entry = Vec::new();
        entry.extend(0x4966_bc61_u32.to_le_bytes());
        entry.extend(1_u64.to_le_bytes());
        entry.extend(ip.octets());
        entry.extend(address.port().to_be_bytes());
        entry
    }

    fn v1_payload(addresses: &[std::net::SocketAddr]) -> Vec<u8> {
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, addresses.len());
        for address in addresses {
            payload.extend(v1_entry(*address));
        }
        payload
    }

    fn v2_entry(network: u8, bytes: &[u8]) -> Vec<u8> {
        let mut entry = Vec::new();
        entry.extend(0x4966_bc61_u32.to_le_bytes());
        entry.push(1);
        entry.push(network);
        crate::serialize::write_compact_size(&mut entry, bytes.len());
        entry.extend(bytes);
        entry.extend(8333_u16.to_be_bytes());
        entry
    }

    fn v2_payload(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, entries.len());
        for entry in entries {
            payload.extend(entry);
        }
        payload
    }

    fn receive_at(
        bucket: &mut super::AddrBucket,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
        now: u64,
    ) -> Result<super::Received, super::AddrError> {
        bucket.receive(&message(msg_type, payload), now)
    }

    fn accept_all(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<Vec<std::net::SocketAddr>, super::AddrError> {
        Ok(accept_all_entries(msg_type, payload)?
            .into_iter()
            .map(|entry| entry.addr)
            .collect())
    }

    fn accept_all_entries(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<Vec<super::ReceivedAddr>, super::AddrError> {
        let mut bucket = super::AddrBucket {
            tokens_tenths: super::TOKENS_TENTHS_MAX,
            updated: 0,
        };
        let received = receive_at(&mut bucket, msg_type, payload, 0)?;
        assert_eq!(received.rate_limited(), 0);
        Ok(received.accepted().to_vec())
    }

    #[test]
    fn core_addr_and_addrv2_vectors_decode_to_the_same_addresses() {
        let expected = vec![
            super::ReceivedAddr {
                addr: localhost(0),
                services: 0,
                time: 0x4966_bc61,
            },
            super::ReceivedAddr {
                addr: localhost(0x00f1),
                services: 1,
                time: 0x8376_6279,
            },
            super::ReceivedAddr {
                addr: localhost(0xf1f2),
                services: 0x0448,
                time: u32::MAX,
            },
        ];
        assert_eq!(
            accept_all_entries(
                crate::protocol::ADDR,
                &crate::fixtures::hex(ADDR_V1_CORE_HEX)
            ),
            Ok(expected.clone())
        );
        assert_eq!(
            accept_all_entries(
                crate::protocol::ADDRV2,
                &crate::fixtures::hex(ADDR_V2_CORE_HEX)
            ),
            Ok(expected)
        );
    }

    #[test]
    fn addr_maps_ipv4_in_ipv6_to_ipv4() {
        let addresses = [v4(7), localhost(8333)];
        assert_eq!(
            accept_all(crate::protocol::ADDR, &v1_payload(&addresses)),
            Ok(addresses.to_vec())
        );
    }

    #[test]
    fn addrv2_keeps_ipv4_and_ipv6_and_drops_the_other_networks() {
        let mut mapped = super::IPV4_IN_IPV6_PREFIX.to_vec();
        mapped.extend([5, 6, 7, 8]);
        let payload = v2_payload(&[
            v2_entry(super::NETWORK_IPV4, &[1, 2, 3, 4]),
            v2_entry(super::NETWORK_IPV6, &mapped),
            v2_entry(3, &[0xab; 10]),
            v2_entry(super::NETWORK_TORV3, &[0xaa; 32]),
            v2_entry(super::NETWORK_I2P, &[0xbb; 32]),
            v2_entry(super::NETWORK_CJDNS, &[0xfc; 16]),
            v2_entry(99, &[0x42; super::BIP155_ADDRESS_LENGTH_MAX]),
            v2_entry(super::NETWORK_IPV6, &std::net::Ipv6Addr::LOCALHOST.octets()),
        ]);
        assert_eq!(
            accept_all(crate::protocol::ADDRV2, &payload),
            Ok(vec![
                std::net::SocketAddr::from(([1, 2, 3, 4], 8333)),
                localhost(8333),
            ])
        );
    }

    #[test]
    fn addrv2_refuses_a_known_network_with_the_wrong_length() {
        for (network, length) in [
            (super::NETWORK_IPV4, 3),
            (super::NETWORK_IPV4, 5),
            (super::NETWORK_IPV6, 15),
            (super::NETWORK_TORV3, 31),
            (super::NETWORK_I2P, 33),
            (super::NETWORK_CJDNS, 15),
        ] {
            let payload = v2_payload(&[v2_entry(network, &vec![0; length])]);
            assert_eq!(
                accept_all(crate::protocol::ADDRV2, &payload),
                Err(super::AddrError::AddressLength { network, length }),
                "{network} {length}"
            );
        }
    }

    #[test]
    fn addrv2_refuses_an_address_above_512_bytes() {
        let payload = v2_payload(&[v2_entry(99, &[0; super::BIP155_ADDRESS_LENGTH_MAX + 1])]);
        assert_eq!(
            accept_all(crate::protocol::ADDRV2, &payload),
            Err(super::AddrError::AddressTooLong(
                super::BIP155_ADDRESS_LENGTH_MAX + 1
            ))
        );
    }

    #[test]
    fn addrv2_reads_services_above_the_compact_size_max() {
        let mut payload = vec![1];
        payload.extend(0x4966_bc61_u32.to_le_bytes());
        payload.push(0xff);
        payload.extend(u64::MAX.to_le_bytes());
        payload.extend([super::NETWORK_IPV4, 4, 1, 2, 3, 4]);
        payload.extend(8333_u16.to_be_bytes());
        assert_eq!(
            accept_all(crate::protocol::ADDRV2, &payload),
            Ok(vec![std::net::SocketAddr::from(([1, 2, 3, 4], 8333))])
        );
    }

    #[test]
    fn a_truncated_entry_is_a_payload_error() {
        let full = v2_payload(&[v2_entry(super::NETWORK_IPV4, &[1, 2, 3, 4])]);
        for end in [9, full.len() - 3, full.len() - 1] {
            assert_eq!(
                accept_all(crate::protocol::ADDRV2, &full[..end]),
                Err(super::AddrError::Payload(
                    crate::serialize::Error::UnexpectedEnd
                )),
                "{end}"
            );
        }
        let full = v1_payload(&[v4(1)]);
        assert_eq!(
            accept_all(crate::protocol::ADDR, &full[..full.len() - 1]),
            Err(super::AddrError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
    }

    #[test]
    fn a_message_holds_at_most_1000_addresses() {
        let full = vec![v4(1); crate::p2p_bounds::ADDR_COUNT_MAX];
        assert_eq!(
            accept_all(crate::protocol::ADDR, &v1_payload(&full)),
            Ok(full)
        );
        let entries =
            vec![v2_entry(super::NETWORK_IPV4, &[1, 2, 3, 4]); crate::p2p_bounds::ADDR_COUNT_MAX];
        assert_eq!(
            accept_all(crate::protocol::ADDRV2, &v2_payload(&entries))
                .unwrap()
                .len(),
            crate::p2p_bounds::ADDR_COUNT_MAX
        );

        let mut over = Vec::new();
        crate::serialize::write_compact_size(&mut over, crate::p2p_bounds::ADDR_COUNT_MAX + 1);
        for msg_type in [crate::protocol::ADDR, crate::protocol::ADDRV2] {
            assert_eq!(
                accept_all(msg_type, &[0xff; 9]),
                Err(super::AddrError::TooMany(usize::MAX))
            );
            assert_eq!(
                accept_all(msg_type, &over),
                Err(super::AddrError::TooMany(
                    crate::p2p_bounds::ADDR_COUNT_MAX + 1
                ))
            );
        }
    }

    fn drain(bucket: &mut super::AddrBucket, now: u64) {
        let full = v1_payload(&vec![v4(1); crate::p2p_bounds::ADDR_COUNT_MAX]);
        let received = receive_at(bucket, crate::protocol::ADDR, &full, now).unwrap();
        assert_eq!(received.rate_limited(), 0);
        let received = receive_at(bucket, crate::protocol::ADDR, &v1_payload(&[v4(2)]), now);
        assert_eq!(received.unwrap().accepted()[0].addr, v4(2));
        assert_eq!(bucket.tokens_tenths, 0);
    }

    #[test]
    fn after_getaddr_the_bucket_takes_1001_addresses_then_one_a_10_seconds() {
        let mut bucket = super::AddrBucket::getaddr_sent(1_000);
        drain(&mut bucket, 1_000);
        let three = v1_payload(&[v4(1), v4(2), v4(3)]);

        let received = receive_at(&mut bucket, crate::protocol::ADDR, &three, 1_009).unwrap();
        assert!(received.accepted().is_empty());
        assert_eq!(received.rate_limited(), 3);

        let received = receive_at(&mut bucket, crate::protocol::ADDR, &three, 1_010).unwrap();
        assert_eq!(
            received
                .accepted()
                .iter()
                .map(|entry| entry.addr)
                .collect::<Vec<_>>(),
            [v4(1)]
        );
        assert_eq!(received.rate_limited(), 2);

        let received = receive_at(&mut bucket, crate::protocol::ADDR, &three, 1_040).unwrap();
        assert_eq!(
            received
                .accepted()
                .iter()
                .map(|entry| entry.addr)
                .collect::<Vec<_>>(),
            [v4(1), v4(2), v4(3)]
        );
        assert_eq!(received.rate_limited(), 0);
    }

    #[test]
    fn the_bucket_refills_to_at_most_1000_addresses() {
        let mut bucket = super::AddrBucket::getaddr_sent(0);
        drain(&mut bucket, 0);
        let full = v1_payload(&vec![v4(1); crate::p2p_bounds::ADDR_COUNT_MAX]);
        let received = receive_at(&mut bucket, crate::protocol::ADDR, &full, u64::MAX).unwrap();
        assert_eq!(received.rate_limited(), 0);
        let one = v1_payload(&[v4(2)]);
        let received = receive_at(&mut bucket, crate::protocol::ADDR, &one, u64::MAX).unwrap();
        assert_eq!(received.rate_limited(), 1);
    }

    #[test]
    fn the_bucket_does_not_count_time_twice_when_the_clock_goes_back() {
        let mut bucket = super::AddrBucket::getaddr_sent(1_000);
        drain(&mut bucket, 1_000);
        let one = v1_payload(&[v4(1)]);

        let received = receive_at(&mut bucket, crate::protocol::ADDR, &one, 990).unwrap();
        assert_eq!(received.rate_limited(), 1);

        let received = receive_at(&mut bucket, crate::protocol::ADDR, &one, 1_009).unwrap();
        assert_eq!(received.rate_limited(), 1);

        let received = receive_at(&mut bucket, crate::protocol::ADDR, &one, 1_010).unwrap();
        assert_eq!(
            received
                .accepted()
                .iter()
                .map(|entry| entry.addr)
                .collect::<Vec<_>>(),
            [v4(1)]
        );
    }

    #[test]
    fn a_refused_message_leaves_the_bucket() {
        let mut bucket = super::AddrBucket::getaddr_sent(1_000);
        let before = bucket;
        let mut over = Vec::new();
        crate::serialize::write_compact_size(&mut over, crate::p2p_bounds::ADDR_COUNT_MAX + 1);
        assert!(receive_at(&mut bucket, crate::protocol::ADDR, &over, 2_000).is_err());
        assert_eq!(bucket, before);
    }

    #[test]
    fn encode_matches_core_vectors_and_roundtrips_v1_v2_and_empty_messages() {
        let entries = [
            super::WireAddr {
                addr: localhost(0),
                services: 0,
                time: 0x4966_bc61,
            },
            super::WireAddr {
                addr: localhost(0x00f1),
                services: 1,
                time: 0x8376_6279,
            },
            super::WireAddr {
                addr: localhost(0xf1f2),
                services: 0x0448,
                time: u32::MAX,
            },
        ];
        assert_eq!(
            super::encode(super::AddrFormat::V1, &entries),
            Ok(crate::fixtures::hex(ADDR_V1_CORE_HEX))
        );
        assert_eq!(
            super::encode(super::AddrFormat::V2, &entries),
            Ok(crate::fixtures::hex(ADDR_V2_CORE_HEX))
        );

        let mapped_v4 = std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(198, 51, 100, 9).to_ipv6_mapped()),
            8333,
        );
        let mixed = [
            super::WireAddr {
                addr: v4(1),
                services: u64::MAX,
                time: 1_700_000_000,
            },
            super::WireAddr {
                addr: mapped_v4,
                services: 0x1_0000,
                time: 42,
            },
            super::WireAddr {
                addr: std::net::SocketAddr::new(
                    std::net::IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
                    18333,
                ),
                services: 9,
                time: 0,
            },
        ];
        let expected_canonical = [
            mixed[0],
            super::WireAddr {
                addr: v4(9),
                services: 0x1_0000,
                time: 42,
            },
            mixed[2],
        ];
        for format in [super::AddrFormat::V1, super::AddrFormat::V2] {
            let encoded = super::encode(format, &mixed).unwrap();
            let mut input = encoded.as_slice();
            assert_eq!(
                super::decode(format, &mut input),
                Ok(expected_canonical.to_vec())
            );
            assert!(input.is_empty());
        }

        let empty_v1 = super::encode_v1(&[]).unwrap();
        let empty_v2 = super::encode_v2(&[]).unwrap();
        assert_eq!(empty_v1, [0]);
        assert_eq!(empty_v2, [0]);

        let max_entries = vec![
            super::WireAddr {
                addr: v4(2),
                services: 9,
                time: 1,
            };
            crate::p2p_bounds::ADDR_COUNT_MAX
        ];
        assert!(super::encode_v1(&max_entries).is_ok());
        assert!(super::encode_v2(&max_entries).is_ok());
        let mut over = max_entries;
        over.push(super::WireAddr {
            addr: v4(3),
            services: 9,
            time: 2,
        });
        assert_eq!(
            super::encode_v1(&over),
            Err(super::AddrError::TooMany(
                crate::p2p_bounds::ADDR_COUNT_MAX + 1
            ))
        );
        assert_eq!(
            super::encode_v2(&over),
            Err(super::AddrError::TooMany(
                crate::p2p_bounds::ADDR_COUNT_MAX + 1
            ))
        );

        let getaddr = super::AddrMessage::GetAddr;
        assert_eq!(getaddr.encode_payload(), Ok(Vec::new()));
        let getaddr_frame = getaddr
            .encode_frame(crate::chainparams::Network::Mainnet)
            .unwrap();
        assert_eq!(
            getaddr_frame,
            crate::transport::encode(
                crate::chainparams::Network::Mainnet,
                crate::protocol::GETADDR,
                &[],
            )
        );
        assert_eq!(super::decode_getaddr(&[]), Ok(()));
        assert_eq!(
            super::decode_getaddr(&[1, 2]),
            Err(super::AddrError::TrailingBytes(2))
        );

        let sendaddrv2 = super::AddrMessage::SendAddrV2;
        assert_eq!(sendaddrv2.encode_payload(), Ok(Vec::new()));
        assert_eq!(
            sendaddrv2.encode_frame(crate::chainparams::Network::Regtest),
            Ok(crate::fixtures::hex(crate::fixtures::SENDADDRV2_FRAME))
        );
        assert_eq!(super::decode_sendaddrv2(&[]), Ok(()));
        assert_eq!(
            super::decode_sendaddrv2(&[0]),
            Err(super::AddrError::TrailingBytes(1))
        );

        assert_eq!(
            super::AddrMessage::Addr(entries.to_vec())
                .encode_frame(crate::chainparams::Network::Regtest),
            Ok(crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::ADDR,
                &crate::fixtures::hex(ADDR_V1_CORE_HEX),
            ))
        );
        assert_eq!(
            super::AddrMessage::AddrV2(entries.to_vec())
                .encode_frame(crate::chainparams::Network::Regtest),
            Ok(crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::ADDRV2,
                &crate::fixtures::hex(ADDR_V2_CORE_HEX),
            ))
        );
        assert_eq!(
            super::AddrError::TrailingBytes(3).to_string(),
            "unexpected payload of 3 bytes"
        );
        assert_eq!(
            super::AddrFormat::from_msg_type(crate::protocol::ADDR),
            Some(super::AddrFormat::V1)
        );
        assert_eq!(
            super::AddrFormat::from_msg_type(crate::protocol::ADDRV2),
            Some(super::AddrFormat::V2)
        );
        assert_eq!(
            super::AddrFormat::from_msg_type(crate::protocol::GETADDR),
            None
        );
    }

    #[test]
    fn addr_network_canonicalizes_ipv4_mapped_ipv6() {
        assert_eq!(
            super::AddrNetwork::from_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4))),
            super::AddrNetwork::Ipv4
        );
        assert_eq!(
            super::AddrNetwork::from_ip(std::net::IpAddr::V6(
                std::net::Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped()
            )),
            super::AddrNetwork::Ipv4
        );
        assert_eq!(
            super::AddrNetwork::from_ip("2001:4860:4860::8888".parse().unwrap()),
            super::AddrNetwork::Ipv6
        );
    }

    #[test]
    fn bucket_without_getaddr_starts_at_one_token_and_refills_at_0_1_per_sec() {
        let mut bucket = super::AddrBucket::new(1_000);
        let three = v1_payload(&[v4(1), v4(2), v4(3)]);
        let first = bucket
            .receive_payload(super::AddrFormat::V1, &three, 1_000)
            .unwrap();
        assert_eq!(first.accepted().len(), 1);
        assert_eq!(first.accepted()[0].addr, v4(1));
        assert_eq!(first.rate_limited(), 2);

        let too_soon = bucket
            .receive_payload(super::AddrFormat::V1, &three, 1_009)
            .unwrap();
        assert!(too_soon.accepted().is_empty());
        assert_eq!(too_soon.rate_limited(), 3);

        let refilled = bucket
            .receive_payload(super::AddrFormat::V1, &three, 1_010)
            .unwrap();
        assert_eq!(refilled.accepted().len(), 1);
        assert_eq!(refilled.rate_limited(), 2);
    }

    fn populated_addrman(
        count: u8,
        now: u64,
        rng: &mut crate::addrman::SystemAddrRng,
    ) -> crate::addrman::AddrMan<crate::netgroup::NetGroupManager> {
        let mut am = crate::addrman::AddrMan::new(
            [11; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        for i in 1..=count {
            let addr = std::net::SocketAddr::from(([45, i, 0, 1], 8333));
            let source = std::net::IpAddr::V4(std::net::Ipv4Addr::new(46, i, 0, 1));
            assert!(am.add(addr, 9, now - u64::from(i), source, 0, now, rng));
        }
        am
    }

    fn sorted_addrs(entries: &[super::WireAddr]) -> Vec<std::net::SocketAddr> {
        let mut addrs: Vec<std::net::SocketAddr> = entries.iter().map(|entry| entry.addr).collect();
        addrs.sort();
        addrs
    }

    #[test]
    fn getaddr_cache_is_per_network_shuffles_and_expires_after_about_a_day() {
        let mut rng = crate::addrman::SystemAddrRng::from_seed(42);
        let now = 1_700_000_000_u64;
        let mut am = populated_addrman(40, now, &mut rng);
        let mut cache = super::GetAddrCache::new();
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv4), None);
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv6), None);

        let v4_first = cache.reply(super::AddrNetwork::Ipv4, &am, now, &mut rng);
        assert_eq!(v4_first.len(), 9);
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv6), None);
        let v4_exp = cache.expires_at(super::AddrNetwork::Ipv4).unwrap();
        assert!(v4_exp >= now + super::GETADDR_CACHE_TTL_MIN_SECS);
        assert!(
            v4_exp < now + super::GETADDR_CACHE_TTL_MIN_SECS + super::GETADDR_CACHE_TTL_JITTER_SECS
        );

        for i in 41..=80_u8 {
            let addr = std::net::SocketAddr::from(([45, i, 0, 1], 8333));
            let source = std::net::IpAddr::V4(std::net::Ipv4Addr::new(46, i, 0, 1));
            assert!(am.add(addr, 9, now, source, 0, now, &mut rng));
        }

        let v4_cached = cache.reply(super::AddrNetwork::Ipv4, &am, v4_exp - 1, &mut rng);
        assert_eq!(sorted_addrs(&v4_cached), sorted_addrs(&v4_first));
        assert_ne!(v4_cached, v4_first);
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv4), Some(v4_exp));

        let mut draw_count = 0_usize;
        struct CountingRng<'a> {
            inner: &'a mut crate::addrman::SystemAddrRng,
            draws: &'a mut usize,
        }
        impl crate::addrman::AddrRng for CountingRng<'_> {
            fn next_u64(&mut self) -> u64 {
                *self.draws += 1;
                self.inner.next_u64()
            }
        }
        {
            let mut counting = CountingRng {
                inner: &mut rng,
                draws: &mut draw_count,
            };
            let v4_hit = cache.reply(super::AddrNetwork::Ipv4, &am, v4_exp - 1, &mut counting);
            assert_eq!(v4_hit.len(), 9);
        }
        assert_eq!(draw_count, 8);

        let v6_first = cache.reply(super::AddrNetwork::Ipv6, &am, now + 10, &mut rng);
        assert_eq!(v6_first.len(), 18);
        let v6_exp = cache.expires_at(super::AddrNetwork::Ipv6).unwrap();
        assert!(v6_exp >= now + 10 + super::GETADDR_CACHE_TTL_MIN_SECS);
        assert!(
            v6_exp
                < now
                    + 10
                    + super::GETADDR_CACHE_TTL_MIN_SECS
                    + super::GETADDR_CACHE_TTL_JITTER_SECS
        );
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv4), Some(v4_exp));

        let v4_refreshed = cache.reply(super::AddrNetwork::Ipv4, &am, v4_exp, &mut rng);
        assert_eq!(v4_refreshed.len(), 18);
        let v4_exp_next = cache.expires_at(super::AddrNetwork::Ipv4).unwrap();
        assert!(v4_exp_next >= v4_exp + super::GETADDR_CACHE_TTL_MIN_SECS);
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv6), Some(v6_exp));

        struct FixedRng(u64);
        impl crate::addrman::AddrRng for FixedRng {
            fn next_u64(&mut self) -> u64 {
                self.0
            }
        }
        let mut pair = [1_u8, 2];
        super::shuffle(&mut pair, &mut FixedRng(1));
        assert_eq!(pair, [1, 2]);
        super::shuffle(&mut pair, &mut FixedRng(0));
        assert_eq!(pair, [2, 1]);
    }

    #[test]
    fn peer_addr_relay_enforces_outbound_block_relay_and_inbound_rules() {
        let mut rng = crate::addrman::SystemAddrRng::from_seed(7);
        let now = 1_700_000_000_u64;
        let am = populated_addrman(25, now, &mut rng);
        let mut cache = super::GetAddrCache::new();

        let mut outbound = super::PeerAddrRelay::outbound_full(now);
        assert!(outbound.should_send_getaddr());
        assert_eq!(outbound.on_getaddr(&mut cache, &am, now, &mut rng), None);
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv4), None);
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv6), None);
        let got = outbound
            .on_addr_payload(super::AddrFormat::V1, &v1_payload(&[v4(1), v4(2)]), now)
            .unwrap()
            .unwrap();
        assert_eq!(got.accepted().len(), 2);

        let mut block_relay = super::PeerAddrRelay::block_relay_only();
        assert!(!block_relay.should_send_getaddr());
        assert_eq!(block_relay.on_getaddr(&mut cache, &am, now, &mut rng), None);
        let mut over = Vec::new();
        crate::serialize::write_compact_size(&mut over, crate::p2p_bounds::ADDR_COUNT_MAX + 1);
        assert_eq!(
            block_relay.on_addr_payload(super::AddrFormat::V1, &over, now),
            Err(super::AddrError::TooMany(1_001))
        );
        assert_eq!(cache.expires_at(super::AddrNetwork::Ipv4), None);

        let v4_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4));
        let mut inbound_v2 = super::PeerAddrRelay::inbound(v4_ip, super::AddrFormat::V2, now);
        assert!(!inbound_v2.should_send_getaddr());
        let inbound_got = inbound_v2
            .on_addr_payload(super::AddrFormat::V1, &v1_payload(&[v4(1), v4(2)]), now)
            .unwrap()
            .unwrap();
        assert_eq!(inbound_got.accepted().len(), 1);
        assert_eq!(inbound_got.rate_limited(), 1);

        let reply_v2 = inbound_v2
            .on_getaddr(&mut cache, &am, now, &mut rng)
            .unwrap();
        assert_eq!(reply_v2.format(), super::AddrFormat::V2);
        assert_eq!(reply_v2.addresses().len(), 5);
        let encoded_v2 = reply_v2.encode_payload();
        let mut cursor = encoded_v2.as_slice();
        assert_eq!(super::decode_v2(&mut cursor).unwrap(), reply_v2.addresses());
        assert!(cursor.is_empty());

        let v4_exp = cache.expires_at(super::AddrNetwork::Ipv4).unwrap();
        assert_eq!(
            inbound_v2.on_getaddr(&mut cache, &am, v4_exp + 1, &mut rng),
            None
        );

        let mapped_ip = std::net::IpAddr::V6(std::net::Ipv4Addr::new(5, 6, 7, 8).to_ipv6_mapped());
        let mut inbound_v1 = super::PeerAddrRelay::inbound(mapped_ip, super::AddrFormat::V1, now);
        let reply_v1 = inbound_v1
            .on_getaddr(&mut cache, &am, now + 1, &mut rng)
            .unwrap();
        assert_eq!(reply_v1.format(), super::AddrFormat::V1);
        assert_eq!(
            sorted_addrs(reply_v1.addresses()),
            sorted_addrs(reply_v2.addresses())
        );
        let encoded_v1 = reply_v1.encode_payload();
        let mut cursor = encoded_v1.as_slice();
        assert_eq!(super::decode_v1(&mut cursor).unwrap(), reply_v1.addresses());
        assert!(cursor.is_empty());

        let empty_am = crate::addrman::AddrMan::new(
            [1; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::disabled(),
        );
        let mut empty_cache = super::GetAddrCache::new();
        let v6_ip: std::net::IpAddr = "2001:4860:4860::8888".parse().unwrap();
        let mut inbound_empty = super::PeerAddrRelay::inbound(v6_ip, super::AddrFormat::V2, now);
        assert_eq!(
            inbound_empty.on_getaddr(&mut empty_cache, &empty_am, now, &mut rng),
            None
        );
        assert!(empty_cache.expires_at(super::AddrNetwork::Ipv6).is_some());
        assert_eq!(
            inbound_empty.on_getaddr(&mut empty_cache, &am, now + 100_000, &mut rng),
            None
        );
    }
}

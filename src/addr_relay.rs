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

pub(crate) const GETADDR_CACHE_TTL_MIN_SECS: u64 = 21 * 3_600;
pub(crate) const GETADDR_CACHE_TTL_JITTER_SECS: u64 = 6 * 3_600;
pub(crate) const GETADDR_MAX_ADDRESSES: usize = crate::p2p_bounds::ADDR_COUNT_MAX;
pub(crate) const GETADDR_MAX_PCT: u8 = 23;
pub(crate) const SELF_ADVERTISE_INTERVAL_SECS: u64 = 24 * 3_600;
const SELF_ADVERTISE_JITTER_SECS: u64 = 3_600;

const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(IPV4_LENGTH == 4);
const _: () = assert!(IPV6_LENGTH == 16);
const _: () = assert!(TORV3_LENGTH == 32);
const _: () = assert!(IPV4_LENGTH < 0xfd);
const _: () = assert!(IPV6_LENGTH < 0xfd);
const _: () = assert!(TORV3_LENGTH < 0xfd);
const _: () = assert!(ADDR_V1_ENTRY_BYTES == 30);
const _: () = assert!(ADDR_V2_ENTRY_FIXED_BYTES == 8);
const _: () = assert!(
    3 + crate::p2p_bounds::ADDR_COUNT_MAX * (ADDR_V2_ENTRY_FIXED_BYTES + 9 + TORV3_LENGTH)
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
const _: () = assert!(SELF_ADVERTISE_INTERVAL_SECS == 86_400);
const _: () = assert!(SELF_ADVERTISE_JITTER_SECS == 3_600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    Payload(crate::serialize::Error),
    TooMany(usize),
    AddressTooLong(usize),
    AddressLength { network: u8, length: usize },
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
        }
    }
}

impl std::error::Error for AddrError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireAddr {
    pub addr: crate::net::NetSocketAddr,
    pub services: u64,
    pub time: u32,
}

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
    Onion,
}

impl AddrNetwork {
    pub fn from_net_addr(addr: crate::net::NetAddr) -> Self {
        match addr.to_canonical() {
            crate::net::NetAddr::V4(_) => Self::Ipv4,
            crate::net::NetAddr::V6(_) => Self::Ipv6,
            crate::net::NetAddr::TorV3(_) => Self::Onion,
        }
    }

    pub(crate) fn from_remote_addr(addr: &crate::net::RemoteAddr) -> Self {
        match addr {
            crate::net::RemoteAddr::Socket(socket) => Self::from_net_addr(socket.addr()),
            crate::net::RemoteAddr::Domain { host, .. } if crate::net::is_onion_host(host) => {
                Self::Onion
            }
            crate::net::RemoteAddr::Domain { .. } => Self::Ipv4,
        }
    }

    fn may_learn(self, local: Self) -> bool {
        self == local || (self != Self::Onion && local != Self::Onion)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Received {
    accepted: Vec<WireAddr>,
    rate_limited: usize,
}

impl Received {
    pub(crate) fn accepted(&self) -> &[WireAddr] {
        assert!(self.accepted.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
        &self.accepted
    }

    pub(crate) fn rate_limited(&self) -> usize {
        assert!(self.accepted.len() + self.rate_limited <= crate::p2p_bounds::ADDR_COUNT_MAX);
        self.rate_limited
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AddrBucket {
    tokens_tenths: u64,
    updated: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddrRateLimit {
    Enforced,
    Bypassed,
}

impl AddrBucket {
    pub(crate) fn new(now: u64) -> AddrBucket {
        AddrBucket {
            tokens_tenths: ADDRESS_COST_TENTHS,
            updated: now,
        }
    }

    pub(crate) fn getaddr_sent(now: u64) -> AddrBucket {
        AddrBucket {
            tokens_tenths: ADDRESS_COST_TENTHS + TOKENS_TENTHS_MAX,
            updated: now,
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn receive_payload(
        &mut self,
        format: AddrFormat,
        payload: &[u8],
        now: u64,
    ) -> Result<Received, AddrError> {
        self.receive_payload_with_limit(format, payload, now, AddrRateLimit::Enforced)
    }

    pub(crate) fn receive_payload_with_limit(
        &mut self,
        format: AddrFormat,
        payload: &[u8],
        now: u64,
        rate_limit: AddrRateLimit,
    ) -> Result<Received, AddrError> {
        assert!(self.tokens_tenths <= ADDRESS_COST_TENTHS + TOKENS_TENTHS_MAX);
        let mut input = payload;
        let mut accepted = decode(format, &mut input)?;
        let decoded_count = accepted.len();
        assert!(decoded_count <= crate::p2p_bounds::ADDR_COUNT_MAX);

        if rate_limit == AddrRateLimit::Bypassed {
            return Ok(Received {
                accepted,
                rate_limited: 0,
            });
        }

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
pub(crate) struct GetAddrCache {
    ipv4: Option<CachedReply>,
    ipv6: Option<CachedReply>,
    onion: Option<CachedReply>,
}

impl GetAddrCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn slot_mut(&mut self, network: AddrNetwork) -> &mut Option<CachedReply> {
        match network {
            AddrNetwork::Ipv4 => &mut self.ipv4,
            AddrNetwork::Ipv6 => &mut self.ipv6,
            AddrNetwork::Onion => &mut self.onion,
        }
    }

    pub(crate) fn reply<G: crate::netgroup::GroupMapper>(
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
                if addresses.is_empty() {
                    return Vec::new();
                }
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
        assert!(!cached.addresses.is_empty());
        assert!(cached.addresses.len() <= GETADDR_MAX_ADDRESSES);
        let mut reply = cached.addresses.clone();
        shuffle(&mut reply, rng);
        assert_eq!(reply.len(), cached.addresses.len());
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
pub(crate) struct AddrReply {
    format: AddrFormat,
    addresses: Vec<WireAddr>,
}

impl AddrReply {
    pub(crate) fn single(format: AddrFormat, entry: WireAddr) -> Self {
        assert!(format == AddrFormat::V2 || entry.addr.ip().is_some());
        Self {
            format,
            addresses: vec![entry],
        }
    }

    #[cfg(test)]
    pub(crate) const fn format(&self) -> AddrFormat {
        self.format
    }

    pub(crate) fn msg_type(&self) -> crate::protocol::MessageType {
        match self.format {
            AddrFormat::V1 => crate::protocol::ADDR,
            AddrFormat::V2 => crate::protocol::ADDRV2,
        }
    }

    pub(crate) fn encoded_size(&self) -> usize {
        self.encode_payload().len()
    }

    pub(crate) fn encode_payload(&self) -> Vec<u8> {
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
    Ready,
    Replied,
    Repeatable,
}

pub(crate) fn select_local_address(
    local_addrs: &[crate::net::LocalAddress],
    peer_network: AddrNetwork,
    format: AddrFormat,
    onlynet: crate::net::AllowedNetworks,
) -> Option<crate::net::NetSocketAddr> {
    assert!(local_addrs.len() <= crate::net::LOCAL_ADDRESSES_MAX);
    let mut best: Option<((bool, crate::net::LocalScore), crate::net::NetSocketAddr)> = None;
    for entry in local_addrs {
        let addr = entry.addr.canonical();
        let network = AddrNetwork::from_net_addr(addr.addr());
        if !peer_network.may_learn(network) {
            continue;
        }
        if format == AddrFormat::V1 && network == AddrNetwork::Onion {
            continue;
        }
        if addr.port() == 0 || !addr.addr().is_routable() {
            continue;
        }
        if !onlynet.allows_net_addr(addr.addr()) {
            continue;
        }
        let rank = (network == peer_network, entry.score);
        if best.is_none_or(|(best_rank, _)| rank > best_rank) {
            best = Some((rank, addr));
        }
    }
    best.map(|(_, addr)| addr)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerAddrKind {
    Outbound {
        bucket: AddrBucket,
    },
    Inbound {
        bucket: AddrBucket,
        getaddr: InboundGetAddr,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PeerAddrRelay {
    kind: PeerAddrKind,
    peer_network: AddrNetwork,
    format: AddrFormat,
    rate_limit: AddrRateLimit,
    next_self_advertise_secs: u64,
}

impl PeerAddrRelay {
    #[cfg(test)]
    pub(crate) fn outbound_full(now: u64) -> Self {
        Self::outbound_full_with_limit(AddrNetwork::Ipv4, now, AddrRateLimit::Enforced)
    }

    pub(crate) fn outbound_full_with_limit(
        peer_network: AddrNetwork,
        now: u64,
        rate_limit: AddrRateLimit,
    ) -> Self {
        Self {
            kind: PeerAddrKind::Outbound {
                bucket: AddrBucket::getaddr_sent(now),
            },
            peer_network,
            format: AddrFormat::V1,
            rate_limit,
            next_self_advertise_secs: now,
        }
    }

    #[cfg(test)]
    pub(crate) fn inbound(peer_addr: crate::net::NetAddr, format: AddrFormat, now: u64) -> Self {
        Self::inbound_with_limit(
            AddrNetwork::from_net_addr(peer_addr),
            format,
            now,
            AddrRateLimit::Enforced,
        )
    }

    pub(crate) fn inbound_with_limit(
        peer_network: AddrNetwork,
        format: AddrFormat,
        now: u64,
        rate_limit: AddrRateLimit,
    ) -> Self {
        let getaddr = match rate_limit {
            AddrRateLimit::Enforced => InboundGetAddr::Ready,
            AddrRateLimit::Bypassed => InboundGetAddr::Repeatable,
        };
        Self {
            kind: PeerAddrKind::Inbound {
                bucket: AddrBucket::new(now),
                getaddr,
            },
            peer_network,
            format,
            rate_limit,
            next_self_advertise_secs: now,
        }
    }

    pub(crate) fn set_format(&mut self, format: AddrFormat) {
        self.format = format;
    }

    pub(crate) fn maybe_self_advertise(
        &mut self,
        now: u64,
        local_services: u64,
        local_addrs: &[crate::net::LocalAddress],
        onlynet: crate::net::AllowedNetworks,
        rng: &mut impl crate::addrman::AddrRng,
    ) -> Option<AddrReply> {
        if now < self.next_self_advertise_secs {
            return None;
        }
        let addr = select_local_address(local_addrs, self.peer_network, self.format, onlynet)?;
        let jitter = rng.next_u64() % SELF_ADVERTISE_JITTER_SECS;
        self.next_self_advertise_secs = now
            .saturating_add(SELF_ADVERTISE_INTERVAL_SECS)
            .saturating_add(jitter);
        let time = u32::try_from(now).unwrap_or(u32::MAX);
        Some(AddrReply::single(
            self.format,
            WireAddr {
                addr,
                services: local_services,
                time,
            },
        ))
    }

    pub(crate) fn on_addr_payload(
        &mut self,
        format: AddrFormat,
        payload: &[u8],
        now: u64,
    ) -> Result<Received, AddrError> {
        let rate_limit = self.rate_limit;
        match &mut self.kind {
            PeerAddrKind::Outbound { bucket } | PeerAddrKind::Inbound { bucket, .. } => {
                bucket.receive_payload_with_limit(format, payload, now, rate_limit)
            }
        }
    }

    pub(crate) fn on_getaddr<G: crate::netgroup::GroupMapper>(
        &mut self,
        cache: &mut GetAddrCache,
        addrman: &crate::addrman::AddrMan<G>,
        now: u64,
        rng: &mut impl crate::addrman::AddrRng,
    ) -> Option<AddrReply> {
        let PeerAddrKind::Inbound { getaddr, .. } = &mut self.kind else {
            return None;
        };
        match *getaddr {
            InboundGetAddr::Repeatable => {
                assert_eq!(self.rate_limit, AddrRateLimit::Bypassed);
            }
            InboundGetAddr::Ready => {
                assert_eq!(self.rate_limit, AddrRateLimit::Enforced);
                *getaddr = InboundGetAddr::Replied;
            }
            InboundGetAddr::Replied => {
                assert_eq!(self.rate_limit, AddrRateLimit::Enforced);
                return None;
            }
        }
        let format = self.format;
        let mut addresses = cache.reply(self.peer_network, addrman, now, rng);
        if format == AddrFormat::V1 {
            addresses.retain(|entry| entry.addr.ip().is_some());
        }
        if addresses.is_empty() {
            return None;
        }
        assert!(!addresses.is_empty());
        assert!(addresses.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
        Some(AddrReply { format, addresses })
    }
}

pub(crate) fn encode(format: AddrFormat, addrs: &[WireAddr]) -> Result<Vec<u8>, AddrError> {
    match format {
        AddrFormat::V1 => encode_v1(addrs),
        AddrFormat::V2 => encode_v2(addrs),
    }
}

pub(crate) fn decode(format: AddrFormat, input: &mut &[u8]) -> Result<Vec<WireAddr>, AddrError> {
    match format {
        AddrFormat::V1 => decode_v1(input),
        AddrFormat::V2 => decode_v2(input),
    }
}

pub(crate) fn encode_v1(addrs: &[WireAddr]) -> Result<Vec<u8>, AddrError> {
    if crate::p2p_bounds::check_addr_count(addrs.len()).is_err() {
        return Err(AddrError::TooMany(addrs.len()));
    }
    assert!(addrs.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
    let v1_count = addrs
        .iter()
        .filter(|entry| entry.addr.ip().is_some())
        .count();
    let count_len = crate::serialize::compact_size_length(v1_count);
    let expected_len = count_len + v1_count * ADDR_V1_ENTRY_BYTES;
    assert!(expected_len <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
    let mut out = Vec::with_capacity(expected_len);
    crate::serialize::write_compact_size(&mut out, v1_count);
    for entry in addrs {
        let Some(ip) = entry.addr.ip() else {
            continue;
        };
        entry.time.encode(&mut out);
        entry.services.encode(&mut out);
        let ip_bytes = match ip.to_canonical() {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            std::net::IpAddr::V6(v6) => v6.octets(),
        };
        ip_bytes.encode(&mut out);
        entry.addr.port().to_be_bytes().encode(&mut out);
    }
    assert_eq!(out.len(), expected_len);
    Ok(out)
}

pub(crate) fn encode_v2(addrs: &[WireAddr]) -> Result<Vec<u8>, AddrError> {
    if crate::p2p_bounds::check_addr_count(addrs.len()).is_err() {
        return Err(AddrError::TooMany(addrs.len()));
    }
    assert!(addrs.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
    let mut expected_len = crate::serialize::compact_size_length(addrs.len());
    for entry in addrs {
        let addr_len = match entry.addr.addr().to_canonical() {
            crate::net::NetAddr::V4(_) => IPV4_LENGTH,
            crate::net::NetAddr::V6(_) => IPV6_LENGTH,
            crate::net::NetAddr::TorV3(_) => TORV3_LENGTH,
        };
        expected_len += ADDR_V2_ENTRY_FIXED_BYTES
            + crate::serialize::compact_u64_length(entry.services)
            + addr_len;
    }
    assert!(expected_len <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
    let mut out = Vec::with_capacity(expected_len);
    crate::serialize::write_compact_size(&mut out, addrs.len());
    for entry in addrs {
        entry.time.encode(&mut out);
        crate::serialize::write_compact_u64(&mut out, entry.services);
        match entry.addr.addr().to_canonical() {
            crate::net::NetAddr::V4(v4) => {
                NETWORK_IPV4.encode(&mut out);
                u8::try_from(IPV4_LENGTH)
                    .expect("IPV4_LENGTH fits in u8")
                    .encode(&mut out);
                v4.octets().encode(&mut out);
            }
            crate::net::NetAddr::V6(v6) => {
                NETWORK_IPV6.encode(&mut out);
                u8::try_from(IPV6_LENGTH)
                    .expect("IPV6_LENGTH fits in u8")
                    .encode(&mut out);
                v6.octets().encode(&mut out);
            }
            crate::net::NetAddr::TorV3(pubkey) => {
                NETWORK_TORV3.encode(&mut out);
                u8::try_from(TORV3_LENGTH)
                    .expect("TORV3_LENGTH fits in u8")
                    .encode(&mut out);
                pubkey.encode(&mut out);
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

pub(crate) fn decode_v1(input: &mut &[u8]) -> Result<Vec<WireAddr>, AddrError> {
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
            addr: crate::net::NetSocketAddr::from_socket_addr(std::net::SocketAddr::new(ip, port)),
            services,
            time,
        });
    }
    assert_eq!(addresses.len(), count);
    Ok(addresses)
}

pub(crate) fn decode_v2(input: &mut &[u8]) -> Result<Vec<WireAddr>, AddrError> {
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
        let addr = match network {
            NETWORK_IPV4 => match *bytes {
                [a, b, c, d] => Some(crate::net::NetAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))),
                _ => return Err(AddrError::AddressLength { network, length }),
            },
            NETWORK_IPV6 => match <[u8; 16]>::try_from(bytes) {
                Ok(octets) if octets[..12] == IPV4_IN_IPV6_PREFIX => None,
                Ok(octets) => Some(crate::net::NetAddr::V6(std::net::Ipv6Addr::from(octets))),
                Err(_) => return Err(AddrError::AddressLength { network, length }),
            },
            NETWORK_TORV3 => match <[u8; 32]>::try_from(bytes) {
                Ok(pubkey) => Some(crate::net::NetAddr::TorV3(pubkey)),
                Err(_) => return Err(AddrError::AddressLength { network, length }),
            },
            NETWORK_I2P if length == I2P_LENGTH => None,
            NETWORK_CJDNS if length == CJDNS_LENGTH => None,
            NETWORK_I2P | NETWORK_CJDNS => {
                return Err(AddrError::AddressLength { network, length });
            }
            _ => None,
        };
        if let Some(addr) = addr {
            addresses.push(WireAddr {
                addr: crate::net::NetSocketAddr::new(addr, port),
                services,
                time,
            });
        }
    }
    assert!(addresses.len() <= count);
    Ok(addresses)
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    const PAYLOAD_MAX: usize = 64 * 1024;

    const SETTINGS_SIZE: usize = 3 * size_of::<u16>() + 2;

    const WRITTEN_ENTRY_SIZE: usize = size_of::<u32>() + 16 + size_of::<u16>();

    const NETWORK_UNASSIGNED: u8 = 0;

    const ONION_FLAG: u8 = 4;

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
            decoded: Result<Vec<crate::net::NetSocketAddr>, super::AddrError>,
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
                    let received_addrs: Vec<crate::net::NetSocketAddr> =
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
                        if network != super::NETWORK_IPV4
                            && network != super::NETWORK_IPV6
                            && network != super::NETWORK_TORV3 =>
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
            check_ignored_count(payload, &decoded);
            session.receive(msg_type, payload, decoded);
        }

        let addresses = written_addresses(data, count, mode & ONION_FLAG != 0);
        check_addresses(&addresses);
        let tail = Tail::new(mode, choice);

        let v1_addresses: Vec<crate::net::NetSocketAddr> = addresses
            .iter()
            .copied()
            .filter(|address| address.ip().is_some())
            .collect();
        let declared_count = |count| match tail {
            Tail::TooMany => crate::p2p_bounds::ADDR_COUNT_MAX + 1 + count,
            Tail::None | Tail::Dropped { .. } | Tail::WrongLength { .. } | Tail::TooLong { .. } => {
                count
            }
        };
        let v1_count = declared_count(v1_addresses.len());
        let v1_expected = if v1_count > crate::p2p_bounds::ADDR_COUNT_MAX {
            Err(super::AddrError::TooMany(v1_count))
        } else {
            Ok(v1_addresses.clone())
        };

        let v2_count = declared_count(count) + usize::from(tail.entry().is_some());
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
            check_ignored_count(&payload, &decoded);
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
            let expected: Vec<super::WireAddr> = wire_entries
                .iter()
                .copied()
                .filter(|entry| format == super::AddrFormat::V2 || entry.addr.ip().is_some())
                .collect();
            assert_eq!(round_tripped, expected);
        }

        if let Some(&entry) = wire_entries.first() {
            let too_many = crate::p2p_bounds::ADDR_COUNT_MAX + 1 + usize::from(choice);
            for format in [super::AddrFormat::V1, super::AddrFormat::V2] {
                assert_eq!(
                    super::encode(format, &vec![entry; too_many]),
                    Err(super::AddrError::TooMany(too_many))
                );
            }
        }

        let mut full = super::AddrBucket::getaddr_sent(CLOCK_START);
        let received = full
            .receive_payload(
                super::AddrFormat::V2,
                &v2_payload(&addresses, count, None),
                CLOCK_START,
            )
            .expect("the written payload is valid");
        assert_eq!(received.accepted().len(), count);
        assert_eq!(received.rate_limited(), 0);
    }

    fn check_ignored_count(
        payload: &[u8],
        decoded: &Result<Vec<crate::net::NetSocketAddr>, super::AddrError>,
    ) {
        let expected = match decoded {
            Err(super::AddrError::TooMany(count)) => Err(super::AddrError::TooMany(*count)),
            _ => Ok(()),
        };
        assert_eq!(super::check_ignored_addr_count(payload), expected);
    }

    fn decode(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<Vec<crate::net::NetSocketAddr>, super::AddrError> {
        let mut input = payload;
        let entries = if msg_type == crate::protocol::ADDRV2 {
            super::decode_v2(&mut input)?
        } else {
            assert_eq!(msg_type, crate::protocol::ADDR);
            super::decode_v1(&mut input)?
        };
        Ok(entries.into_iter().map(|entry| entry.addr).collect())
    }

    fn check_addresses(addresses: &[crate::net::NetSocketAddr]) {
        assert!(addresses.len() <= crate::p2p_bounds::ADDR_COUNT_MAX);
        for address in addresses {
            let network = match address.addr() {
                crate::net::NetAddr::V4(_) => super::AddrNetwork::Ipv4,
                crate::net::NetAddr::TorV3(_) => super::AddrNetwork::Onion,
                crate::net::NetAddr::V6(ip) => {
                    assert_eq!(ip.to_ipv4_mapped(), None, "{address}");
                    super::AddrNetwork::Ipv6
                }
            };
            assert_eq!(super::AddrNetwork::from_net_addr(address.addr()), network);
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

    fn written_addresses(
        data: &[u8],
        count: usize,
        with_onion: bool,
    ) -> Vec<crate::net::NetSocketAddr> {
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
                if with_onion && ip[0] % 2 == 1 {
                    let mut pubkey = [ip[0]; 32];
                    pubkey[16..].copy_from_slice(ip);
                    return crate::net::NetSocketAddr::new(
                        crate::net::NetAddr::TorV3(pubkey),
                        u16::from_be_bytes(port),
                    );
                }
                let ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(*ip)).to_canonical();
                crate::net::NetSocketAddr::from_socket_addr(std::net::SocketAddr::new(
                    ip,
                    u16::from_be_bytes(port),
                ))
            })
            .collect()
    }

    fn v1_payload(addresses: &[crate::net::NetSocketAddr], count: usize) -> Vec<u8> {
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, count);
        for (index, address) in addresses.iter().enumerate() {
            let ip = match address.addr() {
                crate::net::NetAddr::V4(ip) => ip.to_ipv6_mapped(),
                crate::net::NetAddr::V6(ip) => ip,
                crate::net::NetAddr::TorV3(_) => continue,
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
        addresses: &[crate::net::NetSocketAddr],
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
            match address.addr() {
                crate::net::NetAddr::V4(ip) => {
                    payload.extend([super::NETWORK_IPV4, 4]);
                    payload.extend(ip.octets());
                }
                crate::net::NetAddr::V6(ip) => {
                    payload.extend([super::NETWORK_IPV6, 16]);
                    payload.extend(ip.octets());
                }
                crate::net::NetAddr::TorV3(pubkey) => {
                    payload.extend([super::NETWORK_TORV3, 32]);
                    payload.extend(pubkey);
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
    ) -> Result<Vec<crate::net::NetSocketAddr>, super::AddrError> {
        Ok(accept_all_entries(msg_type, payload)?
            .into_iter()
            .map(|entry| entry.addr)
            .collect())
    }

    fn accept_all_entries(
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<Vec<super::WireAddr>, super::AddrError> {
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
            super::WireAddr {
                addr: localhost(0).into(),
                services: 0,
                time: 0x4966_bc61,
            },
            super::WireAddr {
                addr: localhost(0x00f1).into(),
                services: 1,
                time: 0x8376_6279,
            },
            super::WireAddr {
                addr: localhost(0xf1f2).into(),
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
            Ok(addresses
                .into_iter()
                .map(crate::net::NetSocketAddr::from)
                .collect())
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
                std::net::SocketAddr::from(([1, 2, 3, 4], 8333)).into(),
                crate::net::NetSocketAddr::tor_v3([0xaa; 32], 8333),
                localhost(8333).into(),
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
            Ok(vec![
                std::net::SocketAddr::from(([1, 2, 3, 4], 8333)).into()
            ])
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
            Ok(full
                .into_iter()
                .map(crate::net::NetSocketAddr::from)
                .collect())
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
                addr: localhost(0).into(),
                services: 0,
                time: 0x4966_bc61,
            },
            super::WireAddr {
                addr: localhost(0x00f1).into(),
                services: 1,
                time: 0x8376_6279,
            },
            super::WireAddr {
                addr: localhost(0xf1f2).into(),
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
                addr: v4(1).into(),
                services: u64::MAX,
                time: 1_700_000_000,
            },
            super::WireAddr {
                addr: mapped_v4.into(),
                services: 0x1_0000,
                time: 42,
            },
            super::WireAddr {
                addr: std::net::SocketAddr::new(
                    std::net::IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
                    18333,
                )
                .into(),
                services: 9,
                time: 0,
            },
        ];
        let expected_canonical = [
            mixed[0],
            super::WireAddr {
                addr: v4(9).into(),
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
                addr: v4(2).into(),
                services: 9,
                time: 1,
            };
            crate::p2p_bounds::ADDR_COUNT_MAX
        ];
        assert!(super::encode_v1(&max_entries).is_ok());
        assert!(super::encode_v2(&max_entries).is_ok());
        let mut over = max_entries;
        over.push(super::WireAddr {
            addr: v4(3).into(),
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
    fn check_ignored_addr_count_rejects_oversized_payloads() {
        assert_eq!(
            super::check_ignored_addr_count(&v1_payload(&[v4(1)])),
            Ok(())
        );
        let mut over = Vec::new();
        crate::serialize::write_compact_size(&mut over, crate::p2p_bounds::ADDR_COUNT_MAX + 1);
        assert_eq!(
            super::check_ignored_addr_count(&over),
            Err(super::AddrError::TooMany(1_001))
        );
    }

    #[test]
    fn addrv2_roundtrips_tor_v3_while_v1_skips_it() {
        let tor_pubkey = [0x3c_u8; crate::net::TORV3_PUBKEY_LEN];
        let tor_addr = crate::net::NetSocketAddr::tor_v3(tor_pubkey, 8333);
        let entries = [
            super::WireAddr {
                addr: v4(10).into(),
                services: 9,
                time: 1_700_000_000,
            },
            super::WireAddr {
                addr: tor_addr,
                services: 1,
                time: 1_700_000_100,
            },
        ];

        let encoded_v2 = super::encode_v2(&entries).unwrap();
        let mut cursor_v2 = encoded_v2.as_slice();
        assert_eq!(super::decode_v2(&mut cursor_v2).unwrap(), entries);
        assert!(cursor_v2.is_empty());

        let encoded_v1 = super::encode_v1(&entries).unwrap();
        let mut cursor_v1 = encoded_v1.as_slice();
        assert_eq!(super::decode_v1(&mut cursor_v1).unwrap(), vec![entries[0]]);
        assert!(cursor_v1.is_empty());
    }

    #[test]
    fn getaddr_cache_and_inbound_relay_reply_once_per_connection_in_v1_and_v2() {
        struct LocalRng(u64);
        impl crate::addrman::AddrRng for LocalRng {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                self.0
            }
        }
        let mut rng = LocalRng(0x5eed);
        let mut addrman = crate::addrman::AddrMan::new(
            [7_u8; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        let now = 1_700_000_000;
        let source = crate::net::NetAddr::from(std::net::Ipv4Addr::new(9, 9, 9, 9));
        for octet in 1_u8..=12 {
            let addr = crate::net::NetSocketAddr::from(std::net::SocketAddr::from((
                std::net::Ipv4Addr::new(23, octet, 0, 1),
                8333,
            )));
            addrman.add(addr, 1, now, source, 0, now, &mut rng);
        }
        let mut cache = super::GetAddrCache::new();
        let peer_ip = crate::net::NetAddr::from(std::net::Ipv4Addr::new(198, 51, 100, 1));
        let mut peer_v1 = super::PeerAddrRelay::inbound(peer_ip, super::AddrFormat::V1, now);
        let mut peer_v2 = super::PeerAddrRelay::inbound(peer_ip, super::AddrFormat::V2, now);
        let mut outbound = super::PeerAddrRelay::outbound_full(now);

        let reply_v1 = peer_v1
            .on_getaddr(&mut cache, &addrman, now, &mut rng)
            .expect("first v1 getaddr replies");
        assert_eq!(reply_v1.format(), super::AddrFormat::V1);
        assert_eq!(reply_v1.msg_type(), crate::protocol::ADDR);
        let payload_v1 = reply_v1.encode_payload();
        let mut cursor_v1 = payload_v1.as_slice();
        assert!(!super::decode_v1(&mut cursor_v1).unwrap().is_empty());
        assert!(
            peer_v1
                .on_getaddr(&mut cache, &addrman, now + 1, &mut rng)
                .is_none()
        );

        let reply_v2 = peer_v2
            .on_getaddr(&mut cache, &addrman, now + 1, &mut rng)
            .expect("first v2 getaddr replies");
        assert_eq!(reply_v2.format(), super::AddrFormat::V2);
        assert_eq!(reply_v2.msg_type(), crate::protocol::ADDRV2);
        let payload_v2 = reply_v2.encode_payload();
        let mut cursor_v2 = payload_v2.as_slice();
        assert!(!super::decode_v2(&mut cursor_v2).unwrap().is_empty());
        assert!(
            peer_v2
                .on_getaddr(&mut cache, &addrman, now + 2, &mut rng)
                .is_none()
        );

        assert!(
            outbound
                .on_getaddr(&mut cache, &addrman, now, &mut rng)
                .is_none()
        );
    }

    #[test]
    fn getaddr_cache_does_not_cache_empty_addrman_reply() {
        struct LocalRng(u64);
        impl crate::addrman::AddrRng for LocalRng {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                self.0
            }
        }
        let mut rng = LocalRng(0xbeef);
        let mut addrman = crate::addrman::AddrMan::new(
            [9_u8; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        let now = 1_700_000_000;
        let mut cache = super::GetAddrCache::new();
        let empty = cache.reply(super::AddrNetwork::Ipv4, &addrman, now, &mut rng);
        assert!(empty.is_empty());

        let source = crate::net::NetAddr::from(std::net::Ipv4Addr::new(9, 9, 9, 9));
        for octet in 1_u8..=8 {
            let addr = crate::net::NetSocketAddr::from(std::net::SocketAddr::from((
                std::net::Ipv4Addr::new(23, octet, 0, 1),
                8333,
            )));
            addrman.add(addr, 1, now + 1, source, 0, now + 1, &mut rng);
        }
        let populated = cache.reply(super::AddrNetwork::Ipv4, &addrman, now + 1, &mut rng);
        assert!(!populated.is_empty());
    }

    struct AdvertRng(u64);

    impl crate::addrman::AddrRng for AdvertRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0
        }
    }

    fn scored(addr: &str, score: crate::net::LocalScore) -> crate::net::LocalAddress {
        crate::net::LocalAddress {
            addr: crate::net::NetSocketAddr::from_socket_addr(addr.parse().unwrap()),
            score,
        }
    }

    fn scored_onion(score: crate::net::LocalScore) -> crate::net::LocalAddress {
        crate::net::LocalAddress {
            addr: crate::net::NetSocketAddr::tor_v3([0x55u8; crate::net::TORV3_PUBKEY_LEN], 8333),
            score,
        }
    }

    #[test]
    fn local_address_choice_never_links_onion_and_clearnet() {
        let ipv4 = scored("8.8.8.8:8333", crate::net::LocalScore::Bind);
        let ipv6 = scored("[2606:4700::1]:8333", crate::net::LocalScore::Manual);
        let onion = scored_onion(crate::net::LocalScore::Manual);
        let loopback = scored("127.0.0.1:8333", crate::net::LocalScore::Manual);
        let all = crate::net::AllowedNetworks::ALL;
        let v1 = super::AddrFormat::V1;
        let v2 = super::AddrFormat::V2;
        let choose = super::select_local_address;

        for clearnet in [super::AddrNetwork::Ipv4, super::AddrNetwork::Ipv6] {
            assert_eq!(choose(&[loopback, onion], clearnet, v1, all), None);
            assert_eq!(choose(&[loopback, onion], clearnet, v2, all), None);
        }
        let onion_peer = super::AddrNetwork::Onion;
        assert_eq!(choose(&[loopback, ipv4, ipv6], onion_peer, v2, all), None);
        assert_eq!(
            choose(&[ipv4, ipv6, onion], onion_peer, v2, all),
            Some(onion.addr)
        );
        assert_eq!(choose(&[ipv4, ipv6, onion], onion_peer, v1, all), None);

        assert_eq!(
            choose(&[ipv6, ipv4], super::AddrNetwork::Ipv4, v2, all),
            Some(ipv4.addr)
        );
        assert_eq!(
            choose(&[ipv4, ipv6], super::AddrNetwork::Ipv6, v1, all),
            Some(ipv6.addr)
        );
        assert_eq!(
            choose(&[ipv6], super::AddrNetwork::Ipv4, v1, all),
            Some(ipv6.addr)
        );

        let ipv4_only = crate::net::AllowedNetworks {
            ipv4: true,
            ipv6: false,
            onion: false,
        };
        assert_eq!(choose(&[onion], onion_peer, v2, ipv4_only), None);
        assert_eq!(
            choose(&[ipv6], super::AddrNetwork::Ipv4, v2, ipv4_only),
            None
        );
    }

    #[test]
    fn self_advertisement_reaches_an_onion_peer_once_per_interval() {
        let mut rng = AdvertRng(0x1234);
        let local_addrs = [
            scored("8.8.8.8:8333", crate::net::LocalScore::Manual),
            scored_onion(crate::net::LocalScore::Onion),
        ];
        let now = 1_700_000_000;
        let all = crate::net::AllowedNetworks::ALL;
        let mut relay = super::PeerAddrRelay::outbound_full_with_limit(
            super::AddrNetwork::Onion,
            now,
            super::AddrRateLimit::Enforced,
        );
        assert!(
            relay
                .maybe_self_advertise(now, 9, &local_addrs, all, &mut rng)
                .is_none()
        );

        relay.set_format(super::AddrFormat::V2);
        let first = relay
            .maybe_self_advertise(now, 9, &local_addrs, all, &mut rng)
            .expect("initial advertisement");
        assert_eq!(first.msg_type(), crate::protocol::ADDRV2);
        let payload = first.encode_payload();
        let decoded = super::decode_v2(&mut payload.as_slice()).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].addr, local_addrs[1].addr);
        assert_eq!(decoded[0].services, 9);

        let too_soon = now + super::SELF_ADVERTISE_INTERVAL_SECS - 1;
        assert!(
            relay
                .maybe_self_advertise(too_soon, 9, &local_addrs, all, &mut rng)
                .is_none()
        );
        let due = now + super::SELF_ADVERTISE_INTERVAL_SECS + super::SELF_ADVERTISE_JITTER_SECS;
        assert!(
            relay
                .maybe_self_advertise(due, 9, &local_addrs, all, &mut rng)
                .is_some()
        );
    }
}

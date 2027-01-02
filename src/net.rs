pub use crate::protocol::ServiceFlags;
use crate::serialize::Encode;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

const SOCKS5_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

const _: () = assert!(SOCKS5_CONNECT_TIMEOUT.as_secs() > CONNECT_TIMEOUT.as_secs());
const _: () =
    assert!(SOCKS5_CONNECT_TIMEOUT.as_secs() < crate::peer_manager::DIAL_TIMEOUT_SECS_DEFAULT);

const DIAL_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const SYNC_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const BLOCK_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const _: () = assert!(!BLOCK_PROGRESS_INTERVAL.is_zero());

const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(1);

const INBOUND_HANDSHAKE_PROGRESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub(crate) const PARTIAL_FRAME_PROGRESS_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(15);

const _: () = assert!(!INBOUND_HANDSHAKE_PROGRESS_TIMEOUT.is_zero());
const _: () = assert!(INBOUND_HANDSHAKE_PROGRESS_TIMEOUT.as_secs() < HANDSHAKE_TIMEOUT.as_secs());
const _: () = assert!(!PARTIAL_FRAME_PROGRESS_TIMEOUT.is_zero());
const _: () = assert!(PARTIAL_FRAME_PROGRESS_TIMEOUT.as_secs() < HANDSHAKE_TIMEOUT.as_secs());

const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(20);

const BULK_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(2);

const _: () = assert!(!BULK_SEND_TIMEOUT.is_zero());
const _: () = assert!(BULK_SEND_TIMEOUT.as_secs() < SEND_TIMEOUT.as_secs());

const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const ADDRESSES_COUNT_MAX: usize = 256;

const SEED_ADDRESSES_COUNT_MAX: usize = 32;

const NAME_LENGTH_MAX: usize = 253;

const LABEL_LENGTH_MAX: usize = 63;

pub(crate) const DESTINATION_LENGTH_MAX: usize = NAME_LENGTH_MAX + ".".len() + ":65535".len();

const _: () = assert!(crate::transport::GARBAGE_LEN_MAX <= u16::MAX as usize);

pub(crate) use crate::net_processing::HandshakeError as PeerHandshakeError;
pub use crate::net_processing::StallWarning;
pub(crate) use crate::transport::Error as TransportError;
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
    pub address: NetSocketAddr,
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
        let emit = self.last.is_none_or(|last_time| {
            now.saturating_duration_since(last_time) >= DIAL_PROGRESS_INTERVAL
        });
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
        let emit = self.last.is_none_or(|(last_phase, last_time)| {
            progress.phase != last_phase
                || now.saturating_duration_since(last_time) >= SYNC_PROGRESS_INTERVAL
        });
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
            || self.last.is_none_or(|last_time| {
                now.saturating_duration_since(last_time) >= BLOCK_PROGRESS_INTERVAL
            });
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
    fn record_send(
        &mut self,
        msg_type: crate::protocol::MessageType,
        wire_length: usize,
        now: u64,
    ) {
        const { assert!(usize::BITS <= u64::BITS) };
        assert!(wire_length > 0);
        let max_length = if msg_type == crate::protocol::UPROOF {
            crate::transport::V2_UPROOF_WIRE_LEN_MAX
        } else {
            crate::transport::WIRE_MESSAGE_LEN_MAX
        };
        assert!(wire_length <= max_length);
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
pub(crate) struct Seeds {
    first: &'static str,
    rest: &'static [&'static str],
    port: std::num::NonZeroU16,
}

impl Seeds {
    pub(crate) fn new(network: crate::chainparams::Network) -> Option<Seeds> {
        let (&first, rest) = network.seeds().split_first()?;
        Some(Seeds {
            first,
            rest,
            port: network.default_port(),
        })
    }

    pub(crate) fn choose(&self) -> Destination {
        let random = std::hash::RandomState::new();
        let first = (random.hash_one(self.first), self.first);
        let (_, seed) = self
            .rest
            .iter()
            .map(|&seed| (random.hash_one(seed), seed))
            .fold(first, std::cmp::min);
        Destination::Seed {
            seed: Seed(std::borrow::Cow::Borrowed(seed)),
            port: self.port,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seed(std::borrow::Cow<'static, str>);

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
pub(crate) enum Destination {
    Address(PeerAddress),
    Name {
        name: Name,
        port: std::num::NonZeroU16,
    },
    Seed {
        seed: Seed,
        port: std::num::NonZeroU16,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SeedHost {
    Address(PeerAddress),
    Dns {
        seed: Seed,
        port: std::num::NonZeroU16,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedNode(SeedHost);

impl SeedNode {
    pub(crate) fn from_static(seed: &'static str, port: std::num::NonZeroU16) -> SeedNode {
        assert!(!seed.is_empty());
        SeedNode(SeedHost::Dns {
            seed: Seed(std::borrow::Cow::Borrowed(seed)),
            port,
        })
    }

    pub(crate) fn from_name(name: &Name, port: std::num::NonZeroU16) -> Option<SeedNode> {
        if is_onion_host(name.as_str()) {
            return None;
        }
        Some(SeedNode(SeedHost::Dns {
            seed: Seed(std::borrow::Cow::Owned(name.as_str().to_owned())),
            port,
        }))
    }

    pub(crate) fn from_address(address: PeerAddress) -> Option<SeedNode> {
        if address.net_addr().as_ip().is_some_and(is_reserved) {
            return None;
        }
        Some(SeedNode(SeedHost::Address(address)))
    }

    pub fn needs_dns(&self) -> bool {
        matches!(self.0, SeedHost::Dns { .. })
    }

    pub(crate) fn destination(&self) -> Destination {
        match &self.0 {
            SeedHost::Address(address) => Destination::Address(*address),
            SeedHost::Dns { seed, port } => Destination::Seed {
                seed: seed.clone(),
                port: *port,
            },
        }
    }

    pub fn peer_target(&self) -> Option<crate::node::PeerTarget> {
        match &self.0 {
            SeedHost::Address(address) => Some(crate::node::PeerTarget::Address(*address)),
            SeedHost::Dns { .. } => None,
        }
    }
}

impl std::fmt::Display for SeedNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.destination())
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Destination::Address(address) => write!(f, "{}", address.0),
            Destination::Name { name, port } => write!(f, "{name}:{port}"),
            Destination::Seed { seed, port } => write!(f, "{seed}:{port}"),
        }
    }
}

pub const TORV3_PUBKEY_LEN: usize = 32;

const TORV3_VERSION: u8 = 0x03;
const TORV3_CHECKSUM_LEN: usize = 2;
const TORV3_RAW_LEN: usize = TORV3_PUBKEY_LEN + TORV3_CHECKSUM_LEN + 1;
const TORV3_BASE32_LEN: usize = 56;
const TORV3_CHECKSUM_PREFIX: &[u8] = b".onion checksum";
const ONION_SUFFIX: &str = ".onion";
const TORV3_HOST_LEN: usize = TORV3_BASE32_LEN + ONION_SUFFIX.len();
const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

const _: () = assert!(TORV3_RAW_LEN == 35);
const _: () = assert!(TORV3_RAW_LEN.is_multiple_of(5));
const _: () = assert!(TORV3_BASE32_LEN.is_multiple_of(8));
const _: () = assert!(TORV3_RAW_LEN * 8 == TORV3_BASE32_LEN * 5);
const _: () = assert!(TORV3_HOST_LEN == 62);

const KECCAK_ROUNDS: usize = 24;
const SHA3_256_RATE: usize = 136;

const _: () = assert!(SHA3_256_RATE.is_multiple_of(8));
const _: () = assert!(SHA3_256_RATE / 8 <= 25);

const KECCAK_RC: [u64; KECCAK_ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const KECCAK_PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for (i, lane) in state.iter_mut().enumerate() {
            *lane ^= d[i % 5];
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[KECCAK_PI[i]] = state[i].rotate_left(KECCAK_RHO[i]);
        }
        for y in 0..5 {
            let row = y * 5;
            for x in 0..5 {
                state[row + x] = b[row + x] ^ ((!b[row + (x + 1) % 5]) & b[row + (x + 2) % 5]);
            }
        }
        state[0] ^= rc;
    }
}

fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut block = [0u8; SHA3_256_RATE];
    let mut offset = 0usize;

    for part in parts {
        for &byte in *part {
            block[offset] = byte;
            offset += 1;
            if offset == SHA3_256_RATE {
                absorb_block(&mut state, &block);
                block = [0u8; SHA3_256_RATE];
                offset = 0;
            }
        }
    }
    assert!(offset < SHA3_256_RATE);
    if offset == SHA3_256_RATE - 1 {
        block[offset] = 0x86;
    } else {
        block[offset] = 0x06;
        block[SHA3_256_RATE - 1] = 0x80;
    }
    absorb_block(&mut state, &block);

    let mut out = [0u8; 32];
    for (index, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *chunk = state[index].to_le_bytes();
    }
    out
}

fn absorb_block(state: &mut [u64; 25], block: &[u8; SHA3_256_RATE]) {
    for (index, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
        state[index] ^= u64::from_le_bytes(*chunk);
    }
    keccak_f1600(state);
}

fn tor_v3_checksum(pubkey: &[u8; TORV3_PUBKEY_LEN]) -> [u8; TORV3_CHECKSUM_LEN] {
    let digest = sha3_256(&[TORV3_CHECKSUM_PREFIX, pubkey, &[TORV3_VERSION]]);
    [digest[0], digest[1]]
}

pub fn encode_tor_v3_host(pubkey: &[u8; TORV3_PUBKEY_LEN]) -> String {
    let checksum = tor_v3_checksum(pubkey);
    let mut raw = [0u8; TORV3_RAW_LEN];
    raw[..TORV3_PUBKEY_LEN].copy_from_slice(pubkey);
    raw[TORV3_PUBKEY_LEN..TORV3_PUBKEY_LEN + TORV3_CHECKSUM_LEN].copy_from_slice(&checksum);
    raw[TORV3_RAW_LEN - 1] = TORV3_VERSION;

    let mut host = String::with_capacity(TORV3_HOST_LEN);
    for chunk in raw.as_chunks::<5>().0 {
        let bits = u64::from_be_bytes([0, 0, 0, chunk[0], chunk[1], chunk[2], chunk[3], chunk[4]]);
        for shift in (0..8).rev() {
            let idx =
                usize::try_from((bits >> (shift * 5)) & 0x1f).expect("5-bit value fits in usize");
            host.push(char::from(BASE32_ALPHABET[idx]));
        }
    }
    host.push_str(ONION_SUFFIX);
    assert_eq!(host.len(), TORV3_HOST_LEN);
    host
}

fn decode_base32_char(byte: u8) -> Option<u8> {
    match byte.to_ascii_lowercase() {
        b'a'..=b'z' => Some(byte.to_ascii_lowercase() - b'a'),
        b'2'..=b'7' => Some(byte - b'2' + 26),
        _ => None,
    }
}

pub fn decode_tor_v3_host(host: &str) -> Option<[u8; TORV3_PUBKEY_LEN]> {
    let lower = host.strip_suffix('.').unwrap_or(host);
    if !lower.is_ascii() || lower.len() != TORV3_HOST_LEN {
        return None;
    }
    let (encoded, suffix) = lower.split_at(TORV3_BASE32_LEN);
    assert_eq!(encoded.len(), TORV3_BASE32_LEN);
    assert_eq!(suffix.len(), ONION_SUFFIX.len());
    if !suffix.eq_ignore_ascii_case(ONION_SUFFIX) {
        return None;
    }
    let bytes = encoded.as_bytes();
    let mut raw = [0u8; TORV3_RAW_LEN];
    for (chunk_idx, chars) in bytes.as_chunks::<8>().0.iter().enumerate() {
        let mut bits = 0u64;
        for &ch in chars {
            let val = u64::from(decode_base32_char(ch)?);
            bits = bits * 32 + val;
        }
        let be = bits.to_be_bytes();
        let base = chunk_idx * 5;
        raw[base..base + 5].copy_from_slice(&be[3..]);
    }
    if raw[TORV3_RAW_LEN - 1] != TORV3_VERSION {
        return None;
    }
    let mut pubkey = [0u8; TORV3_PUBKEY_LEN];
    pubkey.copy_from_slice(&raw[..TORV3_PUBKEY_LEN]);
    if pubkey == [0u8; TORV3_PUBKEY_LEN] {
        return None;
    }
    let expected = tor_v3_checksum(&pubkey);
    if raw[TORV3_PUBKEY_LEN..TORV3_PUBKEY_LEN + TORV3_CHECKSUM_LEN] != expected {
        return None;
    }
    Some(pubkey)
}

pub fn is_onion_host(host: &str) -> bool {
    let trimmed = host
        .as_bytes()
        .strip_suffix(b".")
        .unwrap_or(host.as_bytes());
    trimmed.len() > ONION_SUFFIX.len()
        && trimmed[trimmed.len() - ONION_SUFFIX.len()..]
            .eq_ignore_ascii_case(ONION_SUFFIX.as_bytes())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TaggedDecodeError {
    TooShort,
    InvalidKind(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetAddr {
    V4(std::net::Ipv4Addr),
    V6(std::net::Ipv6Addr),
    TorV3([u8; TORV3_PUBKEY_LEN]),
}

const _: () = assert!(NetAddr::ENCODED_IPV4_LEN == 5);
const _: () = assert!(NetAddr::ENCODED_IPV6_LEN == 17);
const _: () = assert!(NetAddr::ENCODED_TORV3_LEN == 33);

impl NetAddr {
    pub(crate) const KIND_IPV4: u8 = 4;
    pub(crate) const KIND_IPV6: u8 = 6;
    pub(crate) const KIND_TORV3: u8 = 8;
    pub(crate) const ENCODED_IPV4_LEN: usize = 1 + 4;
    const ENCODED_IPV6_LEN: usize = 1 + 16;
    pub(crate) const ENCODED_TORV3_LEN: usize = 1 + TORV3_PUBKEY_LEN;

    pub(crate) const fn encoded_tagged_len(self) -> usize {
        match self {
            Self::V4(_) => Self::ENCODED_IPV4_LEN,
            Self::V6(_) => Self::ENCODED_IPV6_LEN,
            Self::TorV3(_) => Self::ENCODED_TORV3_LEN,
        }
    }

    pub(crate) fn encode_tagged(self, out: &mut Vec<u8>) {
        assert_eq!(self, self.to_canonical());
        let start_len = out.len();
        match self {
            Self::V4(v4) => {
                out.push(Self::KIND_IPV4);
                out.extend_from_slice(&v4.octets());
            }
            Self::V6(v6) => {
                out.push(Self::KIND_IPV6);
                out.extend_from_slice(&v6.octets());
            }
            Self::TorV3(pubkey) => {
                out.push(Self::KIND_TORV3);
                out.extend_from_slice(&pubkey);
            }
        }
        assert_eq!(out.len() - start_len, self.encoded_tagged_len());
    }

    pub(crate) fn decode_tagged(cursor: &mut &[u8]) -> Result<Self, TaggedDecodeError> {
        let Some((&kind, rest)) = cursor.split_first() else {
            return Err(TaggedDecodeError::TooShort);
        };
        *cursor = rest;
        match kind {
            Self::KIND_IPV4 => {
                let Some((octets, rest)) = cursor.split_first_chunk::<4>() else {
                    return Err(TaggedDecodeError::TooShort);
                };
                *cursor = rest;
                Ok(Self::V4(std::net::Ipv4Addr::from(*octets)))
            }
            Self::KIND_IPV6 => {
                let Some((octets, rest)) = cursor.split_first_chunk::<16>() else {
                    return Err(TaggedDecodeError::TooShort);
                };
                *cursor = rest;
                Ok(Self::from(std::net::Ipv6Addr::from(*octets)))
            }
            Self::KIND_TORV3 => {
                let Some((pubkey, rest)) = cursor.split_first_chunk::<TORV3_PUBKEY_LEN>() else {
                    return Err(TaggedDecodeError::TooShort);
                };
                *cursor = rest;
                Ok(Self::TorV3(*pubkey))
            }
            other => Err(TaggedDecodeError::InvalidKind(other)),
        }
    }

    pub fn from_ip(ip: std::net::IpAddr) -> Self {
        match ip.to_canonical() {
            std::net::IpAddr::V4(v4) => Self::V4(v4),
            std::net::IpAddr::V6(v6) => Self::V6(v6),
        }
    }

    pub fn canonical(self) -> Self {
        match self {
            Self::V4(v4) => Self::V4(v4),
            Self::V6(v6) => Self::from_ip(std::net::IpAddr::V6(v6)),
            Self::TorV3(pubkey) => Self::TorV3(pubkey),
        }
    }

    pub fn to_canonical(self) -> Self {
        self.canonical()
    }

    pub const fn as_ip(self) -> Option<std::net::IpAddr> {
        match self {
            Self::V4(v4) => Some(std::net::IpAddr::V4(v4)),
            Self::V6(v6) => Some(std::net::IpAddr::V6(v6)),
            Self::TorV3(_) => None,
        }
    }

    pub fn is_unspecified(self) -> bool {
        match self.canonical() {
            Self::V4(v4) => v4.is_unspecified(),
            Self::V6(v6) => v6.is_unspecified(),
            Self::TorV3(pubkey) => pubkey == [0u8; TORV3_PUBKEY_LEN],
        }
    }

    #[cfg(test)]
    const fn is_onion(self) -> bool {
        matches!(self, Self::TorV3(_))
    }
}

impl From<std::net::IpAddr> for NetAddr {
    fn from(ip: std::net::IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl From<std::net::Ipv4Addr> for NetAddr {
    fn from(ip: std::net::Ipv4Addr) -> Self {
        Self::V4(ip)
    }
}

impl From<std::net::Ipv6Addr> for NetAddr {
    fn from(ip: std::net::Ipv6Addr) -> Self {
        Self::from_ip(std::net::IpAddr::V6(ip))
    }
}

impl PartialEq<std::net::IpAddr> for NetAddr {
    fn eq(&self, other: &std::net::IpAddr) -> bool {
        self.canonical() == Self::from_ip(*other)
    }
}

impl PartialEq<NetAddr> for std::net::IpAddr {
    fn eq(&self, other: &NetAddr) -> bool {
        NetAddr::from_ip(*self) == other.canonical()
    }
}

impl std::str::FromStr for NetAddr {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(ip) = s.parse::<std::net::IpAddr>() {
            return Ok(Self::from_ip(ip));
        }
        decode_tor_v3_host(s).map(Self::TorV3).ok_or(())
    }
}

impl std::fmt::Display for NetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V4(v4) => write!(f, "{v4}"),
            Self::V6(v6) => write!(f, "{v6}"),
            Self::TorV3(pubkey) => write!(f, "{}", encode_tor_v3_host(pubkey)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetSocketAddr {
    addr: NetAddr,
    port: u16,
}

impl NetSocketAddr {
    pub const fn new(addr: NetAddr, port: u16) -> Self {
        Self { addr, port }
    }

    pub fn from_socket_addr(addr: std::net::SocketAddr) -> Self {
        Self {
            addr: NetAddr::from_ip(addr.ip()),
            port: addr.port(),
        }
    }

    pub const fn tor_v3(pubkey: [u8; TORV3_PUBKEY_LEN], port: u16) -> Self {
        Self {
            addr: NetAddr::TorV3(pubkey),
            port,
        }
    }

    pub const fn addr(self) -> NetAddr {
        self.addr
    }

    pub const fn port(self) -> u16 {
        self.port
    }

    pub fn canonical(self) -> Self {
        Self {
            addr: self.addr.canonical(),
            port: self.port,
        }
    }

    pub fn to_canonical(self) -> Self {
        self.canonical()
    }

    pub const fn ip(self) -> Option<std::net::IpAddr> {
        self.addr.as_ip()
    }

    pub const fn socket_addr(self) -> Option<std::net::SocketAddr> {
        match self.addr {
            NetAddr::V4(v4) => Some(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                v4, self.port,
            ))),
            NetAddr::V6(v6) => Some(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                v6, self.port, 0, 0,
            ))),
            NetAddr::TorV3(_) => None,
        }
    }
}

impl From<std::net::SocketAddr> for NetSocketAddr {
    fn from(addr: std::net::SocketAddr) -> Self {
        Self::from_socket_addr(addr)
    }
}

impl PartialEq<std::net::SocketAddr> for NetSocketAddr {
    fn eq(&self, other: &std::net::SocketAddr) -> bool {
        self.canonical() == Self::from_socket_addr(*other)
    }
}

impl PartialEq<NetSocketAddr> for std::net::SocketAddr {
    fn eq(&self, other: &NetSocketAddr) -> bool {
        NetSocketAddr::from_socket_addr(*self) == other.canonical()
    }
}

impl std::str::FromStr for NetSocketAddr {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(addr) = s.parse::<std::net::SocketAddr>() {
            return Ok(Self::from_socket_addr(addr));
        }
        let (host, port_str) = s.rsplit_once(':').ok_or(())?;
        let port = port_str.parse::<u16>().map_err(|_| ())?;
        let pubkey = decode_tor_v3_host(host).ok_or(())?;
        Ok(Self::tor_v3(pubkey, port))
    }
}

impl std::fmt::Display for NetSocketAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.addr {
            NetAddr::V4(v4) => write!(f, "{v4}:{}", self.port),
            NetAddr::V6(v6) => write!(f, "[{v6}]:{}", self.port),
            NetAddr::TorV3(pubkey) => write!(f, "{}:{}", encode_tor_v3_host(&pubkey), self.port),
        }
    }
}

pub const LOCAL_ADDRESSES_MAX: usize = 64;

const _: () = assert!(LOCAL_ADDRESSES_MAX == 64);
const _: () = assert!(
    LOCAL_ADDRESSES_MAX > crate::config::EXTERNALIP_MAX + crate::net_permissions::P2P_LISTENERS_MAX
);

impl NetAddr {
    pub fn is_routable(self) -> bool {
        match self.canonical() {
            Self::V4(v4) => RoutableIp::from_ip(std::net::IpAddr::V4(v4)).is_some(),
            Self::V6(v6) => RoutableIp::from_ip(std::net::IpAddr::V6(v6)).is_some(),
            Self::TorV3(pubkey) => pubkey != [0u8; TORV3_PUBKEY_LEN],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalScore {
    Bind = 1,
    Onion = 3,
    Manual = 4,
}

impl LocalScore {
    pub const fn as_u64(self) -> u64 {
        self as u64
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalAddress {
    pub addr: NetSocketAddr,
    pub score: LocalScore,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalAddresses {
    entries: Vec<LocalAddress>,
}

impl LocalAddresses {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, addr: NetSocketAddr, score: LocalScore) -> bool {
        let addr = addr.canonical();
        if let Some(existing) = self.entries.iter_mut().find(|entry| entry.addr == addr) {
            if score > existing.score {
                existing.score = score;
            }
            return true;
        }
        if self.entries.len() >= LOCAL_ADDRESSES_MAX {
            return false;
        }
        self.entries.push(LocalAddress { addr, score });
        assert!(self.entries.len() <= LOCAL_ADDRESSES_MAX);
        true
    }

    pub fn remove(&mut self, addr: NetSocketAddr, score: LocalScore) -> bool {
        let removed = LocalAddress {
            addr: addr.canonical(),
            score,
        };
        let before = self.entries.len();
        self.entries.retain(|entry| *entry != removed);
        assert!(before - self.entries.len() <= 1);
        self.entries.len() < before
    }

    pub fn entries(&self) -> &[LocalAddress] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Clone, Debug, Default)]
pub struct SharedLocalAddresses {
    inner: std::sync::Arc<std::sync::RwLock<LocalAddresses>>,
}

impl SharedLocalAddresses {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, addr: NetSocketAddr, score: LocalScore) -> bool {
        let mut guard = match self.inner.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(addr, score)
    }

    pub fn remove(&self, addr: NetSocketAddr, score: LocalScore) -> bool {
        let mut guard = match self.inner.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(addr, score)
    }

    pub fn snapshot(&self) -> Vec<LocalAddress> {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.entries().to_vec()
    }

    pub fn is_empty(&self) -> bool {
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemoteAddr {
    Socket(NetSocketAddr),
    Domain {
        host: String,
        port: std::num::NonZeroU16,
    },
}

impl RemoteAddr {
    pub fn domain(name: &Name, port: std::num::NonZeroU16) -> Self {
        let host = name
            .0
            .strip_suffix('.')
            .unwrap_or(&name.0)
            .to_ascii_lowercase();
        assert!(!host.is_empty());
        assert!(host.len() <= NAME_LENGTH_MAX);
        Self::Domain { host, port }
    }

    pub fn canonical(&self) -> Self {
        match self {
            Self::Socket(addr) => Self::Socket(addr.canonical()),
            Self::Domain { host, port } => Self::Domain {
                host: host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase(),
                port: *port,
            },
        }
    }

    pub const fn net_socket_addr(&self) -> Option<NetSocketAddr> {
        match self {
            Self::Socket(addr) => Some(*addr),
            Self::Domain { .. } => None,
        }
    }

    pub const fn socket_addr(&self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Socket(addr) => addr.socket_addr(),
            Self::Domain { .. } => None,
        }
    }

    pub const fn source_net_addr(&self) -> NetAddr {
        match self {
            Self::Socket(addr) => addr.addr(),
            Self::Domain { .. } => NetAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        }
    }

    pub fn as_ref(&self) -> RemoteAddrRef<'_> {
        match self {
            Self::Socket(addr) => RemoteAddrRef::Socket(*addr),
            Self::Domain { host, port } => RemoteAddrRef::Domain { host, port: *port },
        }
    }
}

impl From<NetSocketAddr> for RemoteAddr {
    fn from(addr: NetSocketAddr) -> Self {
        Self::Socket(addr)
    }
}

impl From<std::net::SocketAddr> for RemoteAddr {
    fn from(addr: std::net::SocketAddr) -> Self {
        Self::Socket(NetSocketAddr::from_socket_addr(addr))
    }
}

impl PartialEq<std::net::SocketAddr> for RemoteAddr {
    fn eq(&self, other: &std::net::SocketAddr) -> bool {
        match self {
            Self::Socket(addr) => addr == other,
            Self::Domain { .. } => false,
        }
    }
}

impl PartialEq<NetSocketAddr> for RemoteAddr {
    fn eq(&self, other: &NetSocketAddr) -> bool {
        match self {
            Self::Socket(addr) => addr.canonical() == other.canonical(),
            Self::Domain { .. } => false,
        }
    }
}

impl std::fmt::Display for RemoteAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(addr) => write!(f, "{addr}"),
            Self::Domain { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteAddrRef<'a> {
    Socket(NetSocketAddr),
    Domain {
        host: &'a str,
        port: std::num::NonZeroU16,
    },
}

#[cfg(test)]
impl RemoteAddrRef<'_> {
    pub(crate) fn to_owned_addr(self) -> RemoteAddr {
        match self {
            Self::Socket(addr) => RemoteAddr::Socket(addr),
            Self::Domain { host, port } => RemoteAddr::Domain {
                host: host.to_owned(),
                port,
            },
        }
    }
}

impl From<NetSocketAddr> for RemoteAddrRef<'_> {
    fn from(addr: NetSocketAddr) -> Self {
        Self::Socket(addr)
    }
}

impl From<std::net::SocketAddr> for RemoteAddrRef<'_> {
    fn from(addr: std::net::SocketAddr) -> Self {
        Self::Socket(NetSocketAddr::from_socket_addr(addr))
    }
}

impl std::fmt::Display for RemoteAddrRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(addr) => write!(f, "{addr}"),
            Self::Domain { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerAddress(NetSocketAddr);

impl PeerAddress {
    pub fn new(address: std::net::SocketAddr) -> Option<PeerAddress> {
        Self::from_net_socket(NetSocketAddr::from_socket_addr(address))
    }

    pub fn from_tor_v3(pubkey: [u8; TORV3_PUBKEY_LEN], port: u16) -> Option<PeerAddress> {
        Self::from_net_socket(NetSocketAddr::tor_v3(pubkey, port))
    }

    pub fn from_net_socket(address: NetSocketAddr) -> Option<PeerAddress> {
        let canonical = address.canonical();
        if canonical.port() == 0 || canonical.addr().is_unspecified() {
            return None;
        }
        Some(PeerAddress(canonical))
    }

    pub const fn net_socket_addr(self) -> NetSocketAddr {
        self.0
    }

    pub const fn net_addr(self) -> NetAddr {
        self.0.addr()
    }

    pub const fn port(self) -> u16 {
        self.0.port()
    }

    #[cfg(test)]
    pub(crate) const fn socket_addr(self) -> Option<std::net::SocketAddr> {
        self.0.socket_addr()
    }
}

impl std::fmt::Display for PeerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllowedNetworks {
    pub ipv4: bool,
    pub ipv6: bool,
    pub onion: bool,
}

impl AllowedNetworks {
    pub const ALL: Self = Self {
        ipv4: true,
        ipv6: true,
        onion: true,
    };

    pub const NONE: Self = Self {
        ipv4: false,
        ipv6: false,
        onion: false,
    };

    pub const fn allows_clearnet(self) -> bool {
        self.ipv4 || self.ipv6
    }

    pub const fn allows_net_addr(self, addr: NetAddr) -> bool {
        match addr {
            NetAddr::V4(_) => self.ipv4,
            NetAddr::V6(_) => self.ipv6,
            NetAddr::TorV3(_) => self.onion,
        }
    }

    pub const fn allows_network(self, network: crate::addr_relay::AddrNetwork) -> bool {
        match network {
            crate::addr_relay::AddrNetwork::Ipv4 => self.ipv4,
            crate::addr_relay::AddrNetwork::Ipv6 => self.ipv6,
            crate::addr_relay::AddrNetwork::Onion => self.onion,
        }
    }
}

impl Default for AllowedNetworks {
    fn default() -> Self {
        Self::ALL
    }
}

impl std::fmt::Display for AllowedNetworks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.ipv4, self.ipv6, self.onion) {
            (true, true, true) => f.write_str("all"),
            (true, true, false) => f.write_str("ipv4,ipv6"),
            (true, false, true) => f.write_str("ipv4,onion"),
            (false, true, true) => f.write_str("ipv6,onion"),
            (true, false, false) => f.write_str("ipv4"),
            (false, true, false) => f.write_str("ipv6"),
            (false, false, true) => f.write_str("onion"),
            (false, false, false) => f.write_str("none"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    pub proxy: Option<std::net::SocketAddr>,
    pub onion: Option<std::net::SocketAddr>,
    pub onlynet: AllowedNetworks,
}

impl ProxyConfig {
    pub const fn onion_proxy(self) -> Option<std::net::SocketAddr> {
        match self.onion {
            Some(addr) => Some(addr),
            None => self.proxy,
        }
    }

    #[cfg(test)]
    const fn proxy_for(self, addr: NetAddr) -> Option<std::net::SocketAddr> {
        match addr {
            NetAddr::V4(_) | NetAddr::V6(_) => self.proxy,
            NetAddr::TorV3(_) => self.onion_proxy(),
        }
    }

    pub const fn allows_net_addr(self, addr: NetAddr) -> bool {
        if !self.onlynet.allows_net_addr(addr) {
            return false;
        }
        match addr {
            NetAddr::V4(_) | NetAddr::V6(_) => true,
            NetAddr::TorV3(_) => self.onion_proxy().is_some(),
        }
    }

    pub const fn allows_dns_seeds(self) -> bool {
        self.proxy.is_none() && self.onlynet.allows_clearnet()
    }

    pub const fn is_network_limited(self, network: crate::addr_relay::AddrNetwork) -> bool {
        !self.is_network_reachable(network)
    }

    pub const fn is_network_reachable(self, network: crate::addr_relay::AddrNetwork) -> bool {
        self.reachable_networks().allows_network(network)
    }

    pub const fn has_reachable_network(self) -> bool {
        let reachable = self.reachable_networks();
        reachable.allows_clearnet() || reachable.onion
    }

    pub fn is_configured(self) -> bool {
        self != Self::default()
    }

    pub const fn reachable_networks(self) -> AllowedNetworks {
        AllowedNetworks {
            ipv4: self.onlynet.ipv4,
            ipv6: self.onlynet.ipv6,
            onion: self.onlynet.onion && self.onion_proxy().is_some(),
        }
    }

    pub const fn network_proxy(
        self,
        network: crate::addr_relay::AddrNetwork,
    ) -> Option<std::net::SocketAddr> {
        match network {
            crate::addr_relay::AddrNetwork::Ipv4 | crate::addr_relay::AddrNetwork::Ipv6 => {
                self.proxy
            }
            crate::addr_relay::AddrNetwork::Onion => self.onion_proxy(),
        }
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

    pub fn as_str(&self) -> &str {
        &self.0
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
pub(crate) enum LookupError {
    Failed(std::io::Error),
    Timeout { host: String },
    Empty,
    Banned,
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
            LookupError::Banned => write!(f, "the lookup gave only banned addresses"),
        }
    }
}

const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_USERPASS: u8 = 0x02;
const SOCKS5_USERPASS_VERSION: u8 = 0x01;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;
const SOCKS5_DOMAIN_LEN_MAX: usize = 255;
const SOCKS5_CRED_BYTES: usize = 8;
const SOCKS5_REPLY_TAIL_MAX: usize = SOCKS5_DOMAIN_LEN_MAX + 2;
const SOCKS5_CONNECT_REQ_MAX: usize = 4 + 1 + SOCKS5_DOMAIN_LEN_MAX + 2;

const _: () = assert!(SOCKS5_DOMAIN_LEN_MAX == u8::MAX as usize);
const _: () = assert!(SOCKS5_CRED_BYTES * 2 <= u8::MAX as usize);
const _: () = assert!(SOCKS5_REPLY_TAIL_MAX == 257);
const _: () = assert!(SOCKS5_CONNECT_REQ_MAX == 262);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Socks5Error {
    BadVersion(u8),
    NoAcceptableAuth(u8),
    AuthFailed(u8),
    ReplyFailed(u8),
    InvalidAddressType(u8),
    EmptyDomain,
    DomainTooLong(usize),
    Timeout,
}

impl std::fmt::Display for Socks5Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Socks5Error::BadVersion(ver) => write!(f, "socks5 bad version {ver}"),
            Socks5Error::NoAcceptableAuth(method) => {
                write!(f, "socks5 unsupported auth method {method:#04x}")
            }
            Socks5Error::AuthFailed(status) => {
                write!(f, "socks5 authentication failed (status {status:#04x})")
            }
            Socks5Error::ReplyFailed(code) => {
                let detail = match code {
                    0x01 => "general failure",
                    0x02 => "connection not allowed",
                    0x03 => "network unreachable",
                    0x04 => "host unreachable",
                    0x05 => "connection refused",
                    0x06 => "TTL expired",
                    0x07 => "command not supported",
                    0x08 => "address type not supported",
                    _ => "unknown error",
                };
                write!(f, "socks5 connect failed: {detail} ({code:#04x})")
            }
            Socks5Error::InvalidAddressType(atyp) => {
                write!(f, "socks5 invalid address type {atyp:#04x}")
            }
            Socks5Error::EmptyDomain => write!(f, "socks5 domain is empty"),
            Socks5Error::DomainTooLong(len) => write!(f, "socks5 domain length {len} exceeds 255"),
            Socks5Error::Timeout => write!(
                f,
                "socks5 connect took longer than {} s",
                SOCKS5_CONNECT_TIMEOUT.as_secs()
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Socks5Target<'a> {
    Ipv4(std::net::Ipv4Addr, u16),
    Ipv6(std::net::Ipv6Addr, u16),
    Domain(&'a str, u16),
}

#[derive(Debug)]
pub enum ConnectError {
    Io(std::io::Error),
    Timeout,
    Socks5(Socks5Error),
    NoProxy,
    NetworkDisabled,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Io(error) => write!(f, "{error}"),
            ConnectError::Timeout => write!(f, "took longer than {} s", CONNECT_TIMEOUT.as_secs()),
            ConnectError::Socks5(error) => write!(f, "{error}"),
            ConnectError::NoProxy => write!(
                f,
                "no SOCKS5 proxy configured for destination (set --proxy or --onion)"
            ),
            ConnectError::NetworkDisabled => {
                write!(f, "destination network is disabled by --onlynet")
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum HandshakeError {
    Lookup(LookupError),
    Connect {
        address: RemoteAddr,
        addresses_count: usize,
        error: ConnectError,
    },
    HandshakeTimeout,
    PartialFrameTimeout,
    Io(std::io::Error),
    Closed,
    Transport(crate::transport::Error),
    NetProcessing(crate::net_processing::HandshakeError),
    Salt(std::io::Error),
    Entropy(std::io::Error),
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
            HandshakeError::PartialFrameTimeout => {
                write!(
                    f,
                    "a partial frame stalled for longer than {} s",
                    PARTIAL_FRAME_PROGRESS_TIMEOUT.as_secs()
                )
            }
            HandshakeError::Io(error) => write!(f, "socket: {error}"),
            HandshakeError::Closed => write!(f, "the peer closed the connection"),
            HandshakeError::Transport(error) => write!(f, "frame: {error}"),
            HandshakeError::NetProcessing(error) => write!(f, "peer: {error}"),
            HandshakeError::Salt(error) => write!(f, "salt: {RANDOM_SOURCE}: {error}"),
            HandshakeError::Entropy(error) => write!(f, "entropy: {RANDOM_SOURCE}: {error}"),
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
            ReceiveError::PartialFrameTimeout => HandshakeError::PartialFrameTimeout,
        }
    }
}

#[derive(Debug)]
pub(crate) enum RunError {
    SendTimeout,
    PartialFrameTimeout,
    Io(std::io::Error),
    Closed,
    Transport(crate::transport::Error),
    NetProcessing(crate::net_processing::PeerError),
    Storage(crate::storage::StorageError),
    ChainClosed,
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::SendTimeout => f.write_str("a send timed out"),
            RunError::PartialFrameTimeout => {
                write!(
                    f,
                    "a partial frame stalled for longer than {} s",
                    PARTIAL_FRAME_PROGRESS_TIMEOUT.as_secs()
                )
            }
            RunError::Io(error) => write!(f, "socket: {error}"),
            RunError::Closed => write!(f, "the peer closed the connection"),
            RunError::Transport(error) => write!(f, "frame: {error}"),
            RunError::NetProcessing(error) => write!(f, "peer: {error}"),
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
            ReceiveError::PartialFrameTimeout => RunError::PartialFrameTimeout,
        }
    }
}

#[derive(Debug)]
pub(crate) enum ReceiveError {
    Io(std::io::Error),
    Closed,
    Transport(crate::transport::Error),
    PartialFrameTimeout,
}

#[cfg(test)]
async fn lookup_seed(
    seed: &'static str,
    port: std::num::NonZeroU16,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Vec<PeerAddress>, LookupError> {
    assert!(!seed.is_empty());
    lookup_seed_addresses(&Seed(seed.into()), port, AllowedNetworks::ALL, discouraged)
        .await
        .map(Addresses::into_vec)
}

async fn lookup_seed_addresses(
    seed: &Seed,
    port: std::num::NonZeroU16,
    allowed: AllowedNetworks,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Addresses, LookupError> {
    lookup_seed_with(seed, port, allowed, discouraged, |host, port| async move {
        Ok(lookup(&host, port).await?.collect::<Vec<_>>())
    })
    .await
}

async fn lookup_seed_with<F, Fut, I>(
    seed: &Seed,
    port: std::num::NonZeroU16,
    allowed: AllowedNetworks,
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
    match services.and_then(|answers| seed_order(answers, allowed, discouraged)) {
        Ok(addresses) => Ok(addresses),
        Err(error @ LookupError::Timeout { .. }) => Err(error),
        Err(LookupError::Failed(_) | LookupError::Empty | LookupError::Banned) => seed_order(
            resolver(seed.0.clone().into_owned(), port).await?,
            allowed,
            discouraged,
        ),
    }
}

#[derive(Clone, Debug)]
enum DialTarget {
    Address(PeerAddress),
    Socks5Domain {
        proxy: std::net::SocketAddr,
        host: Name,
        port: std::num::NonZeroU16,
    },
}

impl DialTarget {
    fn remote_addr(&self) -> RemoteAddr {
        match self {
            DialTarget::Address(address) => RemoteAddr::Socket(address.0),
            DialTarget::Socks5Domain { host, port, .. } => RemoteAddr::domain(host, *port),
        }
    }
}

enum DialPlan {
    Addresses(Addresses),
    Socks5Domain {
        proxy: std::net::SocketAddr,
        host: Name,
        port: std::num::NonZeroU16,
    },
}

impl DialPlan {
    fn without(self, banned: &[crate::ban::Subnet]) -> Result<DialPlan, HandshakeError> {
        let addresses = match self {
            DialPlan::Addresses(addresses) => addresses,
            DialPlan::Socks5Domain { .. } => return Ok(self),
        };
        let mut before = addresses.into_vec();
        before.retain(|address| {
            !banned
                .iter()
                .any(|subnet| subnet.contains(address.net_addr()))
        });
        match before.pop() {
            Some(last) => Ok(DialPlan::Addresses(Addresses { before, last })),
            None => Err(HandshakeError::Lookup(LookupError::Banned)),
        }
    }
}

async fn resolve_dial_plan(
    destination: &Destination,
    proxy: ProxyConfig,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<DialPlan, HandshakeError> {
    match destination {
        Destination::Address(address) => dial_order::<1>(std::iter::once(*address), discouraged)
            .map(DialPlan::Addresses)
            .map_err(HandshakeError::Lookup),
        Destination::Name { name, port } => {
            if let Some(pubkey) = decode_tor_v3_host(&name.0) {
                let peer = PeerAddress::from_tor_v3(pubkey, port.get())
                    .expect("decoded Tor v3 host and non-zero port form a valid peer address");
                return dial_order::<1>(std::iter::once(peer), discouraged)
                    .map(DialPlan::Addresses)
                    .map_err(HandshakeError::Lookup);
            }
            if is_onion_host(&name.0) {
                if !proxy.onlynet.onion {
                    return Err(HandshakeError::Connect {
                        address: RemoteAddr::domain(name, *port),
                        addresses_count: 1,
                        error: ConnectError::NetworkDisabled,
                    });
                }
                let Some(onion_proxy) = proxy.onion_proxy() else {
                    return Err(HandshakeError::Connect {
                        address: RemoteAddr::domain(name, *port),
                        addresses_count: 1,
                        error: ConnectError::NoProxy,
                    });
                };
                return Ok(DialPlan::Socks5Domain {
                    proxy: onion_proxy,
                    host: name.clone(),
                    port: *port,
                });
            }
            if !proxy.onlynet.allows_clearnet() {
                return Err(HandshakeError::Connect {
                    address: RemoteAddr::domain(name, *port),
                    addresses_count: 1,
                    error: ConnectError::NetworkDisabled,
                });
            }
            if let Some(proxy_addr) = proxy.proxy {
                return Ok(DialPlan::Socks5Domain {
                    proxy: proxy_addr,
                    host: name.clone(),
                    port: *port,
                });
            }
            let resolved = lookup(&name.0, *port)
                .await
                .map_err(HandshakeError::Lookup)?;
            let filtered = resolved.filter(|addr| proxy.onlynet.allows_net_addr(addr.ip().into()));
            name_order(filtered, discouraged)
                .map(DialPlan::Addresses)
                .map_err(HandshakeError::Lookup)
        }
        Destination::Seed { seed, port } => {
            if !proxy.allows_dns_seeds() {
                return Err(HandshakeError::Lookup(LookupError::Empty));
            }
            lookup_seed_addresses(seed, *port, proxy.onlynet, discouraged)
                .await
                .map(DialPlan::Addresses)
                .map_err(HandshakeError::Lookup)
        }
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
    allowed: AllowedNetworks,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Addresses, LookupError> {
    let routable = answers
        .into_iter()
        .filter_map(PeerAddress::new)
        .filter(|address| allowed.allows_net_addr(address.net_addr()))
        .filter(|address| {
            address
                .net_addr()
                .as_ip()
                .is_some_and(|ip| !is_reserved(ip))
        });
    dial_order::<SEED_ADDRESSES_COUNT_MAX>(routable, discouraged)
}

fn dial_order<const COUNT_MAX: usize>(
    answers: impl Iterator<Item = PeerAddress>,
    discouraged: Option<&crate::misbehavior::Discouraged>,
) -> Result<Addresses, LookupError> {
    const { assert!(COUNT_MAX <= ADDRESSES_COUNT_MAX) };
    let mut before: Vec<PeerAddress> = answers
        .filter(|address| discouraged.is_none_or(|set| !set.contains(address.net_addr())))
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

async fn connect_target(
    target: &DialTarget,
    proxy: ProxyConfig,
) -> Result<tokio::net::TcpStream, ConnectError> {
    match target {
        DialTarget::Address(address) => connect_with_proxy(*address, proxy).await,
        DialTarget::Socks5Domain {
            proxy: proxy_addr,
            host,
            port,
        } => connect_socks5(*proxy_addr, Socks5Target::Domain(&host.0, port.get()), true).await,
    }
}

async fn connect_with_proxy(
    address: PeerAddress,
    proxy: ProxyConfig,
) -> Result<tokio::net::TcpStream, ConnectError> {
    if !proxy.onlynet.allows_net_addr(address.net_addr()) {
        return Err(ConnectError::NetworkDisabled);
    }
    match address.net_addr() {
        NetAddr::V4(v4) => {
            if let Some(proxy_addr) = proxy.proxy {
                connect_socks5(proxy_addr, Socks5Target::Ipv4(v4, address.port()), true).await
            } else {
                connect_direct(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                    v4,
                    address.port(),
                )))
                .await
            }
        }
        NetAddr::V6(v6) => {
            if let Some(proxy_addr) = proxy.proxy {
                connect_socks5(proxy_addr, Socks5Target::Ipv6(v6, address.port()), true).await
            } else {
                connect_direct(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                    v6,
                    address.port(),
                    0,
                    0,
                )))
                .await
            }
        }
        NetAddr::TorV3(pubkey) => {
            let Some(onion_proxy) = proxy.onion_proxy() else {
                return Err(ConnectError::NoProxy);
            };
            let host = encode_tor_v3_host(&pubkey);
            connect_socks5(
                onion_proxy,
                Socks5Target::Domain(&host, address.port()),
                true,
            )
            .await
        }
    }
}

async fn connect_direct(
    address: std::net::SocketAddr,
) -> Result<tokio::net::TcpStream, ConnectError> {
    let connect = tokio::net::TcpStream::connect(address);
    match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(ConnectError::Io(error)),
        Err(_elapsed) => Err(ConnectError::Timeout),
    }
}

fn encode_hex_cred(raw: &[u8; SOCKS5_CRED_BYTES]) -> [u8; SOCKS5_CRED_BYTES * 2] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; SOCKS5_CRED_BYTES * 2];
    for (index, &byte) in raw.iter().enumerate() {
        let base = index * 2;
        out[base] = HEX[usize::from(byte >> 4)];
        out[base + 1] = HEX[usize::from(byte & 0x0f)];
    }
    out
}

fn socks5_random_credentials()
-> Result<([u8; SOCKS5_CRED_BYTES * 2], [u8; SOCKS5_CRED_BYTES * 2]), std::io::Error> {
    let mut user_raw = [0u8; SOCKS5_CRED_BYTES];
    let mut pass_raw = [0u8; SOCKS5_CRED_BYTES];
    let mut source = std::fs::File::open(RANDOM_SOURCE)?;
    source.read_exact(&mut user_raw)?;
    source.read_exact(&mut pass_raw)?;
    Ok((encode_hex_cred(&user_raw), encode_hex_cred(&pass_raw)))
}

pub async fn connect_socks5(
    proxy: std::net::SocketAddr,
    target: Socks5Target<'_>,
    randomize_credentials: bool,
) -> Result<tokio::net::TcpStream, ConnectError> {
    connect_socks5_with_timeout(proxy, target, randomize_credentials, SOCKS5_CONNECT_TIMEOUT).await
}

async fn connect_socks5_with_timeout(
    proxy: std::net::SocketAddr,
    target: Socks5Target<'_>,
    randomize_credentials: bool,
    timeout: std::time::Duration,
) -> Result<tokio::net::TcpStream, ConnectError> {
    match tokio::time::timeout(
        timeout,
        socks5_handshake(proxy, target, randomize_credentials),
    )
    .await
    {
        Ok(result) => result,
        Err(_elapsed) => Err(ConnectError::Socks5(Socks5Error::Timeout)),
    }
}

async fn socks5_handshake(
    proxy: std::net::SocketAddr,
    target: Socks5Target<'_>,
    randomize_credentials: bool,
) -> Result<tokio::net::TcpStream, ConnectError> {
    assert!(proxy.port() != 0);
    assert!(!proxy.ip().to_canonical().is_unspecified());
    if let Socks5Target::Domain(domain, _) = target {
        if domain.is_empty() {
            return Err(ConnectError::Socks5(Socks5Error::EmptyDomain));
        }
        if domain.len() > SOCKS5_DOMAIN_LEN_MAX {
            return Err(ConnectError::Socks5(Socks5Error::DomainTooLong(
                domain.len(),
            )));
        }
    }
    let mut stream = tokio::net::TcpStream::connect(proxy)
        .await
        .map_err(ConnectError::Io)?;

    if randomize_credentials {
        let greeting = [SOCKS5_VERSION, 2, SOCKS5_AUTH_USERPASS, SOCKS5_AUTH_NONE];
        stream
            .write_all(&greeting)
            .await
            .map_err(ConnectError::Io)?;
    } else {
        let greeting = [SOCKS5_VERSION, 1, SOCKS5_AUTH_NONE];
        stream
            .write_all(&greeting)
            .await
            .map_err(ConnectError::Io)?;
    }

    let mut method_reply = [0u8; 2];
    stream
        .read_exact(&mut method_reply)
        .await
        .map_err(ConnectError::Io)?;
    if method_reply[0] != SOCKS5_VERSION {
        return Err(ConnectError::Socks5(Socks5Error::BadVersion(
            method_reply[0],
        )));
    }
    match method_reply[1] {
        SOCKS5_AUTH_NONE => {}
        SOCKS5_AUTH_USERPASS if randomize_credentials => {
            let (user, pass) = socks5_random_credentials().map_err(ConnectError::Io)?;
            let mut auth_req = [0u8; 3 + SOCKS5_CRED_BYTES * 4];
            auth_req[0] = SOCKS5_USERPASS_VERSION;
            auth_req[1] = u8::try_from(user.len()).expect("SOCKS5 username length fits in u8");
            auth_req[2..2 + user.len()].copy_from_slice(&user);
            auth_req[2 + user.len()] =
                u8::try_from(pass.len()).expect("SOCKS5 password length fits in u8");
            auth_req[3 + user.len()..3 + user.len() + pass.len()].copy_from_slice(&pass);
            stream
                .write_all(&auth_req)
                .await
                .map_err(ConnectError::Io)?;
            let mut auth_reply = [0u8; 2];
            stream
                .read_exact(&mut auth_reply)
                .await
                .map_err(ConnectError::Io)?;
            if auth_reply[0] != SOCKS5_USERPASS_VERSION || auth_reply[1] != 0x00 {
                return Err(ConnectError::Socks5(Socks5Error::AuthFailed(auth_reply[1])));
            }
        }
        other => {
            return Err(ConnectError::Socks5(Socks5Error::NoAcceptableAuth(other)));
        }
    }

    let mut req = [0u8; SOCKS5_CONNECT_REQ_MAX];
    req[0] = SOCKS5_VERSION;
    req[1] = SOCKS5_CMD_CONNECT;
    req[2] = 0x00;
    let req_len = match target {
        Socks5Target::Ipv4(v4, port) => {
            req[3] = SOCKS5_ATYP_IPV4;
            req[4..8].copy_from_slice(&v4.octets());
            req[8..10].copy_from_slice(&port.to_be_bytes());
            10
        }
        Socks5Target::Ipv6(v6, port) => {
            req[3] = SOCKS5_ATYP_IPV6;
            req[4..20].copy_from_slice(&v6.octets());
            req[20..22].copy_from_slice(&port.to_be_bytes());
            22
        }
        Socks5Target::Domain(domain, port) => {
            let len = u8::try_from(domain.len()).expect("validated SOCKS5 domain fits in u8");
            let end = 5 + domain.len();
            req[3] = SOCKS5_ATYP_DOMAIN;
            req[4] = len;
            req[5..end].copy_from_slice(domain.as_bytes());
            req[end..end + 2].copy_from_slice(&port.to_be_bytes());
            end + 2
        }
    };
    assert!(req_len <= req.len());
    stream
        .write_all(&req[..req_len])
        .await
        .map_err(ConnectError::Io)?;

    let mut reply_head = [0u8; 4];
    stream
        .read_exact(&mut reply_head)
        .await
        .map_err(ConnectError::Io)?;
    if reply_head[0] != SOCKS5_VERSION {
        return Err(ConnectError::Socks5(Socks5Error::BadVersion(reply_head[0])));
    }
    if reply_head[1] != 0x00 {
        return Err(ConnectError::Socks5(Socks5Error::ReplyFailed(
            reply_head[1],
        )));
    }
    let mut tail_buf = [0u8; SOCKS5_REPLY_TAIL_MAX];
    let tail_len = match reply_head[3] {
        SOCKS5_ATYP_IPV4 => 4 + 2,
        SOCKS5_ATYP_IPV6 => 16 + 2,
        SOCKS5_ATYP_DOMAIN => {
            let mut len_byte = [0u8; 1];
            stream
                .read_exact(&mut len_byte)
                .await
                .map_err(ConnectError::Io)?;
            usize::from(len_byte[0]) + 2
        }
        other => {
            return Err(ConnectError::Socks5(Socks5Error::InvalidAddressType(other)));
        }
    };
    assert!(tail_len <= tail_buf.len());
    stream
        .read_exact(&mut tail_buf[..tail_len])
        .await
        .map_err(ConnectError::Io)?;
    Ok(stream)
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

const V2_FEED_STEPS_MAX: usize = 2;

enum V2FeedOutcome {
    NeedMore(crate::transport::V2Handshake),
    Ready(Box<crate::transport::V2Transport>),
}

async fn spawn_v2_entropy() -> Result<(crate::bip324::KeyPair, Vec<u8>), HandshakeError> {
    let (key_pair, garbage) = match tokio::task::spawn_blocking(v2_entropy).await {
        Ok(result) => result.map_err(HandshakeError::Entropy)?,
        Err(error) => panic!("v2 entropy task failed: {error}"),
    };
    assert!(garbage.len() <= crate::transport::GARBAGE_LEN_MAX);
    Ok((key_pair, garbage))
}

async fn feed_v2_handshake_bytes(
    mut handshake: crate::transport::V2Handshake,
    stream: &mut tokio::net::TcpStream,
    mut slice: &[u8],
) -> Result<V2FeedOutcome, HandshakeError> {
    assert!(slice.len() <= crate::transport::V2_READ_BUF_LEN);
    for step in 0..V2_FEED_STEPS_MAX {
        assert!(!slice.is_empty());
        let before = slice.len();
        match handshake
            .feed(&mut slice)
            .map_err(HandshakeError::Transport)?
        {
            crate::transport::V2HandshakeStep::NeedMore(next) => {
                assert!(slice.is_empty());
                return Ok(V2FeedOutcome::NeedMore(next));
            }
            crate::transport::V2HandshakeStep::KeyReceived(key) => {
                assert_eq!(step, 0);
                assert!(slice.len() < before);
                let (reply, next) =
                    match tokio::task::spawn_blocking(move || key.derive_reply()).await {
                        Ok(derived) => derived,
                        Err(error) => panic!("v2 key exchange task failed: {error}"),
                    };
                stream.write_all(&reply).await.map_err(HandshakeError::Io)?;
                if slice.is_empty() {
                    return Ok(V2FeedOutcome::NeedMore(next));
                }
                handshake = next;
            }
            crate::transport::V2HandshakeStep::Ready(mut transport) => {
                assert!(slice.len() < before);
                transport.push_unread(slice);
                return Ok(V2FeedOutcome::Ready(transport));
            }
        }
    }
    unreachable!("v2 handshake feed takes at most V2_FEED_STEPS_MAX steps per chunk");
}

async fn v2_handshake_stream(
    mut stream: tokio::net::TcpStream,
    network: crate::chainparams::Network,
) -> Result<V2Attempt, HandshakeError> {
    let (key_pair, garbage) = spawn_v2_entropy().await?;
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

    let mut buf = [0u8; crate::transport::V2_READ_BUF_LEN];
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
        match feed_v2_handshake_bytes(handshake, &mut stream, &buf[..count]).await? {
            V2FeedOutcome::NeedMore(next) => handshake = next,
            V2FeedOutcome::Ready(transport) => return Ok(V2Attempt::Ready(stream, transport)),
        }
    }
}

async fn v2_responder_handshake_stream(
    mut stream: tokio::net::TcpStream,
    network: crate::chainparams::Network,
    initial_received: &[u8],
) -> Result<(tokio::net::TcpStream, Box<crate::transport::V2Transport>), HandshakeError> {
    assert!(!initial_received.is_empty());
    assert!(
        initial_received.len()
            <= crate::chainparams::MAGIC_SIZE + crate::protocol::MESSAGE_TYPE_SIZE
    );
    let (key_pair, garbage) = spawn_v2_entropy().await?;
    let (mut handshake, initial) =
        crate::transport::V2Handshake::start_responder(network, key_pair, garbage);
    stream
        .write_all(&initial)
        .await
        .map_err(HandshakeError::Io)?;

    let mut slice = initial_received;
    let mut buf = [0u8; crate::transport::V2_READ_BUF_LEN];
    loop {
        match feed_v2_handshake_bytes(handshake, &mut stream, slice).await? {
            V2FeedOutcome::NeedMore(next) => handshake = next,
            V2FeedOutcome::Ready(transport) => return Ok((stream, transport)),
        }
        let count = stream.read(&mut buf).await.map_err(HandshakeError::Io)?;
        if count == 0 {
            return Err(HandshakeError::Closed);
        }
        slice = &buf[..count];
    }
}

async fn accept_transport(
    mut stream: tokio::net::TcpStream,
    network: crate::chainparams::Network,
    transport: Transport,
) -> Result<PeerSocket, HandshakeError> {
    const V1_PREFIX_LEN: usize =
        crate::chainparams::MAGIC_SIZE + crate::protocol::MESSAGE_TYPE_SIZE;
    const { assert!(V1_PREFIX_LEN < crate::transport::MESSAGE_HEADER_SIZE) };
    if transport == Transport::V1Only {
        return Ok(PeerSocket::v1(stream, network));
    }
    let mut v1_prefix = [0u8; V1_PREFIX_LEN];
    v1_prefix[..crate::chainparams::MAGIC_SIZE].copy_from_slice(&network.magic());
    v1_prefix[crate::chainparams::MAGIC_SIZE..]
        .copy_from_slice(crate::protocol::VERSION.as_bytes());
    let mut received = [0u8; V1_PREFIX_LEN];
    let mut filled = 0;
    while filled < v1_prefix.len() {
        let count = stream
            .read(&mut received[filled..])
            .await
            .map_err(HandshakeError::Io)?;
        if count == 0 {
            return Err(HandshakeError::Closed);
        }
        filled += count;
        assert!(filled <= v1_prefix.len());
        if received[..filled] != v1_prefix[..filled] {
            let (stream, mut v2) =
                v2_responder_handshake_stream(stream, network, &received[..filled]).await?;
            v2.enable_utreexo_send();
            return Ok(PeerSocket::v2(stream, v2));
        }
    }
    assert_eq!(filled, V1_PREFIX_LEN);
    Ok(PeerSocket::v1_with_prefix(stream, network, &received))
}

pub fn listen_p2p(
    address: std::net::SocketAddr,
) -> Result<tokio::net::TcpListener, std::io::Error> {
    let listener = std::net::TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(listener)
}

fn map_read_error(error: crate::transport::ReadError) -> ReceiveError {
    match error {
        crate::transport::ReadError::Io(error) => ReceiveError::Io(error),
        crate::transport::ReadError::Closed | crate::transport::ReadError::Truncated => {
            ReceiveError::Closed
        }
        crate::transport::ReadError::Transport(error) => ReceiveError::Transport(error),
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

pub(crate) use crate::p2p_bounds::{
    OUTBOUND_BULK_BYTES_GLOBAL_MAX, OUTBOUND_BULK_BYTES_PER_PEER_MAX,
    OUTBOUND_REPLY_BYTES_GLOBAL_MAX, OUTBOUND_REPLY_BYTES_PER_PEER_MAX,
};

#[cfg(test)]
pub(crate) use crate::p2p_bounds::{
    OUTBOUND_QUEUED_BYTES_GLOBAL_MAX, OUTBOUND_QUEUED_BYTES_PER_PEER_MAX,
};

pub(crate) const UPROOF_QUEUED_BYTES_PER_PEER_MAX: usize = 16 * 1024 * 1024;

const _: () =
    assert!(UPROOF_QUEUED_BYTES_PER_PEER_MAX >= crate::transport::V2_UPROOF_PAYLOAD_LENGTH_MAX);
const _: () = assert!(UPROOF_QUEUED_BYTES_PER_PEER_MAX >= OUTBOUND_BULK_BYTES_PER_PEER_MAX);
const _: () = assert!(UPROOF_QUEUED_BYTES_PER_PEER_MAX <= OUTBOUND_BULK_BYTES_GLOBAL_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutboundLane {
    Reply,
    Bulk,
}

impl OutboundLane {
    const fn global_max(self) -> usize {
        match self {
            Self::Reply => OUTBOUND_REPLY_BYTES_GLOBAL_MAX,
            Self::Bulk => OUTBOUND_BULK_BYTES_GLOBAL_MAX,
        }
    }
}

#[derive(Clone, Copy)]
enum OutboundClass {
    Message,
    UProof,
}

#[derive(Clone, Copy, Default)]
struct LaneBytes {
    reply: usize,
    bulk: usize,
}

impl LaneBytes {
    fn lane(self, lane: OutboundLane) -> usize {
        match lane {
            OutboundLane::Reply => self.reply,
            OutboundLane::Bulk => self.bulk,
        }
    }

    fn lane_mut(&mut self, lane: OutboundLane) -> &mut usize {
        match lane {
            OutboundLane::Reply => &mut self.reply,
            OutboundLane::Bulk => &mut self.bulk,
        }
    }

    #[cfg(test)]
    fn total(self) -> usize {
        self.reply + self.bulk
    }
}

fn budget_now() -> std::time::Instant {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::time::Instant::now().into_std()
    } else {
        std::time::Instant::now()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboundPeerPolicy {
    Protected,
    EvictableInbound,
}

impl OutboundPeerPolicy {
    pub(crate) const fn of(
        role: crate::peer_manager::PeerRole,
        permissions: crate::net_permissions::NetPermissions,
    ) -> Self {
        match role {
            crate::peer_manager::PeerRole::Inbound
                if !permissions.has(crate::net_permissions::NetPermissions::NO_BAN) =>
            {
                Self::EvictableInbound
            }
            crate::peer_manager::PeerRole::Inbound
            | crate::peer_manager::PeerRole::OutboundFull
            | crate::peer_manager::PeerRole::BlockRelayOnly
            | crate::peer_manager::PeerRole::Manual
            | crate::peer_manager::PeerRole::Feeler => Self::Protected,
        }
    }
}

#[derive(Clone, Copy)]
struct BulkUsage {
    bytes: std::num::NonZeroUsize,
    held_since: std::time::Instant,
    seq: std::num::NonZeroU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum PeerBudgetLifecycle {
    #[default]
    Unregistered,
    Protected,
    EvictableInbound,
    EvictionRequested,
    Disconnecting,
}

#[derive(Clone, Copy, Default)]
struct PeerOutboundBudget {
    reply_bytes: usize,
    bulk: Option<BulkUsage>,
    lifecycle: PeerBudgetLifecycle,
}

impl PeerOutboundBudget {
    fn bulk_bytes(self) -> usize {
        self.bulk.map_or(0, |usage| usage.bytes.get())
    }

    fn lane_bytes(self, lane: OutboundLane) -> usize {
        match lane {
            OutboundLane::Reply => self.reply_bytes,
            OutboundLane::Bulk => self.bulk_bytes(),
        }
    }

    fn total_bytes(self) -> usize {
        self.reply_bytes + self.bulk_bytes()
    }

    fn is_closing(self) -> bool {
        matches!(
            self.lifecycle,
            PeerBudgetLifecycle::EvictionRequested | PeerBudgetLifecycle::Disconnecting
        )
    }

    fn should_remove_when_empty(self) -> bool {
        matches!(
            self.lifecycle,
            PeerBudgetLifecycle::Unregistered | PeerBudgetLifecycle::Disconnecting
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChargeOutcome {
    Charged,
    PeerLimit,
    GlobalLimit,
}

#[derive(Default)]
struct OutboundSendBudgetState {
    global: LaneBytes,
    peers: std::collections::BTreeMap<crate::peer_manager::PeerId, PeerOutboundBudget>,
    next_bulk_seq: u64,
}

impl OutboundSendBudgetState {
    fn next_seq(&mut self) -> std::num::NonZeroU64 {
        self.next_bulk_seq = self
            .next_bulk_seq
            .checked_add(1)
            .expect("outbound bulk sequence fits in u64");
        std::num::NonZeroU64::new(self.next_bulk_seq)
            .expect("incremented bulk sequence is non-zero")
    }

    fn is_peer_closing(&self, peer_id: crate::peer_manager::PeerId) -> bool {
        self.peers
            .get(&peer_id)
            .is_some_and(|peer| peer.is_closing())
    }

    fn register_peer(&mut self, peer_id: crate::peer_manager::PeerId, policy: OutboundPeerPolicy) {
        let peer = self.peers.entry(peer_id).or_default();
        assert_eq!(peer.lifecycle, PeerBudgetLifecycle::Unregistered);
        peer.lifecycle = match policy {
            OutboundPeerPolicy::Protected => PeerBudgetLifecycle::Protected,
            OutboundPeerPolicy::EvictableInbound => PeerBudgetLifecycle::EvictableInbound,
        };
    }

    fn unregister_peer(&mut self, peer_id: crate::peer_manager::PeerId) {
        let remove = if let Some(peer) = self.peers.get_mut(&peer_id) {
            assert_ne!(peer.lifecycle, PeerBudgetLifecycle::Disconnecting);
            peer.lifecycle = PeerBudgetLifecycle::Disconnecting;
            peer.total_bytes() == 0
        } else {
            false
        };
        if remove {
            self.peers.remove(&peer_id);
        }
    }

    fn try_charge(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        lane: OutboundLane,
        bytes: usize,
        per_peer_max: usize,
    ) -> ChargeOutcome {
        assert!(bytes > 0);
        assert!(per_peer_max <= lane.global_max());
        assert!(!self.is_peer_closing(peer_id));
        let peer_used = self
            .peers
            .get(&peer_id)
            .map_or(0, |peer| peer.lane_bytes(lane));
        let global_used = self.global.lane(lane);
        assert!(global_used >= peer_used);
        let next_peer = peer_used + bytes;
        if next_peer > per_peer_max {
            return ChargeOutcome::PeerLimit;
        }
        let next_global = global_used + bytes;
        if next_global > lane.global_max() {
            return ChargeOutcome::GlobalLimit;
        }
        let started_bulk = lane == OutboundLane::Bulk && peer_used == 0;
        let now = started_bulk.then(budget_now);
        let seq = started_bulk.then(|| self.next_seq());
        let peer = self.peers.entry(peer_id).or_default();
        match lane {
            OutboundLane::Reply => {
                peer.reply_bytes = next_peer;
            }
            OutboundLane::Bulk => {
                let next_bytes = std::num::NonZeroUsize::new(next_peer)
                    .expect("charged bulk bytes are non-zero");
                match &mut peer.bulk {
                    Some(usage) => {
                        assert!(!started_bulk);
                        usage.bytes = next_bytes;
                    }
                    None => {
                        peer.bulk = Some(BulkUsage {
                            bytes: next_bytes,
                            held_since: now.expect("bulk start records hold timestamp"),
                            seq: seq.expect("bulk start allocates sequence"),
                        });
                    }
                }
            }
        }
        *self.global.lane_mut(lane) = next_global;
        assert!(self.global.lane(lane) <= lane.global_max());
        ChargeOutcome::Charged
    }

    fn select_inbound_evictions(
        &mut self,
        requester: crate::peer_manager::PeerId,
        needed: usize,
    ) -> Vec<crate::peer_manager::PeerId> {
        assert!(needed > 0);
        assert!(!self.is_peer_closing(requester));
        let mut pending_bytes: usize = self
            .peers
            .values()
            .filter(|peer| peer.is_closing())
            .map(|peer| peer.bulk_bytes())
            .sum();
        if pending_bytes >= needed {
            return Vec::new();
        }
        let mut candidates: Vec<(
            std::time::Instant,
            std::cmp::Reverse<usize>,
            std::num::NonZeroU64,
            crate::peer_manager::PeerId,
        )> = self
            .peers
            .iter()
            .filter_map(|(&peer_id, peer)| {
                if peer_id == requester || peer.lifecycle != PeerBudgetLifecycle::EvictableInbound {
                    return None;
                }
                let bulk = peer.bulk?;
                Some((
                    bulk.held_since,
                    std::cmp::Reverse(bulk.bytes.get()),
                    bulk.seq,
                    peer_id,
                ))
            })
            .collect();
        candidates.sort_unstable();
        let candidates_len = candidates.len();
        let mut selected = Vec::new();
        for (_, std::cmp::Reverse(bulk_bytes), _, victim_id) in candidates {
            assert_ne!(victim_id, requester);
            let peer = self
                .peers
                .get_mut(&victim_id)
                .expect("selected eviction candidate exists");
            assert_eq!(peer.lifecycle, PeerBudgetLifecycle::EvictableInbound);
            peer.lifecycle = PeerBudgetLifecycle::EvictionRequested;
            selected.push(victim_id);
            pending_bytes += bulk_bytes;
            if pending_bytes >= needed {
                break;
            }
        }
        assert!(selected.len() <= candidates_len);
        selected
    }

    fn cancel_eviction_requested(&mut self, peer_id: crate::peer_manager::PeerId) {
        if let Some(peer) = self.peers.get_mut(&peer_id)
            && peer.lifecycle == PeerBudgetLifecycle::EvictionRequested
        {
            peer.lifecycle = PeerBudgetLifecycle::EvictableInbound;
        }
    }

    fn release(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        lane: OutboundLane,
        bytes: usize,
        progress: bool,
    ) {
        assert!(bytes > 0);
        let global_used = self.global.lane_mut(lane);
        assert!(*global_used >= bytes);
        *global_used -= bytes;
        let next_seq = if lane == OutboundLane::Bulk && progress {
            Some(self.next_seq())
        } else {
            None
        };
        let peer = self
            .peers
            .get_mut(&peer_id)
            .expect("peer queued outbound bytes tracked");
        match lane {
            OutboundLane::Reply => {
                assert!(peer.reply_bytes >= bytes);
                peer.reply_bytes -= bytes;
            }
            OutboundLane::Bulk => {
                let usage = peer.bulk.as_mut().expect("peer bulk bytes tracked");
                let current = usage.bytes.get();
                assert!(current >= bytes);
                match std::num::NonZeroUsize::new(current - bytes) {
                    Some(remaining) => {
                        usage.bytes = remaining;
                        if let Some(seq) = next_seq {
                            usage.held_since = budget_now();
                            usage.seq = seq;
                        }
                    }
                    None => {
                        peer.bulk = None;
                    }
                }
            }
        }
        if peer.total_bytes() == 0 && peer.should_remove_when_empty() {
            self.peers.remove(&peer_id);
        }
    }
}

struct OutboundSendBudgetInner {
    state: std::sync::Mutex<OutboundSendBudgetState>,
    notify: tokio::sync::Notify,
    evict_tx: Option<tokio::sync::mpsc::Sender<ConnToOwner>>,
}

#[derive(Clone)]
pub(crate) struct OutboundSendBudget {
    inner: std::sync::Arc<OutboundSendBudgetInner>,
}

impl OutboundSendBudget {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self {
            inner: std::sync::Arc::new(OutboundSendBudgetInner {
                state: std::sync::Mutex::new(OutboundSendBudgetState::default()),
                notify: tokio::sync::Notify::new(),
                evict_tx: None,
            }),
        }
    }

    pub(crate) fn with_eviction_sender(evict_tx: tokio::sync::mpsc::Sender<ConnToOwner>) -> Self {
        Self {
            inner: std::sync::Arc::new(OutboundSendBudgetInner {
                state: std::sync::Mutex::new(OutboundSendBudgetState::default()),
                notify: tokio::sync::Notify::new(),
                evict_tx: Some(evict_tx),
            }),
        }
    }

    pub(crate) fn register_peer(
        &self,
        peer_id: crate::peer_manager::PeerId,
        policy: OutboundPeerPolicy,
    ) {
        self.lock_state().register_peer(peer_id, policy);
    }

    pub(crate) fn unregister_peer(&self, peer_id: crate::peer_manager::PeerId) {
        self.lock_state().unregister_peer(peer_id);
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, OutboundSendBudgetState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn try_acquire_class(
        &self,
        peer_id: crate::peer_manager::PeerId,
        bytes: usize,
        class: OutboundClass,
    ) -> Option<OutboundQueuedPermit> {
        assert!(bytes > 0);
        let bulk_per_peer_max = match class {
            OutboundClass::Message => OUTBOUND_BULK_BYTES_PER_PEER_MAX,
            OutboundClass::UProof => UPROOF_QUEUED_BYTES_PER_PEER_MAX,
        };
        assert!(bytes <= bulk_per_peer_max);
        let mut state = self.lock_state();
        if state.is_peer_closing(peer_id) {
            return None;
        }
        let takes_reply_lane = match class {
            OutboundClass::Message => {
                state.try_charge(
                    peer_id,
                    OutboundLane::Reply,
                    bytes,
                    OUTBOUND_REPLY_BYTES_PER_PEER_MAX,
                ) == ChargeOutcome::Charged
            }
            OutboundClass::UProof => false,
        };
        let lane = if takes_reply_lane {
            OutboundLane::Reply
        } else {
            match state.try_charge(peer_id, OutboundLane::Bulk, bytes, bulk_per_peer_max) {
                ChargeOutcome::Charged => OutboundLane::Bulk,
                ChargeOutcome::PeerLimit => return None,
                ChargeOutcome::GlobalLimit => {
                    let victims = if self.inner.evict_tx.is_some() {
                        let needed = (state.global.bulk + bytes) - OUTBOUND_BULK_BYTES_GLOBAL_MAX;
                        state.select_inbound_evictions(peer_id, needed)
                    } else {
                        Vec::new()
                    };
                    drop(state);
                    if let Some(evict_tx) = &self.inner.evict_tx {
                        for victim_id in victims {
                            if evict_tx
                                .try_send(ConnToOwner::DisconnectPolicy {
                                    peer_id: victim_id,
                                    reason: crate::peer_manager::DisconnectReason::InboundEvicted,
                                })
                                .is_err()
                            {
                                self.lock_state().cancel_eviction_requested(victim_id);
                            }
                        }
                    }
                    return None;
                }
            }
        };
        drop(state);
        Some(OutboundQueuedPermit {
            budget: self.clone(),
            peer_id,
            lane,
            bytes: Some(
                std::num::NonZeroUsize::new(bytes).expect("acquired outbound bytes are non-zero"),
            ),
        })
    }

    pub(crate) fn try_acquire(
        &self,
        peer_id: crate::peer_manager::PeerId,
        bytes: usize,
    ) -> Option<OutboundQueuedPermit> {
        self.try_acquire_class(peer_id, bytes, OutboundClass::Message)
    }

    pub(crate) fn try_acquire_uproof(
        &self,
        peer_id: crate::peer_manager::PeerId,
        bytes: usize,
    ) -> Option<OutboundQueuedPermit> {
        self.try_acquire_class(peer_id, bytes, OutboundClass::UProof)
    }

    async fn acquire_class_unless_closed(
        &self,
        peer_id: crate::peer_manager::PeerId,
        bytes: usize,
        class: OutboundClass,
        peer_tx: &tokio::sync::mpsc::Sender<OwnerToConn>,
    ) -> Option<OutboundQueuedPermit> {
        loop {
            if peer_tx.is_closed() {
                return None;
            }
            let mut notified = std::pin::pin!(self.inner.notify.notified());
            notified.as_mut().enable();
            if let Some(permit) = self.try_acquire_class(peer_id, bytes, class) {
                return Some(permit);
            }
            let mut closed = std::pin::pin!(peer_tx.closed());
            let still_open = std::future::poll_fn(|cx| {
                if closed.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(false);
                }
                if notified.as_mut().poll(cx).is_ready() {
                    return std::task::Poll::Ready(true);
                }
                std::task::Poll::Pending
            })
            .await;
            if !still_open {
                return None;
            }
        }
    }

    pub(crate) async fn acquire_unless_closed(
        &self,
        peer_id: crate::peer_manager::PeerId,
        bytes: usize,
        peer_tx: &tokio::sync::mpsc::Sender<OwnerToConn>,
    ) -> Option<OutboundQueuedPermit> {
        self.acquire_class_unless_closed(peer_id, bytes, OutboundClass::Message, peer_tx)
            .await
    }

    pub(crate) async fn acquire_uproof_unless_closed(
        &self,
        peer_id: crate::peer_manager::PeerId,
        bytes: usize,
        peer_tx: &tokio::sync::mpsc::Sender<OwnerToConn>,
    ) -> Option<OutboundQueuedPermit> {
        self.acquire_class_unless_closed(peer_id, bytes, OutboundClass::UProof, peer_tx)
            .await
    }

    #[cfg(test)]
    pub(crate) fn peer_queued_bytes(&self, peer_id: crate::peer_manager::PeerId) -> usize {
        self.lock_state()
            .peers
            .get(&peer_id)
            .map_or(0, |peer| peer.total_bytes())
    }

    #[cfg(test)]
    pub(crate) fn global_queued_bytes(&self) -> usize {
        self.lock_state().global.total()
    }

    #[cfg(test)]
    pub(crate) fn fill_bulk(&self, first_peer_id: u64) -> Vec<OutboundQueuedPermit> {
        let mut permits = Vec::new();
        for peer_id in first_peer_id.. {
            let free = OUTBOUND_BULK_BYTES_GLOBAL_MAX - self.lock_state().global.bulk;
            if free == 0 {
                break;
            }
            permits.push(
                self.try_acquire_uproof(
                    crate::peer_manager::PeerId::new(peer_id),
                    free.min(UPROOF_QUEUED_BYTES_PER_PEER_MAX),
                )
                .expect("free bulk bytes are acquired"),
            );
        }
        permits
    }
}

pub(crate) struct OutboundQueuedPermit {
    budget: OutboundSendBudget,
    peer_id: crate::peer_manager::PeerId,
    lane: OutboundLane,
    bytes: Option<std::num::NonZeroUsize>,
}

impl std::fmt::Debug for OutboundQueuedPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundQueuedPermit")
            .field("peer_id", &self.peer_id)
            .field("lane", &self.lane)
            .field("bytes", &self.bytes.map_or(0, std::num::NonZeroUsize::get))
            .finish()
    }
}

impl OutboundQueuedPermit {
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
            .expect("active outbound permit holds bytes")
            .get()
    }

    pub(crate) fn is_bulk(&self) -> bool {
        self.lane == OutboundLane::Bulk
    }

    pub(crate) fn shrink(&mut self, new_bytes: usize) {
        let current = self.bytes();
        let next = std::num::NonZeroUsize::new(new_bytes).expect("shrunk permit is non-zero");
        assert!(new_bytes <= current);
        let release = current - new_bytes;
        if release == 0 {
            return;
        }
        self.budget
            .lock_state()
            .release(self.peer_id, self.lane, release, false);
        self.bytes = Some(next);
        self.budget.inner.notify.notify_waiters();
    }

    fn finish_send(mut self) {
        let bytes = self
            .bytes
            .take()
            .expect("active outbound permit finishes once")
            .get();
        self.budget
            .lock_state()
            .release(self.peer_id, self.lane, bytes, true);
        self.budget.inner.notify.notify_waiters();
    }
}

impl Drop for OutboundQueuedPermit {
    fn drop(&mut self) {
        let Some(bytes) = self.bytes.take() else {
            return;
        };
        self.budget
            .lock_state()
            .release(self.peer_id, self.lane, bytes.get(), false);
        self.budget.inner.notify.notify_waiters();
    }
}

pub(crate) struct QueuedUProof {
    wire: crate::transport::WireVersion,
    payload: Vec<u8>,
    permit: OutboundQueuedPermit,
}

impl std::fmt::Debug for QueuedUProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueuedUProof")
            .field("wire", &self.wire)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl QueuedUProof {
    pub(crate) fn new(
        wire: crate::transport::WireVersion,
        payload: Vec<u8>,
        permit: OutboundQueuedPermit,
    ) -> Self {
        assert!(payload.len() >= crate::utreexo_bridge::PROOF_RAW_SIZE_MIN as usize);
        assert!(payload.len() <= wire.max_payload_len(crate::protocol::UPROOF));
        assert_eq!(payload.len(), permit.bytes());
        Self {
            wire,
            payload,
            permit,
        }
    }

    #[cfg(test)]
    pub(crate) fn wire(&self) -> crate::transport::WireVersion {
        self.wire
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }
}

pub(crate) struct QueuedBspent {
    payload: Vec<u8>,
    permit: OutboundQueuedPermit,
}

impl std::fmt::Debug for QueuedBspent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueuedBspent")
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

impl QueuedBspent {
    pub(crate) fn new(payload: Vec<u8>, permit: OutboundQueuedPermit) -> Self {
        assert!(payload.len() >= crate::protocol::BSPENT_PAYLOAD_MIN_BYTES);
        assert!(payload.len() <= crate::transport::PAYLOAD_LENGTH_MAX as usize);
        assert_eq!(payload.len(), permit.bytes());
        Self { payload, permit }
    }

    #[cfg(test)]
    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }
}

pub(crate) const OWNER_INBOX_CAPACITY: usize = 1024;

pub(crate) const PEER_INBOX_MESSAGES_MAX: usize = 2;

pub(crate) const PEER_OUTBOX_CAPACITY: usize = 64;

const _: () = assert!(OWNER_INBOX_CAPACITY >= crate::peer_manager::PEERS_COUNT_MAX * 4);
const _: () = assert!(PEER_INBOX_MESSAGES_MAX >= 1);
const _: () =
    assert!(crate::peer_manager::PEERS_COUNT_MAX * PEER_INBOX_MESSAGES_MAX < OWNER_INBOX_CAPACITY);
const _: () = assert!(
    crate::p2p_bounds::RECEIVE_BUDGET_PEERS_MAX * PEER_INBOX_MESSAGES_MAX < OWNER_INBOX_CAPACITY
);
const _: () = assert!(PEER_OUTBOX_CAPACITY >= 16);

const INITIAL_FRAME_BYTES_MAX: usize =
    crate::transport::MESSAGE_HEADER_SIZE + crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES;
const INITIAL_POOL_BYTES_MAX: usize =
    crate::p2p_bounds::RECEIVE_BUDGET_PEERS_MAX * INITIAL_FRAME_BYTES_MAX;
const _: () = assert!(crate::bip324::LENGTH_LEN <= crate::transport::MESSAGE_HEADER_SIZE);
const _: () =
    assert!(crate::transport::WIRE_MESSAGE_LEN_MAX <= crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX);

const COMPLETION_RESERVE_BYTES: usize =
    INITIAL_POOL_BYTES_MAX + crate::transport::WIRE_MESSAGE_LEN_MAX;
const _: () =
    assert!(COMPLETION_RESERVE_BYTES < crate::p2p_bounds::INBOUND_RECEIVE_MEMORY_BYTES_MAX);
const _: () =
    assert!(COMPLETION_RESERVE_BYTES < crate::p2p_bounds::OUTBOUND_RECEIVE_MEMORY_BYTES_MAX);

struct ReceivePoolBudget {
    notify: tokio::sync::Notify,
    completion: std::sync::Arc<tokio::sync::Semaphore>,
}

impl ReceivePoolBudget {
    fn new() -> Self {
        Self {
            notify: tokio::sync::Notify::new(),
            completion: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}

struct PeerReceiveSlot {
    in_flight_messages: usize,
    connection_alive: bool,
}

struct ReceiveBudgetState {
    tracker: crate::p2p_bounds::ResourceTracker,
    peers: std::collections::BTreeMap<crate::peer_manager::PeerId, PeerReceiveSlot>,
}

impl ReceiveBudgetState {
    fn try_charge(
        &mut self,
        peer_id: crate::peer_manager::PeerId,
        bytes: usize,
    ) -> Option<crate::p2p_bounds::ReceivePool> {
        let (pool, usage) = self
            .tracker
            .peer_resources(peer_id)
            .expect("registered peer");
        assert!(bytes <= crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX);
        if bytes > crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX - usage.receive_buffer_bytes() {
            return None;
        }
        if bytes > pool.memory_bytes_max() - self.tracker.pool_memory_bytes(pool) {
            return None;
        }
        assert_eq!(self.tracker.charge_receive_buffer(peer_id, bytes), Ok(()));
        Some(pool)
    }
}

#[derive(Clone)]
pub(crate) struct ReceiveBudget {
    state: std::sync::Arc<std::sync::Mutex<ReceiveBudgetState>>,
    outbound: std::sync::Arc<ReceivePoolBudget>,
    inbound: std::sync::Arc<ReceivePoolBudget>,
    register_notify: std::sync::Arc<tokio::sync::Notify>,
}

impl ReceiveBudget {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(ReceiveBudgetState {
                tracker: crate::p2p_bounds::ResourceTracker::with_peers_max(
                    crate::p2p_bounds::RECEIVE_BUDGET_PEERS_MAX,
                ),
                peers: std::collections::BTreeMap::new(),
            })),
            outbound: std::sync::Arc::new(ReceivePoolBudget::new()),
            inbound: std::sync::Arc::new(ReceivePoolBudget::new()),
            register_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ReceiveBudgetState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn pool(&self, pool: crate::p2p_bounds::ReceivePool) -> &ReceivePoolBudget {
        match pool {
            crate::p2p_bounds::ReceivePool::Outbound => &self.outbound,
            crate::p2p_bounds::ReceivePool::Inbound => &self.inbound,
        }
    }

    pub(crate) async fn register_peer(
        &self,
        peer_id: crate::peer_manager::PeerId,
        role: crate::peer_manager::PeerRole,
    ) -> PeerReceiveBudget {
        let pool = crate::p2p_bounds::ReceivePool::of_role(role);
        loop {
            let mut notified = std::pin::pin!(self.register_notify.notified());
            notified.as_mut().enable();
            {
                let mut state = self.lock_state();
                match state.tracker.register(peer_id, pool) {
                    Ok(()) => {
                        let previous = state.peers.insert(
                            peer_id,
                            PeerReceiveSlot {
                                in_flight_messages: 0,
                                connection_alive: true,
                            },
                        );
                        assert!(previous.is_none());
                        return PeerReceiveBudget {
                            budget: self.clone(),
                            peer_id,
                            pool,
                        };
                    }
                    Err(crate::p2p_bounds::RegisterError::TooManyPeers) => {}
                    Err(crate::p2p_bounds::RegisterError::AlreadyTracked(id)) => {
                        unreachable!("peer {} registered twice", id.get());
                    }
                }
            }
            notified.await;
        }
    }

    fn try_acquire(
        &self,
        peer_id: crate::peer_manager::PeerId,
        bytes: usize,
    ) -> Option<ReceivePermit> {
        assert!(bytes <= crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX);
        let mut state = self.lock_state();
        let slot = state.peers.get(&peer_id)?;
        assert!(slot.connection_alive);
        if slot.in_flight_messages >= PEER_INBOX_MESSAGES_MAX {
            return None;
        }
        let pool = state.try_charge(peer_id, bytes)?;
        let Some(slot) = state.peers.get_mut(&peer_id) else {
            unreachable!("peer slot exists");
        };
        slot.in_flight_messages += 1;
        assert!(slot.in_flight_messages <= PEER_INBOX_MESSAGES_MAX);
        Some(ReceivePermit {
            budget: self.clone(),
            peer_id,
            pool,
            bytes,
        })
    }

    #[cfg(test)]
    pub(crate) fn peer_receive_bytes(&self, peer_id: crate::peer_manager::PeerId) -> usize {
        self.lock_state()
            .tracker
            .peer_usage(peer_id)
            .map_or(0, crate::p2p_bounds::PeerUsage::receive_buffer_bytes)
    }

    #[cfg(test)]
    pub(crate) fn pool_receive_bytes(&self, pool: crate::p2p_bounds::ReceivePool) -> usize {
        self.lock_state().tracker.pool_memory_bytes(pool)
    }

    #[cfg(test)]
    pub(crate) fn global_receive_bytes(&self) -> usize {
        self.lock_state().tracker.global_memory_bytes()
    }

    #[cfg(test)]
    pub(crate) fn tracked_peers(&self) -> usize {
        self.lock_state().tracker.peer_count()
    }
}

pub(crate) struct PeerReceiveBudget {
    budget: ReceiveBudget,
    peer_id: crate::peer_manager::PeerId,
    pool: crate::p2p_bounds::ReceivePool,
}

impl PeerReceiveBudget {
    pub(crate) async fn acquire(&self, bytes: usize) -> ReceivePermit {
        assert!(bytes <= crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX);
        loop {
            let mut notified = std::pin::pin!(self.budget.pool(self.pool).notify.notified());
            notified.as_mut().enable();
            if let Some(permit) = self.budget.try_acquire(self.peer_id, bytes) {
                return permit;
            }
            notified.await;
        }
    }
}

impl Drop for PeerReceiveBudget {
    fn drop(&mut self) {
        let mut state = self.budget.lock_state();
        let remove_peer = if let Some(slot) = state.peers.get_mut(&self.peer_id) {
            slot.connection_alive = false;
            slot.in_flight_messages == 0
        } else {
            false
        };
        if remove_peer {
            let removed = state.tracker.remove(self.peer_id);
            assert_eq!(removed, Some(crate::p2p_bounds::PeerUsage::default()));
            let slot = state.peers.remove(&self.peer_id);
            assert!(slot.is_some());
        }
        drop(state);
        self.budget.pool(self.pool).notify.notify_waiters();
        if remove_peer {
            self.budget.register_notify.notify_waiters();
        }
    }
}

pub(crate) struct ReceivePermit {
    budget: ReceiveBudget,
    peer_id: crate::peer_manager::PeerId,
    pool: crate::p2p_bounds::ReceivePool,
    bytes: usize,
}

impl ReceivePermit {
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
}

impl std::fmt::Debug for ReceivePermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceivePermit")
            .field("peer_id", &self.peer_id)
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Drop for ReceivePermit {
    fn drop(&mut self) {
        let mut state = self.budget.lock_state();
        let released = state
            .tracker
            .release_receive_buffer(self.peer_id, self.bytes);
        assert_eq!(released, Ok(()));
        let remove_peer = if let Some(slot) = state.peers.get_mut(&self.peer_id) {
            assert!(slot.in_flight_messages > 0);
            slot.in_flight_messages -= 1;
            !slot.connection_alive && slot.in_flight_messages == 0
        } else {
            false
        };
        if remove_peer {
            let removed = state.tracker.remove(self.peer_id);
            assert_eq!(removed, Some(crate::p2p_bounds::PeerUsage::default()));
            let slot = state.peers.remove(&self.peer_id);
            assert!(slot.is_some());
        }
        drop(state);
        self.budget.pool(self.pool).notify.notify_waiters();
        if remove_peer {
            self.budget.register_notify.notify_waiters();
        }
    }
}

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
    Send(
        crate::net_processing::PeerOutbound,
        Option<OutboundQueuedPermit>,
    ),
    Disconnect,
}

#[derive(Debug)]
pub(crate) enum ConnToOwner {
    V2Fallback {
        address: RemoteAddr,
    },
    DialAttempt {
        destination: Destination,
        role: crate::peer_manager::PeerRole,
        address: NetSocketAddr,
        attempt: usize,
        addresses: usize,
        error: ConnectError,
    },
    Connected {
        peer_id: crate::peer_manager::PeerId,
        destination: Destination,
        address: RemoteAddr,
        role: crate::peer_manager::PeerRole,
        version: crate::protocol::Version,
        addr_format: crate::addr_relay::AddrFormat,
        tx_relay: crate::tx_relay::PeerProtocol,
        session_id: Option<[u8; crate::bip324::SESSION_ID_LEN]>,
        handshake_sent: Vec<(crate::protocol::MessageType, usize)>,
        handshake_received: Vec<(crate::protocol::MessageType, usize)>,
        traffic: ConnTraffic,
    },
    InboundFailed {
        peer_id: crate::peer_manager::PeerId,
        handshake_sent: Vec<(crate::protocol::MessageType, usize)>,
        handshake_received: Vec<(crate::protocol::MessageType, usize)>,
        error: HandshakeError,
    },
    DialFailed {
        peer_id: crate::peer_manager::PeerId,
        destination: Destination,
        role: crate::peer_manager::PeerRole,
        handshake_sent: Vec<(crate::protocol::MessageType, usize)>,
        handshake_received: Vec<(crate::protocol::MessageType, usize)>,
        error: HandshakeError,
    },
    PongSent {
        peer_id: crate::peer_manager::PeerId,
        ping_bytes: usize,
        pong_bytes: usize,
        traffic: ConnTraffic,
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
        permit: ReceivePermit,
    },
    Disconnected {
        peer_id: crate::peer_manager::PeerId,
        error: RunError,
    },
    DisconnectPolicy {
        peer_id: crate::peer_manager::PeerId,
        reason: crate::peer_manager::DisconnectReason,
    },
    HeaderTipServed {
        peer_id: crate::peer_manager::PeerId,
        last_hash: bitcoin_hashes::sha256d::Hash,
    },
    SeedLookup {
        seed: SeedNode,
        result: Result<Vec<PeerAddress>, LookupError>,
    },
}

#[expect(
    clippy::too_many_arguments,
    reason = "connection task needs peer metadata, network, transport, proxy config, local version fields, bans, owner channels, and receive byte budget"
)]
pub(crate) fn spawn_connection(
    peer_id: crate::peer_manager::PeerId,
    destination: Destination,
    role: crate::peer_manager::PeerRole,
    local_relay: crate::tx_relay::Relay,
    network: crate::chainparams::Network,
    transport: Transport,
    proxy: ProxyConfig,
    local_services: crate::protocol::ServiceFlags,
    start_height: i32,
    banned: Vec<crate::ban::Subnet>,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
    receive_budget: ReceiveBudget,
) -> (
    tokio::sync::mpsc::Sender<OwnerToConn>,
    tokio::task::JoinHandle<()>,
) {
    let (from_owner_tx, from_owner_rx) = tokio::sync::mpsc::channel(PEER_OUTBOX_CAPACITY);
    let handle = tokio::spawn(run_connection(
        peer_id,
        destination,
        role,
        local_relay,
        network,
        transport,
        proxy,
        local_services,
        start_height,
        banned,
        to_owner,
        from_owner_rx,
        receive_budget,
    ));
    (from_owner_tx, handle)
}

#[expect(
    clippy::too_many_arguments,
    reason = "inbound connection task needs peer id, socket, address, relay policy, network, transport, local version fields, owner channels, and receive byte budget"
)]
pub(crate) fn spawn_inbound_connection(
    peer_id: crate::peer_manager::PeerId,
    stream: tokio::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    local_relay: crate::tx_relay::Relay,
    network: crate::chainparams::Network,
    transport: Transport,
    local_services: crate::protocol::ServiceFlags,
    start_height: i32,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
    receive_budget: ReceiveBudget,
) -> (
    tokio::sync::mpsc::Sender<OwnerToConn>,
    tokio::task::JoinHandle<()>,
) {
    let (from_owner_tx, from_owner_rx) = tokio::sync::mpsc::channel(PEER_OUTBOX_CAPACITY);
    let handle = tokio::spawn(run_inbound_connection(
        peer_id,
        stream,
        peer_addr,
        local_relay,
        network,
        transport,
        local_services,
        start_height,
        to_owner,
        from_owner_rx,
        receive_budget,
    ));
    (from_owner_tx, handle)
}

pub(crate) fn spawn_seed_lookup(
    seed: SeedNode,
    allowed: AllowedNetworks,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let result = match &seed.0 {
            SeedHost::Address(address) => Ok(vec![*address]),
            SeedHost::Dns { seed, port } => lookup_seed_addresses(seed, *port, allowed, None)
                .await
                .map(Addresses::into_vec),
        };
        let _ = to_owner
            .send(ConnToOwner::SeedLookup { seed, result })
            .await;
    })
}

const OFFLOAD_PAYLOAD_BYTES_MIN: usize = 4_096;

const _: () = assert!(OFFLOAD_PAYLOAD_BYTES_MIN > 0);
const _: () = assert!(OFFLOAD_PAYLOAD_BYTES_MIN <= crate::transport::V2_CONTENTS_LEN_MAX);

enum PayloadJob {
    V1 {
        header: crate::transport::MessageHeader,
        payload: Vec<u8>,
    },
    V2(crate::transport::V2DecryptJob),
}

enum PayloadDone {
    V1(Result<crate::transport::Message, crate::transport::Error>),
    V2(crate::transport::V2DecryptDone),
}

impl PayloadJob {
    fn payload_bytes(&self) -> usize {
        match self {
            PayloadJob::V1 { payload, .. } => payload.len(),
            PayloadJob::V2(job) => job.contents_len(),
        }
    }

    fn run(self) -> PayloadDone {
        match self {
            PayloadJob::V1 { header, payload } => {
                PayloadDone::V1(crate::transport::check_payload(header, payload))
            }
            PayloadJob::V2(job) => PayloadDone::V2(job.run()),
        }
    }
}

#[derive(Clone, Copy)]
enum FrameWait {
    Budget,
    Peer(tokio::time::Instant),
}

impl FrameWait {
    fn peer() -> Self {
        Self::Peer(tokio::time::Instant::now() + PARTIAL_FRAME_PROGRESS_TIMEOUT)
    }

    fn deadline(self) -> Option<tokio::time::Instant> {
        match self {
            Self::Budget => None,
            Self::Peer(deadline) => Some(deadline),
        }
    }
}

struct PayloadRead {
    completion: Option<tokio::sync::OwnedSemaphorePermit>,
    permit: ReceivePermit,
    wire_length: usize,
    wait: FrameWait,
}

impl PayloadRead {
    async fn begin(budget: &PeerReceiveBudget, wire_length: usize, prefix: usize) -> Self {
        assert!(prefix <= wire_length);
        assert!(wire_length <= crate::transport::WIRE_MESSAGE_LEN_MAX);
        let initial = wire_length.min(prefix + crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES);
        assert!(initial <= INITIAL_FRAME_BYTES_MAX);
        let permit = budget.acquire(initial).await;
        Self {
            permit,
            wire_length,
            completion: None,
            wait: FrameWait::peer(),
        }
    }

    async fn grow(&mut self, bytes: usize) {
        assert!(bytes > 0);
        assert!(self.permit.bytes + bytes <= self.wire_length);
        let permit = &mut self.permit;
        let pool = permit.budget.pool(permit.pool);
        loop {
            let mut notified = std::pin::pin!(pool.notify.notified());
            notified.as_mut().enable();
            {
                let mut state = permit.budget.lock_state();
                let free =
                    permit.pool.memory_bytes_max() - state.tracker.pool_memory_bytes(permit.pool);
                if free < COMPLETION_RESERVE_BYTES + bytes && self.completion.is_none() {
                    self.completion = match pool.completion.clone().try_acquire_owned() {
                        Ok(guard) => Some(guard),
                        Err(tokio::sync::TryAcquireError::NoPermits) => None,
                        Err(tokio::sync::TryAcquireError::Closed) => {
                            unreachable!("receive pools stay open")
                        }
                    };
                }
                if (self.completion.is_some() || free >= COMPLETION_RESERVE_BYTES + bytes)
                    && let Some(charged_pool) = state.try_charge(permit.peer_id, bytes)
                {
                    assert_eq!(charged_pool, permit.pool);
                    permit.bytes += bytes;
                    return;
                }
            }
            notified.await;
        }
    }

    async fn read_limit(&mut self, buffered: usize) -> usize {
        assert!(buffered < self.wire_length);
        assert!(buffered <= self.permit.bytes());
        if buffered == self.permit.bytes() {
            self.wait = FrameWait::Budget;
            let remaining = self.wire_length - buffered;
            self.grow(remaining.min(crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES))
                .await;
            self.wait = FrameWait::peer();
        }
        assert!(self.permit.bytes() <= self.wire_length);
        self.permit.bytes() - buffered
    }
}

enum ReceiveProgress {
    Boundary,
    Prefix(FrameWait),
    Payload(PayloadRead),
    Offloaded(tokio::task::JoinHandle<(ReceivePermit, PayloadDone)>),
    Failed,
}

impl ReceiveProgress {
    fn deadline(&self) -> Option<tokio::time::Instant> {
        match self {
            Self::Boundary | Self::Offloaded(_) | Self::Failed => None,
            Self::Prefix(wait) => wait.deadline(),
            Self::Payload(read) => read.wait.deadline(),
        }
    }

    fn record_progress(&mut self) {
        let wait = FrameWait::peer();
        match self {
            Self::Boundary | Self::Prefix(_) => *self = Self::Prefix(wait),
            Self::Payload(read) => read.wait = wait,
            Self::Offloaded(_) | Self::Failed => unreachable!("only active reads make progress"),
        }
    }

    async fn begin_payload(
        &mut self,
        budget: &PeerReceiveBudget,
        wire_length: usize,
        prefix: usize,
    ) {
        assert!(matches!(self, Self::Prefix(_)));
        *self = Self::Prefix(FrameWait::Budget);
        *self = Self::Payload(PayloadRead::begin(budget, wire_length, prefix).await);
    }

    async fn read_limit(&mut self, buffered: Option<usize>) -> usize {
        match (self, buffered) {
            (Self::Payload(read), Some(buffered)) => read.read_limit(buffered).await,
            (Self::Boundary | Self::Prefix(_), None) => usize::MAX,
            _ => unreachable!("only payloads hold a receive permit"),
        }
    }

    async fn read(
        &mut self,
        target: crate::transport::ReadTarget<'_>,
        stream: &mut tokio::io::BufReader<tokio::net::TcpStream>,
        limit: usize,
    ) -> Result<(), ReceiveError> {
        let read = target.read_up_to(stream, limit);
        let count = match self.deadline() {
            Some(deadline) => tokio::time::timeout_at(deadline, read)
                .await
                .map_err(|_| ReceiveError::PartialFrameTimeout)?,
            None => read.await,
        }
        .map_err(ReceiveError::Io)?;
        if count == 0 {
            return Err(ReceiveError::Closed);
        }
        assert!(count <= limit);
        self.record_progress();
        Ok(())
    }

    fn take_payload_permit(&mut self) -> ReceivePermit {
        let ReceiveProgress::Payload(read) = std::mem::replace(self, ReceiveProgress::Boundary)
        else {
            unreachable!("a complete payload holds its receive permit");
        };
        assert_eq!(read.permit.bytes(), read.wire_length);
        if let Some(completion) = read.completion {
            drop(completion);
            read.permit
                .budget
                .pool(read.permit.pool)
                .notify
                .notify_waiters();
        }
        read.permit
    }
}

const PEER_READ_BUF_CAPACITY: usize = 8192;

pub(crate) struct PeerSocket {
    stream: tokio::io::BufReader<tokio::net::TcpStream>,
    framing: crate::transport::PeerFraming,
    traffic: PeerTraffic,
    receive_progress: ReceiveProgress,
}

impl PeerSocket {
    pub(crate) fn v1(
        stream: tokio::net::TcpStream,
        network: crate::chainparams::Network,
    ) -> PeerSocket {
        PeerSocket {
            stream: tokio::io::BufReader::with_capacity(PEER_READ_BUF_CAPACITY, stream),
            framing: crate::transport::PeerFraming::v1(network),
            traffic: PeerTraffic::default(),
            receive_progress: ReceiveProgress::Boundary,
        }
    }

    fn v1_with_prefix(
        stream: tokio::net::TcpStream,
        network: crate::chainparams::Network,
        prefix: &[u8],
    ) -> PeerSocket {
        PeerSocket {
            stream: tokio::io::BufReader::with_capacity(PEER_READ_BUF_CAPACITY, stream),
            framing: crate::transport::PeerFraming::v1_with_prefix(network, prefix),
            traffic: PeerTraffic::default(),
            receive_progress: if prefix.is_empty() {
                ReceiveProgress::Boundary
            } else {
                ReceiveProgress::Prefix(FrameWait::peer())
            },
        }
    }

    pub(crate) fn v2(
        stream: tokio::net::TcpStream,
        transport: Box<crate::transport::V2Transport>,
    ) -> PeerSocket {
        PeerSocket {
            stream: tokio::io::BufReader::with_capacity(PEER_READ_BUF_CAPACITY, stream),
            framing: crate::transport::PeerFraming::v2(transport),
            traffic: PeerTraffic::default(),
            receive_progress: ReceiveProgress::Boundary,
        }
    }

    fn session_id(&self) -> Option<[u8; crate::bip324::SESSION_ID_LEN]> {
        self.framing.session_id()
    }

    async fn send_frame(
        &mut self,
        msg_type: crate::protocol::MessageType,
        frame: &[u8],
    ) -> Result<usize, std::io::Error> {
        let wire_length = frame.len();
        self.stream.get_mut().write_all(frame).await?;
        self.traffic.record_send(msg_type, wire_length, clock());
        Ok(wire_length)
    }

    async fn send(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Result<usize, std::io::Error> {
        let frame = self.framing.encode(msg_type, payload);
        self.send_frame(msg_type, &frame).await
    }

    async fn send_owned(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: Vec<u8>,
        permit: Option<OutboundQueuedPermit>,
    ) -> Result<usize, std::io::Error> {
        if let Some(permit) = &permit {
            assert_eq!(permit.bytes(), payload.len());
        }
        if payload.len() < OFFLOAD_PAYLOAD_BYTES_MIN {
            let wire_length = self.send(msg_type, &payload).await?;
            if let Some(permit) = permit {
                permit.finish_send();
            }
            return Ok(wire_length);
        }
        let (frame, permit) = match &mut self.framing {
            crate::transport::PeerFraming::V1 { network, .. } => {
                let network = *network;
                tokio::task::spawn_blocking(move || {
                    (
                        crate::transport::encode(network, msg_type, &payload),
                        permit,
                    )
                })
                .await
                .map_err(std::io::Error::other)?
            }
            crate::transport::PeerFraming::V2(transport) => {
                let job = transport.take_encrypt_job(msg_type, payload);
                let (done, permit) = tokio::task::spawn_blocking(move || (job.run(), permit))
                    .await
                    .map_err(std::io::Error::other)?;
                (transport.finish_encrypt(done), permit)
            }
        };
        let wire_length = self.send_frame(msg_type, &frame).await?;
        if let Some(permit) = permit {
            permit.finish_send();
        }
        Ok(wire_length)
    }

    async fn send_features_and_verack(
        &mut self,
        send_packages: bool,
        sent: &mut Vec<(crate::protocol::MessageType, usize)>,
    ) -> Result<(), std::io::Error> {
        let sent_before = sent.len();
        for msg_type in [crate::protocol::WTXIDRELAY, crate::protocol::SENDADDRV2] {
            let len = self.send(msg_type, &[]).await?;
            sent.push((msg_type, len));
        }
        if send_packages {
            let mut payload = Vec::new();
            crate::protocol::SendPackages::V1.encode(&mut payload);
            let len = self.send(crate::protocol::SENDPACKAGES, &payload).await?;
            sent.push((crate::protocol::SENDPACKAGES, len));
        }
        let len = self.send(crate::protocol::VERACK, &[]).await?;
        sent.push((crate::protocol::VERACK, len));
        let expected_sent = if send_packages { 4 } else { 3 };
        assert_eq!(sent.len() - sent_before, expected_sent);
        Ok(())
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
            crate::net_processing::HandshakeOutbound::FeaturesAndVerack { send_packages } => {
                self.send_features_and_verack(*send_packages, sent).await
            }
            crate::net_processing::HandshakeOutbound::VersionAndFeaturesAndVerack {
                payload,
                send_packages,
            } => {
                let len = self.send(crate::protocol::VERSION, payload).await?;
                sent.push((crate::protocol::VERSION, len));
                self.send_features_and_verack(*send_packages, sent).await
            }
        }
    }

    async fn send_peer_outbound(
        &mut self,
        outbound: crate::net_processing::PeerOutbound,
        permit: Option<OutboundQueuedPermit>,
    ) -> Result<(crate::protocol::MessageType, usize), RunError> {
        assert_eq!(
            permit.as_ref().map(OutboundQueuedPermit::bytes),
            outbound.budgeted_bytes().map(std::num::NonZeroUsize::get)
        );
        let (msg_type, payload, permit) = match outbound {
            crate::net_processing::PeerOutbound::Ping(nonce) => {
                (crate::protocol::PING, nonce_payload(nonce), permit)
            }
            crate::net_processing::PeerOutbound::Pong(nonce) => {
                (crate::protocol::PONG, nonce_payload(nonce), permit)
            }
            crate::net_processing::PeerOutbound::SendHeaders => {
                (crate::protocol::SENDHEADERS, Vec::new(), permit)
            }
            crate::net_processing::PeerOutbound::SendCmpct(send_cmpct) => {
                let mut payload = Vec::new();
                send_cmpct.encode(&mut payload);
                (crate::protocol::SENDCMPCT, payload, permit)
            }
            crate::net_processing::PeerOutbound::GetAddr => {
                (crate::protocol::GETADDR, Vec::new(), permit)
            }
            crate::net_processing::PeerOutbound::Addr(reply) => {
                (reply.msg_type(), reply.encode_payload(), permit)
            }
            crate::net_processing::PeerOutbound::GetHeaders(get_headers) => {
                let mut payload = Vec::new();
                get_headers.encode(&mut payload);
                (crate::protocol::GETHEADERS, payload, permit)
            }
            crate::net_processing::PeerOutbound::Headers(headers) => {
                let mut payload = Vec::new();
                headers.encode(&mut payload);
                (crate::protocol::HEADERS, payload, permit)
            }
            crate::net_processing::PeerOutbound::BlockInv(hash) => {
                let mut payload = Vec::new();
                crate::protocol::encode_block_inv(hash, &mut payload);
                (crate::protocol::INV, payload, permit)
            }
            crate::net_processing::PeerOutbound::Inv(inv) => {
                let mut payload = Vec::new();
                inv.encode(&mut payload);
                (crate::protocol::INV, payload, permit)
            }
            crate::net_processing::PeerOutbound::GetData(get_data) => {
                let mut payload = Vec::new();
                get_data.encode(&mut payload);
                (crate::protocol::GETDATA, payload, permit)
            }
            crate::net_processing::PeerOutbound::Block(raw_block) => {
                (crate::protocol::BLOCK, raw_block, permit)
            }
            crate::net_processing::PeerOutbound::CmpctBlock(cmpct_block) => {
                let mut payload = Vec::new();
                cmpct_block.encode(&mut payload);
                (crate::protocol::CMPCTBLOCK, payload, permit)
            }
            crate::net_processing::PeerOutbound::NotFound(not_found) => {
                let mut payload = Vec::new();
                not_found.encode(&mut payload);
                (crate::protocol::NOTFOUND, payload, permit)
            }
            crate::net_processing::PeerOutbound::UProof(queued) => {
                assert_eq!(self.framing.wire_version(), queued.wire);
                (crate::protocol::UPROOF, queued.payload, Some(queued.permit))
            }
            crate::net_processing::PeerOutbound::GetBlockSpent(request) => {
                let mut payload = Vec::with_capacity(crate::protocol::GETBSPENT_PAYLOAD_BYTES);
                request.encode(&mut payload);
                (crate::protocol::GETBSPENT, payload, permit)
            }
            crate::net_processing::PeerOutbound::BlockSpent(queued) => {
                (crate::protocol::BSPENT, queued.payload, Some(queued.permit))
            }
            crate::net_processing::PeerOutbound::GetBlockTxn(get_block_txn) => {
                let mut payload = Vec::new();
                get_block_txn.encode(&mut payload);
                (crate::protocol::GETBLOCKTXN, payload, permit)
            }
            crate::net_processing::PeerOutbound::BlockTxn(block_txn) => {
                let mut payload = Vec::new();
                block_txn.encode(&mut payload);
                (crate::protocol::BLOCKTXN, payload, permit)
            }
            crate::net_processing::PeerOutbound::CFilter(cfilter) => {
                let mut payload = Vec::new();
                cfilter.encode(&mut payload);
                (crate::protocol::CFILTER, payload, permit)
            }
            crate::net_processing::PeerOutbound::CFHeaders(cfheaders) => {
                let mut payload = Vec::new();
                cfheaders.encode(&mut payload);
                (crate::protocol::CFHEADERS, payload, permit)
            }
            crate::net_processing::PeerOutbound::CFCheckPt(cfcheckpt) => {
                let mut payload = Vec::new();
                cfcheckpt.encode(&mut payload);
                (crate::protocol::CFCHECKPT, payload, permit)
            }
            crate::net_processing::PeerOutbound::Relay(outbound) => {
                let (msg_type, payload) = outbound.payload();
                (msg_type, payload, permit)
            }
        };
        let send_timeout = if permit.as_ref().is_some_and(OutboundQueuedPermit::is_bulk) {
            BULK_SEND_TIMEOUT
        } else {
            SEND_TIMEOUT
        };
        let send_deadline = tokio::time::Instant::now() + send_timeout;
        let read_deadline = self.receive_progress.deadline();
        let (deadline, hit_read_deadline) = match read_deadline {
            Some(read_deadline) if read_deadline < send_deadline => (read_deadline, true),
            _ => (send_deadline, false),
        };
        let send = self.send_owned(msg_type, payload, permit);
        let result = tokio::time::timeout_at(deadline, send).await;
        match result {
            Ok(Ok(wire_length)) => Ok((msg_type, wire_length)),
            Ok(Err(error)) => Err(RunError::Io(error)),
            Err(_elapsed) if hit_read_deadline => Err(RunError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "send blocked a partial frame read",
            ))),
            Err(_elapsed) => Err(RunError::SendTimeout),
        }
    }

    async fn receive(&mut self) -> Result<crate::transport::Message, ReceiveError> {
        let message = self
            .framing
            .read_message(&mut self.stream)
            .await
            .map_err(map_read_error)?;
        self.traffic.record_recv(message.wire_length(), clock());
        Ok(message)
    }

    fn finish_payload(
        &mut self,
        done: PayloadDone,
    ) -> Result<Option<crate::transport::Message>, crate::transport::Error> {
        match done {
            PayloadDone::V1(checked) => checked.map(Some),
            PayloadDone::V2(done) => {
                let crate::transport::PeerFraming::V2(transport) = &mut self.framing else {
                    unreachable!("a v2 decrypt job comes from v2 framing");
                };
                transport.finish_decrypt(done)
            }
        }
    }

    pub(crate) async fn receive_bounded(
        &mut self,
        budget: &PeerReceiveBudget,
    ) -> Result<(crate::transport::Message, ReceivePermit), ReceiveError> {
        if matches!(self.receive_progress, ReceiveProgress::Failed) {
            return Err(ReceiveError::Closed);
        }
        let result = self.receive_frame(budget).await;
        if result.is_err() {
            self.framing.discard_partial_frame();
            self.receive_progress = ReceiveProgress::Failed;
        }
        result
    }

    async fn receive_frame(
        &mut self,
        budget: &PeerReceiveBudget,
    ) -> Result<(crate::transport::Message, ReceivePermit), ReceiveError> {
        let (message, permit) = loop {
            let (permit, done) =
                if let ReceiveProgress::Offloaded(handle) = &mut self.receive_progress {
                    let finished = match handle.await {
                        Ok(finished) => finished,
                        Err(error) => panic!("payload task failed: {error}"),
                    };
                    self.receive_progress = ReceiveProgress::Boundary;
                    finished
                } else {
                    let job = match &mut self.framing {
                        crate::transport::PeerFraming::V1 { network, frame } => {
                            if let Some(header) = frame
                                .decoded_header(*network)
                                .map_err(ReceiveError::Transport)?
                            {
                                let wire_length =
                                    crate::transport::MESSAGE_HEADER_SIZE + header.payload_length();
                                self.receive_progress
                                    .begin_payload(
                                        budget,
                                        wire_length,
                                        crate::transport::MESSAGE_HEADER_SIZE,
                                    )
                                    .await;
                                frame.begin_payload(header);
                            }
                            if let Some((header, payload)) = frame.take_ready_payload() {
                                assert!(frame.at_boundary());
                                PayloadJob::V1 { header, payload }
                            } else {
                                let limit = self
                                    .receive_progress
                                    .read_limit(frame.buffered_wire_bytes())
                                    .await;
                                self.receive_progress
                                    .read(frame.read_target(), &mut self.stream, limit)
                                    .await?;
                                continue;
                            }
                        }
                        crate::transport::PeerFraming::V2(transport) => {
                            if let (ReceiveProgress::Prefix(_), Some(wire_length)) =
                                (&self.receive_progress, transport.pending_wire_length())
                            {
                                self.receive_progress
                                    .begin_payload(budget, wire_length, crate::bip324::LENGTH_LEN)
                                    .await;
                            }
                            let limit = self
                                .receive_progress
                                .read_limit(transport.buffered_wire_bytes())
                                .await;
                            if transport.has_unread() {
                                let fed = transport
                                    .feed_unread_step_up_to(limit)
                                    .map_err(ReceiveError::Transport)?;
                                if let Some(message) = fed {
                                    break (message, self.receive_progress.take_payload_permit());
                                }
                                if transport.pending_wire_length().is_none()
                                    && matches!(self.receive_progress, ReceiveProgress::Payload(_))
                                {
                                    self.receive_progress = ReceiveProgress::Boundary;
                                    tokio::task::yield_now().await;
                                } else {
                                    self.receive_progress.record_progress();
                                }
                                continue;
                            }
                            self.receive_progress
                                .read(transport.read_target(), &mut self.stream, limit)
                                .await?;
                            transport.finish_length().map_err(ReceiveError::Transport)?;
                            let Some(job) = transport.take_ready_decrypt_job() else {
                                continue;
                            };
                            PayloadJob::V2(job)
                        }
                    };
                    let permit = self.receive_progress.take_payload_permit();
                    if job.payload_bytes() >= OFFLOAD_PAYLOAD_BYTES_MIN {
                        self.receive_progress =
                            ReceiveProgress::Offloaded(tokio::task::spawn_blocking(move || {
                                (permit, job.run())
                            }));
                        continue;
                    }
                    (permit, job.run())
                };
            if let Some(message) = self.finish_payload(done).map_err(ReceiveError::Transport)? {
                break (message, permit);
            }
            drop(permit);
            tokio::task::yield_now().await;
        };
        assert_eq!(permit.bytes(), message.wire_length());
        self.traffic.record_recv(message.wire_length(), clock());
        Ok((message, permit))
    }
}

async fn connect_plan_for_task(
    destination: &Destination,
    role: crate::peer_manager::PeerRole,
    plan: &DialPlan,
    proxy: ProxyConfig,
    to_owner: &tokio::sync::mpsc::Sender<ConnToOwner>,
) -> Result<(DialTarget, tokio::net::TcpStream), HandshakeError> {
    match plan {
        DialPlan::Addresses(addresses) => {
            let Addresses { before, last } = addresses;
            assert!(before.len() < ADDRESSES_COUNT_MAX, "{}", before.len());
            let addresses_count = before.len() + 1;
            let mut throttle = DialProgressThrottle::default();
            for (index, &address) in before.iter().enumerate() {
                match connect_with_proxy(address, proxy).await {
                    Ok(stream) => return Ok((DialTarget::Address(address), stream)),
                    Err(error) => {
                        if throttle.should_emit(tokio::time::Instant::now()) {
                            let _ = to_owner.try_send(ConnToOwner::DialAttempt {
                                destination: destination.clone(),
                                role,
                                address: address.0,
                                attempt: index + 1,
                                addresses: addresses_count,
                                error,
                            });
                        }
                    }
                }
            }
            match connect_with_proxy(*last, proxy).await {
                Ok(stream) => Ok((DialTarget::Address(*last), stream)),
                Err(error) => Err(HandshakeError::Connect {
                    address: RemoteAddr::Socket(last.0),
                    addresses_count,
                    error,
                }),
            }
        }
        DialPlan::Socks5Domain {
            proxy: proxy_addr,
            host,
            port,
        } => {
            match connect_socks5(*proxy_addr, Socks5Target::Domain(&host.0, port.get()), true).await
            {
                Ok(stream) => Ok((
                    DialTarget::Socks5Domain {
                        proxy: *proxy_addr,
                        host: host.clone(),
                        port: *port,
                    },
                    stream,
                )),
                Err(error) => Err(HandshakeError::Connect {
                    address: RemoteAddr::domain(host, *port),
                    addresses_count: 1,
                    error,
                }),
            }
        }
    }
}

const HANDSHAKE_CORE_SENT_COUNT_MIN: usize = 4;
const HANDSHAKE_CORE_SENT_COUNT_MAX: usize = 5;

const fn handshake_core_sent_count(relay: crate::tx_relay::Relay, peer_relay: bool) -> usize {
    match (relay, peer_relay) {
        (crate::tx_relay::Relay::Transactions, true) => HANDSHAKE_CORE_SENT_COUNT_MAX,
        (crate::tx_relay::Relay::Transactions, false) | (crate::tx_relay::Relay::BlocksOnly, _) => {
            HANDSHAKE_CORE_SENT_COUNT_MIN
        }
    }
}

#[derive(Default)]
struct HandshakeTraffic {
    sent: Vec<(crate::protocol::MessageType, usize)>,
    received: Vec<(crate::protocol::MessageType, usize)>,
}

struct HandshakeNegotiated {
    version: crate::protocol::Version,
    addr_format: crate::addr_relay::AddrFormat,
    tx_relay: crate::tx_relay::PeerProtocol,
}

struct HandshakeOutcome {
    v2_fallback: bool,
    traffic: HandshakeTraffic,
    result: Result<(PeerSocket, HandshakeNegotiated), HandshakeError>,
}

#[derive(Clone, Copy)]
enum HandshakeMode<'a> {
    Outbound,
    Inbound {
        budget: &'a PeerReceiveBudget,
        step_timeout: std::time::Duration,
    },
}

async fn drive_handshake_machine(
    socket: &mut PeerSocket,
    mut machine: crate::net_processing::HandshakeMachine,
    traffic: &mut HandshakeTraffic,
    mode: HandshakeMode<'_>,
) -> Result<HandshakeNegotiated, HandshakeError> {
    assert!(traffic.sent.len() <= 1);
    assert!(traffic.received.is_empty());
    if let HandshakeMode::Inbound { step_timeout, .. } = mode {
        assert!(!step_timeout.is_zero());
    }
    let relay = machine.relay();
    for _ in 0..crate::net_processing::HandshakeMachine::MESSAGE_COUNT_MAX {
        let (message, _permit) = match mode {
            HandshakeMode::Outbound => (socket.receive().await?, None),
            HandshakeMode::Inbound {
                budget,
                step_timeout,
            } => {
                let (message, permit) =
                    tokio::time::timeout(step_timeout, socket.receive_bounded(budget))
                        .await
                        .map_err(|_| HandshakeError::HandshakeTimeout)??;
                (message, Some(permit))
            }
        };
        traffic
            .received
            .push((message.msg_type(), message.wire_length()));
        match machine
            .receive(&message)
            .map_err(HandshakeError::NetProcessing)?
        {
            crate::net_processing::HandshakeMachineStep::Wait(next) => machine = next,
            crate::net_processing::HandshakeMachineStep::Reply(next, outbound) => {
                match mode {
                    HandshakeMode::Outbound => {
                        socket
                            .send_handshake_outbound(&outbound, &mut traffic.sent)
                            .await
                            .map_err(HandshakeError::Io)?;
                    }
                    HandshakeMode::Inbound { step_timeout, .. } => {
                        tokio::time::timeout(
                            step_timeout,
                            socket.send_handshake_outbound(&outbound, &mut traffic.sent),
                        )
                        .await
                        .map_err(|_| HandshakeError::HandshakeTimeout)?
                        .map_err(HandshakeError::Io)?;
                    }
                }
                machine = next;
            }
            crate::net_processing::HandshakeMachineStep::Done {
                version,
                addr_format,
                tx_relay,
            } => {
                assert_eq!(
                    traffic.sent.len(),
                    handshake_core_sent_count(relay, version.relay())
                );
                if relay == crate::tx_relay::Relay::BlocksOnly || !version.relay() {
                    assert!(!tx_relay.supports_package_relay());
                }
                assert!(traffic.received.len() >= 2);
                assert!(
                    traffic.received.len()
                        <= usize::try_from(
                            crate::net_processing::HandshakeMachine::MESSAGE_COUNT_MAX
                        )
                        .unwrap()
                );
                return Ok(HandshakeNegotiated {
                    version,
                    addr_format,
                    tx_relay,
                });
            }
        }
    }
    unreachable!("handshake machine bounds received messages to MESSAGE_COUNT_MAX");
}

#[expect(
    clippy::too_many_arguments,
    reason = "connection handshake needs dial target, stream, relay mode, transport choice, proxy config, local version fields, and network"
)]
async fn run_connection_handshake(
    target: &DialTarget,
    stream: tokio::net::TcpStream,
    relay: crate::tx_relay::Relay,
    try_v2: bool,
    proxy: ProxyConfig,
    local_services: crate::protocol::ServiceFlags,
    start_height: i32,
    network: crate::chainparams::Network,
) -> HandshakeOutcome {
    let mut v2_fallback = false;
    let mut traffic = HandshakeTraffic::default();
    let result = match tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let address = target.remote_addr();
        let mut socket = if try_v2 {
            match v2_handshake_stream(stream, network).await? {
                V2Attempt::Ready(stream, mut v2) => {
                    v2.enable_utreexo_send();
                    PeerSocket::v2(stream, v2)
                }
                V2Attempt::FallbackV1 => {
                    v2_fallback = true;
                    let v1_stream = connect_target(target, proxy).await.map_err(|error| {
                        HandshakeError::Connect {
                            address: address.clone(),
                            addresses_count: 1,
                            error,
                        }
                    })?;
                    PeerSocket::v1(v1_stream, network)
                }
            }
        } else {
            PeerSocket::v1(stream, network)
        };
        let (machine, outbound) = crate::net_processing::HandshakeMachine::begin_with_local(
            address,
            timestamp(),
            nonce(),
            relay,
            local_services,
            start_height,
        );
        socket
            .send_handshake_outbound(&outbound, &mut traffic.sent)
            .await
            .map_err(HandshakeError::Io)?;
        let negotiated =
            drive_handshake_machine(&mut socket, machine, &mut traffic, HandshakeMode::Outbound)
                .await?;
        let mut payload = Vec::new();
        crate::protocol::SendCmpct::LOW_BANDWIDTH_V2.encode(&mut payload);
        let len = socket
            .send(crate::protocol::SENDCMPCT, &payload)
            .await
            .map_err(HandshakeError::Io)?;
        traffic.sent.push((crate::protocol::SENDCMPCT, len));
        Ok((socket, negotiated))
    })
    .await
    {
        Ok(result) => result,
        Err(_elapsed) => Err(HandshakeError::HandshakeTimeout),
    };
    assert!(!v2_fallback || try_v2);
    assert!(
        traffic.received.len()
            <= usize::try_from(crate::net_processing::HandshakeMachine::MESSAGE_COUNT_MAX).unwrap()
    );
    if let Ok((ref socket, ref negotiated)) = result {
        assert_eq!(socket.session_id().is_some(), try_v2 && !v2_fallback);
        assert_eq!(
            traffic.sent.len(),
            handshake_core_sent_count(relay, negotiated.version.relay()) + 1
        );
        assert!(traffic.received.len() >= 2);
    }
    HandshakeOutcome {
        v2_fallback,
        traffic,
        result,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "inbound handshake needs socket, address, relay mode, transport, local version fields, network, traffic log, and receive byte budget"
)]
async fn exchange_inbound_handshake(
    stream: tokio::net::TcpStream,
    address: RemoteAddr,
    relay: crate::tx_relay::Relay,
    transport: Transport,
    local_services: crate::protocol::ServiceFlags,
    start_height: i32,
    network: crate::chainparams::Network,
    traffic: &mut HandshakeTraffic,
    peer_budget: &PeerReceiveBudget,
) -> Result<(PeerSocket, HandshakeNegotiated), HandshakeError> {
    assert!(traffic.sent.is_empty());
    assert!(traffic.received.is_empty());
    let mut socket = tokio::time::timeout(
        INBOUND_HANDSHAKE_PROGRESS_TIMEOUT,
        accept_transport(stream, network, transport),
    )
    .await
    .map_err(|_| HandshakeError::HandshakeTimeout)??;
    let machine = crate::net_processing::HandshakeMachine::begin_inbound(
        address,
        timestamp(),
        nonce(),
        relay,
        local_services,
        start_height,
    );
    let negotiated = drive_handshake_machine(
        &mut socket,
        machine,
        traffic,
        HandshakeMode::Inbound {
            budget: peer_budget,
            step_timeout: INBOUND_HANDSHAKE_PROGRESS_TIMEOUT,
        },
    )
    .await?;
    Ok((socket, negotiated))
}

enum ConnLoopEvent {
    Command(Option<OwnerToConn>),
    Incoming(Result<(crate::transport::Message, ReceivePermit), ReceiveError>),
}

async fn next_conn_event(
    from_owner: &mut tokio::sync::mpsc::Receiver<OwnerToConn>,
    socket: &mut PeerSocket,
    budget: &PeerReceiveBudget,
) -> ConnLoopEvent {
    let read_due = socket
        .receive_progress
        .deadline()
        .is_some_and(|deadline| tokio::time::Instant::now() >= deadline);
    if !read_due && let Ok(command) = from_owner.try_recv() {
        return ConnLoopEvent::Command(Some(command));
    }
    let mut cmd_fut = std::pin::pin!(from_owner.recv());
    let mut recv_fut = std::pin::pin!(socket.receive_bounded(budget));
    std::future::poll_fn(|context| {
        if read_due && let std::task::Poll::Ready(incoming) = recv_fut.as_mut().poll(context) {
            return std::task::Poll::Ready(ConnLoopEvent::Incoming(incoming));
        }
        if let std::task::Poll::Ready(command) = cmd_fut.as_mut().poll(context) {
            return std::task::Poll::Ready(ConnLoopEvent::Command(command));
        }
        if !read_due && let std::task::Poll::Ready(incoming) = recv_fut.as_mut().poll(context) {
            return std::task::Poll::Ready(ConnLoopEvent::Incoming(incoming));
        }
        std::task::Poll::Pending
    })
    .await
}

enum ConnectedTarget {
    Outbound {
        destination: Destination,
        address: RemoteAddr,
        role: crate::peer_manager::PeerRole,
    },
    Inbound {
        peer_address: PeerAddress,
        address: NetSocketAddr,
    },
}

struct ConnectedPeer {
    peer_id: crate::peer_manager::PeerId,
    target: ConnectedTarget,
    socket: PeerSocket,
    negotiated: HandshakeNegotiated,
    handshake: HandshakeTraffic,
}

enum PeerBudget {
    Registered(PeerReceiveBudget),
    Unregistered(ReceiveBudget),
}

async fn finish_connected_peer(
    peer: ConnectedPeer,
    from_owner: tokio::sync::mpsc::Receiver<OwnerToConn>,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
    budget: PeerBudget,
) {
    assert!(peer.handshake.sent.len() >= HANDSHAKE_CORE_SENT_COUNT_MIN);
    assert!(peer.handshake.sent.len() <= HANDSHAKE_CORE_SENT_COUNT_MAX + 1);
    assert!(peer.handshake.received.len() >= 2);
    assert!(
        peer.handshake.received.len()
            <= usize::try_from(crate::net_processing::HandshakeMachine::MESSAGE_COUNT_MAX).unwrap()
    );
    if let PeerBudget::Registered(peer_budget) = &budget {
        assert_eq!(peer_budget.peer_id, peer.peer_id);
    }
    let (destination, address, role) = match peer.target {
        ConnectedTarget::Outbound {
            destination,
            address,
            role,
        } => {
            assert_ne!(role, crate::peer_manager::PeerRole::Inbound);
            (destination, address, role)
        }
        ConnectedTarget::Inbound {
            peer_address,
            address,
        } => {
            assert_eq!(peer_address.net_socket_addr(), address.canonical());
            (
                Destination::Address(peer_address),
                RemoteAddr::Socket(address),
                crate::peer_manager::PeerRole::Inbound,
            )
        }
    };
    let session_id = peer.socket.session_id();
    let traffic = ConnTraffic::from(peer.socket.traffic);
    assert!(traffic.bytes_sent > 0);
    assert!(traffic.bytes_recv > 0);
    if to_owner
        .send(ConnToOwner::Connected {
            peer_id: peer.peer_id,
            destination,
            address,
            role,
            version: peer.negotiated.version,
            addr_format: peer.negotiated.addr_format,
            tx_relay: peer.negotiated.tx_relay,
            session_id,
            handshake_sent: peer.handshake.sent,
            handshake_received: peer.handshake.received,
            traffic,
        })
        .await
        .is_err()
    {
        return;
    }

    let peer_budget = match budget {
        PeerBudget::Registered(peer_budget) => {
            assert_eq!(
                peer_budget.pool,
                crate::p2p_bounds::ReceivePool::of_role(role)
            );
            peer_budget
        }
        PeerBudget::Unregistered(receive_budget) => {
            receive_budget.register_peer(peer.peer_id, role).await
        }
    };
    run_connected_loop(peer.peer_id, peer.socket, from_owner, to_owner, peer_budget).await;
}

async fn send_dial_failed(
    to_owner: &tokio::sync::mpsc::Sender<ConnToOwner>,
    peer_id: crate::peer_manager::PeerId,
    destination: Destination,
    role: crate::peer_manager::PeerRole,
    handshake: HandshakeTraffic,
    error: HandshakeError,
) {
    assert_ne!(role, crate::peer_manager::PeerRole::Inbound);
    assert!(handshake.sent.len() <= HANDSHAKE_CORE_SENT_COUNT_MAX);
    assert!(
        handshake.received.len()
            <= usize::try_from(crate::net_processing::HandshakeMachine::MESSAGE_COUNT_MAX).unwrap()
    );
    let _ = to_owner
        .send(ConnToOwner::DialFailed {
            peer_id,
            destination,
            role,
            handshake_sent: handshake.sent,
            handshake_received: handshake.received,
            error,
        })
        .await;
}

async fn send_inbound_failed(
    to_owner: &tokio::sync::mpsc::Sender<ConnToOwner>,
    peer_id: crate::peer_manager::PeerId,
    handshake: HandshakeTraffic,
    error: HandshakeError,
) {
    assert!(handshake.sent.len() <= HANDSHAKE_CORE_SENT_COUNT_MAX);
    assert!(
        handshake.received.len()
            <= usize::try_from(crate::net_processing::HandshakeMachine::MESSAGE_COUNT_MAX).unwrap()
    );
    let _ = to_owner
        .send(ConnToOwner::InboundFailed {
            peer_id,
            handshake_sent: handshake.sent,
            handshake_received: handshake.received,
            error,
        })
        .await;
}

#[expect(
    clippy::too_many_arguments,
    reason = "connection task owns peer metadata, transport and proxy config, local version fields, bans, owner channels, and receive byte budget"
)]
async fn run_connection(
    peer_id: crate::peer_manager::PeerId,
    destination: Destination,
    role: crate::peer_manager::PeerRole,
    local_relay: crate::tx_relay::Relay,
    network: crate::chainparams::Network,
    transport: Transport,
    proxy: ProxyConfig,
    local_services: crate::protocol::ServiceFlags,
    start_height: i32,
    banned: Vec<crate::ban::Subnet>,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
    from_owner: tokio::sync::mpsc::Receiver<OwnerToConn>,
    receive_budget: ReceiveBudget,
) {
    let plan = match resolve_dial_plan(&destination, proxy, None)
        .await
        .and_then(|plan| plan.without(&banned))
    {
        Ok(plan) => plan,
        Err(error) => {
            send_dial_failed(
                &to_owner,
                peer_id,
                destination,
                role,
                HandshakeTraffic::default(),
                error,
            )
            .await;
            return;
        }
    };
    let (target, stream) =
        match connect_plan_for_task(&destination, role, &plan, proxy, &to_owner).await {
            Ok(connected) => connected,
            Err(error) => {
                send_dial_failed(
                    &to_owner,
                    peer_id,
                    destination,
                    role,
                    HandshakeTraffic::default(),
                    error,
                )
                .await;
                return;
            }
        };
    let address = target.remote_addr();
    let try_v2 = crate::transport::should_try_v2(transport, None);
    let handshake = run_connection_handshake(
        &target,
        stream,
        role.relay_for(local_relay),
        try_v2,
        proxy,
        local_services,
        start_height,
        network,
    )
    .await;
    if handshake.v2_fallback {
        assert!(try_v2);
        if to_owner
            .send(ConnToOwner::V2Fallback {
                address: address.clone(),
            })
            .await
            .is_err()
        {
            return;
        }
    }
    let (socket, negotiated) = match handshake.result {
        Ok(ready) => ready,
        Err(error) => {
            send_dial_failed(
                &to_owner,
                peer_id,
                destination,
                role,
                handshake.traffic,
                error,
            )
            .await;
            return;
        }
    };
    finish_connected_peer(
        ConnectedPeer {
            peer_id,
            target: ConnectedTarget::Outbound {
                destination,
                address,
                role,
            },
            socket,
            negotiated,
            handshake: handshake.traffic,
        },
        from_owner,
        to_owner,
        PeerBudget::Unregistered(receive_budget),
    )
    .await;
}

#[expect(
    clippy::too_many_arguments,
    reason = "inbound connection task owns peer id, socket, address, network, transport, local version fields, owner channels, and receive byte budget"
)]
async fn run_inbound_connection(
    peer_id: crate::peer_manager::PeerId,
    stream: tokio::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    local_relay: crate::tx_relay::Relay,
    network: crate::chainparams::Network,
    transport: Transport,
    local_services: crate::protocol::ServiceFlags,
    start_height: i32,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
    from_owner: tokio::sync::mpsc::Receiver<OwnerToConn>,
    receive_budget: ReceiveBudget,
) {
    let net_socket = NetSocketAddr::from_socket_addr(peer_addr);
    let mut handshake = HandshakeTraffic::default();
    let exchanged = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let peer_budget = receive_budget
            .register_peer(peer_id, crate::peer_manager::PeerRole::Inbound)
            .await;
        let (socket, negotiated) = exchange_inbound_handshake(
            stream,
            RemoteAddr::Socket(net_socket),
            crate::peer_manager::PeerRole::Inbound.relay_for(local_relay),
            transport,
            local_services,
            start_height,
            network,
            &mut handshake,
            &peer_budget,
        )
        .await?;
        Ok::<_, HandshakeError>((socket, negotiated, peer_budget))
    })
    .await
    .map_err(|_| HandshakeError::HandshakeTimeout)
    .and_then(|result| result);
    let (socket, negotiated, peer_budget) = match exchanged {
        Ok(ready) => ready,
        Err(error) => {
            send_inbound_failed(&to_owner, peer_id, handshake, error).await;
            return;
        }
    };
    let Some(peer_address) = PeerAddress::from_net_socket(net_socket) else {
        send_inbound_failed(&to_owner, peer_id, handshake, HandshakeError::Closed).await;
        return;
    };
    finish_connected_peer(
        ConnectedPeer {
            peer_id,
            target: ConnectedTarget::Inbound {
                peer_address,
                address: net_socket,
            },
            socket,
            negotiated,
            handshake,
        },
        from_owner,
        to_owner,
        PeerBudget::Registered(peer_budget),
    )
    .await;
}

async fn run_connected_loop(
    peer_id: crate::peer_manager::PeerId,
    mut socket: PeerSocket,
    mut from_owner: tokio::sync::mpsc::Receiver<OwnerToConn>,
    to_owner: tokio::sync::mpsc::Sender<ConnToOwner>,
    peer_budget: PeerReceiveBudget,
) {
    assert_eq!(peer_budget.peer_id, peer_id);

    loop {
        match next_conn_event(&mut from_owner, &mut socket, &peer_budget).await {
            ConnLoopEvent::Command(Some(OwnerToConn::Disconnect) | None) => return,
            ConnLoopEvent::Command(Some(OwnerToConn::Send(outbound, permit))) => {
                match socket.send_peer_outbound(outbound, permit).await {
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
            ConnLoopEvent::Incoming(Ok((message, permit))) => {
                let event = if message.msg_type() == crate::protocol::PING
                    && let Ok(nonce) = crate::net_processing::PingState::receive_ping(&message)
                {
                    let pong = crate::net_processing::PeerOutbound::Pong(nonce);
                    match socket.send_peer_outbound(pong, None).await {
                        Ok((msg_type, pong_bytes)) => {
                            assert_eq!(msg_type, crate::protocol::PONG);
                            ConnToOwner::PongSent {
                                peer_id,
                                ping_bytes: message.wire_length(),
                                pong_bytes,
                                traffic: ConnTraffic::from(socket.traffic),
                            }
                        }
                        Err(error) => {
                            let _ = to_owner
                                .send(ConnToOwner::Disconnected { peer_id, error })
                                .await;
                            return;
                        }
                    }
                } else {
                    ConnToOwner::Message {
                        peer_id,
                        message,
                        traffic: ConnTraffic::from(socket.traffic),
                        permit,
                    }
                };
                if to_owner.send(event).await.is_err() {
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

#[cfg(any(test, fuzzing))]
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

        polled_check(stream, *sizes_count, sizes, &whole);
        written_frames_check(stream, *sizes_count, sizes);
    }

    const WRITTEN_FRAMES_COUNT_MAX: usize = 8;

    const MAGIC_SIZE: usize = crate::chainparams::MAGIC_SIZE;

    const LENGTH_START: usize = MAGIC_SIZE + crate::protocol::MESSAGE_TYPE_SIZE;

    const CHECKSUM_START: usize = LENGTH_START + size_of::<u32>();

    fn take_byte(cursor: &mut &[u8]) -> u8 {
        if let Some((&first, rest)) = cursor.split_first() {
            *cursor = rest;
            first
        } else {
            0
        }
    }

    fn written_frames_check(script: &[u8], selector: u8, sizes: &[u8]) {
        let mut cursor = script;
        let fault = take_byte(&mut cursor);
        let fault_index = usize::from(take_byte(&mut cursor));
        let fault_byte = take_byte(&mut cursor);
        let mut framing = crate::transport::PeerFraming::v1(NETWORK);
        assert_eq!(framing.session_id(), None);
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut messages = Vec::new();
        while !cursor.is_empty() && frames.len() < WRITTEN_FRAMES_COUNT_MAX {
            let known = crate::protocol::MESSAGE_TYPES;
            let (msg_type, _) = known[usize::from(take_byte(&mut cursor)) % known.len()];
            let length = usize::from(take_byte(&mut cursor)).min(cursor.len());
            let (payload, rest) = cursor.split_at(length);
            cursor = rest;
            let frame = framing.encode(msg_type, payload);
            assert_eq!(frame, crate::transport::encode(NETWORK, msg_type, payload));
            let written = frame_read(&frame, std::iter::empty());
            assert_eq!(written.end, FrameEnd::BytesEnded);
            let [message] = written.messages.as_slice() else {
                panic!("one frame gives {} messages", written.messages.len());
            };
            assert_eq!(message.msg_type(), msg_type);
            assert_eq!(message.payload(), payload);
            assert_eq!(message.wire_length(), frame.len());
            messages.push(message.clone());
            frames.push(frame);
        }
        if frames.is_empty() {
            return;
        }

        let changed_index = fault_index % frames.len();
        let after_count: usize = frames[changed_index + 1..].iter().map(Vec::len).sum();
        let changed = &mut frames[changed_index];
        let payload_count = changed.len() - crate::transport::MESSAGE_HEADER_SIZE;
        let refused = match fault % 8 {
            0 => {
                changed[usize::from(fault_byte) % MAGIC_SIZE] ^= 1 << (fault_byte >> 5);
                let found = *changed.first_chunk().expect("a frame holds a magic");
                Some((
                    crate::transport::Error::WrongMagic {
                        expected: NETWORK,
                        found,
                    },
                    payload_count,
                ))
            }
            1 => {
                let networks = [
                    crate::chainparams::Network::Mainnet,
                    crate::chainparams::Network::Testnet4,
                    crate::chainparams::Network::Signet,
                ];
                let found = networks[usize::from(fault_byte) % networks.len()].magic();
                changed[..MAGIC_SIZE].copy_from_slice(&found);
                Some((
                    crate::transport::Error::WrongMagic {
                        expected: NETWORK,
                        found,
                    },
                    payload_count,
                ))
            }
            2 => {
                changed[MAGIC_SIZE] = fault_byte | 0x80;
                let found = *changed[MAGIC_SIZE..]
                    .first_chunk()
                    .expect("a frame holds a message type");
                Some((
                    crate::transport::Error::InvalidMessageType(found),
                    payload_count,
                ))
            }
            3 => {
                let length = crate::transport::PAYLOAD_LENGTH_MAX + 1 + u32::from(fault_byte);
                changed[LENGTH_START..CHECKSUM_START].copy_from_slice(&length.to_le_bytes());
                Some((crate::transport::Error::TooLarge(length), payload_count))
            }
            4 => {
                changed[CHECKSUM_START + usize::from(fault_byte % 4)] ^= 1 << (fault_byte >> 5);
                Some((crate::transport::Error::BadChecksum, 0))
            }
            5 if payload_count > 0 => {
                let position = changed.len() - 1 - usize::from(fault_byte) % payload_count;
                changed[position] ^= 1 << (fault_byte >> 5);
                Some((crate::transport::Error::BadChecksum, 0))
            }
            _ => None,
        };
        let mut stream = frames.concat();
        let expected = if let Some((error, unread_in_frame)) = refused {
            assert!(!error.to_string().is_empty());
            messages.truncate(changed_index);
            FrameRead {
                messages,
                end: FrameEnd::Refused {
                    error,
                    unread_count: unread_in_frame + after_count,
                },
            }
        } else {
            if fault % 8 == 6 {
                stream.truncate(stream.len() - usize::from(fault_byte).min(stream.len()));
                let mut end = 0;
                let whole_count = frames
                    .iter()
                    .take_while(|frame| {
                        end += frame.len();
                        end <= stream.len()
                    })
                    .count();
                messages.truncate(whole_count);
            }
            FrameRead {
                messages,
                end: FrameEnd::BytesEnded,
            }
        };
        let read_sizes = sizes
            .iter()
            .map(|size_byte| std::num::NonZeroUsize::MIN.saturating_add(usize::from(*size_byte)));
        assert_eq!(frame_read(&stream, read_sizes), expected);
        polled_check(&stream, selector, sizes, &expected);
    }

    pub(crate) struct Chunks<'a> {
        unread: &'a [u8],
        sizes: std::iter::Copied<std::slice::Iter<'a, u8>>,
        is_ready: bool,
    }

    impl<'a> Chunks<'a> {
        pub(crate) fn new(unread: &'a [u8], sizes: &'a [u8]) -> Chunks<'a> {
            Chunks {
                unread,
                sizes: sizes.iter().copied(),
                is_ready: false,
            }
        }

        pub(crate) fn unread_count(&self) -> usize {
            self.unread.len()
        }
    }

    impl tokio::io::AsyncRead for Chunks<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if !self.is_ready {
                self.is_ready = true;
                return std::task::Poll::Pending;
            }
            self.is_ready = false;
            let size = self
                .sizes
                .next()
                .map_or(usize::MAX, |size| 1 + usize::from(size));
            let count = size.min(self.unread.len()).min(buf.remaining());
            let (read, unread) = self.unread.split_at(count);
            buf.put_slice(read);
            self.unread = unread;
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn polled_check(stream: &[u8], selector: u8, sizes: &[u8], expected: &FrameRead) {
        let max_steps = 1 + usize::from(selector % 4);
        let mut framing = crate::transport::PeerFraming::v1(NETWORK);
        let mut chunks = Chunks::new(stream, sizes);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut messages = Vec::new();
        let error = loop {
            match framing.poll_read_message(&mut chunks, &mut cx, max_steps) {
                std::task::Poll::Pending => {}
                std::task::Poll::Ready(Ok(message)) => messages.push(message),
                std::task::Poll::Ready(Err(error)) => break error,
            }
        };
        assert_eq!(messages, expected.messages);
        let read_count: usize = messages.iter().map(|message| message.wire_length()).sum();
        match (error, &expected.end) {
            (crate::transport::ReadError::Closed, FrameEnd::BytesEnded) => {
                assert_eq!(read_count, stream.len());
            }
            (crate::transport::ReadError::Truncated, FrameEnd::BytesEnded) => {
                assert!(read_count < stream.len());
            }
            (
                crate::transport::ReadError::Transport(polled),
                FrameEnd::Refused {
                    error,
                    unread_count,
                },
            ) => {
                assert_eq!(polled, *error);
                assert_eq!(chunks.unread_count(), *unread_count);
            }
            (polled, end) => panic!("the poll gave {polled:?}, and the read gave {end:?}"),
        }
    }

    fn frame_read(
        stream: &[u8],
        mut read_sizes: impl Iterator<Item = std::num::NonZeroUsize>,
    ) -> FrameRead {
        let mut frame = crate::transport::PartialV1Frame::new();
        let mut messages = Vec::new();
        let mut unread = stream;
        let end = loop {
            match frame.cut(NETWORK) {
                Ok(Some(message)) => {
                    assert!(frame.at_boundary());
                    messages.push(message);
                }
                Ok(None) if unread.is_empty() => break FrameEnd::BytesEnded,
                Ok(None) => {
                    let size = read_sizes.next().unwrap_or(std::num::NonZeroUsize::MAX);
                    let (mut read, _) = unread.split_at(size.get().min(unread.len()));
                    let offered_count = read.len();
                    frame.read_target().fill(&mut read);
                    let count = offered_count - read.len();
                    assert!(count > 0);
                    unread = &unread[count..];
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
    use crate::serialize::Decode;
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
        read_empty(&mut stream, crate::protocol::WTXIDRELAY);
        read_empty(&mut stream, crate::protocol::SENDADDRV2);
        read_sendpackages_v1(&mut stream);
        read_empty(&mut stream, crate::protocol::VERACK);
        stream
            .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
            .unwrap();
        stream
    }

    fn read_empty(stream: &mut std::net::TcpStream, msg_type: crate::protocol::MessageType) {
        let message = read_message(stream);
        assert_eq!(message.msg_type(), msg_type);
        assert!(message.payload().is_empty());
    }

    fn read_sendpackages_v1(stream: &mut std::net::TcpStream) {
        let message = read_message(stream);
        assert_eq!(message.msg_type(), crate::protocol::SENDPACKAGES);
        assert_eq!(
            crate::protocol::SendPackages::from_bytes(message.payload()),
            Ok(crate::protocol::SendPackages::V1)
        );
    }

    fn spawn_test_connection(
        peer: std::net::SocketAddr,
        transport: super::Transport,
    ) -> (
        tokio::sync::mpsc::Sender<super::OwnerToConn>,
        tokio::sync::mpsc::Receiver<super::ConnToOwner>,
        tokio::task::JoinHandle<()>,
    ) {
        let (to_owner, rx) = tokio::sync::mpsc::channel(64);
        let (cmd_tx, handle) = super::spawn_connection(
            crate::peer_manager::PeerId::new(1),
            destination(peer),
            crate::peer_manager::PeerRole::Manual,
            crate::tx_relay::Relay::Transactions,
            crate::chainparams::Network::Regtest,
            transport,
            super::ProxyConfig::default(),
            crate::protocol::ServiceFlags::NONE,
            0,
            Vec::new(),
            to_owner,
            super::ReceiveBudget::new(),
        );
        (cmd_tx, rx, handle)
    }

    #[test]
    fn their_version_gets_our_features_and_verack() {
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
            read_empty(&mut stream, crate::protocol::WTXIDRELAY);
            read_empty(&mut stream, crate::protocol::SENDADDRV2);
            read_sendpackages_v1(&mut stream);
            let verack = read_frame(&mut stream);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
                .unwrap();
            verack
        });

        let connected = block_on(async {
            let (cmd_tx, mut rx, handle) = spawn_test_connection(peer, super::Transport::V1Only);
            let event = rx.recv().await.unwrap();
            let _ = cmd_tx.send(super::OwnerToConn::Disconnect).await;
            handle.await.unwrap();
            event
        });
        let verack = peer_thread.join().unwrap();
        assert_eq!(verack, crate::fixtures::hex(crate::fixtures::VERACK_FRAME));
        assert!(
            matches!(connected, super::ConnToOwner::Connected { .. }),
            "{connected:?}"
        );
    }

    #[test]
    fn our_version_has_the_local_clock_in_seconds() {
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
        block_on(async {
            let (_cmd_tx, mut rx, handle) = spawn_test_connection(peer, super::Transport::V1Only);
            let _event = rx.recv().await;
            handle.await.unwrap();
        });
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

    fn assert_handshake_timeout(try_v2: bool) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        block_on(async {
            let stream = tokio::net::TcpStream::connect(peer).await.unwrap();
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let target = super::DialTarget::Address(super::PeerAddress::new(peer).unwrap());
            let handshake = super::run_connection_handshake(
                &target,
                stream,
                crate::tx_relay::Relay::Transactions,
                try_v2,
                super::ProxyConfig::default(),
                crate::protocol::ServiceFlags::NONE,
                0,
                crate::chainparams::Network::Regtest,
            );
            let outcome = tokio::time::timeout(super::HANDSHAKE_TIMEOUT * 2, handshake)
                .await
                .expect("handshake deadline was not enforced");
            assert!(!outcome.v2_fallback);
            assert!(
                matches!(outcome.result, Err(super::HandshakeError::HandshakeTimeout)),
                "{:?}",
                outcome.result.err()
            );
            assert_eq!(
                start.elapsed().as_secs(),
                super::HANDSHAKE_TIMEOUT.as_secs()
            );
        });
    }

    #[test]
    fn silent_peer_is_handshake_timeout() {
        assert_handshake_timeout(false);
    }

    #[test]
    fn peer_that_stops_reading_is_send_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || listener.accept().unwrap().0);

        let (result, elapsed) = block_on(async {
            let stream = tokio::net::TcpStream::connect(peer).await.unwrap();
            let _peer_stream = peer_thread.join().unwrap();
            let mut socket = super::PeerSocket::v1(stream, crate::chainparams::Network::Regtest);
            socket.stream.get_ref().writable().await.unwrap();
            let filler = [0; 1 << 16];
            let full = loop {
                if let Err(error) = socket.stream.get_ref().try_write(&filler) {
                    break error;
                }
            };
            assert_eq!(full.kind(), std::io::ErrorKind::WouldBlock);
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let send =
                socket.send_peer_outbound(crate::net_processing::PeerOutbound::Ping(1), None);
            let result = tokio::time::timeout(std::time::Duration::from_mins(30), send).await;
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
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_frame(&mut stream);
            let frame = crate::fixtures::hex(crate::fixtures::VERSION_FRAME);
            stream.write_all(&frame[..frame.len() - 1]).unwrap();
        });

        let event = block_on(async {
            let (_cmd_tx, mut rx, handle) = spawn_test_connection(peer, super::Transport::V1Only);
            let event = rx.recv().await.unwrap();
            handle.await.unwrap();
            event
        });
        peer_thread.join().unwrap();
        assert!(
            matches!(
                event,
                super::ConnToOwner::DialFailed {
                    error: super::HandshakeError::Closed,
                    ..
                }
            ),
            "{event:?}"
        );
    }

    #[test]
    fn frame_split_by_a_timeout_is_received_whole() {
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
            let mut socket = super::PeerSocket::v1(stream, crate::chainparams::Network::Regtest);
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
            read_empty(&mut stream, crate::protocol::WTXIDRELAY);
            read_empty(&mut stream, crate::protocol::SENDADDRV2);
            read_sendpackages_v1(&mut stream);
            read_empty(&mut stream, crate::protocol::VERACK);
            let mut frames = crate::fixtures::hex(crate::fixtures::VERACK_FRAME);
            frames.extend(crate::fixtures::hex(crate::fixtures::PING_FRAME));
            stream.write_all(&frames).unwrap();
            let sendcmpct = read_message(&mut stream);
            assert_eq!(sendcmpct.msg_type(), crate::protocol::SENDCMPCT);
            assert_eq!(
                crate::protocol::SendCmpct::from_bytes(sendcmpct.payload()),
                Ok(crate::protocol::SendCmpct::LOW_BANDWIDTH_V2)
            );
            read_frame(&mut stream)
        });

        let ended = block_on(async {
            let (_cmd_tx, mut rx, handle) = spawn_test_connection(peer, super::Transport::V1Only);
            assert!(matches!(
                rx.recv().await.unwrap(),
                super::ConnToOwner::Connected { .. }
            ));
            let super::ConnToOwner::PongSent {
                ping_bytes,
                pong_bytes,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("socket task must answer a ping without a node command");
            };
            assert_eq!(
                ping_bytes,
                crate::fixtures::hex(crate::fixtures::PING_FRAME).len()
            );
            assert_eq!(pong_bytes, ping_bytes);
            let super::ConnToOwner::Disconnected { error: ended, .. } = rx.recv().await.unwrap()
            else {
                panic!("expected disconnect after pong");
            };
            handle.await.unwrap();
            ended
        });
        let pong = peer_thread.join().unwrap();
        let mut expected = crate::fixtures::hex(crate::fixtures::PING_FRAME);
        let msg_type =
            crate::chainparams::MAGIC_SIZE..crate::chainparams::MAGIC_SIZE + "ping".len();
        assert_eq!(&expected[msg_type.clone()], b"ping");
        expected[msg_type].copy_from_slice(b"pong");
        assert_eq!(pong, expected);
        assert!(matches!(ended, super::RunError::Closed), "{ended:?}");
    }

    #[test]
    fn refused_connect_is_connect_error() {
        let peer = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let event = block_on(async {
            let (_cmd_tx, mut rx, handle) = spawn_test_connection(peer, super::Transport::V1Only);
            let event = rx.recv().await.unwrap();
            handle.await.unwrap();
            event
        });
        let super::ConnToOwner::DialFailed { error, .. } = event else {
            panic!("{event:?}");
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
    fn inbound_peer_that_closes_before_handshake_emits_inbound_failed() {
        let event = block_on(async {
            let listener = super::listen_p2p("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (stream, peer_addr) = listener.accept().await.unwrap();
            drop(client);
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let (_cmd_tx, handle) = super::spawn_inbound_connection(
                crate::peer_manager::PeerId::new(9),
                stream,
                peer_addr,
                crate::tx_relay::Relay::Transactions,
                crate::chainparams::Network::Regtest,
                super::Transport::V2FallbackV1,
                crate::protocol::ServiceFlags::NONE,
                0,
                tx,
                super::ReceiveBudget::new(),
            );
            let event = rx.recv().await.unwrap();
            handle.await.unwrap();
            event
        });
        let super::ConnToOwner::InboundFailed {
            peer_id,
            handshake_sent,
            handshake_received,
            error,
        } = event
        else {
            panic!("{event:?}");
        };
        assert_eq!(peer_id, crate::peer_manager::PeerId::new(9));
        assert!(handshake_sent.is_empty());
        assert!(handshake_received.is_empty());
        assert!(matches!(error, super::HandshakeError::Closed), "{error:?}");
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
            let (to_owner, _rx) = tokio::sync::mpsc::channel(8);
            let plan = super::DialPlan::Addresses(dial(&addresses));
            let (target, _stream) = block_on(super::connect_plan_for_task(
                &destination(listening),
                crate::peer_manager::PeerRole::Manual,
                &plan,
                super::ProxyConfig::default(),
                &to_owner,
            ))
            .unwrap();
            assert_eq!(target.remote_addr(), listening, "{addresses:?}");
        }
    }

    #[test]
    fn connect_to_no_address_gives_the_last_one_and_the_count() {
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let last = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addresses = [first.local_addr().unwrap(), last.local_addr().unwrap()];
        drop((first, last));

        let (to_owner, _rx) = tokio::sync::mpsc::channel(8);
        let plan = super::DialPlan::Addresses(dial(&addresses));
        let result = block_on(super::connect_plan_for_task(
            &destination(addresses[0]),
            crate::peer_manager::PeerRole::Manual,
            &plan,
            super::ProxyConfig::default(),
            &to_owner,
        ));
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
            assert!(address.ip().unwrap().is_loopback(), "{address}");
            assert_eq!(address.port(), 1, "{address}");
        }
    }

    #[test]
    fn seed_order_keeps_at_most_the_seed_count_max_of_the_routable_answers() {
        let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let result = super::seed_order([loopback], super::AllowedNetworks::ALL, None);
        assert!(
            matches!(result, Err(super::LookupError::Empty)),
            "{result:?}"
        );

        let answers: Vec<std::net::SocketAddr> = (1..=super::SEED_ADDRESSES_COUNT_MAX + 1)
            .map(|port| std::net::SocketAddr::from(([1, 1, 1, 1], u16::try_from(port).unwrap())))
            .collect();
        let kept = super::seed_order(
            [loopback].into_iter().chain(answers.iter().copied()),
            super::AllowedNetworks::ALL,
            None,
        );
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
        let addresses = super::seed_order(
            [kept, dropped],
            super::AllowedNetworks::ALL,
            Some(&discouraged),
        )
        .unwrap();
        assert_eq!(dialed(addresses), peer_addresses(&[kept]));
        let addresses = super::name_order([kept, dropped], Some(&discouraged)).unwrap();
        assert_eq!(dialed(addresses), peer_addresses(&[kept]));
        let peer = super::PeerAddress::new(dropped).unwrap();
        let destination = super::Destination::Address(peer);
        assert!(matches!(
            block_on(super::resolve_dial_plan(
                &destination,
                super::ProxyConfig::default(),
                Some(&discouraged)
            )),
            Err(super::HandshakeError::Lookup(super::LookupError::Empty))
        ));
        let super::DialPlan::Addresses(resolved) = block_on(super::resolve_dial_plan(
            &destination,
            super::ProxyConfig::default(),
            None,
        ))
        .unwrap() else {
            panic!("expected address dial plan");
        };
        assert_eq!(resolved.last, peer);
        let result = super::seed_order([dropped], super::AllowedNetworks::ALL, Some(&discouraged));
        assert!(
            matches!(result, Err(super::LookupError::Empty)),
            "{result:?}"
        );
    }

    #[test]
    fn the_end_of_a_tor_session_keeps_the_same_address_set_by_hand() {
        let onion = super::NetSocketAddr::tor_v3([0x42; super::TORV3_PUBKEY_LEN], 8333);
        let mut addresses = super::LocalAddresses::new();
        assert!(addresses.insert(onion, super::LocalScore::Manual));
        assert!(addresses.insert(onion, super::LocalScore::Onion));
        assert_eq!(
            addresses.entries(),
            [super::LocalAddress {
                addr: onion,
                score: super::LocalScore::Manual,
            }]
        );

        assert!(!addresses.remove(onion, super::LocalScore::Onion));
        assert_eq!(addresses.entries().len(), 1);
        assert!(addresses.remove(onion, super::LocalScore::Manual));
        assert!(addresses.is_empty());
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
                let seed = super::Seed(seed.into());
                assert_eq!(seed.services_name(), format!("x9.{seed}"));
                for name in [seed.services_name(), seed.to_string()] {
                    assert!(super::Name::new(&name).is_some(), "{name}");
                }
            }
        }
    }

    #[test]
    fn seeds_choose_each_seed_of_the_network() {
        let network = crate::chainparams::Network::Mainnet;
        let seeds = super::Seeds::new(network).unwrap();
        let mut chosen = std::collections::BTreeSet::new();
        for _ in 0..1000 {
            let super::Destination::Seed { seed, port } = seeds.choose() else {
                panic!();
            };
            assert_eq!(port, network.default_port());
            chosen.insert(seed.0);
        }
        let expected: std::collections::BTreeSet<std::borrow::Cow<'static, str>> =
            network.seeds().iter().map(|&seed| seed.into()).collect();
        assert_eq!(chosen, expected);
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
            for msg_type in [crate::protocol::WTXIDRELAY, crate::protocol::SENDADDRV2] {
                let message = v2_recv(&mut stream, &mut cipher);
                assert_eq!(message[0], 0);
                assert_eq!(&message[1..], msg_type.as_bytes());
            }
            let sendpackages = v2_recv(&mut stream, &mut cipher);
            assert_eq!(sendpackages[0], 0);
            assert_eq!(
                &sendpackages[1..1 + crate::protocol::MESSAGE_TYPE_SIZE],
                crate::protocol::SENDPACKAGES.as_bytes()
            );
            assert_eq!(
                crate::protocol::SendPackages::from_bytes(
                    &sendpackages[1 + crate::protocol::MESSAGE_TYPE_SIZE..]
                ),
                Ok(crate::protocol::SendPackages::V1)
            );
            let verack = v2_recv(&mut stream, &mut cipher);
            assert_eq!(verack[0], 0);
            assert_eq!(&verack[1..], crate::protocol::VERACK.as_bytes());
            v2_send(
                &mut stream,
                &mut cipher,
                0,
                Some(crate::protocol::VERACK),
                &[],
            );
            let sendcmpct = v2_recv(&mut stream, &mut cipher);
            assert_eq!(sendcmpct[0], 20);
            assert_eq!(
                crate::protocol::SendCmpct::from_bytes(&sendcmpct[1..]),
                Ok(crate::protocol::SendCmpct::LOW_BANDWIDTH_V2)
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

        let (session_id, received_msg_type, received_payload) = block_on(async {
            let (cmd_tx, mut rx, handle) =
                spawn_test_connection(peer, super::Transport::V2FallbackV1);
            let super::ConnToOwner::Connected {
                version,
                session_id,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected Connected");
            };
            assert_eq!(version.version(), 70016);
            let sid = session_id.unwrap();
            for outbound in [
                crate::net_processing::PeerOutbound::GetAddr,
                crate::net_processing::PeerOutbound::Ping(42),
                crate::net_processing::PeerOutbound::GetHeaders(crate::protocol::GetHeaders::new(
                    vec![crate::chainparams::Network::Regtest.genesis().hash()],
                )),
            ] {
                cmd_tx
                    .send(super::OwnerToConn::Send(outbound, None))
                    .await
                    .unwrap();
                let sent = rx.recv().await.unwrap();
                assert!(matches!(sent, super::ConnToOwner::Sent { .. }), "{sent:?}");
            }
            let super::ConnToOwner::Message { message, .. } = rx.recv().await.unwrap() else {
                panic!("expected encrypted headers message");
            };
            let _ = cmd_tx.send(super::OwnerToConn::Disconnect).await;
            handle.await.unwrap();
            (sid, message.msg_type(), message.payload().to_vec())
        });
        let expected_sid = peer_thread.join().unwrap();
        assert_eq!(session_id, expected_sid);
        assert_eq!(received_msg_type, crate::protocol::HEADERS);
        assert_eq!(received_payload, vec![0]);
    }

    #[test]
    fn v2_falls_back_to_v1_when_peer_closes_before_replying() {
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

        let (session_id, version) = block_on(async {
            let (cmd_tx, mut rx, handle) =
                spawn_test_connection(peer, super::Transport::V2FallbackV1);
            assert!(matches!(
                rx.recv().await.unwrap(),
                super::ConnToOwner::V2Fallback { address } if address == peer
            ));
            let super::ConnToOwner::Connected {
                version,
                session_id,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected Connected after v1 fallback");
            };
            let _ = cmd_tx.send(super::OwnerToConn::Disconnect).await;
            handle.await.unwrap();
            (session_id, version)
        });
        assert_eq!(session_id, None);
        assert_eq!(version.version(), 70016);
        peer_thread.join().unwrap();
    }

    #[test]
    fn v2_fallback_is_reported_even_when_the_v1_handshake_fails() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut header = [0; crate::transport::MESSAGE_HEADER_SIZE];
                stream.read_exact(&mut header).unwrap();
            }
        });
        block_on(async {
            let (_cmd_tx, mut rx, handle) =
                spawn_test_connection(peer, super::Transport::V2FallbackV1);
            assert!(matches!(
                rx.recv().await.unwrap(),
                super::ConnToOwner::V2Fallback { address } if address == peer
            ));
            assert!(matches!(
                rx.recv().await.unwrap(),
                super::ConnToOwner::DialFailed { .. }
            ));
            handle.await.unwrap();
            assert!(rx.recv().await.is_none());
        });
        peer_thread.join().unwrap();
    }

    #[test]
    fn v2_does_not_fall_back_after_receiving_bytes() {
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

        let event = block_on(async {
            let (_cmd_tx, mut rx, handle) =
                spawn_test_connection(peer, super::Transport::V2FallbackV1);
            let event = rx.recv().await.unwrap();
            handle.await.unwrap();
            event
        });
        peer_thread.join().unwrap();
        assert!(
            matches!(
                event,
                super::ConnToOwner::DialFailed {
                    error: super::HandshakeError::Closed,
                    ..
                }
            ),
            "{event:?}"
        );
    }

    #[test]
    fn silent_v2_peer_hits_handshake_timeout() {
        assert_handshake_timeout(true);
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

    #[derive(Clone, Debug)]
    struct CommitGate {
        state: std::sync::Arc<std::sync::Mutex<bool>>,
    }

    impl CommitGate {
        fn new() -> CommitGate {
            CommitGate {
                state: std::sync::Arc::new(std::sync::Mutex::new(false)),
            }
        }

        fn set_fail_sync(&self, fail: bool) {
            *self.state.lock().unwrap() = fail;
        }

        fn should_fail_sync(&self) -> bool {
            *self.state.lock().unwrap()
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

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_below(kind, min_segment)
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.inner.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.inner.index_sector_reader()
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
        let seed_dest = super::SeedNode::from_static("seed.bitcoin.sipa.be.", port).destination();
        assert_eq!(seed_dest.to_string(), "seed.bitcoin.sipa.be.:8333");

        let addr1 = std::net::SocketAddr::from(([1, 1, 1, 1], 8333));
        let addr2 = std::net::SocketAddr::from(([8, 8, 8, 8], 8333));
        let p1 = super::PeerAddress::new(addr1).unwrap();
        let p2 = super::PeerAddress::new(addr2).unwrap();
        assert_eq!(p1.socket_addr(), Some(addr1));
        let list = super::Addresses {
            before: vec![p1],
            last: p2,
        }
        .into_vec();
        assert_eq!(list, vec![p1, p2]);

        let seed = super::Seed("seed.example.".into());
        let mut queried = Vec::new();
        let ok = block_on(super::lookup_seed_with(
            &seed,
            port,
            super::AllowedNetworks::ALL,
            None,
            |host, _| {
                queried.push(host.clone());
                async move {
                    if host == "x9.seed.example." {
                        Ok(vec![addr1])
                    } else {
                        Ok(vec![addr2])
                    }
                }
            },
        ))
        .unwrap();
        assert_eq!(queried, vec!["x9.seed.example."]);
        assert_eq!(ok.into_vec(), vec![p1]);

        let mut queried_fallback = Vec::new();
        let fallback = block_on(super::lookup_seed_with(
            &seed,
            port,
            super::AllowedNetworks::ALL,
            None,
            |host, _| {
                queried_fallback.push(host.clone());
                async move {
                    if host == "x9.seed.example." {
                        Err(super::LookupError::Empty)
                    } else {
                        Ok(vec![addr2])
                    }
                }
            },
        ))
        .unwrap();
        assert_eq!(queried_fallback, vec!["x9.seed.example.", "seed.example."]);
        assert_eq!(fallback.into_vec(), vec![p2]);

        let mut queried_timeout = Vec::new();
        let timed_out = block_on(super::lookup_seed_with(
            &seed,
            port,
            super::AllowedNetworks::ALL,
            None,
            |host, _| {
                queried_timeout.push(host.clone());
                async move { Err::<Vec<std::net::SocketAddr>, _>(super::LookupError::Timeout { host }) }
            },
        ));
        assert_eq!(queried_timeout, vec!["x9.seed.example."]);
        assert!(matches!(timed_out, Err(super::LookupError::Timeout { .. })));

        let local_seed = block_on(super::lookup_seed("localhost", port, None));
        assert!(local_seed.is_err(), "{local_seed:?}");
    }

    #[test]
    fn peer_traffic_and_connection_stats_track_bytes_timestamps_and_relay() {
        let mut traffic = super::PeerTraffic::default();
        traffic.record_send(crate::protocol::PING, 120, 1_700_000_001);
        traffic.record_send(crate::protocol::PING, 80, 1_700_000_002);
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

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_handshake(&listener);
            let sendcmpct = read_message(&mut stream);
            assert_eq!(sendcmpct.msg_type(), crate::protocol::SENDCMPCT);
            assert_eq!(
                crate::protocol::SendCmpct::from_bytes(sendcmpct.payload()),
                Ok(crate::protocol::SendCmpct::LOW_BANDWIDTH_V2)
            );
            let ping = read_message(&mut stream);
            assert_eq!(ping.msg_type(), crate::protocol::PING);
            let pong = crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::PONG,
                ping.payload(),
            );
            stream.write_all(&pong).unwrap();
        });
        let (connected_traffic, sent_traffic, recv_traffic, ended) = block_on(async {
            let (cmd_tx, mut rx, handle) = spawn_test_connection(peer, super::Transport::V1Only);
            let super::ConnToOwner::Connected {
                traffic: connected_traffic,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected Connected");
            };
            cmd_tx
                .send(super::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::Ping(99),
                    None,
                ))
                .await
                .unwrap();
            let super::ConnToOwner::Sent {
                traffic: sent_traffic,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected Sent");
            };
            let super::ConnToOwner::Message {
                message,
                traffic: recv_traffic,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected Message");
            };
            assert_eq!(message.msg_type(), crate::protocol::PONG);
            let ended = rx.recv().await.unwrap();
            handle.await.unwrap();
            (connected_traffic, sent_traffic, recv_traffic, ended)
        });
        peer_thread.join().unwrap();
        assert!(
            matches!(
                ended,
                super::ConnToOwner::Disconnected {
                    error: super::RunError::Closed,
                    ..
                }
            ),
            "{ended:?}"
        );
        assert!(connected_traffic.bytes_sent > 0);
        assert!(connected_traffic.bytes_recv > 0);
        assert!(connected_traffic.last_send > 0);
        assert!(connected_traffic.last_recv > 0);
        assert!(sent_traffic.bytes_sent > connected_traffic.bytes_sent);
        assert!(sent_traffic.last_send >= connected_traffic.last_send);
        assert!(recv_traffic.bytes_recv > connected_traffic.bytes_recv);
        assert!(recv_traffic.last_recv >= connected_traffic.last_recv);
    }

    #[test]
    fn connect_first_for_task_reports_one_based_attempt_before_fallback() {
        let refusing_socket = tokio::net::TcpSocket::new_v4().unwrap();
        refusing_socket
            .bind("127.0.0.1:0".parse().unwrap())
            .unwrap();
        let refused_addr = refusing_socket.local_addr().unwrap();

        let open_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open_addr = open_listener.local_addr().unwrap();
        let accept_thread = std::thread::spawn(move || {
            let _ = open_listener.accept();
        });

        block_on(async {
            let addresses = super::Addresses {
                before: vec![super::PeerAddress::new(refused_addr).unwrap()],
                last: super::PeerAddress::new(open_addr).unwrap(),
            };
            let dest = super::Destination::Name {
                name: super::Name::new("localhost").unwrap(),
                port: std::num::NonZeroU16::new(open_addr.port()).unwrap(),
            };
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let plan = super::DialPlan::Addresses(addresses);
            let (target, _stream) = super::connect_plan_for_task(
                &dest,
                crate::peer_manager::PeerRole::Manual,
                &plan,
                super::ProxyConfig::default(),
                &tx,
            )
            .await
            .unwrap();
            assert_eq!(target.remote_addr(), open_addr);
            match rx.try_recv().unwrap() {
                super::ConnToOwner::DialAttempt {
                    role,
                    attempt,
                    addresses: count,
                    address,
                    ..
                } => {
                    assert_eq!(role, crate::peer_manager::PeerRole::Manual);
                    assert_eq!(attempt, 1);
                    assert_eq!(count, 2);
                    assert_eq!(address, refused_addr);
                }
                other => panic!("expected DialAttempt, got {other:?}"),
            }
        });
        drop(refusing_socket);
        accept_thread.join().unwrap();
    }

    #[test]
    fn buffered_v2_packets_wait_for_budget_before_decoding_and_resume_after_cancel() {
        block_on(async {
            use crate::bip324::{Bip324Cipher, PacketKind, Role};
            let network = crate::chainparams::Network::Regtest;
            let cipher = |role| {
                Bip324Cipher::from_shared_secret(&[7; crate::bip324::KEY_LEN], network, role)
            };
            let mut sender = cipher(Role::Responder);
            let mut receiver = crate::transport::V2Transport::new(cipher(Role::Initiator));
            let mut wire = vec![0; crate::bip324::PACKET_EXPANSION];
            sender
                .encrypt(&[], &[], PacketKind::Decoy, &mut wire)
                .unwrap();
            let mut sender = crate::transport::V2Transport::new(sender);
            let ping = sender.encode(crate::protocol::PING, &[9; 8]);
            wire.extend_from_slice(&ping);
            receiver.push_unread(&wire);

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let mut socket = super::PeerSocket::v2(stream, Box::new(receiver));
            let budget = super::ReceiveBudget::new();
            let peer = crate::peer_manager::PeerId::new(1);
            let peer_budget = budget
                .register_peer(peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            let held = peer_budget
                .acquire(crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX)
                .await;
            tokio::time::pause();
            let timeout = std::time::Duration::from_secs(1);
            assert!(
                tokio::time::timeout(timeout, socket.receive_bounded(&peer_budget))
                    .await
                    .is_err()
            );
            let crate::transport::PeerFraming::V2(transport) = &socket.framing else {
                unreachable!()
            };
            assert_eq!(
                transport.pending_wire_length(),
                Some(crate::bip324::PACKET_EXPANSION)
            );
            drop(held);

            {
                let mut receive = std::pin::pin!(socket.receive_bounded(&peer_budget));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(std::future::Future::poll(receive.as_mut(), &mut cx).is_pending());
            }
            assert_eq!(budget.peer_receive_bytes(peer), 0);
            assert!(matches!(
                socket.receive_progress,
                super::ReceiveProgress::Boundary
            ));

            let (message, permit) =
                tokio::time::timeout(timeout, socket.receive_bounded(&peer_budget))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(message.msg_type(), crate::protocol::PING);
            assert_eq!(message.payload(), &[9; 8]);
            assert_eq!(permit.bytes(), ping.len());
            assert_eq!(budget.peer_receive_bytes(peer), ping.len());
            drop(permit);
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn buffered_part_of_a_v2_payload_keeps_its_permit_while_the_rest_is_unread() {
        block_on(async {
            use crate::bip324::{Bip324Cipher, Role};
            let cipher = |role| {
                crate::transport::V2Transport::new(Bip324Cipher::from_shared_secret(
                    &[7; crate::bip324::KEY_LEN],
                    crate::chainparams::Network::Regtest,
                    role,
                ))
            };
            let ping = cipher(Role::Responder).encode(crate::protocol::PING, &[9; 8]);
            let mut receiver = cipher(Role::Initiator);
            receiver.push_unread(&ping[..crate::bip324::LENGTH_LEN + 1]);

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let mut socket = super::PeerSocket::v2(stream, Box::new(receiver));
            let budget = super::ReceiveBudget::new();
            let peer = crate::peer_manager::PeerId::new(1);
            let peer_budget = budget
                .register_peer(peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            {
                let mut receive = std::pin::pin!(socket.receive_bounded(&peer_budget));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(std::future::Future::poll(receive.as_mut(), &mut cx).is_pending());
            }
            assert_eq!(budget.peer_receive_bytes(peer), ping.len());
        });
    }

    #[test]
    fn receive_budget_enforces_per_peer_byte_and_message_bounds() {
        block_on(async {
            let budget = super::ReceiveBudget::new();
            let peer_a = crate::peer_manager::PeerId::new(1);
            let peer_b = crate::peer_manager::PeerId::new(2);
            let budget_a = budget
                .register_peer(peer_a, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            let budget_b = budget
                .register_peer(peer_b, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            assert_eq!(budget.tracked_peers(), 2);

            let frame_4mb = crate::transport::MESSAGE_HEADER_SIZE
                + crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
            let permit_a1 = budget_a.acquire(frame_4mb).await;
            assert_eq!(
                format!("{permit_a1:?}"),
                format!("ReceivePermit {{ peer_id: {peer_a:?}, bytes: {frame_4mb} }}")
            );
            assert_eq!(budget.peer_receive_bytes(peer_a), frame_4mb);
            assert_eq!(budget.global_receive_bytes(), frame_4mb);
            assert!(budget.try_acquire(peer_a, frame_4mb).is_none());

            let permit_a2 = budget_a.acquire(100).await;
            assert_eq!(budget.peer_receive_bytes(peer_a), frame_4mb + 100);
            assert!(budget.try_acquire(peer_a, 24).is_none());

            let permit_b1 = budget_b.acquire(frame_4mb).await;
            assert_eq!(budget.peer_receive_bytes(peer_b), frame_4mb);
            assert_eq!(budget.global_receive_bytes(), frame_4mb * 2 + 100);

            let waiting = tokio::spawn(async move {
                let permit = budget_a.acquire(frame_4mb).await;
                (budget_a, permit)
            });
            tokio::task::yield_now().await;
            assert!(!waiting.is_finished());

            drop(permit_a1);
            drop(permit_a2);
            let (budget_a, permit_a3) =
                tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(budget.peer_receive_bytes(peer_a), frame_4mb);

            drop(budget_b);
            assert_eq!(budget.tracked_peers(), 2);
            assert_eq!(budget.peer_receive_bytes(peer_b), frame_4mb);

            drop(permit_b1);
            assert_eq!(budget.tracked_peers(), 1);
            assert_eq!(budget.peer_receive_bytes(peer_b), 0);
            assert_eq!(budget.global_receive_bytes(), frame_4mb);

            drop(permit_a3);
            drop(budget_a);
            assert_eq!(budget.tracked_peers(), 0);
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn receive_budget_enforces_global_memory_bound_across_peers() {
        block_on(async {
            let budget = super::ReceiveBudget::new();
            let mut peer_budgets = Vec::new();
            let mut permits = Vec::new();
            let mut next_id = 1_u64;
            for (role, pool_bytes) in [
                (
                    crate::peer_manager::PeerRole::Inbound,
                    crate::p2p_bounds::INBOUND_RECEIVE_MEMORY_BYTES_MAX,
                ),
                (
                    crate::peer_manager::PeerRole::OutboundFull,
                    crate::p2p_bounds::OUTBOUND_RECEIVE_MEMORY_BYTES_MAX,
                ),
            ] {
                let mut remaining = pool_bytes;
                while remaining > 0 {
                    let peer = crate::peer_manager::PeerId::new(next_id);
                    next_id += 1;
                    let peer_budget = budget.register_peer(peer, role).await;
                    let chunk = remaining.min(crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX);
                    let permit = peer_budget.acquire(chunk).await;
                    remaining -= chunk;
                    peer_budgets.push(peer_budget);
                    permits.push(permit);
                }
            }
            assert_eq!(
                budget.global_receive_bytes(),
                crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX
            );

            let extra_peer = crate::peer_manager::PeerId::new(next_id);
            let extra_budget = budget
                .register_peer(extra_peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            assert!(budget.try_acquire(extra_peer, 1).is_none());

            let waiter = tokio::spawn(async move {
                let permit = extra_budget.acquire(1).await;
                (extra_budget, permit)
            });
            tokio::task::yield_now().await;
            assert!(!waiter.is_finished());

            drop(permits.pop().unwrap());
            let (extra_budget, extra_permit) =
                tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
                    .await
                    .unwrap()
                    .unwrap();
            assert!(budget.global_receive_bytes() <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);

            drop(extra_permit);
            drop(extra_budget);
            drop(permits);
            drop(peer_budgets);
            assert_eq!(budget.global_receive_bytes(), 0);
            assert_eq!(budget.tracked_peers(), 0);
        });
    }

    #[test]
    fn receive_budget_allows_pending_inbounds_when_connected_peers_at_cap() {
        block_on(async {
            let budget = super::ReceiveBudget::new();
            let mut connected = Vec::with_capacity(crate::p2p_bounds::PEERS_COUNT_MAX);
            for id in 1..=crate::p2p_bounds::PEERS_COUNT_MAX {
                let peer = crate::peer_manager::PeerId::new(u64::try_from(id).unwrap());
                connected.push(
                    budget
                        .register_peer(peer, crate::peer_manager::PeerRole::Inbound)
                        .await,
                );
            }
            assert_eq!(budget.tracked_peers(), crate::p2p_bounds::PEERS_COUNT_MAX);

            let mut pending = Vec::with_capacity(crate::p2p_bounds::PENDING_INBOUND_MAX);
            for offset in 1..=crate::p2p_bounds::PENDING_INBOUND_MAX {
                let peer = crate::peer_manager::PeerId::new(
                    u64::try_from(crate::p2p_bounds::PEERS_COUNT_MAX + offset).unwrap(),
                );
                let registered = tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    budget.register_peer(peer, crate::peer_manager::PeerRole::Inbound),
                )
                .await
                .expect(
                    "pending inbound must register when connected peers are at PEERS_COUNT_MAX",
                );
                pending.push(registered);
            }
            assert_eq!(
                budget.tracked_peers(),
                crate::p2p_bounds::PEERS_COUNT_MAX + crate::p2p_bounds::PENDING_INBOUND_MAX
            );

            let feeler = crate::peer_manager::PeerId::new(
                u64::try_from(crate::p2p_bounds::RECEIVE_BUDGET_PEERS_MAX).unwrap(),
            );
            let feeler_budget = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                budget.register_peer(feeler, crate::peer_manager::PeerRole::Feeler),
            )
            .await
            .expect("feeler must register alongside full connected and pending inbound slots");
            assert_eq!(
                budget.tracked_peers(),
                crate::p2p_bounds::RECEIVE_BUDGET_PEERS_MAX
            );

            drop(feeler_budget);
            drop(pending);
            drop(connected);
            assert_eq!(budget.tracked_peers(), 0);
        });
    }

    #[test]
    fn spawn_connection_bounds_queued_4mb_frames_and_releases_on_abort() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            let mut stream = accept_handshake(&listener);
            let noop = crate::protocol::MessageType::from_name("noop");
            let frame = crate::transport::encode(
                crate::chainparams::Network::Regtest,
                noop,
                &vec![0u8; crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize],
            );
            for _ in 0..4 {
                if stream.write_all(&frame).is_err() {
                    break;
                }
            }
        });

        block_on(async {
            let budget = super::ReceiveBudget::new();
            let (to_owner_tx, mut to_owner_rx) =
                tokio::sync::mpsc::channel(super::OWNER_INBOX_CAPACITY);
            let peer_id = crate::peer_manager::PeerId::new(1);
            let (_from_owner_tx, handle) = super::spawn_connection(
                peer_id,
                destination(peer_addr),
                crate::peer_manager::PeerRole::Manual,
                crate::tx_relay::Relay::Transactions,
                crate::chainparams::Network::Regtest,
                super::Transport::V1Only,
                super::ProxyConfig::default(),
                crate::protocol::ServiceFlags::NONE,
                0,
                Vec::new(),
                to_owner_tx,
                budget.clone(),
            );

            match tokio::time::timeout(std::time::Duration::from_secs(5), to_owner_rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                super::ConnToOwner::Connected { .. } => {}
                other => panic!("expected Connected, got {other:?}"),
            }

            let expected_wire = crate::transport::MESSAGE_HEADER_SIZE
                + crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            while budget.peer_receive_bytes(peer_id) < expected_wire {
                assert!(tokio::time::Instant::now() < deadline);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert!(budget.peer_receive_bytes(peer_id) >= expected_wire);
            assert!(
                budget.peer_receive_bytes(peer_id) <= crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX
            );
            assert!(budget.global_receive_bytes() <= crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX);

            let first = tokio::time::timeout(std::time::Duration::from_secs(5), to_owner_rx.recv())
                .await
                .unwrap()
                .unwrap();
            match first {
                super::ConnToOwner::Message {
                    message, permit, ..
                } => {
                    assert_eq!(
                        message.payload().len(),
                        crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize
                    );
                    assert_eq!(permit.bytes(), expected_wire);
                    drop(permit);
                }
                other => panic!("expected Message, got {other:?}"),
            }

            let second =
                tokio::time::timeout(std::time::Duration::from_secs(5), to_owner_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(matches!(second, super::ConnToOwner::Message { .. }));

            handle.abort();
            assert!(handle.await.unwrap_err().is_cancelled());
            drop(to_owner_rx);
            assert_eq!(budget.tracked_peers(), 1);
            assert_eq!(budget.global_receive_bytes(), expected_wire);
            drop(second);
            assert_eq!(budget.global_receive_bytes(), 0);
            assert_eq!(budget.tracked_peers(), 0);
        });
        peer_thread.join().unwrap();
    }

    #[test]
    fn sha3_256_matches_nist_and_tor_v3_codec_roundtrips_and_rejects_invalid() {
        assert_eq!(
            super::sha3_256(&[b""]),
            crate::fixtures::hex(
                "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
            )
            .as_slice()
        );
        assert_eq!(
            super::sha3_256(&[b"abc"]),
            crate::fixtures::hex(
                "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
            )
            .as_slice()
        );

        let data_135: Vec<u8> = (0..135).map(|i| ((i * 13 + 7) & 0xff) as u8).collect();
        assert_eq!(
            super::sha3_256(&[&data_135]),
            crate::fixtures::hex(
                "4cc550c9d5296a1373a78a98ca618f509b9bf1931950c483e09f0a9f15dba093"
            )
            .as_slice()
        );
        let data_136: Vec<u8> = (0..136).map(|i| ((i * 13 + 7) & 0xff) as u8).collect();
        assert_eq!(
            super::sha3_256(&[&data_136]),
            crate::fixtures::hex(
                "75ba71b2e38674f1c3ed12fcebfbdbbc83681f91ebf3cd326cc53f76e319ab92"
            )
            .as_slice()
        );
        let data_200: Vec<u8> = (0..200).map(|i| ((i * 13 + 7) & 0xff) as u8).collect();
        assert_eq!(
            super::sha3_256(&[&data_200[..70], &data_200[70..140], &data_200[140..]]),
            crate::fixtures::hex(
                "796eb0da3c38b575f05b87ed6eab21ce26eee0793775ee0df81868410e67ddf1"
            )
            .as_slice()
        );

        let pubkey: [u8; super::TORV3_PUBKEY_LEN] =
            std::array::from_fn(|i| u8::try_from((i * 7 + 1) & 0xff).unwrap());
        let host = super::encode_tor_v3_host(&pubkey);
        assert_eq!(host.len(), 62);
        assert!(host.ends_with(".onion"));
        assert_eq!(super::decode_tor_v3_host(&host), Some(pubkey));
        assert_eq!(
            super::decode_tor_v3_host(&host.to_ascii_uppercase()),
            Some(pubkey)
        );
        assert_eq!(super::decode_tor_v3_host(&format!("{host}.")), Some(pubkey));

        let mut corrupted = host.as_bytes().to_vec();
        corrupted[0] = if corrupted[0] == b'a' { b'b' } else { b'a' };
        assert_eq!(
            super::decode_tor_v3_host(std::str::from_utf8(&corrupted).unwrap()),
            None
        );
        let mut bad_char = host.as_bytes().to_vec();
        bad_char[0] = b'8';
        assert_eq!(
            super::decode_tor_v3_host(std::str::from_utf8(&bad_char).unwrap()),
            None
        );
        let mut wrong_version = host.as_bytes().to_vec();
        wrong_version[55] = if wrong_version[55] == b'd' {
            b'c'
        } else {
            b'd'
        };
        assert_eq!(
            super::decode_tor_v3_host(std::str::from_utf8(&wrong_version).unwrap()),
            None
        );
        assert_eq!(super::decode_tor_v3_host("short.onion"), None);
        assert_eq!(
            super::decode_tor_v3_host(&host.replace(".onion", ".com")),
            None
        );

        assert!(!super::is_onion_host(""));
        assert!(!super::is_onion_host(".onion"));
        assert!(!super::is_onion_host(".onion."));
        assert!(super::is_onion_host("a.onion"));
        assert!(super::is_onion_host("A.ONION."));
        assert!(!super::is_onion_host("a.com"));
        assert!(!super::is_onion_host("a.onion.com"));

        let zero_host = super::encode_tor_v3_host(&[0_u8; super::TORV3_PUBKEY_LEN]);
        assert_eq!(super::decode_tor_v3_host(&zero_host), None);
        assert!(super::PeerAddress::from_tor_v3([0_u8; super::TORV3_PUBKEY_LEN], 8333).is_none());
        assert!(super::PeerAddress::from_tor_v3(pubkey, 0).is_none());
        let peer_addr = super::PeerAddress::from_tor_v3(pubkey, 8333).unwrap();
        assert_eq!(peer_addr.socket_addr(), None);
        assert_eq!(peer_addr.to_string(), format!("{host}:8333"));

        let v4_ip = std::net::Ipv4Addr::new(198, 51, 100, 9);
        let v6_ip: std::net::Ipv6Addr = "2001:db8::9".parse().unwrap();
        let mapped_v6 = v4_ip.to_ipv6_mapped();
        let net_v4 = super::NetAddr::from(v4_ip);
        let net_v6 = super::NetAddr::from(v6_ip);
        let net_mapped = super::NetAddr::from(mapped_v6);
        let net_tor = super::NetAddr::TorV3(pubkey);

        assert_eq!(net_mapped, net_v4);
        assert_eq!(super::NetAddr::V6(mapped_v6).to_canonical(), net_v4);
        assert_eq!(net_v4.as_ip(), Some(std::net::IpAddr::V4(v4_ip)));
        assert_eq!(net_v6.as_ip(), Some(std::net::IpAddr::V6(v6_ip)));
        assert_eq!(net_tor.as_ip(), None);
        assert!(!net_v4.is_onion());
        assert!(!net_v6.is_onion());
        assert!(net_tor.is_onion());
        assert!(super::NetAddr::V4(std::net::Ipv4Addr::UNSPECIFIED).is_unspecified());
        assert!(super::NetAddr::V6(std::net::Ipv6Addr::UNSPECIFIED).is_unspecified());
        assert!(super::NetAddr::TorV3([0_u8; super::TORV3_PUBKEY_LEN]).is_unspecified());
        assert!(!net_v4.is_unspecified());
        assert!(!net_v6.is_unspecified());
        assert!(!net_tor.is_unspecified());

        let ip_v4 = std::net::IpAddr::V4(v4_ip);
        let ip_v6 = std::net::IpAddr::V6(v6_ip);
        let ip_mapped = std::net::IpAddr::V6(mapped_v6);
        assert_eq!(net_v4, ip_v4);
        assert_eq!(ip_v4, net_v4);
        assert_eq!(net_v4, ip_mapped);
        assert_eq!(ip_mapped, net_v4);
        assert_eq!(net_v6, ip_v6);
        assert_eq!(ip_v6, net_v6);
        assert_ne!(net_v4, ip_v6);
        assert_ne!(ip_v6, net_v4);
        assert_ne!(net_tor, ip_v4);
        assert_ne!(ip_v4, net_tor);

        assert_eq!("198.51.100.9".parse::<super::NetAddr>(), Ok(net_v4));
        assert_eq!("2001:db8::9".parse::<super::NetAddr>(), Ok(net_v6));
        assert_eq!(host.parse::<super::NetAddr>(), Ok(net_tor));
        assert!("not-an-addr".parse::<super::NetAddr>().is_err());
        assert_eq!(net_v4.to_string(), "198.51.100.9");
        assert_eq!(net_v6.to_string(), "2001:db8::9");
        assert_eq!(net_tor.to_string(), host);

        let sock_v4 = std::net::SocketAddr::new(ip_v4, 8333);
        let sock_v6 = std::net::SocketAddr::new(ip_v6, 18333);
        let sock_mapped = std::net::SocketAddr::new(ip_mapped, 8333);
        let net_sock_v4 = super::NetSocketAddr::from(sock_v4);
        let net_sock_v6 = super::NetSocketAddr::from(sock_v6);
        let net_sock_tor = super::NetSocketAddr::tor_v3(pubkey, 8333);

        assert_eq!(net_sock_v4, sock_v4);
        assert_eq!(sock_v4, net_sock_v4);
        assert_eq!(net_sock_v4, sock_mapped);
        assert_eq!(sock_mapped, net_sock_v4);
        assert_eq!(net_sock_v6, sock_v6);
        assert_eq!(sock_v6, net_sock_v6);
        assert_ne!(net_sock_v4, sock_v6);
        assert_ne!(sock_v6, net_sock_v4);
        assert_ne!(net_sock_tor, sock_v4);
        assert_ne!(sock_v4, net_sock_tor);
        assert_eq!(net_sock_v4.ip(), Some(ip_v4));
        assert_eq!(net_sock_v4.socket_addr(), Some(sock_v4));
        assert_eq!(net_sock_v6.socket_addr(), Some(sock_v6));
        assert_eq!(net_sock_tor.ip(), None);
        assert_eq!(net_sock_tor.socket_addr(), None);

        assert_eq!(
            "198.51.100.9:8333".parse::<super::NetSocketAddr>(),
            Ok(net_sock_v4)
        );
        assert_eq!(
            "[2001:db8::9]:18333".parse::<super::NetSocketAddr>(),
            Ok(net_sock_v6)
        );
        assert_eq!(
            format!("{host}:8333").parse::<super::NetSocketAddr>(),
            Ok(net_sock_tor)
        );
        assert!("no-port".parse::<super::NetSocketAddr>().is_err());
        assert!(
            format!("{host}:notaport")
                .parse::<super::NetSocketAddr>()
                .is_err()
        );
        assert!("bad.onion:8333".parse::<super::NetSocketAddr>().is_err());
        assert_eq!(net_sock_v4.to_string(), "198.51.100.9:8333");
        assert_eq!(net_sock_v6.to_string(), "[2001:db8::9]:18333");
        assert_eq!(net_sock_tor.to_string(), format!("{host}:8333"));

        assert_eq!(
            super::encode_hex_cred(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
            *b"0123456789abcdef"
        );
    }

    #[test]
    fn proxy_config_routing_dns_leak_prevention_and_reachability_matrix() {
        let proxy_sock = std::net::SocketAddr::from(([127, 0, 0, 1], 9050));
        let onion_sock = std::net::SocketAddr::from(([127, 0, 0, 1], 9150));
        let v4_addr = super::NetAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1));
        let v6_addr = super::NetAddr::V6("2606:4700:4700::1111".parse().unwrap());
        let tor_addr = super::NetAddr::TorV3([0x33_u8; super::TORV3_PUBKEY_LEN]);

        assert!(super::AllowedNetworks::ALL.allows_clearnet());
        assert!(!super::AllowedNetworks::NONE.allows_clearnet());
        assert!(
            (super::AllowedNetworks {
                ipv4: true,
                ipv6: false,
                onion: false,
            })
            .allows_clearnet()
        );
        assert!(
            (super::AllowedNetworks {
                ipv4: false,
                ipv6: true,
                onion: false,
            })
            .allows_clearnet()
        );

        let default_cfg = super::ProxyConfig::default();
        assert!(default_cfg.allows_dns_seeds());
        assert!(default_cfg.allows_net_addr(v4_addr));
        assert!(default_cfg.allows_net_addr(v6_addr));
        assert!(!default_cfg.allows_net_addr(tor_addr));
        assert!(!default_cfg.is_network_limited(crate::addr_relay::AddrNetwork::Ipv4));
        assert!(!default_cfg.is_network_limited(crate::addr_relay::AddrNetwork::Ipv6));
        assert!(default_cfg.is_network_limited(crate::addr_relay::AddrNetwork::Onion));
        assert!(default_cfg.is_network_reachable(crate::addr_relay::AddrNetwork::Ipv4));
        assert!(default_cfg.is_network_reachable(crate::addr_relay::AddrNetwork::Ipv6));
        assert!(!default_cfg.is_network_reachable(crate::addr_relay::AddrNetwork::Onion));
        assert_eq!(default_cfg.proxy_for(v4_addr), None);
        assert_eq!(default_cfg.proxy_for(tor_addr), None);
        assert_eq!(
            default_cfg.network_proxy(crate::addr_relay::AddrNetwork::Ipv4),
            None
        );
        assert_eq!(
            default_cfg.network_proxy(crate::addr_relay::AddrNetwork::Onion),
            None
        );

        let proxy_cfg = super::ProxyConfig {
            proxy: Some(proxy_sock),
            onion: None,
            onlynet: super::AllowedNetworks::ALL,
        };
        assert!(!proxy_cfg.allows_dns_seeds());
        assert!(proxy_cfg.allows_net_addr(v4_addr));
        assert!(proxy_cfg.allows_net_addr(v6_addr));
        assert!(proxy_cfg.allows_net_addr(tor_addr));
        assert!(!proxy_cfg.is_network_limited(crate::addr_relay::AddrNetwork::Onion));
        assert!(proxy_cfg.is_network_reachable(crate::addr_relay::AddrNetwork::Onion));
        assert_eq!(proxy_cfg.proxy_for(v4_addr), Some(proxy_sock));
        assert_eq!(proxy_cfg.proxy_for(v6_addr), Some(proxy_sock));
        assert_eq!(proxy_cfg.proxy_for(tor_addr), Some(proxy_sock));
        assert_eq!(
            proxy_cfg.network_proxy(crate::addr_relay::AddrNetwork::Ipv6),
            Some(proxy_sock)
        );
        assert_eq!(
            proxy_cfg.network_proxy(crate::addr_relay::AddrNetwork::Onion),
            Some(proxy_sock)
        );

        let split_cfg = super::ProxyConfig {
            proxy: Some(proxy_sock),
            onion: Some(onion_sock),
            onlynet: super::AllowedNetworks::ALL,
        };
        assert_eq!(split_cfg.proxy_for(v4_addr), Some(proxy_sock));
        assert_eq!(split_cfg.proxy_for(tor_addr), Some(onion_sock));
        assert_eq!(
            split_cfg.network_proxy(crate::addr_relay::AddrNetwork::Ipv4),
            Some(proxy_sock)
        );
        assert_eq!(
            split_cfg.network_proxy(crate::addr_relay::AddrNetwork::Onion),
            Some(onion_sock)
        );

        let onion_only_cfg = super::ProxyConfig {
            proxy: None,
            onion: Some(onion_sock),
            onlynet: super::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        };
        assert!(!onion_only_cfg.allows_dns_seeds());
        assert!(!onion_only_cfg.allows_net_addr(v4_addr));
        assert!(!onion_only_cfg.allows_net_addr(v6_addr));
        assert!(onion_only_cfg.allows_net_addr(tor_addr));
        assert!(onion_only_cfg.is_network_limited(crate::addr_relay::AddrNetwork::Ipv4));
        assert!(!onion_only_cfg.is_network_reachable(crate::addr_relay::AddrNetwork::Ipv4));
        assert!(onion_only_cfg.is_network_limited(crate::addr_relay::AddrNetwork::Ipv6));
        assert!(!onion_only_cfg.is_network_reachable(crate::addr_relay::AddrNetwork::Ipv6));
        assert!(!onion_only_cfg.is_network_limited(crate::addr_relay::AddrNetwork::Onion));
        assert!(onion_only_cfg.is_network_reachable(crate::addr_relay::AddrNetwork::Onion));

        let ipv4_only_cfg = super::ProxyConfig {
            proxy: Some(proxy_sock),
            onion: None,
            onlynet: super::AllowedNetworks {
                ipv4: true,
                ipv6: false,
                onion: false,
            },
        };
        assert!(ipv4_only_cfg.allows_net_addr(v4_addr));
        assert!(!ipv4_only_cfg.allows_net_addr(v6_addr));
        assert!(!ipv4_only_cfg.allows_net_addr(tor_addr));
        assert!(ipv4_only_cfg.is_network_limited(crate::addr_relay::AddrNetwork::Onion));
        assert!(!ipv4_only_cfg.is_network_reachable(crate::addr_relay::AddrNetwork::Onion));

        let name_dest = super::Destination::Name {
            name: super::Name::new("unresolvable.invalid").unwrap(),
            port: std::num::NonZeroU16::new(8333).unwrap(),
        };
        let plan = block_on(super::resolve_dial_plan(&name_dest, proxy_cfg, None)).unwrap();
        assert!(matches!(
            plan,
            super::DialPlan::Socks5Domain {
                proxy,
                port,
                ..
            } if proxy == proxy_sock && port.get() == 8333
        ));

        let onion_only_name_err =
            block_on(super::resolve_dial_plan(&name_dest, onion_only_cfg, None));
        assert!(matches!(
            onion_only_name_err,
            Err(super::HandshakeError::Connect {
                error: super::ConnectError::NetworkDisabled,
                ..
            })
        ));

        let tor_v3_host = super::encode_tor_v3_host(&[0x33_u8; super::TORV3_PUBKEY_LEN]);
        let tor_v3_name_dest = super::Destination::Name {
            name: super::Name::new(&tor_v3_host).unwrap(),
            port: std::num::NonZeroU16::new(8333).unwrap(),
        };
        let tor_v3_plan = block_on(super::resolve_dial_plan(
            &tor_v3_name_dest,
            onion_only_cfg,
            None,
        ))
        .unwrap();
        assert!(matches!(
            tor_v3_plan,
            super::DialPlan::Addresses(addrs) if addrs.last.net_addr() == tor_addr
        ));

        let non_v3_onion_dest = super::Destination::Name {
            name: super::Name::new("short.onion").unwrap(),
            port: std::num::NonZeroU16::new(8333).unwrap(),
        };
        assert!(matches!(
            block_on(super::resolve_dial_plan(
                &non_v3_onion_dest,
                ipv4_only_cfg,
                None
            )),
            Err(super::HandshakeError::Connect {
                error: super::ConnectError::NetworkDisabled,
                ..
            })
        ));
        assert!(matches!(
            block_on(super::resolve_dial_plan(
                &non_v3_onion_dest,
                default_cfg,
                None
            )),
            Err(super::HandshakeError::Connect {
                error: super::ConnectError::NoProxy,
                ..
            })
        ));
        assert!(matches!(
            block_on(super::resolve_dial_plan(
                &non_v3_onion_dest,
                onion_only_cfg,
                None
            )),
            Ok(super::DialPlan::Socks5Domain { proxy, .. }) if proxy == onion_sock
        ));

        let seed_dest = super::Destination::Seed {
            seed: super::Seed("seed.example.invalid".into()),
            port: std::num::NonZeroU16::new(8333).unwrap(),
        };
        assert!(matches!(
            block_on(super::resolve_dial_plan(&seed_dest, proxy_cfg, None)),
            Err(super::HandshakeError::Lookup(super::LookupError::Empty))
        ));

        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let v4_dest = super::Destination::Address(
            super::PeerAddress::new(std::net::SocketAddr::from(([1, 1, 1, 1], 8333))).unwrap(),
        );
        let v4_plan = block_on(super::resolve_dial_plan(&v4_dest, onion_only_cfg, None)).unwrap();
        let v4_disabled = block_on(super::connect_plan_for_task(
            &v4_dest,
            crate::peer_manager::PeerRole::Manual,
            &v4_plan,
            onion_only_cfg,
            &tx,
        ));
        assert!(matches!(
            v4_disabled,
            Err(super::HandshakeError::Connect {
                error: super::ConnectError::NetworkDisabled,
                ..
            })
        ));

        let tor_dest = super::Destination::Address(
            super::PeerAddress::from_tor_v3([0x33_u8; super::TORV3_PUBKEY_LEN], 8333).unwrap(),
        );
        let tor_plan = block_on(super::resolve_dial_plan(&tor_dest, default_cfg, None)).unwrap();
        let tor_no_proxy = block_on(super::connect_plan_for_task(
            &tor_dest,
            crate::peer_manager::PeerRole::Manual,
            &tor_plan,
            default_cfg,
            &tx,
        ));
        assert!(matches!(
            tor_no_proxy,
            Err(super::HandshakeError::Connect {
                error: super::ConnectError::NoProxy,
                ..
            })
        ));
    }

    #[test]
    fn socks5_client_supports_ipv4_ipv6_domain_onion_auth_isolation_and_errors() {
        use std::io::{Read, Write};

        fn read_exact_vec(stream: &mut std::net::TcpStream, len: usize) -> Vec<u8> {
            let mut buf = vec![0_u8; len];
            stream.read_exact(&mut buf).unwrap();
            buf
        }

        type MockSocks5Result = (Option<(Vec<u8>, Vec<u8>)>, Option<(u8, Vec<u8>, u16)>);

        struct MockReply {
            method_ver: u8,
            select_method: u8,
            auth_ver: u8,
            auth_status: u8,
            reply_ver: u8,
            reply_code: u8,
            reply_atyp: u8,
            expect_userpass_offered: bool,
        }

        impl MockReply {
            fn ok(select_method: u8) -> Self {
                Self {
                    method_ver: 0x05,
                    select_method,
                    auth_ver: 0x01,
                    auth_status: 0x00,
                    reply_ver: 0x05,
                    reply_code: 0x00,
                    reply_atyp: 0x01,
                    expect_userpass_offered: true,
                }
            }
        }

        fn mock_socks5_accept(
            listener: &std::net::TcpListener,
            spec: MockReply,
        ) -> MockSocks5Result {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let hdr = read_exact_vec(&mut stream, 2);
            assert_eq!(hdr[0], 0x05);
            let methods = read_exact_vec(&mut stream, usize::from(hdr[1]));
            assert!(methods.contains(&0x00));
            assert_eq!(methods.contains(&0x02), spec.expect_userpass_offered);
            stream
                .write_all(&[spec.method_ver, spec.select_method])
                .unwrap();
            if spec.method_ver != 0x05
                || spec.select_method == 0xff
                || (spec.select_method == 0x02 && !spec.expect_userpass_offered)
            {
                return (None, None);
            }
            let creds = if spec.select_method == 0x02 {
                let auth_hdr = read_exact_vec(&mut stream, 2);
                assert_eq!(auth_hdr[0], 0x01);
                let user = read_exact_vec(&mut stream, usize::from(auth_hdr[1]));
                let plen = read_exact_vec(&mut stream, 1)[0];
                let pass = read_exact_vec(&mut stream, usize::from(plen));
                stream
                    .write_all(&[spec.auth_ver, spec.auth_status])
                    .unwrap();
                if spec.auth_ver != 0x01 || spec.auth_status != 0x00 {
                    return (Some((user, pass)), None);
                }
                Some((user, pass))
            } else {
                None
            };

            let req_hdr = read_exact_vec(&mut stream, 4);
            assert_eq!(req_hdr[0], 0x05);
            assert_eq!(req_hdr[1], 0x01);
            assert_eq!(req_hdr[2], 0x00);
            let atyp = req_hdr[3];
            let target = match atyp {
                0x01 => read_exact_vec(&mut stream, 4),
                0x03 => {
                    let len = read_exact_vec(&mut stream, 1)[0];
                    read_exact_vec(&mut stream, usize::from(len))
                }
                0x04 => read_exact_vec(&mut stream, 16),
                other => panic!("unexpected atyp {other}"),
            };
            let port_bytes = read_exact_vec(&mut stream, 2);
            let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);

            let mut reply = vec![spec.reply_ver, spec.reply_code, 0x00, spec.reply_atyp];
            match spec.reply_atyp {
                0x01 => {
                    reply.extend_from_slice(&[127, 0, 0, 1]);
                    reply.extend_from_slice(&port.to_be_bytes());
                }
                0x03 => {
                    let bind_domain = b"bnd.tor";
                    reply.push(u8::try_from(bind_domain.len()).unwrap());
                    reply.extend_from_slice(bind_domain);
                    reply.extend_from_slice(&port.to_be_bytes());
                }
                0x04 => {
                    reply.extend_from_slice(&[0_u8; 16]);
                    reply.extend_from_slice(&port.to_be_bytes());
                }
                _ => {
                    reply.extend_from_slice(&[0_u8; 6]);
                }
            }
            stream.write_all(&reply).unwrap();
            if spec.reply_code == 0x00
                && spec.reply_ver == 0x05
                && matches!(spec.reply_atyp, 0x01 | 0x03 | 0x04)
            {
                let mut ping = [0_u8; 4];
                stream.read_exact(&mut ping).unwrap();
                assert_eq!(&ping, b"elo!");
                stream.write_all(b"pong").unwrap();
            }
            (creds, Some((atyp, target, port)))
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let tor_pubkey = [0x66_u8; super::TORV3_PUBKEY_LEN];
        let expected_onion = super::encode_tor_v3_host(&tor_pubkey);
        let max_domain = "a".repeat(super::SOCKS5_DOMAIN_LEN_MAX);
        let server_thread = std::thread::spawn(move || {
            let r1 = mock_socks5_accept(&listener, MockReply::ok(0x02));
            let r2 = mock_socks5_accept(&listener, MockReply::ok(0x02));
            let r3 = mock_socks5_accept(
                &listener,
                MockReply {
                    reply_atyp: 0x04,
                    ..MockReply::ok(0x00)
                },
            );
            let r4 = mock_socks5_accept(
                &listener,
                MockReply {
                    reply_atyp: 0x03,
                    ..MockReply::ok(0x02)
                },
            );
            let r5 = mock_socks5_accept(&listener, MockReply::ok(0x02));
            let r6 = mock_socks5_accept(
                &listener,
                MockReply {
                    expect_userpass_offered: false,
                    ..MockReply::ok(0x00)
                },
            );
            let _r7 = mock_socks5_accept(&listener, MockReply::ok(0x00));
            let _e1 = mock_socks5_accept(
                &listener,
                MockReply {
                    reply_code: 0x05,
                    ..MockReply::ok(0x00)
                },
            );
            let _e2 = mock_socks5_accept(
                &listener,
                MockReply {
                    auth_status: 0x01,
                    ..MockReply::ok(0x02)
                },
            );
            let _e3 = mock_socks5_accept(&listener, MockReply::ok(0xff));
            let _e4 = mock_socks5_accept(
                &listener,
                MockReply {
                    reply_ver: 0x04,
                    ..MockReply::ok(0x00)
                },
            );
            let _e5 = mock_socks5_accept(
                &listener,
                MockReply {
                    method_ver: 0x04,
                    ..MockReply::ok(0x00)
                },
            );
            let _e6 = mock_socks5_accept(
                &listener,
                MockReply {
                    auth_ver: 0x02,
                    ..MockReply::ok(0x02)
                },
            );
            let _e7 = mock_socks5_accept(
                &listener,
                MockReply {
                    reply_atyp: 0x09,
                    ..MockReply::ok(0x00)
                },
            );
            let _e8 = mock_socks5_accept(
                &listener,
                MockReply {
                    expect_userpass_offered: false,
                    ..MockReply::ok(0x02)
                },
            );
            (r1, r2, r3, r4, r5, r6)
        });

        block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let v4_target =
                super::Socks5Target::Ipv4(std::net::Ipv4Addr::new(198, 51, 100, 7), 8333);
            let mut s1 = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap();
            s1.write_all(b"elo!").await.unwrap();
            let mut buf = [0_u8; 4];
            s1.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            let mut s2 = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap();
            s2.write_all(b"elo!").await.unwrap();
            s2.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            let v6_ip: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
            let v6_target = super::Socks5Target::Ipv6(v6_ip, 18333);
            let mut s3 = super::connect_socks5(proxy_addr, v6_target, true)
                .await
                .unwrap();
            s3.write_all(b"elo!").await.unwrap();
            s3.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            let domain_target = super::Socks5Target::Domain("node.example.invalid", 8333);
            let mut s4 = super::connect_socks5(proxy_addr, domain_target, true)
                .await
                .unwrap();
            s4.write_all(b"elo!").await.unwrap();
            s4.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            let tor_target = super::Socks5Target::Domain(&expected_onion, 8333);
            let mut s5 = super::connect_socks5(proxy_addr, tor_target, true)
                .await
                .unwrap();
            s5.write_all(b"elo!").await.unwrap();
            s5.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            let mut s6 = super::connect_socks5(proxy_addr, v4_target, false)
                .await
                .unwrap();
            s6.write_all(b"elo!").await.unwrap();
            s6.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            let max_domain_target = super::Socks5Target::Domain(&max_domain, 8333);
            let mut s7 = super::connect_socks5(proxy_addr, max_domain_target, true)
                .await
                .unwrap();
            s7.write_all(b"elo!").await.unwrap();
            s7.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            let empty_err =
                super::connect_socks5(proxy_addr, super::Socks5Target::Domain("", 8333), true)
                    .await
                    .unwrap_err();
            assert!(matches!(
                empty_err,
                super::ConnectError::Socks5(super::Socks5Error::EmptyDomain)
            ));

            let oversized_domain = "a".repeat(super::SOCKS5_DOMAIN_LEN_MAX + 1);
            let oversized_err = super::connect_socks5(
                proxy_addr,
                super::Socks5Target::Domain(&oversized_domain, 8333),
                true,
            )
            .await
            .unwrap_err();
            assert!(matches!(
                oversized_err,
                super::ConnectError::Socks5(super::Socks5Error::DomainTooLong(256))
            ));

            let refused = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap_err();
            assert!(matches!(
                refused,
                super::ConnectError::Socks5(super::Socks5Error::ReplyFailed(0x05))
            ));

            let auth_fail = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap_err();
            assert!(matches!(
                auth_fail,
                super::ConnectError::Socks5(super::Socks5Error::AuthFailed(0x01))
            ));

            let no_method = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap_err();
            assert!(matches!(
                no_method,
                super::ConnectError::Socks5(super::Socks5Error::NoAcceptableAuth(0xff))
            ));

            let bad_ver = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap_err();
            assert!(matches!(
                bad_ver,
                super::ConnectError::Socks5(super::Socks5Error::BadVersion(0x04))
            ));

            let bad_method_ver = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap_err();
            assert!(matches!(
                bad_method_ver,
                super::ConnectError::Socks5(super::Socks5Error::BadVersion(0x04))
            ));

            let bad_auth_ver = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap_err();
            assert!(matches!(
                bad_auth_ver,
                super::ConnectError::Socks5(super::Socks5Error::AuthFailed(0x00))
            ));

            let bad_atyp = super::connect_socks5(proxy_addr, v4_target, true)
                .await
                .unwrap_err();
            assert!(matches!(
                bad_atyp,
                super::ConnectError::Socks5(super::Socks5Error::InvalidAddressType(0x09))
            ));

            let unexpected_userpass = super::connect_socks5(proxy_addr, v4_target, false)
                .await
                .unwrap_err();
            assert!(matches!(
                unexpected_userpass,
                super::ConnectError::Socks5(super::Socks5Error::NoAcceptableAuth(0x02))
            ));
        });

        let ((c1, t1), (c2, t2), (c3, t3), (c4, t4), (c5, t5), (c6, t6)) =
            server_thread.join().unwrap();
        let (u1, p1) = c1.unwrap();
        let (u2, p2) = c2.unwrap();
        assert_ne!(u1, u2);
        assert_ne!(p1, p2);
        assert_eq!(t1, Some((0x01, vec![198, 51, 100, 7], 8333)));
        assert_eq!(t2, Some((0x01, vec![198, 51, 100, 7], 8333)));
        assert_eq!(c3, None);
        let expected_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(t3, Some((0x04, expected_v6.octets().to_vec(), 18333)));
        assert!(c4.is_some());
        assert_eq!(t4, Some((0x03, b"node.example.invalid".to_vec(), 8333)));
        assert!(c5.is_some());
        assert_eq!(t5, Some((0x03, expected_onion.into_bytes(), 8333)));
        assert_eq!(c6, None);
        assert_eq!(t6, Some((0x01, vec![198, 51, 100, 7], 8333)));

        for code in 0x01_u8..=0x09 {
            let formatted =
                super::ConnectError::Socks5(super::Socks5Error::ReplyFailed(code)).to_string();
            assert!(formatted.contains("socks5 connect failed:"));
        }
        assert!(super::Socks5Error::BadVersion(4).to_string().contains("4"));
        assert!(
            super::Socks5Error::NoAcceptableAuth(0xff)
                .to_string()
                .contains("0xff")
        );
        assert!(
            super::Socks5Error::AuthFailed(1)
                .to_string()
                .contains("0x01")
        );
        assert!(
            super::Socks5Error::InvalidAddressType(9)
                .to_string()
                .contains("0x09")
        );
        assert!(
            super::Socks5Error::EmptyDomain
                .to_string()
                .contains("empty")
        );
        assert!(
            super::Socks5Error::DomainTooLong(256)
                .to_string()
                .contains("256")
        );
        assert!(
            super::Socks5Error::Timeout
                .to_string()
                .contains(&super::SOCKS5_CONNECT_TIMEOUT.as_secs().to_string())
        );
        let no_proxy = super::ConnectError::NoProxy.to_string();
        assert!(no_proxy.contains("SOCKS5"));
        assert!(no_proxy.contains("--proxy"));
        assert!(no_proxy.contains("--onion"));
        let network_disabled = super::ConnectError::NetworkDisabled.to_string();
        assert!(network_disabled.contains("disabled"));
        assert!(network_disabled.contains("--onlynet"));
    }

    #[test]
    fn allowed_networks_display_and_proxy_config_reachability_and_configured() {
        for (onlynet, expected) in [
            (super::AllowedNetworks::ALL, "all"),
            (
                super::AllowedNetworks {
                    ipv4: true,
                    ipv6: true,
                    onion: false,
                },
                "ipv4,ipv6",
            ),
            (
                super::AllowedNetworks {
                    ipv4: true,
                    ipv6: false,
                    onion: true,
                },
                "ipv4,onion",
            ),
            (
                super::AllowedNetworks {
                    ipv4: false,
                    ipv6: true,
                    onion: true,
                },
                "ipv6,onion",
            ),
            (
                super::AllowedNetworks {
                    ipv4: true,
                    ipv6: false,
                    onion: false,
                },
                "ipv4",
            ),
            (
                super::AllowedNetworks {
                    ipv4: false,
                    ipv6: true,
                    onion: false,
                },
                "ipv6",
            ),
            (
                super::AllowedNetworks {
                    ipv4: false,
                    ipv6: false,
                    onion: true,
                },
                "onion",
            ),
            (super::AllowedNetworks::NONE, "none"),
        ] {
            assert_eq!(onlynet.to_string(), expected);
        }

        let default_cfg = super::ProxyConfig::default();
        assert!(default_cfg.has_reachable_network());
        assert!(!default_cfg.is_configured());

        let onion_only_no_proxy = super::ProxyConfig {
            proxy: None,
            onion: None,
            onlynet: super::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        };
        assert!(!onion_only_no_proxy.has_reachable_network());
        assert!(onion_only_no_proxy.is_configured());

        let proxy_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9050));
        let onion_only_with_onion = super::ProxyConfig {
            onion: Some(proxy_addr),
            ..onion_only_no_proxy
        };
        assert!(onion_only_with_onion.has_reachable_network());
        assert!(onion_only_with_onion.is_configured());

        let proxy_only = super::ProxyConfig {
            proxy: Some(proxy_addr),
            onion: None,
            onlynet: super::AllowedNetworks::ALL,
        };
        assert!(proxy_only.has_reachable_network());
        assert!(proxy_only.is_configured());
    }

    #[test]
    fn tor_v3_utf8_boundaries_socks5_timeout_seed_onlynet_and_remote_addr_domain() {
        let utf8_62_straddling_56 = format!("{}éonion", "a".repeat(55));
        assert_eq!(utf8_62_straddling_56.len(), super::TORV3_HOST_LEN);
        assert_eq!(super::decode_tor_v3_host(&utf8_62_straddling_56), None);
        assert!(!super::is_onion_host("aaa€€a"));
        assert!(super::is_onion_host("é.onion"));

        let port = std::num::NonZeroU16::new(8333).unwrap();
        let name = super::Name::new("Node.Example.COM.").unwrap();
        let domain = super::RemoteAddr::domain(&name, port);
        assert_eq!(domain.to_string(), "node.example.com:8333");
        assert_eq!(domain.net_socket_addr(), None);
        assert_eq!(domain.socket_addr(), None);
        assert_eq!(
            domain.source_net_addr(),
            super::NetAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(domain.as_ref().to_string(), "node.example.com:8333");
        assert_eq!(domain.as_ref().to_owned_addr(), domain);
        let raw_domain = super::RemoteAddr::Domain {
            host: String::from("Node.Example.COM."),
            port,
        };
        assert_eq!(raw_domain.canonical(), domain);

        let sock = std::net::SocketAddr::from(([198, 51, 100, 9], 8333));
        let net_sock = super::NetSocketAddr::from(sock);
        let remote_sock = super::RemoteAddr::from(sock);
        assert_eq!(remote_sock, sock);
        assert_eq!(remote_sock, net_sock);
        assert_ne!(domain, sock);
        assert_ne!(domain, net_sock);
        assert_eq!(remote_sock.net_socket_addr(), Some(net_sock));
        assert_eq!(remote_sock.socket_addr(), Some(sock));
        assert_eq!(remote_sock.source_net_addr(), net_sock.addr());
        assert_eq!(remote_sock.to_string(), "198.51.100.9:8333");
        assert_eq!(remote_sock.as_ref().to_string(), "198.51.100.9:8333");
        assert_eq!(remote_sock.as_ref().to_owned_addr(), remote_sock);
        assert_eq!(
            super::RemoteAddrRef::from(net_sock).to_owned_addr(),
            remote_sock
        );
        assert_eq!(
            super::RemoteAddrRef::from(sock).to_owned_addr(),
            remote_sock
        );

        let (_machine, outbound) = crate::net_processing::HandshakeMachine::begin(
            domain.clone(),
            1_700_000_000,
            42,
            crate::tx_relay::Relay::Transactions,
        );
        let crate::net_processing::HandshakeOutbound::Version(payload) = outbound else {
            panic!("expected Version outbound");
        };
        let decoded_version =
            <crate::protocol::Version as crate::serialize::Decode>::decode(&mut payload.as_slice())
                .unwrap();
        assert_eq!(
            decoded_version.addr_recv,
            crate::protocol::Address::new(
                crate::protocol::ServiceFlags::NONE,
                std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
            )
        );

        let mut seed_answers: Vec<std::net::SocketAddr> = (1_u16..=40)
            .map(|p| std::net::SocketAddr::from(([1, 1, 1, 1], p)))
            .collect();
        let v6_a = std::net::SocketAddr::new("2606:4700:4700::1111".parse().unwrap(), 8333);
        let v6_b = std::net::SocketAddr::new("2606:4700:4700::1001".parse().unwrap(), 8333);
        seed_answers.push(v6_a);
        seed_answers.push(v6_b);
        let only_v6 = super::AllowedNetworks {
            ipv4: false,
            ipv6: true,
            onion: false,
        };
        let filtered = super::seed_order(seed_answers, only_v6, None).unwrap();
        let mut kept = dialed(filtered);
        kept.sort_unstable_by_key(|address| address.0);
        assert_eq!(kept, peer_addresses(&[v6_b, v6_a]));

        let onion_only_cfg = super::ProxyConfig {
            proxy: None,
            onion: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050))),
            onlynet: super::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        };
        let name_dest = super::Destination::Name {
            name: name.clone(),
            port,
        };
        let rejected = block_on(super::resolve_dial_plan(&name_dest, onion_only_cfg, None));
        assert!(matches!(
            rejected,
            Err(super::HandshakeError::Connect {
                ref address,
                error: super::ConnectError::NetworkDisabled,
                ..
            }) if *address == domain
        ));

        let closed_proxy = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let proxy_plan = super::DialPlan::Socks5Domain {
            proxy: closed_proxy,
            host: name.clone(),
            port,
        };
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let connect_err = block_on(super::connect_plan_for_task(
            &name_dest,
            crate::peer_manager::PeerRole::Manual,
            &proxy_plan,
            super::ProxyConfig {
                proxy: Some(closed_proxy),
                onion: None,
                onlynet: super::AllowedNetworks::ALL,
            },
            &tx,
        ));
        assert!(matches!(
            connect_err,
            Err(super::HandshakeError::Connect {
                ref address,
                error: super::ConnectError::Io(_),
                ..
            }) if *address == domain
        ));

        let silent_proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let silent_addr = silent_proxy.local_addr().unwrap();
        let accept_thread = std::thread::spawn(move || {
            let (_stream, _) = silent_proxy.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
        });
        let timeout_err = block_on(async {
            super::connect_socks5_with_timeout(
                silent_addr,
                super::Socks5Target::Domain("node.example.invalid", 8333),
                true,
                std::time::Duration::from_millis(25),
            )
            .await
            .unwrap_err()
        });
        accept_thread.join().unwrap();
        assert!(matches!(
            timeout_err,
            super::ConnectError::Socks5(super::Socks5Error::Timeout)
        ));
    }

    #[test]
    fn v2_offload_cancellation_safety_services_outbound_send_without_desync_or_leak() {
        block_on(async {
            use crate::bip324::{Bip324Cipher, Role};
            use tokio::io::AsyncWriteExt;
            let network = crate::chainparams::Network::Regtest;
            let secret = [0x42u8; crate::bip324::KEY_LEN];
            let init_cipher = Bip324Cipher::from_shared_secret(&secret, network, Role::Initiator);
            let resp_cipher = Bip324Cipher::from_shared_secret(&secret, network, Role::Responder);

            let block_payload = vec![0xab; 4_000_000];
            let expected_block = block_payload.clone();
            let mut resp_transport = crate::transport::V2Transport::new(resp_cipher);
            let block_wire = resp_transport.encode(crate::protocol::BLOCK, &block_payload);
            let block_wire_length = block_wire.len();
            let followup_wire = resp_transport.encode(
                crate::protocol::PONG,
                &0x1122_3344_5566_7788u64.to_le_bytes(),
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(&block_wire).await.unwrap();
                stream.write_all(&followup_wire).await.unwrap();

                let mut framing = crate::transport::PeerFraming::v2(Box::new(resp_transport));
                let first_out = framing.read_message(&mut stream).await.unwrap();
                let second_out = framing.read_message(&mut stream).await.unwrap();
                (first_out, second_out)
            });

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut socket = super::PeerSocket::v2(
                stream,
                Box::new(crate::transport::V2Transport::new(init_cipher)),
            );
            let budget = super::ReceiveBudget::new();
            let peer = crate::peer_manager::PeerId::new(1);
            let peer_budget = budget
                .register_peer(peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);

            loop {
                {
                    let mut recv_fut = std::pin::pin!(socket.receive_bounded(&peer_budget));
                    let polled = std::future::poll_fn(|cx| {
                        let _ = recv_fut.as_mut().poll(cx);
                        std::task::Poll::Ready(())
                    });
                    polled.await;
                }
                if matches!(
                    socket.receive_progress,
                    super::ReceiveProgress::Offloaded(_)
                ) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            assert_eq!(budget.peer_receive_bytes(peer), block_wire_length);

            tx.send(super::OwnerToConn::Send(
                crate::net_processing::PeerOutbound::Ping(0xdead_beef_cafe_babe),
                None,
            ))
            .await
            .unwrap();

            let super::ConnLoopEvent::Command(Some(super::OwnerToConn::Send(outbound, None))) =
                super::next_conn_event(&mut rx, &mut socket, &peer_budget).await
            else {
                panic!("expected outbound command while decrypt is in flight");
            };
            assert!(matches!(
                socket.receive_progress,
                super::ReceiveProgress::Offloaded(_)
            ));
            let (sent_type, _) = socket.send_peer_outbound(outbound, None).await.unwrap();
            assert_eq!(sent_type, crate::protocol::PING);

            let super::ConnLoopEvent::Incoming(Ok((block_msg, block_permit))) =
                super::next_conn_event(&mut rx, &mut socket, &peer_budget).await
            else {
                panic!("expected offloaded 4 MB block message");
            };
            assert_eq!(block_msg.msg_type(), crate::protocol::BLOCK);
            assert_eq!(block_msg.payload(), expected_block.as_slice());
            drop(block_permit);
            assert_eq!(budget.peer_receive_bytes(peer), 0);
            assert_eq!(budget.global_receive_bytes(), 0);

            let super::ConnLoopEvent::Incoming(Ok((pong_msg, pong_permit))) =
                super::next_conn_event(&mut rx, &mut socket, &peer_budget).await
            else {
                panic!("expected follow-up V2 pong message");
            };
            assert_eq!(pong_msg.msg_type(), crate::protocol::PONG);
            assert_eq!(pong_msg.payload(), &0x1122_3344_5566_7788u64.to_le_bytes());
            drop(pong_permit);

            let (second_type, _) = socket
                .send_peer_outbound(crate::net_processing::PeerOutbound::SendHeaders, None)
                .await
                .unwrap();
            assert_eq!(second_type, crate::protocol::SENDHEADERS);

            let (first_out, second_out) = peer_task.await.unwrap();
            assert_eq!(first_out.msg_type(), crate::protocol::PING);
            assert_eq!(first_out.payload(), &0xdead_beef_cafe_babeu64.to_le_bytes());
            assert_eq!(second_out.msg_type(), crate::protocol::SENDHEADERS);
            assert!(second_out.payload().is_empty());
            assert_eq!(budget.peer_receive_bytes(peer), 0);
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn v2_offload_disconnect_holds_permit_until_detached_decrypt_ends() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (release, gate) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || gate.recv());
            use crate::bip324::{Bip324Cipher, Role};
            use tokio::io::AsyncWriteExt;
            let network = crate::chainparams::Network::Regtest;
            let secret = [0x24u8; crate::bip324::KEY_LEN];
            let init_cipher = Bip324Cipher::from_shared_secret(&secret, network, Role::Initiator);
            let resp_cipher = Bip324Cipher::from_shared_secret(&secret, network, Role::Responder);

            let mut resp_transport = crate::transport::V2Transport::new(resp_cipher);
            let block_wire = resp_transport.encode(crate::protocol::BLOCK, &vec![0xcd; 4_000_000]);

            let block_wire_length = block_wire.len();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = stream.write_all(&block_wire).await;
            });

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut socket = super::PeerSocket::v2(
                stream,
                Box::new(crate::transport::V2Transport::new(init_cipher)),
            );
            let budget = super::ReceiveBudget::new();
            let peer = crate::peer_manager::PeerId::new(2);
            let peer_budget = budget
                .register_peer(peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);

            loop {
                {
                    let mut recv_fut = std::pin::pin!(socket.receive_bounded(&peer_budget));
                    let polled = std::future::poll_fn(|cx| {
                        let _ = recv_fut.as_mut().poll(cx);
                        std::task::Poll::Ready(())
                    });
                    polled.await;
                }
                if matches!(
                    socket.receive_progress,
                    super::ReceiveProgress::Offloaded(_)
                ) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            assert_eq!(budget.peer_receive_bytes(peer), block_wire_length);

            tx.send(super::OwnerToConn::Disconnect).await.unwrap();
            let event = super::next_conn_event(&mut rx, &mut socket, &peer_budget).await;
            assert!(matches!(
                event,
                super::ConnLoopEvent::Command(Some(super::OwnerToConn::Disconnect))
            ));
            drop(socket);
            drop(peer_budget);
            peer_task.await.unwrap();

            assert_eq!(budget.peer_receive_bytes(peer), block_wire_length);
            assert_eq!(budget.tracked_peers(), 1);

            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();

            assert_eq!(budget.tracked_peers(), 0);
            assert_eq!(budget.peer_receive_bytes(peer), 0);
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn v1_large_payload_offload_checks_valid_and_corrupted_frames_and_releases_permits() {
        block_on(async {
            use tokio::io::AsyncWriteExt;
            let network = crate::chainparams::Network::Regtest;
            let valid_payload = vec![0x55; 131_072];
            let valid_frame =
                crate::transport::encode(network, crate::protocol::BLOCK, &valid_payload);
            let mut bad_frame =
                crate::transport::encode(network, crate::protocol::BLOCK, &valid_payload);
            let last = bad_frame.len() - 1;
            bad_frame[last] ^= 0xff;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(&valid_frame).await.unwrap();
                stream.write_all(&bad_frame).await.unwrap();
            });

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut socket = super::PeerSocket::v1(stream, network);
            let budget = super::ReceiveBudget::new();
            let peer = crate::peer_manager::PeerId::new(3);
            let peer_budget = budget
                .register_peer(peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;

            let (msg, permit) = socket.receive_bounded(&peer_budget).await.unwrap();
            assert_eq!(msg.msg_type(), crate::protocol::BLOCK);
            assert_eq!(msg.payload(), valid_payload.as_slice());
            assert_eq!(permit.bytes(), msg.wire_length());
            drop(permit);
            assert_eq!(budget.peer_receive_bytes(peer), 0);

            let err = socket.receive_bounded(&peer_budget).await.unwrap_err();
            assert!(matches!(
                err,
                super::ReceiveError::Transport(crate::transport::Error::BadChecksum)
            ));
            assert_eq!(budget.peer_receive_bytes(peer), 0);
            assert_eq!(budget.global_receive_bytes(), 0);
            peer_task.await.unwrap();
        });
    }

    #[test]
    fn v2_large_decoy_offload_releases_permit_and_delivers_next_genuine_message() {
        block_on(async {
            use crate::bip324::{Bip324Cipher, PacketKind, Role};
            use tokio::io::AsyncWriteExt;
            let network = crate::chainparams::Network::Regtest;
            let secret = [0x99u8; crate::bip324::KEY_LEN];
            let init_cipher = Bip324Cipher::from_shared_secret(&secret, network, Role::Initiator);
            let mut resp_cipher =
                Bip324Cipher::from_shared_secret(&secret, network, Role::Responder);

            let decoy_contents = vec![0xee; 131_072];
            let mut wire = vec![0u8; decoy_contents.len() + crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&decoy_contents, &[], PacketKind::Decoy, &mut wire)
                .unwrap();
            let mut resp_transport = crate::transport::V2Transport::new(resp_cipher);
            let verack = resp_transport.encode(crate::protocol::VERACK, &[]);
            wire.extend_from_slice(&verack);

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(&wire).await.unwrap();
            });

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut socket = super::PeerSocket::v2(
                stream,
                Box::new(crate::transport::V2Transport::new(init_cipher)),
            );
            let budget = super::ReceiveBudget::new();
            let peer = crate::peer_manager::PeerId::new(4);
            let peer_budget = budget
                .register_peer(peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;

            let (msg, permit) = socket.receive_bounded(&peer_budget).await.unwrap();
            assert_eq!(msg.msg_type(), crate::protocol::VERACK);
            assert!(msg.payload().is_empty());
            assert_eq!(permit.bytes(), verack.len());
            drop(permit);
            assert_eq!(budget.peer_receive_bytes(peer), 0);
            assert_eq!(budget.global_receive_bytes(), 0);
            peer_task.await.unwrap();
        });
    }

    #[test]
    fn v2_post_handshake_decoy_flood_disconnects_and_releases_permits() {
        block_on(async {
            use crate::bip324::{Bip324Cipher, PacketKind, Role};
            use tokio::io::AsyncWriteExt;
            let network = crate::chainparams::Network::Regtest;
            let secret = [0x88u8; crate::bip324::KEY_LEN];
            let init_cipher = Bip324Cipher::from_shared_secret(&secret, network, Role::Initiator);
            let mut resp_cipher =
                Bip324Cipher::from_shared_secret(&secret, network, Role::Responder);

            let mut wire = Vec::new();
            for index in 0..crate::transport::V2_CONSECUTIVE_DECOYS_MAX {
                let payload_len = if index == 0 {
                    super::OFFLOAD_PAYLOAD_BYTES_MIN
                } else {
                    16
                };
                let contents = vec![0xdd; payload_len];
                let mut packet = vec![0u8; contents.len() + crate::bip324::PACKET_EXPANSION];
                resp_cipher
                    .encrypt(&contents, &[], PacketKind::Decoy, &mut packet)
                    .unwrap();
                wire.extend_from_slice(&packet);
            }
            let mut verack_contents = Vec::with_capacity(1 + crate::protocol::MESSAGE_TYPE_SIZE);
            verack_contents.push(0);
            verack_contents.extend_from_slice(crate::protocol::VERACK.as_bytes());
            let mut verack = vec![0u8; verack_contents.len() + crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&verack_contents, &[], PacketKind::Genuine, &mut verack)
                .unwrap();
            wire.extend_from_slice(&verack);

            let mut post_reset_decoy = vec![0u8; 16 + crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&[0xde; 16], &[], PacketKind::Decoy, &mut post_reset_decoy)
                .unwrap();
            wire.extend_from_slice(&post_reset_decoy);

            let mut second_verack =
                vec![0u8; verack_contents.len() + crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(
                    &verack_contents,
                    &[],
                    PacketKind::Genuine,
                    &mut second_verack,
                )
                .unwrap();
            wire.extend_from_slice(&second_verack);

            let mut flood = Vec::new();
            let mut resp_cipher_for_flood = Bip324Cipher::from_shared_secret(
                &[0x77u8; crate::bip324::KEY_LEN],
                network,
                Role::Responder,
            );
            let init_cipher_for_flood = Bip324Cipher::from_shared_secret(
                &[0x77u8; crate::bip324::KEY_LEN],
                network,
                Role::Initiator,
            );
            for index in 0..=crate::transport::V2_CONSECUTIVE_DECOYS_MAX {
                let payload_len =
                    if index == 0 || index == crate::transport::V2_CONSECUTIVE_DECOYS_MAX {
                        super::OFFLOAD_PAYLOAD_BYTES_MIN
                    } else {
                        16
                    };
                let contents = vec![0xcc; payload_len];
                let mut packet = vec![0u8; contents.len() + crate::bip324::PACKET_EXPANSION];
                resp_cipher_for_flood
                    .encrypt(&contents, &[], PacketKind::Decoy, &mut packet)
                    .unwrap();
                flood.extend_from_slice(&packet);
            }

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(&wire).await.unwrap();
                let (mut flood_stream, _) = listener.accept().await.unwrap();
                let _ = flood_stream.write_all(&flood).await;
            });

            let budget = super::ReceiveBudget::new();
            let peer = crate::peer_manager::PeerId::new(5);
            let peer_budget = budget
                .register_peer(peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;

            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut socket = super::PeerSocket::v2(
                stream,
                Box::new(crate::transport::V2Transport::new(init_cipher)),
            );
            let (msg, permit) = socket.receive_bounded(&peer_budget).await.unwrap();
            assert_eq!(msg.msg_type(), crate::protocol::VERACK);
            drop(permit);
            let (msg, permit) = socket.receive_bounded(&peer_budget).await.unwrap();
            assert_eq!(msg.msg_type(), crate::protocol::VERACK);
            drop(permit);
            assert_eq!(budget.peer_receive_bytes(peer), 0);

            let flood_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut flood_socket = super::PeerSocket::v2(
                flood_stream,
                Box::new(crate::transport::V2Transport::new(init_cipher_for_flood)),
            );
            let err = flood_socket
                .receive_bounded(&peer_budget)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                super::ReceiveError::Transport(crate::transport::Error::TooManyDecoys)
            ));
            assert_eq!(budget.peer_receive_bytes(peer), 0);
            assert_eq!(budget.global_receive_bytes(), 0);
            peer_task.await.unwrap();
        });
    }

    #[test]
    fn net_addr_tagged_codec_round_trips_exact_bytes_and_canonicalizes_ipv6() {
        let v4 = super::NetAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7));
        let v6 = super::NetAddr::V6(std::net::Ipv6Addr::new(
            0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
        ));
        let tor = super::NetAddr::TorV3([0xab_u8; super::TORV3_PUBKEY_LEN]);

        assert_eq!(v4.encoded_tagged_len(), super::NetAddr::ENCODED_IPV4_LEN);
        assert_eq!(v6.encoded_tagged_len(), super::NetAddr::ENCODED_IPV6_LEN);
        assert_eq!(tor.encoded_tagged_len(), super::NetAddr::ENCODED_TORV3_LEN);

        let mut buf = Vec::new();
        v4.encode_tagged(&mut buf);
        v6.encode_tagged(&mut buf);
        tor.encode_tagged(&mut buf);
        let mut expected = vec![4, 198, 51, 100, 7];
        expected.extend_from_slice(&[
            6, 0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ]);
        expected.push(8);
        expected.extend_from_slice(&[0xab; 32]);
        assert_eq!(buf, expected);
        buf.push(0xee);

        let mut cursor = buf.as_slice();
        assert_eq!(super::NetAddr::decode_tagged(&mut cursor), Ok(v4));
        assert_eq!(super::NetAddr::decode_tagged(&mut cursor), Ok(v6));
        assert_eq!(super::NetAddr::decode_tagged(&mut cursor), Ok(tor));
        assert_eq!(cursor, &[0xee]);

        let mapped = std::net::Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped();
        let mut mapped_wire = vec![super::NetAddr::KIND_IPV6];
        mapped_wire.extend_from_slice(&mapped.octets());
        let mut mapped_cursor = mapped_wire.as_slice();
        assert_eq!(super::NetAddr::decode_tagged(&mut mapped_cursor), Ok(v4));
        assert!(mapped_cursor.is_empty());
    }

    #[test]
    fn net_addr_tagged_decode_rejects_truncation_and_unknown_kinds() {
        let mut empty = &[][..];
        assert_eq!(
            super::NetAddr::decode_tagged(&mut empty),
            Err(super::TaggedDecodeError::TooShort)
        );

        let mut unknown = &[99_u8][..];
        assert_eq!(
            super::NetAddr::decode_tagged(&mut unknown),
            Err(super::TaggedDecodeError::InvalidKind(99))
        );

        let mut short_v4 = &[super::NetAddr::KIND_IPV4, 1, 2, 3][..];
        assert_eq!(
            super::NetAddr::decode_tagged(&mut short_v4),
            Err(super::TaggedDecodeError::TooShort)
        );

        let mut short_v6 = vec![super::NetAddr::KIND_IPV6];
        short_v6.extend_from_slice(&[1_u8; 15]);
        let mut short_v6_cursor = short_v6.as_slice();
        assert_eq!(
            super::NetAddr::decode_tagged(&mut short_v6_cursor),
            Err(super::TaggedDecodeError::TooShort)
        );

        let mut short_tor = vec![super::NetAddr::KIND_TORV3];
        short_tor.extend_from_slice(&[2_u8; super::TORV3_PUBKEY_LEN - 1]);
        let mut short_tor_cursor = short_tor.as_slice();
        assert_eq!(
            super::NetAddr::decode_tagged(&mut short_tor_cursor),
            Err(super::TaggedDecodeError::TooShort)
        );
    }

    #[test]
    fn a_dial_plan_leaves_out_banned_addresses() {
        let peer = |text: &str| super::PeerAddress::new(text.parse().unwrap()).unwrap();
        let banned = |text| crate::ban::BanTarget::parse(text).unwrap().subnet();
        let plan = || {
            super::DialPlan::Addresses(super::Addresses {
                before: vec![peer("1.1.1.1:1"), peer("2.2.2.2:1")],
                last: peer("3.3.3.3:1"),
            })
        };
        let left = |bans: &[crate::ban::Subnet]| match plan().without(bans).unwrap() {
            super::DialPlan::Addresses(addresses) => addresses.into_vec(),
            super::DialPlan::Socks5Domain { .. } => panic!("the plan has addresses"),
        };
        assert_eq!(left(&[]).len(), 3);
        assert_eq!(
            left(&[banned("3.3.3.0/24"), banned("1.1.1.1")]),
            [peer("2.2.2.2:1")]
        );
        assert!(matches!(
            plan().without(&[banned("0.0.0.0/0")]),
            Err(super::HandshakeError::Lookup(super::LookupError::Banned))
        ));
        let domain = super::DialPlan::Socks5Domain {
            proxy: "127.0.0.1:9050".parse().unwrap(),
            host: super::Name::new("name.test").unwrap(),
            port: std::num::NonZeroU16::MIN,
        };
        assert!(matches!(
            domain.without(&[banned("0.0.0.0/0")]),
            Ok(super::DialPlan::Socks5Domain { .. })
        ));
    }

    async fn check_buffered_burst_and_cancelled_receive(
        socket_from: impl FnOnce(tokio::net::TcpStream) -> super::PeerSocket,
        mut peer_framing: crate::transport::PeerFraming,
        decoys: &[u8],
    ) {
        use tokio::io::AsyncWriteExt;
        const ROUNDS_COUNT: u64 = 150;
        let inv_payload = [0x33; 37];
        let split_nonce = 0x1122_3344_5566_7788u64.to_le_bytes();
        let sent_nonce = 0x99aa_bbcc_ddee_ff00u64;

        let mut wire = decoys.to_vec();
        for round in 0..ROUNDS_COUNT {
            wire.extend_from_slice(&peer_framing.encode(crate::protocol::INV, &inv_payload));
            wire.extend_from_slice(
                &peer_framing.encode(crate::protocol::PING, &round.to_le_bytes()),
            );
        }
        assert!(wire.len() > super::PEER_READ_BUF_CAPACITY);
        let split = peer_framing.encode(crate::protocol::PING, &split_nonce);
        let (split_head, split_tail) = split.split_at(split.len() - 1);
        wire.extend_from_slice(split_head);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer_stream, _) = listener.accept().await.unwrap();
        peer_stream.write_all(&wire).await.unwrap();

        let mut socket = socket_from(stream);
        let budget = super::ReceiveBudget::new();
        let peer = crate::peer_manager::PeerId::new(11);
        let peer_budget = budget
            .register_peer(peer, crate::peer_manager::PeerRole::OutboundFull)
            .await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);

        for round in 0..ROUNDS_COUNT {
            let ping_payload = round.to_le_bytes();
            for (msg_type, payload) in [
                (crate::protocol::INV, inv_payload.as_slice()),
                (crate::protocol::PING, ping_payload.as_slice()),
            ] {
                let super::ConnLoopEvent::Incoming(Ok((message, permit))) =
                    super::next_conn_event(&mut rx, &mut socket, &peer_budget).await
                else {
                    panic!("expected a burst message in round {round}");
                };
                assert_eq!(message.msg_type(), msg_type);
                assert_eq!(message.payload(), payload);
                drop(permit);
            }
        }

        let outbound = {
            let mut event =
                std::pin::pin!(super::next_conn_event(&mut rx, &mut socket, &peer_budget));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(event.as_mut().poll(&mut cx).is_pending());
            tx.send(super::OwnerToConn::Send(
                crate::net_processing::PeerOutbound::Ping(sent_nonce),
                None,
            ))
            .await
            .unwrap();
            let super::ConnLoopEvent::Command(Some(super::OwnerToConn::Send(outbound, None))) =
                event.await
            else {
                panic!("expected the command to cancel the pending receive");
            };
            outbound
        };
        assert!(matches!(
            socket.receive_progress,
            super::ReceiveProgress::Payload(_)
        ));
        assert_eq!(budget.peer_receive_bytes(peer), split.len());
        let (sent_type, _) = socket.send_peer_outbound(outbound, None).await.unwrap();
        assert_eq!(sent_type, crate::protocol::PING);

        peer_stream.write_all(split_tail).await.unwrap();
        let super::ConnLoopEvent::Incoming(Ok((message, permit))) =
            super::next_conn_event(&mut rx, &mut socket, &peer_budget).await
        else {
            panic!("expected the split message after the cancelled receive");
        };
        assert_eq!(message.msg_type(), crate::protocol::PING);
        assert_eq!(message.payload(), split_nonce);
        drop(permit);
        assert_eq!(budget.peer_receive_bytes(peer), 0);
        assert_eq!(budget.global_receive_bytes(), 0);

        let sent = peer_framing.read_message(&mut peer_stream).await.unwrap();
        assert_eq!(sent.msg_type(), crate::protocol::PING);
        assert_eq!(sent.payload(), sent_nonce.to_le_bytes());
    }

    #[test]
    fn peer_socket_v1_reads_a_buffered_burst_and_resumes_after_a_cancelled_receive() {
        let network = crate::chainparams::Network::Regtest;
        block_on(check_buffered_burst_and_cancelled_receive(
            |stream| super::PeerSocket::v1(stream, network),
            crate::transport::PeerFraming::v1(network),
            &[],
        ));
    }

    #[test]
    fn peer_socket_v2_reads_a_buffered_burst_and_resumes_after_a_cancelled_receive() {
        use crate::bip324::{Bip324Cipher, PacketKind, Role};
        let network = crate::chainparams::Network::Regtest;
        let cipher =
            |role| Bip324Cipher::from_shared_secret(&[0x61; crate::bip324::KEY_LEN], network, role);
        let mut peer_cipher = cipher(Role::Responder);
        let mut decoys = Vec::new();
        for _ in 0..3 {
            let mut decoy = [0; 16 + crate::bip324::PACKET_EXPANSION];
            peer_cipher
                .encrypt(&[0xde; 16], &[], PacketKind::Decoy, &mut decoy)
                .unwrap();
            decoys.extend_from_slice(&decoy);
        }
        let transport = |cipher| Box::new(crate::transport::V2Transport::new(cipher));
        block_on(check_buffered_burst_and_cancelled_receive(
            |stream| super::PeerSocket::v2(stream, transport(cipher(Role::Initiator))),
            crate::transport::PeerFraming::v2(transport(peer_cipher)),
            &decoys,
        ));
    }

    #[test]
    fn peer_socket_v1_and_v2_handshake_carryover_into_receive_bounded() {
        block_on(async {
            use crate::bip324::{Bip324Cipher, PacketKind, Role};
            use tokio::io::AsyncWriteExt;
            let network = crate::chainparams::Network::Regtest;

            let mut v1_enc = crate::transport::PeerFraming::v1(network);
            let mut v1_wire = v1_enc.encode(crate::protocol::VERACK, &[]);
            v1_wire.extend_from_slice(&v1_enc.encode(
                crate::protocol::PING,
                &0x0102_0304_0506_0708u64.to_le_bytes(),
            ));
            v1_wire.extend_from_slice(&v1_enc.encode(crate::protocol::INV, &[0xaa; 37]));
            let v1_after_verack = v1_wire[crate::transport::MESSAGE_HEADER_SIZE..].to_vec();

            let v1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let v1_addr = v1_listener.local_addr().unwrap();
            let v1_peer = tokio::spawn(async move {
                let (mut stream, _) = v1_listener.accept().await.unwrap();
                stream.write_all(&v1_wire).await.unwrap();
            });
            let v1_stream = tokio::net::TcpStream::connect(v1_addr).await.unwrap();
            let mut v1_socket = super::PeerSocket::v1(v1_stream, network);
            let v1_handshake = v1_socket.receive().await.unwrap();
            assert_eq!(v1_handshake.msg_type(), crate::protocol::VERACK);
            assert_eq!(v1_socket.stream.buffer(), v1_after_verack);

            let budget = super::ReceiveBudget::new();
            let v1_budget = budget
                .register_peer(
                    crate::peer_manager::PeerId::new(13),
                    crate::peer_manager::PeerRole::OutboundFull,
                )
                .await;
            let (v1_ping, p1) = v1_socket.receive_bounded(&v1_budget).await.unwrap();
            assert_eq!(v1_ping.msg_type(), crate::protocol::PING);
            assert_eq!(v1_ping.payload(), &0x0102_0304_0506_0708u64.to_le_bytes());
            drop(p1);
            let (v1_inv, p2) = v1_socket.receive_bounded(&v1_budget).await.unwrap();
            assert_eq!(v1_inv.msg_type(), crate::protocol::INV);
            assert_eq!(v1_inv.payload(), &[0xaa; 37]);
            drop(p2);
            v1_peer.await.unwrap();

            let secret = [0x77u8; crate::bip324::KEY_LEN];
            let init_cipher = Bip324Cipher::from_shared_secret(&secret, network, Role::Initiator);
            let mut resp_cipher =
                Bip324Cipher::from_shared_secret(&secret, network, Role::Responder);
            let mut decoy = vec![0u8; 4 + crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(b"dec1", &[], PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut resp_transport = crate::transport::V2Transport::new(resp_cipher);
            let verack_wire = resp_transport.encode(crate::protocol::VERACK, &[]);
            let ping_wire = resp_transport.encode(
                crate::protocol::PING,
                &0x8877_6655_4433_2211u64.to_le_bytes(),
            );
            let inv_wire = resp_transport.encode(crate::protocol::INV, &[0xbb; 37]);

            let mut init_transport = crate::transport::V2Transport::new(init_cipher);
            let mut unread = Vec::new();
            unread.extend_from_slice(&decoy);
            unread.extend_from_slice(&verack_wire);
            unread.extend_from_slice(&ping_wire[..5]);
            init_transport.push_unread(&unread);

            let mut v2_tail = ping_wire[5..].to_vec();
            v2_tail.extend_from_slice(&inv_wire);

            let v2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let v2_addr = v2_listener.local_addr().unwrap();
            let v2_peer = tokio::spawn(async move {
                let (mut stream, _) = v2_listener.accept().await.unwrap();
                stream.write_all(&v2_tail).await.unwrap();
            });
            let v2_stream = tokio::net::TcpStream::connect(v2_addr).await.unwrap();
            let mut v2_socket = super::PeerSocket::v2(v2_stream, Box::new(init_transport));
            let v2_handshake = v2_socket.receive().await.unwrap();
            assert_eq!(v2_handshake.msg_type(), crate::protocol::VERACK);

            let v2_budget = budget
                .register_peer(
                    crate::peer_manager::PeerId::new(14),
                    crate::peer_manager::PeerRole::OutboundFull,
                )
                .await;
            let (v2_ping, p3) = v2_socket.receive_bounded(&v2_budget).await.unwrap();
            assert_eq!(v2_ping.msg_type(), crate::protocol::PING);
            assert_eq!(v2_ping.payload(), &0x8877_6655_4433_2211u64.to_le_bytes());
            assert_eq!(v2_socket.stream.buffer(), inv_wire);
            drop(p3);
            let (v2_inv, p4) = v2_socket.receive_bounded(&v2_budget).await.unwrap();
            assert_eq!(v2_inv.msg_type(), crate::protocol::INV);
            assert_eq!(v2_inv.payload(), &[0xbb; 37]);
            drop(p4);
            v2_peer.await.unwrap();
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn sendpackages_is_negotiated_on_tx_relay_and_omitted_on_block_relay() {
        use crate::serialize::Encode;
        let tx_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tx_addr = tx_listener.local_addr().unwrap();
        let tx_peer = std::thread::spawn(move || {
            let (mut stream, _) = tx_listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_frame(&mut stream);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERSION_FRAME))
                .unwrap();
            read_empty(&mut stream, crate::protocol::WTXIDRELAY);
            read_empty(&mut stream, crate::protocol::SENDADDRV2);
            read_sendpackages_v1(&mut stream);
            read_empty(&mut stream, crate::protocol::VERACK);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::WTXIDRELAY_FRAME))
                .unwrap();
            let mut sp_payload = Vec::new();
            crate::protocol::SendPackages::V1.encode(&mut sp_payload);
            let sp_frame = crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::SENDPACKAGES,
                &sp_payload,
            );
            stream.write_all(&sp_frame).unwrap();
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
                .unwrap();
            let _ = read_message(&mut stream);
        });

        let tx_event = block_on(async {
            let (cmd_tx, mut rx, handle) = spawn_test_connection(tx_addr, super::Transport::V1Only);
            let event = rx.recv().await.unwrap();
            let _ = cmd_tx.send(super::OwnerToConn::Disconnect).await;
            handle.await.unwrap();
            event
        });
        tx_peer.join().unwrap();
        assert!(
            matches!(
                tx_event,
                super::ConnToOwner::Connected {
                    tx_relay: crate::tx_relay::PeerProtocol::WtxidPackagesV1,
                    ..
                }
            ),
            "{tx_event:?}"
        );

        let block_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let block_addr = block_listener.local_addr().unwrap();
        let block_peer = std::thread::spawn(move || {
            let (mut stream, _) = block_listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_frame(&mut stream);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERSION_FRAME))
                .unwrap();
            read_empty(&mut stream, crate::protocol::WTXIDRELAY);
            read_empty(&mut stream, crate::protocol::SENDADDRV2);
            read_empty(&mut stream, crate::protocol::VERACK);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::WTXIDRELAY_FRAME))
                .unwrap();
            let mut sp_payload = Vec::new();
            crate::protocol::SendPackages::V1.encode(&mut sp_payload);
            let sp_frame = crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::SENDPACKAGES,
                &sp_payload,
            );
            stream.write_all(&sp_frame).unwrap();
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
                .unwrap();
            let _ = read_message(&mut stream);
        });

        let block_event = block_on(async {
            let (to_owner, mut rx) = tokio::sync::mpsc::channel(64);
            let (cmd_tx, handle) = super::spawn_connection(
                crate::peer_manager::PeerId::new(2),
                destination(block_addr),
                crate::peer_manager::PeerRole::BlockRelayOnly,
                crate::tx_relay::Relay::Transactions,
                crate::chainparams::Network::Regtest,
                super::Transport::V1Only,
                super::ProxyConfig::default(),
                crate::protocol::ServiceFlags::NONE,
                0,
                Vec::new(),
                to_owner,
                super::ReceiveBudget::new(),
            );
            let event = rx.recv().await.unwrap();
            let _ = cmd_tx.send(super::OwnerToConn::Disconnect).await;
            handle.await.unwrap();
            event
        });
        block_peer.join().unwrap();
        assert!(
            matches!(
                block_event,
                super::ConnToOwner::Connected {
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    ..
                }
            ),
            "{block_event:?}"
        );
    }

    #[test]
    fn sendpackages_is_omitted_on_wire_when_peer_sets_relay_false() {
        use crate::serialize::Encode;

        let make_relay_false_version = |addr: std::net::SocketAddr, nonce: u64| {
            let ver = crate::net_processing::our_version(
                super::NetSocketAddr::from(addr),
                1_700_000_000,
                nonce,
                crate::tx_relay::Relay::BlocksOnly,
                crate::protocol::ServiceFlags::NETWORK_WITNESS,
                0,
            );
            assert!(!ver.relay());
            let mut payload = Vec::new();
            ver.encode(&mut payload);
            crate::transport::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::VERSION,
                &payload,
            )
        };
        let mut sp_payload = Vec::new();
        crate::protocol::SendPackages::V1.encode(&mut sp_payload);
        let sp_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::SENDPACKAGES,
            &sp_payload,
        );

        let outbound_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let outbound_addr = outbound_listener.local_addr().unwrap();
        let outbound_ver_frame = make_relay_false_version(outbound_addr, 0x4444);
        let outbound_sp_frame = sp_frame.clone();
        let outbound_peer = std::thread::spawn(move || {
            let (mut stream, _) = outbound_listener.accept().unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            read_frame(&mut stream);
            stream.write_all(&outbound_ver_frame).unwrap();
            read_empty(&mut stream, crate::protocol::WTXIDRELAY);
            read_empty(&mut stream, crate::protocol::SENDADDRV2);
            read_empty(&mut stream, crate::protocol::VERACK);
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::WTXIDRELAY_FRAME))
                .unwrap();
            stream.write_all(&outbound_sp_frame).unwrap();
            stream
                .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
                .unwrap();
            let _ = read_message(&mut stream);
        });

        let outbound_event = block_on(async {
            let (cmd_tx, mut rx, handle) =
                spawn_test_connection(outbound_addr, super::Transport::V1Only);
            let event = rx.recv().await.unwrap();
            let _ = cmd_tx.send(super::OwnerToConn::Disconnect).await;
            handle.await.unwrap();
            event
        });
        outbound_peer.join().unwrap();
        assert!(
            matches!(
                outbound_event,
                super::ConnToOwner::Connected {
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    ..
                }
            ),
            "{outbound_event:?}"
        );

        let inbound_event = block_on(async {
            let listener = super::listen_p2p("127.0.0.1:0".parse().unwrap()).unwrap();
            let listen_addr = listener.local_addr().unwrap();
            let inbound_ver_frame = make_relay_false_version(listen_addr, 0x5555);
            let inbound_sp_frame = sp_frame;
            let client = std::thread::spawn(move || {
                let mut stream = std::net::TcpStream::connect(listen_addr).unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                stream.write_all(&inbound_ver_frame).unwrap();
                let our_ver = read_message(&mut stream);
                assert_eq!(our_ver.msg_type(), crate::protocol::VERSION);
                read_empty(&mut stream, crate::protocol::WTXIDRELAY);
                read_empty(&mut stream, crate::protocol::SENDADDRV2);
                read_empty(&mut stream, crate::protocol::VERACK);
                stream
                    .write_all(&crate::fixtures::hex(crate::fixtures::WTXIDRELAY_FRAME))
                    .unwrap();
                stream.write_all(&inbound_sp_frame).unwrap();
                stream
                    .write_all(&crate::fixtures::hex(crate::fixtures::VERACK_FRAME))
                    .unwrap();
                stream
            });
            let (stream, peer_addr) = listener.accept().await.unwrap();
            let (to_owner, mut rx) = tokio::sync::mpsc::channel(64);
            let (cmd_tx, handle) = super::spawn_inbound_connection(
                crate::peer_manager::PeerId::new(11),
                stream,
                peer_addr,
                crate::tx_relay::Relay::Transactions,
                crate::chainparams::Network::Regtest,
                super::Transport::V2FallbackV1,
                crate::protocol::ServiceFlags::NONE,
                0,
                to_owner,
                super::ReceiveBudget::new(),
            );
            let event = rx.recv().await.unwrap();
            let _ = cmd_tx.send(super::OwnerToConn::Disconnect).await;
            handle.await.unwrap();
            let _client_stream = client.join().unwrap();
            event
        });
        assert!(
            matches!(
                inbound_event,
                super::ConnToOwner::Connected {
                    tx_relay: crate::tx_relay::PeerProtocol::Wtxid,
                    ..
                }
            ),
            "{inbound_event:?}"
        );
    }

    #[test]
    fn proof_send_budget_enforces_per_peer_and_global_bounds_and_unblocks_on_drop_or_close() {
        block_on(async {
            let budget = super::OutboundSendBudget::new();
            let peer_a = crate::peer_manager::PeerId::new(1);
            let peer_b = crate::peer_manager::PeerId::new(2);
            let (tx_a, _rx_a) = tokio::sync::mpsc::channel(4);
            let (tx_b, rx_b) = tokio::sync::mpsc::channel(4);

            let half = super::UPROOF_QUEUED_BYTES_PER_PEER_MAX / 2;
            let p1 = budget
                .acquire_uproof_unless_closed(peer_a, half, &tx_a)
                .await
                .unwrap();
            let p2 = budget
                .acquire_uproof_unless_closed(peer_a, half, &tx_a)
                .await
                .unwrap();
            assert!(!format!("{p1:?}").is_empty());
            assert_eq!(
                budget.peer_queued_bytes(peer_a),
                super::UPROOF_QUEUED_BYTES_PER_PEER_MAX
            );
            assert_eq!(
                budget.global_queued_bytes(),
                super::UPROOF_QUEUED_BYTES_PER_PEER_MAX
            );

            let budget_wait = budget.clone();
            let tx_a_wait = tx_a.clone();
            let waiter = tokio::spawn(async move {
                budget_wait
                    .acquire_uproof_unless_closed(peer_a, 1024, &tx_a_wait)
                    .await
            });
            tokio::task::yield_now().await;
            assert!(!waiter.is_finished());

            drop(p1);
            let mut p3 = waiter.await.unwrap().expect("waiter unblocked after drop");
            assert_eq!(budget.peer_queued_bytes(peer_a), half + 1024);
            p3.shrink(512);
            assert_eq!(p3.bytes(), 512);
            assert_eq!(budget.peer_queued_bytes(peer_a), half + 512);
            assert_eq!(budget.global_queued_bytes(), half + 512);
            drop(p2);
            drop(p3);
            assert_eq!(budget.peer_queued_bytes(peer_a), 0);
            assert_eq!(budget.global_queued_bytes(), 0);

            let global_permits = budget.fill_bulk(10);
            assert_eq!(
                budget.global_queued_bytes(),
                super::OUTBOUND_BULK_BYTES_GLOBAL_MAX
            );

            let budget_close = budget.clone();
            let close_waiter = tokio::spawn(async move {
                budget_close
                    .acquire_uproof_unless_closed(peer_b, 512, &tx_b)
                    .await
            });
            tokio::task::yield_now().await;
            assert!(!close_waiter.is_finished());
            drop(rx_b);
            assert!(close_waiter.await.unwrap().is_none());

            drop(global_permits);
            assert_eq!(budget.global_queued_bytes(), 0);
        });
    }

    #[test]
    fn stalled_bulk_peers_cannot_take_the_reply_lane_of_other_peers() {
        let budget = super::OutboundSendBudget::new();
        let block_size = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
        let honest_peer = crate::peer_manager::PeerId::new(1_000);
        let stalled = budget.fill_bulk(0);
        assert!(budget.try_acquire(honest_peer, block_size).is_none());

        let mut replies = Vec::new();
        for peer in 1_000..1_000 + crate::p2p_bounds::PEERS_COUNT_MAX as u64 {
            let peer_id = crate::peer_manager::PeerId::new(peer);
            replies.push(
                budget
                    .try_acquire(peer_id, super::OUTBOUND_REPLY_BYTES_PER_PEER_MAX)
                    .expect("each peer owns its reply lane"),
            );
            assert!(budget.try_acquire(peer_id, 1).is_none());
        }
        assert_eq!(
            budget.global_queued_bytes(),
            super::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX
        );

        drop(stalled);
        let block = budget
            .try_acquire(honest_peer, block_size)
            .expect("bulk bytes are free again");
        assert_eq!(
            budget.peer_queued_bytes(honest_peer),
            super::OUTBOUND_REPLY_BYTES_PER_PEER_MAX + block_size
        );
        drop(block);
        drop(replies);
        assert_eq!(budget.peer_queued_bytes(honest_peer), 0);
        assert_eq!(budget.global_queued_bytes(), 0);
    }

    #[test]
    fn outbound_send_budget_caps_stalled_peer_and_serves_honest_peer() {
        block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let budget = super::OutboundSendBudget::new();
            let receive_budget = super::ReceiveBudget::new();
            let (to_owner_tx, mut to_owner_rx) =
                tokio::sync::mpsc::channel(super::OWNER_INBOX_CAPACITY);

            let stalled_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stalled_addr = stalled_listener.local_addr().unwrap();
            let stalled_accept =
                tokio::spawn(async move { stalled_listener.accept().await.unwrap().0 });
            let stalled_client = tokio::net::TcpStream::connect(stalled_addr).await.unwrap();
            let _stalled_remote = stalled_accept.await.unwrap();
            stalled_client.writable().await.unwrap();
            let filler = [0u8; 1 << 16];
            while stalled_client.try_write(&filler).is_ok() {}

            let stalled_peer = crate::peer_manager::PeerId::new(1);
            let stalled_receive_budget = receive_budget
                .register_peer(stalled_peer, crate::peer_manager::PeerRole::Inbound)
                .await;
            let (stalled_tx, stalled_rx) = tokio::sync::mpsc::channel(super::PEER_OUTBOX_CAPACITY);
            let stalled_task = tokio::spawn(super::run_connected_loop(
                stalled_peer,
                super::PeerSocket::v1(stalled_client, network),
                stalled_rx,
                to_owner_tx.clone(),
                stalled_receive_budget,
            ));

            let honest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let honest_addr = honest_listener.local_addr().unwrap();
            let honest_accept =
                tokio::spawn(async move { honest_listener.accept().await.unwrap().0 });
            let honest_client = tokio::net::TcpStream::connect(honest_addr).await.unwrap();
            let honest_remote = honest_accept.await.unwrap();

            let honest_peer = crate::peer_manager::PeerId::new(2);
            let honest_receive_budget = receive_budget
                .register_peer(honest_peer, crate::peer_manager::PeerRole::OutboundFull)
                .await;
            let (honest_tx, honest_rx) = tokio::sync::mpsc::channel(super::PEER_OUTBOX_CAPACITY);
            let honest_task = tokio::spawn(super::run_connected_loop(
                honest_peer,
                super::PeerSocket::v1(honest_client, network),
                honest_rx,
                to_owner_tx.clone(),
                honest_receive_budget,
            ));

            let block_size = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
            let mut stalled_queued = 0usize;
            let mut stalled_rejected = 0usize;
            for _burst in 0..4 {
                for _block in 0..crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX {
                    if let Some(permit) = budget.try_acquire(stalled_peer, block_size) {
                        stalled_tx
                            .try_send(super::OwnerToConn::Send(
                                crate::net_processing::PeerOutbound::Block(vec![0xaa; block_size]),
                                Some(permit),
                            ))
                            .unwrap();
                        stalled_queued += 1;
                    } else {
                        stalled_rejected += 1;
                    }
                    assert!(
                        budget.peer_queued_bytes(stalled_peer)
                            <= super::OUTBOUND_QUEUED_BYTES_PER_PEER_MAX
                    );
                    assert!(
                        budget.global_queued_bytes() <= super::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX
                    );
                    assert!(
                        budget.global_queued_bytes() <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX
                    );
                }
            }
            assert_eq!(
                stalled_queued,
                super::OUTBOUND_QUEUED_BYTES_PER_PEER_MAX / block_size
            );
            assert_eq!(
                stalled_queued + stalled_rejected,
                4 * crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX
            );
            assert!(stalled_rejected > 0);
            stalled_tx
                .try_send(super::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::Ping(7),
                    None,
                ))
                .unwrap();

            let honest_reader = tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(honest_remote);
                let mut framing = crate::transport::PeerFraming::v1(network);
                let msg = framing.read_message(&mut reader).await.unwrap();
                (msg.msg_type(), msg.payload().len())
            });
            let honest_permit = budget
                .try_acquire(honest_peer, block_size)
                .expect("honest peer acquires outbound budget while stalled peer is capped");
            honest_tx
                .send(super::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::Block(vec![0xbb; block_size]),
                    Some(honest_permit),
                ))
                .await
                .unwrap();
            let (msg_type, payload_len) = honest_reader.await.unwrap();
            assert_eq!(msg_type, crate::protocol::BLOCK);
            assert_eq!(payload_len, block_size);
            let sent_event = to_owner_rx.recv().await.unwrap();
            assert!(matches!(
                sent_event,
                super::ConnToOwner::Sent { peer_id, msg_type, .. }
                    if peer_id == honest_peer && msg_type == crate::protocol::BLOCK
            ));
            assert_eq!(budget.peer_queued_bytes(honest_peer), 0);

            stalled_task.abort();
            let _ = stalled_task.await;
            drop(stalled_tx);
            assert_eq!(budget.peer_queued_bytes(stalled_peer), 0);
            assert_eq!(budget.global_queued_bytes(), 0);

            let _ = honest_tx.send(super::OwnerToConn::Disconnect).await;
            honest_task.await.unwrap();
            assert_eq!(budget.global_queued_bytes(), 0);
        });
    }

    #[test]
    fn bulk_send_times_out_faster_than_control_send_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || listener.accept().unwrap().0);

        let (result, elapsed) = block_on(async {
            let stream = tokio::net::TcpStream::connect(peer).await.unwrap();
            let _peer_stream = peer_thread.join().unwrap();
            let mut socket = super::PeerSocket::v1(stream, crate::chainparams::Network::Regtest);
            socket.stream.get_ref().writable().await.unwrap();
            let filler = [0; 1 << 16];
            let full = loop {
                if let Err(error) = socket.stream.get_ref().try_write(&filler) {
                    break error;
                }
            };
            assert_eq!(full.kind(), std::io::ErrorKind::WouldBlock);
            let budget = super::OutboundSendBudget::new();
            let peer_id = crate::peer_manager::PeerId::new(1);
            let bulk_bytes = super::OUTBOUND_REPLY_BYTES_PER_PEER_MAX + 1024;
            let permit = budget.try_acquire(peer_id, bulk_bytes).unwrap();
            assert!(permit.is_bulk());
            tokio::time::pause();
            let start = tokio::time::Instant::now();
            let send = socket.send_peer_outbound(
                crate::net_processing::PeerOutbound::Block(vec![0xab; bulk_bytes]),
                Some(permit),
            );
            let result = tokio::time::timeout(super::SEND_TIMEOUT, send).await;
            (result, start.elapsed())
        });
        assert!(
            matches!(result, Ok(Err(super::RunError::SendTimeout))),
            "{result:?}"
        );
        assert_eq!(elapsed.as_secs(), super::BULK_SEND_TIMEOUT.as_secs());
        assert!(elapsed < super::SEND_TIMEOUT);
    }

    #[test]
    fn outbound_send_budget_evicts_stalled_inbound_peers_and_protects_outbound_peers() {
        block_on(async {
            tokio::time::pause();
            let (evict_tx, mut evict_rx) = tokio::sync::mpsc::channel(super::OWNER_INBOX_CAPACITY);
            let budget = super::OutboundSendBudget::with_eviction_sender(evict_tx);

            let outbound_count = 6u64;
            let mut outbound_permits = Vec::new();
            let chunk = 7_500_000usize;
            for i in 1..=outbound_count {
                let peer_id = crate::peer_manager::PeerId::new(i);
                budget.register_peer(peer_id, super::OutboundPeerPolicy::Protected);
                let remaining =
                    super::OUTBOUND_BULK_BYTES_GLOBAL_MAX - budget.global_queued_bytes();
                let take = remaining.min(chunk);
                if take > 0 {
                    outbound_permits.push(budget.try_acquire(peer_id, take).unwrap());
                }
            }
            let inbound_requester = crate::peer_manager::PeerId::new(99);
            budget.register_peer(
                inbound_requester,
                super::OutboundPeerPolicy::EvictableInbound,
            );
            assert!(
                budget
                    .try_acquire(
                        inbound_requester,
                        super::OUTBOUND_REPLY_BYTES_PER_PEER_MAX + 1
                    )
                    .is_none()
            );
            assert!(evict_rx.try_recv().is_err());
            drop(outbound_permits);
            for i in 1..=outbound_count {
                budget.unregister_peer(crate::peer_manager::PeerId::new(i));
            }
            budget.unregister_peer(inbound_requester);
            assert_eq!(budget.global_queued_bytes(), 0);

            let block_size = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
            let mut inbound_permits: std::collections::BTreeMap<
                crate::peer_manager::PeerId,
                Vec<super::OutboundQueuedPermit>,
            > = std::collections::BTreeMap::new();
            for i in 10..16u64 {
                let peer_id = crate::peer_manager::PeerId::new(i);
                budget.register_peer(peer_id, super::OutboundPeerPolicy::EvictableInbound);
                tokio::time::advance(std::time::Duration::from_secs(1)).await;
                let mut permits = Vec::new();
                for _ in 0..2 {
                    if let Some(permit) = budget.try_acquire(peer_id, block_size) {
                        permits.push(permit);
                    }
                    assert!(
                        budget.global_queued_bytes() <= super::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX
                    );
                }
                inbound_permits.insert(peer_id, permits);
            }
            let oldest_victim = match evict_rx.try_recv().unwrap() {
                super::ConnToOwner::DisconnectPolicy { peer_id, reason } => {
                    assert_eq!(
                        reason,
                        crate::peer_manager::DisconnectReason::InboundEvicted
                    );
                    peer_id
                }
                other => panic!("expected DisconnectPolicy, got {other:?}"),
            };
            assert_eq!(oldest_victim, crate::peer_manager::PeerId::new(10));
            budget.unregister_peer(oldest_victim);
            inbound_permits.remove(&oldest_victim);

            let honest_peer = crate::peer_manager::PeerId::new(200);
            budget.register_peer(honest_peer, super::OutboundPeerPolicy::Protected);
            let honest_permit = budget
                .try_acquire(honest_peer, block_size)
                .expect("honest peer acquires bulk after stalled inbound eviction");
            assert!(budget.global_queued_bytes() <= super::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX);
            drop(honest_permit);
            drop(inbound_permits);
            for i in 11..16u64 {
                budget.unregister_peer(crate::peer_manager::PeerId::new(i));
            }
            assert_eq!(budget.global_queued_bytes(), 0);

            let mut uproof_permits: std::collections::BTreeMap<
                crate::peer_manager::PeerId,
                super::OutboundQueuedPermit,
            > = std::collections::BTreeMap::new();
            for i in 20..23u64 {
                let peer_id = crate::peer_manager::PeerId::new(i);
                budget.register_peer(peer_id, super::OutboundPeerPolicy::EvictableInbound);
                tokio::time::advance(std::time::Duration::from_secs(1)).await;
                if let Some(permit) =
                    budget.try_acquire_uproof(peer_id, super::UPROOF_QUEUED_BYTES_PER_PEER_MAX)
                {
                    uproof_permits.insert(peer_id, permit);
                }
                assert!(budget.global_queued_bytes() <= super::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX);
            }
            let uproof_victim = match evict_rx.try_recv().unwrap() {
                super::ConnToOwner::DisconnectPolicy { peer_id, reason } => {
                    assert_eq!(
                        reason,
                        crate::peer_manager::DisconnectReason::InboundEvicted
                    );
                    peer_id
                }
                other => panic!("expected DisconnectPolicy, got {other:?}"),
            };
            assert_eq!(uproof_victim, crate::peer_manager::PeerId::new(20));
            budget.unregister_peer(uproof_victim);
            uproof_permits.remove(&uproof_victim);

            let (honest_tx, _honest_rx) = tokio::sync::mpsc::channel(4);
            let honest_uproof = budget
                .acquire_uproof_unless_closed(
                    honest_peer,
                    super::UPROOF_QUEUED_BYTES_PER_PEER_MAX,
                    &honest_tx,
                )
                .await
                .expect("honest peer acquires uproof after stalled inbound eviction");
            assert!(budget.global_queued_bytes() <= super::OUTBOUND_QUEUED_BYTES_GLOBAL_MAX);
            drop(honest_uproof);
            drop(uproof_permits);
            for i in 21..23u64 {
                budget.unregister_peer(crate::peer_manager::PeerId::new(i));
            }
            budget.unregister_peer(honest_peer);
            assert_eq!(budget.global_queued_bytes(), 0);
        });
    }

    #[test]
    fn outbound_send_budget_protects_noban_tracks_draining_and_only_refreshes_age_on_send() {
        assert_eq!(
            super::OutboundPeerPolicy::of(
                crate::peer_manager::PeerRole::Inbound,
                crate::net_permissions::NetPermissions::NO_BAN,
            ),
            super::OutboundPeerPolicy::Protected
        );
        assert_eq!(
            super::OutboundPeerPolicy::of(
                crate::peer_manager::PeerRole::Inbound,
                crate::net_permissions::NetPermissions::NONE,
            ),
            super::OutboundPeerPolicy::EvictableInbound
        );
        assert_eq!(
            super::OutboundPeerPolicy::of(
                crate::peer_manager::PeerRole::OutboundFull,
                crate::net_permissions::NetPermissions::NONE,
            ),
            super::OutboundPeerPolicy::Protected
        );

        block_on(async {
            tokio::time::pause();
            let (evict_tx, mut evict_rx) = tokio::sync::mpsc::channel(super::OWNER_INBOX_CAPACITY);
            let budget = super::OutboundSendBudget::with_eviction_sender(evict_tx);

            let noban_inbound = crate::peer_manager::PeerId::new(1);
            budget.register_peer(
                noban_inbound,
                super::OutboundPeerPolicy::of(
                    crate::peer_manager::PeerRole::Inbound,
                    crate::net_permissions::NetPermissions::NO_BAN,
                ),
            );
            let peer_a = crate::peer_manager::PeerId::new(2);
            budget.register_peer(peer_a, super::OutboundPeerPolicy::EvictableInbound);
            let peer_b = crate::peer_manager::PeerId::new(3);
            budget.register_peer(peer_b, super::OutboundPeerPolicy::EvictableInbound);
            let requester = crate::peer_manager::PeerId::new(4);
            budget.register_peer(requester, super::OutboundPeerPolicy::Protected);

            let block_size = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
            let noban_permit = budget
                .try_acquire_uproof(noban_inbound, super::UPROOF_QUEUED_BYTES_PER_PEER_MAX)
                .unwrap();
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            let peer_a_kept = budget.try_acquire(peer_a, block_size).unwrap();
            let peer_a_unsent = budget.try_acquire(peer_a, block_size).unwrap();
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            let peer_b_kept = budget
                .try_acquire_uproof(peer_b, super::UPROOF_QUEUED_BYTES_PER_PEER_MAX)
                .unwrap();
            tokio::time::advance(std::time::Duration::from_secs(10)).await;
            drop(peer_a_unsent);

            let remaining = super::OUTBOUND_BULK_BYTES_GLOBAL_MAX - budget.global_queued_bytes();
            let filler = budget
                .try_acquire_uproof(crate::peer_manager::PeerId::new(50), remaining)
                .unwrap();

            assert!(budget.try_acquire(requester, block_size).is_none());
            let victim = match evict_rx.try_recv().unwrap() {
                super::ConnToOwner::DisconnectPolicy { peer_id, reason } => {
                    assert_eq!(
                        reason,
                        crate::peer_manager::DisconnectReason::InboundEvicted
                    );
                    peer_id
                }
                other => panic!("expected DisconnectPolicy, got {other:?}"),
            };
            assert_eq!(victim, peer_a);
            assert!(evict_rx.try_recv().is_err());

            assert!(budget.try_acquire(peer_a, 1024).is_none());
            assert!(evict_rx.try_recv().is_err());

            budget.unregister_peer(peer_a);
            assert!(budget.try_acquire(requester, block_size).is_none());
            assert!(evict_rx.try_recv().is_err());
            assert!(budget.try_acquire(peer_a, 1024).is_none());

            drop(peer_a_kept);
            drop(filler);
            drop(peer_b_kept);
            drop(noban_permit);
            budget.unregister_peer(noban_inbound);
            budget.unregister_peer(peer_b);
            budget.unregister_peer(requester);
            assert_eq!(budget.global_queued_bytes(), 0);

            let peer_c = crate::peer_manager::PeerId::new(10);
            let peer_d = crate::peer_manager::PeerId::new(11);
            let peer_e = crate::peer_manager::PeerId::new(12);
            budget.register_peer(peer_c, super::OutboundPeerPolicy::EvictableInbound);
            budget.register_peer(peer_d, super::OutboundPeerPolicy::EvictableInbound);
            budget.register_peer(peer_e, super::OutboundPeerPolicy::Protected);

            let peer_c_sent = budget.try_acquire(peer_c, block_size).unwrap();
            let peer_c_kept = budget.try_acquire(peer_c, block_size).unwrap();
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            let peer_d_kept = budget
                .try_acquire_uproof(peer_d, super::UPROOF_QUEUED_BYTES_PER_PEER_MAX)
                .unwrap();
            tokio::time::advance(std::time::Duration::from_secs(10)).await;
            peer_c_sent.finish_send();

            let remaining = super::OUTBOUND_BULK_BYTES_GLOBAL_MAX - budget.global_queued_bytes();
            let filler_1 = budget
                .try_acquire_uproof(
                    crate::peer_manager::PeerId::new(51),
                    remaining.min(super::UPROOF_QUEUED_BYTES_PER_PEER_MAX),
                )
                .unwrap();
            let remaining_2 = super::OUTBOUND_BULK_BYTES_GLOBAL_MAX - budget.global_queued_bytes();
            let filler_2 = (remaining_2 > 0).then(|| {
                budget
                    .try_acquire_uproof(crate::peer_manager::PeerId::new(52), remaining_2)
                    .unwrap()
            });

            assert!(budget.try_acquire(peer_e, block_size).is_none());
            let victim_after_progress = match evict_rx.try_recv().unwrap() {
                super::ConnToOwner::DisconnectPolicy { peer_id, .. } => peer_id,
                other => panic!("expected DisconnectPolicy, got {other:?}"),
            };
            assert_eq!(victim_after_progress, peer_d);

            drop(filler_2);
            drop(filler_1);
            drop(peer_d_kept);
            drop(peer_c_kept);
            budget.unregister_peer(peer_c);
            budget.unregister_peer(peer_d);
            budget.unregister_peer(peer_e);
            assert_eq!(budget.global_queued_bytes(), 0);
        });
    }

    #[test]
    fn partial_prefixes_time_out_before_acquiring_payload_memory() {
        block_on(async {
            use crate::bip324::{Bip324Cipher, Role};
            use tokio::io::AsyncWriteExt;

            let network = crate::chainparams::Network::Regtest;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let budget = super::ReceiveBudget::new();
            let peer = budget
                .register_peer(
                    crate::peer_manager::PeerId::new(1),
                    crate::peer_manager::PeerRole::Inbound,
                )
                .await;
            tokio::time::pause();
            for version in [
                crate::transport::WireVersion::V1,
                crate::transport::WireVersion::V2,
            ] {
                let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (mut remote, _) = listener.accept().await.unwrap();
                let mut socket = match version {
                    crate::transport::WireVersion::V1 => {
                        remote.write_all(&network.magic()[..1]).await.unwrap();
                        stream.readable().await.unwrap();
                        super::PeerSocket::v1(stream, network)
                    }
                    crate::transport::WireVersion::V2 => {
                        let mut transport =
                            crate::transport::V2Transport::new(Bip324Cipher::from_shared_secret(
                                &[9; crate::bip324::KEY_LEN],
                                network,
                                Role::Initiator,
                            ));
                        transport.push_unread(&[1]);
                        super::PeerSocket::v2(stream, Box::new(transport))
                    }
                };
                let start = tokio::time::Instant::now();
                let result = tokio::time::timeout(
                    super::PARTIAL_FRAME_PROGRESS_TIMEOUT * 2,
                    socket.receive_bounded(&peer),
                )
                .await
                .unwrap();
                assert!(matches!(
                    result,
                    Err(super::ReceiveError::PartialFrameTimeout)
                ));
                assert_eq!(
                    start.elapsed().as_secs(),
                    super::PARTIAL_FRAME_PROGRESS_TIMEOUT.as_secs()
                );
                assert_eq!(budget.global_receive_bytes(), 0);
                assert!(socket.framing.at_boundary());
            }
        });
    }

    #[test]
    fn expired_prefix_takes_priority_over_queued_sends() {
        block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (_remote, _) = listener.accept().await.unwrap();
            let budget = super::ReceiveBudget::new();
            let peer = budget
                .register_peer(
                    crate::peer_manager::PeerId::new(1),
                    crate::peer_manager::PeerRole::Inbound,
                )
                .await;
            tokio::time::pause();
            let mut socket = super::PeerSocket::v1_with_prefix(stream, network, &network.magic());
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);
            tx.try_send(super::OwnerToConn::Send(
                crate::net_processing::PeerOutbound::Ping(42),
                None,
            ))
            .unwrap();
            tokio::time::advance(
                super::PARTIAL_FRAME_PROGRESS_TIMEOUT + std::time::Duration::from_secs(1),
            )
            .await;
            let event = super::next_conn_event(&mut rx, &mut socket, &peer).await;
            assert!(matches!(
                event,
                super::ConnLoopEvent::Incoming(Err(super::ReceiveError::PartialFrameTimeout))
            ));
            assert_eq!(rx.len(), 1);
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn stalled_send_cannot_hold_a_partial_frame_until_the_send_timeout() {
        block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (_remote, _) = listener.accept().await.unwrap();
            tokio::time::pause();
            let mut socket = super::PeerSocket::v1_with_prefix(stream, network, &network.magic());
            let start = tokio::time::Instant::now();
            let peer = crate::peer_manager::PeerId::new(1);
            let budget = super::OutboundSendBudget::new();
            for _ in 0..4 {
                let block = crate::net_processing::PeerOutbound::Block(vec![
                    0;
                    crate::p2p_bounds::PAYLOAD_LENGTH_MAX
                        as usize
                ]);
                let permit = budget
                    .try_acquire(peer, crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize)
                    .unwrap();
                if let Err(error) = socket.send_peer_outbound(block, Some(permit)).await {
                    assert!(
                        matches!(&error, super::RunError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut)
                    );
                    assert_eq!(crate::misbehavior::Violation::of_run(&error), None);
                    assert_eq!(
                        start.elapsed().as_secs(),
                        super::PARTIAL_FRAME_PROGRESS_TIMEOUT.as_secs()
                    );
                    return;
                }
            }
            panic!("a silent peer must backpressure large sends");
        });
    }

    #[test]
    fn growing_frames_leave_room_to_finish_and_release_waiters() {
        block_on(async {
            let budget = super::ReceiveBudget::new();
            let wire_length = crate::transport::WIRE_MESSAGE_LEN_MAX;
            let prefix = crate::bip324::LENGTH_LEN;
            let chunk = crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES;
            let initial = prefix + chunk;
            let count = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX;
            let mut reads = Vec::with_capacity(count + 1);
            let mut peers = Vec::with_capacity(count + 1);
            tokio::time::pause();
            for index in 0..=count {
                let id = crate::peer_manager::PeerId::new(u64::try_from(index).unwrap());
                let peer = budget
                    .register_peer(id, crate::peer_manager::PeerRole::Inbound)
                    .await;
                reads.push(super::PayloadRead::begin(&peer, wire_length, prefix).await);
                peers.push(peer);
            }
            let timeout = super::PARTIAL_FRAME_PROGRESS_TIMEOUT * 2;
            let pool = crate::p2p_bounds::ReceivePool::Inbound;
            let ordinary = pool.memory_bytes_max() - super::COMPLETION_RESERVE_BYTES;
            let rounds = (ordinary / reads.len() - initial) / chunk;
            let mut buffered = initial;
            for _ in 0..rounds {
                for read in &mut reads {
                    let limit = tokio::time::timeout(timeout, read.read_limit(buffered))
                        .await
                        .unwrap();
                    assert_eq!(limit, chunk);
                    assert!(read.completion.is_none());
                }
                buffered += chunk;
                assert_eq!(budget.pool_receive_bytes(pool), reads.len() * buffered);
            }
            let mut first = reads.pop().unwrap();
            let mut waiting = reads.pop().unwrap();
            for _ in 0..=count {
                let held = first.permit.bytes();
                assert_eq!(
                    tokio::time::timeout(timeout, first.read_limit(held))
                        .await
                        .unwrap(),
                    chunk
                );
                if first.completion.is_some() {
                    break;
                }
            }
            assert!(first.completion.is_some());
            assert!(
                tokio::time::timeout(timeout, waiting.read_limit(buffered))
                    .await
                    .is_err()
            );
            assert_eq!(waiting.permit.bytes(), buffered);
            assert!(waiting.wait.deadline().is_none());
            for _ in 0..wire_length.div_ceil(chunk) {
                let held = first.permit.bytes();
                if held == wire_length {
                    break;
                }
                let limit = tokio::time::timeout(timeout, first.read_limit(held))
                    .await
                    .unwrap();
                assert_eq!(limit, chunk.min(wire_length - held));
                assert_eq!(first.permit.bytes(), held + limit);
            }
            assert_eq!(first.permit.bytes(), wire_length);
            let mut progress = super::ReceiveProgress::Payload(first);
            let held = progress.take_payload_permit();
            assert_eq!(
                tokio::time::timeout(timeout, waiting.read_limit(buffered))
                    .await
                    .unwrap(),
                chunk
            );
            assert_eq!(waiting.permit.bytes(), buffered + chunk);
            assert_eq!(
                waiting.wait.deadline().unwrap(),
                tokio::time::Instant::now() + super::PARTIAL_FRAME_PROGRESS_TIMEOUT
            );
            drop(held);
            drop(waiting);
            drop(reads);
            drop(peers);
            assert_eq!(budget.global_receive_bytes(), 0);
            assert_eq!(budget.tracked_peers(), 0);
        });
    }

    #[test]
    fn receive_bounded_charges_v1_and_v2_incrementally_and_releases_on_stall_timeout() {
        block_on(async {
            use tokio::io::AsyncWriteExt;

            let network = crate::chainparams::Network::Regtest;
            let budget = super::ReceiveBudget::new();
            let v1_payload_len = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
            let v1_frame = crate::transport::encode(
                network,
                crate::protocol::BLOCK,
                &vec![0x11; v1_payload_len],
            );
            let v1_header = v1_frame[..crate::transport::MESSAGE_HEADER_SIZE].to_vec();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accept = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(&v1_header).await.unwrap();
                stream
            });
            let client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let _remote = accept.await.unwrap();

            tokio::time::pause();
            let v1_peer = crate::peer_manager::PeerId::new(101);
            let v1_budget = budget
                .register_peer(v1_peer, crate::peer_manager::PeerRole::Inbound)
                .await;
            let mut v1_socket = super::PeerSocket::v1(client, network);
            let v1_task = tokio::spawn(async move {
                let result = v1_socket.receive_bounded(&v1_budget).await;
                (v1_socket, v1_budget, result)
            });

            let expected_v1_initial =
                crate::transport::MESSAGE_HEADER_SIZE + crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES;
            for _ in 0..32 {
                if budget.peer_receive_bytes(v1_peer) == expected_v1_initial {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(budget.peer_receive_bytes(v1_peer), expected_v1_initial);
            assert_eq!(
                budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Inbound),
                expected_v1_initial
            );
            assert_eq!(
                budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Outbound),
                0
            );

            tokio::time::advance(
                super::PARTIAL_FRAME_PROGRESS_TIMEOUT - std::time::Duration::from_secs(1),
            )
            .await;
            tokio::task::yield_now().await;
            assert!(!v1_task.is_finished());

            tokio::time::advance(std::time::Duration::from_secs(2)).await;
            let (mut v1_socket, v1_budget, v1_result) = v1_task.await.unwrap();
            assert!(matches!(
                v1_result,
                Err(super::ReceiveError::PartialFrameTimeout)
            ));
            assert!(v1_socket.framing.at_boundary());
            assert!(matches!(
                v1_socket.receive_bounded(&v1_budget).await,
                Err(super::ReceiveError::Closed)
            ));
            assert_eq!(budget.peer_receive_bytes(v1_peer), 0);
            assert_eq!(
                budget.pool_receive_bytes(crate::p2p_bounds::ReceivePool::Inbound),
                0
            );

            use crate::bip324::{Bip324Cipher, Role};
            let cipher = |role| {
                crate::transport::V2Transport::new(Bip324Cipher::from_shared_secret(
                    &[9; crate::bip324::KEY_LEN],
                    network,
                    role,
                ))
            };
            let v2_frame =
                cipher(Role::Responder).encode(crate::protocol::BLOCK, &vec![0x22; v1_payload_len]);
            let v2_length_prefix = v2_frame[..crate::bip324::LENGTH_LEN].to_vec();

            let v2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let v2_addr = v2_listener.local_addr().unwrap();
            let v2_accept = tokio::spawn(async move {
                let (mut stream, _) = v2_listener.accept().await.unwrap();
                stream.write_all(&v2_length_prefix).await.unwrap();
                stream
            });
            let v2_client = tokio::net::TcpStream::connect(v2_addr).await.unwrap();
            let _v2_remote = v2_accept.await.unwrap();

            let v2_peer = crate::peer_manager::PeerId::new(102);
            let v2_budget = budget
                .register_peer(v2_peer, crate::peer_manager::PeerRole::Inbound)
                .await;
            let mut v2_socket = super::PeerSocket::v2(v2_client, Box::new(cipher(Role::Initiator)));
            let v2_task = tokio::spawn(async move {
                let result = v2_socket.receive_bounded(&v2_budget).await;
                (v2_socket, v2_budget, result)
            });

            let expected_v2_initial =
                crate::bip324::LENGTH_LEN + crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES;
            for _ in 0..32 {
                if budget.peer_receive_bytes(v2_peer) == expected_v2_initial {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(budget.peer_receive_bytes(v2_peer), expected_v2_initial);

            tokio::time::advance(
                super::PARTIAL_FRAME_PROGRESS_TIMEOUT + std::time::Duration::from_secs(1),
            )
            .await;
            let (mut v2_socket, v2_budget, v2_result) = v2_task.await.unwrap();
            assert!(matches!(
                v2_result,
                Err(super::ReceiveError::PartialFrameTimeout)
            ));
            assert!(v2_socket.framing.at_boundary());
            assert!(matches!(
                v2_socket.receive_bounded(&v2_budget).await,
                Err(super::ReceiveError::Closed)
            ));
            assert_eq!(budget.peer_receive_bytes(v2_peer), 0);
            assert_eq!(budget.global_receive_bytes(), 0);
        });
    }

    #[test]
    fn partial_frame_timeout_ignores_idle_boundary_resets_on_progress_and_survives_commands() {
        block_on(async {
            use tokio::io::AsyncWriteExt;

            let network = crate::chainparams::Network::Regtest;
            let budget = super::ReceiveBudget::new();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
            let client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut remote = accept.await.unwrap();

            tokio::time::pause();
            let peer = crate::peer_manager::PeerId::new(201);
            let peer_budget = budget
                .register_peer(peer, crate::peer_manager::PeerRole::Inbound)
                .await;
            let mut socket = super::PeerSocket::v1(client, network);
            let recv_task = tokio::spawn(async move {
                let first = socket.receive_bounded(&peer_budget).await;
                (socket, peer_budget, first)
            });

            tokio::time::advance(super::PARTIAL_FRAME_PROGRESS_TIMEOUT * 10).await;
            tokio::task::yield_now().await;
            assert!(!recv_task.is_finished());

            let ping = crate::transport::encode(network, crate::protocol::PING, &[5u8; 8]);
            remote.write_all(&ping).await.unwrap();
            let (mut socket, peer_budget, first) = recv_task.await.unwrap();
            let (msg, permit) = first.unwrap();
            assert_eq!(msg.msg_type(), crate::protocol::PING);
            assert_eq!(permit.bytes(), ping.len());
            drop(permit);

            let payload_len = crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES * 3 + 111;
            let big_frame =
                crate::transport::encode(network, crate::protocol::BLOCK, &vec![0x5a; payload_len]);
            let stream_task = tokio::spawn(async move {
                let second = socket.receive_bounded(&peer_budget).await;
                (socket, peer_budget, second)
            });

            let step = crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES / 2;
            let half_timeout = super::PARTIAL_FRAME_PROGRESS_TIMEOUT / 2;
            let mut offset = 0;
            while offset < big_frame.len() {
                let end = (offset + step).min(big_frame.len());
                remote.write_all(&big_frame[offset..end]).await.unwrap();
                offset = end;
                tokio::task::yield_now().await;
                if offset < big_frame.len() {
                    tokio::time::advance(half_timeout).await;
                    tokio::task::yield_now().await;
                }
            }
            let (_socket, _peer_budget, second) = stream_task.await.unwrap();
            let (big_msg, big_permit) = second.unwrap();
            assert_eq!(big_msg.msg_type(), crate::protocol::BLOCK);
            assert_eq!(big_msg.payload().len(), payload_len);
            assert_eq!(big_permit.bytes(), big_frame.len());
            drop(big_permit);

            let cmd_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cmd_addr = cmd_listener.local_addr().unwrap();
            let cmd_accept = tokio::spawn(async move { cmd_listener.accept().await.unwrap().0 });
            let cmd_client = tokio::net::TcpStream::connect(cmd_addr).await.unwrap();
            let mut cmd_remote = cmd_accept.await.unwrap();

            let cmd_peer = crate::peer_manager::PeerId::new(202);
            let cmd_budget = budget
                .register_peer(cmd_peer, crate::peer_manager::PeerRole::Inbound)
                .await;
            let (to_owner_tx, mut to_owner_rx) =
                tokio::sync::mpsc::channel(super::OWNER_INBOX_CAPACITY);
            let (from_owner_tx, from_owner_rx) =
                tokio::sync::mpsc::channel(super::PEER_OUTBOX_CAPACITY);
            let loop_task = tokio::spawn(super::run_connected_loop(
                cmd_peer,
                super::PeerSocket::v1(cmd_client, network),
                from_owner_rx,
                to_owner_tx,
                cmd_budget,
            ));

            let header = &big_frame[..crate::transport::MESSAGE_HEADER_SIZE];
            cmd_remote.write_all(header).await.unwrap();
            let expected_initial =
                crate::transport::MESSAGE_HEADER_SIZE + crate::transport::PAYLOAD_ALLOC_CHUNK_BYTES;
            for _ in 0..32 {
                if budget.peer_receive_bytes(cmd_peer) == expected_initial {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(budget.peer_receive_bytes(cmd_peer), expected_initial);

            tokio::time::advance(half_timeout).await;
            from_owner_tx
                .send(super::OwnerToConn::Send(
                    crate::net_processing::PeerOutbound::Ping(42),
                    None,
                ))
                .await
                .unwrap();
            let sent = to_owner_rx.recv().await.unwrap();
            assert!(matches!(sent, super::ConnToOwner::Sent { .. }));

            tokio::time::advance(half_timeout + std::time::Duration::from_secs(1)).await;
            let disconnected = to_owner_rx.recv().await.unwrap();
            assert!(matches!(
                disconnected,
                super::ConnToOwner::Disconnected {
                    peer_id,
                    error: super::RunError::PartialFrameTimeout,
                } if peer_id == cmd_peer
            ));
            loop_task.await.unwrap();
            assert_eq!(budget.peer_receive_bytes(cmd_peer), 0);
        });
    }

    async fn occupy_blocking_thread() -> (
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (release, gate) = tokio::sync::oneshot::channel();
        let (entered, ready) = tokio::sync::oneshot::channel();
        let blocker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            gate.blocking_recv().unwrap();
        });
        ready.await.unwrap();
        (release, blocker)
    }

    #[test]
    fn offloaded_large_v1_and_v2_sends_keep_current_thread_reactor_responsive() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let network = crate::chainparams::Network::Regtest;
        let payload_len = super::OFFLOAD_PAYLOAD_BYTES_MIN * 64;
        let block_payload: Vec<u8> = (0..payload_len)
            .map(|i| (i.wrapping_mul(13) + 3) as u8)
            .collect();

        runtime.block_on(async {
            for is_v2 in [false, true] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                let (server_stream, _) = listener.accept().await.unwrap();

                let (mut socket, mut peer_framing) = if is_v2 {
                    let shared = [0x44u8; crate::bip324::KEY_LEN];
                    let init_cipher = crate::bip324::Bip324Cipher::from_shared_secret(
                        &shared,
                        network,
                        crate::bip324::Role::Initiator,
                    );
                    let resp_cipher = crate::bip324::Bip324Cipher::from_shared_secret(
                        &shared,
                        network,
                        crate::bip324::Role::Responder,
                    );
                    (
                        super::PeerSocket::v2(
                            client_stream,
                            Box::new(crate::transport::V2Transport::with_utreexo(init_cipher)),
                        ),
                        crate::transport::PeerFraming::v2(Box::new(
                            crate::transport::V2Transport::with_utreexo(resp_cipher),
                        )),
                    )
                } else {
                    (
                        super::PeerSocket::v1(client_stream, network),
                        crate::transport::PeerFraming::v1(network),
                    )
                };

                let inline_len = super::OFFLOAD_PAYLOAD_BYTES_MIN - 1;
                let expected = block_payload.clone();
                let reader = tokio::spawn(async move {
                    let mut reader = tokio::io::BufReader::new(server_stream);
                    let inline = peer_framing.read_message(&mut reader).await.unwrap();
                    assert_eq!(inline.msg_type(), crate::protocol::BLOCK);
                    assert_eq!(inline.payload(), &expected[..inline_len]);
                    let msg = peer_framing.read_message(&mut reader).await.unwrap();
                    assert_eq!(msg.msg_type(), crate::protocol::BLOCK);
                    assert_eq!(msg.payload(), expected.as_slice());
                    let small = peer_framing.read_message(&mut reader).await.unwrap();
                    assert_eq!(small.msg_type(), crate::protocol::PING);
                    assert_eq!(small.payload(), &99u64.to_le_bytes());
                });

                let (release, blocker) = occupy_blocking_thread().await;
                let budget = super::OutboundSendBudget::new();
                let peer = crate::peer_manager::PeerId::new(1);
                let inline = crate::net_processing::PeerOutbound::Block(
                    block_payload[..inline_len].to_vec(),
                );
                let permit = budget.try_acquire(peer, inline_len).unwrap();
                let (sent_type, wire_length) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    socket.send_peer_outbound(inline, Some(permit)),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(sent_type, crate::protocol::BLOCK);
                assert_eq!(socket.traffic.bytes_sent, wire_length as u64);
                assert_eq!(budget.peer_queued_bytes(peer), 0);

                let send_payload = block_payload.clone();
                let permit = budget.try_acquire(peer, payload_len).unwrap();
                let send_task = tokio::spawn(async move {
                    let (sent_type, _) = socket
                        .send_peer_outbound(
                            crate::net_processing::PeerOutbound::Block(send_payload),
                            Some(permit),
                        )
                        .await
                        .unwrap();
                    assert_eq!(sent_type, crate::protocol::BLOCK);
                    let (ping_type, _) = socket
                        .send_peer_outbound(crate::net_processing::PeerOutbound::Ping(99), None)
                        .await
                        .unwrap();
                    assert_eq!(ping_type, crate::protocol::PING);
                });

                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                assert!(!send_task.is_finished());
                assert_eq!(budget.peer_queued_bytes(peer), payload_len);

                release.send(()).unwrap();
                blocker.await.unwrap();
                send_task.await.unwrap();
                assert_eq!(budget.global_queued_bytes(), 0);
                reader.await.unwrap();
            }
        });
    }

    #[test]
    fn offloaded_uproof_and_bspent_hold_outbound_permit_until_send_completes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let network = crate::chainparams::Network::Regtest;

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (server_stream, _) = listener.accept().await.unwrap();

            let shared = [0x66u8; crate::bip324::KEY_LEN];
            let init_cipher = crate::bip324::Bip324Cipher::from_shared_secret(
                &shared,
                network,
                crate::bip324::Role::Initiator,
            );
            let resp_cipher = crate::bip324::Bip324Cipher::from_shared_secret(
                &shared,
                network,
                crate::bip324::Role::Responder,
            );
            let mut socket = super::PeerSocket::v2(
                client_stream,
                Box::new(crate::transport::V2Transport::with_utreexo(init_cipher)),
            );
            let mut peer_framing = crate::transport::PeerFraming::v2(Box::new(
                crate::transport::V2Transport::with_utreexo(resp_cipher),
            ));

            let uproof_len = super::OFFLOAD_PAYLOAD_BYTES_MIN + 128;
            let bspent_len = super::OFFLOAD_PAYLOAD_BYTES_MIN + 256;
            let uproof_payload = vec![0x51u8; uproof_len];
            let bspent_payload = vec![0x52u8; bspent_len];

            let expected_uproof = uproof_payload.clone();
            let expected_bspent = bspent_payload.clone();
            let reader = tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(server_stream);
                let first = peer_framing.read_message(&mut reader).await.unwrap();
                assert_eq!(first.msg_type(), crate::protocol::UPROOF);
                assert_eq!(first.payload(), expected_uproof.as_slice());
                let second = peer_framing.read_message(&mut reader).await.unwrap();
                assert_eq!(second.msg_type(), crate::protocol::BSPENT);
                assert_eq!(second.payload(), expected_bspent.as_slice());
            });

            let budget = super::OutboundSendBudget::new();
            let peer_id = crate::peer_manager::PeerId::new(1);
            let uproof_permit = budget.try_acquire_uproof(peer_id, uproof_len).unwrap();
            let queued_uproof = super::QueuedUProof::new(
                crate::transport::WireVersion::V2,
                uproof_payload,
                uproof_permit,
            );
            let bspent_permit = budget.try_acquire(peer_id, bspent_len).unwrap();
            let queued_bspent = super::QueuedBspent::new(bspent_payload, bspent_permit);
            assert_eq!(budget.peer_queued_bytes(peer_id), uproof_len + bspent_len);

            for (outbound, expected_type, charged) in [
                (
                    crate::net_processing::PeerOutbound::UProof(queued_uproof),
                    crate::protocol::UPROOF,
                    uproof_len + bspent_len,
                ),
                (
                    crate::net_processing::PeerOutbound::BlockSpent(queued_bspent),
                    crate::protocol::BSPENT,
                    bspent_len,
                ),
            ] {
                let (release, blocker) = occupy_blocking_thread().await;
                let mut send = std::pin::pin!(socket.send_peer_outbound(outbound, None));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(send.as_mut().poll(&mut cx).is_pending());
                assert_eq!(budget.peer_queued_bytes(peer_id), charged);
                release.send(()).unwrap();
                blocker.await.unwrap();
                let (msg_type, _) = send.await.unwrap();
                assert_eq!(msg_type, expected_type);
            }
            drop(socket);
            reader.await.unwrap();
            assert_eq!(budget.peer_queued_bytes(peer_id), 0);
            assert_eq!(budget.global_queued_bytes(), 0);
        });
    }

    #[test]
    fn timed_out_sends_keep_their_budget_until_detached_framing_ends() {
        use crate::net_processing::PeerOutbound;
        use crate::transport::WireVersion;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let peer = crate::peer_manager::PeerId::new(1);
            let budget = super::OutboundSendBudget::new();
            let bytes = super::OFFLOAD_PAYLOAD_BYTES_MIN;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tokio::time::pause();
            for wire in [WireVersion::V1, WireVersion::V2] {
                let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let (_remote, _) = listener.accept().await.unwrap();
                let payload = vec![0xcd; bytes];
                let (socket, command, timeout) = match wire {
                    WireVersion::V1 => {
                        let socket =
                            super::PeerSocket::v1_with_prefix(stream, network, &network.magic());
                        let permit = budget.try_acquire(peer, bytes).unwrap();
                        let command =
                            super::OwnerToConn::Send(PeerOutbound::Block(payload), Some(permit));
                        (socket, command, super::PARTIAL_FRAME_PROGRESS_TIMEOUT)
                    }
                    WireVersion::V2 => {
                        let cipher = crate::bip324::Bip324Cipher::from_shared_secret(
                            &[0x77; crate::bip324::KEY_LEN],
                            network,
                            crate::bip324::Role::Initiator,
                        );
                        let socket = super::PeerSocket::v2(
                            stream,
                            Box::new(crate::transport::V2Transport::with_utreexo(cipher)),
                        );
                        let permit = budget.try_acquire_uproof(peer, bytes).unwrap();
                        let proof = super::QueuedUProof::new(wire, payload, permit);
                        let command = super::OwnerToConn::Send(PeerOutbound::UProof(proof), None);
                        (socket, command, super::SEND_TIMEOUT)
                    }
                };
                let receive_budget = super::ReceiveBudget::new()
                    .register_peer(peer, crate::peer_manager::PeerRole::Inbound)
                    .await;
                let (commands, inbox) = tokio::sync::mpsc::channel(1);
                let (events, mut outbox) = tokio::sync::mpsc::channel(1);
                commands.try_send(command).unwrap();
                let (release, blocker) = occupy_blocking_thread().await;
                let mut connection = std::pin::pin!(super::run_connected_loop(
                    peer,
                    socket,
                    inbox,
                    events,
                    receive_budget
                ));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(connection.as_mut().poll(&mut cx).is_pending());
                assert_eq!(commands.capacity(), 1);
                tokio::time::advance(timeout + std::time::Duration::from_millis(1)).await;
                assert!(connection.as_mut().poll(&mut cx).is_ready());
                let super::ConnToOwner::Disconnected { peer_id, error } =
                    outbox.try_recv().unwrap()
                else {
                    panic!("expected the connection to disconnect on timeout");
                };
                assert_eq!(peer_id, peer);
                match wire {
                    WireVersion::V1 => assert!(matches!(
                        error,
                        super::RunError::Io(io) if io.kind() == std::io::ErrorKind::TimedOut
                    )),
                    WireVersion::V2 => assert!(matches!(error, super::RunError::SendTimeout)),
                }
                assert_eq!(budget.peer_queued_bytes(peer), bytes);
                assert_eq!(budget.global_queued_bytes(), bytes);
                release.send(()).unwrap();
                blocker.await.unwrap();
                tokio::task::spawn_blocking(|| ()).await.unwrap();
                assert_eq!(budget.peer_queued_bytes(peer), 0);
                assert_eq!(budget.global_queued_bytes(), 0);
            }
        });
    }
}

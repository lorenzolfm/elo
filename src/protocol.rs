use crate::serialize::{Decode, Encode};

pub(crate) const PROTOCOL_VERSION: i32 = 70016;

pub(crate) const HEADERS_COUNT_MAX: usize = crate::p2p_bounds::HEADERS_COUNT_MAX;

pub(crate) const LOCATOR_HASHES_COUNT_MAX: usize = 101;

pub(crate) const INV_COUNT_MAX: usize = crate::p2p_bounds::INV_COUNT_MAX;

const INV_TYPE_TX: u32 = 1;

const INV_TYPE_BLOCK: u32 = 2;

pub(crate) const INV_TYPE_CMPCT_BLOCK: u32 = 4;

const INV_TYPE_WTX: u32 = 5;

const INV_TYPE_WITNESS_TX: u32 = 0x4000_0001;

const INV_TYPE_WITNESS_BLOCK: u32 = 0x4000_0002;

pub(crate) const INV_TYPE_UTREEXO_FLAG: u32 = 1 << 24;

pub(crate) const INV_TYPE_UTREEXO_BLOCK: u32 = 0x0100_0002;

pub(crate) const INV_TYPE_BSPENT_FLAG: u32 = 1 << 25;

pub(crate) const INV_TYPE_BSPENT: u32 = 0x0200_0002;

pub(crate) const BSPENT_VERSION: u8 = 1;

pub(crate) const GETBSPENT_PAYLOAD_BYTES: usize = 1 + 32;

pub(crate) const BSPENT_PAYLOAD_MIN_BYTES: usize = 1 + 32 + 1;

pub(crate) const GETUPROOF_MASK_TARGETS: u8 = 0x01;

pub(crate) const GETUPROOF_MASK_PROOF_HASHES: u8 = 0x02;

pub(crate) const GETUPROOF_MASK_LEAF_DATA: u8 = 0x04;

pub(crate) const GETUPROOF_MASK_ALL: u8 = 0x07;

pub(crate) const PROOF_BITMAP_BYTES_MAX: usize = crate::utreexo::PROOF_HASHES_MAX.div_ceil(8);

pub(crate) const LEAF_BITMAP_BYTES_MAX: usize = crate::utreexo::PROOF_TARGETS_MAX.div_ceil(8);

const _: () = assert!(INV_TYPE_CMPCT_BLOCK == 4);
const _: () = assert!(INV_TYPE_WITNESS_BLOCK == INV_TYPE_BLOCK | (1 << 30));
const _: () = assert!(INV_TYPE_WITNESS_TX == INV_TYPE_TX | (1 << 30));
const _: () = assert!(INV_TYPE_UTREEXO_BLOCK == INV_TYPE_BLOCK | INV_TYPE_UTREEXO_FLAG);
const _: () = assert!(INV_TYPE_BSPENT == INV_TYPE_BLOCK | INV_TYPE_BSPENT_FLAG);
const _: () = assert!(GETBSPENT_PAYLOAD_BYTES == 33);
const _: () = assert!(BSPENT_PAYLOAD_MIN_BYTES == 34);
const _: () = assert!(BSPENT_PAYLOAD_MIN_BYTES <= crate::transport::PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(
    GETUPROOF_MASK_ALL
        == GETUPROOF_MASK_TARGETS | GETUPROOF_MASK_PROOF_HASHES | GETUPROOF_MASK_LEAF_DATA
);
const _: () = assert!(
    32 + 1 + 5 + PROOF_BITMAP_BYTES_MAX + 5 + LEAF_BITMAP_BYTES_MAX
        <= crate::transport::PAYLOAD_LENGTH_MAX as usize
);

const INV_ENTRY_SIZE: usize = crate::p2p_bounds::INV_ENTRY_BYTES;

const _: () =
    assert!(3 + INV_COUNT_MAX * INV_ENTRY_SIZE <= crate::transport::PAYLOAD_LENGTH_MAX as usize);

pub(crate) const USER_AGENT_LENGTH_MAX: usize = 256;

pub(crate) const USER_AGENT_ELO: &str = concat!("/elo:", env!("CARGO_PKG_VERSION"), "/");
const _: () = assert!(USER_AGENT_ELO.len() <= USER_AGENT_LENGTH_MAX);

pub(crate) const MESSAGE_TYPE_SIZE: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MessageType([u8; MESSAGE_TYPE_SIZE]);

macro_rules! message_types {
    ($($constant:ident = $name:literal,)*) => {
        $(pub(crate) const $constant: MessageType = MessageType::from_name($name);)*

        pub(crate) const MESSAGE_TYPES: &[(MessageType, &str)] = &[$(($constant, $name)),*];
    };
}

message_types! {
    VERSION = "version",
    VERACK = "verack",
    PING = "ping",
    PONG = "pong",
    GETHEADERS = "getheaders",
    HEADERS = "headers",
    WTXIDRELAY = "wtxidrelay",
    SENDADDRV2 = "sendaddrv2",
    SENDPACKAGES = "sendpackages",
    SENDHEADERS = "sendheaders",
    INV = "inv",
    GETDATA = "getdata",
    BLOCK = "block",
    ADDR = "addr",
    ADDRV2 = "addrv2",
    GETADDR = "getaddr",
    TX = "tx",
    ANCPKGINFO = "ancpkginfo",
    NOTFOUND = "notfound",
    FEEFILTER = "feefilter",
    SENDCMPCT = "sendcmpct",
    CMPCTBLOCK = "cmpctblock",
    GETBLOCKTXN = "getblocktxn",
    BLOCKTXN = "blocktxn",
    GETCFILTERS = "getcfilters",
    CFILTER = "cfilter",
    GETCFHEADERS = "getcfheaders",
    CFHEADERS = "cfheaders",
    GETCFCHECKPT = "getcfcheckpt",
    CFCHECKPT = "cfcheckpt",
    GETUPROOF = "getuproof",
    UPROOF = "uproof",
    GETBSPENT = "getbspent",
    BSPENT = "bspent",
}

pub(crate) const SENDTXRCNCL: MessageType = MessageType::from_name("sendtxrcncl");

impl MessageType {
    pub(crate) const EMPTY: Self = Self([0; MESSAGE_TYPE_SIZE]);

    pub(crate) const fn from_name(name: &str) -> Self {
        let name = name.as_bytes();
        assert!(name.len() <= MESSAGE_TYPE_SIZE);
        let mut bytes = [0; MESSAGE_TYPE_SIZE];
        let mut index = 0;
        while index < name.len() {
            bytes[index] = name[index];
            index += 1;
        }
        Self::new(bytes).expect("a printable ASCII name")
    }

    pub(crate) const fn new(bytes: [u8; MESSAGE_TYPE_SIZE]) -> Option<Self> {
        let mut index = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            if byte == 0 {
                break;
            }
            if !matches!(byte, b' '..=b'~') {
                return None;
            }
            index += 1;
        }
        while index < bytes.len() {
            if bytes[index] != 0 {
                return None;
            }
            index += 1;
        }
        Some(Self(bytes))
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; MESSAGE_TYPE_SIZE] {
        &self.0
    }

    pub(crate) const fn const_eq(self, other: Self) -> bool {
        let mut index = 0;
        while index < MESSAGE_TYPE_SIZE {
            if self.0[index] != other.0[index] {
                return false;
            }
            index += 1;
        }
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceFlags(u64);

impl ServiceFlags {
    pub const NONE: Self = Self(0);
    pub const NETWORK: Self = Self(1);
    pub const WITNESS: Self = Self(1 << 3);
    pub const NETWORK_WITNESS: Self = Self(0b1001);
    pub const COMPACT_FILTERS: Self = Self(1 << 6);
    pub const NETWORK_LIMITED: Self = Self(1 << 10);
    pub const P2P_V2: Self = Self(1 << 11);
    pub const UTREEXO: Self = Self(1 << 12);
    pub const UTREEXO_ARCHIVE: Self = Self(1 << 13);
    pub const BSPENT: Self = Self(1 << 24);
    pub(crate) const ALL_BITS: Self = Self(u64::MAX);

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn has(self, required: Self) -> bool {
        assert!(required.0 != 0);
        self.0 & required.0 == required.0
    }

    pub const fn has_relevant_services(self) -> bool {
        self.has(Self::WITNESS) && (self.has(Self::NETWORK) || self.has(Self::NETWORK_LIMITED))
    }

    pub(crate) const fn is_all_bits(self) -> bool {
        self.0 == Self::ALL_BITS.0
    }

    pub(crate) const fn is_plausible_swiftsync(self) -> bool {
        !self.is_all_bits() && self.has(Self::NETWORK_WITNESS) && self.has(Self::BSPENT)
    }

    #[cfg(test)]
    pub(crate) const fn is_plausible_utreexo(self) -> bool {
        !self.is_all_bits() && self.has(Self::UTREEXO)
    }

    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }
}

impl std::fmt::LowerHex for ServiceFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::LowerHex::fmt(&self.0, f)
    }
}

impl Encode for ServiceFlags {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }
}

impl Decode for ServiceFlags {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        u64::decode(input).map(Self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Address {
    services: ServiceFlags,
    ip: std::net::Ipv6Addr,
    port: u16,
}

impl Address {
    pub(crate) fn new(services: ServiceFlags, address: std::net::SocketAddr) -> Self {
        let ip = match address.ip() {
            std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            std::net::IpAddr::V6(ip) => ip,
        };
        Self {
            services,
            ip,
            port: address.port(),
        }
    }
}

impl Encode for Address {
    fn encode(&self, out: &mut Vec<u8>) {
        self.services.encode(out);
        self.ip.octets().encode(out);
        self.port.to_be_bytes().encode(out);
    }
}

impl Decode for Address {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        Ok(Self {
            services: ServiceFlags::decode(input)?,
            ip: std::net::Ipv6Addr::from_octets(Decode::decode(input)?),
            port: u16::from_be_bytes(Decode::decode(input)?),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserAgent(Vec<u8>);

impl UserAgent {
    pub(crate) fn elo() -> Self {
        Self(USER_AGENT_ELO.as_bytes().to_vec())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Display for UserAgent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0.escape_ascii())
    }
}

impl TryFrom<Vec<u8>> for UserAgent {
    type Error = crate::serialize::Error;

    fn try_from(bytes: Vec<u8>) -> Result<Self, crate::serialize::Error> {
        if bytes.len() <= USER_AGENT_LENGTH_MAX {
            Ok(Self(bytes))
        } else {
            Err(crate::serialize::Error::StringTooLong {
                length: bytes.len(),
                length_max: USER_AGENT_LENGTH_MAX,
            })
        }
    }
}

impl Encode for UserAgent {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.0.len() <= USER_AGENT_LENGTH_MAX);
        crate::serialize::write_string(out, &self.0);
    }
}

impl Decode for UserAgent {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        crate::serialize::read_limited_string(input, USER_AGENT_LENGTH_MAX).map(Self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub(crate) version: i32,
    pub(crate) services: ServiceFlags,
    pub(crate) timestamp: i64,
    pub(crate) addr_recv: Address,
    pub(crate) addr_from: Address,
    pub(crate) nonce: u64,
    pub(crate) user_agent: UserAgent,
    pub(crate) start_height: i32,
    pub(crate) relay: bool,
}

impl Version {
    pub fn version(&self) -> i32 {
        self.version
    }

    pub(crate) fn services(&self) -> ServiceFlags {
        self.services
    }

    pub fn service_bits(&self) -> u64 {
        self.services.bits()
    }

    pub(crate) fn timestamp(&self) -> i64 {
        self.timestamp
    }

    pub fn user_agent(&self) -> &UserAgent {
        &self.user_agent
    }

    pub fn start_height(&self) -> i32 {
        self.start_height
    }

    pub(crate) fn relay(&self) -> bool {
        self.relay
    }
}

impl Encode for Version {
    fn encode(&self, out: &mut Vec<u8>) {
        self.version.encode(out);
        self.services.encode(out);
        self.timestamp.encode(out);
        self.addr_recv.encode(out);
        self.addr_from.encode(out);
        self.nonce.encode(out);
        self.user_agent.encode(out);
        self.start_height.encode(out);
        self.relay.encode(out);
    }
}

impl Decode for Version {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        Ok(Self {
            version: i32::decode(input)?,
            services: ServiceFlags::decode(input)?,
            timestamp: i64::decode(input)?,
            addr_recv: Address::decode(input)?,
            addr_from: Address::decode(input)?,
            nonce: u64::decode(input)?,
            user_agent: UserAgent::decode(input)?,
            start_height: i32::decode(input)?,
            relay: if input.is_empty() {
                true
            } else {
                bool::decode(input)?
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GetHeaders {
    locator: Vec<bitcoin_hashes::sha256d::Hash>,
    hash_stop: bitcoin_hashes::sha256d::Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetHeadersError {
    Payload(crate::serialize::Error),
    TooManyLocators(usize),
}

impl std::fmt::Display for GetHeadersError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GetHeadersError::Payload(error) => write!(f, "getheaders payload: {error}"),
            GetHeadersError::TooManyLocators(count) => write!(
                f,
                "{count} locator hashes, more than {LOCATOR_HASHES_COUNT_MAX}"
            ),
        }
    }
}

impl std::error::Error for GetHeadersError {}

impl GetHeaders {
    pub(crate) fn new(locator: Vec<bitcoin_hashes::sha256d::Hash>) -> GetHeaders {
        assert!(!locator.is_empty());
        assert!(locator.len() <= LOCATOR_HASHES_COUNT_MAX);
        GetHeaders {
            locator,
            hash_stop: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
        }
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, GetHeadersError> {
        let _version = u32::decode(input).map_err(GetHeadersError::Payload)?;
        let count = crate::serialize::read_compact_size(input).map_err(GetHeadersError::Payload)?;
        if count > LOCATOR_HASHES_COUNT_MAX {
            return Err(GetHeadersError::TooManyLocators(count));
        }
        let mut locator = Vec::with_capacity(count);
        for _ in 0..count {
            locator.push(
                bitcoin_hashes::sha256d::Hash::decode(input).map_err(GetHeadersError::Payload)?,
            );
        }
        let hash_stop =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(GetHeadersError::Payload)?;
        assert_eq!(locator.len(), count);
        assert!(locator.len() <= LOCATOR_HASHES_COUNT_MAX);
        Ok(Self { locator, hash_stop })
    }

    pub(crate) fn locator(&self) -> &[bitcoin_hashes::sha256d::Hash] {
        &self.locator
    }

    pub(crate) const fn hash_stop(&self) -> bitcoin_hashes::sha256d::Hash {
        self.hash_stop
    }
}

impl Encode for GetHeaders {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.locator.len() <= LOCATOR_HASHES_COUNT_MAX);
        PROTOCOL_VERSION.encode(out);
        crate::serialize::write_compact_size(out, self.locator.len());
        for hash in &self.locator {
            hash.encode(out);
        }
        self.hash_stop.encode(out);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GetDataKind {
    WitnessBlock,
    CompactBlock,
}

impl GetDataKind {
    const fn inv_type(self) -> u32 {
        match self {
            GetDataKind::WitnessBlock => INV_TYPE_WITNESS_BLOCK,
            GetDataKind::CompactBlock => INV_TYPE_CMPCT_BLOCK,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GetData {
    WitnessBlocks {
        first: bitcoin_hashes::sha256d::Hash,
        rest: Vec<bitcoin_hashes::sha256d::Hash>,
    },
    CompactBlock(bitcoin_hashes::sha256d::Hash),
}

impl GetData {
    pub(crate) fn kind(&self) -> GetDataKind {
        match self {
            GetData::WitnessBlocks { .. } => GetDataKind::WitnessBlock,
            GetData::CompactBlock(_) => GetDataKind::CompactBlock,
        }
    }

    pub(crate) fn count(&self) -> usize {
        match self {
            GetData::WitnessBlocks { rest, .. } => 1 + rest.len(),
            GetData::CompactBlock(_) => 1,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_compact(&self) -> bool {
        self.kind() == GetDataKind::CompactBlock
    }

    pub(crate) fn hashes(&self) -> impl Iterator<Item = &bitcoin_hashes::sha256d::Hash> {
        let (first, rest) = match self {
            GetData::WitnessBlocks { first, rest } => (first, rest.as_slice()),
            GetData::CompactBlock(hash) => (hash, [].as_slice()),
        };
        std::iter::once(first).chain(rest)
    }

    pub(crate) fn witness_blocks(
        first: bitcoin_hashes::sha256d::Hash,
        rest: Vec<bitcoin_hashes::sha256d::Hash>,
    ) -> GetData {
        assert!(rest.len() < INV_COUNT_MAX);
        GetData::WitnessBlocks { first, rest }
    }

    pub(crate) fn compact_block(hash: bitcoin_hashes::sha256d::Hash) -> GetData {
        GetData::CompactBlock(hash)
    }
}

impl Encode for GetData {
    fn encode(&self, out: &mut Vec<u8>) {
        let count = self.count();
        assert!(count <= INV_COUNT_MAX);
        let entries_size = count * INV_ENTRY_SIZE;
        crate::serialize::write_compact_size(out, count);
        let entries_start = out.len();
        out.reserve(entries_size);
        let inv_type = self.kind().inv_type();
        for hash in self.hashes() {
            inv_type.encode(out);
            hash.encode(out);
        }
        assert_eq!(out.len() - entries_start, entries_size);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Headers(Vec<crate::block::BlockHeader>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadersError {
    Payload(crate::serialize::Error),
    TooMany(usize),
    TxCount(std::num::NonZeroUsize),
}

impl Headers {
    pub(crate) fn new(headers: Vec<crate::block::BlockHeader>) -> Self {
        assert!(headers.len() <= HEADERS_COUNT_MAX);
        Self(headers)
    }

    pub(crate) fn encoded_size(&self) -> usize {
        assert!(self.0.len() <= HEADERS_COUNT_MAX);
        crate::serialize::compact_size_length(self.0.len())
            + self.0.len() * (crate::block::BLOCK_HEADER_SIZE + 1)
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, HeadersError> {
        let count = crate::serialize::read_compact_size(input).map_err(HeadersError::Payload)?;
        if crate::p2p_bounds::check_headers_count(count).is_err() {
            return Err(HeadersError::TooMany(count));
        }

        let mut headers = Vec::with_capacity(count);
        for _ in 0..count {
            let header = crate::block::BlockHeader::decode(input).map_err(HeadersError::Payload)?;
            let tx_count =
                crate::serialize::read_compact_size(input).map_err(HeadersError::Payload)?;
            if let Some(tx_count) = std::num::NonZeroUsize::new(tx_count) {
                return Err(HeadersError::TxCount(tx_count));
            }
            headers.push(header);
        }
        Ok(Self(headers))
    }
}

impl Encode for Headers {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.0.len() <= HEADERS_COUNT_MAX);
        crate::serialize::write_compact_size(out, self.0.len());
        out.reserve(self.0.len() * (crate::block::BLOCK_HEADER_SIZE + 1));
        for header in &self.0 {
            header.encode(out);
            0_u8.encode(out);
        }
    }
}

impl Headers {
    #[cfg(test)]
    pub(crate) fn batches(headers: Vec<crate::block::BlockHeader>) -> Vec<Self> {
        let batches: Vec<Self> = headers
            .chunks(HEADERS_COUNT_MAX)
            .map(|batch| Self(batch.to_vec()))
            .collect();
        assert_eq!(batches.len(), headers.len().div_ceil(HEADERS_COUNT_MAX));
        batches
    }

    pub(crate) fn is_full(&self) -> bool {
        self.0.len() == HEADERS_COUNT_MAX
    }

    pub(crate) fn first(&self) -> Option<&crate::block::BlockHeader> {
        self.0.first()
    }

    pub(crate) fn last(&self) -> Option<&crate::block::BlockHeader> {
        self.0.last()
    }

    pub(crate) fn as_slice(&self) -> &[crate::block::BlockHeader] {
        assert!(self.0.len() <= HEADERS_COUNT_MAX);
        &self.0
    }

    pub(crate) fn into_vec(self) -> Vec<crate::block::BlockHeader> {
        assert!(self.0.len() <= HEADERS_COUNT_MAX);
        self.0
    }
}

impl std::fmt::Display for HeadersError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeadersError::Payload(error) => write!(f, "headers payload: {error}"),
            HeadersError::TooMany(count) => {
                write!(f, "{count} headers, more than {HEADERS_COUNT_MAX}")
            }
            HeadersError::TxCount(count) => {
                write!(f, "a header has {count} transactions, not 0")
            }
        }
    }
}

impl std::error::Error for HeadersError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Inv {
    has_block: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvError {
    Payload(crate::serialize::Error),
    TooMany(usize),
}

impl Inv {
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, InvError> {
        let count = crate::serialize::read_compact_size(input).map_err(InvError::Payload)?;
        if crate::p2p_bounds::check_inv_count(count).is_err() {
            return Err(InvError::TooMany(count));
        }

        let mut has_block = false;
        for _ in 0..count {
            let entry_type = u32::decode(input).map_err(InvError::Payload)?;
            <[u8; 32]>::decode(input).map_err(InvError::Payload)?;
            has_block |= entry_type == INV_TYPE_BLOCK;
        }
        Ok(Self { has_block })
    }

    pub(crate) fn has_block(&self) -> bool {
        self.has_block
    }
}

impl std::fmt::Display for InvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvError::Payload(error) => write!(f, "inv payload: {error}"),
            InvError::TooMany(count) => write!(f, "{count} inv entries, more than {INV_COUNT_MAX}"),
        }
    }
}

impl std::error::Error for InvError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum TxHash {
    Txid(bitcoin_hashes::sha256d::Hash),
    Wtxid(bitcoin_hashes::sha256d::Hash),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxEncoding {
    Stripped,
    Witness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxEntry {
    Txid(bitcoin_hashes::sha256d::Hash, TxEncoding),
    Wtxid(bitcoin_hashes::sha256d::Hash),
}

impl TxEntry {
    fn from_inv(entry_type: u32, hash: [u8; 32]) -> Option<TxEntry> {
        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array(hash);
        Some(match entry_type {
            INV_TYPE_TX => TxEntry::Txid(hash, TxEncoding::Stripped),
            INV_TYPE_WITNESS_TX => TxEntry::Txid(hash, TxEncoding::Witness),
            INV_TYPE_WTX => TxEntry::Wtxid(hash),
            _ => return None,
        })
    }

    fn new(hash: TxHash, txid_encoding: TxEncoding) -> TxEntry {
        match hash {
            TxHash::Txid(txid) => TxEntry::Txid(txid, txid_encoding),
            TxHash::Wtxid(wtxid) => TxEntry::Wtxid(wtxid),
        }
    }

    pub(crate) fn hash(self) -> TxHash {
        match self {
            TxEntry::Txid(txid, _) => TxHash::Txid(txid),
            TxEntry::Wtxid(wtxid) => TxHash::Wtxid(wtxid),
        }
    }

    pub(crate) fn encoding(self) -> TxEncoding {
        match self {
            TxEntry::Txid(_, encoding) => encoding,
            TxEntry::Wtxid(_) => TxEncoding::Witness,
        }
    }

    fn to_inv(self) -> (u32, bitcoin_hashes::sha256d::Hash) {
        match self {
            TxEntry::Txid(txid, TxEncoding::Stripped) => (INV_TYPE_TX, txid),
            TxEntry::Txid(txid, TxEncoding::Witness) => (INV_TYPE_WITNESS_TX, txid),
            TxEntry::Wtxid(wtxid) => (INV_TYPE_WTX, wtxid),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TxEntries(Vec<TxEntry>);

impl TxEntries {
    pub(crate) fn new(entries: Vec<TxEntry>) -> TxEntries {
        assert!(!entries.is_empty());
        assert!(entries.len() <= INV_COUNT_MAX);
        TxEntries(entries)
    }

    pub(crate) fn encoded_size(&self) -> usize {
        assert!(!self.0.is_empty());
        assert!(self.0.len() <= INV_COUNT_MAX);
        crate::serialize::compact_size_length(self.0.len())
            + self.0.len() * crate::p2p_bounds::INV_ENTRY_BYTES
    }

    pub(crate) fn announce(hashes: impl Iterator<Item = TxHash>) -> TxEntries {
        let entry = |hash| TxEntry::new(hash, TxEncoding::Stripped);
        TxEntries::new(hashes.map(entry).collect())
    }

    pub(crate) fn request(hashes: impl Iterator<Item = TxHash>) -> TxEntries {
        let entry = |hash| TxEntry::new(hash, TxEncoding::Witness);
        TxEntries::new(hashes.map(entry).collect())
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Vec<TxEntry>, InvError> {
        let count = crate::serialize::read_compact_size(input).map_err(InvError::Payload)?;
        if crate::p2p_bounds::check_inv_count(count).is_err() {
            return Err(InvError::TooMany(count));
        }
        let mut entries = Vec::new();
        for _ in 0..count {
            let entry_type = u32::decode(input).map_err(InvError::Payload)?;
            let hash = <[u8; 32]>::decode(input).map_err(InvError::Payload)?;
            entries.extend(TxEntry::from_inv(entry_type, hash));
        }
        assert!(entries.len() <= count);
        Ok(entries)
    }
}

impl Encode for TxEntries {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::serialize::write_compact_size(out, self.0.len());
        let entries_start = out.len();
        for entry in &self.0 {
            let (entry_type, hash) = entry.to_inv();
            entry_type.encode(out);
            hash.encode(out);
        }
        assert_eq!(out.len() - entries_start, self.0.len() * INV_ENTRY_SIZE);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotFoundError {
    Payload(crate::serialize::Error),
    TooMany(usize),
    TrailingBytes(usize),
}

impl std::fmt::Display for NotFoundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotFoundError::Payload(error) => write!(f, "notfound payload: {error}"),
            NotFoundError::TooMany(count) => {
                write!(f, "{count} notfound entries, more than {INV_COUNT_MAX}")
            }
            NotFoundError::TrailingBytes(remaining) => {
                write!(f, "notfound payload has {remaining} trailing bytes")
            }
        }
    }
}

impl std::error::Error for NotFoundError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockInvKind {
    Legacy,
    Witness,
    Compact,
}

impl BlockInvKind {
    pub(crate) const fn inv_type(self) -> u32 {
        match self {
            Self::Legacy => INV_TYPE_BLOCK,
            Self::Witness => INV_TYPE_WITNESS_BLOCK,
            Self::Compact => INV_TYPE_CMPCT_BLOCK,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InvItem {
    pub(crate) inv_type: u32,
    pub(crate) hash: bitcoin_hashes::sha256d::Hash,
}

impl InvItem {
    pub(crate) const fn block_kind(self) -> Option<BlockInvKind> {
        match self.inv_type {
            INV_TYPE_BLOCK => Some(BlockInvKind::Legacy),
            INV_TYPE_WITNESS_BLOCK => Some(BlockInvKind::Witness),
            INV_TYPE_CMPCT_BLOCK => Some(BlockInvKind::Compact),
            _ => None,
        }
    }

    pub(crate) const fn is_tx(self) -> bool {
        matches!(
            self.inv_type,
            INV_TYPE_TX | INV_TYPE_WTX | INV_TYPE_WITNESS_TX
        )
    }

    pub(crate) const fn is_block_spent(self) -> bool {
        self.inv_type == INV_TYPE_BSPENT
    }
}

pub(crate) fn decode_getdata_items(input: &mut &[u8]) -> Result<Vec<InvItem>, InvError> {
    let count = crate::serialize::read_compact_size(input).map_err(InvError::Payload)?;
    if crate::p2p_bounds::check_inv_count(count).is_err() {
        return Err(InvError::TooMany(count));
    }
    let mut items = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let inv_type = u32::decode(input).map_err(InvError::Payload)?;
        let hash = bitcoin_hashes::sha256d::Hash::decode(input).map_err(InvError::Payload)?;
        items.push(InvItem { inv_type, hash });
    }
    assert_eq!(items.len(), count);
    assert!(items.len() <= INV_COUNT_MAX);
    Ok(items)
}

const BLOCK_INV_SINGLE_BYTES: usize = 1 + INV_ENTRY_SIZE;

const _: () = assert!(BLOCK_INV_SINGLE_BYTES == 37);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockInv {
    hash: bitcoin_hashes::sha256d::Hash,
}

impl BlockInv {
    pub(crate) const fn single(hash: bitcoin_hashes::sha256d::Hash) -> Self {
        Self { hash }
    }

    #[cfg(test)]
    pub(crate) const fn hash(self) -> bitcoin_hashes::sha256d::Hash {
        self.hash
    }
}

impl Encode for BlockInv {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.reserve(BLOCK_INV_SINGLE_BYTES);
        crate::serialize::write_compact_size(out, 1);
        INV_TYPE_BLOCK.encode(out);
        self.hash.encode(out);
        assert_eq!(out.len() - start, BLOCK_INV_SINGLE_BYTES);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NotFound {
    items: Vec<InvItem>,
}

pub(crate) fn encode_block_inv(hash: bitcoin_hashes::sha256d::Hash, out: &mut Vec<u8>) {
    crate::serialize::write_compact_size(out, 1);
    INV_TYPE_BLOCK.encode(out);
    hash.encode(out);
}

impl NotFound {
    pub(crate) fn new(items: Vec<InvItem>) -> Self {
        assert!(!items.is_empty());
        assert!(items.len() <= INV_COUNT_MAX);
        Self { items }
    }

    pub(crate) fn encoded_size(&self) -> usize {
        assert!(!self.items.is_empty());
        assert!(self.items.len() <= INV_COUNT_MAX);
        crate::serialize::compact_size_length(self.items.len())
            + self.items.len() * crate::p2p_bounds::INV_ENTRY_BYTES
    }

    pub(crate) fn utreexo_proof(block_hash: bitcoin_hashes::sha256d::Hash) -> Self {
        Self {
            items: vec![InvItem {
                inv_type: INV_TYPE_UTREEXO_BLOCK,
                hash: block_hash,
            }],
        }
    }

    pub(crate) fn block_spent(block_hash: bitcoin_hashes::sha256d::Hash) -> Self {
        Self {
            items: vec![InvItem {
                inv_type: INV_TYPE_BSPENT,
                hash: block_hash,
            }],
        }
    }

    #[cfg(test)]
    pub(crate) fn compact_block(block_hash: bitcoin_hashes::sha256d::Hash) -> Self {
        Self {
            items: vec![InvItem {
                inv_type: INV_TYPE_CMPCT_BLOCK,
                hash: block_hash,
            }],
        }
    }

    pub(crate) fn items(&self) -> &[InvItem] {
        &self.items
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, NotFoundError> {
        let count = crate::serialize::read_compact_size(input).map_err(NotFoundError::Payload)?;
        if crate::p2p_bounds::check_inv_count(count).is_err() {
            return Err(NotFoundError::TooMany(count));
        }
        let mut items = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let inv_type = u32::decode(input).map_err(NotFoundError::Payload)?;
            let hash =
                bitcoin_hashes::sha256d::Hash::decode(input).map_err(NotFoundError::Payload)?;
            items.push(InvItem { inv_type, hash });
        }
        assert_eq!(items.len(), count);
        Ok(Self { items })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, NotFoundError> {
        let mut input = bytes;
        let not_found = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(NotFoundError::TrailingBytes(input.len()));
        }
        Ok(not_found)
    }
}

impl Encode for NotFound {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.items.len() <= INV_COUNT_MAX);
        let entries_size = self.items.len() * INV_ENTRY_SIZE;
        crate::serialize::write_compact_size(out, self.items.len());
        let entries_start = out.len();
        out.reserve(entries_size);
        for item in &self.items {
            item.inv_type.encode(out);
            item.hash.encode(out);
        }
        assert_eq!(out.len() - entries_start, entries_size);
    }
}

pub(crate) const COMPACT_BLOCK_VERSION_2: u64 = 2;

const SENDCMPCT_PAYLOAD_BYTES: usize = 1 + size_of::<u64>();

const _: () = assert!(SENDCMPCT_PAYLOAD_BYTES == 9);
const _: () = assert!(COMPACT_BLOCK_VERSION_2 == 2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SendCmpct {
    pub(crate) announce: bool,
    pub(crate) version: u64,
}

impl SendCmpct {
    pub(crate) const LOW_BANDWIDTH_V2: Self = Self {
        announce: false,
        version: COMPACT_BLOCK_VERSION_2,
    };

    pub(crate) const HIGH_BANDWIDTH_V2: Self = Self {
        announce: true,
        version: COMPACT_BLOCK_VERSION_2,
    };

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let start = input.len();
        let announce = bool::decode(input)?;
        let version = u64::decode(input)?;
        assert_eq!(start - input.len(), SENDCMPCT_PAYLOAD_BYTES);
        Ok(Self { announce, version })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, crate::serialize::Error> {
        let mut input = bytes;
        let message = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(crate::serialize::Error::UnexpectedEnd);
        }
        Ok(message)
    }
}

impl Encode for SendCmpct {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.announce.encode(out);
        self.version.encode(out);
        assert_eq!(out.len() - start, SENDCMPCT_PAYLOAD_BYTES);
    }
}

pub(crate) const SENDPACKAGES_VERSION_1: u64 = 1;

const SENDPACKAGES_PAYLOAD_BYTES: usize = size_of::<u64>();

const ANCPKGINFO_PAYLOAD_BYTES: usize = 32;

const _: () = assert!(SENDPACKAGES_VERSION_1 == 1);
const _: () = assert!(SENDPACKAGES_PAYLOAD_BYTES == 8);
const _: () = assert!(ANCPKGINFO_PAYLOAD_BYTES == 32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SendPackages {
    pub(crate) version: u64,
}

impl SendPackages {
    pub(crate) const V1: Self = Self {
        version: SENDPACKAGES_VERSION_1,
    };

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let start = input.len();
        let version = u64::decode(input)?;
        assert_eq!(start - input.len(), SENDPACKAGES_PAYLOAD_BYTES);
        Ok(Self { version })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, crate::serialize::Error> {
        let mut input = bytes;
        let message = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(crate::serialize::Error::UnexpectedEnd);
        }
        Ok(message)
    }
}

impl Encode for SendPackages {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.version.encode(out);
        assert_eq!(out.len() - start, SENDPACKAGES_PAYLOAD_BYTES);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AncPkgInfo {
    pub(crate) wtxid: bitcoin_hashes::sha256d::Hash,
}

impl AncPkgInfo {
    pub(crate) const fn new(wtxid: bitcoin_hashes::sha256d::Hash) -> Self {
        Self { wtxid }
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let start = input.len();
        let wtxid = bitcoin_hashes::sha256d::Hash::decode(input)?;
        assert_eq!(start - input.len(), ANCPKGINFO_PAYLOAD_BYTES);
        Ok(Self { wtxid })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, crate::serialize::Error> {
        let mut input = bytes;
        let message = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(crate::serialize::Error::UnexpectedEnd);
        }
        Ok(message)
    }
}

impl Encode for AncPkgInfo {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.wtxid.encode(out);
        assert_eq!(out.len() - start, ANCPKGINFO_PAYLOAD_BYTES);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ShortTxId([u8; crate::p2p_bounds::COMPACT_BLOCK_SHORT_ID_BYTES]);

impl ShortTxId {
    #[cfg(any(test, fuzzing))]
    pub(crate) const fn from_bytes(
        bytes: [u8; crate::p2p_bounds::COMPACT_BLOCK_SHORT_ID_BYTES],
    ) -> Self {
        Self(bytes)
    }

    pub(crate) const fn from_siphash(hash: u64) -> Self {
        let [b0, b1, b2, b3, b4, b5, _, _] = hash.to_le_bytes();
        Self([b0, b1, b2, b3, b4, b5])
    }

    #[cfg(test)]
    pub(crate) const fn as_bytes(&self) -> &[u8; crate::p2p_bounds::COMPACT_BLOCK_SHORT_ID_BYTES] {
        &self.0
    }
}

impl Encode for ShortTxId {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for ShortTxId {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let bytes = <[u8; crate::p2p_bounds::COMPACT_BLOCK_SHORT_ID_BYTES]>::decode(input)?;
        Ok(Self(bytes))
    }
}

fn decode_differential_index(
    last_index: Option<usize>,
    diff: usize,
    limit: usize,
) -> Option<usize> {
    assert!(limit <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
    let absolute = match last_index {
        None => diff,
        Some(prev) => prev.checked_add(diff).and_then(|sum| sum.checked_add(1))?,
    };
    (absolute < limit).then_some(absolute)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PrefilledTransaction {
    index: usize,
    transaction: crate::transaction::Transaction,
}

impl PrefilledTransaction {
    pub(crate) fn new(index: usize, transaction: crate::transaction::Transaction) -> Self {
        assert!(index < crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        Self { index, transaction }
    }

    pub(crate) fn index(&self) -> usize {
        assert!(self.index < crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        self.index
    }

    pub(crate) fn transaction(&self) -> &crate::transaction::Transaction {
        &self.transaction
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpctBlockError {
    Payload(crate::serialize::Error),
    TooManyShortIds(usize),
    TooManyPrefilled(usize),
    TooManyTransactions(usize),
    EmptyBlock,
    InvalidDiffIndex,
    TrailingBytes(usize),
}

impl std::fmt::Display for CmpctBlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CmpctBlockError::Payload(error) => write!(f, "cmpctblock payload: {error}"),
            CmpctBlockError::TooManyShortIds(count) => write!(
                f,
                "{count} compact block short ids exceeds {}",
                crate::p2p_bounds::COMPACT_BLOCK_SHORT_IDS_MAX
            ),
            CmpctBlockError::TooManyPrefilled(count) => write!(
                f,
                "{count} compact block prefilled transactions exceeds {}",
                crate::p2p_bounds::COMPACT_BLOCK_PREFILLED_TXS_MAX
            ),
            CmpctBlockError::TooManyTransactions(count) => write!(
                f,
                "{count} compact block transactions exceeds {}",
                crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX
            ),
            CmpctBlockError::EmptyBlock => write!(f, "compact block has no transactions"),
            CmpctBlockError::InvalidDiffIndex => {
                write!(f, "compact block has out-of-range differential index")
            }
            CmpctBlockError::TrailingBytes(remaining) => {
                write!(f, "cmpctblock payload has {remaining} trailing bytes")
            }
        }
    }
}

impl std::error::Error for CmpctBlockError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CmpctBlock {
    header: crate::block::BlockHeader,
    nonce: u64,
    short_ids: Vec<ShortTxId>,
    prefilled_txns: Vec<PrefilledTransaction>,
}

impl CmpctBlock {
    pub(crate) fn new(
        header: crate::block::BlockHeader,
        nonce: u64,
        short_ids: Vec<ShortTxId>,
        prefilled_txns: Vec<PrefilledTransaction>,
    ) -> Result<Self, CmpctBlockError> {
        if crate::p2p_bounds::check_compact_short_ids_count(short_ids.len()).is_err() {
            return Err(CmpctBlockError::TooManyShortIds(short_ids.len()));
        }
        if crate::p2p_bounds::check_compact_prefilled_count(prefilled_txns.len()).is_err() {
            return Err(CmpctBlockError::TooManyPrefilled(prefilled_txns.len()));
        }
        let total_txs = short_ids
            .len()
            .checked_add(prefilled_txns.len())
            .ok_or(CmpctBlockError::TooManyTransactions(usize::MAX))?;
        if total_txs == 0 {
            return Err(CmpctBlockError::EmptyBlock);
        }
        if crate::p2p_bounds::check_compact_block_txn_count(total_txs).is_err() {
            return Err(CmpctBlockError::TooManyTransactions(total_txs));
        }
        let mut last_index: Option<usize> = None;
        for prefilled in &prefilled_txns {
            if prefilled.index >= total_txs {
                return Err(CmpctBlockError::InvalidDiffIndex);
            }
            if let Some(prev) = last_index
                && prefilled.index <= prev
            {
                return Err(CmpctBlockError::InvalidDiffIndex);
            }
            last_index = Some(prefilled.index);
        }
        Ok(Self {
            header,
            nonce,
            short_ids,
            prefilled_txns,
        })
    }

    pub(crate) fn header(&self) -> crate::block::BlockHeader {
        self.header
    }

    pub(crate) fn nonce(&self) -> u64 {
        self.nonce
    }

    pub(crate) fn short_ids(&self) -> &[ShortTxId] {
        &self.short_ids
    }

    pub(crate) fn prefilled_txns(&self) -> &[PrefilledTransaction] {
        &self.prefilled_txns
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, CmpctBlockError> {
        let header = crate::block::BlockHeader::decode(input).map_err(CmpctBlockError::Payload)?;
        let nonce = u64::decode(input).map_err(CmpctBlockError::Payload)?;

        let short_id_count =
            crate::serialize::read_compact_size(input).map_err(CmpctBlockError::Payload)?;
        if crate::p2p_bounds::check_compact_short_ids_count(short_id_count).is_err() {
            return Err(CmpctBlockError::TooManyShortIds(short_id_count));
        }
        let mut short_ids = Vec::with_capacity(short_id_count.min(1024));
        for _ in 0..short_id_count {
            short_ids.push(ShortTxId::decode(input).map_err(CmpctBlockError::Payload)?);
        }
        assert_eq!(short_ids.len(), short_id_count);

        let prefilled_count =
            crate::serialize::read_compact_size(input).map_err(CmpctBlockError::Payload)?;
        if crate::p2p_bounds::check_compact_prefilled_count(prefilled_count).is_err() {
            return Err(CmpctBlockError::TooManyPrefilled(prefilled_count));
        }
        let total_txs = short_id_count
            .checked_add(prefilled_count)
            .ok_or(CmpctBlockError::TooManyTransactions(usize::MAX))?;
        if total_txs == 0 {
            return Err(CmpctBlockError::EmptyBlock);
        }
        if crate::p2p_bounds::check_compact_block_txn_count(total_txs).is_err() {
            return Err(CmpctBlockError::TooManyTransactions(total_txs));
        }

        let mut prefilled_txns = Vec::with_capacity(prefilled_count.min(64));
        let mut last_index: Option<usize> = None;
        for _ in 0..prefilled_count {
            let diff_index =
                crate::serialize::read_compact_size(input).map_err(CmpctBlockError::Payload)?;
            let transaction =
                crate::transaction::Transaction::decode(input).map_err(CmpctBlockError::Payload)?;
            let absolute_index = decode_differential_index(last_index, diff_index, total_txs)
                .ok_or(CmpctBlockError::InvalidDiffIndex)?;
            last_index = Some(absolute_index);
            prefilled_txns.push(PrefilledTransaction {
                index: absolute_index,
                transaction,
            });
        }
        assert_eq!(prefilled_txns.len(), prefilled_count);
        Ok(Self {
            header,
            nonce,
            short_ids,
            prefilled_txns,
        })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, CmpctBlockError> {
        let mut input = bytes;
        let block = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(CmpctBlockError::TrailingBytes(input.len()));
        }
        Ok(block)
    }

    pub(crate) fn total_tx_count(&self) -> usize {
        let total = self.short_ids.len() + self.prefilled_txns.len();
        assert!(total >= 1);
        assert!(total <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        total
    }

    pub(crate) fn encoded_size(&self) -> usize {
        let mut size = crate::block::BLOCK_HEADER_SIZE
            + size_of::<u64>()
            + crate::serialize::compact_size_length(self.short_ids.len())
            + self.short_ids.len() * crate::p2p_bounds::COMPACT_BLOCK_SHORT_ID_BYTES
            + crate::serialize::compact_size_length(self.prefilled_txns.len());
        let mut last_index: Option<usize> = None;
        for prefilled in &self.prefilled_txns {
            let diff = match last_index {
                None => prefilled.index,
                Some(prev) => prefilled.index - prev - 1,
            };
            last_index = Some(prefilled.index);
            size += crate::serialize::compact_size_length(diff)
                + prefilled.transaction.size_with_witness();
        }
        size
    }
}

impl Encode for CmpctBlock {
    fn encode(&self, out: &mut Vec<u8>) {
        let total_txs = self.total_tx_count();
        assert!(self.short_ids.len() <= crate::p2p_bounds::COMPACT_BLOCK_SHORT_IDS_MAX);
        assert!(self.prefilled_txns.len() <= crate::p2p_bounds::COMPACT_BLOCK_PREFILLED_TXS_MAX);
        self.header.encode(out);
        self.nonce.encode(out);
        crate::serialize::write_compact_size(out, self.short_ids.len());
        for short_id in &self.short_ids {
            short_id.encode(out);
        }
        crate::serialize::write_compact_size(out, self.prefilled_txns.len());
        let mut prev: Option<usize> = None;
        for prefilled in &self.prefilled_txns {
            assert!(prefilled.index < total_txs);
            let diff = match prev {
                None => prefilled.index,
                Some(previous) => {
                    assert!(prefilled.index > previous);
                    prefilled.index - previous - 1
                }
            };
            crate::serialize::write_compact_size(out, diff);
            prefilled.transaction.encode(out);
            prev = Some(prefilled.index);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetBlockTxnError {
    Payload(crate::serialize::Error),
    Empty,
    TooManyIndexes(usize),
    InvalidDiffIndex,
    TrailingBytes(usize),
}

impl std::fmt::Display for GetBlockTxnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GetBlockTxnError::Payload(error) => write!(f, "getblocktxn payload: {error}"),
            GetBlockTxnError::Empty => write!(f, "getblocktxn has no indexes"),
            GetBlockTxnError::TooManyIndexes(count) => write!(
                f,
                "{count} getblocktxn indexes exceeds {}",
                crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX
            ),
            GetBlockTxnError::InvalidDiffIndex => {
                write!(f, "getblocktxn has out-of-range differential index")
            }
            GetBlockTxnError::TrailingBytes(remaining) => {
                write!(f, "getblocktxn payload has {remaining} trailing bytes")
            }
        }
    }
}

impl std::error::Error for GetBlockTxnError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GetBlockTxn {
    block_hash: bitcoin_hashes::sha256d::Hash,
    indexes: Vec<usize>,
}

impl GetBlockTxn {
    pub(crate) fn new(
        block_hash: bitcoin_hashes::sha256d::Hash,
        indexes: Vec<usize>,
    ) -> GetBlockTxn {
        assert!(!indexes.is_empty());
        assert!(indexes.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        for pair in indexes.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        assert!(
            *indexes.last().expect("indexes is non-empty")
                < crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX
        );
        GetBlockTxn {
            block_hash,
            indexes,
        }
    }

    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    pub(crate) fn indexes(&self) -> &[usize] {
        &self.indexes
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, GetBlockTxnError> {
        let block_hash =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(GetBlockTxnError::Payload)?;
        let count =
            crate::serialize::read_compact_size(input).map_err(GetBlockTxnError::Payload)?;
        if count == 0 {
            return Err(GetBlockTxnError::Empty);
        }
        if crate::p2p_bounds::check_compact_block_txn_count(count).is_err() {
            return Err(GetBlockTxnError::TooManyIndexes(count));
        }
        let mut indexes = Vec::with_capacity(count.min(1024));
        let mut last_index: Option<usize> = None;
        for _ in 0..count {
            let diff =
                crate::serialize::read_compact_size(input).map_err(GetBlockTxnError::Payload)?;
            let absolute = decode_differential_index(
                last_index,
                diff,
                crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX,
            )
            .ok_or(GetBlockTxnError::InvalidDiffIndex)?;
            last_index = Some(absolute);
            indexes.push(absolute);
        }
        assert_eq!(indexes.len(), count);
        Ok(Self {
            block_hash,
            indexes,
        })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, GetBlockTxnError> {
        let mut input = bytes;
        let request = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(GetBlockTxnError::TrailingBytes(input.len()));
        }
        Ok(request)
    }
}

impl Encode for GetBlockTxn {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(!self.indexes.is_empty());
        assert!(self.indexes.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        self.block_hash.encode(out);
        crate::serialize::write_compact_size(out, self.indexes.len());
        let mut prev: Option<usize> = None;
        for &index in &self.indexes {
            assert!(index < crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
            let diff = match prev {
                None => index,
                Some(previous) => {
                    assert!(index > previous);
                    index - previous - 1
                }
            };
            crate::serialize::write_compact_size(out, diff);
            prev = Some(index);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockTxnError {
    Payload(crate::serialize::Error),
    TooManyTransactions(usize),
    CountMismatch { expected: usize, actual: usize },
    TrailingBytes(usize),
}

impl std::fmt::Display for BlockTxnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockTxnError::Payload(error) => write!(f, "blocktxn payload: {error}"),
            BlockTxnError::TooManyTransactions(count) => write!(
                f,
                "{count} blocktxn transactions exceeds {}",
                crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX
            ),
            BlockTxnError::CountMismatch { expected, actual } => write!(
                f,
                "blocktxn returned {actual} transactions, expected {expected}"
            ),
            BlockTxnError::TrailingBytes(remaining) => {
                write!(f, "blocktxn payload has {remaining} trailing bytes")
            }
        }
    }
}

impl std::error::Error for BlockTxnError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockTxn {
    block_hash: bitcoin_hashes::sha256d::Hash,
    transactions: Vec<crate::transaction::Transaction>,
}

impl BlockTxn {
    pub(crate) fn new(
        block_hash: bitcoin_hashes::sha256d::Hash,
        transactions: Vec<crate::transaction::Transaction>,
    ) -> Self {
        assert!(transactions.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        Self {
            block_hash,
            transactions,
        }
    }

    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    pub(crate) fn transactions(&self) -> &[crate::transaction::Transaction] {
        assert!(self.transactions.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        &self.transactions
    }

    pub(crate) fn encoded_size(&self) -> usize {
        assert!(self.transactions.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        let mut size = 32 + crate::serialize::compact_size_length(self.transactions.len());
        for tx in &self.transactions {
            size += tx.size_with_witness();
        }
        size
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, BlockTxnError> {
        let block_hash =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(BlockTxnError::Payload)?;
        let count = crate::serialize::read_compact_size(input).map_err(BlockTxnError::Payload)?;
        if crate::p2p_bounds::check_compact_block_txn_count(count).is_err() {
            return Err(BlockTxnError::TooManyTransactions(count));
        }
        let mut transactions = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            let tx =
                crate::transaction::Transaction::decode(input).map_err(BlockTxnError::Payload)?;
            transactions.push(tx);
        }
        assert_eq!(transactions.len(), count);
        Ok(Self {
            block_hash,
            transactions,
        })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockTxnError> {
        let mut input = bytes;
        let block_txn = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(BlockTxnError::TrailingBytes(input.len()));
        }
        Ok(block_txn)
    }
}

impl Encode for BlockTxn {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.transactions.len() <= crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX);
        self.block_hash.encode(out);
        crate::serialize::write_compact_size(out, self.transactions.len());
        for tx in &self.transactions {
            tx.encode(out);
        }
    }
}

const BLOCK_FILTER_HASH_BYTES: usize = size_of::<bitcoin_hashes::sha256d::Hash>();
const BLOCK_FILTER_RANGE_REQUEST_PAYLOAD_BYTES: usize =
    size_of::<u8>() + size_of::<u32>() + BLOCK_FILTER_HASH_BYTES;
const GETCFCHECKPT_PAYLOAD_BYTES: usize = size_of::<u8>() + BLOCK_FILTER_HASH_BYTES;

const _: () = assert!(BLOCK_FILTER_HASH_BYTES == 32);
const _: () = assert!(BLOCK_FILTER_RANGE_REQUEST_PAYLOAD_BYTES == 37);
const _: () = assert!(GETCFCHECKPT_PAYLOAD_BYTES == 33);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockFilterError {
    Payload(crate::serialize::Error),
    TrailingBytes(usize),
    UnsupportedFilterType(u8),
    StartHeightExceedsStop { start_height: u32, stop_height: u32 },
    TooManyFilters(usize),
    TooManyFilterHeaders(usize),
    TooManyCheckpoints(usize),
    FilterTooLarge(usize),
}

impl std::fmt::Display for BlockFilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockFilterError::Payload(error) => write!(f, "block filter payload: {error}"),
            BlockFilterError::TrailingBytes(remaining) => {
                write!(f, "block filter payload has {remaining} trailing bytes")
            }
            BlockFilterError::UnsupportedFilterType(filter_type) => {
                write!(f, "unsupported compact filter type {filter_type}")
            }
            BlockFilterError::StartHeightExceedsStop {
                start_height,
                stop_height,
            } => write!(
                f,
                "compact filter start height {start_height} exceeds stop height {stop_height}"
            ),
            BlockFilterError::TooManyFilters(count) => write!(
                f,
                "{count} compact filters exceeds {}",
                crate::p2p_bounds::CFILTERS_COUNT_MAX
            ),
            BlockFilterError::TooManyFilterHeaders(count) => write!(
                f,
                "{count} compact filter headers exceeds {}",
                crate::p2p_bounds::CFHEADERS_COUNT_MAX
            ),
            BlockFilterError::TooManyCheckpoints(count) => write!(
                f,
                "{count} compact filter checkpoints exceeds {}",
                crate::p2p_bounds::CFCHECKPT_COUNT_MAX
            ),
            BlockFilterError::FilterTooLarge(length) => write!(
                f,
                "{length} compact filter bytes exceeds {}",
                crate::p2p_bounds::CFILTER_BYTES_MAX
            ),
        }
    }
}

impl std::error::Error for BlockFilterError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockFilterType {
    Basic,
}

impl BlockFilterType {
    pub(crate) const fn from_wire(byte: u8) -> Result<Self, BlockFilterError> {
        match byte {
            crate::blockfilter::BASIC_FILTER_TYPE => Ok(Self::Basic),
            other => Err(BlockFilterError::UnsupportedFilterType(other)),
        }
    }

    pub(crate) const fn to_wire(self) -> u8 {
        match self {
            Self::Basic => crate::blockfilter::BASIC_FILTER_TYPE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockFilterHashListKind {
    FilterHeaders,
    Checkpoints,
}

impl BlockFilterHashListKind {
    const fn check_count(self, count: usize) -> Result<(), BlockFilterError> {
        match self {
            Self::FilterHeaders => match crate::p2p_bounds::check_cfheaders_count(count) {
                Ok(()) => Ok(()),
                Err(_) => Err(BlockFilterError::TooManyFilterHeaders(count)),
            },
            Self::Checkpoints => match crate::p2p_bounds::check_cfcheckpt_count(count) {
                Ok(()) => Ok(()),
                Err(_) => Err(BlockFilterError::TooManyCheckpoints(count)),
            },
        }
    }
}

fn decode_block_filter_message<T>(
    bytes: &[u8],
    decode: impl FnOnce(&mut &[u8]) -> Result<T, BlockFilterError>,
) -> Result<T, BlockFilterError> {
    let mut input = bytes;
    let message = decode(&mut input)?;
    assert!(input.len() < bytes.len());
    if input.is_empty() {
        Ok(message)
    } else {
        Err(BlockFilterError::TrailingBytes(input.len()))
    }
}

fn decode_block_filter_range_request(
    input: &mut &[u8],
) -> Result<(BlockFilterType, u32, bitcoin_hashes::sha256d::Hash), BlockFilterError> {
    let start = input.len();
    let raw_filter_type = u8::decode(input).map_err(BlockFilterError::Payload)?;
    let start_height = u32::decode(input).map_err(BlockFilterError::Payload)?;
    let stop_hash =
        bitcoin_hashes::sha256d::Hash::decode(input).map_err(BlockFilterError::Payload)?;
    assert_eq!(
        start - input.len(),
        BLOCK_FILTER_RANGE_REQUEST_PAYLOAD_BYTES
    );
    let filter_type = BlockFilterType::from_wire(raw_filter_type)?;
    Ok((filter_type, start_height, stop_hash))
}

fn encode_block_filter_range_request(
    filter_type: BlockFilterType,
    start_height: u32,
    stop_hash: &bitcoin_hashes::sha256d::Hash,
    out: &mut Vec<u8>,
) {
    let start = out.len();
    filter_type.to_wire().encode(out);
    start_height.encode(out);
    stop_hash.encode(out);
    assert_eq!(out.len() - start, BLOCK_FILTER_RANGE_REQUEST_PAYLOAD_BYTES);
}

#[cfg(test)]
fn decode_block_filter_hash_list(
    input: &mut &[u8],
    kind: BlockFilterHashListKind,
) -> Result<Vec<bitcoin_hashes::sha256d::Hash>, BlockFilterError> {
    let start = input.len();
    let count = crate::serialize::read_compact_size(input).map_err(BlockFilterError::Payload)?;
    kind.check_count(count)?;
    let mut hashes = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        hashes
            .push(bitcoin_hashes::sha256d::Hash::decode(input).map_err(BlockFilterError::Payload)?);
    }
    assert_eq!(hashes.len(), count);
    assert_eq!(
        start - input.len(),
        crate::serialize::compact_size_length(count) + count * BLOCK_FILTER_HASH_BYTES
    );
    Ok(hashes)
}

fn encode_block_filter_hash_list(
    kind: BlockFilterHashListKind,
    hashes: &[bitcoin_hashes::sha256d::Hash],
    out: &mut Vec<u8>,
) {
    assert!(kind.check_count(hashes.len()).is_ok());
    let hashes_bytes = hashes.len() * BLOCK_FILTER_HASH_BYTES;
    let start = out.len();
    crate::serialize::write_compact_size(out, hashes.len());
    let hashes_start = out.len();
    out.reserve(hashes_bytes);
    for hash in hashes {
        hash.encode(out);
    }
    assert_eq!(out.len() - hashes_start, hashes_bytes);
    assert_eq!(
        out.len() - start,
        crate::serialize::compact_size_length(hashes.len()) + hashes_bytes
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GetCFilters {
    filter_type: BlockFilterType,
    start_height: u32,
    stop_hash: bitcoin_hashes::sha256d::Hash,
}

impl GetCFilters {
    #[cfg(test)]
    pub(crate) const fn new(
        filter_type: BlockFilterType,
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Self {
        Self {
            filter_type,
            start_height,
            stop_hash,
        }
    }

    #[cfg(test)]
    pub(crate) const fn filter_type(self) -> BlockFilterType {
        self.filter_type
    }

    pub(crate) const fn start_height(self) -> u32 {
        self.start_height
    }

    pub(crate) const fn stop_hash(self) -> bitcoin_hashes::sha256d::Hash {
        self.stop_hash
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, BlockFilterError> {
        let (filter_type, start_height, stop_hash) = decode_block_filter_range_request(input)?;
        Ok(Self {
            filter_type,
            start_height,
            stop_hash,
        })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockFilterError> {
        decode_block_filter_message(bytes, Self::decode)
    }
}

impl Encode for GetCFilters {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_block_filter_range_request(
            self.filter_type,
            self.start_height,
            &self.stop_hash,
            out,
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CFilter {
    filter_type: BlockFilterType,
    block_hash: bitcoin_hashes::sha256d::Hash,
    filter_bytes: Vec<u8>,
}

impl CFilter {
    pub(crate) fn new(
        filter_type: BlockFilterType,
        block_hash: bitcoin_hashes::sha256d::Hash,
        filter_bytes: Vec<u8>,
    ) -> Result<Self, BlockFilterError> {
        if crate::p2p_bounds::check_cfilter_bytes(filter_bytes.len()).is_err() {
            return Err(BlockFilterError::FilterTooLarge(filter_bytes.len()));
        }
        Ok(Self {
            filter_type,
            block_hash,
            filter_bytes,
        })
    }

    pub(crate) fn encoded_size(&self) -> usize {
        1 + 32
            + crate::serialize::compact_size_length(self.filter_bytes.len())
            + self.filter_bytes.len()
    }

    #[cfg(test)]
    pub(crate) const fn filter_type(&self) -> BlockFilterType {
        self.filter_type
    }

    #[cfg(test)]
    pub(crate) const fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    #[cfg(test)]
    pub(crate) fn filter_bytes(&self) -> &[u8] {
        &self.filter_bytes
    }

    #[cfg(test)]
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, BlockFilterError> {
        let raw_filter_type = u8::decode(input).map_err(BlockFilterError::Payload)?;
        let block_hash =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(BlockFilterError::Payload)?;
        let length =
            crate::serialize::read_compact_size(input).map_err(BlockFilterError::Payload)?;
        if crate::p2p_bounds::check_cfilter_bytes(length).is_err() {
            return Err(BlockFilterError::FilterTooLarge(length));
        }
        if input.len() < length {
            return Err(BlockFilterError::Payload(
                crate::serialize::Error::UnexpectedEnd,
            ));
        }
        let (bytes, rest) = input.split_at(length);
        *input = rest;
        let filter_type = BlockFilterType::from_wire(raw_filter_type)?;
        Ok(Self {
            filter_type,
            block_hash,
            filter_bytes: bytes.to_vec(),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockFilterError> {
        decode_block_filter_message(bytes, Self::decode)
    }
}

impl Encode for CFilter {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(crate::p2p_bounds::check_cfilter_bytes(self.filter_bytes.len()).is_ok());
        let start = out.len();
        self.filter_type.to_wire().encode(out);
        self.block_hash.encode(out);
        crate::serialize::write_compact_size(out, self.filter_bytes.len());
        out.extend_from_slice(&self.filter_bytes);
        assert!(out.len() - start <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GetCFHeaders {
    filter_type: BlockFilterType,
    start_height: u32,
    stop_hash: bitcoin_hashes::sha256d::Hash,
}

impl GetCFHeaders {
    #[cfg(test)]
    pub(crate) const fn new(
        filter_type: BlockFilterType,
        start_height: u32,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Self {
        Self {
            filter_type,
            start_height,
            stop_hash,
        }
    }

    #[cfg(test)]
    pub(crate) const fn filter_type(self) -> BlockFilterType {
        self.filter_type
    }

    pub(crate) const fn start_height(self) -> u32 {
        self.start_height
    }

    pub(crate) const fn stop_hash(self) -> bitcoin_hashes::sha256d::Hash {
        self.stop_hash
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, BlockFilterError> {
        let (filter_type, start_height, stop_hash) = decode_block_filter_range_request(input)?;
        Ok(Self {
            filter_type,
            start_height,
            stop_hash,
        })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockFilterError> {
        decode_block_filter_message(bytes, Self::decode)
    }
}

impl Encode for GetCFHeaders {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_block_filter_range_request(
            self.filter_type,
            self.start_height,
            &self.stop_hash,
            out,
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CFHeaders {
    filter_type: BlockFilterType,
    stop_hash: bitcoin_hashes::sha256d::Hash,
    previous_filter_header: bitcoin_hashes::sha256d::Hash,
    filter_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
}

impl CFHeaders {
    pub(crate) fn new(
        filter_type: BlockFilterType,
        stop_hash: bitcoin_hashes::sha256d::Hash,
        previous_filter_header: bitcoin_hashes::sha256d::Hash,
        filter_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
    ) -> Result<Self, BlockFilterError> {
        if crate::p2p_bounds::check_cfheaders_count(filter_hashes.len()).is_err() {
            return Err(BlockFilterError::TooManyFilterHeaders(filter_hashes.len()));
        }
        Ok(Self {
            filter_type,
            stop_hash,
            previous_filter_header,
            filter_hashes,
        })
    }

    pub(crate) fn encoded_size(&self) -> usize {
        1 + 32
            + 32
            + crate::serialize::compact_size_length(self.filter_hashes.len())
            + self.filter_hashes.len() * 32
    }

    #[cfg(test)]
    pub(crate) const fn filter_type(&self) -> BlockFilterType {
        self.filter_type
    }

    #[cfg(test)]
    pub(crate) const fn stop_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.stop_hash
    }

    #[cfg(test)]
    pub(crate) const fn previous_filter_header(&self) -> bitcoin_hashes::sha256d::Hash {
        self.previous_filter_header
    }

    #[cfg(test)]
    pub(crate) fn filter_hashes(&self) -> &[bitcoin_hashes::sha256d::Hash] {
        &self.filter_hashes
    }

    #[cfg(test)]
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, BlockFilterError> {
        let raw_filter_type = u8::decode(input).map_err(BlockFilterError::Payload)?;
        let stop_hash =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(BlockFilterError::Payload)?;
        let previous_filter_header =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(BlockFilterError::Payload)?;
        let filter_hashes =
            decode_block_filter_hash_list(input, BlockFilterHashListKind::FilterHeaders)?;
        let filter_type = BlockFilterType::from_wire(raw_filter_type)?;
        Ok(Self {
            filter_type,
            stop_hash,
            previous_filter_header,
            filter_hashes,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockFilterError> {
        decode_block_filter_message(bytes, Self::decode)
    }
}

impl Encode for CFHeaders {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(crate::p2p_bounds::check_cfheaders_count(self.filter_hashes.len()).is_ok());
        let start = out.len();
        self.filter_type.to_wire().encode(out);
        self.stop_hash.encode(out);
        self.previous_filter_header.encode(out);
        encode_block_filter_hash_list(
            BlockFilterHashListKind::FilterHeaders,
            &self.filter_hashes,
            out,
        );
        assert!(out.len() - start <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GetCFCheckPt {
    filter_type: BlockFilterType,
    stop_hash: bitcoin_hashes::sha256d::Hash,
}

impl GetCFCheckPt {
    #[cfg(test)]
    pub(crate) const fn new(
        filter_type: BlockFilterType,
        stop_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Self {
        Self {
            filter_type,
            stop_hash,
        }
    }

    #[cfg(test)]
    pub(crate) const fn filter_type(self) -> BlockFilterType {
        self.filter_type
    }

    pub(crate) const fn stop_hash(self) -> bitcoin_hashes::sha256d::Hash {
        self.stop_hash
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, BlockFilterError> {
        let raw_filter_type = u8::decode(input).map_err(BlockFilterError::Payload)?;
        let stop_hash =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(BlockFilterError::Payload)?;
        let filter_type = BlockFilterType::from_wire(raw_filter_type)?;
        Ok(Self {
            filter_type,
            stop_hash,
        })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockFilterError> {
        decode_block_filter_message(bytes, Self::decode)
    }
}

impl Encode for GetCFCheckPt {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.filter_type.to_wire().encode(out);
        self.stop_hash.encode(out);
        assert_eq!(out.len() - start, GETCFCHECKPT_PAYLOAD_BYTES);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CFCheckPt {
    filter_type: BlockFilterType,
    stop_hash: bitcoin_hashes::sha256d::Hash,
    filter_headers: Vec<bitcoin_hashes::sha256d::Hash>,
}

impl CFCheckPt {
    pub(crate) fn new(
        filter_type: BlockFilterType,
        stop_hash: bitcoin_hashes::sha256d::Hash,
        filter_headers: Vec<bitcoin_hashes::sha256d::Hash>,
    ) -> Result<Self, BlockFilterError> {
        if crate::p2p_bounds::check_cfcheckpt_count(filter_headers.len()).is_err() {
            return Err(BlockFilterError::TooManyCheckpoints(filter_headers.len()));
        }
        Ok(Self {
            filter_type,
            stop_hash,
            filter_headers,
        })
    }

    pub(crate) fn encoded_size(&self) -> usize {
        1 + 32
            + crate::serialize::compact_size_length(self.filter_headers.len())
            + self.filter_headers.len() * 32
    }

    #[cfg(test)]
    pub(crate) const fn filter_type(&self) -> BlockFilterType {
        self.filter_type
    }

    #[cfg(test)]
    pub(crate) const fn stop_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.stop_hash
    }

    #[cfg(test)]
    pub(crate) fn filter_headers(&self) -> &[bitcoin_hashes::sha256d::Hash] {
        &self.filter_headers
    }

    #[cfg(test)]
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, BlockFilterError> {
        let raw_filter_type = u8::decode(input).map_err(BlockFilterError::Payload)?;
        let stop_hash =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(BlockFilterError::Payload)?;
        let filter_headers =
            decode_block_filter_hash_list(input, BlockFilterHashListKind::Checkpoints)?;
        let filter_type = BlockFilterType::from_wire(raw_filter_type)?;
        Ok(Self {
            filter_type,
            stop_hash,
            filter_headers,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockFilterError> {
        decode_block_filter_message(bytes, Self::decode)
    }
}

impl Encode for CFCheckPt {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(crate::p2p_bounds::check_cfcheckpt_count(self.filter_headers.len()).is_ok());
        let start = out.len();
        self.filter_type.to_wire().encode(out);
        self.stop_hash.encode(out);
        encode_block_filter_hash_list(
            BlockFilterHashListKind::Checkpoints,
            &self.filter_headers,
            out,
        );
        assert!(out.len() - start <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
    }
}

pub(crate) fn bitmap_bit_set(bitmap: &[u8], index: usize) -> bool {
    bitmap
        .get(index / 8)
        .is_some_and(|&byte| (byte & (1u8 << (index % 8))) != 0)
}

#[cfg(test)]
const BITMAP_BITS_MAX: usize =
    if crate::utreexo::PROOF_HASHES_MAX > crate::utreexo::PROOF_TARGETS_MAX {
        crate::utreexo::PROOF_HASHES_MAX
    } else {
        crate::utreexo::PROOF_TARGETS_MAX
    };

#[cfg(test)]
pub(crate) fn bitmap_from_range(start: usize, end: usize) -> Vec<u8> {
    assert!(start <= end);
    assert!(end <= BITMAP_BITS_MAX);
    if start == end {
        return Vec::new();
    }
    let mut bitmap = vec![0u8; end.div_ceil(8)];
    for index in start..end {
        bitmap[index / 8] |= 1u8 << (index % 8);
    }
    assert_eq!(bitmap.len(), end.div_ceil(8));
    assert!(bitmap_bit_set(&bitmap, start));
    assert!(bitmap_bit_set(&bitmap, end - 1));
    bitmap
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactScriptBytes(Vec<u8>);

impl CompactScriptBytes {
    pub(crate) fn new(script: Vec<u8>) -> Result<Self, UtreexoProofError> {
        if script.len() > crate::script::SCRIPT_SIZE_MAX {
            return Err(UtreexoProofError::ScriptTooLong {
                length: script.len(),
                max: crate::script::SCRIPT_SIZE_MAX,
            });
        }
        Ok(Self(script))
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        assert!(self.0.len() <= crate::script::SCRIPT_SIZE_MAX);
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CompactScriptPubKey {
    Other(CompactScriptBytes),
    PubKeyHash,
    WitnessV0PubKeyHash,
    ScriptHash,
    WitnessV0ScriptHash,
}

impl CompactScriptPubKey {
    pub(crate) fn other(script: Vec<u8>) -> Result<Self, UtreexoProofError> {
        CompactScriptBytes::new(script).map(Self::Other)
    }

    pub(crate) fn encoded_size(&self) -> usize {
        match self {
            CompactScriptPubKey::Other(script) => {
                let bytes = script.as_slice();
                1 + crate::serialize::compact_size_length(bytes.len()) + bytes.len()
            }
            CompactScriptPubKey::PubKeyHash
            | CompactScriptPubKey::WitnessV0PubKeyHash
            | CompactScriptPubKey::ScriptHash
            | CompactScriptPubKey::WitnessV0ScriptHash => 1,
        }
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        match self {
            CompactScriptPubKey::Other(script) => {
                let bytes = script.as_slice();
                0x00_u8.encode(out);
                crate::serialize::write_string(out, bytes);
            }
            CompactScriptPubKey::PubKeyHash => 0x01_u8.encode(out),
            CompactScriptPubKey::WitnessV0PubKeyHash => 0x02_u8.encode(out),
            CompactScriptPubKey::ScriptHash => 0x03_u8.encode(out),
            CompactScriptPubKey::WitnessV0ScriptHash => 0x04_u8.encode(out),
        }
        assert_eq!(out.len() - start, self.encoded_size());
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, UtreexoProofError> {
        let tag = u8::decode(input).map_err(UtreexoProofError::Payload)?;
        match tag {
            0x00 => {
                let length = crate::serialize::read_compact_size(input)
                    .map_err(UtreexoProofError::Payload)?;
                if length > crate::script::SCRIPT_SIZE_MAX {
                    return Err(UtreexoProofError::ScriptTooLong {
                        length,
                        max: crate::script::SCRIPT_SIZE_MAX,
                    });
                }
                let (bytes, rest) =
                    input
                        .split_at_checked(length)
                        .ok_or(UtreexoProofError::Payload(
                            crate::serialize::Error::UnexpectedEnd,
                        ))?;
                *input = rest;
                let bounded = CompactScriptBytes::new(bytes.to_vec())
                    .expect("length was checked against SCRIPT_SIZE_MAX");
                Ok(CompactScriptPubKey::Other(bounded))
            }
            0x01 => Ok(CompactScriptPubKey::PubKeyHash),
            0x02 => Ok(CompactScriptPubKey::WitnessV0PubKeyHash),
            0x03 => Ok(CompactScriptPubKey::ScriptHash),
            0x04 => Ok(CompactScriptPubKey::WitnessV0ScriptHash),
            other => Err(UtreexoProofError::InvalidScriptTag(other)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactLeafData {
    header_code: u32,
    amount: crate::transaction::Amount,
    script_pubkey: CompactScriptPubKey,
}

impl CompactLeafData {
    pub(crate) fn new(
        height: u32,
        is_coinbase: bool,
        amount: crate::transaction::Amount,
        script_pubkey: CompactScriptPubKey,
    ) -> Self {
        assert!(height <= (u32::MAX >> 1));
        Self {
            header_code: (height << 1) | u32::from(is_coinbase),
            amount,
            script_pubkey,
        }
    }

    #[cfg(test)]
    pub(crate) fn height(&self) -> u32 {
        self.header_code >> 1
    }

    #[cfg(test)]
    pub(crate) fn is_coinbase(&self) -> bool {
        (self.header_code & 1) != 0
    }

    #[cfg(test)]
    pub(crate) fn amount(&self) -> crate::transaction::Amount {
        self.amount
    }

    #[cfg(test)]
    pub(crate) fn script_pubkey(&self) -> &CompactScriptPubKey {
        &self.script_pubkey
    }

    pub(crate) fn encoded_size(&self) -> usize {
        size_of::<u32>() + size_of::<i64>() + self.script_pubkey.encoded_size()
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.header_code.encode(out);
        self.amount.encode(out);
        self.script_pubkey.encode(out);
        assert_eq!(out.len() - start, self.encoded_size());
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, UtreexoProofError> {
        let header_code = u32::decode(input).map_err(UtreexoProofError::Payload)?;
        let raw_amount = i64::decode(input).map_err(UtreexoProofError::Payload)?;
        let amount = crate::transaction::Amount::from_satoshis(raw_amount)
            .map_err(|_| UtreexoProofError::InvalidAmount(raw_amount))?;
        let script_pubkey = CompactScriptPubKey::decode(input)?;
        Ok(Self {
            header_code,
            amount,
            script_pubkey,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetUtreexoProofError {
    Payload(crate::serialize::Error),
    ProofBitmapTooLong { length: usize, max: usize },
    LeafBitmapTooLong { length: usize, max: usize },
    TrailingBytes(usize),
}

impl std::fmt::Display for GetUtreexoProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GetUtreexoProofError::Payload(error) => write!(f, "getuproof payload: {error}"),
            GetUtreexoProofError::ProofBitmapTooLong { length, max } => {
                write!(f, "proof bitmap of {length} bytes exceeds {max}")
            }
            GetUtreexoProofError::LeafBitmapTooLong { length, max } => {
                write!(f, "leaf bitmap of {length} bytes exceeds {max}")
            }
            GetUtreexoProofError::TrailingBytes(remaining) => {
                write!(f, "getuproof payload has {remaining} trailing bytes")
            }
        }
    }
}

impl std::error::Error for GetUtreexoProofError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GetUtreexoProof {
    block_hash: bitcoin_hashes::sha256d::Hash,
    request_mask: u8,
    proof_bitmap: Vec<u8>,
    leaf_bitmap: Vec<u8>,
}

impl GetUtreexoProof {
    #[cfg(test)]
    pub(crate) fn all(block_hash: bitcoin_hashes::sha256d::Hash) -> Self {
        Self {
            block_hash,
            request_mask: GETUPROOF_MASK_ALL,
            proof_bitmap: Vec::new(),
            leaf_bitmap: Vec::new(),
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn partial(
        block_hash: bitcoin_hashes::sha256d::Hash,
        request_mask: u8,
        proof_bitmap: Vec<u8>,
        leaf_bitmap: Vec<u8>,
    ) -> Result<Self, GetUtreexoProofError> {
        if proof_bitmap.len() > PROOF_BITMAP_BYTES_MAX {
            return Err(GetUtreexoProofError::ProofBitmapTooLong {
                length: proof_bitmap.len(),
                max: PROOF_BITMAP_BYTES_MAX,
            });
        }
        if leaf_bitmap.len() > LEAF_BITMAP_BYTES_MAX {
            return Err(GetUtreexoProofError::LeafBitmapTooLong {
                length: leaf_bitmap.len(),
                max: LEAF_BITMAP_BYTES_MAX,
            });
        }
        Ok(Self {
            block_hash,
            request_mask,
            proof_bitmap,
            leaf_bitmap,
        })
    }

    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    #[cfg(test)]
    pub(crate) fn request_mask(&self) -> u8 {
        self.request_mask
    }

    pub(crate) fn requests_targets(&self) -> bool {
        (self.request_mask & GETUPROOF_MASK_TARGETS) != 0
    }

    pub(crate) fn requests_all_proof_hashes(&self) -> bool {
        (self.request_mask & GETUPROOF_MASK_PROOF_HASHES) != 0
    }

    pub(crate) fn requests_all_leaf_data(&self) -> bool {
        (self.request_mask & GETUPROOF_MASK_LEAF_DATA) != 0
    }

    pub(crate) fn proof_bitmap(&self) -> &[u8] {
        &self.proof_bitmap
    }

    pub(crate) fn leaf_bitmap(&self) -> &[u8] {
        &self.leaf_bitmap
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn is_proof_hash_requested(&self, index: usize) -> bool {
        self.requests_all_proof_hashes() || bitmap_bit_set(&self.proof_bitmap, index)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn is_leaf_data_requested(&self, index: usize) -> bool {
        self.requests_all_leaf_data() || bitmap_bit_set(&self.leaf_bitmap, index)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.proof_bitmap.len() <= PROOF_BITMAP_BYTES_MAX);
        assert!(self.leaf_bitmap.len() <= LEAF_BITMAP_BYTES_MAX);
        self.block_hash.encode(out);
        self.request_mask.encode(out);
        crate::serialize::write_string(out, &self.proof_bitmap);
        crate::serialize::write_string(out, &self.leaf_bitmap);
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let len = 32
            + 1
            + crate::serialize::compact_size_length(self.proof_bitmap.len())
            + self.proof_bitmap.len()
            + crate::serialize::compact_size_length(self.leaf_bitmap.len())
            + self.leaf_bitmap.len();
        let mut out = Vec::with_capacity(len);
        self.encode(&mut out);
        assert_eq!(out.len(), len);
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, GetUtreexoProofError> {
        let block_hash =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(GetUtreexoProofError::Payload)?;
        let request_mask = u8::decode(input).map_err(GetUtreexoProofError::Payload)?;
        let proof_bitmap = read_limited_bitmap(input, PROOF_BITMAP_BYTES_MAX, |length, max| {
            GetUtreexoProofError::ProofBitmapTooLong { length, max }
        })?;
        let leaf_bitmap = read_limited_bitmap(input, LEAF_BITMAP_BYTES_MAX, |length, max| {
            GetUtreexoProofError::LeafBitmapTooLong { length, max }
        })?;
        Ok(Self {
            block_hash,
            request_mask,
            proof_bitmap,
            leaf_bitmap,
        })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, GetUtreexoProofError> {
        let mut input = bytes;
        let request = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(GetUtreexoProofError::TrailingBytes(input.len()));
        }
        Ok(request)
    }
}

fn read_limited_bitmap(
    input: &mut &[u8],
    max: usize,
    too_long: impl FnOnce(usize, usize) -> GetUtreexoProofError,
) -> Result<Vec<u8>, GetUtreexoProofError> {
    assert!(max <= PROOF_BITMAP_BYTES_MAX.max(LEAF_BITMAP_BYTES_MAX));
    let length =
        crate::serialize::read_compact_size(input).map_err(GetUtreexoProofError::Payload)?;
    if length > max {
        return Err(too_long(length, max));
    }
    let (bytes, rest) = input
        .split_at_checked(length)
        .ok_or(GetUtreexoProofError::Payload(
            crate::serialize::Error::UnexpectedEnd,
        ))?;
    assert_eq!(bytes.len(), length);
    *input = rest;
    Ok(bytes.to_vec())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UtreexoProofError {
    Payload(crate::serialize::Error),
    TooManyProofHashes { count: usize, max: usize },
    TooManyTargets { count: usize, max: usize },
    InvalidTargetPosition(u64),
    TooManyLeafData { count: usize, max: usize },
    InvalidAmount(i64),
    InvalidScriptTag(u8),
    ScriptTooLong { length: usize, max: usize },
    TrailingBytes(usize),
}

impl std::fmt::Display for UtreexoProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UtreexoProofError::Payload(error) => write!(f, "uproof payload: {error}"),
            UtreexoProofError::TooManyProofHashes { count, max } => {
                write!(f, "uproof has {count} proof hashes, more than {max}")
            }
            UtreexoProofError::TooManyTargets { count, max } => {
                write!(f, "uproof has {count} targets, more than {max}")
            }
            UtreexoProofError::InvalidTargetPosition(pos) => {
                write!(f, "uproof target position {pos} is outside the forest")
            }
            UtreexoProofError::TooManyLeafData { count, max } => {
                write!(f, "uproof has {count} leaf datas, more than {max}")
            }
            UtreexoProofError::InvalidAmount(amount) => {
                write!(f, "uproof leaf amount {amount} is outside money range")
            }
            UtreexoProofError::InvalidScriptTag(tag) => {
                write!(f, "uproof compact script tag {tag:#04x} is invalid")
            }
            UtreexoProofError::ScriptTooLong { length, max } => {
                write!(f, "uproof compact script of {length} bytes exceeds {max}")
            }
            UtreexoProofError::TrailingBytes(remaining) => {
                write!(f, "uproof payload has {remaining} trailing bytes")
            }
        }
    }
}

impl std::error::Error for UtreexoProofError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UtreexoProofMessage {
    block_hash: bitcoin_hashes::sha256d::Hash,
    proof_hashes: Vec<crate::utreexo::Hash>,
    targets: Vec<u64>,
    leaf_data: Vec<CompactLeafData>,
}

impl UtreexoProofMessage {
    pub(crate) fn new(
        block_hash: bitcoin_hashes::sha256d::Hash,
        proof_hashes: Vec<crate::utreexo::Hash>,
        targets: Vec<u64>,
        leaf_data: Vec<CompactLeafData>,
    ) -> Result<Self, UtreexoProofError> {
        if proof_hashes.len() > crate::utreexo::PROOF_HASHES_MAX {
            return Err(UtreexoProofError::TooManyProofHashes {
                count: proof_hashes.len(),
                max: crate::utreexo::PROOF_HASHES_MAX,
            });
        }
        if targets.len() > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(UtreexoProofError::TooManyTargets {
                count: targets.len(),
                max: crate::utreexo::PROOF_TARGETS_MAX,
            });
        }
        let pos_max = crate::utreexo::max_position_count(crate::utreexo::FOREST_ROWS_MAX);
        for &target in &targets {
            if target >= pos_max {
                return Err(UtreexoProofError::InvalidTargetPosition(target));
            }
        }
        if leaf_data.len() > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(UtreexoProofError::TooManyLeafData {
                count: leaf_data.len(),
                max: crate::utreexo::PROOF_TARGETS_MAX,
            });
        }
        Ok(Self {
            block_hash,
            proof_hashes,
            targets,
            leaf_data,
        })
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn proof_hashes(&self) -> &[crate::utreexo::Hash] {
        &self.proof_hashes
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn targets(&self) -> &[u64] {
        &self.targets
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn leaf_data(&self) -> &[CompactLeafData] {
        &self.leaf_data
    }

    pub(crate) fn encoded_size(&self) -> usize {
        assert!(self.proof_hashes.len() <= crate::utreexo::PROOF_HASHES_MAX);
        assert!(self.targets.len() <= crate::utreexo::PROOF_TARGETS_MAX);
        assert!(self.leaf_data.len() <= crate::utreexo::PROOF_TARGETS_MAX);
        let targets_bytes: usize = self
            .targets
            .iter()
            .map(|&target| crate::serialize::compact_u64_length(target))
            .sum();
        let leaves_bytes: usize = self
            .leaf_data
            .iter()
            .map(CompactLeafData::encoded_size)
            .sum();
        32 + crate::serialize::compact_size_length(self.proof_hashes.len())
            + self.proof_hashes.len() * size_of::<crate::utreexo::Hash>()
            + crate::serialize::compact_size_length(self.targets.len())
            + targets_bytes
            + crate::serialize::compact_size_length(self.leaf_data.len())
            + leaves_bytes
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.proof_hashes.len() <= crate::utreexo::PROOF_HASHES_MAX);
        assert!(self.targets.len() <= crate::utreexo::PROOF_TARGETS_MAX);
        assert!(self.leaf_data.len() <= crate::utreexo::PROOF_TARGETS_MAX);
        let start = out.len();
        self.block_hash.encode(out);
        crate::serialize::write_compact_size(out, self.proof_hashes.len());
        for hash in &self.proof_hashes {
            hash.encode(out);
        }
        crate::serialize::write_compact_size(out, self.targets.len());
        for &target in &self.targets {
            crate::serialize::write_compact_u64(out, target);
        }
        crate::serialize::write_compact_size(out, self.leaf_data.len());
        for leaf in &self.leaf_data {
            leaf.encode(out);
        }
        assert_eq!(out.len() - start, self.encoded_size());
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let size = self.encoded_size();
        let mut out = Vec::with_capacity(size);
        self.encode(&mut out);
        assert_eq!(out.len(), size);
        out
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, UtreexoProofError> {
        let block_hash =
            bitcoin_hashes::sha256d::Hash::decode(input).map_err(UtreexoProofError::Payload)?;
        let hashes_count =
            crate::serialize::read_compact_size(input).map_err(UtreexoProofError::Payload)?;
        if hashes_count > crate::utreexo::PROOF_HASHES_MAX {
            return Err(UtreexoProofError::TooManyProofHashes {
                count: hashes_count,
                max: crate::utreexo::PROOF_HASHES_MAX,
            });
        }
        let mut proof_hashes = Vec::with_capacity(hashes_count.min(1024));
        for _ in 0..hashes_count {
            let hash = crate::utreexo::Hash::decode(input).map_err(UtreexoProofError::Payload)?;
            proof_hashes.push(hash);
        }
        let targets_count =
            crate::serialize::read_compact_size(input).map_err(UtreexoProofError::Payload)?;
        if targets_count > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(UtreexoProofError::TooManyTargets {
                count: targets_count,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            });
        }
        let pos_max = crate::utreexo::max_position_count(crate::utreexo::FOREST_ROWS_MAX);
        let mut targets = Vec::with_capacity(targets_count.min(1024));
        for _ in 0..targets_count {
            let target = crate::serialize::read_compact_u64(input)
                .map_err(|error| UtreexoProofError::Payload(error.into()))?;
            if target >= pos_max {
                return Err(UtreexoProofError::InvalidTargetPosition(target));
            }
            targets.push(target);
        }
        let leaves_count =
            crate::serialize::read_compact_size(input).map_err(UtreexoProofError::Payload)?;
        if leaves_count > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(UtreexoProofError::TooManyLeafData {
                count: leaves_count,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            });
        }
        let mut leaf_data = Vec::with_capacity(leaves_count.min(1024));
        for _ in 0..leaves_count {
            leaf_data.push(CompactLeafData::decode(input)?);
        }
        assert_eq!(proof_hashes.len(), hashes_count);
        assert_eq!(targets.len(), targets_count);
        assert_eq!(leaf_data.len(), leaves_count);
        Ok(Self {
            block_hash,
            proof_hashes,
            targets,
            leaf_data,
        })
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, UtreexoProofError> {
        let mut input = bytes;
        let proof = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(UtreexoProofError::TrailingBytes(input.len()));
        }
        Ok(proof)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetBlockSpentError {
    Payload(crate::serialize::Error),
    UnsupportedVersion(u8),
    TrailingBytes(usize),
}

impl std::fmt::Display for GetBlockSpentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GetBlockSpentError::Payload(error) => write!(f, "getbspent payload: {error}"),
            GetBlockSpentError::UnsupportedVersion(version) => {
                write!(f, "getbspent unsupported version {version}")
            }
            GetBlockSpentError::TrailingBytes(remaining) => {
                write!(f, "getbspent payload has {remaining} trailing bytes")
            }
        }
    }
}

impl std::error::Error for GetBlockSpentError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GetBlockSpent {
    version: u8,
    block_hash: bitcoin_hashes::sha256d::Hash,
}

impl GetBlockSpent {
    pub(crate) fn new(block_hash: bitcoin_hashes::sha256d::Hash) -> Self {
        Self {
            version: BSPENT_VERSION,
            block_hash,
        }
    }

    pub(crate) fn block_hash(self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        assert_eq!(self.version, BSPENT_VERSION);
        self.version.encode(out);
        self.block_hash.encode(out);
        assert_eq!(out.len() - start, GETBSPENT_PAYLOAD_BYTES);
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GETBSPENT_PAYLOAD_BYTES);
        self.encode(&mut out);
        out
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, GetBlockSpentError> {
        let mut input = bytes;
        let version = u8::decode(&mut input).map_err(GetBlockSpentError::Payload)?;
        if version != BSPENT_VERSION {
            return Err(GetBlockSpentError::UnsupportedVersion(version));
        }
        let block_hash = bitcoin_hashes::sha256d::Hash::decode(&mut input)
            .map_err(GetBlockSpentError::Payload)?;
        if !input.is_empty() {
            return Err(GetBlockSpentError::TrailingBytes(input.len()));
        }
        Ok(Self {
            version,
            block_hash,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSpentError {
    Payload(crate::serialize::Error),
    TooLarge(usize),
    UnsupportedVersion(u8),
    TooManyCoins { count: usize, max: usize },
    CoinCodeOverflow(u64),
    ZeroHeight,
    HeightTooLarge(u32),
    InvalidAmount,
    InvalidScript,
    UnspendableScript,
    TrailingBytes(usize),
}

impl std::fmt::Display for BlockSpentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockSpentError::Payload(error) => write!(f, "bspent payload: {error}"),
            BlockSpentError::TooLarge(len) => {
                write!(
                    f,
                    "bspent payload of {len} bytes exceeds {}",
                    crate::transport::PAYLOAD_LENGTH_MAX
                )
            }
            BlockSpentError::UnsupportedVersion(version) => {
                write!(f, "bspent unsupported version {version}")
            }
            BlockSpentError::TooManyCoins { count, max } => {
                write!(f, "bspent has {count} coins, more than {max}")
            }
            BlockSpentError::CoinCodeOverflow(code) => {
                write!(f, "bspent coin code {code} exceeds u32::MAX")
            }
            BlockSpentError::ZeroHeight => write!(f, "bspent coin height is zero"),
            BlockSpentError::HeightTooLarge(height) => {
                write!(
                    f,
                    "bspent coin height {height} exceeds {}",
                    crate::undo::COIN_HEIGHT_MAX
                )
            }
            BlockSpentError::InvalidAmount => write!(f, "bspent coin amount is invalid"),
            BlockSpentError::InvalidScript => write!(f, "bspent coin script encoding is invalid"),
            BlockSpentError::UnspendableScript => write!(f, "bspent coin script is unspendable"),
            BlockSpentError::TrailingBytes(remaining) => {
                write!(f, "bspent payload has {remaining} trailing bytes")
            }
        }
    }
}

impl std::error::Error for BlockSpentError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockSpent {
    version: u8,
    block_hash: bitcoin_hashes::sha256d::Hash,
    spent_coins: Vec<crate::swiftsync::SpentCoin>,
}

impl BlockSpent {
    pub(crate) fn new(
        block_hash: bitcoin_hashes::sha256d::Hash,
        spent_coins: Vec<crate::swiftsync::SpentCoin>,
    ) -> Self {
        assert!(spent_coins.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
        Self {
            version: BSPENT_VERSION,
            block_hash,
            spent_coins,
        }
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        bitcoin_hashes::sha256d::Hash,
        Vec<crate::swiftsync::SpentCoin>,
    ) {
        (self.block_hash, self.spent_coins)
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        assert_eq!(self.version, BSPENT_VERSION);
        assert!(self.spent_coins.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
        self.version.encode(out);
        self.block_hash.encode(out);
        crate::serialize::write_compact_size(out, self.spent_coins.len());
        for coin in &self.spent_coins {
            let height = coin.height().get();
            assert!(height <= crate::undo::COIN_HEIGHT_MAX);
            let code = (height << 1) | u32::from(coin.is_coinbase());
            crate::coin_compression::encode_varint(out, u64::from(code));
            let amount = u64::try_from(coin.output().value().satoshis())
                .expect("spendable coin amount is non-negative");
            crate::coin_compression::encode_varint(
                out,
                crate::coin_compression::compress_amount(amount)
                    .expect("spendable coin amount is in money range"),
            );
            crate::coin_compression::compress_script(coin.output().script_pubkey().as_slice(), out)
                .expect("spendable script fits size limit");
        }
        assert!(out.len() - start >= BSPENT_PAYLOAD_MIN_BYTES);
    }

    pub(crate) fn try_to_bytes(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.encode(&mut out);
        (out.len() <= crate::transport::PAYLOAD_LENGTH_MAX as usize).then_some(out)
    }

    fn decode_header_slice(
        bytes: &[u8],
    ) -> Result<(bitcoin_hashes::sha256d::Hash, &[u8]), BlockSpentError> {
        if bytes.len() > crate::transport::PAYLOAD_LENGTH_MAX as usize {
            return Err(BlockSpentError::TooLarge(bytes.len()));
        }
        let mut input = bytes;
        let version = u8::decode(&mut input).map_err(BlockSpentError::Payload)?;
        if version != BSPENT_VERSION {
            return Err(BlockSpentError::UnsupportedVersion(version));
        }
        let block_hash =
            bitcoin_hashes::sha256d::Hash::decode(&mut input).map_err(BlockSpentError::Payload)?;
        Ok((block_hash, input))
    }

    pub(crate) fn decode_header(
        bytes: &[u8],
    ) -> Result<bitcoin_hashes::sha256d::Hash, BlockSpentError> {
        let (block_hash, _) = Self::decode_header_slice(bytes)?;
        Ok(block_hash)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockSpentError> {
        let (block_hash, mut input) = Self::decode_header_slice(bytes)?;
        let count =
            crate::serialize::read_compact_size(&mut input).map_err(BlockSpentError::Payload)?;
        let max_count = crate::transaction::TX_INPUTS_COUNT_MAX;
        if count > max_count {
            return Err(BlockSpentError::TooManyCoins {
                count,
                max: max_count,
            });
        }
        let mut spent_coins = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            let code_u64 =
                crate::coin_compression::decode_varint(&mut input).map_err(
                    |error| match error {
                        crate::coin_compression::CompressionError::UnexpectedEnd => {
                            BlockSpentError::Payload(crate::serialize::Error::UnexpectedEnd)
                        }
                        _ => BlockSpentError::CoinCodeOverflow(u64::MAX),
                    },
                )?;
            let code =
                u32::try_from(code_u64).map_err(|_| BlockSpentError::CoinCodeOverflow(code_u64))?;
            let height = code >> 1;
            let is_coinbase = (code & 1) == 1;
            let compressed_amount = crate::coin_compression::decode_varint(&mut input).map_err(
                |error| match error {
                    crate::coin_compression::CompressionError::UnexpectedEnd => {
                        BlockSpentError::Payload(crate::serialize::Error::UnexpectedEnd)
                    }
                    _ => BlockSpentError::InvalidAmount,
                },
            )?;
            let amount_u64 = crate::coin_compression::decompress_amount(compressed_amount)
                .map_err(|_| BlockSpentError::InvalidAmount)?;
            let amount_i64 = i64::try_from(amount_u64).expect("decompressed amount fits in i64");
            let script = crate::coin_compression::decompress_script(&mut input).map_err(
                |error| match error {
                    crate::coin_compression::CompressionError::UnexpectedEnd => {
                        BlockSpentError::Payload(crate::serialize::Error::UnexpectedEnd)
                    }
                    _ => BlockSpentError::InvalidScript,
                },
            )?;
            let coin =
                crate::swiftsync::SpentCoin::from_raw(amount_i64, script, height, is_coinbase)
                    .map_err(|error| match error {
                        crate::swiftsync::SpentCoinError::ZeroHeight => BlockSpentError::ZeroHeight,
                        crate::swiftsync::SpentCoinError::HeightTooLarge(h) => {
                            BlockSpentError::HeightTooLarge(h)
                        }
                        crate::swiftsync::SpentCoinError::InvalidAmount(_) => {
                            BlockSpentError::InvalidAmount
                        }
                        crate::swiftsync::SpentCoinError::ScriptTooLarge(_) => {
                            BlockSpentError::InvalidScript
                        }
                        crate::swiftsync::SpentCoinError::UnspendableScript => {
                            BlockSpentError::UnspendableScript
                        }
                    })?;
            spent_coins.push(coin);
        }
        if !input.is_empty() {
            return Err(BlockSpentError::TrailingBytes(input.len()));
        }
        assert_eq!(spent_coins.len(), count);
        Ok(Self {
            version: BSPENT_VERSION,
            block_hash,
            spent_coins,
        })
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use crate::serialize::{Decode, Encode};

    const _: () = assert!(super::HEADERS_COUNT_MAX == 2000);
    const _: () = assert!(super::USER_AGENT_LENGTH_MAX == 256);

    const VERSION_BEFORE_USER_AGENT_SIZE: usize = 80;

    const VERSION_AFTER_USER_AGENT_SIZE: usize = size_of::<i32>() + size_of::<bool>();

    const VERSION_FIXED_SIZE: usize =
        VERSION_BEFORE_USER_AGENT_SIZE + VERSION_AFTER_USER_AGENT_SIZE;

    const HEADERS_WRITTEN_COUNT_MAX: usize = super::HEADERS_COUNT_MAX + 1;

    const PERIOD_CHECKS_COUNT_MAX: usize = 8;

    pub fn version(data: &[u8]) {
        let mut input = data;
        if let Ok(version) = super::Version::decode(&mut input) {
            version_check(&version, &data[..data.len() - input.len()], input);
        }

        let written = version_write(data);
        version_read_all(&written, &[]);
        version_read_all(&written[..written.len() - size_of::<bool>()], &[]);
        version_read_all(&written, data);
        version_cut_check(&written, data);
        version_long_user_agent_check(data);
    }

    fn version_cut_check(written: &[u8], data: &[u8]) {
        let selector = data
            .iter()
            .fold(0_usize, |sum, byte| sum.wrapping_add(usize::from(*byte)));
        let without_relay = written.len() - size_of::<bool>();
        let mut input = &written[..selector % without_relay];
        assert_eq!(
            super::Version::decode(&mut input),
            Err(crate::serialize::Error::UnexpectedEnd)
        );
    }

    fn version_long_user_agent_check(data: &[u8]) {
        let excess = 1 + data.first().map_or(0, |byte| usize::from(*byte));
        let user_agent: Vec<u8> = data
            .iter()
            .copied()
            .chain(std::iter::repeat(0))
            .take(super::USER_AGENT_LENGTH_MAX + excess)
            .collect();
        let error = crate::serialize::Error::StringTooLong {
            length: user_agent.len(),
            length_max: super::USER_AGENT_LENGTH_MAX,
        };
        let mut written = vec![0; VERSION_BEFORE_USER_AGENT_SIZE];
        crate::serialize::write_string(&mut written, &user_agent);
        written.extend([0; VERSION_AFTER_USER_AGENT_SIZE]);
        assert_eq!(super::Version::decode(&mut written.as_slice()), Err(error));
        assert_eq!(super::UserAgent::try_from(user_agent), Err(error));
    }

    fn version_write(data: &[u8]) -> Vec<u8> {
        let mut fixed = [0; VERSION_FIXED_SIZE];
        for (fixed_byte, byte) in fixed.iter_mut().zip(data) {
            *fixed_byte = *byte;
        }
        let (before, after) = fixed.split_at(VERSION_BEFORE_USER_AGENT_SIZE);
        let user_agent = data.get(VERSION_FIXED_SIZE..).unwrap_or_default();
        let user_agent = &user_agent[..user_agent.len().min(super::USER_AGENT_LENGTH_MAX)];

        let mut written = before.to_vec();
        crate::serialize::write_string(&mut written, user_agent);
        written.extend_from_slice(after);
        written
    }

    fn version_read_all(payload: &[u8], after: &[u8]) {
        let stream = [payload, after].concat();
        let mut input = stream.as_slice();
        match super::Version::decode(&mut input) {
            Ok(version) => version_check(&version, payload, after),
            Err(error) => panic!("the decode refuses a valid `version`: {error}"),
        }
        assert_eq!(input, after);
    }

    fn version_check(version: &super::Version, taken: &[u8], rest: &[u8]) {
        assert_eq!(version.version(), version.version);
        assert_eq!(version.service_bits(), version.services().bits());
        assert_eq!(version.timestamp(), version.timestamp);
        assert_eq!(version.start_height(), version.start_height);
        assert_eq!(version.relay(), version.relay);
        let user_agent = version.user_agent();
        assert!(user_agent.as_bytes().len() <= super::USER_AGENT_LENGTH_MAX);
        assert_eq!(
            super::UserAgent::try_from(user_agent.as_bytes().to_vec()).as_ref(),
            Ok(user_agent)
        );
        let shown = user_agent.to_string();
        assert!(shown.len() >= user_agent.as_bytes().len());
        assert!(shown.bytes().all(|byte| matches!(byte, b' '..=b'~')));

        let mut encoded = Vec::new();
        version.encode(&mut encoded);
        let (fields, encoded_relay) = encoded.split_at(encoded.len() - size_of::<bool>());
        assert_eq!(encoded_relay, [u8::from(version.relay)]);
        match taken.strip_prefix(fields) {
            Some([]) => {
                assert!(rest.is_empty());
                assert!(version.relay);
            }
            Some([relay]) => assert_eq!(version.relay, *relay != 0),
            _ => panic!("the decode took {taken:02x?}, and the encode wrote {encoded:02x?}"),
        }
    }

    pub fn headers(data: &[u8]) {
        let mut input = data;
        if let Ok(headers) = super::Headers::decode(&mut input) {
            headers_check(headers, &data[..data.len() - input.len()]);
        }

        let [count_low, count_high, bytes @ ..] = data else {
            return;
        };
        let count = usize::from(u16::from_le_bytes([*count_low, *count_high]))
            % (HEADERS_WRITTEN_COUNT_MAX + 1);
        let header_bytes_size = bytes.len().min(count * crate::block::BLOCK_HEADER_SIZE);
        let (header_bytes, after) = bytes.split_at(header_bytes_size);
        let mut written = headers_write(count, header_bytes);
        let batch_size = written.len();
        written.extend_from_slice(after);
        let mut input = written.as_slice();
        match super::Headers::decode(&mut input) {
            Ok(headers) => {
                assert!(count <= super::HEADERS_COUNT_MAX);
                assert_eq!(input, after);
                assert_eq!(headers.is_full(), count == super::HEADERS_COUNT_MAX);
                headers_check(headers, &written[..batch_size]);
            }
            Err(error) => {
                assert!(count > super::HEADERS_COUNT_MAX);
                assert_eq!(error, super::HeadersError::TooMany(count));
            }
        }
    }

    fn headers_write(count: usize, bytes: &[u8]) -> Vec<u8> {
        assert!(count <= HEADERS_WRITTEN_COUNT_MAX);
        let mut bytes = bytes.iter().copied().chain(std::iter::repeat(0));
        let mut written = Vec::new();
        crate::serialize::write_compact_size(&mut written, count);
        for _ in 0..count {
            written.extend(bytes.by_ref().take(crate::block::BLOCK_HEADER_SIZE));
            crate::serialize::write_compact_size(&mut written, 0);
        }
        written
    }

    fn headers_check(headers: super::Headers, taken: &[u8]) {
        let headers = headers.into_vec();
        let mut encoded = Vec::new();
        crate::serialize::write_compact_size(&mut encoded, headers.len());
        let mut below = None;
        let mut period_checks_left = PERIOD_CHECKS_COUNT_MAX;
        for header in &headers {
            header.encode(&mut encoded);
            crate::serialize::write_compact_size(&mut encoded, 0);
            if below.replace(header) == Some(header) {
                continue;
            }
            crate::pow::fuzz::retarget_check(header);
            crate::pow::fuzz::work_check(header);
            if period_checks_left > 0 {
                period_checks_left -= 1;
                crate::pow::fuzz::permits_bits_change_check(header);
                crate::chain::fuzz::period_end_bits_check(header);
            }
            crate::chain::fuzz::timewarp_time_min_check(header);
            let network = crate::chainparams::Network::Regtest;
            if let Some((hash, _)) = crate::pow::proven(header, network) {
                assert!(hash.as_byte_array()[31] <= 0x7f);
            }
        }
        crate::pow::fuzz::required_bits_check(&headers);
        crate::chain::fuzz::median_time_past_check(&headers);
        assert_eq!(encoded, taken);
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::{Decode, Encode};

    fn core_version() -> super::Version {
        let zero = super::Address {
            services: super::ServiceFlags(0),
            ip: std::net::Ipv6Addr::UNSPECIFIED,
            port: 0,
        };
        super::Version {
            version: 70016,
            services: super::ServiceFlags(0x0c09),
            timestamp: 0x6ade_5823,
            addr_recv: zero,
            addr_from: super::Address {
                services: super::ServiceFlags(0x0c09),
                ..zero
            },
            nonce: 0x7119_7797_ae81_f0c9,
            user_agent: super::UserAgent::try_from(b"/Satoshi:31.1.0/".to_vec()).unwrap(),
            start_height: 0,
            relay: true,
        }
    }

    fn payload_with_user_agent(user_agent: &[u8]) -> Vec<u8> {
        let mut payload = crate::fixtures::version_payload();
        let start_height_and_relay =
            payload.split_off(payload.len() - size_of::<i32>() - size_of::<bool>());
        let mut core_user_agent = Vec::new();
        crate::serialize::write_string(&mut core_user_agent, b"/Satoshi:31.1.0/");
        let tail = payload.split_off(payload.len() - core_user_agent.len());
        assert_eq!(tail, core_user_agent);

        crate::serialize::write_string(&mut payload, user_agent);
        payload.extend(start_height_and_relay);
        payload
    }

    #[test]
    fn tx_entries_read_the_types_that_they_write_and_skip_the_others() {
        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([7; 32]);
        for (entry_type, entry) in [
            (1, super::TxEntry::Txid(hash, super::TxEncoding::Stripped)),
            (
                0x4000_0001,
                super::TxEntry::Txid(hash, super::TxEncoding::Witness),
            ),
            (5, super::TxEntry::Wtxid(hash)),
        ] {
            let payload = crate::fixtures::inv_payload(&[2, entry_type]);
            let read = super::TxEntries::decode(&mut payload.as_slice()).unwrap();
            assert_eq!(read.len(), 1);
            assert_eq!(read[0].to_inv().0, entry_type);
            let mut written = Vec::new();
            super::Encode::encode(&super::TxEntries::new(vec![entry]), &mut written);
            assert_eq!(written[1..5], u32::to_le_bytes(entry_type));
            assert_eq!(
                super::TxEntries::decode(&mut written.as_slice()).unwrap(),
                [entry]
            );
        }
    }

    #[test]
    fn get_headers_encodes_to_core_bytes() {
        let get_headers =
            super::GetHeaders::new(vec![crate::chainparams::Network::Regtest.genesis().hash()]);
        let mut payload = Vec::new();
        get_headers.encode(&mut payload);
        assert_eq!(
            crate::transport::encode(
                crate::chainparams::Network::Regtest,
                super::GETHEADERS,
                &payload
            ),
            crate::fixtures::hex(crate::fixtures::GETHEADERS_FRAME)
        );
    }

    #[test]
    fn get_data_encodes_to_core_bytes() {
        let get_data = super::GetData::witness_blocks(
            crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH),
            vec![crate::fixtures::hash_from_display_hex(
                crate::fixtures::BLOCK_2_HASH,
            )],
        );
        let mut payload = Vec::new();
        get_data.encode(&mut payload);
        assert_eq!(
            crate::transport::encode(
                crate::chainparams::Network::Regtest,
                super::GETDATA,
                &payload
            ),
            crate::fixtures::hex(crate::fixtures::GETDATA_FRAME)
        );
    }

    #[test]
    fn eviction_requires_witness_and_full_or_limited_network_service() {
        use super::ServiceFlags;
        assert!(ServiceFlags::NETWORK_WITNESS.has_relevant_services());
        assert!(ServiceFlags(0x0408).has_relevant_services());
        assert!(!ServiceFlags::WITNESS.has_relevant_services());
        assert!(!ServiceFlags::NETWORK.has_relevant_services());
        assert!(!ServiceFlags::NETWORK_LIMITED.has_relevant_services());
    }

    #[test]
    fn service_flags_has_requires_each_bit() {
        for (flags, has) in [
            (super::ServiceFlags::NONE, false),
            (super::ServiceFlags(0b0001), false),
            (super::ServiceFlags(0b1000), false),
            (super::ServiceFlags(0x0408), false),
            (super::ServiceFlags::NETWORK_WITNESS, true),
            (super::ServiceFlags(0x0c09), true),
        ] {
            assert_eq!(
                flags.has(super::ServiceFlags::NETWORK_WITNESS),
                has,
                "{flags:016x}"
            );
        }
        assert!(!super::ServiceFlags::NETWORK_WITNESS.has(super::ServiceFlags::P2P_V2));
        assert!(super::ServiceFlags::P2P_V2.has(super::ServiceFlags::P2P_V2));
        assert!(core_version().services.has(super::ServiceFlags::P2P_V2));
        assert_eq!(super::ServiceFlags::NETWORK.bits(), 1);
        assert_eq!(super::ServiceFlags::WITNESS.bits(), 1 << 3);
        assert_eq!(
            super::ServiceFlags::NETWORK_WITNESS.bits(),
            super::ServiceFlags::NETWORK.bits() | super::ServiceFlags::WITNESS.bits()
        );
    }

    #[test]
    fn batches_cut_headers_at_2000_in_order() {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        for (count, expected) in [
            (0, &[][..]),
            (1, &[1][..]),
            (2_000, &[2_000][..]),
            (2_001, &[2_000, 1][..]),
            (4_001, &[2_000, 2_000, 1][..]),
        ] {
            let headers: Vec<_> = (0..count)
                .map(|nonce| crate::block::BlockHeader { nonce, ..genesis })
                .collect();
            let batches = super::Headers::batches(headers.clone());
            let counts: Vec<_> = batches.iter().map(|batch| batch.0.len()).collect();
            assert_eq!(counts, expected, "{count}");
            let joined: Vec<_> = batches
                .into_iter()
                .flat_map(super::Headers::into_vec)
                .collect();
            assert_eq!(joined, headers, "{count}");
        }
    }

    #[test]
    fn headers_decodes_core_bytes() {
        let frame = crate::fixtures::hex(crate::fixtures::HEADERS_FRAME);
        let (message_header, payload) = frame.split_first_chunk().unwrap();
        let message_header =
            crate::transport::decode_header(crate::chainparams::Network::Regtest, message_header)
                .unwrap();
        let message = crate::transport::check_payload(message_header, payload.to_vec()).unwrap();
        assert_eq!(message.msg_type(), super::HEADERS);

        let mut input = message.payload();
        let headers = super::Headers::decode(&mut input).unwrap();
        assert!(!headers.is_full());
        let hashes: Vec<_> = headers
            .into_vec()
            .iter()
            .map(crate::block::BlockHeader::hash)
            .collect();
        assert_eq!(
            hashes,
            [
                crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH),
                crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_2_HASH),
            ]
        );
        assert!(input.is_empty());
    }

    #[test]
    fn headers_count_is_at_most_2000() {
        let core = crate::fixtures::headers_payload();
        let (_, entries) = core.split_first().unwrap();
        let block_1 = &entries[..80 + 1];
        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, 2000);
        for _ in 0..2000 {
            payload.extend_from_slice(block_1);
        }
        let headers = super::Headers::decode(&mut payload.as_slice()).unwrap();
        assert!(headers.is_full());
        assert_eq!(headers.into_vec().len(), 2000);

        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, 2001);
        assert_eq!(
            super::Headers::decode(&mut payload.as_slice()),
            Err(super::HeadersError::TooMany(2001))
        );
    }

    #[test]
    fn headers_refuses_a_tx_count_that_is_not_0() {
        let mut payload = crate::fixtures::headers_payload();
        let tx_count = &mut payload[1 + 80];
        assert_eq!(*tx_count, 0);
        *tx_count = 1;
        assert_eq!(
            super::Headers::decode(&mut payload.as_slice()),
            Err(super::HeadersError::TxCount(std::num::NonZeroUsize::MIN))
        );
    }

    #[test]
    fn headers_requires_each_tx_count() {
        let mut payload = crate::fixtures::headers_payload();
        payload.pop();
        assert_eq!(
            super::Headers::decode(&mut payload.as_slice()),
            Err(super::HeadersError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
    }

    #[test]
    fn headers_leaves_the_bytes_after_the_last_tx_count() {
        let mut payload = crate::fixtures::headers_payload();
        payload.push(0xaa);
        let mut input = payload.as_slice();
        let headers = super::Headers::decode(&mut input).unwrap();
        assert_eq!(headers.into_vec().len(), 2);
        assert_eq!(input, [0xaa]);
    }

    #[test]
    fn inv_has_a_block_only_with_an_entry_of_type_2() {
        for (types, has_block) in [
            (&[][..], false),
            (&[1, 5, 0x4000_0002][..], false),
            (&[2][..], true),
            (&[1, 2, 5][..], true),
            (&[2, 2][..], true),
        ] {
            let payload = crate::fixtures::inv_payload(types);
            let mut input = payload.as_slice();
            let inv = super::Inv::decode(&mut input).unwrap();
            assert_eq!(inv.has_block(), has_block, "{types:?}");
            assert!(input.is_empty());
        }
    }

    #[test]
    fn inv_count_is_at_most_50000() {
        let payload = crate::fixtures::inv_payload(&[1; 50_000]);
        assert!(
            !super::Inv::decode(&mut payload.as_slice())
                .unwrap()
                .has_block()
        );

        let mut payload = Vec::new();
        crate::serialize::write_compact_size(&mut payload, 50_001);
        assert_eq!(
            super::Inv::decode(&mut payload.as_slice()),
            Err(super::InvError::TooMany(50_001))
        );
    }

    #[test]
    fn inv_requires_each_byte_of_each_entry() {
        let mut payload = crate::fixtures::inv_payload(&[1, 2]);
        for cut in [1, 32 + 1] {
            payload.truncate(payload.len() - cut);
            assert_eq!(
                super::Inv::decode(&mut payload.as_slice()),
                Err(super::InvError::Payload(
                    crate::serialize::Error::UnexpectedEnd
                )),
                "{cut}"
            );
        }
    }

    #[test]
    fn inv_leaves_the_bytes_after_the_last_entry() {
        let mut payload = crate::fixtures::inv_payload(&[2]);
        payload.push(0xaa);
        let mut input = payload.as_slice();
        assert!(super::Inv::decode(&mut input).unwrap().has_block());
        assert_eq!(input, [0xaa]);
    }

    #[test]
    fn version_decodes_core_bytes() {
        let payload = crate::fixtures::version_payload();
        let mut input = payload.as_slice();
        let version = super::Version::decode(&mut input).unwrap();
        assert_eq!(version, core_version());
        assert_eq!(version.service_bits(), 0x0c09);
        assert!(input.is_empty());
    }

    #[test]
    fn version_encodes_to_core_bytes() {
        let mut out = Vec::new();
        core_version().encode(&mut out);
        assert_eq!(out, crate::fixtures::version_payload());
    }

    #[test]
    fn version_without_relay_relays() {
        let mut payload = crate::fixtures::version_payload();
        payload.pop();
        let version = super::Version::decode(&mut payload.as_slice()).unwrap();
        assert!(version.relay);
    }

    #[test]
    fn version_leaves_the_bytes_after_relay() {
        let mut payload = crate::fixtures::version_payload();
        payload.push(0xaa);
        let mut input = payload.as_slice();
        assert_eq!(super::Version::decode(&mut input), Ok(core_version()));
        assert_eq!(input, [0xaa]);
    }

    #[test]
    fn version_requires_start_height() {
        let mut payload = crate::fixtures::version_payload();
        payload.truncate(payload.len() - size_of::<i32>() - size_of::<bool>());
        assert_eq!(
            super::Version::decode(&mut payload.as_slice()),
            Err(crate::serialize::Error::UnexpectedEnd)
        );
    }

    #[test]
    fn user_agent_is_at_most_user_agent_length_max() {
        let user_agent = [b'a'; super::USER_AGENT_LENGTH_MAX + 1];
        let longest = &user_agent[..super::USER_AGENT_LENGTH_MAX];
        let payload = payload_with_user_agent(longest);
        let version = super::Version::decode(&mut payload.as_slice()).unwrap();
        assert_eq!(version.user_agent.as_bytes(), longest);
        assert_eq!(
            super::UserAgent::try_from(longest.to_vec()),
            Ok(version.user_agent)
        );

        let too_long = crate::serialize::Error::StringTooLong {
            length: user_agent.len(),
            length_max: super::USER_AGENT_LENGTH_MAX,
        };
        let payload = payload_with_user_agent(&user_agent);
        assert_eq!(
            super::Version::decode(&mut payload.as_slice()),
            Err(too_long)
        );
        assert_eq!(
            super::UserAgent::try_from(user_agent.to_vec()),
            Err(too_long)
        );
    }

    #[test]
    fn address_is_ipv4_mapped_with_a_big_endian_port() {
        let address = super::Address::new(
            super::ServiceFlags(1),
            std::net::SocketAddr::from(([127, 0, 0, 1], 18444)),
        );
        let bytes = crate::fixtures::hex(concat!(
            "0100000000000000",
            "00000000000000000000ffff7f000001",
            "480c"
        ));
        let mut out = Vec::new();
        address.encode(&mut out);
        assert_eq!(out, bytes);
        assert_eq!(super::Address::decode(&mut bytes.as_slice()), Ok(address));
    }

    #[test]
    fn user_agent_display_escapes_control_bytes() {
        let user_agent = super::UserAgent::try_from(b"/evil:\x1b[31m/".to_vec()).unwrap();
        assert_eq!(user_agent.to_string(), r"/evil:\x1b[31m/");
    }

    #[test]
    fn message_type_is_printable_ascii_then_nul_padding() {
        let cases: [(&[u8; super::MESSAGE_TYPE_SIZE], bool); 6] = [
            (b"verack\0\0\0\0\0\0", true),
            (b"\0\0\0\0\0\0\0\0\0\0\0\0", true),
            (b" ~\0\0\0\0\0\0\0\0\0\0", true),
            (b"ver\0ack\0\0\0\0\0", false),
            (b"verack\x1f\0\0\0\0\0", false),
            (b"verack\x7f\0\0\0\0\0", false),
        ];
        for (bytes, valid) in cases {
            assert_eq!(
                super::MessageType::new(*bytes).is_some(),
                valid,
                "{}",
                bytes.escape_ascii()
            );
        }
    }

    #[test]
    fn not_found_utreexo_proof_round_trips_and_checks_bounds() {
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        let msg = super::NotFound::utreexo_proof(hash);
        assert_eq!(
            msg.items(),
            &[super::InvItem {
                inv_type: super::INV_TYPE_UTREEXO_BLOCK,
                hash,
            }]
        );
        let mut encoded = Vec::new();
        msg.encode(&mut encoded);
        assert_eq!(encoded.len(), 1 + 4 + 32);
        assert_eq!(super::NotFound::from_bytes(&encoded), Ok(msg.clone()));

        let mut trailing = encoded.clone();
        trailing.push(0x01);
        assert_eq!(
            super::NotFound::from_bytes(&trailing),
            Err(super::NotFoundError::TrailingBytes(1))
        );

        let mut too_many = Vec::new();
        crate::serialize::write_compact_size(&mut too_many, super::INV_COUNT_MAX + 1);
        assert_eq!(
            super::NotFound::from_bytes(&too_many),
            Err(super::NotFoundError::TooMany(super::INV_COUNT_MAX + 1))
        );

        let truncated = &encoded[..encoded.len() - 1];
        assert_eq!(
            super::NotFound::from_bytes(truncated),
            Err(super::NotFoundError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
    }

    #[test]
    fn bitmap_helpers_use_lsb_first_bit_order() {
        assert!(!super::bitmap_bit_set(&[], 0));
        assert_eq!(super::bitmap_from_range(0, 0), Vec::<u8>::new());
        assert_eq!(super::bitmap_from_range(5, 5), Vec::<u8>::new());

        let range = super::bitmap_from_range(0, 10);
        assert_eq!(range, vec![0xff, 0x03]);
        for index in 0..10 {
            assert!(super::bitmap_bit_set(&range, index), "{index}");
        }
        for index in 10..24 {
            assert!(!super::bitmap_bit_set(&range, index), "{index}");
        }

        let offset_range = super::bitmap_from_range(3, 11);
        assert_eq!(offset_range, vec![0b1111_1000, 0b0000_0111]);
        for index in 0..16 {
            assert_eq!(
                super::bitmap_bit_set(&offset_range, index),
                (3..11).contains(&index),
                "{index}"
            );
        }
    }

    #[test]
    fn get_utreexo_proof_round_trips_and_enforces_limits() {
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        let all = super::GetUtreexoProof::all(hash);
        assert_eq!(all.block_hash(), hash);
        assert_eq!(all.request_mask(), 0x07);
        assert!(all.requests_targets());
        assert!(all.requests_all_proof_hashes());
        assert!(all.requests_all_leaf_data());
        assert!(all.proof_bitmap().is_empty());
        assert!(all.leaf_bitmap().is_empty());
        assert!(all.is_proof_hash_requested(0));
        assert!(all.is_proof_hash_requested(999));
        assert!(all.is_leaf_data_requested(0));
        assert!(all.is_leaf_data_requested(999));

        let bytes = all.to_bytes();
        assert_eq!(bytes.len(), 32 + 1 + 1 + 1);
        assert_eq!(super::GetUtreexoProof::from_bytes(&bytes), Ok(all));

        let partial = super::GetUtreexoProof::partial(
            hash,
            super::GETUPROOF_MASK_TARGETS,
            vec![0b0000_0101],
            vec![0b0000_1010],
        )
        .unwrap();
        assert!(partial.requests_targets());
        assert!(!partial.requests_all_proof_hashes());
        assert!(!partial.requests_all_leaf_data());
        assert_eq!(partial.proof_bitmap(), &[0b0000_0101]);
        assert_eq!(partial.leaf_bitmap(), &[0b0000_1010]);
        assert!(partial.is_proof_hash_requested(0));
        assert!(!partial.is_proof_hash_requested(1));
        assert!(partial.is_proof_hash_requested(2));
        assert!(!partial.is_proof_hash_requested(8));
        assert!(!partial.is_leaf_data_requested(0));
        assert!(partial.is_leaf_data_requested(1));
        assert!(!partial.is_leaf_data_requested(2));
        assert!(partial.is_leaf_data_requested(3));
        assert!(!partial.is_leaf_data_requested(8));

        let partial_bytes = partial.to_bytes();
        assert_eq!(
            super::GetUtreexoProof::from_bytes(&partial_bytes),
            Ok(partial)
        );

        let mut trailing = partial_bytes.clone();
        trailing.push(0x99);
        assert_eq!(
            super::GetUtreexoProof::from_bytes(&trailing),
            Err(super::GetUtreexoProofError::TrailingBytes(1))
        );

        assert_eq!(
            super::GetUtreexoProof::partial(
                hash,
                0,
                vec![0; super::PROOF_BITMAP_BYTES_MAX + 1],
                Vec::new()
            ),
            Err(super::GetUtreexoProofError::ProofBitmapTooLong {
                length: super::PROOF_BITMAP_BYTES_MAX + 1,
                max: super::PROOF_BITMAP_BYTES_MAX,
            })
        );
        assert_eq!(
            super::GetUtreexoProof::partial(
                hash,
                0,
                Vec::new(),
                vec![0; super::LEAF_BITMAP_BYTES_MAX + 1]
            ),
            Err(super::GetUtreexoProofError::LeafBitmapTooLong {
                length: super::LEAF_BITMAP_BYTES_MAX + 1,
                max: super::LEAF_BITMAP_BYTES_MAX,
            })
        );

        let max_valid = super::GetUtreexoProof::partial(
            hash,
            0,
            vec![0; super::PROOF_BITMAP_BYTES_MAX],
            vec![0; super::LEAF_BITMAP_BYTES_MAX],
        )
        .unwrap();
        assert_eq!(
            super::GetUtreexoProof::from_bytes(&max_valid.to_bytes()),
            Ok(max_valid)
        );

        let mut wire_too_big_proof = Vec::new();
        hash.encode(&mut wire_too_big_proof);
        0u8.encode(&mut wire_too_big_proof);
        crate::serialize::write_compact_size(
            &mut wire_too_big_proof,
            super::PROOF_BITMAP_BYTES_MAX + 1,
        );
        assert_eq!(
            super::GetUtreexoProof::from_bytes(&wire_too_big_proof),
            Err(super::GetUtreexoProofError::ProofBitmapTooLong {
                length: super::PROOF_BITMAP_BYTES_MAX + 1,
                max: super::PROOF_BITMAP_BYTES_MAX,
            })
        );

        let mut wire_too_big_leaf = Vec::new();
        hash.encode(&mut wire_too_big_leaf);
        0u8.encode(&mut wire_too_big_leaf);
        0u8.encode(&mut wire_too_big_leaf);
        crate::serialize::write_compact_size(
            &mut wire_too_big_leaf,
            super::LEAF_BITMAP_BYTES_MAX + 1,
        );
        assert_eq!(
            super::GetUtreexoProof::from_bytes(&wire_too_big_leaf),
            Err(super::GetUtreexoProofError::LeafBitmapTooLong {
                length: super::LEAF_BITMAP_BYTES_MAX + 1,
                max: super::LEAF_BITMAP_BYTES_MAX,
            })
        );

        assert_eq!(
            super::GetUtreexoProof::from_bytes(&partial_bytes[..partial_bytes.len() - 1]),
            Err(super::GetUtreexoProofError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
    }

    #[test]
    fn utreexo_proof_message_and_compact_leaf_round_trip_and_check_errors() {
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_2_HASH);
        let leaves = vec![
            super::CompactLeafData::new(
                100,
                true,
                crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
                super::CompactScriptPubKey::PubKeyHash,
            ),
            super::CompactLeafData::new(
                200,
                false,
                crate::transaction::Amount::from_satoshis(12_345).unwrap(),
                super::CompactScriptPubKey::WitnessV0PubKeyHash,
            ),
            super::CompactLeafData::new(
                300,
                false,
                crate::transaction::Amount::from_satoshis(67_890).unwrap(),
                super::CompactScriptPubKey::ScriptHash,
            ),
            super::CompactLeafData::new(
                400,
                false,
                crate::transaction::Amount::from_satoshis(99_999).unwrap(),
                super::CompactScriptPubKey::WitnessV0ScriptHash,
            ),
            super::CompactLeafData::new(
                978_274,
                false,
                crate::transaction::Amount::from_satoshis(1_000).unwrap(),
                super::CompactScriptPubKey::other(vec![0x51, 0x20, 0xab, 0xcd]).unwrap(),
            ),
        ];
        assert_eq!(leaves[0].height(), 100);
        assert!(leaves[0].is_coinbase());
        assert_eq!(leaves[0].amount().satoshis(), 5_000_000_000);
        assert_eq!(
            leaves[0].script_pubkey(),
            &super::CompactScriptPubKey::PubKeyHash
        );
        assert_eq!(leaves[4].height(), 978_274);
        assert!(!leaves[4].is_coinbase());
        assert_eq!(leaves[4].encoded_size(), 4 + 8 + 1 + 1 + 4);
        assert_eq!(leaves[0].encoded_size(), 4 + 8 + 1);
        assert_eq!(
            super::CompactScriptPubKey::other(vec![0x51; crate::script::SCRIPT_SIZE_MAX + 1]),
            Err(super::UtreexoProofError::ScriptTooLong {
                length: crate::script::SCRIPT_SIZE_MAX + 1,
                max: crate::script::SCRIPT_SIZE_MAX,
            })
        );

        let msg = super::UtreexoProofMessage::new(
            hash,
            vec![[0x11; 32], [0x22; 32]],
            vec![0, 0xfd, 0x1_0000, 0x1_0000_0000, 7],
            leaves.clone(),
        )
        .unwrap();
        assert_eq!(msg.block_hash(), hash);
        assert_eq!(msg.proof_hashes(), &[[0x11; 32], [0x22; 32]]);
        assert_eq!(msg.targets(), &[0, 0xfd, 0x1_0000, 0x1_0000_0000, 7]);
        assert_eq!(msg.leaf_data(), leaves.as_slice());

        let bytes = msg.to_bytes();
        assert_eq!(bytes.len(), msg.encoded_size());
        assert_eq!(super::UtreexoProofMessage::from_bytes(&bytes), Ok(msg));

        let mut trailing = bytes.clone();
        trailing.push(0x00);
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&trailing),
            Err(super::UtreexoProofError::TrailingBytes(1))
        );

        let pos_max = crate::utreexo::max_position_count(crate::utreexo::FOREST_ROWS_MAX);
        assert_eq!(
            super::UtreexoProofMessage::new(hash, Vec::new(), vec![pos_max], Vec::new()),
            Err(super::UtreexoProofError::InvalidTargetPosition(pos_max))
        );
        assert_eq!(
            super::UtreexoProofMessage::new(
                hash,
                vec![[0u8; 32]; crate::utreexo::PROOF_HASHES_MAX + 1],
                Vec::new(),
                Vec::new()
            ),
            Err(super::UtreexoProofError::TooManyProofHashes {
                count: crate::utreexo::PROOF_HASHES_MAX + 1,
                max: crate::utreexo::PROOF_HASHES_MAX,
            })
        );
        assert_eq!(
            super::UtreexoProofMessage::new(
                hash,
                Vec::new(),
                vec![0u64; crate::utreexo::PROOF_TARGETS_MAX + 1],
                Vec::new()
            ),
            Err(super::UtreexoProofError::TooManyTargets {
                count: crate::utreexo::PROOF_TARGETS_MAX + 1,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            })
        );
        assert_eq!(
            super::UtreexoProofMessage::new(
                hash,
                Vec::new(),
                Vec::new(),
                vec![
                    super::CompactLeafData::new(
                        1,
                        false,
                        crate::transaction::Amount::ZERO,
                        super::CompactScriptPubKey::PubKeyHash
                    );
                    crate::utreexo::PROOF_TARGETS_MAX + 1
                ]
            ),
            Err(super::UtreexoProofError::TooManyLeafData {
                count: crate::utreexo::PROOF_TARGETS_MAX + 1,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            })
        );

        let mut bad_tag = Vec::new();
        hash.encode(&mut bad_tag);
        0u8.encode(&mut bad_tag);
        0u8.encode(&mut bad_tag);
        1u8.encode(&mut bad_tag);
        0u32.encode(&mut bad_tag);
        0i64.encode(&mut bad_tag);
        0x05_u8.encode(&mut bad_tag);
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&bad_tag),
            Err(super::UtreexoProofError::InvalidScriptTag(0x05))
        );

        let mut too_long_script = Vec::new();
        hash.encode(&mut too_long_script);
        0u8.encode(&mut too_long_script);
        0u8.encode(&mut too_long_script);
        1u8.encode(&mut too_long_script);
        0u32.encode(&mut too_long_script);
        0i64.encode(&mut too_long_script);
        0x00_u8.encode(&mut too_long_script);
        crate::serialize::write_compact_size(
            &mut too_long_script,
            crate::script::SCRIPT_SIZE_MAX + 1,
        );
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&too_long_script),
            Err(super::UtreexoProofError::ScriptTooLong {
                length: crate::script::SCRIPT_SIZE_MAX + 1,
                max: crate::script::SCRIPT_SIZE_MAX,
            })
        );

        let mut wire_too_many_hashes = Vec::new();
        hash.encode(&mut wire_too_many_hashes);
        crate::serialize::write_compact_size(
            &mut wire_too_many_hashes,
            crate::utreexo::PROOF_HASHES_MAX + 1,
        );
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&wire_too_many_hashes),
            Err(super::UtreexoProofError::TooManyProofHashes {
                count: crate::utreexo::PROOF_HASHES_MAX + 1,
                max: crate::utreexo::PROOF_HASHES_MAX,
            })
        );

        let mut wire_too_many_targets = Vec::new();
        hash.encode(&mut wire_too_many_targets);
        0u8.encode(&mut wire_too_many_targets);
        crate::serialize::write_compact_size(
            &mut wire_too_many_targets,
            crate::utreexo::PROOF_TARGETS_MAX + 1,
        );
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&wire_too_many_targets),
            Err(super::UtreexoProofError::TooManyTargets {
                count: crate::utreexo::PROOF_TARGETS_MAX + 1,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            })
        );

        let mut wire_bad_target = Vec::new();
        hash.encode(&mut wire_bad_target);
        0u8.encode(&mut wire_bad_target);
        1u8.encode(&mut wire_bad_target);
        crate::serialize::write_compact_u64(&mut wire_bad_target, pos_max);
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&wire_bad_target),
            Err(super::UtreexoProofError::InvalidTargetPosition(pos_max))
        );

        let mut wire_too_many_leaves = Vec::new();
        hash.encode(&mut wire_too_many_leaves);
        0u8.encode(&mut wire_too_many_leaves);
        0u8.encode(&mut wire_too_many_leaves);
        crate::serialize::write_compact_size(
            &mut wire_too_many_leaves,
            crate::utreexo::PROOF_TARGETS_MAX + 1,
        );
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&wire_too_many_leaves),
            Err(super::UtreexoProofError::TooManyLeafData {
                count: crate::utreexo::PROOF_TARGETS_MAX + 1,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            })
        );

        for bad_amount in [-1_i64, crate::transaction::MONEY_MAX + 1] {
            let mut bad_amount_wire = Vec::new();
            hash.encode(&mut bad_amount_wire);
            0u8.encode(&mut bad_amount_wire);
            0u8.encode(&mut bad_amount_wire);
            1u8.encode(&mut bad_amount_wire);
            0u32.encode(&mut bad_amount_wire);
            bad_amount.encode(&mut bad_amount_wire);
            0x01_u8.encode(&mut bad_amount_wire);
            assert_eq!(
                super::UtreexoProofMessage::from_bytes(&bad_amount_wire),
                Err(super::UtreexoProofError::InvalidAmount(bad_amount))
            );
        }

        let max_script_leaf = super::CompactLeafData::new(
            1,
            false,
            crate::transaction::Amount::ZERO,
            super::CompactScriptPubKey::other(vec![0x51; crate::script::SCRIPT_SIZE_MAX]).unwrap(),
        );
        let max_script_msg =
            super::UtreexoProofMessage::new(hash, Vec::new(), Vec::new(), vec![max_script_leaf])
                .unwrap();
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&max_script_msg.to_bytes()),
            Ok(max_script_msg)
        );

        let mut max_hashes_boundary = Vec::new();
        hash.encode(&mut max_hashes_boundary);
        crate::serialize::write_compact_size(
            &mut max_hashes_boundary,
            crate::utreexo::PROOF_HASHES_MAX,
        );
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&max_hashes_boundary),
            Err(super::UtreexoProofError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut max_targets_boundary = Vec::new();
        hash.encode(&mut max_targets_boundary);
        0u8.encode(&mut max_targets_boundary);
        crate::serialize::write_compact_size(
            &mut max_targets_boundary,
            crate::utreexo::PROOF_TARGETS_MAX,
        );
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&max_targets_boundary),
            Err(super::UtreexoProofError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut max_leaves_boundary = Vec::new();
        hash.encode(&mut max_leaves_boundary);
        0u8.encode(&mut max_leaves_boundary);
        0u8.encode(&mut max_leaves_boundary);
        crate::serialize::write_compact_size(
            &mut max_leaves_boundary,
            crate::utreexo::PROOF_TARGETS_MAX,
        );
        assert_eq!(
            super::UtreexoProofMessage::from_bytes(&max_leaves_boundary),
            Err(super::UtreexoProofError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        assert!(super::ServiceFlags::UTREEXO.has(super::ServiceFlags::UTREEXO));
        assert!(super::ServiceFlags::UTREEXO_ARCHIVE.has(super::ServiceFlags::UTREEXO_ARCHIVE));
        assert_eq!(super::ServiceFlags::UTREEXO.bits(), 1 << 12);
        assert_eq!(super::ServiceFlags::UTREEXO_ARCHIVE.bits(), 1 << 13);
    }

    #[test]
    fn inv_item_distinguishes_compact_block_from_full_blocks() {
        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x33; 32]);
        let legacy = super::InvItem {
            inv_type: super::INV_TYPE_BLOCK,
            hash,
        };
        let witness = super::InvItem {
            inv_type: super::INV_TYPE_WITNESS_BLOCK,
            hash,
        };
        let compact = super::InvItem {
            inv_type: super::INV_TYPE_CMPCT_BLOCK,
            hash,
        };
        let tx = super::InvItem {
            inv_type: super::INV_TYPE_WTX,
            hash,
        };

        assert_eq!(legacy.block_kind(), Some(super::BlockInvKind::Legacy));
        assert_eq!(super::BlockInvKind::Legacy.inv_type(), legacy.inv_type);
        assert_eq!(witness.block_kind(), Some(super::BlockInvKind::Witness));
        assert_eq!(super::BlockInvKind::Witness.inv_type(), witness.inv_type);
        assert_eq!(compact.block_kind(), Some(super::BlockInvKind::Compact));
        assert_eq!(super::BlockInvKind::Compact.inv_type(), compact.inv_type);
        assert!(!compact.is_tx());
        assert_eq!(tx.block_kind(), None);
        assert!(tx.is_tx());
    }

    #[test]
    fn sendpackages_round_trips_and_rejects_bad_lengths() {
        assert_eq!(super::SENDPACKAGES.as_bytes(), b"sendpackages");
        for version in [0_u64, super::SENDPACKAGES_VERSION_1, 2, u64::MAX] {
            let msg = super::SendPackages { version };
            let mut encoded = Vec::new();
            msg.encode(&mut encoded);
            assert_eq!(encoded, version.to_le_bytes());
            assert_eq!(super::SendPackages::from_bytes(&encoded), Ok(msg));
        }

        let mut v1 = Vec::new();
        super::SendPackages::V1.encode(&mut v1);
        assert_eq!(v1, 1_u64.to_le_bytes());
        assert_eq!(
            super::SendPackages::from_bytes(&v1),
            Ok(super::SendPackages::V1)
        );

        for truncated_len in 0..v1.len() {
            assert_eq!(
                super::SendPackages::from_bytes(&v1[..truncated_len]),
                Err(crate::serialize::Error::UnexpectedEnd)
            );
        }

        let mut trailing = v1;
        trailing.push(0);
        assert_eq!(
            super::SendPackages::from_bytes(&trailing),
            Err(crate::serialize::Error::UnexpectedEnd)
        );
    }

    #[test]
    fn ancpkginfo_round_trips_and_rejects_bad_lengths() {
        assert_eq!(super::ANCPKGINFO.as_bytes(), b"ancpkginfo\0\0");
        let wtxid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
        let msg = super::AncPkgInfo::new(wtxid);
        let mut encoded = Vec::new();
        msg.encode(&mut encoded);
        assert_eq!(encoded, [0x42; 32]);
        assert_eq!(super::AncPkgInfo::from_bytes(&encoded), Ok(msg));

        for truncated_len in [0, 1, 16, 31] {
            assert_eq!(
                super::AncPkgInfo::from_bytes(&encoded[..truncated_len]),
                Err(crate::serialize::Error::UnexpectedEnd)
            );
        }

        let mut trailing = encoded;
        trailing.push(0x99);
        assert_eq!(
            super::AncPkgInfo::from_bytes(&trailing),
            Err(crate::serialize::Error::UnexpectedEnd)
        );
    }

    #[test]
    fn bip157_service_flag_and_codecs_round_trip_over_v1_and_v2() {
        use crate::serialize::Encode;

        assert_eq!(super::ServiceFlags::COMPACT_FILTERS.bits(), 1 << 6);
        assert!(
            super::ServiceFlags::NETWORK_WITNESS
                .with(super::ServiceFlags::COMPACT_FILTERS)
                .has(super::ServiceFlags::COMPACT_FILTERS)
        );
        assert!(!super::ServiceFlags::NETWORK_WITNESS.has(super::ServiceFlags::COMPACT_FILTERS));

        let hash_a = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let hash_b = bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]);
        let hash_c = bitcoin_hashes::sha256d::Hash::from_byte_array([0x33; 32]);

        let getcfilters = super::GetCFilters::new(super::BlockFilterType::Basic, 42, hash_a);
        let cfilter = super::CFilter::new(
            super::BlockFilterType::Basic,
            hash_a,
            vec![0x01, 0xab, 0xcd],
        )
        .unwrap();
        let getcfheaders = super::GetCFHeaders::new(super::BlockFilterType::Basic, 7, hash_b);
        let cfheaders = super::CFHeaders::new(
            super::BlockFilterType::Basic,
            hash_b,
            hash_a,
            vec![hash_b, hash_c],
        )
        .unwrap();
        let getcfcheckpt = super::GetCFCheckPt::new(super::BlockFilterType::Basic, hash_c);
        let cfcheckpt =
            super::CFCheckPt::new(super::BlockFilterType::Basic, hash_c, vec![hash_a, hash_b])
                .unwrap();

        let mut getcfilters_raw = Vec::new();
        getcfilters.encode(&mut getcfilters_raw);
        assert_eq!(
            super::GetCFilters::from_bytes(&getcfilters_raw),
            Ok(getcfilters)
        );
        assert_eq!(getcfilters.filter_type(), super::BlockFilterType::Basic);
        assert_eq!(getcfilters.start_height(), 42);
        assert_eq!(getcfilters.stop_hash(), hash_a);

        let mut cfilter_raw = Vec::new();
        cfilter.encode(&mut cfilter_raw);
        assert_eq!(
            super::CFilter::from_bytes(&cfilter_raw),
            Ok(cfilter.clone())
        );
        assert_eq!(cfilter.filter_type(), super::BlockFilterType::Basic);
        assert_eq!(cfilter.block_hash(), hash_a);
        assert_eq!(cfilter.filter_bytes(), &[0x01, 0xab, 0xcd]);

        let mut getcfheaders_raw = Vec::new();
        getcfheaders.encode(&mut getcfheaders_raw);
        assert_eq!(
            super::GetCFHeaders::from_bytes(&getcfheaders_raw),
            Ok(getcfheaders)
        );
        assert_eq!(getcfheaders.filter_type(), super::BlockFilterType::Basic);
        assert_eq!(getcfheaders.start_height(), 7);
        assert_eq!(getcfheaders.stop_hash(), hash_b);

        let mut cfheaders_raw = Vec::new();
        cfheaders.encode(&mut cfheaders_raw);
        assert_eq!(
            super::CFHeaders::from_bytes(&cfheaders_raw),
            Ok(cfheaders.clone())
        );
        assert_eq!(cfheaders.filter_type(), super::BlockFilterType::Basic);
        assert_eq!(cfheaders.stop_hash(), hash_b);
        assert_eq!(cfheaders.previous_filter_header(), hash_a);
        assert_eq!(cfheaders.filter_hashes(), &[hash_b, hash_c]);

        let mut getcfcheckpt_raw = Vec::new();
        getcfcheckpt.encode(&mut getcfcheckpt_raw);
        assert_eq!(
            super::GetCFCheckPt::from_bytes(&getcfcheckpt_raw),
            Ok(getcfcheckpt)
        );
        assert_eq!(getcfcheckpt.filter_type(), super::BlockFilterType::Basic);
        assert_eq!(getcfcheckpt.stop_hash(), hash_c);

        let mut cfcheckpt_raw = Vec::new();
        cfcheckpt.encode(&mut cfcheckpt_raw);
        assert_eq!(
            super::CFCheckPt::from_bytes(&cfcheckpt_raw),
            Ok(cfcheckpt.clone())
        );
        assert_eq!(cfcheckpt.filter_type(), super::BlockFilterType::Basic);
        assert_eq!(cfcheckpt.stop_hash(), hash_c);
        assert_eq!(cfcheckpt.filter_headers(), &[hash_a, hash_b]);

        let messages = [
            (super::GETCFILTERS, getcfilters_raw.as_slice()),
            (super::CFILTER, cfilter_raw.as_slice()),
            (super::GETCFHEADERS, getcfheaders_raw.as_slice()),
            (super::CFHEADERS, cfheaders_raw.as_slice()),
            (super::GETCFCHECKPT, getcfcheckpt_raw.as_slice()),
            (super::CFCHECKPT, cfcheckpt_raw.as_slice()),
        ];

        let network = crate::chainparams::Network::Regtest;
        let mut v1_framing = crate::transport::PeerFraming::v1(network);
        for &(msg_type, payload) in &messages {
            let wire = crate::transport::encode(network, msg_type, payload);
            let mut cursor = std::io::Cursor::new(wire);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            let decoded = runtime
                .block_on(v1_framing.read_message(&mut cursor))
                .unwrap();
            assert_eq!(decoded.msg_type(), msg_type);
            assert_eq!(decoded.payload(), payload);
        }

        let (mut initiator, mut responder) = v2_transport_pair(network);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for &(msg_type, payload) in &messages {
            let wire = initiator.encode(msg_type, payload);
            let mut cursor = std::io::Cursor::new(wire);
            let decoded = runtime
                .block_on(responder.read_message(&mut cursor))
                .unwrap();
            assert_eq!(decoded.msg_type(), msg_type);
            assert_eq!(decoded.payload(), payload);
        }
    }

    fn v2_transport_pair(
        network: crate::chainparams::Network,
    ) -> (crate::transport::PeerFraming, crate::transport::PeerFraming) {
        let secret = [0x55u8; 32];
        let init_cipher = crate::bip324::Bip324Cipher::from_shared_secret(
            &secret,
            network,
            crate::bip324::Role::Initiator,
        );
        let resp_cipher = crate::bip324::Bip324Cipher::from_shared_secret(
            &secret,
            network,
            crate::bip324::Role::Responder,
        );
        (
            crate::transport::PeerFraming::v2(Box::new(crate::transport::V2Transport::new(
                init_cipher,
            ))),
            crate::transport::PeerFraming::v2(Box::new(crate::transport::V2Transport::new(
                resp_cipher,
            ))),
        )
    }

    #[test]
    fn bip157_codecs_reject_malformed_and_oversized_payloads() {
        use crate::serialize::Encode;

        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x44; 32]);

        let mut trailing = Vec::new();
        super::GetCFilters::new(super::BlockFilterType::Basic, 1, hash).encode(&mut trailing);
        trailing.push(0xff);
        assert_eq!(
            super::GetCFilters::from_bytes(&trailing),
            Err(super::BlockFilterError::TrailingBytes(1))
        );
        assert_eq!(
            super::GetCFilters::from_bytes(&trailing[..36]),
            Err(super::BlockFilterError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
        let mut unsupported_cfilters = trailing[..37].to_vec();
        unsupported_cfilters[0] = 1;
        assert_eq!(
            super::GetCFilters::from_bytes(&unsupported_cfilters),
            Err(super::BlockFilterError::UnsupportedFilterType(1))
        );
        assert_eq!(
            super::GetCFilters::from_bytes(&unsupported_cfilters[..10]),
            Err(super::BlockFilterError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut trailing_headers = Vec::new();
        super::GetCFHeaders::new(super::BlockFilterType::Basic, 1, hash)
            .encode(&mut trailing_headers);
        trailing_headers.push(0x00);
        assert_eq!(
            super::GetCFHeaders::from_bytes(&trailing_headers),
            Err(super::BlockFilterError::TrailingBytes(1))
        );
        assert_eq!(
            super::GetCFHeaders::from_bytes(&trailing_headers[..36]),
            Err(super::BlockFilterError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
        let mut unsupported_cfheaders = trailing_headers[..37].to_vec();
        unsupported_cfheaders[0] = 2;
        assert_eq!(
            super::GetCFHeaders::from_bytes(&unsupported_cfheaders),
            Err(super::BlockFilterError::UnsupportedFilterType(2))
        );

        let mut trailing_checkpt = Vec::new();
        super::GetCFCheckPt::new(super::BlockFilterType::Basic, hash).encode(&mut trailing_checkpt);
        trailing_checkpt.push(0x01);
        assert_eq!(
            super::GetCFCheckPt::from_bytes(&trailing_checkpt),
            Err(super::BlockFilterError::TrailingBytes(1))
        );
        assert_eq!(
            super::GetCFCheckPt::from_bytes(&trailing_checkpt[..32]),
            Err(super::BlockFilterError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
        let mut unsupported_cfcheckpt = trailing_checkpt[..33].to_vec();
        unsupported_cfcheckpt[0] = 3;
        assert_eq!(
            super::GetCFCheckPt::from_bytes(&unsupported_cfcheckpt),
            Err(super::BlockFilterError::UnsupportedFilterType(3))
        );

        let mut oversized_cfilter = Vec::new();
        0u8.encode(&mut oversized_cfilter);
        hash.encode(&mut oversized_cfilter);
        crate::serialize::write_compact_size(
            &mut oversized_cfilter,
            crate::p2p_bounds::CFILTER_BYTES_MAX + 1,
        );
        assert_eq!(
            super::CFilter::from_bytes(&oversized_cfilter),
            Err(super::BlockFilterError::FilterTooLarge(
                crate::p2p_bounds::CFILTER_BYTES_MAX + 1
            ))
        );

        let mut truncated_cfilter = Vec::new();
        0u8.encode(&mut truncated_cfilter);
        hash.encode(&mut truncated_cfilter);
        crate::serialize::write_compact_size(&mut truncated_cfilter, 4);
        truncated_cfilter.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            super::CFilter::from_bytes(&truncated_cfilter),
            Err(super::BlockFilterError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut oversized_cfheaders = Vec::new();
        0u8.encode(&mut oversized_cfheaders);
        hash.encode(&mut oversized_cfheaders);
        hash.encode(&mut oversized_cfheaders);
        crate::serialize::write_compact_size(
            &mut oversized_cfheaders,
            crate::p2p_bounds::CFHEADERS_COUNT_MAX + 1,
        );
        assert_eq!(
            super::CFHeaders::from_bytes(&oversized_cfheaders),
            Err(super::BlockFilterError::TooManyFilterHeaders(
                crate::p2p_bounds::CFHEADERS_COUNT_MAX + 1
            ))
        );

        let mut oversized_cfcheckpt = Vec::new();
        0u8.encode(&mut oversized_cfcheckpt);
        hash.encode(&mut oversized_cfcheckpt);
        crate::serialize::write_compact_size(
            &mut oversized_cfcheckpt,
            crate::p2p_bounds::CFCHECKPT_COUNT_MAX + 1,
        );
        assert_eq!(
            super::CFCheckPt::from_bytes(&oversized_cfcheckpt),
            Err(super::BlockFilterError::TooManyCheckpoints(
                crate::p2p_bounds::CFCHECKPT_COUNT_MAX + 1
            ))
        );
    }

    #[test]
    fn getbspent_bspent_notfound_and_service_flags_round_trip_and_reject_malformed() {
        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x3c; 32]);
        let req = super::GetBlockSpent::new(hash);
        let req_bytes = req.to_bytes();
        assert_eq!(req_bytes.len(), super::GETBSPENT_PAYLOAD_BYTES);
        assert_eq!(req_bytes[0], super::BSPENT_VERSION);
        assert_eq!(super::GetBlockSpent::from_bytes(&req_bytes), Ok(req));
        assert_eq!(req.block_hash(), hash);

        let mut bad_ver = req_bytes.clone();
        bad_ver[0] = 2;
        assert_eq!(
            super::GetBlockSpent::from_bytes(&bad_ver),
            Err(super::GetBlockSpentError::UnsupportedVersion(2))
        );
        let mut trailing = req_bytes.clone();
        trailing.push(0);
        assert_eq!(
            super::GetBlockSpent::from_bytes(&trailing),
            Err(super::GetBlockSpentError::TrailingBytes(1))
        );
        assert_eq!(
            super::GetBlockSpent::from_bytes(&req_bytes[..req_bytes.len() - 1]),
            Err(super::GetBlockSpentError::Payload(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let coin_a =
            crate::swiftsync::SpentCoin::from_raw(5_000_000_000, vec![0x51], 1, true).unwrap();
        let coin_b = crate::swiftsync::SpentCoin::from_raw(
            123_456,
            vec![
                0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 0x88, 0xac,
            ],
            42,
            false,
        )
        .unwrap();
        let reply = super::BlockSpent::new(hash, vec![coin_a, coin_b]);
        let reply_bytes = reply.try_to_bytes().unwrap();
        assert_eq!(super::BlockSpent::decode_header(&reply_bytes), Ok(hash));
        assert_eq!(super::BlockSpent::from_bytes(&reply_bytes), Ok(reply));

        let mut bad_reply_ver = reply_bytes.clone();
        bad_reply_ver[0] = 0;
        assert_eq!(
            super::BlockSpent::decode_header(&bad_reply_ver),
            Err(super::BlockSpentError::UnsupportedVersion(0))
        );
        assert_eq!(
            super::BlockSpent::from_bytes(&bad_reply_ver),
            Err(super::BlockSpentError::UnsupportedVersion(0))
        );
        let mut trailing_reply = reply_bytes.clone();
        trailing_reply.push(0x99);
        assert_eq!(
            super::BlockSpent::from_bytes(&trailing_reply),
            Err(super::BlockSpentError::TrailingBytes(1))
        );
        let mut too_many = Vec::new();
        super::BSPENT_VERSION.encode(&mut too_many);
        hash.encode(&mut too_many);
        crate::serialize::write_compact_size(
            &mut too_many,
            crate::transaction::TX_INPUTS_COUNT_MAX + 1,
        );
        assert_eq!(
            super::BlockSpent::from_bytes(&too_many),
            Err(super::BlockSpentError::TooManyCoins {
                count: crate::transaction::TX_INPUTS_COUNT_MAX + 1,
                max: crate::transaction::TX_INPUTS_COUNT_MAX,
            })
        );

        let nf = super::NotFound::block_spent(hash);
        let mut nf_bytes = Vec::new();
        nf.encode(&mut nf_bytes);
        let nf_decoded = super::NotFound::from_bytes(&nf_bytes).unwrap();
        assert_eq!(nf_decoded.items().len(), 1);
        assert!(nf_decoded.items()[0].is_block_spent());
        assert_eq!(nf_decoded.items()[0].hash, hash);

        assert_eq!(super::ServiceFlags::BSPENT.bits(), 1 << 24);
        assert!(
            super::ServiceFlags::NETWORK_WITNESS
                .with(super::ServiceFlags::BSPENT)
                .is_plausible_swiftsync()
        );
        assert!(!super::ServiceFlags::NETWORK_WITNESS.is_plausible_swiftsync());
        assert!(!super::ServiceFlags::BSPENT.is_plausible_swiftsync());
        assert!(!super::ServiceFlags::ALL_BITS.is_plausible_swiftsync());
    }

    #[test]
    fn outbound_encoded_size_matches_encoded_bytes() {
        let network = crate::chainparams::Network::Regtest;
        let genesis_header = network.genesis();
        let genesis_hash = genesis_header.hash();
        let genesis_bytes = crate::fixtures::hex(crate::fixtures::REGTEST_GENESIS_BLOCK);
        let coinbase = crate::block::Block::decode_exact(&genesis_bytes)
            .unwrap()
            .transactions
            .unwrap()
            .first;

        let headers = super::Headers::new(vec![genesis_header, genesis_header]);
        let mut out = Vec::new();
        headers.encode(&mut out);
        assert_eq!(headers.encoded_size(), out.len());

        let tx_entries =
            super::TxEntries::announce([super::TxHash::Txid(genesis_hash)].into_iter());
        out.clear();
        tx_entries.encode(&mut out);
        assert_eq!(tx_entries.encoded_size(), out.len());

        let not_found = super::NotFound::block_spent(genesis_hash);
        out.clear();
        not_found.encode(&mut out);
        assert_eq!(not_found.encoded_size(), out.len());

        let cmpct = super::CmpctBlock::new(
            genesis_header,
            7,
            vec![super::ShortTxId::from_bytes([1, 2, 3, 4, 5, 6])],
            vec![super::PrefilledTransaction::new(0, coinbase.clone())],
        )
        .unwrap();
        out.clear();
        cmpct.encode(&mut out);
        assert_eq!(cmpct.encoded_size(), out.len());

        let block_txn = super::BlockTxn::new(genesis_hash, vec![coinbase]);
        out.clear();
        block_txn.encode(&mut out);
        assert_eq!(block_txn.encoded_size(), out.len());

        let cfilter =
            super::CFilter::new(super::BlockFilterType::Basic, genesis_hash, vec![0xaa; 17])
                .unwrap();
        out.clear();
        cfilter.encode(&mut out);
        assert_eq!(cfilter.encoded_size(), out.len());

        let cfheaders = super::CFHeaders::new(
            super::BlockFilterType::Basic,
            genesis_hash,
            genesis_hash,
            vec![genesis_hash, genesis_hash],
        )
        .unwrap();
        out.clear();
        cfheaders.encode(&mut out);
        assert_eq!(cfheaders.encoded_size(), out.len());

        let cfcheckpt = super::CFCheckPt::new(
            super::BlockFilterType::Basic,
            genesis_hash,
            vec![genesis_hash],
        )
        .unwrap();
        out.clear();
        cfcheckpt.encode(&mut out);
        assert_eq!(cfcheckpt.encoded_size(), out.len());
    }

    #[test]
    fn block_inv_and_high_bandwidth_sendcmpct_encode_and_decode() {
        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
        let inv = super::BlockInv::single(hash);
        assert_eq!(inv.hash(), hash);
        let mut encoded_inv = Vec::new();
        inv.encode(&mut encoded_inv);
        assert_eq!(encoded_inv.len(), super::BLOCK_INV_SINGLE_BYTES);
        let mut input = encoded_inv.as_slice();
        let decoded = super::Inv::decode(&mut input).unwrap();
        assert!(decoded.has_block());
        assert!(input.is_empty());
        let mut item_input = encoded_inv.as_slice();
        let items = super::decode_getdata_items(&mut item_input).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].inv_type, super::INV_TYPE_BLOCK);
        assert_eq!(items[0].hash, hash);
        assert!(item_input.is_empty());

        let mut encoded_cmpct = Vec::new();
        super::SendCmpct::HIGH_BANDWIDTH_V2.encode(&mut encoded_cmpct);
        let decoded_cmpct = super::SendCmpct::from_bytes(&encoded_cmpct).unwrap();
        assert!(decoded_cmpct.announce);
        assert_eq!(decoded_cmpct.version, super::COMPACT_BLOCK_VERSION_2);
    }
}

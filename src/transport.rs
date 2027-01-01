use crate::serialize::{Decode, Encode};
use tokio::io::AsyncReadExt;

const CHECKSUM_SIZE: usize = 4;

pub(crate) const MESSAGE_HEADER_SIZE: usize = crate::chainparams::MAGIC_SIZE
    + crate::protocol::MESSAGE_TYPE_SIZE
    + size_of::<u32>()
    + CHECKSUM_SIZE;

pub(crate) const PAYLOAD_LENGTH_MAX: u32 = crate::p2p_bounds::PAYLOAD_LENGTH_MAX;

pub(crate) const GARBAGE_LEN_MAX: usize = 4095;

const V2_GARBAGE_BUFFER_MAX: usize = GARBAGE_LEN_MAX + crate::bip324::GARBAGE_TERMINATOR_LEN;

const _: () = assert!(usize::BITS >= u32::BITS);

pub(crate) const V2_CONTENTS_LEN_MAX: usize =
    1 + crate::protocol::MESSAGE_TYPE_SIZE + PAYLOAD_LENGTH_MAX as usize;

pub(crate) const V2_UPROOF_CONTENTS_LEN_MAX: usize = crate::bip324::PACKET_CONTENTS_MAX;

pub(crate) const V2_UPROOF_PAYLOAD_LENGTH_MAX: usize = V2_UPROOF_CONTENTS_LEN_MAX - 1;

pub(crate) const WIRE_MESSAGE_LEN_MAX: usize =
    crate::bip324::PACKET_EXPANSION + V2_CONTENTS_LEN_MAX;

pub(crate) const V2_UPROOF_WIRE_LEN_MAX: usize =
    crate::bip324::PACKET_EXPANSION + V2_UPROOF_CONTENTS_LEN_MAX;

pub(crate) const V2_HANDSHAKE_REPLY_LEN: usize =
    crate::bip324::GARBAGE_TERMINATOR_LEN + crate::bip324::PACKET_EXPANSION;

const V2_CIPHERTEXT_OVERHEAD: usize = crate::bip324::HEADER_LEN + crate::bip324::TAG_LEN;

pub(crate) const V2_READ_BUF_LEN: usize = 4096;

pub(crate) const PAYLOAD_ALLOC_CHUNK_BYTES: usize = 16 * 1024;

const READ_POLL_STEPS_MAX: usize = 64;

pub(crate) const V2_HANDSHAKE_CONTENTS_LEN_MAX: usize = 4096;

pub(crate) const V2_HANDSHAKE_DECOY_COUNT_MAX: usize = 16;

pub(crate) const V2_HANDSHAKE_DECOY_BYTES_MAX: usize = 16_384;

pub(crate) const V2_CONSECUTIVE_DECOYS_MAX: usize = 64;

const V2_SHORT_IDS: [crate::protocol::MessageType; 30] = [
    crate::protocol::MessageType::from_name("addr"),
    crate::protocol::BLOCK,
    crate::protocol::BLOCKTXN,
    crate::protocol::CMPCTBLOCK,
    crate::protocol::MessageType::from_name("feefilter"),
    crate::protocol::MessageType::from_name("filteradd"),
    crate::protocol::MessageType::from_name("filterclear"),
    crate::protocol::MessageType::from_name("filterload"),
    crate::protocol::MessageType::from_name("getblocks"),
    crate::protocol::GETBLOCKTXN,
    crate::protocol::GETDATA,
    crate::protocol::GETHEADERS,
    crate::protocol::HEADERS,
    crate::protocol::INV,
    crate::protocol::MessageType::from_name("mempool"),
    crate::protocol::MessageType::from_name("merkleblock"),
    crate::protocol::NOTFOUND,
    crate::protocol::PING,
    crate::protocol::PONG,
    crate::protocol::SENDCMPCT,
    crate::protocol::MessageType::from_name("tx"),
    crate::protocol::GETCFILTERS,
    crate::protocol::CFILTER,
    crate::protocol::GETCFHEADERS,
    crate::protocol::CFHEADERS,
    crate::protocol::GETCFCHECKPT,
    crate::protocol::CFCHECKPT,
    crate::protocol::MessageType::from_name("addrv2"),
    crate::protocol::UPROOF,
    crate::protocol::GETUPROOF,
];

const _: () = assert!((GARBAGE_LEN_MAX + 1).is_power_of_two());
const _: () = assert!(V2_GARBAGE_BUFFER_MAX == 4111);
const _: () = assert!(V2_CONTENTS_LEN_MAX == 4_000_013);
const _: () = assert!(V2_UPROOF_CONTENTS_LEN_MAX == (1 << 24) - 1);
const _: () = assert!(V2_UPROOF_PAYLOAD_LENGTH_MAX == (1 << 24) - 2);
const _: () = assert!(V2_UPROOF_PAYLOAD_LENGTH_MAX > PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(WIRE_MESSAGE_LEN_MAX == 4_000_033);
const _: () = assert!(V2_UPROOF_WIRE_LEN_MAX == 16_777_235);
const _: () = assert!(WIRE_MESSAGE_LEN_MAX < V2_UPROOF_WIRE_LEN_MAX);
const _: () = assert!(V2_CONTENTS_LEN_MAX <= crate::bip324::PACKET_CONTENTS_MAX);
const _: () = assert!(MESSAGE_HEADER_SIZE + PAYLOAD_LENGTH_MAX as usize <= WIRE_MESSAGE_LEN_MAX);
const _: () = assert!(V2_HANDSHAKE_REPLY_LEN == 36);
const _: () = assert!(V2_CIPHERTEXT_OVERHEAD == 17);
const _: () = assert!(V2_SHORT_IDS.len() < u8::MAX as usize);
const _: () = assert!(V2_READ_BUF_LEN > 0);
const _: () = assert!(PAYLOAD_ALLOC_CHUNK_BYTES > 0);
const _: () = assert!(PAYLOAD_ALLOC_CHUNK_BYTES <= PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(PAYLOAD_ALLOC_CHUNK_BYTES.is_power_of_two());
const _: () = assert!(READ_POLL_STEPS_MAX > 0);
const _: () = assert!(V2_HANDSHAKE_CONTENTS_LEN_MAX > 0);
const _: () = assert!(V2_HANDSHAKE_CONTENTS_LEN_MAX <= V2_CONTENTS_LEN_MAX);
const _: () = assert!(V2_HANDSHAKE_DECOY_COUNT_MAX > 0);
const _: () = assert!(V2_HANDSHAKE_DECOY_BYTES_MAX >= V2_HANDSHAKE_CONTENTS_LEN_MAX);
const _: () = assert!(
    V2_HANDSHAKE_DECOY_BYTES_MAX <= V2_HANDSHAKE_DECOY_COUNT_MAX * V2_HANDSHAKE_CONTENTS_LEN_MAX
);
const _: () = assert!(V2_CONSECUTIVE_DECOYS_MAX >= READ_POLL_STEPS_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V2PacketLimit {
    Standard,
    Utreexo,
}

impl V2PacketLimit {
    const fn contents_len_max(self) -> usize {
        match self {
            V2PacketLimit::Standard => V2_CONTENTS_LEN_MAX,
            V2PacketLimit::Utreexo => V2_UPROOF_CONTENTS_LEN_MAX,
        }
    }

    const fn payload_limit(self, msg_type: crate::protocol::MessageType) -> usize {
        match self {
            V2PacketLimit::Standard => PAYLOAD_LENGTH_MAX as usize,
            V2PacketLimit::Utreexo => {
                if msg_type.const_eq(crate::protocol::UPROOF) {
                    V2_UPROOF_PAYLOAD_LENGTH_MAX
                } else {
                    PAYLOAD_LENGTH_MAX as usize
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V2ContentsLimit {
    Handshake,
    App(V2PacketLimit),
}

impl V2ContentsLimit {
    const fn contents_len_max(self) -> usize {
        match self {
            V2ContentsLimit::Handshake => V2_HANDSHAKE_CONTENTS_LEN_MAX,
            V2ContentsLimit::App(limit) => limit.contents_len_max(),
        }
    }
}

#[derive(Debug)]
struct V2HandshakeDecoys {
    count: usize,
    bytes: usize,
}

impl V2HandshakeDecoys {
    fn new() -> Self {
        Self { count: 0, bytes: 0 }
    }

    fn record(&mut self, contents_len: usize) -> Result<(), Error> {
        assert!(self.count <= V2_HANDSHAKE_DECOY_COUNT_MAX);
        assert!(self.bytes <= V2_HANDSHAKE_DECOY_BYTES_MAX);
        assert!(self.bytes <= self.count * V2_HANDSHAKE_CONTENTS_LEN_MAX);
        assert!(contents_len <= V2_HANDSHAKE_CONTENTS_LEN_MAX);
        let next_count = self.count + 1;
        let next_bytes = self.bytes + contents_len;
        if next_count > V2_HANDSHAKE_DECOY_COUNT_MAX || next_bytes > V2_HANDSHAKE_DECOY_BYTES_MAX {
            return Err(Error::TooManyDecoys);
        }
        self.count = next_count;
        self.bytes = next_bytes;
        assert!(self.count <= V2_HANDSHAKE_DECOY_COUNT_MAX);
        assert!(self.bytes <= V2_HANDSHAKE_DECOY_BYTES_MAX);
        assert!(self.bytes <= self.count * V2_HANDSHAKE_CONTENTS_LEN_MAX);
        Ok(())
    }
}

#[derive(Debug)]
struct V2ConsecutiveDecoys(usize);

impl V2ConsecutiveDecoys {
    fn new() -> Self {
        Self(0)
    }

    fn reset(&mut self) {
        assert!(self.0 <= V2_CONSECUTIVE_DECOYS_MAX);
        self.0 = 0;
    }

    fn record(&mut self) -> Result<(), Error> {
        assert!(self.0 <= V2_CONSECUTIVE_DECOYS_MAX);
        let next = self.0 + 1;
        if next > V2_CONSECUTIVE_DECOYS_MAX {
            return Err(Error::TooManyDecoys);
        }
        self.0 = next;
        assert!(self.0 <= V2_CONSECUTIVE_DECOYS_MAX);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WireVersion {
    V1,
    V2,
}

impl WireVersion {
    pub(crate) const fn max_payload_len(self, msg_type: crate::protocol::MessageType) -> usize {
        match self {
            WireVersion::V1 => PAYLOAD_LENGTH_MAX as usize,
            WireVersion::V2 => V2PacketLimit::Utreexo.payload_limit(msg_type),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    V2FallbackV1,
    V1Only,
}

impl Transport {
    pub const fn name(self) -> &'static str {
        match self {
            Transport::V2FallbackV1 => "v2",
            Transport::V1Only => "v1",
        }
    }
}

pub(crate) fn should_try_v2(
    transport: Transport,
    peer_services: Option<crate::protocol::ServiceFlags>,
) -> bool {
    match (transport, peer_services) {
        (Transport::V1Only, _) => false,
        (Transport::V2FallbackV1, Some(services)) => {
            services.has(crate::protocol::ServiceFlags::P2P_V2)
        }
        (Transport::V2FallbackV1, None) => true,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongMagic {
        expected: crate::chainparams::Network,
        found: [u8; crate::chainparams::MAGIC_SIZE],
    },
    InvalidMessageType([u8; crate::protocol::MESSAGE_TYPE_SIZE]),
    TooLarge(u32),
    BadChecksum,
    MissingGarbageTerminator,
    PacketTooLarge {
        length: u32,
        max: u32,
    },
    TooManyDecoys,
    DecryptionFailed,
    MalformedV2Message,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::WrongMagic { expected, found } => {
                match crate::chainparams::Network::from_magic(*found) {
                    Some(network) => write!(
                        f,
                        "wrong network: peer sent {}, expected {}",
                        network.dir_name(),
                        expected.dir_name()
                    ),
                    None => write!(
                        f,
                        "wrong network: peer sent unknown network {:08x}, expected {}",
                        u32::from_be_bytes(*found),
                        expected.dir_name()
                    ),
                }
            }
            Error::InvalidMessageType(bytes) => {
                write!(f, "invalid message type \"{}\"", bytes.escape_ascii())
            }
            Error::TooLarge(length) => {
                write!(
                    f,
                    "payload of {length} bytes is longer than {PAYLOAD_LENGTH_MAX}"
                )
            }
            Error::BadChecksum => write!(f, "bad checksum"),
            Error::MissingGarbageTerminator => {
                write!(
                    f,
                    "no garbage terminator within {V2_GARBAGE_BUFFER_MAX} bytes"
                )
            }
            Error::PacketTooLarge { length, max } => {
                write!(
                    f,
                    "v2 packet contents of {length} bytes is longer than {max}"
                )
            }
            Error::TooManyDecoys => write!(f, "too many v2 decoy packets"),
            Error::DecryptionFailed => write!(f, "v2 packet decryption failed"),
            Error::MalformedV2Message => write!(f, "malformed v2 message contents"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MessageHeader {
    msg_type: crate::protocol::MessageType,
    length: u32,
    checksum: [u8; CHECKSUM_SIZE],
}

impl MessageHeader {
    pub(crate) fn payload_length(&self) -> usize {
        assert!(self.length <= PAYLOAD_LENGTH_MAX);
        self.length as usize
    }
}

#[derive(Clone, Debug, Eq)]
pub(crate) struct Message {
    msg_type: crate::protocol::MessageType,
    payload: Vec<u8>,
    payload_offset: usize,
    wire_length: usize,
}

impl PartialEq for Message {
    fn eq(&self, other: &Self) -> bool {
        self.msg_type == other.msg_type
            && self.payload() == other.payload()
            && self.wire_length == other.wire_length
    }
}

impl Message {
    pub(crate) fn from_parts(msg_type: crate::protocol::MessageType, payload: Vec<u8>) -> Self {
        let wire_length = payload.len();
        assert!(wire_length <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);
        let message = Self {
            msg_type,
            payload,
            payload_offset: 0,
            wire_length,
        };
        assert_eq!(message.payload().len(), message.wire_length());
        message
    }

    pub(crate) fn msg_type(&self) -> crate::protocol::MessageType {
        self.msg_type
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload[self.payload_offset..]
    }

    pub(crate) fn wire_length(&self) -> usize {
        self.wire_length
    }
}

pub(crate) fn decode_header(
    network: crate::chainparams::Network,
    bytes: &[u8; MESSAGE_HEADER_SIZE],
) -> Result<MessageHeader, Error> {
    let mut input = bytes.as_slice();
    let magic = <[u8; crate::chainparams::MAGIC_SIZE]>::decode(&mut input)
        .expect("a header holds the magic");
    let msg_type = <[u8; crate::protocol::MESSAGE_TYPE_SIZE]>::decode(&mut input)
        .expect("a header holds the message type");
    let length = u32::decode(&mut input).expect("a header holds the length");
    let checksum = <[u8; CHECKSUM_SIZE]>::decode(&mut input).expect("a header holds the checksum");
    assert!(input.is_empty());

    if magic != network.magic() {
        return Err(Error::WrongMagic {
            expected: network,
            found: magic,
        });
    }
    let Some(msg_type) = crate::protocol::MessageType::new(msg_type) else {
        return Err(Error::InvalidMessageType(msg_type));
    };
    if length <= PAYLOAD_LENGTH_MAX {
        Ok(MessageHeader {
            msg_type,
            length,
            checksum,
        })
    } else {
        Err(Error::TooLarge(length))
    }
}

pub(crate) fn check_payload(header: MessageHeader, payload: Vec<u8>) -> Result<Message, Error> {
    assert!(header.length <= PAYLOAD_LENGTH_MAX);
    assert_eq!(u32::try_from(payload.len()), Ok(header.length));

    if checksum(&payload) == header.checksum {
        let wire_length = MESSAGE_HEADER_SIZE + payload.len();
        Ok(Message {
            msg_type: header.msg_type,
            payload,
            payload_offset: 0,
            wire_length,
        })
    } else {
        Err(Error::BadChecksum)
    }
}

pub(crate) fn encode(
    network: crate::chainparams::Network,
    msg_type: crate::protocol::MessageType,
    payload: &[u8],
) -> Vec<u8> {
    try_encode(network, msg_type, payload).expect("the payload is at most PAYLOAD_LENGTH_MAX")
}

pub(crate) fn try_encode(
    network: crate::chainparams::Network,
    msg_type: crate::protocol::MessageType,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let length = u32::try_from(payload.len())
        .ok()
        .filter(|&len| len <= PAYLOAD_LENGTH_MAX)?;
    let header = MessageHeader {
        msg_type,
        length,
        checksum: checksum(payload),
    };

    let mut frame = Vec::with_capacity(MESSAGE_HEADER_SIZE + payload.len());
    network.magic().encode(&mut frame);
    header.msg_type.as_bytes().encode(&mut frame);
    header.length.encode(&mut frame);
    header.checksum.encode(&mut frame);
    let written = frame.first_chunk().expect("the header is written");
    assert_eq!(decode_header(network, written), Ok(header));

    frame.extend_from_slice(payload);
    assert_eq!(frame.len(), MESSAGE_HEADER_SIZE + payload.len());
    Some(frame)
}

fn checksum(payload: &[u8]) -> [u8; CHECKSUM_SIZE] {
    let hash = bitcoin_hashes::sha256d::Hash::hash(payload).to_byte_array();
    *hash.first_chunk().expect("a sha256d is 32 bytes")
}

fn short_id(msg_type: crate::protocol::MessageType) -> Option<u8> {
    (1u8..)
        .zip(V2_SHORT_IDS)
        .find_map(|(id, known)| (known == msg_type).then_some(id))
}

const V2_MESSAGE_HEADER_LEN_MAX: usize = 1 + crate::protocol::MESSAGE_TYPE_SIZE;

const _: () = assert!(V2_MESSAGE_HEADER_LEN_MAX == 13);
const _: () = assert!(V2_MESSAGE_HEADER_LEN_MAX <= crate::bip324::SEND_PREFIX_LEN_MAX);

struct V2MessageHeader {
    bytes: [u8; V2_MESSAGE_HEADER_LEN_MAX],
    len: usize,
}

impl V2MessageHeader {
    fn encode(msg_type: crate::protocol::MessageType) -> Self {
        let mut bytes = [0u8; V2_MESSAGE_HEADER_LEN_MAX];
        let len = if let Some(id) = short_id(msg_type) {
            bytes[0] = id;
            1
        } else {
            bytes[0] = 0;
            bytes[1..V2_MESSAGE_HEADER_LEN_MAX].copy_from_slice(msg_type.as_bytes());
            V2_MESSAGE_HEADER_LEN_MAX
        };
        assert!(len == 1 || len == V2_MESSAGE_HEADER_LEN_MAX);
        Self { bytes, len }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn encrypt_v2_packet(
    send: &mut crate::bip324::Bip324SendCipher,
    msg_type: crate::protocol::MessageType,
    payload: &[u8],
    limit: V2PacketLimit,
) -> Vec<u8> {
    assert!(payload.len() <= limit.payload_limit(msg_type));
    let header = V2MessageHeader::encode(msg_type);
    let prefix = header.as_slice();
    let contents_len = prefix.len() + payload.len();
    assert!(contents_len > 0);
    assert!(contents_len <= limit.contents_len_max());
    let mut packet = vec![0; contents_len + crate::bip324::PACKET_EXPANSION];
    let encrypted = send.encrypt_split(
        prefix,
        payload,
        &[],
        crate::bip324::PacketKind::Genuine,
        &mut packet,
    );
    assert_eq!(encrypted, Ok(()));
    packet
}

#[cfg(any(test, fuzzing))]
fn encode_v2_contents(
    msg_type: crate::protocol::MessageType,
    payload: &[u8],
    limit: V2PacketLimit,
) -> Vec<u8> {
    assert!(payload.len() <= limit.payload_limit(msg_type));
    let header = V2MessageHeader::encode(msg_type);
    let prefix = header.as_slice();
    let mut contents = Vec::with_capacity(prefix.len() + payload.len());
    contents.extend_from_slice(prefix);
    contents.extend_from_slice(payload);
    assert!(!contents.is_empty());
    assert!(contents.len() <= limit.contents_len_max());
    contents
}

fn decode_v2_contents(buffer: Vec<u8>, limit: V2PacketLimit) -> Result<Message, Error> {
    assert!(buffer.len() >= crate::bip324::HEADER_LEN);
    let contents = &buffer[crate::bip324::HEADER_LEN..];
    assert!(contents.len() <= limit.contents_len_max());
    let wire_length = contents.len() + crate::bip324::PACKET_EXPANSION;
    let Some((&first, rest)) = contents.split_first() else {
        return Err(Error::MalformedV2Message);
    };
    if first == 0 {
        let Some((raw_type, payload)) =
            rest.split_first_chunk::<{ crate::protocol::MESSAGE_TYPE_SIZE }>()
        else {
            return Err(Error::MalformedV2Message);
        };
        let Some(msg_type) = crate::protocol::MessageType::new(*raw_type) else {
            return Err(Error::InvalidMessageType(*raw_type));
        };
        if payload.len() > limit.payload_limit(msg_type) {
            return Err(Error::TooLarge(
                u32::try_from(payload.len()).expect("v2 packet payload length fits in u32"),
            ));
        }
        let payload_offset = crate::bip324::HEADER_LEN + 1 + crate::protocol::MESSAGE_TYPE_SIZE;
        assert_eq!(buffer.len() - payload_offset, payload.len());
        Ok(Message {
            msg_type,
            payload: buffer,
            payload_offset,
            wire_length,
        })
    } else {
        let index = usize::from(first - 1);
        let msg_type = V2_SHORT_IDS
            .get(index)
            .copied()
            .unwrap_or(crate::protocol::MessageType::EMPTY);
        if rest.len() > limit.payload_limit(msg_type) {
            return Err(Error::TooLarge(
                u32::try_from(rest.len()).expect("v2 packet payload length fits in u32"),
            ));
        }
        let payload_offset = crate::bip324::HEADER_LEN + 1;
        assert_eq!(buffer.len() - payload_offset, rest.len());
        Ok(Message {
            msg_type,
            payload: buffer,
            payload_offset,
            wire_length,
        })
    }
}

#[derive(Debug)]
enum PartialV2Packet {
    Length {
        bytes: [u8; crate::bip324::LENGTH_LEN],
        filled: usize,
    },
    PendingPayload {
        ciphertext_len: usize,
    },
    Payload {
        ciphertext: Vec<u8>,
        target_len: usize,
    },
}

pub(crate) enum ReadTarget<'a> {
    Prefix {
        buf: &'a mut [u8],
        filled: &'a mut usize,
    },
    Payload {
        buf: &'a mut Vec<u8>,
        remaining: usize,
    },
}

impl ReadTarget<'_> {
    pub(crate) async fn read<S>(self, stream: &mut S) -> std::io::Result<usize>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        self.read_up_to(stream, usize::MAX).await
    }

    pub(crate) async fn read_up_to<S>(
        self,
        stream: &mut S,
        max_bytes: usize,
    ) -> std::io::Result<usize>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        assert!(max_bytes > 0);
        match self {
            Self::Prefix { buf, filled } => {
                assert!(!buf.is_empty());
                let limit = buf.len().min(max_bytes);
                let count = stream.read(&mut buf[..limit]).await?;
                *filled += count;
                Ok(count)
            }
            Self::Payload { buf, remaining } => {
                assert!(remaining > 0);
                let allowed = remaining.min(max_bytes);
                if buf.len() == buf.capacity() {
                    let grow = buf.capacity().max(PAYLOAD_ALLOC_CHUNK_BYTES).min(allowed);
                    assert!(grow > 0);
                    assert!(grow <= allowed);
                    buf.reserve_exact(grow);
                }
                let spare = buf.capacity() - buf.len();
                assert!(spare > 0);
                let limit = u64::try_from(allowed.min(spare)).unwrap_or(u64::MAX);
                stream.take(limit).read_buf(buf).await
            }
        }
    }

    pub(crate) fn fill(self, input: &mut &[u8]) {
        match self {
            Self::Prefix { buf, filled } => {
                assert!(!buf.is_empty());
                let (head, tail) = input.split_at(buf.len().min(input.len()));
                buf[..head.len()].copy_from_slice(head);
                *filled += head.len();
                *input = tail;
            }
            Self::Payload { buf, remaining } => {
                assert!(remaining > 0);
                let (head, tail) = input.split_at(remaining.min(input.len()));
                buf.reserve_exact(head.len());
                buf.extend_from_slice(head);
                *input = tail;
            }
        }
    }
}

impl PartialV2Packet {
    fn new() -> Self {
        Self::Length {
            bytes: [0; crate::bip324::LENGTH_LEN],
            filled: 0,
        }
    }

    fn at_boundary(&self) -> bool {
        matches!(self, Self::Length { filled: 0, .. })
    }

    fn next_read_len(&self) -> usize {
        match self {
            Self::Length { filled, .. } => {
                assert!(*filled < crate::bip324::LENGTH_LEN);
                crate::bip324::LENGTH_LEN - *filled
            }
            Self::PendingPayload { ciphertext_len } => *ciphertext_len,
            Self::Payload {
                ciphertext,
                target_len,
            } => {
                assert!(ciphertext.len() < *target_len);
                *target_len - ciphertext.len()
            }
        }
    }

    fn read_target(&mut self) -> ReadTarget<'_> {
        if let Self::PendingPayload { ciphertext_len } = *self {
            assert!(ciphertext_len >= V2_CIPHERTEXT_OVERHEAD);
            *self = Self::Payload {
                ciphertext: Vec::with_capacity(ciphertext_len.min(PAYLOAD_ALLOC_CHUNK_BYTES)),
                target_len: ciphertext_len,
            };
        }
        match self {
            Self::Length { bytes, filled } => {
                assert!(*filled < bytes.len());
                ReadTarget::Prefix {
                    buf: &mut bytes[*filled..],
                    filled,
                }
            }
            Self::PendingPayload { .. } => unreachable!(),
            Self::Payload {
                ciphertext,
                target_len,
            } => {
                assert!(ciphertext.len() < *target_len);
                let remaining = *target_len - ciphertext.len();
                ReadTarget::Payload {
                    buf: ciphertext,
                    remaining,
                }
            }
        }
    }

    fn finish_length(
        &mut self,
        recv: &mut crate::bip324::Bip324RecvCipher,
        limit: V2ContentsLimit,
    ) -> Result<(), Error> {
        let contents_len_max = limit.contents_len_max();
        assert!(contents_len_max > 0);
        assert!(contents_len_max <= crate::bip324::PACKET_CONTENTS_MAX);
        if let Self::Length { bytes, filled } = self
            && *filled == crate::bip324::LENGTH_LEN
        {
            let contents_len = recv.decrypt_length(bytes);
            if contents_len > contents_len_max {
                return Err(Error::PacketTooLarge {
                    length: u32::try_from(contents_len)
                        .expect("v2 packet contents length fits in u32"),
                    max: u32::try_from(contents_len_max)
                        .expect("v2 packet contents limit fits in u32"),
                });
            }
            *self = Self::PendingPayload {
                ciphertext_len: contents_len + V2_CIPHERTEXT_OVERHEAD,
            };
        }
        Ok(())
    }

    fn take_ready_ciphertext(&mut self) -> Option<Vec<u8>> {
        if let Self::Payload {
            ciphertext,
            target_len,
        } = self
            && ciphertext.len() == *target_len
        {
            let buffer = std::mem::take(ciphertext);
            *self = Self::new();
            return Some(buffer);
        }
        None
    }

    fn feed(
        &mut self,
        recv: &mut crate::bip324::Bip324RecvCipher,
        aad: &[u8],
        limit: V2ContentsLimit,
        input: &mut &[u8],
    ) -> Result<Option<(crate::bip324::PacketKind, Vec<u8>)>, Error> {
        while !input.is_empty() {
            let before = input.len();
            self.read_target().fill(input);
            assert!(input.len() < before);
            self.finish_length(recv, limit)?;
            if let Some(mut buffer) = self.take_ready_ciphertext() {
                assert!(buffer.len() >= V2_CIPHERTEXT_OVERHEAD);
                let kind = recv
                    .decrypt_in_place(&mut buffer, aad)
                    .map_err(|_| Error::DecryptionFailed)?;
                buffer.truncate(buffer.len() - crate::bip324::TAG_LEN);
                assert!(buffer.len() >= crate::bip324::HEADER_LEN);
                return Ok(Some((kind, buffer)));
            }
        }
        Ok(None)
    }
}

#[derive(Debug)]
pub(crate) struct V2KeyExchange {
    network: crate::chainparams::Network,
    role: crate::bip324::Role,
    key_pair: crate::bip324::KeyPair,
    our_garbage: Vec<u8>,
    their_key: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN],
    filled: usize,
}

#[derive(Debug)]
pub(crate) struct V2KeyReceived {
    network: crate::chainparams::Network,
    role: crate::bip324::Role,
    key_pair: crate::bip324::KeyPair,
    our_garbage: Vec<u8>,
    their_key: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN],
}

impl V2KeyReceived {
    pub(crate) fn derive_reply(self) -> ([u8; V2_HANDSHAKE_REPLY_LEN], V2Handshake) {
        let mut cipher = self
            .key_pair
            .derive_cipher(&self.their_key, self.network, self.role);
        let mut reply = [0u8; V2_HANDSHAKE_REPLY_LEN];
        let (term_out, version_out) = reply.split_at_mut(crate::bip324::GARBAGE_TERMINATOR_LEN);
        term_out.copy_from_slice(cipher.send_garbage_terminator());
        let encrypted = cipher.encrypt(
            &[],
            &self.our_garbage,
            crate::bip324::PacketKind::Genuine,
            version_out,
        );
        assert_eq!(encrypted, Ok(()));
        (
            reply,
            V2Handshake::Garbage(Box::new(V2GarbageScan {
                cipher,
                buffer: Vec::new(),
            })),
        )
    }
}

#[derive(Debug)]
pub(crate) struct V2GarbageScan {
    cipher: crate::bip324::Bip324Cipher,
    buffer: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct V2VersionRecv {
    send: crate::bip324::Bip324SendCipher,
    recv: crate::bip324::Bip324RecvCipher,
    aad: Vec<u8>,
    packet: PartialV2Packet,
    decoys: V2HandshakeDecoys,
}

#[derive(Debug)]
pub(crate) enum V2Handshake {
    Key(Box<V2KeyExchange>),
    Garbage(Box<V2GarbageScan>),
    Version(Box<V2VersionRecv>),
}

#[derive(Debug)]
pub(crate) enum V2HandshakeStep {
    NeedMore(V2Handshake),
    KeyReceived(V2KeyReceived),
    Ready(Box<V2Transport>),
}

impl V2VersionRecv {
    fn feed(mut self: Box<Self>, input: &mut &[u8]) -> Result<V2HandshakeStep, Error> {
        assert!(self.aad.len() <= GARBAGE_LEN_MAX);
        while !input.is_empty() {
            let before = input.len();
            if let Some((kind, buffer)) =
                self.packet
                    .feed(&mut self.recv, &self.aad, V2ContentsLimit::Handshake, input)?
            {
                assert!(input.len() < before);
                self.aad = Vec::new();
                if kind == crate::bip324::PacketKind::Genuine {
                    return Ok(V2HandshakeStep::Ready(Box::new(V2Transport::from_halves(
                        self.send, self.recv,
                    ))));
                }
                assert!(buffer.len() >= crate::bip324::HEADER_LEN);
                let contents_len = buffer.len() - crate::bip324::HEADER_LEN;
                self.decoys.record(contents_len)?;
            } else {
                assert!(input.is_empty());
            }
        }
        Ok(V2HandshakeStep::NeedMore(V2Handshake::Version(self)))
    }
}

impl V2Handshake {
    fn start_with_role(
        network: crate::chainparams::Network,
        role: crate::bip324::Role,
        key_pair: crate::bip324::KeyPair,
        garbage: Vec<u8>,
    ) -> (Self, Vec<u8>) {
        assert!(garbage.len() <= GARBAGE_LEN_MAX);
        let pubkey = key_pair.pubkey();
        let mut initial = Vec::with_capacity(pubkey.len() + garbage.len());
        initial.extend_from_slice(&pubkey);
        initial.extend_from_slice(&garbage);
        assert!(initial.len() >= crate::bip324::ELLSWIFT_PUBKEY_LEN);
        assert!(initial.len() <= crate::bip324::ELLSWIFT_PUBKEY_LEN + GARBAGE_LEN_MAX);
        (
            Self::Key(Box::new(V2KeyExchange {
                network,
                role,
                key_pair,
                our_garbage: garbage,
                their_key: [0; crate::bip324::ELLSWIFT_PUBKEY_LEN],
                filled: 0,
            })),
            initial,
        )
    }

    pub(crate) fn start(
        network: crate::chainparams::Network,
        key_pair: crate::bip324::KeyPair,
        garbage: Vec<u8>,
    ) -> (Self, Vec<u8>) {
        Self::start_with_role(network, crate::bip324::Role::Initiator, key_pair, garbage)
    }

    pub(crate) fn start_responder(
        network: crate::chainparams::Network,
        key_pair: crate::bip324::KeyPair,
        garbage: Vec<u8>,
    ) -> (Self, Vec<u8>) {
        Self::start_with_role(network, crate::bip324::Role::Responder, key_pair, garbage)
    }

    pub(crate) fn should_reconnect_v1(&self, sent_bytes: usize) -> bool {
        sent_bytes >= MESSAGE_HEADER_SIZE && matches!(self, Self::Key(key) if key.filled == 0)
    }

    pub(crate) fn feed(self, input: &mut &[u8]) -> Result<V2HandshakeStep, Error> {
        match self {
            Self::Key(mut key) => {
                assert!(key.filled < key.their_key.len());
                ReadTarget::Prefix {
                    buf: &mut key.their_key[key.filled..],
                    filled: &mut key.filled,
                }
                .fill(input);
                if key.filled == key.their_key.len() {
                    Ok(V2HandshakeStep::KeyReceived(V2KeyReceived {
                        network: key.network,
                        role: key.role,
                        key_pair: key.key_pair,
                        our_garbage: key.our_garbage,
                        their_key: key.their_key,
                    }))
                } else {
                    Ok(V2HandshakeStep::NeedMore(Self::Key(key)))
                }
            }
            Self::Garbage(mut scan) => {
                assert!(scan.buffer.len() < V2_GARBAGE_BUFFER_MAX);
                let terminator = *scan.cipher.recv_garbage_terminator();
                let mut matched = false;
                while let Some((&byte, tail)) = input.split_first() {
                    *input = tail;
                    scan.buffer.push(byte);
                    assert!(scan.buffer.len() <= V2_GARBAGE_BUFFER_MAX);
                    if scan.buffer.len() >= crate::bip324::GARBAGE_TERMINATOR_LEN {
                        if scan.buffer.ends_with(&terminator) {
                            let aad_len = scan.buffer.len() - crate::bip324::GARBAGE_TERMINATOR_LEN;
                            scan.buffer.truncate(aad_len);
                            assert!(scan.buffer.len() <= GARBAGE_LEN_MAX);
                            matched = true;
                            break;
                        }
                        if scan.buffer.len() == V2_GARBAGE_BUFFER_MAX {
                            return Err(Error::MissingGarbageTerminator);
                        }
                    }
                }
                if matched {
                    let V2GarbageScan { cipher, buffer } = *scan;
                    let (send, recv) = cipher.split();
                    Box::new(V2VersionRecv {
                        send,
                        recv,
                        aad: buffer,
                        packet: PartialV2Packet::new(),
                        decoys: V2HandshakeDecoys::new(),
                    })
                    .feed(input)
                } else {
                    Ok(V2HandshakeStep::NeedMore(Self::Garbage(scan)))
                }
            }
            Self::Version(version) => version.feed(input),
        }
    }
}

#[derive(Debug)]
enum Unread {
    Empty,
    Buffered { bytes: Vec<u8>, pos: usize },
}

pub(crate) struct V2EncryptJob {
    send: Box<crate::bip324::Bip324SendCipher>,
    msg_type: crate::protocol::MessageType,
    payload: Vec<u8>,
    limit: V2PacketLimit,
}

pub(crate) struct V2EncryptDone {
    send: Box<crate::bip324::Bip324SendCipher>,
    packet: Vec<u8>,
}

impl V2EncryptJob {
    pub(crate) fn run(mut self) -> V2EncryptDone {
        let packet = encrypt_v2_packet(&mut self.send, self.msg_type, &self.payload, self.limit);
        V2EncryptDone {
            send: self.send,
            packet,
        }
    }
}

pub(crate) struct V2DecryptJob {
    recv: Box<crate::bip324::Bip324RecvCipher>,
    ciphertext: Vec<u8>,
    limit: V2PacketLimit,
}

pub(crate) struct V2DecryptDone {
    recv: Box<crate::bip324::Bip324RecvCipher>,
    decrypted: Result<Option<Message>, Error>,
}

impl V2DecryptJob {
    pub(crate) fn contents_len(&self) -> usize {
        self.ciphertext.len() - V2_CIPHERTEXT_OVERHEAD
    }

    pub(crate) fn run(mut self) -> V2DecryptDone {
        let decrypted = match self.recv.decrypt_in_place(&mut self.ciphertext, &[]) {
            Ok(crate::bip324::PacketKind::Genuine) => {
                self.ciphertext
                    .truncate(self.ciphertext.len() - crate::bip324::TAG_LEN);
                decode_v2_contents(self.ciphertext, self.limit).map(Some)
            }
            Ok(crate::bip324::PacketKind::Decoy) => Ok(None),
            Err(_) => Err(Error::DecryptionFailed),
        };
        V2DecryptDone {
            recv: self.recv,
            decrypted,
        }
    }
}

#[derive(Debug)]
pub(crate) struct V2Transport {
    send: Option<Box<crate::bip324::Bip324SendCipher>>,
    recv: Option<Box<crate::bip324::Bip324RecvCipher>>,
    packet: PartialV2Packet,
    unread: Unread,
    send_limit: V2PacketLimit,
    recv_limit: V2PacketLimit,
    consecutive_decoys: V2ConsecutiveDecoys,
}

impl V2Transport {
    fn from_halves(
        send: crate::bip324::Bip324SendCipher,
        recv: crate::bip324::Bip324RecvCipher,
    ) -> Self {
        Self {
            send: Some(Box::new(send)),
            recv: Some(Box::new(recv)),
            packet: PartialV2Packet::new(),
            unread: Unread::Empty,
            send_limit: V2PacketLimit::Standard,
            recv_limit: V2PacketLimit::Standard,
            consecutive_decoys: V2ConsecutiveDecoys::new(),
        }
    }

    pub(crate) fn enable_utreexo_send(&mut self) {
        self.send_limit = V2PacketLimit::Utreexo;
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn new(cipher: crate::bip324::Bip324Cipher) -> Self {
        let (send, recv) = cipher.split();
        Self::from_halves(send, recv)
    }

    #[cfg(test)]
    pub(crate) fn with_utreexo(cipher: crate::bip324::Bip324Cipher) -> Self {
        let (send, recv) = cipher.split();
        Self {
            send: Some(Box::new(send)),
            recv: Some(Box::new(recv)),
            packet: PartialV2Packet::new(),
            unread: Unread::Empty,
            send_limit: V2PacketLimit::Utreexo,
            recv_limit: V2PacketLimit::Utreexo,
            consecutive_decoys: V2ConsecutiveDecoys::new(),
        }
    }

    pub(crate) fn max_payload_len(&self, msg_type: crate::protocol::MessageType) -> usize {
        self.send_limit.payload_limit(msg_type)
    }

    pub(crate) fn at_packet_boundary(&self) -> bool {
        matches!(self.unread, Unread::Empty) && self.packet.at_boundary()
    }

    pub(crate) fn push_unread(&mut self, bytes: &[u8]) {
        assert!(matches!(self.unread, Unread::Empty));
        if !bytes.is_empty() {
            self.unread = Unread::Buffered {
                bytes: bytes.to_vec(),
                pos: 0,
            };
        }
    }

    pub(crate) fn session_id(&self) -> &[u8; crate::bip324::SESSION_ID_LEN] {
        let Some(send) = self.send.as_ref() else {
            unreachable!("v2 send cipher must be present when reading session id");
        };
        send.session_id()
    }

    pub(crate) fn encode(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Vec<u8> {
        self.try_encode(msg_type, payload)
            .expect("the payload is within the v2 transport limit")
    }

    pub(crate) fn try_encode(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        if payload.len() > self.max_payload_len(msg_type) {
            return None;
        }
        let Some(send) = self.send.as_mut() else {
            unreachable!("v2 send cipher must be present when encoding");
        };
        Some(encrypt_v2_packet(send, msg_type, payload, self.send_limit))
    }

    pub(crate) fn take_encrypt_job(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: Vec<u8>,
    ) -> V2EncryptJob {
        assert!(payload.len() <= self.max_payload_len(msg_type));
        let Some(send) = self.send.take() else {
            unreachable!("v2 send cipher must be present when starting encrypt");
        };
        V2EncryptJob {
            send,
            msg_type,
            payload,
            limit: self.send_limit,
        }
    }

    pub(crate) fn finish_encrypt(&mut self, done: V2EncryptDone) -> Vec<u8> {
        assert!(self.send.is_none());
        self.send = Some(done.send);
        done.packet
    }

    #[cfg(test)]
    pub(crate) fn next_read_len(&self) -> usize {
        assert!(matches!(self.unread, Unread::Empty));
        self.packet.next_read_len()
    }

    pub(crate) fn read_target(&mut self) -> ReadTarget<'_> {
        assert!(matches!(self.unread, Unread::Empty));
        self.packet.read_target()
    }

    pub(crate) fn finish_length(&mut self) -> Result<(), Error> {
        assert!(matches!(self.unread, Unread::Empty));
        let Some(recv) = self.recv.as_mut() else {
            unreachable!("v2 receive cipher must be present when reading length");
        };
        self.packet
            .finish_length(recv, V2ContentsLimit::App(self.recv_limit))
    }

    pub(crate) fn take_ready_decrypt_job(&mut self) -> Option<V2DecryptJob> {
        assert!(matches!(self.unread, Unread::Empty));
        let ciphertext = self.packet.take_ready_ciphertext()?;
        let Some(recv) = self.recv.take() else {
            unreachable!("v2 receive cipher must be present when starting decrypt");
        };
        Some(V2DecryptJob {
            recv,
            ciphertext,
            limit: self.recv_limit,
        })
    }

    pub(crate) fn finish_decrypt(&mut self, done: V2DecryptDone) -> Result<Option<Message>, Error> {
        assert!(self.recv.is_none());
        self.recv = Some(done.recv);
        match done.decrypted {
            Ok(Some(message)) => {
                self.consecutive_decoys.reset();
                Ok(Some(message))
            }
            Ok(None) => {
                self.consecutive_decoys.record()?;
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn pending_wire_length(&self) -> Option<usize> {
        match self.packet {
            PartialV2Packet::Length { .. } => None,
            PartialV2Packet::PendingPayload { ciphertext_len } => {
                Some(crate::bip324::LENGTH_LEN + ciphertext_len)
            }
            PartialV2Packet::Payload { target_len, .. } => {
                Some(crate::bip324::LENGTH_LEN + target_len)
            }
        }
    }

    pub(crate) fn buffered_wire_bytes(&self) -> Option<usize> {
        match &self.packet {
            PartialV2Packet::Length { .. } => None,
            PartialV2Packet::PendingPayload { .. } => Some(crate::bip324::LENGTH_LEN),
            PartialV2Packet::Payload { ciphertext, .. } => {
                Some(crate::bip324::LENGTH_LEN + ciphertext.len())
            }
        }
    }

    #[cfg(test)]
    fn next_message(&mut self) -> Result<Option<Message>, Error> {
        while self.has_unread() {
            if let Some(message) = self.feed_unread_step()? {
                return Ok(Some(message));
            }
        }
        Ok(None)
    }

    pub(crate) fn has_unread(&self) -> bool {
        matches!(self.unread, Unread::Buffered { .. })
    }

    pub(crate) fn feed_unread_step(&mut self) -> Result<Option<Message>, Error> {
        self.feed_unread_step_up_to(usize::MAX)
    }

    pub(crate) fn feed_unread_step_up_to(
        &mut self,
        max_bytes: usize,
    ) -> Result<Option<Message>, Error> {
        assert!(max_bytes > 0);
        let Unread::Buffered { bytes, pos } = &mut self.unread else {
            unreachable!("buffered step requires unread data");
        };
        assert!(*pos < bytes.len());
        let Some(recv) = self.recv.as_mut() else {
            unreachable!("v2 receive cipher must be present when feeding unread data");
        };
        let remaining = &bytes[*pos..];
        let step_len = self
            .packet
            .next_read_len()
            .min(remaining.len())
            .min(max_bytes);
        let mut slice = &remaining[..step_len];
        let start_len = slice.len();
        let result = feed_app(
            recv,
            &mut self.packet,
            self.recv_limit,
            &mut self.consecutive_decoys,
            &mut slice,
        );
        let consumed = start_len - slice.len();
        assert!(consumed > 0);
        *pos += consumed;
        if *pos == bytes.len() {
            self.unread = Unread::Empty;
        }
        result
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn feed(&mut self, input: &mut &[u8]) -> Result<Option<Message>, Error> {
        assert!(matches!(self.unread, Unread::Empty));
        let Some(recv) = self.recv.as_mut() else {
            unreachable!("v2 receive cipher must be present when feeding input");
        };
        feed_app(
            recv,
            &mut self.packet,
            self.recv_limit,
            &mut self.consecutive_decoys,
            input,
        )
    }
}

fn feed_app(
    recv: &mut crate::bip324::Bip324RecvCipher,
    packet: &mut PartialV2Packet,
    limit: V2PacketLimit,
    consecutive_decoys: &mut V2ConsecutiveDecoys,
    input: &mut &[u8],
) -> Result<Option<Message>, Error> {
    assert!(consecutive_decoys.0 <= V2_CONSECUTIVE_DECOYS_MAX);
    while !input.is_empty() {
        let before = input.len();
        if let Some((kind, buffer)) = packet.feed(recv, &[], V2ContentsLimit::App(limit), input)? {
            assert!(input.len() < before);
            if kind == crate::bip324::PacketKind::Genuine {
                let message = decode_v2_contents(buffer, limit)?;
                consecutive_decoys.reset();
                return Ok(Some(message));
            }
            consecutive_decoys.record()?;
        } else {
            assert!(input.is_empty());
        }
    }
    Ok(None)
}

#[derive(Debug)]
pub(crate) enum PartialV1Frame {
    Header {
        bytes: [u8; MESSAGE_HEADER_SIZE],
        filled: usize,
    },
    Payload {
        header: MessageHeader,
        payload: Vec<u8>,
    },
}

impl PartialV1Frame {
    pub(crate) fn new() -> Self {
        Self::Header {
            bytes: [0; MESSAGE_HEADER_SIZE],
            filled: 0,
        }
    }

    pub(crate) fn with_prefix(prefix: &[u8]) -> Self {
        assert!(prefix.len() < MESSAGE_HEADER_SIZE);
        let mut bytes = [0; MESSAGE_HEADER_SIZE];
        bytes[..prefix.len()].copy_from_slice(prefix);
        Self::Header {
            bytes,
            filled: prefix.len(),
        }
    }

    pub(crate) fn at_boundary(&self) -> bool {
        matches!(self, Self::Header { filled: 0, .. })
    }

    pub(crate) fn buffered_wire_bytes(&self) -> Option<usize> {
        match self {
            Self::Header { .. } => None,
            Self::Payload { payload, .. } => Some(MESSAGE_HEADER_SIZE + payload.len()),
        }
    }

    pub(crate) fn read_target(&mut self) -> ReadTarget<'_> {
        match self {
            Self::Header { bytes, filled } => {
                assert!(*filled < bytes.len());
                ReadTarget::Prefix {
                    buf: &mut bytes[*filled..],
                    filled,
                }
            }
            Self::Payload { header, payload } => {
                let target_len = header.payload_length();
                assert!(payload.len() < target_len);
                ReadTarget::Payload {
                    remaining: target_len - payload.len(),
                    buf: payload,
                }
            }
        }
    }

    pub(crate) fn decoded_header(
        &self,
        network: crate::chainparams::Network,
    ) -> Result<Option<MessageHeader>, Error> {
        if let Self::Header {
            bytes,
            filled: MESSAGE_HEADER_SIZE,
        } = self
        {
            return decode_header(network, bytes).map(Some);
        }
        Ok(None)
    }

    pub(crate) fn begin_payload(&mut self, header: MessageHeader) {
        assert!(matches!(
            self,
            Self::Header {
                filled: MESSAGE_HEADER_SIZE,
                ..
            }
        ));
        let initial_capacity = header.payload_length().min(PAYLOAD_ALLOC_CHUNK_BYTES);
        assert!(initial_capacity <= PAYLOAD_ALLOC_CHUNK_BYTES);
        let payload = Vec::with_capacity(initial_capacity);
        *self = Self::Payload { header, payload };
    }

    pub(crate) fn take_ready_payload(&mut self) -> Option<(MessageHeader, Vec<u8>)> {
        if let Self::Payload { header, payload } = self
            && payload.len() == header.payload_length()
        {
            let header = *header;
            let payload = std::mem::take(payload);
            *self = Self::new();
            return Some((header, payload));
        }
        None
    }

    pub(crate) fn finish_payload(&mut self) -> Result<Option<Message>, Error> {
        if let Some((header, payload)) = self.take_ready_payload() {
            return check_payload(header, payload).map(Some);
        }
        Ok(None)
    }

    pub(crate) fn cut(
        &mut self,
        network: crate::chainparams::Network,
    ) -> Result<Option<Message>, Error> {
        if let Some(header) = self.decoded_header(network)? {
            self.begin_payload(header);
        }
        self.finish_payload()
    }
}

#[derive(Debug)]
pub(crate) enum ReadError {
    Io(std::io::Error),
    Closed,
    Truncated,
    Transport(Error),
}

#[derive(Debug)]
pub(crate) enum PeerFraming {
    V1 {
        network: crate::chainparams::Network,
        frame: PartialV1Frame,
    },
    V2(Box<V2Transport>),
}

impl PeerFraming {
    pub(crate) fn v1(network: crate::chainparams::Network) -> Self {
        Self::V1 {
            network,
            frame: PartialV1Frame::new(),
        }
    }

    pub(crate) fn v1_with_prefix(network: crate::chainparams::Network, prefix: &[u8]) -> Self {
        Self::V1 {
            network,
            frame: PartialV1Frame::with_prefix(prefix),
        }
    }

    pub(crate) fn v2(transport: Box<V2Transport>) -> Self {
        Self::V2(transport)
    }

    pub(crate) fn discard_partial_frame(&mut self) {
        match self {
            Self::V1 { frame, .. } => *frame = PartialV1Frame::new(),
            Self::V2(transport) => {
                transport.packet = PartialV2Packet::new();
                transport.unread = Unread::Empty;
            }
        }
    }

    pub(crate) fn wire_version(&self) -> WireVersion {
        match self {
            Self::V1 { .. } => WireVersion::V1,
            Self::V2(_) => WireVersion::V2,
        }
    }

    pub(crate) fn session_id(&self) -> Option<[u8; crate::bip324::SESSION_ID_LEN]> {
        match self {
            Self::V1 { .. } => None,
            Self::V2(transport) => Some(*transport.session_id()),
        }
    }

    #[cfg(test)]
    pub(crate) fn max_payload_len(&self, msg_type: crate::protocol::MessageType) -> usize {
        match self {
            Self::V1 { .. } => PAYLOAD_LENGTH_MAX as usize,
            Self::V2(transport) => transport.max_payload_len(msg_type),
        }
    }

    #[cfg(test)]
    pub(crate) fn at_boundary(&self) -> bool {
        match self {
            Self::V1 { frame, .. } => frame.at_boundary(),
            Self::V2(transport) => transport.at_packet_boundary(),
        }
    }

    pub(crate) fn encode(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Vec<u8> {
        match self {
            Self::V1 { network, .. } => encode(*network, msg_type, payload),
            Self::V2(transport) => transport.encode(msg_type, payload),
        }
    }

    #[cfg(test)]
    pub(crate) fn try_encode(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        match self {
            Self::V1 { network, .. } => try_encode(*network, msg_type, payload),
            Self::V2(transport) => transport.try_encode(msg_type, payload),
        }
    }

    pub(crate) fn poll_read_message<S>(
        &mut self,
        stream: &mut S,
        cx: &mut std::task::Context<'_>,
        max_steps: usize,
    ) -> std::task::Poll<Result<Message, ReadError>>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        assert!(max_steps > 0);
        match self {
            Self::V1 { network, frame } => {
                let network = *network;
                for _ in 0..max_steps {
                    match frame.cut(network) {
                        Ok(Some(message)) => {
                            assert!(frame.at_boundary());
                            return std::task::Poll::Ready(Ok(message));
                        }
                        Ok(None) => {}
                        Err(error) => {
                            return std::task::Poll::Ready(Err(ReadError::Transport(error)));
                        }
                    }
                    let read = std::pin::pin!(frame.read_target().read(stream)).poll(cx);
                    let count = std::task::ready!(read).map_err(ReadError::Io)?;
                    if count == 0 {
                        let error = if frame.at_boundary() {
                            ReadError::Closed
                        } else {
                            ReadError::Truncated
                        };
                        return std::task::Poll::Ready(Err(error));
                    }
                }
                match frame.cut(network) {
                    Ok(Some(message)) => {
                        assert!(frame.at_boundary());
                        std::task::Poll::Ready(Ok(message))
                    }
                    Ok(None) => {
                        cx.waker().wake_by_ref();
                        std::task::Poll::Pending
                    }
                    Err(error) => std::task::Poll::Ready(Err(ReadError::Transport(error))),
                }
            }
            Self::V2(transport) => {
                let mut steps_left = max_steps;
                while steps_left > 0 {
                    if transport.has_unread() {
                        steps_left -= 1;
                        if let Some(message) =
                            transport.feed_unread_step().map_err(ReadError::Transport)?
                        {
                            return std::task::Poll::Ready(Ok(message));
                        }
                        continue;
                    }
                    let read = std::pin::pin!(transport.read_target().read(stream)).poll(cx);
                    let count = std::task::ready!(read).map_err(ReadError::Io)?;
                    if count == 0 {
                        let error = if transport.at_packet_boundary() {
                            ReadError::Closed
                        } else {
                            ReadError::Truncated
                        };
                        return std::task::Poll::Ready(Err(error));
                    }
                    steps_left = steps_left.saturating_sub(count.div_ceil(V2_READ_BUF_LEN));
                    transport.finish_length().map_err(ReadError::Transport)?;
                    if let Some(job) = transport.take_ready_decrypt_job()
                        && let Some(message) = transport
                            .finish_decrypt(job.run())
                            .map_err(ReadError::Transport)?
                    {
                        return std::task::Poll::Ready(Ok(message));
                    }
                }
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
        }
    }

    pub(crate) async fn read_message<S>(&mut self, stream: &mut S) -> Result<Message, ReadError>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        std::future::poll_fn(|cx| self.poll_read_message(stream, cx, READ_POLL_STEPS_MAX)).await
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;
    const PAYLOAD_MAX: usize = 512;
    const MESSAGES_MAX: usize = 8;

    #[derive(Debug, PartialEq, Eq)]
    struct V2Read {
        reply: Option<[u8; super::V2_HANDSHAKE_REPLY_LEN]>,
        ready: bool,
        messages: Vec<super::Message>,
        end: V2End,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum V2End {
        BytesEnded,
        Refused {
            error: super::Error,
            unread_count: usize,
        },
    }

    fn take_byte(cursor: &mut &[u8]) -> u8 {
        if let Some((&first, rest)) = cursor.split_first() {
            *cursor = rest;
            first
        } else {
            0
        }
    }

    struct Keys {
        secret_key: secp256k1::SecretKey,
        pubkey: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN],
    }

    impl Keys {
        fn new(seed: u8) -> Keys {
            let mut sk_bytes = [seed; crate::bip324::KEY_LEN];
            sk_bytes[0] = (seed & 0x7f) | 1;
            let secret_key =
                secp256k1::SecretKey::from_secret_bytes(sk_bytes).expect("valid scalar");
            let entropy = [seed.wrapping_add(17); crate::bip324::KEY_LEN];
            Keys {
                secret_key,
                pubkey: crate::bip324::KeyPair::new(secret_key, entropy).pubkey(),
            }
        }

        fn pair(&self) -> crate::bip324::KeyPair {
            crate::bip324::KeyPair::from_parts(self.secret_key, self.pubkey)
        }
    }

    fn read_session(
        network: crate::chainparams::Network,
        init_kp: crate::bip324::KeyPair,
        init_garbage: Vec<u8>,
        stream: &[u8],
        mut read_sizes: impl Iterator<Item = std::num::NonZeroUsize>,
    ) -> V2Read {
        let (handshake, _) = super::V2Handshake::start(network, init_kp, init_garbage);
        let mut phase = SessionPhase::Handshake(Box::new(handshake));
        let mut reply = None;
        let mut messages = Vec::new();
        let mut unread = stream;
        let end = loop {
            if unread.is_empty() {
                break V2End::BytesEnded;
            }
            let size = read_sizes.next().unwrap_or(std::num::NonZeroUsize::MAX);
            let count = size.get().min(unread.len());
            let (mut chunk, rest) = unread.split_at(count);
            unread = rest;
            match drive_chunk(&mut phase, &mut chunk, &mut reply, &mut messages) {
                Ok(()) => assert!(chunk.is_empty()),
                Err(error) => {
                    break V2End::Refused {
                        error,
                        unread_count: chunk.len() + unread.len(),
                    };
                }
            }
        };
        V2Read {
            reply,
            ready: matches!(phase, SessionPhase::Ready(_)),
            messages,
            end,
        }
    }

    enum SessionPhase {
        Handshake(Box<super::V2Handshake>),
        Ready(Box<super::V2Transport>),
        Failed,
    }

    fn drive_chunk(
        phase: &mut SessionPhase,
        chunk: &mut &[u8],
        reply: &mut Option<[u8; super::V2_HANDSHAKE_REPLY_LEN]>,
        messages: &mut Vec<super::Message>,
    ) -> Result<(), super::Error> {
        while !chunk.is_empty() {
            match std::mem::replace(phase, SessionPhase::Failed) {
                SessionPhase::Handshake(handshake) => match handshake.feed(chunk)? {
                    super::V2HandshakeStep::NeedMore(next) => {
                        *phase = SessionPhase::Handshake(Box::new(next));
                    }
                    super::V2HandshakeStep::KeyReceived(key) => {
                        let (out, next) = key.derive_reply();
                        assert!(reply.is_none());
                        *reply = Some(out);
                        *phase = SessionPhase::Handshake(Box::new(next));
                    }
                    super::V2HandshakeStep::Ready(transport) => {
                        *phase = SessionPhase::Ready(transport);
                    }
                },
                SessionPhase::Ready(mut transport) => {
                    let msg = transport.feed(chunk)?;
                    if let Some(msg) = msg {
                        messages.push(msg);
                    }
                    *phase = SessionPhase::Ready(transport);
                }
                SessionPhase::Failed => break,
            }
        }
        Ok(())
    }

    fn read_app(
        mut transport: super::V2Transport,
        stream: &[u8],
        mut read_sizes: impl Iterator<Item = std::num::NonZeroUsize>,
    ) -> (Vec<super::Message>, V2End) {
        let mut messages = Vec::new();
        let mut unread = stream;
        let end = loop {
            if unread.is_empty() {
                break V2End::BytesEnded;
            }
            let size = read_sizes.next().unwrap_or(std::num::NonZeroUsize::MAX);
            let count = size.get().min(unread.len());
            let (mut chunk, rest) = unread.split_at(count);
            unread = rest;
            while !chunk.is_empty() {
                match transport.feed(&mut chunk) {
                    Ok(Some(msg)) => messages.push(msg),
                    Ok(None) => assert!(chunk.is_empty()),
                    Err(error) => {
                        return (
                            messages,
                            V2End::Refused {
                                error,
                                unread_count: chunk.len() + unread.len(),
                            },
                        );
                    }
                }
            }
        };
        (messages, end)
    }

    pub fn v2_frame(data: &[u8]) {
        let mut cursor = data;
        let flags = take_byte(&mut cursor);
        let init_seed = take_byte(&mut cursor);
        let resp_seed = take_byte(&mut cursor);
        let sizes_count = usize::from(take_byte(&mut cursor));
        let (sizes, rest) = cursor.split_at(cursor.len().min(sizes_count));

        let read_sizes = sizes
            .iter()
            .map(|b| std::num::NonZeroUsize::MIN.saturating_add(usize::from(*b)));

        let init_keys = Keys::new(init_seed);
        let whole_raw = read_session(
            NETWORK,
            init_keys.pair(),
            vec![0xaa; 5],
            rest,
            std::iter::empty(),
        );
        assert_eq!(
            read_session(
                NETWORK,
                init_keys.pair(),
                vec![0xaa; 5],
                rest,
                std::iter::repeat(std::num::NonZeroUsize::MIN),
            ),
            whole_raw
        );
        assert_eq!(
            read_session(
                NETWORK,
                init_keys.pair(),
                vec![0xaa; 5],
                rest,
                read_sizes.clone(),
            ),
            whole_raw
        );

        let resp_keys = Keys::new(resp_seed.wrapping_add(1));
        let mut resp_cipher = resp_keys.pair().derive_cipher(
            &init_keys.pubkey,
            NETWORK,
            crate::bip324::Role::Responder,
        );

        let garb_len = usize::from(flags & 0x3f);
        let mut resp_garbage: Vec<u8> = rest.iter().copied().take(garb_len).collect();
        let term = resp_cipher.send_garbage_terminator();
        if resp_garbage
            .windows(crate::bip324::GARBAGE_TERMINATOR_LEN)
            .any(|window| window == term)
        {
            resp_garbage.clear();
        }
        let mut wire = Vec::new();
        wire.extend_from_slice(&resp_keys.pubkey);
        wire.extend_from_slice(&resp_garbage);
        wire.extend_from_slice(term);

        let mut aad_used = false;
        if (flags & 0x40) != 0 {
            let mut decoy = [0u8; crate::bip324::PACKET_EXPANSION + 3];
            assert_eq!(
                resp_cipher.encrypt(
                    b"dec",
                    &resp_garbage,
                    crate::bip324::PacketKind::Decoy,
                    &mut decoy,
                ),
                Ok(())
            );
            wire.extend_from_slice(&decoy);
            aad_used = true;
        }

        let ver_aad = if aad_used { &[][..] } else { &resp_garbage[..] };
        let ver_contents = if (flags & 0x80) != 0 {
            b"ext".as_slice()
        } else {
            &[]
        };
        let mut ver_pkt = vec![0u8; ver_contents.len() + crate::bip324::PACKET_EXPANSION];
        assert_eq!(
            resp_cipher.encrypt(
                ver_contents,
                ver_aad,
                crate::bip324::PacketKind::Genuine,
                &mut ver_pkt,
            ),
            Ok(())
        );
        wire.extend_from_slice(&ver_pkt);

        let mut expected = Vec::new();
        let mut msg_cursor = rest;
        for idx in 0..MESSAGES_MAX {
            if msg_cursor.is_empty() {
                break;
            }
            let tag = take_byte(&mut msg_cursor);
            let len = usize::from(take_byte(&mut msg_cursor))
                .min(msg_cursor.len())
                .min(PAYLOAD_MAX);
            let (payload, tail) = msg_cursor.split_at(len);
            msg_cursor = tail;
            if tag & 1 == 0 {
                let mut decoy = vec![0u8; payload.len() + crate::bip324::PACKET_EXPANSION];
                assert_eq!(
                    resp_cipher
                        .encrypt(payload, &[], crate::bip324::PacketKind::Decoy, &mut decoy,),
                    Ok(())
                );
                wire.extend_from_slice(&decoy);
            } else {
                let msg_type = match idx % 3 {
                    0 => crate::protocol::PING,
                    1 => crate::protocol::VERSION,
                    _ => super::V2_SHORT_IDS[usize::from(tag) % super::V2_SHORT_IDS.len()],
                };
                let contents =
                    super::encode_v2_contents(msg_type, payload, super::V2PacketLimit::Standard);
                let wire_length = contents.len() + crate::bip324::PACKET_EXPANSION;
                let mut pkt = vec![0u8; wire_length];
                assert_eq!(
                    resp_cipher.encrypt(
                        &contents,
                        &[],
                        crate::bip324::PacketKind::Genuine,
                        &mut pkt,
                    ),
                    Ok(())
                );
                wire.extend_from_slice(&pkt);
                expected.push(super::Message {
                    msg_type,
                    payload: payload.to_vec(),
                    payload_offset: 0,
                    wire_length,
                });
            }
        }

        let valid = read_session(
            NETWORK,
            init_keys.pair(),
            vec![0xbb; 3],
            &wire,
            read_sizes.clone(),
        );
        assert_eq!(valid.end, V2End::BytesEnded);
        assert!(valid.ready);
        assert!(valid.reply.is_some());
        assert_eq!(valid.messages, expected);
        assert_eq!(
            read_session(
                NETWORK,
                init_keys.pair(),
                vec![0xbb; 3],
                &wire,
                std::iter::empty()
            ),
            valid
        );

        let app_secret = [init_seed; crate::bip324::KEY_LEN];
        let whole_app = read_app(
            super::V2Transport::new(crate::bip324::Bip324Cipher::from_shared_secret(
                &app_secret,
                NETWORK,
                crate::bip324::Role::Initiator,
            )),
            rest,
            std::iter::empty(),
        );
        assert_eq!(
            read_app(
                super::V2Transport::new(crate::bip324::Bip324Cipher::from_shared_secret(
                    &app_secret,
                    NETWORK,
                    crate::bip324::Role::Initiator,
                )),
                rest,
                read_sizes,
            ),
            whole_app
        );

        written_session_check(rest, flags, sizes, &init_keys, &resp_keys);
        written_packets_check(rest, init_seed, sizes);
        if crate::serialize::fuzz::is_sampled(data, PAYLOAD_LIMIT_ONE_IN) {
            payload_limit_check(init_seed, usize::from(resp_seed));
        }
    }

    const PAYLOAD_LIMIT_ONE_IN: u32 = 256;

    const NETWORKS: [crate::chainparams::Network; 4] = [
        crate::chainparams::Network::Mainnet,
        crate::chainparams::Network::Testnet4,
        crate::chainparams::Network::Signet,
        crate::chainparams::Network::Regtest,
    ];

    const WRITTEN_GARBAGE_LENGTHS_COUNT: usize = super::GARBAGE_LEN_MAX + 65;

    const WRITTEN_PACKETS_COUNT_MAX: usize = 8;

    const LENGTH_LEN: usize = crate::bip324::LENGTH_LEN;

    const LENGTH_BITS: usize = 24;

    struct Packet {
        contents: Vec<u8>,
        message: Option<(crate::protocol::MessageType, Vec<u8>)>,
        is_decoy: bool,
    }

    impl Packet {
        fn wire_length(&self) -> usize {
            self.contents.len() + crate::bip324::PACKET_EXPANSION
        }

        fn write(&self, send: &mut crate::bip324::Bip324SendCipher, aad: &[u8]) -> Vec<u8> {
            let kind = if self.is_decoy {
                crate::bip324::PacketKind::Decoy
            } else {
                crate::bip324::PacketKind::Genuine
            };
            let mut wire = vec![0; self.wire_length()];
            assert_eq!(send.encrypt(&self.contents, aad, kind, &mut wire), Ok(()));
            wire
        }

        fn expected(&self) -> Option<super::Message> {
            let (msg_type, payload) = self.message.as_ref()?;
            Some(super::Message {
                msg_type: *msg_type,
                payload: payload.clone(),
                payload_offset: 0,
                wire_length: self.wire_length(),
            })
        }
    }

    fn change_length(wire: &mut [u8], length: usize, changed: usize) {
        let mask = (length ^ changed).to_le_bytes();
        for (byte, mask) in wire[..LENGTH_LEN].iter_mut().zip(mask) {
            *byte ^= mask;
        }
    }

    fn end_after_changed_length(
        changed: usize,
        after_length_count: usize,
        limit: super::V2ContentsLimit,
    ) -> V2End {
        let contents_len_max = limit.contents_len_max();
        if changed > contents_len_max {
            let length = u32::try_from(changed).expect("a changed length has 24 bits");
            let max = u32::try_from(contents_len_max).expect("a contents limit fits in u32");
            return V2End::Refused {
                error: super::Error::PacketTooLarge { length, max },
                unread_count: after_length_count,
            };
        }
        match after_length_count.checked_sub(changed + super::V2_CIPHERTEXT_OVERHEAD) {
            Some(unread_count) => V2End::Refused {
                error: super::Error::DecryptionFailed,
                unread_count,
            },
            None => V2End::BytesEnded,
        }
    }

    fn find_terminator(garbage: &[u8], sent_terminator: &[u8], terminator: &[u8]) -> Option<usize> {
        [garbage, sent_terminator]
            .concat()
            .windows(terminator.len())
            .position(|window| window == terminator)
    }

    fn written_garbage(script: &[u8], terminator: &[u8], length: usize, has_head: bool) -> Vec<u8> {
        let mut garbage: Vec<u8> = [0]
            .iter()
            .chain(script)
            .copied()
            .cycle()
            .take(length)
            .collect();
        if has_head {
            let head_count = (terminator.len() - 1).min(length);
            garbage[length - head_count..].copy_from_slice(&terminator[..head_count]);
        }
        if find_terminator(&garbage, terminator, terminator) != Some(length) {
            garbage.clear();
        }
        garbage
    }

    fn written_session_check(
        script: &[u8],
        selector: u8,
        sizes: &[u8],
        init_keys: &Keys,
        resp_keys: &Keys,
    ) {
        let mut cursor = script;
        let fault = take_byte(&mut cursor) % 8;
        let fault_byte = take_byte(&mut cursor);
        let garbage_length = usize::from(u16::from_le_bytes([
            take_byte(&mut cursor),
            take_byte(&mut cursor),
        ])) % WRITTEN_GARBAGE_LENGTHS_COUNT;
        let network = NETWORKS[usize::from(selector) % NETWORKS.len()];
        let decoys_count = usize::from(selector >> 2) % 4;

        let (mut send, mut recv) = resp_keys
            .pair()
            .derive_cipher(&init_keys.pubkey, network, crate::bip324::Role::Responder)
            .split();
        let terminator = *send.send_garbage_terminator();
        let garbage = written_garbage(cursor, &terminator, garbage_length, selector & 0x10 != 0);

        let mut packets: Vec<Packet> = (0..decoys_count)
            .map(|length| Packet {
                contents: vec![fault_byte; length],
                message: None,
                is_decoy: true,
            })
            .collect();
        packets.push(Packet {
            contents: cursor[..cursor.len().min(usize::from(fault_byte))].to_vec(),
            message: None,
            is_decoy: false,
        });
        let handshake_packets_count = packets.len();
        packets.push(Packet {
            contents: super::encode_v2_contents(
                crate::protocol::PING,
                &[fault_byte; 8],
                super::V2PacketLimit::Standard,
            ),
            message: Some((crate::protocol::PING, vec![fault_byte; 8])),
            is_decoy: false,
        });

        let mut aad = garbage.clone();
        let is_other_aad = fault == 0 && !aad.is_empty();
        if is_other_aad {
            let position = usize::from(fault_byte) % aad.len();
            aad[position] ^= 1 << (fault_byte >> 5);
        }
        let mut frames = Vec::with_capacity(packets.len());
        for packet in &packets {
            frames.push(packet.write(&mut send, &aad));
            aad.clear();
        }
        let frames_count: usize = frames.iter().map(Vec::len).sum();
        let after_first_count = frames_count - frames[0].len();
        let handshake_frames_count: usize =
            frames[..handshake_packets_count].iter().map(Vec::len).sum();

        let mut sent_terminator = terminator;
        let mut planted = None;
        match fault {
            0 if is_other_aad => {
                planted = Some(V2End::Refused {
                    error: super::Error::DecryptionFailed,
                    unread_count: after_first_count,
                });
            }
            1 => {
                let mut changed = terminator;
                changed[usize::from(fault_byte) % terminator.len()] ^= 1 << (fault_byte >> 5);
                if find_terminator(&garbage, &changed, &terminator).is_none() {
                    sent_terminator = changed;
                }
            }
            2 => {
                let length = packets[0].contents.len();
                let changed = length ^ (1 << (usize::from(fault_byte) % LENGTH_BITS));
                change_length(&mut frames[0], length, changed);
                planted = Some(end_after_changed_length(
                    changed,
                    frames_count - LENGTH_LEN,
                    super::V2ContentsLimit::Handshake,
                ));
            }
            3 => {
                let ciphertext = &mut frames[0][LENGTH_LEN..];
                let position = usize::from(fault_byte) % ciphertext.len();
                ciphertext[position] ^= 1 << (fault_byte >> 5);
                planted = Some(V2End::Refused {
                    error: super::Error::DecryptionFailed,
                    unread_count: after_first_count,
                });
            }
            _ => {}
        }

        let mut stream = resp_keys.pubkey.to_vec();
        stream.extend_from_slice(&garbage);
        stream.extend_from_slice(&sent_terminator);
        let packets_start = stream.len();
        stream.extend(frames.concat());
        let whole_count = stream.len();
        if fault == 4 {
            stream.truncate(whole_count.saturating_sub(usize::from(fault_byte)));
        }

        let is_found = garbage.len() <= super::GARBAGE_LEN_MAX && sent_terminator == terminator;
        let is_ready =
            is_found && planted.is_none() && stream.len() >= packets_start + handshake_frames_count;
        let end = if is_found {
            planted.unwrap_or(V2End::BytesEnded)
        } else {
            let scanned_count = crate::bip324::ELLSWIFT_PUBKEY_LEN + super::V2_GARBAGE_BUFFER_MAX;
            match stream.len().checked_sub(scanned_count) {
                Some(unread_count) => V2End::Refused {
                    error: super::Error::MissingGarbageTerminator,
                    unread_count,
                },
                None => V2End::BytesEnded,
            }
        };
        let messages = if is_ready && stream.len() == whole_count {
            packets.iter().filter_map(Packet::expected).collect()
        } else {
            Vec::new()
        };

        let our_garbage = vec![fault_byte; garbage_length.min(super::GARBAGE_LEN_MAX)];
        reconnect_check(network, init_keys, &our_garbage, &stream);
        let read_sizes = sizes
            .iter()
            .map(|size_byte| std::num::NonZeroUsize::MIN.saturating_add(usize::from(*size_byte)));
        let read = read_session(
            network,
            init_keys.pair(),
            our_garbage.clone(),
            &stream,
            read_sizes,
        );
        assert_eq!(read.end, end);
        assert_eq!(read.ready, is_ready);
        assert_eq!(read.messages, messages);
        assert_eq!(
            read.reply.is_some(),
            stream.len() >= crate::bip324::ELLSWIFT_PUBKEY_LEN
        );
        if let Some(reply) = &read.reply {
            let (our_terminator, version) = reply.split_at(crate::bip324::GARBAGE_TERMINATOR_LEN);
            assert_eq!(our_terminator, recv.recv_garbage_terminator());
            let (length, ciphertext) = version
                .split_first_chunk()
                .expect("a version packet holds a length");
            assert_eq!(recv.decrypt_length(length), 0);
            assert_eq!(
                recv.decrypt(ciphertext, &our_garbage, &mut []),
                Ok(crate::bip324::PacketKind::Genuine)
            );
        }
    }

    fn reconnect_check(
        network: crate::chainparams::Network,
        init_keys: &Keys,
        garbage: &[u8],
        stream: &[u8],
    ) {
        let (handshake, initial) =
            super::V2Handshake::start(network, init_keys.pair(), garbage.to_vec());
        assert_eq!(initial, [&init_keys.pubkey, garbage].concat());
        assert!(handshake.should_reconnect_v1(initial.len()));
        assert!(!handshake.should_reconnect_v1(super::MESSAGE_HEADER_SIZE - 1));
        let Some(mut first) = stream.get(..1) else {
            return;
        };
        let Ok(super::V2HandshakeStep::NeedMore(handshake)) = handshake.feed(&mut first) else {
            panic!("one byte does not hold a public key");
        };
        assert!(!handshake.should_reconnect_v1(initial.len()));
    }

    fn written_packets(cursor: &mut &[u8]) -> Vec<Packet> {
        let mut packets = Vec::new();
        while !cursor.is_empty() && packets.len() < WRITTEN_PACKETS_COUNT_MAX {
            let form = take_byte(cursor);
            let id = take_byte(cursor);
            let length = usize::from(take_byte(cursor)).min(cursor.len());
            let (payload, rest) = cursor.split_at(length);
            *cursor = rest;
            let known = crate::protocol::MESSAGE_TYPES;
            let (msg_type, _) = known[usize::from(id) % known.len()];
            let (contents, msg_type) = match form % 4 {
                0 => (payload.to_vec(), None),
                1 => {
                    let short = usize::from(id.max(1));
                    let msg_type = super::V2_SHORT_IDS
                        .get(short - 1)
                        .copied()
                        .unwrap_or(crate::protocol::MessageType::EMPTY);
                    ([&[id.max(1)], payload].concat(), Some(msg_type))
                }
                2 => {
                    let contents = [&[0], msg_type.as_bytes().as_slice(), payload].concat();
                    (contents, Some(msg_type))
                }
                _ => {
                    let limit = super::V2PacketLimit::Standard;
                    let contents = super::encode_v2_contents(msg_type, payload, limit);
                    (contents, Some(msg_type))
                }
            };
            packets.push(Packet {
                contents,
                message: msg_type.map(|msg_type| (msg_type, payload.to_vec())),
                is_decoy: msg_type.is_none(),
            });
        }
        packets
    }

    fn refused_contents(fault: u8, fault_byte: u8) -> Option<(Vec<u8>, super::Error)> {
        let position = usize::from(fault_byte) % crate::protocol::MESSAGE_TYPE_SIZE;
        match fault {
            0 => Some((Vec::new(), super::Error::MalformedV2Message)),
            1 => Some((vec![0; 1 + position], super::Error::MalformedV2Message)),
            2 => {
                let mut raw_type = *crate::protocol::PING.as_bytes();
                raw_type[position] = fault_byte | 0x80;
                Some((
                    [&[0], raw_type.as_slice()].concat(),
                    super::Error::InvalidMessageType(raw_type),
                ))
            }
            _ => None,
        }
    }

    fn written_packets_check(script: &[u8], seed: u8, sizes: &[u8]) {
        let mut cursor = script;
        let fault = take_byte(&mut cursor) % 8;
        let fault_index = usize::from(take_byte(&mut cursor));
        let fault_byte = take_byte(&mut cursor);
        let buffered_count = usize::from(take_byte(&mut cursor));
        let mut packets = written_packets(&mut cursor);
        if packets.is_empty() {
            return;
        }
        let changed_index = fault_index % packets.len();
        let mut planted = None;
        if let Some((contents, error)) = refused_contents(fault, fault_byte) {
            packets[changed_index] = Packet {
                contents,
                message: None,
                is_decoy: false,
            };
            planted = Some(error);
        }

        let network = NETWORKS[usize::from(seed) % NETWORKS.len()];
        let transport = |role| {
            super::V2Transport::new(crate::bip324::Bip324Cipher::from_shared_secret(
                &[seed; crate::bip324::KEY_LEN],
                network,
                role,
            ))
        };
        let mut theirs = transport(crate::bip324::Role::Responder);
        let mut frames: Vec<Vec<u8>> = packets
            .iter()
            .map(|packet| packet.write(theirs.send.as_mut().unwrap(), &[]))
            .collect();
        let after_count: usize = frames[changed_index + 1..].iter().map(Vec::len).sum();
        let changed = &mut frames[changed_index];
        let mut end = planted.map(|error| V2End::Refused {
            error,
            unread_count: after_count,
        });
        match fault {
            3 | 4 => {
                let length = packets[changed_index].contents.len();
                let changed_length = if fault == 3 {
                    length ^ (1 << (usize::from(fault_byte) % LENGTH_BITS))
                } else {
                    super::V2_CONTENTS_LEN_MAX + usize::from(fault_byte % 3)
                };
                change_length(changed, length, changed_length);
                end = Some(end_after_changed_length(
                    changed_length,
                    changed.len() - LENGTH_LEN + after_count,
                    super::V2ContentsLimit::App(super::V2PacketLimit::Standard),
                ));
            }
            5 => {
                let ciphertext = &mut changed[LENGTH_LEN..];
                let position = usize::from(fault_byte) % ciphertext.len();
                ciphertext[position] ^= 1 << (fault_byte >> 5);
                end = Some(V2End::Refused {
                    error: super::Error::DecryptionFailed,
                    unread_count: after_count,
                });
            }
            _ => {}
        }
        let mut stream = frames.concat();
        if fault == 6 {
            stream.truncate(stream.len().saturating_sub(usize::from(fault_byte)));
        }

        let mut packets_end = 0;
        let mut read_packets_count = 0;
        let limit = if end.is_some() {
            changed_index
        } else {
            frames.len()
        };
        for frame in &frames[..limit] {
            if packets_end + frame.len() > stream.len() {
                break;
            }
            packets_end += frame.len();
            read_packets_count += 1;
        }
        let messages: Vec<super::Message> = packets[..read_packets_count]
            .iter()
            .filter_map(Packet::expected)
            .collect();
        let end = end.unwrap_or(V2End::BytesEnded);
        if let V2End::Refused { error, .. } = &end {
            assert!(!error.to_string().is_empty());
        }
        let expected = (messages, end);
        let read_sizes = sizes
            .iter()
            .map(|size_byte| std::num::NonZeroUsize::MIN.saturating_add(usize::from(*size_byte)));
        let ours = transport(crate::bip324::Role::Initiator);
        assert_eq!(read_app(ours, &stream, read_sizes.clone()), expected);

        let ours = transport(crate::bip324::Role::Initiator);
        let mut framing = super::PeerFraming::v2(Box::new(ours));
        assert_eq!(framing.session_id(), Some(*theirs.session_id()));
        let is_closed = polled_check(
            &mut framing,
            &stream,
            buffered_count,
            fault_byte,
            sizes,
            &expected,
        );
        assert_eq!(is_closed, packets_end == stream.len());

        let mut replies = Vec::new();
        let mut reply_messages = Vec::new();
        for message in &expected.0 {
            let frame = framing.encode(message.msg_type(), message.payload());
            reply_messages.push(super::Message {
                msg_type: message.msg_type(),
                payload: message.payload().to_vec(),
                payload_offset: 0,
                wire_length: frame.len(),
            });
            replies.extend(frame);
        }
        assert_eq!(
            read_app(theirs, &replies, read_sizes),
            (reply_messages, V2End::BytesEnded)
        );
    }

    fn polled_check(
        framing: &mut super::PeerFraming,
        stream: &[u8],
        buffered_count: usize,
        selector: u8,
        sizes: &[u8],
        expected: &(Vec<super::Message>, V2End),
    ) -> bool {
        let (buffered, unread) = stream.split_at(buffered_count.min(stream.len()));
        v2_transport(framing).push_unread(buffered);
        let max_steps = 1 + usize::from(selector % 4);
        let mut chunks = crate::net::fuzz::Chunks::new(unread, sizes);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut messages = Vec::new();
        let error = loop {
            match framing.poll_read_message(&mut chunks, &mut cx, max_steps) {
                std::task::Poll::Pending => {
                    if let Some(length) = v2_transport(framing).pending_wire_length() {
                        assert!(length >= crate::bip324::PACKET_EXPANSION);
                        assert!(length <= super::WIRE_MESSAGE_LEN_MAX);
                    }
                }
                std::task::Poll::Ready(Ok(message)) => messages.push(message),
                std::task::Poll::Ready(Err(error)) => break error,
            }
        };
        assert_eq!(messages, expected.0);
        let transport = v2_transport(framing);
        let buffered_unread_count = match &transport.unread {
            super::Unread::Empty => 0,
            super::Unread::Buffered { bytes, pos } => bytes.len() - pos,
        };
        let unread_count = buffered_unread_count + chunks.unread_count();
        match (error, &expected.1) {
            (super::ReadError::Closed, V2End::BytesEnded) => {
                assert_eq!(unread_count, 0);
                assert!(transport.at_packet_boundary());
                true
            }
            (super::ReadError::Truncated, V2End::BytesEnded) => {
                assert_eq!(unread_count, 0);
                false
            }
            (super::ReadError::Transport(error), refused @ V2End::Refused { .. }) => {
                assert_eq!(
                    V2End::Refused {
                        error,
                        unread_count,
                    },
                    *refused
                );
                false
            }
            (polled, end) => panic!("the poll gave {polled:?}, and the read gave {end:?}"),
        }
    }

    fn v2_transport(framing: &mut super::PeerFraming) -> &mut super::V2Transport {
        match framing {
            super::PeerFraming::V1 { .. } => panic!("the framing is v2"),
            super::PeerFraming::V2(transport) => transport,
        }
    }

    fn payload_limit_check(seed: u8, extra: usize) {
        let limit = super::PAYLOAD_LENGTH_MAX as usize;
        let length = limit + extra % (crate::protocol::MESSAGE_TYPE_SIZE + 1);
        let secret = [seed; crate::bip324::KEY_LEN];
        let [mut theirs, ours] = [
            crate::bip324::Role::Responder,
            crate::bip324::Role::Initiator,
        ]
        .map(|role| {
            super::V2Transport::new(crate::bip324::Bip324Cipher::from_shared_secret(
                &secret, NETWORK, role,
            ))
        });
        let mut contents = vec![seed; 1 + length];
        contents[0] = 1;
        assert!(contents.len() > limit);
        assert!(
            theirs
                .try_encode(super::V2_SHORT_IDS[0], &contents)
                .is_none()
        );
        let packet = Packet {
            message: Some((super::V2_SHORT_IDS[0], contents[1..].to_vec())),
            contents,
            is_decoy: false,
        };
        let stream = packet.write(theirs.send.as_mut().unwrap(), &[]);
        let expected = if length <= limit {
            let messages = packet.expected().into_iter().collect();
            (messages, V2End::BytesEnded)
        } else {
            let error = super::Error::TooLarge(u32::try_from(length).expect("a length fits"));
            (
                Vec::new(),
                V2End::Refused {
                    error,
                    unread_count: 0,
                },
            )
        };
        let mut framing = super::PeerFraming::v2(Box::new(ours));
        let is_closed = polled_check(&mut framing, &stream, extra, seed, &[], &expected);
        assert_eq!(is_closed, length <= limit);
    }
}

#[cfg(test)]
mod tests {
    fn split(frame: &[u8]) -> (&[u8; super::MESSAGE_HEADER_SIZE], &[u8]) {
        frame.split_first_chunk().unwrap()
    }

    fn decode(frame: &[u8]) -> (super::MessageHeader, &[u8]) {
        let (header, payload) = split(frame);
        (
            super::decode_header(crate::chainparams::Network::Regtest, header).unwrap(),
            payload,
        )
    }

    fn test_key_pair(sk_byte: u8, ent_byte: u8) -> crate::bip324::KeyPair {
        let sk =
            secp256k1::SecretKey::from_secret_bytes([sk_byte; crate::bip324::KEY_LEN]).unwrap();
        crate::bip324::KeyPair::new(sk, [ent_byte; crate::bip324::KEY_LEN])
    }

    fn establish_v2_pair(
        network: crate::chainparams::Network,
        init_garbage: Vec<u8>,
        resp_garbage: &[u8],
    ) -> (super::V2Transport, crate::bip324::Bip324Cipher) {
        let init_kp = test_key_pair(0x11, 0x22);
        let resp_kp = test_key_pair(0x33, 0x44);
        let (handshake, init_wire) =
            super::V2Handshake::start(network, init_kp, init_garbage.clone());
        assert_eq!(
            init_wire.len(),
            crate::bip324::ELLSWIFT_PUBKEY_LEN + init_garbage.len()
        );
        let init_pub: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN] = init_wire
            [..crate::bip324::ELLSWIFT_PUBKEY_LEN]
            .try_into()
            .unwrap();
        assert_eq!(
            &init_wire[crate::bip324::ELLSWIFT_PUBKEY_LEN..],
            &init_garbage[..]
        );

        let resp_pub = resp_kp.pubkey();
        let mut resp_cipher =
            resp_kp.derive_cipher(&init_pub, network, crate::bip324::Role::Responder);

        let mut resp_wire = Vec::new();
        resp_wire.extend_from_slice(&resp_pub);
        resp_wire.extend_from_slice(resp_garbage);
        resp_wire.extend_from_slice(resp_cipher.send_garbage_terminator());
        let mut resp_ver = [0u8; crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &[],
                resp_garbage,
                crate::bip324::PacketKind::Genuine,
                &mut resp_ver,
            )
            .unwrap();
        resp_wire.extend_from_slice(&resp_ver);

        let mut cursor = resp_wire.as_slice();
        let super::V2HandshakeStep::KeyReceived(key) = handshake.feed(&mut cursor).unwrap() else {
            panic!("expected KeyReceived");
        };
        let (reply, next) = key.derive_reply();
        assert_eq!(
            &reply[..crate::bip324::GARBAGE_TERMINATOR_LEN],
            resp_cipher.recv_garbage_terminator()
        );
        let enc_len: [u8; crate::bip324::LENGTH_LEN] = reply[crate::bip324::GARBAGE_TERMINATOR_LEN
            ..crate::bip324::GARBAGE_TERMINATOR_LEN + crate::bip324::LENGTH_LEN]
            .try_into()
            .unwrap();
        assert_eq!(resp_cipher.decrypt_length(&enc_len), 0);
        assert_eq!(
            resp_cipher.decrypt(
                &reply[crate::bip324::GARBAGE_TERMINATOR_LEN + crate::bip324::LENGTH_LEN..],
                &init_garbage,
                &mut [],
            ),
            Ok(crate::bip324::PacketKind::Genuine)
        );

        let super::V2HandshakeStep::Ready(transport) = next.feed(&mut cursor).unwrap() else {
            panic!("expected Ready");
        };
        let transport = *transport;
        assert!(cursor.is_empty());
        assert_eq!(transport.session_id(), resp_cipher.session_id());
        (transport, resp_cipher)
    }

    #[test]
    fn core_frames_decode() {
        let frame = crate::fixtures::hex(crate::fixtures::VERACK_FRAME);
        let (header, payload) = decode(&frame);
        assert_eq!(header.length, 0);
        let message = super::check_payload(header, payload.to_vec()).unwrap();
        assert_eq!(message.msg_type(), crate::protocol::VERACK);
        assert_eq!(message.payload(), payload);
        assert_eq!(message.wire_length(), frame.len());

        let frame = crate::fixtures::hex(crate::fixtures::VERSION_FRAME);
        let (header, payload) = decode(&frame);
        assert_eq!(header.payload_length(), payload.len());
        let message = super::check_payload(header, payload.to_vec()).unwrap();
        assert_eq!(message.msg_type(), crate::protocol::VERSION);
        assert_eq!(message.payload(), payload);
        assert_eq!(message.wire_length(), frame.len());
    }

    #[test]
    fn encode_writes_core_frames() {
        let frame = crate::fixtures::hex(crate::fixtures::VERACK_FRAME);
        assert_eq!(
            super::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::VERACK,
                &[]
            ),
            frame
        );

        let frame = crate::fixtures::hex(crate::fixtures::VERSION_FRAME);
        let (_, payload) = split(&frame);
        assert_eq!(
            super::encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::VERSION,
                payload
            ),
            frame
        );
    }

    #[test]
    fn header_of_another_network_is_wrong_magic() {
        let frame = crate::fixtures::hex(crate::fixtures::VERACK_FRAME);
        let (header, _) = split(&frame);
        let error = super::decode_header(crate::chainparams::Network::Mainnet, header).unwrap_err();
        assert_eq!(
            error,
            super::Error::WrongMagic {
                expected: crate::chainparams::Network::Mainnet,
                found: crate::chainparams::Network::Regtest.magic(),
            }
        );
        assert_eq!(
            error.to_string(),
            "wrong network: peer sent regtest, expected mainnet"
        );

        let unknown = super::Error::WrongMagic {
            expected: crate::chainparams::Network::Testnet4,
            found: [0x12, 0x34, 0x56, 0x78],
        };
        assert_eq!(
            unknown.to_string(),
            "wrong network: peer sent unknown network 12345678, expected testnet4"
        );
    }

    #[test]
    fn header_with_invalid_message_type_is_refused() {
        let mut frame = crate::fixtures::hex(crate::fixtures::VERACK_FRAME);
        frame[crate::chainparams::MAGIC_SIZE + "ver".len()] = 0;
        let (header, _) = split(&frame);
        assert_eq!(
            super::decode_header(crate::chainparams::Network::Regtest, header),
            Err(super::Error::InvalidMessageType(*b"ver\0ck\0\0\0\0\0\0"))
        );
    }

    #[test]
    fn header_length_is_at_most_payload_length_max() {
        let mut frame = crate::fixtures::hex(crate::fixtures::VERACK_FRAME);
        let length_start = crate::chainparams::MAGIC_SIZE + crate::protocol::MESSAGE_TYPE_SIZE;
        for (length, expected) in [
            (super::PAYLOAD_LENGTH_MAX, Ok(super::PAYLOAD_LENGTH_MAX)),
            (
                super::PAYLOAD_LENGTH_MAX + 1,
                Err(super::Error::TooLarge(super::PAYLOAD_LENGTH_MAX + 1)),
            ),
        ] {
            frame[length_start..length_start + size_of::<u32>()]
                .copy_from_slice(&length.to_le_bytes());
            let (header, _) = split(&frame);
            let decoded = super::decode_header(crate::chainparams::Network::Regtest, header)
                .map(|h| h.length);
            assert_eq!(decoded, expected, "length {length}");
        }
    }

    #[test]
    fn payload_with_a_flipped_bit_is_bad_checksum() {
        let mut frame = crate::fixtures::hex(crate::fixtures::VERSION_FRAME);
        let last = frame.len() - 1;
        frame[last] ^= 1;
        let (header, payload) = decode(&frame);
        assert_eq!(
            super::check_payload(header, payload.to_vec()),
            Err(super::Error::BadChecksum)
        );
    }

    #[test]
    fn should_try_v2_checks_mode_and_node_p2p_v2() {
        assert!(!super::should_try_v2(super::Transport::V1Only, None));
        assert!(!super::should_try_v2(
            super::Transport::V1Only,
            Some(crate::protocol::ServiceFlags::P2P_V2),
        ));
        assert!(super::should_try_v2(super::Transport::V2FallbackV1, None));
        assert!(!super::should_try_v2(
            super::Transport::V2FallbackV1,
            Some(crate::protocol::ServiceFlags::NETWORK_WITNESS),
        ));
        assert!(super::should_try_v2(
            super::Transport::V2FallbackV1,
            Some(crate::protocol::ServiceFlags::P2P_V2),
        ));
        assert!(super::should_try_v2(
            super::Transport::V2FallbackV1,
            Some(crate::protocol::ServiceFlags::from_bits(0x0c09)),
        ));
    }

    fn decode_contents(
        contents: &[u8],
        limit: super::V2PacketLimit,
    ) -> Result<super::Message, super::Error> {
        let mut buffer = Vec::with_capacity(crate::bip324::HEADER_LEN + contents.len());
        buffer.push(0);
        buffer.extend_from_slice(contents);
        super::decode_v2_contents(buffer, limit)
    }

    #[test]
    fn v2_short_ids_match_bip324_table() {
        let expected: &[(u8, &str)] = &[
            (1, "addr"),
            (2, "block"),
            (3, "blocktxn"),
            (4, "cmpctblock"),
            (5, "feefilter"),
            (6, "filteradd"),
            (7, "filterclear"),
            (8, "filterload"),
            (9, "getblocks"),
            (10, "getblocktxn"),
            (11, "getdata"),
            (12, "getheaders"),
            (13, "headers"),
            (14, "inv"),
            (15, "mempool"),
            (16, "merkleblock"),
            (17, "notfound"),
            (18, "ping"),
            (19, "pong"),
            (20, "sendcmpct"),
            (21, "tx"),
            (22, "getcfilters"),
            (23, "cfilter"),
            (24, "getcfheaders"),
            (25, "cfheaders"),
            (26, "getcfcheckpt"),
            (27, "cfcheckpt"),
            (28, "addrv2"),
            (29, "uproof"),
            (30, "getuproof"),
        ];
        for &(id, name) in expected {
            let msg_type = crate::protocol::MessageType::from_name(name);
            assert_eq!(super::short_id(msg_type), Some(id), "{name}");
            let contents =
                super::encode_v2_contents(msg_type, b"xy", super::V2PacketLimit::Standard);
            assert_eq!(contents, vec![id, b'x', b'y']);
            let decoded = decode_contents(&contents, super::V2PacketLimit::Standard).unwrap();
            assert_eq!(decoded.msg_type(), msg_type);
            assert_eq!(decoded.payload(), b"xy");
            assert_eq!(decoded.wire_length(), 23);
        }

        for long_type in [
            crate::protocol::VERSION,
            crate::protocol::VERACK,
            crate::protocol::WTXIDRELAY,
            crate::protocol::SENDADDRV2,
            crate::protocol::SENDHEADERS,
        ] {
            assert_eq!(super::short_id(long_type), None);
            let contents =
                super::encode_v2_contents(long_type, b"z", super::V2PacketLimit::Standard);
            assert_eq!(contents.len(), 1 + crate::protocol::MESSAGE_TYPE_SIZE + 1);
            assert_eq!(contents[0], 0);
            assert_eq!(
                &contents[1..1 + crate::protocol::MESSAGE_TYPE_SIZE],
                long_type.as_bytes()
            );
            let decoded = decode_contents(&contents, super::V2PacketLimit::Standard).unwrap();
            assert_eq!(decoded.msg_type(), long_type);
            assert_eq!(decoded.payload(), b"z");
        }

        for unknown_id in [31u8, 32, 33, 255] {
            let decoded =
                decode_contents(&[unknown_id, 1, 2], super::V2PacketLimit::Standard).unwrap();
            assert_eq!(decoded.msg_type(), crate::protocol::MessageType::EMPTY);
            assert_eq!(decoded.payload(), &[1, 2]);
            assert_eq!(decoded.wire_length(), 23);
        }
    }

    #[test]
    fn v2_contents_rejects_malformed_and_oversized() {
        assert_eq!(
            decode_contents(&[], super::V2PacketLimit::Standard),
            Err(super::Error::MalformedV2Message)
        );
        assert_eq!(
            decode_contents(&[0; 12], super::V2PacketLimit::Standard),
            Err(super::Error::MalformedV2Message)
        );
        let mut bad_long = [0u8; 13];
        bad_long[1..13].copy_from_slice(b"ver\0ck\0\0\0\0\0\0");
        assert_eq!(
            decode_contents(&bad_long, super::V2PacketLimit::Standard),
            Err(super::Error::InvalidMessageType(*b"ver\0ck\0\0\0\0\0\0"))
        );

        let mut max_short = vec![0u8; 1 + super::PAYLOAD_LENGTH_MAX as usize];
        max_short[0] = 2;
        assert_eq!(
            decode_contents(&max_short, super::V2PacketLimit::Standard)
                .unwrap()
                .payload()
                .len(),
            super::PAYLOAD_LENGTH_MAX as usize
        );

        let mut too_big_short = vec![0u8; 2 + super::PAYLOAD_LENGTH_MAX as usize];
        too_big_short[0] = 2;
        assert_eq!(
            decode_contents(&too_big_short, super::V2PacketLimit::Standard),
            Err(super::Error::TooLarge(super::PAYLOAD_LENGTH_MAX + 1))
        );

        let mut too_big_long_under_utreexo =
            vec![0u8; 1 + 12 + super::PAYLOAD_LENGTH_MAX as usize + 1];
        too_big_long_under_utreexo[1..13].copy_from_slice(crate::protocol::VERSION.as_bytes());
        assert_eq!(
            decode_contents(&too_big_long_under_utreexo, super::V2PacketLimit::Utreexo),
            Err(super::Error::TooLarge(super::PAYLOAD_LENGTH_MAX + 1))
        );
    }

    #[test]
    fn v2_handshake_and_messages_round_trip_and_rekey() {
        let (mut transport, mut resp_cipher) = establish_v2_pair(
            crate::chainparams::Network::Regtest,
            b"init-garbage".to_vec(),
            b"resp-garbage",
        );

        let encoded = transport.encode(crate::protocol::PING, &42u64.to_le_bytes());
        assert_eq!(encoded.len(), crate::bip324::PACKET_EXPANSION + 1 + 8);
        let enc_len: [u8; crate::bip324::LENGTH_LEN] =
            encoded[..crate::bip324::LENGTH_LEN].try_into().unwrap();
        assert_eq!(resp_cipher.decrypt_length(&enc_len), 9);
        let mut decrypted = vec![0u8; 9];
        assert_eq!(
            resp_cipher.decrypt(&encoded[crate::bip324::LENGTH_LEN..], &[], &mut decrypted),
            Ok(crate::bip324::PacketKind::Genuine)
        );
        assert_eq!(decrypted[0], 18);
        assert_eq!(&decrypted[1..], &42u64.to_le_bytes());

        for i in 0u32..250 {
            if i % 5 == 0 {
                let mut decoy = [0u8; crate::bip324::PACKET_EXPANSION + 4];
                resp_cipher
                    .encrypt(
                        &i.to_le_bytes(),
                        &[],
                        crate::bip324::PacketKind::Decoy,
                        &mut decoy,
                    )
                    .unwrap();
                let mut slice = decoy.as_slice();
                assert_eq!(transport.feed(&mut slice), Ok(None));
                assert!(slice.is_empty());
            }
            let payload = i.to_le_bytes();
            let msg_type = if i % 2 == 0 {
                crate::protocol::PONG
            } else {
                crate::protocol::VERACK
            };
            let contents =
                super::encode_v2_contents(msg_type, &payload, super::V2PacketLimit::Standard);
            let mut pkt = vec![0u8; contents.len() + crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&contents, &[], crate::bip324::PacketKind::Genuine, &mut pkt)
                .unwrap();

            assert_eq!(transport.next_read_len(), crate::bip324::LENGTH_LEN);
            let mut len_slice = &pkt[..crate::bip324::LENGTH_LEN];
            assert_eq!(transport.feed(&mut len_slice), Ok(None));
            assert_eq!(
                transport.next_read_len(),
                contents.len() + super::V2_CIPHERTEXT_OVERHEAD
            );
            let mut body_slice = &pkt[crate::bip324::LENGTH_LEN..];
            let msg = transport.feed(&mut body_slice).unwrap().unwrap();
            assert!(body_slice.is_empty());
            assert_eq!(msg.msg_type(), msg_type);
            assert_eq!(msg.payload(), &payload);
            assert_eq!(msg.wire_length(), pkt.len());
        }
    }

    #[test]
    fn v2_handshake_handles_max_garbage_15_byte_prefix_and_version_decoys() {
        let network = crate::chainparams::Network::Regtest;
        let init_kp = test_key_pair(0x21, 0x22);
        let resp_kp = test_key_pair(0x23, 0x24);
        let (handshake, init_wire) = super::V2Handshake::start(network, init_kp, Vec::new());
        let init_pub: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN] = init_wire.try_into().unwrap();
        let resp_pub = resp_kp.pubkey();
        let mut resp_cipher =
            resp_kp.derive_cipher(&init_pub, network, crate::bip324::Role::Responder);

        let mut garbage = vec![0x5au8; super::GARBAGE_LEN_MAX];
        let term = *resp_cipher.send_garbage_terminator();
        garbage[100..116].copy_from_slice(&term);
        garbage[115] ^= 1;

        let mut wire = Vec::new();
        wire.extend_from_slice(&resp_pub);
        wire.extend_from_slice(&garbage);
        wire.extend_from_slice(&term);

        let mut first_decoy = [0u8; crate::bip324::PACKET_EXPANSION + 2];
        resp_cipher
            .encrypt(
                b"d1",
                &garbage,
                crate::bip324::PacketKind::Decoy,
                &mut first_decoy,
            )
            .unwrap();
        wire.extend_from_slice(&first_decoy);

        let mut second_decoy = [0u8; crate::bip324::PACKET_EXPANSION + 2];
        resp_cipher
            .encrypt(
                b"d2",
                &[],
                crate::bip324::PacketKind::Decoy,
                &mut second_decoy,
            )
            .unwrap();
        wire.extend_from_slice(&second_decoy);

        let mut version_pkt = [0u8; crate::bip324::PACKET_EXPANSION + 5];
        resp_cipher
            .encrypt(
                b"extv2",
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut version_pkt,
            )
            .unwrap();
        wire.extend_from_slice(&version_pkt);

        let app_contents =
            super::encode_v2_contents(crate::protocol::VERACK, &[], super::V2PacketLimit::Standard);
        let mut app_pkt = vec![0u8; app_contents.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &app_contents,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut app_pkt,
            )
            .unwrap();
        wire.extend_from_slice(&app_pkt);

        let mut state = handshake;
        let mut got_reply = false;
        let mut ready = None;
        for byte in &wire {
            let mut one = std::slice::from_ref(byte);
            match state.feed(&mut one).unwrap() {
                super::V2HandshakeStep::NeedMore(next) => state = next,
                super::V2HandshakeStep::KeyReceived(key) => {
                    let (_, next) = key.derive_reply();
                    assert!(!got_reply);
                    got_reply = true;
                    state = next;
                }
                super::V2HandshakeStep::Ready(transport) => {
                    assert!(got_reply);
                    ready = Some(transport);
                    break;
                }
            }
        }
        let mut ready = ready.unwrap();
        let consumed = wire.len() - app_pkt.len();
        ready.push_unread(&wire[consumed..]);
        let msg = ready.next_message().unwrap().unwrap();
        assert_eq!(msg.msg_type(), crate::protocol::VERACK);
        assert!(msg.payload().is_empty());
        assert_eq!(ready.next_message(), Ok(None));
    }

    #[test]
    fn v2_handshake_rejects_too_long_garbage_and_bad_aad() {
        let network = crate::chainparams::Network::Regtest;
        let init_kp = test_key_pair(0x31, 0x32);
        let resp_kp = test_key_pair(0x33, 0x34);
        let (handshake, init_wire) = super::V2Handshake::start(network, init_kp, Vec::new());
        let init_pub: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN] = init_wire.try_into().unwrap();
        let resp_pub = resp_kp.pubkey();
        let mut resp_cipher =
            resp_kp.derive_cipher(&init_pub, network, crate::bip324::Role::Responder);

        let mut cursor = resp_pub.as_slice();
        let super::V2HandshakeStep::KeyReceived(key) = handshake.feed(&mut cursor).unwrap() else {
            panic!("expected KeyReceived");
        };
        let (_, next) = key.derive_reply();
        let too_much_garbage = vec![0x99u8; super::GARBAGE_LEN_MAX + 1];
        let mut bad_wire = too_much_garbage;
        bad_wire.extend_from_slice(resp_cipher.send_garbage_terminator());
        let mut bad_cursor = bad_wire.as_slice();
        assert_eq!(
            next.feed(&mut bad_cursor).unwrap_err(),
            super::Error::MissingGarbageTerminator
        );

        let init_kp = test_key_pair(0x31, 0x32);
        let (handshake, _) = super::V2Handshake::start(network, init_kp, Vec::new());
        let mut cursor = resp_pub.as_slice();
        let super::V2HandshakeStep::KeyReceived(key) = handshake.feed(&mut cursor).unwrap() else {
            panic!("expected KeyReceived");
        };
        let (_, next) = key.derive_reply();
        let mut wrong_aad_wire = b"real-garbage".to_vec();
        wrong_aad_wire.extend_from_slice(resp_cipher.send_garbage_terminator());
        let mut bad_ver = [0u8; crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &[],
                b"other-garbage",
                crate::bip324::PacketKind::Genuine,
                &mut bad_ver,
            )
            .unwrap();
        wrong_aad_wire.extend_from_slice(&bad_ver);
        let mut cursor = wrong_aad_wire.as_slice();
        assert_eq!(
            next.feed(&mut cursor).unwrap_err(),
            super::Error::DecryptionFailed
        );
    }

    #[test]
    fn v2_packet_rejects_oversized_length_and_tampered_tag() {
        let (mut transport, mut resp_cipher) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);

        let mut max_contents = vec![0u8; super::V2_CONTENTS_LEN_MAX];
        max_contents[1..1 + crate::protocol::MESSAGE_TYPE_SIZE]
            .copy_from_slice(crate::protocol::VERSION.as_bytes());
        let mut max_pkt = vec![0u8; max_contents.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &max_contents,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut max_pkt,
            )
            .unwrap();
        let mut max_slice = max_pkt.as_slice();
        let max_msg = transport.feed(&mut max_slice).unwrap().unwrap();
        assert!(max_slice.is_empty());
        assert_eq!(max_msg.msg_type(), crate::protocol::VERSION);
        assert_eq!(max_msg.payload().len(), super::PAYLOAD_LENGTH_MAX as usize);
        assert_eq!(max_msg.wire_length(), super::WIRE_MESSAGE_LEN_MAX);

        let too_large = vec![0u8; super::V2_CONTENTS_LEN_MAX + 1];
        let mut pkt = vec![0u8; too_large.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &too_large,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut pkt,
            )
            .unwrap();
        let mut len_only = &pkt[..crate::bip324::LENGTH_LEN];
        assert_eq!(
            transport.feed(&mut len_only),
            Err(super::Error::PacketTooLarge {
                length: u32::try_from(super::V2_CONTENTS_LEN_MAX + 1).unwrap(),
                max: u32::try_from(super::V2_CONTENTS_LEN_MAX).unwrap(),
            })
        );

        let (mut transport, mut resp_cipher) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);
        let contents = super::encode_v2_contents(
            crate::protocol::PING,
            &1u64.to_le_bytes(),
            super::V2PacketLimit::Standard,
        );
        let mut pkt = vec![0u8; contents.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(&contents, &[], crate::bip324::PacketKind::Genuine, &mut pkt)
            .unwrap();
        let last = pkt.len() - 1;
        pkt[last] ^= 1;
        let mut slice = pkt.as_slice();
        assert_eq!(
            transport.feed(&mut slice),
            Err(super::Error::DecryptionFailed)
        );
        assert_eq!(transport.next_read_len(), crate::bip324::LENGTH_LEN);
    }

    #[test]
    fn should_reconnect_v1_requires_24_sent_bytes_and_zero_received() {
        let init_kp = test_key_pair(0x51, 0x52);
        let (handshake, _) =
            super::V2Handshake::start(crate::chainparams::Network::Regtest, init_kp, Vec::new());
        assert!(!handshake.should_reconnect_v1(0));
        assert!(!handshake.should_reconnect_v1(super::MESSAGE_HEADER_SIZE - 1));
        assert!(handshake.should_reconnect_v1(super::MESSAGE_HEADER_SIZE));
        assert!(handshake.should_reconnect_v1(64));

        let mut one_byte = &[0x42u8][..];
        let super::V2HandshakeStep::NeedMore(after_one) = handshake.feed(&mut one_byte).unwrap()
        else {
            panic!("expected NeedMore");
        };
        assert!(!after_one.should_reconnect_v1(64));

        let mut rest = &[0x42u8; 63][..];
        let super::V2HandshakeStep::KeyReceived(key) = after_one.feed(&mut rest).unwrap() else {
            panic!("expected KeyReceived");
        };
        let (_, next) = key.derive_reply();
        assert!(!next.should_reconnect_v1(64));
    }

    #[test]
    fn v2_push_unread_handles_empty_and_multiple_messages() {
        let (mut transport, mut resp_cipher) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);
        transport.push_unread(&[]);
        assert_eq!(transport.next_message(), Ok(None));

        let c1 = super::encode_v2_contents(
            crate::protocol::PING,
            &1u64.to_le_bytes(),
            super::V2PacketLimit::Standard,
        );
        let c2 = super::encode_v2_contents(
            crate::protocol::PONG,
            &2u64.to_le_bytes(),
            super::V2PacketLimit::Standard,
        );
        let mut p1 = vec![0u8; c1.len() + crate::bip324::PACKET_EXPANSION];
        let mut p2 = vec![0u8; c2.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(&c1, &[], crate::bip324::PacketKind::Genuine, &mut p1)
            .unwrap();
        resp_cipher
            .encrypt(&c2, &[], crate::bip324::PacketKind::Genuine, &mut p2)
            .unwrap();
        let mut combined = p1;
        combined.extend_from_slice(&p2);
        transport.push_unread(&combined);

        let m1 = transport.next_message().unwrap().unwrap();
        assert_eq!(m1.msg_type(), crate::protocol::PING);
        assert_eq!(m1.payload(), &1u64.to_le_bytes());
        let m2 = transport.next_message().unwrap().unwrap();
        assert_eq!(m2.msg_type(), crate::protocol::PONG);
        assert_eq!(m2.payload(), &2u64.to_le_bytes());
        assert_eq!(transport.next_message(), Ok(None));
    }

    #[test]
    fn v2_partial_reads_track_remaining_lengths_and_packet_boundaries() {
        let network = crate::chainparams::Network::Regtest;
        let init_kp = test_key_pair(0x61, 0x62);
        let resp_kp = test_key_pair(0x63, 0x64);
        let (handshake, init_wire) = super::V2Handshake::start(network, init_kp, b"g".to_vec());
        let init_pub: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN] = init_wire
            [..crate::bip324::ELLSWIFT_PUBKEY_LEN]
            .try_into()
            .unwrap();
        let resp_pub = resp_kp.pubkey();
        let mut resp_cipher =
            resp_kp.derive_cipher(&init_pub, network, crate::bip324::Role::Responder);

        let mut resp_wire = Vec::new();
        resp_wire.extend_from_slice(&resp_pub);
        resp_wire.extend_from_slice(b"rg");
        resp_wire.extend_from_slice(resp_cipher.send_garbage_terminator());
        let mut resp_ver = [0u8; crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &[],
                b"rg",
                crate::bip324::PacketKind::Genuine,
                &mut resp_ver,
            )
            .unwrap();
        resp_wire.extend_from_slice(&resp_ver);

        let mut head = &resp_wire[..10];
        let super::V2HandshakeStep::NeedMore(handshake) = handshake.feed(&mut head).unwrap() else {
            panic!("expected NeedMore");
        };
        assert!(head.is_empty());
        let mut tail = &resp_wire[10..];
        let super::V2HandshakeStep::KeyReceived(key) = handshake.feed(&mut tail).unwrap() else {
            panic!("expected KeyReceived");
        };
        let (_, next) = key.derive_reply();
        let super::V2HandshakeStep::Ready(transport) = next.feed(&mut tail).unwrap() else {
            panic!("expected Ready");
        };
        let mut transport = *transport;
        assert!(tail.is_empty());

        let c1 = super::encode_v2_contents(
            crate::protocol::PING,
            &11u64.to_le_bytes(),
            super::V2PacketLimit::Standard,
        );
        let c2 = super::encode_v2_contents(
            crate::protocol::PONG,
            &22u64.to_le_bytes(),
            super::V2PacketLimit::Standard,
        );
        let mut p1 = vec![0u8; c1.len() + crate::bip324::PACKET_EXPANSION];
        let mut p2 = vec![0u8; c2.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(&c1, &[], crate::bip324::PacketKind::Genuine, &mut p1)
            .unwrap();
        resp_cipher
            .encrypt(&c2, &[], crate::bip324::PacketKind::Genuine, &mut p2)
            .unwrap();
        let mut combined = p1.clone();
        combined.extend_from_slice(&p2);

        assert_eq!(transport.next_read_len(), 3);
        let mut one_len = &combined[..1];
        assert_eq!(transport.feed(&mut one_len), Ok(None));
        assert_eq!(transport.next_read_len(), 2);

        let mut rest_len_and_part_body = &combined[1..8];
        assert_eq!(transport.feed(&mut rest_len_and_part_body), Ok(None));
        assert!(rest_len_and_part_body.is_empty());
        let total_ct = c1.len() + super::V2_CIPHERTEXT_OVERHEAD;
        assert_eq!(transport.next_read_len(), total_ct - 5);

        let mut remainder = &combined[8..];
        let m1 = transport.feed(&mut remainder).unwrap().unwrap();
        assert_eq!(m1.msg_type(), crate::protocol::PING);
        assert_eq!(m1.payload(), &11u64.to_le_bytes());
        assert_eq!(remainder.len(), p2.len());
        let m2 = transport.feed(&mut remainder).unwrap().unwrap();
        assert_eq!(m2.msg_type(), crate::protocol::PONG);
        assert_eq!(m2.payload(), &22u64.to_le_bytes());
        assert!(remainder.is_empty());
    }

    #[test]
    fn wire_version_and_try_encode_separate_v1_and_v2_uproof_limits() {
        assert_eq!(
            super::WireVersion::V1.max_payload_len(crate::protocol::UPROOF),
            super::PAYLOAD_LENGTH_MAX as usize
        );
        assert_eq!(
            super::WireVersion::V1.max_payload_len(crate::protocol::BLOCK),
            super::PAYLOAD_LENGTH_MAX as usize
        );
        assert_eq!(
            super::WireVersion::V2.max_payload_len(crate::protocol::UPROOF),
            super::V2_UPROOF_PAYLOAD_LENGTH_MAX
        );
        assert_eq!(
            super::WireVersion::V2.max_payload_len(crate::protocol::BLOCK),
            super::PAYLOAD_LENGTH_MAX as usize
        );

        let exact_v1 = vec![0x55u8; super::PAYLOAD_LENGTH_MAX as usize];
        assert!(
            super::try_encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::UPROOF,
                &exact_v1
            )
            .is_some()
        );
        let over_v1 = vec![0x55u8; super::PAYLOAD_LENGTH_MAX as usize + 1];
        assert_eq!(
            super::try_encode(
                crate::chainparams::Network::Regtest,
                crate::protocol::UPROOF,
                &over_v1
            ),
            None
        );

        let init_kp = test_key_pair(0x61, 0x62);
        let resp_kp = test_key_pair(0x63, 0x64);
        let init_pub = init_kp.pubkey();
        let resp_pub = resp_kp.pubkey();
        let init_cipher = init_kp.derive_cipher(
            &resp_pub,
            crate::chainparams::Network::Regtest,
            crate::bip324::Role::Initiator,
        );
        let resp_cipher = resp_kp.derive_cipher(
            &init_pub,
            crate::chainparams::Network::Regtest,
            crate::bip324::Role::Responder,
        );

        let mut client = super::V2Transport::with_utreexo(init_cipher);
        let mut server = super::V2Transport::with_utreexo(resp_cipher);
        assert_eq!(
            server.max_payload_len(crate::protocol::UPROOF),
            super::V2_UPROOF_PAYLOAD_LENGTH_MAX
        );
        assert_eq!(
            server.max_payload_len(crate::protocol::BLOCK),
            super::PAYLOAD_LENGTH_MAX as usize
        );

        let block_978274_sized = vec![0xab_u8; 4_016_584];
        let packet = server
            .try_encode(crate::protocol::UPROOF, &block_978274_sized)
            .expect("v2 carries a 4,016,584-byte uproof");
        assert_eq!(
            packet.len(),
            crate::bip324::PACKET_EXPANSION + 1 + block_978274_sized.len()
        );
        let mut wire = packet.as_slice();
        let received = client.feed(&mut wire).unwrap().unwrap();
        assert!(wire.is_empty());
        assert_eq!(received.msg_type(), crate::protocol::UPROOF);
        assert_eq!(received.payload().len(), 4_016_584);
        assert_eq!(received.payload()[0], 0xab);
        assert_eq!(received.payload()[4_016_583], 0xab);

        assert_eq!(server.try_encode(crate::protocol::BLOCK, &over_v1), None);

        let standard_init = test_key_pair(0x61, 0x62).derive_cipher(
            &resp_pub,
            crate::chainparams::Network::Regtest,
            crate::bip324::Role::Initiator,
        );
        let mut standard_v2 = super::V2Transport::new(standard_init);
        assert_eq!(
            standard_v2.max_payload_len(crate::protocol::UPROOF),
            super::PAYLOAD_LENGTH_MAX as usize
        );
        assert!(
            standard_v2
                .try_encode(crate::protocol::UPROOF, &exact_v1)
                .is_some()
        );
        assert_eq!(
            standard_v2.try_encode(crate::protocol::UPROOF, &over_v1),
            None
        );
    }

    #[test]
    fn error_display_covers_v2_variants() {
        for err in [
            super::Error::MissingGarbageTerminator,
            super::Error::PacketTooLarge {
                length: 5_000_000,
                max: u32::try_from(super::V2_CONTENTS_LEN_MAX).unwrap(),
            },
            super::Error::TooManyDecoys,
            super::Error::DecryptionFailed,
            super::Error::MalformedV2Message,
        ] {
            assert!(!format!("{err}").is_empty());
        }
        let handshake_oversized = super::Error::PacketTooLarge {
            length: u32::try_from(super::V2_HANDSHAKE_CONTENTS_LEN_MAX + 1).unwrap(),
            max: u32::try_from(super::V2_HANDSHAKE_CONTENTS_LEN_MAX).unwrap(),
        };
        assert_eq!(
            handshake_oversized.to_string(),
            format!(
                "v2 packet contents of {} bytes is longer than {}",
                super::V2_HANDSHAKE_CONTENTS_LEN_MAX + 1,
                super::V2_HANDSHAKE_CONTENTS_LEN_MAX
            )
        );
    }

    fn enter_v2_version_recv(garbage: &[u8]) -> (super::V2Handshake, crate::bip324::Bip324Cipher) {
        let network = crate::chainparams::Network::Regtest;
        let init_kp = test_key_pair(0x61, 0x62);
        let resp_kp = test_key_pair(0x63, 0x64);
        let (handshake, init_wire) = super::V2Handshake::start(network, init_kp, Vec::new());
        let init_pub: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN] = init_wire.try_into().unwrap();
        let resp_pub = resp_kp.pubkey();
        let resp_cipher = resp_kp.derive_cipher(&init_pub, network, crate::bip324::Role::Responder);

        let mut cursor = resp_pub.as_slice();
        let super::V2HandshakeStep::KeyReceived(key) = handshake.feed(&mut cursor).unwrap() else {
            panic!("expected KeyReceived");
        };
        assert!(cursor.is_empty());
        let (_, next) = key.derive_reply();
        let mut prefix = garbage.to_vec();
        prefix.extend_from_slice(resp_cipher.send_garbage_terminator());
        let mut prefix_cursor = prefix.as_slice();
        let super::V2HandshakeStep::NeedMore(version_recv) = next.feed(&mut prefix_cursor).unwrap()
        else {
            panic!("expected NeedMore in Version state");
        };
        assert!(prefix_cursor.is_empty());
        (version_recv, resp_cipher)
    }

    #[test]
    fn v2_handshake_caps_decoy_count_and_bytes_and_packet_size() {
        let garbage = b"aad-check";
        let (mut at_count_cap, mut resp_cipher) = enter_v2_version_recv(garbage);
        for index in 0..super::V2_HANDSHAKE_DECOY_COUNT_MAX {
            let aad = if index == 0 { garbage.as_slice() } else { &[] };
            let mut decoy = [0u8; crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&[], aad, crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut slice = decoy.as_slice();
            let super::V2HandshakeStep::NeedMore(next) = at_count_cap.feed(&mut slice).unwrap()
            else {
                panic!("expected NeedMore at decoy {index}");
            };
            assert!(slice.is_empty());
            at_count_cap = next;
        }
        let mut version = [0u8; crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(&[], &[], crate::bip324::PacketKind::Genuine, &mut version)
            .unwrap();
        let mut slice = version.as_slice();
        assert!(matches!(
            at_count_cap.feed(&mut slice).unwrap(),
            super::V2HandshakeStep::Ready(_)
        ));

        let (mut over_count_cap, mut resp_cipher) = enter_v2_version_recv(garbage);
        for index in 0..super::V2_HANDSHAKE_DECOY_COUNT_MAX {
            let aad = if index == 0 { garbage.as_slice() } else { &[] };
            let mut decoy = [0u8; crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&[], aad, crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut slice = decoy.as_slice();
            let super::V2HandshakeStep::NeedMore(next) = over_count_cap.feed(&mut slice).unwrap()
            else {
                panic!("expected NeedMore before count cap");
            };
            over_count_cap = next;
        }
        let mut extra_decoy = [0u8; crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(&[], &[], crate::bip324::PacketKind::Decoy, &mut extra_decoy)
            .unwrap();
        let mut slice = extra_decoy.as_slice();
        assert_eq!(
            over_count_cap.feed(&mut slice).unwrap_err(),
            super::Error::TooManyDecoys
        );

        let chunk = vec![0xaa; super::V2_HANDSHAKE_CONTENTS_LEN_MAX];
        assert_eq!(super::V2_HANDSHAKE_DECOY_BYTES_MAX % chunk.len(), 0);
        let full_chunks = super::V2_HANDSHAKE_DECOY_BYTES_MAX / chunk.len();
        let (mut at_bytes_cap, mut resp_cipher) = enter_v2_version_recv(&[]);
        for _ in 0..full_chunks {
            let mut decoy = vec![0u8; chunk.len() + crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&chunk, &[], crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut slice = decoy.as_slice();
            let super::V2HandshakeStep::NeedMore(next) = at_bytes_cap.feed(&mut slice).unwrap()
            else {
                panic!("expected NeedMore at bytes cap");
            };
            at_bytes_cap = next;
        }
        let mut version = vec![0u8; chunk.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &chunk,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut version,
            )
            .unwrap();
        let mut slice = version.as_slice();
        assert!(matches!(
            at_bytes_cap.feed(&mut slice).unwrap(),
            super::V2HandshakeStep::Ready(_)
        ));

        let (mut over_bytes_cap, mut resp_cipher) = enter_v2_version_recv(&[]);
        for _ in 0..full_chunks {
            let mut decoy = vec![0u8; chunk.len() + crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&chunk, &[], crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut slice = decoy.as_slice();
            let super::V2HandshakeStep::NeedMore(next) = over_bytes_cap.feed(&mut slice).unwrap()
            else {
                panic!("expected NeedMore before bytes cap");
            };
            over_bytes_cap = next;
        }
        let mut one_byte_decoy = [0u8; crate::bip324::PACKET_EXPANSION + 1];
        resp_cipher
            .encrypt(
                &[0x01],
                &[],
                crate::bip324::PacketKind::Decoy,
                &mut one_byte_decoy,
            )
            .unwrap();
        let mut slice = one_byte_decoy.as_slice();
        assert_eq!(
            over_bytes_cap.feed(&mut slice).unwrap_err(),
            super::Error::TooManyDecoys
        );

        let (oversized_version, mut resp_cipher) = enter_v2_version_recv(&[]);
        let too_big = vec![0u8; super::V2_HANDSHAKE_CONTENTS_LEN_MAX + 1];
        let mut pkt = vec![0u8; too_big.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(&too_big, &[], crate::bip324::PacketKind::Genuine, &mut pkt)
            .unwrap();
        let mut len_only = &pkt[..crate::bip324::LENGTH_LEN];
        let oversized_err = oversized_version.feed(&mut len_only).unwrap_err();
        assert_eq!(
            oversized_err,
            super::Error::PacketTooLarge {
                length: u32::try_from(super::V2_HANDSHAKE_CONTENTS_LEN_MAX + 1).unwrap(),
                max: u32::try_from(super::V2_HANDSHAKE_CONTENTS_LEN_MAX).unwrap(),
            }
        );
        assert_eq!(
            oversized_err.to_string(),
            format!(
                "v2 packet contents of {} bytes is longer than {}",
                super::V2_HANDSHAKE_CONTENTS_LEN_MAX + 1,
                super::V2_HANDSHAKE_CONTENTS_LEN_MAX
            )
        );
    }

    #[test]
    fn v2_transport_caps_consecutive_decoys_and_resets_on_genuine_message() {
        let (mut transport, mut resp_cipher) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);
        for _ in 0..super::V2_CONSECUTIVE_DECOYS_MAX {
            let mut decoy = [0u8; crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&[], &[], crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut slice = decoy.as_slice();
            assert_eq!(transport.feed(&mut slice), Ok(None));
        }

        let verack_contents =
            super::encode_v2_contents(crate::protocol::VERACK, &[], super::V2PacketLimit::Standard);
        let mut verack_pkt = vec![0u8; verack_contents.len() + crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &verack_contents,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut verack_pkt,
            )
            .unwrap();
        let mut slice = verack_pkt.as_slice();
        let msg = transport.feed(&mut slice).unwrap().unwrap();
        assert_eq!(msg.msg_type(), crate::protocol::VERACK);

        for _ in 0..super::V2_CONSECUTIVE_DECOYS_MAX {
            let mut decoy = [0u8; crate::bip324::PACKET_EXPANSION];
            resp_cipher
                .encrypt(&[], &[], crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut slice = decoy.as_slice();
            assert_eq!(transport.feed(&mut slice), Ok(None));
        }

        let mut overflow_decoy = [0u8; crate::bip324::PACKET_EXPANSION];
        resp_cipher
            .encrypt(
                &[],
                &[],
                crate::bip324::PacketKind::Decoy,
                &mut overflow_decoy,
            )
            .unwrap();
        let mut slice = overflow_decoy.as_slice();
        assert_eq!(transport.feed(&mut slice), Err(super::Error::TooManyDecoys));
    }

    #[test]
    fn v2_next_read_buf_and_advance_partial_reads_and_packet_types() {
        let (mut transport, mut resp_cipher) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);

        let mut short_pkt = vec![0u8; 1 + 4 + crate::bip324::PACKET_EXPANSION];
        let short_contents = super::encode_v2_contents(
            crate::protocol::PING,
            b"1234",
            super::V2PacketLimit::Standard,
        );
        assert_eq!(
            resp_cipher.encrypt(
                &short_contents,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut short_pkt,
            ),
            Ok(())
        );

        let mut decoy_pkt = vec![0u8; crate::bip324::PACKET_EXPANSION];
        assert_eq!(
            resp_cipher.encrypt(&[], &[], crate::bip324::PacketKind::Decoy, &mut decoy_pkt),
            Ok(())
        );

        let long_contents = super::encode_v2_contents(
            crate::protocol::VERSION,
            b"ver-payload",
            super::V2PacketLimit::Standard,
        );
        let mut long_pkt = vec![0u8; long_contents.len() + crate::bip324::PACKET_EXPANSION];
        assert_eq!(
            resp_cipher.encrypt(
                &long_contents,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut long_pkt,
            ),
            Ok(())
        );

        let mut wire = Vec::new();
        wire.extend_from_slice(&short_pkt);
        wire.extend_from_slice(&decoy_pkt);
        wire.extend_from_slice(&long_pkt);

        let mut pos = 0;
        let mut messages = Vec::new();
        for step in [1usize, 2, 5, 7, 100, 1, 2, 3, 100, 2, 1, 10, 100] {
            if pos == wire.len() {
                break;
            }
            match transport.read_target() {
                super::ReadTarget::Prefix { buf, filled } => {
                    let take = buf.len().min(step).min(wire.len() - pos);
                    buf[..take].copy_from_slice(&wire[pos..pos + take]);
                    *filled += take;
                    pos += take;
                    transport.finish_length().unwrap();
                }
                super::ReadTarget::Payload { buf, remaining } => {
                    let take = remaining.min(step).min(wire.len() - pos);
                    buf.extend_from_slice(&wire[pos..pos + take]);
                    pos += take;
                    if let Some(job) = transport.take_ready_decrypt_job()
                        && let Some(msg) = transport.finish_decrypt(job.run()).unwrap()
                    {
                        messages.push(msg);
                    }
                }
            }
        }
        assert_eq!(pos, wire.len());
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].msg_type(), crate::protocol::PING);
        assert_eq!(messages[0].payload(), b"1234");
        assert_eq!(messages[0].wire_length(), short_pkt.len());
        assert_eq!(messages[1].msg_type(), crate::protocol::VERSION);
        assert_eq!(messages[1].payload(), b"ver-payload");
        assert_eq!(messages[1].wire_length(), long_pkt.len());

        let mut empty_genuine = vec![0u8; crate::bip324::PACKET_EXPANSION];
        assert_eq!(
            resp_cipher.encrypt(
                &[],
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut empty_genuine,
            ),
            Ok(())
        );
        let super::ReadTarget::Prefix {
            buf: len_buf,
            filled,
        } = transport.read_target()
        else {
            panic!("expected length target");
        };
        assert_eq!(len_buf.len(), crate::bip324::LENGTH_LEN);
        len_buf.copy_from_slice(&empty_genuine[..crate::bip324::LENGTH_LEN]);
        *filled += crate::bip324::LENGTH_LEN;
        assert_eq!(transport.finish_length(), Ok(()));
        let super::ReadTarget::Payload {
            buf: body_buf,
            remaining,
        } = transport.read_target()
        else {
            panic!("expected payload target");
        };
        assert_eq!(remaining, super::V2_CIPHERTEXT_OVERHEAD);
        body_buf.extend_from_slice(&empty_genuine[crate::bip324::LENGTH_LEN..]);
        let job = transport.take_ready_decrypt_job().unwrap();
        assert_eq!(
            transport.finish_decrypt(job.run()),
            Err(super::Error::MalformedV2Message)
        );
        assert!(transport.at_packet_boundary());

        let mut unread_pkt = vec![0u8; 1 + 2 + crate::bip324::PACKET_EXPANSION];
        let unread_contents =
            super::encode_v2_contents(crate::protocol::PONG, b"ok", super::V2PacketLimit::Standard);
        assert_eq!(
            resp_cipher.encrypt(
                &unread_contents,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut unread_pkt,
            ),
            Ok(())
        );
        transport.push_unread(&unread_pkt[..5]);
        assert_eq!(transport.next_message(), Ok(None));
        let super::ReadTarget::Payload {
            buf: rest_buf,
            remaining,
        } = transport.read_target()
        else {
            panic!("expected payload target");
        };
        assert_eq!(remaining, unread_pkt.len() - 5);
        rest_buf.extend_from_slice(&unread_pkt[5..]);
        let job = transport.take_ready_decrypt_job().unwrap();
        let pong = transport.finish_decrypt(job.run()).unwrap().unwrap();
        assert_eq!(pong.msg_type(), crate::protocol::PONG);
        assert_eq!(pong.payload(), b"ok");
    }

    #[test]
    fn message_equality_ignores_payload_offset() {
        let v1_msg = super::Message {
            msg_type: crate::protocol::PING,
            payload: b"nonce123".to_vec(),
            payload_offset: 0,
            wire_length: 29,
        };
        let v2_short = super::Message {
            msg_type: crate::protocol::PING,
            payload: b"\x00\x12nonce123".to_vec(),
            payload_offset: 2,
            wire_length: 29,
        };
        let v2_long = super::Message {
            msg_type: crate::protocol::PING,
            payload: b"\x00\x00ping\0\0\0\0\0\0\0\0nonce123".to_vec(),
            payload_offset: 14,
            wire_length: 29,
        };
        assert_eq!(v1_msg, v2_short);
        assert_eq!(v2_short, v2_long);
        assert_eq!(v1_msg.payload(), b"nonce123");
        assert_eq!(v2_short.payload(), b"nonce123");
        assert_eq!(v2_long.payload(), b"nonce123");

        let diff_type = super::Message {
            msg_type: crate::protocol::PONG,
            payload: b"nonce123".to_vec(),
            payload_offset: 0,
            wire_length: 29,
        };
        let diff_payload = super::Message {
            msg_type: crate::protocol::PING,
            payload: b"nonce999".to_vec(),
            payload_offset: 0,
            wire_length: 29,
        };
        let diff_wire_len = super::Message {
            msg_type: crate::protocol::PING,
            payload: b"nonce123".to_vec(),
            payload_offset: 0,
            wire_length: 30,
        };
        assert_ne!(v1_msg, diff_type);
        assert_ne!(v1_msg, diff_payload);
        assert_ne!(v1_msg, diff_wire_len);
    }

    #[test]
    fn v1_partial_payload_read_stops_before_the_next_frame() {
        let network = crate::chainparams::Network::Regtest;
        let mut wire = super::encode(network, crate::protocol::PING, &[7; 8]);
        wire.extend(super::encode(network, crate::protocol::VERACK, &[]));
        let (header, rest) = wire.split_at(super::MESSAGE_HEADER_SIZE);
        let (mut start, mut rest) = rest.split_at(3);

        let mut frame = super::PartialV1Frame::new();
        frame.read_target().fill(&mut &header[..]);
        assert_eq!(frame.cut(network), Ok(None));
        frame.read_target().fill(&mut start);
        assert!(start.is_empty());
        frame.read_target().fill(&mut rest);
        assert_eq!(rest.len(), super::MESSAGE_HEADER_SIZE);
        let message = frame.cut(network).unwrap().unwrap();
        assert_eq!(message.payload(), &[7; 8]);
        assert!(frame.at_boundary());
    }

    #[test]
    fn v2_payload_allocation_waits_for_read_and_survives_partial_progress() {
        let (mut receiver, sender) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);
        let wire = super::V2Transport::new(sender).encode(crate::protocol::BLOCK, &[42; 8192]);
        let (length, body) = wire.split_at(crate::bip324::LENGTH_LEN);
        let super::ReadTarget::Prefix { buf, filled } = receiver.read_target() else {
            panic!("expected length target");
        };
        buf.copy_from_slice(length);
        *filled += length.len();
        assert_eq!(receiver.finish_length(), Ok(()));
        assert!(matches!(
            receiver.packet,
            super::PartialV2Packet::PendingPayload { .. }
        ));
        assert_eq!(receiver.pending_wire_length(), Some(wire.len()));

        let super::ReadTarget::Payload { buf, remaining } = receiver.read_target() else {
            panic!("expected payload target");
        };
        assert_eq!(remaining, body.len());
        assert_eq!(buf.len(), 0);
        assert!(buf.capacity() >= body.len());
        let allocation = buf.as_ptr();
        buf.extend_from_slice(&body[..1]);
        assert!(receiver.take_ready_decrypt_job().is_none());
        assert_eq!(receiver.pending_wire_length(), Some(wire.len()));
        let super::ReadTarget::Payload { buf, remaining } = receiver.read_target() else {
            panic!("expected payload target");
        };
        assert_eq!(remaining, body.len() - 1);
        buf.extend_from_slice(&body[1..]);
        let job = receiver.take_ready_decrypt_job().unwrap();
        assert_eq!(job.contents_len(), 1 + 8192);
        let message = receiver.finish_decrypt(job.run()).unwrap().unwrap();
        assert_eq!(message.payload.as_ptr(), allocation);
        assert_eq!(message.payload(), &[42; 8192]);
        assert_eq!(message.wire_length(), wire.len());
        assert_eq!(receiver.pending_wire_length(), None);
        assert!(receiver.at_packet_boundary());
    }

    #[test]
    fn peer_framing_charges_large_direct_reads_to_the_poll_budget() {
        let (receiver, mut sender) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);
        let contents = vec![0; super::V2_READ_BUF_LEN * 2];
        let mut wire = vec![0; contents.len() + crate::bip324::PACKET_EXPANSION];
        sender
            .encrypt(&contents, &[], crate::bip324::PacketKind::Decoy, &mut wire)
            .unwrap();
        let next = super::V2Transport::new(sender).encode(crate::protocol::VERACK, &[]);
        wire.extend_from_slice(&next);

        let mut framing = super::PeerFraming::v2(Box::new(receiver));
        let mut stream = wire.as_slice();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            framing
                .poll_read_message(&mut stream, &mut cx, 4)
                .is_pending()
        );
        assert_eq!(stream, next);
        assert!(framing.at_boundary());
        let std::task::Poll::Ready(Ok(message)) =
            framing.poll_read_message(&mut stream, &mut cx, 2)
        else {
            panic!("expected the next packet after yielding");
        };
        assert_eq!(message.msg_type(), crate::protocol::VERACK);
        assert!(stream.is_empty());
    }

    #[test]
    fn peer_framing_charges_buffered_v2_decoys_to_the_poll_budget() {
        let (mut receiver, mut sender) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);
        let mut buffered = Vec::new();
        for _ in 0..super::READ_POLL_STEPS_MAX {
            let mut decoy = [0; crate::bip324::PACKET_EXPANSION];
            sender
                .encrypt(&[], &[], crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            buffered.extend_from_slice(&decoy);
        }
        let mut sender = super::V2Transport::new(sender);
        buffered.extend(sender.encode(crate::protocol::VERACK, &[]));
        assert!(buffered.len() <= super::V2_READ_BUF_LEN);
        receiver.push_unread(&buffered);

        let mut framing = super::PeerFraming::v2(Box::new(receiver));
        let mut stream: &[u8] = &[];
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for _ in 0..2 {
            assert!(
                framing
                    .poll_read_message(&mut stream, &mut cx, super::READ_POLL_STEPS_MAX)
                    .is_pending()
            );
            assert!(!framing.at_boundary());
        }
        assert!(
            framing
                .poll_read_message(&mut stream, &mut cx, 1)
                .is_pending()
        );
        let std::task::Poll::Ready(Ok(message)) =
            framing.poll_read_message(&mut stream, &mut cx, 1)
        else {
            panic!("expected buffered message after its length and payload steps");
        };
        assert_eq!(message.msg_type(), crate::protocol::VERACK);
        assert!(message.payload().is_empty());
        assert!(framing.at_boundary());
    }

    #[test]
    fn peer_framing_v1_and_v2_cover_boundary_eof_and_bounded_polling() {
        struct ByteByByte<'a> {
            bytes: &'a [u8],
            pos: usize,
        }

        impl tokio::io::AsyncRead for ByteByByte<'_> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.pos < self.bytes.len() && buf.remaining() > 0 {
                    buf.put_slice(&self.bytes[self.pos..self.pos + 1]);
                    self.pos += 1;
                }
                std::task::Poll::Ready(Ok(()))
            }
        }

        let network = crate::chainparams::Network::Regtest;
        let mut v1 = super::PeerFraming::v1(network);
        assert_eq!(v1.wire_version(), super::WireVersion::V1);
        assert_eq!(v1.session_id(), None);
        assert_eq!(
            v1.max_payload_len(crate::protocol::PING),
            super::PAYLOAD_LENGTH_MAX as usize
        );
        assert!(v1.at_boundary());

        let v1_wire = v1.encode(crate::protocol::PING, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            v1.try_encode(crate::protocol::PING, &[1, 2, 3, 4, 5, 6, 7, 8]),
            Some(v1_wire.clone())
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut empty: &[u8] = &[];
            assert!(matches!(
                v1.read_message(&mut empty).await,
                Err(super::ReadError::Closed)
            ));
            assert!(v1.at_boundary());

            let mut truncated_header = &v1_wire[..3];
            assert!(matches!(
                v1.read_message(&mut truncated_header).await,
                Err(super::ReadError::Truncated)
            ));
            assert!(!v1.at_boundary());

            let mut v1 = super::PeerFraming::v1(network);
            let mut truncated_payload = &v1_wire[..super::MESSAGE_HEADER_SIZE + 2];
            assert!(matches!(
                v1.read_message(&mut truncated_payload).await,
                Err(super::ReadError::Truncated)
            ));
            assert!(!v1.at_boundary());

            let mut v1 = super::PeerFraming::v1(network);
            let mut slow = ByteByByte {
                bytes: &v1_wire,
                pos: 0,
            };
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(v1.poll_read_message(&mut slow, &mut cx, 1).is_pending());
            assert_eq!(slow.pos, 1);
            assert!(!v1.at_boundary());
            let msg = std::future::poll_fn(|cx| v1.poll_read_message(&mut slow, cx, 1))
                .await
                .unwrap();
            assert_eq!(msg.msg_type(), crate::protocol::PING);
            assert_eq!(msg.payload(), &[1, 2, 3, 4, 5, 6, 7, 8]);
            assert!(v1.at_boundary());

            let init_kp = test_key_pair(0x71, 0x72);
            let resp_kp = test_key_pair(0x73, 0x74);
            let init_pub = init_kp.pubkey();
            let resp_pub = resp_kp.pubkey();
            let init_cipher =
                init_kp.derive_cipher(&resp_pub, network, crate::bip324::Role::Initiator);
            let expected_sid = *init_cipher.session_id();
            let resp_cipher =
                resp_kp.derive_cipher(&init_pub, network, crate::bip324::Role::Responder);

            let mut v2_client =
                super::PeerFraming::v2(Box::new(super::V2Transport::new(init_cipher)));
            let mut v2_server =
                super::PeerFraming::v2(Box::new(super::V2Transport::new(resp_cipher)));
            assert_eq!(v2_client.wire_version(), super::WireVersion::V2);
            assert_eq!(v2_client.session_id(), Some(expected_sid));
            assert_eq!(
                v2_client.max_payload_len(crate::protocol::PING),
                super::PAYLOAD_LENGTH_MAX as usize
            );
            assert!(v2_server.at_boundary());

            let mut empty: &[u8] = &[];
            assert!(matches!(
                v2_server.read_message(&mut empty).await,
                Err(super::ReadError::Closed)
            ));
            assert!(v2_server.at_boundary());

            let v2_wire = v2_client
                .try_encode(crate::protocol::PING, &[9, 8, 7, 6, 5, 4, 3, 2])
                .unwrap();
            let mut slow_v2 = ByteByByte {
                bytes: &v2_wire,
                pos: 0,
            };
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(
                v2_server
                    .poll_read_message(&mut slow_v2, &mut cx, 1)
                    .is_pending()
            );
            assert_eq!(slow_v2.pos, 1);
            assert!(!v2_server.at_boundary());
            let msg = std::future::poll_fn(|cx| v2_server.poll_read_message(&mut slow_v2, cx, 1))
                .await
                .unwrap();
            assert_eq!(msg.msg_type(), crate::protocol::PING);
            assert_eq!(msg.payload(), &[9, 8, 7, 6, 5, 4, 3, 2]);
            assert!(v2_server.at_boundary());

            let v2_wire_2 = v2_client.encode(crate::protocol::VERACK, &[]);
            let mut truncated_v2 = &v2_wire_2[..5];
            assert!(matches!(
                v2_server.read_message(&mut truncated_v2).await,
                Err(super::ReadError::Truncated)
            ));
            assert!(!v2_server.at_boundary());
        });
    }

    #[test]
    fn v2_frame_fuzz_handles_garbage_containing_terminator() {
        let init_seed = 0u8;
        let resp_seed = 0u8;
        let init_kp = {
            let mut sk_bytes = [init_seed; crate::bip324::KEY_LEN];
            sk_bytes[0] = (init_seed & 0x7f) | 1;
            let sk = secp256k1::SecretKey::from_secret_bytes(sk_bytes).unwrap();
            crate::bip324::KeyPair::new(sk, [init_seed.wrapping_add(17); crate::bip324::KEY_LEN])
        };
        let resp_kp = {
            let seed = resp_seed.wrapping_add(1);
            let mut sk_bytes = [seed; crate::bip324::KEY_LEN];
            sk_bytes[0] = (seed & 0x7f) | 1;
            let sk = secp256k1::SecretKey::from_secret_bytes(sk_bytes).unwrap();
            crate::bip324::KeyPair::new(sk, [seed.wrapping_add(17); crate::bip324::KEY_LEN])
        };
        let cipher = resp_kp.derive_cipher(
            &init_kp.pubkey(),
            crate::chainparams::Network::Regtest,
            crate::bip324::Role::Responder,
        );
        let mut input = vec![0x20, init_seed, resp_seed, 0];
        input.extend_from_slice(cipher.send_garbage_terminator());
        input.extend_from_slice(&[0xaa; 16]);
        super::fuzz::v2_frame(&input);
    }

    #[test]
    fn v2_frame_fuzz_seeds_hold_the_invariants() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/v2_frame");
        let mut seeds = 0;
        for entry in std::fs::read_dir(directory).unwrap() {
            super::fuzz::v2_frame(&std::fs::read(entry.unwrap().path()).unwrap());
            seeds += 1;
        }
        assert!(seeds >= 16, "{seeds}");
    }

    #[test]
    fn a_custom_signet_frames_with_the_magic_of_its_challenge() {
        let custom = crate::fixtures::mutinynet();
        let signet = crate::chainparams::Network::Signet;
        let mut framed = crate::fixtures::hex(crate::fixtures::VERACK_FRAME);
        framed[..4].copy_from_slice(&[0xa5, 0xdf, 0x2d, 0xcb]);
        let (header, _) = split(&framed);
        assert!(super::decode_header(custom, header).is_ok());
        assert_eq!(
            super::decode_header(signet, header),
            Err(super::Error::WrongMagic {
                expected: signet,
                found: [0xa5, 0xdf, 0x2d, 0xcb],
            })
        );
        framed[..4].copy_from_slice(&signet.magic());
        let (header, _) = split(&framed);
        let error = super::decode_header(custom, header).unwrap_err();
        assert_eq!(
            error.to_string(),
            "wrong network: peer sent signet, expected signet_a5df2dcb"
        );
    }

    #[test]
    fn bounded_reads_never_allocate_past_the_charged_chunk() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let chunk = super::PAYLOAD_ALLOC_CHUNK_BYTES;
            let mut payload = vec![0; chunk * 2];
            let mut input = &[1_u8; super::PAYLOAD_ALLOC_CHUNK_BYTES + 1][..];
            let target = super::ReadTarget::Payload {
                buf: &mut payload,
                remaining: chunk * 4,
            };
            assert_eq!(target.read_up_to(&mut input, chunk).await.unwrap(), chunk);
            assert_eq!(input.len(), 1);
            assert_eq!(payload.len(), chunk * 3);
            assert_eq!(payload.capacity(), payload.len());
            super::ReadTarget::Payload {
                buf: &mut payload,
                remaining: chunk * 3,
            }
            .fill(&mut input);
            assert!(input.is_empty());
            assert_eq!(payload.capacity(), chunk * 3 + 1);
        });
    }

    #[test]
    fn v1_begin_payload_allocates_incrementally_for_max_length_header() {
        let network = crate::chainparams::Network::Regtest;
        let max_len = super::PAYLOAD_LENGTH_MAX as usize;
        let mut header_bytes = [0u8; super::MESSAGE_HEADER_SIZE];
        header_bytes[..4].copy_from_slice(&network.magic());
        header_bytes[4..16].copy_from_slice(crate::protocol::VERSION.as_bytes());
        header_bytes[16..20].copy_from_slice(&super::PAYLOAD_LENGTH_MAX.to_le_bytes());

        let mut frame = super::PartialV1Frame::new();
        let mut input: &[u8] = &header_bytes;
        frame.read_target().fill(&mut input);
        assert!(input.is_empty());
        let header = frame.decoded_header(network).unwrap().unwrap();
        assert_eq!(header.payload_length(), max_len);
        frame.begin_payload(header);
        match &frame {
            super::PartialV1Frame::Payload { payload, .. } => {
                assert!(payload.is_empty());
                assert!(payload.capacity() <= super::PAYLOAD_ALLOC_CHUNK_BYTES);
            }
            super::PartialV1Frame::Header { .. } => unreachable!(),
        }

        let payload_len = super::PAYLOAD_ALLOC_CHUNK_BYTES * 3 + 17;
        let full_payload = vec![0x5a_u8; payload_len];
        let encoded = super::encode(network, crate::protocol::PING, &full_payload);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut cursor: &[u8] = &encoded;
            let mut framing = super::PeerFraming::v1(network);
            let msg = framing.read_message(&mut cursor).await.unwrap();
            assert_eq!(msg.msg_type(), crate::protocol::PING);
            assert_eq!(msg.payload(), full_payload.as_slice());
        });
    }

    #[test]
    fn v2_packet_allocates_incrementally_for_max_length_prefix() {
        let init_kp = {
            let mut sk_bytes = [1u8; crate::bip324::KEY_LEN];
            sk_bytes[0] = 1;
            let sk = secp256k1::SecretKey::from_secret_bytes(sk_bytes).unwrap();
            crate::bip324::KeyPair::new(sk, [2u8; crate::bip324::KEY_LEN])
        };
        let resp_kp = {
            let mut sk_bytes = [3u8; crate::bip324::KEY_LEN];
            sk_bytes[0] = 3;
            let sk = secp256k1::SecretKey::from_secret_bytes(sk_bytes).unwrap();
            crate::bip324::KeyPair::new(sk, [4u8; crate::bip324::KEY_LEN])
        };
        let init_pub = init_kp.pubkey();
        let resp_pub = resp_kp.pubkey();
        let mut init_cipher = init_kp.derive_cipher(
            &resp_pub,
            crate::chainparams::Network::Regtest,
            crate::bip324::Role::Initiator,
        );
        let resp_cipher = resp_kp.derive_cipher(
            &init_pub,
            crate::chainparams::Network::Regtest,
            crate::bip324::Role::Responder,
        );
        let (_resp_send, mut resp_recv) = resp_cipher.split();

        let big_contents = vec![0x11_u8; super::V2_CONTENTS_LEN_MAX];
        let mut encrypted = vec![0u8; big_contents.len() + crate::bip324::PACKET_EXPANSION];
        init_cipher
            .encrypt(
                &big_contents,
                &[],
                crate::bip324::PacketKind::Genuine,
                &mut encrypted,
            )
            .unwrap();

        let mut packet = super::PartialV2Packet::new();
        let mut prefix: &[u8] = &encrypted[..crate::bip324::LENGTH_LEN + 1];
        let result = packet
            .feed(
                &mut resp_recv,
                &[],
                super::V2ContentsLimit::App(super::V2PacketLimit::Standard),
                &mut prefix,
            )
            .unwrap();
        assert!(result.is_none());
        match &packet {
            super::PartialV2Packet::Payload {
                ciphertext,
                target_len,
            } => {
                assert_eq!(
                    *target_len,
                    super::V2_CONTENTS_LEN_MAX + super::V2_CIPHERTEXT_OVERHEAD
                );
                assert_eq!(ciphertext.len(), 1);
                assert!(ciphertext.capacity() <= super::PAYLOAD_ALLOC_CHUNK_BYTES);
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn v2_try_encode_and_encrypt_job_match_reference_across_boundaries() {
        let shared = [0x3cu8; crate::bip324::KEY_LEN];
        let network = crate::chainparams::Network::Regtest;
        let cipher = |role| crate::bip324::Bip324Cipher::from_shared_secret(&shared, network, role);
        let mut t_inline = super::V2Transport::with_utreexo(cipher(crate::bip324::Role::Initiator));
        let mut t_job = super::V2Transport::with_utreexo(cipher(crate::bip324::Role::Initiator));
        let (mut ref_send, _) = cipher(crate::bip324::Role::Initiator).split();
        let mut receiver = super::V2Transport::with_utreexo(cipher(crate::bip324::Role::Responder));

        let cases = [
            (crate::protocol::BLOCK, 0usize),
            (crate::protocol::BLOCK, 4095),
            (crate::protocol::BLOCK, 4096),
            (crate::protocol::BLOCK, super::PAYLOAD_LENGTH_MAX as usize),
            (crate::protocol::VERSION, 0),
            (crate::protocol::VERSION, 4095),
            (crate::protocol::VERSION, 4096),
            (crate::protocol::BSPENT, super::PAYLOAD_LENGTH_MAX as usize),
            (crate::protocol::UPROOF, 0),
            (crate::protocol::UPROOF, 4095),
            (crate::protocol::UPROOF, 4096),
            (crate::protocol::UPROOF, super::V2_UPROOF_PAYLOAD_LENGTH_MAX),
        ];

        for (msg_type, len) in cases {
            let payload: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(29) + 7) as u8).collect();
            let contents =
                super::encode_v2_contents(msg_type, &payload, super::V2PacketLimit::Utreexo);
            let mut ref_packet = vec![0u8; contents.len() + crate::bip324::PACKET_EXPANSION];
            assert_eq!(
                ref_send.encrypt(
                    &contents,
                    &[],
                    crate::bip324::PacketKind::Genuine,
                    &mut ref_packet,
                ),
                Ok(())
            );

            let inline_packet = t_inline.try_encode(msg_type, &payload).unwrap();
            assert_eq!(inline_packet, ref_packet);

            let job = t_job.take_encrypt_job(msg_type, payload.clone());
            let job_packet = t_job.finish_encrypt(job.run());
            assert_eq!(job_packet, ref_packet);
            assert_eq!(t_job.session_id(), t_inline.session_id());

            let mut cursor: &[u8] = &job_packet;
            let decoded = receiver.feed(&mut cursor).unwrap().unwrap();
            assert!(cursor.is_empty());
            assert_eq!(decoded.msg_type(), msg_type);
            assert_eq!(decoded.payload(), payload.as_slice());
        }
    }
}

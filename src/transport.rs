use crate::serialize::{Decode, Encode};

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

#[cfg(test)]
pub(crate) const V2_UPROOF_CONTENTS_LEN_MAX: usize = crate::bip324::PACKET_CONTENTS_MAX;

#[cfg(test)]
pub(crate) const V2_UPROOF_PAYLOAD_LENGTH_MAX: usize = V2_UPROOF_CONTENTS_LEN_MAX - 1;

pub(crate) const WIRE_MESSAGE_LEN_MAX: usize =
    crate::bip324::PACKET_EXPANSION + V2_CONTENTS_LEN_MAX;

pub(crate) const V2_HANDSHAKE_REPLY_LEN: usize =
    crate::bip324::GARBAGE_TERMINATOR_LEN + crate::bip324::PACKET_EXPANSION;

const V2_CIPHERTEXT_OVERHEAD: usize = crate::bip324::HEADER_LEN + crate::bip324::TAG_LEN;

pub(crate) const V2_READ_BUF_LEN: usize = 4096;

const READ_POLL_STEPS_MAX: usize = 64;

const V2_SHORT_IDS: [crate::protocol::MessageType; 30] = [
    crate::protocol::MessageType::from_name("addr"),
    crate::protocol::BLOCK,
    crate::protocol::MessageType::from_name("blocktxn"),
    crate::protocol::MessageType::from_name("cmpctblock"),
    crate::protocol::MessageType::from_name("feefilter"),
    crate::protocol::MessageType::from_name("filteradd"),
    crate::protocol::MessageType::from_name("filterclear"),
    crate::protocol::MessageType::from_name("filterload"),
    crate::protocol::MessageType::from_name("getblocks"),
    crate::protocol::MessageType::from_name("getblocktxn"),
    crate::protocol::GETDATA,
    crate::protocol::GETHEADERS,
    crate::protocol::HEADERS,
    crate::protocol::INV,
    crate::protocol::MessageType::from_name("mempool"),
    crate::protocol::MessageType::from_name("merkleblock"),
    crate::protocol::NOTFOUND,
    crate::protocol::PING,
    crate::protocol::PONG,
    crate::protocol::MessageType::from_name("sendcmpct"),
    crate::protocol::MessageType::from_name("tx"),
    crate::protocol::MessageType::from_name("getcfilters"),
    crate::protocol::MessageType::from_name("cfilter"),
    crate::protocol::MessageType::from_name("getcfheaders"),
    crate::protocol::MessageType::from_name("cfheaders"),
    crate::protocol::MessageType::from_name("getcfcheckpt"),
    crate::protocol::MessageType::from_name("cfcheckpt"),
    crate::protocol::MessageType::from_name("addrv2"),
    crate::protocol::UPROOF,
    crate::protocol::GETUPROOF,
];

const _: () = assert!((GARBAGE_LEN_MAX + 1).is_power_of_two());
const _: () = assert!(V2_GARBAGE_BUFFER_MAX == 4111);
const _: () = assert!(V2_CONTENTS_LEN_MAX == 4_000_013);
#[cfg(test)]
const _: () = assert!(V2_UPROOF_CONTENTS_LEN_MAX == (1 << 24) - 1);
#[cfg(test)]
const _: () = assert!(V2_UPROOF_PAYLOAD_LENGTH_MAX == (1 << 24) - 2);
#[cfg(test)]
const _: () = assert!(V2_UPROOF_PAYLOAD_LENGTH_MAX > PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(WIRE_MESSAGE_LEN_MAX == 4_000_033);
const _: () = assert!(V2_CONTENTS_LEN_MAX <= crate::bip324::PACKET_CONTENTS_MAX);
const _: () = assert!(MESSAGE_HEADER_SIZE + PAYLOAD_LENGTH_MAX as usize <= WIRE_MESSAGE_LEN_MAX);
const _: () = assert!(V2_HANDSHAKE_REPLY_LEN == 36);
const _: () = assert!(V2_CIPHERTEXT_OVERHEAD == 17);
const _: () = assert!(V2_SHORT_IDS.len() < u8::MAX as usize);
const _: () = assert!(V2_READ_BUF_LEN > 0);
const _: () = assert!(READ_POLL_STEPS_MAX > 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum V2PacketLimit {
    Standard,
    #[cfg(test)]
    Utreexo,
}

impl V2PacketLimit {
    const fn contents_len_max(self) -> usize {
        match self {
            V2PacketLimit::Standard => V2_CONTENTS_LEN_MAX,
            #[cfg(test)]
            V2PacketLimit::Utreexo => V2_UPROOF_CONTENTS_LEN_MAX,
        }
    }

    const fn payload_limit(self, msg_type: crate::protocol::MessageType) -> usize {
        let _ = msg_type;
        match self {
            V2PacketLimit::Standard => PAYLOAD_LENGTH_MAX as usize,
            #[cfg(test)]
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

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WireVersion {
    V1,
    V2,
}

#[cfg(test)]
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
    PacketTooLarge(u32),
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
            Error::PacketTooLarge(length) => {
                write!(
                    f,
                    "v2 packet contents of {length} bytes is longer than {V2_CONTENTS_LEN_MAX}"
                )
            }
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

fn encode_v2_contents(
    msg_type: crate::protocol::MessageType,
    payload: &[u8],
    limit: V2PacketLimit,
) -> Vec<u8> {
    assert!(payload.len() <= limit.payload_limit(msg_type));
    let contents = if let Some(id) = short_id(msg_type) {
        let mut contents = Vec::with_capacity(1 + payload.len());
        contents.push(id);
        contents.extend_from_slice(payload);
        contents
    } else {
        let mut contents =
            Vec::with_capacity(1 + crate::protocol::MESSAGE_TYPE_SIZE + payload.len());
        contents.push(0);
        contents.extend_from_slice(msg_type.as_bytes());
        contents.extend_from_slice(payload);
        contents
    };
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

pub(crate) enum V2ReadTarget<'a> {
    Length {
        buf: &'a mut [u8],
        filled: &'a mut usize,
    },
    Payload {
        buf: &'a mut Vec<u8>,
        remaining: usize,
    },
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

    fn read_target(&mut self, reusable_buf: &mut Vec<u8>) -> V2ReadTarget<'_> {
        if let Self::PendingPayload { ciphertext_len } = *self {
            assert!(ciphertext_len >= V2_CIPHERTEXT_OVERHEAD);
            let mut ciphertext = std::mem::take(reusable_buf);
            ciphertext.clear();
            ciphertext.reserve_exact(ciphertext_len);
            *self = Self::Payload {
                ciphertext,
                target_len: ciphertext_len,
            };
        }
        match self {
            Self::Length { bytes, filled } => {
                assert!(*filled < bytes.len());
                V2ReadTarget::Length {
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
                V2ReadTarget::Payload {
                    buf: ciphertext,
                    remaining,
                }
            }
        }
    }

    fn finish_length(
        &mut self,
        recv: &mut crate::bip324::Bip324RecvCipher,
        limit: V2PacketLimit,
    ) -> Result<(), Error> {
        let contents_len_max = limit.contents_len_max();
        if let Self::Length { bytes, filled } = self
            && *filled == crate::bip324::LENGTH_LEN
        {
            let contents_len = recv.decrypt_length(bytes);
            if contents_len > contents_len_max {
                return Err(Error::PacketTooLarge(
                    u32::try_from(contents_len).expect("v2 packet contents length fits in u32"),
                ));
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
        limit: V2PacketLimit,
        reusable_buf: &mut Vec<u8>,
        input: &mut &[u8],
    ) -> Result<Option<(crate::bip324::PacketKind, Vec<u8>)>, Error> {
        while !input.is_empty() {
            match self.read_target(reusable_buf) {
                V2ReadTarget::Length { buf, filled } => {
                    let take = buf.len().min(input.len());
                    let (head, tail) = input.split_at(take);
                    buf[..take].copy_from_slice(head);
                    *filled += take;
                    *input = tail;
                    self.finish_length(recv, limit)?;
                }
                V2ReadTarget::Payload { buf, remaining } => {
                    let take = remaining.min(input.len());
                    let (head, tail) = input.split_at(take);
                    buf.extend_from_slice(head);
                    *input = tail;
                    if let Some(mut buffer) = self.take_ready_ciphertext() {
                        let kind = recv
                            .decrypt_in_place(&mut buffer, aad)
                            .map_err(|_| Error::DecryptionFailed)?;
                        buffer.truncate(buffer.len() - crate::bip324::TAG_LEN);
                        return Ok(Some((kind, buffer)));
                    }
                }
            }
        }
        Ok(None)
    }
}

#[derive(Debug)]
pub(crate) struct V2KeyExchange {
    network: crate::chainparams::Network,
    key_pair: crate::bip324::KeyPair,
    our_garbage: Vec<u8>,
    their_key: [u8; crate::bip324::ELLSWIFT_PUBKEY_LEN],
    filled: usize,
}

impl V2KeyExchange {
    pub(crate) fn feed(&mut self, input: &mut &[u8]) -> bool {
        assert!(self.filled < crate::bip324::ELLSWIFT_PUBKEY_LEN);
        let need = crate::bip324::ELLSWIFT_PUBKEY_LEN - self.filled;
        let take = need.min(input.len());
        let (head, tail) = input.split_at(take);
        self.their_key[self.filled..self.filled + take].copy_from_slice(head);
        self.filled += take;
        *input = tail;
        self.filled == crate::bip324::ELLSWIFT_PUBKEY_LEN
    }

    pub(crate) fn derive_reply(self) -> ([u8; V2_HANDSHAKE_REPLY_LEN], V2Handshake) {
        assert_eq!(self.filled, crate::bip324::ELLSWIFT_PUBKEY_LEN);
        let mut cipher = self.key_pair.derive_cipher(
            &self.their_key,
            self.network,
            crate::bip324::Role::Initiator,
        );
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
            V2Handshake::Garbage(V2GarbageScan {
                cipher,
                buffer: Vec::new(),
            }),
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
}

#[derive(Debug)]
pub(crate) enum V2Handshake {
    Key(V2KeyExchange),
    Garbage(V2GarbageScan),
    Version(V2VersionRecv),
}

#[derive(Debug)]
pub(crate) enum V2HandshakeStep {
    NeedMore(V2Handshake),
    SendReply {
        reply: [u8; V2_HANDSHAKE_REPLY_LEN],
        next: V2Handshake,
    },
    Ready(Box<V2Transport>),
}

impl V2VersionRecv {
    fn feed(mut self, input: &mut &[u8]) -> Result<V2HandshakeStep, Error> {
        assert!(self.aad.len() <= GARBAGE_LEN_MAX);
        let mut scratch = Vec::new();
        while !input.is_empty() {
            if let Some((kind, _contents)) = self.packet.feed(
                &mut self.recv,
                &self.aad,
                V2PacketLimit::Standard,
                &mut scratch,
                input,
            )? {
                self.aad = Vec::new();
                if kind == crate::bip324::PacketKind::Genuine {
                    return Ok(V2HandshakeStep::Ready(Box::new(V2Transport::from_halves(
                        self.send, self.recv,
                    ))));
                }
            }
        }
        Ok(V2HandshakeStep::NeedMore(V2Handshake::Version(self)))
    }
}

impl V2Handshake {
    pub(crate) fn start(
        network: crate::chainparams::Network,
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
            Self::Key(V2KeyExchange {
                network,
                key_pair,
                our_garbage: garbage,
                their_key: [0; crate::bip324::ELLSWIFT_PUBKEY_LEN],
                filled: 0,
            }),
            initial,
        )
    }

    pub(crate) fn should_reconnect_v1(&self, sent_bytes: usize) -> bool {
        sent_bytes >= MESSAGE_HEADER_SIZE && matches!(self, Self::Key(key) if key.filled == 0)
    }

    pub(crate) fn feed(self, input: &mut &[u8]) -> Result<V2HandshakeStep, Error> {
        match self {
            Self::Key(mut key) => {
                if key.feed(input) {
                    let (reply, next) = key.derive_reply();
                    Ok(V2HandshakeStep::SendReply { reply, next })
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
                    let (send, recv) = scan.cipher.split();
                    V2VersionRecv {
                        send,
                        recv,
                        aad: scan.buffer,
                        packet: PartialV2Packet::new(),
                    }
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

pub(crate) struct V2DecryptJob {
    recv: crate::bip324::Bip324RecvCipher,
    ciphertext: Vec<u8>,
    aad: Vec<u8>,
    limit: V2PacketLimit,
}

pub(crate) enum V2Decrypted {
    Message(Message),
    Decoy(Vec<u8>),
}

impl V2DecryptJob {
    pub(crate) fn contents_len(&self) -> usize {
        self.ciphertext.len() - V2_CIPHERTEXT_OVERHEAD
    }

    pub(crate) fn run(mut self) -> (crate::bip324::Bip324RecvCipher, Result<V2Decrypted, Error>) {
        let result = match self.recv.decrypt_in_place(&mut self.ciphertext, &self.aad) {
            Ok(crate::bip324::PacketKind::Genuine) => {
                self.ciphertext
                    .truncate(self.ciphertext.len() - crate::bip324::TAG_LEN);
                decode_v2_contents(self.ciphertext, self.limit).map(V2Decrypted::Message)
            }
            Ok(crate::bip324::PacketKind::Decoy) => {
                self.ciphertext.clear();
                Ok(V2Decrypted::Decoy(self.ciphertext))
            }
            Err(_) => Err(Error::DecryptionFailed),
        };
        (self.recv, result)
    }
}

#[derive(Debug)]
pub(crate) struct V2Transport {
    send: crate::bip324::Bip324SendCipher,
    recv: Option<crate::bip324::Bip324RecvCipher>,
    packet: PartialV2Packet,
    unread: Unread,
    limit: V2PacketLimit,
    reusable_buf: Vec<u8>,
}

impl V2Transport {
    fn from_halves(
        send: crate::bip324::Bip324SendCipher,
        recv: crate::bip324::Bip324RecvCipher,
    ) -> Self {
        Self {
            send,
            recv: Some(recv),
            packet: PartialV2Packet::new(),
            unread: Unread::Empty,
            limit: V2PacketLimit::Standard,
            reusable_buf: Vec::new(),
        }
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
            send,
            recv: Some(recv),
            packet: PartialV2Packet::new(),
            unread: Unread::Empty,
            limit: V2PacketLimit::Utreexo,
            reusable_buf: Vec::new(),
        }
    }

    pub(crate) fn max_payload_len(&self, msg_type: crate::protocol::MessageType) -> usize {
        self.limit.payload_limit(msg_type)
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
        self.send.session_id()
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
        let contents = encode_v2_contents(msg_type, payload, self.limit);
        let mut packet = vec![0; contents.len() + crate::bip324::PACKET_EXPANSION];
        let encrypted = self.send.encrypt(
            &contents,
            &[],
            crate::bip324::PacketKind::Genuine,
            &mut packet,
        );
        assert_eq!(encrypted, Ok(()));
        Some(packet)
    }

    #[cfg(test)]
    pub(crate) fn next_read_len(&self) -> usize {
        assert!(matches!(self.unread, Unread::Empty));
        self.packet.next_read_len()
    }

    pub(crate) fn read_target(&mut self) -> V2ReadTarget<'_> {
        assert!(matches!(self.unread, Unread::Empty));
        self.packet.read_target(&mut self.reusable_buf)
    }

    pub(crate) fn finish_length(&mut self) -> Result<(), Error> {
        assert!(matches!(self.unread, Unread::Empty));
        let Some(recv) = self.recv.as_mut() else {
            unreachable!("v2 receive cipher must be present when reading length");
        };
        self.packet.finish_length(recv, self.limit)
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
            aad: Vec::new(),
            limit: self.limit,
        })
    }

    pub(crate) fn finish_decrypt(
        &mut self,
        recv: crate::bip324::Bip324RecvCipher,
        result: Result<V2Decrypted, Error>,
    ) -> Result<Option<Message>, Error> {
        assert!(self.recv.is_none());
        self.recv = Some(recv);
        match result? {
            V2Decrypted::Message(message) => Ok(Some(message)),
            V2Decrypted::Decoy(buffer) => {
                self.reusable_buf = buffer;
                Ok(None)
            }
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
        let Unread::Buffered { bytes, pos } = &mut self.unread else {
            unreachable!("buffered step requires unread data");
        };
        assert!(*pos < bytes.len());
        let Some(recv) = self.recv.as_mut() else {
            unreachable!("v2 receive cipher must be present when feeding unread data");
        };
        let remaining = &bytes[*pos..];
        let mut slice = &remaining[..self.packet.next_read_len().min(remaining.len())];
        let start_len = slice.len();
        let result = feed_app(
            recv,
            &mut self.packet,
            self.limit,
            &mut self.reusable_buf,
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
            self.limit,
            &mut self.reusable_buf,
            input,
        )
    }
}

fn feed_app(
    recv: &mut crate::bip324::Bip324RecvCipher,
    packet: &mut PartialV2Packet,
    limit: V2PacketLimit,
    reusable_buf: &mut Vec<u8>,
    input: &mut &[u8],
) -> Result<Option<Message>, Error> {
    while !input.is_empty() {
        if let Some((kind, mut buffer)) = packet.feed(recv, &[], limit, reusable_buf, input)? {
            if kind == crate::bip324::PacketKind::Genuine {
                return decode_v2_contents(buffer, limit).map(Some);
            }
            buffer.clear();
            *reusable_buf = buffer;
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

pub(crate) enum V1ReadTarget<'a> {
    Header {
        buf: &'a mut [u8],
        filled: &'a mut usize,
    },
    Payload {
        buf: &'a mut Vec<u8>,
        remaining: usize,
    },
}

impl PartialV1Frame {
    pub(crate) fn new() -> Self {
        Self::Header {
            bytes: [0; MESSAGE_HEADER_SIZE],
            filled: 0,
        }
    }

    pub(crate) fn at_boundary(&self) -> bool {
        matches!(self, Self::Header { filled: 0, .. })
    }

    pub(crate) fn read_target(&mut self) -> V1ReadTarget<'_> {
        match self {
            Self::Header { bytes, filled } => {
                assert!(*filled < bytes.len());
                V1ReadTarget::Header {
                    buf: &mut bytes[*filled..],
                    filled,
                }
            }
            Self::Payload { header, payload } => {
                let target_len = header.payload_length();
                assert!(payload.len() < target_len);
                V1ReadTarget::Payload {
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
        let payload = Vec::with_capacity(header.payload_length());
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

    pub(crate) fn v2(transport: Box<V2Transport>) -> Self {
        Self::V2(transport)
    }

    #[cfg(test)]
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
                    let count = match frame.read_target() {
                        V1ReadTarget::Header { buf, filled } => {
                            assert!(!buf.is_empty());
                            let mut read_buf = tokio::io::ReadBuf::new(buf);
                            match tokio::io::AsyncRead::poll_read(
                                std::pin::Pin::new(&mut *stream),
                                cx,
                                &mut read_buf,
                            ) {
                                std::task::Poll::Pending => return std::task::Poll::Pending,
                                std::task::Poll::Ready(Err(error)) => {
                                    return std::task::Poll::Ready(Err(ReadError::Io(error)));
                                }
                                std::task::Poll::Ready(Ok(())) => {
                                    let count = read_buf.filled().len();
                                    *filled += count;
                                    count
                                }
                            }
                        }
                        V1ReadTarget::Payload { buf, remaining } => {
                            assert!(remaining > 0);
                            let mut chunk = [0u8; V2_READ_BUF_LEN];
                            let limit = remaining.min(chunk.len());
                            let mut read_buf = tokio::io::ReadBuf::new(&mut chunk[..limit]);
                            match tokio::io::AsyncRead::poll_read(
                                std::pin::Pin::new(&mut *stream),
                                cx,
                                &mut read_buf,
                            ) {
                                std::task::Poll::Pending => return std::task::Poll::Pending,
                                std::task::Poll::Ready(Err(error)) => {
                                    return std::task::Poll::Ready(Err(ReadError::Io(error)));
                                }
                                std::task::Poll::Ready(Ok(())) => {
                                    let filled = read_buf.filled();
                                    buf.extend_from_slice(filled);
                                    filled.len()
                                }
                            }
                        }
                    };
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
                    let count = match transport.read_target() {
                        V2ReadTarget::Length { buf, filled } => {
                            assert!(!buf.is_empty());
                            let mut read_buf = tokio::io::ReadBuf::new(buf);
                            match tokio::io::AsyncRead::poll_read(
                                std::pin::Pin::new(&mut *stream),
                                cx,
                                &mut read_buf,
                            ) {
                                std::task::Poll::Pending => return std::task::Poll::Pending,
                                std::task::Poll::Ready(Err(error)) => {
                                    return std::task::Poll::Ready(Err(ReadError::Io(error)));
                                }
                                std::task::Poll::Ready(Ok(())) => {
                                    let count = read_buf.filled().len();
                                    *filled += count;
                                    count
                                }
                            }
                        }
                        V2ReadTarget::Payload { buf, remaining } => {
                            assert!(remaining > 0);
                            let mut chunk = [0u8; V2_READ_BUF_LEN];
                            let limit = remaining.min(chunk.len());
                            let mut read_buf = tokio::io::ReadBuf::new(&mut chunk[..limit]);
                            match tokio::io::AsyncRead::poll_read(
                                std::pin::Pin::new(&mut *stream),
                                cx,
                                &mut read_buf,
                            ) {
                                std::task::Poll::Pending => return std::task::Poll::Pending,
                                std::task::Poll::Ready(Err(error)) => {
                                    return std::task::Poll::Ready(Err(ReadError::Io(error)));
                                }
                                std::task::Poll::Ready(Ok(())) => {
                                    let filled = read_buf.filled();
                                    buf.extend_from_slice(filled);
                                    filled.len()
                                }
                            }
                        }
                    };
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
                    if let Some(job) = transport.take_ready_decrypt_job() {
                        let (recv, decrypted) = job.run();
                        if let Some(message) = transport
                            .finish_decrypt(recv, decrypted)
                            .map_err(ReadError::Transport)?
                        {
                            return std::task::Poll::Ready(Ok(message));
                        }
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

#[cfg(fuzzing)]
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

    fn make_key_pair(seed: u8) -> crate::bip324::KeyPair {
        let mut sk_bytes = [seed; crate::bip324::KEY_LEN];
        sk_bytes[0] = (seed & 0x7f) | 1;
        let sk = secp256k1::SecretKey::from_secret_bytes(sk_bytes).expect("valid scalar");
        crate::bip324::KeyPair::new(sk, [seed.wrapping_add(17); crate::bip324::KEY_LEN])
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
                    super::V2HandshakeStep::SendReply { reply: out, next } => {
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

        let init_kp = make_key_pair(init_seed);
        let whole_raw = read_session(
            NETWORK,
            make_key_pair(init_seed),
            vec![0xaa; 5],
            rest,
            std::iter::empty(),
        );
        assert_eq!(
            read_session(
                NETWORK,
                make_key_pair(init_seed),
                vec![0xaa; 5],
                rest,
                std::iter::repeat(std::num::NonZeroUsize::MIN),
            ),
            whole_raw
        );
        assert_eq!(
            read_session(
                NETWORK,
                make_key_pair(init_seed),
                vec![0xaa; 5],
                rest,
                read_sizes.clone(),
            ),
            whole_raw
        );

        let resp_kp = make_key_pair(resp_seed.wrapping_add(1));
        let init_pub = init_kp.pubkey();
        let resp_pub = resp_kp.pubkey();
        let mut resp_cipher =
            resp_kp.derive_cipher(&init_pub, NETWORK, crate::bip324::Role::Responder);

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
        wire.extend_from_slice(&resp_pub);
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
            make_key_pair(init_seed),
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
                make_key_pair(init_seed),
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
        let super::V2HandshakeStep::SendReply { reply, next } =
            handshake.feed(&mut cursor).unwrap()
        else {
            panic!("expected SendReply");
        };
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
                super::V2HandshakeStep::SendReply { next, .. } => {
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
        let super::V2HandshakeStep::SendReply { next, .. } = handshake.feed(&mut cursor).unwrap()
        else {
            panic!("expected SendReply");
        };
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
        let super::V2HandshakeStep::SendReply { next, .. } = handshake.feed(&mut cursor).unwrap()
        else {
            panic!("expected SendReply");
        };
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
            Err(super::Error::PacketTooLarge(
                u32::try_from(super::V2_CONTENTS_LEN_MAX + 1).unwrap()
            ))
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
        let super::V2HandshakeStep::SendReply { next, .. } = after_one.feed(&mut rest).unwrap()
        else {
            panic!("expected SendReply");
        };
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
        let super::V2HandshakeStep::SendReply { next, .. } = handshake.feed(&mut tail).unwrap()
        else {
            panic!("expected SendReply");
        };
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
            super::Error::PacketTooLarge(5_000_000),
            super::Error::DecryptionFailed,
            super::Error::MalformedV2Message,
        ] {
            assert!(!format!("{err}").is_empty());
        }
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
                super::V2ReadTarget::Length { buf, filled } => {
                    let take = buf.len().min(step).min(wire.len() - pos);
                    buf[..take].copy_from_slice(&wire[pos..pos + take]);
                    *filled += take;
                    pos += take;
                    transport.finish_length().unwrap();
                }
                super::V2ReadTarget::Payload { buf, remaining } => {
                    let take = remaining.min(step).min(wire.len() - pos);
                    buf.extend_from_slice(&wire[pos..pos + take]);
                    pos += take;
                    if let Some(job) = transport.take_ready_decrypt_job() {
                        let (recv, decrypted) = job.run();
                        if let Some(msg) = transport.finish_decrypt(recv, decrypted).unwrap() {
                            messages.push(msg);
                        }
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
        let super::V2ReadTarget::Length {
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
        let super::V2ReadTarget::Payload {
            buf: body_buf,
            remaining,
        } = transport.read_target()
        else {
            panic!("expected payload target");
        };
        assert_eq!(remaining, super::V2_CIPHERTEXT_OVERHEAD);
        body_buf.extend_from_slice(&empty_genuine[crate::bip324::LENGTH_LEN..]);
        let job = transport.take_ready_decrypt_job().unwrap();
        let (recv, decrypted) = job.run();
        assert_eq!(
            transport.finish_decrypt(recv, decrypted),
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
        let super::V2ReadTarget::Payload {
            buf: rest_buf,
            remaining,
        } = transport.read_target()
        else {
            panic!("expected payload target");
        };
        assert_eq!(remaining, unread_pkt.len() - 5);
        rest_buf.extend_from_slice(&unread_pkt[5..]);
        let job = transport.take_ready_decrypt_job().unwrap();
        let (recv, decrypted) = job.run();
        let pong = transport.finish_decrypt(recv, decrypted).unwrap().unwrap();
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
    fn v2_payload_allocation_waits_for_read_and_survives_partial_progress() {
        let (mut receiver, sender) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);
        let wire = super::V2Transport::new(sender).encode(crate::protocol::BLOCK, &[42; 8192]);
        let (length, body) = wire.split_at(crate::bip324::LENGTH_LEN);
        let super::V2ReadTarget::Length { buf, filled } = receiver.read_target() else {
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

        let super::V2ReadTarget::Payload { buf, remaining } = receiver.read_target() else {
            panic!("expected payload target");
        };
        assert_eq!(remaining, body.len());
        assert_eq!(buf.len(), 0);
        assert!(buf.capacity() >= body.len());
        let allocation = buf.as_ptr();
        buf.extend_from_slice(&body[..1]);
        assert!(receiver.take_ready_decrypt_job().is_none());
        assert_eq!(receiver.pending_wire_length(), Some(wire.len()));
        let super::V2ReadTarget::Payload { buf, remaining } = receiver.read_target() else {
            panic!("expected payload target");
        };
        assert_eq!(remaining, body.len() - 1);
        buf.extend_from_slice(&body[1..]);
        let job = receiver.take_ready_decrypt_job().unwrap();
        let (recv, decrypted) = job.run();
        let message = receiver.finish_decrypt(recv, decrypted).unwrap().unwrap();
        assert_eq!(message.payload.as_ptr(), allocation);
        assert_eq!(message.payload(), &[42; 8192]);
        assert_eq!(message.wire_length(), wire.len());
        assert_eq!(receiver.pending_wire_length(), None);
        assert!(receiver.at_packet_boundary());
    }

    #[test]
    fn v2_decoy_packet_retains_buffer_for_reuse() {
        let (mut receiver, mut sender) =
            establish_v2_pair(crate::chainparams::Network::Regtest, Vec::new(), &[]);
        let decoy_contents = vec![0xaa; 4096];
        let mut decoy_wire = vec![0u8; decoy_contents.len() + crate::bip324::PACKET_EXPANSION];
        sender
            .encrypt(
                &decoy_contents,
                &[],
                crate::bip324::PacketKind::Decoy,
                &mut decoy_wire,
            )
            .unwrap();
        let genuine_wire =
            super::V2Transport::new(sender).encode(crate::protocol::BLOCK, &[0xbb; 2048]);

        let (decoy_len, decoy_body) = decoy_wire.split_at(crate::bip324::LENGTH_LEN);
        let super::V2ReadTarget::Length { buf, filled } = receiver.read_target() else {
            panic!("expected length target");
        };
        buf.copy_from_slice(decoy_len);
        *filled += decoy_len.len();
        receiver.finish_length().unwrap();
        let super::V2ReadTarget::Payload { buf, .. } = receiver.read_target() else {
            panic!("expected payload target");
        };
        let decoy_ptr = buf.as_ptr();
        buf.extend_from_slice(decoy_body);
        let job = receiver.take_ready_decrypt_job().unwrap();
        let (recv, decrypted) = job.run();
        assert_eq!(receiver.finish_decrypt(recv, decrypted), Ok(None));

        let (gen_len, gen_body) = genuine_wire.split_at(crate::bip324::LENGTH_LEN);
        let super::V2ReadTarget::Length { buf, filled } = receiver.read_target() else {
            panic!("expected length target");
        };
        buf.copy_from_slice(gen_len);
        *filled += gen_len.len();
        receiver.finish_length().unwrap();
        let super::V2ReadTarget::Payload { buf, .. } = receiver.read_target() else {
            panic!("expected payload target");
        };
        assert_eq!(buf.as_ptr(), decoy_ptr);
        assert_eq!(buf.len(), 0);
        buf.extend_from_slice(gen_body);
        let job = receiver.take_ready_decrypt_job().unwrap();
        let (recv, decrypted) = job.run();
        let message = receiver.finish_decrypt(recv, decrypted).unwrap().unwrap();
        assert_eq!(message.payload.as_ptr(), decoy_ptr);
        assert_eq!(message.payload(), &[0xbb; 2048]);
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

    #[cfg(fuzzing)]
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
}

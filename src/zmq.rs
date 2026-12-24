pub const SUBSCRIBER_QUEUE_CAPACITY: usize = 1_000;

pub const BLOCK_EVENT_CHANNEL_CAPACITY: usize = 1_024;

const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const GREETING_LEN: usize = 64;

const MECHANISM_OFFSET: usize = 12;

const MECHANISM_LEN: usize = 20;

const AS_SERVER_OFFSET: usize = 32;

const NULL_MECHANISM: [u8; MECHANISM_LEN] = *b"NULL\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

const FLAG_MORE: u8 = 0x01;

const FLAG_LONG: u8 = 0x02;

const FLAG_COMMAND: u8 = 0x04;

const FLAGS_RESERVED_MASK: u8 = 0xF8;

const SHORT_FRAME_LEN_MAX: usize = 255;

const COMMAND_FRAME_MAX: usize = 4_096;

const READ_BUF_MAX: usize = COMMAND_FRAME_MAX + 16;

const SUBSCRIPTIONS_MAX: usize = 64;

const SUBSCRIPTION_PREFIX_MAX: usize = 256;

const SUBSCRIBERS_MAX: usize = 64;

const PING_CONTEXT_MAX: usize = 16;

const _: () = assert!(SUBSCRIBER_QUEUE_CAPACITY == 1_000);
const _: () = assert!(BLOCK_EVENT_CHANNEL_CAPACITY >= 1);
const _: () = assert!(GREETING_LEN == 64);
const _: () = assert!(MECHANISM_OFFSET + MECHANISM_LEN == AS_SERVER_OFFSET);
const _: () = assert!(SUBSCRIPTION_PREFIX_MAX <= COMMAND_FRAME_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    RawBlock,
    HashBlock,
}

impl Topic {
    pub const ALL: [Topic; 2] = [Topic::RawBlock, Topic::HashBlock];

    pub const fn name(self) -> &'static str {
        match self {
            Topic::RawBlock => "rawblock",
            Topic::HashBlock => "hashblock",
        }
    }

    pub const fn bytes(self) -> &'static [u8] {
        self.name().as_bytes()
    }

    pub const fn index(self) -> usize {
        match self {
            Topic::RawBlock => 0,
            Topic::HashBlock => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopicSet {
    rawblock: bool,
    hashblock: bool,
}

impl TopicSet {
    pub const fn new(rawblock: bool, hashblock: bool) -> Self {
        assert!(rawblock || hashblock);
        Self {
            rawblock,
            hashblock,
        }
    }

    pub const fn contains(self, topic: Topic) -> bool {
        match topic {
            Topic::RawBlock => self.rawblock,
            Topic::HashBlock => self.hashblock,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEvent {
    pub hash: bitcoin_hashes::sha256d::Hash,
    pub raw: std::sync::Arc<[u8]>,
}

pub fn block_event_channel() -> (
    tokio::sync::mpsc::Sender<BlockEvent>,
    tokio::sync::mpsc::Receiver<BlockEvent>,
) {
    tokio::sync::mpsc::channel(BLOCK_EVENT_CHANNEL_CAPACITY)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointConfig {
    pub address: std::net::SocketAddr,
    pub topics: TopicSet,
}

pub fn plan_endpoints(
    rawblock: Option<std::net::SocketAddr>,
    hashblock: Option<std::net::SocketAddr>,
) -> Vec<EndpointConfig> {
    match (rawblock, hashblock) {
        (None, None) => Vec::new(),
        (Some(address), None) => vec![EndpointConfig {
            address,
            topics: TopicSet::new(true, false),
        }],
        (None, Some(address)) => vec![EndpointConfig {
            address,
            topics: TopicSet::new(false, true),
        }],
        (Some(raw_addr), Some(hash_addr)) if raw_addr.port() != 0 && raw_addr == hash_addr => {
            vec![EndpointConfig {
                address: raw_addr,
                topics: TopicSet::new(true, true),
            }]
        }
        (Some(raw_addr), Some(hash_addr)) => vec![
            EndpointConfig {
                address: raw_addr,
                topics: TopicSet::new(true, false),
            },
            EndpointConfig {
                address: hash_addr,
                topics: TopicSet::new(false, true),
            },
        ],
    }
}

pub struct BoundEndpoint {
    listener: tokio::net::TcpListener,
    address: std::net::SocketAddr,
    topics: TopicSet,
}

impl BoundEndpoint {
    pub fn bind(config: EndpointConfig) -> Result<Self, std::io::Error> {
        let listener = crate::http::listen(config.address)?;
        let address = listener.local_addr()?;
        Ok(Self {
            listener,
            address,
            topics: config.topics,
        })
    }

    pub fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    pub fn topics(&self) -> TopicSet {
        self.topics
    }
}

pub struct Publisher {
    endpoints: Vec<BoundEndpoint>,
    sequences: [u32; Topic::ALL.len()],
}

impl Publisher {
    pub fn new(endpoints: Vec<BoundEndpoint>) -> Self {
        assert!(!endpoints.is_empty());
        Self {
            endpoints,
            sequences: [0; Topic::ALL.len()],
        }
    }

    pub async fn serve(
        mut self,
        mut events: tokio::sync::mpsc::Receiver<BlockEvent>,
        metrics: &crate::metrics::Metrics,
    ) -> std::convert::Infallible {
        let mut subscribers: Vec<Subscriber> = Vec::new();
        let result: std::convert::Infallible = std::future::poll_fn(|context| {
            let mut progress = true;
            while progress {
                progress = false;
                for (endpoint_index, endpoint) in self.endpoints.iter().enumerate() {
                    while subscribers.len() < SUBSCRIBERS_MAX {
                        match endpoint.listener.poll_accept(context) {
                            std::task::Poll::Ready(Ok((stream, _))) => {
                                let _ = stream.set_nodelay(true);
                                subscribers.push(Subscriber::new(
                                    stream,
                                    endpoint_index,
                                    endpoint.topics,
                                ));
                                progress = true;
                            }
                            std::task::Poll::Ready(Err(_)) => {
                                break;
                            }
                            std::task::Poll::Pending => break,
                        }
                    }
                }

                while let std::task::Poll::Ready(Some(event)) = events.poll_recv(context) {
                    self.publish_event(&event, &mut subscribers, metrics);
                    progress = true;
                }

                let mut index = 0;
                while index < subscribers.len() {
                    match subscribers[index].poll(context, metrics) {
                        SubscriberPoll::Alive => {
                            index += 1;
                        }
                        SubscriberPoll::Closed => {
                            let removed = subscribers.swap_remove(index);
                            removed.clear_metrics(metrics);
                            progress = true;
                        }
                    }
                }
            }
            std::task::Poll::Pending
        })
        .await;
        result
    }

    fn publish_event(
        &mut self,
        event: &BlockEvent,
        subscribers: &mut [Subscriber],
        metrics: &crate::metrics::Metrics,
    ) {
        let mut hash_be = *bitcoin_hashes::Hash::as_byte_array(&event.hash);
        hash_be.reverse();
        let hash_body: std::sync::Arc<[u8]> = std::sync::Arc::from(hash_be.as_slice());

        for topic in Topic::ALL {
            let enabled = self
                .endpoints
                .iter()
                .any(|endpoint| endpoint.topics.contains(topic));
            if !enabled {
                continue;
            }
            let sequence = self.sequences[topic.index()];
            self.sequences[topic.index()] = sequence.wrapping_add(1);
            let body = match topic {
                Topic::RawBlock => std::sync::Arc::clone(&event.raw),
                Topic::HashBlock => std::sync::Arc::clone(&hash_body),
            };
            for subscriber in subscribers.iter_mut() {
                subscriber.enqueue(topic, &body, sequence, metrics);
            }
        }
    }
}

pub fn encode_greeting() -> [u8; GREETING_LEN] {
    let mut greeting = [0u8; GREETING_LEN];
    greeting[0] = 0xFF;
    greeting[9] = 0x7F;
    greeting[10] = 3;
    greeting[11] = 1;
    greeting[MECHANISM_OFFSET..MECHANISM_OFFSET + MECHANISM_LEN].copy_from_slice(&NULL_MECHANISM);
    greeting[AS_SERVER_OFFSET] = 0;
    greeting
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProtocolError {
    InvalidGreeting,
    ReservedFlags,
    InvalidCommandFlags,
    FrameTooLarge,
    InvalidCommand,
    InvalidReady,
    InvalidSocketType,
    TooManySubscriptions,
    SubscriptionTooLong,
}

fn parse_greeting(bytes: &[u8; GREETING_LEN]) -> Result<(), ProtocolError> {
    if bytes[0] != 0xFF || bytes[9] != 0x7F {
        return Err(ProtocolError::InvalidGreeting);
    }
    if bytes[10] != 3 {
        return Err(ProtocolError::InvalidGreeting);
    }
    if bytes[MECHANISM_OFFSET..MECHANISM_OFFSET + MECHANISM_LEN] != NULL_MECHANISM {
        return Err(ProtocolError::InvalidGreeting);
    }
    if bytes[AS_SERVER_OFFSET] != 0 {
        return Err(ProtocolError::InvalidGreeting);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Frame {
    more: bool,
    command: bool,
    body: Vec<u8>,
}

fn try_parse_frame(buf: &mut Vec<u8>) -> Result<Option<Frame>, ProtocolError> {
    if buf.is_empty() {
        return Ok(None);
    }
    let flags = buf[0];
    if flags & FLAGS_RESERVED_MASK != 0 {
        return Err(ProtocolError::ReservedFlags);
    }
    let more = flags & FLAG_MORE != 0;
    let long = flags & FLAG_LONG != 0;
    let command = flags & FLAG_COMMAND != 0;
    if command && more {
        return Err(ProtocolError::InvalidCommandFlags);
    }
    let (header_len, body_len) = if long {
        if buf.len() < 9 {
            return Ok(None);
        }
        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&buf[1..9]);
        let len_u64 = u64::from_be_bytes(len_bytes);
        let len = usize::try_from(len_u64).map_err(|_| ProtocolError::FrameTooLarge)?;
        (9usize, len)
    } else {
        if buf.len() < 2 {
            return Ok(None);
        }
        (2usize, usize::from(buf[1]))
    };
    if body_len > COMMAND_FRAME_MAX {
        return Err(ProtocolError::FrameTooLarge);
    }
    let total_len = header_len
        .checked_add(body_len)
        .ok_or(ProtocolError::FrameTooLarge)?;
    if buf.len() < total_len {
        return Ok(None);
    }
    let body = buf[header_len..total_len].to_vec();
    buf.drain(..total_len);
    Ok(Some(Frame {
        more,
        command,
        body,
    }))
}

fn encode_frame(out: &mut Vec<u8>, more: bool, command: bool, body: &[u8]) {
    let mut flags = 0u8;
    if more {
        flags |= FLAG_MORE;
    }
    if command {
        flags |= FLAG_COMMAND;
    }
    if body.len() <= SHORT_FRAME_LEN_MAX {
        out.push(flags);
        out.push(body.len() as u8);
    } else {
        flags |= FLAG_LONG;
        out.push(flags);
        let len = u64::try_from(body.len()).unwrap_or(u64::MAX);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(body);
}

fn encode_command(out: &mut Vec<u8>, name: &[u8], data: &[u8]) {
    assert!(name.len() <= SHORT_FRAME_LEN_MAX);
    let mut body = Vec::with_capacity(1 + name.len() + data.len());
    body.push(name.len() as u8);
    body.extend_from_slice(name);
    body.extend_from_slice(data);
    encode_frame(out, false, true, &body);
}

fn encode_ready_pub(out: &mut Vec<u8>) {
    let key = b"Socket-Type";
    let value = b"PUB";
    let mut data = Vec::with_capacity(1 + key.len() + 4 + value.len());
    data.push(key.len() as u8);
    data.extend_from_slice(key);
    data.extend_from_slice(&(value.len() as u32).to_be_bytes());
    data.extend_from_slice(value);
    encode_command(out, b"READY", &data);
}

fn parse_command_parts(body: &[u8]) -> Result<(&[u8], &[u8]), ProtocolError> {
    let (&name_len, rest) = body.split_first().ok_or(ProtocolError::InvalidCommand)?;
    let name_len = usize::from(name_len);
    if name_len == 0 || rest.len() < name_len {
        return Err(ProtocolError::InvalidCommand);
    }
    Ok(rest.split_at(name_len))
}

fn parse_ready_sub(frame: &Frame) -> Result<(), ProtocolError> {
    if !frame.command {
        return Err(ProtocolError::InvalidReady);
    }
    let (name, mut rest) = parse_command_parts(&frame.body)?;
    if name != b"READY" {
        return Err(ProtocolError::InvalidReady);
    }
    let mut socket_type_ok = false;
    while !rest.is_empty() {
        let (&key_len, after_key_len) = rest.split_first().ok_or(ProtocolError::InvalidReady)?;
        let key_len = usize::from(key_len);
        if key_len == 0 || after_key_len.len() < key_len + 4 {
            return Err(ProtocolError::InvalidReady);
        }
        let (key, after_key) = after_key_len.split_at(key_len);
        let (val_len_bytes, after_val_len) = after_key.split_at(4);
        let val_len = u32::from_be_bytes([
            val_len_bytes[0],
            val_len_bytes[1],
            val_len_bytes[2],
            val_len_bytes[3],
        ]);
        let val_len = usize::try_from(val_len).map_err(|_| ProtocolError::InvalidReady)?;
        if after_val_len.len() < val_len {
            return Err(ProtocolError::InvalidReady);
        }
        let (val, next) = after_val_len.split_at(val_len);
        if key.eq_ignore_ascii_case(b"Socket-Type") {
            if val == b"SUB" || val == b"XSUB" {
                socket_type_ok = true;
            } else {
                return Err(ProtocolError::InvalidSocketType);
            }
        }
        rest = next;
    }
    if !socket_type_ok {
        return Err(ProtocolError::InvalidSocketType);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClientAction {
    Subscribe(Vec<u8>),
    Cancel(Vec<u8>),
    Ping(Vec<u8>),
    Ignore,
}

fn parse_client_frame(frame: Frame) -> Result<ClientAction, ProtocolError> {
    if frame.command {
        let (name, data) = parse_command_parts(&frame.body)?;
        if name == b"SUBSCRIBE" {
            if data.len() > SUBSCRIPTION_PREFIX_MAX {
                return Err(ProtocolError::SubscriptionTooLong);
            }
            return Ok(ClientAction::Subscribe(data.to_vec()));
        }
        if name == b"CANCEL" {
            if data.len() > SUBSCRIPTION_PREFIX_MAX {
                return Err(ProtocolError::SubscriptionTooLong);
            }
            return Ok(ClientAction::Cancel(data.to_vec()));
        }
        if name == b"PING" {
            if data.len() < 2 {
                return Err(ProtocolError::InvalidCommand);
            }
            let context = &data[2..];
            if context.len() > PING_CONTEXT_MAX {
                return Err(ProtocolError::InvalidCommand);
            }
            return Ok(ClientAction::Ping(context.to_vec()));
        }
        if name == b"PONG" {
            return Ok(ClientAction::Ignore);
        }
        return Err(ProtocolError::InvalidCommand);
    }
    if frame.more {
        return Ok(ClientAction::Ignore);
    }
    match frame.body.split_first() {
        Some((&1, prefix)) => {
            if prefix.len() > SUBSCRIPTION_PREFIX_MAX {
                return Err(ProtocolError::SubscriptionTooLong);
            }
            Ok(ClientAction::Subscribe(prefix.to_vec()))
        }
        Some((&0, prefix)) => {
            if prefix.len() > SUBSCRIPTION_PREFIX_MAX {
                return Err(ProtocolError::SubscriptionTooLong);
            }
            Ok(ClientAction::Cancel(prefix.to_vec()))
        }
        _ => Ok(ClientAction::Ignore),
    }
}

pub fn encode_multipart_message(topic: Topic, body: &[u8], sequence: u32) -> Vec<u8> {
    let topic_bytes = topic.bytes();
    let seq_bytes = sequence.to_le_bytes();
    let capacity = (2 + topic_bytes.len()) + (9 + body.len()) + (2 + seq_bytes.len());
    let mut out = Vec::with_capacity(capacity);
    encode_frame(&mut out, true, false, topic_bytes);
    encode_frame(&mut out, true, false, body);
    encode_frame(&mut out, false, false, &seq_bytes);
    out
}

#[derive(Clone, Debug)]
struct QueuedMessage {
    topic: Topic,
    body: std::sync::Arc<[u8]>,
    sequence: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakePhase {
    Greeting,
    Ready,
    Active,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubscriberPoll {
    Alive,
    Closed,
}

struct Subscriber {
    stream: tokio::net::TcpStream,
    _endpoint_index: usize,
    topics: TopicSet,
    phase: HandshakePhase,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_pos: usize,
    in_flight_topic: Option<Topic>,
    queue: std::collections::VecDeque<QueuedMessage>,
    subscriptions: Vec<Vec<u8>>,
    active_topics: [bool; Topic::ALL.len()],
    handshake_deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    write_deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl Subscriber {
    fn new(stream: tokio::net::TcpStream, endpoint_index: usize, topics: TopicSet) -> Self {
        let mut write_buf = Vec::with_capacity(GREETING_LEN + 64);
        write_buf.extend_from_slice(&encode_greeting());
        Self {
            stream,
            _endpoint_index: endpoint_index,
            topics,
            phase: HandshakePhase::Greeting,
            read_buf: Vec::new(),
            write_buf,
            write_pos: 0,
            in_flight_topic: None,
            queue: std::collections::VecDeque::new(),
            subscriptions: Vec::new(),
            active_topics: [false; Topic::ALL.len()],
            handshake_deadline: Some(Box::pin(tokio::time::sleep(HANDSHAKE_TIMEOUT))),
            write_deadline: None,
        }
    }

    fn matches_topic(&self, topic: Topic) -> bool {
        if self.phase != HandshakePhase::Active || !self.topics.contains(topic) {
            return false;
        }
        let name = topic.bytes();
        self.subscriptions
            .iter()
            .any(|prefix| name.starts_with(prefix))
    }

    fn update_topic_metrics(&mut self, metrics: &crate::metrics::Metrics) {
        for topic in Topic::ALL {
            let now_active = self.matches_topic(topic);
            let was_active = self.active_topics[topic.index()];
            if now_active && !was_active {
                self.active_topics[topic.index()] = true;
                metrics.zmq_subscriber_added(topic);
            } else if !now_active && was_active {
                self.active_topics[topic.index()] = false;
                metrics.zmq_subscriber_removed(topic);
            }
        }
    }

    fn clear_metrics(self, metrics: &crate::metrics::Metrics) {
        for topic in Topic::ALL {
            if self.active_topics[topic.index()] {
                metrics.zmq_subscriber_removed(topic);
            }
        }
    }

    fn enqueue(
        &mut self,
        topic: Topic,
        body: &std::sync::Arc<[u8]>,
        sequence: u32,
        metrics: &crate::metrics::Metrics,
    ) {
        if !self.matches_topic(topic) {
            return;
        }
        if self.queue.len() >= SUBSCRIBER_QUEUE_CAPACITY {
            metrics.zmq_message_dropped(topic);
            return;
        }
        self.queue.push_back(QueuedMessage {
            topic,
            body: std::sync::Arc::clone(body),
            sequence,
        });
    }

    fn poll(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
    ) -> SubscriberPoll {
        if let Some(deadline) = &mut self.handshake_deadline
            && deadline.as_mut().poll(context).is_ready()
        {
            return SubscriberPoll::Closed;
        }

        if self.poll_read_loop(context, metrics).is_err() {
            return SubscriberPoll::Closed;
        }

        if self.poll_write_loop(context, metrics).is_err() {
            return SubscriberPoll::Closed;
        }

        SubscriberPoll::Alive
    }

    fn poll_read_loop(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
    ) -> Result<(), ()> {
        use tokio::io::AsyncRead;

        let mut chunk = [0u8; 1_024];
        loop {
            let available = READ_BUF_MAX.saturating_sub(self.read_buf.len());
            if available == 0 {
                return Err(());
            }
            let limit = available.min(chunk.len());
            let mut read_buf = tokio::io::ReadBuf::new(&mut chunk[..limit]);
            match std::pin::Pin::new(&mut self.stream).poll_read(context, &mut read_buf) {
                std::task::Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        return Err(());
                    }
                    self.read_buf.extend_from_slice(filled);
                    self.process_incoming(metrics).map_err(|_| ())?;
                }
                std::task::Poll::Ready(Err(_)) => return Err(()),
                std::task::Poll::Pending => return Ok(()),
            }
        }
    }

    fn process_incoming(&mut self, metrics: &crate::metrics::Metrics) -> Result<(), ProtocolError> {
        loop {
            match self.phase {
                HandshakePhase::Greeting => {
                    if self.read_buf.len() < GREETING_LEN {
                        return Ok(());
                    }
                    let mut greeting = [0u8; GREETING_LEN];
                    greeting.copy_from_slice(&self.read_buf[..GREETING_LEN]);
                    self.read_buf.drain(..GREETING_LEN);
                    parse_greeting(&greeting)?;
                    encode_ready_pub(&mut self.write_buf);
                    self.phase = HandshakePhase::Ready;
                }
                HandshakePhase::Ready => {
                    let Some(frame) = try_parse_frame(&mut self.read_buf)? else {
                        return Ok(());
                    };
                    parse_ready_sub(&frame)?;
                    self.phase = HandshakePhase::Active;
                    self.handshake_deadline = None;
                }
                HandshakePhase::Active => {
                    let Some(frame) = try_parse_frame(&mut self.read_buf)? else {
                        return Ok(());
                    };
                    match parse_client_frame(frame)? {
                        ClientAction::Subscribe(prefix) => {
                            if !self.subscriptions.contains(&prefix) {
                                if self.subscriptions.len() >= SUBSCRIPTIONS_MAX {
                                    return Err(ProtocolError::TooManySubscriptions);
                                }
                                self.subscriptions.push(prefix);
                                self.update_topic_metrics(metrics);
                            }
                        }
                        ClientAction::Cancel(prefix) => {
                            if let Some(pos) = self.subscriptions.iter().position(|p| p == &prefix)
                            {
                                self.subscriptions.swap_remove(pos);
                                self.update_topic_metrics(metrics);
                            }
                        }
                        ClientAction::Ping(ping_context) => {
                            if self.write_buf.len() < READ_BUF_MAX {
                                encode_command(&mut self.write_buf, b"PONG", &ping_context);
                            }
                        }
                        ClientAction::Ignore => {}
                    }
                }
            }
        }
    }

    fn poll_write_loop(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
    ) -> Result<(), ()> {
        use tokio::io::AsyncWrite;

        loop {
            if self.write_pos == self.write_buf.len() {
                self.write_buf.clear();
                self.write_pos = 0;
                if let Some(topic) = self.in_flight_topic.take() {
                    metrics.zmq_message_sent(topic);
                }
                if let Some(next) = self.queue.pop_front() {
                    self.write_buf =
                        encode_multipart_message(next.topic, &next.body, next.sequence);
                    self.in_flight_topic = Some(next.topic);
                } else {
                    self.write_deadline = None;
                    return Ok(());
                }
            }

            match std::pin::Pin::new(&mut self.stream)
                .poll_write(context, &self.write_buf[self.write_pos..])
            {
                std::task::Poll::Ready(Ok(0)) => return Err(()),
                std::task::Poll::Ready(Ok(written)) => {
                    self.write_pos += written;
                    self.write_deadline = None;
                }
                std::task::Poll::Ready(Err(_)) => return Err(()),
                std::task::Poll::Pending => {
                    if self.phase == HandshakePhase::Active {
                        let deadline = self
                            .write_deadline
                            .get_or_insert_with(|| Box::pin(tokio::time::sleep(WRITE_TIMEOUT)));
                        if deadline.as_mut().poll(context).is_ready() {
                            return Err(());
                        }
                    }
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use super::{
        GREETING_LEN, HandshakePhase, READ_BUF_MAX, SUBSCRIPTIONS_MAX, parse_client_frame,
        parse_greeting, parse_ready_sub, try_parse_frame,
    };

    pub fn zmq(data: &[u8]) {
        let mut phase = HandshakePhase::Greeting;
        let mut buf = Vec::new();
        let mut subscriptions: Vec<Vec<u8>> = Vec::new();

        for chunk in data.chunks(17) {
            if buf.len().saturating_add(chunk.len()) > READ_BUF_MAX {
                break;
            }
            buf.extend_from_slice(chunk);
            loop {
                match phase {
                    HandshakePhase::Greeting => {
                        if buf.len() < GREETING_LEN {
                            break;
                        }
                        let mut greeting = [0u8; GREETING_LEN];
                        greeting.copy_from_slice(&buf[..GREETING_LEN]);
                        buf.drain(..GREETING_LEN);
                        if parse_greeting(&greeting).is_err() {
                            return;
                        }
                        phase = HandshakePhase::Ready;
                    }
                    HandshakePhase::Ready => match try_parse_frame(&mut buf) {
                        Ok(Some(frame)) => {
                            if parse_ready_sub(&frame).is_err() {
                                return;
                            }
                            phase = HandshakePhase::Active;
                        }
                        Ok(None) => break,
                        Err(_) => return,
                    },
                    HandshakePhase::Active => match try_parse_frame(&mut buf) {
                        Ok(Some(frame)) => match parse_client_frame(frame) {
                            Ok(super::ClientAction::Subscribe(prefix)) => {
                                if !subscriptions.contains(&prefix) {
                                    if subscriptions.len() >= SUBSCRIPTIONS_MAX {
                                        return;
                                    }
                                    subscriptions.push(prefix);
                                }
                            }
                            Ok(super::ClientAction::Cancel(prefix)) => {
                                if let Some(pos) = subscriptions.iter().position(|p| p == &prefix) {
                                    subscriptions.swap_remove(pos);
                                }
                            }
                            Ok(super::ClientAction::Ping(_)) | Ok(super::ClientAction::Ignore) => {}
                            Err(_) => return,
                        },
                        Ok(None) => break,
                        Err(_) => return,
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_ready_frame(socket_type: &[u8]) -> Vec<u8> {
        let key = b"Socket-Type";
        let mut data = Vec::new();
        data.push(key.len() as u8);
        data.extend_from_slice(key);
        data.extend_from_slice(&(socket_type.len() as u32).to_be_bytes());
        data.extend_from_slice(socket_type);
        let mut out = Vec::new();
        encode_command(&mut out, b"READY", &data);
        out
    }

    fn make_subscribe_command(prefix: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_command(&mut out, b"SUBSCRIBE", prefix);
        out
    }

    fn make_cancel_command(prefix: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_command(&mut out, b"CANCEL", prefix);
        out
    }

    async fn read_zmtp_frame(stream: &mut tokio::net::TcpStream) -> Frame {
        let mut flags_buf = [0u8; 1];
        stream.read_exact(&mut flags_buf).await.unwrap();
        let flags = flags_buf[0];
        let more = flags & FLAG_MORE != 0;
        let long = flags & FLAG_LONG != 0;
        let command = flags & FLAG_COMMAND != 0;
        let len = if long {
            let mut len_buf = [0u8; 8];
            stream.read_exact(&mut len_buf).await.unwrap();
            usize::try_from(u64::from_be_bytes(len_buf)).unwrap()
        } else {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await.unwrap();
            usize::from(len_buf[0])
        };
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        Frame {
            more,
            command,
            body,
        }
    }

    async fn read_multipart(stream: &mut tokio::net::TcpStream) -> (Vec<u8>, Vec<u8>, u32) {
        let f1 = read_zmtp_frame(stream).await;
        assert!(f1.more && !f1.command);
        let f2 = read_zmtp_frame(stream).await;
        assert!(f2.more && !f2.command);
        let f3 = read_zmtp_frame(stream).await;
        assert!(!f3.more && !f3.command);
        assert_eq!(f3.body.len(), 4);
        let seq = u32::from_le_bytes([f3.body[0], f3.body[1], f3.body[2], f3.body[3]]);
        (f1.body, f2.body, seq)
    }

    async fn client_handshake(addr: std::net::SocketAddr) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut server_greeting = [0u8; GREETING_LEN];
        stream.read_exact(&mut server_greeting).await.unwrap();
        assert_eq!(server_greeting, encode_greeting());

        stream.write_all(&encode_greeting()).await.unwrap();
        stream.write_all(&make_ready_frame(b"SUB")).await.unwrap();

        let server_ready = read_zmtp_frame(&mut stream).await;
        assert!(server_ready.command && !server_ready.more);
        let (name, rest) = parse_command_parts(&server_ready.body).unwrap();
        assert_eq!(name, b"READY");
        assert!(rest.windows(3).any(|w| w == b"PUB"));
        stream
    }

    fn test_metrics() -> (crate::chain::ChainOwner, crate::metrics::Metrics) {
        let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
            crate::chainparams::Network::Regtest,
            crate::chain::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let metrics = crate::metrics::Metrics::from_handle(&handle);
        (owner, metrics)
    }

    fn sample_hash(byte: u8) -> bitcoin_hashes::sha256d::Hash {
        let mut bytes = [0u8; 32];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = byte.wrapping_add(i as u8);
        }
        bitcoin_hashes::Hash::from_byte_array(bytes)
    }

    #[test]
    fn greeting_validation_accepts_null_and_rejects_malformed() {
        let good = encode_greeting();
        assert_eq!(parse_greeting(&good), Ok(()));

        let mut bad_sig = good;
        bad_sig[0] = 0x00;
        assert_eq!(
            parse_greeting(&bad_sig),
            Err(ProtocolError::InvalidGreeting)
        );

        let mut bad_end = good;
        bad_end[9] = 0x00;
        assert_eq!(
            parse_greeting(&bad_end),
            Err(ProtocolError::InvalidGreeting)
        );

        let mut bad_ver = good;
        bad_ver[10] = 2;
        assert_eq!(
            parse_greeting(&bad_ver),
            Err(ProtocolError::InvalidGreeting)
        );

        let mut bad_mech = good;
        bad_mech[12..17].copy_from_slice(b"PLAIN");
        assert_eq!(
            parse_greeting(&bad_mech),
            Err(ProtocolError::InvalidGreeting)
        );

        let mut bad_server = good;
        bad_server[AS_SERVER_OFFSET] = 1;
        assert_eq!(
            parse_greeting(&bad_server),
            Err(ProtocolError::InvalidGreeting)
        );
    }

    #[test]
    fn frame_parser_rejects_reserved_and_oversized_frames() {
        let mut reserved = vec![0x80, 0x00];
        assert_eq!(
            try_parse_frame(&mut reserved),
            Err(ProtocolError::ReservedFlags)
        );

        let mut cmd_more = vec![FLAG_COMMAND | FLAG_MORE, 0x00];
        assert_eq!(
            try_parse_frame(&mut cmd_more),
            Err(ProtocolError::InvalidCommandFlags)
        );

        let mut too_large = vec![FLAG_LONG];
        too_large.extend_from_slice(&((COMMAND_FRAME_MAX as u64) + 1).to_be_bytes());
        assert_eq!(
            try_parse_frame(&mut too_large),
            Err(ProtocolError::FrameTooLarge)
        );
    }

    #[test]
    fn ready_validation_accepts_sub_and_xsub_and_rejects_pub() {
        let mut sub = make_ready_frame(b"SUB");
        let frame = try_parse_frame(&mut sub).unwrap().unwrap();
        assert_eq!(parse_ready_sub(&frame), Ok(()));

        let mut xsub = make_ready_frame(b"XSUB");
        let frame = try_parse_frame(&mut xsub).unwrap().unwrap();
        assert_eq!(parse_ready_sub(&frame), Ok(()));

        let mut pub_frame = make_ready_frame(b"PUB");
        let frame = try_parse_frame(&mut pub_frame).unwrap().unwrap();
        assert_eq!(
            parse_ready_sub(&frame),
            Err(ProtocolError::InvalidSocketType)
        );
    }

    #[test]
    fn plan_endpoints_shares_same_nonzero_address_and_splits_port_zero() {
        let addr_a: std::net::SocketAddr = "127.0.0.1:28332".parse().unwrap();
        let addr_b: std::net::SocketAddr = "127.0.0.1:28333".parse().unwrap();
        let addr_zero: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

        let shared = plan_endpoints(Some(addr_a), Some(addr_a));
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].topics, TopicSet::new(true, true));

        let split = plan_endpoints(Some(addr_a), Some(addr_b));
        assert_eq!(split.len(), 2);
        assert_eq!(split[0].topics, TopicSet::new(true, false));
        assert_eq!(split[1].topics, TopicSet::new(false, true));

        let zero_split = plan_endpoints(Some(addr_zero), Some(addr_zero));
        assert_eq!(zero_split.len(), 2);
    }

    #[test]
    fn multipart_encoding_handles_short_and_long_bodies() {
        let short_body = vec![0xAA; 32];
        let encoded = encode_multipart_message(Topic::HashBlock, &short_body, 7);
        assert_eq!(encoded[0], FLAG_MORE);
        assert_eq!(encoded[1], 9);

        let long_body = vec![0xBB; 300];
        let encoded_long = encode_multipart_message(Topic::RawBlock, &long_body, 42);
        let body_start = 2 + b"rawblock".len();
        assert_eq!(encoded_long[body_start], FLAG_MORE | FLAG_LONG);
    }

    #[test]
    fn shared_listener_publishes_prefix_filtered_messages_and_sequences() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, metrics) = test_metrics();
            let addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
            let endpoint = BoundEndpoint::bind(EndpointConfig {
                address: addr,
                topics: TopicSet::new(true, true),
            })
            .unwrap();
            let bound = endpoint.address();
            let (tx, rx) = block_event_channel();
            let publisher = Publisher::new(vec![endpoint]);

            let server = publisher.serve(rx, &metrics);
            let client = async {
                let mut both = client_handshake(bound).await;
                both.write_all(&make_subscribe_command(b"")).await.unwrap();

                let mut hash_only = client_handshake(bound).await;
                hash_only
                    .write_all(&make_subscribe_command(b"hash"))
                    .await
                    .unwrap();

                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert_eq!(metrics.zmq_subscribers(Topic::RawBlock), 1);
                assert_eq!(metrics.zmq_subscribers(Topic::HashBlock), 2);

                let hash1 = sample_hash(1);
                let mut expected_be1 = *bitcoin_hashes::Hash::as_byte_array(&hash1);
                expected_be1.reverse();
                let raw1 = vec![0x11; 120];
                tx.send(BlockEvent {
                    hash: hash1,
                    raw: std::sync::Arc::from(raw1.as_slice()),
                })
                .await
                .unwrap();

                let (t1, b1, s1) = read_multipart(&mut both).await;
                assert_eq!(t1, b"rawblock");
                assert_eq!(b1, raw1);
                assert_eq!(s1, 0);

                let (t2, b2, s2) = read_multipart(&mut both).await;
                assert_eq!(t2, b"hashblock");
                assert_eq!(b2, expected_be1);
                assert_eq!(s2, 0);

                let (ht, hb, hs) = read_multipart(&mut hash_only).await;
                assert_eq!(ht, b"hashblock");
                assert_eq!(hb, expected_be1);
                assert_eq!(hs, 0);

                hash_only
                    .write_all(&make_cancel_command(b"hash"))
                    .await
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert_eq!(metrics.zmq_subscribers(Topic::HashBlock), 1);

                let hash2 = sample_hash(2);
                let mut expected_be2 = *bitcoin_hashes::Hash::as_byte_array(&hash2);
                expected_be2.reverse();
                let raw2 = vec![0x22; 300];
                tx.send(BlockEvent {
                    hash: hash2,
                    raw: std::sync::Arc::from(raw2.as_slice()),
                })
                .await
                .unwrap();

                let (t3, b3, s3) = read_multipart(&mut both).await;
                assert_eq!(t3, b"rawblock");
                assert_eq!(b3, raw2);
                assert_eq!(s3, 1);

                let (t4, b4, s4) = read_multipart(&mut both).await;
                assert_eq!(t4, b"hashblock");
                assert_eq!(b4, expected_be2);
                assert_eq!(s4, 1);

                drop(both);
                drop(hash_only);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert_eq!(metrics.zmq_subscribers(Topic::RawBlock), 0);
                assert_eq!(metrics.zmq_subscribers(Topic::HashBlock), 0);
                assert_eq!(metrics.zmq_messages_sent(Topic::RawBlock), 2);
                assert_eq!(metrics.zmq_messages_sent(Topic::HashBlock), 3);
                assert_eq!(metrics.zmq_messages_dropped(Topic::RawBlock), 0);
                assert_eq!(metrics.zmq_messages_dropped(Topic::HashBlock), 0);
            };

            let mut server = std::pin::pin!(server);
            let mut client = std::pin::pin!(client);
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                std::future::poll_fn(|context| {
                    if let std::task::Poll::Ready(()) = client.as_mut().poll(context) {
                        return std::task::Poll::Ready(());
                    }
                    match server.as_mut().poll(context) {
                        std::task::Poll::Ready(never) => match never {},
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    }
                }),
            )
            .await
            .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn subscriber_queue_caps_at_1000_and_counts_drops() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, metrics) = test_metrics();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bound = listener.local_addr().unwrap();
            let client = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (server_stream, _) = listener.accept().await.unwrap();

            let mut sub = Subscriber::new(server_stream, 0, TopicSet::new(false, true));
            sub.phase = HandshakePhase::Active;
            sub.subscriptions.push(b"hashblock".to_vec());
            sub.update_topic_metrics(&metrics);

            let body: std::sync::Arc<[u8]> = std::sync::Arc::from([0xAAu8; 32].as_slice());
            for seq in 0..(SUBSCRIBER_QUEUE_CAPACITY as u32 + 25) {
                sub.enqueue(Topic::HashBlock, &body, seq, &metrics);
            }
            assert_eq!(sub.queue.len(), SUBSCRIBER_QUEUE_CAPACITY);
            assert_eq!(metrics.zmq_messages_dropped(Topic::HashBlock), 25);

            sub.clear_metrics(&metrics);
            drop(client);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn fuzz_entry_point_handles_arbitrary_inputs_without_panicking() {
        fuzz::zmq(&[]);
        fuzz::zmq(&[0xFF; 128]);
        let mut full = Vec::new();
        full.extend_from_slice(&encode_greeting());
        full.extend_from_slice(&make_ready_frame(b"SUB"));
        full.extend_from_slice(&make_subscribe_command(b"rawblock"));
        full.extend_from_slice(&make_cancel_command(b"rawblock"));
        fuzz::zmq(&full);
    }
}

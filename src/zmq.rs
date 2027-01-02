pub const ENDPOINTS_PER_TOPIC_MAX: usize = 16;

pub const ENDPOINTS_MAX: usize = Topic::ALL.len() * ENDPOINTS_PER_TOPIC_MAX;

const VALID_TRANSACTION_SIZE_MIN: usize =
    <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN
        + <crate::transaction::TxIn as crate::transaction::SizeMin>::SIZE_MIN
        + <crate::transaction::TxOut as crate::transaction::SizeMin>::SIZE_MIN;

const BLOCK_VALID_TRANSACTIONS_MAX: usize = (crate::transaction::BLOCK_BASE_SIZE_MAX
    - crate::block::BLOCK_HEADER_SIZE)
    / VALID_TRANSACTION_SIZE_MIN;

const MESSAGE_CHANNEL_CAPACITY: usize =
    3 * crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW + 2 * BLOCK_VALID_TRANSACTIONS_MAX;

pub(crate) const SUBSCRIBERS_MAX: usize = 64;

const SUBSCRIBERS_MAX_NON_ZERO: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(SUBSCRIBERS_MAX).unwrap();

const LISTEN_BACKLOG: u32 = 64;

const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const UNSUBSCRIBED_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const FAILURE_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const DROP_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const MESSAGES_PER_POLL_MAX: usize = 32;

const READS_PER_POLL_MAX: usize = 8;

const WRITES_PER_POLL_MAX: usize = 8;

const READ_LENGTH: usize = 1_024;

const GREETING_LENGTH: usize = 64;

const MECHANISM_OFFSET: usize = 12;

const MECHANISM_LENGTH: usize = 20;

const AS_SERVER_OFFSET: usize = 32;

const NULL_MECHANISM: [u8; MECHANISM_LENGTH] = *b"NULL\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

const FLAG_MORE: u8 = 0x01;

const FLAG_LONG: u8 = 0x02;

const FLAG_COMMAND: u8 = 0x04;

const FLAGS_RESERVED_MASK: u8 = 0xF8;

const FRAME_HEAD_LENGTH_MAX: usize = 9;

const FRAME_BODY_LENGTH_MAX: usize = 4_096;

const SUBSCRIPTIONS_MAX: usize = 64;

const SUBSCRIPTION_LENGTH_MAX: usize = 256;

const PING_CONTEXT_LENGTH_MAX: usize = 16;

const PONG_BACKLOG_LENGTH_MAX: usize = 1_024;

const SEQUENCE_BLOCK_BODY_LENGTH: usize = 33;

const SEQUENCE_MEMPOOL_BODY_LENGTH: usize = 41;

const _: () = assert!(HighWaterMark::MIN.get() > 0);
const _: () = assert!(HighWaterMark::DEFAULT.get() >= HighWaterMark::MIN.get());
const _: () = assert!(HighWaterMark::DEFAULT.get() <= HighWaterMark::MAX.get());
const _: () = assert!(HighWaterMark::MAX.get() as usize <= usize::MAX / Topic::ALL.len());
const _: () = assert!(ENDPOINTS_PER_TOPIC_MAX > 0);
const _: () = assert!(VALID_TRANSACTION_SIZE_MIN == 60);
const _: () = assert!(BLOCK_VALID_TRANSACTIONS_MAX == 16_665);
const _: () = assert!(
    BLOCK_VALID_TRANSACTIONS_MAX * VALID_TRANSACTION_SIZE_MIN
        <= crate::transaction::BLOCK_BASE_SIZE_MAX - crate::block::BLOCK_HEADER_SIZE
);
const _: () = assert!(
    (BLOCK_VALID_TRANSACTIONS_MAX + 1) * VALID_TRANSACTION_SIZE_MIN
        > crate::transaction::BLOCK_BASE_SIZE_MAX - crate::block::BLOCK_HEADER_SIZE
);
const _: () = assert!(MESSAGE_CHANNEL_CAPACITY == 36_402);
const _: () = assert!(
    MESSAGE_CHANNEL_CAPACITY >= Topic::ALL.len() * crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW
);
const _: () = assert!(LISTEN_BACKLOG as usize == SUBSCRIBERS_MAX);
const _: () = assert!(MESSAGES_PER_POLL_MAX > 0);
const _: () = assert!(READS_PER_POLL_MAX > 0);
const _: () = assert!(WRITES_PER_POLL_MAX > 0);
const _: () = assert!(MECHANISM_OFFSET + MECHANISM_LENGTH == AS_SERVER_OFFSET);
const _: () = assert!(AS_SERVER_OFFSET < GREETING_LENGTH);
const _: () = assert!(SUBSCRIPTION_LENGTH_MAX < FRAME_BODY_LENGTH_MAX);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(UNSUBSCRIBED_TIMEOUT.as_millis() > HANDSHAKE_TIMEOUT.as_millis());
const _: () = assert!(!FAILURE_LOG_INTERVAL.is_zero());
const _: () = assert!(!DROP_LOG_INTERVAL.is_zero());
const _: () = assert!(DropReason::ALL.len() == 2);
const _: () = assert!(DropReason::Channel.index() == 0);
const _: () = assert!(DropReason::Queue.index() == 1);
const _: () = assert!(matches!(
    DropReason::ALL[DropReason::Channel.index()],
    DropReason::Channel
));
const _: () = assert!(matches!(
    DropReason::ALL[DropReason::Queue.index()],
    DropReason::Queue
));
const _: () = assert!(SUBSCRIBERS_MAX as u64 <= u64::MAX / u32::MAX as u64);
const _: () = assert!(SEQUENCE_BLOCK_BODY_LENGTH == 32 + 1);
const _: () = assert!(SEQUENCE_MEMPOOL_BODY_LENGTH == 32 + 1 + std::mem::size_of::<u64>());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Accept,
    Io,
    Timeout,
}

impl Failure {
    pub(crate) const ALL: [Failure; 3] = [Failure::Accept, Failure::Io, Failure::Timeout];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Failure::Accept => "accept",
            Failure::Io => "io",
            Failure::Timeout => "timeout",
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            Failure::Accept => 0,
            Failure::Io => 1,
            Failure::Timeout => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    Channel,
    Queue,
}

impl DropReason {
    const ALL: [DropReason; 2] = [DropReason::Channel, DropReason::Queue];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            DropReason::Channel => "channel",
            DropReason::Queue => "queue",
        }
    }

    const fn index(self) -> usize {
        match self {
            DropReason::Channel => 0,
            DropReason::Queue => 1,
        }
    }
}

#[derive(Default)]
struct FailureLogThrottle {
    last: Option<tokio::time::Instant>,
}

impl FailureLogThrottle {
    fn should_emit(&mut self, now: tokio::time::Instant) -> bool {
        assert!(!FAILURE_LOG_INTERVAL.is_zero());
        let emit = self.last.is_none_or(|last_time| {
            now.saturating_duration_since(last_time) >= FAILURE_LOG_INTERVAL
        });
        if emit {
            self.last = Some(now);
        }
        assert!(self.last.is_some());
        emit
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DropLogAction {
    Emit {
        dropped: std::num::NonZeroU64,
        next: DropLog,
    },
    Suppress {
        next: DropLog,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum DropLog {
    #[default]
    Idle,
    Quiet {
        last: tokio::time::Instant,
    },
    Pending {
        last: tokio::time::Instant,
        dropped: std::num::NonZeroU64,
    },
}

impl DropLog {
    fn plan_record(self, count: std::num::NonZeroU64, now: tokio::time::Instant) -> DropLogAction {
        assert!(!DROP_LOG_INTERVAL.is_zero());
        match self {
            DropLog::Idle => DropLogAction::Emit {
                dropped: count,
                next: DropLog::Quiet { last: now },
            },
            DropLog::Quiet { last } => {
                if now.saturating_duration_since(last) >= DROP_LOG_INTERVAL {
                    DropLogAction::Emit {
                        dropped: count,
                        next: DropLog::Quiet { last: now },
                    }
                } else {
                    DropLogAction::Suppress {
                        next: DropLog::Pending {
                            last,
                            dropped: count,
                        },
                    }
                }
            }
            DropLog::Pending { last, dropped } => {
                let total = dropped.saturating_add(count.get());
                assert!(total >= count);
                assert!(total >= dropped);
                if now.saturating_duration_since(last) >= DROP_LOG_INTERVAL {
                    DropLogAction::Emit {
                        dropped: total,
                        next: DropLog::Quiet { last: now },
                    }
                } else {
                    DropLogAction::Suppress {
                        next: DropLog::Pending {
                            last,
                            dropped: total,
                        },
                    }
                }
            }
        }
    }

    fn plan_flush(self, now: tokio::time::Instant) -> Option<(std::num::NonZeroU64, DropLog)> {
        assert!(!DROP_LOG_INTERVAL.is_zero());
        match self {
            DropLog::Idle | DropLog::Quiet { .. } => None,
            DropLog::Pending { last, dropped } => {
                if now.saturating_duration_since(last) >= DROP_LOG_INTERVAL {
                    Some((dropped, DropLog::Quiet { last: now }))
                } else {
                    None
                }
            }
        }
    }

    fn pending_deadline(self) -> Option<tokio::time::Instant> {
        assert!(!DROP_LOG_INTERVAL.is_zero());
        match self {
            DropLog::Idle | DropLog::Quiet { .. } => None,
            DropLog::Pending { last, .. } => last.checked_add(DROP_LOG_INTERVAL),
        }
    }
}

struct DropFlushWait {
    deadline: tokio::time::Instant,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    RawBlock,
    HashBlock,
    RawTx,
    HashTx,
    Sequence,
}

impl Topic {
    pub(crate) const ALL: [Topic; 5] = [
        Topic::RawBlock,
        Topic::HashBlock,
        Topic::RawTx,
        Topic::HashTx,
        Topic::Sequence,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Topic::RawBlock => "rawblock",
            Topic::HashBlock => "hashblock",
            Topic::RawTx => "rawtx",
            Topic::HashTx => "hashtx",
            Topic::Sequence => "sequence",
        }
    }

    pub const fn notification_type(self) -> &'static str {
        match self {
            Topic::RawBlock => "pubrawblock",
            Topic::HashBlock => "pubhashblock",
            Topic::RawTx => "pubrawtx",
            Topic::HashTx => "pubhashtx",
            Topic::Sequence => "pubsequence",
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            Topic::RawBlock => 0,
            Topic::HashBlock => 1,
            Topic::RawTx => 2,
            Topic::HashTx => 3,
            Topic::Sequence => 4,
        }
    }
}

fn reversed_hash(hash: bitcoin_hashes::sha256d::Hash) -> std::sync::Arc<[u8]> {
    let mut bytes = hash.to_byte_array();
    bytes.reverse();
    std::sync::Arc::from(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockSequenceEvent {
    Connected,
    Disconnected,
}

impl BlockSequenceEvent {
    const fn label(self) -> u8 {
        match self {
            BlockSequenceEvent::Connected => b'C',
            BlockSequenceEvent::Disconnected => b'D',
        }
    }
}

fn sequence_block_body(
    hash: bitcoin_hashes::sha256d::Hash,
    event: BlockSequenceEvent,
) -> std::sync::Arc<[u8]> {
    let mut hash_bytes = hash.to_byte_array();
    hash_bytes.reverse();
    let mut body = [0u8; SEQUENCE_BLOCK_BODY_LENGTH];
    body[..32].copy_from_slice(&hash_bytes);
    body[32] = event.label();
    std::sync::Arc::from(body)
}

fn sequence_mempool_body(event: crate::mempool::SequenceEvent) -> std::sync::Arc<[u8]> {
    let label = match event.kind {
        crate::mempool::SequenceEventKind::Added => b'A',
        crate::mempool::SequenceEventKind::Removed => b'R',
    };
    let mut txid_bytes = event.txid.to_byte_array();
    txid_bytes.reverse();
    let mut body = [0u8; SEQUENCE_MEMPOOL_BODY_LENGTH];
    body[..32].copy_from_slice(&txid_bytes);
    body[32] = label;
    body[33..SEQUENCE_MEMPOOL_BODY_LENGTH].copy_from_slice(&event.sequence.get().to_le_bytes());
    std::sync::Arc::from(body)
}

fn append_block_bodies(
    topics: TopicSet,
    block: &crate::block::CheckedBlock,
    bodies: &mut Vec<BlockBody>,
) {
    let tx_count = block.transactions_count().get();
    assert!(tx_count <= BLOCK_VALID_TRANSACTIONS_MAX);
    let wants_rawblock = topics.contains(Topic::RawBlock);
    let wants_hashblock = topics.contains(Topic::HashBlock);
    let wants_rawtx = topics.contains(Topic::RawTx);
    let wants_hashtx = topics.contains(Topic::HashTx);
    let wants_sequence = topics.contains(Topic::Sequence);
    let additional = usize::from(wants_rawblock)
        + usize::from(wants_hashblock)
        + tx_count * (usize::from(wants_rawtx) + usize::from(wants_hashtx))
        + usize::from(wants_sequence);
    let len_before = bodies.len();
    bodies.reserve(additional);

    if wants_rawblock {
        bodies.push(BlockBody {
            topic: Topic::RawBlock,
            body: std::sync::Arc::from(block.raw()),
        });
    }
    if wants_hashblock {
        bodies.push(BlockBody {
            topic: Topic::HashBlock,
            body: reversed_hash(block.position().hash()),
        });
    }
    if wants_rawtx {
        let raw = block.raw();
        let mut input = &raw[crate::block::BLOCK_HEADER_SIZE..];
        let Ok(count) = crate::serialize::read_compact_size(&mut input) else {
            unreachable!("checked block has valid transaction count");
        };
        assert_eq!(count, tx_count);
        let coinbase_txid = block.coinbase().txid();
        let Ok(coinbase_span) = crate::transaction::scan_raw(&mut input) else {
            unreachable!("checked block has valid raw coinbase transaction");
        };
        debug_assert_eq!(coinbase_span.txid(), coinbase_txid);
        bodies.push(BlockBody {
            topic: Topic::RawTx,
            body: std::sync::Arc::from(coinbase_span.raw()),
        });
        if wants_hashtx {
            bodies.push(BlockBody {
                topic: Topic::HashTx,
                body: reversed_hash(coinbase_txid),
            });
        }
        for transaction in block.rest() {
            let Ok(span) = crate::transaction::scan_raw(&mut input) else {
                unreachable!("checked block has valid raw transaction");
            };
            let txid = transaction.txid();
            debug_assert_eq!(span.txid(), txid);
            bodies.push(BlockBody {
                topic: Topic::RawTx,
                body: std::sync::Arc::from(span.raw()),
            });
            if wants_hashtx {
                bodies.push(BlockBody {
                    topic: Topic::HashTx,
                    body: reversed_hash(txid),
                });
            }
        }
        assert!(input.is_empty());
    } else if wants_hashtx {
        bodies.push(BlockBody {
            topic: Topic::HashTx,
            body: reversed_hash(block.coinbase().txid()),
        });
        for transaction in block.rest() {
            bodies.push(BlockBody {
                topic: Topic::HashTx,
                body: reversed_hash(transaction.txid()),
            });
        }
    }
    if wants_sequence {
        bodies.push(BlockBody {
            topic: Topic::Sequence,
            body: sequence_block_body(block.position().hash(), BlockSequenceEvent::Connected),
        });
    }
    assert_eq!(bodies.len() - len_before, additional);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TopicSet([bool; Topic::ALL.len()]);

impl TopicSet {
    fn only(topic: Topic) -> Self {
        Self([false; Topic::ALL.len()]).with(topic)
    }

    fn with(mut self, topic: Topic) -> Self {
        self.0[topic.index()] = true;
        self
    }

    fn contains(self, topic: Topic) -> bool {
        self.0[topic.index()]
    }

    fn iter(self) -> impl Iterator<Item = Topic> {
        Topic::ALL
            .into_iter()
            .filter(move |topic| self.contains(*topic))
    }
}

#[derive(Debug)]
pub(crate) struct BlockBody {
    topic: Topic,
    body: std::sync::Arc<[u8]>,
}

#[derive(Debug, Default)]
pub(crate) struct BlockBatch {
    bodies: Vec<BlockBody>,
    leaves_initial_download: bool,
}

impl BlockBatch {
    pub(crate) fn empty() -> Self {
        Self::default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EncodedMessage {
    topic: Topic,
    bytes: std::sync::Arc<[u8]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Message {
    topic: Topic,
    body: std::sync::Arc<[u8]>,
    sequence: u32,
}

#[derive(Debug)]
pub struct MessageSender {
    messages: tokio::sync::mpsc::Sender<Message>,
    topics: TopicSet,
    sequences: [u32; Topic::ALL.len()],
    clock: fn() -> u64,
    has_left_initial_download: bool,
}

impl MessageSender {
    pub(crate) fn clock(&self) -> u64 {
        (self.clock)()
    }

    pub(crate) fn block_batch<'a>(
        &self,
        blocks: impl Iterator<Item = &'a crate::block::CheckedBlock>,
        is_initial_download: bool,
    ) -> BlockBatch {
        let leaves_initial_download = !is_initial_download;
        if !self.has_left_initial_download && !leaves_initial_download {
            return BlockBatch::empty();
        }
        let mut bodies = Vec::new();
        for block in blocks {
            append_block_bodies(self.topics, block, &mut bodies);
        }
        BlockBatch {
            bodies,
            leaves_initial_download,
        }
    }

    pub(crate) fn publish_transaction(
        &mut self,
        transaction: &crate::mempool::UnconfirmedTransaction,
        is_initial_download: bool,
    ) {
        if !is_initial_download {
            self.has_left_initial_download = true;
        }
        if !self.has_left_initial_download {
            return;
        }
        if self.topics.contains(Topic::RawTx) {
            let raw = transaction.encoded(crate::protocol::TxEncoding::Witness);
            assert!(
                raw.len()
                    >= <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN
            );
            self.send(Topic::RawTx, std::sync::Arc::from(raw));
        }
        if self.topics.contains(Topic::HashTx) {
            self.send(Topic::HashTx, reversed_hash(transaction.txid()));
        }
    }

    pub(crate) fn send_batch(&mut self, batch: BlockBatch) {
        if batch.leaves_initial_download {
            self.has_left_initial_download = true;
        }
        if !batch.bodies.is_empty() {
            assert!(self.has_left_initial_download);
        }
        for BlockBody { topic, body } in batch.bodies {
            self.send(topic, body);
        }
    }

    pub(crate) fn wants_sequence_publication(&mut self, is_initial_download: bool) -> bool {
        if !is_initial_download {
            self.has_left_initial_download = true;
        }
        self.has_left_initial_download && self.topics.contains(Topic::Sequence)
    }

    pub(crate) fn publish_block_disconnects(
        &mut self,
        hashes: &[bitcoin_hashes::sha256d::Hash],
        is_initial_download: bool,
    ) {
        assert!(!hashes.is_empty());
        if !self.wants_sequence_publication(is_initial_download) {
            return;
        }
        assert!(self.has_left_initial_download);
        assert!(self.topics.contains(Topic::Sequence));
        for &hash in hashes {
            self.send(
                Topic::Sequence,
                sequence_block_body(hash, BlockSequenceEvent::Disconnected),
            );
        }
    }

    pub(crate) fn publish_mempool_events(
        &mut self,
        events: &[crate::mempool::SequenceEvent],
        is_initial_download: bool,
    ) {
        assert!(!events.is_empty());
        let mut previous_sequence: Option<std::num::NonZeroU64> = None;
        for &event in events {
            if let Some(previous) = previous_sequence {
                assert!(event.sequence > previous);
            }
            previous_sequence = Some(event.sequence);
        }
        if !self.wants_sequence_publication(is_initial_download) {
            return;
        }
        assert!(self.has_left_initial_download);
        assert!(self.topics.contains(Topic::Sequence));
        for &event in events {
            self.send(Topic::Sequence, sequence_mempool_body(event));
        }
    }

    fn send(&mut self, topic: Topic, body: std::sync::Arc<[u8]>) {
        assert!(self.topics.contains(topic));
        let next_sequence = &mut self.sequences[topic.index()];
        let sequence = *next_sequence;
        *next_sequence = sequence.wrapping_add(1);
        match self.messages.try_send(Message {
            topic,
            body,
            sequence,
        }) {
            Ok(())
            | Err(
                tokio::sync::mpsc::error::TrySendError::Full(_)
                | tokio::sync::mpsc::error::TrySendError::Closed(_),
            ) => {}
        }
    }
}

fn channel(topics: TopicSet, clock: fn() -> u64) -> (MessageSender, MessageReceiver) {
    let (sender, receiver) = tokio::sync::mpsc::channel(MESSAGE_CHANNEL_CAPACITY);
    (
        MessageSender {
            messages: sender,
            topics,
            sequences: [0; Topic::ALL.len()],
            clock,
            has_left_initial_download: false,
        },
        MessageReceiver {
            messages: receiver,
            sequences: [0; Topic::ALL.len()],
        },
    )
}

struct Received {
    message: Message,
    missed: u32,
}

struct MessageReceiver {
    messages: tokio::sync::mpsc::Receiver<Message>,
    sequences: [u32; Topic::ALL.len()],
}

impl MessageReceiver {
    fn poll_recv(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Received>> {
        self.messages.poll_recv(context).map(|received| {
            let message = received?;
            let next_sequence = &mut self.sequences[message.topic.index()];
            let missed = message.sequence.wrapping_sub(*next_sequence);
            *next_sequence = message.sequence.wrapping_add(1);
            Some(Received { message, missed })
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcPath(std::path::PathBuf);

impl IpcPath {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Option<IpcPath> {
        let path = path.into();
        let raw = path.as_os_str().as_encoded_bytes();
        let file_name = path.file_name()?.as_encoded_bytes();
        let names_a_file = raw.ends_with(file_name) && !raw.contains(&0);
        let has_libzmq_meaning = raw.starts_with(b"@") || raw.starts_with(b"*");
        (names_a_file && !has_libzmq_meaning).then_some(IpcPath(path))
    }

    pub fn as_path(&self) -> &std::path::Path {
        &self.0
    }

    fn canonicalize(&self) -> Result<IpcPath, std::io::Error> {
        let file_name = self.0.file_name().expect("an IPC path names a file");
        let parent = match self.0.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            Some(_) | None => std::path::Path::new("."),
        };
        let canonical = std::fs::canonicalize(parent)?.join(file_name);
        assert!(canonical.is_absolute());
        Ok(IpcPath(canonical))
    }
}

impl std::fmt::Display for IpcPath {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "ipc://{}", self.0.display())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointAddress {
    Tcp(std::net::SocketAddr),
    Ipc(IpcPath),
}

impl EndpointAddress {
    pub fn uri(&self) -> String {
        match self {
            EndpointAddress::Tcp(address) => format!("tcp://{address}"),
            EndpointAddress::Ipc(path) => path.to_string(),
        }
    }

    pub fn is_ephemeral(&self) -> bool {
        match self {
            EndpointAddress::Tcp(address) => address.port() == 0,
            EndpointAddress::Ipc(_) => false,
        }
    }

    pub fn tcp(&self) -> Option<std::net::SocketAddr> {
        match self {
            EndpointAddress::Tcp(address) => Some(*address),
            EndpointAddress::Ipc(_) => None,
        }
    }

    fn canonicalize(&self) -> Result<EndpointAddress, std::io::Error> {
        match self {
            EndpointAddress::Tcp(address) => Ok(EndpointAddress::Tcp(*address)),
            EndpointAddress::Ipc(path) => path.canonicalize().map(EndpointAddress::Ipc),
        }
    }
}

impl std::fmt::Display for EndpointAddress {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EndpointAddress::Tcp(address) => write!(formatter, "{address}"),
            EndpointAddress::Ipc(path) => write!(formatter, "{path}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HighWaterMark(u32);

impl HighWaterMark {
    pub const MIN: HighWaterMark = HighWaterMark(1);

    pub const MAX: HighWaterMark = HighWaterMark(100_000);

    pub const DEFAULT: HighWaterMark = HighWaterMark(1_000);

    pub const fn new(count: u32) -> Option<HighWaterMark> {
        if count >= HighWaterMark::MIN.0 && count <= HighWaterMark::MAX.0 {
            Some(HighWaterMark(count))
        } else {
            None
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl Default for HighWaterMark {
    fn default() -> Self {
        HighWaterMark::DEFAULT
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TopicHwm {
    pub rawblock: HighWaterMark,
    pub hashblock: HighWaterMark,
    pub rawtx: HighWaterMark,
    pub hashtx: HighWaterMark,
    pub sequence: HighWaterMark,
}

impl TopicHwm {
    pub const fn get(self, topic: Topic) -> HighWaterMark {
        match topic {
            Topic::RawBlock => self.rawblock,
            Topic::HashBlock => self.hashblock,
            Topic::RawTx => self.rawtx,
            Topic::HashTx => self.hashtx,
            Topic::Sequence => self.sequence,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    topic: Topic,
    address: EndpointAddress,
    hwm: HighWaterMark,
}

impl Notification {
    pub const fn topic(&self) -> Topic {
        self.topic
    }

    pub fn address(&self) -> &EndpointAddress {
        &self.address
    }

    pub const fn hwm(&self) -> HighWaterMark {
        self.hwm
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notifications {
    entries: Vec<Notification>,
}

impl Notifications {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    #[must_use]
    pub fn with(mut self, topic: Topic, address: EndpointAddress, hwm: HighWaterMark) -> Self {
        assert!(!address.is_ephemeral());
        assert!(self.entries.len() < ENDPOINTS_MAX);
        assert!(
            !self
                .entries
                .iter()
                .any(|entry| entry.topic == topic && entry.address == address)
        );
        self.entries.push(Notification {
            topic,
            address,
            hwm,
        });
        self.entries.sort_by_key(|entry| entry.topic.index());
        assert!(self.entries.len() <= ENDPOINTS_MAX);
        self
    }

    pub fn len(&self) -> usize {
        assert!(self.entries.len() <= ENDPOINTS_MAX);
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Notification> + '_ {
        assert!(self.entries.len() <= ENDPOINTS_MAX);
        self.entries.iter()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Addresses {
    pub rawblock: Vec<EndpointAddress>,
    pub hashblock: Vec<EndpointAddress>,
    pub rawtx: Vec<EndpointAddress>,
    pub hashtx: Vec<EndpointAddress>,
    pub sequence: Vec<EndpointAddress>,
    pub hwm: TopicHwm,
}

impl Addresses {
    fn for_topic(&self, topic: Topic) -> &[EndpointAddress] {
        match topic {
            Topic::RawBlock => &self.rawblock,
            Topic::HashBlock => &self.hashblock,
            Topic::RawTx => &self.rawtx,
            Topic::HashTx => &self.hashtx,
            Topic::Sequence => &self.sequence,
        }
    }

    pub fn is_empty(&self) -> bool {
        Topic::ALL
            .into_iter()
            .all(|topic| self.for_topic(topic).is_empty())
    }
}

fn plan_endpoints(addresses: &Addresses) -> Result<Vec<(EndpointAddress, TopicSet)>, BindError> {
    let mut endpoints: Vec<(EndpointAddress, TopicSet)> = Vec::new();
    for topic in Topic::ALL {
        let topic_addresses = addresses.for_topic(topic);
        assert!(topic_addresses.len() <= ENDPOINTS_PER_TOPIC_MAX);
        for address in topic_addresses {
            let canonical = address.canonicalize().map_err(|error| BindError {
                address: address.clone(),
                error,
            })?;
            let shared = endpoints
                .iter_mut()
                .find(|(planned, _)| *planned == canonical && !canonical.is_ephemeral());
            match shared {
                Some((_, topics)) => *topics = topics.with(topic),
                None => endpoints.push((canonical, TopicSet::only(topic))),
            }
        }
    }
    assert!(endpoints.len() <= ENDPOINTS_MAX);
    Ok(endpoints)
}

#[derive(Debug)]
pub struct BindError {
    address: EndpointAddress,
    error: std::io::Error,
}

impl std::fmt::Display for BindError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.address, self.error)
    }
}

enum EndpointListener {
    Tcp(tokio::net::TcpListener),
    Unix(tokio::net::UnixListener),
}

fn remove_stale_socket(path: &std::path::Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::FileTypeExt;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "path exists and is not a unix socket",
        ));
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "unix socket is already in use",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

struct Endpoint {
    listener: EndpointListener,
    address: EndpointAddress,
    topics: TopicSet,
}

impl Endpoint {
    fn bind(address: EndpointAddress, topics: TopicSet) -> Result<Self, std::io::Error> {
        assert!(topics.iter().next().is_some());
        match address {
            EndpointAddress::Tcp(tcp_address) => {
                let socket = crate::http::bind(tcp_address)?;
                socket.set_keepalive(true)?;
                let listener = socket.listen(LISTEN_BACKLOG)?;
                let bound = listener.local_addr()?;
                assert_ne!(bound.port(), 0);
                Ok(Self {
                    listener: EndpointListener::Tcp(listener),
                    address: EndpointAddress::Tcp(bound),
                    topics,
                })
            }
            EndpointAddress::Ipc(path) => {
                remove_stale_socket(path.as_path())?;
                let listener = tokio::net::UnixListener::bind(path.as_path())?;
                Ok(Self {
                    listener: EndpointListener::Unix(listener),
                    address: EndpointAddress::Ipc(path),
                    topics,
                })
            }
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if let EndpointAddress::Ipc(path) = &self.address {
            let _ = std::fs::remove_file(path.as_path());
        }
    }
}

pub fn bind(
    addresses: Addresses,
    clock: fn() -> u64,
) -> Result<Option<(MessageSender, Publisher)>, BindError> {
    let mut endpoints = Vec::new();
    let mut topics: Option<TopicSet> = None;
    for (address, endpoint_topics) in plan_endpoints(&addresses)? {
        let endpoint = Endpoint::bind(address.clone(), endpoint_topics)
            .map_err(|error| BindError { address, error })?;
        endpoints.push(endpoint);
        topics = Some(match topics {
            Some(topics) => endpoint_topics.iter().fold(topics, TopicSet::with),
            None => endpoint_topics,
        });
    }
    assert!(endpoints.len() <= ENDPOINTS_MAX);
    Ok(topics.map(|topics| {
        let (sender, receiver) = channel(topics, clock);
        (sender, Publisher::new(endpoints, receiver, addresses.hwm))
    }))
}

pub struct Publisher {
    endpoints: Vec<Endpoint>,
    hwm: TopicHwm,
    messages: MessageReceiver,
    subscribers: Vec<Subscriber>,
    accept_wait: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    accept_failure_throttle: FailureLogThrottle,
    drop_logs: [[DropLog; DropReason::ALL.len()]; Topic::ALL.len()],
    drop_flush_wait: Option<DropFlushWait>,
    is_saturated: bool,
}

impl Publisher {
    fn new(endpoints: Vec<Endpoint>, messages: MessageReceiver, hwm: TopicHwm) -> Self {
        assert!(endpoints.len() <= ENDPOINTS_MAX);
        Self {
            endpoints,
            hwm,
            messages,
            subscribers: Vec::new(),
            accept_wait: None,
            accept_failure_throttle: FailureLogThrottle::default(),
            drop_logs: Default::default(),
            drop_flush_wait: None,
            is_saturated: false,
        }
    }

    pub fn addresses(&self) -> impl Iterator<Item = (Topic, &EndpointAddress)> {
        Topic::ALL.into_iter().flat_map(|topic| {
            self.endpoints.iter().filter_map(move |endpoint| {
                endpoint
                    .topics
                    .contains(topic)
                    .then_some((topic, &endpoint.address))
            })
        })
    }

    pub fn notifications(&self) -> Notifications {
        let mut notifications = Notifications::new();
        for (topic, address) in self.addresses() {
            notifications = notifications.with(topic, address.clone(), self.hwm.get(topic));
        }
        assert!(notifications.len() <= ENDPOINTS_MAX);
        notifications
    }

    pub async fn serve<E>(
        mut self,
        metrics: &crate::metrics::Metrics,
        mut on_log: impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<std::convert::Infallible, E> {
        std::future::poll_fn(|context| match self.poll(context, metrics, &mut on_log) {
            Ok(()) => std::task::Poll::Pending,
            Err(error) => std::task::Poll::Ready(Err(error)),
        })
        .await
    }

    fn poll<E>(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        self.poll_accept(context, metrics, on_log)?;
        let mut exhausted = true;
        for _ in 0..MESSAGES_PER_POLL_MAX {
            self.poll_subscribers(context, metrics, on_log)?;
            match self.messages.poll_recv(context) {
                std::task::Poll::Ready(Some(received)) => {
                    self.publish(&received, metrics, on_log)?;
                }
                std::task::Poll::Ready(None) | std::task::Poll::Pending => {
                    exhausted = false;
                    break;
                }
            }
        }
        self.poll_drop_flush(context, on_log)?;
        if exhausted {
            context.waker().wake_by_ref();
        }
        Ok(())
    }

    fn poll_accept<E>(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.accept_wait.is_none() && self.accept_ready(context, metrics).is_err() {
            self.record_accept_error(metrics, on_log)?;
        }
        if let Some(wait) = &mut self.accept_wait
            && wait.as_mut().poll(context).is_ready()
        {
            self.accept_wait = None;
            context.waker().wake_by_ref();
        }
        Ok(())
    }

    fn record_accept_error<E>(
        &mut self,
        metrics: &crate::metrics::Metrics,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        metrics.zmq_failed(Failure::Accept);
        self.accept_wait = Some(Box::pin(tokio::time::sleep(crate::http::ACCEPT_ERROR_WAIT)));
        if self
            .accept_failure_throttle
            .should_emit(tokio::time::Instant::now())
        {
            on_log(&crate::logging::Event::ZmqFailure {
                kind: Failure::Accept,
            })?;
        }
        Ok(())
    }

    fn accept_ready(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
    ) -> Result<(), std::io::Error> {
        assert!(self.endpoints.len() <= ENDPOINTS_MAX);
        assert!(self.subscribers.len() <= SUBSCRIBERS_MAX);
        let mut attempts = 0;
        for endpoint in &self.endpoints {
            while self.subscribers.len() < SUBSCRIBERS_MAX && attempts < SUBSCRIBERS_MAX {
                match &endpoint.listener {
                    EndpointListener::Tcp(listener) => match listener.poll_accept(context) {
                        std::task::Poll::Ready(accepted) => {
                            attempts += 1;
                            let (stream, _) = accepted?;
                            if stream.set_nodelay(true).is_ok() {
                                self.subscribers.push(Subscriber::new(
                                    SubscriberStream::Tcp(stream),
                                    endpoint.topics,
                                ));
                            } else {
                                metrics.zmq_failed(Failure::Io);
                            }
                        }
                        std::task::Poll::Pending => break,
                    },
                    EndpointListener::Unix(listener) => match listener.poll_accept(context) {
                        std::task::Poll::Ready(accepted) => {
                            attempts += 1;
                            let (stream, _) = accepted?;
                            self.subscribers.push(Subscriber::new(
                                SubscriberStream::Unix(stream),
                                endpoint.topics,
                            ));
                        }
                        std::task::Poll::Pending => break,
                    },
                }
            }
        }
        if attempts == SUBSCRIBERS_MAX && self.subscribers.len() < SUBSCRIBERS_MAX {
            context.waker().wake_by_ref();
        }
        assert!(self.subscribers.len() <= SUBSCRIBERS_MAX);
        Ok(())
    }

    fn poll_subscribers<E>(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let count_before = self.subscribers.len();
        self.subscribers
            .retain_mut(|subscriber| match subscriber.poll(context, metrics) {
                Ok(()) => true,
                Err(CloseReason::Clean | CloseReason::Protocol) => false,
                Err(CloseReason::Failure(failure)) => {
                    metrics.zmq_failed(failure);
                    false
                }
            });
        assert!(self.subscribers.len() <= SUBSCRIBERS_MAX);
        if count_before == SUBSCRIBERS_MAX && self.subscribers.len() != count_before {
            context.waker().wake_by_ref();
        }
        metrics.set_zmq_connections(self.subscribers.len());
        if self.subscribers.len() == SUBSCRIBERS_MAX {
            if !self.is_saturated {
                self.is_saturated = true;
                assert_eq!(self.subscribers.len(), SUBSCRIBERS_MAX_NON_ZERO.get());
                on_log(&crate::logging::Event::ZmqSaturated {
                    limit: SUBSCRIBERS_MAX_NON_ZERO,
                })?;
            }
        } else {
            self.is_saturated = false;
        }
        for topic in Topic::ALL {
            let count = self
                .subscribers
                .iter()
                .filter(|subscriber| subscriber.is_subscribed(topic))
                .count();
            metrics.set_zmq_subscribers(topic, count);
        }
        Ok(())
    }

    fn publish<E>(
        &mut self,
        received: &Received,
        metrics: &crate::metrics::Metrics,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        assert!(self.subscribers.len() <= SUBSCRIBERS_MAX);
        let message = &received.message;
        let topic_hwm = self.hwm.get(message.topic).get();
        let mut encoded: Option<EncodedMessage> = None;
        let mut channel_dropped = 0u64;
        let mut queue_dropped = 0u64;
        for subscriber in &mut self.subscribers {
            let queued = subscriber.queued_count(message.topic);
            assert!(queued <= topic_hwm);
            if subscriber.is_subscribed(message.topic) {
                metrics.zmq_messages_dropped(message.topic, received.missed);
                channel_dropped = channel_dropped
                    .checked_add(u64::from(received.missed))
                    .expect("channel drops bounded by SUBSCRIBERS_MAX * u32::MAX");
                if queued < topic_hwm {
                    let encoded = encoded.get_or_insert_with(|| encode_message(message));
                    subscriber.push_message(encoded.clone());
                } else {
                    metrics.zmq_messages_dropped(message.topic, 1);
                    queue_dropped = queue_dropped
                        .checked_add(1)
                        .expect("queue drops bounded by SUBSCRIBERS_MAX");
                }
            }
            assert!(subscriber.queued_count(message.topic) <= topic_hwm);
        }
        let subscribers_count = u64::try_from(self.subscribers.len()).unwrap();
        assert!(channel_dropped <= u64::from(received.missed) * subscribers_count);
        assert!(queue_dropped <= subscribers_count);
        let channel_dropped = std::num::NonZeroU64::new(channel_dropped);
        let queue_dropped = std::num::NonZeroU64::new(queue_dropped);
        if channel_dropped.is_some() || queue_dropped.is_some() {
            let now = tokio::time::Instant::now();
            if let Some(dropped) = channel_dropped {
                self.record_drop(message.topic, DropReason::Channel, dropped, now, on_log)?;
            }
            if let Some(dropped) = queue_dropped {
                self.record_drop(message.topic, DropReason::Queue, dropped, now, on_log)?;
            }
        }
        Ok(())
    }

    fn record_drop<E>(
        &mut self,
        topic: Topic,
        reason: DropReason,
        count: std::num::NonZeroU64,
        now: tokio::time::Instant,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        assert!(topic.index() < self.drop_logs.len());
        assert!(reason.index() < self.drop_logs[topic.index()].len());
        let slot = &mut self.drop_logs[topic.index()][reason.index()];
        match slot.plan_record(count, now) {
            DropLogAction::Emit { dropped, next } => {
                on_log(&crate::logging::Event::ZmqDropped {
                    topic,
                    reason,
                    dropped,
                })?;
                *slot = next;
                assert!(matches!(*slot, DropLog::Quiet { .. }));
            }
            DropLogAction::Suppress { next } => {
                *slot = next;
                assert!(matches!(*slot, DropLog::Pending { .. }));
            }
        }
        Ok(())
    }

    fn flush_due_drops<E>(
        &mut self,
        now: tokio::time::Instant,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        assert!(!DROP_LOG_INTERVAL.is_zero());
        for topic in Topic::ALL {
            for reason in DropReason::ALL {
                let slot = &mut self.drop_logs[topic.index()][reason.index()];
                if let Some((dropped, next)) = slot.plan_flush(now) {
                    on_log(&crate::logging::Event::ZmqDropped {
                        topic,
                        reason,
                        dropped,
                    })?;
                    *slot = next;
                    assert!(matches!(*slot, DropLog::Quiet { .. }));
                }
            }
        }
        Ok(())
    }

    fn next_drop_flush_deadline(&self) -> Option<tokio::time::Instant> {
        let mut earliest: Option<tokio::time::Instant> = None;
        for topic_logs in &self.drop_logs {
            for slot in topic_logs {
                if let Some(deadline) = slot.pending_deadline() {
                    earliest = Some(match earliest {
                        Some(current) => current.min(deadline),
                        None => deadline,
                    });
                }
            }
        }
        earliest
    }

    fn poll_drop_flush<E>(
        &mut self,
        context: &mut std::task::Context<'_>,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let Some(mut deadline) = self.next_drop_flush_deadline() else {
            self.drop_flush_wait = None;
            return Ok(());
        };
        let now = tokio::time::Instant::now();
        if now >= deadline {
            self.flush_due_drops(now, on_log)?;
            let Some(next_deadline) = self.next_drop_flush_deadline() else {
                self.drop_flush_wait = None;
                return Ok(());
            };
            assert!(next_deadline > now);
            deadline = next_deadline;
        }
        let needs_arm = self
            .drop_flush_wait
            .as_ref()
            .is_none_or(|wait| wait.deadline != deadline);
        if needs_arm {
            self.drop_flush_wait = Some(DropFlushWait {
                deadline,
                sleep: Box::pin(tokio::time::sleep_until(deadline)),
            });
        }
        let wait = self
            .drop_flush_wait
            .as_mut()
            .expect("drop flush wait armed above");
        if wait.sleep.as_mut().poll(context).is_ready() {
            self.drop_flush_wait = None;
            context.waker().wake_by_ref();
        }
        Ok(())
    }
}

enum CloseReason {
    Clean,
    Protocol,
    Failure(Failure),
}

enum SubscriberTimeout {
    Handshake(std::pin::Pin<Box<tokio::time::Sleep>>),
    Unsubscribed(std::pin::Pin<Box<tokio::time::Sleep>>),
    Subscribed,
}

enum WritePayload {
    Control(Vec<u8>),
    Message(EncodedMessage),
}

struct Write {
    payload: WritePayload,
    written: usize,
}

enum SubscriberStream {
    Tcp(tokio::net::TcpStream),
    Unix(tokio::net::UnixStream),
}

impl tokio::io::AsyncRead for SubscriberStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            SubscriberStream::Tcp(stream) => std::pin::Pin::new(stream).poll_read(context, buffer),
            SubscriberStream::Unix(stream) => std::pin::Pin::new(stream).poll_read(context, buffer),
        }
    }
}

impl tokio::io::AsyncWrite for SubscriberStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            SubscriberStream::Tcp(stream) => std::pin::Pin::new(stream).poll_write(context, buffer),
            SubscriberStream::Unix(stream) => {
                std::pin::Pin::new(stream).poll_write(context, buffer)
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            SubscriberStream::Tcp(stream) => std::pin::Pin::new(stream).poll_flush(context),
            SubscriberStream::Unix(stream) => std::pin::Pin::new(stream).poll_flush(context),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            SubscriberStream::Tcp(stream) => std::pin::Pin::new(stream).poll_shutdown(context),
            SubscriberStream::Unix(stream) => std::pin::Pin::new(stream).poll_shutdown(context),
        }
    }
}

struct Subscriber {
    stream: SubscriberStream,
    topics: TopicSet,
    session: Session,
    timeout: SubscriberTimeout,
    write: Option<Write>,
    queue: std::collections::VecDeque<EncodedMessage>,
    queued_by_topic: [u32; Topic::ALL.len()],
}

impl Subscriber {
    fn new(stream: SubscriberStream, topics: TopicSet) -> Self {
        assert!(topics.iter().next().is_some());
        Self {
            stream,
            topics,
            session: Session::new(),
            timeout: SubscriberTimeout::Handshake(Box::pin(tokio::time::sleep(HANDSHAKE_TIMEOUT))),
            write: None,
            queue: std::collections::VecDeque::new(),
            queued_by_topic: [0; Topic::ALL.len()],
        }
    }

    fn queued_count(&self, topic: Topic) -> u32 {
        self.queued_by_topic[topic.index()]
    }

    fn push_message(&mut self, message: EncodedMessage) {
        assert!(!message.bytes.is_empty());
        let count = &mut self.queued_by_topic[message.topic.index()];
        assert!(*count < HighWaterMark::MAX.get());
        *count += 1;
        self.queue.push_back(message);
        debug_assert_eq!(
            self.queue.len(),
            self.queued_by_topic
                .iter()
                .map(|&n| n as usize)
                .sum::<usize>()
        );
    }

    fn pop_message(&mut self) -> Option<EncodedMessage> {
        let message = self.queue.pop_front()?;
        assert!(!message.bytes.is_empty());
        let count = &mut self.queued_by_topic[message.topic.index()];
        assert!(*count > 0);
        *count -= 1;
        debug_assert_eq!(
            self.queue.len(),
            self.queued_by_topic
                .iter()
                .map(|&n| n as usize)
                .sum::<usize>()
        );
        Some(message)
    }

    fn is_subscribed(&self, topic: Topic) -> bool {
        self.topics.contains(topic) && self.session.is_subscribed(topic)
    }

    fn has_subscription(&self) -> bool {
        self.topics
            .iter()
            .any(|topic| self.session.is_subscribed(topic))
    }

    fn poll(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
    ) -> Result<(), CloseReason> {
        if !self.session.is_active() {
            let SubscriberTimeout::Handshake(deadline) = &mut self.timeout else {
                unreachable!("inactive session must hold a handshake timeout");
            };
            if deadline.as_mut().poll(context).is_ready() {
                return Err(CloseReason::Failure(Failure::Timeout));
            }
        }
        self.poll_read(context)?;
        if self.session.is_active() {
            if self.has_subscription() {
                self.timeout = SubscriberTimeout::Subscribed;
            } else {
                let deadline = match &mut self.timeout {
                    SubscriberTimeout::Unsubscribed(deadline) => deadline,
                    timeout @ (SubscriberTimeout::Handshake(_) | SubscriberTimeout::Subscribed) => {
                        *timeout = SubscriberTimeout::Unsubscribed(Box::pin(tokio::time::sleep(
                            UNSUBSCRIBED_TIMEOUT,
                        )));
                        let SubscriberTimeout::Unsubscribed(deadline) = timeout else {
                            unreachable!();
                        };
                        deadline
                    }
                };
                if deadline.as_mut().poll(context).is_ready() {
                    return Err(CloseReason::Failure(Failure::Timeout));
                }
            }
        }
        self.poll_write(context, metrics)
    }

    fn poll_read(&mut self, context: &mut std::task::Context<'_>) -> Result<(), CloseReason> {
        use tokio::io::AsyncRead;

        for _ in 0..READS_PER_POLL_MAX {
            let mut bytes = [0u8; READ_LENGTH];
            let mut buffer = tokio::io::ReadBuf::new(&mut bytes);
            match std::pin::Pin::new(&mut self.stream).poll_read(context, &mut buffer) {
                std::task::Poll::Ready(Ok(())) if !buffer.filled().is_empty() => {
                    self.session
                        .receive(buffer.filled())
                        .map_err(|_| CloseReason::Protocol)?;
                }
                std::task::Poll::Ready(Ok(())) => return Err(CloseReason::Clean),
                std::task::Poll::Ready(Err(_)) => return Err(CloseReason::Failure(Failure::Io)),
                std::task::Poll::Pending => return Ok(()),
            }
        }
        context.waker().wake_by_ref();
        Ok(())
    }

    fn poll_write(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
    ) -> Result<(), CloseReason> {
        use tokio::io::AsyncWrite;

        for _ in 0..WRITES_PER_POLL_MAX {
            if self.write.is_none() {
                self.write = self.next_write();
            }
            let Some(write) = &mut self.write else {
                return Ok(());
            };
            let bytes: &[u8] = match &write.payload {
                WritePayload::Control(bytes) => bytes,
                WritePayload::Message(message) => &message.bytes,
            };
            assert!(write.written < bytes.len());
            match std::pin::Pin::new(&mut self.stream).poll_write(context, &bytes[write.written..])
            {
                std::task::Poll::Ready(Ok(0) | Err(_)) => {
                    return Err(CloseReason::Failure(Failure::Io));
                }
                std::task::Poll::Ready(Ok(count)) => {
                    assert!(count <= bytes.len() - write.written);
                    write.written += count;
                    if write.written == bytes.len() {
                        if let WritePayload::Message(message) = &write.payload {
                            metrics.zmq_message_sent(message.topic);
                        }
                        self.write = None;
                    }
                }
                std::task::Poll::Pending => return Ok(()),
            }
        }
        context.waker().wake_by_ref();
        Ok(())
    }

    fn next_write(&mut self) -> Option<Write> {
        let payload = if self.session.output.is_empty() {
            WritePayload::Message(self.pop_message()?)
        } else {
            WritePayload::Control(std::mem::take(&mut self.session.output))
        };
        Some(Write {
            payload,
            written: 0,
        })
    }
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

#[derive(Clone, Debug, PartialEq, Eq)]
enum Phase {
    Greeting,
    Ready,
    Active { subscriptions: Vec<Vec<u8>> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Session {
    phase: Phase,
    input: Vec<u8>,
    output: Vec<u8>,
}

impl Session {
    fn new() -> Self {
        Self {
            phase: Phase::Greeting,
            input: Vec::new(),
            output: encode_greeting().to_vec(),
        }
    }

    fn is_active(&self) -> bool {
        match self.phase {
            Phase::Greeting | Phase::Ready => false,
            Phase::Active { .. } => true,
        }
    }

    fn is_subscribed(&self, topic: Topic) -> bool {
        match &self.phase {
            Phase::Greeting | Phase::Ready => false,
            Phase::Active { subscriptions } => subscriptions
                .iter()
                .any(|prefix| topic.name().as_bytes().starts_with(prefix)),
        }
    }

    fn receive(&mut self, bytes: &[u8]) -> Result<(), ProtocolError> {
        assert!(bytes.len() <= READ_LENGTH);
        self.input.extend_from_slice(bytes);
        let mut input_length = self.input.len();
        while self.step()? {
            assert!(self.input.len() < input_length);
            input_length = self.input.len();
        }
        assert!(self.input.len() < FRAME_HEAD_LENGTH_MAX + FRAME_BODY_LENGTH_MAX);
        Ok(())
    }

    fn step(&mut self) -> Result<bool, ProtocolError> {
        match &mut self.phase {
            Phase::Greeting => {
                let Some(greeting) = self.input.first_chunk() else {
                    return Ok(false);
                };
                parse_greeting(greeting)?;
                self.input.drain(..GREETING_LENGTH);
                encode_ready(&mut self.output);
                self.phase = Phase::Ready;
            }
            Phase::Ready => {
                let Some(frame) = take_frame(&mut self.input)? else {
                    return Ok(false);
                };
                parse_ready(&frame)?;
                self.phase = Phase::Active {
                    subscriptions: Vec::new(),
                };
            }
            Phase::Active { subscriptions } => {
                let Some(frame) = take_frame(&mut self.input)? else {
                    return Ok(false);
                };
                match parse_client_frame(&frame)? {
                    ClientAction::Subscribe(prefix) => {
                        if !subscriptions.iter().any(|known| known == prefix) {
                            if subscriptions.len() == SUBSCRIPTIONS_MAX {
                                return Err(ProtocolError::TooManySubscriptions);
                            }
                            subscriptions.push(prefix.to_vec());
                        }
                    }
                    ClientAction::Cancel(prefix) => {
                        subscriptions.retain(|known| known != prefix);
                    }
                    ClientAction::Ping(ping_context) => {
                        if self.output.len() < PONG_BACKLOG_LENGTH_MAX {
                            encode_command(&mut self.output, b"\x04PONG", ping_context);
                        }
                    }
                    ClientAction::Ignore => {}
                }
            }
        }
        Ok(true)
    }
}

fn encode_greeting() -> [u8; GREETING_LENGTH] {
    let mut greeting = [0u8; GREETING_LENGTH];
    greeting[0] = 0xFF;
    greeting[9] = 0x7F;
    greeting[10] = 3;
    greeting[11] = 1;
    greeting[MECHANISM_OFFSET..AS_SERVER_OFFSET].copy_from_slice(&NULL_MECHANISM);
    greeting
}

fn parse_greeting(greeting: &[u8; GREETING_LENGTH]) -> Result<(), ProtocolError> {
    let is_valid = greeting[0] == 0xFF
        && greeting[9] == 0x7F
        && greeting[10] == 3
        && greeting[MECHANISM_OFFSET..AS_SERVER_OFFSET] == NULL_MECHANISM
        && greeting[AS_SERVER_OFFSET] == 0;
    if is_valid {
        Ok(())
    } else {
        Err(ProtocolError::InvalidGreeting)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameKind {
    Command,
    Message { has_more: bool },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Frame {
    kind: FrameKind,
    body: Vec<u8>,
}

fn take_frame(input: &mut Vec<u8>) -> Result<Option<Frame>, ProtocolError> {
    let Some((&flags, rest)) = input.split_first() else {
        return Ok(None);
    };
    if flags & FLAGS_RESERVED_MASK != 0 {
        return Err(ProtocolError::ReservedFlags);
    }
    let has_more = flags & FLAG_MORE != 0;
    let kind = if flags & FLAG_COMMAND == 0 {
        FrameKind::Message { has_more }
    } else if has_more {
        return Err(ProtocolError::InvalidCommandFlags);
    } else {
        FrameKind::Command
    };
    let (length, rest) = if flags & FLAG_LONG == 0 {
        let Some((&length, rest)) = rest.split_first() else {
            return Ok(None);
        };
        (u64::from(length), rest)
    } else {
        let Some((&length, rest)) = rest.split_first_chunk() else {
            return Ok(None);
        };
        (u64::from_be_bytes(length), rest)
    };
    let length = match usize::try_from(length) {
        Ok(length) if length <= FRAME_BODY_LENGTH_MAX => length,
        Ok(_) | Err(_) => return Err(ProtocolError::FrameTooLarge),
    };
    let Some((body, rest)) = rest.split_at_checked(length) else {
        return Ok(None);
    };
    let body = body.to_vec();
    let frame_length = input.len() - rest.len();
    input.drain(..frame_length);
    Ok(Some(Frame { kind, body }))
}

enum FrameHeader {
    Short([u8; 2]),
    Long([u8; FRAME_HEAD_LENGTH_MAX]),
}

impl FrameHeader {
    fn new(kind: FrameKind, body_length: usize) -> Self {
        let flags = match kind {
            FrameKind::Command => FLAG_COMMAND,
            FrameKind::Message { has_more: true } => FLAG_MORE,
            FrameKind::Message { has_more: false } => 0,
        };
        match u8::try_from(body_length) {
            Ok(length) => Self::Short([flags, length]),
            Err(_) => {
                let length = u64::try_from(body_length).expect("usize fits in u64");
                let mut header = [0; FRAME_HEAD_LENGTH_MAX];
                header[0] = flags | FLAG_LONG;
                header[1..].copy_from_slice(&length.to_be_bytes());
                Self::Long(header)
            }
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Short(header) => header,
            Self::Long(header) => header,
        }
    }
}

fn encode_frame(out: &mut Vec<u8>, kind: FrameKind, body: &[u8]) {
    out.extend_from_slice(FrameHeader::new(kind, body.len()).as_slice());
    out.extend_from_slice(body);
}

fn encode_command(out: &mut Vec<u8>, name: &[u8], data: &[u8]) {
    assert_eq!(name.first().copied().map(usize::from), Some(name.len() - 1));
    encode_frame(out, FrameKind::Command, &[name, data].concat());
}

fn encode_ready(out: &mut Vec<u8>) {
    encode_command(out, b"\x05READY", b"\x0bSocket-Type\0\0\0\x03PUB");
}

#[cfg(test)]
thread_local! {
    static ENCODE_MESSAGE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn encode_message(message: &Message) -> EncodedMessage {
    #[cfg(test)]
    ENCODE_MESSAGE_CALLS.with(|calls| calls.set(calls.get() + 1));
    let topic = message.topic.name().as_bytes();
    let sequence = message.sequence.to_le_bytes();
    let more = FrameKind::Message { has_more: true };
    let topic_header = FrameHeader::new(more, topic.len());
    let body_header = FrameHeader::new(more, message.body.len());
    let sequence_header = FrameHeader::new(FrameKind::Message { has_more: false }, sequence.len());
    let parts = [
        topic_header.as_slice(),
        topic,
        body_header.as_slice(),
        &message.body,
        sequence_header.as_slice(),
        &sequence,
    ];
    let total_length = parts.iter().map(|part| part.len()).sum();
    let mut bytes = std::sync::Arc::<[u8]>::from_iter(std::iter::repeat_n(0, total_length));
    let mut remaining = std::sync::Arc::get_mut(&mut bytes).expect("new wire buffer is unique");
    for part in parts {
        let (target, rest) = remaining.split_at_mut(part.len());
        target.copy_from_slice(part);
        remaining = rest;
    }
    assert!(remaining.is_empty());
    EncodedMessage {
        topic: message.topic,
        bytes,
    }
}

fn parse_command(body: &[u8]) -> Result<(&[u8], &[u8]), ProtocolError> {
    let (&name_length, rest) = body.split_first().ok_or(ProtocolError::InvalidCommand)?;
    rest.split_at_checked(usize::from(name_length))
        .ok_or(ProtocolError::InvalidCommand)
}

fn parse_property(metadata: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (&name_length, rest) = metadata.split_first()?;
    let (name, rest) = rest.split_at_checked(usize::from(name_length))?;
    let (&value_length, rest) = rest.split_first_chunk()?;
    let value_length = usize::try_from(u32::from_be_bytes(value_length)).ok()?;
    let (value, rest) = rest.split_at_checked(value_length)?;
    (!name.is_empty()).then_some((name, value, rest))
}

fn parse_ready(frame: &Frame) -> Result<(), ProtocolError> {
    if frame.kind != FrameKind::Command {
        return Err(ProtocolError::InvalidReady);
    }
    let (name, mut metadata) = parse_command(&frame.body)?;
    if name != b"READY" {
        return Err(ProtocolError::InvalidReady);
    }
    let mut has_socket_type = false;
    while !metadata.is_empty() {
        let (name, value, rest) = parse_property(metadata).ok_or(ProtocolError::InvalidReady)?;
        if name.eq_ignore_ascii_case(b"Socket-Type") {
            if value != b"SUB" && value != b"XSUB" {
                return Err(ProtocolError::InvalidSocketType);
            }
            has_socket_type = true;
        }
        metadata = rest;
    }
    if has_socket_type {
        Ok(())
    } else {
        Err(ProtocolError::InvalidSocketType)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientAction<'a> {
    Subscribe(&'a [u8]),
    Cancel(&'a [u8]),
    Ping(&'a [u8]),
    Ignore,
}

fn parse_subscription(prefix: &[u8]) -> Result<&[u8], ProtocolError> {
    if prefix.len() <= SUBSCRIPTION_LENGTH_MAX {
        Ok(prefix)
    } else {
        Err(ProtocolError::SubscriptionTooLong)
    }
}

fn parse_client_frame(frame: &Frame) -> Result<ClientAction<'_>, ProtocolError> {
    match frame.kind {
        FrameKind::Command => {
            let (name, data) = parse_command(&frame.body)?;
            match name {
                b"SUBSCRIBE" => Ok(ClientAction::Subscribe(parse_subscription(data)?)),
                b"CANCEL" => Ok(ClientAction::Cancel(parse_subscription(data)?)),
                b"PING" => match data.split_first_chunk::<2>() {
                    Some((_, context)) if context.len() <= PING_CONTEXT_LENGTH_MAX => {
                        Ok(ClientAction::Ping(context))
                    }
                    Some(_) | None => Err(ProtocolError::InvalidCommand),
                },
                b"PONG" => Ok(ClientAction::Ignore),
                _ => Err(ProtocolError::InvalidCommand),
            }
        }
        FrameKind::Message { has_more: true } => Ok(ClientAction::Ignore),
        FrameKind::Message { has_more: false } => match frame.body.split_first() {
            Some((1, prefix)) => Ok(ClientAction::Subscribe(parse_subscription(prefix)?)),
            Some((0, prefix)) => Ok(ClientAction::Cancel(parse_subscription(prefix)?)),
            Some(_) | None => Ok(ClientAction::Ignore),
        },
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    pub fn zmq(data: &[u8]) {
        let split_length = data.last().map_or(1, |byte| 1 + usize::from(*byte) % 64);
        let whole = receive_all(data, super::READ_LENGTH);
        assert_eq!(whole, receive_all(data, split_length));
        if let Ok(session) = whole {
            assert_session(session);
        }
    }

    fn receive_all(
        data: &[u8],
        read_length: usize,
    ) -> Result<super::Session, super::ProtocolError> {
        let mut session = super::Session::new();
        for bytes in data.chunks(read_length) {
            session.receive(bytes)?;
        }
        Ok(session)
    }

    fn assert_session(session: super::Session) {
        let mut output = session.output;
        let output_length_max = super::PONG_BACKLOG_LENGTH_MAX + 7 + super::PING_CONTEXT_LENGTH_MAX;
        assert!(output.len() <= output_length_max);
        assert_eq!(
            output.drain(..super::GREETING_LENGTH).as_slice(),
            super::encode_greeting()
        );
        let mut commands = Vec::new();
        while let Some(frame) = super::take_frame(&mut output).unwrap() {
            assert_eq!(frame.kind, super::FrameKind::Command);
            commands.push(super::parse_command(&frame.body).unwrap().0.to_vec());
        }
        assert!(output.is_empty());
        match session.phase {
            super::Phase::Greeting => assert!(commands.is_empty()),
            super::Phase::Ready => assert_eq!(commands, [b"READY"]),
            super::Phase::Active { subscriptions } => {
                assert_eq!(commands.remove(0), b"READY");
                assert!(commands.iter().all(|name| name == b"PONG"));
                assert!(subscriptions.len() <= super::SUBSCRIPTIONS_MAX);
                for (index, prefix) in subscriptions.iter().enumerate() {
                    assert!(prefix.len() <= super::SUBSCRIPTION_LENGTH_MAX);
                    assert!(!subscriptions[..index].contains(prefix));
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) struct Published(super::MessageReceiver);

    impl Published {
        pub(crate) fn take(&mut self) -> Option<(super::Topic, Vec<u8>, u32)> {
            let message = self.0.messages.try_recv().ok()?;
            Some((message.topic, message.body.to_vec(), message.sequence))
        }
    }

    pub(crate) fn channel(clock: fn() -> u64) -> (super::MessageSender, Published) {
        let topics = super::TopicSet::only(super::Topic::RawBlock).with(super::Topic::HashBlock);
        let (sender, receiver) = super::channel(topics, clock);
        (sender, Published(receiver))
    }

    pub(crate) fn channel_with_topics(
        topics: &[super::Topic],
        clock: fn() -> u64,
    ) -> (super::MessageSender, Published) {
        assert!(!topics.is_empty());
        let mut set = super::TopicSet::only(topics[0]);
        for &topic in &topics[1..] {
            set = set.with(topic);
        }
        let (sender, receiver) = super::channel(set, clock);
        (sender, Published(receiver))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const LOCALHOST: std::net::SocketAddr =
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

    const READY_SUB: &[u8] = b"\x04\x19\x05READY\x0bSocket-Type\0\0\0\x03SUB";

    const LAST: super::FrameKind = super::FrameKind::Message { has_more: false };

    const MORE: super::FrameKind = super::FrameKind::Message { has_more: true };

    fn command(name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        super::encode_command(&mut out, name, data);
        out
    }

    fn frame(kind: super::FrameKind, body: &[u8]) -> super::Frame {
        super::Frame {
            kind,
            body: body.to_vec(),
        }
    }

    fn ready_with(metadata: &[u8]) -> super::Frame {
        frame(
            super::FrameKind::Command,
            &[b"\x05READY".as_slice(), metadata].concat(),
        )
    }

    fn active_session() -> super::Session {
        let mut session = super::Session::new();
        session.receive(&super::encode_greeting()).unwrap();
        session.receive(READY_SUB).unwrap();
        assert!(session.is_active());
        session.output.clear();
        session
    }

    fn run(test: impl Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(test);
    }

    async fn with_metrics(test: impl AsyncFnOnce(&crate::metrics::Metrics)) {
        let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
            crate::chainparams::Network::Regtest,
            crate::chain::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        test(&crate::metrics::Metrics::from_handle(&handle)).await;
        owner.shutdown_without_flush().await.unwrap();
    }

    async fn serve_during<T>(
        publisher: super::Publisher,
        metrics: &crate::metrics::Metrics,
        client: impl Future<Output = T>,
    ) -> T {
        serve_during_with_log(publisher, metrics, |_| Ok::<(), std::io::Error>(()), client).await
    }

    async fn serve_during_with_log<T>(
        publisher: super::Publisher,
        metrics: &crate::metrics::Metrics,
        on_log: impl FnMut(&crate::logging::Event<'_>) -> Result<(), std::io::Error>,
        client: impl Future<Output = T>,
    ) -> T {
        let mut serve = std::pin::pin!(publisher.serve(metrics, on_log));
        let mut client = std::pin::pin!(client);
        std::future::poll_fn(|context| {
            if let std::task::Poll::Ready(output) = client.as_mut().poll(context) {
                return std::task::Poll::Ready(output);
            }
            match serve.as_mut().poll(context) {
                std::task::Poll::Ready(Ok(never)) => match never {},
                std::task::Poll::Ready(Err(error)) => panic!("unexpected zmq log error: {error}"),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
        .await
    }

    fn bind_both() -> (super::MessageSender, super::Publisher, std::net::SocketAddr) {
        let topics = super::TopicSet::only(super::Topic::RawBlock).with(super::Topic::HashBlock);
        let endpoint =
            super::Endpoint::bind(super::EndpointAddress::Tcp(LOCALHOST), topics).unwrap();
        let address = endpoint.address.tcp().unwrap();
        let (sender, receiver) = super::channel(topics, || 0);
        let publisher = super::Publisher::new(vec![endpoint], receiver, super::TopicHwm::default());
        (sender, publisher, address)
    }

    fn metric(metrics: &crate::metrics::Metrics, name: &str, topic: &str) -> u64 {
        let prefix = format!("elo_zmq_{name}{{topic=\"{topic}\"}} ");
        let text = metrics.text();
        let value = text.lines().find_map(|line| line.strip_prefix(&prefix));
        value.unwrap().parse().unwrap()
    }

    fn connections_metric(metrics: &crate::metrics::Metrics) -> u64 {
        let text = metrics.text();
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix("elo_zmq_connections "));
        value.unwrap().parse().unwrap()
    }

    fn failure_metric(metrics: &crate::metrics::Metrics, kind: &str) -> u64 {
        let prefix = format!("elo_zmq_failures_total{{kind=\"{kind}\"}} ");
        let text = metrics.text();
        let value = text.lines().find_map(|line| line.strip_prefix(&prefix));
        value.unwrap().parse().unwrap()
    }

    async fn connect_ready(address: std::net::SocketAddr) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let mut greeting = [0; super::GREETING_LENGTH];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(super::parse_greeting(&greeting), Ok(()));
        stream.write_all(&super::encode_greeting()).await.unwrap();
        stream.write_all(READY_SUB).await.unwrap();
        assert_eq!(
            read_frame(&mut stream).await,
            ready_with(b"\x0bSocket-Type\0\0\0\x03PUB")
        );
        ping(&mut stream).await;
        stream
    }

    async fn read_frame(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> super::Frame {
        let mut bytes = vec![stream.read_u8().await.unwrap()];
        let length = if bytes[0] & super::FLAG_LONG == 0 {
            usize::from(stream.read_u8().await.unwrap())
        } else {
            usize::try_from(stream.read_u64().await.unwrap()).unwrap()
        };
        let kind = match bytes[0] & !super::FLAG_LONG {
            0 => LAST,
            super::FLAG_MORE => MORE,
            super::FLAG_COMMAND => super::FrameKind::Command,
            flags => panic!("flags {flags:#x}"),
        };
        bytes.resize(length, 0);
        stream.read_exact(&mut bytes).await.unwrap();
        super::Frame { kind, body: bytes }
    }

    async fn read_message(
        stream: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> (String, Vec<u8>, u32) {
        let topic = read_frame(stream).await;
        let body = read_frame(stream).await;
        let sequence = read_frame(stream).await;
        assert_eq!([topic.kind, body.kind, sequence.kind], [MORE, MORE, LAST]);
        (
            String::from_utf8(topic.body).unwrap(),
            body.body,
            u32::from_le_bytes(sequence.body.try_into().unwrap()),
        )
    }

    async fn ping(stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin)) {
        stream
            .write_all(&command(b"\x04PING", b"\0\0barrier"))
            .await
            .unwrap();
        assert_eq!(
            read_frame(stream).await,
            frame(super::FrameKind::Command, b"\x04PONGbarrier")
        );
    }

    async fn subscribe(address: std::net::SocketAddr, prefix: &[u8]) -> tokio::net::TcpStream {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.set_nodelay(true).unwrap();
        subscribe_stream(&mut stream, prefix).await;
        stream
    }

    async fn subscribe_ipc(path: &std::path::Path, prefix: &[u8]) -> tokio::net::UnixStream {
        let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
        subscribe_stream(&mut stream, prefix).await;
        stream
    }

    async fn subscribe_stream(
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        prefix: &[u8],
    ) {
        let mut greeting = [0; super::GREETING_LENGTH];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(super::parse_greeting(&greeting), Ok(()));
        stream.write_all(&super::encode_greeting()).await.unwrap();
        stream.write_all(READY_SUB).await.unwrap();
        assert_eq!(
            read_frame(stream).await,
            ready_with(b"\x0bSocket-Type\0\0\0\x03PUB")
        );
        stream
            .write_all(&command(b"\x09SUBSCRIBE", prefix))
            .await
            .unwrap();
        ping(stream).await;
    }

    fn body(byte: u8, length: usize) -> std::sync::Arc<[u8]> {
        std::sync::Arc::from(vec![byte; length])
    }

    #[test]
    fn greeting_is_zmtp_3_1_null_and_malformed_greetings_are_rejected() {
        let good = super::encode_greeting();
        assert_eq!(good[..16], *b"\xff\0\0\0\0\0\0\0\0\x7f\x03\x01NULL");
        assert_eq!(good[16..], [0; 48]);
        assert_eq!(super::parse_greeting(&good), Ok(()));

        let mut libzmq = good;
        libzmq[8] = 1;
        libzmq[11] = 0;
        assert_eq!(super::parse_greeting(&libzmq), Ok(()));

        for (index, value) in [(0, 0), (9, 0), (10, 2), (12, b'P'), (31, 1), (32, 1)] {
            let mut bad = good;
            bad[index] = value;
            assert_eq!(
                super::parse_greeting(&bad),
                Err(super::ProtocolError::InvalidGreeting),
                "{index}"
            );
        }
    }

    #[test]
    fn frames_round_trip_and_wait_for_their_last_byte() {
        for kind in [super::FrameKind::Command, MORE, LAST] {
            for (length, head_length) in [(0, 2), (255, 2), (256, 9), (4_096, 9)] {
                let expected = frame(kind, &vec![0xAB; length]);
                let mut bytes = Vec::new();
                super::encode_frame(&mut bytes, kind, &expected.body);
                assert_eq!(bytes.len(), head_length + length);

                for cut in [0, 1, head_length - 1, bytes.len() - 1] {
                    let mut part = bytes[..cut].to_vec();
                    assert_eq!(super::take_frame(&mut part), Ok(None));
                    assert_eq!(part, bytes[..cut]);
                }
                bytes.push(0x77);
                assert_eq!(super::take_frame(&mut bytes), Ok(Some(expected)));
                assert_eq!(bytes, [0x77]);
            }
        }
    }

    #[test]
    fn frames_with_bad_flags_or_a_large_body_are_rejected() {
        let mut too_large = vec![super::FLAG_LONG];
        too_large.extend_from_slice(&4_097u64.to_be_bytes());
        for (mut bytes, error) in [
            (vec![0x08], super::ProtocolError::ReservedFlags),
            (vec![0x80], super::ProtocolError::ReservedFlags),
            (vec![0x05], super::ProtocolError::InvalidCommandFlags),
            (too_large, super::ProtocolError::FrameTooLarge),
            (vec![0x02; 9], super::ProtocolError::FrameTooLarge),
        ] {
            assert_eq!(super::take_frame(&mut bytes), Err(error));
        }
    }

    #[test]
    fn ready_needs_a_subscriber_socket_type() {
        for metadata in [
            b"\x0bSocket-Type\0\0\0\x03SUB".as_slice(),
            b"\x0bSocket-Type\0\0\0\x04XSUB",
            b"\x0bsocket-type\0\0\0\x03SUB",
            b"\x08Identity\0\0\0\0\x0bSocket-Type\0\0\0\x03SUB",
        ] {
            assert_eq!(super::parse_ready(&ready_with(metadata)), Ok(()));
        }
        for metadata in [
            b"".as_slice(),
            b"\x08Identity\0\0\0\0",
            b"\x0bSocket-Type\0\0\0\x03PUB",
        ] {
            assert_eq!(
                super::parse_ready(&ready_with(metadata)),
                Err(super::ProtocolError::InvalidSocketType)
            );
        }
        for metadata in [
            b"\0\0\0\0\0".as_slice(),
            b"\x0bSocket",
            b"\x0bSocket-Type\0\0\0",
            b"\x0bSocket-Type\0\0\0\x04SUB",
            b"\x0bSocket-Type\xff\xff\xff\xffSUB",
        ] {
            assert_eq!(
                super::parse_ready(&ready_with(metadata)),
                Err(super::ProtocolError::InvalidReady)
            );
        }
        for frame in [
            frame(super::FrameKind::Command, b"\x04PING\0\0"),
            frame(LAST, &ready_with(b"\x0bSocket-Type\0\0\0\x03SUB").body),
        ] {
            assert_eq!(
                super::parse_ready(&frame),
                Err(super::ProtocolError::InvalidReady)
            );
        }
    }

    #[test]
    fn client_frames_subscribe_cancel_and_ping() {
        const COMMAND: super::FrameKind = super::FrameKind::Command;
        for (kind, body, action) in [
            (
                COMMAND,
                b"\x09SUBSCRIBEraw".as_slice(),
                super::ClientAction::Subscribe(b"raw"),
            ),
            (LAST, b"\x01raw", super::ClientAction::Subscribe(b"raw")),
            (
                COMMAND,
                b"\x06CANCELraw",
                super::ClientAction::Cancel(b"raw"),
            ),
            (LAST, b"\0raw", super::ClientAction::Cancel(b"raw")),
            (COMMAND, b"\x04PING\0\0", super::ClientAction::Ping(b"")),
            (
                COMMAND,
                b"\x04PING\0\x010123456789abcdef",
                super::ClientAction::Ping(b"0123456789abcdef"),
            ),
            (COMMAND, b"\x04PONG", super::ClientAction::Ignore),
            (MORE, b"\x01raw", super::ClientAction::Ignore),
            (LAST, b"\x02raw", super::ClientAction::Ignore),
            (LAST, b"", super::ClientAction::Ignore),
        ] {
            assert_eq!(super::parse_client_frame(&frame(kind, body)), Ok(action));
        }
        for body in [
            b"".as_slice(),
            b"\x05PING",
            b"\x04PING\0",
            b"\x04PING\0\x000123456789abcdefg",
            b"\x05ERROR\0",
        ] {
            assert_eq!(
                super::parse_client_frame(&frame(COMMAND, body)),
                Err(super::ProtocolError::InvalidCommand)
            );
        }
        for (length, is_valid) in [(256, true), (257, false)] {
            let prefix = vec![b'x'; length];
            for (kind, head) in [
                (COMMAND, b"\x09SUBSCRIBE".as_slice()),
                (COMMAND, b"\x06CANCEL"),
                (LAST, b"\x01"),
                (LAST, b"\0"),
            ] {
                let frame = frame(kind, &[head, &prefix].concat());
                assert_eq!(super::parse_client_frame(&frame).is_ok(), is_valid);
            }
        }
    }

    #[test]
    fn session_keeps_one_copy_of_each_subscription_and_limits_them() {
        let mut session = active_session();
        assert!(!session.is_subscribed(super::Topic::HashBlock));
        for _ in 0..2 {
            session
                .receive(&command(b"\x09SUBSCRIBE", b"hash"))
                .unwrap();
        }
        assert!(session.is_subscribed(super::Topic::HashBlock));
        assert!(!session.is_subscribed(super::Topic::RawBlock));
        session.receive(&command(b"\x06CANCEL", b"hash")).unwrap();
        assert!(!session.is_subscribed(super::Topic::HashBlock));

        for index in 0..super::SUBSCRIPTIONS_MAX {
            let prefix = index.to_be_bytes();
            session
                .receive(&command(b"\x09SUBSCRIBE", &prefix))
                .unwrap();
        }
        session
            .receive(&command(b"\x09SUBSCRIBE", &0usize.to_be_bytes()))
            .unwrap();
        assert_eq!(
            session.receive(&command(b"\x09SUBSCRIBE", b"one more")),
            Err(super::ProtocolError::TooManySubscriptions)
        );
    }

    #[test]
    fn session_bounds_the_pongs_that_a_client_does_not_read() {
        let mut session = active_session();
        let ping = command(b"\x04PING", b"\0\x00123456789");
        session.receive(&ping).unwrap();
        assert_eq!(session.output, command(b"\x04PONG", b"123456789"));
        assert_eq!(super::PONG_BACKLOG_LENGTH_MAX % session.output.len(), 0);
        for _ in 0..1_000 {
            session.receive(&ping).unwrap();
        }
        assert_eq!(session.output.len(), super::PONG_BACKLOG_LENGTH_MAX);
    }

    #[test]
    fn topics_share_an_endpoint_only_at_the_same_nonzero_port() {
        let first: std::net::SocketAddr = "127.0.0.1:28332".parse().unwrap();
        let second: std::net::SocketAddr = "127.0.0.1:28333".parse().unwrap();
        let raw_block = super::TopicSet::only(super::Topic::RawBlock);
        let hash_block = super::TopicSet::only(super::Topic::HashBlock);
        let raw_tx = super::TopicSet::only(super::Topic::RawTx);
        let hash_tx = super::TopicSet::only(super::Topic::HashTx);
        let sequence = super::TopicSet::only(super::Topic::Sequence);
        let both_blocks = raw_block.with(super::Topic::HashBlock);
        let all_five = both_blocks
            .with(super::Topic::RawTx)
            .with(super::Topic::HashTx)
            .with(super::Topic::Sequence);
        for (rawblock, hashblock, rawtx, hashtx, seq, expected) in [
            (None, None, None, None, None, vec![]),
            (
                Some(first),
                None,
                None,
                None,
                None,
                vec![(first, raw_block)],
            ),
            (
                None,
                Some(first),
                None,
                None,
                None,
                vec![(first, hash_block)],
            ),
            (None, None, Some(first), None, None, vec![(first, raw_tx)]),
            (None, None, None, Some(first), None, vec![(first, hash_tx)]),
            (None, None, None, None, Some(first), vec![(first, sequence)]),
            (
                Some(first),
                Some(first),
                None,
                None,
                None,
                vec![(first, both_blocks)],
            ),
            (
                Some(first),
                Some(first),
                Some(first),
                Some(first),
                Some(first),
                vec![(first, all_five)],
            ),
            (
                Some(first),
                Some(second),
                Some(first),
                Some(second),
                Some(first),
                vec![
                    (
                        first,
                        raw_block
                            .with(super::Topic::RawTx)
                            .with(super::Topic::Sequence),
                    ),
                    (second, hash_block.with(super::Topic::HashTx)),
                ],
            ),
            (
                Some(LOCALHOST),
                Some(LOCALHOST),
                Some(LOCALHOST),
                Some(LOCALHOST),
                Some(LOCALHOST),
                vec![
                    (LOCALHOST, raw_block),
                    (LOCALHOST, hash_block),
                    (LOCALHOST, raw_tx),
                    (LOCALHOST, hash_tx),
                    (LOCALHOST, sequence),
                ],
            ),
        ] {
            let to_vec = |addr: Option<std::net::SocketAddr>| {
                addr.into_iter().map(super::EndpointAddress::Tcp).collect()
            };
            let expected: Vec<_> = expected
                .into_iter()
                .map(|(addr, topics)| (super::EndpointAddress::Tcp(addr), topics))
                .collect();
            assert_eq!(
                super::plan_endpoints(&super::Addresses {
                    rawblock: to_vec(rawblock),
                    hashblock: to_vec(hashblock),
                    rawtx: to_vec(rawtx),
                    hashtx: to_vec(hashtx),
                    sequence: to_vec(seq),
                    hwm: super::TopicHwm::default(),
                })
                .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn bind_serves_each_topic_with_an_address() {
        run(async {
            let bind = |rawblock: Option<std::net::SocketAddr>,
                        hashblock: Option<std::net::SocketAddr>,
                        rawtx: Option<std::net::SocketAddr>,
                        hashtx: Option<std::net::SocketAddr>,
                        sequence: Option<std::net::SocketAddr>| {
                let to_vec = |addr: Option<std::net::SocketAddr>| {
                    addr.into_iter().map(super::EndpointAddress::Tcp).collect()
                };
                super::bind(
                    super::Addresses {
                        rawblock: to_vec(rawblock),
                        hashblock: to_vec(hashblock),
                        rawtx: to_vec(rawtx),
                        hashtx: to_vec(hashtx),
                        sequence: to_vec(sequence),
                        hwm: super::TopicHwm::default(),
                    },
                    || 0,
                )
            };
            assert!(bind(None, None, None, None, None).unwrap().is_none());

            let (sender, publisher) = bind(None, Some(LOCALHOST), None, None, None)
                .unwrap()
                .unwrap();
            assert_eq!(
                sender.topics,
                super::TopicSet::only(super::Topic::HashBlock)
            );
            let addresses: Vec<_> = publisher
                .addresses()
                .map(|(topic, address)| (topic, address.clone()))
                .collect();
            assert_eq!(addresses.len(), 1);
            assert_eq!(addresses[0].0, super::Topic::HashBlock);
            assert_ne!(addresses[0].1.tcp().unwrap().port(), 0);

            let error = bind(Some(addresses[0].1.tcp().unwrap()), None, None, None, None)
                .err()
                .unwrap();
            assert!(
                error.to_string().starts_with(&addresses[0].1.to_string()),
                "{error}"
            );

            let (sender, publisher) = bind(
                Some(LOCALHOST),
                Some(LOCALHOST),
                Some(LOCALHOST),
                Some(LOCALHOST),
                Some(LOCALHOST),
            )
            .unwrap()
            .unwrap();
            assert!(super::Topic::ALL.into_iter().eq(sender.topics.iter()));
            assert!(
                super::Topic::ALL
                    .into_iter()
                    .eq(publisher.addresses().map(|(topic, _)| topic))
            );
            let notifications = publisher.notifications();
            assert!(!notifications.is_empty());
            assert_eq!(notifications.len(), 5);
            let items: Vec<_> = notifications.iter().cloned().collect();
            assert_eq!(items.len(), 5);
            for (item, (topic, expected_type)) in items.iter().zip([
                (super::Topic::RawBlock, "pubrawblock"),
                (super::Topic::HashBlock, "pubhashblock"),
                (super::Topic::RawTx, "pubrawtx"),
                (super::Topic::HashTx, "pubhashtx"),
                (super::Topic::Sequence, "pubsequence"),
            ]) {
                assert_eq!(item.topic(), topic);
                assert_eq!(item.topic().notification_type(), expected_type);
                assert_eq!(item.hwm(), super::HighWaterMark::DEFAULT);
                assert!(!item.address().is_ephemeral());
            }

            let empty = super::Notifications::new();
            assert!(empty.is_empty());
            assert_eq!(empty.len(), 0);
            assert_eq!(empty.iter().count(), 0);

            let ordered = super::Notifications::new()
                .with(
                    super::Topic::Sequence,
                    items[4].address().clone(),
                    super::HighWaterMark::DEFAULT,
                )
                .with(
                    super::Topic::HashTx,
                    items[3].address().clone(),
                    super::HighWaterMark::DEFAULT,
                )
                .with(
                    super::Topic::RawTx,
                    items[2].address().clone(),
                    super::HighWaterMark::DEFAULT,
                )
                .with(
                    super::Topic::HashBlock,
                    items[1].address().clone(),
                    super::HighWaterMark::DEFAULT,
                )
                .with(
                    super::Topic::RawBlock,
                    items[0].address().clone(),
                    super::HighWaterMark::DEFAULT,
                );
            assert_eq!(ordered, notifications);

            let zero_port = std::panic::catch_unwind(|| {
                let _ = super::Notifications::new().with(
                    super::Topic::RawBlock,
                    super::EndpointAddress::Tcp(LOCALHOST),
                    super::HighWaterMark::DEFAULT,
                );
            });
            assert!(zero_port.is_err());

            let duplicate_entry = std::panic::catch_unwind(|| {
                let _ = super::Notifications::new()
                    .with(
                        super::Topic::RawBlock,
                        items[0].address().clone(),
                        super::HighWaterMark::DEFAULT,
                    )
                    .with(
                        super::Topic::RawBlock,
                        items[0].address().clone(),
                        super::HighWaterMark::DEFAULT,
                    );
            });
            assert!(duplicate_entry.is_err());
        });
    }

    #[test]
    fn accepted_connections_have_keepalive() {
        run(async {
            let topics = super::TopicSet::only(super::Topic::RawBlock);
            let endpoint =
                super::Endpoint::bind(super::EndpointAddress::Tcp(LOCALHOST), topics).unwrap();
            let _client = tokio::net::TcpStream::connect(endpoint.address.tcp().unwrap())
                .await
                .unwrap();
            let super::EndpointListener::Tcp(listener) = &endpoint.listener else {
                panic!("expected TCP listener");
            };
            let (accepted, _) = listener.accept().await.unwrap();
            let accepted = tokio::net::TcpSocket::from_std_stream(accepted.into_std().unwrap());
            assert!(accepted.keepalive().unwrap());
        });
    }

    #[test]
    fn subscribers_get_the_topics_of_their_prefixes_with_a_sequence_per_topic() {
        run(with_metrics(async |metrics| {
            let (mut sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let mut both = subscribe(address, b"").await;
                let mut hash_only = subscribe(address, b"hash").await;
                assert_eq!(metric(metrics, "subscribers", "rawblock"), 1);
                assert_eq!(metric(metrics, "subscribers", "hashblock"), 2);

                sender.send(super::Topic::RawBlock, body(0x11, 300));
                sender.send(super::Topic::HashBlock, body(0x22, 32));
                let raw = ("rawblock".to_owned(), vec![0x11; 300], 0);
                let hash = ("hashblock".to_owned(), vec![0x22; 32], 0);
                assert_eq!(read_message(&mut both).await, raw);
                assert_eq!(read_message(&mut both).await, hash);
                assert_eq!(read_message(&mut hash_only).await, hash);

                hash_only
                    .write_all(&command(b"\x06CANCEL", b"hash"))
                    .await
                    .unwrap();
                ping(&mut hash_only).await;
                assert_eq!(metric(metrics, "subscribers", "hashblock"), 1);

                sender.send(super::Topic::HashBlock, body(0x33, 32));
                let hash = ("hashblock".to_owned(), vec![0x33; 32], 1);
                assert_eq!(read_message(&mut both).await, hash);
                ping(&mut hash_only).await;

                drop(both);
                while metric(metrics, "subscribers", "rawblock") != 0 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(metric(metrics, "messages_sent_total", "rawblock"), 1);
                assert_eq!(metric(metrics, "messages_sent_total", "hashblock"), 3);
                for topic in ["rawblock", "hashblock"] {
                    assert_eq!(metric(metrics, "subscribers", topic), 0);
                    assert_eq!(metric(metrics, "messages_dropped_total", topic), 0);
                }
            })
            .await;
        }));
    }

    #[test]
    fn a_subscriber_gets_only_the_topics_of_its_endpoint() {
        run(with_metrics(async |metrics| {
            let localhost = super::EndpointAddress::Tcp(LOCALHOST);
            let (mut sender, publisher) = super::bind(
                super::Addresses {
                    rawblock: vec![localhost.clone()],
                    hashblock: vec![localhost.clone()],
                    rawtx: vec![localhost.clone()],
                    hashtx: vec![localhost.clone()],
                    sequence: vec![localhost],
                    hwm: super::TopicHwm::default(),
                },
                || 0,
            )
            .unwrap()
            .unwrap();
            let addresses: Vec<_> = publisher
                .addresses()
                .map(|(topic, address)| (topic, address.tcp().unwrap()))
                .collect();
            serve_during(publisher, metrics, async {
                for (topic, address) in addresses {
                    let mut subscriber = subscribe(address, b"").await;
                    for other in super::Topic::ALL {
                        let count = u64::from(other == topic);
                        assert_eq!(metric(metrics, "subscribers", other.name()), count);
                        sender.send(other, body(0x77, 32));
                    }
                    let (name, _, _) = read_message(&mut subscriber).await;
                    assert_eq!(name, topic.name());
                    ping(&mut subscriber).await;
                    drop(subscriber);
                    while metric(metrics, "subscribers", topic.name()) != 0 {
                        tokio::task::yield_now().await;
                    }
                }
            })
            .await;
        }));
    }

    #[test]
    fn a_subscriber_that_reads_gets_every_message_of_a_full_channel() {
        run(with_metrics(async |metrics| {
            let (mut sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let mut subscriber = subscribe(address, b"hashblock").await;
                let count = u32::try_from(super::MESSAGE_CHANNEL_CAPACITY).unwrap();
                for _ in 0..count {
                    sender.send(super::Topic::HashBlock, body(0x44, 32));
                }
                for sequence in 0..count {
                    assert_eq!(read_message(&mut subscriber).await.2, sequence);
                }
                assert_eq!(metric(metrics, "messages_dropped_total", "hashblock"), 0);
            })
            .await;
        }));
    }

    #[test]
    fn a_full_channel_leaves_a_gap_in_the_sequence_and_counts_it() {
        run(with_metrics(async |metrics| {
            let (mut sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let mut subscriber = subscribe(address, b"hashblock").await;
                let count = u32::try_from(super::MESSAGE_CHANNEL_CAPACITY).unwrap();
                for _ in 0..count + 5 {
                    sender.send(super::Topic::HashBlock, body(0x55, 32));
                }
                for sequence in 0..count {
                    assert_eq!(read_message(&mut subscriber).await.2, sequence);
                }
                sender.send(super::Topic::HashBlock, body(0x55, 32));
                assert_eq!(read_message(&mut subscriber).await.2, count + 5);
                assert_eq!(metric(metrics, "messages_dropped_total", "hashblock"), 5);
                assert_eq!(metric(metrics, "messages_dropped_total", "rawblock"), 0);
            })
            .await;
        }));
    }

    #[test]
    fn a_stalled_subscriber_stays_connected_and_loses_the_messages_above_its_queue() {
        run(with_metrics(async |metrics| {
            let (mut sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let mut subscriber = subscribe(address, b"rawblock").await;
                let large = body(0x66, 64 * 1_024);
                let mut count = 0;
                while metric(metrics, "messages_dropped_total", "rawblock") < 25 {
                    sender.send(super::Topic::RawBlock, std::sync::Arc::clone(&large));
                    count += 1;
                    tokio::task::yield_now().await;
                }
                tokio::time::pause();
                tokio::time::advance(std::time::Duration::from_secs(3_600)).await;
                tokio::time::resume();
                tokio::task::yield_now().await;
                assert_eq!(metric(metrics, "subscribers", "rawblock"), 1);

                let kept = count - 25;
                let sent = metric(metrics, "messages_sent_total", "rawblock");
                let unsent = usize::try_from(u64::from(kept) - sent).unwrap();
                assert_eq!(unsent, (super::HighWaterMark::DEFAULT.get() as usize) + 1);
                for sequence in 0..kept {
                    assert_eq!(read_message(&mut subscriber).await.2, sequence);
                }
                sender.send(super::Topic::RawBlock, large);
                assert_eq!(read_message(&mut subscriber).await.2, count);
                assert_eq!(metric(metrics, "messages_dropped_total", "rawblock"), 25);
            })
            .await;
        }));
    }

    #[test]
    fn a_connection_with_no_handshake_closes_at_the_deadline() {
        run(with_metrics(async |metrics| {
            let (_sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let start = tokio::time::Instant::now();
                let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
                let mut greeting = [0; super::GREETING_LENGTH];
                client.read_exact(&mut greeting).await.unwrap();
                assert_eq!(connections_metric(metrics), 1);
                tokio::time::pause();
                assert_eq!(client.read(&mut greeting).await.unwrap(), 0);
                assert!(start.elapsed() >= super::HANDSHAKE_TIMEOUT);
                assert!(start.elapsed() < super::HANDSHAKE_TIMEOUT * 2);
                assert_eq!(connections_metric(metrics), 0);
                assert_eq!(failure_metric(metrics, "timeout"), 1);
            })
            .await;
        }));
    }

    #[test]
    fn a_connection_that_breaks_the_protocol_closes() {
        run(with_metrics(async |metrics| {
            let (_sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let mut client = subscribe(address, b"").await;
                client.write_all(&[0x80]).await.unwrap();
                assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
                assert_eq!(connections_metric(metrics), 0);
                assert_eq!(metric(metrics, "subscribers", "rawblock"), 0);
                assert_eq!(failure_metric(metrics, "io"), 0);
                assert_eq!(failure_metric(metrics, "timeout"), 0);
            })
            .await;
        }));
    }

    #[test]
    fn a_connection_above_the_limit_waits_for_a_free_slot() {
        run(with_metrics(async |metrics| {
            let (_sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let mut subscribers = Vec::new();
                for _ in 0..super::SUBSCRIBERS_MAX {
                    subscribers.push(subscribe(address, b"rawblock").await);
                }
                assert_eq!(metric(metrics, "subscribers", "rawblock"), 64);
                let mut waiting = tokio::net::TcpStream::connect(address).await.unwrap();
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
                assert!(waiting.try_read(&mut [0; 1]).is_err());
                drop(subscribers.pop());
                let greeting =
                    tokio::time::timeout(super::HANDSHAKE_TIMEOUT / 2, waiting.read_u8());
                assert_eq!(greeting.await.unwrap().unwrap(), 0xFF);
            })
            .await;
        }));
    }

    #[test]
    fn a_full_publisher_wakes_itself_only_when_a_slot_is_free() {
        #[derive(Default)]
        struct Wakes(std::sync::atomic::AtomicUsize);

        impl std::task::Wake for Wakes {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }

        run(with_metrics(async |metrics| {
            let (_sender, mut publisher, address) = bind_both();
            let mut poll_wakes = || {
                let wakes = std::sync::Arc::new(Wakes::default());
                let waker = std::task::Waker::from(std::sync::Arc::clone(&wakes));
                publisher
                    .poll(
                        &mut std::task::Context::from_waker(&waker),
                        metrics,
                        &mut |_| Ok::<(), std::io::Error>(()),
                    )
                    .unwrap();
                let wakes = wakes.0.load(std::sync::atomic::Ordering::Relaxed);
                (publisher.subscribers.len(), wakes)
            };
            let mut clients = Vec::new();
            for count in 1..=super::SUBSCRIBERS_MAX {
                clients.push(tokio::net::TcpStream::connect(address).await.unwrap());
                while poll_wakes().0 < count {
                    tokio::task::yield_now().await;
                }
            }
            assert_eq!(poll_wakes(), (super::SUBSCRIBERS_MAX, 0));
            drop(clients.pop());
            loop {
                match poll_wakes() {
                    (super::SUBSCRIBERS_MAX, wakes) => assert_eq!(wakes, 0),
                    (count, wakes) => {
                        assert_eq!((count, wakes), (super::SUBSCRIBERS_MAX - 1, 1));
                        break;
                    }
                }
                tokio::task::yield_now().await;
            }
            drop(clients.pop());
            loop {
                let (count, wakes) = poll_wakes();
                assert_eq!(wakes, 0);
                if count == super::SUBSCRIBERS_MAX - 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }));
    }

    #[test]
    fn accepts_again_after_the_wait_for_an_accept_error() {
        run(with_metrics(async |metrics| {
            let (_sender, mut publisher, address) = bind_both();
            let wait = std::time::Duration::from_millis(50);
            publisher.accept_wait = Some(Box::pin(tokio::time::sleep(wait)));
            serve_during(publisher, metrics, async {
                let start = tokio::time::Instant::now();
                let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
                assert_eq!(client.read_u8().await.unwrap(), 0xFF);
                assert!(start.elapsed() >= wait - std::time::Duration::from_millis(5));
            })
            .await;
        }));
    }

    #[test]
    fn accept_error_increments_metric_logs_rate_limited_and_backs_off() {
        run(with_metrics(async |metrics| {
            tokio::time::pause();
            let (_sender, mut publisher, _address) = bind_both();
            let logs = std::cell::RefCell::new(Vec::new());
            let mut capture = |event: &crate::logging::Event<'_>| {
                let mut bytes = Vec::new();
                event.write(&mut bytes)?;
                logs.borrow_mut().push(String::from_utf8(bytes).unwrap());
                Ok::<(), std::io::Error>(())
            };

            publisher
                .record_accept_error(metrics, &mut capture)
                .unwrap();
            assert_eq!(failure_metric(metrics, "accept"), 1);
            assert!(publisher.accept_wait.is_some());
            assert_eq!(
                *logs.borrow(),
                ["level=warn event=zmq_failure kind=accept\n"]
            );

            tokio::time::advance(crate::http::ACCEPT_ERROR_WAIT).await;
            publisher
                .record_accept_error(metrics, &mut capture)
                .unwrap();
            assert_eq!(failure_metric(metrics, "accept"), 2);
            assert_eq!(logs.borrow().len(), 1);

            let before_interval = super::FAILURE_LOG_INTERVAL
                - crate::http::ACCEPT_ERROR_WAIT
                - std::time::Duration::from_millis(1);
            tokio::time::advance(before_interval).await;
            publisher
                .record_accept_error(metrics, &mut capture)
                .unwrap();
            assert_eq!(failure_metric(metrics, "accept"), 3);
            assert_eq!(logs.borrow().len(), 1);

            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            publisher
                .record_accept_error(metrics, &mut capture)
                .unwrap();
            assert_eq!(failure_metric(metrics, "accept"), 4);
            assert_eq!(logs.borrow().len(), 2);
        }));
    }

    #[test]
    fn unsubscribed_peers_saturate_connections_log_once_per_episode_and_time_out() {
        run(with_metrics(async |metrics| {
            let (_sender, publisher, address) = bind_both();
            let logs = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let logs_writer = std::rc::Rc::clone(&logs);
            serve_during_with_log(
                publisher,
                metrics,
                move |event| {
                    let mut bytes = Vec::new();
                    event.write(&mut bytes)?;
                    logs_writer
                        .borrow_mut()
                        .push(String::from_utf8(bytes).unwrap());
                    Ok(())
                },
                async {
                    let mut peers = Vec::new();
                    for _ in 0..super::SUBSCRIBERS_MAX {
                        peers.push(connect_ready(address).await);
                    }
                    assert_eq!(connections_metric(metrics), 64);
                    assert_eq!(metric(metrics, "subscribers", "rawblock"), 0);
                    assert_eq!(metric(metrics, "subscribers", "hashblock"), 0);
                    assert_eq!(
                        *logs.borrow(),
                        ["level=warn event=zmq_saturated connections=64 limit=64\n"]
                    );

                    ping(&mut peers[0]).await;
                    assert_eq!(logs.borrow().len(), 1);

                    drop(peers.pop());
                    while connections_metric(metrics) == 64 {
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(connections_metric(metrics), 63);

                    peers.push(connect_ready(address).await);
                    assert_eq!(connections_metric(metrics), 64);
                    assert_eq!(logs.borrow().len(), 2);

                    tokio::time::pause();
                    for peer in &mut peers {
                        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
                    }
                    assert_eq!(connections_metric(metrics), 0);
                    assert_eq!(failure_metric(metrics, "timeout"), 64);
                },
            )
            .await;
        }));
    }

    #[test]
    fn subscribing_clears_unsubscribed_timeout_and_canceling_restarts_it() {
        run(with_metrics(async |metrics| {
            let (_sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let mut client = connect_ready(address).await;
                assert_eq!(connections_metric(metrics), 1);
                assert_eq!(metric(metrics, "subscribers", "hashblock"), 0);

                tokio::time::pause();
                tokio::time::advance(super::UNSUBSCRIBED_TIMEOUT / 2).await;
                client
                    .write_all(&command(b"\x09SUBSCRIBE", b"hashblock"))
                    .await
                    .unwrap();
                ping(&mut client).await;
                assert_eq!(metric(metrics, "subscribers", "hashblock"), 1);

                tokio::time::advance(std::time::Duration::from_secs(3_600)).await;
                ping(&mut client).await;
                assert_eq!(connections_metric(metrics), 1);
                assert_eq!(failure_metric(metrics, "timeout"), 0);

                client
                    .write_all(&command(b"\x06CANCEL", b"hashblock"))
                    .await
                    .unwrap();
                ping(&mut client).await;
                assert_eq!(metric(metrics, "subscribers", "hashblock"), 0);
                assert_eq!(connections_metric(metrics), 1);

                let start = tokio::time::Instant::now();
                assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
                assert!(start.elapsed() >= super::UNSUBSCRIBED_TIMEOUT);
                assert!(start.elapsed() < super::UNSUBSCRIBED_TIMEOUT * 2);
                assert_eq!(connections_metric(metrics), 0);
                assert_eq!(failure_metric(metrics, "timeout"), 1);
            })
            .await;
        }));
    }

    #[test]
    fn subscribing_to_unrelated_topic_does_not_clear_unsubscribed_timeout() {
        run(with_metrics(async |metrics| {
            let (_sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let start = tokio::time::Instant::now();
                let mut client = connect_ready(address).await;
                client
                    .write_all(&command(b"\x09SUBSCRIBE", b"rawtx"))
                    .await
                    .unwrap();
                client
                    .write_all(&command(b"\x09SUBSCRIBE", b"bogus"))
                    .await
                    .unwrap();
                ping(&mut client).await;
                assert_eq!(connections_metric(metrics), 1);
                assert_eq!(metric(metrics, "subscribers", "rawblock"), 0);
                assert_eq!(metric(metrics, "subscribers", "hashblock"), 0);

                tokio::time::pause();
                assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
                assert!(start.elapsed() >= super::UNSUBSCRIBED_TIMEOUT);
                assert!(start.elapsed() < super::UNSUBSCRIBED_TIMEOUT * 2);
                assert_eq!(connections_metric(metrics), 0);
                assert_eq!(failure_metric(metrics, "timeout"), 1);
            })
            .await;
        }));
    }

    #[test]
    fn peer_reset_increments_io_failure_metric() {
        run(with_metrics(async |metrics| {
            let (_sender, publisher, address) = bind_both();
            serve_during(publisher, metrics, async {
                let client = subscribe(address, b"hashblock").await;
                assert_eq!(connections_metric(metrics), 1);
                client
                    .set_zero_linger()
                    .expect("set zero linger on test client");
                drop(client);
                while connections_metric(metrics) > 0 {
                    tokio::task::yield_now().await;
                }
                assert_eq!(failure_metric(metrics, "io"), 1);
                assert_eq!(failure_metric(metrics, "timeout"), 0);
            })
            .await;
        }));
    }

    #[test]
    fn serve_propagates_log_callback_error() {
        run(with_metrics(async |metrics| {
            let (_sender, publisher, address) = bind_both();
            let mut serve = std::pin::pin!(publisher.serve(metrics, |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "stdout closed",
                ))
            }));
            let client = async {
                let mut peers = Vec::new();
                for _ in 0..super::SUBSCRIBERS_MAX {
                    peers.push(tokio::net::TcpStream::connect(address).await.unwrap());
                }
                std::future::pending::<()>().await;
            };
            let mut client = std::pin::pin!(client);
            let error = std::future::poll_fn(|context| {
                let _ = client.as_mut().poll(context);
                match serve.as_mut().poll(context) {
                    std::task::Poll::Ready(Ok(never)) => match never {},
                    std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(error),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            })
            .await;
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }));
    }

    #[test]
    fn fuzz_entry_point_takes_the_seeds_and_a_full_session() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/zmq");
        let mut seeds = 0;
        for entry in std::fs::read_dir(directory).unwrap() {
            super::fuzz::zmq(&std::fs::read(entry.unwrap().path()).unwrap());
            seeds += 1;
        }
        assert!(seeds >= 2, "{seeds}");
        super::fuzz::zmq(&[]);
        super::fuzz::zmq(&[0xFF; 128]);
        let mut session = super::encode_greeting().to_vec();
        session.extend_from_slice(READY_SUB);
        session.extend_from_slice(&command(b"\x09SUBSCRIBE", b"rawblock"));
        session.extend_from_slice(&command(b"\x04PING", b"\0\0context"));
        session.extend_from_slice(&command(b"\x06CANCEL", b"rawblock"));
        super::fuzz::zmq(&session);
    }

    #[test]
    fn rawtx_and_hashtx_frame_reverse_txid_sequence_and_count_drops() {
        run(with_metrics(async |metrics| {
            let topics = super::TopicSet::only(super::Topic::RawTx).with(super::Topic::HashTx);
            let endpoint =
                super::Endpoint::bind(super::EndpointAddress::Tcp(LOCALHOST), topics).unwrap();
            let address = endpoint.address.tcp().unwrap();
            let (mut sender, receiver) = super::channel(topics, || 0);
            let publisher =
                super::Publisher::new(vec![endpoint], receiver, super::TopicHwm::default());
            serve_during(publisher, metrics, async {
                let mut all = subscribe(address, b"").await;
                let mut hashtx_only = subscribe(address, b"hashtx").await;
                assert_eq!(metric(metrics, "subscribers", "rawtx"), 1);
                assert_eq!(metric(metrics, "subscribers", "hashtx"), 2);

                let mut txid_bytes = [0u8; 32];
                for (index, byte) in txid_bytes.iter_mut().enumerate() {
                    *byte = u8::try_from(index).unwrap();
                }
                let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
                let mut expected_hashtx = txid_bytes;
                expected_hashtx.reverse();
                assert_eq!(super::reversed_hash(txid).as_ref(), &expected_hashtx);

                sender.send(super::Topic::RawTx, body(0xAA, 300));
                sender.send(super::Topic::HashTx, super::reversed_hash(txid));
                sender.send(super::Topic::RawTx, body(0xBB, 120));

                assert_eq!(
                    read_message(&mut all).await,
                    ("rawtx".to_owned(), vec![0xAA; 300], 0)
                );
                assert_eq!(
                    read_message(&mut all).await,
                    ("hashtx".to_owned(), expected_hashtx.to_vec(), 0)
                );
                assert_eq!(
                    read_message(&mut all).await,
                    ("rawtx".to_owned(), vec![0xBB; 120], 1)
                );
                assert_eq!(
                    read_message(&mut hashtx_only).await,
                    ("hashtx".to_owned(), expected_hashtx.to_vec(), 0)
                );

                drop(all);
                while metric(metrics, "subscribers", "rawtx") != 0 {
                    tokio::task::yield_now().await;
                }

                let capacity = u32::try_from(super::MESSAGE_CHANNEL_CAPACITY).unwrap();
                for _ in 0..capacity + 3 {
                    sender.send(super::Topic::HashTx, body(0xCC, 32));
                }
                for sequence in 1..=capacity {
                    assert_eq!(read_message(&mut hashtx_only).await.2, sequence);
                }
                sender.send(super::Topic::HashTx, body(0xCC, 32));
                assert_eq!(read_message(&mut hashtx_only).await.2, capacity + 4);
                assert_eq!(metric(metrics, "messages_dropped_total", "hashtx"), 3);
                assert_eq!(metric(metrics, "messages_dropped_total", "rawtx"), 0);
                assert_eq!(metric(metrics, "messages_sent_total", "rawtx"), 2);
            })
            .await;
        }));
    }

    #[test]
    fn dropped_block_batch_does_not_latch_initial_download_exit() {
        let ok_hex = crate::fixtures::mempool_accept::TRANSACTIONS
            .iter()
            .find(|(_, _, expected)| *expected == "ok")
            .unwrap()
            .1;
        let tx = crate::mempool::UnconfirmedTransaction::new(crate::fixtures::transaction(ok_hex))
            .unwrap();
        let (mut sender, mut published) = super::test_support::channel_with_topics(
            &[super::Topic::RawTx, super::Topic::HashTx],
            || 0,
        );

        let uncommitted = sender.block_batch(std::iter::empty(), false);
        assert!(uncommitted.leaves_initial_download);
        drop(uncommitted);
        assert!(!sender.has_left_initial_download);

        sender.publish_transaction(&tx, true);
        assert_eq!(published.take(), None);

        let committed = sender.block_batch(std::iter::empty(), false);
        sender.send_batch(committed);
        assert!(sender.has_left_initial_download);

        sender.publish_transaction(&tx, true);
        assert_eq!(
            published.take(),
            Some((
                super::Topic::RawTx,
                tx.encoded(crate::protocol::TxEncoding::Witness),
                0
            ))
        );
        assert_eq!(
            published.take(),
            Some((
                super::Topic::HashTx,
                super::reversed_hash(tx.txid()).to_vec(),
                0
            ))
        );
        assert_eq!(published.take(), None);
    }

    #[test]
    fn sequence_topic_frames_block_and_mempool_events_and_respects_initial_download() {
        run(with_metrics(async |metrics| {
            let topics = super::TopicSet::only(super::Topic::HashBlock)
                .with(super::Topic::HashTx)
                .with(super::Topic::Sequence);
            let endpoint =
                super::Endpoint::bind(super::EndpointAddress::Tcp(LOCALHOST), topics).unwrap();
            let address = endpoint.address.tcp().unwrap();
            let (mut sender, receiver) = super::channel(topics, || 0);
            let publisher =
                super::Publisher::new(vec![endpoint], receiver, super::TopicHwm::default());
            serve_during(publisher, metrics, async {
                let mut subscriber = subscribe(address, b"sequence").await;
                assert_eq!(metric(metrics, "subscribers", "sequence"), 1);

                let block_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
                let mut txid_bytes = [0u8; 32];
                for (index, byte) in txid_bytes.iter_mut().enumerate() {
                    *byte = u8::try_from(index + 1).unwrap();
                }
                let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
                let mut reversed_txid = txid_bytes;
                reversed_txid.reverse();

                let seq = |value| std::num::NonZeroU64::new(value).unwrap();
                sender.publish_block_disconnects(&[block_hash], true);
                sender.publish_mempool_events(
                    &[crate::mempool::SequenceEvent {
                        kind: crate::mempool::SequenceEventKind::Added,
                        txid,
                        sequence: seq(1),
                    }],
                    true,
                );
                ping(&mut subscriber).await;
                assert_eq!(metric(metrics, "messages_sent_total", "sequence"), 0);

                sender.publish_block_disconnects(&[block_hash], false);
                sender.publish_mempool_events(
                    &[
                        crate::mempool::SequenceEvent {
                            kind: crate::mempool::SequenceEventKind::Added,
                            txid,
                            sequence: seq(1),
                        },
                        crate::mempool::SequenceEvent {
                            kind: crate::mempool::SequenceEventKind::Removed,
                            txid,
                            sequence: seq(2),
                        },
                    ],
                    true,
                );

                let mut expected_disconnect = [0x11u8; 33];
                expected_disconnect[32] = b'D';
                assert_eq!(
                    read_message(&mut subscriber).await,
                    ("sequence".to_owned(), expected_disconnect.to_vec(), 0)
                );

                let mut expected_add = Vec::with_capacity(41);
                expected_add.extend_from_slice(&reversed_txid);
                expected_add.push(b'A');
                expected_add.extend_from_slice(&1u64.to_le_bytes());
                assert_eq!(
                    read_message(&mut subscriber).await,
                    ("sequence".to_owned(), expected_add, 1)
                );

                let mut expected_remove = Vec::with_capacity(41);
                expected_remove.extend_from_slice(&reversed_txid);
                expected_remove.push(b'R');
                expected_remove.extend_from_slice(&2u64.to_le_bytes());
                assert_eq!(
                    read_message(&mut subscriber).await,
                    ("sequence".to_owned(), expected_remove, 2)
                );
                assert_eq!(metric(metrics, "messages_sent_total", "sequence"), 3);
            })
            .await;
        }));
    }

    #[test]
    fn dropped_messages_log_rate_limited_per_topic_and_reason() {
        run(with_metrics(async |metrics| {
            let (_sender, mut publisher, address) = bind_both();
            let logs = std::cell::RefCell::new(Vec::new());
            let mut capture = |event: &crate::logging::Event<'_>| {
                let mut bytes = Vec::new();
                event.write(&mut bytes)?;
                logs.borrow_mut().push(String::from_utf8(bytes).unwrap());
                Ok::<(), std::io::Error>(())
            };

            let make_received = |topic, missed, sequence| super::Received {
                message: super::Message {
                    topic,
                    body: body(0x42, 32),
                    sequence,
                },
                missed,
            };

            publisher
                .publish(
                    &make_received(super::Topic::HashBlock, 5, 5),
                    metrics,
                    &mut capture,
                )
                .unwrap();
            assert!(logs.borrow().is_empty());
            assert_eq!(metric(metrics, "messages_dropped_total", "hashblock"), 0);

            let _clients = [
                tokio::net::TcpStream::connect(address).await.unwrap(),
                tokio::net::TcpStream::connect(address).await.unwrap(),
                tokio::net::TcpStream::connect(address).await.unwrap(),
            ];
            let mut streams = Vec::new();
            for _ in 0..3 {
                let super::EndpointListener::Tcp(ref listener) = publisher.endpoints[0].listener
                else {
                    panic!("expected tcp listener");
                };
                let (stream, _) = listener.accept().await.unwrap();
                streams.push(super::SubscriberStream::Tcp(stream));
            }
            let topics = publisher.endpoints[0].topics;
            let mut sub1 = super::Subscriber::new(streams.pop().unwrap(), topics);
            sub1.session.phase = super::Phase::Active {
                subscriptions: vec![b"hashblock".to_vec()],
            };
            let mut sub2 = super::Subscriber::new(streams.pop().unwrap(), topics);
            sub2.session.phase = super::Phase::Active {
                subscriptions: vec![b"hashblock".to_vec()],
            };
            let mut sub3 = super::Subscriber::new(streams.pop().unwrap(), topics);
            sub3.session.phase = super::Phase::Active {
                subscriptions: vec![b"rawblock".to_vec()],
            };
            publisher.subscribers.extend([sub1, sub2, sub3]);

            tokio::time::pause();
            publisher
                .publish(
                    &make_received(super::Topic::HashBlock, 3, 10),
                    metrics,
                    &mut capture,
                )
                .unwrap();
            assert_eq!(
                *logs.borrow(),
                ["level=warn event=zmq_dropped topic=hashblock reason=channel dropped=6\n"]
            );
            assert_eq!(metric(metrics, "messages_dropped_total", "hashblock"), 6);

            let before_interval = super::DROP_LOG_INTERVAL - std::time::Duration::from_millis(1);
            tokio::time::advance(before_interval).await;
            publisher
                .publish(
                    &make_received(super::Topic::HashBlock, 2, 13),
                    metrics,
                    &mut capture,
                )
                .unwrap();
            assert_eq!(logs.borrow().len(), 1);
            assert_eq!(metric(metrics, "messages_dropped_total", "hashblock"), 10);

            let filler = super::encode_message(&super::Message {
                topic: super::Topic::HashBlock,
                body: body(0x01, 32),
                sequence: 0,
            });
            for subscriber in &mut publisher.subscribers[..2] {
                while subscriber.queued_count(super::Topic::HashBlock)
                    < super::HighWaterMark::DEFAULT.get()
                {
                    subscriber.push_message(filler.clone());
                }
            }
            publisher
                .publish(
                    &make_received(super::Topic::HashBlock, 0, 14),
                    metrics,
                    &mut capture,
                )
                .unwrap();
            assert_eq!(
                *logs.borrow(),
                [
                    "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=6\n",
                    "level=warn event=zmq_dropped topic=hashblock reason=queue dropped=2\n",
                ]
            );

            publisher
                .publish(
                    &make_received(super::Topic::RawBlock, 4, 4),
                    metrics,
                    &mut capture,
                )
                .unwrap();
            assert_eq!(
                *logs.borrow(),
                [
                    "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=6\n",
                    "level=warn event=zmq_dropped topic=hashblock reason=queue dropped=2\n",
                    "level=warn event=zmq_dropped topic=rawblock reason=channel dropped=4\n",
                ]
            );

            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            publisher
                .publish(
                    &make_received(super::Topic::HashBlock, 1, 16),
                    metrics,
                    &mut capture,
                )
                .unwrap();
            assert_eq!(
                *logs.borrow(),
                [
                    "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=6\n",
                    "level=warn event=zmq_dropped topic=hashblock reason=queue dropped=2\n",
                    "level=warn event=zmq_dropped topic=rawblock reason=channel dropped=4\n",
                    "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=6\n",
                ]
            );

            tokio::time::advance(super::DROP_LOG_INTERVAL).await;
            publisher
                .publish(
                    &make_received(super::Topic::HashBlock, 1, 18),
                    metrics,
                    &mut capture,
                )
                .unwrap();
            assert_eq!(
                *logs.borrow(),
                [
                    "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=6\n",
                    "level=warn event=zmq_dropped topic=hashblock reason=queue dropped=2\n",
                    "level=warn event=zmq_dropped topic=rawblock reason=channel dropped=4\n",
                    "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=6\n",
                    "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=2\n",
                    "level=warn event=zmq_dropped topic=hashblock reason=queue dropped=4\n",
                ]
            );
        }));
    }

    #[test]
    fn serve_logs_channel_drops_and_propagates_drop_log_errors() {
        run(with_metrics(async |metrics| {
            let (mut sender, publisher, address) = bind_both();
            let logs = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let logs_writer = std::rc::Rc::clone(&logs);
            serve_during_with_log(
                publisher,
                metrics,
                move |event| {
                    let mut bytes = Vec::new();
                    event.write(&mut bytes)?;
                    logs_writer
                        .borrow_mut()
                        .push(String::from_utf8(bytes).unwrap());
                    Ok(())
                },
                async {
                    let mut subscriber = subscribe(address, b"hashblock").await;
                    let capacity = u32::try_from(super::MESSAGE_CHANNEL_CAPACITY).unwrap();
                    for _ in 0..capacity + 3 {
                        sender.send(super::Topic::HashBlock, body(0x55, 32));
                    }
                    for sequence in 0..capacity {
                        assert_eq!(read_message(&mut subscriber).await.2, sequence);
                    }
                    sender.send(super::Topic::HashBlock, body(0x55, 32));
                    assert_eq!(read_message(&mut subscriber).await.2, capacity + 3);
                    assert_eq!(
                        *logs.borrow(),
                        ["level=warn event=zmq_dropped topic=hashblock reason=channel dropped=3\n"]
                    );
                },
            )
            .await;
            sender.send(super::Topic::HashBlock, body(0x55, 32));
            assert_eq!(logs.borrow().len(), 1);
        }));

        run(with_metrics(async |metrics| {
            let (mut sender, publisher, address) = bind_both();
            let mut serve = std::pin::pin!(publisher.serve(metrics, |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "stdout closed",
                ))
            }));
            let client = async {
                let mut subscriber = subscribe(address, b"hashblock").await;
                let capacity = u32::try_from(super::MESSAGE_CHANNEL_CAPACITY).unwrap();
                for _ in 0..capacity + 1 {
                    sender.send(super::Topic::HashBlock, body(0x55, 32));
                }
                for _ in 0..capacity {
                    let _ = read_message(&mut subscriber).await;
                }
                sender.send(super::Topic::HashBlock, body(0x55, 32));
                std::future::pending::<()>().await;
            };
            let mut client = std::pin::pin!(client);
            let error = std::future::poll_fn(|context| {
                let _ = client.as_mut().poll(context);
                match serve.as_mut().poll(context) {
                    std::task::Poll::Ready(Ok(never)) => match never {},
                    std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(error),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            })
            .await;
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }));
    }

    #[test]
    fn drop_log_state_machine_saturates_flushes_and_preserves_state_on_log_error() {
        run(with_metrics(async |metrics| {
            tokio::time::pause();
            let t0 = tokio::time::Instant::now();
            let nz = |value| std::num::NonZeroU64::new(value).unwrap();

            let mut slot = super::DropLog::default();
            assert_eq!(slot, super::DropLog::Idle);
            assert_eq!(slot.pending_deadline(), None);
            assert_eq!(slot.plan_flush(t0), None);

            assert_eq!(
                slot.plan_record(nz(3), t0),
                super::DropLogAction::Emit {
                    dropped: nz(3),
                    next: super::DropLog::Quiet { last: t0 },
                }
            );
            slot = super::DropLog::Quiet { last: t0 };
            assert_eq!(slot.pending_deadline(), None);
            assert_eq!(slot.plan_flush(t0 + super::DROP_LOG_INTERVAL), None);

            let before_interval =
                t0 + super::DROP_LOG_INTERVAL - std::time::Duration::from_millis(1);
            assert_eq!(
                slot.plan_record(nz(u64::MAX - 2), before_interval),
                super::DropLogAction::Suppress {
                    next: super::DropLog::Pending {
                        last: t0,
                        dropped: nz(u64::MAX - 2),
                    },
                }
            );
            slot = super::DropLog::Pending {
                last: t0,
                dropped: nz(u64::MAX - 2),
            };
            assert_eq!(slot.pending_deadline(), Some(t0 + super::DROP_LOG_INTERVAL));
            assert_eq!(slot.plan_flush(before_interval), None);

            assert_eq!(
                slot.plan_record(nz(10), before_interval),
                super::DropLogAction::Suppress {
                    next: super::DropLog::Pending {
                        last: t0,
                        dropped: std::num::NonZeroU64::MAX,
                    },
                }
            );
            slot = super::DropLog::Pending {
                last: t0,
                dropped: std::num::NonZeroU64::MAX,
            };
            let at_interval = t0 + super::DROP_LOG_INTERVAL;
            assert_eq!(
                slot.plan_flush(at_interval),
                Some((
                    std::num::NonZeroU64::MAX,
                    super::DropLog::Quiet { last: at_interval },
                ))
            );

            let (_sender, mut publisher, _address) = bind_both();
            let err = publisher.record_drop(
                super::Topic::HashBlock,
                super::DropReason::Queue,
                nz(5),
                t0,
                &mut |_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "stdout closed",
                    ))
                },
            );
            assert_eq!(err.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
            assert_eq!(
                publisher.drop_logs[super::Topic::HashBlock.index()]
                    [super::DropReason::Queue.index()],
                super::DropLog::Idle
            );

            let mut emitted = Vec::new();
            publisher
                .record_drop(
                    super::Topic::HashBlock,
                    super::DropReason::Queue,
                    nz(5),
                    t0,
                    &mut |event| {
                        let mut bytes = Vec::new();
                        event.write(&mut bytes)?;
                        emitted.push(String::from_utf8(bytes).unwrap());
                        Ok::<(), std::io::Error>(())
                    },
                )
                .unwrap();
            assert_eq!(
                emitted,
                ["level=warn event=zmq_dropped topic=hashblock reason=queue dropped=5\n"]
            );

            publisher
                .record_drop(
                    super::Topic::HashBlock,
                    super::DropReason::Queue,
                    nz(7),
                    before_interval,
                    &mut |_| Ok::<(), std::io::Error>(()),
                )
                .unwrap();
            let err = publisher.flush_due_drops(at_interval, &mut |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "stdout closed",
                ))
            });
            assert_eq!(err.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
            assert_eq!(
                publisher.drop_logs[super::Topic::HashBlock.index()]
                    [super::DropReason::Queue.index()],
                super::DropLog::Pending {
                    last: t0,
                    dropped: nz(7),
                }
            );
            let t1 = t0 + std::time::Duration::from_secs(2);
            publisher.drop_logs[super::Topic::RawBlock.index()]
                [super::DropReason::Channel.index()] = super::DropLog::Pending {
                last: t1,
                dropped: nz(2),
            };
            assert_eq!(
                publisher.next_drop_flush_deadline(),
                Some(t0 + super::DROP_LOG_INTERVAL)
            );
            let mut flushed = Vec::new();
            publisher
                .flush_due_drops(at_interval, &mut |event| {
                    let mut bytes = Vec::new();
                    event.write(&mut bytes)?;
                    flushed.push(String::from_utf8(bytes).unwrap());
                    Ok::<(), std::io::Error>(())
                })
                .unwrap();
            assert_eq!(
                flushed,
                ["level=warn event=zmq_dropped topic=hashblock reason=queue dropped=7\n"]
            );
            assert_eq!(
                publisher.next_drop_flush_deadline(),
                Some(t1 + super::DROP_LOG_INTERVAL)
            );
            assert_eq!(metric(metrics, "messages_dropped_total", "hashblock"), 0);
        }));
    }

    #[test]
    fn serve_flushes_suppressed_drops_after_interval_without_further_drops() {
        run(with_metrics(async |metrics| {
            let (mut sender, publisher, address) = bind_both();
            let logs = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let logs_writer = std::rc::Rc::clone(&logs);
            serve_during_with_log(
                publisher,
                metrics,
                move |event| {
                    let mut bytes = Vec::new();
                    event.write(&mut bytes)?;
                    logs_writer
                        .borrow_mut()
                        .push(String::from_utf8(bytes).unwrap());
                    Ok(())
                },
                async {
                    let mut subscriber = subscribe(address, b"hashblock").await;
                    tokio::time::pause();
                    let capacity = u32::try_from(super::MESSAGE_CHANNEL_CAPACITY).unwrap();

                    for _ in 0..capacity + 2 {
                        sender.send(super::Topic::HashBlock, body(0x55, 32));
                    }
                    for sequence in 0..capacity {
                        assert_eq!(read_message(&mut subscriber).await.2, sequence);
                    }
                    sender.send(super::Topic::HashBlock, body(0x55, 32));
                    assert_eq!(read_message(&mut subscriber).await.2, capacity + 2);
                    assert_eq!(
                        *logs.borrow(),
                        ["level=warn event=zmq_dropped topic=hashblock reason=channel dropped=2\n"]
                    );

                    tokio::time::advance(std::time::Duration::from_secs(1)).await;
                    for _ in 0..capacity + 4 {
                        sender.send(super::Topic::HashBlock, body(0x55, 32));
                    }
                    for sequence in capacity + 3..2 * capacity + 3 {
                        assert_eq!(read_message(&mut subscriber).await.2, sequence);
                    }
                    sender.send(super::Topic::HashBlock, body(0x55, 32));
                    assert_eq!(read_message(&mut subscriber).await.2, 2 * capacity + 7);
                    assert_eq!(logs.borrow().len(), 1);

                    tokio::time::advance(
                        super::DROP_LOG_INTERVAL - std::time::Duration::from_secs(1),
                    )
                    .await;
                    for _ in 0..4 {
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(
                        *logs.borrow(),
                        [
                            "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=2\n",
                            "level=warn event=zmq_dropped topic=hashblock reason=channel dropped=4\n",
                        ]
                    );
                },
            )
            .await;
            sender.send(super::Topic::HashBlock, body(0x55, 32));
        }));

        run(with_metrics(async |metrics| {
            let (mut sender, publisher, address) = bind_both();
            let mut emitted = 0u32;
            let mut serve = std::pin::pin!(publisher.serve(metrics, move |_| {
                emitted += 1;
                if emitted == 1 {
                    Ok(())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "stdout closed",
                    ))
                }
            }));
            let client = async {
                let mut subscriber = subscribe(address, b"hashblock").await;
                tokio::time::pause();
                let capacity = u32::try_from(super::MESSAGE_CHANNEL_CAPACITY).unwrap();
                for _ in 0..capacity + 1 {
                    sender.send(super::Topic::HashBlock, body(0x55, 32));
                }
                for sequence in 0..capacity {
                    assert_eq!(read_message(&mut subscriber).await.2, sequence);
                }
                sender.send(super::Topic::HashBlock, body(0x55, 32));
                assert_eq!(read_message(&mut subscriber).await.2, capacity + 1);

                for _ in 0..capacity + 1 {
                    sender.send(super::Topic::HashBlock, body(0x55, 32));
                }
                for sequence in capacity + 2..2 * capacity + 2 {
                    assert_eq!(read_message(&mut subscriber).await.2, sequence);
                }
                sender.send(super::Topic::HashBlock, body(0x55, 32));
                assert_eq!(read_message(&mut subscriber).await.2, 2 * capacity + 3);

                tokio::time::advance(super::DROP_LOG_INTERVAL).await;
                std::future::pending::<()>().await;
            };
            let mut client = std::pin::pin!(client);
            let error = std::future::poll_fn(|context| {
                let _ = client.as_mut().poll(context);
                match serve.as_mut().poll(context) {
                    std::task::Poll::Ready(Ok(never)) => match never {},
                    std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(error),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            })
            .await;
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }));
    }

    fn temp_ipc_dir(name: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("elo-zmq-{name}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(dir).unwrap()
    }

    fn ipc(path: &std::path::Path) -> super::EndpointAddress {
        super::EndpointAddress::Ipc(super::IpcPath::new(path).unwrap())
    }

    #[test]
    fn ipc_paths_name_a_file_and_exclude_libzmq_abstract_and_wildcard_names() {
        for good in [
            "/run/elo.sock",
            "elo.sock",
            "../elo.sock",
            "./@elo",
            "./*",
            "/run/@elo",
        ] {
            let path = super::IpcPath::new(good).unwrap();
            assert_eq!(path.as_path(), std::path::Path::new(good));
            assert_eq!(path.to_string(), format!("ipc://{good}"));
        }
        for bad in [
            "",
            "/",
            ".",
            "..",
            "/run/",
            "/run/.",
            "/run/..",
            "/run/e\0lo",
            "@elo",
            "@",
            "*",
            "*.sock",
        ] {
            assert_eq!(super::IpcPath::new(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn ipc_socket_bind_publish_and_cleanup_on_drop() {
        run(with_metrics(async |metrics| {
            let dir = temp_ipc_dir("bind-publish");
            let sock = dir.join("hashblock.sock");
            let addresses = super::Addresses {
                hashblock: vec![ipc(&sock)],
                ..super::Addresses::default()
            };
            let (mut sender, publisher) = super::bind(addresses, || 0).unwrap().unwrap();
            assert!(sock.exists());
            let notifications = publisher.notifications();
            assert_eq!(notifications.len(), 1);
            let first = &notifications.entries[0];
            assert_eq!(first.topic(), super::Topic::HashBlock);
            assert_eq!(first.address().uri(), format!("ipc://{}", sock.display()));
            assert_eq!(first.hwm(), super::HighWaterMark::DEFAULT);

            serve_during(publisher, metrics, async {
                let mut subscriber = subscribe_ipc(&sock, b"hashblock").await;
                let expected_body = body(0xab, 32);
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                sender.send(
                    super::Topic::HashBlock,
                    std::sync::Arc::clone(&expected_body),
                );
                let (topic, payload, seq) = read_message(&mut subscriber).await;
                assert_eq!(topic, "hashblock");
                assert_eq!(payload, expected_body.as_ref());
                assert_eq!(seq, 0);
            })
            .await;

            assert!(!sock.exists());
            let _ = std::fs::remove_dir_all(&dir);
        }));
    }

    #[test]
    fn ipc_socket_lifecycle_stale_live_regular_file_and_missing_parent() {
        run(async {
            let dir = temp_ipc_dir("lifecycle");

            let stale = dir.join("stale.sock");
            {
                let _listener = std::os::unix::net::UnixListener::bind(&stale).unwrap();
            }
            assert!(stale.exists());
            let addresses = super::Addresses {
                hashblock: vec![ipc(&stale)],
                ..super::Addresses::default()
            };
            let (_sender, publisher) = super::bind(addresses.clone(), || 0).unwrap().unwrap();
            assert!(stale.exists());

            let Err(live_err) = super::bind(addresses, || 0) else {
                panic!("expected live socket bind to fail");
            };
            assert_eq!(live_err.error.kind(), std::io::ErrorKind::AddrInUse);

            drop(publisher);
            assert!(!stale.exists());

            let regular = dir.join("not-a-socket.txt");
            std::fs::write(&regular, b"keep me").unwrap();
            let regular_addresses = super::Addresses {
                hashblock: vec![ipc(&regular)],
                ..super::Addresses::default()
            };
            let Err(regular_err) = super::bind(regular_addresses, || 0) else {
                panic!("expected regular file bind to fail");
            };
            assert_eq!(regular_err.error.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(std::fs::read(&regular).unwrap(), b"keep me");

            let missing = dir.join("nonexistent-subdir").join("elo.sock");
            let missing_addresses = super::Addresses {
                hashblock: vec![ipc(&missing)],
                ..super::Addresses::default()
            };
            let Err(missing_err) = super::bind(missing_addresses, || 0) else {
                panic!("expected missing parent bind to fail");
            };
            assert_eq!(missing_err.error.kind(), std::io::ErrorKind::NotFound);
            assert_eq!(missing_err.address, ipc(&missing));

            let bound_first = dir.join("bound-first.sock");
            let partial_addresses = super::Addresses {
                rawblock: vec![ipc(&bound_first)],
                hashblock: vec![ipc(&regular)],
                ..super::Addresses::default()
            };
            assert!(super::bind(partial_addresses, || 0).is_err());
            assert!(!bound_first.exists());

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn shared_ipc_listener_canonical_path_and_deduplication() {
        run(async {
            let dir = temp_ipc_dir("shared-ipc");
            let sub = dir.join("sub");
            std::fs::create_dir_all(&sub).unwrap();
            let direct = dir.join("shared.sock");
            let alias = sub.join("..").join("shared.sock");

            let addresses = super::Addresses {
                rawblock: vec![ipc(&direct), ipc(&alias)],
                hashblock: vec![ipc(&alias)],
                ..super::Addresses::default()
            };
            let (_sender, publisher) = super::bind(addresses, || 0).unwrap().unwrap();
            assert_eq!(publisher.endpoints.len(), 1);
            let notifications = publisher.notifications();
            assert_eq!(notifications.len(), 2);
            assert_eq!(notifications.entries[0].topic(), super::Topic::RawBlock);
            assert_eq!(notifications.entries[1].topic(), super::Topic::HashBlock);
            drop(publisher);
            assert!(!direct.exists());
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn repeatable_endpoints_fan_out_across_tcp_and_ipc() {
        run(with_metrics(async |metrics| {
            let dir = temp_ipc_dir("fanout");
            let sock = dir.join("fanout.sock");
            let addresses = super::Addresses {
                hashblock: vec![
                    super::EndpointAddress::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
                    ipc(&sock),
                ],
                ..super::Addresses::default()
            };
            let (mut sender, publisher) = super::bind(addresses, || 0).unwrap().unwrap();
            let notifications = publisher.notifications();
            assert_eq!(notifications.len(), 2);
            let tcp_addr = notifications
                .iter()
                .find_map(|n| n.address().tcp())
                .unwrap();

            serve_during(publisher, metrics, async {
                let mut tcp_sub = subscribe(tcp_addr, b"hashblock").await;
                let mut ipc_sub = subscribe_ipc(&sock, b"hashblock").await;
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }

                let expected = body(0xcd, 32);
                sender.send(super::Topic::HashBlock, std::sync::Arc::clone(&expected));

                let (t1, p1, s1) = read_message(&mut tcp_sub).await;
                let (t2, p2, s2) = read_message(&mut ipc_sub).await;
                assert_eq!(t1, "hashblock");
                assert_eq!(p1, expected.as_ref());
                assert_eq!(s1, 0);
                assert_eq!(t2, "hashblock");
                assert_eq!(p2, expected.as_ref());
                assert_eq!(s2, 0);
            })
            .await;

            let _ = std::fs::remove_dir_all(&dir);
        }));
    }

    #[test]
    fn per_topic_hwm_is_enforced_independently_on_shared_listener() {
        run(with_metrics(async |metrics| {
            let (_sender, mut publisher, tcp_addr) = bind_both();
            publisher.hwm = super::TopicHwm {
                hashblock: super::HighWaterMark::new(2).unwrap(),
                rawblock: super::HighWaterMark::new(4).unwrap(),
                ..super::TopicHwm::default()
            };

            let _client = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
            let super::EndpointListener::Tcp(ref listener) = publisher.endpoints[0].listener else {
                panic!("expected tcp listener");
            };
            let (stream, _) = listener.accept().await.unwrap();
            let mut sub = super::Subscriber::new(
                super::SubscriberStream::Tcp(stream),
                publisher.endpoints[0].topics,
            );
            sub.session.phase = super::Phase::Active {
                subscriptions: vec![b"hashblock".to_vec(), b"rawblock".to_vec()],
            };
            publisher.subscribers.push(sub);

            for seq in 0..5u32 {
                publisher
                    .publish(
                        &super::Received {
                            message: super::Message {
                                topic: super::Topic::HashBlock,
                                body: body(0x11, 32),
                                sequence: seq,
                            },
                            missed: 0,
                        },
                        metrics,
                        &mut |_| Ok::<(), std::io::Error>(()),
                    )
                    .unwrap();
            }
            assert_eq!(metric(metrics, "messages_dropped_total", "hashblock"), 3);
            assert_eq!(metric(metrics, "messages_dropped_total", "rawblock"), 0);

            for seq in 0..6u32 {
                publisher
                    .publish(
                        &super::Received {
                            message: super::Message {
                                topic: super::Topic::RawBlock,
                                body: body(0x22, 16),
                                sequence: seq,
                            },
                            missed: 0,
                        },
                        metrics,
                        &mut |_| Ok::<(), std::io::Error>(()),
                    )
                    .unwrap();
            }
            assert_eq!(metric(metrics, "messages_dropped_total", "hashblock"), 3);
            assert_eq!(metric(metrics, "messages_dropped_total", "rawblock"), 2);
            assert_eq!(
                publisher.subscribers[0].queued_by_topic[super::Topic::HashBlock.index()],
                2
            );
            assert_eq!(
                publisher.subscribers[0].queued_by_topic[super::Topic::RawBlock.index()],
                4
            );
        }));
    }

    #[test]
    fn message_wire_uses_short_lengths_through_255_and_big_endian_long_lengths() {
        for (length, header) in [
            (255, b"\x01\xff".as_slice()),
            (256, b"\x03\0\0\0\0\0\0\x01\0"),
        ] {
            let message = super::Message {
                topic: super::Topic::RawTx,
                body: body(0x5a, length),
                sequence: 0x12345678,
            };
            let encoded = super::encode_message(&message);
            let expected = [
                b"\x01\x05rawtx".as_slice(),
                header,
                &message.body,
                b"\0\x04\x78\x56\x34\x12",
            ]
            .concat();
            assert_eq!(encoded.topic, message.topic);
            assert_eq!(encoded.bytes.as_ref(), expected);
        }
    }

    fn add_subscriber(publisher: &mut super::Publisher, prefix: &[u8]) -> tokio::net::UnixStream {
        let (stream, client) = tokio::net::UnixStream::pair().unwrap();
        let mut subscriber = super::Subscriber::new(
            super::SubscriberStream::Unix(stream),
            publisher.endpoints[0].topics,
        );
        subscriber.session.phase = super::Phase::Active {
            subscriptions: vec![prefix.to_vec()],
        };
        publisher.subscribers.push(subscriber);
        client
    }

    #[test]
    fn publish_encodes_shared_wire_buffer_once_across_subscribers_and_releases_body() {
        run(with_metrics(async |metrics| {
            let (_sender, mut publisher, _) = bind_both();
            let [mut first, mut second, _other] =
                [b"rawblock".as_slice(), b"rawblock", b"hashblock"]
                    .map(|prefix| add_subscriber(&mut publisher, prefix));

            let payload = body(0x5a, 300);
            let mut expected_wire = Vec::new();
            super::encode_frame(&mut expected_wire, MORE, b"rawblock");
            super::encode_frame(&mut expected_wire, MORE, &payload);
            super::encode_frame(&mut expected_wire, LAST, &7u32.to_le_bytes());

            super::ENCODE_MESSAGE_CALLS.with(|calls| calls.set(0));
            {
                let received = super::Received {
                    message: super::Message {
                        topic: super::Topic::RawBlock,
                        body: std::sync::Arc::clone(&payload),
                        sequence: 7,
                    },
                    missed: 0,
                };
                publisher
                    .publish(&received, metrics, &mut |_| Ok::<(), std::io::Error>(()))
                    .unwrap();
            }

            assert_eq!(super::ENCODE_MESSAGE_CALLS.with(std::cell::Cell::get), 1);
            assert_eq!(std::sync::Arc::strong_count(&payload), 1);
            assert_eq!(publisher.subscribers[0].queue.len(), 1);
            assert_eq!(publisher.subscribers[1].queue.len(), 1);
            assert_eq!(publisher.subscribers[2].queue.len(), 0);
            assert!(std::sync::Arc::ptr_eq(
                &publisher.subscribers[0].queue[0].bytes,
                &publisher.subscribers[1].queue[0].bytes,
            ));

            let queued = std::sync::Arc::clone(&publisher.subscribers[0].queue[0].bytes);
            for (subscriber, written) in publisher.subscribers[..2]
                .iter_mut()
                .zip([1, queued.len() - 1])
            {
                let greeting = subscriber.next_write().unwrap();
                let super::WritePayload::Control(bytes) = greeting.payload else {
                    panic!("expected greeting before message");
                };
                assert_eq!(bytes, super::encode_greeting());

                let mut message_write = subscriber.next_write().unwrap();
                assert_eq!(message_write.written, 0);
                let super::WritePayload::Message(message) = &message_write.payload else {
                    panic!("expected shared message");
                };
                assert_eq!(message.topic, super::Topic::RawBlock);
                assert_eq!(message.bytes.as_ref(), expected_wire);
                assert!(std::sync::Arc::ptr_eq(&queued, &message.bytes));
                assert_eq!(subscriber.queued_count(message.topic), 0);
                message_write.written = written;
                subscriber.write = Some(message_write);
            }

            assert_eq!(metric(metrics, "messages_sent_total", "rawblock"), 0);
            let receive = serve_during(publisher, metrics, async {
                let mut suffix = vec![0; expected_wire.len() - 1];
                first.read_exact(&mut suffix).await.unwrap();
                assert_eq!(suffix, expected_wire[1..]);
                assert_eq!(
                    second.read_u8().await.unwrap(),
                    *expected_wire.last().unwrap()
                );
            });
            tokio::time::timeout(std::time::Duration::from_secs(2), receive)
                .await
                .unwrap();
            assert_eq!(metric(metrics, "messages_sent_total", "rawblock"), 2);
            assert_eq!(super::ENCODE_MESSAGE_CALLS.with(std::cell::Cell::get), 1);
            assert_eq!(std::sync::Arc::strong_count(&queued), 1);
        }));
    }

    #[test]
    fn publish_skips_encoding_when_no_subscriber_accepts_and_preserves_drop_metrics() {
        run(with_metrics(async |metrics| {
            let (_sender, mut publisher, _) = bind_both();
            publisher.hwm = super::TopicHwm {
                rawblock: super::HighWaterMark::new(1).unwrap(),
                ..super::TopicHwm::default()
            };
            let logs = std::cell::RefCell::new(Vec::new());
            let mut capture = |event: &crate::logging::Event<'_>| -> Result<(), std::io::Error> {
                let mut bytes = Vec::new();
                event.write(&mut bytes)?;
                logs.borrow_mut().push(String::from_utf8(bytes).unwrap());
                Ok(())
            };

            let make_rawblock = |missed, sequence| super::Received {
                message: super::Message {
                    topic: super::Topic::RawBlock,
                    body: body(0x33, 64),
                    sequence,
                },
                missed,
            };

            super::ENCODE_MESSAGE_CALLS.with(|calls| calls.set(0));
            publisher
                .publish(&make_rawblock(2, 0), metrics, &mut capture)
                .unwrap();
            assert_eq!(super::ENCODE_MESSAGE_CALLS.with(std::cell::Cell::get), 0);
            assert_eq!(metric(metrics, "messages_dropped_total", "rawblock"), 0);
            assert!(logs.borrow().is_empty());

            let _clients = [b"hashblock".as_slice(), b"rawblock", b"rawblock"]
                .map(|prefix| add_subscriber(&mut publisher, prefix));

            let filler = super::encode_message(&super::Message {
                topic: super::Topic::RawBlock,
                body: body(0x11, 16),
                sequence: 0,
            });
            publisher.subscribers[1].push_message(filler.clone());
            publisher.subscribers[2].push_message(filler);

            super::ENCODE_MESSAGE_CALLS.with(|calls| calls.set(0));
            publisher
                .publish(&make_rawblock(3, 4), metrics, &mut capture)
                .unwrap();
            assert_eq!(super::ENCODE_MESSAGE_CALLS.with(std::cell::Cell::get), 0);
            assert_eq!(metric(metrics, "messages_dropped_total", "rawblock"), 8);
            assert_eq!(
                *logs.borrow(),
                [
                    "level=warn event=zmq_dropped topic=rawblock reason=channel dropped=6\n",
                    "level=warn event=zmq_dropped topic=rawblock reason=queue dropped=2\n",
                ]
            );
        }));
    }
}

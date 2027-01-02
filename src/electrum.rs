use std::fmt::Write;
use std::future::Future;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::json::{Value, hex_lower};
use crate::rpc::{hex_bytes, hex_lower_reversed, hex_reversed_32};
use crate::serialize::{Decode, Encode};

pub const CONNECTIONS_MAX: usize = 64;

const CONNECTIONS_MAX_NON_ZERO: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(CONNECTIONS_MAX).unwrap();

pub const CONNECTIONS_PER_IP_MAX_DEFAULT: usize = 12;

const CONNECTIONS_PER_IP_MAX_DEFAULT_NON_ZERO: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(CONNECTIONS_PER_IP_MAX_DEFAULT).unwrap();

const LISTEN_BACKLOG: u32 = 64;

pub const SUBSCRIPTIONS_PER_CONNECTION_MAX: usize = 4_096;

pub const SUBSCRIPTIONS_PER_IP_MAX_DEFAULT: usize = 16_384;

const SUBSCRIPTIONS_PER_IP_MAX_DEFAULT_NON_ZERO: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(SUBSCRIPTIONS_PER_IP_MAX_DEFAULT).unwrap();

pub const SUBSCRIPTIONS_PER_IP_MAX_LIMIT: usize =
    CONNECTIONS_MAX * SUBSCRIPTIONS_PER_CONNECTION_MAX;

pub const LIMIT_EXCLUDE_MAX: usize = 64;

pub const LIMIT_EXCLUDE_FORMAT: &str = "<ip>[/<prefix|netmask>]";

pub const REQUEST_LINE_BYTES_MAX: usize = 1_048_576;

pub const BATCH_REQUESTS_MAX: usize = SUBSCRIPTIONS_PER_CONNECTION_MAX;

pub const BATCH_CHECKPOINT_REQUESTS_MAX: usize = 16;

const CHECKPOINT_BRANCH_CACHE_MAX: usize = 64;

const _: () = assert!(BATCH_CHECKPOINT_REQUESTS_MAX > 0);
const _: () = assert!(BATCH_CHECKPOINT_REQUESTS_MAX <= BATCH_REQUESTS_MAX);
const _: () = assert!(CHECKPOINT_BRANCH_CACHE_MAX > 0);

pub const SCRIPT_HASH_CANDIDATES_MAX: usize = 10_000;

pub const RESPONSE_BYTES_MAX: usize = 4 * 1024 * 1024;

const RESPONSE_BYTES_MIN: usize = 128;

pub const BLOCK_HEADERS_COUNT_MAX: usize = 2_016;

const BLOCK_READ_CONCURRENCY_MAX: usize = 4;

const NOTIFY_BATCH_MAX: usize = 16;

const NOTIFY_DEFERRALS_MAX: usize = 16;

const NOTIFY_CONCURRENCY_MAX: usize = BLOCK_READ_CONCURRENCY_MAX;

const READ_CHUNK_BYTES: usize = 8_192;

const READ_BUFFER_BYTES_MAX: usize = REQUEST_LINE_BYTES_MAX + 1 + READ_CHUNK_BYTES;

pub const WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub const WS_HANDSHAKE_HEAD_BYTES_MAX: usize = 8 * 1024;

pub const WS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const WS_CONTROL_PAYLOAD_BYTES_MAX: usize = 125;

const WS_FRAME_HEADER_BYTES_MAX: usize = 14;

const WS_READ_BUFFER_BYTES_MAX: usize =
    WS_FRAME_HEADER_BYTES_MAX + REQUEST_LINE_BYTES_MAX + READ_CHUNK_BYTES;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const WS_KEY_DECODED_BYTES: usize = 16;

const WS_OPCODE_CONTINUATION: u8 = 0x0;
const WS_OPCODE_TEXT: u8 = 0x1;
const WS_OPCODE_BINARY: u8 = 0x2;
const WS_OPCODE_CLOSE: u8 = 0x8;
const WS_OPCODE_PING: u8 = 0x9;
const WS_OPCODE_PONG: u8 = 0xA;

const WS_CLOSE_NORMAL: u16 = 1000;
const WS_CLOSE_GOING_AWAY: u16 = 1001;
const WS_CLOSE_PROTOCOL_ERROR: u16 = 1002;
const WS_CLOSE_UNSUPPORTED_DATA: u16 = 1003;
const WS_CLOSE_INVALID_PAYLOAD: u16 = 1007;
const WS_CLOSE_MESSAGE_TOO_BIG: u16 = 1009;

const WS_CLOSE_REASON_BYTES_MAX: usize = WS_CONTROL_PAYLOAD_BYTES_MAX - 2;

const _: () = assert!(WS_HANDSHAKE_HEAD_BYTES_MAX == 8_192);
const _: () = assert!(REQUEST_LINE_BYTES_MAX == 1_048_576);
const _: () = assert!(WS_CONTROL_PAYLOAD_BYTES_MAX == 125);
const _: () = assert!(IDLE_TIMEOUT_UNSUBSCRIBED.as_secs() == 30);
const _: () = assert!(IDLE_TIMEOUT_SUBSCRIBED.as_secs() == 600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WsClose {
    code: u16,
    reason: &'static str,
}

impl WsClose {
    const fn new(code: u16, reason: &'static str) -> Self {
        assert!(!reason.is_empty());
        assert!(reason.len() <= WS_CLOSE_REASON_BYTES_MAX);
        Self { code, reason }
    }

    const fn echo(code: u16) -> Self {
        Self { code, reason: "" }
    }
}

#[derive(Clone, Copy)]
enum GoingAway {
    Shutdown,
    IdleUnsubscribed,
    IdleSubscribed,
}

const WS_CLOSE_MESSAGE_TOO_BIG_REASON: WsClose = WsClose::new(
    WS_CLOSE_MESSAGE_TOO_BIG,
    "message exceeds maximum length (max 1048576 bytes)",
);
const WS_CLOSE_BINARY_UNSUPPORTED: WsClose = WsClose::new(
    WS_CLOSE_UNSUPPORTED_DATA,
    "binary frames are not supported; send UTF-8 text frames",
);
const WS_CLOSE_INVALID_UTF8_MESSAGE: WsClose = WsClose::new(
    WS_CLOSE_INVALID_PAYLOAD,
    "text frame payload is not valid UTF-8",
);
const WS_CLOSE_INVALID_UTF8_CLOSE_REASON: WsClose = WsClose::new(
    WS_CLOSE_INVALID_PAYLOAD,
    "close frame reason is not valid UTF-8",
);
const WS_CLOSE_PROTOCOL_RSV_BITS: WsClose = WsClose::new(
    WS_CLOSE_PROTOCOL_ERROR,
    "reserved WebSocket frame bits must be zero",
);
const WS_CLOSE_PROTOCOL_UNKNOWN_OPCODE: WsClose = WsClose::new(
    WS_CLOSE_PROTOCOL_ERROR,
    "unsupported WebSocket frame opcode",
);
const WS_CLOSE_PROTOCOL_UNMASKED: WsClose = WsClose::new(
    WS_CLOSE_PROTOCOL_ERROR,
    "client WebSocket frames must be masked",
);
const WS_CLOSE_PROTOCOL_CONTROL_FRAME: WsClose = WsClose::new(
    WS_CLOSE_PROTOCOL_ERROR,
    "control frames must not be fragmented or exceed 125 bytes",
);
const WS_CLOSE_PROTOCOL_LENGTH_ENCODING: WsClose = WsClose::new(
    WS_CLOSE_PROTOCOL_ERROR,
    "invalid WebSocket frame payload length encoding",
);
const WS_CLOSE_PROTOCOL_CLOSE_PAYLOAD: WsClose = WsClose::new(
    WS_CLOSE_PROTOCOL_ERROR,
    "invalid WebSocket close frame payload",
);
const WS_CLOSE_PROTOCOL_UNEXPECTED_CONTINUATION: WsClose = WsClose::new(
    WS_CLOSE_PROTOCOL_ERROR,
    "unexpected continuation frame without an active fragmented message",
);
const WS_CLOSE_PROTOCOL_INTERLEAVED_TEXT: WsClose = WsClose::new(
    WS_CLOSE_PROTOCOL_ERROR,
    "new text frame started before previous fragmented message finished",
);

pub const IDLE_TIMEOUT_UNSUBSCRIBED: std::time::Duration = std::time::Duration::from_secs(30);

pub const IDLE_TIMEOUT_SUBSCRIBED: std::time::Duration = std::time::Duration::from_secs(600);

const TLS_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

const WS_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

const ENDPOINTS_MAX: usize = 4;

const PEM_FILE_BYTES_MAX: u64 = 1_048_576;

const TLS_CERT_CHAIN_MAX: usize = 64;

const ACCEPT_ERROR_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);

const FAILURE_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const EVENTS_PER_POLL_MAX: usize = 16;

const SHUTDOWN_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

const FEE_RATE_SAT_PER_KVB_MAX_DEFAULT: u64 = crate::transaction::COIN as u64 / 10;

const FEE_HISTOGRAM_BIN_VSIZE: usize = 50_000;

const MEMPOOL_RECENT_COUNT_MAX: usize = crate::mempool::RECENT_COUNT_MAX;

const SERVER_VERSION: &str = concat!("elo ", env!("CARGO_PKG_VERSION"));

pub const PROTOCOL_VERSION_MIN: &str = "1.4";

pub const PROTOCOL_VERSION_MAX: &str = "1.7";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ProtocolVersion((u32, u32, u32));

impl ProtocolVersion {
    const MIN: Self = Self((1, 4, 0));

    const V1_6: Self = Self((1, 6, 0));

    const V1_7: Self = Self((1, 7, 0));

    const MAX: Self = Self::V1_7;

    const fn is_at_least(self, other: Self) -> bool {
        let (left_major, left_minor, left_patch) = self.0;
        let (right_major, right_minor, right_patch) = other.0;
        if left_major != right_major {
            return left_major > right_major;
        }
        if left_minor != right_minor {
            return left_minor > right_minor;
        }
        left_patch >= right_patch
    }

    const fn uses_headers_array(self) -> bool {
        self.is_at_least(Self::V1_6)
    }

    fn from_supported(tuple: (u32, u32, u32)) -> Option<Self> {
        if Self::MIN.0 <= tuple && tuple <= Self::MAX.0 {
            let version = Self(tuple);
            assert!(version >= Self::MIN);
            assert!(version <= Self::MAX);
            Some(version)
        } else {
            None
        }
    }

    fn negotiate(value: &Value) -> Option<Self> {
        let candidate = match value {
            Value::Array(range) if range.len() == 2 => {
                let min = parse_version_tuple(&range[0])?;
                let max = parse_version_tuple(&range[1])?;
                if min > max {
                    return None;
                }
                let low = min.max(Self::MIN.0);
                let high = max.min(Self::MAX.0);
                if low <= high { high } else { return None }
            }
            other => parse_version_tuple(other)?,
        };
        let negotiated = Self::from_supported(candidate)?;
        assert!(negotiated >= Self::MIN);
        assert!(negotiated <= Self::MAX);
        Some(negotiated)
    }

    fn format(self) -> String {
        assert!(self >= Self::MIN);
        assert!(self <= Self::MAX);
        let (major, minor, patch) = self.0;
        let formatted = if patch == 0 {
            format!("{major}.{minor}")
        } else {
            format!("{major}.{minor}.{patch}")
        };
        assert_eq!(
            parse_version_tuple(&Value::String(formatted.clone())),
            Some(self.0)
        );
        formatted
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ProtocolNegotiation {
    #[default]
    Unnegotiated,
    Negotiated(ProtocolVersion),
}

impl ProtocolNegotiation {
    fn active(self) -> ProtocolVersion {
        let version = match self {
            Self::Unnegotiated => ProtocolVersion::MIN,
            Self::Negotiated(version) => version,
        };
        assert!(version >= ProtocolVersion::MIN);
        assert!(version <= ProtocolVersion::MAX);
        version
    }

    fn negotiate(&mut self, version: ProtocolVersion) -> Result<ProtocolVersion, RpcError> {
        assert!(version >= ProtocolVersion::MIN);
        assert!(version <= ProtocolVersion::MAX);
        match *self {
            Self::Unnegotiated => {
                *self = Self::Negotiated(version);
                assert_eq!(self.active(), version);
                Ok(version)
            }
            Self::Negotiated(_) => Err(RpcError::new(ERR_ELECTRUM, "server.version already sent")),
        }
    }
}

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL: i64 = -32603;
const ERR_ELECTRUM: i64 = 1;
const ERR_HISTORY_TOO_LARGE: i64 = 10_001;

const ERROR_RESPONSE_OVERSIZED_MESSAGE: &str = "error response exceeds maximum size";

const UNKNOWN_METHOD_NAME_BYTES_MAX: usize = 64;

const ERROR_ENVELOPE_PREFIX: &str = r#"{"jsonrpc":"2.0","error":{"code":"#;
const ERROR_ENVELOPE_MESSAGE_KEY: &str = r#","message":"#;
const ERROR_ENVELOPE_ID_KEY: &str = r#"},"id":"#;
const ERROR_ENVELOPE_SUFFIX: &str = "}";

const ERROR_ENVELOPE_OVERHEAD_BYTES: usize = ERROR_ENVELOPE_PREFIX.len()
    + ERROR_ENVELOPE_MESSAGE_KEY.len()
    + 2
    + ERROR_ENVELOPE_ID_KEY.len()
    + 4
    + ERROR_ENVELOPE_SUFFIX.len();

const I64_DECIMAL_BYTES_MAX: usize = "-9223372036854775808".len();

const STATIC_ERROR_ENVELOPE_BYTES_MAX: usize =
    ERROR_ENVELOPE_OVERHEAD_BYTES + I64_DECIMAL_BYTES_MAX + ERROR_RESPONSE_OVERSIZED_MESSAGE.len();

const _: () = assert!(LISTEN_BACKLOG as usize == CONNECTIONS_MAX);
const _: () = assert!(CONNECTIONS_MAX >= 1);
const _: () = assert!(CONNECTIONS_PER_IP_MAX_DEFAULT >= 1);
const _: () = assert!(CONNECTIONS_PER_IP_MAX_DEFAULT <= CONNECTIONS_MAX);
const _: () = assert!(SUBSCRIPTIONS_PER_CONNECTION_MAX >= 1);
const _: () = assert!(SUBSCRIPTIONS_PER_IP_MAX_DEFAULT >= 1);
const _: () = assert!(SUBSCRIPTIONS_PER_IP_MAX_DEFAULT <= SUBSCRIPTIONS_PER_IP_MAX_LIMIT);
const _: () = assert!(LIMIT_EXCLUDE_MAX >= 2);
const _: () = assert!(REQUEST_LINE_BYTES_MAX >= 2 * crate::policy::STANDARD_TX_WEIGHT_MAX);
const _: () = assert!(crate::mempool_accept::PACKAGE_COUNT_MAX >= 1);
const _: () = assert!(REQUEST_LINE_BYTES_MAX >= 2 * crate::mempool_accept::PACKAGE_WEIGHT_MAX);
const _: () = assert!(BATCH_REQUESTS_MAX >= SUBSCRIPTIONS_PER_CONNECTION_MAX);
const _: () = assert!(SCRIPT_HASH_CANDIDATES_MAX >= 1);
const _: () = assert!(SCRIPT_HASH_CANDIDATES_MAX <= crate::txindex::ELECTRUM_PREFIX_CANDIDATES_MAX);
const _: () = assert!(RESPONSE_BYTES_MAX >= REQUEST_LINE_BYTES_MAX);
const _: () = assert!(RESPONSE_BYTES_MIN >= STATIC_ERROR_ENVELOPE_BYTES_MAX);
const _: () = assert!(
    ERROR_ENVELOPE_OVERHEAD_BYTES
        == r#"{"jsonrpc":"2.0","error":{"code":,"message":""},"id":null}"#.len()
);
const _: () = assert!(BATCH_REQUESTS_MAX < usize::MAX);
const _: () = assert!(RESPONSE_BYTES_MAX >= RESPONSE_BYTES_MIN);
const _: () = assert!(UNKNOWN_METHOD_NAME_BYTES_MAX >= 4);
const _: () = {
    let bytes = ERROR_RESPONSE_OVERSIZED_MESSAGE.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        assert!(byte >= 0x20);
        assert!(byte < 0x7f);
        assert!(byte != b'"');
        assert!(byte != b'\\');
        index += 1;
    }
};
const _: () = assert!(BLOCK_HEADERS_COUNT_MAX == 2_016);
const _: () = assert!(BLOCK_READ_CONCURRENCY_MAX >= 1);
const _: () = assert!(BLOCK_READ_CONCURRENCY_MAX <= CONNECTIONS_MAX);
const _: () = assert!(NOTIFY_CONCURRENCY_MAX >= 1);
const _: () = assert!(NOTIFY_CONCURRENCY_MAX <= BLOCK_READ_CONCURRENCY_MAX);
const _: () = assert!(NOTIFY_BATCH_MAX >= NOTIFY_CONCURRENCY_MAX);
const _: () = assert!(NOTIFY_BATCH_MAX <= SUBSCRIPTIONS_PER_CONNECTION_MAX);
const _: () = assert!(NOTIFY_DEFERRALS_MAX > 0);
const _: () = assert!(READ_CHUNK_BYTES <= REQUEST_LINE_BYTES_MAX);
const _: () = assert!(READ_BUFFER_BYTES_MAX == REQUEST_LINE_BYTES_MAX + 1 + READ_CHUNK_BYTES);
const _: () = assert!(!WRITE_TIMEOUT.is_zero());
const _: () = assert!(WRITE_TIMEOUT.subsec_nanos() == 0);
const _: () = assert!(!TLS_HANDSHAKE_TIMEOUT.is_zero());
const _: () = assert!(TLS_HANDSHAKE_TIMEOUT.subsec_nanos() == 0);
const _: () = assert!(WS_HANDSHAKE_HEAD_BYTES_MAX == crate::http::HEAD_LENGTH_MAX);
const _: () = assert!(WS_HANDSHAKE_HEAD_BYTES_MAX >= 64);
const _: () = assert!(!WS_HANDSHAKE_TIMEOUT.is_zero());
const _: () = assert!(WS_HANDSHAKE_TIMEOUT.subsec_nanos() == 0);
const _: () = assert!(WS_CONTROL_PAYLOAD_BYTES_MAX == 125);
const _: () = assert!(WS_FRAME_HEADER_BYTES_MAX == 2 + 8 + 4);
const _: () = assert!(
    WS_READ_BUFFER_BYTES_MAX
        == WS_FRAME_HEADER_BYTES_MAX + REQUEST_LINE_BYTES_MAX + READ_CHUNK_BYTES
);
const _: () = assert!(WS_KEY_DECODED_BYTES == 16);
const _: () = assert!(!TLS_CLOSE_TIMEOUT.is_zero());
const _: () = assert!(!WS_CLOSE_TIMEOUT.is_zero());
const _: () = assert!(
    WS_CLOSE_TIMEOUT.as_secs() + TLS_CLOSE_TIMEOUT.as_secs() < SHUTDOWN_DRAIN_TIMEOUT.as_secs()
);
const _: () = assert!(ENDPOINTS_MAX >= 1);
const _: () = assert!(PEM_FILE_BYTES_MAX >= 1024);
const _: () = assert!(TLS_CERT_CHAIN_MAX >= 1);
const _: () = assert!(!IDLE_TIMEOUT_UNSUBSCRIBED.is_zero());
const _: () = assert!(IDLE_TIMEOUT_UNSUBSCRIBED.subsec_nanos() == 0);
const _: () = assert!(IDLE_TIMEOUT_SUBSCRIBED.subsec_nanos() == 0);
const _: () = assert!(IDLE_TIMEOUT_SUBSCRIBED.as_nanos() > IDLE_TIMEOUT_UNSUBSCRIBED.as_nanos());
const _: () = assert!(!FAILURE_LOG_INTERVAL.is_zero());
const _: () = assert!(EVENTS_PER_POLL_MAX >= 1);
const _: () = assert!(EVENTS_PER_POLL_MAX <= CONNECTIONS_MAX);
const _: () = assert!(FEE_HISTOGRAM_BIN_VSIZE >= 1);
const _: () = assert!(MEMPOOL_RECENT_COUNT_MAX >= 1);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB <= i64::MAX as u64);
const _: () = assert!(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB <= i64::MAX as u64);
const _: () = assert!(ProtocolVersion::V1_6.is_at_least(ProtocolVersion::MIN));
const _: () = assert!(ProtocolVersion::MAX.is_at_least(ProtocolVersion::V1_6));
const _: () = assert!(!ProtocolVersion::MIN.uses_headers_array());
const _: () = assert!(ProtocolVersion::V1_6.uses_headers_array());
const _: () = assert!(ProtocolVersion::MAX.uses_headers_array());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Accept,
    Io,
    Timeout,
    Busy,
    IpLimit,
}

impl Failure {
    pub(crate) const ALL: [Failure; 5] = [
        Failure::Accept,
        Failure::Io,
        Failure::Timeout,
        Failure::Busy,
        Failure::IpLimit,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Failure::Accept => "accept",
            Failure::Io => "io",
            Failure::Timeout => "timeout",
            Failure::Busy => "busy",
            Failure::IpLimit => "ip_limit",
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            Failure::Accept => 0,
            Failure::Io => 1,
            Failure::Timeout => 2,
            Failure::Busy => 3,
            Failure::IpLimit => 4,
        }
    }
}

const _: () = {
    let mut index = 0;
    while index < Failure::ALL.len() {
        assert!(Failure::ALL[index].index() == index);
        assert!(!Failure::ALL[index].name().is_empty());
        index += 1;
    }
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionFailure {
    Io,
    Timeout,
}

impl ConnectionFailure {
    const fn into_failure(self) -> Failure {
        match self {
            ConnectionFailure::Io => Failure::Io,
            ConnectionFailure::Timeout => Failure::Timeout,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionClose {
    Clean,
    Failed(ConnectionFailure),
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

fn record_accept_error<E>(
    throttle: &mut FailureLogThrottle,
    metrics: &crate::metrics::Metrics,
    now: tokio::time::Instant,
    on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
) -> Result<(), E> {
    metrics.electrum_failed(Failure::Accept);
    if throttle.should_emit(now) {
        on_log(&crate::logging::Event::ElectrumFailure {
            kind: Failure::Accept,
        })?;
    }
    Ok(())
}

fn record_peer_limit_rejection<E>(
    limiter: &crate::rpc::DenialLogLimiter,
    metrics: &crate::metrics::Metrics,
    rejection: PeerLimitRejection,
    now: tokio::time::Instant,
    on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
) -> Result<(), E> {
    let PeerLimitRejection { peer, limit } = rejection;
    assert!(limit.get() <= CONNECTIONS_MAX);
    metrics.electrum_failed(Failure::IpLimit);
    if let crate::rpc::DenialLogDecision::Emit { suppressed } = limiter.check(now) {
        on_log(&crate::logging::Event::ElectrumPeerLimited {
            peer,
            limit,
            suppressed,
        })?;
    }
    Ok(())
}

fn handle_joined(
    joined: Result<ConnectionClose, tokio::task::JoinError>,
    active_len: usize,
    is_saturated: &mut bool,
    metrics: &crate::metrics::Metrics,
) {
    assert!(active_len < CONNECTIONS_MAX);
    match joined {
        Ok(ConnectionClose::Failed(failure)) => metrics.electrum_failed(failure.into_failure()),
        Ok(ConnectionClose::Clean) => {}
        Err(error) => {
            if error.is_panic() {
                std::panic::resume_unwind(error.into_panic());
            }
        }
    }
    metrics.set_electrum_connections(active_len);
    *is_saturated = false;
}

async fn abort_and_join_all(active: &mut tokio::task::JoinSet<ConnectionClose>) {
    active.abort_all();
    while let Some(joined) = active.join_next().await {
        if let Err(error) = joined
            && error.is_panic()
        {
            std::panic::resume_unwind(error.into_panic());
        }
    }
    assert!(active.is_empty());
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).expect("usize fits in u64")
}

const PEM_CERT_HEADER: &[u8] = b"-----BEGIN CERTIFICATE-----";
const PEM_ENCRYPTED_KEY_HEADER: &[u8] = b"-----BEGIN ENCRYPTED PRIVATE KEY-----";
const PEM_RSA_KEY_HEADER: &[u8] = b"-----BEGIN RSA PRIVATE KEY-----";
const PEM_EC_KEY_HEADER: &[u8] = b"-----BEGIN EC PRIVATE KEY-----";
const PEM_PRIVATE_KEY_HEADERS: [&[u8]; 4] = [
    b"-----BEGIN PRIVATE KEY-----",
    PEM_RSA_KEY_HEADER,
    PEM_EC_KEY_HEADER,
    PEM_ENCRYPTED_KEY_HEADER,
];

fn pem_lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    assert!(usize_to_u64(bytes.len()) <= PEM_FILE_BYTES_MAX);
    bytes
        .split(|byte| matches!(byte, b'\n' | b'\r'))
        .map(<[u8]>::trim_ascii_end)
        .filter(|line| !line.is_empty())
}

fn legacy_encrypted_key(bytes: &[u8], error: &rustls::pki_types::pem::Error) -> bool {
    if !matches!(error, rustls::pki_types::pem::Error::Base64Decode(_)) {
        return false;
    }
    let mut lines = pem_lines(bytes);
    match lines.find(|line| line.starts_with(b"-----BEGIN ")) {
        Some(PEM_RSA_KEY_HEADER | PEM_EC_KEY_HEADER) => {
            lines.next() == Some(b"Proc-Type: 4,ENCRYPTED".as_slice())
        }
        _ => false,
    }
}

fn describe_pem_error(error: &rustls::pki_types::pem::Error) -> String {
    use rustls::pki_types::pem::Error;

    match error {
        Error::IllegalSectionStart { .. } => "invalid PEM section start".to_owned(),
        Error::MissingSectionEnd { .. } => "missing PEM section end marker".to_owned(),
        _ => error.to_string(),
    }
}

fn describe_key_pem_error(
    cert_flag: &'static str,
    key_flag: &'static str,
    key_bytes: &[u8],
    error: &rustls::pki_types::pem::Error,
) -> String {
    use rustls::pki_types::pem::Error;

    const ENCRYPTED: &str = "passphrase-encrypted keys are unsupported. Use a decrypted PEM file readable only by the service account";
    match error {
        Error::NoItemsFound => {
            let mut certificate = false;
            for line in pem_lines(key_bytes) {
                match line {
                    PEM_ENCRYPTED_KEY_HEADER => return ENCRYPTED.to_owned(),
                    PEM_CERT_HEADER => certificate = true,
                    _ => {}
                }
            }
            if certificate {
                return format!("found a certificate (did you swap {cert_flag} and {key_flag}?)");
            }
            "no PEM private key found. Expected -----BEGIN PRIVATE KEY-----, -----BEGIN RSA PRIVATE KEY-----, or -----BEGIN EC PRIVATE KEY-----".to_owned()
        }
        _ if legacy_encrypted_key(key_bytes, error) => ENCRYPTED.to_owned(),
        _ => describe_pem_error(error),
    }
}

#[derive(Debug)]
pub enum TlsConfigError {
    ReadFile {
        flag: &'static str,
        path: std::path::PathBuf,
        source: std::io::Error,
    },
    FileTooLarge {
        flag: &'static str,
        path: std::path::PathBuf,
    },
    InvalidCertPem {
        flag: &'static str,
        path: std::path::PathBuf,
        detail: String,
    },
    EmptyCertChain {
        flag: &'static str,
        path: std::path::PathBuf,
        swapped_key_flag: Option<&'static str>,
    },
    TooManyCerts {
        flag: &'static str,
        path: std::path::PathBuf,
    },
    InvalidKeyPem {
        flag: &'static str,
        path: std::path::PathBuf,
        detail: String,
    },
    ServerConfig {
        cert_flag: &'static str,
        cert_path: std::path::PathBuf,
        key_flag: &'static str,
        key_path: std::path::PathBuf,
        source: Box<rustls::Error>,
    },
}

impl std::fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadFile { flag, path, source } => {
                write!(f, "{flag}: cannot read '{}': {source}", path.display())
            }
            Self::FileTooLarge { flag, path } => write!(
                f,
                "{flag}: '{}' exceeds maximum size of {PEM_FILE_BYTES_MAX} bytes",
                path.display()
            ),
            Self::InvalidCertPem { flag, path, detail } => {
                write!(
                    f,
                    "{flag}: invalid PEM: {detail} (file '{}')",
                    path.display()
                )
            }
            Self::EmptyCertChain {
                flag,
                path,
                swapped_key_flag: Some(key_flag),
            } => write!(
                f,
                "{flag}: found a PEM private key instead of a certificate (did you swap {flag} and {key_flag}?) in '{}'",
                path.display()
            ),
            Self::EmptyCertChain {
                flag,
                path,
                swapped_key_flag: None,
            } => write!(
                f,
                "{flag}: no PEM certificates found. Expected -----BEGIN CERTIFICATE----- in '{}'",
                path.display()
            ),
            Self::TooManyCerts { flag, path } => write!(
                f,
                "{flag}: '{}' exceeds maximum of {TLS_CERT_CHAIN_MAX} certificates",
                path.display()
            ),
            Self::InvalidKeyPem { flag, path, detail } => write!(
                f,
                "{flag}: invalid PEM private key: {detail} (file '{}')",
                path.display()
            ),
            Self::ServerConfig {
                cert_flag,
                cert_path,
                key_flag,
                key_path,
                source,
            } => {
                write!(
                    f,
                    "invalid TLS certificate and key ({cert_flag}, {key_flag}): "
                )?;
                match source.as_ref() {
                    rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
                        f.write_str(
                            "private key does not match certificate public key. Check the key pair",
                        )?;
                    }
                    rustls::Error::NoCertificatesPresented => {
                        write!(
                            f,
                            "empty certificate chain. Check {cert_flag} for -----BEGIN CERTIFICATE-----"
                        )?;
                    }
                    _ => write!(f, "{source}")?,
                }
                write!(
                    f,
                    " (certificate '{}', key '{}')",
                    cert_path.display(),
                    key_path.display()
                )
            }
        }
    }
}

impl std::error::Error for TlsConfigError {}

fn read_pem_file(flag: &'static str, path: &std::path::Path) -> Result<Vec<u8>, TlsConfigError> {
    use std::io::Read;

    let file = std::fs::File::open(path).map_err(|source| TlsConfigError::ReadFile {
        flag,
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(PEM_FILE_BYTES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| TlsConfigError::ReadFile {
            flag,
            path: path.to_path_buf(),
            source,
        })?;
    if usize_to_u64(bytes.len()) > PEM_FILE_BYTES_MAX {
        return Err(TlsConfigError::FileTooLarge {
            flag,
            path: path.to_path_buf(),
        });
    }
    Ok(bytes)
}

pub fn load_tls_acceptor(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<tokio_rustls::TlsAcceptor, TlsConfigError> {
    load_tls_acceptor_for(
        "--electrum-tls-cert",
        cert_path,
        "--electrum-tls-key",
        key_path,
    )
}

pub fn load_wss_tls_acceptor(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<tokio_rustls::TlsAcceptor, TlsConfigError> {
    load_tls_acceptor_for(
        "--electrum-wss-cert",
        cert_path,
        "--electrum-wss-key",
        key_path,
    )
}

fn load_tls_acceptor_for(
    cert_flag: &'static str,
    cert_path: &std::path::Path,
    key_flag: &'static str,
    key_path: &std::path::Path,
) -> Result<tokio_rustls::TlsAcceptor, TlsConfigError> {
    use rustls::pki_types::pem::PemObject;

    let cert_bytes = read_pem_file(cert_flag, cert_path)?;
    let mut certs = Vec::new();
    for entry in rustls::pki_types::CertificateDer::pem_slice_iter(&cert_bytes) {
        let cert = entry.map_err(|error| {
            if legacy_encrypted_key(&cert_bytes, &error) {
                return TlsConfigError::EmptyCertChain {
                    flag: cert_flag,
                    path: cert_path.to_path_buf(),
                    swapped_key_flag: Some(key_flag),
                };
            }
            TlsConfigError::InvalidCertPem {
                flag: cert_flag,
                path: cert_path.to_path_buf(),
                detail: describe_pem_error(&error),
            }
        })?;
        if certs.len() >= TLS_CERT_CHAIN_MAX {
            return Err(TlsConfigError::TooManyCerts {
                flag: cert_flag,
                path: cert_path.to_path_buf(),
            });
        }
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(TlsConfigError::EmptyCertChain {
            flag: cert_flag,
            path: cert_path.to_path_buf(),
            swapped_key_flag: pem_lines(&cert_bytes)
                .any(|line| PEM_PRIVATE_KEY_HEADERS.contains(&line))
                .then_some(key_flag),
        });
    }
    assert!(certs.len() <= TLS_CERT_CHAIN_MAX);

    let key_bytes = read_pem_file(key_flag, key_path)?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|error| {
        TlsConfigError::InvalidKeyPem {
            flag: key_flag,
            path: key_path.to_path_buf(),
            detail: describe_key_pem_error(cert_flag, key_flag, &key_bytes, &error),
        }
    })?;

    let server_config_error = |source| TlsConfigError::ServerConfig {
        cert_flag,
        cert_path: cert_path.to_path_buf(),
        key_flag,
        key_path: key_path.to_path_buf(),
        source: Box::new(source),
    };
    #[expect(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(server_config_error)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(server_config_error)?;

    Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvertisedHost {
    pub host: crate::config::ElectrumPublicHost,
    pub ports: Endpoints<std::num::NonZeroU16, std::num::NonZeroU16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoints<Plain, Tls> {
    tcp: Option<Plain>,
    tls: Option<Tls>,
    ws: Option<Plain>,
    wss: Option<Tls>,
}

impl<Plain, Tls> Endpoints<Plain, Tls> {
    pub fn new(
        tcp: Option<Plain>,
        tls: Option<Tls>,
        ws: Option<Plain>,
        wss: Option<Tls>,
    ) -> Option<Self> {
        if tcp.is_none() && tls.is_none() && ws.is_none() && wss.is_none() {
            return None;
        }
        Some(Self { tcp, tls, ws, wss })
    }

    pub fn tcp(&self) -> Option<&Plain> {
        self.tcp.as_ref()
    }

    pub fn tls(&self) -> Option<&Tls> {
        self.tls.as_ref()
    }

    pub fn ws(&self) -> Option<&Plain> {
        self.ws.as_ref()
    }

    pub fn wss(&self) -> Option<&Tls> {
        self.wss.as_ref()
    }

    pub fn as_ref(&self) -> Endpoints<&Plain, &Tls> {
        Endpoints {
            tcp: self.tcp.as_ref(),
            tls: self.tls.as_ref(),
            ws: self.ws.as_ref(),
            wss: self.wss.as_ref(),
        }
    }

    pub fn map<PlainNext, TlsNext>(
        self,
        map_plain: impl Fn(Plain) -> PlainNext,
        map_tls: impl Fn(Tls) -> TlsNext,
    ) -> Endpoints<PlainNext, TlsNext> {
        Endpoints {
            tcp: self.tcp.map(&map_plain),
            tls: self.tls.map(&map_tls),
            ws: self.ws.map(&map_plain),
            wss: self.wss.map(&map_tls),
        }
    }
}

pub struct TlsListener {
    pub listener: tokio::net::TcpListener,
    pub acceptor: tokio_rustls::TlsAcceptor,
}

pub fn listen(
    address: std::net::SocketAddr,
) -> Result<(tokio::net::TcpListener, std::net::SocketAddr), std::io::Error> {
    let socket = match address {
        std::net::SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.set_keepalive(true)?;
    socket.bind(address)?;
    let listener = socket.listen(LISTEN_BACKLOG)?;
    let bound = listener.local_addr()?;
    assert_ne!(bound.port(), 0);
    Ok((listener, bound))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CheckpointBranchKey {
    checkpoint_hash: [u8; 32],
    checkpoint_height: std::num::NonZeroUsize,
    target_height: usize,
}

impl CheckpointBranchKey {
    fn new(
        checkpoint_hash: [u8; 32],
        checkpoint_height: std::num::NonZeroUsize,
        target_height: usize,
    ) -> Self {
        assert!(target_height <= checkpoint_height.get());
        Self {
            checkpoint_hash,
            checkpoint_height,
            target_height,
        }
    }
}

struct CheckpointBranchCache {
    entries: std::collections::VecDeque<(CheckpointBranchKey, crate::merkle::Branch)>,
}

impl CheckpointBranchCache {
    fn new() -> Self {
        Self {
            entries: std::collections::VecDeque::with_capacity(CHECKPOINT_BRANCH_CACHE_MAX),
        }
    }

    fn get(&mut self, key: CheckpointBranchKey) -> Option<crate::merkle::Branch> {
        assert!(self.entries.len() <= CHECKPOINT_BRANCH_CACHE_MAX);
        assert!(key.target_height <= key.checkpoint_height.get());
        let position = self.entries.iter().position(|(k, _)| *k == key)?;
        let entry = self
            .entries
            .remove(position)
            .expect("found checkpoint cache entry index is valid");
        let branch = entry.1.clone();
        assert!(!branch.siblings.is_empty());
        self.entries.push_back(entry);
        assert!(self.entries.len() <= CHECKPOINT_BRANCH_CACHE_MAX);
        Some(branch)
    }

    fn insert(&mut self, key: CheckpointBranchKey, branch: crate::merkle::Branch) {
        assert!(self.entries.len() <= CHECKPOINT_BRANCH_CACHE_MAX);
        assert!(key.target_height <= key.checkpoint_height.get());
        assert!(!branch.siblings.is_empty());
        if let Some(position) = self.entries.iter().position(|(k, _)| *k == key) {
            let removed = self.entries.remove(position);
            assert!(removed.is_some());
        } else if self.entries.len() == CHECKPOINT_BRANCH_CACHE_MAX {
            let evicted = self.entries.pop_front();
            assert!(evicted.is_some());
        }
        assert!(self.entries.len() < CHECKPOINT_BRANCH_CACHE_MAX);
        self.entries.push_back((key, branch));
        assert!(self.entries.len() <= CHECKPOINT_BRANCH_CACHE_MAX);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElectrumLimitExclude(crate::ban::Subnet);

impl ElectrumLimitExclude {
    pub fn parse(text: &str) -> Option<Self> {
        crate::ban::Subnet::parse_ip_or_cidr(text).map(Self)
    }

    pub fn contains(self, ip: std::net::IpAddr) -> bool {
        self.0.contains_ip(ip)
    }
}

impl std::fmt::Display for ElectrumLimitExclude {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerIpLimits {
    max_connections_per_ip: std::num::NonZeroUsize,
    max_subscriptions_per_ip: std::num::NonZeroUsize,
    exclude: Vec<ElectrumLimitExclude>,
}

impl PerIpLimits {
    pub fn loopback_exclusions() -> Vec<ElectrumLimitExclude> {
        vec![
            ElectrumLimitExclude(crate::ban::Subnet::loopback_v4()),
            ElectrumLimitExclude(crate::ban::Subnet::loopback_v6()),
        ]
    }

    pub fn new(
        max_connections_per_ip: std::num::NonZeroUsize,
        max_subscriptions_per_ip: std::num::NonZeroUsize,
        exclude: Vec<ElectrumLimitExclude>,
    ) -> Self {
        assert!(max_connections_per_ip.get() <= CONNECTIONS_MAX);
        assert!(max_subscriptions_per_ip.get() <= SUBSCRIPTIONS_PER_IP_MAX_LIMIT);
        assert!(exclude.len() <= LIMIT_EXCLUDE_MAX);
        Self {
            max_connections_per_ip,
            max_subscriptions_per_ip,
            exclude,
        }
    }

    pub fn max_connections_per_ip(&self) -> std::num::NonZeroUsize {
        self.max_connections_per_ip
    }

    pub fn max_subscriptions_per_ip(&self) -> std::num::NonZeroUsize {
        self.max_subscriptions_per_ip
    }

    pub fn exclude(&self) -> &[ElectrumLimitExclude] {
        &self.exclude
    }

    pub fn is_excluded(&self, ip: std::net::IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.exclude.iter().any(|subnet| subnet.contains(canonical))
    }
}

impl Default for PerIpLimits {
    fn default() -> Self {
        Self::new(
            CONNECTIONS_PER_IP_MAX_DEFAULT_NON_ZERO,
            SUBSCRIPTIONS_PER_IP_MAX_DEFAULT_NON_ZERO,
            Self::loopback_exclusions(),
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PeerIpCounts {
    connections: usize,
    subscriptions: usize,
}

#[derive(Debug)]
struct PeerIpTracker {
    limits: PerIpLimits,
    counts: std::sync::Mutex<std::collections::BTreeMap<std::net::IpAddr, PeerIpCounts>>,
}

#[derive(Debug, PartialEq, Eq)]
struct PeerLimitRejection {
    peer: std::net::IpAddr,
    limit: std::num::NonZeroUsize,
}

impl PeerIpTracker {
    fn new(limits: PerIpLimits) -> Self {
        Self {
            limits,
            counts: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    fn try_acquire_connection(
        self: &std::sync::Arc<Self>,
        peer_ip: std::net::IpAddr,
    ) -> Result<PeerConnectionGuard, PeerLimitRejection> {
        let canonical = peer_ip.to_canonical();
        if self.limits.is_excluded(canonical) {
            return Ok(PeerConnectionGuard::Excluded);
        }
        let mut counts = self
            .counts
            .lock()
            .expect("electrum peer IP tracker mutex poisoned");
        assert!(counts.len() <= CONNECTIONS_MAX);
        let limit = self.limits.max_connections_per_ip;
        let entry = counts.entry(canonical).or_default();
        if entry.connections >= limit.get() {
            assert_eq!(entry.connections, limit.get());
            return Err(PeerLimitRejection {
                peer: canonical,
                limit,
            });
        }
        entry.connections += 1;
        assert!(entry.connections <= limit.get());
        assert!(counts.len() <= CONNECTIONS_MAX);
        Ok(PeerConnectionGuard::Tracked(TrackedPeerGuard {
            tracker: std::sync::Arc::clone(self),
            ip: canonical,
            subscriptions: 0,
        }))
    }

    fn is_subscription_limit_reached(&self, ip: std::net::IpAddr) -> bool {
        let counts = self
            .counts
            .lock()
            .expect("electrum peer IP tracker mutex poisoned");
        let entry = counts.get(&ip).expect("tracked peer IP entry exists");
        assert!(entry.connections >= 1);
        entry.subscriptions >= self.limits.max_subscriptions_per_ip.get()
    }

    fn try_acquire_subscription(&self, ip: std::net::IpAddr) -> bool {
        let mut counts = self
            .counts
            .lock()
            .expect("electrum peer IP tracker mutex poisoned");
        let entry = counts.get_mut(&ip).expect("tracked peer IP entry exists");
        assert!(entry.connections >= 1);
        let max_subscriptions = self.limits.max_subscriptions_per_ip.get();
        if entry.subscriptions >= max_subscriptions {
            return false;
        }
        entry.subscriptions += 1;
        assert!(entry.subscriptions <= max_subscriptions);
        true
    }

    fn release_subscription(&self, ip: std::net::IpAddr) {
        let mut counts = self
            .counts
            .lock()
            .expect("electrum peer IP tracker mutex poisoned");
        let entry = counts.get_mut(&ip).expect("tracked peer IP entry exists");
        assert!(entry.connections >= 1);
        assert!(entry.subscriptions >= 1);
        entry.subscriptions -= 1;
    }

    fn release_connection(&self, ip: std::net::IpAddr, subscriptions: usize) {
        let mut counts = self
            .counts
            .lock()
            .expect("electrum peer IP tracker mutex poisoned");
        let entry = counts.get_mut(&ip).expect("tracked peer IP entry exists");
        assert!(entry.connections >= 1);
        assert!(entry.subscriptions >= subscriptions);
        entry.subscriptions -= subscriptions;
        entry.connections -= 1;
        if entry.connections == 0 {
            assert_eq!(entry.subscriptions, 0);
            let removed = counts.remove(&ip);
            assert!(removed.is_some());
        }
        assert!(counts.len() <= CONNECTIONS_MAX);
    }

    #[cfg(test)]
    fn snapshot(&self, ip: std::net::IpAddr) -> Option<PeerIpCounts> {
        let canonical = ip.to_canonical();
        self.counts
            .lock()
            .expect("electrum peer IP tracker mutex poisoned")
            .get(&canonical)
            .copied()
    }

    #[cfg(test)]
    fn tracked_ip_count(&self) -> usize {
        self.counts
            .lock()
            .expect("electrum peer IP tracker mutex poisoned")
            .len()
    }
}

#[derive(Debug)]
struct TrackedPeerGuard {
    tracker: std::sync::Arc<PeerIpTracker>,
    ip: std::net::IpAddr,
    subscriptions: usize,
}

impl Drop for TrackedPeerGuard {
    fn drop(&mut self) {
        self.tracker.release_connection(self.ip, self.subscriptions);
    }
}

#[derive(Debug)]
enum PeerConnectionGuard {
    Excluded,
    Tracked(TrackedPeerGuard),
}

impl PeerConnectionGuard {
    fn is_subscription_limit_reached(&self) -> bool {
        match self {
            Self::Excluded => false,
            Self::Tracked(tracked) => tracked.tracker.is_subscription_limit_reached(tracked.ip),
        }
    }

    fn try_acquire_subscription(&mut self) -> bool {
        match self {
            Self::Excluded => true,
            Self::Tracked(tracked) => {
                if tracked.tracker.try_acquire_subscription(tracked.ip) {
                    tracked.subscriptions += 1;
                    true
                } else {
                    false
                }
            }
        }
    }

    fn release_subscription(&mut self) {
        match self {
            Self::Excluded => {}
            Self::Tracked(tracked) => {
                assert!(tracked.subscriptions >= 1);
                tracked.tracker.release_subscription(tracked.ip);
                tracked.subscriptions -= 1;
            }
        }
    }

    fn assert_subscription_count(&self, subscription_count: usize) {
        match self {
            Self::Excluded => {}
            Self::Tracked(tracked) => assert_eq!(tracked.subscriptions, subscription_count),
        }
    }
}

#[derive(Clone)]
pub struct Server {
    chain: crate::chain::ChainHandle,
    clock: fn() -> u64,
    read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    checkpoint_cache: std::sync::Arc<std::sync::Mutex<CheckpointBranchCache>>,
    peer_tracker: std::sync::Arc<PeerIpTracker>,
    candidates_max: usize,
    subscriptions_max: usize,
    response_bytes_max: usize,
    advertised_host: Option<AdvertisedHost>,
}

impl Server {
    pub fn new(chain: crate::chain::ChainHandle, clock: fn() -> u64) -> Self {
        Self {
            chain,
            clock,
            read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(
                BLOCK_READ_CONCURRENCY_MAX,
            )),
            checkpoint_cache: std::sync::Arc::new(std::sync::Mutex::new(
                CheckpointBranchCache::new(),
            )),
            peer_tracker: std::sync::Arc::new(PeerIpTracker::new(PerIpLimits::default())),
            candidates_max: SCRIPT_HASH_CANDIDATES_MAX,
            subscriptions_max: SUBSCRIPTIONS_PER_CONNECTION_MAX,
            response_bytes_max: RESPONSE_BYTES_MAX,
            advertised_host: None,
        }
    }

    pub fn with_per_ip_limits(mut self, limits: PerIpLimits) -> Self {
        self.peer_tracker = std::sync::Arc::new(PeerIpTracker::new(limits));
        self
    }

    pub fn with_advertised_host(mut self, advertised: AdvertisedHost) -> Self {
        self.advertised_host = Some(advertised);
        self
    }

    fn try_acquire_peer(
        &self,
        peer_ip: std::net::IpAddr,
    ) -> Result<PeerConnectionGuard, PeerLimitRejection> {
        self.peer_tracker.try_acquire_connection(peer_ip)
    }

    #[cfg(test)]
    fn with_limits(
        mut self,
        candidates_max: usize,
        subscriptions_max: usize,
        response_bytes_max: usize,
    ) -> Self {
        assert!(candidates_max >= 1);
        assert!(candidates_max <= crate::txindex::ELECTRUM_PREFIX_CANDIDATES_MAX);
        assert!(subscriptions_max >= 1);
        assert!(response_bytes_max >= RESPONSE_BYTES_MIN);
        self.candidates_max = candidates_max;
        self.subscriptions_max = subscriptions_max;
        self.response_bytes_max = response_bytes_max;
        self
    }

    fn checkpoint_cache_get(&self, key: CheckpointBranchKey) -> Option<crate::merkle::Branch> {
        self.checkpoint_cache
            .lock()
            .expect("checkpoint branch cache mutex poisoned")
            .get(key)
    }

    fn checkpoint_cache_insert(&self, key: CheckpointBranchKey, branch: crate::merkle::Branch) {
        self.checkpoint_cache
            .lock()
            .expect("checkpoint branch cache mutex poisoned")
            .insert(key, branch);
    }

    pub fn into_runner(self, listeners: Endpoints<tokio::net::TcpListener, TlsListener>) -> Runner {
        Runner::new(self, listeners)
    }

    #[cfg(test)]
    async fn serve(
        self,
        listener: tokio::net::TcpListener,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let metrics = crate::metrics::Metrics::from_handle(&self.chain);
        let Ok(()) = self
            .into_runner(Endpoints::new(Some(listener), None, None, None).unwrap())
            .serve_until_shutdown(shutdown, &metrics, |_| {
                Ok::<(), std::convert::Infallible>(())
            })
            .await;
    }

    #[cfg(test)]
    async fn serve_with_telemetry<E>(
        self,
        listener: tokio::net::TcpListener,
        shutdown: tokio::sync::watch::Receiver<bool>,
        metrics: &crate::metrics::Metrics,
        on_log: impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        self.into_runner(Endpoints::new(Some(listener), None, None, None).unwrap())
            .serve_until_shutdown(shutdown, metrics, on_log)
            .await
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Newline,
    WebSocket,
}

enum AcceptPoll {
    Pending,
    BackoffDone,
    Error,
    Accepted {
        stream: tokio::net::TcpStream,
        peer: std::net::SocketAddr,
        framing: Framing,
        tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    },
}

struct AcceptSource {
    listener: tokio::net::TcpListener,
    framing: Framing,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    backoff: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl AcceptSource {
    fn plain(listener: tokio::net::TcpListener, framing: Framing) -> Self {
        Self {
            listener,
            framing,
            tls_acceptor: None,
            backoff: None,
        }
    }

    fn tls(tls: TlsListener, framing: Framing) -> Self {
        Self {
            listener: tls.listener,
            framing,
            tls_acceptor: Some(tls.acceptor),
            backoff: None,
        }
    }

    fn poll_accept(&mut self, context: &mut std::task::Context<'_>) -> AcceptPoll {
        if let Some(backoff) = self.backoff.as_mut() {
            if backoff.as_mut().poll(context).is_ready() {
                self.backoff = None;
                return AcceptPoll::BackoffDone;
            }
            return AcceptPoll::Pending;
        }
        assert!(self.backoff.is_none());
        match self.listener.poll_accept(context) {
            std::task::Poll::Pending => AcceptPoll::Pending,
            std::task::Poll::Ready(Err(_)) => {
                self.backoff = Some(Box::pin(tokio::time::sleep(ACCEPT_ERROR_BACKOFF)));
                AcceptPoll::Error
            }
            std::task::Poll::Ready(Ok((stream, peer))) => AcceptPoll::Accepted {
                stream,
                peer,
                framing: self.framing,
                tls_acceptor: self.tls_acceptor.clone(),
            },
        }
    }
}

struct ActiveRunner {
    server: Server,
    sources: Vec<AcceptSource>,
    next_source: usize,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    active: tokio::task::JoinSet<ConnectionClose>,
    accept_failure_throttle: FailureLogThrottle,
    peer_limit_log_limiter: crate::rpc::DenialLogLimiter,
    is_saturated: bool,
}

impl ActiveRunner {
    fn reap_completed(&mut self, metrics: &crate::metrics::Metrics) {
        let mut reaped = 0usize;
        while let Some(joined) = self.active.try_join_next() {
            reaped += 1;
            assert!(reaped <= CONNECTIONS_MAX);
            handle_joined(joined, self.active.len(), &mut self.is_saturated, metrics);
        }
    }

    fn spawn_or_reject<E>(
        &mut self,
        stream: tokio::net::TcpStream,
        peer: std::net::SocketAddr,
        framing: Framing,
        tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
        metrics: &crate::metrics::Metrics,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        self.reap_completed(metrics);
        if self.active.len() < CONNECTIONS_MAX {
            assert!(!self.is_saturated);
            let peer_guard = match self.server.try_acquire_peer(peer.ip()) {
                Ok(guard) => guard,
                Err(rejection) => {
                    drop(stream);
                    return record_peer_limit_rejection(
                        &self.peer_limit_log_limiter,
                        metrics,
                        rejection,
                        tokio::time::Instant::now(),
                        on_log,
                    );
                }
            };
            let server = self.server.clone();
            let conn_shutdown = self.shutdown_rx.clone();
            match tls_acceptor {
                Some(acceptor) => {
                    self.active.spawn(serve_tls_connection(
                        server,
                        stream,
                        acceptor,
                        framing,
                        conn_shutdown,
                        peer_guard,
                    ));
                }
                None => {
                    self.active.spawn(serve_connection(
                        server,
                        stream,
                        framing,
                        conn_shutdown,
                        peer_guard,
                    ));
                }
            }
            assert!(self.active.len() <= CONNECTIONS_MAX);
            metrics.set_electrum_connections(self.active.len());
        } else {
            assert_eq!(self.active.len(), CONNECTIONS_MAX);
            drop(stream);
            metrics.electrum_failed(Failure::Busy);
            if !self.is_saturated {
                self.is_saturated = true;
                on_log(&crate::logging::Event::ElectrumSaturated {
                    limit: CONNECTIONS_MAX_NON_ZERO,
                })?;
            }
        }
        Ok(())
    }

    fn poll_source<E>(
        &mut self,
        source_index: usize,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<bool, E> {
        assert!(source_index < self.sources.len());
        match self.sources[source_index].poll_accept(context) {
            AcceptPoll::Pending => return Ok(false),
            AcceptPoll::BackoffDone => {}
            AcceptPoll::Error => record_accept_error(
                &mut self.accept_failure_throttle,
                metrics,
                tokio::time::Instant::now(),
                on_log,
            )?,
            AcceptPoll::Accepted {
                stream,
                peer,
                framing,
                tls_acceptor,
            } => self.spawn_or_reject(stream, peer, framing, tls_acceptor, metrics, on_log)?,
        }
        Ok(true)
    }

    fn poll_step<E>(
        &mut self,
        context: &mut std::task::Context<'_>,
        metrics: &crate::metrics::Metrics,
        on_log: &mut impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        assert!(!self.sources.is_empty());
        assert!(self.sources.len() <= ENDPOINTS_MAX);
        assert!(self.active.len() <= CONNECTIONS_MAX);
        if self.is_saturated {
            assert_eq!(self.active.len(), CONNECTIONS_MAX);
        }
        for _ in 0..EVENTS_PER_POLL_MAX {
            self.reap_completed(metrics);
            if !self.active.is_empty()
                && let std::task::Poll::Ready(Some(joined)) = self.active.poll_join_next(context)
            {
                handle_joined(joined, self.active.len(), &mut self.is_saturated, metrics);
                continue;
            }
            let count = self.sources.len();
            let start = self.next_source;
            self.next_source = (start + 1) % count;
            let mut progressed = false;
            for offset in 0..count {
                let index = (start + offset) % count;
                if self.poll_source(index, context, metrics, on_log)? {
                    progressed = true;
                    break;
                }
            }
            if progressed {
                continue;
            }
            return Ok(());
        }
        context.waker().wake_by_ref();
        Ok(())
    }
}

enum RunnerState {
    Active(Box<ActiveRunner>),
    Aborted(tokio::task::JoinSet<ConnectionClose>),
}

pub struct Runner {
    state: RunnerState,
}

impl Runner {
    fn new(server: Server, listeners: Endpoints<tokio::net::TcpListener, TlsListener>) -> Self {
        let Endpoints { tcp, tls, ws, wss } = listeners;
        let sources: Vec<AcceptSource> = [
            tcp.map(|listener| AcceptSource::plain(listener, Framing::Newline)),
            tls.map(|listener| AcceptSource::tls(listener, Framing::Newline)),
            ws.map(|listener| AcceptSource::plain(listener, Framing::WebSocket)),
            wss.map(|listener| AcceptSource::tls(listener, Framing::WebSocket)),
        ]
        .into_iter()
        .flatten()
        .collect();
        assert!(!sources.is_empty());
        assert!(sources.len() <= ENDPOINTS_MAX);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        Self {
            state: RunnerState::Active(Box::new(ActiveRunner {
                server,
                sources,
                next_source: 0,
                shutdown_tx,
                shutdown_rx,
                active: tokio::task::JoinSet::new(),
                accept_failure_throttle: FailureLogThrottle::default(),
                peer_limit_log_limiter: crate::rpc::DenialLogLimiter::default(),
                is_saturated: false,
            })),
        }
    }

    pub async fn run<E>(
        &mut self,
        metrics: &crate::metrics::Metrics,
        mut on_log: impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<std::convert::Infallible, E> {
        let RunnerState::Active(active_runner) = &self.state else {
            panic!("electrum runner cannot run after aborting");
        };
        assert!(active_runner.active.len() <= CONNECTIONS_MAX);
        metrics.set_electrum_connections(active_runner.active.len());
        std::future::poll_fn(|context| match &mut self.state {
            RunnerState::Active(active_runner) => {
                match active_runner.poll_step(context, metrics, &mut on_log) {
                    Ok(()) => std::task::Poll::Pending,
                    Err(error) => {
                        let mut active = std::mem::take(&mut active_runner.active);
                        active.abort_all();
                        self.state = RunnerState::Aborted(active);
                        std::task::Poll::Ready(Err(error))
                    }
                }
            }
            RunnerState::Aborted(_) => panic!("electrum runner polled after aborting"),
        })
        .await
    }

    pub async fn drain(self, metrics: &crate::metrics::Metrics) {
        match self.state {
            RunnerState::Aborted(mut active) => {
                assert!(active.len() <= CONNECTIONS_MAX);
                abort_and_join_all(&mut active).await;
                metrics.set_electrum_connections(0);
            }
            RunnerState::Active(active_runner) => {
                let ActiveRunner {
                    sources,
                    shutdown_tx,
                    shutdown_rx,
                    mut active,
                    mut is_saturated,
                    ..
                } = *active_runner;
                assert!(active.len() <= CONNECTIONS_MAX);
                if is_saturated {
                    assert_eq!(active.len(), CONNECTIONS_MAX);
                }
                drop(sources);
                let sent = shutdown_tx.send(true);
                assert!(sent.is_ok());
                drop(shutdown_rx);
                let drain = async {
                    let mut drained = 0usize;
                    while let Some(joined) = active.join_next().await {
                        drained += 1;
                        assert!(drained <= CONNECTIONS_MAX);
                        handle_joined(joined, active.len(), &mut is_saturated, metrics);
                    }
                };
                if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, drain)
                    .await
                    .is_err()
                {
                    abort_and_join_all(&mut active).await;
                }
                assert!(active.is_empty());
                metrics.set_electrum_connections(0);
            }
        }
    }

    #[cfg(test)]
    async fn serve_until_shutdown<E>(
        mut self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
        metrics: &crate::metrics::Metrics,
        on_log: impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let outcome = race_shutdown(&mut shutdown, self.run(metrics, on_log)).await;
        self.drain(metrics).await;
        match outcome {
            None => Ok(()),
            Some(Ok(never)) => match never {},
            Some(Err(error)) => Err(error),
        }
    }
}

async fn race_shutdown<F: Future>(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    future: F,
) -> Option<F::Output> {
    let stop = wait_for_shutdown(shutdown);
    let mut stop = std::pin::pin!(stop);
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|context| {
        if stop.as_mut().poll(context).is_ready() {
            return std::task::Poll::Ready(None);
        }
        match future.as_mut().poll(context) {
            std::task::Poll::Ready(output) => std::task::Poll::Ready(Some(output)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

async fn wait_for_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow_and_update() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ElectrumSnapshotState {
    txpos_height: Option<usize>,
    txid_height: Option<usize>,
    electrum_height: Option<usize>,
    best_block_hash: bitcoin_hashes::sha256d::Hash,
}

impl ElectrumSnapshotState {
    fn from_snapshot(snapshot: crate::chain::ChainSnapshot) -> Self {
        Self {
            txpos_height: snapshot.indexes.txpos,
            txid_height: snapshot.indexes.txid,
            electrum_height: snapshot.indexes.electrum,
            best_block_hash: snapshot.best_block_hash(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutpointHeight {
    Confirmed {
        height: usize,
        block_hash: bitcoin_hashes::sha256d::Hash,
    },
    Mempool {
        has_unconfirmed_parent: bool,
    },
}

impl OutpointHeight {
    fn confirmed(tx: &crate::chain::ConfirmedHistoryTx) -> Self {
        Self::Confirmed {
            height: tx.height,
            block_hash: tx.block_hash,
        }
    }

    fn json(self) -> Value {
        match self {
            Self::Confirmed { height, .. } => Value::unsigned(usize_to_u64(height)),
            Self::Mempool {
                has_unconfirmed_parent,
            } => Value::integer(if has_unconfirmed_parent { -1 } else { 0 }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutpointStatus {
    Unknown,
    Funded {
        script_hash: crate::mempool::ScriptHash,
        funder: OutpointHeight,
        spender: Option<(bitcoin_hashes::sha256d::Hash, OutpointHeight)>,
    },
}

impl OutpointStatus {
    fn script_hash(self) -> Option<crate::mempool::ScriptHash> {
        match self {
            Self::Unknown => None,
            Self::Funded { script_hash, .. } => Some(script_hash),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScriptPubKeyStatus {
    digest: bitcoin_hashes::sha256::Hash,
    last_block: Option<bitcoin_hashes::sha256d::Hash>,
}

fn scriptpubkey_status(combined: &CombinedScriptHash) -> Option<ScriptPubKeyStatus> {
    script_hash_status(combined).map(|digest| ScriptPubKeyStatus {
        digest,
        last_block: combined.confirmed.history.last().map(|tx| tx.block_hash),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NotificationKind {
    ScriptHash,
    ScriptPubKey,
    Outpoint,
    Transaction,
}

#[derive(Debug)]
struct PendingQueue<K> {
    order: std::collections::VecDeque<K>,
    members: std::collections::BTreeSet<K>,
}

impl<K> Default for PendingQueue<K> {
    fn default() -> Self {
        Self {
            order: std::collections::VecDeque::new(),
            members: std::collections::BTreeSet::new(),
        }
    }
}

impl<K: Ord + Copy + std::fmt::Debug> PendingQueue<K> {
    fn is_empty(&self) -> bool {
        assert_eq!(self.order.len(), self.members.len());
        self.order.is_empty()
    }

    fn len(&self) -> usize {
        assert_eq!(self.order.len(), self.members.len());
        self.order.len()
    }

    #[cfg(test)]
    fn contains(&self, key: &K) -> bool {
        assert_eq!(self.order.len(), self.members.len());
        self.members.contains(key)
    }

    fn enqueue(&mut self, key: K) {
        assert_eq!(self.order.len(), self.members.len());
        if self.members.contains(&key) {
            return;
        }
        assert!(self.order.len() < SUBSCRIPTIONS_PER_CONNECTION_MAX);
        assert!(self.members.insert(key));
        self.order.push_back(key);
        assert_eq!(self.order.len(), self.members.len());
        assert!(self.order.len() <= SUBSCRIPTIONS_PER_CONNECTION_MAX);
    }

    fn remove(&mut self, key: &K) {
        assert_eq!(self.order.len(), self.members.len());
        if !self.members.remove(key) {
            return;
        }
        let position = self
            .order
            .iter()
            .position(|queued| queued == key)
            .expect("pending notification member missing from order");
        assert_eq!(self.order.remove(position).as_ref(), Some(key));
        assert_eq!(self.order.len(), self.members.len());
    }

    fn pop_batch(&mut self) -> Vec<K> {
        assert_eq!(self.order.len(), self.members.len());
        let count = self.order.len().min(NOTIFY_BATCH_MAX);
        let mut batch = Vec::with_capacity(count);
        for _ in 0..count {
            let item = self
                .order
                .pop_front()
                .expect("pending notification queue length matches count");
            assert!(self.members.remove(&item));
            batch.push(item);
        }
        assert_eq!(self.order.len(), self.members.len());
        batch
    }
}

#[derive(Debug)]
struct Subscriptions<K, V> {
    active: std::collections::BTreeMap<K, V>,
    pending: PendingQueue<K>,
    dirty: std::collections::BTreeSet<K>,
}

impl<K: Ord + Copy + std::fmt::Debug, V: Copy + Eq> Subscriptions<K, V> {
    fn new() -> Self {
        Self {
            active: std::collections::BTreeMap::new(),
            pending: PendingQueue::default(),
            dirty: std::collections::BTreeSet::new(),
        }
    }

    fn enqueue_all(&mut self) {
        for &key in self.active.keys() {
            self.pending.enqueue(key);
        }
        assert_eq!(self.pending.len(), self.active.len());
    }

    fn enqueue_dirty(&mut self) {
        for &key in &self.dirty {
            assert!(self.active.contains_key(&key));
            self.pending.enqueue(key);
        }
        assert!(self.pending.len() <= self.active.len());
    }

    fn subscribe(&mut self, key: K, status: V) {
        self.pending.remove(&key);
        self.dirty.remove(&key);
        self.active.insert(key, status);
        assert!(self.active.len() <= SUBSCRIPTIONS_PER_CONNECTION_MAX);
    }

    fn unsubscribe(
        &mut self,
        key: K,
        id: RequestId<'_>,
        item_budget: usize,
    ) -> Result<(String, bool), ExecuteError> {
        let subscribed = self.active.contains_key(&key);
        let encoded = encode_result_envelope(id, &Value::Bool(subscribed), item_budget)
            .map_err(|_| ExecuteError::ResponseOversized)?;
        self.pending.remove(&key);
        self.dirty.remove(&key);
        assert_eq!(self.active.remove(&key).is_some(), subscribed);
        assert!(encoded.len() <= item_budget);
        Ok((encoded, subscribed))
    }

    fn update(&mut self, key: K, outcome: NotificationOutcome<V>) -> Option<V> {
        let previous = self
            .active
            .get_mut(&key)
            .expect("queued notifications belong to active subscriptions");
        if matches!(outcome, NotificationOutcome::Retry) {
            self.dirty.insert(key);
            assert!(self.dirty.len() <= self.active.len());
            return None;
        }
        self.dirty.remove(&key);
        if let NotificationOutcome::Status(status) = outcome
            && status != *previous
        {
            *previous = status;
            return Some(status);
        }
        None
    }
}

type DeltaReceiver = tokio::sync::broadcast::Receiver<crate::mempool::ScriptDelta>;

struct PendingSubscription {
    is_new: bool,
    snapshot: ElectrumSnapshotState,
    receiver: Option<DeltaReceiver>,
}

impl PendingSubscription {
    fn prepare(
        server: &Server,
        state: &ConnectionState,
        is_new: bool,
    ) -> Result<Self, ExecuteError> {
        if is_new {
            if state.subscription_count() >= server.subscriptions_max {
                return Err(RpcError::new(
                    ERR_ELECTRUM,
                    "subscription limit reached for connection",
                )
                .into());
            }
            if state.peer_guard.is_subscription_limit_reached() {
                return Err(
                    RpcError::new(ERR_ELECTRUM, "subscription limit reached for IP").into(),
                );
            }
        }
        let receiver =
            (state.subscription_count() == 0).then(|| server.chain.watch_mempool_deltas());
        Ok(Self {
            is_new,
            snapshot: ElectrumSnapshotState::from_snapshot(server.chain.snapshot()),
            receiver,
        })
    }

    fn commit(
        self,
        state: &mut ConnectionState,
        deltas_rx: &mut Option<DeltaReceiver>,
        subscribe: impl FnOnce(&mut ConnectionState),
    ) -> Result<(), ExecuteError> {
        let count = state.subscription_count();
        assert_eq!(count == 0, deltas_rx.is_none());
        assert_eq!(self.receiver.is_some(), deltas_rx.is_none());
        if self.is_new && !state.peer_guard.try_acquire_subscription() {
            return Err(RpcError::new(ERR_ELECTRUM, "subscription limit reached for IP").into());
        }
        if self.receiver.is_some() {
            *deltas_rx = self.receiver;
        }
        subscribe(state);
        assert_eq!(state.subscription_count(), count + usize::from(self.is_new));
        state.last_electrum_state.get_or_insert(self.snapshot);
        state.maybe_advance_electrum_state();
        state
            .peer_guard
            .assert_subscription_count(state.subscription_count());
        Ok(())
    }
}

#[derive(Debug)]
struct ConnectionState {
    protocol: ProtocolNegotiation,
    header_subscription: Option<(usize, bitcoin_hashes::sha256d::Hash)>,
    last_electrum_state: Option<ElectrumSnapshotState>,
    pending_electrum_state: Option<ElectrumSnapshotState>,
    scripthashes: Subscriptions<crate::mempool::ScriptHash, Option<bitcoin_hashes::sha256::Hash>>,
    scriptpubkeys: Subscriptions<crate::mempool::ScriptHash, Option<ScriptPubKeyStatus>>,
    outpoints: Subscriptions<crate::transaction::OutPoint, OutpointStatus>,
    txs: Subscriptions<bitcoin_hashes::sha256d::Hash, Option<usize>>,
    next_notification: NotificationKind,
    peer_guard: PeerConnectionGuard,
}

impl ConnectionState {
    fn new(peer_guard: PeerConnectionGuard) -> Self {
        Self {
            protocol: ProtocolNegotiation::default(),
            header_subscription: None,
            last_electrum_state: None,
            pending_electrum_state: None,
            scripthashes: Subscriptions::new(),
            scriptpubkeys: Subscriptions::new(),
            outpoints: Subscriptions::new(),
            txs: Subscriptions::new(),
            next_notification: NotificationKind::ScriptHash,
            peer_guard,
        }
    }

    fn subscription_count(&self) -> usize {
        self.scripthashes.active.len()
            + self.scriptpubkeys.active.len()
            + self.outpoints.active.len()
            + self.txs.active.len()
    }

    fn has_dirty_subscriptions(&self) -> bool {
        !self.scripthashes.dirty.is_empty()
            || !self.scriptpubkeys.dirty.is_empty()
            || !self.outpoints.dirty.is_empty()
            || !self.txs.dirty.is_empty()
    }

    fn finish_unsubscribe(&mut self, deltas_rx: &mut Option<DeltaReceiver>, removed: bool) {
        if removed {
            self.peer_guard.release_subscription();
        }
        self.peer_guard
            .assert_subscription_count(self.subscription_count());
        if self.subscription_count() == 0 {
            *deltas_rx = None;
            self.last_electrum_state = None;
            self.pending_electrum_state = None;
            assert!(!self.has_dirty_subscriptions());
            assert!(!self.has_pending_notifications());
        } else {
            self.maybe_advance_electrum_state();
        }
        assert_eq!(self.subscription_count() == 0, deltas_rx.is_none());
    }

    fn has_subscriptions(&self) -> bool {
        self.header_subscription.is_some() || self.subscription_count() > 0
    }

    fn has_pending_notifications(&self) -> bool {
        !self.scripthashes.pending.is_empty()
            || !self.scriptpubkeys.pending.is_empty()
            || !self.outpoints.pending.is_empty()
            || !self.txs.pending.is_empty()
    }

    fn next_notification_kind(&mut self) -> NotificationKind {
        assert!(self.has_pending_notifications());
        for _ in 0..4 {
            let kind = self.next_notification;
            let (next, pending) = match kind {
                NotificationKind::ScriptHash => (
                    NotificationKind::ScriptPubKey,
                    !self.scripthashes.pending.is_empty(),
                ),
                NotificationKind::ScriptPubKey => (
                    NotificationKind::Outpoint,
                    !self.scriptpubkeys.pending.is_empty(),
                ),
                NotificationKind::Outpoint => (
                    NotificationKind::Transaction,
                    !self.outpoints.pending.is_empty(),
                ),
                NotificationKind::Transaction => {
                    (NotificationKind::ScriptHash, !self.txs.pending.is_empty())
                }
            };
            self.next_notification = next;
            if pending {
                return kind;
            }
        }
        unreachable!("at least one notification queue is nonempty")
    }

    fn enqueue_all(&mut self) {
        assert!(self.subscription_count() <= SUBSCRIPTIONS_PER_CONNECTION_MAX);
        self.scripthashes.enqueue_all();
        self.scriptpubkeys.enqueue_all();
        self.outpoints.enqueue_all();
        self.txs.enqueue_all();
    }

    fn maybe_advance_electrum_state(&mut self) {
        assert!(self.subscription_count() <= SUBSCRIPTIONS_PER_CONNECTION_MAX);
        if !self.has_pending_notifications()
            && !self.has_dirty_subscriptions()
            && let Some(target_state) = self.pending_electrum_state.take()
        {
            self.last_electrum_state = Some(target_state);
        }
    }

    fn idle_timeout(&self) -> std::time::Duration {
        if self.has_subscriptions() {
            IDLE_TIMEOUT_SUBSCRIBED
        } else {
            IDLE_TIMEOUT_UNSUBSCRIBED
        }
    }
}

enum ConnectionEvent {
    Read(std::io::Result<usize>),
    IdleTimeout,
    SnapshotChanged,
    SnapshotClosed,
    MempoolDelta(Result<crate::mempool::ScriptDelta, tokio::sync::broadcast::error::RecvError>),
    DrainNotifications,
}

enum LineProcessOutcome {
    Close(ConnectionClose),
    NoRequest,
    Processed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsHandshakeError {
    BadRequest,
    MethodNotAllowed,
    UpgradeRequired,
    UnsupportedVersion,
    HeadTooLarge,
}

impl WsHandshakeError {
    fn response(self, omit_body: bool) -> Vec<u8> {
        let (status, extra_headers, connection, body) = match self {
            Self::BadRequest => (
                "400 Bad Request",
                "",
                "Connection: close\r\n",
                "bad request: invalid WebSocket upgrade request\n",
            ),
            Self::MethodNotAllowed => (
                "405 Method Not Allowed",
                "Allow: GET\r\n",
                "Connection: close\r\n",
                "method not allowed: WebSocket upgrade requires GET\n",
            ),
            Self::UpgradeRequired => (
                "426 Upgrade Required",
                "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
                "Connection: Upgrade, close\r\n",
                "upgrade required: WebSocket upgrade required (RFC 6455, version 13)\n",
            ),
            Self::UnsupportedVersion => (
                "426 Upgrade Required",
                "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n",
                "Connection: Upgrade, close\r\n",
                "upgrade required: unsupported WebSocket version (version 13 required)\n",
            ),
            Self::HeadTooLarge => (
                "431 Request Header Fields Too Large",
                "",
                "Connection: close\r\n",
                "request header fields too large (max 8192 bytes)\n",
            ),
        };
        let mut response = format!(
            "HTTP/1.1 {status}\r\n\
             {extra_headers}\
             {connection}\
             Content-Type: text/plain; charset=utf-8\r\n"
        );
        if omit_body {
            response.push_str("\r\n");
        } else {
            write!(response, "Content-Length: {}\r\n\r\n{body}", body.len())
                .expect("writing to a string cannot fail");
        }
        response.into_bytes()
    }
}

#[derive(Default)]
struct WsUpgradeHeaders<'a> {
    websocket: bool,
    connection_upgrade: bool,
    key: Option<&'a str>,
    version: Option<u8>,
}

fn valid_ws_http_authority(authority: &str, require_port: bool) -> bool {
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !authority.ends_with(']') => {
            if port.starts_with('+') || port.parse::<u16>().is_err() {
                return false;
            }
            host
        }
        _ if require_port => return false,
        _ => authority,
    };
    if let Some(address) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        return address.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.is_empty() && !host.contains(['/', '?', '@', ':', '[', ']'])
}

fn valid_ws_http_target(method: &str, target: &str) -> bool {
    if !target.bytes().all(|byte| byte.is_ascii_graphic()) || target.contains('#') {
        return false;
    }
    if method == "CONNECT" {
        return valid_ws_http_authority(target, true);
    }
    if target.starts_with('/') || (method == "OPTIONS" && target == "*") {
        return true;
    }
    let Some((scheme, rest)) = target.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest
        .split(['/', '?'])
        .next()
        .expect("split always yields a first part");
    valid_ws_http_authority(authority, false)
}

fn header_contains_token(value: &str, expected: &str) -> bool {
    value.split(',').any(|token| {
        token
            .trim_matches([' ', '\t'])
            .eq_ignore_ascii_case(expected)
    })
}

fn compute_ws_accept(key: &str) -> String {
    let mut input = String::with_capacity(key.len() + WS_GUID.len());
    input.push_str(key);
    input.push_str(WS_GUID);
    let digest = bitcoin_hashes::sha1::Hash::hash(input.as_bytes()).to_byte_array();
    crate::rpc::encode_base64(&digest)
}

fn parse_ws_handshake_head(head: &[u8]) -> Result<String, WsHandshakeError> {
    if head.is_empty() || head.len() > WS_HANDSHAKE_HEAD_BYTES_MAX {
        return Err(WsHandshakeError::BadRequest);
    }
    let text = std::str::from_utf8(head).map_err(|_| WsHandshakeError::BadRequest)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(WsHandshakeError::BadRequest)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(WsHandshakeError::BadRequest)?;
    let target = parts.next().ok_or(WsHandshakeError::BadRequest)?;
    let version = parts.next().ok_or(WsHandshakeError::BadRequest)?;
    if parts.next().is_some()
        || method.is_empty()
        || !method.bytes().all(crate::http::token_byte)
        || version != "HTTP/1.1"
        || !valid_ws_http_target(method, target)
    {
        return Err(WsHandshakeError::BadRequest);
    }

    let mut host_seen = false;
    let mut upgrade: Option<WsUpgradeHeaders> = None;

    for line in lines {
        let Some((name, raw_value)) = line.split_once(':') else {
            return Err(WsHandshakeError::BadRequest);
        };
        if name.is_empty() || !name.bytes().all(crate::http::token_byte) {
            return Err(WsHandshakeError::BadRequest);
        }
        let value = raw_value.trim_matches([' ', '\t']);
        if value
            .bytes()
            .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(WsHandshakeError::BadRequest);
        }
        if name.eq_ignore_ascii_case("host") {
            if host_seen || value.is_empty() || value.contains([' ', '\t']) {
                return Err(WsHandshakeError::BadRequest);
            }
            host_seen = true;
        } else if method != "GET" {
            continue;
        } else if name.eq_ignore_ascii_case("upgrade") {
            upgrade.get_or_insert_default().websocket |= header_contains_token(value, "websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            if header_contains_token(value, "upgrade") {
                upgrade.get_or_insert_default().connection_upgrade = true;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            if upgrade.get_or_insert_default().key.replace(value).is_some() {
                return Err(WsHandshakeError::BadRequest);
            }
            let decoded = crate::rpc::decode_base64(value).ok_or(WsHandshakeError::BadRequest)?;
            if decoded.len() != WS_KEY_DECODED_BYTES {
                return Err(WsHandshakeError::BadRequest);
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            if value.starts_with('+') || (value.starts_with('0') && value.len() > 1) {
                return Err(WsHandshakeError::BadRequest);
            }
            let version = value
                .parse::<u8>()
                .map_err(|_| WsHandshakeError::BadRequest)?;
            let headers = upgrade.get_or_insert_default();
            if headers.version.replace(version).is_some() {
                return Err(WsHandshakeError::BadRequest);
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol")
            || name.eq_ignore_ascii_case("sec-websocket-extensions")
        {
            upgrade.get_or_insert_default();
        }
    }

    if !host_seen {
        return Err(WsHandshakeError::BadRequest);
    }
    if method != "GET" {
        return Err(WsHandshakeError::MethodNotAllowed);
    }
    match upgrade {
        None => Err(WsHandshakeError::UpgradeRequired),
        Some(WsUpgradeHeaders {
            websocket: true,
            connection_upgrade: true,
            key: Some(key),
            version: Some(13),
        }) if target.starts_with('/') => Ok(compute_ws_accept(key)),
        Some(WsUpgradeHeaders {
            version: Some(version),
            ..
        }) if version != 13 => Err(WsHandshakeError::UnsupportedVersion),
        Some(_) => Err(WsHandshakeError::BadRequest),
    }
}

async fn write_raw_bytes<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
) -> Result<(), ConnectionFailure> {
    match tokio::time::timeout(WRITE_TIMEOUT, async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
            Err(ConnectionFailure::Timeout)
        }
        Ok(Err(_)) => Err(ConnectionFailure::Io),
        Err(_) => Err(ConnectionFailure::Timeout),
    }
}

async fn perform_ws_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, ConnectionClose> {
    const HEAD_END: &[u8] = b"\r\n\r\n";

    let mut buffer = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let mut search_start = 0usize;
    let head_end = loop {
        let found = buffer[search_start..]
            .windows(HEAD_END.len())
            .position(|window| window == HEAD_END);
        if let Some(position) = found {
            break Some(search_start + position);
        }
        if buffer.len() >= WS_HANDSHAKE_HEAD_BYTES_MAX + HEAD_END.len() {
            break None;
        }
        search_start = buffer.len().saturating_sub(HEAD_END.len() - 1);
        match stream.read(&mut chunk).await {
            Ok(0) => return Err(ConnectionClose::Clean),
            Ok(n) => {
                assert!(n <= chunk.len());
                buffer.extend_from_slice(&chunk[..n]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(ConnectionClose::Clean);
            }
            Err(_) => return Err(ConnectionClose::Failed(ConnectionFailure::Io)),
        }
    };

    let handshake = match head_end {
        Some(head_end) if head_end <= WS_HANDSHAKE_HEAD_BYTES_MAX => {
            parse_ws_handshake_head(&buffer[..head_end])
                .map(|accept| (accept, buffer[head_end + HEAD_END.len()..].to_vec()))
        }
        Some(_) | None => Err(WsHandshakeError::HeadTooLarge),
    };
    let (accept, leftover) = match handshake {
        Ok(handshake) => handshake,
        Err(error) => {
            let omit_body = buffer.starts_with(b"HEAD ");
            let response = error.response(omit_body);
            write_raw_bytes(stream, &response)
                .await
                .map_err(ConnectionClose::Failed)?;
            return Err(ConnectionClose::Clean);
        }
    };

    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         \r\n"
    );
    write_raw_bytes(stream, response.as_bytes())
        .await
        .map_err(ConnectionClose::Failed)?;
    assert!(leftover.len() <= chunk.len());
    Ok(leftover)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum WsOpcode {
    Continuation = WS_OPCODE_CONTINUATION,
    Text = WS_OPCODE_TEXT,
    Close = WS_OPCODE_CLOSE,
    Ping = WS_OPCODE_PING,
    Pong = WS_OPCODE_PONG,
}

impl WsOpcode {
    const fn is_control(self) -> bool {
        match self {
            Self::Continuation | Self::Text => false,
            Self::Close | Self::Ping | Self::Pong => true,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WsFrameDecode {
    Incomplete,
    Frame {
        opcode: WsOpcode,
        fin: bool,
        payload: Vec<u8>,
        consumed: usize,
    },
    Error(WsClose),
}

fn decode_ws_frame(buffer: &[u8], data_payload_bytes_max: usize) -> WsFrameDecode {
    if buffer.len() < 2 {
        return WsFrameDecode::Incomplete;
    }
    let b0 = buffer[0];
    let b1 = buffer[1];
    let fin = (b0 & 0x80) != 0;
    let rsv = b0 & 0x70;
    let masked = (b1 & 0x80) != 0;
    let len7 = b1 & 0x7f;

    if rsv != 0 {
        return WsFrameDecode::Error(WS_CLOSE_PROTOCOL_RSV_BITS);
    }
    let opcode = match b0 & 0x0f {
        WS_OPCODE_CONTINUATION => WsOpcode::Continuation,
        WS_OPCODE_TEXT => WsOpcode::Text,
        WS_OPCODE_BINARY => return WsFrameDecode::Error(WS_CLOSE_BINARY_UNSUPPORTED),
        WS_OPCODE_CLOSE => WsOpcode::Close,
        WS_OPCODE_PING => WsOpcode::Ping,
        WS_OPCODE_PONG => WsOpcode::Pong,
        _ => return WsFrameDecode::Error(WS_CLOSE_PROTOCOL_UNKNOWN_OPCODE),
    };
    if !masked {
        return WsFrameDecode::Error(WS_CLOSE_PROTOCOL_UNMASKED);
    }
    let is_control = opcode.is_control();
    if is_control && (!fin || len7 > WS_CONTROL_PAYLOAD_BYTES_MAX as u8) {
        return WsFrameDecode::Error(WS_CLOSE_PROTOCOL_CONTROL_FRAME);
    }

    let (payload_len, len_bytes) = match len7 {
        0..=125 => (usize::from(len7), 0usize),
        126 => {
            if buffer.len() < 4 {
                return WsFrameDecode::Incomplete;
            }
            let len16 = u16::from_be_bytes([buffer[2], buffer[3]]);
            if len16 < 126 {
                return WsFrameDecode::Error(WS_CLOSE_PROTOCOL_LENGTH_ENCODING);
            }
            (usize::from(len16), 2usize)
        }
        127 => {
            if buffer.len() < 10 {
                return WsFrameDecode::Incomplete;
            }
            let len64 = u64::from_be_bytes([
                buffer[2], buffer[3], buffer[4], buffer[5], buffer[6], buffer[7], buffer[8],
                buffer[9],
            ]);
            if (len64 & (1u64 << 63)) != 0 || len64 < 65_536 {
                return WsFrameDecode::Error(WS_CLOSE_PROTOCOL_LENGTH_ENCODING);
            }
            if len64 > usize_to_u64(data_payload_bytes_max) {
                return WsFrameDecode::Error(WS_CLOSE_MESSAGE_TOO_BIG_REASON);
            }
            let payload_len = usize::try_from(len64).expect("bounded payload fits in usize");
            (payload_len, 8usize)
        }
        _ => unreachable!(),
    };

    let limit = if is_control {
        WS_CONTROL_PAYLOAD_BYTES_MAX
    } else {
        data_payload_bytes_max
    };
    if payload_len > limit {
        return WsFrameDecode::Error(WS_CLOSE_MESSAGE_TOO_BIG_REASON);
    }

    let header_len = 2 + len_bytes + 4;
    assert!(header_len <= WS_FRAME_HEADER_BYTES_MAX);
    let frame_len = header_len + payload_len;
    if buffer.len() < frame_len {
        return WsFrameDecode::Incomplete;
    }

    let mask_start = 2 + len_bytes;
    let mask = [
        buffer[mask_start],
        buffer[mask_start + 1],
        buffer[mask_start + 2],
        buffer[mask_start + 3],
    ];
    let mut payload = buffer[header_len..frame_len].to_vec();
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index & 3];
    }
    WsFrameDecode::Frame {
        opcode,
        fin,
        payload,
        consumed: frame_len,
    }
}

fn validate_ws_close_payload(payload: &[u8]) -> WsClose {
    if payload.is_empty() {
        return WsClose::echo(WS_CLOSE_NORMAL);
    }
    if payload.len() == 1 {
        return WS_CLOSE_PROTOCOL_CLOSE_PAYLOAD;
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    let valid_code = matches!(code, 1000..=1003 | 1007..=1011 | 3000..=4999);
    if !valid_code {
        return WS_CLOSE_PROTOCOL_CLOSE_PAYLOAD;
    }
    if std::str::from_utf8(&payload[2..]).is_err() {
        return WS_CLOSE_INVALID_UTF8_CLOSE_REASON;
    }
    WsClose::echo(code)
}

fn encode_ws_frame(opcode: WsOpcode, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    append_ws_frame(&mut frame, opcode, payload);
    frame
}

fn append_ws_frame(frame: &mut Vec<u8>, opcode: WsOpcode, payload: &[u8]) {
    assert!(payload.len() <= RESPONSE_BYTES_MAX);
    if opcode.is_control() {
        assert!(payload.len() <= WS_CONTROL_PAYLOAD_BYTES_MAX);
    }
    frame.reserve(10 + payload.len());
    frame.push(0x80 | opcode as u8);
    if payload.len() <= 125 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= usize::from(u16::MAX) {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&usize_to_u64(payload.len()).to_be_bytes());
    }
    frame.extend_from_slice(payload);
}

fn encode_ws_close_frame(close: WsClose) -> Vec<u8> {
    let reason_bytes = close.reason.as_bytes();
    let payload_len = 2 + reason_bytes.len();
    assert!(payload_len <= WS_CONTROL_PAYLOAD_BYTES_MAX);
    let mut frame = Vec::with_capacity(2 + payload_len);
    frame.push(0x80 | WS_OPCODE_CLOSE);
    frame.push(u8::try_from(payload_len).expect("control payload length fits in one byte"));
    frame.extend_from_slice(&close.code.to_be_bytes());
    frame.extend_from_slice(reason_bytes);
    assert_eq!(frame.len(), 2 + payload_len);
    frame
}

fn append_framed_message(buffer: &mut Vec<u8>, framing: Framing, message: &str) {
    assert!(!message.is_empty());
    assert!(message.len() <= RESPONSE_BYTES_MAX);
    match framing {
        Framing::Newline => {
            buffer.reserve(message.len() + 1);
            buffer.extend_from_slice(message.as_bytes());
            buffer.push(b'\n');
        }
        Framing::WebSocket => append_ws_frame(buffer, WsOpcode::Text, message.as_bytes()),
    }
}

struct MessageStream<'a, S> {
    stream: &'a mut S,
    framing: Framing,
    is_mid_write: bool,
}

impl<'a, S: AsyncWrite + Unpin> MessageStream<'a, S> {
    fn new(stream: &'a mut S, framing: Framing) -> Self {
        Self {
            stream,
            framing,
            is_mid_write: false,
        }
    }

    async fn write_message(&mut self, message: &str) -> Result<(), ConnectionFailure> {
        assert!(!message.is_empty());
        let mut bytes = Vec::new();
        append_framed_message(&mut bytes, self.framing, message);
        self.write_bytes(&bytes).await
    }

    async fn write_messages(&mut self, messages: &[String]) -> Result<(), ConnectionFailure> {
        assert!(!messages.is_empty());
        assert!(messages.len() <= NOTIFY_BATCH_MAX);
        let estimated_bytes: usize = messages
            .iter()
            .map(|message| message.len() + WS_FRAME_HEADER_BYTES_MAX)
            .sum();
        let mut bytes = Vec::with_capacity(estimated_bytes);
        for message in messages {
            append_framed_message(&mut bytes, self.framing, message);
        }
        assert!(!bytes.is_empty());
        self.write_bytes(&bytes).await
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), ConnectionFailure> {
        assert!(!self.is_mid_write);
        self.is_mid_write = true;
        write_raw_bytes(self.stream, bytes).await?;
        self.is_mid_write = false;
        Ok(())
    }

    async fn send_going_away(&mut self, cause: GoingAway) -> ConnectionClose {
        let (close, outcome) = match cause {
            GoingAway::Shutdown => (
                const { WsClose::new(WS_CLOSE_GOING_AWAY, "server shutting down") },
                ConnectionClose::Clean,
            ),
            GoingAway::IdleUnsubscribed => (
                const {
                    WsClose::new(
                        WS_CLOSE_GOING_AWAY,
                        "idle timeout after 30s without subscriptions",
                    )
                },
                ConnectionClose::Failed(ConnectionFailure::Timeout),
            ),
            GoingAway::IdleSubscribed => (
                const {
                    WsClose::new(
                        WS_CLOSE_GOING_AWAY,
                        "idle timeout after 600s with active subscriptions",
                    )
                },
                ConnectionClose::Failed(ConnectionFailure::Timeout),
            ),
        };
        if self.framing == Framing::Newline || self.is_mid_write {
            return outcome;
        }
        let frame = encode_ws_close_frame(close);
        match tokio::time::timeout(WS_CLOSE_TIMEOUT, self.write_bytes(&frame)).await {
            Ok(Ok(())) => outcome,
            Ok(Err(failure)) => ConnectionClose::Failed(failure),
            Err(_) => ConnectionClose::Failed(ConnectionFailure::Timeout),
        }
    }
}

async fn serve_connection(
    server: Server,
    mut stream: tokio::net::TcpStream,
    framing: Framing,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    peer_guard: PeerConnectionGuard,
) -> ConnectionClose {
    if stream.set_nodelay(true).is_err() {
        return ConnectionClose::Failed(ConnectionFailure::Io);
    }
    serve_stream(&server, &mut stream, framing, &mut shutdown, peer_guard).await
}

async fn serve_tls_connection(
    server: Server,
    stream: tokio::net::TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    framing: Framing,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    peer_guard: PeerConnectionGuard,
) -> ConnectionClose {
    if stream.set_nodelay(true).is_err() {
        return ConnectionClose::Failed(ConnectionFailure::Io);
    }
    let handshake = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream));
    let mut tls_stream = match race_shutdown(&mut shutdown, handshake).await {
        None => return ConnectionClose::Clean,
        Some(Ok(Ok(tls_stream))) => tls_stream,
        Some(Ok(Err(_))) => return ConnectionClose::Failed(ConnectionFailure::Io),
        Some(Err(_)) => return ConnectionClose::Failed(ConnectionFailure::Timeout),
    };
    let close = serve_stream(&server, &mut tls_stream, framing, &mut shutdown, peer_guard).await;
    let _ = tokio::time::timeout(TLS_CLOSE_TIMEOUT, tls_stream.shutdown()).await;
    close
}

async fn serve_stream<S: AsyncRead + AsyncWrite + Unpin>(
    server: &Server,
    stream: &mut S,
    framing: Framing,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    peer_guard: PeerConnectionGuard,
) -> ConnectionClose {
    let buffer = match framing {
        Framing::Newline => Vec::new(),
        Framing::WebSocket => {
            let handshake =
                tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, perform_ws_handshake(stream));
            match race_shutdown(shutdown, handshake).await {
                None => return ConnectionClose::Clean,
                Some(Ok(Ok(leftover))) => leftover,
                Some(Ok(Err(close))) => return close,
                Some(Err(_)) => return ConnectionClose::Failed(ConnectionFailure::Timeout),
            }
        }
    };
    let mut stream = MessageStream::new(stream, framing);
    match race_shutdown(
        shutdown,
        run_connection(server, &mut stream, buffer, peer_guard),
    )
    .await
    {
        Some(close) => close,
        None => stream.send_going_away(GoingAway::Shutdown).await,
    }
}

async fn run_connection<S: AsyncRead + AsyncWrite + Unpin>(
    server: &Server,
    stream: &mut MessageStream<'_, S>,
    mut buffer: Vec<u8>,
    peer_guard: PeerConnectionGuard,
) -> ConnectionClose {
    let mut snapshot_rx = server.chain.watch_receiver();
    let mut deltas_rx: Option<DeltaReceiver> = None;
    let mut state = ConnectionState::new(peer_guard);
    let mut ws_fragment: Option<Vec<u8>> = None;
    let mut chunk = [0u8; READ_CHUNK_BYTES];

    if !buffer.is_empty() {
        assert_eq!(stream.framing, Framing::WebSocket);
        let outcome = process_buffered_ws_frames(
            server,
            &mut state,
            &mut deltas_rx,
            stream,
            &mut buffer,
            &mut ws_fragment,
        )
        .await;
        if let LineProcessOutcome::Close(close) = outcome {
            return close;
        }
    }
    let mut idle_deadline = std::pin::pin!(tokio::time::sleep(state.idle_timeout()));
    let mut notification_deferrals = 0;

    loop {
        let event = next_connection_event(
            stream.stream,
            &mut chunk,
            &mut snapshot_rx,
            deltas_rx.as_mut(),
            &state,
            &mut notification_deferrals,
            idle_deadline.as_mut(),
        )
        .await;

        match event {
            ConnectionEvent::SnapshotClosed => return ConnectionClose::Clean,
            ConnectionEvent::IdleTimeout => {
                let cause = if state.has_subscriptions() {
                    GoingAway::IdleSubscribed
                } else {
                    GoingAway::IdleUnsubscribed
                };
                return stream.send_going_away(cause).await;
            }
            ConnectionEvent::Read(Ok(0)) => return ConnectionClose::Clean,
            ConnectionEvent::Read(Ok(n)) => {
                assert!(n <= chunk.len());
                let outcome = match stream.framing {
                    Framing::Newline => {
                        assert!(buffer.len() <= REQUEST_LINE_BYTES_MAX + 1);
                        buffer.extend_from_slice(&chunk[..n]);
                        assert!(buffer.len() <= READ_BUFFER_BYTES_MAX);
                        let was_subscribed = state.has_subscriptions();
                        let outcome = process_buffered_lines(
                            server,
                            &mut state,
                            &mut deltas_rx,
                            stream,
                            &mut buffer,
                        )
                        .await;
                        if matches!(outcome, LineProcessOutcome::NoRequest) {
                            assert_eq!(state.has_subscriptions(), was_subscribed);
                        }
                        outcome
                    }
                    Framing::WebSocket => {
                        assert!(buffer.len() <= WS_FRAME_HEADER_BYTES_MAX + REQUEST_LINE_BYTES_MAX);
                        buffer.extend_from_slice(&chunk[..n]);
                        assert!(buffer.len() <= WS_READ_BUFFER_BYTES_MAX);
                        process_buffered_ws_frames(
                            server,
                            &mut state,
                            &mut deltas_rx,
                            stream,
                            &mut buffer,
                            &mut ws_fragment,
                        )
                        .await
                    }
                };
                match outcome {
                    LineProcessOutcome::Close(close) => return close,
                    LineProcessOutcome::NoRequest => {}
                    LineProcessOutcome::Processed => {
                        let timeout = state.idle_timeout();
                        assert!(!timeout.is_zero());
                        idle_deadline
                            .as_mut()
                            .reset(tokio::time::Instant::now() + timeout);
                    }
                }
            }
            ConnectionEvent::Read(Err(error))
                if error.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                return ConnectionClose::Clean;
            }
            ConnectionEvent::Read(Err(_)) => {
                return ConnectionClose::Failed(ConnectionFailure::Io);
            }
            ConnectionEvent::SnapshotChanged => {
                if let Err(close) = handle_snapshot_change(server, &mut state, stream).await {
                    return close;
                }
            }
            ConnectionEvent::MempoolDelta(delta) => {
                if let Err(close) = handle_mempool_delta(&mut state, delta) {
                    return close;
                }
            }
            ConnectionEvent::DrainNotifications => {
                if let Err(close) =
                    drain_pending_notification_batch(server, &mut state, stream).await
                {
                    return close;
                }
            }
        }
    }
}

async fn next_connection_event<S: AsyncRead + Unpin>(
    stream: &mut S,
    chunk: &mut [u8],
    snapshot_rx: &mut tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    deltas_rx: Option<&mut tokio::sync::broadcast::Receiver<crate::mempool::ScriptDelta>>,
    state: &ConnectionState,
    notification_deferrals: &mut usize,
    mut idle_deadline: std::pin::Pin<&mut tokio::time::Sleep>,
) -> ConnectionEvent {
    assert!(*notification_deferrals <= NOTIFY_DEFERRALS_MAX);
    let has_pending_notifications = state.has_pending_notifications();
    let has_deltas = deltas_rx.is_some();
    let mut wait_snapshot = std::pin::pin!(snapshot_rx.changed());
    let mut wait_delta = std::pin::pin!(async move {
        let rx = deltas_rx.expect("wait_delta polled only when deltas_rx is Some");
        rx.recv().await
    });
    let event = std::future::poll_fn(|context| {
        if idle_deadline.as_mut().poll(context).is_ready() {
            return std::task::Poll::Ready(ConnectionEvent::IdleTimeout);
        }
        if has_pending_notifications && *notification_deferrals == NOTIFY_DEFERRALS_MAX {
            return std::task::Poll::Ready(ConnectionEvent::DrainNotifications);
        }
        let mut read_buf = tokio::io::ReadBuf::new(chunk);
        if let std::task::Poll::Ready(result) =
            std::pin::Pin::new(&mut *stream).poll_read(context, &mut read_buf)
        {
            return std::task::Poll::Ready(ConnectionEvent::Read(
                result.map(|()| read_buf.filled().len()),
            ));
        }
        if state.has_subscriptions() {
            match wait_snapshot.as_mut().poll(context) {
                std::task::Poll::Ready(Ok(())) => {
                    return std::task::Poll::Ready(ConnectionEvent::SnapshotChanged);
                }
                std::task::Poll::Ready(Err(_)) => {
                    return std::task::Poll::Ready(ConnectionEvent::SnapshotClosed);
                }
                std::task::Poll::Pending => {}
            }
        }
        if has_deltas && let std::task::Poll::Ready(result) = wait_delta.as_mut().poll(context) {
            return std::task::Poll::Ready(ConnectionEvent::MempoolDelta(result));
        }
        if has_pending_notifications {
            return std::task::Poll::Ready(ConnectionEvent::DrainNotifications);
        }
        std::task::Poll::Pending
    })
    .await;
    if has_pending_notifications
        && !matches!(
            event,
            ConnectionEvent::DrainNotifications | ConnectionEvent::IdleTimeout
        )
    {
        *notification_deferrals += 1;
    } else {
        *notification_deferrals = 0;
    }
    event
}

async fn process_buffered_lines<S: AsyncWrite + Unpin>(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    stream: &mut MessageStream<'_, S>,
    buffer: &mut Vec<u8>,
) -> LineProcessOutcome {
    assert!(buffer.len() <= READ_BUFFER_BYTES_MAX);
    let mut processed = false;
    while let Some(newline_pos) = buffer.iter().position(|&byte| byte == b'\n') {
        let mut line: Vec<u8> = buffer.drain(..=newline_pos).collect();
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.len() > REQUEST_LINE_BYTES_MAX {
            let error = error_response(
                RequestId::Null,
                ERR_INVALID_REQUEST,
                &request_line_length_exceeded_message(),
                server.response_bytes_max,
            );
            let close = match stream.write_message(&error).await {
                Ok(()) => ConnectionClose::Clean,
                Err(failure) => ConnectionClose::Failed(failure),
            };
            return LineProcessOutcome::Close(close);
        }
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        let reply = handle_request_line(server, state, deltas_rx, &line).await;
        if let Err(failure) = stream.write_message(&reply).await {
            return LineProcessOutcome::Close(ConnectionClose::Failed(failure));
        }
        processed = true;
    }
    let incomplete_len = if buffer.last() == Some(&b'\r') {
        buffer.len() - 1
    } else {
        buffer.len()
    };
    if incomplete_len > REQUEST_LINE_BYTES_MAX {
        let error = error_response(
            RequestId::Null,
            ERR_INVALID_REQUEST,
            &request_line_length_exceeded_message(),
            server.response_bytes_max,
        );
        let close = match stream.write_message(&error).await {
            Ok(()) => ConnectionClose::Clean,
            Err(failure) => ConnectionClose::Failed(failure),
        };
        return LineProcessOutcome::Close(close);
    }
    assert!(buffer.len() <= REQUEST_LINE_BYTES_MAX + 1);
    if processed {
        LineProcessOutcome::Processed
    } else {
        LineProcessOutcome::NoRequest
    }
}

async fn process_buffered_ws_frames<S: AsyncWrite + Unpin>(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    stream: &mut MessageStream<'_, S>,
    buffer: &mut Vec<u8>,
    fragment: &mut Option<Vec<u8>>,
) -> LineProcessOutcome {
    assert!(buffer.len() <= WS_READ_BUFFER_BYTES_MAX);
    let mut processed = false;
    loop {
        let fragment_len = fragment.as_ref().map_or(0, Vec::len);
        assert!(fragment_len <= REQUEST_LINE_BYTES_MAX);
        let data_budget = REQUEST_LINE_BYTES_MAX - fragment_len;
        let (opcode, fin, payload) = match decode_ws_frame(buffer, data_budget) {
            WsFrameDecode::Incomplete => break,
            WsFrameDecode::Error(close) => return close_ws(stream, close).await,
            WsFrameDecode::Frame {
                opcode,
                fin,
                payload,
                consumed,
            } => {
                buffer.drain(..consumed);
                (opcode, fin, payload)
            }
        };
        let message = match opcode {
            WsOpcode::Ping => {
                let pong = encode_ws_frame(WsOpcode::Pong, &payload);
                if let Err(failure) = stream.write_bytes(&pong).await {
                    return LineProcessOutcome::Close(ConnectionClose::Failed(failure));
                }
                processed = true;
                continue;
            }
            WsOpcode::Pong => continue,
            WsOpcode::Close => {
                return close_ws(stream, validate_ws_close_payload(&payload)).await;
            }
            WsOpcode::Text => {
                if fragment.is_some() {
                    return close_ws(stream, WS_CLOSE_PROTOCOL_INTERLEAVED_TEXT).await;
                }
                payload
            }
            WsOpcode::Continuation => {
                let Some(mut assembled) = fragment.take() else {
                    return close_ws(stream, WS_CLOSE_PROTOCOL_UNEXPECTED_CONTINUATION).await;
                };
                assembled.extend_from_slice(&payload);
                assembled
            }
        };
        assert!(message.len() <= REQUEST_LINE_BYTES_MAX);
        if !fin {
            *fragment = Some(message);
            continue;
        }
        if std::str::from_utf8(&message).is_err() {
            return close_ws(stream, WS_CLOSE_INVALID_UTF8_MESSAGE).await;
        }
        if message.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        let reply = handle_request_line(server, state, deltas_rx, &message).await;
        if let Err(failure) = stream.write_message(&reply).await {
            return LineProcessOutcome::Close(ConnectionClose::Failed(failure));
        }
        processed = true;
    }
    assert!(buffer.len() <= WS_FRAME_HEADER_BYTES_MAX + REQUEST_LINE_BYTES_MAX);
    if processed {
        LineProcessOutcome::Processed
    } else {
        LineProcessOutcome::NoRequest
    }
}

async fn close_ws<S: AsyncWrite + Unpin>(
    stream: &mut MessageStream<'_, S>,
    close: WsClose,
) -> LineProcessOutcome {
    assert_eq!(stream.framing, Framing::WebSocket);
    let frame = encode_ws_close_frame(close);
    let close = match stream.write_bytes(&frame).await {
        Ok(()) => ConnectionClose::Clean,
        Err(failure) => ConnectionClose::Failed(failure),
    };
    LineProcessOutcome::Close(close)
}

async fn handle_snapshot_change<S: AsyncWrite + Unpin>(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut MessageStream<'_, S>,
) -> Result<(), ConnectionClose> {
    if let Some(last_tip) = state.header_subscription {
        let Ok((tip_height, header)) = server.chain.connected_tip_header().await else {
            return Err(ConnectionClose::Clean);
        };
        let tip_hash = header.hash();
        if last_tip != (tip_height, tip_hash) {
            state.header_subscription = Some((tip_height, tip_hash));
            let notification = encode_notification(
                "blockchain.headers.subscribe",
                vec![header_notification_value(tip_height, &header)],
                server.response_bytes_max,
            );
            if let Some(line) = notification {
                stream
                    .write_message(&line)
                    .await
                    .map_err(ConnectionClose::Failed)?;
            }
        }
    }
    if state.subscription_count() == 0 {
        return Ok(());
    }
    let electrum_state = ElectrumSnapshotState::from_snapshot(server.chain.snapshot());
    let target_state = state.pending_electrum_state.or(state.last_electrum_state);
    if target_state != Some(electrum_state) {
        state.enqueue_all();
        state.pending_electrum_state = Some(electrum_state);
    } else {
        state.scripthashes.enqueue_dirty();
        state.scriptpubkeys.enqueue_dirty();
        state.outpoints.enqueue_dirty();
        state.txs.enqueue_dirty();
    }
    Ok(())
}

fn handle_mempool_delta(
    state: &mut ConnectionState,
    delta: Result<crate::mempool::ScriptDelta, tokio::sync::broadcast::error::RecvError>,
) -> Result<(), ConnectionClose> {
    if state.subscription_count() == 0 {
        return Ok(());
    }
    match delta {
        Ok(crate::mempool::ScriptDelta::Affected { scripts, txids }) => {
            for &script_hash in scripts.iter() {
                if state.scripthashes.active.contains_key(&script_hash) {
                    state.scripthashes.pending.enqueue(script_hash);
                }
                if state.scriptpubkeys.active.contains_key(&script_hash) {
                    state.scriptpubkeys.pending.enqueue(script_hash);
                }
            }
            for (&outpoint, status) in &state.outpoints.active {
                let matched = match status.script_hash() {
                    None => txids.binary_search(&outpoint.txid).is_ok(),
                    Some(hash) => scripts.binary_search(&hash).is_ok(),
                };
                if matched {
                    state.outpoints.pending.enqueue(outpoint);
                }
            }
            if txids.len() <= state.txs.active.len() {
                assert!(txids.len() <= SUBSCRIPTIONS_PER_CONNECTION_MAX);
                for &txid in txids.iter() {
                    if state.txs.active.contains_key(&txid) {
                        state.txs.pending.enqueue(txid);
                    }
                }
            } else {
                for &txid in state.txs.active.keys() {
                    if txids.binary_search(&txid).is_ok() {
                        state.txs.pending.enqueue(txid);
                    }
                }
            }
        }
        Ok(crate::mempool::ScriptDelta::Reset)
        | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => state.enqueue_all(),
        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
            return Err(ConnectionClose::Clean);
        }
    }
    assert!(state.scripthashes.pending.len() <= state.scripthashes.active.len());
    assert!(state.scriptpubkeys.pending.len() <= state.scriptpubkeys.active.len());
    assert!(state.outpoints.pending.len() <= state.outpoints.active.len());
    assert!(state.txs.pending.len() <= state.txs.active.len());
    Ok(())
}

enum NotificationOutcome<T = Option<bitcoin_hashes::sha256::Hash>> {
    Status(T),
    Retry,
    Skip,
}

type OutpointNotificationOutcome = NotificationOutcome<OutpointStatus>;

async fn compute_script_hash_status_for_notify<T>(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
    status: fn(&CombinedScriptHash) -> T,
) -> Result<NotificationOutcome<T>, ConnectionClose> {
    let permit = std::sync::Arc::new(
        std::sync::Arc::clone(&server.read_slots)
            .acquire_owned()
            .await
            .map_err(|_| ConnectionClose::Clean)?,
    );
    let mempool = server
        .chain
        .mempool_script_hash(script_hash)
        .await
        .map_err(|_| ConnectionClose::Clean)?;
    let confirmed = match server
        .chain
        .lookup_script_hash(script_hash, server.candidates_max, permit)
        .await
        .map_err(|_| ConnectionClose::Clean)?
    {
        Ok(confirmed) => confirmed,
        Err(
            crate::chain::ReadIndexError::CommitInFlight
            | crate::chain::ReadIndexError::ElectrumIndexSyncing,
        ) => return Ok(NotificationOutcome::Retry),
        Err(_) => return Ok(NotificationOutcome::Skip),
    };
    let combined = combine_script_hash_state(confirmed, mempool);
    Ok(NotificationOutcome::Status(status(&combined)))
}

async fn evaluate_batch<T, O, F, Fut>(
    targets: &[T],
    mut evaluate: F,
) -> Result<Vec<(T, O)>, ConnectionClose>
where
    T: Copy,
    O: Send + 'static,
    F: FnMut(T) -> Fut,
    Fut: Future<Output = Result<O, ConnectionClose>> + Send + 'static,
{
    assert!(!targets.is_empty());
    assert!(targets.len() <= NOTIFY_BATCH_MAX);
    let mut pending = targets.iter().copied().enumerate();
    let mut results = [const { None }; NOTIFY_BATCH_MAX];
    let mut lookups = tokio::task::JoinSet::new();
    for _ in 0..targets.len() {
        while lookups.len() < NOTIFY_CONCURRENCY_MAX
            && let Some((index, target)) = pending.next()
        {
            let lookup = evaluate(target);
            lookups.spawn(async move { (index, lookup.await) });
        }
        assert!(lookups.len() <= NOTIFY_CONCURRENCY_MAX);
        let joined = lookups.join_next().await.expect("one lookup per target");
        let (index, outcome) = match joined {
            Ok(pair) => pair,
            Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
            Err(_) => return Err(ConnectionClose::Clean),
        };
        assert!(index < targets.len());
        assert!(results[index].is_none());
        results[index] = Some(outcome?);
    }
    assert!(lookups.is_empty());
    Ok(targets
        .iter()
        .copied()
        .zip(results)
        .map(|(target, outcome)| (target, outcome.expect("every target evaluated")))
        .collect())
}

async fn drain_pending_notification_batch<S: AsyncWrite + Unpin>(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut MessageStream<'_, S>,
) -> Result<(), ConnectionClose> {
    match state.next_notification_kind() {
        NotificationKind::ScriptHash => {
            drain_pending_notification_batch_with(
                state,
                stream,
                server.response_bytes_max,
                |script_hash| {
                    let server = server.clone();
                    async move {
                        compute_script_hash_status_for_notify(
                            &server,
                            script_hash,
                            script_hash_status,
                        )
                        .await
                    }
                },
            )
            .await
        }
        NotificationKind::ScriptPubKey => {
            drain_pending_scriptpubkey_notification_batch(server, state, stream).await
        }
        NotificationKind::Outpoint => {
            drain_pending_outpoint_notification_batch(server, state, stream).await
        }
        NotificationKind::Transaction => {
            drain_pending_tx_notification_batch(server, state, stream).await
        }
    }
}

async fn drain_pending_notification_batch_with<S, F, Fut>(
    state: &mut ConnectionState,
    stream: &mut MessageStream<'_, S>,
    response_bytes_max: usize,
    evaluate: F,
) -> Result<(), ConnectionClose>
where
    S: AsyncWrite + Unpin,
    F: FnMut(crate::mempool::ScriptHash) -> Fut,
    Fut: Future<Output = Result<NotificationOutcome, ConnectionClose>> + Send + 'static,
{
    let batch = state.scripthashes.pending.pop_batch();
    assert!(!batch.is_empty());
    assert!(batch.len() <= state.scripthashes.active.len());
    let evaluated = evaluate_batch(&batch, evaluate).await?;
    let mut notifications = Vec::with_capacity(batch.len());
    for (script_hash, outcome) in evaluated {
        let Some(status) = state.scripthashes.update(script_hash, outcome) else {
            continue;
        };
        let status_value = status_to_json(status);
        let notification = encode_notification(
            "blockchain.scripthash.subscribe",
            vec![Value::String(format_script_hash(script_hash)), status_value],
            response_bytes_max,
        );
        if let Some(line) = notification {
            notifications.push(line);
        }
    }
    if !notifications.is_empty() {
        stream
            .write_messages(&notifications)
            .await
            .map_err(ConnectionClose::Failed)?;
    }
    state.maybe_advance_electrum_state();
    Ok(())
}

async fn drain_pending_scriptpubkey_notification_batch<S: AsyncWrite + Unpin>(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut MessageStream<'_, S>,
) -> Result<(), ConnectionClose> {
    let batch = state.scriptpubkeys.pending.pop_batch();
    assert!(!batch.is_empty());
    assert!(batch.len() <= state.scriptpubkeys.active.len());
    let evaluated = evaluate_batch(&batch, |script_hash| {
        let server = server.clone();
        async move {
            compute_script_hash_status_for_notify(&server, script_hash, scriptpubkey_status).await
        }
    })
    .await?;
    let mut notifications = Vec::with_capacity(batch.len());
    for (script_hash, outcome) in evaluated {
        let Some(status) = state.scriptpubkeys.update(script_hash, outcome) else {
            continue;
        };
        let status_value = status_to_json(status.map(|value| value.digest));
        let notification = encode_notification(
            "blockchain.scriptpubkey.subscribe",
            vec![Value::String(format_script_hash(script_hash)), status_value],
            server.response_bytes_max,
        );
        if let Some(line) = notification {
            notifications.push(line);
        }
    }
    if !notifications.is_empty() {
        stream
            .write_messages(&notifications)
            .await
            .map_err(ConnectionClose::Failed)?;
    }
    state.maybe_advance_electrum_state();
    Ok(())
}

async fn drain_pending_outpoint_notification_batch<S: AsyncWrite + Unpin>(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut MessageStream<'_, S>,
) -> Result<(), ConnectionClose> {
    let batch = state.outpoints.pending.pop_batch();
    assert!(!batch.is_empty());
    assert!(batch.len() <= state.outpoints.active.len());
    let targets: Vec<(
        crate::transaction::OutPoint,
        Option<crate::mempool::ScriptHash>,
    )> = batch
        .iter()
        .map(|&outpoint| {
            let subscription = state
                .outpoints
                .active
                .get(&outpoint)
                .expect("queued outpoint notifications belong to active subscriptions");
            (outpoint, subscription.script_hash())
        })
        .collect();
    let evaluated = evaluate_batch(&targets, |(outpoint, spk_hint)| {
        let server = server.clone();
        async move { compute_outpoint_status_for_notify(&server, outpoint, spk_hint).await }
    })
    .await?;
    let mut notifications = Vec::with_capacity(batch.len());
    for ((outpoint, _), outcome) in evaluated {
        let Some(status) = state.outpoints.update(outpoint, outcome) else {
            continue;
        };
        let notification = encode_notification(
            "blockchain.outpoint.subscribe",
            vec![
                Value::String(crate::chain::hash_display(outpoint.txid).to_string()),
                Value::unsigned(u64::from(outpoint.vout)),
                outpoint_status_json(status),
            ],
            server.response_bytes_max,
        );
        if let Some(line) = notification {
            notifications.push(line);
        }
    }
    if !notifications.is_empty() {
        stream
            .write_messages(&notifications)
            .await
            .map_err(ConnectionClose::Failed)?;
    }
    state.maybe_advance_electrum_state();
    Ok(())
}

fn status_to_json(status: Option<bitcoin_hashes::sha256::Hash>) -> Value {
    match status {
        Some(digest) => Value::String(hex_lower(digest.as_byte_array())),
        None => Value::Null,
    }
}

fn tx_height_to_json(height: Option<usize>) -> Value {
    match height {
        Some(height) => Value::unsigned(usize_to_u64(height)),
        None => Value::Null,
    }
}

async fn compute_tx_height_for_notify(
    server: &Server,
    txid: bitcoin_hashes::sha256d::Hash,
) -> Result<NotificationOutcome<Option<usize>>, ConnectionClose> {
    use crate::chain::ReadIndexError;
    use crate::index::{IndexError, IndexErrorKind};
    const CHANGED_DURING_READ: IndexError = IndexError::new(IndexErrorKind::ChangedDuringRead);
    match lookup_transaction_status(server, txid).await {
        Ok(status) => Ok(NotificationOutcome::Status(status.height())),
        Err(TransactionLookupError::ChainUnavailable) => Err(ConnectionClose::Clean),
        Err(
            TransactionLookupError::IndexSyncing
            | TransactionLookupError::Index(
                ReadIndexError::CommitInFlight
                | ReadIndexError::ElectrumIndexSyncing
                | ReadIndexError::Index(CHANGED_DURING_READ),
            ),
        ) => Ok(NotificationOutcome::Retry),
        Err(TransactionLookupError::IndexUnavailable | TransactionLookupError::Index(_)) => {
            Ok(NotificationOutcome::Skip)
        }
    }
}

async fn drain_pending_tx_notification_batch<S: AsyncWrite + Unpin>(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut MessageStream<'_, S>,
) -> Result<(), ConnectionClose> {
    let batch = state.txs.pending.pop_batch();
    assert!(!batch.is_empty());
    assert!(batch.len() <= state.txs.active.len());
    let evaluated = evaluate_batch(&batch, |txid| {
        let server = server.clone();
        async move { compute_tx_height_for_notify(&server, txid).await }
    })
    .await?;
    let mut notifications = Vec::with_capacity(batch.len());
    for (txid, outcome) in evaluated {
        let Some(height) = state.txs.update(txid, outcome) else {
            continue;
        };
        let notification = encode_notification(
            "blockchain.transaction.subscribe",
            vec![
                Value::String(crate::chain::hash_display(txid).to_string()),
                tx_height_to_json(height),
            ],
            server.response_bytes_max,
        );
        if let Some(line) = notification {
            notifications.push(line);
        }
    }
    if !notifications.is_empty() {
        stream
            .write_messages(&notifications)
            .await
            .map_err(ConnectionClose::Failed)?;
    }
    state.maybe_advance_electrum_state();
    Ok(())
}

fn encode_notification(method: &str, params: Vec<Value>, bytes_max: usize) -> Option<String> {
    let notification = Value::Object(vec![
        (String::from("jsonrpc"), Value::String(String::from("2.0"))),
        (String::from("method"), Value::String(String::from(method))),
        (String::from("params"), Value::Array(params)),
    ]);
    crate::json::Encoded::from_value(&notification, bytes_max)
        .ok()
        .map(crate::json::Encoded::into_string)
}

#[derive(Debug)]
struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestId<'a> {
    Null,
    Number(&'a crate::json::Number),
    String(&'a str),
}

impl<'a> RequestId<'a> {
    fn from_value(value: &'a Value) -> Option<Self> {
        match value {
            Value::Null => Some(Self::Null),
            Value::Number(number) => Some(Self::Number(number)),
            Value::String(text) => Some(Self::String(text.as_str())),
            Value::Bool(_) | Value::Array(_) | Value::HexArray(_) | Value::Object(_) => None,
        }
    }

    fn from_request_value(value: &'a Value) -> Self {
        let Value::Object(fields) = value else {
            return Self::Null;
        };
        find_field(fields, "id")
            .and_then(Self::from_value)
            .unwrap_or(Self::Null)
    }

    fn encoded_len(self) -> usize {
        let len = match self {
            Self::Null => "null".len(),
            Self::Number(number) => number.as_str().len(),
            Self::String(text) => crate::json::escaped_string_len(text),
        };
        assert!(len >= 1);
        len
    }

    fn write_to(self, out: &mut crate::json::Writer) -> std::fmt::Result {
        match self {
            Self::Null => out.write_str("null"),
            Self::Number(number) => out.write_str(number.as_str()),
            Self::String(text) => crate::json::write_escaped_string(text, out),
        }
    }
}

#[derive(Debug)]
struct TransactionPackage(Vec<crate::transaction::Transaction>);

impl TransactionPackage {
    fn new(transactions: Vec<crate::transaction::Transaction>) -> Self {
        assert!(!transactions.is_empty());
        assert!(transactions.len() <= crate::mempool_accept::PACKAGE_COUNT_MAX);
        Self(transactions)
    }

    fn into_vec(self) -> Vec<crate::transaction::Transaction> {
        assert!(!self.0.is_empty());
        assert!(self.0.len() <= crate::mempool_accept::PACKAGE_COUNT_MAX);
        self.0
    }
}

mod history_height_range {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct HistoryHeightRange {
        from_height: usize,
        to_height: Option<usize>,
    }

    impl HistoryHeightRange {
        pub(super) const ALL: Self = Self {
            from_height: 0,
            to_height: None,
        };

        pub(super) fn new(from_height: usize, to_height: Option<usize>) -> Option<Self> {
            if let Some(to) = to_height
                && to < from_height
            {
                return None;
            }
            let range = Self {
                from_height,
                to_height,
            };
            assert!(range.to_height.is_none_or(|to| to >= range.from_height));
            Some(range)
        }

        pub(super) const fn start_height(self) -> usize {
            self.from_height
        }

        pub(super) const fn end_height(self) -> Option<usize> {
            self.to_height
        }

        pub(super) fn contains_confirmed(self, height: usize) -> bool {
            assert!(self.to_height.is_none_or(|to| to >= self.from_height));
            if height < self.from_height {
                return false;
            }
            match self.to_height {
                Some(to) => height < to,
                None => true,
            }
        }

        pub(super) fn includes_mempool(self) -> bool {
            assert!(self.to_height.is_none_or(|to| to >= self.from_height));
            self.to_height.is_none()
        }
    }
}

use history_height_range::HistoryHeightRange;

#[derive(Debug)]
enum Request {
    ServerVersion {
        protocol_version: ProtocolVersion,
    },
    ServerBanner,
    ServerDonationAddress,
    ServerPeersSubscribe,
    ServerPing,
    ServerFeatures,
    HeadersSubscribe,
    BlockHeader {
        height: usize,
        checkpoint: Option<std::num::NonZeroUsize>,
    },
    BlockHeaders {
        start_height: usize,
        count: usize,
        checkpoint: Option<std::num::NonZeroUsize>,
    },
    ScriptHashGetFirstUse(crate::mempool::ScriptHash),
    ScriptHashGetHistory {
        script_hash: crate::mempool::ScriptHash,
        range: HistoryHeightRange,
    },
    ScriptHashGetStatus(crate::mempool::ScriptHash),
    ScriptHashGetBalance(crate::mempool::ScriptHash),
    ScriptHashListUnspent(crate::mempool::ScriptHash),
    ScriptHashGetMempool(crate::mempool::ScriptHash),
    ScriptHashSubscribe(crate::mempool::ScriptHash),
    ScriptHashUnsubscribe(crate::mempool::ScriptHash),
    ScriptPubKeyGetHistory(crate::mempool::ScriptHash),
    ScriptPubKeyGetBalance(crate::mempool::ScriptHash),
    ScriptPubKeyListUnspent(crate::mempool::ScriptHash),
    ScriptPubKeyGetMempool(crate::mempool::ScriptHash),
    ScriptPubKeySubscribe(crate::mempool::ScriptHash),
    ScriptPubKeyUnsubscribe(crate::mempool::ScriptHash),
    OutpointGetStatus {
        outpoint: crate::transaction::OutPoint,
        spk_hint: Option<crate::mempool::ScriptHash>,
    },
    OutpointSubscribe {
        outpoint: crate::transaction::OutPoint,
        spk_hint: Option<crate::mempool::ScriptHash>,
    },
    OutpointUnsubscribe(crate::transaction::OutPoint),
    TransactionGet {
        txid: bitcoin_hashes::sha256d::Hash,
        verbose: bool,
    },
    TransactionGetConfirmedBlockhash {
        txid: bitcoin_hashes::sha256d::Hash,
        include_header: bool,
    },
    TransactionGetHeight(bitcoin_hashes::sha256d::Hash),
    TransactionGetMerkle {
        txid: bitcoin_hashes::sha256d::Hash,
        height: usize,
    },
    TransactionIdFromPos {
        height: usize,
        tx_pos: usize,
        merkle: bool,
    },
    TransactionSubscribe(bitcoin_hashes::sha256d::Hash),
    TransactionUnsubscribe(bitcoin_hashes::sha256d::Hash),
    TransactionBroadcast(Box<crate::transaction::Transaction>),
    TransactionBroadcastPackage {
        package: TransactionPackage,
        verbose: bool,
    },
    TransactionTestMempoolAccept {
        package: TransactionPackage,
    },
    UtxoGetInfo(crate::transaction::OutPoint),
    EstimateFee {
        target: usize,
        mode: crate::fee_estimator::Mode,
    },
    RelayFee,
    MempoolGetFeeHistogram,
    MempoolGetInfo,
    MempoolRecent,
}

impl Request {
    const fn has_checkpoint(&self) -> bool {
        matches!(
            self,
            Self::BlockHeader {
                checkpoint: Some(_),
                ..
            } | Self::BlockHeaders {
                checkpoint: Some(_),
                ..
            }
        )
    }
}

fn is_checkpoint_request(value: &Value) -> bool {
    let Value::Object(fields) = value else {
        return false;
    };
    let Some(method) = find_field(fields, "method").and_then(Value::as_str) else {
        return false;
    };
    if !matches!(
        Method::parse(method),
        Some(Method::BlockchainBlockHeader | Method::BlockchainBlockHeaders)
    ) {
        return false;
    }
    matches!(parse_request(value), Ok((_, request)) if request.has_checkpoint())
}

fn parse_request(value: &Value) -> Result<(RequestId<'_>, Request), (RequestId<'_>, RpcError)> {
    let Value::Object(fields) = value else {
        return Err((
            RequestId::Null,
            RpcError::new(ERR_INVALID_REQUEST, "request must be a JSON object"),
        ));
    };
    let id = match find_field(fields, "id") {
        None => RequestId::Null,
        Some(raw_id) => match RequestId::from_value(raw_id) {
            Some(id) => id,
            None => {
                return Err((
                    RequestId::Null,
                    RpcError::new(ERR_INVALID_REQUEST, "id must be a string, number, or null"),
                ));
            }
        },
    };
    if let Some(version) = find_field(fields, "jsonrpc")
        && version.as_str() != Some("2.0")
    {
        return Err((
            id,
            RpcError::new(ERR_INVALID_REQUEST, "jsonrpc must be \"2.0\""),
        ));
    }
    let Some(method_value) = find_field(fields, "method") else {
        return Err((id, RpcError::new(ERR_INVALID_REQUEST, "missing method")));
    };
    let Some(method) = method_value.as_str() else {
        return Err((
            id,
            RpcError::new(ERR_INVALID_REQUEST, "method must be a string"),
        ));
    };
    let params = match find_field(fields, "params") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(items)) => items.as_slice(),
        Some(_) => {
            return Err((
                id,
                RpcError::new(ERR_INVALID_PARAMS, "params must be an array"),
            ));
        }
    };
    match parse_method_request(method, params) {
        Ok(request) => Ok((id, request)),
        Err(error) => Err((id, error)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    ServerVersion,
    ServerBanner,
    ServerDonationAddress,
    ServerPeersSubscribe,
    ServerPing,
    ServerFeatures,
    BlockchainHeadersSubscribe,
    BlockchainBlockHeader,
    BlockchainBlockHeaders,
    BlockchainScriptHashGetFirstUse,
    BlockchainScriptHashGetHistory,
    BlockchainScriptHashGetStatus,
    BlockchainScriptHashGetBalance,
    BlockchainScriptHashListUnspent,
    BlockchainScriptHashGetMempool,
    BlockchainScriptHashSubscribe,
    BlockchainScriptHashUnsubscribe,
    BlockchainScriptPubKeyGetHistory,
    BlockchainScriptPubKeyGetBalance,
    BlockchainScriptPubKeyListUnspent,
    BlockchainScriptPubKeyGetMempool,
    BlockchainScriptPubKeySubscribe,
    BlockchainScriptPubKeyUnsubscribe,
    BlockchainOutpointGetStatus,
    BlockchainOutpointSubscribe,
    BlockchainOutpointUnsubscribe,
    BlockchainTransactionGet,
    BlockchainTransactionGetConfirmedBlockhash,
    BlockchainTransactionGetHeight,
    BlockchainTransactionGetMerkle,
    BlockchainTransactionIdFromPos,
    BlockchainTransactionSubscribe,
    BlockchainTransactionUnsubscribe,
    BlockchainTransactionBroadcast,
    BlockchainTransactionBroadcastPackage,
    BlockchainTransactionTestMempoolAccept,
    BlockchainUtxoGetInfo,
    BlockchainEstimateFee,
    BlockchainRelayFee,
    MempoolGetFeeHistogram,
    MempoolGetInfo,
    MempoolRecent,
}

impl Method {
    pub const ALL: [Self; 42] = [
        Self::ServerVersion,
        Self::ServerBanner,
        Self::ServerDonationAddress,
        Self::ServerPeersSubscribe,
        Self::ServerPing,
        Self::ServerFeatures,
        Self::BlockchainHeadersSubscribe,
        Self::BlockchainBlockHeader,
        Self::BlockchainBlockHeaders,
        Self::BlockchainScriptHashGetFirstUse,
        Self::BlockchainScriptHashGetHistory,
        Self::BlockchainScriptHashGetStatus,
        Self::BlockchainScriptHashGetBalance,
        Self::BlockchainScriptHashListUnspent,
        Self::BlockchainScriptHashGetMempool,
        Self::BlockchainScriptHashSubscribe,
        Self::BlockchainScriptHashUnsubscribe,
        Self::BlockchainScriptPubKeyGetHistory,
        Self::BlockchainScriptPubKeyGetBalance,
        Self::BlockchainScriptPubKeyListUnspent,
        Self::BlockchainScriptPubKeyGetMempool,
        Self::BlockchainScriptPubKeySubscribe,
        Self::BlockchainScriptPubKeyUnsubscribe,
        Self::BlockchainOutpointGetStatus,
        Self::BlockchainOutpointSubscribe,
        Self::BlockchainOutpointUnsubscribe,
        Self::BlockchainTransactionGet,
        Self::BlockchainTransactionGetConfirmedBlockhash,
        Self::BlockchainTransactionGetHeight,
        Self::BlockchainTransactionGetMerkle,
        Self::BlockchainTransactionIdFromPos,
        Self::BlockchainTransactionSubscribe,
        Self::BlockchainTransactionUnsubscribe,
        Self::BlockchainTransactionBroadcast,
        Self::BlockchainTransactionBroadcastPackage,
        Self::BlockchainTransactionTestMempoolAccept,
        Self::BlockchainUtxoGetInfo,
        Self::BlockchainEstimateFee,
        Self::BlockchainRelayFee,
        Self::MempoolGetFeeHistogram,
        Self::MempoolGetInfo,
        Self::MempoolRecent,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::ServerVersion => "server.version",
            Self::ServerBanner => "server.banner",
            Self::ServerDonationAddress => "server.donation_address",
            Self::ServerPeersSubscribe => "server.peers.subscribe",
            Self::ServerPing => "server.ping",
            Self::ServerFeatures => "server.features",
            Self::BlockchainHeadersSubscribe => "blockchain.headers.subscribe",
            Self::BlockchainBlockHeader => "blockchain.block.header",
            Self::BlockchainBlockHeaders => "blockchain.block.headers",
            Self::BlockchainScriptHashGetFirstUse => "blockchain.scripthash.get_first_use",
            Self::BlockchainScriptHashGetHistory => "blockchain.scripthash.get_history",
            Self::BlockchainScriptHashGetStatus => "blockchain.scripthash.get_status",
            Self::BlockchainScriptHashGetBalance => "blockchain.scripthash.get_balance",
            Self::BlockchainScriptHashListUnspent => "blockchain.scripthash.listunspent",
            Self::BlockchainScriptHashGetMempool => "blockchain.scripthash.get_mempool",
            Self::BlockchainScriptHashSubscribe => "blockchain.scripthash.subscribe",
            Self::BlockchainScriptHashUnsubscribe => "blockchain.scripthash.unsubscribe",
            Self::BlockchainScriptPubKeyGetHistory => "blockchain.scriptpubkey.get_history",
            Self::BlockchainScriptPubKeyGetBalance => "blockchain.scriptpubkey.get_balance",
            Self::BlockchainScriptPubKeyListUnspent => "blockchain.scriptpubkey.listunspent",
            Self::BlockchainScriptPubKeyGetMempool => "blockchain.scriptpubkey.get_mempool",
            Self::BlockchainScriptPubKeySubscribe => "blockchain.scriptpubkey.subscribe",
            Self::BlockchainScriptPubKeyUnsubscribe => "blockchain.scriptpubkey.unsubscribe",
            Self::BlockchainOutpointGetStatus => "blockchain.outpoint.get_status",
            Self::BlockchainOutpointSubscribe => "blockchain.outpoint.subscribe",
            Self::BlockchainOutpointUnsubscribe => "blockchain.outpoint.unsubscribe",
            Self::BlockchainTransactionGet => "blockchain.transaction.get",
            Self::BlockchainTransactionGetConfirmedBlockhash => {
                "blockchain.transaction.get_confirmed_blockhash"
            }
            Self::BlockchainTransactionGetHeight => "blockchain.transaction.get_height",
            Self::BlockchainTransactionGetMerkle => "blockchain.transaction.get_merkle",
            Self::BlockchainTransactionIdFromPos => "blockchain.transaction.id_from_pos",
            Self::BlockchainTransactionSubscribe => "blockchain.transaction.subscribe",
            Self::BlockchainTransactionUnsubscribe => "blockchain.transaction.unsubscribe",
            Self::BlockchainTransactionBroadcast => "blockchain.transaction.broadcast",
            Self::BlockchainTransactionBroadcastPackage => {
                "blockchain.transaction.broadcast_package"
            }
            Self::BlockchainTransactionTestMempoolAccept => {
                "blockchain.transaction.testmempoolaccept"
            }
            Self::BlockchainUtxoGetInfo => "blockchain.utxo.get_info",
            Self::BlockchainEstimateFee => "blockchain.estimatefee",
            Self::BlockchainRelayFee => "blockchain.relayfee",
            Self::MempoolGetFeeHistogram => "mempool.get_fee_histogram",
            Self::MempoolGetInfo => "mempool.get_info",
            Self::MempoolRecent => "mempool.recent",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "server.version" => Some(Self::ServerVersion),
            "server.banner" => Some(Self::ServerBanner),
            "server.donation_address" => Some(Self::ServerDonationAddress),
            "server.peers.subscribe" => Some(Self::ServerPeersSubscribe),
            "server.ping" => Some(Self::ServerPing),
            "server.features" => Some(Self::ServerFeatures),
            "blockchain.headers.subscribe" => Some(Self::BlockchainHeadersSubscribe),
            "blockchain.block.header" => Some(Self::BlockchainBlockHeader),
            "blockchain.block.headers" => Some(Self::BlockchainBlockHeaders),
            "blockchain.scripthash.get_first_use" => Some(Self::BlockchainScriptHashGetFirstUse),
            "blockchain.scripthash.get_history" => Some(Self::BlockchainScriptHashGetHistory),
            "blockchain.scripthash.get_status" => Some(Self::BlockchainScriptHashGetStatus),
            "blockchain.scripthash.get_balance" => Some(Self::BlockchainScriptHashGetBalance),
            "blockchain.scripthash.listunspent" => Some(Self::BlockchainScriptHashListUnspent),
            "blockchain.scripthash.get_mempool" => Some(Self::BlockchainScriptHashGetMempool),
            "blockchain.scripthash.subscribe" => Some(Self::BlockchainScriptHashSubscribe),
            "blockchain.scripthash.unsubscribe" => Some(Self::BlockchainScriptHashUnsubscribe),
            "blockchain.scriptpubkey.get_history" => Some(Self::BlockchainScriptPubKeyGetHistory),
            "blockchain.scriptpubkey.get_balance" => Some(Self::BlockchainScriptPubKeyGetBalance),
            "blockchain.scriptpubkey.listunspent" => Some(Self::BlockchainScriptPubKeyListUnspent),
            "blockchain.scriptpubkey.get_mempool" => Some(Self::BlockchainScriptPubKeyGetMempool),
            "blockchain.scriptpubkey.subscribe" => Some(Self::BlockchainScriptPubKeySubscribe),
            "blockchain.scriptpubkey.unsubscribe" => Some(Self::BlockchainScriptPubKeyUnsubscribe),
            "blockchain.outpoint.get_status" => Some(Self::BlockchainOutpointGetStatus),
            "blockchain.outpoint.subscribe" => Some(Self::BlockchainOutpointSubscribe),
            "blockchain.outpoint.unsubscribe" => Some(Self::BlockchainOutpointUnsubscribe),
            "blockchain.transaction.get" => Some(Self::BlockchainTransactionGet),
            "blockchain.transaction.get_confirmed_blockhash" => {
                Some(Self::BlockchainTransactionGetConfirmedBlockhash)
            }
            "blockchain.transaction.get_height" => Some(Self::BlockchainTransactionGetHeight),
            "blockchain.transaction.get_merkle" => Some(Self::BlockchainTransactionGetMerkle),
            "blockchain.transaction.id_from_pos" => Some(Self::BlockchainTransactionIdFromPos),
            "blockchain.transaction.subscribe" => Some(Self::BlockchainTransactionSubscribe),
            "blockchain.transaction.unsubscribe" => Some(Self::BlockchainTransactionUnsubscribe),
            "blockchain.transaction.broadcast" => Some(Self::BlockchainTransactionBroadcast),
            "blockchain.transaction.broadcast_package" => {
                Some(Self::BlockchainTransactionBroadcastPackage)
            }
            "blockchain.transaction.testmempoolaccept" => {
                Some(Self::BlockchainTransactionTestMempoolAccept)
            }
            "blockchain.utxo.get_info" => Some(Self::BlockchainUtxoGetInfo),
            "blockchain.estimatefee" => Some(Self::BlockchainEstimateFee),
            "blockchain.relayfee" => Some(Self::BlockchainRelayFee),
            "mempool.get_fee_histogram" => Some(Self::MempoolGetFeeHistogram),
            "mempool.get_info" => Some(Self::MempoolGetInfo),
            "mempool.recent" => Some(Self::MempoolRecent),
            _ => None,
        }
    }
}

const _: () = {
    let mut left = 0;
    while left < Method::ALL.len() {
        assert!(!Method::ALL[left].name().is_empty());
        let mut right = left + 1;
        while right < Method::ALL.len() {
            assert!(Method::ALL[left] as usize != Method::ALL[right] as usize);
            right += 1;
        }
        left += 1;
    }
};

fn unknown_method_message(method: &str) -> String {
    if method.len() <= UNKNOWN_METHOD_NAME_BYTES_MAX {
        let message = format!("unknown method: {method}");
        assert!(!message.is_empty());
        return message;
    }
    let end = method.floor_char_boundary(UNKNOWN_METHOD_NAME_BYTES_MAX);
    assert!(end > 0);
    assert!(end <= UNKNOWN_METHOD_NAME_BYTES_MAX);
    let message = format!("unknown method: {}...", &method[..end]);
    assert!(message.ends_with("..."));
    message
}

fn parse_method_request(method: &str, params: &[Value]) -> Result<Request, RpcError> {
    let Some(method) = Method::parse(method) else {
        return Err(RpcError::new(
            ERR_METHOD_NOT_FOUND,
            unknown_method_message(method),
        ));
    };
    match method {
        Method::ServerVersion => {
            if let Some(client) = params.first()
                && client.as_str().is_none()
            {
                return Err(RpcError::new(
                    ERR_INVALID_PARAMS,
                    "client_name must be a string",
                ));
            }
            let protocol_version = match params.get(1) {
                Some(version) => ProtocolVersion::negotiate(version).ok_or_else(|| {
                    RpcError::new(
                        ERR_ELECTRUM,
                        "unsupported protocol version; supported range is 1.4 to 1.7",
                    )
                })?,
                None => ProtocolVersion::MIN,
            };
            Ok(Request::ServerVersion { protocol_version })
        }
        Method::ServerBanner => {
            check_params_range(params, 0, 0)?;
            Ok(Request::ServerBanner)
        }
        Method::ServerDonationAddress => {
            check_params_range(params, 0, 0)?;
            Ok(Request::ServerDonationAddress)
        }
        Method::ServerPeersSubscribe => {
            check_params_range(params, 0, 0)?;
            Ok(Request::ServerPeersSubscribe)
        }
        Method::ServerPing => {
            check_params_range(params, 0, 0)?;
            Ok(Request::ServerPing)
        }
        Method::ServerFeatures => {
            check_params_range(params, 0, 0)?;
            Ok(Request::ServerFeatures)
        }
        Method::BlockchainHeadersSubscribe => {
            check_params_range(params, 0, 0)?;
            Ok(Request::HeadersSubscribe)
        }
        Method::BlockchainBlockHeader => {
            check_params_range(params, 1, 2)?;
            let height = parse_usize_param(&params[0], "height")?;
            let checkpoint = parse_optional_checkpoint(params.get(1))?;
            if let Some(cp) = checkpoint
                && height > cp.get()
            {
                return Err(RpcError::new(
                    ERR_INVALID_PARAMS,
                    "cp_height must be at least height",
                ));
            }
            Ok(Request::BlockHeader { height, checkpoint })
        }
        Method::BlockchainBlockHeaders => {
            check_params_range(params, 2, 3)?;
            let start_height = parse_usize_param(&params[0], "start_height")?;
            let count = parse_usize_param(&params[1], "count")?.min(BLOCK_HEADERS_COUNT_MAX);
            let checkpoint = parse_optional_checkpoint(params.get(2))?;
            if let Some(cp) = checkpoint {
                if count == 0 {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        "cp_height requires at least one header",
                    ));
                }
                if start_height > cp.get() {
                    return Err(RpcError::new(
                        ERR_INVALID_PARAMS,
                        "cp_height must be at least start_height + count - 1",
                    ));
                }
            }
            Ok(Request::BlockHeaders {
                start_height,
                count,
                checkpoint,
            })
        }
        Method::BlockchainScriptHashGetFirstUse => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptHashGetFirstUse(parse_script_hash(
                &params[0],
            )?))
        }
        Method::BlockchainScriptHashGetHistory => {
            check_params_range(params, 1, 3)?;
            let script_hash = parse_script_hash(&params[0])?;
            let range = parse_history_height_range(params.get(1), params.get(2))?;
            Ok(Request::ScriptHashGetHistory { script_hash, range })
        }
        Method::BlockchainScriptHashGetStatus => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptHashGetStatus(parse_script_hash(&params[0])?))
        }
        Method::BlockchainScriptHashGetBalance => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptHashGetBalance(parse_script_hash(
                &params[0],
            )?))
        }
        Method::BlockchainScriptHashListUnspent => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptHashListUnspent(parse_script_hash(
                &params[0],
            )?))
        }
        Method::BlockchainScriptHashGetMempool => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptHashGetMempool(parse_script_hash(
                &params[0],
            )?))
        }
        Method::BlockchainScriptHashSubscribe => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptHashSubscribe(parse_script_hash(&params[0])?))
        }
        Method::BlockchainScriptHashUnsubscribe => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptHashUnsubscribe(parse_script_hash(
                &params[0],
            )?))
        }
        Method::BlockchainScriptPubKeyGetHistory => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptPubKeyGetHistory(parse_script_pubkey(
                &params[0],
                "scriptpubkey",
            )?))
        }
        Method::BlockchainScriptPubKeyGetBalance => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptPubKeyGetBalance(parse_script_pubkey(
                &params[0],
                "scriptpubkey",
            )?))
        }
        Method::BlockchainScriptPubKeyListUnspent => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptPubKeyListUnspent(parse_script_pubkey(
                &params[0],
                "scriptpubkey",
            )?))
        }
        Method::BlockchainScriptPubKeyGetMempool => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptPubKeyGetMempool(parse_script_pubkey(
                &params[0],
                "scriptpubkey",
            )?))
        }
        Method::BlockchainScriptPubKeySubscribe => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptPubKeySubscribe(parse_script_pubkey(
                &params[0],
                "scriptpubkey",
            )?))
        }
        Method::BlockchainScriptPubKeyUnsubscribe => {
            check_params_range(params, 1, 1)?;
            Ok(Request::ScriptPubKeyUnsubscribe(parse_script_pubkey(
                &params[0],
                "scriptpubkey",
            )?))
        }
        Method::BlockchainOutpointGetStatus | Method::BlockchainOutpointSubscribe => {
            check_params_range(params, 2, 3)?;
            let outpoint = parse_outpoint(&params[0], &params[1], "txout_idx")?;
            let spk_hint = match params.get(2) {
                None | Some(Value::Null) => None,
                Some(value) => Some(parse_script_pubkey(value, "spk_hint")?),
            };
            if method == Method::BlockchainOutpointSubscribe {
                Ok(Request::OutpointSubscribe { outpoint, spk_hint })
            } else {
                Ok(Request::OutpointGetStatus { outpoint, spk_hint })
            }
        }
        Method::BlockchainOutpointUnsubscribe => {
            check_params_range(params, 2, 2)?;
            Ok(Request::OutpointUnsubscribe(parse_outpoint(
                &params[0],
                &params[1],
                "txout_idx",
            )?))
        }
        Method::BlockchainTransactionGet => {
            check_params_range(params, 1, 2)?;
            let txid = parse_txid(&params[0])?;
            let verbose = match params.get(1) {
                Some(value) => parse_bool_param(value, "verbose")?,
                None => false,
            };
            Ok(Request::TransactionGet { txid, verbose })
        }
        Method::BlockchainTransactionGetConfirmedBlockhash => {
            check_params_range(params, 1, 2)?;
            let txid = parse_txid(&params[0])?;
            let include_header = match params.get(1) {
                Some(value) => parse_bool_param(value, "include_header")?,
                None => false,
            };
            Ok(Request::TransactionGetConfirmedBlockhash {
                txid,
                include_header,
            })
        }
        Method::BlockchainTransactionGetHeight => {
            check_params_range(params, 1, 1)?;
            Ok(Request::TransactionGetHeight(parse_txid(&params[0])?))
        }
        Method::BlockchainTransactionGetMerkle => {
            check_params_range(params, 2, 2)?;
            let txid = parse_txid(&params[0])?;
            let height = parse_usize_param(&params[1], "height")?;
            Ok(Request::TransactionGetMerkle { txid, height })
        }
        Method::BlockchainTransactionIdFromPos => {
            check_params_range(params, 2, 3)?;
            let height = parse_usize_param(&params[0], "height")?;
            let tx_pos = parse_usize_param(&params[1], "tx_pos")?;
            let merkle = match params.get(2) {
                Some(value) => parse_bool_param(value, "merkle")?,
                None => false,
            };
            Ok(Request::TransactionIdFromPos {
                height,
                tx_pos,
                merkle,
            })
        }
        Method::BlockchainTransactionSubscribe => {
            check_params_range(params, 1, 1)?;
            Ok(Request::TransactionSubscribe(parse_txid(&params[0])?))
        }
        Method::BlockchainTransactionUnsubscribe => {
            check_params_range(params, 1, 1)?;
            Ok(Request::TransactionUnsubscribe(parse_txid(&params[0])?))
        }
        Method::BlockchainTransactionBroadcast => {
            check_params_range(params, 1, 1)?;
            let transaction = parse_raw_transaction(&params[0], None)?;
            Ok(Request::TransactionBroadcast(Box::new(transaction)))
        }
        Method::BlockchainTransactionBroadcastPackage => {
            check_params_range(params, 1, 2)?;
            let verbose = match params.get(1) {
                Some(value) => parse_bool_param(value, "verbose")?,
                None => false,
            };
            let package = parse_transaction_package(&params[0])?;
            Ok(Request::TransactionBroadcastPackage { package, verbose })
        }
        Method::BlockchainTransactionTestMempoolAccept => {
            check_params_range(params, 1, 1)?;
            let package = parse_transaction_package(&params[0])?;
            Ok(Request::TransactionTestMempoolAccept { package })
        }
        Method::BlockchainUtxoGetInfo => {
            check_params_range(params, 2, 2)?;
            Ok(Request::UtxoGetInfo(parse_outpoint(
                &params[0], &params[1], "out_n",
            )?))
        }
        Method::BlockchainEstimateFee => {
            check_params_range(params, 1, 2)?;
            let target = parse_usize_param(&params[0], "number")?;
            let mode = match params.get(1) {
                Some(value) => parse_estimate_mode(value)?,
                None => crate::fee_estimator::Mode::Economical,
            };
            Ok(Request::EstimateFee { target, mode })
        }
        Method::BlockchainRelayFee => {
            check_params_range(params, 0, 0)?;
            Ok(Request::RelayFee)
        }
        Method::MempoolGetFeeHistogram => {
            check_params_range(params, 0, 0)?;
            Ok(Request::MempoolGetFeeHistogram)
        }
        Method::MempoolGetInfo => {
            check_params_range(params, 0, 0)?;
            Ok(Request::MempoolGetInfo)
        }
        Method::MempoolRecent => {
            check_params_range(params, 0, 0)?;
            Ok(Request::MempoolRecent)
        }
    }
}

fn find_field<'a>(fields: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    fields
        .iter()
        .rev()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn request_line_length_exceeded_message() -> String {
    format!("request line exceeds maximum length (max {REQUEST_LINE_BYTES_MAX} bytes)")
}

fn response_size_exceeded_message(bytes_max: usize) -> String {
    assert!(bytes_max >= RESPONSE_BYTES_MIN);
    let message = format!("response exceeds maximum size (max {bytes_max} bytes)");
    assert!(!message.is_empty());
    message
}

fn i64_decimal_len(value: i64) -> usize {
    let mut magnitude = value.unsigned_abs();
    let mut digits = 1usize;
    while magnitude >= 10 {
        magnitude /= 10;
        digits += 1;
    }
    let len = digits + usize::from(value < 0);
    assert!(len >= 1);
    assert!(len <= I64_DECIMAL_BYTES_MAX);
    len
}

fn error_envelope_len(id: RequestId<'_>, code: i64, message: &str) -> Option<usize> {
    ERROR_ENVELOPE_PREFIX
        .len()
        .checked_add(i64_decimal_len(code))?
        .checked_add(ERROR_ENVELOPE_MESSAGE_KEY.len())?
        .checked_add(crate::json::escaped_string_len(message))?
        .checked_add(ERROR_ENVELOPE_ID_KEY.len())?
        .checked_add(id.encoded_len())?
        .checked_add(ERROR_ENVELOPE_SUFFIX.len())
}

fn error_response_len(id: RequestId<'_>, code: i64, message: &str, bytes_max: usize) -> usize {
    assert!(bytes_max >= RESPONSE_BYTES_MIN);
    let len = [
        error_envelope_len(id, code, message),
        error_envelope_len(id, code, ERROR_RESPONSE_OVERSIZED_MESSAGE),
        error_envelope_len(RequestId::Null, code, message),
        error_envelope_len(RequestId::Null, code, ERROR_RESPONSE_OVERSIZED_MESSAGE),
    ]
    .into_iter()
    .flatten()
    .find(|&candidate| candidate <= bytes_max)
    .expect("static null-id error response fits in minimum response budget");
    assert!(len > 0);
    assert!(len <= bytes_max);
    len
}

fn plan_batch_fallback_lens(
    items: &[Value],
    overflow_message: &str,
    response_bytes_max: usize,
) -> Option<(Vec<usize>, usize)> {
    assert!(!items.is_empty());
    assert!(items.len() <= BATCH_REQUESTS_MAX);
    assert!(response_bytes_max >= RESPONSE_BYTES_MIN);
    let framing_bytes = items.len() + 1;
    let mut fallback_lens = Vec::with_capacity(items.len());
    let mut total_fallback_bytes = 0usize;
    for item in items {
        let fallback_len = error_response_len(
            RequestId::from_request_value(item),
            ERR_ELECTRUM,
            overflow_message,
            response_bytes_max,
        );
        total_fallback_bytes = total_fallback_bytes.checked_add(fallback_len)?;
        let minimum_bytes = framing_bytes.checked_add(total_fallback_bytes)?;
        if minimum_bytes > response_bytes_max {
            return None;
        }
        fallback_lens.push(fallback_len);
    }
    assert_eq!(fallback_lens.len(), items.len());
    assert!(framing_bytes + total_fallback_bytes <= response_bytes_max);
    Some((fallback_lens, total_fallback_bytes))
}

#[derive(Clone, Copy)]
enum ResponseBudget<'a> {
    Single {
        bytes_max: usize,
    },
    BatchItem {
        bytes_max: usize,
        fallback_len: usize,
        overflow_message: &'a str,
        response_bytes_max: usize,
    },
}

impl<'a> ResponseBudget<'a> {
    fn single(bytes_max: usize) -> Self {
        assert!(bytes_max >= RESPONSE_BYTES_MIN);
        Self::Single { bytes_max }
    }

    fn batch_item(
        bytes_max: usize,
        fallback_len: usize,
        overflow_message: &'a str,
        response_bytes_max: usize,
    ) -> Self {
        assert!(response_bytes_max >= RESPONSE_BYTES_MIN);
        assert!(bytes_max <= response_bytes_max);
        assert!(fallback_len > 0);
        assert!(bytes_max >= fallback_len);
        Self::BatchItem {
            bytes_max,
            fallback_len,
            overflow_message,
            response_bytes_max,
        }
    }

    fn bytes_max(self) -> usize {
        match self {
            Self::Single { bytes_max } | Self::BatchItem { bytes_max, .. } => bytes_max,
        }
    }

    fn encode_oversized(self, id: RequestId<'_>) -> String {
        let encoded = match self {
            Self::Single { bytes_max } => error_response(
                id,
                ERR_ELECTRUM,
                &response_size_exceeded_message(bytes_max),
                bytes_max,
            ),
            Self::BatchItem {
                bytes_max,
                fallback_len,
                overflow_message,
                response_bytes_max,
            } => {
                let fallback =
                    error_response(id, ERR_ELECTRUM, overflow_message, response_bytes_max);
                assert_eq!(fallback.len(), fallback_len);
                assert!(fallback.len() <= bytes_max);
                fallback
            }
        };
        assert!(!encoded.is_empty());
        assert!(encoded.len() <= self.bytes_max());
        encoded
    }

    fn encode_error(self, id: RequestId<'_>, code: i64, message: &str) -> String {
        let encoded = match self {
            Self::Single { bytes_max } => error_response(id, code, message, bytes_max),
            Self::BatchItem {
                bytes_max,
                fallback_len,
                overflow_message,
                response_bytes_max,
            } => {
                assert!(bytes_max >= fallback_len);
                encode_error_envelope(id, code, message, bytes_max)
                    .or_else(|_| {
                        encode_error_envelope(id, code, ERROR_RESPONSE_OVERSIZED_MESSAGE, bytes_max)
                    })
                    .or_else(|_| encode_error_envelope(RequestId::Null, code, message, bytes_max))
                    .or_else(|_| {
                        encode_error_envelope(
                            RequestId::Null,
                            code,
                            ERROR_RESPONSE_OVERSIZED_MESSAGE,
                            bytes_max,
                        )
                    })
                    .unwrap_or_else(|_| {
                        let fallback =
                            error_response(id, ERR_ELECTRUM, overflow_message, response_bytes_max);
                        assert_eq!(fallback.len(), fallback_len);
                        fallback
                    })
            }
        };
        assert!(!encoded.is_empty());
        assert!(encoded.len() <= self.bytes_max());
        encoded
    }
}

#[derive(Debug)]
enum ExecuteError {
    Rpc(RpcError),
    ResponseOversized,
}

impl From<RpcError> for ExecuteError {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

async fn handle_request_line(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    line: &[u8],
) -> String {
    assert!(line.len() <= REQUEST_LINE_BYTES_MAX);
    let parsed = match crate::json::parse(line) {
        Ok(value) => value,
        Err(_) => {
            return error_response(
                RequestId::Null,
                ERR_PARSE,
                "parse error",
                server.response_bytes_max,
            );
        }
    };
    match &parsed {
        Value::Array(items) => {
            if items.is_empty() {
                return error_response(
                    RequestId::Null,
                    ERR_INVALID_REQUEST,
                    "empty batch",
                    server.response_bytes_max,
                );
            }
            if items.len() > BATCH_REQUESTS_MAX {
                return error_response(
                    RequestId::Null,
                    ERR_INVALID_REQUEST,
                    &format!("batch exceeds maximum length (max {BATCH_REQUESTS_MAX} requests)"),
                    server.response_bytes_max,
                );
            }
            assert!(items.len() <= BATCH_REQUESTS_MAX);
            let mut checkpoint_requests = 0usize;
            for item in items {
                if is_checkpoint_request(item) {
                    checkpoint_requests += 1;
                    if checkpoint_requests > BATCH_CHECKPOINT_REQUESTS_MAX {
                        return error_response(
                            RequestId::Null,
                            ERR_INVALID_REQUEST,
                            &format!(
                                "batch exceeds maximum checkpoint requests (max {BATCH_CHECKPOINT_REQUESTS_MAX} requests)"
                            ),
                            server.response_bytes_max,
                        );
                    }
                }
            }
            assert!(checkpoint_requests <= BATCH_CHECKPOINT_REQUESTS_MAX);
            let overflow_message = response_size_exceeded_message(server.response_bytes_max);
            let Some((fallback_lens, mut remaining_fallback_bytes)) =
                plan_batch_fallback_lens(items, &overflow_message, server.response_bytes_max)
            else {
                return error_response(
                    RequestId::Null,
                    ERR_ELECTRUM,
                    &overflow_message,
                    server.response_bytes_max,
                );
            };
            let mut out = crate::json::Writer::new(server.response_bytes_max);
            out.write_str("[")
                .expect("batch opening bracket fits in pre-checked budget");
            let mut written_bytes = 1usize;
            let mut executed_checkpoint_requests = 0usize;
            for (index, (item, fallback_len)) in items.iter().zip(fallback_lens).enumerate() {
                if index > 0 {
                    out.write_str(",")
                        .expect("batch separator fits in pre-checked budget");
                    written_bytes += 1;
                }
                assert!(remaining_fallback_bytes >= fallback_len);
                remaining_fallback_bytes -= fallback_len;
                let reserved_after_bytes = (items.len() - index) + remaining_fallback_bytes;
                assert!(written_bytes + reserved_after_bytes <= server.response_bytes_max);
                let item_budget = server.response_bytes_max - written_bytes - reserved_after_bytes;
                let budget = ResponseBudget::batch_item(
                    item_budget,
                    fallback_len,
                    &overflow_message,
                    server.response_bytes_max,
                );
                let (encoded, is_checkpoint) =
                    dispatch_single(server, state, deltas_rx, item, budget).await;
                if is_checkpoint {
                    executed_checkpoint_requests += 1;
                    assert!(executed_checkpoint_requests <= BATCH_CHECKPOINT_REQUESTS_MAX);
                }
                assert!(encoded.len() <= item_budget);
                out.write_str(&encoded)
                    .expect("batch item fits in reserved budget");
                written_bytes += encoded.len();
            }
            assert_eq!(executed_checkpoint_requests, checkpoint_requests);
            assert_eq!(remaining_fallback_bytes, 0);
            out.write_str("]")
                .expect("batch closing bracket fits in pre-checked budget");
            written_bytes += 1;
            let encoded = out.into_string();
            assert_eq!(encoded.len(), written_bytes);
            assert!(encoded.len() <= server.response_bytes_max);
            encoded
        }
        _ => {
            dispatch_single(
                server,
                state,
                deltas_rx,
                &parsed,
                ResponseBudget::single(server.response_bytes_max),
            )
            .await
            .0
        }
    }
}

async fn dispatch_single(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    value: &Value,
    budget: ResponseBudget<'_>,
) -> (String, bool) {
    let expected_id = RequestId::from_request_value(value);
    let (id, request) = match parse_request(value) {
        Ok(parsed) => parsed,
        Err((id, error)) => {
            assert_eq!(id, expected_id);
            let encoded = budget.encode_error(id, error.code, &error.message);
            assert!(!encoded.is_empty());
            assert!(encoded.len() <= budget.bytes_max());
            return (encoded, false);
        }
    };
    assert_eq!(id, expected_id);
    let is_checkpoint = request.has_checkpoint();
    let encoded =
        match execute_request(server, state, deltas_rx, id, budget.bytes_max(), request).await {
            Ok(encoded) => encoded,
            Err(ExecuteError::Rpc(error)) => budget.encode_error(id, error.code, &error.message),
            Err(ExecuteError::ResponseOversized) => budget.encode_oversized(id),
        };
    assert!(!encoded.is_empty());
    assert!(encoded.len() <= budget.bytes_max());
    (encoded, is_checkpoint)
}

fn encode_result_envelope(
    id: RequestId<'_>,
    result: &Value,
    bytes_max: usize,
) -> Result<String, std::fmt::Error> {
    let mut out = crate::json::Writer::new(bytes_max);
    out.write_str(r#"{"jsonrpc":"2.0","result":"#)?;
    result.write_to(&mut out)?;
    out.write_str(r#","id":"#)?;
    id.write_to(&mut out)?;
    out.write_str("}")?;
    let encoded = out.into_string();
    assert!(!encoded.is_empty());
    assert!(encoded.len() <= bytes_max);
    Ok(encoded)
}

#[cfg(any(test, fuzzing))]
fn encode_result_response(id: RequestId<'_>, result: &Value, bytes_max: usize) -> String {
    let budget = ResponseBudget::single(bytes_max);
    match encode_result_envelope(id, result, budget.bytes_max()) {
        Ok(encoded) => encoded,
        Err(_) => budget.encode_oversized(id),
    }
}

fn encode_error_envelope(
    id: RequestId<'_>,
    code: i64,
    message: &str,
    bytes_max: usize,
) -> Result<String, std::fmt::Error> {
    let mut out = crate::json::Writer::new(bytes_max);
    out.write_str(ERROR_ENVELOPE_PREFIX)?;
    write!(out, "{code}")?;
    out.write_str(ERROR_ENVELOPE_MESSAGE_KEY)?;
    crate::json::write_escaped_string(message, &mut out)?;
    out.write_str(ERROR_ENVELOPE_ID_KEY)?;
    id.write_to(&mut out)?;
    out.write_str(ERROR_ENVELOPE_SUFFIX)?;
    let encoded = out.into_string();
    assert!(!encoded.is_empty());
    assert!(encoded.len() <= bytes_max);
    Ok(encoded)
}

fn error_response(id: RequestId<'_>, code: i64, message: &str, bytes_max: usize) -> String {
    assert!(bytes_max >= RESPONSE_BYTES_MIN);
    let encoded = encode_error_envelope(id, code, message, bytes_max)
        .or_else(|_| encode_error_envelope(id, code, ERROR_RESPONSE_OVERSIZED_MESSAGE, bytes_max))
        .or_else(|_| encode_error_envelope(RequestId::Null, code, message, bytes_max))
        .or_else(|_| {
            encode_error_envelope(
                RequestId::Null,
                code,
                ERROR_RESPONSE_OVERSIZED_MESSAGE,
                bytes_max,
            )
        })
        .expect("static null-id error response fits in minimum response budget");
    assert!(!encoded.is_empty());
    assert!(encoded.len() <= bytes_max);
    encoded
}

async fn execute_request(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    id: RequestId<'_>,
    item_budget: usize,
    request: Request,
) -> Result<String, ExecuteError> {
    let result = match request {
        Request::ServerVersion { protocol_version } => {
            let mut next_protocol = state.protocol;
            let negotiated = next_protocol.negotiate(protocol_version)?;
            let result = Value::Array(vec![
                Value::String(String::from(SERVER_VERSION)),
                Value::String(negotiated.format()),
            ]);
            let encoded = encode_result_envelope(id, &result, item_budget)
                .map_err(|_| ExecuteError::ResponseOversized)?;
            state.protocol = next_protocol;
            return Ok(encoded);
        }
        Request::ServerBanner => Value::String(format!("Welcome to {SERVER_VERSION}")),
        Request::ServerDonationAddress => Value::String(String::new()),
        Request::ServerPeersSubscribe => Value::Array(Vec::new()),
        Request::ServerPing => Value::Null,
        Request::ServerFeatures => server_features_json(server, state.protocol.active()),
        Request::HeadersSubscribe => {
            return handle_headers_subscribe(server, state, id, item_budget).await;
        }
        Request::BlockHeader { height, checkpoint } => {
            handle_block_header(server, height, checkpoint).await?
        }
        Request::BlockHeaders {
            start_height,
            count,
            checkpoint,
        } => {
            handle_block_headers(
                server,
                state.protocol.active(),
                start_height,
                count,
                checkpoint,
            )
            .await?
        }
        Request::ScriptHashGetFirstUse(script_hash) => {
            handle_scripthash_get_first_use(server, script_hash).await?
        }
        Request::ScriptHashGetHistory { script_hash, range } => {
            handle_scripthash_get_history(server, script_hash, range).await?
        }
        Request::ScriptHashGetStatus(script_hash) => {
            handle_scripthash_get_status(server, script_hash).await?
        }
        Request::ScriptPubKeyGetHistory(script_hash) => Value::Object(vec![(
            String::from("history"),
            handle_scripthash_get_history(server, script_hash, HistoryHeightRange::ALL).await?,
        )]),
        Request::ScriptHashGetBalance(script_hash)
        | Request::ScriptPubKeyGetBalance(script_hash) => {
            handle_scripthash_get_balance(server, script_hash).await?
        }
        Request::ScriptHashListUnspent(script_hash) => {
            handle_scripthash_listunspent(server, script_hash).await?
        }
        Request::ScriptPubKeyListUnspent(script_hash) => Value::Object(vec![(
            String::from("utxos"),
            handle_scripthash_listunspent(server, script_hash).await?,
        )]),
        Request::ScriptHashGetMempool(script_hash) => {
            handle_scripthash_get_mempool(server, script_hash).await?
        }
        Request::ScriptPubKeyGetMempool(script_hash) => Value::Object(vec![(
            String::from("history"),
            handle_scripthash_get_mempool(server, script_hash).await?,
        )]),
        Request::ScriptHashSubscribe(script_hash) => {
            return handle_scripthash_subscribe(
                server,
                state,
                deltas_rx,
                script_hash,
                id,
                item_budget,
            )
            .await;
        }
        Request::ScriptHashUnsubscribe(script_hash) => {
            return handle_scripthash_unsubscribe(state, deltas_rx, script_hash, id, item_budget);
        }
        Request::ScriptPubKeySubscribe(script_hash) => {
            return handle_scriptpubkey_subscribe(
                server,
                state,
                deltas_rx,
                script_hash,
                id,
                item_budget,
            )
            .await;
        }
        Request::ScriptPubKeyUnsubscribe(script_hash) => {
            return handle_scriptpubkey_unsubscribe(state, deltas_rx, script_hash, id, item_budget);
        }
        Request::OutpointGetStatus { outpoint, spk_hint } => {
            handle_outpoint_get_status(server, outpoint, spk_hint).await?
        }
        Request::OutpointSubscribe { outpoint, spk_hint } => {
            return handle_outpoint_subscribe(
                server,
                state,
                deltas_rx,
                outpoint,
                spk_hint,
                id,
                item_budget,
            )
            .await;
        }
        Request::OutpointUnsubscribe(outpoint) => {
            return handle_outpoint_unsubscribe(state, deltas_rx, outpoint, id, item_budget);
        }
        Request::TransactionGet { txid, verbose } => {
            handle_transaction_get(server, txid, verbose).await?
        }
        Request::TransactionGetConfirmedBlockhash {
            txid,
            include_header,
        } => handle_transaction_get_confirmed_blockhash(server, txid, include_header).await?,
        Request::TransactionGetHeight(txid) => handle_transaction_get_height(server, txid).await?,
        Request::TransactionGetMerkle { txid, height } => {
            handle_transaction_get_merkle(server, txid, height).await?
        }
        Request::TransactionIdFromPos {
            height,
            tx_pos,
            merkle,
        } => handle_transaction_id_from_pos(server, height, tx_pos, merkle).await?,
        Request::TransactionSubscribe(txid) => {
            return handle_transaction_subscribe(server, state, deltas_rx, txid, id, item_budget)
                .await;
        }
        Request::TransactionUnsubscribe(txid) => {
            return handle_transaction_unsubscribe(state, deltas_rx, txid, id, item_budget);
        }
        Request::TransactionBroadcast(transaction) => {
            return handle_transaction_broadcast(server, transaction, id, item_budget).await;
        }
        Request::TransactionBroadcastPackage { package, verbose } => {
            handle_transaction_broadcast_package(server, package, verbose).await?
        }
        Request::TransactionTestMempoolAccept { package } => {
            handle_transaction_testmempoolaccept(server, package).await?
        }
        Request::UtxoGetInfo(outpoint) => handle_utxo_get_info(server, outpoint).await?,
        Request::EstimateFee { target, mode } => handle_estimatefee(server, target, mode).await?,
        Request::RelayFee => sat_per_kvb_value(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB),
        Request::MempoolGetFeeHistogram => handle_mempool_fee_histogram(server).await?,
        Request::MempoolGetInfo => handle_mempool_get_info(server).await?,
        Request::MempoolRecent => handle_mempool_recent(server).await?,
    };
    let encoded = encode_result_envelope(id, &result, item_budget)
        .map_err(|_| ExecuteError::ResponseOversized)?;
    assert!(encoded.len() <= item_budget);
    Ok(encoded)
}

fn check_params_range(params: &[Value], min: usize, max: usize) -> Result<(), RpcError> {
    assert!(min <= max);
    if params.len() < min || params.len() > max {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("expected between {min} and {max} parameters"),
        ));
    }
    Ok(())
}

fn parse_version_part(part: &str) -> Option<u32> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

fn parse_version_tuple(value: &Value) -> Option<(u32, u32, u32)> {
    let text = match value {
        Value::String(text) => text.as_str(),
        Value::Number(number) => number.as_str(),
        _ => return None,
    };
    let mut parts = text.split('.');
    let major = parse_version_part(parts.next()?)?;
    let minor = match parts.next() {
        Some(part) => parse_version_part(part)?,
        None => 0,
    };
    let patch = match parts.next() {
        Some(part) => parse_version_part(part)?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_estimate_mode(value: &Value) -> Result<crate::fee_estimator::Mode, RpcError> {
    if value.is_null() {
        return Ok(crate::fee_estimator::Mode::Economical);
    }
    let Some(mode) = value.as_str() else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            "mode must be \"ECONOMICAL\" or \"CONSERVATIVE\"",
        ));
    };
    if mode.eq_ignore_ascii_case("ECONOMICAL") {
        Ok(crate::fee_estimator::Mode::Economical)
    } else if mode.eq_ignore_ascii_case("CONSERVATIVE") {
        Ok(crate::fee_estimator::Mode::Conservative)
    } else {
        Err(RpcError::new(
            ERR_INVALID_PARAMS,
            "mode must be \"ECONOMICAL\" or \"CONSERVATIVE\"",
        ))
    }
}

fn sat_per_kvb_value(sat_per_kvb: u64) -> Value {
    let clamped = i64::try_from(sat_per_kvb).unwrap_or(i64::MAX);
    assert!(clamped >= 0);
    Value::btc_amount(clamped)
}

fn handle_scripthash_unsubscribe(
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    script_hash: crate::mempool::ScriptHash,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let (encoded, removed) = state
        .scripthashes
        .unsubscribe(script_hash, id, item_budget)?;
    state.finish_unsubscribe(deltas_rx, removed);
    Ok(encoded)
}

fn handle_transaction_unsubscribe(
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    txid: bitcoin_hashes::sha256d::Hash,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let (encoded, removed) = state.txs.unsubscribe(txid, id, item_budget)?;
    state.finish_unsubscribe(deltas_rx, removed);
    Ok(encoded)
}

fn handle_scriptpubkey_unsubscribe(
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    script_hash: crate::mempool::ScriptHash,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let (encoded, removed) = state
        .scriptpubkeys
        .unsubscribe(script_hash, id, item_budget)?;
    state.finish_unsubscribe(deltas_rx, removed);
    Ok(encoded)
}

fn handle_outpoint_unsubscribe(
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    outpoint: crate::transaction::OutPoint,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let (encoded, removed) = state.outpoints.unsubscribe(outpoint, id, item_budget)?;
    state.finish_unsubscribe(deltas_rx, removed);
    Ok(encoded)
}

fn server_features_json(server: &Server, protocol: ProtocolVersion) -> Value {
    let genesis_hash = server.chain.network().genesis().hash();
    let hosts = match &server.advertised_host {
        Some(advertised) => {
            let mut ports = Vec::new();
            for (name, port) in [
                ("ssl_port", advertised.ports.tls()),
                ("tcp_port", advertised.ports.tcp()),
                ("ws_port", advertised.ports.ws()),
                ("wss_port", advertised.ports.wss()),
            ] {
                if let Some(port) = port {
                    ports.push((name.to_owned(), Value::unsigned(u64::from(port.get()))));
                }
            }
            assert!(!ports.is_empty());
            Value::Object(vec![(
                advertised.host.as_str().to_owned(),
                Value::Object(ports),
            )])
        }
        None => Value::Object(Vec::new()),
    };
    let mut features = vec![
        (
            String::from("genesis_hash"),
            Value::String(crate::chain::hash_display(genesis_hash).to_string()),
        ),
        (String::from("hosts"), hosts),
        (
            String::from("protocol_max"),
            Value::String(String::from(PROTOCOL_VERSION_MAX)),
        ),
        (
            String::from("protocol_min"),
            Value::String(String::from(PROTOCOL_VERSION_MIN)),
        ),
        (String::from("pruning"), Value::Null),
        (
            String::from("server_version"),
            Value::String(String::from(SERVER_VERSION)),
        ),
    ];
    if protocol < ProtocolVersion::V1_7 {
        features.push((
            String::from("hash_function"),
            Value::String(String::from("sha256")),
        ));
    }
    Value::Object(features)
}

fn encode_header_hex(header: &crate::block::BlockHeader) -> String {
    let mut bytes = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
    header.encode(&mut bytes);
    assert_eq!(bytes.len(), crate::block::BLOCK_HEADER_SIZE);
    hex_lower(&bytes)
}

fn header_notification_value(height: usize, header: &crate::block::BlockHeader) -> Value {
    Value::Object(vec![
        (
            String::from("height"),
            Value::unsigned(usize_to_u64(height)),
        ),
        (
            String::from("hex"),
            Value::String(encode_header_hex(header)),
        ),
    ])
}

async fn handle_headers_subscribe(
    server: &Server,
    state: &mut ConnectionState,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let (tip_height, header) = server
        .chain
        .connected_tip_header()
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    let result = header_notification_value(tip_height, &header);
    let encoded = encode_result_envelope(id, &result, item_budget)
        .map_err(|_| ExecuteError::ResponseOversized)?;
    let tip_hash = header.hash();
    state.header_subscription = Some((tip_height, tip_hash));
    assert_eq!(state.header_subscription, Some((tip_height, tip_hash)));
    assert!(encoded.len() <= item_budget);
    Ok(encoded)
}

fn parse_usize_param(value: &Value, name: &str) -> Result<usize, RpcError> {
    let Some(number) = value.as_i64() else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} must be a non-negative integer"),
        ));
    };
    usize::try_from(number).map_err(|_| {
        RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} must be a non-negative integer"),
        )
    })
}

fn parse_outpoint(
    tx_hash: &Value,
    txout_idx: &Value,
    index_name: &str,
) -> Result<crate::transaction::OutPoint, RpcError> {
    let txid = parse_txid(tx_hash)?;
    let vout = txout_idx
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| {
            RpcError::new(
                ERR_INVALID_PARAMS,
                format!("{index_name} must be a non-negative 32-bit integer"),
            )
        })?;
    Ok(crate::transaction::OutPoint { txid, vout })
}

fn parse_script_pubkey(value: &Value, name: &str) -> Result<crate::mempool::ScriptHash, RpcError> {
    let Some(raw_hex) = value.as_str() else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} must be a hex string"),
        ));
    };
    if raw_hex.len() > crate::script::SCRIPT_SIZE_MAX * 2 {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} exceeds maximum length"),
        ));
    }
    let Some(bytes) = hex_bytes(raw_hex) else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} contains invalid hex"),
        ));
    };
    assert!(bytes.len() <= crate::script::SCRIPT_SIZE_MAX);
    Ok(crate::txindex::script_hash(&bytes))
}

fn parse_optional_checkpoint(
    value: Option<&Value>,
) -> Result<Option<std::num::NonZeroUsize>, RpcError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let cp_height = parse_usize_param(value, "cp_height")?;
    Ok(std::num::NonZeroUsize::new(cp_height))
}

fn parse_history_height_range(
    from_param: Option<&Value>,
    to_param: Option<&Value>,
) -> Result<HistoryHeightRange, RpcError> {
    let from_height = match from_param {
        Some(value) => parse_usize_param(value, "from_height")?,
        None => 0,
    };
    let to_height = match to_param {
        None => None,
        Some(value) => {
            let Some(number) = value.as_i64() else {
                return Err(RpcError::new(
                    ERR_INVALID_PARAMS,
                    "to_height must be -1 or a non-negative integer",
                ));
            };
            if number == -1 {
                None
            } else {
                Some(usize::try_from(number).map_err(|_| {
                    RpcError::new(
                        ERR_INVALID_PARAMS,
                        "to_height must be -1 or a non-negative integer",
                    )
                })?)
            }
        }
    };
    let Some(range) = HistoryHeightRange::new(from_height, to_height) else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            "to_height must be at least from_height",
        ));
    };
    assert_eq!(range.start_height(), from_height);
    assert_eq!(range.end_height(), to_height);
    if to_param.is_none() {
        assert!(range.includes_mempool());
    }
    Ok(range)
}

fn parse_bool_param(value: &Value, name: &str) -> Result<bool, RpcError> {
    value
        .as_bool()
        .ok_or_else(|| RpcError::new(ERR_INVALID_PARAMS, format!("{name} must be a boolean")))
}

fn parse_transaction_package(value: &Value) -> Result<TransactionPackage, RpcError> {
    let Value::Array(items) = value else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            "raw_txs must be an array",
        ));
    };
    if !(1..=crate::mempool_accept::PACKAGE_COUNT_MAX).contains(&items.len()) {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!(
                "raw_txs must contain between 1 and {} transactions",
                crate::mempool_accept::PACKAGE_COUNT_MAX
            ),
        ));
    }
    let mut transactions = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        transactions.push(parse_raw_transaction(item, Some(index))?);
    }
    assert_eq!(transactions.len(), items.len());
    Ok(TransactionPackage::new(transactions))
}

fn parse_raw_transaction(
    value: &Value,
    index: Option<usize>,
) -> Result<crate::transaction::Transaction, RpcError> {
    let field = || match index {
        Some(index) => format!("raw_txs[{index}]"),
        None => String::from("raw_tx"),
    };
    let Some(raw_hex) = value.as_str() else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{} must be a hex string", field()),
        ));
    };
    let Some(raw) = (raw_hex.len() <= crate::transaction::BLOCK_WEIGHT_MAX * 2)
        .then(|| hex_bytes(raw_hex))
        .flatten()
    else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{} is not valid hex", field()),
        ));
    };
    assert!(raw.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
    let mut slice = raw.as_slice();
    let transaction = crate::transaction::Transaction::decode(&mut slice).map_err(|_| {
        let message = match index {
            Some(index) => format!("transaction decode failed at raw_txs[{index}]"),
            None => String::from("transaction decode failed"),
        };
        RpcError::new(ERR_ELECTRUM, message)
    })?;
    if !slice.is_empty() {
        let message = match index {
            Some(index) => format!("trailing bytes after transaction at raw_txs[{index}]"),
            None => String::from("trailing bytes after transaction"),
        };
        return Err(RpcError::new(ERR_ELECTRUM, message));
    }
    assert_eq!(transaction.size_with_witness(), raw.len());
    Ok(transaction)
}

fn merkle_branch_json(siblings: &[[u8; 32]]) -> Value {
    Value::Array(
        siblings
            .iter()
            .map(|hash| Value::String(hex_lower_reversed(hash)))
            .collect(),
    )
}

fn checkpoint_headers_error(error: crate::chain::CheckpointHeadersError) -> RpcError {
    match error {
        crate::chain::CheckpointHeadersError::ExceedsTip => {
            RpcError::new(ERR_ELECTRUM, "cp_height exceeds current chain tip")
        }
        crate::chain::CheckpointHeadersError::RequiresHeaders => {
            RpcError::new(ERR_INVALID_PARAMS, "cp_height requires at least one header")
        }
        crate::chain::CheckpointHeadersError::BelowRange => RpcError::new(
            ERR_INVALID_PARAMS,
            "cp_height must be at least start_height + count - 1",
        ),
    }
}

async fn compute_merkle_branch_off_thread(
    permit: tokio::sync::OwnedSemaphorePermit,
    hashes: Vec<[u8; 32]>,
    target_height: usize,
) -> Result<crate::merkle::Branch, RpcError> {
    assert!(hashes.len() >= 2);
    assert!(target_height < hashes.len());
    let branch = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        crate::merkle::branch(hashes, target_height)
    })
    .await
    .map_err(|_| RpcError::new(ERR_INTERNAL, "merkle branch task failed"))?;
    assert!(!branch.siblings.is_empty());
    Ok(branch)
}

async fn fetch_checkpoint_branch(
    server: &Server,
    start_height: usize,
    count: usize,
    checkpoint_height: std::num::NonZeroUsize,
) -> Result<(Vec<crate::block::BlockHeader>, crate::merkle::Branch), RpcError> {
    assert!(count >= 1);
    assert!(count <= BLOCK_HEADERS_COUNT_MAX);
    assert!(start_height <= checkpoint_height.get());
    let probe = server
        .chain
        .checkpoint_headers_probe(start_height, count, checkpoint_height)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(checkpoint_headers_error)?;
    assert!(!probe.headers.is_empty());
    assert_eq!(probe.last_height, start_height + probe.headers.len() - 1);
    assert!(probe.last_height <= checkpoint_height.get());
    let probe_key =
        CheckpointBranchKey::new(probe.checkpoint_hash, checkpoint_height, probe.last_height);
    if let Some(branch) = server.checkpoint_cache_get(probe_key) {
        return Ok((probe.headers, branch));
    }
    let permit = std::sync::Arc::clone(&server.read_slots)
        .acquire_owned()
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "server shutting down"))?;
    if let Some(branch) = server.checkpoint_cache_get(probe_key) {
        drop(permit);
        return Ok((probe.headers, branch));
    }
    drop(probe);
    let fetched = server
        .chain
        .checkpoint_headers_with_hashes(start_height, count, checkpoint_height)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(checkpoint_headers_error)?;
    assert!(!fetched.headers.is_empty());
    assert_eq!(
        fetched.last_height,
        start_height + fetched.headers.len() - 1
    );
    assert!(fetched.last_height <= checkpoint_height.get());
    assert_eq!(fetched.hashes.len(), checkpoint_height.get() + 1);
    let branch =
        compute_merkle_branch_off_thread(permit, fetched.hashes, fetched.last_height).await?;
    let key = CheckpointBranchKey::new(
        fetched.checkpoint_hash,
        checkpoint_height,
        fetched.last_height,
    );
    server.checkpoint_cache_insert(key, branch.clone());
    Ok((fetched.headers, branch))
}

async fn handle_block_header(
    server: &Server,
    height: usize,
    checkpoint: Option<std::num::NonZeroUsize>,
) -> Result<Value, RpcError> {
    let Some(checkpoint_height) = checkpoint else {
        let headers = server
            .chain
            .headers_range(height, 1)
            .await
            .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
        let Some(header) = headers.first() else {
            return Err(RpcError::new(ERR_ELECTRUM, "header height out of range"));
        };
        return Ok(Value::String(encode_header_hex(header)));
    };
    assert!(height <= checkpoint_height.get());
    let (headers, branch) = fetch_checkpoint_branch(server, height, 1, checkpoint_height).await?;
    assert_eq!(headers.len(), 1);
    let header_hex = encode_header_hex(&headers[0]);
    Ok(Value::Object(vec![
        (String::from("branch"), merkle_branch_json(&branch.siblings)),
        (String::from("header"), Value::String(header_hex)),
        (
            String::from("root"),
            Value::String(hex_lower_reversed(&branch.root)),
        ),
    ]))
}

async fn handle_block_headers(
    server: &Server,
    protocol_version: ProtocolVersion,
    start_height: usize,
    count: usize,
    checkpoint: Option<std::num::NonZeroUsize>,
) -> Result<Value, RpcError> {
    assert!(protocol_version >= ProtocolVersion::MIN);
    assert!(protocol_version <= ProtocolVersion::MAX);
    assert!(count <= BLOCK_HEADERS_COUNT_MAX);
    let (headers, branch) = match checkpoint {
        None => {
            let headers = server
                .chain
                .headers_range(start_height, count)
                .await
                .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
            (headers, None)
        }
        Some(checkpoint_height) => {
            let (headers, branch) =
                fetch_checkpoint_branch(server, start_height, count, checkpoint_height).await?;
            (headers, Some(branch))
        }
    };
    let actual_count = headers.len();
    assert!(actual_count <= BLOCK_HEADERS_COUNT_MAX);
    let (headers_key, headers_value) = if protocol_version.uses_headers_array() {
        let mut encoded_headers = Vec::with_capacity(actual_count);
        for header in &headers {
            encoded_headers.push(Value::String(encode_header_hex(header)));
        }
        assert_eq!(encoded_headers.len(), actual_count);
        ("headers", Value::Array(encoded_headers))
    } else {
        let mut raw = Vec::with_capacity(actual_count * crate::block::BLOCK_HEADER_SIZE);
        for header in &headers {
            header.encode(&mut raw);
        }
        assert_eq!(raw.len(), actual_count * crate::block::BLOCK_HEADER_SIZE);
        ("hex", Value::String(hex_lower(&raw)))
    };
    let mut fields = vec![
        (
            String::from("count"),
            Value::unsigned(usize_to_u64(actual_count)),
        ),
        (String::from(headers_key), headers_value),
        (
            String::from("max"),
            Value::unsigned(usize_to_u64(BLOCK_HEADERS_COUNT_MAX)),
        ),
    ];
    if let Some(branch) = branch {
        fields.push((
            String::from("root"),
            Value::String(hex_lower_reversed(&branch.root)),
        ));
        fields.push((String::from("branch"), merkle_branch_json(&branch.siblings)));
    }
    Ok(Value::Object(fields))
}

fn parse_reversed_32(value: &Value, name: &str) -> Result<[u8; 32], RpcError> {
    let Some(hex) = value
        .as_str()
        .and_then(|text| <&[u8; 64]>::try_from(text.as_bytes()).ok())
    else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} must be a 64-character hex string"),
        ));
    };
    hex_reversed_32(hex)
        .ok_or_else(|| RpcError::new(ERR_INVALID_PARAMS, format!("{name} contains invalid hex")))
}

fn parse_script_hash(value: &Value) -> Result<crate::mempool::ScriptHash, RpcError> {
    let bytes = parse_reversed_32(value, "scripthash")?;
    Ok(bitcoin_hashes::sha256::Hash::from_byte_array(bytes))
}

fn format_script_hash(hash: crate::mempool::ScriptHash) -> String {
    hex_lower_reversed(hash.as_byte_array())
}

fn parse_txid(value: &Value) -> Result<bitcoin_hashes::sha256d::Hash, RpcError> {
    let bytes = parse_reversed_32(value, "tx_hash")?;
    Ok(bitcoin_hashes::sha256d::Hash::from_byte_array(bytes))
}

fn map_index_error(error: crate::chain::ReadIndexError) -> RpcError {
    match error {
        crate::chain::ReadIndexError::CommitInFlight => {
            RpcError::new(ERR_INTERNAL, "index busy during storage commit")
        }
        crate::chain::ReadIndexError::ElectrumIndexSyncing => {
            RpcError::new(ERR_INTERNAL, "electrum index is syncing")
        }
        crate::chain::ReadIndexError::TransactionNotFound => {
            RpcError::new(ERR_ELECTRUM, "transaction not found")
        }
        crate::chain::ReadIndexError::BlockNotFound
        | crate::chain::ReadIndexError::BlockNotConnected
        | crate::chain::ReadIndexError::FilterNotFound => {
            RpcError::new(ERR_ELECTRUM, "block not found")
        }
        crate::chain::ReadIndexError::Index(index_error) => {
            if index_error.is_script_history_too_long() {
                RpcError::new(ERR_HISTORY_TOO_LARGE, "history too large")
            } else {
                RpcError::new(ERR_INTERNAL, format!("index error: {index_error}"))
            }
        }
    }
}

struct CombinedScriptHash {
    confirmed: crate::chain::ConfirmedScriptHashState,
    mempool: Vec<crate::mempool::ScriptHashTx>,
}

fn sort_mempool_txs(mempool: &mut [crate::mempool::ScriptHashTx]) {
    mempool.sort_unstable_by(|left, right| {
        left.has_unconfirmed_parent
            .cmp(&right.has_unconfirmed_parent)
            .then_with(|| {
                left.txid
                    .as_byte_array()
                    .iter()
                    .rev()
                    .cmp(right.txid.as_byte_array().iter().rev())
            })
    });
}

fn mempool_tx_json(tx: &crate::mempool::ScriptHashTx) -> Value {
    let height: i64 = if tx.has_unconfirmed_parent { -1 } else { 0 };
    Value::Object(vec![
        (
            String::from("tx_hash"),
            Value::String(crate::chain::hash_display(tx.txid).to_string()),
        ),
        (String::from("height"), Value::integer(height)),
        (String::from("fee"), Value::unsigned(tx.fee_sats)),
    ])
}

fn combine_script_hash_state(
    confirmed: crate::chain::ConfirmedScriptHashState,
    mut mempool: Vec<crate::mempool::ScriptHashTx>,
) -> CombinedScriptHash {
    let confirmed_txids: std::collections::HashSet<bitcoin_hashes::sha256d::Hash> =
        confirmed.history.iter().map(|tx| tx.txid).collect();
    mempool.retain(|tx| !confirmed_txids.contains(&tx.txid));
    sort_mempool_txs(&mut mempool);
    CombinedScriptHash { confirmed, mempool }
}

async fn load_combined_script_hash(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
) -> Result<CombinedScriptHash, RpcError> {
    let mempool = server
        .chain
        .mempool_script_hash(script_hash)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    let permit = std::sync::Arc::new(
        std::sync::Arc::clone(&server.read_slots)
            .acquire_owned()
            .await
            .map_err(|_| RpcError::new(ERR_INTERNAL, "server shutting down"))?,
    );
    let confirmed = server
        .chain
        .lookup_script_hash(script_hash, server.candidates_max, permit)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(map_index_error)?;
    Ok(combine_script_hash_state(confirmed, mempool))
}

fn script_hash_status(combined: &CombinedScriptHash) -> Option<bitcoin_hashes::sha256::Hash> {
    if combined.confirmed.history.is_empty() && combined.mempool.is_empty() {
        return None;
    }
    let mut payload = String::new();
    for tx in &combined.confirmed.history {
        write!(
            payload,
            "{}:{}:",
            crate::chain::hash_display(tx.txid),
            tx.height
        )
        .expect("writing to String is infallible");
    }
    for tx in &combined.mempool {
        let height: i64 = if tx.has_unconfirmed_parent { -1 } else { 0 };
        write!(
            payload,
            "{}:{}:",
            crate::chain::hash_display(tx.txid),
            height
        )
        .expect("writing to String is infallible");
    }
    Some(bitcoin_hashes::sha256::Hash::hash(payload.as_bytes()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScriptHashFirstUse {
    Confirmed {
        block_hash: bitcoin_hashes::sha256d::Hash,
        height: usize,
        txid: bitcoin_hashes::sha256d::Hash,
    },
    Mempool {
        txid: bitcoin_hashes::sha256d::Hash,
    },
}

fn select_scripthash_first_use(combined: &CombinedScriptHash) -> Option<ScriptHashFirstUse> {
    if let Some(first) = combined.confirmed.history.first() {
        let last = combined
            .confirmed
            .history
            .last()
            .expect("non-empty history has a last element");
        assert!(first.height <= last.height);
        assert!(first.tx_num <= last.tx_num);
        return Some(ScriptHashFirstUse::Confirmed {
            block_hash: first.block_hash,
            height: first.height,
            txid: first.txid,
        });
    }
    let mempool_first = combined
        .mempool
        .iter()
        .find(|tx| !tx.outputs.is_empty() && tx.spent_inputs.is_empty())
        .or_else(|| combined.mempool.iter().find(|tx| !tx.outputs.is_empty()));
    let tx = mempool_first?;
    assert!(!tx.outputs.is_empty());
    Some(ScriptHashFirstUse::Mempool { txid: tx.txid })
}

fn scripthash_first_use_to_json(first_use: Option<ScriptHashFirstUse>) -> Value {
    let Some(first_use) = first_use else {
        return Value::Null;
    };
    let (block_hash, height, txid) = match first_use {
        ScriptHashFirstUse::Confirmed {
            block_hash,
            height,
            txid,
        } => (block_hash, usize_to_u64(height), txid),
        ScriptHashFirstUse::Mempool { txid } => (
            bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            0,
            txid,
        ),
    };
    let block_hash_hex = crate::chain::hash_display(block_hash).to_string();
    let tx_hash_hex = crate::chain::hash_display(txid).to_string();
    assert_eq!(block_hash_hex.len(), 64);
    assert_eq!(tx_hash_hex.len(), 64);
    Value::Object(vec![
        (String::from("block_hash"), Value::String(block_hash_hex)),
        (String::from("height"), Value::unsigned(height)),
        (String::from("block_height"), Value::unsigned(height)),
        (String::from("tx_hash"), Value::String(tx_hash_hex)),
    ])
}

async fn handle_scripthash_get_first_use(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
) -> Result<Value, RpcError> {
    let combined = load_combined_script_hash(server, script_hash).await?;
    assert!(combined.confirmed.history.len() <= server.candidates_max);
    let first_use = select_scripthash_first_use(&combined);
    if !combined.confirmed.history.is_empty() {
        assert!(matches!(
            first_use,
            Some(ScriptHashFirstUse::Confirmed { .. })
        ));
    }
    Ok(scripthash_first_use_to_json(first_use))
}

async fn handle_scripthash_get_history(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
    range: HistoryHeightRange,
) -> Result<Value, RpcError> {
    let combined = load_combined_script_hash(server, script_hash).await?;
    assert!(combined.confirmed.history.len() <= server.candidates_max);
    let mut previous_height: Option<usize> = None;
    let mut confirmed_len = 0usize;
    for tx in &combined.confirmed.history {
        if let Some(prev) = previous_height {
            assert!(prev <= tx.height);
        }
        previous_height = Some(tx.height);
        if range.contains_confirmed(tx.height) {
            confirmed_len += 1;
        }
    }
    let mempool_len = if range.includes_mempool() {
        combined.mempool.len()
    } else {
        0
    };
    let total_len = confirmed_len
        .checked_add(mempool_len)
        .expect("history item count fits in usize");
    let mut items = Vec::with_capacity(total_len);
    for tx in &combined.confirmed.history {
        if !range.contains_confirmed(tx.height) {
            continue;
        }
        items.push(Value::Object(vec![
            (
                String::from("tx_hash"),
                Value::String(crate::chain::hash_display(tx.txid).to_string()),
            ),
            (
                String::from("height"),
                Value::unsigned(usize_to_u64(tx.height)),
            ),
        ]));
    }
    if range.includes_mempool() {
        for tx in &combined.mempool {
            items.push(mempool_tx_json(tx));
        }
    }
    assert_eq!(items.len(), total_len);
    Ok(Value::Array(items))
}

async fn handle_scripthash_get_status(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
) -> Result<Value, RpcError> {
    let combined = load_combined_script_hash(server, script_hash).await?;
    assert!(combined.confirmed.history.len() <= server.candidates_max);
    let status = script_hash_status(&combined);
    assert_eq!(
        status.is_none(),
        combined.confirmed.history.is_empty() && combined.mempool.is_empty()
    );
    Ok(status_to_json(status))
}

async fn handle_scripthash_get_balance(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
) -> Result<Value, RpcError> {
    let combined = load_combined_script_hash(server, script_hash).await?;
    let mut confirmed_sats: u64 = 0;
    for output in &combined.confirmed.outputs {
        if combined.confirmed.spender(output).is_none() {
            confirmed_sats = confirmed_sats
                .checked_add(output.value_sats)
                .expect("confirmed script balance fits in u64");
        }
    }
    let mut unconfirmed_sats: i64 = 0;
    for tx in &combined.mempool {
        for output in &tx.outputs {
            let value = i64::try_from(output.value_sats).expect("mempool output value fits in i64");
            unconfirmed_sats = unconfirmed_sats
                .checked_add(value)
                .expect("unconfirmed script balance fits in i64");
        }
        for &(_, spent_value) in &tx.spent_inputs {
            let value = i64::try_from(spent_value).expect("mempool spent value fits in i64");
            unconfirmed_sats = unconfirmed_sats
                .checked_sub(value)
                .expect("unconfirmed script balance fits in i64");
        }
    }
    Ok(Value::Object(vec![
        (String::from("confirmed"), Value::unsigned(confirmed_sats)),
        (
            String::from("unconfirmed"),
            Value::integer(unconfirmed_sats),
        ),
    ]))
}

async fn handle_scripthash_listunspent(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
) -> Result<Value, RpcError> {
    let combined = load_combined_script_hash(server, script_hash).await?;
    let mempool_spent: std::collections::HashSet<crate::transaction::OutPoint> = combined
        .mempool
        .iter()
        .flat_map(|tx| tx.spent_inputs.iter().map(|&(outpoint, _)| outpoint))
        .collect();
    let mut utxos = Vec::new();
    for output in &combined.confirmed.outputs {
        if combined.confirmed.spender(output).is_none() && !mempool_spent.contains(&output.outpoint)
        {
            let funding = combined.confirmed.funder(output);
            utxos.push(Value::Object(vec![
                (
                    String::from("tx_hash"),
                    Value::String(crate::chain::hash_display(funding.txid).to_string()),
                ),
                (
                    String::from("tx_pos"),
                    Value::unsigned(u64::from(output.outpoint.vout)),
                ),
                (
                    String::from("height"),
                    Value::unsigned(usize_to_u64(funding.height)),
                ),
                (String::from("value"), Value::unsigned(output.value_sats)),
            ]));
        }
    }
    for tx in &combined.mempool {
        for output in &tx.outputs {
            if !output.is_spent_in_mempool {
                utxos.push(Value::Object(vec![
                    (
                        String::from("tx_hash"),
                        Value::String(crate::chain::hash_display(tx.txid).to_string()),
                    ),
                    (
                        String::from("tx_pos"),
                        Value::unsigned(u64::from(output.vout)),
                    ),
                    (String::from("height"), Value::unsigned(0)),
                    (String::from("value"), Value::unsigned(output.value_sats)),
                ]));
            }
        }
    }
    Ok(Value::Array(utxos))
}

async fn handle_scripthash_get_mempool(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
) -> Result<Value, RpcError> {
    let mut mempool = server
        .chain
        .mempool_script_hash(script_hash)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    sort_mempool_txs(&mut mempool);
    let items = mempool.iter().map(mempool_tx_json).collect();
    Ok(Value::Array(items))
}

async fn handle_scripthash_subscribe(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    script_hash: crate::mempool::ScriptHash,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let is_new = !state.scripthashes.active.contains_key(&script_hash);
    let pending = PendingSubscription::prepare(server, state, is_new)?;
    let combined = load_combined_script_hash(server, script_hash).await?;
    let status = script_hash_status(&combined);
    let encoded = encode_result_envelope(id, &status_to_json(status), item_budget)
        .map_err(|_| ExecuteError::ResponseOversized)?;
    pending.commit(state, deltas_rx, |state| {
        state.scripthashes.subscribe(script_hash, status)
    })?;
    Ok(encoded)
}

async fn handle_scriptpubkey_subscribe(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    script_hash: crate::mempool::ScriptHash,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let is_new = !state.scriptpubkeys.active.contains_key(&script_hash);
    let pending = PendingSubscription::prepare(server, state, is_new)?;
    let combined = load_combined_script_hash(server, script_hash).await?;
    let status = scriptpubkey_status(&combined);
    let encoded = encode_result_envelope(
        id,
        &status_to_json(status.map(|value| value.digest)),
        item_budget,
    )
    .map_err(|_| ExecuteError::ResponseOversized)?;
    pending.commit(state, deltas_rx, |state| {
        state.scriptpubkeys.subscribe(script_hash, status)
    })?;
    Ok(encoded)
}

fn outpoint_status_json(status: OutpointStatus) -> Value {
    let OutpointStatus::Funded {
        funder, spender, ..
    } = status
    else {
        return Value::Object(Vec::new());
    };
    let mut fields = vec![(String::from("funder_height"), funder.json())];
    if let Some((txid, height)) = spender {
        fields.push((
            String::from("spender_txhash"),
            Value::String(crate::chain::hash_display(txid).to_string()),
        ));
        fields.push((String::from("spender_height"), height.json()));
    }
    Value::Object(fields)
}

enum OutpointResolveError {
    ChainUnavailable,
    Index(crate::chain::ReadIndexError),
}

impl OutpointResolveError {
    fn into_rpc_error(self) -> RpcError {
        match self {
            Self::ChainUnavailable => RpcError::new(ERR_INTERNAL, "chain unavailable"),
            Self::Index(error) => map_index_error(error),
        }
    }

    fn into_notification_outcome(self) -> Result<OutpointNotificationOutcome, ConnectionClose> {
        match self {
            Self::ChainUnavailable => Err(ConnectionClose::Clean),
            Self::Index(
                crate::chain::ReadIndexError::CommitInFlight
                | crate::chain::ReadIndexError::ElectrumIndexSyncing,
            ) => Ok(OutpointNotificationOutcome::Retry),
            Self::Index(_) => Ok(OutpointNotificationOutcome::Skip),
        }
    }
}

fn confirmed_outpoint_status(
    confirmed: &crate::chain::ConfirmedScriptHashState,
    outpoint: crate::transaction::OutPoint,
    script_hash: crate::mempool::ScriptHash,
    mempool_spender: Option<crate::mempool::MempoolSpender>,
) -> Option<OutpointStatus> {
    let output = confirmed
        .outputs
        .iter()
        .rev()
        .find(|output| output.outpoint == outpoint)?;
    let funding = confirmed.funder(output);
    let spender = match confirmed.spender(output) {
        Some(tx) => {
            assert!(tx.tx_num > funding.tx_num);
            Some((tx.txid, OutpointHeight::confirmed(tx)))
        }
        None => mempool_spender.map(|tx| {
            (
                tx.txid,
                OutpointHeight::Mempool {
                    has_unconfirmed_parent: tx.has_unconfirmed_parent,
                },
            )
        }),
    };
    Some(OutpointStatus::Funded {
        script_hash,
        funder: OutpointHeight::confirmed(funding),
        spender,
    })
}

async fn resolve_outpoint_status(
    server: &Server,
    outpoint: crate::transaction::OutPoint,
    spk_hint: Option<crate::mempool::ScriptHash>,
) -> Result<OutpointStatus, OutpointResolveError> {
    use crate::chain::ReadIndexError;
    use crate::mempool::MempoolOutpointStatus;
    let snapshot = server.chain.snapshot();
    let spender = match server
        .chain
        .mempool_outpoint_status(outpoint)
        .await
        .map_err(|_| OutpointResolveError::ChainUnavailable)?
    {
        MempoolOutpointStatus::MissingOutput => return Ok(OutpointStatus::Unknown),
        MempoolOutpointStatus::Funded {
            script_hash,
            has_unconfirmed_parent,
            spender,
        } => {
            return Ok(OutpointStatus::Funded {
                script_hash,
                funder: OutpointHeight::Mempool {
                    has_unconfirmed_parent,
                },
                spender: spender.map(|txid| {
                    (
                        txid,
                        OutpointHeight::Mempool {
                            has_unconfirmed_parent: true,
                        },
                    )
                }),
            });
        }
        MempoolOutpointStatus::LookupConfirmed { spender } => spender,
    };
    let permit = std::sync::Arc::new(
        std::sync::Arc::clone(&server.read_slots)
            .acquire_owned()
            .await
            .map_err(|_| OutpointResolveError::ChainUnavailable)?,
    );
    let lookup = async |script_hash| {
        let confirmed = server
            .chain
            .lookup_script_hash(
                script_hash,
                server.candidates_max,
                std::sync::Arc::clone(&permit),
            )
            .await
            .map_err(|_| OutpointResolveError::ChainUnavailable)?
            .map_err(OutpointResolveError::Index)?;
        Ok::<_, OutpointResolveError>(confirmed_outpoint_status(
            &confirmed,
            outpoint,
            script_hash,
            spender,
        ))
    };
    let hinted = match spk_hint {
        Some(hash) => lookup(hash).await?,
        None => None,
    };
    let status = if let Some(status) = hinted {
        status
    } else {
        let funding = server
            .chain
            .read_indexed_transaction(
                outpoint.txid,
                std::sync::Arc::clone(&permit),
                move |indexed| {
                    indexed
                        .transaction
                        .transaction()
                        .outputs()
                        .get(outpoint.vout as usize)
                        .map(|output| crate::txindex::script_hash(&output.script_pubkey))
                },
            )
            .await
            .map_err(|_| OutpointResolveError::ChainUnavailable)?;
        match funding {
            Ok(Some(hash)) => lookup(hash).await?.ok_or(OutpointResolveError::Index(
                ReadIndexError::ElectrumIndexSyncing,
            ))?,
            Ok(None) => OutpointStatus::Unknown,
            Err(ReadIndexError::TransactionNotFound) => {
                if snapshot.block_count() > 0
                    && snapshot.indexes.txid != Some(snapshot.block_count())
                {
                    return Err(OutpointResolveError::Index(
                        ReadIndexError::ElectrumIndexSyncing,
                    ));
                }
                OutpointStatus::Unknown
            }
            Err(error) => return Err(OutpointResolveError::Index(error)),
        }
    };
    if snapshot.best_block_hash() != server.chain.snapshot().best_block_hash() {
        return Err(OutpointResolveError::Index(
            ReadIndexError::ElectrumIndexSyncing,
        ));
    }
    Ok(status)
}

async fn compute_outpoint_status_for_notify(
    server: &Server,
    outpoint: crate::transaction::OutPoint,
    spk_hint: Option<crate::mempool::ScriptHash>,
) -> Result<OutpointNotificationOutcome, ConnectionClose> {
    match resolve_outpoint_status(server, outpoint, spk_hint).await {
        Ok(status) => Ok(OutpointNotificationOutcome::Status(status)),
        Err(error) => error.into_notification_outcome(),
    }
}

async fn handle_outpoint_get_status(
    server: &Server,
    outpoint: crate::transaction::OutPoint,
    spk_hint: Option<crate::mempool::ScriptHash>,
) -> Result<Value, RpcError> {
    let status = resolve_outpoint_status(server, outpoint, spk_hint)
        .await
        .map_err(OutpointResolveError::into_rpc_error)?;
    Ok(outpoint_status_json(status))
}

async fn handle_outpoint_subscribe(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    outpoint: crate::transaction::OutPoint,
    spk_hint: Option<crate::mempool::ScriptHash>,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let is_new = !state.outpoints.active.contains_key(&outpoint);
    let pending = PendingSubscription::prepare(server, state, is_new)?;
    let effective_hint = spk_hint.or_else(|| {
        state
            .outpoints
            .active
            .get(&outpoint)
            .copied()
            .and_then(OutpointStatus::script_hash)
    });
    let status = resolve_outpoint_status(server, outpoint, effective_hint)
        .await
        .map_err(OutpointResolveError::into_rpc_error)?;
    let encoded = encode_result_envelope(id, &outpoint_status_json(status), item_budget)
        .map_err(|_| ExecuteError::ResponseOversized)?;
    pending.commit(state, deltas_rx, |state| {
        state.outpoints.subscribe(outpoint, status)
    })?;
    Ok(encoded)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransactionStatus {
    Unknown,
    Mempool,
    Confirmed {
        block_hash: bitcoin_hashes::sha256d::Hash,
        block_height: usize,
    },
}

impl TransactionStatus {
    fn height(self) -> Option<usize> {
        match self {
            Self::Unknown => None,
            Self::Mempool => Some(0),
            Self::Confirmed { block_height, .. } => Some(block_height),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum TransactionLookupError {
    ChainUnavailable,
    IndexUnavailable,
    IndexSyncing,
    Index(crate::chain::ReadIndexError),
}

impl TransactionLookupError {
    fn into_rpc_error(self) -> RpcError {
        match self {
            Self::ChainUnavailable => RpcError::new(ERR_INTERNAL, "chain unavailable"),
            Self::IndexUnavailable => {
                RpcError::new(ERR_INTERNAL, "transaction index is not available")
            }
            Self::IndexSyncing => RpcError::new(ERR_INTERNAL, "transaction index is syncing"),
            Self::Index(error) => map_index_error(error),
        }
    }
}

fn synced_transaction_tip(
    snapshot: crate::chain::ChainSnapshot,
) -> Result<bitcoin_hashes::sha256d::Hash, TransactionLookupError> {
    let (Some(txpos), Some(txid)) = (snapshot.indexes.txpos, snapshot.indexes.txid) else {
        return Err(TransactionLookupError::IndexUnavailable);
    };
    let tip = snapshot.block_count();
    if (txpos, txid) != (tip, tip) {
        return Err(TransactionLookupError::IndexSyncing);
    }
    Ok(snapshot.best_block_hash())
}

async fn lookup_transaction_status(
    server: &Server,
    txid: bitcoin_hashes::sha256d::Hash,
) -> Result<TransactionStatus, TransactionLookupError> {
    let before = synced_transaction_tip(server.chain.snapshot());
    if server
        .chain
        .mempool_contains(txid)
        .await
        .map_err(|_| TransactionLookupError::ChainUnavailable)?
    {
        return Ok(TransactionStatus::Mempool);
    }
    let permit = std::sync::Arc::new(
        std::sync::Arc::clone(&server.read_slots)
            .acquire_owned()
            .await
            .map_err(|_| TransactionLookupError::ChainUnavailable)?,
    );
    match server
        .chain
        .read_indexed_transaction(txid, permit, move |indexed| {
            assert_eq!(indexed.stored.txid, txid);
            TransactionStatus::Confirmed {
                block_hash: indexed.stored.block_hash,
                block_height: indexed.stored.block_height,
            }
        })
        .await
        .map_err(|_| TransactionLookupError::ChainUnavailable)?
    {
        Ok(status) => Ok(status),
        Err(crate::chain::ReadIndexError::TransactionNotFound) => {
            if before? != synced_transaction_tip(server.chain.snapshot())? {
                return Err(TransactionLookupError::IndexSyncing);
            }
            Ok(TransactionStatus::Unknown)
        }
        Err(error) => Err(TransactionLookupError::Index(error)),
    }
}

async fn handle_transaction_get_height(
    server: &Server,
    txid: bitcoin_hashes::sha256d::Hash,
) -> Result<Value, RpcError> {
    let status = lookup_transaction_status(server, txid)
        .await
        .map_err(TransactionLookupError::into_rpc_error)?;
    Ok(tx_height_to_json(status.height()))
}

async fn handle_transaction_get_confirmed_blockhash(
    server: &Server,
    txid: bitcoin_hashes::sha256d::Hash,
    include_header: bool,
) -> Result<Value, RpcError> {
    let TransactionStatus::Confirmed {
        block_hash,
        block_height,
    } = lookup_transaction_status(server, txid)
        .await
        .map_err(TransactionLookupError::into_rpc_error)?
    else {
        return Err(RpcError::new(ERR_ELECTRUM, "transaction is not confirmed"));
    };
    let mut fields = Vec::with_capacity(if include_header { 3 } else { 2 });
    fields.push((
        String::from("block_hash"),
        Value::String(crate::chain::hash_display(block_hash).to_string()),
    ));
    fields.push((
        String::from("block_height"),
        Value::unsigned(usize_to_u64(block_height)),
    ));
    if include_header {
        let header = server
            .chain
            .header(block_hash)
            .await
            .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
            .ok_or_else(|| RpcError::new(ERR_ELECTRUM, "block header not found"))?;
        fields.push((
            String::from("block_header"),
            Value::String(encode_header_hex(&header)),
        ));
    }
    Ok(Value::Object(fields))
}

async fn handle_transaction_subscribe(
    server: &Server,
    state: &mut ConnectionState,
    deltas_rx: &mut Option<DeltaReceiver>,
    txid: bitcoin_hashes::sha256d::Hash,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let is_new = !state.txs.active.contains_key(&txid);
    let pending = PendingSubscription::prepare(server, state, is_new)?;
    let height = lookup_transaction_status(server, txid)
        .await
        .map_err(TransactionLookupError::into_rpc_error)?
        .height();
    let encoded = encode_result_envelope(id, &tx_height_to_json(height), item_budget)
        .map_err(|_| ExecuteError::ResponseOversized)?;
    pending.commit(state, deltas_rx, |state| state.txs.subscribe(txid, height))?;
    Ok(encoded)
}

async fn handle_utxo_get_info(
    server: &Server,
    outpoint: crate::transaction::OutPoint,
) -> Result<Value, RpcError> {
    let Some(non_null) = crate::transaction::NonNullOutPoint::new(outpoint) else {
        return Ok(Value::Null);
    };
    let output = server
        .chain
        .unspent_output(non_null, crate::mempool_desk::CoinView::ChainAndMempool)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(map_utxo_error)?;
    let Some(output) = output else {
        return Ok(Value::Null);
    };
    if !crate::transaction::is_spendable_script(&output.script_pubkey) {
        assert_eq!(output.status, crate::mempool_desk::UnspentStatus::Mempool);
        return Ok(Value::Null);
    }
    let scripthash = format_script_hash(crate::txindex::script_hash(&output.script_pubkey));
    let mut fields = Vec::with_capacity(3);
    fields.push((
        String::from("value"),
        Value::integer(output.value.satoshis()),
    ));
    fields.push((String::from("scripthash"), Value::String(scripthash)));
    if let crate::mempool_desk::UnspentStatus::Confirmed { height, .. } = output.status {
        fields.push((
            String::from("confirmed_height"),
            Value::unsigned(u64::from(height.get())),
        ));
    }
    Ok(Value::Object(fields))
}

fn map_utxo_error(error: crate::chain::ReadUtxoError) -> RpcError {
    match error {
        crate::chain::ReadUtxoError::CommitInFlight => {
            RpcError::new(ERR_INTERNAL, "utxo set busy during storage commit")
        }
        crate::chain::ReadUtxoError::ChangedDuringScan
        | crate::chain::ReadUtxoError::ScanTaskFailed
        | crate::chain::ReadUtxoError::MissingDuringReorg => {
            RpcError::new(ERR_INTERNAL, "utxo lookup temporarily unavailable")
        }
        crate::chain::ReadUtxoError::Storage(storage_error) => {
            RpcError::new(ERR_INTERNAL, format!("utxo storage error: {storage_error}"))
        }
    }
}

async fn handle_transaction_get(
    server: &Server,
    txid: bitcoin_hashes::sha256d::Hash,
    verbose: bool,
) -> Result<Value, RpcError> {
    if let Some(raw) = server
        .chain
        .raw_mempool_transaction(txid)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
    {
        if !verbose {
            return Ok(Value::String(hex_lower(&raw)));
        }
        let mut slice = raw.as_slice();
        let transaction = crate::transaction::Transaction::decode(&mut slice)
            .map_err(|_| RpcError::new(ERR_INTERNAL, "mempool transaction decode failed"))?;
        assert!(slice.is_empty());
        let hashed = crate::transaction::HashedTransaction::new(transaction);
        return Ok(crate::rpc::verbose_transaction_json(&hashed, &raw, None));
    }
    let permit = std::sync::Arc::new(
        std::sync::Arc::clone(&server.read_slots)
            .acquire_owned()
            .await
            .map_err(|_| RpcError::new(ERR_INTERNAL, "server shutting down"))?,
    );
    let value = server
        .chain
        .read_indexed_transaction(txid, permit, move |indexed| {
            if !verbose {
                Value::String(hex_lower(&indexed.stored.bytes))
            } else {
                crate::rpc::verbose_transaction_json(
                    &indexed.transaction,
                    &indexed.stored.bytes,
                    Some((
                        indexed.stored.block_hash,
                        indexed.block_time,
                        indexed.confirmations,
                    )),
                )
            }
        })
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(map_index_error)?;
    Ok(value)
}

fn scan_block_txids(raw: &[u8]) -> Result<Vec<[u8; 32]>, RpcError> {
    let frame = crate::txindex::RawBlockFrame::open(raw)
        .ok_or_else(|| RpcError::new(ERR_INTERNAL, "stored block scan failed"))?;
    let mut txids = Vec::with_capacity(frame.tx_count());
    let scanned = frame.scan(|input| {
        let span = crate::transaction::scan_raw(input)?;
        txids.push(span.txid().to_byte_array());
        Ok(span)
    });
    if scanned.is_none() {
        return Err(RpcError::new(ERR_INTERNAL, "stored block scan failed"));
    }
    assert_eq!(txids.len(), frame.tx_count());
    Ok(txids)
}

async fn with_block_txids<T: Send + 'static>(
    server: &Server,
    height: usize,
    compute: impl FnOnce(Vec<[u8; 32]>) -> Result<T, RpcError> + Send + 'static,
) -> Result<T, RpcError> {
    let plan = server
        .chain
        .block_read_plan_by_height(height)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(|_| RpcError::new(ERR_ELECTRUM, "block not found at height"))?;
    let permit = std::sync::Arc::clone(&server.read_slots)
        .acquire_owned()
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "server shutting down"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let raw = plan
            .read_raw()
            .map_err(|_| RpcError::new(ERR_ELECTRUM, "block read failed"))?;
        let txids = scan_block_txids(&raw)?;
        compute(txids)
    })
    .await
    .map_err(|_| RpcError::new(ERR_INTERNAL, "block read task failed"))?
}

async fn handle_transaction_get_merkle(
    server: &Server,
    txid: bitcoin_hashes::sha256d::Hash,
    height: usize,
) -> Result<Value, RpcError> {
    let target = txid.to_byte_array();
    let (pos, branch) = with_block_txids(server, height, move |txids| {
        let Some(pos) = txids.iter().position(|&candidate| candidate == target) else {
            return Err(RpcError::new(
                ERR_ELECTRUM,
                "transaction not found in block",
            ));
        };
        let branch = crate::merkle::branch(txids, pos);
        Ok((pos, branch))
    })
    .await?;
    Ok(Value::Object(vec![
        (
            String::from("block_height"),
            Value::unsigned(usize_to_u64(height)),
        ),
        (String::from("merkle"), merkle_branch_json(&branch.siblings)),
        (String::from("pos"), Value::unsigned(usize_to_u64(pos))),
    ]))
}

async fn handle_transaction_id_from_pos(
    server: &Server,
    height: usize,
    tx_pos: usize,
    merkle: bool,
) -> Result<Value, RpcError> {
    let (txid_bytes, branch) = with_block_txids(server, height, move |txids| {
        let Some(&txid_bytes) = txids.get(tx_pos) else {
            return Err(RpcError::new(
                ERR_ELECTRUM,
                "transaction position out of range",
            ));
        };
        let branch = merkle.then(|| crate::merkle::branch(txids, tx_pos));
        Ok((txid_bytes, branch))
    })
    .await?;
    let tx_hash = hex_lower_reversed(&txid_bytes);
    match branch {
        None => Ok(Value::String(tx_hash)),
        Some(branch) => Ok(Value::Object(vec![
            (String::from("tx_hash"), Value::String(tx_hash)),
            (String::from("merkle"), merkle_branch_json(&branch.siblings)),
        ])),
    }
}

async fn handle_transaction_broadcast(
    server: &Server,
    transaction: Box<crate::transaction::Transaction>,
    id: RequestId<'_>,
    item_budget: usize,
) -> Result<String, ExecuteError> {
    let txid = transaction.txid();
    let result = Value::String(crate::chain::hash_display(txid).to_string());
    let encoded = encode_result_envelope(id, &result, item_budget)
        .map_err(|_| ExecuteError::ResponseOversized)?;
    let now = (server.clock)();
    let _sent = server
        .chain
        .send_transaction(*transaction, FEE_RATE_SAT_PER_KVB_MAX_DEFAULT, now)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(map_send_error)?;
    assert!(encoded.len() <= item_budget);
    Ok(encoded)
}

async fn handle_transaction_broadcast_package(
    server: &Server,
    package: TransactionPackage,
    verbose: bool,
) -> Result<Value, RpcError> {
    let transactions = package.into_vec();
    let now = (server.clock)();
    let result = server
        .chain
        .submit_package(transactions, FEE_RATE_SAT_PER_KVB_MAX_DEFAULT, true, now)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(|fault| RpcError::new(ERR_INTERNAL, format!("mempool fault: {}", fault.kind())))?;
    if verbose {
        Ok(crate::rpc::package_result_json(&result))
    } else {
        Ok(package_compact_json(&result))
    }
}

async fn handle_transaction_testmempoolaccept(
    server: &Server,
    package: TransactionPackage,
) -> Result<Value, RpcError> {
    let transactions = package.into_vec();
    let mut results: Vec<_> = transactions
        .iter()
        .map(|tx| {
            vec![
                (
                    String::from("txid"),
                    Value::String(crate::chain::hash_display(tx.txid()).to_string()),
                ),
                (
                    String::from("wtxid"),
                    Value::String(crate::chain::hash_display(tx.wtxid()).to_string()),
                ),
            ]
        })
        .collect();
    assert!(!results.is_empty());
    assert!(results.len() <= crate::mempool_accept::PACKAGE_COUNT_MAX);
    match crate::mempool_accept::check_package(&transactions) {
        Err(error) => {
            for fields in &mut results {
                fields.push((
                    String::from("reason"),
                    Value::String(String::from(error.name())),
                ));
            }
        }
        Ok(()) => {
            let tests = server
                .chain
                .test_transactions(transactions, (server.clock)())
                .await
                .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
                .map_err(|fault| {
                    RpcError::new(ERR_INTERNAL, format!("mempool fault: {}", fault.kind()))
                })?;
            assert!(!tests.is_empty());
            assert!(tests.len() <= results.len());
            for (fields, test) in results.iter_mut().zip(tests) {
                let rejection = match test {
                    Err(crate::mempool_accept::Reject::Rule(
                        crate::mempool_accept::Rule::MissingInputs,
                    )) => Some(String::from("missing-inputs")),
                    Err(reject) => Some(reject.reason()),
                    Ok(tested) => crate::mempool_accept::FeeTooHigh::check_base(
                        tested,
                        std::num::NonZeroU64::new(FEE_RATE_SAT_PER_KVB_MAX_DEFAULT),
                    )
                    .err()
                    .map(|_| String::from("max-fee-exceeded")),
                };
                fields.push((String::from("allowed"), Value::Bool(rejection.is_none())));
                if let Some(reason) = rejection {
                    fields.push((String::from("reason"), Value::String(reason)));
                    break;
                }
            }
        }
    }
    Ok(Value::Array(
        results.into_iter().map(Value::Object).collect(),
    ))
}

fn package_compact_json(result: &crate::mempool_accept::PackageResult) -> Value {
    match result {
        crate::mempool_accept::PackageResult::Invalid { .. } => {
            assert!(!result.is_success());
            Value::Object(vec![(String::from("success"), Value::Bool(false))])
        }
        crate::mempool_accept::PackageResult::Evaluated { tx_results, .. } => {
            assert!(!tx_results.is_empty());
            assert!(tx_results.len() <= crate::mempool_accept::PACKAGE_COUNT_MAX);
            let mut errors = Vec::new();
            for entry in tx_results {
                if let crate::mempool_accept::PackageTxOutcome::Rejected(reject) = &entry.outcome {
                    let message = crate::rpc::package_tx_reject_message(reject);
                    assert!(!message.is_empty());
                    errors.push(Value::Object(vec![
                        (String::from("error"), Value::String(message)),
                        (
                            String::from("txid"),
                            Value::String(crate::chain::hash_display(entry.txid).to_string()),
                        ),
                    ]));
                }
            }
            let is_success = errors.is_empty();
            assert_eq!(is_success, result.is_success());
            let mut fields = vec![(String::from("success"), Value::Bool(is_success))];
            if !errors.is_empty() {
                fields.push((String::from("errors"), Value::Array(errors)));
            }
            Value::Object(fields)
        }
    }
}

fn map_send_error(error: crate::mempool_accept::SendError) -> RpcError {
    match error {
        crate::mempool_accept::SendError::Confirmed => {
            RpcError::new(ERR_ELECTRUM, "transaction already in block chain")
        }
        crate::mempool_accept::SendError::FeeTooHigh(_) => {
            RpcError::new(ERR_ELECTRUM, "transaction fee rate exceeds maximum")
        }
        crate::mempool_accept::SendError::Accept(crate::mempool_accept::Error::Reject(reject)) => {
            RpcError::new(ERR_ELECTRUM, format!("transaction rejected: {reject}"))
        }
        crate::mempool_accept::SendError::Accept(crate::mempool_accept::Error::Fault(fault)) => {
            RpcError::new(ERR_INTERNAL, format!("mempool fault: {}", fault.kind()))
        }
    }
}

async fn handle_estimatefee(
    server: &Server,
    target: usize,
    mode: crate::fee_estimator::Mode,
) -> Result<Value, RpcError> {
    if target == 0 || target > crate::fee_estimator::TARGET_MAX {
        return Ok(Value::integer(-1));
    }
    assert!(target >= 1);
    assert!(target <= crate::fee_estimator::TARGET_MAX);
    let now = (server.clock)();
    let estimate = server
        .chain
        .estimate_fee(target, mode, now)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    Ok(match estimate.sat_per_kvb {
        Some(rate) => sat_per_kvb_value(rate.get()),
        None => Value::integer(-1),
    })
}

fn build_fee_histogram(entries: &[(u64, usize)]) -> Vec<(f64, usize)> {
    if entries.is_empty() {
        return Vec::new();
    }
    let mut rates: Vec<(f64, usize)> = entries
        .iter()
        .filter(|&&(_, vsize)| vsize > 0)
        .map(|&(fee_sats, vsize)| (fee_sats as f64 / vsize as f64, vsize))
        .collect();
    rates.sort_unstable_by(|left, right| {
        right
            .0
            .total_cmp(&left.0)
            .then_with(|| right.1.cmp(&left.1))
    });
    let mut histogram: Vec<(f64, usize)> = Vec::new();
    let mut bin_vsize = 0usize;
    let mut bin_rate = 0.0f64;
    for (rate, vsize) in rates {
        bin_vsize = bin_vsize.saturating_add(vsize);
        bin_rate = rate;
        if bin_vsize >= FEE_HISTOGRAM_BIN_VSIZE {
            push_histogram_bin(&mut histogram, bin_rate, bin_vsize);
            bin_vsize = 0;
        }
    }
    if bin_vsize > 0 {
        push_histogram_bin(&mut histogram, bin_rate, bin_vsize);
    }
    histogram
}

fn push_histogram_bin(histogram: &mut Vec<(f64, usize)>, rate: f64, vsize: usize) {
    assert!(vsize > 0);
    if let Some((last_rate, last_vsize)) = histogram.last_mut()
        && *last_rate == rate
    {
        *last_vsize = last_vsize.saturating_add(vsize);
    } else {
        histogram.push((rate, vsize));
    }
}

async fn handle_mempool_fee_histogram(server: &Server) -> Result<Value, RpcError> {
    let entries = server
        .chain
        .mempool_fee_histogram()
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    let histogram = build_fee_histogram(&entries);
    Ok(Value::Array(
        histogram
            .into_iter()
            .map(|(rate, vsize)| {
                Value::Array(vec![
                    Value::float(rate),
                    Value::unsigned(usize_to_u64(vsize)),
                ])
            })
            .collect(),
    ))
}

async fn handle_mempool_get_info(server: &Server) -> Result<Value, RpcError> {
    let now = (server.clock)();
    let info = server
        .chain
        .mempool_info(now)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    assert!(info.min_sat_per_kvb >= crate::policy::MIN_RELAY_FEE_SAT_PER_KVB);
    Ok(Value::Object(vec![
        (
            String::from("mempoolminfee"),
            sat_per_kvb_value(info.min_sat_per_kvb),
        ),
        (
            String::from("minrelaytxfee"),
            sat_per_kvb_value(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB),
        ),
        (
            String::from("incrementalrelayfee"),
            sat_per_kvb_value(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB),
        ),
    ]))
}

async fn handle_mempool_recent(server: &Server) -> Result<Value, RpcError> {
    let recent = server
        .chain
        .mempool_recent()
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    assert!(recent.len() <= MEMPOOL_RECENT_COUNT_MAX);
    Ok(Value::Array(
        recent
            .into_iter()
            .map(|tx| {
                Value::Object(vec![
                    (
                        String::from("txid"),
                        Value::String(crate::chain::hash_display(tx.txid).to_string()),
                    ),
                    (String::from("fee"), Value::unsigned(tx.fee_sats)),
                    (
                        String::from("vsize"),
                        Value::unsigned(usize_to_u64(tx.vsize)),
                    ),
                ])
            })
            .collect(),
    ))
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub mod fuzz {
    use super::*;

    const FUZZ_LINES_MAX: usize = 64;
    const _: () = assert!(FUZZ_LINES_MAX >= 1);

    pub fn electrum(data: &[u8]) {
        if data.is_empty() {
            return;
        }
        for line in data.split(|&byte| byte == b'\n').take(FUZZ_LINES_MAX) {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() || line.len() > REQUEST_LINE_BYTES_MAX {
                continue;
            }
            let Ok(parsed) = crate::json::parse(line) else {
                let encoded = error_response(
                    RequestId::Null,
                    ERR_PARSE,
                    "parse error",
                    RESPONSE_BYTES_MAX,
                );
                assert!(encoded.len() <= RESPONSE_BYTES_MAX);
                continue;
            };
            match &parsed {
                Value::Array(items) => {
                    if !items.is_empty() && items.len() <= BATCH_REQUESTS_MAX {
                        for response_bytes_max in [RESPONSE_BYTES_MIN, 256, RESPONSE_BYTES_MAX] {
                            fuzz_batch_budgets(items, response_bytes_max);
                        }
                    }
                    for item in items.iter().take(BATCH_REQUESTS_MAX) {
                        fuzz_request(item);
                    }
                }
                single => fuzz_request(single),
            }
        }
        let mut entries = Vec::new();
        for chunk in data.as_chunks::<4>().0.iter().take(64) {
            let fee = u64::from(u16::from_le_bytes([chunk[0], chunk[1]]));
            let vsize = usize::from(u16::from_le_bytes([chunk[2], chunk[3]]));
            entries.push((fee, vsize));
        }
        let _ = build_fee_histogram(&entries);
        if let Err(error) = parse_ws_handshake_head(data) {
            let full = error.response(false);
            let head_only = error.response(true);
            assert!(full.len() > head_only.len());
        }
        let mut ws_offset = 0usize;
        for _ in 0..FUZZ_LINES_MAX {
            match decode_ws_frame(&data[ws_offset..], REQUEST_LINE_BYTES_MAX) {
                WsFrameDecode::Frame {
                    opcode,
                    payload,
                    consumed,
                    ..
                } => {
                    assert!(consumed > 0);
                    assert!(ws_offset + consumed <= data.len());
                    if opcode == WsOpcode::Close {
                        let close = validate_ws_close_payload(&payload);
                        let encoded = encode_ws_close_frame(close);
                        assert!(encoded.len() <= 2 + WS_CONTROL_PAYLOAD_BYTES_MAX);
                    } else if payload.len() <= RESPONSE_BYTES_MAX {
                        let encoded = encode_ws_frame(opcode, &payload);
                        assert!(encoded.len() >= payload.len() + 2);
                    }
                    ws_offset += consumed;
                }
                WsFrameDecode::Error(close) => {
                    let encoded = encode_ws_close_frame(close);
                    assert!(encoded.len() <= 2 + WS_CONTROL_PAYLOAD_BYTES_MAX);
                    break;
                }
                WsFrameDecode::Incomplete => break,
            }
        }
    }

    fn fuzz_batch_budgets(items: &[Value], response_bytes_max: usize) {
        let overflow_message = response_size_exceeded_message(response_bytes_max);
        let Some((fallback_lens, mut remaining_fallback_bytes)) =
            plan_batch_fallback_lens(items, &overflow_message, response_bytes_max)
        else {
            return;
        };
        let mut written_bytes = 1usize;
        for (index, (item, fallback_len)) in items.iter().zip(fallback_lens).enumerate() {
            if index > 0 {
                written_bytes += 1;
            }
            assert!(remaining_fallback_bytes >= fallback_len);
            remaining_fallback_bytes -= fallback_len;
            let reserved_after_bytes = (items.len() - index) + remaining_fallback_bytes;
            assert!(written_bytes + reserved_after_bytes <= response_bytes_max);
            let item_budget = response_bytes_max - written_bytes - reserved_after_bytes;
            let budget = ResponseBudget::batch_item(
                item_budget,
                fallback_len,
                &overflow_message,
                response_bytes_max,
            );
            let encoded = match parse_request(item) {
                Ok((id, _)) => encode_result_envelope(id, &Value::Null, budget.bytes_max())
                    .unwrap_or_else(|_| budget.encode_oversized(id)),
                Err((id, error)) => budget.encode_error(id, error.code, &error.message),
            };
            assert!(!encoded.is_empty());
            assert!(encoded.len() <= item_budget);
            written_bytes += encoded.len();
        }
        assert_eq!(remaining_fallback_bytes, 0);
        written_bytes += 1;
        assert!(written_bytes <= response_bytes_max);
    }

    fn fuzz_request(value: &Value) {
        match parse_request(value) {
            Ok((id, request)) => {
                let preview = match request {
                    Request::ServerVersion { protocol_version } => Value::Array(vec![
                        Value::String(String::from(SERVER_VERSION)),
                        Value::String(protocol_version.format()),
                    ]),
                    Request::ScriptHashGetHistory { script_hash, range } => {
                        assert!(
                            range
                                .end_height()
                                .is_none_or(|to| to >= range.start_height())
                        );
                        if let Some(to) = range.end_height() {
                            assert!(!range.contains_confirmed(to));
                            assert!(!range.includes_mempool());
                        } else {
                            assert!(range.contains_confirmed(range.start_height()));
                            assert!(range.includes_mempool());
                        }
                        Value::String(format_script_hash(script_hash))
                    }
                    Request::ScriptHashGetFirstUse(hash)
                    | Request::ScriptHashGetStatus(hash)
                    | Request::ScriptHashGetBalance(hash)
                    | Request::ScriptHashListUnspent(hash)
                    | Request::ScriptHashGetMempool(hash)
                    | Request::ScriptHashSubscribe(hash)
                    | Request::ScriptHashUnsubscribe(hash)
                    | Request::ScriptPubKeyGetHistory(hash)
                    | Request::ScriptPubKeyGetBalance(hash)
                    | Request::ScriptPubKeyListUnspent(hash)
                    | Request::ScriptPubKeyGetMempool(hash)
                    | Request::ScriptPubKeySubscribe(hash)
                    | Request::ScriptPubKeyUnsubscribe(hash) => {
                        Value::String(format_script_hash(hash))
                    }
                    Request::OutpointGetStatus { outpoint, .. }
                    | Request::OutpointSubscribe { outpoint, .. }
                    | Request::OutpointUnsubscribe(outpoint) => Value::Object(vec![
                        (
                            String::from("tx_hash"),
                            Value::String(crate::chain::hash_display(outpoint.txid).to_string()),
                        ),
                        (
                            String::from("txout_idx"),
                            Value::unsigned(u64::from(outpoint.vout)),
                        ),
                    ]),
                    Request::TransactionGet { txid, .. }
                    | Request::TransactionGetMerkle { txid, .. } => {
                        Value::String(crate::chain::hash_display(txid).to_string())
                    }
                    Request::TransactionBroadcast(tx) => {
                        Value::String(crate::chain::hash_display(tx.txid()).to_string())
                    }
                    Request::TransactionBroadcastPackage { package, verbose } => {
                        Value::Object(vec![
                            (
                                String::from("count"),
                                Value::unsigned(usize_to_u64(package.into_vec().len())),
                            ),
                            (String::from("verbose"), Value::Bool(verbose)),
                        ])
                    }
                    Request::TransactionTestMempoolAccept { package } => {
                        Value::unsigned(usize_to_u64(package.into_vec().len()))
                    }
                    _ => Value::Null,
                };
                let encoded = encode_result_response(id, &preview, RESPONSE_BYTES_MAX);
                assert!(encoded.len() <= RESPONSE_BYTES_MAX);
            }
            Err((id, error)) => {
                let encoded = error_response(id, error.code, &error.message, RESPONSE_BYTES_MAX);
                assert_eq!(
                    encoded.len(),
                    error_response_len(id, error.code, &error.message, RESPONSE_BYTES_MAX)
                );
                assert!(encoded.len() <= RESPONSE_BYTES_MAX);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    use super::*;

    fn test_clock() -> u64 {
        1_700_000_000
    }

    async fn send_rpc(
        reader: &mut tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
        writer: &mut tokio::net::tcp::OwnedWriteHalf,
        request: &str,
    ) -> Value {
        writer.write_all(request.as_bytes()).await.unwrap();
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();
        read_rpc_line(reader).await
    }

    async fn read_rpc_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Value {
        let mut line = String::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_line(&mut line),
        )
        .await
        .expect("electrum read timed out")
        .unwrap();
        assert!(read > 0, "electrum stream closed unexpectedly");
        crate::json::parse(line.trim_end().as_bytes()).unwrap()
    }

    fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
        let Value::Object(fields) = value else {
            panic!("expected JSON object, got {value:?}");
        };
        find_field(fields, key).unwrap_or_else(|| panic!("missing field {key} in {value:?}"))
    }

    #[test]
    fn protocol_version_negotiation_handles_strings_patches_and_ranges() {
        let v140 = ProtocolVersion::from_supported((1, 4, 0)).unwrap();
        let v142 = ProtocolVersion::from_supported((1, 4, 2)).unwrap();
        let v150 = ProtocolVersion::from_supported((1, 5, 0)).unwrap();
        let v160 = ProtocolVersion::from_supported((1, 6, 0)).unwrap();
        let v170 = ProtocolVersion::from_supported((1, 7, 0)).unwrap();

        assert_eq!(ProtocolVersion::MIN.format(), PROTOCOL_VERSION_MIN);
        assert_eq!(ProtocolVersion::MAX.format(), PROTOCOL_VERSION_MAX);
        assert!(!v140.uses_headers_array());
        assert!(!v142.uses_headers_array());
        assert!(!v150.uses_headers_array());
        assert!(v160.uses_headers_array());
        assert!(v170.uses_headers_array());
        assert_eq!(ProtocolVersion::from_supported((1, 3, 9)), None);
        assert_eq!(ProtocolVersion::from_supported((1, 7, 1)), None);

        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.4"))),
            Some(v140)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.4.0"))),
            Some(v140)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.4.2"))),
            Some(v142)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.5"))),
            Some(v150)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.6"))),
            Some(v160)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.7"))),
            Some(v170)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.2")),
                Value::String(String::from("1.4")),
            ])),
            Some(v140)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.4")),
                Value::String(String::from("1.4.2")),
            ])),
            Some(v142)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.4")),
                Value::String(String::from("1.6")),
            ])),
            Some(v160)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.4")),
                Value::String(String::from("1.7")),
            ])),
            Some(v170)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.5")),
                Value::String(String::from("1.9")),
            ])),
            Some(v170)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.2")),
                Value::String(String::from("1.9")),
            ])),
            Some(v170)
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.3"))),
            None
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.7.1"))),
            None
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("1.9"))),
            None
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::String(String::from("+1.4"))),
            None
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.8")),
                Value::String(String::from("1.9")),
            ])),
            None
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.2")),
                Value::String(String::from("1.3.9")),
            ])),
            None
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![
                Value::String(String::from("1.4.2")),
                Value::String(String::from("1.2")),
            ])),
            None
        );
        assert_eq!(
            ProtocolVersion::negotiate(&Value::Array(vec![Value::String(String::from("1.4"))])),
            None
        );

        assert_eq!(v140.format(), "1.4");
        assert_eq!(v142.format(), "1.4.2");
        assert_eq!(v160.format(), "1.6");

        let mut negotiation = ProtocolNegotiation::default();
        assert_eq!(negotiation.active(), v140);
        assert_eq!(negotiation.negotiate(v160).unwrap(), v160);
        assert_eq!(negotiation.active(), v160);
        assert_eq!(negotiation.negotiate(v140).unwrap_err().code, ERR_ELECTRUM);
        assert_eq!(negotiation.active(), v160);

        assert!(matches!(
            parse_method_request("server.version", &[]),
            Ok(Request::ServerVersion { protocol_version }) if protocol_version == v140
        ));
        assert!(matches!(
            parse_method_request("server.version", &[Value::String(String::from("wallet"))]),
            Ok(Request::ServerVersion { protocol_version }) if protocol_version == v140
        ));
        assert!(matches!(
            parse_method_request(
                "server.version",
                &[
                    Value::String(String::from("wallet")),
                    Value::Array(vec![
                        Value::String(String::from("1.4")),
                        Value::String(String::from("1.6")),
                    ]),
                    Value::String(String::from("extra")),
                    Value::integer(7),
                ]
            ),
            Ok(Request::ServerVersion { protocol_version }) if protocol_version == v160
        ));
        assert_eq!(
            parse_method_request("server.version", &[Value::integer(1)])
                .unwrap_err()
                .code,
            ERR_INVALID_PARAMS
        );

        assert!(matches!(
            parse_method_request("blockchain.estimatefee", &[Value::integer(6)]),
            Ok(Request::EstimateFee {
                target: 6,
                mode: crate::fee_estimator::Mode::Economical,
            })
        ));
        assert!(matches!(
            parse_method_request("blockchain.estimatefee", &[Value::integer(6), Value::Null]),
            Ok(Request::EstimateFee {
                target: 6,
                mode: crate::fee_estimator::Mode::Economical,
            })
        ));
        assert!(matches!(
            parse_method_request(
                "blockchain.estimatefee",
                &[Value::integer(6), Value::String(String::from("ECONOMICAL"))]
            ),
            Ok(Request::EstimateFee {
                target: 6,
                mode: crate::fee_estimator::Mode::Economical,
            })
        ));
        assert!(matches!(
            parse_method_request(
                "blockchain.estimatefee",
                &[Value::integer(6), Value::String(String::from("economical"))]
            ),
            Ok(Request::EstimateFee {
                target: 6,
                mode: crate::fee_estimator::Mode::Economical,
            })
        ));
        assert!(matches!(
            parse_method_request(
                "blockchain.estimatefee",
                &[
                    Value::integer(6),
                    Value::String(String::from("CONSERVATIVE"))
                ]
            ),
            Ok(Request::EstimateFee {
                target: 6,
                mode: crate::fee_estimator::Mode::Conservative,
            })
        ));
        assert!(matches!(
            parse_method_request(
                "blockchain.estimatefee",
                &[
                    Value::integer(6),
                    Value::String(String::from("conservative"))
                ]
            ),
            Ok(Request::EstimateFee {
                target: 6,
                mode: crate::fee_estimator::Mode::Conservative,
            })
        ));
        assert_eq!(
            parse_method_request(
                "blockchain.estimatefee",
                &[Value::integer(6), Value::String(String::from("INVALID"))]
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.estimatefee",
                &[Value::integer(6), Value::integer(1)]
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.estimatefee",
                &[
                    Value::integer(6),
                    Value::String(String::from("ECONOMICAL")),
                    Value::String(String::from("extra")),
                ]
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );

        assert!(matches!(
            parse_method_request("mempool.get_info", &[]),
            Ok(Request::MempoolGetInfo)
        ));
        assert_eq!(
            parse_method_request("mempool.get_info", &[Value::integer(1)])
                .unwrap_err()
                .code,
            ERR_INVALID_PARAMS
        );
    }

    #[test]
    fn sort_mempool_txs_uses_canonical_electrum_1_6_display_txid_order() {
        let mut display_low_bytes = [0u8; 32];
        display_low_bytes[0] = 0xff;
        display_low_bytes[31] = 0x01;
        let display_low = bitcoin_hashes::sha256d::Hash::from_byte_array(display_low_bytes);

        let mut display_high_bytes = [0u8; 32];
        display_high_bytes[0] = 0x00;
        display_high_bytes[31] = 0x02;
        let display_high = bitcoin_hashes::sha256d::Hash::from_byte_array(display_high_bytes);

        assert!(display_low > display_high);
        assert!(
            crate::chain::hash_display(display_low).to_string()
                < crate::chain::hash_display(display_high).to_string()
        );

        let child_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x00; 32]);
        let mut entries = vec![
            crate::mempool::ScriptHashTx {
                txid: child_txid,
                fee_sats: 100,
                has_unconfirmed_parent: true,
                outputs: Vec::new(),
                spent_inputs: Vec::new(),
            },
            crate::mempool::ScriptHashTx {
                txid: display_high,
                fee_sats: 200,
                has_unconfirmed_parent: false,
                outputs: Vec::new(),
                spent_inputs: Vec::new(),
            },
            crate::mempool::ScriptHashTx {
                txid: display_low,
                fee_sats: 300,
                has_unconfirmed_parent: false,
                outputs: Vec::new(),
                spent_inputs: Vec::new(),
            },
        ];

        sort_mempool_txs(&mut entries);
        assert_eq!(entries[0].txid, display_low);
        assert_eq!(entries[1].txid, display_high);
        assert_eq!(entries[2].txid, child_txid);
    }

    #[test]
    fn error_response_bounds_oversized_ids() {
        let huge_id = Value::String("x".repeat(512));
        let huge_req_id = RequestId::from_value(&huge_id).unwrap();
        let encoded = error_response(huge_req_id, ERR_INVALID_REQUEST, "too big", 256);
        assert_eq!(
            encoded.len(),
            error_response_len(huge_req_id, ERR_INVALID_REQUEST, "too big", 256)
        );
        assert!(encoded.len() <= 256, "len={}", encoded.len());
        let parsed = crate::json::parse(encoded.as_bytes()).unwrap();
        assert!(field(&parsed, "id").is_null());
        assert_eq!(
            field(field(&parsed, "error"), "code").as_i64(),
            Some(ERR_INVALID_REQUEST)
        );
        assert_eq!(
            field(field(&parsed, "error"), "message").as_str(),
            Some("too big")
        );
    }

    #[test]
    fn error_response_bounds_oversized_messages() {
        let huge_message = "m".repeat(512);
        let one_value = Value::integer(1);
        let one_id = RequestId::from_value(&one_value).unwrap();
        let encoded = error_response(
            one_id,
            ERR_METHOD_NOT_FOUND,
            &huge_message,
            RESPONSE_BYTES_MIN,
        );
        assert_eq!(
            encoded.len(),
            error_response_len(
                one_id,
                ERR_METHOD_NOT_FOUND,
                &huge_message,
                RESPONSE_BYTES_MIN
            )
        );
        assert!(encoded.len() <= RESPONSE_BYTES_MIN, "len={}", encoded.len());
        let parsed = crate::json::parse(encoded.as_bytes()).unwrap();
        assert_eq!(field(&parsed, "id").as_i64(), Some(1));
        assert_eq!(
            field(field(&parsed, "error"), "code").as_i64(),
            Some(ERR_METHOD_NOT_FOUND)
        );
        assert_eq!(
            field(field(&parsed, "error"), "message").as_str(),
            Some(ERROR_RESPONSE_OVERSIZED_MESSAGE)
        );

        let null_id_oversized = error_response(
            RequestId::Null,
            ERR_METHOD_NOT_FOUND,
            &huge_message,
            RESPONSE_BYTES_MIN,
        );
        assert_eq!(
            null_id_oversized.len(),
            error_response_len(
                RequestId::Null,
                ERR_METHOD_NOT_FOUND,
                &huge_message,
                RESPONSE_BYTES_MIN
            )
        );
        assert!(
            null_id_oversized.len() <= RESPONSE_BYTES_MIN,
            "len={}",
            null_id_oversized.len()
        );
        let parsed_null = crate::json::parse(null_id_oversized.as_bytes()).unwrap();
        assert!(field(&parsed_null, "id").is_null());
        assert_eq!(
            field(field(&parsed_null, "error"), "code").as_i64(),
            Some(ERR_METHOD_NOT_FOUND)
        );
        assert_eq!(
            field(field(&parsed_null, "error"), "message").as_str(),
            Some(ERROR_RESPONSE_OVERSIZED_MESSAGE)
        );

        let medium_id = Value::String("i".repeat(50));
        let medium_req_id = RequestId::from_value(&medium_id).unwrap();
        let medium_message = "m".repeat(60);
        let borderline = error_response(medium_req_id, ERR_METHOD_NOT_FOUND, &medium_message, 160);
        assert_eq!(
            borderline.len(),
            error_response_len(medium_req_id, ERR_METHOD_NOT_FOUND, &medium_message, 160)
        );
        assert!(borderline.len() <= 160, "len={}", borderline.len());
        let parsed_borderline = crate::json::parse(borderline.as_bytes()).unwrap();
        assert_eq!(field(&parsed_borderline, "id"), &medium_id);
        assert_eq!(
            field(field(&parsed_borderline, "error"), "code").as_i64(),
            Some(ERR_METHOD_NOT_FOUND)
        );
        assert_eq!(
            field(field(&parsed_borderline, "error"), "message").as_str(),
            Some(ERROR_RESPONSE_OVERSIZED_MESSAGE)
        );

        let huge_id = Value::String("x".repeat(512));
        let huge_req_id = RequestId::from_value(&huge_id).unwrap();
        let both_oversized =
            error_response(huge_req_id, i64::MIN, &huge_message, RESPONSE_BYTES_MIN);
        assert_eq!(
            both_oversized.len(),
            error_response_len(huge_req_id, i64::MIN, &huge_message, RESPONSE_BYTES_MIN)
        );
        assert_eq!(both_oversized.len(), STATIC_ERROR_ENVELOPE_BYTES_MAX);
        assert!(
            both_oversized.len() <= RESPONSE_BYTES_MIN,
            "len={}",
            both_oversized.len()
        );
        let parsed_both = crate::json::parse(both_oversized.as_bytes()).unwrap();
        assert!(field(&parsed_both, "id").is_null());
        assert_eq!(
            field(field(&parsed_both, "error"), "code").as_i64(),
            Some(i64::MIN)
        );
        assert_eq!(
            field(field(&parsed_both, "error"), "message").as_str(),
            Some(ERROR_RESPONSE_OVERSIZED_MESSAGE)
        );
    }

    #[test]
    fn handle_request_line_bounds_oversized_unknown_method() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let server = Server::new(handle, test_clock);
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;

            let mut line = Vec::with_capacity(700_064);
            line.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"method":""#);
            line.resize(line.len() + 700_000, 0x7f);
            line.extend_from_slice(br#"","params":[]}"#);

            let encoded = handle_request_line(&server, &mut state, &mut deltas_rx, &line).await;
            assert!(encoded.len() <= RESPONSE_BYTES_MAX, "len={}", encoded.len());
            let parsed = crate::json::parse(encoded.as_bytes()).unwrap();
            assert_eq!(field(&parsed, "id").as_i64(), Some(1));
            assert_eq!(
                field(field(&parsed, "error"), "code").as_i64(),
                Some(ERR_METHOD_NOT_FOUND)
            );
            let expected_message = format!(
                "unknown method: {}...",
                "\x7f".repeat(UNKNOWN_METHOD_NAME_BYTES_MAX)
            );
            assert_eq!(
                field(field(&parsed, "error"), "message").as_str(),
                Some(expected_message.as_str())
            );

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn fee_histogram_merges_bins_descending_and_deduplicates_equal_rates() {
        let entries = vec![(1000, 100), (200, 100), (500, 100), (600_000, 60_000)];
        let histogram = build_fee_histogram(&entries);
        assert_eq!(histogram.len(), 2);
        assert_eq!(histogram[0].1, 60_000);
        assert!((histogram[0].0 - 10.0).abs() < 1e-6);
        assert_eq!(histogram[1].1, 300);
        assert!((histogram[1].0 - 2.0).abs() < 1e-6);

        let same_rate = vec![(50_000, 50_000), (50_000, 50_000)];
        let merged = build_fee_histogram(&same_rate);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].1, 100_000);
        assert!((merged[0].0 - 1.0).abs() < 1e-6);
    }

    #[test]
    fn electrum_server_serves_core_methods_batching_pipelining_and_limits() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock).with_limits(16, 2, 1024 * 1024);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let version = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":1,"method":"server.version","params":["wallet",["1.4","1.4.2"]]}"#,
            )
            .await;
            assert_eq!(
                field(&version, "result"),
                &Value::Array(vec![
                    Value::String(String::from(SERVER_VERSION)),
                    Value::String(String::from("1.4.2")),
                ])
            );

            let bad_version = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":2,"method":"server.version","params":["wallet","1.9"]}"#,
            )
            .await;
            assert_eq!(
                field(field(&bad_version, "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );

            let ping = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":3,"method":"server.ping","params":[]}"#,
            )
            .await;
            assert!(field(&ping, "result").is_null());

            let features = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":4,"method":"server.features","params":[]}"#,
            )
            .await;
            let features_result = field(&features, "result");
            assert_eq!(
                field(features_result, "hash_function").as_str(),
                Some("sha256")
            );
            assert_eq!(field(features_result, "protocol_min").as_str(), Some("1.4"));
            assert_eq!(field(features_result, "protocol_max").as_str(), Some("1.7"));

            let sub_headers = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":5,"method":"blockchain.headers.subscribe","params":[]}"#,
            )
            .await;
            let header_res = field(&sub_headers, "result");
            assert_eq!(field(header_res, "height").as_i64(), Some(0));
            assert_eq!(field(header_res, "hex").as_str().unwrap().len(), 160);

            let header0 = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":6,"method":"blockchain.block.header","params":[0]}"#,
            )
            .await;
            assert_eq!(field(&header0, "result"), field(header_res, "hex"));

            let headers = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":7,"method":"blockchain.block.headers","params":[0,10]}"#,
            )
            .await;
            assert_eq!(field(field(&headers, "result"), "count").as_i64(), Some(1));
            assert_eq!(field(field(&headers, "result"), "max").as_i64(), Some(2016));

            let relayfee = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":8,"method":"blockchain.relayfee","params":[]}"#,
            )
            .await;
            assert_eq!(
                field(&relayfee, "result"),
                &Value::btc_amount(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB as i64)
            );

            let estimate = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":9,"method":"blockchain.estimatefee","params":[6]}"#,
            )
            .await;
            assert_eq!(field(&estimate, "result").as_i64(), Some(-1));

            let histogram = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":10,"method":"mempool.get_fee_histogram","params":[]}"#,
            )
            .await;
            assert_eq!(field(&histogram, "result"), &Value::Array(Vec::new()));

            let sh1 = "00".repeat(32);
            let sh2 = "11".repeat(32);
            let sh3 = "22".repeat(32);
            let sub1 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":11,"method":"blockchain.scripthash.subscribe","params":["{sh1}"]}}"#
                ),
            )
            .await;
            assert!(field(&sub1, "result").is_null());
            let sub2 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":12,"method":"blockchain.scripthash.subscribe","params":["{sh2}"]}}"#
                ),
            )
            .await;
            assert!(field(&sub2, "result").is_null());
            let sub3 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":13,"method":"blockchain.scripthash.subscribe","params":["{sh3}"]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(field(&sub3, "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );

            let batch = send_rpc(
                &mut reader,
                &mut writer,
                r#"[{"jsonrpc":"2.0","id":14,"method":"server.ping","params":[]},{"jsonrpc":"2.0","id":15,"method":"blockchain.relayfee","params":[]}]"#,
            )
            .await;
            let Value::Array(ref batch_items) = batch else {
                panic!("expected batch array");
            };
            assert_eq!(batch_items.len(), 2);

            let empty_batch = send_rpc(&mut reader, &mut writer, "[]").await;
            assert_eq!(
                field(field(&empty_batch, "error"), "code").as_i64(),
                Some(ERR_INVALID_REQUEST)
            );

            let pipelined = concat!(
                r#"{"jsonrpc":"2.0","id":16,"method":"server.ping","params":[]}"#,
                "\r\n",
                r#"{"jsonrpc":"2.0","id":17,"method":"server.ping","params":[]}"#,
                "\r\n"
            );
            writer.write_all(pipelined.as_bytes()).await.unwrap();
            writer.flush().await.unwrap();
            for expected_id in [16, 17] {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let parsed = crate::json::parse(line.trim_end().as_bytes()).unwrap();
                assert_eq!(field(&parsed, "id").as_i64(), Some(expected_id));
                assert!(field(&parsed, "result").is_null());
            }

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out with active client")
                .unwrap();
            drop(reader);
            drop(writer);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    fn test_transaction(seed: u8) -> crate::transaction::Transaction {
        crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([seed; 32]),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 1000,
                script_pubkey: vec![
                    0x00, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            }],
            0,
        )
        .unwrap()
    }

    #[test]
    fn broadcast_package_parser_validates_params_and_transactions() {
        let mut raw = Vec::new();
        let tx = test_transaction(1);
        tx.encode(&mut raw);
        let valid_hex = hex_lower(&raw);

        let parsed = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[Value::Array(vec![Value::String(valid_hex.clone())])],
        )
        .unwrap();
        let Request::TransactionBroadcastPackage { package, verbose } = parsed else {
            panic!("expected TransactionBroadcastPackage");
        };
        let transactions = package.into_vec();
        assert_eq!(transactions.len(), 1);
        assert_eq!(transactions[0].txid(), tx.txid());
        assert!(!verbose);

        let parsed_verbose = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[
                Value::Array(vec![
                    Value::String(valid_hex.clone());
                    crate::mempool_accept::PACKAGE_COUNT_MAX
                ]),
                Value::Bool(true),
            ],
        )
        .unwrap();
        let Request::TransactionBroadcastPackage { package, verbose } = parsed_verbose else {
            panic!("expected TransactionBroadcastPackage");
        };
        assert_eq!(
            package.into_vec().len(),
            crate::mempool_accept::PACKAGE_COUNT_MAX
        );
        assert!(verbose);

        let missing =
            parse_method_request("blockchain.transaction.broadcast_package", &[]).unwrap_err();
        assert_eq!(missing.code, ERR_INVALID_PARAMS);

        let too_many_params = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[
                Value::Array(vec![Value::String(valid_hex.clone())]),
                Value::Bool(false),
                Value::Null,
            ],
        )
        .unwrap_err();
        assert_eq!(too_many_params.code, ERR_INVALID_PARAMS);

        let not_array = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[Value::String(valid_hex.clone())],
        )
        .unwrap_err();
        assert_eq!(not_array.code, ERR_INVALID_PARAMS);

        let empty = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[Value::Array(Vec::new())],
        )
        .unwrap_err();
        assert_eq!(empty.code, ERR_INVALID_PARAMS);

        let oversized = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[Value::Array(vec![
                Value::String(valid_hex.clone());
                crate::mempool_accept::PACKAGE_COUNT_MAX
                    + 1
            ])],
        )
        .unwrap_err();
        assert_eq!(oversized.code, ERR_INVALID_PARAMS);

        let bad_verbose = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[
                Value::Array(vec![Value::String(valid_hex.clone())]),
                Value::String(String::from("true")),
            ],
        )
        .unwrap_err();
        assert_eq!(bad_verbose.code, ERR_INVALID_PARAMS);

        let non_string_item = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[Value::Array(vec![Value::unsigned(1)])],
        )
        .unwrap_err();
        assert_eq!(non_string_item.code, ERR_INVALID_PARAMS);
        assert!(non_string_item.message.contains("raw_txs[0]"));

        let bad_hex = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[Value::Array(vec![
                Value::String(valid_hex.clone()),
                Value::String(String::from("zz")),
            ])],
        )
        .unwrap_err();
        assert_eq!(bad_hex.code, ERR_INVALID_PARAMS);
        assert!(bad_hex.message.contains("raw_txs[1]"));

        let bad_tx = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[Value::Array(vec![Value::String(String::from("00"))])],
        )
        .unwrap_err();
        assert_eq!(bad_tx.code, ERR_ELECTRUM);
        assert!(bad_tx.message.contains("raw_txs[0]"));

        let trailing = parse_method_request(
            "blockchain.transaction.broadcast_package",
            &[Value::Array(vec![Value::String(format!("{valid_hex}00"))])],
        )
        .unwrap_err();
        assert_eq!(trailing.code, ERR_ELECTRUM);
        assert!(trailing.message.contains("raw_txs[0]"));
    }

    #[test]
    fn package_compact_json_formats_success_rejections_and_invalid() {
        let txid1 = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11u8; 32]);
        let wtxid1 = bitcoin_hashes::sha256d::Hash::from_byte_array([0x12u8; 32]);
        let txid2 = bitcoin_hashes::sha256d::Hash::from_byte_array([0x21u8; 32]);
        let wtxid2 = bitcoin_hashes::sha256d::Hash::from_byte_array([0x22u8; 32]);

        let success = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![crate::mempool_accept::PackageTxResult {
                txid: txid1,
                wtxid: wtxid1,
                outcome: crate::mempool_accept::PackageTxOutcome::AlreadyInMempoolOtherWitness {
                    other_wtxid: wtxid2,
                },
            }],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        let compact_ok = package_compact_json(&success);
        assert_eq!(
            compact_ok,
            Value::Object(vec![(String::from("success"), Value::Bool(true))])
        );

        let fee_too_high = crate::mempool_accept::FeeTooHigh::check_modified(
            crate::mempool_accept::Tested {
                fee: crate::transaction::Amount::from_satoshis(50_000).unwrap(),
                modified_fee_sats: 50_000,
                virtual_size: 100,
            },
            std::num::NonZeroU64::new(100_000),
        )
        .unwrap_err();
        let rejected = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: txid1,
                    wtxid: wtxid1,
                    outcome:
                        crate::mempool_accept::PackageTxOutcome::AlreadyInMempoolOtherWitness {
                            other_wtxid: wtxid2,
                        },
                },
                crate::mempool_accept::PackageTxResult {
                    txid: txid2,
                    wtxid: wtxid2,
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::FeeTooHigh(fee_too_high),
                    ),
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        let compact_rejected = package_compact_json(&rejected);
        assert_eq!(field(&compact_rejected, "success"), &Value::Bool(false));
        let Value::Array(errors) = field(&compact_rejected, "errors") else {
            panic!("expected errors array");
        };
        assert_eq!(errors.len(), 1);
        assert_eq!(
            field(&errors[0], "error"),
            &Value::String(String::from(
                "Fee rate 0.00500000 BTC/kvB exceeds maximum configured by user (maxfeerate: 0.00100000 BTC/kvB)"
            ))
        );
        assert_eq!(
            field(&errors[0], "txid"),
            &Value::String(crate::chain::hash_display(txid2).to_string())
        );

        let invalid = crate::mempool_accept::PackageResult::Invalid {
            error: crate::mempool_accept::PackageError::NotSorted,
            submitted: Vec::new(),
        };
        let compact_invalid = package_compact_json(&invalid);
        assert_eq!(
            compact_invalid,
            Value::Object(vec![(String::from("success"), Value::Bool(false))])
        );
    }

    #[test]
    fn electrum_server_serves_broadcast_package_compact_verbose_and_errors() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let tx = test_transaction(0x33);
            let txid_str = crate::chain::hash_display(tx.txid()).to_string();
            let wtxid_str = crate::chain::hash_display(tx.wtxid()).to_string();
            let mut raw = Vec::new();
            tx.encode(&mut raw);
            let raw_hex = hex_lower(&raw);

            let compact = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"blockchain.transaction.broadcast_package","params":[["{raw_hex}"]]}}"#
                ),
            )
            .await;
            let compact_res = field(&compact, "result");
            assert_eq!(field(compact_res, "success"), &Value::Bool(false));
            let Value::Array(errors) = field(compact_res, "errors") else {
                panic!("expected errors array");
            };
            assert_eq!(errors.len(), 1);
            assert_eq!(field(&errors[0], "txid").as_str(), Some(txid_str.as_str()));
            assert!(!field(&errors[0], "error").as_str().unwrap().is_empty());

            let verbose = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"blockchain.transaction.broadcast_package","params":[["{raw_hex}"],true]}}"#
                ),
            )
            .await;
            let verbose_res = field(&verbose, "result");
            assert_eq!(
                field(verbose_res, "package_msg").as_str(),
                Some("transaction failed")
            );
            let tx_results = field(verbose_res, "tx-results");
            let entry = field(tx_results, &wtxid_str);
            assert_eq!(field(entry, "txid").as_str(), Some(txid_str.as_str()));
            assert!(!field(entry, "error").as_str().unwrap().is_empty());

            let empty = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":3,"method":"blockchain.transaction.broadcast_package","params":[[]]}"#,
            )
            .await;
            assert_eq!(
                field(field(&empty, "error"), "code").as_i64(),
                Some(ERR_INVALID_PARAMS)
            );

            let bad_hex = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":4,"method":"blockchain.transaction.broadcast_package","params":[["zz"]]}"#,
            )
            .await;
            assert_eq!(
                field(field(&bad_hex, "error"), "code").as_i64(),
                Some(ERR_INVALID_PARAMS)
            );

            let duplicate_compact = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":5,"method":"blockchain.transaction.broadcast_package","params":[["{raw_hex}","{raw_hex}"]]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(&duplicate_compact, "result"),
                &Value::Object(vec![(String::from("success"), Value::Bool(false))])
            );

            let duplicate_verbose = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":6,"method":"blockchain.transaction.broadcast_package","params":[["{raw_hex}","{raw_hex}"],true]}}"#
                ),
            )
            .await;
            let duplicate_verbose_res = field(&duplicate_verbose, "result");
            assert_eq!(
                field(duplicate_verbose_res, "package_msg").as_str(),
                Some("package-contains-duplicates")
            );
            let duplicate_entry = field(field(duplicate_verbose_res, "tx-results"), &wtxid_str);
            assert_eq!(
                field(duplicate_entry, "txid").as_str(),
                Some(txid_str.as_str())
            );
            assert_eq!(
                field(duplicate_entry, "error").as_str(),
                Some("package-not-validated")
            );
            assert_eq!(
                field(duplicate_verbose_res, "replaced-transactions"),
                &Value::Array(Vec::new())
            );

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out with active client")
                .unwrap();
            drop(reader);
            drop(writer);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn electrum_server_enforces_batch_request_limits_and_response_size_cap() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let ping_batch = |count: usize| -> String {
                let mut out = String::with_capacity(count * 36 + 2);
                out.push('[');
                for id in 0..count {
                    if id > 0 {
                        out.push(',');
                    }
                    write!(out, r#"{{"id":{id},"method":"server.ping"}}"#)
                        .expect("writing to String is infallible");
                }
                out.push(']');
                out
            };

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let above_legacy_cap = send_rpc(&mut reader, &mut writer, &ping_batch(65)).await;
            let Value::Array(ref items_65) = above_legacy_cap else {
                panic!("expected batch array for 65 items");
            };
            assert_eq!(items_65.len(), 65);
            assert_eq!(field(&items_65[64], "id").as_i64(), Some(64));
            assert!(field(&items_65[64], "result").is_null());

            let at_max = send_rpc(&mut reader, &mut writer, &ping_batch(BATCH_REQUESTS_MAX)).await;
            let Value::Array(ref items_max) = at_max else {
                panic!("expected batch array at BATCH_REQUESTS_MAX");
            };
            assert_eq!(items_max.len(), BATCH_REQUESTS_MAX);
            assert_eq!(
                field(&items_max[BATCH_REQUESTS_MAX - 1], "id").as_i64(),
                Some(
                    i64::try_from(BATCH_REQUESTS_MAX - 1).expect("batch request index fits in i64")
                )
            );
            assert!(field(&items_max[BATCH_REQUESTS_MAX - 1], "result").is_null());

            let over_max = send_rpc(
                &mut reader,
                &mut writer,
                &ping_batch(BATCH_REQUESTS_MAX + 1),
            )
            .await;
            assert_eq!(
                field(field(&over_max, "error"), "code").as_i64(),
                Some(ERR_INVALID_REQUEST)
            );
            assert_eq!(
                field(field(&over_max, "error"), "message").as_str(),
                Some("batch exceeds maximum length (max 4096 requests)")
            );

            shutdown_tx
                .send(true)
                .expect("server is listening for shutdown");
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            drop(reader);
            drop(writer);

            let (small_listener, small_bound) = listen(addr).unwrap();
            let (small_shutdown_tx, small_shutdown_rx) = tokio::sync::watch::channel(false);
            let small_server = Server::new(handle.clone(), test_clock).with_limits(16, 16, 512);
            let small_serve_task =
                tokio::task::spawn_local(small_server.serve(small_listener, small_shutdown_rx));

            let small_stream = tokio::net::TcpStream::connect(small_bound).await.unwrap();
            let (small_read_half, mut small_writer) = small_stream.into_split();
            let mut small_reader = tokio::io::BufReader::new(small_read_half);

            let oversized_response =
                send_rpc(&mut small_reader, &mut small_writer, &ping_batch(20)).await;
            assert_eq!(
                field(field(&oversized_response, "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );
            assert_eq!(
                field(field(&oversized_response, "error"), "message").as_str(),
                Some("response exceeds maximum size (max 512 bytes)")
            );

            small_shutdown_tx
                .send(true)
                .expect("small server is listening for shutdown");
            tokio::time::timeout(std::time::Duration::from_secs(2), small_serve_task)
                .await
                .expect("small server shutdown timed out")
                .unwrap();
            drop(small_reader);
            drop(small_writer);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn fuzz_entrypoint_handles_arbitrary_inputs() {
        fuzz::electrum(b"");
        fuzz::electrum(b"not json\n");
        fuzz::electrum(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.version\",\"params\":[\"c\",[\"1.4\",\"1.6\"],\"extra\"]}\n",
        );
        fuzz::electrum(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"mempool.get_info\",\"params\":[]}\n",
        );
        fuzz::electrum(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"blockchain.estimatefee\",\"params\":[6,\"conservative\"]}\n",
        );
        fuzz::electrum(
            b"[{\"id\":1,\"method\":\"blockchain.scripthash.get_history\",\"params\":[\"abcd\"]}]\n",
        );
        fuzz::electrum(
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"blockchain.transaction.broadcast_package\",\"params\":[[\"00\"],true]}\n",
        );
        let mut raw = Vec::new();
        test_transaction(1).encode(&mut raw);
        let valid_hex = hex_lower(&raw);
        let valid_pkg = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"blockchain.transaction.broadcast_package\",\"params\":[[\"{valid_hex}\"],true]}}\n"
        );
        fuzz::electrum(valid_pkg.as_bytes());
    }

    #[test]
    fn electrum_listen_enables_tcp_keepalive() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async {
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let _client = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            let accepted = tokio::net::TcpSocket::from_std_stream(accepted.into_std().unwrap());
            assert!(accepted.keepalive().unwrap());
        });
    }

    #[test]
    fn electrum_silent_unsubscribed_connection_times_out() {
        use tokio::io::AsyncReadExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let start = tokio::time::Instant::now();
            let mut client = tokio::net::TcpStream::connect(bound).await.unwrap();
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            tokio::time::pause();
            assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
            assert!(start.elapsed() >= IDLE_TIMEOUT_UNSUBSCRIBED);
            assert!(start.elapsed() < IDLE_TIMEOUT_UNSUBSCRIBED * 2);

            tokio::time::resume();
            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn electrum_partial_and_whitespace_lines_do_not_extend_idle_timeout() {
        use tokio::io::AsyncReadExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);
            let start = tokio::time::Instant::now();
            let ping = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":1,"method":"server.ping","params":[]}"#,
            )
            .await;
            assert!(field(&ping, "result").is_null());
            tokio::time::pause();

            tokio::time::advance(IDLE_TIMEOUT_UNSUBSCRIBED / 3).await;
            writer.write_all(b"   \r\n").await.unwrap();
            writer.flush().await.unwrap();
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }

            tokio::time::advance(IDLE_TIMEOUT_UNSUBSCRIBED / 3).await;
            writer.write_all(br#"{"jsonrpc":"2.0""#).await.unwrap();
            writer.flush().await.unwrap();
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }

            assert_eq!(reader.read(&mut [0u8; 1]).await.unwrap(), 0);
            assert!(start.elapsed() >= IDLE_TIMEOUT_UNSUBSCRIBED);
            assert!(
                start.elapsed() < IDLE_TIMEOUT_UNSUBSCRIBED + std::time::Duration::from_secs(5)
            );

            tokio::time::resume();
            drop(reader);
            drop(writer);
            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn electrum_idle_connections_release_slots_for_next_client() {
        use tokio::io::AsyncReadExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let mut idle_clients = Vec::with_capacity(CONNECTIONS_MAX);
            for _ in 0..CONNECTIONS_MAX {
                idle_clients.push(tokio::net::TcpStream::connect(bound).await.unwrap());
            }
            for _ in 0..256 {
                tokio::task::yield_now().await;
            }

            let mut saturated = tokio::net::TcpStream::connect(bound).await.unwrap();
            let saturated_closed = match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                saturated.read(&mut [0u8; 1]),
            )
            .await
            .expect("saturated connection drop timed out")
            {
                Ok(0) => true,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    true
                }
                other => panic!("expected 65th connection to be dropped, got {other:?}"),
            };
            assert!(saturated_closed);

            tokio::time::pause();
            for client in &mut idle_clients {
                assert_eq!(client.read(&mut [0u8; 1]).await.unwrap(), 0);
            }
            tokio::time::resume();
            drop(idle_clients);
            for _ in 0..64 {
                tokio::task::yield_now().await;
            }

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);
            let version = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":1,"method":"server.version","params":["verify","1.4"]}"#,
            )
            .await;
            assert_eq!(
                field(&version, "result"),
                &Value::Array(vec![
                    Value::String(String::from(SERVER_VERSION)),
                    Value::String(String::from(PROTOCOL_VERSION_MIN)),
                ])
            );

            drop(reader);
            drop(writer);
            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn electrum_subscribed_connection_uses_longer_timeout_and_resets_on_ping_and_unsubscribe() {
        use tokio::io::AsyncReadExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream_a = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_a, mut writer_a) = stream_a.into_split();
            let mut reader_a = tokio::io::BufReader::new(read_a);

            let stream_b = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_b, mut writer_b) = stream_b.into_split();
            let mut reader_b = tokio::io::BufReader::new(read_b);

            let sh = "00".repeat(32);
            let sub_a = send_rpc(
                &mut reader_a,
                &mut writer_a,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"blockchain.scripthash.subscribe","params":["{sh}"]}}"#
                ),
            )
            .await;
            assert!(field(&sub_a, "result").is_null());

            let sub_b = send_rpc(
                &mut reader_b,
                &mut writer_b,
                r#"{"jsonrpc":"2.0","id":1,"method":"blockchain.headers.subscribe","params":[]}"#,
            )
            .await;
            assert!(matches!(field(&sub_b, "result"), Value::Object(_)));

            tokio::time::pause();
            tokio::time::advance(IDLE_TIMEOUT_UNSUBSCRIBED + std::time::Duration::from_secs(10))
                .await;
            tokio::time::resume();

            let ping_a = send_rpc(
                &mut reader_a,
                &mut writer_a,
                r#"{"jsonrpc":"2.0","id":2,"method":"server.ping","params":[]}"#,
            )
            .await;
            assert!(field(&ping_a, "result").is_null());

            let ping_b = send_rpc(
                &mut reader_b,
                &mut writer_b,
                r#"{"jsonrpc":"2.0","id":2,"method":"server.ping","params":[]}"#,
            )
            .await;
            assert!(field(&ping_b, "result").is_null());

            tokio::time::pause();
            tokio::time::advance(IDLE_TIMEOUT_SUBSCRIBED - std::time::Duration::from_secs(10))
                .await;
            tokio::time::resume();

            let ping_b2 = send_rpc(
                &mut reader_b,
                &mut writer_b,
                r#"{"jsonrpc":"2.0","id":3,"method":"server.ping","params":[]}"#,
            )
            .await;
            assert!(field(&ping_b2, "result").is_null());

            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_secs(30)).await;
            tokio::time::resume();
            let mut eof_buf = [0u8; 1];
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(5), reader_a.read(&mut eof_buf))
                    .await
                    .expect("idle subscribed connection EOF timed out")
                    .unwrap(),
                0
            );

            let ping_b3 = send_rpc(
                &mut reader_b,
                &mut writer_b,
                r#"{"jsonrpc":"2.0","id":4,"method":"server.ping","params":[]}"#,
            )
            .await;
            assert!(field(&ping_b3, "result").is_null());

            let stream_c = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_c, mut writer_c) = stream_c.into_split();
            let mut reader_c = tokio::io::BufReader::new(read_c);
            let sub_c = send_rpc(
                &mut reader_c,
                &mut writer_c,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"blockchain.scripthash.subscribe","params":["{sh}"]}}"#
                ),
            )
            .await;
            assert!(field(&sub_c, "result").is_null());
            let unsub_start = tokio::time::Instant::now();
            let unsub_c = send_rpc(
                &mut reader_c,
                &mut writer_c,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"blockchain.scripthash.unsubscribe","params":["{sh}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&unsub_c, "result"), &Value::Bool(true));

            tokio::time::pause();
            assert_eq!(reader_c.read(&mut [0u8; 1]).await.unwrap(), 0);
            assert!(unsub_start.elapsed() >= IDLE_TIMEOUT_UNSUBSCRIBED);
            assert!(unsub_start.elapsed() < IDLE_TIMEOUT_UNSUBSCRIBED * 2);

            tokio::time::resume();
            drop(reader_a);
            drop(writer_a);
            drop(reader_b);
            drop(writer_b);
            drop(reader_c);
            drop(writer_c);
            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn hex_and_reversed_hash_codecs_enforce_bounds_and_errors() {
        let odd_hex = parse_raw_transaction(&Value::String(String::from("abc")), None).unwrap_err();
        assert_eq!(odd_hex.code, ERR_INVALID_PARAMS);
        assert_eq!(odd_hex.message, "raw_tx is not valid hex");

        let odd_pkg_hex =
            parse_raw_transaction(&Value::String(String::from("abc")), Some(2)).unwrap_err();
        assert_eq!(odd_pkg_hex.code, ERR_INVALID_PARAMS);
        assert_eq!(odd_pkg_hex.message, "raw_txs[2] is not valid hex");

        let at_limit = parse_raw_transaction(
            &Value::String("00".repeat(crate::transaction::BLOCK_WEIGHT_MAX)),
            None,
        )
        .unwrap_err();
        assert_eq!(at_limit.code, ERR_ELECTRUM);
        assert_eq!(at_limit.message, "trailing bytes after transaction");

        let oversized = parse_raw_transaction(
            &Value::String("00".repeat(crate::transaction::BLOCK_WEIGHT_MAX + 1)),
            None,
        )
        .unwrap_err();
        assert_eq!(oversized.code, ERR_INVALID_PARAMS);
        assert_eq!(oversized.message, "raw_tx is not valid hex");

        let short_hash =
            parse_reversed_32(&Value::String(String::from("abcd")), "scripthash").unwrap_err();
        assert_eq!(short_hash.code, ERR_INVALID_PARAMS);
        assert_eq!(
            short_hash.message,
            "scripthash must be a 64-character hex string"
        );

        let non_string = parse_reversed_32(&Value::unsigned(1), "tx_hash").unwrap_err();
        assert_eq!(non_string.code, ERR_INVALID_PARAMS);
        assert_eq!(
            non_string.message,
            "tx_hash must be a 64-character hex string"
        );

        let invalid_high_nibble =
            parse_reversed_32(&Value::String(format!("{}z0", "00".repeat(31))), "tx_hash")
                .unwrap_err();
        assert_eq!(invalid_high_nibble.code, ERR_INVALID_PARAMS);
        assert_eq!(invalid_high_nibble.message, "tx_hash contains invalid hex");

        let invalid_low_nibble =
            parse_reversed_32(&Value::String(format!("{}0z", "00".repeat(31))), "tx_hash")
                .unwrap_err();
        assert_eq!(invalid_low_nibble.code, ERR_INVALID_PARAMS);
        assert_eq!(invalid_low_nibble.message, "tx_hash contains invalid hex");

        let expected: [u8; 32] = std::array::from_fn(|index| u8::try_from(index).unwrap());
        let formatted_lower = hex_lower_reversed(&expected);
        assert_eq!(
            formatted_lower,
            "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
        );
        let parsed = parse_reversed_32(
            &Value::String(formatted_lower.to_ascii_uppercase()),
            "scripthash",
        )
        .unwrap();
        assert_eq!(parsed, expected);

        let script_hash = bitcoin_hashes::sha256::Hash::from_byte_array(expected);
        assert_eq!(format_script_hash(script_hash), formatted_lower);
        assert_eq!(
            merkle_branch_json(&[expected]),
            Value::Array(vec![Value::String(formatted_lower)])
        );
    }

    #[test]
    fn failed_scripthash_subscribe_while_syncing_does_not_leak_mempool_delta_receiver() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let script_a = vec![0x51, 0x01, 0xaa];
            let sh_a_hash = crate::txindex::script_hash(&script_a);
            let (_, raw1) = mine_regtest_coinbase_block(genesis, 1, script_a, 1);

            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            handle
                .submit_block(raw1, u64::from(genesis.time) + 600)
                .await
                .unwrap()
                .unwrap();

            let server = Server::new(handle, test_clock);
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;
            let Err(ExecuteError::Rpc(error)) = handle_scripthash_subscribe(
                &server,
                &mut state,
                &mut deltas_rx,
                sh_a_hash,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            else {
                panic!("expected rpc error while electrum index is syncing");
            };
            assert_eq!(error.code, ERR_INTERNAL);
            assert_eq!(error.message, "electrum index is syncing");
            assert!(state.scripthashes.active.is_empty());
            assert!(deltas_rx.is_none());

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn map_index_error_maps_electrum_index_syncing() {
        let error = map_index_error(crate::chain::ReadIndexError::ElectrumIndexSyncing);
        assert_eq!(error.code, ERR_INTERNAL);
        assert_eq!(error.message, "electrum index is syncing");
    }

    fn mine_regtest_coinbase_block(
        prev: crate::block::BlockHeader,
        height: usize,
        script_pubkey: Vec<u8>,
        extra_nonce: u8,
    ) -> (crate::block::Block, Vec<u8>) {
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&[0x42, extra_nonce]);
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
                value: 5_000_000_000,
                script_pubkey,
            }],
            0,
        )
        .unwrap();
        let merkle_root = *coinbase.txid().as_byte_array();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root,
            time: prev.time + 20,
            ..prev
        });
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        };
        let mut raw = Vec::new();
        block.encode(&mut raw);
        (block, raw)
    }

    #[test]
    fn electrum_server_gates_scripthash_queries_while_electrumindex_syncs_and_recovers() {
        use tokio::io::AsyncBufReadExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let script_a = vec![0x51, 0x01, 0xaa];
            let script_b = vec![0x51, 0x01, 0xbb];
            let sh_a_hash = crate::txindex::script_hash(&script_a);
            let sh_b_hash = crate::txindex::script_hash(&script_b);
            let sh_a = format_script_hash(sh_a_hash);
            let sh_b = format_script_hash(sh_b_hash);

            let (block1, raw1) = mine_regtest_coinbase_block(genesis, 1, script_a.clone(), 1);
            let (block2, raw2) = mine_regtest_coinbase_block(block1.header, 2, script_b.clone(), 2);
            let (_block3, raw3) = mine_regtest_coinbase_block(block2.header, 3, script_a.clone(), 3);
            let (alt3, raw_alt3) =
                mine_regtest_coinbase_block(block2.header, 3, script_b.clone(), 0x13);
            let (_alt4, raw_alt4) =
                mine_regtest_coinbase_block(alt3.header, 4, script_b.clone(), 0x14);

            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let submit_clock = u64::from(genesis.time) + 600;
            handle
                .submit_block(raw1, submit_clock)
                .await
                .unwrap()
                .unwrap();

            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let assert_syncing = |response: &Value| {
                assert_eq!(
                    field(field(response, "error"), "code").as_i64(),
                    Some(ERR_INTERNAL)
                );
                assert_eq!(
                    field(field(response, "error"), "message").as_str(),
                    Some("electrum index is syncing")
                );
            };

            for (id, method) in [
                (1, "blockchain.scripthash.get_history"),
                (2, "blockchain.scripthash.get_balance"),
                (3, "blockchain.scripthash.listunspent"),
                (4, "blockchain.scripthash.subscribe"),
            ] {
                let response = send_rpc(
                    &mut reader,
                    &mut writer,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":["{sh_a}"]}}"#
                    ),
                )
                .await;
                assert_syncing(&response);
            }

            let version = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":5,"method":"server.version","params":["wallet","1.4"]}"#,
            )
            .await;
            assert!(matches!(field(&version, "result"), Value::Array(_)));

            let ping = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":6,"method":"server.ping","params":[]}"#,
            )
            .await;
            assert!(field(&ping, "result").is_null());

            let headers_sub = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":7,"method":"blockchain.headers.subscribe","params":[]}"#,
            )
            .await;
            assert_eq!(field(field(&headers_sub, "result"), "height").as_i64(), Some(1));

            let mempool = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":8,"method":"blockchain.scripthash.get_mempool","params":["{sh_a}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&mempool, "result"), &Value::Array(Vec::new()));

            runner.run_all_to_height(indexes, 1).await;
            handle
                .submit_block(raw2, submit_clock)
                .await
                .unwrap()
                .unwrap();

            let mut header2_notif_line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                reader.read_line(&mut header2_notif_line),
            )
            .await
            .expect("header 2 notification timed out")
            .unwrap();
            let header2_notif = crate::json::parse(header2_notif_line.trim_end().as_bytes()).unwrap();
            assert_eq!(
                field(&header2_notif, "method").as_str(),
                Some("blockchain.headers.subscribe")
            );

            for (id, method) in [
                (9, "blockchain.scripthash.get_history"),
                (10, "blockchain.scripthash.get_balance"),
                (11, "blockchain.scripthash.listunspent"),
                (12, "blockchain.scripthash.subscribe"),
            ] {
                let response = send_rpc(
                    &mut reader,
                    &mut writer,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":["{sh_a}"]}}"#
                    ),
                )
                .await;
                assert_syncing(&response);
            }

            runner.run_all_to_height(indexes, 2).await;

            let bal_a = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":13,"method":"blockchain.scripthash.get_balance","params":["{sh_a}"]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(field(&bal_a, "result"), "confirmed").as_i64(),
                Some(5_000_000_000)
            );
            assert_eq!(field(field(&bal_a, "result"), "unconfirmed").as_i64(), Some(0));

            let hist_a = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":14,"method":"blockchain.scripthash.get_history","params":["{sh_a}"]}}"#
                ),
            )
            .await;
            let Value::Array(ref hist_items) = *field(&hist_a, "result") else {
                panic!("expected history array");
            };
            assert_eq!(hist_items.len(), 1);
            assert_eq!(field(&hist_items[0], "height").as_i64(), Some(1));

            let utxos_a = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":15,"method":"blockchain.scripthash.listunspent","params":["{sh_a}"]}}"#
                ),
            )
            .await;
            let Value::Array(ref utxo_items) = *field(&utxos_a, "result") else {
                panic!("expected utxo array");
            };
            assert_eq!(utxo_items.len(), 1);
            assert_eq!(field(&utxo_items[0], "value").as_i64(), Some(5_000_000_000));

            let sub_a = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":16,"method":"blockchain.scripthash.subscribe","params":["{sh_a}"]}}"#
                ),
            )
            .await;
            let initial_status = field(&sub_a, "result").as_str().unwrap().to_owned();

            handle
                .submit_block(raw3, submit_clock)
                .await
                .unwrap()
                .unwrap();

            let mut header_notif_line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                reader.read_line(&mut header_notif_line),
            )
            .await
            .expect("header notification timed out")
            .unwrap();
            let header_notif = crate::json::parse(header_notif_line.trim_end().as_bytes()).unwrap();
            assert_eq!(
                field(&header_notif, "method").as_str(),
                Some("blockchain.headers.subscribe")
            );
            let Value::Array(ref header_params) = *field(&header_notif, "params") else {
                panic!("expected header notification params");
            };
            assert_eq!(field(&header_params[0], "height").as_i64(), Some(3));

            let bal_during_gap = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":17,"method":"blockchain.scripthash.get_balance","params":["{sh_a}"]}}"#
                ),
            )
            .await;
            assert_syncing(&bal_during_gap);

            runner.run_all_to_height(indexes, 3).await;

            let mut script_notif_line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                reader.read_line(&mut script_notif_line),
            )
            .await
            .expect("scripthash notification after catch-up timed out")
            .unwrap();
            let script_notif = crate::json::parse(script_notif_line.trim_end().as_bytes()).unwrap();
            assert_eq!(
                field(&script_notif, "method").as_str(),
                Some("blockchain.scripthash.subscribe")
            );
            let Value::Array(ref script_params) = *field(&script_notif, "params") else {
                panic!("expected scripthash notification params");
            };
            assert_eq!(script_params[0].as_str(), Some(sh_a.as_str()));
            let height3_status = script_params[1].as_str().unwrap().to_owned();
            assert_ne!(height3_status, initial_status);

            assert_eq!(
                handle.submit_block(raw_alt3, submit_clock).await.unwrap(),
                Err(crate::submission::SubmitError::Reject(
                    crate::submission::Reject::Inconclusive
                ))
            );
            handle
                .submit_block(raw_alt4, submit_clock)
                .await
                .unwrap()
                .unwrap();

            let mut reorg_header_line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                reader.read_line(&mut reorg_header_line),
            )
            .await
            .expect("reorg header notification timed out")
            .unwrap();
            let reorg_header = crate::json::parse(reorg_header_line.trim_end().as_bytes()).unwrap();
            assert_eq!(
                field(&reorg_header, "method").as_str(),
                Some("blockchain.headers.subscribe")
            );

            let bal_during_reorg = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":18,"method":"blockchain.scripthash.get_balance","params":["{sh_b}"]}}"#
                ),
            )
            .await;
            assert_syncing(&bal_during_reorg);

            runner.run_all_to_height(indexes, 4).await;

            let mut reorg_script_line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                reader.read_line(&mut reorg_script_line),
            )
            .await
            .expect("scripthash notification after reorg catch-up timed out")
            .unwrap();
            let reorg_script = crate::json::parse(reorg_script_line.trim_end().as_bytes()).unwrap();
            assert_eq!(
                field(&reorg_script, "method").as_str(),
                Some("blockchain.scripthash.subscribe")
            );
            let Value::Array(ref reorg_params) = *field(&reorg_script, "params") else {
                panic!("expected reorg scripthash notification params");
            };
            assert_eq!(reorg_params[0].as_str(), Some(sh_a.as_str()));
            assert_eq!(reorg_params[1].as_str(), Some(initial_status.as_str()));

            let bal_b_after_reorg = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":19,"method":"blockchain.scripthash.get_balance","params":["{sh_b}"]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(field(&bal_b_after_reorg, "result"), "confirmed").as_i64(),
                Some(15_000_000_000)
            );

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            drop(reader);
            drop(writer);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn electrum_accept_error_throttle_and_write_line_failures() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::pause();
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (_owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let mut logs = Vec::new();
            let mut on_log = |event: &crate::logging::Event<'_>| -> Result<(), std::io::Error> {
                let mut out = Vec::new();
                event.write(&mut out)?;
                logs.push(String::from_utf8(out).unwrap());
                Ok(())
            };
            let mut throttle = FailureLogThrottle::default();
            let start = tokio::time::Instant::now();

            record_accept_error(&mut throttle, &metrics, start, &mut on_log).unwrap();
            record_accept_error(
                &mut throttle,
                &metrics,
                start + std::time::Duration::from_secs(4),
                &mut on_log,
            )
            .unwrap();
            record_accept_error(
                &mut throttle,
                &metrics,
                start + FAILURE_LOG_INTERVAL,
                &mut on_log,
            )
            .unwrap();

            assert_eq!(
                logs,
                [
                    "level=warn event=electrum_failure kind=accept\n",
                    "level=warn event=electrum_failure kind=accept\n",
                ]
            );
            let text = metrics.text();
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"accept\"} 3\n"),
                "{text}"
            );

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let client_stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (mut server_stream, _) = listener.accept().await.unwrap();
            client_stream.set_zero_linger().unwrap();
            drop(client_stream);
            let mut io_result = Ok(());
            for _ in 0..16 {
                io_result = MessageStream::new(&mut server_stream, Framing::Newline)
                    .write_message("ping")
                    .await;
                if io_result.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert_eq!(io_result, Err(ConnectionFailure::Io));

            let _stalled_client = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (mut server_stream, _) = listener.accept().await.unwrap();
            let oversized = "x".repeat(RESPONSE_BYTES_MAX);
            let mut message_stream = MessageStream::new(&mut server_stream, Framing::Newline);
            let write_fut = message_stream.write_message(&oversized);
            let mut write_fut = std::pin::pin!(write_fut);
            let mut timeout_result = None;
            for _ in 0..8 {
                if let std::task::Poll::Ready(result) =
                    std::future::poll_fn(|cx| std::task::Poll::Ready(write_fut.as_mut().poll(cx)))
                        .await
                {
                    timeout_result = Some(result);
                    break;
                }
                tokio::time::advance(WRITE_TIMEOUT + std::time::Duration::from_secs(1)).await;
            }
            assert_eq!(timeout_result, Some(Err(ConnectionFailure::Timeout)));
        });
    }

    #[test]
    fn electrum_saturation_busy_and_clean_disconnect_telemetry() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (_owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));
            let logs = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server =
                Server::new(handle.clone(), test_clock).with_per_ip_limits(PerIpLimits::new(
                    CONNECTIONS_MAX_NON_ZERO,
                    SUBSCRIPTIONS_PER_IP_MAX_DEFAULT_NON_ZERO,
                    Vec::new(),
                ));

            let serve_metrics = std::rc::Rc::clone(&metrics);
            let serve_logs = std::rc::Rc::clone(&logs);
            let serve_task = tokio::task::spawn_local(async move {
                server
                    .serve_with_telemetry(listener, shutdown_rx, &serve_metrics, |event| {
                        let mut out = Vec::new();
                        event.write(&mut out)?;
                        serve_logs
                            .borrow_mut()
                            .push(String::from_utf8(out).unwrap());
                        Ok::<(), std::io::Error>(())
                    })
                    .await
                    .unwrap();
            });

            let mut clients = Vec::with_capacity(CONNECTIONS_MAX);
            for _ in 0..CONNECTIONS_MAX {
                clients.push(tokio::net::TcpStream::connect(bound).await.unwrap());
            }
            for _ in 0..100 {
                if metrics.text().contains("elo_electrum_connections 64\n") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 64\n"), "{text}");
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"busy\"} 0\n"),
                "{text}"
            );
            assert!(logs.borrow().is_empty());

            for _ in 0..2 {
                let mut excess = tokio::net::TcpStream::connect(bound).await.unwrap();
                let mut buf = [0u8; 1];
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    tokio::io::AsyncReadExt::read(&mut excess, &mut buf),
                )
                .await;
            }
            for _ in 0..100 {
                if metrics
                    .text()
                    .contains("elo_electrum_failures_total{kind=\"busy\"} 2\n")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 64\n"), "{text}");
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"busy\"} 2\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"ip_limit\"} 0\n"),
                "{text}"
            );
            assert_eq!(
                logs.borrow().as_slice(),
                ["level=warn event=electrum_saturated connections=64 limit=64\n"]
            );

            drop(clients.pop());
            for _ in 0..100 {
                if metrics.text().contains("elo_electrum_connections 63\n") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 63\n"), "{text}");
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"io\"} 0\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"timeout\"} 0\n"),
                "{text}"
            );

            clients.push(tokio::net::TcpStream::connect(bound).await.unwrap());
            for _ in 0..100 {
                if metrics.text().contains("elo_electrum_connections 64\n") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let mut excess = tokio::net::TcpStream::connect(bound).await.unwrap();
            let mut buf = [0u8; 1];
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::io::AsyncReadExt::read(&mut excess, &mut buf),
            )
            .await;
            for _ in 0..100 {
                if metrics
                    .text()
                    .contains("elo_electrum_failures_total{kind=\"busy\"} 3\n")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            assert_eq!(
                logs.borrow().as_slice(),
                [
                    "level=warn event=electrum_saturated connections=64 limit=64\n",
                    "level=warn event=electrum_saturated connections=64 limit=64\n",
                ]
            );

            drop(clients);
            let _ = shutdown_tx.send(true);
            serve_task.await.unwrap();
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 0\n"), "{text}");
        });
    }

    #[test]
    fn electrum_idle_timeout_and_io_error_increment_failure_counters() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (_owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);

            let serve_metrics = std::rc::Rc::clone(&metrics);
            let serve_task = tokio::task::spawn_local(async move {
                server
                    .serve_with_telemetry(listener, shutdown_rx, &serve_metrics, |_| {
                        Ok::<(), std::io::Error>(())
                    })
                    .await
                    .unwrap();
            });

            let mut idle_client = tokio::net::TcpStream::connect(bound).await.unwrap();
            idle_client
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.ping\",\"params\":[]}\n",
                )
                .await
                .unwrap();
            let mut ping_reply = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let n = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    tokio::io::AsyncReadExt::read(&mut idle_client, &mut byte),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(n, 1);
                ping_reply.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            assert!(metrics.text().contains("elo_electrum_connections 1\n"));

            tokio::time::pause();
            tokio::time::advance(IDLE_TIMEOUT_UNSUBSCRIBED + std::time::Duration::from_secs(1))
                .await;
            tokio::time::resume();

            let mut buf = [0u8; 1];
            assert_eq!(
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    tokio::io::AsyncReadExt::read(&mut idle_client, &mut buf),
                )
                .await
                .unwrap()
                .unwrap(),
                0
            );
            for _ in 0..100 {
                if metrics
                    .text()
                    .contains("elo_electrum_failures_total{kind=\"timeout\"} 1\n")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let text = metrics.text();
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"timeout\"} 1\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"io\"} 0\n"),
                "{text}"
            );

            let reset_client = tokio::net::TcpStream::connect(bound).await.unwrap();
            reset_client.set_zero_linger().unwrap();
            for _ in 0..100 {
                if metrics.text().contains("elo_electrum_connections 1\n") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            drop(reset_client);

            for _ in 0..100 {
                if metrics
                    .text()
                    .contains("elo_electrum_failures_total{kind=\"io\"} 1\n")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let text = metrics.text();
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"io\"} 1\n"),
                "{text}"
            );
            assert!(text.contains("elo_electrum_connections 0\n"), "{text}");

            let _ = shutdown_tx.send(true);
            serve_task.await.unwrap();
        });
    }

    #[test]
    fn electrum_runner_bounds_work_per_poll_and_aborts_on_log_error() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (_owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let mut runner = Server::new(handle.clone(), test_clock)
                .into_runner(Endpoints::new(Some(listener), None, None, None).unwrap());

            let mut clients = Vec::with_capacity(CONNECTIONS_MAX + 4);
            for _ in 0..EVENTS_PER_POLL_MAX + 4 {
                clients.push(tokio::net::TcpStream::connect(bound).await.unwrap());
            }

            {
                let mut run_fut = std::pin::pin!(runner.run(&metrics, |_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "stdout broken",
                    ))
                }));
                let first_poll =
                    std::future::poll_fn(|cx| std::task::Poll::Ready(run_fut.as_mut().poll(cx)))
                        .await;
                assert!(first_poll.is_pending());
            }
            let accepted_after_one_poll = match &runner.state {
                RunnerState::Active(active_runner) => active_runner.active.len(),
                RunnerState::Aborted(_) => panic!("expected active runner after first poll"),
            };
            assert!(accepted_after_one_poll <= EVENTS_PER_POLL_MAX);
            assert!(accepted_after_one_poll > 0);

            for _ in clients.len()..CONNECTIONS_MAX + 1 {
                clients.push(tokio::net::TcpStream::connect(bound).await.unwrap());
            }
            let error = runner
                .run(&metrics, |_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "stdout broken",
                    ))
                })
                .await
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            assert!(matches!(runner.state, RunnerState::Aborted(_)));
            let connect_after_abort = tokio::net::TcpStream::connect(bound).await.unwrap_err();
            assert_eq!(
                connect_after_abort.kind(),
                std::io::ErrorKind::ConnectionRefused
            );

            runner.drain(&metrics).await;
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 0\n"), "{text}");
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"busy\"} 1\n"),
                "{text}"
            );
            drop(clients);
        });
    }

    #[test]
    fn electrum_protocol_1_6_negotiation_headers_estimatefee_and_mempool_info() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();

            let genesis = crate::chainparams::Network::Regtest.genesis();
            let script = vec![0x51];
            let (block1, raw1) = mine_regtest_coinbase_block(genesis, 1, script.clone(), 1);
            let (_, raw2) = mine_regtest_coinbase_block(block1.header, 2, script, 2);
            let submit_clock = u64::from(genesis.time) + 600;
            handle
                .submit_block(raw1, submit_clock)
                .await
                .unwrap()
                .unwrap();
            handle
                .submit_block(raw2, submit_clock)
                .await
                .unwrap()
                .unwrap();

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream_v14 = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_v14, mut writer_v14) = stream_v14.into_split();
            let mut reader_v14 = tokio::io::BufReader::new(read_v14);

            let pre_handshake_headers = send_rpc(
                &mut reader_v14,
                &mut writer_v14,
                r#"{"jsonrpc":"2.0","id":1,"method":"blockchain.block.headers","params":[0,3]}"#,
            )
            .await;
            let pre_result = field(&pre_handshake_headers, "result");
            assert_eq!(field(pre_result, "count").as_i64(), Some(3));
            let concat_hex = field(pre_result, "hex").as_str().unwrap().to_owned();
            assert_eq!(concat_hex.len(), 3 * crate::block::BLOCK_HEADER_SIZE * 2);

            let v14 = send_rpc(
                &mut reader_v14,
                &mut writer_v14,
                r#"{"jsonrpc":"2.0","id":2,"method":"server.version","params":["legacy","1.4"]}"#,
            )
            .await;
            assert_eq!(
                field(&v14, "result"),
                &Value::Array(vec![
                    Value::String(String::from(SERVER_VERSION)),
                    Value::String(String::from("1.4")),
                ])
            );

            let v14_headers = send_rpc(
                &mut reader_v14,
                &mut writer_v14,
                r#"{"jsonrpc":"2.0","id":3,"method":"blockchain.block.headers","params":[0,3]}"#,
            )
            .await;
            let v14_headers_result = field(&v14_headers, "result");
            assert_eq!(
                field(v14_headers_result, "hex").as_str(),
                Some(concat_hex.as_str())
            );
            let Value::Object(v14_fields) = v14_headers_result else {
                panic!("expected object for protocol 1.4 headers");
            };
            assert!(find_field(v14_fields, "headers").is_none());

            let v14_empty = send_rpc(
                &mut reader_v14,
                &mut writer_v14,
                r#"{"jsonrpc":"2.0","id":4,"method":"blockchain.block.headers","params":[10,3]}"#,
            )
            .await;
            assert_eq!(field(field(&v14_empty, "result"), "count").as_i64(), Some(0));
            assert_eq!(field(field(&v14_empty, "result"), "hex").as_str(), Some(""));

            let stream_v16 = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_v16, mut writer_v16) = stream_v16.into_split();
            let mut reader_v16 = tokio::io::BufReader::new(read_v16);

            let v16 = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":1,"method":"server.version","params":["electrum-4.9",["1.4","1.6"],"extra",123]}"#,
            )
            .await;
            assert_eq!(
                field(&v16, "result"),
                &Value::Array(vec![
                    Value::String(String::from(SERVER_VERSION)),
                    Value::String(String::from("1.6")),
                ])
            );

            let bad_v = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":2,"method":"server.version","params":["electrum-4.9","1.9"]}"#,
            )
            .await;
            assert_eq!(
                field(field(&bad_v, "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );

            let duplicate_v = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":21,"method":"server.version","params":["electrum-4.9","1.4"]}"#,
            )
            .await;
            assert_eq!(
                field(field(&duplicate_v, "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );

            let v16_headers = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":3,"method":"blockchain.block.headers","params":[0,3]}"#,
            )
            .await;
            let v16_result = field(&v16_headers, "result");
            assert_eq!(field(v16_result, "count").as_i64(), Some(3));
            let Value::Object(v16_fields) = v16_result else {
                panic!("expected object for protocol 1.6 headers");
            };
            assert!(find_field(v16_fields, "hex").is_none());
            let Value::Array(header_items) = field(v16_result, "headers") else {
                panic!("expected headers array for protocol 1.6");
            };
            assert_eq!(header_items.len(), 3);
            let joined: String = header_items
                .iter()
                .map(|item| {
                    let s = item.as_str().unwrap();
                    assert_eq!(s.len(), crate::block::BLOCK_HEADER_SIZE * 2);
                    s
                })
                .collect();
            assert_eq!(joined, concat_hex);

            let v16_cp_headers = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":31,"method":"blockchain.block.headers","params":[0,2,2]}"#,
            )
            .await;
            let v16_cp_result = field(&v16_cp_headers, "result");
            assert_eq!(field(v16_cp_result, "count").as_i64(), Some(2));
            let Value::Array(cp_items) = field(v16_cp_result, "headers") else {
                panic!("expected headers array for protocol 1.6 checkpoint response");
            };
            assert_eq!(cp_items.len(), 2);
            assert!(field(v16_cp_result, "root").as_str().is_some());
            assert!(matches!(field(v16_cp_result, "branch"), Value::Array(_)));

            let v16_empty = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":4,"method":"blockchain.block.headers","params":[10,3]}"#,
            )
            .await;
            assert_eq!(field(field(&v16_empty, "result"), "count").as_i64(), Some(0));
            assert_eq!(
                field(field(&v16_empty, "result"), "headers"),
                &Value::Array(Vec::new())
            );

            let mempool_info = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":5,"method":"mempool.get_info","params":[]}"#,
            )
            .await;
            let info_result = field(&mempool_info, "result");
            assert_eq!(
                field(info_result, "mempoolminfee"),
                &sat_per_kvb_value(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB)
            );
            assert_eq!(
                field(info_result, "minrelaytxfee"),
                &sat_per_kvb_value(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB)
            );
            assert_eq!(
                field(info_result, "incrementalrelayfee"),
                &sat_per_kvb_value(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB)
            );

            let est_econ = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":6,"method":"blockchain.estimatefee","params":[6,"ECONOMICAL"]}"#,
            )
            .await;
            assert_eq!(field(&est_econ, "result").as_i64(), Some(-1));

            let est_econ_lower = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":61,"method":"blockchain.estimatefee","params":[6,"economical"]}"#,
            )
            .await;
            assert_eq!(field(&est_econ_lower, "result").as_i64(), Some(-1));

            let est_null = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":62,"method":"blockchain.estimatefee","params":[6,null]}"#,
            )
            .await;
            assert_eq!(field(&est_null, "result").as_i64(), Some(-1));

            let est_cons = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":7,"method":"blockchain.estimatefee","params":[6,"CONSERVATIVE"]}"#,
            )
            .await;
            assert_eq!(field(&est_cons, "result").as_i64(), Some(-1));

            let est_cons_lower = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":71,"method":"blockchain.estimatefee","params":[6,"conservative"]}"#,
            )
            .await;
            assert_eq!(field(&est_cons_lower, "result").as_i64(), Some(-1));

            let est_bad = send_rpc(
                &mut reader_v16,
                &mut writer_v16,
                r#"{"jsonrpc":"2.0","id":8,"method":"blockchain.estimatefee","params":[6,"FAST"]}"#,
            )
            .await;
            assert_eq!(
                field(field(&est_bad, "error"), "code").as_i64(),
                Some(ERR_INVALID_PARAMS)
            );

            drop(reader_v14);
            drop(writer_v14);
            drop(reader_v16);
            drop(writer_v16);
            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn unknown_method_message_echoes_and_truncates_on_utf8_boundaries() {
        let short = parse_method_request("blockchain.unknown", &[]).unwrap_err();
        assert_eq!(short.code, ERR_METHOD_NOT_FOUND);
        assert_eq!(short.message, "unknown method: blockchain.unknown");

        let exact = "a".repeat(UNKNOWN_METHOD_NAME_BYTES_MAX);
        let exact_err = parse_method_request(&exact, &[]).unwrap_err();
        assert_eq!(exact_err.code, ERR_METHOD_NOT_FOUND);
        assert_eq!(exact_err.message, format!("unknown method: {exact}"));

        let ascii_over = "b".repeat(UNKNOWN_METHOD_NAME_BYTES_MAX + 5);
        let ascii_err = parse_method_request(&ascii_over, &[]).unwrap_err();
        assert_eq!(ascii_err.code, ERR_METHOD_NOT_FOUND);
        assert_eq!(
            ascii_err.message,
            format!(
                "unknown method: {}...",
                "b".repeat(UNKNOWN_METHOD_NAME_BYTES_MAX)
            )
        );

        let mut utf8_split = "c".repeat(UNKNOWN_METHOD_NAME_BYTES_MAX - 1);
        utf8_split.push('é');
        assert_eq!(utf8_split.len(), UNKNOWN_METHOD_NAME_BYTES_MAX + 1);
        let utf8_err = parse_method_request(&utf8_split, &[]).unwrap_err();
        assert_eq!(utf8_err.code, ERR_METHOD_NOT_FOUND);
        assert_eq!(
            utf8_err.message,
            format!(
                "unknown method: {}...",
                "c".repeat(UNKNOWN_METHOD_NAME_BYTES_MAX - 1)
            )
        );

        let emoji_over = "🚀".repeat(20);
        let emoji_err = parse_method_request(&emoji_over, &[]).unwrap_err();
        assert_eq!(emoji_err.code, ERR_METHOD_NOT_FOUND);
        assert_eq!(
            emoji_err.message,
            format!("unknown method: {}...", "🚀".repeat(16))
        );
    }

    #[test]
    fn batch_reserves_per_item_budgets_and_guards_subscription_mutations() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let sh_hex = hex_lower_reversed(&[0x11; 32]);
            let sh_hash = crate::mempool::ScriptHash::from_byte_array([0x11; 32]);

            let server = Server::new(handle.clone(), test_clock).with_limits(16, 16, 250);
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;
            let batch_a = format!(
                r#"[{{"id":1,"method":"blockchain.scripthash.subscribe","params":["{sh_hex}"]}},{{"id":2,"method":"blockchain.headers.subscribe"}}]"#
            );
            let encoded_a =
                handle_request_line(&server, &mut state, &mut deltas_rx, batch_a.as_bytes()).await;
            assert!(encoded_a.len() <= 250, "len={}", encoded_a.len());
            let parsed_a = crate::json::parse(encoded_a.as_bytes()).unwrap();
            let Value::Array(ref replies_a) = parsed_a else {
                panic!("expected batch array reply");
            };
            assert_eq!(replies_a.len(), 2);
            assert_eq!(field(&replies_a[0], "id").as_i64(), Some(1));
            assert!(field(&replies_a[0], "result").is_null());
            assert_eq!(field(&replies_a[1], "id").as_i64(), Some(2));
            assert_eq!(
                field(field(&replies_a[1], "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );
            assert_eq!(
                field(field(&replies_a[1], "error"), "message").as_str(),
                Some("response exceeds maximum size (max 250 bytes)")
            );
            assert!(state.scripthashes.active.contains_key(&sh_hash));
            assert!(deltas_rx.is_some());
            assert!(state.header_subscription.is_none());

            let long_id = "u".repeat(260);
            let batch_unsub = format!(
                r#"[{{"id":3,"method":"blockchain.headers.subscribe"}},{{"id":"{long_id}","method":"blockchain.scripthash.unsubscribe","params":["{sh_hex}"]}}]"#
            );
            let server_unsub = Server::new(handle.clone(), test_clock).with_limits(16, 16, 350);
            let encoded_unsub = handle_request_line(
                &server_unsub,
                &mut state,
                &mut deltas_rx,
                batch_unsub.as_bytes(),
            )
            .await;
            assert!(encoded_unsub.len() <= 350, "len={}", encoded_unsub.len());
            let parsed_unsub = crate::json::parse(encoded_unsub.as_bytes()).unwrap();
            let Value::Array(ref replies_unsub) = parsed_unsub else {
                panic!("expected batch array reply");
            };
            assert_eq!(replies_unsub.len(), 2);
            assert_eq!(field(&replies_unsub[0], "id").as_i64(), Some(3));
            assert_eq!(
                field(field(&replies_unsub[0], "result"), "height").as_i64(),
                Some(0)
            );
            assert_eq!(
                field(field(&replies_unsub[1], "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );
            assert_eq!(
                field(field(&replies_unsub[1], "error"), "message").as_str(),
                Some("response exceeds maximum size (max 350 bytes)")
            );
            assert!(state.header_subscription.is_some());
            assert!(state.scripthashes.active.contains_key(&sh_hash));
            assert!(deltas_rx.is_some());

            let mut fresh_state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut fresh_deltas_rx = None;
            let batch_sub_overflow = format!(
                r#"[{{"id":10,"method":"blockchain.headers.subscribe"}},{{"id":"{long_id}","method":"blockchain.scripthash.subscribe","params":["{sh_hex}"]}}]"#
            );
            let encoded_sub_overflow = handle_request_line(
                &server_unsub,
                &mut fresh_state,
                &mut fresh_deltas_rx,
                batch_sub_overflow.as_bytes(),
            )
            .await;
            assert!(
                encoded_sub_overflow.len() <= 350,
                "len={}",
                encoded_sub_overflow.len()
            );
            let parsed_sub_overflow = crate::json::parse(encoded_sub_overflow.as_bytes()).unwrap();
            let Value::Array(ref replies_sub_overflow) = parsed_sub_overflow else {
                panic!("expected batch array reply");
            };
            assert_eq!(replies_sub_overflow.len(), 2);
            assert_eq!(field(&replies_sub_overflow[0], "id").as_i64(), Some(10));
            assert_eq!(
                field(field(&replies_sub_overflow[0], "result"), "height").as_i64(),
                Some(0)
            );
            assert_eq!(
                field(field(&replies_sub_overflow[1], "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );
            assert_eq!(
                field(field(&replies_sub_overflow[1], "error"), "message").as_str(),
                Some("response exceeds maximum size (max 350 bytes)")
            );
            assert!(fresh_state.header_subscription.is_some());
            assert!(fresh_state.scripthashes.active.is_empty());
            assert!(fresh_deltas_rx.is_none());

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn batch_upfront_tiny_cap_rejects_with_zero_side_effects() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let server = Server::new(handle, test_clock).with_limits(16, 16, 256);
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;
            let sh_hex = hex_lower_reversed(&[0x22; 32]);
            let batch = format!(
                r#"[{{"id":1,"method":"blockchain.headers.subscribe"}},{{"id":2,"method":"blockchain.scripthash.subscribe","params":["{sh_hex}"]}},{{"id":3,"method":"server.ping"}}]"#
            );
            let encoded =
                handle_request_line(&server, &mut state, &mut deltas_rx, batch.as_bytes()).await;
            assert!(encoded.len() <= 256, "len={}", encoded.len());
            let parsed = crate::json::parse(encoded.as_bytes()).unwrap();
            assert!(field(&parsed, "id").is_null());
            assert_eq!(
                field(field(&parsed, "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );
            assert_eq!(
                field(field(&parsed, "error"), "message").as_str(),
                Some("response exceeds maximum size (max 256 bytes)")
            );
            assert!(state.header_subscription.is_none());
            assert!(state.scripthashes.active.is_empty());
            assert!(deltas_rx.is_none());

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn oversized_request_line_and_single_response_report_exact_limits() {
        let seven_value = Value::unsigned(7);
        let single_overflow = encode_result_response(
            RequestId::from_value(&seven_value).unwrap(),
            &Value::String("x".repeat(200)),
            128,
        );
        assert!(single_overflow.len() <= 128);
        let parsed_single = crate::json::parse(single_overflow.as_bytes()).unwrap();
        assert_eq!(field(&parsed_single, "id").as_i64(), Some(7));
        assert_eq!(
            field(field(&parsed_single, "error"), "code").as_i64(),
            Some(ERR_ELECTRUM)
        );
        assert_eq!(
            field(field(&parsed_single, "error"), "message").as_str(),
            Some("response exceeds maximum size (max 128 bytes)")
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle, test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            for with_newline in [true, false] {
                let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
                let (read_half, mut writer) = stream.into_split();
                let mut reader = tokio::io::BufReader::new(read_half);
                let mut payload = vec![b' '; REQUEST_LINE_BYTES_MAX + 1];
                if with_newline {
                    payload.push(b'\n');
                }
                writer.write_all(&payload).await.unwrap();
                writer.flush().await.unwrap();
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let parsed = crate::json::parse(line.trim().as_bytes()).unwrap();
                assert_eq!(
                    field(field(&parsed, "error"), "code").as_i64(),
                    Some(ERR_INVALID_REQUEST)
                );
                assert_eq!(
                    field(field(&parsed, "error"), "message").as_str(),
                    Some("request line exceeds maximum length (max 1048576 bytes)")
                );
            }

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn error_response_len_matches_encoded_bytes_across_ids_codes_and_escapes() {
        let id_values = [
            Value::Null,
            Value::integer(0),
            Value::integer(-1),
            Value::integer(i64::MIN),
            Value::unsigned(u64::MAX),
            Value::String(String::new()),
            Value::String(String::from("abc\"\\\n\r\t\x00\x1f\x7f🚀")),
            Value::String("\x7f".repeat(40)),
            Value::String("z".repeat(400)),
        ];
        let codes = [
            ERR_PARSE,
            ERR_INVALID_REQUEST,
            ERR_METHOD_NOT_FOUND,
            ERR_INVALID_PARAMS,
            ERR_INTERNAL,
            ERR_ELECTRUM,
            0,
            i64::MIN,
            i64::MAX,
        ];
        let messages = [
            "",
            "short",
            "line\n\"quote\"\\slash\x00\x7f🚀",
            &response_size_exceeded_message(RESPONSE_BYTES_MIN),
            &response_size_exceeded_message(RESPONSE_BYTES_MAX),
            &"m".repeat(300),
        ];
        let caps = [RESPONSE_BYTES_MIN, 160, 256, 512, RESPONSE_BYTES_MAX];

        for id_value in &id_values {
            let id = RequestId::from_value(id_value).unwrap();
            for &code in &codes {
                for &message in &messages {
                    for &cap in &caps {
                        let encoded = error_response(id, code, message, cap);
                        let predicted = error_response_len(id, code, message, cap);
                        assert_eq!(
                            predicted,
                            encoded.len(),
                            "id={id:?} code={code} cap={cap} encoded={encoded}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn batch_broadcast_oversized_reply_does_not_admit_transaction_to_mempool() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();

            let witness_script = vec![0x51];
            let script_hash = bitcoin_hashes::sha256::Hash::hash(&witness_script);
            let mut p2wsh = Vec::with_capacity(34);
            p2wsh.extend_from_slice(&[0x00, 0x20]);
            p2wsh.extend_from_slice(script_hash.as_byte_array());

            let mut prev = crate::chainparams::Network::Regtest.genesis();
            let mut first_coinbase_txid = None;
            for height in 1..=101 {
                let (block, raw) = mine_regtest_coinbase_block(prev, height, p2wsh.clone(), 0);
                if height == 1 {
                    first_coinbase_txid = Some(block.transactions.as_ref().unwrap().first.txid());
                }
                prev = block.header;
                handle
                    .submit_block(raw, u64::from(block.header.time))
                    .await
                    .unwrap()
                    .unwrap();
            }

            let spend = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: first_coinbase_txid.unwrap(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::decode(&mut &[0x01, 0x01, 0x51][..])
                        .unwrap(),
                }],
                vec![crate::transaction::TxOut {
                    value: 4_999_990_000,
                    script_pubkey: p2wsh,
                }],
                0,
            )
            .unwrap();
            let spend_txid = spend.txid();
            let mut raw_spend = Vec::new();
            spend.encode(&mut raw_spend);
            let spend_hex = hex_lower(&raw_spend);

            let long_id = "b".repeat(260);
            let batch = format!(
                r#"[{{"id":1,"method":"blockchain.headers.subscribe"}},{{"id":"{long_id}","method":"blockchain.transaction.broadcast","params":["{spend_hex}"]}}]"#
            );
            let server_tight = Server::new(handle.clone(), test_clock).with_limits(16, 16, 350);
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;
            let encoded = handle_request_line(
                &server_tight,
                &mut state,
                &mut deltas_rx,
                batch.as_bytes(),
            )
            .await;
            assert!(encoded.len() <= 350, "len={}", encoded.len());
            let parsed = crate::json::parse(encoded.as_bytes()).unwrap();
            let Value::Array(ref replies) = parsed else {
                panic!("expected batch array reply");
            };
            assert_eq!(replies.len(), 2);
            assert_eq!(field(&replies[0], "id").as_i64(), Some(1));
            assert_eq!(field(field(&replies[0], "result"), "height").as_i64(), Some(101));
            assert_eq!(
                field(field(&replies[1], "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );
            assert_eq!(
                field(field(&replies[1], "error"), "message").as_str(),
                Some("response exceeds maximum size (max 350 bytes)")
            );
            assert!(
                handle
                    .raw_mempool_transaction(spend_txid)
                    .await
                    .unwrap()
                    .is_none()
            );

            let server_full = Server::new(handle.clone(), test_clock);
            let single = format!(
                r#"{{"id":2,"method":"blockchain.transaction.broadcast","params":["{spend_hex}"]}}"#
            );
            let ok_encoded = handle_request_line(
                &server_full,
                &mut state,
                &mut deltas_rx,
                single.as_bytes(),
            )
            .await;
            let ok_parsed = crate::json::parse(ok_encoded.as_bytes()).unwrap();
            assert_eq!(
                field(&ok_parsed, "result").as_str(),
                Some(crate::chain::hash_display(spend_txid).to_string().as_str())
            );
            assert!(
                handle
                    .raw_mempool_transaction(spend_txid)
                    .await
                    .unwrap()
                    .is_some()
            );

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn checkpoint_batch_cap_rejects_excessive_batches_and_allows_plain_headers() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();

            let mut prev = crate::chainparams::Network::Regtest.genesis();
            let mut hashes = vec![prev.hash().to_byte_array()];
            for height in 1..=10 {
                let (block, raw) = mine_regtest_coinbase_block(prev, height, vec![0x51], 0);
                prev = block.header;
                hashes.push(prev.hash().to_byte_array());
                handle
                    .submit_block(raw, u64::from(block.header.time))
                    .await
                    .unwrap()
                    .unwrap();
            }

            let server = Server::new(handle.clone(), test_clock);
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;

            let over_header_items: Vec<String> = (0..=BATCH_CHECKPOINT_REQUESTS_MAX)
                .map(|id| {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"method":"blockchain.block.header","params":[0,10]}}"#
                    )
                })
                .collect();
            let over_header_batch = format!("[{}]", over_header_items.join(","));
            let over_header_reply = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                over_header_batch.as_bytes(),
            )
            .await;
            let parsed_over = crate::json::parse(over_header_reply.as_bytes()).unwrap();
            assert_eq!(
                field(field(&parsed_over, "error"), "code").as_i64(),
                Some(ERR_INVALID_REQUEST)
            );
            assert!(
                field(field(&parsed_over, "error"), "message")
                    .as_str()
                    .unwrap()
                    .contains(&BATCH_CHECKPOINT_REQUESTS_MAX.to_string())
            );

            let over_headers_items: Vec<String> = (0..=BATCH_CHECKPOINT_REQUESTS_MAX)
                .map(|id| {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"method":"blockchain.block.headers","params":[0,2,10]}}"#
                    )
                })
                .collect();
            let over_headers_batch = format!("[{}]", over_headers_items.join(","));
            let over_headers_reply = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                over_headers_batch.as_bytes(),
            )
            .await;
            let parsed_over_headers = crate::json::parse(over_headers_reply.as_bytes()).unwrap();
            assert_eq!(
                field(field(&parsed_over_headers, "error"), "code").as_i64(),
                Some(ERR_INVALID_REQUEST)
            );

            let mut at_cap_items = Vec::with_capacity(BATCH_CHECKPOINT_REQUESTS_MAX + 4);
            for id in 0..BATCH_CHECKPOINT_REQUESTS_MAX {
                if id % 2 == 0 {
                    at_cap_items.push(format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"method":"blockchain.block.header","params":[1,10]}}"#
                    ));
                } else {
                    at_cap_items.push(format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"method":"blockchain.block.headers","params":[0,2,10]}}"#
                    ));
                }
            }
            for extra in 0..4 {
                let id = BATCH_CHECKPOINT_REQUESTS_MAX + extra;
                at_cap_items.push(format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"method":"blockchain.block.header","params":[1,0]}}"#
                ));
            }
            let at_cap_batch = format!("[{}]", at_cap_items.join(","));
            let at_cap_reply = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                at_cap_batch.as_bytes(),
            )
            .await;
            let at_cap_parsed = crate::json::parse(at_cap_reply.as_bytes()).unwrap();
            let Value::Array(ref replies) = at_cap_parsed else {
                panic!("expected array reply for batch at checkpoint cap");
            };
            assert_eq!(replies.len(), BATCH_CHECKPOINT_REQUESTS_MAX + 4);
            let expected_branch = crate::merkle::branch(hashes, 1);
            let expected_root = hex_lower_reversed(&expected_branch.root);
            for reply in &replies[..BATCH_CHECKPOINT_REQUESTS_MAX] {
                let result = field(reply, "result");
                assert_eq!(field(result, "root").as_str(), Some(expected_root.as_str()));
            }
            for reply in &replies[BATCH_CHECKPOINT_REQUESTS_MAX..] {
                assert_eq!(
                    field(reply, "result").as_str().unwrap().len(),
                    crate::block::BLOCK_HEADER_SIZE * 2
                );
            }

            let plain_items: Vec<String> = (0..BATCH_CHECKPOINT_REQUESTS_MAX + 10)
                .map(|id| {
                    format!(
                        r#"{{"jsonrpc":"2.0","id":{id},"method":"blockchain.block.header","params":[0]}}"#
                    )
                })
                .collect();
            let plain_batch = format!("[{}]", plain_items.join(","));
            let plain_reply = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                plain_batch.as_bytes(),
            )
            .await;
            let plain_parsed = crate::json::parse(plain_reply.as_bytes()).unwrap();
            let Value::Array(ref plain_replies) = plain_parsed else {
                panic!("expected array reply for plain header batch");
            };
            assert_eq!(plain_replies.len(), BATCH_CHECKPOINT_REQUESTS_MAX + 10);

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn checkpoint_requests_validate_range_cache_branches_invalidate_on_reorg_and_bound_read_slots()
    {
        let mut cache = CheckpointBranchCache::new();
        let dummy_branch = crate::merkle::Branch {
            siblings: vec![[3; 32]],
            root: [7; 32],
        };
        for index in 0..=CHECKPOINT_BRANCH_CACHE_MAX {
            let key = CheckpointBranchKey::new(
                [0; 32],
                std::num::NonZeroUsize::new(index + 1).unwrap(),
                index,
            );
            cache.insert(key, dummy_branch.clone());
            if index == 0 {
                assert!(cache.get(key).is_some());
            }
        }
        assert_eq!(cache.entries.len(), CHECKPOINT_BRANCH_CACHE_MAX);
        assert!(
            cache
                .get(CheckpointBranchKey::new(
                    [0; 32],
                    std::num::NonZeroUsize::new(1).unwrap(),
                    0,
                ))
                .is_none()
        );
        assert!(
            cache
                .get(CheckpointBranchKey::new(
                    [0; 32],
                    std::num::NonZeroUsize::new(CHECKPOINT_BRANCH_CACHE_MAX + 1).unwrap(),
                    CHECKPOINT_BRANCH_CACHE_MAX,
                ))
                .is_some()
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();

            let genesis = crate::chainparams::Network::Regtest.genesis();
            let mut prev = genesis;
            let mut header_at_2 = genesis;
            let mut chain_a_hashes = vec![genesis.hash().to_byte_array()];
            for height in 1..=6 {
                let (block, raw) = mine_regtest_coinbase_block(prev, height, vec![0x51], 0);
                prev = block.header;
                if height == 2 {
                    header_at_2 = prev;
                }
                chain_a_hashes.push(prev.hash().to_byte_array());
                handle
                    .submit_block(raw, u64::from(block.header.time))
                    .await
                    .unwrap()
                    .unwrap();
            }

            let server = Server::new(handle.clone(), test_clock);
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;

            let held_permits = std::sync::Arc::clone(&server.read_slots)
                .acquire_many_owned(u32::try_from(BLOCK_READ_CONCURRENCY_MAX).unwrap())
                .await
                .unwrap();

            let invalid_range = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                br#"{"jsonrpc":"2.0","id":1,"method":"blockchain.block.headers","params":[0,5,3]}"#,
            )
            .await;
            let invalid_range_parsed = crate::json::parse(invalid_range.as_bytes()).unwrap();
            assert_eq!(
                field(field(&invalid_range_parsed, "error"), "code").as_i64(),
                Some(ERR_INVALID_PARAMS)
            );
            assert_eq!(
                field(field(&invalid_range_parsed, "error"), "message").as_str(),
                Some("cp_height must be at least start_height + count - 1")
            );

            let above_tip = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                br#"{"jsonrpc":"2.0","id":2,"method":"blockchain.block.header","params":[1,9]}"#,
            )
            .await;
            let above_tip_parsed = crate::json::parse(above_tip.as_bytes()).unwrap();
            assert_eq!(
                field(field(&above_tip_parsed, "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );
            assert_eq!(
                field(field(&above_tip_parsed, "error"), "message").as_str(),
                Some("cp_height exceeds current chain tip")
            );

            drop(held_permits);

            let valid_header = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                br#"{"jsonrpc":"2.0","id":3,"method":"blockchain.block.header","params":[2,5]}"#,
            )
            .await;
            let valid_header_parsed = crate::json::parse(valid_header.as_bytes()).unwrap();
            let expected_a = crate::merkle::branch(chain_a_hashes[..=5].to_vec(), 2);
            let root_a = hex_lower_reversed(&expected_a.root);
            assert_eq!(
                field(field(&valid_header_parsed, "result"), "root").as_str(),
                Some(root_a.as_str())
            );

            let valid_headers = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                br#"{"jsonrpc":"2.0","id":4,"method":"blockchain.block.headers","params":[0,3,5]}"#,
            )
            .await;
            let valid_headers_parsed = crate::json::parse(valid_headers.as_bytes()).unwrap();
            assert_eq!(
                field(field(&valid_headers_parsed, "result"), "root").as_str(),
                Some(root_a.as_str())
            );

            let held_permits = std::sync::Arc::clone(&server.read_slots)
                .acquire_many_owned(u32::try_from(BLOCK_READ_CONCURRENCY_MAX).unwrap())
                .await
                .unwrap();

            let cached_header = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                br#"{"jsonrpc":"2.0","id":5,"method":"blockchain.block.header","params":[2,5]}"#,
            )
            .await;
            let cached_header_parsed = crate::json::parse(cached_header.as_bytes()).unwrap();
            assert_eq!(
                field(field(&cached_header_parsed, "result"), "root").as_str(),
                Some(root_a.as_str())
            );

            let server_clone = server.clone();
            let mut blocked_task = tokio::spawn(async move {
                let mut local_state = ConnectionState::new(PeerConnectionGuard::Excluded);
                let mut local_deltas = None;
                handle_request_line(
                    &server_clone,
                    &mut local_state,
                    &mut local_deltas,
                    br#"{"jsonrpc":"2.0","id":6,"method":"blockchain.block.header","params":[1,5]}"#,
                )
                .await
            });
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(50), &mut blocked_task)
                    .await
                    .is_err()
            );
            drop(held_permits);
            let unblocked_reply = blocked_task.await.unwrap();
            let unblocked_parsed = crate::json::parse(unblocked_reply.as_bytes()).unwrap();
            let expected_a_h1 = crate::merkle::branch(chain_a_hashes[..=5].to_vec(), 1);
            assert_eq!(
                field(field(&unblocked_parsed, "result"), "root").as_str(),
                Some(hex_lower_reversed(&expected_a_h1.root).as_str())
            );

            let mut fork_prev = header_at_2;
            let mut chain_b_hashes = chain_a_hashes[..=2].to_vec();
            for height in 3..=7 {
                let (block, raw) = mine_regtest_coinbase_block(fork_prev, height, vec![0x52], 1);
                fork_prev = block.header;
                chain_b_hashes.push(fork_prev.hash().to_byte_array());
                let outcome = handle
                    .submit_block(raw, u64::from(block.header.time))
                    .await
                    .unwrap();
                if height <= 6 {
                    assert!(matches!(
                        outcome,
                        Err(crate::submission::SubmitError::Reject(
                            crate::submission::Reject::Inconclusive
                        ))
                    ));
                } else {
                    assert!(outcome.is_ok(), "{outcome:?}");
                }
            }

            let reorged_header = handle_request_line(
                &server,
                &mut state,
                &mut deltas_rx,
                br#"{"jsonrpc":"2.0","id":7,"method":"blockchain.block.header","params":[2,5]}"#,
            )
            .await;
            let reorged_parsed = crate::json::parse(reorged_header.as_bytes()).unwrap();
            let expected_b = crate::merkle::branch(chain_b_hashes[..=5].to_vec(), 2);
            let root_b = hex_lower_reversed(&expected_b.root);
            assert_ne!(root_a, root_b);
            assert_eq!(
                field(field(&reorged_parsed, "result"), "root").as_str(),
                Some(root_b.as_str())
            );

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    const TEST_TLS_CA: &str = "\
-----BEGIN CERTIFICATE-----
MIIBkjCCATmgAwIBAgIUNOZz1g85d27phackvSBUEv9Q/YIwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZWxvLXRlc3QtY2EwIBcNMjYxMjMwMTYwNTU2WhgPMjEyNjEy
MDYxNjA1NTZaMBYxFDASBgNVBAMMC2Vsby10ZXN0LWNhMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEjOAA0wgSriQzxBy+hs2W5XNyOu8+UryFnN2+2pIeAE2xFCMO
XiEcOTNvuDET+cgXPCGWQ/GJx25e/tuKxDt7A6NjMGEwHQYDVR0OBBYEFNc90P8Z
xf0tjByU0JdXZR0KgrtyMB8GA1UdIwQYMBaAFNc90P8Zxf0tjByU0JdXZR0Kgrty
MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0cA
MEQCID1fu9Lox6RLyskwpRxen0jmhoS1FDKmH/gPNOIeLz5WAiBUNb0IFCKFfZKt
CguPRTUhFDLPHDsg1jGHmqZpFiUdKg==
-----END CERTIFICATE-----
";

    const TEST_TLS_CERT_A: &str = "\
-----BEGIN CERTIFICATE-----
MIIBwjCCAWegAwIBAgIUBSGtRaUPOWPd/RFrmdDyMb3GD7swCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZWxvLXRlc3QtY2EwIBcNMjYxMjMwMTYwNTU2WhgPMjEyNjEy
MDYxNjA1NTZaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABDiZzwTWpErOC+wvsomvOLcZkd8sw04ofLP4PaDceMkFZ083kwz+
ehtqGw0SzYNW0h2OJrb6TvJeWU71DbQj+w2jgZIwgY8wDAYDVR0TAQH/BAIwADAO
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwGgYDVR0RBBMwEYIJ
bG9jYWxob3N0hwR/AAABMB0GA1UdDgQWBBSuAHARR5AuFHzfkoPZEEY0S78/KTAf
BgNVHSMEGDAWgBTXPdD/GcX9LYwclNCXV2UdCoK7cjAKBggqhkjOPQQDAgNJADBG
AiEA+L/BMt8bjB3zQrTssJ8h8NVZOxPATDxaqcyfJw0B98kCIQD8ewSJz3rYlxyp
pyV6daYHGkgTvfjQOYEHkWLvb/JS0A==
-----END CERTIFICATE-----
";

    const TEST_TLS_KEY_A: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIDXybbPrEmlbCuTQBfk61elsrx55BpJqvRcRnd++ZAoyoAoGCCqGSM49
AwEHoUQDQgAEOJnPBNakSs4L7C+yia84txmR3yzDTih8s/g9oNx4yQVnTzeTDP56
G2obDRLNg1bSHY4mtvpO8l5ZTvUNtCP7DQ==
-----END EC PRIVATE KEY-----
";

    const TEST_TLS_KEY_B: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgM8aX5jlXQEejeygs
OztmHh3YLEBv6zeKmr7GjjgGH7KhRANCAASa4u5r9O+q8VBQxE079kHX8M50Epw8
kcweHjyKT461gtNvI6WO3hF2OugpQqOL+HNwjgq6IymLUejH6zHP0h42
-----END PRIVATE KEY-----
";

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("elo-electrum-{tag}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_test_tls_files(
        dir: &std::path::Path,
        cert: &str,
        key: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let cert_path = dir.join("electrum.crt");
        let key_path = dir.join("electrum.key");
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        (cert_path, key_path)
    }

    fn test_tls_connector(cert_pem: &str) -> tokio_rustls::TlsConnector {
        use rustls::pki_types::pem::PemObject;

        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        #[expect(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
    }

    #[test]
    fn load_tls_acceptor_rejects_missing_invalid_and_mismatched_pems() {
        let dir = temp_dir("tls-pem-validation");
        let missing_cert = dir.join("missing.crt");
        let missing_key = dir.join("missing.key");
        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);

        assert!(load_tls_acceptor(&cert_path, &key_path).is_ok());

        let err = load_tls_acceptor(&missing_cert, &key_path).err().unwrap();
        assert!(matches!(
            err,
            TlsConfigError::ReadFile {
                flag: "--electrum-tls-cert",
                ..
            }
        ));
        assert!(err.to_string().contains("--electrum-tls-cert"));

        let err = load_tls_acceptor(&cert_path, &missing_key).err().unwrap();
        assert!(matches!(
            err,
            TlsConfigError::ReadFile {
                flag: "--electrum-tls-key",
                ..
            }
        ));
        assert!(err.to_string().contains("--electrum-tls-key"));

        let bad_cert = dir.join("bad.crt");
        std::fs::write(&bad_cert, "not a pem file\n").unwrap();
        let err = load_tls_acceptor(&bad_cert, &key_path).err().unwrap();
        assert!(matches!(
            err,
            TlsConfigError::EmptyCertChain {
                swapped_key_flag: None,
                ..
            }
        ));
        let msg = err.to_string();
        assert!(msg.contains("--electrum-tls-cert"), "{msg}");
        assert!(msg.contains("-----BEGIN CERTIFICATE-----"), "{msg}");
        assert!(!msg.contains("did you swap"), "{msg}");

        let bad_key = dir.join("bad.key");
        std::fs::write(&bad_key, "not a pem key\n").unwrap();
        let err = load_tls_acceptor(&cert_path, &bad_key).err().unwrap();
        assert!(matches!(err, TlsConfigError::InvalidKeyPem { .. }));
        let msg = err.to_string();
        assert!(msg.contains("--electrum-tls-key"), "{msg}");
        assert!(msg.contains("-----BEGIN PRIVATE KEY-----"), "{msg}");
        assert!(!msg.contains("no items found"), "{msg}");

        for (name, content) in [
            ("swapped-pkcs8.crt", TEST_TLS_KEY_B),
            (
                "swapped-rsa.crt",
                "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
            ),
            (
                "swapped-ec.crt",
                "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n",
            ),
            (
                "swapped-encrypted.crt",
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
            ),
            (
                "swapped-legacy.crt",
                "-----BEGIN RSA PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\n\r\nAAAA\r\n-----END RSA PRIVATE KEY-----\r\n",
            ),
        ] {
            let swapped_cert = dir.join(name);
            std::fs::write(&swapped_cert, content).unwrap();
            let err = load_tls_acceptor(&swapped_cert, &key_path).err().unwrap();
            assert!(matches!(
                err,
                TlsConfigError::EmptyCertChain {
                    flag: "--electrum-tls-cert",
                    swapped_key_flag: Some("--electrum-tls-key"),
                    ..
                }
            ));
            let msg = err.to_string();
            assert!(msg.contains("--electrum-tls-cert"), "{msg}");
            assert!(msg.contains("--electrum-tls-key"), "{msg}");
            assert!(msg.contains("did you swap"), "{msg}");
        }

        let err = load_tls_acceptor(&cert_path, &cert_path).err().unwrap();
        assert!(matches!(err, TlsConfigError::InvalidKeyPem { .. }));
        let msg = err.to_string();
        assert!(msg.contains("--electrum-tls-cert"), "{msg}");
        assert!(msg.contains("--electrum-tls-key"), "{msg}");
        assert!(msg.contains("did you swap"), "{msg}");

        let pkcs8_encrypted_key = dir.join("encrypted-pkcs8.key");
        std::fs::write(
            &pkcs8_encrypted_key,
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQI\n-----END ENCRYPTED PRIVATE KEY-----\n",
        )
        .unwrap();
        let err = load_tls_acceptor(&cert_path, &pkcs8_encrypted_key)
            .err()
            .unwrap();
        assert!(matches!(err, TlsConfigError::InvalidKeyPem { .. }));
        let msg = err.to_string();
        assert!(msg.contains("--electrum-tls-key"), "{msg}");
        assert!(msg.contains("passphrase-encrypted"), "{msg}");
        assert!(msg.contains("decrypt"), "{msg}");

        let legacy_encrypted_key = dir.join("encrypted-legacy.key");
        std::fs::write(
            &legacy_encrypted_key,
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        let err = load_tls_acceptor(&cert_path, &legacy_encrypted_key)
            .err()
            .unwrap();
        assert!(matches!(err, TlsConfigError::InvalidKeyPem { .. }));
        let msg = err.to_string();
        assert!(msg.contains("--electrum-tls-key"), "{msg}");
        assert!(msg.contains("passphrase-encrypted"), "{msg}");
        assert!(msg.contains("decrypt"), "{msg}");

        let corrupt_cert = dir.join("corrupt.crt");
        std::fs::write(
            &corrupt_cert,
            "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err = load_tls_acceptor(&corrupt_cert, &key_path).err().unwrap();
        assert!(matches!(err, TlsConfigError::InvalidCertPem { .. }));
        let msg = err.to_string();
        assert!(msg.contains("--electrum-tls-cert"), "{msg}");
        assert!(!msg.contains("did you swap"), "{msg}");

        let corrupt_key = dir.join("corrupt.key");
        std::fs::write(
            &corrupt_key,
            "-----BEGIN PRIVATE KEY-----\n!!!not-base64!!!\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let err = load_tls_acceptor(&cert_path, &corrupt_key).err().unwrap();
        assert!(matches!(err, TlsConfigError::InvalidKeyPem { .. }));
        let msg = err.to_string();
        assert!(msg.contains("--electrum-tls-key"), "{msg}");
        assert!(!msg.contains("passphrase-encrypted"), "{msg}");
        assert!(!msg.contains("did you swap"), "{msg}");
        assert!(!msg.contains("no PEM private key found"), "{msg}");

        let mismatch_key = dir.join("mismatch.key");
        std::fs::write(&mismatch_key, TEST_TLS_KEY_B).unwrap();
        let err = load_tls_acceptor(&cert_path, &mismatch_key).err().unwrap();
        assert!(matches!(
            err,
            TlsConfigError::ServerConfig {
                cert_flag: "--electrum-tls-cert",
                key_flag: "--electrum-tls-key",
                ..
            }
        ));
        let msg = err.to_string();
        assert!(msg.contains("invalid TLS certificate"), "{msg}");
        assert!(msg.contains("--electrum-tls-cert"), "{msg}");
        assert!(msg.contains("--electrum-tls-key"), "{msg}");
        assert!(msg.contains(&cert_path.display().to_string()), "{msg}");
        assert!(msg.contains(&mismatch_key.display().to_string()), "{msg}");
        assert!(
            msg.contains("private key does not match certificate public key"),
            "{msg}"
        );

        let no_certs_err = TlsConfigError::ServerConfig {
            cert_flag: "--electrum-tls-cert",
            cert_path: cert_path.clone(),
            key_flag: "--electrum-tls-key",
            key_path: key_path.clone(),
            source: Box::new(rustls::Error::NoCertificatesPresented),
        };
        let msg = no_certs_err.to_string();
        assert!(msg.contains("--electrum-tls-cert"), "{msg}");
        assert!(msg.contains("--electrum-tls-key"), "{msg}");
        assert!(msg.contains("-----BEGIN CERTIFICATE-----"), "{msg}");

        for source in [
            rustls::Error::General("synthetic rustls failure".to_owned()),
            rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown),
        ] {
            let detail = source.to_string();
            let error = TlsConfigError::ServerConfig {
                cert_flag: "--electrum-tls-cert",
                cert_path: cert_path.clone(),
                key_flag: "--electrum-tls-key",
                key_path: key_path.clone(),
                source: Box::new(source),
            };
            let msg = error.to_string();
            assert!(msg.contains("--electrum-tls-cert"), "{msg}");
            assert!(msg.contains("--electrum-tls-key"), "{msg}");
            assert!(msg.contains(&detail), "{msg}");
            assert!(!msg.contains("does not match"), "{msg}");
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pem_hints_ignore_unrelated_text_and_preserve_parse_failures() {
        let dir = temp_dir("tls-pem-hints");
        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let bad = dir.join("invalid.pem");
        std::fs::write(&bad, "example: -----BEGIN PRIVATE KEY-----\n").unwrap();
        let error = load_tls_acceptor(&bad, &key_path).err().unwrap();
        assert!(!error.to_string().contains("did you swap"), "{error}");

        for text in [
            "example: -----BEGIN CERTIFICATE-----\n",
            "example: -----BEGIN ENCRYPTED PRIVATE KEY-----\n",
            "Proc-Type: 4,ENCRYPTED\n",
        ] {
            std::fs::write(&bad, text).unwrap();
            let error = load_tls_acceptor(&cert_path, &bad).err().unwrap();
            assert!(
                error.to_string().contains("no PEM private key found"),
                "{error}"
            );
        }

        for extra in [
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----\n",
        ] {
            let corrupt = "-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----\n";
            std::fs::write(&bad, format!("{corrupt}{extra}")).unwrap();
            let error = load_tls_acceptor(&cert_path, &bad).err().unwrap();
            assert!(error.to_string().contains("base64 decode error"), "{error}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn malformed_pem_labels_do_not_echo_file_contents() {
        let dir = temp_dir("tls-pem-labels");
        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let bad = dir.join("invalid.pem");
        for (input, expected) in [
            (
                "-----BEGIN PRIVATE KEY-----secret",
                "invalid PEM section start",
            ),
            ("-----BEGIN secret-----\n", "missing PEM section end marker"),
        ] {
            std::fs::write(&bad, input).unwrap();
            let error = load_tls_acceptor(&cert_path, &bad).err().unwrap();
            assert!(
                matches!(error, TlsConfigError::InvalidKeyPem { detail, .. } if detail == expected)
            );
            let error = load_wss_tls_acceptor(&bad, &key_path).err().unwrap();
            assert!(
                matches!(error, TlsConfigError::InvalidCertPem { detail, .. } if detail == expected)
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn spawn_tls_test_chain_owner() -> (crate::chain::ChainOwner, crate::chain::ChainHandle) {
        let script_pool =
            crate::script_pool::ScriptPool::new(crate::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap();
        crate::chain::ChainOwner::spawn_with_config(
            crate::chainparams::Network::Regtest,
            crate::chain::DEFAULT_MEMPOOL_BYTES,
            script_pool,
        )
        .unwrap()
    }

    async fn run_and_drain<E>(
        mut runner: Runner,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
        metrics: &crate::metrics::Metrics,
        mut on_log: impl FnMut(&crate::logging::Event<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let result = match race_shutdown(&mut shutdown_rx, runner.run(metrics, &mut on_log)).await {
            Some(Ok(never)) => match never {},
            Some(Err(err)) => Err(err),
            None => Ok(()),
        };
        runner.drain(metrics).await;
        result
    }

    #[test]
    fn tls_server_serves_version_features_and_headers_subscribe() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

        let dir = temp_dir("tls-e2e");
        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let acceptor = load_tls_acceptor(&cert_path, &key_path).unwrap();
        let connector = test_tls_connector(TEST_TLS_CA);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let (tcp_listener, tcp_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (tls_listener, tls_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));
            let serve_metrics = std::rc::Rc::clone(&metrics);
            let server = Server::new(handle.clone(), test_clock).with_advertised_host(
                AdvertisedHost {
                    host: crate::config::ElectrumPublicHost::new("example.org").unwrap(),
                    ports: Endpoints::new(
                        Some(std::num::NonZeroU16::new(tcp_bound.port()).unwrap()),
                        Some(std::num::NonZeroU16::new(tls_bound.port()).unwrap()),
                        None,
                        None,
                    )
                    .unwrap(),
                },
            );
            let runner = server.into_runner(
                Endpoints::new(
                    Some(tcp_listener),
                    Some(TlsListener {
                        listener: tls_listener,
                        acceptor,
                    }),
                    None,
                    None,
                )
                .unwrap(),
            );
            let serve_task = tokio::task::spawn_local(async move {
                run_and_drain(runner, shutdown_rx, &serve_metrics, |_| {
                    Ok::<(), std::convert::Infallible>(())
                })
                .await
                .unwrap();
            });

            let raw_tls = tokio::net::TcpStream::connect(tls_bound).await.unwrap();
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let tls_stream = connector.connect(server_name, raw_tls).await.unwrap();
            let (read_half, mut writer) = tokio::io::split(tls_stream);
            let mut reader = tokio::io::BufReader::new(read_half);

            writer
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.version\",\"params\":[\"wallet\",\"1.4\"]}\n",
                )
                .await
                .unwrap();
            writer.flush().await.unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let version_reply = crate::json::parse(line.trim().as_bytes()).unwrap();
            let Value::Array(version_arr) = field(&version_reply, "result") else {
                panic!("expected array result");
            };
            assert_eq!(version_arr[0].as_str(), Some(SERVER_VERSION));
            assert_eq!(version_arr[1].as_str(), Some("1.4"));

            writer
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"server.features\",\"params\":[]}\n")
                .await
                .unwrap();
            writer.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let features_reply = crate::json::parse(line.trim().as_bytes()).unwrap();
            let host_entry = field(field(field(&features_reply, "result"), "hosts"), "example.org");
            assert_eq!(
                field(host_entry, "ssl_port").as_u64(),
                Some(u64::from(tls_bound.port()))
            );
            assert_eq!(
                field(host_entry, "tcp_port").as_u64(),
                Some(u64::from(tcp_bound.port()))
            );

            writer
                .write_all(
                    b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"blockchain.headers.subscribe\",\"params\":[]}\n",
                )
                .await
                .unwrap();
            writer.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let headers_reply = crate::json::parse(line.trim().as_bytes()).unwrap();
            let header_result = field(&headers_reply, "result");
            assert_eq!(field(header_result, "height").as_u64(), Some(0));
            assert_eq!(field(header_result, "hex").as_str().unwrap().len(), 160);

            let plain_stream = tokio::net::TcpStream::connect(tcp_bound).await.unwrap();
            let (plain_read, mut plain_write) = plain_stream.into_split();
            let mut plain_reader = tokio::io::BufReader::new(plain_read);
            plain_write
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"server.ping\",\"params\":[]}\n")
                .await
                .unwrap();
            plain_write.flush().await.unwrap();
            line.clear();
            plain_reader.read_line(&mut line).await.unwrap();
            let ping_reply = crate::json::parse(line.trim().as_bytes()).unwrap();
            assert_eq!(field(&ping_reply, "result"), &Value::Null);

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tls_plaintext_bytes_close_cleanly_and_stalled_handshake_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = temp_dir("tls-faults");
        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let acceptor = load_tls_acceptor(&cert_path, &key_path).unwrap();
        let connector = test_tls_connector(TEST_TLS_CA);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let (tls_listener, tls_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));
            let metrics_task = std::rc::Rc::clone(&metrics);
            let server = Server::new(handle.clone(), test_clock);
            let runner = server.into_runner(
                Endpoints::new(
                    None,
                    Some(TlsListener {
                        listener: tls_listener,
                        acceptor,
                    }),
                    None,
                    None,
                )
                .unwrap(),
            );
            let serve_task = tokio::task::spawn_local(async move {
                run_and_drain(runner, shutdown_rx, &metrics_task, |_| {
                    Ok::<(), std::convert::Infallible>(())
                })
                .await
                .unwrap();
            });

            let mut plaintext_client = tokio::net::TcpStream::connect(tls_bound).await.unwrap();
            plaintext_client
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.ping\"}\n")
                .await
                .unwrap();
            plaintext_client.flush().await.unwrap();
            let mut reply_bytes = Vec::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                plaintext_client.read_to_end(&mut reply_bytes),
            )
            .await
            .expect("plaintext probe on TLS port timed out");
            assert!(!reply_bytes.windows(7).any(|window| window == b"jsonrpc"));
            drop(plaintext_client);
            let mut probe = [0u8; 64];

            for _ in 0..50 {
                let text = metrics.text();
                if text.contains("elo_electrum_failures_total{kind=\"io\"} 1\n")
                    && text.contains("elo_electrum_connections 0\n")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let text = metrics.text();
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"io\"} 1\n"),
                "{text}"
            );
            assert!(text.contains("elo_electrum_connections 0\n"), "{text}");

            tokio::time::pause();
            let mut stalled_client = tokio::net::TcpStream::connect(tls_bound).await.unwrap();
            for _ in 0..20 {
                if metrics.text().contains("elo_electrum_connections 1\n") {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 1\n"), "{text}");

            tokio::time::advance(TLS_HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(1)).await;
            for _ in 0..50 {
                let text = metrics.text();
                if text.contains("elo_electrum_connections 0\n")
                    && text.contains("elo_electrum_failures_total{kind=\"timeout\"} 1\n")
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 0\n"), "{text}");
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"timeout\"} 1\n"),
                "{text}"
            );
            let stalled_read = stalled_client.read(&mut probe).await;
            assert!(matches!(stalled_read, Ok(0) | Err(_)));
            drop(stalled_client);
            tokio::time::resume();

            let raw_tls = tokio::net::TcpStream::connect(tls_bound).await.unwrap();
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls_stream = connector
                .connect(server_name.clone(), raw_tls)
                .await
                .unwrap();

            let raw_tls = tokio::net::TcpStream::connect(tls_bound).await.unwrap();
            let mut abrupt_client = connector.connect(server_name, raw_tls).await.unwrap();
            abrupt_client
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.ping\"}\n")
                .await
                .unwrap();
            abrupt_client.flush().await.unwrap();
            assert!(abrupt_client.read(&mut probe).await.unwrap() > 0);
            let (mut abrupt_tcp, _) = abrupt_client.into_inner();
            abrupt_tcp.shutdown().await.unwrap();
            for _ in 0..200 {
                if metrics.text().contains("elo_electrum_connections 1\n") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 1\n"), "{text}");
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"io\"} 1\n"),
                "{text}"
            );

            let _ = shutdown_tx.send(true);
            assert_eq!(tls_stream.read(&mut probe).await.unwrap(), 0);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tls_and_plaintext_share_connection_cap_and_drain() {
        use tokio::io::AsyncReadExt;

        let dir = temp_dir("tls-shared-cap");
        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let acceptor = load_tls_acceptor(&cert_path, &key_path).unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let (tcp_listener, tcp_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (tls_listener, tls_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));
            let metrics_task = std::rc::Rc::clone(&metrics);
            let saturated_count = std::rc::Rc::new(std::cell::Cell::new(0usize));
            let saturated_task = std::rc::Rc::clone(&saturated_count);
            let server = Server::new(handle.clone(), test_clock);
            let runner = server.into_runner(
                Endpoints::new(
                    Some(tcp_listener),
                    Some(TlsListener {
                        listener: tls_listener,
                        acceptor,
                    }),
                    None,
                    None,
                )
                .unwrap(),
            );
            let serve_task = tokio::task::spawn_local(async move {
                run_and_drain(runner, shutdown_rx, &metrics_task, |event| {
                    if matches!(event, crate::logging::Event::ElectrumSaturated { .. }) {
                        saturated_task.set(saturated_task.get() + 1);
                    }
                    Ok::<(), std::convert::Infallible>(())
                })
                .await
                .unwrap();
            });

            let half = CONNECTIONS_MAX / 2;
            let mut clients = Vec::with_capacity(CONNECTIONS_MAX);
            for _ in 0..half {
                clients.push(tokio::net::TcpStream::connect(tcp_bound).await.unwrap());
            }
            for _ in half..CONNECTIONS_MAX {
                clients.push(tokio::net::TcpStream::connect(tls_bound).await.unwrap());
            }
            let cap_line = format!("elo_electrum_connections {CONNECTIONS_MAX}\n");
            for _ in 0..100 {
                if metrics.text().contains(&cap_line) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let text = metrics.text();
            assert!(text.contains(&cap_line), "{text}");

            let mut excess_tls = tokio::net::TcpStream::connect(tls_bound).await.unwrap();
            let mut byte = [0u8; 1];
            let read_excess = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                excess_tls.read(&mut byte),
            )
            .await
            .expect("excess TLS read timed out");
            assert!(matches!(read_excess, Ok(0) | Err(_)));
            for _ in 0..50 {
                if metrics
                    .text()
                    .contains("elo_electrum_failures_total{kind=\"busy\"} 1\n")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let text = metrics.text();
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"busy\"} 1\n"),
                "{text}"
            );
            assert_eq!(saturated_count.get(), 1);

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("shared drain timed out")
                .unwrap();
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 0\n"), "{text}");
            drop(clients);
            owner.shutdown_without_flush().await.unwrap();
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn ws_build_client_frame(fin: bool, opcode: u8, mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(WS_FRAME_HEADER_BYTES_MAX + payload.len());
        out.push(if fin { 0x80 } else { 0x00 } | (opcode & 0x0f));
        if payload.len() <= 125 {
            out.push(0x80 | payload.len() as u8);
        } else if payload.len() <= usize::from(u16::MAX) {
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, &byte) in payload.iter().enumerate() {
            out.push(byte ^ mask[i & 3]);
        }
        out
    }

    async fn ws_client_handshake<S>(stream: &mut S, key: &str)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let request = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut response = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read(&mut byte).await.unwrap();
            assert!(n > 0, "unexpected EOF during WS handshake");
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                break;
            }
            assert!(response.len() <= 4096);
        }
        let text = std::str::from_utf8(&response).unwrap();
        assert!(
            text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{text}"
        );
        let expected_accept = compute_ws_accept(key);
        let expected_header = format!("Sec-WebSocket-Accept: {expected_accept}\r\n");
        assert!(text.contains(&expected_header), "{text}");
    }

    async fn ws_read_server_frame<S>(stream: &mut S) -> (bool, u8, bool, Vec<u8>)
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        use tokio::io::AsyncReadExt;

        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await.unwrap();
        let fin = (head[0] & 0x80) != 0;
        assert_eq!(head[0] & 0x70, 0);
        let opcode = head[0] & 0x0f;
        let masked = (head[1] & 0x80) != 0;
        let len_code = head[1] & 0x7f;
        let len = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut buf = [0u8; 2];
                stream.read_exact(&mut buf).await.unwrap();
                usize::from(u16::from_be_bytes(buf))
            }
            127 => {
                let mut buf = [0u8; 8];
                stream.read_exact(&mut buf).await.unwrap();
                usize::try_from(u64::from_be_bytes(buf)).unwrap()
            }
            _ => unreachable!(),
        };
        if masked {
            let mut mask = [0u8; 4];
            stream.read_exact(&mut mask).await.unwrap();
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload).await.unwrap();
        }
        (fin, opcode, masked, payload)
    }

    #[test]
    fn ws_handshake_rfc6455_vector_and_validation() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );

        let handshake = |version: &str| {
            format!(
                "GET /electrum HTTP/1.1\r\n\
                 Host: example.org\r\n\
                 upgrade: WebSocket\r\n\
                 connection: keep-alive, Upgrade\r\n\
                 sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 sec-websocket-version: {version}\r\n\
                 Sec-WebSocket-Extensions: permessage-deflate"
            )
        };
        assert_eq!(
            parse_ws_handshake_head(handshake("13").as_bytes()),
            Ok(String::from("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="))
        );
        for version in ["0", "12", "255"] {
            assert_eq!(
                parse_ws_handshake_head(handshake(version).as_bytes()),
                Err(WsHandshakeError::UnsupportedVersion),
                "{version:?}"
            );
        }
        for version in ["", "+13", "013", "256", "13, 12", "invalid"] {
            assert_eq!(
                parse_ws_handshake_head(handshake(version).as_bytes()),
                Err(WsHandshakeError::BadRequest),
                "{version:?}"
            );
        }
        for duplicate in [
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        ] {
            let request = format!("{}\r\n{duplicate}", handshake("13"));
            assert_eq!(
                parse_ws_handshake_head(request.as_bytes()),
                Err(WsHandshakeError::BadRequest),
                "{duplicate}"
            );
        }

        for plain_get in [
            b"GET / HTTP/1.1\r\nHost: localhost".as_slice(),
            b"GET http://localhost/ HTTP/1.1\r\nHost: localhost".as_slice(),
            b"GET https://[::1]:8080/ HTTP/1.1\r\nHost: [::1]:8080".as_slice(),
            b"GET https://[::1]/ HTTP/1.1\r\nHost: [::1]".as_slice(),
            b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nAccept: text/plain"
                .as_slice(),
        ] {
            assert_eq!(
                parse_ws_handshake_head(plain_get),
                Err(WsHandshakeError::UpgradeRequired)
            );
        }

        for non_get in [
            b"POST / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13".as_slice(),
            b"POST / HTTP/1.1\r\nHost: localhost".as_slice(),
            b"HEAD / HTTP/1.1\r\nHost: localhost".as_slice(),
            b"PUT / HTTP/1.1\r\nHost: localhost".as_slice(),
            b"OPTIONS * HTTP/1.1\r\nHost: localhost".as_slice(),
            b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443".as_slice(),
            b"M-SEARCH / HTTP/1.1\r\nHost: localhost".as_slice(),
        ] {
            assert_eq!(
                parse_ws_handshake_head(non_get),
                Err(WsHandshakeError::MethodNotAllowed)
            );
        }

        for bad in [
            b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13".as_slice(),
            b"GET / HTTP/1.0\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13".as_slice(),
            b"GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13".as_slice(),
            b"POST / HTTP/1.1".as_slice(),
            b"G@T / HTTP/1.1\r\nHost: localhost".as_slice(),
            b" / HTTP/1.1\r\nHost: localhost".as_slice(),
            b"GET * HTTP/1.1\r\nHost: localhost".as_slice(),
            b"OPTIONS bad HTTP/1.1\r\nHost: localhost".as_slice(),
            b"GET /#fragment HTTP/1.1\r\nHost: localhost".as_slice(),
            b"GET /bad\tpath HTTP/1.1\r\nHost: localhost".as_slice(),
            b"GET / HTTP/1.1\r\nHost: local host".as_slice(),
            b"GET / HTTP/1.1\r\nHost:".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nHost: localhost".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Extensions: test".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\n: missing".as_slice(),
            b"GET ftp://localhost/ HTTP/1.1\r\nHost: localhost".as_slice(),
            b"GET http://user@localhost/ HTTP/1.1\r\nHost: localhost".as_slice(),
            b"CONNECT localhost HTTP/1.1\r\nHost: localhost".as_slice(),
            b"CONNECT localhost:+443 HTTP/1.1\r\nHost: localhost".as_slice(),
            b"POST invalid HTTP/1.1\r\nHost: localhost".as_slice(),
            b"GET http:/// HTTP/1.1\r\nHost: localhost".as_slice(),
            b"CONNECT localhost:bad HTTP/1.1\r\nHost: localhost".as_slice(),
            b"POST / HTTP/1.1\r\nHost: localhost\r\nBad@Name: value".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nBad(Name): value".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: h2c".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade:".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Protocol: chat".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nSec-WebSocket-Version: 13".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: not-base64!!\r\nSec-WebSocket-Version: 13".as_slice(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: c2hvcnQ=\r\nSec-WebSocket-Version: 13".as_slice(),
        ] {
            assert_eq!(
                parse_ws_handshake_head(bad),
                Err(WsHandshakeError::BadRequest),
                "{:?}", String::from_utf8_lossy(bad)
            );
        }

        for (error, status, required_headers, body_substring) in [
            (
                WsHandshakeError::BadRequest,
                "HTTP/1.1 400 Bad Request\r\n",
                vec!["Connection: close\r\n"],
                "bad request",
            ),
            (
                WsHandshakeError::MethodNotAllowed,
                "HTTP/1.1 405 Method Not Allowed\r\n",
                vec!["Allow: GET\r\n", "Connection: close\r\n"],
                "GET",
            ),
            (
                WsHandshakeError::UpgradeRequired,
                "HTTP/1.1 426 Upgrade Required\r\n",
                vec![
                    "Upgrade: websocket\r\n",
                    "Sec-WebSocket-Version: 13\r\n",
                    "Connection: Upgrade, close\r\n",
                ],
                "WebSocket",
            ),
            (
                WsHandshakeError::UnsupportedVersion,
                "HTTP/1.1 426 Upgrade Required\r\n",
                vec![
                    "Upgrade: websocket\r\n",
                    "Sec-WebSocket-Version: 13\r\n",
                    "Connection: Upgrade, close\r\n",
                ],
                "version 13",
            ),
            (
                WsHandshakeError::HeadTooLarge,
                "HTTP/1.1 431 Request Header Fields Too Large\r\n",
                vec!["Connection: close\r\n"],
                "8192",
            ),
        ] {
            let full = String::from_utf8(error.response(false)).unwrap();
            let (head, body) = full.split_once("\r\n\r\n").unwrap();
            assert!(full.starts_with(status), "{full}");
            for header in &required_headers {
                assert!(full.contains(header), "missing {header:?} in {full}");
            }
            assert!(
                full.contains("Content-Type: text/plain; charset=utf-8\r\n"),
                "{full}"
            );
            assert!(
                full.contains(&format!("Content-Length: {}\r\n", body.len())),
                "{full}"
            );
            assert!(!body.is_empty());
            assert!(body.contains(body_substring), "{body}");

            let head_only = String::from_utf8(error.response(true)).unwrap();
            let (head_no_body, empty_body) = head_only.split_once("\r\n\r\n").unwrap();
            assert_eq!(
                head_no_body,
                head.split_once("\r\nContent-Length:").unwrap().0
            );
            assert!(!head_no_body.contains("Content-Length:"));
            assert!(empty_body.is_empty());
        }
    }

    #[test]
    fn ws_frame_codec_validation_and_roundtrip() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        for len in [0usize, 5, 125, 126, 1024, 65_536] {
            let payload: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let frame = ws_build_client_frame(true, WS_OPCODE_TEXT, mask, &payload);
            assert_eq!(
                decode_ws_frame(&frame[..frame.len() - 1], REQUEST_LINE_BYTES_MAX),
                WsFrameDecode::Incomplete
            );
            match decode_ws_frame(&frame, len) {
                WsFrameDecode::Frame {
                    fin,
                    opcode,
                    payload: decoded,
                    consumed,
                } => {
                    assert!(fin);
                    assert_eq!(opcode, WsOpcode::Text);
                    assert_eq!(decoded, payload);
                    assert_eq!(consumed, frame.len());
                }
                other => panic!("unexpected decode result for len {len}: {other:?}"),
            }
        }

        assert_eq!(
            decode_ws_frame(&[0x81, 0x05, b'h', b'e', b'l', b'l', b'o'], 1024),
            WsFrameDecode::Error(WS_CLOSE_PROTOCOL_UNMASKED)
        );
        assert_eq!(
            decode_ws_frame(&[0xc1, 0x80, 0, 0, 0, 0], 1024),
            WsFrameDecode::Error(WS_CLOSE_PROTOCOL_RSV_BITS)
        );
        assert_eq!(
            decode_ws_frame(
                &ws_build_client_frame(true, WS_OPCODE_BINARY, mask, b"hi"),
                1024
            ),
            WsFrameDecode::Error(WS_CLOSE_BINARY_UNSUPPORTED)
        );
        assert_eq!(
            decode_ws_frame(&ws_build_client_frame(true, 0x3, mask, b""), 1024),
            WsFrameDecode::Error(WS_CLOSE_PROTOCOL_UNKNOWN_OPCODE)
        );
        assert_eq!(
            decode_ws_frame(
                &ws_build_client_frame(false, WS_OPCODE_PING, mask, b"p"),
                1024
            ),
            WsFrameDecode::Error(WS_CLOSE_PROTOCOL_CONTROL_FRAME)
        );
        assert_eq!(
            decode_ws_frame(
                &ws_build_client_frame(true, WS_OPCODE_PING, mask, &[b'p'; 126]),
                1024
            ),
            WsFrameDecode::Error(WS_CLOSE_PROTOCOL_CONTROL_FRAME)
        );
        assert_eq!(
            decode_ws_frame(&[0x81, 0x80 | 126, 0x00, 100, 0, 0, 0, 0], 1024),
            WsFrameDecode::Error(WS_CLOSE_PROTOCOL_LENGTH_ENCODING)
        );
        assert_eq!(
            decode_ws_frame(
                &[0x81, 0x80 | 127, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0],
                1024
            ),
            WsFrameDecode::Error(WS_CLOSE_PROTOCOL_LENGTH_ENCODING)
        );
        assert_eq!(
            decode_ws_frame(
                &ws_build_client_frame(true, WS_OPCODE_TEXT, mask, &[b'x'; 200]),
                128
            ),
            WsFrameDecode::Error(WS_CLOSE_MESSAGE_TOO_BIG_REASON)
        );

        assert_eq!(
            validate_ws_close_payload(&[]),
            WsClose::echo(WS_CLOSE_NORMAL)
        );
        assert_eq!(
            validate_ws_close_payload(&[0x03]),
            WS_CLOSE_PROTOCOL_CLOSE_PAYLOAD
        );
        assert_eq!(
            validate_ws_close_payload(&1000u16.to_be_bytes()),
            WsClose::echo(WS_CLOSE_NORMAL)
        );
        let mut client_close_with_reason = 3000u16.to_be_bytes().to_vec();
        client_close_with_reason.extend_from_slice(b"client goodbye");
        assert_eq!(
            validate_ws_close_payload(&client_close_with_reason),
            WsClose::echo(3000)
        );
        assert_eq!(
            validate_ws_close_payload(&1005u16.to_be_bytes()),
            WS_CLOSE_PROTOCOL_CLOSE_PAYLOAD
        );
        assert_eq!(
            validate_ws_close_payload(&1006u16.to_be_bytes()),
            WS_CLOSE_PROTOCOL_CLOSE_PAYLOAD
        );
        assert_eq!(
            validate_ws_close_payload(&1015u16.to_be_bytes()),
            WS_CLOSE_PROTOCOL_CLOSE_PAYLOAD
        );
        assert_eq!(
            validate_ws_close_payload(&999u16.to_be_bytes()),
            WS_CLOSE_PROTOCOL_CLOSE_PAYLOAD
        );
        assert_eq!(
            validate_ws_close_payload(&[0x03, 0xe8, 0xff, 0xfe]),
            WS_CLOSE_INVALID_UTF8_CLOSE_REASON
        );

        let control = ws_build_client_frame(true, WS_OPCODE_PING, mask, &[0; 125]);
        assert!(matches!(
            decode_ws_frame(&control, 0),
            WsFrameDecode::Frame {
                opcode: WsOpcode::Ping,
                ..
            }
        ));
        assert_eq!(
            decode_ws_frame(
                &[0x81, 0xff, 0x80, 0, 0, 0, 0, 1, 0, 0],
                REQUEST_LINE_BYTES_MAX
            ),
            WsFrameDecode::Error(WS_CLOSE_PROTOCOL_LENGTH_ENCODING)
        );

        assert_eq!(
            decode_ws_frame(&[0x81, 0xff, 0, 0, 0, 0, 0, 1, 0, 1], 65_536),
            WsFrameDecode::Error(WS_CLOSE_MESSAGE_TOO_BIG_REASON)
        );

        let echo_close = encode_ws_close_frame(WsClose::echo(WS_CLOSE_NORMAL));
        assert_eq!(echo_close, vec![0x88, 0x02, 0x03, 0xe8]);
        let reason_close = encode_ws_close_frame(WS_CLOSE_MESSAGE_TOO_BIG_REASON);
        assert_eq!(reason_close[0], 0x80 | WS_OPCODE_CLOSE);
        assert_eq!(
            usize::from(reason_close[1]),
            2 + WS_CLOSE_MESSAGE_TOO_BIG_REASON.reason.len()
        );
        assert!(usize::from(reason_close[1]) <= WS_CONTROL_PAYLOAD_BYTES_MAX);
        assert_eq!(&reason_close[2..4], &WS_CLOSE_MESSAGE_TOO_BIG.to_be_bytes());
        assert_eq!(
            std::str::from_utf8(&reason_close[4..]).unwrap(),
            WS_CLOSE_MESSAGE_TOO_BIG_REASON.reason
        );
        assert!(WS_CLOSE_MESSAGE_TOO_BIG_REASON.reason.contains("1048576"));

        let max_reason = concat!(
            "012345678901234567890123456789012345678901234567890123456789",
            "012345678901234567890123456789012345678901234567890123456789",
            "€"
        );
        assert_eq!(max_reason.len(), WS_CLOSE_REASON_BYTES_MAX);
        let frame = encode_ws_close_frame(WsClose::new(1002, max_reason));
        assert_eq!(&frame[..4], &[0x88, 125, 0x03, 0xea]);
        assert_eq!(&frame[4..], max_reason.as_bytes());

        let encoded = encode_ws_frame(WsOpcode::Text, b"hello");
        assert_eq!(encoded, b"\x81\x05hello");
        let encoded = encode_ws_frame(WsOpcode::Text, &[b'a'; 126]);
        assert_eq!(&encoded[..4], &[0x81, 126, 0, 126]);
        assert_eq!(encoded.len(), 4 + 126);
        let encoded = encode_ws_frame(WsOpcode::Text, &[b'b'; 65_536]);
        assert_eq!(&encoded[..10], &[0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0]);
        assert_eq!(encoded.len(), 10 + 65_536);
    }

    #[test]
    fn load_wss_tls_acceptor_reports_wss_flags() {
        let dir = temp_dir("wss-tls-loader");
        let missing_cert = dir.join("missing.crt");
        let (_, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let err = load_wss_tls_acceptor(&missing_cert, &key_path)
            .err()
            .unwrap();
        assert!(err.to_string().contains("--electrum-wss-cert"), "{err}");

        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let missing_key = dir.join("missing.key");
        let err = load_wss_tls_acceptor(&cert_path, &missing_key)
            .err()
            .unwrap();
        assert!(err.to_string().contains("--electrum-wss-key"), "{err}");

        let err = load_wss_tls_acceptor(&key_path, &cert_path).err().unwrap();
        let msg = err.to_string();
        assert!(msg.contains("--electrum-wss-cert"), "{msg}");
        assert!(msg.contains("--electrum-wss-key"), "{msg}");
        assert!(msg.contains("did you swap"), "{msg}");

        let err = load_wss_tls_acceptor(&cert_path, &cert_path).err().unwrap();
        let msg = err.to_string();
        assert!(msg.contains("--electrum-wss-cert"), "{msg}");
        assert!(msg.contains("--electrum-wss-key"), "{msg}");
        assert!(msg.contains("did you swap"), "{msg}");

        let encrypted_key = dir.join("wss-encrypted.key");
        std::fs::write(
            &encrypted_key,
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
        )
        .unwrap();
        let err = load_wss_tls_acceptor(&cert_path, &encrypted_key)
            .err()
            .unwrap();
        let msg = err.to_string();
        assert!(msg.contains("--electrum-wss-key"), "{msg}");
        assert!(msg.contains("passphrase-encrypted"), "{msg}");

        let legacy_encrypted_key = dir.join("wss-legacy-encrypted.key");
        std::fs::write(
            &legacy_encrypted_key,
            "-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END EC PRIVATE KEY-----\n",
        )
        .unwrap();
        let err = load_wss_tls_acceptor(&cert_path, &legacy_encrypted_key)
            .err()
            .unwrap();
        let msg = err.to_string();
        assert!(msg.contains("--electrum-wss-key"), "{msg}");
        assert!(msg.contains("passphrase-encrypted"), "{msg}");

        let bad_cert = dir.join("wss-bad.crt");
        std::fs::write(&bad_cert, "not a pem file\n").unwrap();
        let err = load_wss_tls_acceptor(&bad_cert, &key_path).err().unwrap();
        let msg = err.to_string();
        assert!(msg.contains("--electrum-wss-cert"), "{msg}");
        assert!(msg.contains("-----BEGIN CERTIFICATE-----"), "{msg}");

        let mismatch_key = dir.join("wss-mismatch.key");
        std::fs::write(&mismatch_key, TEST_TLS_KEY_B).unwrap();
        let err = load_wss_tls_acceptor(&cert_path, &mismatch_key)
            .err()
            .unwrap();
        let msg = err.to_string();
        assert!(msg.contains("--electrum-wss-cert"), "{msg}");
        assert!(msg.contains("--electrum-wss-key"), "{msg}");
        assert!(
            msg.contains("private key does not match certificate public key"),
            "{msg}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ws_and_wss_server_serves_rpc_features_and_live_subscriptions() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = temp_dir("ws-wss-e2e");
        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let tls_acceptor = load_tls_acceptor(&cert_path, &key_path).unwrap();
        let wss_acceptor = load_wss_tls_acceptor(&cert_path, &key_path).unwrap();
        let connector = test_tls_connector(TEST_TLS_CA);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let script_a = vec![0x51, 0x01, 0xaa];
            let sh_a_hash = crate::txindex::script_hash(&script_a);
            let sh_a = format_script_hash(sh_a_hash);
            let (_block1, raw1) = mine_regtest_coinbase_block(genesis, 1, script_a.clone(), 1);

            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut index_runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            index_runner.run_all_to_height(indexes, 0).await;

            let unadvertised = Server::new(handle.clone(), test_clock);
            let features_without_host = server_features_json(&unadvertised, ProtocolVersion::MIN);
            assert_eq!(field(&features_without_host, "hosts"), &Value::Object(Vec::new()));

            let (tcp_listener, tcp_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (tls_listener, tls_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (ws_listener, ws_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (wss_listener, wss_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));
            let serve_metrics = std::rc::Rc::clone(&metrics);
            let server = Server::new(handle.clone(), test_clock).with_advertised_host(
                AdvertisedHost {
                    host: crate::config::ElectrumPublicHost::new("example.org").unwrap(),
                    ports: Endpoints::new(
                        Some(std::num::NonZeroU16::new(tcp_bound.port()).unwrap()),
                        Some(std::num::NonZeroU16::new(tls_bound.port()).unwrap()),
                        Some(std::num::NonZeroU16::new(ws_bound.port()).unwrap()),
                        Some(std::num::NonZeroU16::new(wss_bound.port()).unwrap()),
                    )
                    .unwrap(),
                },
            );
            let runner = server.into_runner(
                Endpoints::new(
                    Some(tcp_listener),
                    Some(TlsListener {
                        listener: tls_listener,
                        acceptor: tls_acceptor,
                    }),
                    Some(ws_listener),
                    Some(TlsListener {
                        listener: wss_listener,
                        acceptor: wss_acceptor,
                    }),
                )
                .unwrap(),
            );
            let serve_task = tokio::task::spawn_local(async move {
                run_and_drain(runner, shutdown_rx, &serve_metrics, |_| {
                    Ok::<(), std::convert::Infallible>(())
                })
                .await
                .unwrap();
            });

            let mask = [0x12, 0x34, 0x56, 0x78];

            let mut ws_stream = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            ws_client_handshake(&mut ws_stream, "dGhlIHNhbXBsZSBub25jZQ==").await;

            let version_req = br#"{"jsonrpc":"2.0","id":1,"method":"server.version","params":["wallet","1.4"]}"#;
            ws_stream
                .write_all(&ws_build_client_frame(true, WS_OPCODE_TEXT, mask, version_req))
                .await
                .unwrap();
            let (fin, opcode, masked, payload) = ws_read_server_frame(&mut ws_stream).await;
            assert!(fin && opcode == WS_OPCODE_TEXT && !masked);
            assert!(!payload.ends_with(b"\n") && !payload.ends_with(b"\r"));
            let version_reply = crate::json::parse(&payload).unwrap();
            let Value::Array(version_arr) = field(&version_reply, "result") else {
                panic!("expected array result");
            };
            assert_eq!(version_arr[0].as_str(), Some(SERVER_VERSION));

            let batch_req = br#"[{"jsonrpc":"2.0","id":2,"method":"server.ping","params":[]},{"jsonrpc":"2.0","id":3,"method":"server.features","params":[]}]"#;
            ws_stream
                .write_all(&ws_build_client_frame(true, WS_OPCODE_TEXT, mask, batch_req))
                .await
                .unwrap();
            let (fin, opcode, masked, payload) = ws_read_server_frame(&mut ws_stream).await;
            assert!(fin && opcode == WS_OPCODE_TEXT && !masked);
            assert!(!payload.ends_with(b"\n"));
            let batch_parsed = crate::json::parse(&payload).unwrap();
            let Value::Array(batch_reply) = &batch_parsed else {
                panic!("expected batch array");
            };
            assert_eq!(batch_reply.len(), 2);
            let host_entry = field(
                field(field(&batch_reply[1], "result"), "hosts"),
                "example.org",
            );
            assert_eq!(field(host_entry, "tcp_port").as_u64(), Some(u64::from(tcp_bound.port())));
            assert_eq!(field(host_entry, "ssl_port").as_u64(), Some(u64::from(tls_bound.port())));
            assert_eq!(field(host_entry, "ws_port").as_u64(), Some(u64::from(ws_bound.port())));
            assert_eq!(field(host_entry, "wss_port").as_u64(), Some(u64::from(wss_bound.port())));

            let frag_req = br#"{"jsonrpc":"2.0","id":4,"method":"server.ping","params":[]}"#;
            let split = frag_req.len() / 2;
            ws_stream
                .write_all(&ws_build_client_frame(false, WS_OPCODE_TEXT, mask, &frag_req[..split]))
                .await
                .unwrap();
            ws_stream
                .write_all(&ws_build_client_frame(true, WS_OPCODE_PING, mask, b"hb"))
                .await
                .unwrap();
            ws_stream
                .write_all(&ws_build_client_frame(true, WS_OPCODE_PONG, mask, b"unsolicited"))
                .await
                .unwrap();
            ws_stream
                .write_all(&ws_build_client_frame(true, WS_OPCODE_CONTINUATION, mask, &frag_req[split..]))
                .await
                .unwrap();

            let (fin, opcode, masked, pong_payload) = ws_read_server_frame(&mut ws_stream).await;
            assert!(fin && opcode == WS_OPCODE_PONG && !masked);
            assert_eq!(pong_payload, b"hb");

            let (fin, opcode, masked, payload) = ws_read_server_frame(&mut ws_stream).await;
            assert!(fin && opcode == WS_OPCODE_TEXT && !masked);
            assert!(!payload.ends_with(b"\n"));
            let ping_reply = crate::json::parse(&payload).unwrap();
            assert_eq!(field(&ping_reply, "id").as_u64(), Some(4));
            assert_eq!(field(&ping_reply, "result"), &Value::Null);

            let raw_wss = tokio::net::TcpStream::connect(wss_bound).await.unwrap();
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut wss_stream = connector.connect(server_name, raw_wss).await.unwrap();
            ws_client_handshake(&mut wss_stream, "dGhlIHNhbXBsZSBub25jZQ==").await;

            let headers_sub = br#"{"jsonrpc":"2.0","id":10,"method":"blockchain.headers.subscribe","params":[]}"#;
            wss_stream
                .write_all(&ws_build_client_frame(true, WS_OPCODE_TEXT, mask, headers_sub))
                .await
                .unwrap();
            let (fin, opcode, masked, payload) = ws_read_server_frame(&mut wss_stream).await;
            assert!(fin && opcode == WS_OPCODE_TEXT && !masked);
            assert!(!payload.ends_with(b"\n"));
            let headers_reply = crate::json::parse(&payload).unwrap();
            assert_eq!(field(field(&headers_reply, "result"), "height").as_u64(), Some(0));

            let sh_sub = format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"blockchain.scripthash.subscribe\",\"params\":[\"{sh_a}\"]}}"
            );
            wss_stream
                .write_all(&ws_build_client_frame(true, WS_OPCODE_TEXT, mask, sh_sub.as_bytes()))
                .await
                .unwrap();
            let (fin, opcode, masked, payload) = ws_read_server_frame(&mut wss_stream).await;
            assert!(fin && opcode == WS_OPCODE_TEXT && !masked);
            assert!(!payload.ends_with(b"\n"));
            let sh_reply = crate::json::parse(&payload).unwrap();
            assert_eq!(field(&sh_reply, "result"), &Value::Null);

            handle
                .submit_block(raw1, u64::from(genesis.time) + 600)
                .await
                .unwrap()
                .unwrap();
            index_runner.run_all_to_height(indexes, 1).await;

            let mut saw_header_notif = false;
            let mut saw_script_notif = false;
            for _ in 0..2 {
                let (fin, opcode, masked, payload) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    ws_read_server_frame(&mut wss_stream),
                )
                .await
                .expect("timed out waiting for WSS notification");
                assert!(fin && opcode == WS_OPCODE_TEXT && !masked);
                assert!(!payload.ends_with(b"\n"));
                let notif = crate::json::parse(&payload).unwrap();
                match field(&notif, "method").as_str() {
                    Some("blockchain.headers.subscribe") => {
                        let Value::Array(params) = field(&notif, "params") else {
                            panic!("expected params array");
                        };
                        assert_eq!(field(&params[0], "height").as_u64(), Some(1));
                        saw_header_notif = true;
                    }
                    Some("blockchain.scripthash.subscribe") => {
                        let Value::Array(params) = field(&notif, "params") else {
                            panic!("expected params array");
                        };
                        assert_eq!(params[0].as_str(), Some(sh_a.as_str()));
                        assert!(params[1].as_str().is_some());
                        saw_script_notif = true;
                    }
                    other => panic!("unexpected notification method: {other:?}"),
                }
            }
            assert!(saw_header_notif && saw_script_notif);

            ws_stream
                .write_all(&ws_build_client_frame(
                    true,
                    WS_OPCODE_CLOSE,
                    mask,
                    &WS_CLOSE_NORMAL.to_be_bytes(),
                ))
                .await
                .unwrap();
            let (fin, opcode, masked, close_payload) = ws_read_server_frame(&mut ws_stream).await;
            assert!(fin && opcode == WS_OPCODE_CLOSE && !masked);
            assert_eq!(close_payload, WS_CLOSE_NORMAL.to_be_bytes());
            let mut eof_probe = [0u8; 1];
            assert_eq!(ws_stream.read(&mut eof_probe).await.unwrap(), 0);

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            drop(index_runner);
            owner.shutdown_without_flush().await.unwrap();
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ws_handshake_reports_failed_rejection_writes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut client, mut server) = tokio::io::duplex(128);
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            drop(client);
            assert_eq!(
                perform_ws_handshake(&mut server).await,
                Err(ConnectionClose::Failed(ConnectionFailure::Io))
            );
        });
    }

    #[test]
    fn ws_rejects_malformed_handshakes_hostile_frames_and_stalled_upgrade() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let (ws_listener, ws_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));
            let metrics_task = std::rc::Rc::clone(&metrics);
            let server = Server::new(handle.clone(), test_clock);
            let runner = server
                .into_runner(Endpoints::new(None, None, Some(ws_listener), None).unwrap());
            let serve_task = tokio::task::spawn_local(async move {
                run_and_drain(runner, shutdown_rx, &metrics_task, |_| {
                    Ok::<(), std::convert::Infallible>(())
                })
                .await
                .unwrap();
            });

            let mut plain_get = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            plain_get
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut reply = Vec::new();
            plain_get.read_to_end(&mut reply).await.unwrap();
            let refusal = std::str::from_utf8(&reply).unwrap();
            let (_, body) = refusal.split_once("\r\n\r\n").unwrap();
            assert!(refusal.starts_with("HTTP/1.1 426 Upgrade Required\r\n"), "{refusal}");
            assert!(refusal.contains("\r\nUpgrade: websocket\r\n"), "{refusal}");
            assert!(refusal.contains("\r\nSec-WebSocket-Version: 13\r\n"), "{refusal}");
            assert!(refusal.contains("\r\nConnection: Upgrade, close\r\n"), "{refusal}");
            assert!(
                refusal.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"),
                "{refusal}"
            );
            assert!(
                refusal.contains(&format!("\r\nContent-Length: {}\r\n", body.len())),
                "{refusal}"
            );
            assert!(!body.is_empty());

            let mut post_req = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            post_req
                .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            reply.clear();
            post_req.read_to_end(&mut reply).await.unwrap();
            let refusal = std::str::from_utf8(&reply).unwrap();
            let (_, body) = refusal.split_once("\r\n\r\n").unwrap();
            assert!(
                refusal.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                "{refusal}"
            );
            assert!(refusal.contains("\r\nAllow: GET\r\n"), "{refusal}");
            assert!(
                refusal.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"),
                "{refusal}"
            );
            assert!(
                refusal.contains(&format!("\r\nContent-Length: {}\r\n", body.len())),
                "{refusal}"
            );
            assert!(!body.is_empty());

            let mut head_req = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            head_req
                .write_all(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            reply.clear();
            head_req.read_to_end(&mut reply).await.unwrap();
            let refusal = std::str::from_utf8(&reply).unwrap();
            let (_, body) = refusal.split_once("\r\n\r\n").unwrap();
            assert!(
                refusal.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                "{refusal}"
            );
            assert!(refusal.contains("\r\nAllow: GET\r\n"), "{refusal}");
            assert!(body.is_empty(), "{refusal}");
            assert!(!refusal.contains("Content-Length:"), "{refusal}");

            let mut bad_req = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            bad_req
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            reply.clear();
            bad_req.read_to_end(&mut reply).await.unwrap();
            let refusal = std::str::from_utf8(&reply).unwrap();
            let (_, body) = refusal.split_once("\r\n\r\n").unwrap();
            assert!(refusal.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{refusal}");
            assert!(
                refusal.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"),
                "{refusal}"
            );
            assert!(
                refusal.contains(&format!("\r\nContent-Length: {}\r\n", body.len())),
                "{refusal}"
            );
            assert!(!body.is_empty());

            let mut bad_ver = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            bad_ver
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n")
                .await
                .unwrap();
            reply.clear();
            bad_ver.read_to_end(&mut reply).await.unwrap();
            assert!(reply.starts_with(b"HTTP/1.1 426 Upgrade Required\r\n"));
            let refusal = std::str::from_utf8(&reply).unwrap();
            let (_, body) = refusal.split_once("\r\n\r\n").unwrap();
            assert!(refusal.contains("\r\nSec-WebSocket-Version: 13\r\n"), "{refusal}");
            assert!(refusal.contains("\r\nUpgrade: websocket\r\n"), "{refusal}");
            assert!(refusal.contains("\r\nConnection: Upgrade, close\r\n"), "{refusal}");
            assert!(!body.is_empty());

            let mut big_hdr = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            let oversized = vec![b'A'; WS_HANDSHAKE_HEAD_BYTES_MAX + 64];
            let _ = big_hdr.write_all(&oversized).await;
            reply.clear();
            big_hdr.read_to_end(&mut reply).await.unwrap();
            let refusal = std::str::from_utf8(&reply).unwrap();
            let (_, body) = refusal.split_once("\r\n\r\n").unwrap();
            assert!(
                refusal.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
                "{refusal}"
            );
            assert!(
                refusal.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"),
                "{refusal}"
            );
            assert!(
                refusal.contains(&format!("\r\nContent-Length: {}\r\n", body.len())),
                "{refusal}"
            );
            assert!(body.contains("8192"), "{body}");

            let mask = [0xaa, 0xbb, 0xcc, 0xdd];
            for (frame, expected_close) in [
                (
                    vec![0x81, 0x04, b't', b'e', b's', b't'],
                    WS_CLOSE_PROTOCOL_UNMASKED,
                ),
                (
                    ws_build_client_frame(true, WS_OPCODE_BINARY, mask, b"bin"),
                    WS_CLOSE_BINARY_UNSUPPORTED,
                ),
                (
                    ws_build_client_frame(true, WS_OPCODE_TEXT, mask, &[0xff, 0xfe]),
                    WS_CLOSE_INVALID_UTF8_MESSAGE,
                ),
                (
                    ws_build_client_frame(
                        true,
                        WS_OPCODE_TEXT,
                        mask,
                        &vec![b'a'; REQUEST_LINE_BYTES_MAX + 1],
                    ),
                    WS_CLOSE_MESSAGE_TOO_BIG_REASON,
                ),
                (
                    ws_build_client_frame(true, WS_OPCODE_CONTINUATION, mask, b"{}"),
                    WS_CLOSE_PROTOCOL_UNEXPECTED_CONTINUATION,
                ),
                (
                    [
                        ws_build_client_frame(false, WS_OPCODE_TEXT, mask, b"{"),
                        ws_build_client_frame(true, WS_OPCODE_TEXT, mask, b"}"),
                    ]
                    .concat(),
                    WS_CLOSE_PROTOCOL_INTERLEAVED_TEXT,
                ),
                (
                    [
                        ws_build_client_frame(false, WS_OPCODE_TEXT, mask, b"\"\xc3"),
                        ws_build_client_frame(true, WS_OPCODE_CONTINUATION, mask, b"\""),
                    ]
                    .concat(),
                    WS_CLOSE_INVALID_UTF8_MESSAGE,
                ),
                (
                    [
                        ws_build_client_frame(
                            false,
                            WS_OPCODE_TEXT,
                            mask,
                            &vec![b'a'; REQUEST_LINE_BYTES_MAX],
                        ),
                        ws_build_client_frame(true, WS_OPCODE_CONTINUATION, mask, b"a"),
                    ]
                    .concat(),
                    WS_CLOSE_MESSAGE_TOO_BIG_REASON,
                ),
            ] {
                let mut client = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
                ws_client_handshake(&mut client, "dGhlIHNhbXBsZSBub25jZQ==").await;
                let _ = client.write_all(&frame).await;
                let (fin, opcode, masked, close_payload) = ws_read_server_frame(&mut client).await;
                assert!(fin && opcode == WS_OPCODE_CLOSE && !masked);
                assert!(close_payload.len() <= WS_CONTROL_PAYLOAD_BYTES_MAX);
                assert_eq!(&close_payload[..2], &expected_close.code.to_be_bytes());
                assert_eq!(
                    std::str::from_utf8(&close_payload[2..]).unwrap(),
                    expected_close.reason
                );
            }

            for _ in 0..50 {
                if metrics.text().contains("elo_electrum_connections 0\n") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }

            tokio::time::pause();
            let mut stalled = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            for _ in 0..20 {
                if metrics.text().contains("elo_electrum_connections 1\n") {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(metrics.text().contains("elo_electrum_connections 1\n"));
            tokio::time::advance(WS_HANDSHAKE_TIMEOUT + std::time::Duration::from_secs(1)).await;
            for _ in 0..50 {
                let text = metrics.text();
                if text.contains("elo_electrum_connections 0\n")
                    && text.contains("elo_electrum_failures_total{kind=\"timeout\"} 1\n")
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let text = metrics.text();
            assert!(text.contains("elo_electrum_connections 0\n"), "{text}");
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"timeout\"} 1\n"),
                "{text}"
            );
            let mut probe = [0u8; 16];
            let _ = stalled.read(&mut probe).await;
            drop(stalled);
            tokio::time::resume();

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    fn spawn_ws_stream(
        server: &Server,
        duplex_bytes: usize,
    ) -> (
        tokio::io::DuplexStream,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<ConnectionClose>,
    ) {
        let (client, mut served) = tokio::io::duplex(duplex_bytes);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let server = server.clone();
        let task = tokio::task::spawn_local(async move {
            serve_stream(
                &server,
                &mut served,
                Framing::WebSocket,
                &mut shutdown_rx,
                PeerConnectionGuard::Excluded,
            )
            .await
        });
        (client, shutdown_tx, task)
    }

    #[test]
    fn ws_going_away_reports_write_failures_and_bounds_the_wait() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (client, mut server) = tokio::io::duplex(1);
            let mut stream = MessageStream::new(&mut server, Framing::WebSocket);
            let start = tokio::time::Instant::now();
            assert_eq!(
                stream.send_going_away(GoingAway::Shutdown).await,
                ConnectionClose::Failed(ConnectionFailure::Timeout)
            );
            assert!(start.elapsed() < WRITE_TIMEOUT);
            drop(client);

            let (client, mut server) = tokio::io::duplex(128);
            drop(client);
            let mut stream = MessageStream::new(&mut server, Framing::WebSocket);
            assert_eq!(
                stream.send_going_away(GoingAway::Shutdown).await,
                ConnectionClose::Failed(ConnectionFailure::Io)
            );
        });
    }

    #[test]
    fn ws_server_going_away_sends_close_only_between_frames() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const DUPLEX_BYTES: usize = 1024;
        const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let server = Server::new(handle.clone(), test_clock);
            let mask = [0x01, 0x02, 0x03, 0x04];
            let (mut client, shutdown_tx, task) = spawn_ws_stream(&server, DUPLEX_BYTES);
            ws_client_handshake(&mut client, KEY).await;
            let ping = ws_build_client_frame(true, WS_OPCODE_PING, mask, b"up");
            client.write_all(&ping).await.unwrap();
            assert_eq!(
                ws_read_server_frame(&mut client).await,
                (true, WS_OPCODE_PONG, false, b"up".to_vec())
            );
            shutdown_tx.send(true).unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(
                received,
                encode_ws_close_frame(WsClose::new(1001, "server shutting down"))
            );
            assert_eq!(task.await.unwrap(), ConnectionClose::Clean);

            let batch = format!("[{}]", [r#"{"id":1,"method":"server.ping"}"#; 64].join(","));
            let reply = handle_request_line(
                &server,
                &mut ConnectionState::new(PeerConnectionGuard::Excluded),
                &mut None,
                batch.as_bytes(),
            )
            .await;
            let reply_frame = encode_ws_frame(WsOpcode::Text, reply.as_bytes());
            assert!(reply_frame.len() > 2 * DUPLEX_BYTES);
            let (mut client, shutdown_tx, task) = spawn_ws_stream(&server, DUPLEX_BYTES);
            ws_client_handshake(&mut client, KEY).await;
            let request = ws_build_client_frame(true, WS_OPCODE_TEXT, mask, batch.as_bytes());
            client.write_all(&request).await.unwrap();
            let mut received = vec![0u8; 1];
            client.read_exact(&mut received).await.unwrap();
            shutdown_tx.send(true).unwrap();
            client.read_to_end(&mut received).await.unwrap();
            assert!(received.len() < reply_frame.len());
            assert!(reply_frame.starts_with(&received));
            assert_eq!(task.await.unwrap(), ConnectionClose::Clean);

            tokio::time::pause();
            let (mut client, _shutdown_tx, task) = spawn_ws_stream(&server, DUPLEX_BYTES);
            ws_client_handshake(&mut client, KEY).await;
            received.clear();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(
                received,
                encode_ws_close_frame(WsClose::new(
                    1001,
                    "idle timeout after 30s without subscriptions"
                ))
            );
            assert_eq!(
                task.await.unwrap(),
                ConnectionClose::Failed(ConnectionFailure::Timeout)
            );

            let (mut sub_client, _sub_shutdown_tx, sub_task) =
                spawn_ws_stream(&server, DUPLEX_BYTES);
            ws_client_handshake(&mut sub_client, KEY).await;
            let sub_req =
                br#"{"jsonrpc":"2.0","id":1,"method":"blockchain.headers.subscribe","params":[]}"#;
            sub_client
                .write_all(&ws_build_client_frame(true, WS_OPCODE_TEXT, mask, sub_req))
                .await
                .unwrap();
            let (fin, opcode, masked, _) = ws_read_server_frame(&mut sub_client).await;
            assert!(fin && opcode == WS_OPCODE_TEXT && !masked);
            received.clear();
            sub_client.read_to_end(&mut received).await.unwrap();
            assert_eq!(
                received,
                encode_ws_close_frame(WsClose::new(
                    1001,
                    "idle timeout after 600s with active subscriptions"
                ))
            );
            assert_eq!(
                sub_task.await.unwrap(),
                ConnectionClose::Failed(ConnectionFailure::Timeout)
            );
            tokio::time::resume();

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn ws_serves_frames_sent_with_the_handshake() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let server = Server::new(handle.clone(), test_clock);
            let mask = [0x0a, 0x0b, 0x0c, 0x0d];
            let mut sent = b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n".to_vec();
            sent.extend(ws_build_client_frame(
                true,
                WS_OPCODE_TEXT,
                mask,
                br#"{"id":7,"method":"server.ping"}"#,
            ));
            sent.extend(ws_build_client_frame(true, WS_OPCODE_CLOSE, mask, b""));

            let (mut client, _shutdown_tx, task) = spawn_ws_stream(&server, READ_CHUNK_BYTES);
            client.write_all(&sent).await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(task.await.unwrap(), ConnectionClose::Clean);

            assert!(received.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
            let head_end = received
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap()
                + 4;
            let mut served = &received[head_end..];
            let (fin, opcode, masked, payload) = ws_read_server_frame(&mut served).await;
            assert!(fin && opcode == WS_OPCODE_TEXT && !masked);
            let reply = crate::json::parse(&payload).unwrap();
            assert_eq!(field(&reply, "id").as_u64(), Some(7));
            assert_eq!(served, encode_ws_close_frame(WsClose::echo(WS_CLOSE_NORMAL)));
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn all_four_transports_share_connection_cap_and_drain() {
        use tokio::io::AsyncReadExt;

        let dir = temp_dir("four-transport-cap");
        let (cert_path, key_path) = write_test_tls_files(&dir, TEST_TLS_CERT_A, TEST_TLS_KEY_A);
        let tls_acceptor = load_tls_acceptor(&cert_path, &key_path).unwrap();
        let wss_acceptor = load_wss_tls_acceptor(&cert_path, &key_path).unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let (tcp_listener, tcp_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (tls_listener, tls_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (ws_listener, ws_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (wss_listener, wss_bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));
            let metrics_task = std::rc::Rc::clone(&metrics);
            let saturated_count = std::rc::Rc::new(std::cell::Cell::new(0usize));
            let saturated_task = std::rc::Rc::clone(&saturated_count);
            let server = Server::new(handle.clone(), test_clock);
            let runner = server.into_runner(
                Endpoints::new(
                    Some(tcp_listener),
                    Some(TlsListener {
                        listener: tls_listener,
                        acceptor: tls_acceptor,
                    }),
                    Some(ws_listener),
                    Some(TlsListener {
                        listener: wss_listener,
                        acceptor: wss_acceptor,
                    }),
                )
                .unwrap(),
            );
            let serve_task = tokio::task::spawn_local(async move {
                run_and_drain(runner, shutdown_rx, &metrics_task, |event| {
                    if matches!(event, crate::logging::Event::ElectrumSaturated { .. }) {
                        saturated_task.set(saturated_task.get() + 1);
                    }
                    Ok::<(), std::convert::Infallible>(())
                })
                .await
                .unwrap();
            });

            let addrs = [tcp_bound, tls_bound, ws_bound, wss_bound];
            let mut clients = Vec::with_capacity(CONNECTIONS_MAX);
            for i in 0..CONNECTIONS_MAX {
                clients.push(tokio::net::TcpStream::connect(addrs[i % 4]).await.unwrap());
            }
            let cap_line = format!("elo_electrum_connections {CONNECTIONS_MAX}\n");
            for _ in 0..100 {
                if metrics.text().contains(&cap_line) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(metrics.text().contains(&cap_line));

            let mut excess_ws = tokio::net::TcpStream::connect(ws_bound).await.unwrap();
            let mut byte = [0u8; 1];
            let read_excess =
                tokio::time::timeout(std::time::Duration::from_secs(2), excess_ws.read(&mut byte))
                    .await
                    .expect("excess WS read timed out");
            assert!(matches!(read_excess, Ok(0) | Err(_)));
            for _ in 0..50 {
                if metrics
                    .text()
                    .contains("elo_electrum_failures_total{kind=\"busy\"} 1\n")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let text = metrics.text();
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"busy\"} 1\n"),
                "{text}"
            );
            assert_eq!(saturated_count.get(), 1);

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("shared drain timed out")
                .unwrap();
            assert!(metrics.text().contains("elo_electrum_connections 0\n"));
            drop(clients);
            owner.shutdown_without_flush().await.unwrap();
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn per_ip_tracker_canonicalizes_ipv4_mapped_ipv6_and_enforces_cidr_exclusions() {
        let defaults = PerIpLimits::default();
        assert_eq!(
            defaults.max_connections_per_ip().get(),
            CONNECTIONS_PER_IP_MAX_DEFAULT
        );
        assert_eq!(
            defaults.max_subscriptions_per_ip().get(),
            SUBSCRIPTIONS_PER_IP_MAX_DEFAULT
        );
        assert!(defaults.is_excluded("127.0.0.1".parse().unwrap()));
        assert!(defaults.is_excluded("127.0.0.42".parse().unwrap()));
        assert!(defaults.is_excluded("::1".parse().unwrap()));
        assert!(defaults.is_excluded("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!defaults.is_excluded("192.0.2.1".parse().unwrap()));
        assert!(!defaults.is_excluded("2001:db8::1".parse().unwrap()));

        let limits = PerIpLimits::new(
            std::num::NonZeroUsize::new(2).unwrap(),
            std::num::NonZeroUsize::new(4).unwrap(),
            vec![
                ElectrumLimitExclude::parse("10.0.0.0/24").unwrap(),
                ElectrumLimitExclude::parse("2001:db8::/32").unwrap(),
            ],
        );
        let tracker = std::sync::Arc::new(PeerIpTracker::new(limits));

        let excluded_v4 = tracker
            .try_acquire_connection("10.0.0.9".parse().unwrap())
            .unwrap();
        let excluded_v4_mapped = tracker
            .try_acquire_connection("::ffff:10.0.0.9".parse().unwrap())
            .unwrap();
        let excluded_v6 = tracker
            .try_acquire_connection("2001:db8::5".parse().unwrap())
            .unwrap();
        assert_eq!(tracker.tracked_ip_count(), 0);
        drop((excluded_v4, excluded_v4_mapped, excluded_v6));

        let v4: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let v4_mapped: std::net::IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        let mut guard_a = tracker.try_acquire_connection(v4).unwrap();
        let mut guard_b = tracker.try_acquire_connection(v4_mapped).unwrap();
        let rejection = PeerLimitRejection {
            peer: v4,
            limit: std::num::NonZeroUsize::new(2).unwrap(),
        };
        assert_eq!(tracker.try_acquire_connection(v4).unwrap_err(), rejection);
        assert_eq!(
            tracker.try_acquire_connection(v4_mapped).unwrap_err(),
            rejection
        );
        assert_eq!(tracker.tracked_ip_count(), 1);
        assert_eq!(
            tracker.snapshot(v4),
            Some(PeerIpCounts {
                connections: 2,
                subscriptions: 0,
            })
        );

        assert!(guard_a.try_acquire_subscription());
        assert!(guard_a.try_acquire_subscription());
        assert!(guard_b.try_acquire_subscription());
        assert!(guard_b.try_acquire_subscription());
        assert!(!guard_b.try_acquire_subscription());
        assert!(guard_a.is_subscription_limit_reached());

        guard_a.release_subscription();
        assert!(!guard_b.is_subscription_limit_reached());
        assert!(guard_b.try_acquire_subscription());

        drop(guard_a);
        assert_eq!(
            tracker.snapshot(v4_mapped),
            Some(PeerIpCounts {
                connections: 1,
                subscriptions: 3,
            })
        );
        drop(guard_b);
        assert_eq!(tracker.snapshot(v4), None);
        assert_eq!(tracker.tracked_ip_count(), 0);
    }

    #[test]
    fn per_ip_connection_limit_rejects_excess_without_global_saturation_and_cleans_up() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let (listener, bound) = listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let metrics = std::rc::Rc::new(crate::metrics::Metrics::from_handle(&handle));
            let metrics_task = std::rc::Rc::clone(&metrics);
            let saturated_count = std::rc::Rc::new(std::cell::Cell::new(0usize));
            let saturated_task = std::rc::Rc::clone(&saturated_count);
            let peer_limited_logs = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
            let peer_limited_task = std::rc::Rc::clone(&peer_limited_logs);
            let server =
                Server::new(handle.clone(), test_clock).with_per_ip_limits(PerIpLimits::new(
                    std::num::NonZeroUsize::new(2).unwrap(),
                    std::num::NonZeroUsize::new(16).unwrap(),
                    Vec::new(),
                ));
            let tracker = std::sync::Arc::clone(&server.peer_tracker);
            let runner =
                server.into_runner(Endpoints::new(Some(listener), None, None, None).unwrap());
            let serve_task = tokio::task::spawn_local(async move {
                run_and_drain(runner, shutdown_rx, &metrics_task, |event| {
                    if matches!(event, crate::logging::Event::ElectrumSaturated { .. }) {
                        saturated_task.set(saturated_task.get() + 1);
                    }
                    if matches!(event, crate::logging::Event::ElectrumPeerLimited { .. }) {
                        let mut buf = Vec::new();
                        event.write(&mut buf).unwrap();
                        peer_limited_task
                            .borrow_mut()
                            .push(String::from_utf8(buf).unwrap());
                    }
                    Ok::<(), std::convert::Infallible>(())
                })
                .await
                .unwrap();
            });

            let mut client_a = tokio::net::TcpStream::connect(bound).await.unwrap();
            let mut client_b = tokio::net::TcpStream::connect(bound).await.unwrap();
            for client in [&mut client_a, &mut client_b] {
                client
                    .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.ping\"}\n")
                    .await
                    .unwrap();
                client.flush().await.unwrap();
                let mut buf = [0u8; 64];
                assert!(client.read(&mut buf).await.unwrap() > 0);
            }
            assert_eq!(
                tracker.snapshot("127.0.0.1".parse().unwrap()),
                Some(PeerIpCounts {
                    connections: 2,
                    subscriptions: 0,
                })
            );

            let mut excess = tokio::net::TcpStream::connect(bound).await.unwrap();
            let mut byte = [0u8; 1];
            let read_excess =
                tokio::time::timeout(std::time::Duration::from_secs(2), excess.read(&mut byte))
                    .await
                    .expect("excess client read timed out");
            assert!(matches!(read_excess, Ok(0) | Err(_)));
            for _ in 0..50 {
                if metrics
                    .text()
                    .contains("elo_electrum_failures_total{kind=\"ip_limit\"} 1\n")
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let text = metrics.text();
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"ip_limit\"} 1\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_electrum_failures_total{kind=\"busy\"} 0\n"),
                "{text}"
            );
            assert!(text.contains("elo_electrum_connections 2\n"), "{text}");
            assert_eq!(saturated_count.get(), 0);
            assert_eq!(
                peer_limited_logs.borrow().as_slice(),
                ["level=warn event=electrum_peer_limited peer=127.0.0.1 limit=2\n"]
            );

            drop(client_a);
            for _ in 0..100 {
                if tracker.snapshot("127.0.0.1".parse().unwrap())
                    == Some(PeerIpCounts {
                        connections: 1,
                        subscriptions: 0,
                    })
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(
                tracker.snapshot("127.0.0.1".parse().unwrap()),
                Some(PeerIpCounts {
                    connections: 1,
                    subscriptions: 0,
                })
            );

            let mut client_c = tokio::net::TcpStream::connect(bound).await.unwrap();
            client_c
                .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"server.ping\"}\n")
                .await
                .unwrap();
            client_c.flush().await.unwrap();
            let mut buf = [0u8; 64];
            assert!(client_c.read(&mut buf).await.unwrap() > 0);
            assert_eq!(
                tracker.snapshot("127.0.0.1".parse().unwrap()),
                Some(PeerIpCounts {
                    connections: 2,
                    subscriptions: 0,
                })
            );

            let _ = shutdown_tx.send(true);
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("drain timed out")
                .unwrap();
            assert_eq!(tracker.tracked_ip_count(), 0);
            assert!(metrics.text().contains("elo_electrum_connections 0\n"));
            drop((client_b, client_c));
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn record_peer_limit_rejection_throttles_bursts_and_reports_suppressed() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let metrics = crate::metrics::Metrics::from_handle(&handle);
            let limiter = crate::rpc::DenialLogLimiter::default();
            let limit = std::num::NonZeroUsize::MIN;
            let tracker = std::sync::Arc::new(PeerIpTracker::new(PerIpLimits::new(
                limit,
                SUBSCRIPTIONS_PER_IP_MAX_DEFAULT_NON_ZERO,
                Vec::new(),
            )));
            let peer_v4: std::net::IpAddr = "198.51.100.7".parse().unwrap();
            let peer_mapped: std::net::IpAddr = "::ffff:198.51.100.7".parse().unwrap();
            let peer_v6: std::net::IpAddr = "2001:db8::42".parse().unwrap();
            let _v4_guard = tracker.try_acquire_connection(peer_v4).unwrap();
            let _v6_guard = tracker.try_acquire_connection(peer_v6).unwrap();
            let start = tokio::time::Instant::now();
            let burst = usize::try_from(crate::rpc::DENIAL_LOG_BURST_MAX.get()).unwrap();
            let suppressed_in_window = 5usize;
            let mut emitted = 0;

            for _ in 0..(burst + suppressed_in_window) {
                record_peer_limit_rejection(
                    &limiter,
                    &metrics,
                    tracker.try_acquire_connection(peer_mapped).unwrap_err(),
                    start,
                    &mut |event| {
                        let crate::logging::Event::ElectrumPeerLimited {
                            peer,
                            limit: logged_limit,
                            suppressed,
                        } = event
                        else {
                            panic!("expected a per-IP rejection");
                        };
                        assert_eq!(*peer, peer_v4);
                        assert_eq!(*logged_limit, limit);
                        assert_eq!(*suppressed, None);
                        emitted += 1;
                        Ok::<(), std::convert::Infallible>(())
                    },
                )
                .unwrap();
            }

            assert_eq!(emitted, burst);
            let text_during = metrics.text();
            assert!(
                text_during.contains(&format!(
                    "elo_electrum_failures_total{{kind=\"ip_limit\"}} {}\n",
                    burst + suppressed_in_window
                )),
                "{text_during}"
            );
            assert!(
                text_during.contains("elo_electrum_failures_total{kind=\"busy\"} 0\n"),
                "{text_during}"
            );

            let after_window = start + crate::rpc::DENIAL_LOG_WINDOW;
            record_peer_limit_rejection(
                &limiter,
                &metrics,
                tracker.try_acquire_connection(peer_v6).unwrap_err(),
                after_window,
                &mut |event| {
                    let mut buf = Vec::new();
                    event.write(&mut buf).unwrap();
                    assert_eq!(
                        buf,
                        b"level=warn event=electrum_peer_limited peer=2001:db8::42 limit=1 suppressed=5\n"
                    );
                    emitted += 1;
                    Ok::<(), std::convert::Infallible>(())
                },
            )
            .unwrap();

            assert_eq!(emitted, burst + 1);
            let text_after = metrics.text();
            assert!(
                text_after.contains(&format!(
                    "elo_electrum_failures_total{{kind=\"ip_limit\"}} {}\n",
                    burst + suppressed_in_window + 1
                )),
                "{text_after}"
            );
            assert!(
                text_after.contains("elo_electrum_failures_total{kind=\"busy\"} 0\n"),
                "{text_after}"
            );
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn per_ip_subscription_limit_enforced_across_connections_and_released() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let server =
                Server::new(handle.clone(), test_clock).with_per_ip_limits(PerIpLimits::new(
                    std::num::NonZeroUsize::new(4).unwrap(),
                    std::num::NonZeroUsize::new(3).unwrap(),
                    Vec::new(),
                ));
            let tracker = std::sync::Arc::clone(&server.peer_tracker);
            let ip_v4: std::net::IpAddr = "198.51.100.10".parse().unwrap();
            let ip_mapped: std::net::IpAddr = "::ffff:198.51.100.10".parse().unwrap();

            let mut state_a = ConnectionState::new(server.try_acquire_peer(ip_v4).unwrap());
            let mut deltas_a = None;
            let mut state_b = ConnectionState::new(server.try_acquire_peer(ip_mapped).unwrap());
            let mut deltas_b = None;

            let sh1 = crate::txindex::script_hash(b"script-1");
            let sh2 = crate::txindex::script_hash(b"script-2");
            let sh3 = crate::txindex::script_hash(b"script-3");
            let sh4 = crate::txindex::script_hash(b"script-4");

            assert!(
                handle_scripthash_subscribe(
                    &server,
                    &mut state_a,
                    &mut deltas_a,
                    sh1,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .await
                .is_ok()
            );
            assert!(
                handle_scripthash_subscribe(
                    &server,
                    &mut state_a,
                    &mut deltas_a,
                    sh1,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .await
                .is_ok()
            );
            assert!(
                handle_scripthash_subscribe(
                    &server,
                    &mut state_a,
                    &mut deltas_a,
                    sh2,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .await
                .is_ok()
            );
            assert!(
                handle_scripthash_subscribe(
                    &server,
                    &mut state_b,
                    &mut deltas_b,
                    sh3,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .await
                .is_ok()
            );
            assert_eq!(
                tracker.snapshot(ip_v4),
                Some(PeerIpCounts {
                    connections: 2,
                    subscriptions: 3,
                })
            );

            let Err(ExecuteError::Rpc(error)) = handle_scripthash_subscribe(
                &server,
                &mut state_b,
                &mut deltas_b,
                sh4,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            else {
                panic!("expected per-IP subscription limit error");
            };
            assert_eq!(error.code, ERR_ELECTRUM);
            assert_eq!(error.message, "subscription limit reached for IP");
            assert!(!state_b.scripthashes.active.contains_key(&sh4));

            assert!(
                handle_scripthash_unsubscribe(
                    &mut state_a,
                    &mut deltas_a,
                    sh1,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .is_ok()
            );
            assert_eq!(
                tracker.snapshot(ip_v4),
                Some(PeerIpCounts {
                    connections: 2,
                    subscriptions: 2,
                })
            );
            assert!(
                handle_scripthash_subscribe(
                    &server,
                    &mut state_b,
                    &mut deltas_b,
                    sh4,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .await
                .is_ok()
            );
            assert_eq!(
                tracker.snapshot(ip_v4),
                Some(PeerIpCounts {
                    connections: 2,
                    subscriptions: 3,
                })
            );

            drop(state_a);
            assert_eq!(
                tracker.snapshot(ip_v4),
                Some(PeerIpCounts {
                    connections: 1,
                    subscriptions: 2,
                })
            );
            drop(state_b);
            assert_eq!(tracker.tracked_ip_count(), 0);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    fn mine_regtest_block_with_txs(
        prev: crate::block::BlockHeader,
        height: usize,
        coinbase_script: Vec<u8>,
        rest: Vec<crate::transaction::Transaction>,
        extra_nonce: u8,
    ) -> (crate::block::Block, Vec<u8>) {
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&[0x42, extra_nonce]);
        let mut coinbase_outputs = vec![crate::transaction::TxOut {
            value: 5_000_000_000,
            script_pubkey: coinbase_script,
        }];
        let has_witness = rest
            .iter()
            .any(|tx| tx.inputs().iter().any(|input| !input.witness.is_empty()));
        let witness_nonce = if has_witness {
            let mut wtxids = vec![[0u8; 32]];
            for tx in &rest {
                wtxids.push(*tx.wtxid().as_byte_array());
            }
            let witness_root = crate::merkle::root(wtxids);
            let mut preimage = [0u8; 64];
            preimage[..32].copy_from_slice(&witness_root.hash);
            let commitment = bitcoin_hashes::sha256d::Hash::hash(&preimage);
            let mut commitment_script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
            commitment_script.extend_from_slice(commitment.as_byte_array());
            coinbase_outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: commitment_script,
            });
            crate::mempool_accept::support::witness(&[vec![0u8; 32]])
        } else {
            crate::transaction::Witness::default()
        };
        let coinbase = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig,
                sequence: u32::MAX,
                witness: witness_nonce,
            }],
            coinbase_outputs,
            0,
        )
        .unwrap();
        let mut txids = vec![*coinbase.txid().as_byte_array()];
        for tx in &rest {
            txids.push(*tx.txid().as_byte_array());
        }
        let merkle_root = crate::merkle::root(txids).hash;
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root,
            time: prev.time + 20,
            ..prev
        });
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        };
        let mut raw = Vec::new();
        block.encode(&mut raw);
        (block, raw)
    }

    fn p2wsh_op_true_spend(
        prev_txid: bitcoin_hashes::sha256d::Hash,
        prev_vout: u32,
        outputs: Vec<(i64, Vec<u8>)>,
    ) -> crate::transaction::Transaction {
        let script = crate::mempool_accept::support::OP_TRUE;
        crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: prev_txid,
                    vout: prev_vout,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX - 2,
                witness: crate::mempool_accept::support::witness(&[vec![script]]),
            }],
            outputs
                .into_iter()
                .map(|(value, script_pubkey)| crate::transaction::TxOut {
                    value,
                    script_pubkey,
                })
                .collect(),
            0,
        )
        .unwrap()
    }

    fn encode_tx_hex(tx: &crate::transaction::Transaction) -> String {
        let mut raw = Vec::new();
        tx.encode(&mut raw);
        hex_lower(&raw)
    }

    fn assert_keys(value: &Value, expected: &[&str]) {
        let Value::Object(fields) = value else {
            panic!("expected object, got {value:?}");
        };
        assert_eq!(fields.len(), expected.len());
        for key in expected {
            assert!(
                find_field(fields, key).is_some(),
                "missing {key} in {value:?}"
            );
        }
    }

    #[test]
    fn electrum_1_7_version_scriptpubkey_history_code_and_param_validation() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let spk = crate::mempool_accept::support::witness_script_hash(&[
                crate::mempool_accept::support::OP_TRUE,
            ]);
            let spk_hex = hex_lower(&spk);
            let sh = format_script_hash(crate::txindex::script_hash(&spk));

            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let submit_clock = u64::from(genesis.time) + 600;
            let mut prev = genesis;
            for height in 1..=3 {
                let (block, raw) = mine_regtest_coinbase_block(prev, height, spk.clone(), height as u8);
                prev = block.header;
                handle
                    .submit_block(raw, submit_clock)
                    .await
                    .unwrap()
                    .unwrap();
            }
            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 3).await;

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let ver = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":1,"method":"server.version","params":["electrum-1.7",["1.4","1.7"]]}"#,
            )
            .await;
            assert_eq!(
                field(&ver, "result"),
                &Value::Array(vec![
                    Value::String(String::from(SERVER_VERSION)),
                    Value::String(String::from("1.7")),
                ])
            );

            let features = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":2,"method":"server.features","params":[]}"#,
            )
            .await;
            assert_eq!(
                field(field(&features, "result"), "protocol_max").as_str(),
                Some("1.7")
            );

            let Value::Object(features) = field(&features, "result") else {
                panic!("expected features object");
            };
            assert!(find_field(features, "hash_function").is_none());

            let sh_bal = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":3,"method":"blockchain.scripthash.get_balance","params":["{sh}"]}}"#
                ),
            )
            .await;
            let spk_bal = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":4,"method":"blockchain.scriptpubkey.get_balance","params":["{spk_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&sh_bal, "result"), field(&spk_bal, "result"));

            let sh_hist = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":5,"method":"blockchain.scripthash.get_history","params":["{sh}"]}}"#
                ),
            )
            .await;
            let spk_hist = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":6,"method":"blockchain.scriptpubkey.get_history","params":["{spk_hex}"]}}"#
                ),
            )
            .await;
            assert_keys(field(&spk_hist, "result"), &["history"]);
            assert_eq!(field(&sh_hist, "result"), field(field(&spk_hist, "result"), "history"));

            let sh_utxo = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":7,"method":"blockchain.scripthash.listunspent","params":["{sh}"]}}"#
                ),
            )
            .await;
            let spk_utxo = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":8,"method":"blockchain.scriptpubkey.listunspent","params":["{spk_hex}"]}}"#
                ),
            )
            .await;
            assert_keys(field(&spk_utxo, "result"), &["utxos"]);
            assert_eq!(field(&sh_utxo, "result"), field(field(&spk_utxo, "result"), "utxos"));

            let sh_mem = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":9,"method":"blockchain.scripthash.get_mempool","params":["{sh}"]}}"#
                ),
            )
            .await;
            let spk_mem = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":10,"method":"blockchain.scriptpubkey.get_mempool","params":["{spk_hex}"]}}"#
                ),
            )
            .await;
            assert_keys(field(&spk_mem, "result"), &["history"]);
            assert_eq!(field(&sh_mem, "result"), field(field(&spk_mem, "result"), "history"));

            let spk_sub = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":11,"method":"blockchain.scriptpubkey.subscribe","params":["{}"]}}"#,
                    spk_hex.to_ascii_uppercase()
                ),
            )
            .await;
            let sh_sub = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":12,"method":"blockchain.scripthash.subscribe","params":["{sh}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&spk_sub, "result"), field(&sh_sub, "result"));

            let (mut block4, raw4) = mine_regtest_coinbase_block(prev, 4, spk.clone(), 4);
            handle
                .submit_block(raw4, submit_clock + 60)
                .await
                .unwrap()
                .unwrap();
            runner.run_all_to_height(indexes, 4).await;

            let mut saw_scripthash_notify = false;
            let mut script_status = None;
            for _ in 0..2 {
                let mut line = String::new();
                tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    reader.read_line(&mut line),
                )
                .await
                .expect("subscription notification timed out")
                .unwrap();
                let note = crate::json::parse(line.trim_end().as_bytes()).unwrap();
                let method = field(&note, "method").as_str().unwrap();
                let Value::Array(params) = field(&note, "params") else {
                    panic!("expected notification params array");
                };
                if method == "blockchain.scripthash.subscribe" {
                    assert_eq!(params[0].as_str(), Some(sh.as_str()));
                    saw_scripthash_notify = true;
                } else if method == "blockchain.scriptpubkey.subscribe" {
                    assert_eq!(params[0].as_str(), Some(sh.as_str()));
                    script_status = Some(params[1].clone());
                }
            }
            assert!(saw_scripthash_notify);
            let script_status = script_status.unwrap();
            let txid = crate::chain::hash_display(block4.transactions.as_ref().unwrap().first.txid()).to_string();
            let outpoint = send_rpc(
                &mut reader,
                &mut writer,
                &format!(r#"{{"jsonrpc":"2.0","id":24,"method":"blockchain.outpoint.subscribe","params":["{txid}",0,"{spk_hex}"]}}"#),
            ).await;
            assert_eq!(field(field(&outpoint, "result"), "funder_height").as_i64(), Some(4));

            let missing = send_rpc(
                &mut reader,
                &mut writer,
                &format!(r#"{{"jsonrpc":"2.0","id":25,"method":"blockchain.outpoint.get_status","params":["{txid}",1,"{spk_hex}"]}}"#),
            ).await;
            assert_keys(field(&missing, "result"), &[]);

            let old_hash = block4.header.hash();
            block4.header.time += 1;
            block4.header = crate::pow::mined_for_regtest(block4.header);
            assert_ne!(old_hash, block4.header.hash());
            let mut replacement = Vec::new();
            block4.encode(&mut replacement);
            assert_eq!(
                handle.submit_block(replacement, submit_clock + 70).await.unwrap(),
                Err(crate::submission::SubmitError::Reject(crate::submission::Reject::Inconclusive))
            );
            let (_, raw5) = mine_regtest_coinbase_block(block4.header, 5, vec![0x51], 5);
            handle.submit_block(raw5, submit_clock + 80).await.unwrap().unwrap();
            runner.run_all_to_height(indexes, 5).await;

            let mut saw_outpoint = false;
            let mut saw_script = false;
            for _ in 0..2 {
                let mut line = String::new();
                tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_line(&mut line))
                    .await.expect("same-height reorg notification timed out").unwrap();
                let note = crate::json::parse(line.trim_end().as_bytes()).unwrap();
                match field(&note, "method").as_str() {
                    Some("blockchain.outpoint.subscribe") => {
                        assert_eq!(field(&note, "params"), &Value::Array(vec![
                            Value::String(txid.clone()), Value::unsigned(0), field(&outpoint, "result").clone()
                        ]));
                        saw_outpoint = true;
                    }
                    Some("blockchain.scriptpubkey.subscribe") => {
                        assert_eq!(field(&note, "params"), &Value::Array(vec![
                            Value::String(sh.clone()), script_status.clone()
                        ]));
                        saw_script = true;
                    }
                    other => panic!("unexpected reorg notification {other:?}"),
                }
            }
            assert!(saw_outpoint);
            assert!(saw_script);

            let unsub = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":13,"method":"blockchain.scriptpubkey.unsubscribe","params":["{spk_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&unsub, "result"), &Value::Bool(true));
            let unsub_again = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":14,"method":"blockchain.scriptpubkey.unsubscribe","params":["{spk_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&unsub_again, "result"), &Value::Bool(false));

            let bad_spk = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":15,"method":"blockchain.scriptpubkey.get_balance","params":["zz"]}"#,
            )
            .await;
            assert_eq!(
                field(field(&bad_spk, "error"), "code").as_i64(),
                Some(ERR_INVALID_PARAMS)
            );
            let odd_spk = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":16,"method":"blockchain.scriptpubkey.get_history","params":["001"]}"#,
            )
            .await;
            assert_eq!(
                field(field(&odd_spk, "error"), "code").as_i64(),
                Some(ERR_INVALID_PARAMS)
            );

            shutdown_tx.send(true).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .unwrap()
                .unwrap();

            let tiny_server =
                Server::new(handle.clone(), test_clock).with_limits(1, 16, RESPONSE_BYTES_MAX);
            let (listener2, bound2) = listen(addr).unwrap();
            let (shutdown_tx2, shutdown_rx2) = tokio::sync::watch::channel(false);
            let serve_task2 = tokio::task::spawn_local(tiny_server.serve(listener2, shutdown_rx2));

            let stream2 = tokio::net::TcpStream::connect(bound2).await.unwrap();
            let (read_half2, mut writer2) = stream2.into_split();
            let mut reader2 = tokio::io::BufReader::new(read_half2);

            for (idx, req) in [
                format!(
                    r#"{{"jsonrpc":"2.0","id":20,"method":"blockchain.scripthash.get_history","params":["{sh}"]}}"#
                ),
                format!(
                    r#"{{"jsonrpc":"2.0","id":21,"method":"blockchain.scripthash.subscribe","params":["{sh}"]}}"#
                ),
                format!(
                    r#"{{"jsonrpc":"2.0","id":22,"method":"blockchain.scriptpubkey.get_history","params":["{spk_hex}"]}}"#
                ),
                format!(
                    r#"{{"jsonrpc":"2.0","id":23,"method":"blockchain.scriptpubkey.subscribe","params":["{spk_hex}"]}}"#
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let resp = send_rpc(&mut reader2, &mut writer2, &req).await;
                assert_eq!(
                    field(field(&resp, "error"), "code").as_i64(),
                    Some(ERR_HISTORY_TOO_LARGE),
                    "expected error code 10001 for request index {idx}"
                );
            }

            shutdown_tx2.send(true).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task2)
                .await
                .unwrap()
                .unwrap();
            drop(reader);
            drop(writer);
            drop(reader2);
            drop(writer2);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn electrum_1_7_outpoint_lifecycle_testmempoolaccept_and_mempool_recent() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let spk = crate::mempool_accept::support::witness_script_hash(&[
                crate::mempool_accept::support::OP_TRUE,
            ]);
            let spk_hex = hex_lower(&spk);
            let other_spk = vec![0x51, 0x01, 0x99];

            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let submit_clock = u64::from(genesis.time) + 600;

            let mut prev = genesis;
            let mut mature_coinbase_txids = Vec::new();
            for height in 1..=115 {
                let target_spk = if height <= 15 {
                    spk.clone()
                } else {
                    other_spk.clone()
                };
                let (block, raw) =
                    mine_regtest_coinbase_block(prev, height, target_spk, height as u8);
                if height <= 15 {
                    mature_coinbase_txids
                        .push(block.transactions.as_ref().unwrap().first.txid());
                }
                prev = block.header;
                handle
                    .submit_block(raw, submit_clock + height as u64)
                    .await
                    .unwrap()
                    .unwrap();
            }

            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 115).await;

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let version = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":0,"method":"server.version","params":["wallet","1.7"]}"#,
            ).await;
            assert_eq!(field(&version, "result"), &Value::Array(vec![Value::String(SERVER_VERSION.into()), Value::String("1.7".into())]));

            let empty_recent = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":1,"method":"mempool.recent","params":[]}"#,
            )
            .await;
            assert_eq!(field(&empty_recent, "result"), &Value::Array(Vec::new()));

            let parent_tx = p2wsh_op_true_spend(
                mature_coinbase_txids[0],
                0,
                vec![(4_999_990_000, spk.clone())],
            );
            let child_tx = p2wsh_op_true_spend(
                parent_tx.txid(),
                0,
                vec![(4_999_980_000, spk.clone())],
            );
            let parent_hex = encode_tx_hex(&parent_tx);
            let child_hex = encode_tx_hex(&child_tx);

            let dry_single = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"blockchain.transaction.testmempoolaccept","params":[["{parent_hex}"]]}}"#
                ),
            )
            .await;
            let Value::Array(dry_single_arr) = field(&dry_single, "result") else {
                panic!("expected array result");
            };
            assert_eq!(dry_single_arr.len(), 1);
            assert_keys(&dry_single_arr[0], &["txid", "wtxid", "allowed"]);
            assert_eq!(field(&dry_single_arr[0], "txid").as_str(), Some(crate::chain::hash_display(parent_tx.txid()).to_string().as_str()));
            assert_eq!(field(&dry_single_arr[0], "wtxid").as_str(), Some(crate::chain::hash_display(parent_tx.wtxid()).to_string().as_str()));
            assert_eq!(field(&dry_single_arr[0], "allowed"), &Value::Bool(true));

            let dry_pkg = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":3,"method":"blockchain.transaction.testmempoolaccept","params":[["{parent_hex}","{child_hex}"]]}}"#
                ),
            )
            .await;
            let Value::Array(dry_pkg_arr) = field(&dry_pkg, "result") else {
                panic!("expected array result");
            };
            assert_eq!(dry_pkg_arr.len(), 2);
            assert_eq!(field(&dry_pkg_arr[0], "allowed"), &Value::Bool(true));
            assert_eq!(field(&dry_pkg_arr[1], "allowed"), &Value::Bool(true));

            let dry_orphan = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":4,"method":"blockchain.transaction.testmempoolaccept","params":[["{child_hex}"]]}}"#
                ),
            )
            .await;
            let Value::Array(dry_orphan_arr) = field(&dry_orphan, "result") else {
                panic!("expected array result");
            };
            assert_eq!(field(&dry_orphan_arr[0], "allowed"), &Value::Bool(false));
            assert_eq!(
                field(&dry_orphan_arr[0], "reason").as_str(),
                Some("missing-inputs")
            );

            let duplicate = send_rpc(
                &mut reader,
                &mut writer,
                &format!(r#"{{"jsonrpc":"2.0","id":40,"method":"blockchain.transaction.testmempoolaccept","params":[["{parent_hex}","{parent_hex}"]]}}"#),
            ).await;
            let Value::Array(results) = field(&duplicate, "result") else {
                panic!("expected array result");
            };
            assert_eq!(results.len(), 2);
            for result in results {
                assert_keys(result, &["txid", "wtxid", "reason"]);
                assert_eq!(field(result, "reason").as_str(), Some("package-contains-duplicates"));
            }

            let still_empty_recent = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":5,"method":"mempool.recent","params":[]}"#,
            )
            .await;
            assert_eq!(
                field(&still_empty_recent, "result"),
                &Value::Array(Vec::new())
            );

            let unknown_txid = crate::chain::hash_display(parent_tx.txid()).to_string();
            for (req_id, hint_part) in [(6, ""), (7, &format!(r#","{spk_hex}""#))] {
                let status = send_rpc(
                    &mut reader,
                    &mut writer,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":{req_id},"method":"blockchain.outpoint.get_status","params":["{unknown_txid}",0{hint_part}]}}"#
                    ),
                )
                .await;
                let res = field(&status, "result");
                assert_keys(res, &[]);
            }

            let sub_outpoint = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":8,"method":"blockchain.outpoint.subscribe","params":["{unknown_txid}",0]}}"#
                ),
            )
            .await;
            assert_keys(field(&sub_outpoint, "result"), &[]);

            handle
                .send_transaction(
                    parent_tx.clone(),
                    FEE_RATE_SAT_PER_KVB_MAX_DEFAULT,
                    submit_clock + 200,
                )
                .await
                .unwrap()
                .unwrap();

            let mut line = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                reader.read_line(&mut line),
            )
            .await
            .expect("mempool funding notification timed out")
            .unwrap();
            let note1 = crate::json::parse(line.trim_end().as_bytes()).unwrap();
            assert_eq!(
                field(&note1, "method").as_str(),
                Some("blockchain.outpoint.subscribe")
            );
            let Value::Array(params1) = field(&note1, "params") else {
                panic!("expected params array");
            };
            assert_eq!(params1[0].as_str(), Some(unknown_txid.as_str()));
            assert_eq!(params1[1].as_i64(), Some(0));
            assert_eq!(field(&params1[2], "funder_height").as_i64(), Some(0));
            assert_keys(&params1[2], &["funder_height"]);

            for (req_id, hint_part) in [(9, ""), (10, &format!(r#","{spk_hex}""#))] {
                let status = send_rpc(
                    &mut reader,
                    &mut writer,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":{req_id},"method":"blockchain.outpoint.get_status","params":["{unknown_txid}",0{hint_part}]}}"#
                    ),
                )
                .await;
                let res = field(&status, "result");
                assert_eq!(field(res, "funder_height").as_i64(), Some(0));
                assert_keys(res, &["funder_height"]);
            }

            let missing_output = send_rpc(
                &mut reader,
                &mut writer,
                &format!(r#"{{"jsonrpc":"2.0","id":41,"method":"blockchain.outpoint.get_status","params":["{unknown_txid}",1]}}"#),
            ).await;
            assert_keys(field(&missing_output, "result"), &[]);

            let (block116, raw116) = mine_regtest_block_with_txs(
                prev,
                116,
                other_spk.clone(),
                vec![parent_tx.clone()],
                116,
            );
            handle
                .submit_block(raw116, submit_clock + 210)
                .await
                .unwrap()
                .unwrap();
            let syncing = send_rpc(
                &mut reader,
                &mut writer,
                &format!(r#"{{"jsonrpc":"2.0","id":42,"method":"blockchain.outpoint.get_status","params":["{unknown_txid}",0]}}"#),
            ).await;
            assert_eq!(field(field(&syncing, "error"), "code").as_i64(), Some(ERR_INTERNAL));
            runner.run_all_to_height(indexes, 116).await;

            line.clear();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                reader.read_line(&mut line),
            )
            .await
            .expect("confirmed funding notification timed out")
            .unwrap();
            let note2 = crate::json::parse(line.trim_end().as_bytes()).unwrap();
            let Value::Array(params2) = field(&note2, "params") else {
                panic!("expected params array");
            };
            assert_eq!(
                field(&params2[2], "funder_height").as_i64(),
                Some(116)
            );
            assert_keys(&params2[2], &["funder_height"]);

            for (req_id, hint_part) in [(11, ""), (12, &format!(r#","{spk_hex}""#))] {
                let status = send_rpc(
                    &mut reader,
                    &mut writer,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":{req_id},"method":"blockchain.outpoint.get_status","params":["{unknown_txid}",0{hint_part}]}}"#
                    ),
                )
                .await;
                let res = field(&status, "result");
                assert_eq!(field(res, "funder_height").as_i64(), Some(116));
                assert_keys(res, &["funder_height"]);
            }

            handle
                .send_transaction(
                    child_tx.clone(),
                    FEE_RATE_SAT_PER_KVB_MAX_DEFAULT,
                    submit_clock + 220,
                )
                .await
                .unwrap()
                .unwrap();

            line.clear();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                reader.read_line(&mut line),
            )
            .await
            .expect("mempool spend notification timed out")
            .unwrap();
            let note3 = crate::json::parse(line.trim_end().as_bytes()).unwrap();
            let Value::Array(params3) = field(&note3, "params") else {
                panic!("expected params array");
            };
            let child_txid_str = crate::chain::hash_display(child_tx.txid()).to_string();
            assert_keys(&params3[2], &["funder_height", "spender_txhash", "spender_height"]);
            assert_eq!(
                field(&params3[2], "spender_txhash").as_str(),
                Some(child_txid_str.as_str())
            );
            assert_eq!(
                field(&params3[2], "spender_height").as_i64(),
                Some(0)
            );

            let (_, raw117) = mine_regtest_block_with_txs(
                block116.header,
                117,
                other_spk.clone(),
                vec![child_tx.clone()],
                117,
            );
            handle
                .submit_block(raw117, submit_clock + 230)
                .await
                .unwrap()
                .unwrap();
            runner.run_all_to_height(indexes, 117).await;

            line.clear();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                reader.read_line(&mut line),
            )
            .await
            .expect("confirmed spend notification timed out")
            .unwrap();
            let note4 = crate::json::parse(line.trim_end().as_bytes()).unwrap();
            let Value::Array(params4) = field(&note4, "params") else {
                panic!("expected params array");
            };
            assert_eq!(
                field(&params4[2], "spender_txhash").as_str(),
                Some(child_txid_str.as_str())
            );
            assert_eq!(
                field(&params4[2], "spender_height").as_i64(),
                Some(117)
            );

            for (req_id, hint_part) in [(13, ""), (14, &format!(r#","{spk_hex}""#))] {
                let status = send_rpc(
                    &mut reader,
                    &mut writer,
                    &format!(
                        r#"{{"jsonrpc":"2.0","id":{req_id},"method":"blockchain.outpoint.get_status","params":["{unknown_txid}",0{hint_part}]}}"#
                    ),
                )
                .await;
                let res = field(&status, "result");
                assert_eq!(field(res, "funder_height").as_i64(), Some(116));
                assert_eq!(
                    field(res, "spender_txhash").as_str(),
                    Some(child_txid_str.as_str())
                );
                assert_eq!(field(res, "spender_height").as_i64(), Some(117));
            }

            let (alt117, raw_alt117) =
                mine_regtest_coinbase_block(block116.header, 117, other_spk.clone(), 0x77);
            let (_alt118, raw_alt118) =
                mine_regtest_coinbase_block(alt117.header, 118, other_spk.clone(), 0x78);
            assert_eq!(
                handle
                    .submit_block(raw_alt117, submit_clock + 240)
                    .await
                    .unwrap(),
                Err(crate::submission::SubmitError::Reject(
                    crate::submission::Reject::Inconclusive
                ))
            );
            handle
                .submit_block(raw_alt118, submit_clock + 250)
                .await
                .unwrap()
                .unwrap();
            runner.run_all_to_height(indexes, 118).await;

            line.clear();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                reader.read_line(&mut line),
            )
            .await
            .expect("reorg outpoint notification timed out")
            .unwrap();
            let note5 = crate::json::parse(line.trim_end().as_bytes()).unwrap();
            let Value::Array(params5) = field(&note5, "params") else {
                panic!("expected params array");
            };
            assert_eq!(
                field(&params5[2], "funder_height").as_i64(),
                Some(116)
            );
            assert_eq!(
                field(&params5[2], "spender_txhash").as_str(),
                Some(child_txid_str.as_str())
            );
            assert_eq!(
                field(&params5[2], "spender_height").as_i64(),
                Some(0)
            );

            let unsub = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":15,"method":"blockchain.outpoint.unsubscribe","params":["{unknown_txid}",0]}}"#
                ),
            )
            .await;
            assert_eq!(field(&unsub, "result"), &Value::Bool(true));
            let unsub2 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":16,"method":"blockchain.outpoint.unsubscribe","params":["{unknown_txid}",0]}}"#
                ),
            )
            .await;
            assert_eq!(field(&unsub2, "result"), &Value::Bool(false));

            let mut expected_recent = Vec::new();
            for (offset, &coinbase_txid) in mature_coinbase_txids[1..=12].iter().enumerate() {
                let index = i64::try_from(offset + 1).unwrap();
                let tx = p2wsh_op_true_spend(
                    coinbase_txid,
                    0,
                    vec![(4_999_990_000 - (index * 1000), spk.clone())],
                );
                expected_recent.push((tx.txid(), 10_000 + index * 1000));
                handle
                    .send_transaction(
                        tx,
                        FEE_RATE_SAT_PER_KVB_MAX_DEFAULT,
                        crate::fixtures::CLOCK + 100 + u64::try_from(index).unwrap(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
            }

            let recent = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":17,"method":"mempool.recent","params":[]}"#,
            )
            .await;
            let Value::Array(recent_arr) = field(&recent, "result") else {
                panic!("expected array result");
            };
            assert_eq!(recent_arr.len(), 10);
            for (item, &(txid, fee)) in recent_arr.iter().zip(expected_recent.iter().rev()) {
                let expected_txid = crate::chain::hash_display(txid).to_string();
                assert_eq!(field(item, "txid").as_str(), Some(expected_txid.as_str()));
                assert_eq!(field(item, "fee").as_i64(), Some(fee));
                assert!(field(item, "vsize").as_i64().unwrap() > 0);
                assert_keys(item, &["txid", "fee", "vsize"]);
            }

            let (funding, fee) = *expected_recent.last().unwrap();
            let spend = p2wsh_op_true_spend(funding, 0, vec![(4_999_990_000 - fee, spk.clone())]);
            let spender = crate::chain::hash_display(spend.txid()).to_string();
            handle.send_transaction(spend, FEE_RATE_SAT_PER_KVB_MAX_DEFAULT, crate::fixtures::CLOCK + 113)
                .await.unwrap().unwrap();
            let funding = crate::chain::hash_display(funding).to_string();
            let status = send_rpc(
                &mut reader,
                &mut writer,
                &format!(r#"{{"jsonrpc":"2.0","id":18,"method":"blockchain.outpoint.get_status","params":["{funding}",0]}}"#),
            ).await;
            let status = field(&status, "result");
            assert_eq!(field(status, "funder_height").as_i64(), Some(0));
            assert_eq!(field(status, "spender_txhash").as_str(), Some(spender.as_str()));
            assert_eq!(field(status, "spender_height").as_i64(), Some(-1));

            shutdown_tx.send(true).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .unwrap()
                .unwrap();
            drop(reader);
            drop(writer);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn scriptpubkey_and_outpoint_parameters_enforce_wire_bounds() {
        let script = Value::String("aB".repeat(crate::script::SCRIPT_SIZE_MAX));
        let expected = crate::txindex::script_hash(&vec![0xab; crate::script::SCRIPT_SIZE_MAX]);
        assert_eq!(
            parse_script_pubkey(&script, "scriptpubkey").unwrap(),
            expected
        );
        let too_long = Value::String("ab".repeat(crate::script::SCRIPT_SIZE_MAX + 1));
        let txid = Value::String("a0".repeat(32));
        let index = Value::unsigned(u64::from(u32::MAX));
        let method = "blockchain.outpoint.subscribe";
        let request =
            parse_method_request(method, &[txid.clone(), index.clone(), script.clone()]).unwrap();
        let Request::OutpointSubscribe { outpoint, spk_hint } = request else {
            panic!("expected subscription");
        };
        assert_eq!(outpoint.vout, u32::MAX);
        assert_eq!(spk_hint, Some(expected));
        for bad in [
            Value::integer(-1),
            Value::unsigned(u64::from(u32::MAX) + 1),
            Value::String("1".into()),
            Value::Null,
        ] {
            let error = parse_method_request(method, &[txid.clone(), bad]).unwrap_err();
            assert_eq!(error.code, ERR_INVALID_PARAMS);
        }
        for bad in [too_long, Value::String("zz".into()), Value::Bool(false)] {
            let error =
                parse_method_request(method, &[txid.clone(), index.clone(), bad]).unwrap_err();
            assert_eq!(error.code, ERR_INVALID_PARAMS);
        }
        let error = parse_method_request("blockchain.outpoint.unsubscribe", &[txid, index, script])
            .unwrap_err();
        assert_eq!(error.code, ERR_INVALID_PARAMS);
    }

    #[test]
    fn notifications_filter_unknown_outpoints_and_rotate_busy_queues() {
        let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
        let hash = crate::txindex::script_hash(b"script");
        let outpoint = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
            vout: 0,
        };
        state.scripthashes.active.insert(hash, None);
        state.scriptpubkeys.active.insert(hash, None);
        state
            .outpoints
            .active
            .insert(outpoint, OutpointStatus::Unknown);
        handle_mempool_delta(
            &mut state,
            Ok(crate::mempool::ScriptDelta::Affected {
                scripts: [hash].into(),
                txids: [bitcoin_hashes::sha256d::Hash::from_byte_array([2; 32])].into(),
            }),
        )
        .unwrap();
        assert!(state.outpoints.pending.is_empty());
        assert_eq!(state.scripthashes.pending.len(), 1);
        assert_eq!(state.scriptpubkeys.pending.len(), 1);
        handle_mempool_delta(
            &mut state,
            Ok(crate::mempool::ScriptDelta::Affected {
                scripts: [hash].into(),
                txids: [outpoint.txid].into(),
            }),
        )
        .unwrap();
        assert_eq!(state.outpoints.pending.len(), 1);
        for _ in 0..2 {
            assert_eq!(state.next_notification_kind(), NotificationKind::ScriptHash);
            assert_eq!(
                state.next_notification_kind(),
                NotificationKind::ScriptPubKey
            );
            assert_eq!(state.next_notification_kind(), NotificationKind::Outpoint);
        }
    }

    #[test]
    fn outpoint_and_scriptpubkey_subscriptions_share_connection_and_ip_limits() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let limits = PerIpLimits::new(
                std::num::NonZeroUsize::new(2).unwrap(),
                std::num::NonZeroUsize::new(2).unwrap(),
                Vec::new(),
            );
            let server = Server::new(handle, test_clock)
                .with_per_ip_limits(limits)
                .with_limits(SCRIPT_HASH_CANDIDATES_MAX, 2, RESPONSE_BYTES_MAX);
            let ip: std::net::IpAddr = "203.0.113.10".parse().unwrap();
            let guard = server.try_acquire_peer(ip).unwrap();
            let mut state = ConnectionState::new(guard);
            let mut deltas = None;

            let op1 = crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                vout: 0,
            };
            let op2 = crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
                vout: 0,
            };
            assert!(
                handle_outpoint_subscribe(
                    &server,
                    &mut state,
                    &mut deltas,
                    op1,
                    None,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .await
                .is_ok()
            );
            assert!(
                handle_scriptpubkey_subscribe(
                    &server,
                    &mut state,
                    &mut deltas,
                    crate::txindex::script_hash(&[0x51, 0x01, 0xaa]),
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .await
                .is_ok()
            );
            assert_eq!(state.subscription_count(), 2);

            let Err(ExecuteError::Rpc(err)) = handle_outpoint_subscribe(
                &server,
                &mut state,
                &mut deltas,
                op2,
                None,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            else {
                panic!("expected connection subscription limit error");
            };
            assert_eq!(err.code, ERR_ELECTRUM);
            assert_eq!(err.message, "subscription limit reached for connection");

            let mut second = ConnectionState::new(server.try_acquire_peer(ip).unwrap());
            let mut second_deltas = None;
            let Err(ExecuteError::Rpc(err)) = handle_outpoint_subscribe(
                &server,
                &mut second,
                &mut second_deltas,
                op2,
                None,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            else {
                panic!("expected IP subscription limit error");
            };
            assert_eq!(err.message, "subscription limit reached for IP");
            assert_eq!(second.subscription_count(), 0);
            assert!(second_deltas.is_none());

            assert!(
                handle_outpoint_unsubscribe(
                    &mut state,
                    &mut deltas,
                    op1,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .is_ok()
            );
            assert!(
                handle_scriptpubkey_unsubscribe(
                    &mut state,
                    &mut deltas,
                    crate::txindex::script_hash(&[0x51, 0x01, 0xaa]),
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .is_ok()
            );
            assert_eq!(state.subscription_count(), 0);
            assert!(deltas.is_none());
            assert!(
                handle_outpoint_subscribe(
                    &server,
                    &mut second,
                    &mut second_deltas,
                    op2,
                    None,
                    RequestId::Null,
                    server.response_bytes_max
                )
                .await
                .is_ok()
            );
            assert_eq!(second.subscription_count(), 1);
            assert!(second_deltas.is_some());

            drop(state);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl RecordingWriter {
        fn new() -> Self {
            Self {
                writes: Vec::new(),
                flushes: 0,
            }
        }
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes.push(buf.to_vec());
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.flushes += 1;
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn decode_unmasked_ws_text_frames(bytes: &[u8]) -> Vec<String> {
        let mut frames = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            assert_eq!(bytes[offset], 0x80 | WS_OPCODE_TEXT);
            offset += 1;
            assert!(offset < bytes.len());
            let length_byte = bytes[offset];
            assert_eq!(length_byte & 0x80, 0);
            offset += 1;
            let payload_len = match length_byte {
                0..=125 => usize::from(length_byte),
                126 => {
                    assert!(offset + 2 <= bytes.len());
                    let len = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
                    offset += 2;
                    usize::from(len)
                }
                127 => {
                    assert!(offset + 8 <= bytes.len());
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(&bytes[offset..offset + 8]);
                    offset += 8;
                    usize::try_from(u64::from_be_bytes(raw)).unwrap()
                }
                _ => unreachable!(),
            };
            assert!(offset + payload_len <= bytes.len());
            let payload = std::str::from_utf8(&bytes[offset..offset + payload_len])
                .unwrap()
                .to_owned();
            offset += payload_len;
            frames.push(payload);
        }
        assert_eq!(offset, bytes.len());
        frames
    }

    fn mine_regtest_multi_output_block(
        prev: crate::block::BlockHeader,
        height: usize,
        script_pubkeys: &[Vec<u8>],
        extra_nonce: u8,
    ) -> (crate::block::Block, Vec<u8>) {
        assert!(!script_pubkeys.is_empty());
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&[0x42, extra_nonce]);
        let outputs = script_pubkeys
            .iter()
            .map(|script_pubkey| crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: script_pubkey.clone(),
            })
            .collect();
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
            outputs,
            0,
        )
        .unwrap();
        let merkle_root = *coinbase.txid().as_byte_array();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root,
            time: prev.time + 20,
            ..prev
        });
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        };
        let mut raw = Vec::new();
        block.encode(&mut raw);
        (block, raw)
    }

    #[test]
    fn notification_queue_preserves_order_at_capacity_after_lag_removal_and_requeue() {
        let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
        for index in 0..SUBSCRIPTIONS_PER_CONNECTION_MAX {
            let script = crate::txindex::script_hash(&index.to_le_bytes());
            state.scripthashes.active.insert(script, None);
        }
        let mut expected: Vec<_> = state.scripthashes.active.keys().copied().collect();
        handle_mempool_delta(
            &mut state,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(1)),
        )
        .unwrap();
        handle_mempool_delta(&mut state, Ok(crate::mempool::ScriptDelta::Reset)).unwrap();
        assert_eq!(
            state.scripthashes.pending.len(),
            SUBSCRIPTIONS_PER_CONNECTION_MAX
        );

        let removed = expected.remove(NOTIFY_BATCH_MAX - 1);
        state.scripthashes.pending.remove(&removed);
        handle_mempool_delta(
            &mut state,
            Ok(crate::mempool::ScriptDelta::Affected {
                scripts: [removed].into(),
                txids: [].into(),
            }),
        )
        .unwrap();
        expected.push(removed);
        for batch in expected.chunks(NOTIFY_BATCH_MAX) {
            assert_eq!(state.scripthashes.pending.pop_batch(), batch);
        }
        assert!(state.scripthashes.pending.is_empty());
    }

    #[test]
    fn notification_drain_makes_progress_under_continuous_reads_and_deltas() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (owner, handle) = spawn_tls_test_chain_owner();
            let mut snapshots = handle.watch_receiver();
            let (sender, mut deltas) = tokio::sync::broadcast::channel(1);
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let script = crate::txindex::script_hash(b"queued");
            state.scripthashes.active.insert(script, None);
            handle_mempool_delta(&mut state, Ok(crate::mempool::ScriptDelta::Reset)).unwrap();
            let (mut reader, mut writer) = tokio::io::duplex(1);
            let mut idle = std::pin::pin!(tokio::time::sleep(state.idle_timeout()));
            let mut deferrals = 0;
            for turn in 0..=NOTIFY_DEFERRALS_MAX {
                if turn.is_multiple_of(2) {
                    writer.write_all(&[1]).await.unwrap();
                } else {
                    sender.send(crate::mempool::ScriptDelta::Reset).unwrap();
                }
                let event = next_connection_event(
                    &mut reader,
                    &mut [0],
                    &mut snapshots,
                    Some(&mut deltas),
                    &state,
                    &mut deferrals,
                    idle.as_mut(),
                )
                .await;
                if turn == NOTIFY_DEFERRALS_MAX {
                    assert!(matches!(event, ConnectionEvent::DrainNotifications));
                    assert_eq!(deferrals, 0);
                } else if turn.is_multiple_of(2) {
                    assert!(matches!(event, ConnectionEvent::Read(Ok(1))));
                } else {
                    assert!(matches!(event, ConnectionEvent::MempoolDelta(Ok(_))));
                }
            }
            assert_eq!(state.scripthashes.pending.pop_batch(), [script]);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    #[should_panic(expected = "notification lookup invariant")]
    fn notification_lookup_panics_reach_the_connection() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let script = crate::txindex::script_hash(b"panic");
            evaluate_batch::<_, NotificationOutcome, _, _>(&[script], |_| async {
                panic!("notification lookup invariant")
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn notification_batch_coalesces_framed_writes_for_newline_and_websocket() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let scripts: Vec<crate::mempool::ScriptHash> = (0u8..7)
                .map(|index| crate::txindex::script_hash(&[0xAA, index]))
                .collect();
            let statuses: std::collections::BTreeMap<
                crate::mempool::ScriptHash,
                Option<bitcoin_hashes::sha256::Hash>,
            > = scripts
                .iter()
                .enumerate()
                .map(|(index, &script_hash)| {
                    let status = if index < 5 {
                        Some(bitcoin_hashes::sha256::Hash::from_byte_array(
                            [u8::try_from(index).unwrap() + 1; 32],
                        ))
                    } else {
                        None
                    };
                    (script_hash, status)
                })
                .collect();

            let mut newline_state = ConnectionState::new(PeerConnectionGuard::Excluded);
            for &script_hash in &scripts {
                newline_state.scripthashes.active.insert(script_hash, None);
                newline_state.scripthashes.pending.enqueue(script_hash);
            }
            let mut newline_writer = RecordingWriter::new();
            let mut newline_stream = MessageStream::new(&mut newline_writer, Framing::Newline);
            let first_script = scripts[0];
            tokio::time::pause();
            drain_pending_notification_batch_with(
                &mut newline_state,
                &mut newline_stream,
                RESPONSE_BYTES_MAX,
                |script_hash| {
                    let status = statuses[&script_hash];
                    async move {
                        if script_hash == first_script {
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        }
                        Ok(NotificationOutcome::Status(status))
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(newline_writer.writes.len(), 1);
            assert_eq!(newline_writer.flushes, 1);
            let payload = std::str::from_utf8(&newline_writer.writes[0]).unwrap();
            let lines: Vec<&str> = payload.lines().collect();
            assert_eq!(lines.len(), 5);
            for (index, line) in lines.iter().enumerate() {
                let parsed = crate::json::parse(line.as_bytes()).unwrap();
                assert_eq!(
                    field(&parsed, "method").as_str(),
                    Some("blockchain.scripthash.subscribe")
                );
                let Value::Array(params) = field(&parsed, "params") else {
                    panic!("expected params array");
                };
                assert_eq!(params.len(), 2);
                assert_eq!(
                    params[0].as_str(),
                    Some(format_script_hash(scripts[index]).as_str())
                );
                assert_eq!(
                    params[1].as_str(),
                    Some(hex_lower(&[u8::try_from(index).unwrap() + 1; 32]).as_str())
                );
            }

            for &script_hash in &scripts[5..] {
                newline_state.scripthashes.pending.enqueue(script_hash);
            }
            let mut noop_writer = RecordingWriter::new();
            let mut noop_stream = MessageStream::new(&mut noop_writer, Framing::Newline);
            drain_pending_notification_batch_with(
                &mut newline_state,
                &mut noop_stream,
                RESPONSE_BYTES_MAX,
                |_script_hash| async { Ok(NotificationOutcome::Status(None)) },
            )
            .await
            .unwrap();
            assert!(noop_writer.writes.is_empty());
            assert_eq!(noop_writer.flushes, 0);

            let mut ws_state = ConnectionState::new(PeerConnectionGuard::Excluded);
            for &script_hash in &scripts[..5] {
                ws_state.scripthashes.active.insert(script_hash, None);
                ws_state.scripthashes.pending.enqueue(script_hash);
            }
            let mut ws_writer = RecordingWriter::new();
            let mut ws_stream = MessageStream::new(&mut ws_writer, Framing::WebSocket);
            drain_pending_notification_batch_with(
                &mut ws_state,
                &mut ws_stream,
                RESPONSE_BYTES_MAX,
                |script_hash| {
                    std::future::ready(Ok(NotificationOutcome::Status(statuses[&script_hash])))
                },
            )
            .await
            .unwrap();
            assert_eq!(ws_writer.writes.len(), 1);
            assert_eq!(ws_writer.flushes, 1);
            let frames = decode_unmasked_ws_text_frames(&ws_writer.writes[0]);
            assert_eq!(frames.len(), 5);
            for (index, frame) in frames.iter().enumerate() {
                let parsed = crate::json::parse(frame.as_bytes()).unwrap();
                assert_eq!(
                    field(&parsed, "method").as_str(),
                    Some("blockchain.scripthash.subscribe")
                );
                let Value::Array(params) = field(&parsed, "params") else {
                    panic!("expected params array");
                };
                assert_eq!(params.len(), 2);
                assert_eq!(
                    params[0].as_str(),
                    Some(format_script_hash(scripts[index]).as_str())
                );
            }
        });
    }

    #[test]
    fn notification_queue_retries_transient_errors_defers_snapshot_state_and_removes_unsubscribed()
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let state_0 = ElectrumSnapshotState {
                txpos_height: Some(10),
                txid_height: Some(10),
                electrum_height: Some(10),
                best_block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array([0x10; 32]),
            };
            let (owner, handle) = spawn_tls_test_chain_owner();
            let state_1 = ElectrumSnapshotState::from_snapshot(handle.snapshot());
            let server = Server::new(handle, test_clock);

            let sh0 = crate::txindex::script_hash(b"transient-0");
            let sh1 = crate::txindex::script_hash(b"transient-1");
            let sh2 = crate::txindex::script_hash(b"transient-2");

            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            state.last_electrum_state = Some(state_0);
            for script_hash in [sh0, sh1, sh2] {
                state.scripthashes.active.insert(script_hash, None);
            }
            let mut writer = RecordingWriter::new();
            let mut stream = MessageStream::new(&mut writer, Framing::Newline);
            handle_snapshot_change(&server, &mut state, &mut stream)
                .await
                .unwrap();
            handle_mempool_delta(
                &mut state,
                Ok(crate::mempool::ScriptDelta::Affected {
                    scripts: [sh1, crate::txindex::script_hash(b"unsubscribed")].into(),
                    txids: [].into(),
                }),
            )
            .unwrap();
            assert_eq!(state.scripthashes.pending.len(), 3);
            assert_eq!(state.pending_electrum_state, Some(state_1));
            drain_pending_notification_batch_with(
                &mut state,
                &mut stream,
                RESPONSE_BYTES_MAX,
                move |script_hash| async move {
                    if script_hash == sh0 {
                        Ok(NotificationOutcome::Status(Some(
                            bitcoin_hashes::sha256::Hash::from_byte_array([0x01; 32]),
                        )))
                    } else if script_hash == sh1 {
                        Ok(NotificationOutcome::Retry)
                    } else {
                        Ok(NotificationOutcome::Skip)
                    }
                },
            )
            .await
            .unwrap();
            assert!(state.scripthashes.pending.is_empty());
            assert!(state.scripthashes.dirty.contains(&sh1));
            assert!(!state.scripthashes.dirty.contains(&sh0));
            assert!(!state.scripthashes.dirty.contains(&sh2));
            assert_eq!(state.last_electrum_state, Some(state_0));
            assert_eq!(state.pending_electrum_state, Some(state_1));
            assert_eq!(stream.stream.writes.len(), 1);

            handle_snapshot_change(&server, &mut state, &mut stream)
                .await
                .unwrap();
            assert_eq!(state.scripthashes.pending.len(), 1);
            assert!(state.scripthashes.pending.contains(&sh1));
            drain_pending_notification_batch_with(
                &mut state,
                &mut stream,
                RESPONSE_BYTES_MAX,
                move |script_hash| async move {
                    assert_eq!(script_hash, sh1);
                    Ok(NotificationOutcome::Status(Some(
                        bitcoin_hashes::sha256::Hash::from_byte_array([0x02; 32]),
                    )))
                },
            )
            .await
            .unwrap();
            assert!(state.scripthashes.pending.is_empty());
            assert!(state.scripthashes.dirty.is_empty());
            assert_eq!(state.last_electrum_state, Some(state_1));
            assert_eq!(state.pending_electrum_state, None);

            state.scripthashes.pending.enqueue(sh0);
            let close = drain_pending_notification_batch_with(
                &mut state,
                &mut stream,
                RESPONSE_BYTES_MAX,
                |_script_hash| async { Err(ConnectionClose::Clean) },
            )
            .await
            .unwrap_err();
            assert_eq!(close, ConnectionClose::Clean);

            let mut live_state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;
            let sh_a = crate::txindex::script_hash(b"unsub-a");
            let sh_b = crate::txindex::script_hash(b"unsub-b");
            let sh_c = crate::txindex::script_hash(b"unsub-c");
            for script_hash in [sh_a, sh_b, sh_c] {
                assert!(
                    handle_scripthash_subscribe(
                        &server,
                        &mut live_state,
                        &mut deltas_rx,
                        script_hash,
                        RequestId::Null,
                        server.response_bytes_max,
                    )
                    .await
                    .is_ok()
                );
            }
            live_state.last_electrum_state = Some(state_0);
            handle_snapshot_change(&server, &mut live_state, &mut stream)
                .await
                .unwrap();
            assert!(live_state.scripthashes.pending.contains(&sh_a));
            assert!(live_state.scripthashes.pending.contains(&sh_b));
            assert!(live_state.scripthashes.pending.contains(&sh_c));

            assert!(
                handle_scripthash_unsubscribe(
                    &mut live_state,
                    &mut deltas_rx,
                    sh_a,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .is_ok()
            );
            assert!(!live_state.scripthashes.pending.contains(&sh_a));
            assert!(live_state.scripthashes.pending.contains(&sh_b));
            assert_eq!(live_state.pending_electrum_state, Some(state_1));

            assert!(
                handle_scripthash_subscribe(
                    &server,
                    &mut live_state,
                    &mut deltas_rx,
                    sh_b,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .await
                .is_ok()
            );
            assert!(!live_state.scripthashes.pending.contains(&sh_b));
            assert!(live_state.scripthashes.pending.contains(&sh_c));

            assert!(
                handle_scripthash_unsubscribe(
                    &mut live_state,
                    &mut deltas_rx,
                    sh_c,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .is_ok()
            );
            assert!(live_state.scripthashes.pending.is_empty());
            assert_eq!(live_state.last_electrum_state, Some(state_1));
            assert_eq!(live_state.pending_electrum_state, None);

            assert!(
                handle_scripthash_unsubscribe(
                    &mut live_state,
                    &mut deltas_rx,
                    sh_b,
                    RequestId::Null,
                    server.response_bytes_max,
                )
                .is_ok()
            );
            assert!(live_state.scripthashes.active.is_empty());
            assert!(live_state.scripthashes.pending.is_empty());
            assert!(live_state.last_electrum_state.is_none());
            assert!(live_state.pending_electrum_state.is_none());
            assert!(deltas_rx.is_none());

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn ping_receives_reply_before_full_notification_sweep_completes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 0).await;

            let server = Server::new(handle.clone(), test_clock);
            let (client_stream, mut server_stream) = tokio::io::duplex(256 * 1024);
            let server_task = {
                let server = server.clone();
                tokio::spawn(async move {
                    let mut framed = MessageStream::new(&mut server_stream, Framing::Newline);
                    run_connection(&server, &mut framed, Vec::new(), PeerConnectionGuard::Excluded)
                        .await
                })
            };

            let (client_read, mut client_write) = tokio::io::split(client_stream);
            let mut client_reader = tokio::io::BufReader::new(client_read);

            let subscription_count = NOTIFY_BATCH_MAX * 4;
            let script_pubkeys: Vec<Vec<u8>> = (0..subscription_count)
                .map(|index| {
                    let mut script = vec![0x00, 0x14];
                    let bytes = u16::try_from(index).unwrap().to_be_bytes();
                    script.extend_from_slice(&bytes);
                    script.resize(22, 0x55);
                    script
                })
                .collect();
            let expected_hashes: std::collections::BTreeSet<String> = script_pubkeys
                .iter()
                .map(|script| format_script_hash(crate::txindex::script_hash(script)))
                .collect();

            let mut batch_request = String::from("[");
            for (index, script) in script_pubkeys.iter().enumerate() {
                if index > 0 {
                    batch_request.push(',');
                }
                let sh_hex = format_script_hash(crate::txindex::script_hash(script));
                write!(
                    batch_request,
                    r#"{{"jsonrpc":"2.0","id":{index},"method":"blockchain.scripthash.subscribe","params":["{sh_hex}"]}}"#
                ).expect("writing to String is infallible");
            }
            batch_request.push_str("]\n");
            client_write
                .write_all(batch_request.as_bytes())
                .await
                .unwrap();
            client_write.flush().await.unwrap();

            let mut subscribe_line = String::new();
            client_reader.read_line(&mut subscribe_line).await.unwrap();
            let subscribe_reply = crate::json::parse(subscribe_line.trim_end().as_bytes()).unwrap();
            let Value::Array(ref replies) = subscribe_reply else {
                panic!("expected subscribe batch reply array");
            };
            assert_eq!(replies.len(), subscription_count);
            assert!(replies.iter().all(|reply| field(reply, "result").is_null()));

            let held_permits = std::sync::Arc::clone(&server.read_slots)
                .acquire_many_owned(u32::try_from(BLOCK_READ_CONCURRENCY_MAX).unwrap())
                .await
                .unwrap();

            let genesis = network.genesis();
            let (_block, raw_block) =
                mine_regtest_multi_output_block(genesis, 1, &script_pubkeys, 1);
            handle
                .submit_block(raw_block, u64::from(genesis.time) + 600)
                .await
                .unwrap()
                .unwrap();
            runner.run_all_to_height(indexes, 1).await;

            for _ in 0..32 {
                tokio::task::yield_now().await;
            }

            client_write
                .write_all(br#"{"jsonrpc":"2.0","id":999,"method":"server.ping","params":[]}"#)
                .await
                .unwrap();
            client_write.write_all(b"\n").await.unwrap();
            client_write.flush().await.unwrap();

            drop(held_permits);
            assert!(server.read_slots.available_permits() < BLOCK_READ_CONCURRENCY_MAX);

            let mut ping_seen = false;
            let mut notifications_before_ping = 0usize;
            let mut notified_hashes = std::collections::BTreeSet::new();
            for _ in 0..=subscription_count {
                let mut line = String::new();
                let read = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    client_reader.read_line(&mut line),
                )
                .await
                .expect("timed out waiting for ping or notification")
                .unwrap();
                assert!(read > 0, "unexpected EOF before all messages arrived");
                let parsed = crate::json::parse(line.trim_end().as_bytes()).unwrap();
                if let Value::Object(fields) = &parsed
                    && find_field(fields, "id").and_then(Value::as_i64) == Some(999)
                {
                    assert!(field(&parsed, "result").is_null());
                    assert!(!ping_seen);
                    ping_seen = true;
                } else {
                    assert_eq!(
                        field(&parsed, "method").as_str(),
                        Some("blockchain.scripthash.subscribe")
                    );
                    let Value::Array(params) = field(&parsed, "params") else {
                        panic!("expected notification params array");
                    };
                    assert_eq!(params.len(), 2);
                    assert!(params[1].as_str().is_some());
                    let hash = params[0].as_str().unwrap().to_owned();
                    assert!(notified_hashes.insert(hash));
                    if !ping_seen {
                        notifications_before_ping += 1;
                    }
                }
            }

            assert!(ping_seen);
            assert!(
                notifications_before_ping <= NOTIFY_BATCH_MAX,
                "ping waited for {notifications_before_ping} notifications out of {subscription_count}"
            );
            assert_eq!(notified_hashes, expected_hashes);

            drop(client_write);
            drop(client_reader);
            assert_eq!(server_task.await.unwrap(), ConnectionClose::Clean);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn notification_sweep_benchmark_improves_latency_and_bounds_rpc_tail_latency() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            const SUBSCRIPTION_COUNT: usize = 1_024;
            const INDEX_DELAY: std::time::Duration = std::time::Duration::from_millis(2);

            tokio::time::pause();

            let scripts: Vec<crate::mempool::ScriptHash> = (0..SUBSCRIPTION_COUNT)
                .map(|index| crate::txindex::script_hash(&index.to_le_bytes()))
                .collect();
            let target_snapshot = ElectrumSnapshotState {
                txpos_height: Some(100),
                txid_height: Some(100),
                electrum_height: Some(100),
                best_block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array([0x77; 32]),
            };

            let baseline_slots =
                std::sync::Arc::new(tokio::sync::Semaphore::new(BLOCK_READ_CONCURRENCY_MAX));
            let mut baseline_writer = RecordingWriter::new();
            let mut baseline_stream = MessageStream::new(&mut baseline_writer, Framing::Newline);
            let baseline_start = tokio::time::Instant::now();
            for &script_hash in &scripts {
                let _permit = std::sync::Arc::clone(&baseline_slots)
                    .acquire_owned()
                    .await
                    .unwrap();
                tokio::time::sleep(INDEX_DELAY).await;
                let status = Some(script_hash);
                let line = encode_notification(
                    "blockchain.scripthash.subscribe",
                    vec![
                        Value::String(format_script_hash(script_hash)),
                        status_to_json(status),
                    ],
                    RESPONSE_BYTES_MAX,
                )
                .unwrap();
                baseline_stream.write_message(&line).await.unwrap();
            }
            let baseline_sweep = baseline_start.elapsed();
            let baseline_rpc_tail = baseline_sweep;
            let baseline_writes = baseline_writer.writes.len();

            let batched_slots =
                std::sync::Arc::new(tokio::sync::Semaphore::new(BLOCK_READ_CONCURRENCY_MAX));
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            state.pending_electrum_state = Some(target_snapshot);
            for &script_hash in &scripts {
                state.scripthashes.active.insert(script_hash, None);
                state.scripthashes.pending.enqueue(script_hash);
            }
            let mut batched_writer = RecordingWriter::new();
            let mut batched_stream = MessageStream::new(&mut batched_writer, Framing::Newline);
            let batched_start = tokio::time::Instant::now();
            let mut batched_rpc_tail_max = std::time::Duration::ZERO;
            for _ in 0..SUBSCRIPTION_COUNT.div_ceil(NOTIFY_BATCH_MAX) {
                assert!(state.has_pending_notifications());
                let turn_start = tokio::time::Instant::now();
                let slots = std::sync::Arc::clone(&batched_slots);
                drain_pending_notification_batch_with(
                    &mut state,
                    &mut batched_stream,
                    RESPONSE_BYTES_MAX,
                    move |script_hash| {
                        let slots = std::sync::Arc::clone(&slots);
                        async move {
                            let _permit = slots.acquire_owned().await.unwrap();
                            tokio::time::sleep(INDEX_DELAY).await;
                            Ok(NotificationOutcome::Status(Some(script_hash)))
                        }
                    },
                )
                .await
                .unwrap();
                let turn_elapsed = turn_start.elapsed();
                if turn_elapsed > batched_rpc_tail_max {
                    batched_rpc_tail_max = turn_elapsed;
                }
            }
            assert!(!state.has_pending_notifications());
            let batched_sweep = batched_start.elapsed();
            let batched_writes = batched_writer.writes.len();

            assert_eq!(state.last_electrum_state, Some(target_snapshot));
            assert_eq!(state.pending_electrum_state, None);
            assert_eq!(baseline_writes, SUBSCRIPTION_COUNT);
            assert_eq!(batched_writes, SUBSCRIPTION_COUNT.div_ceil(NOTIFY_BATCH_MAX));
            assert!(
                batched_sweep * 3 <= baseline_sweep,
                "expected >=3x sweep speedup: baseline={baseline_sweep:?}, batched={batched_sweep:?}"
            );
            assert!(
                batched_rpc_tail_max * 32 <= baseline_rpc_tail,
                "expected >=32x RPC tail reduction: baseline={baseline_rpc_tail:?}, batched={batched_rpc_tail_max:?}"
            );
        });
    }

    fn mine_regtest_template_block(
        prev: crate::block::BlockHeader,
        height: usize,
        script_pubkey: Vec<u8>,
        fees: i64,
        transactions: Vec<crate::transaction::Transaction>,
        time_offset: u32,
    ) -> (crate::block::Block, Vec<u8>) {
        let base = crate::chain::MiningBase {
            network: crate::chainparams::Network::Regtest,
            height: std::num::NonZeroUsize::new(height).unwrap(),
            prev_hash: prev.hash(),
            time: prev.time + time_offset,
            time_min: prev.time + 1,
            bits: prev.bits,
            recent_times: crate::chain::RecentTimes::single(prev.time),
        };
        let mut tries = 10_000;
        let block = crate::mining::Template::new(base, script_pubkey, transactions)
            .mine(
                crate::transaction::Amount::from_satoshis(fees).unwrap(),
                &mut tries,
            )
            .unwrap();
        let raw = crate::mining::encode_block(&block);
        (block, raw)
    }

    #[test]
    fn fulcrum_tx_status_and_utxo_param_validation() {
        assert_eq!(Method::ALL.len(), 42);
        for method in Method::ALL {
            assert_eq!(Method::parse(method.name()), Some(method));
        }

        let valid_hash = Value::String("0".repeat(64));
        let bad_hash = Value::String(String::from("abcd"));

        assert!(matches!(
            parse_method_request(
                "blockchain.transaction.get_height",
                std::slice::from_ref(&valid_hash)
            ),
            Ok(Request::TransactionGetHeight(_))
        ));
        assert_eq!(
            parse_method_request("blockchain.transaction.get_height", &[])
                .unwrap_err()
                .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.transaction.get_height",
                &[valid_hash.clone(), Value::Bool(true)],
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.transaction.get_height",
                std::slice::from_ref(&bad_hash)
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );

        assert!(matches!(
            parse_method_request(
                "blockchain.transaction.get_confirmed_blockhash",
                std::slice::from_ref(&valid_hash),
            ),
            Ok(Request::TransactionGetConfirmedBlockhash {
                include_header: false,
                ..
            })
        ));
        assert!(matches!(
            parse_method_request(
                "blockchain.transaction.get_confirmed_blockhash",
                &[valid_hash.clone(), Value::Bool(true)],
            ),
            Ok(Request::TransactionGetConfirmedBlockhash {
                include_header: true,
                ..
            })
        ));
        assert_eq!(
            parse_method_request("blockchain.transaction.get_confirmed_blockhash", &[])
                .unwrap_err()
                .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.transaction.get_confirmed_blockhash",
                &[valid_hash.clone(), Value::unsigned(1)],
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.transaction.get_confirmed_blockhash",
                &[valid_hash.clone(), Value::Bool(false), Value::Bool(false)],
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );

        for method in [
            "blockchain.transaction.subscribe",
            "blockchain.transaction.unsubscribe",
        ] {
            assert!(parse_method_request(method, std::slice::from_ref(&valid_hash)).is_ok());
            assert_eq!(
                parse_method_request(method, &[]).unwrap_err().code,
                ERR_INVALID_PARAMS
            );
            assert_eq!(
                parse_method_request(method, std::slice::from_ref(&bad_hash))
                    .unwrap_err()
                    .code,
                ERR_INVALID_PARAMS
            );
        }

        assert!(matches!(
            parse_method_request(
                "blockchain.utxo.get_info",
                &[valid_hash.clone(), Value::unsigned(0)],
            ),
            Ok(Request::UtxoGetInfo(crate::transaction::OutPoint {
                vout: 0,
                ..
            }))
        ));
        assert_eq!(
            parse_method_request(
                "blockchain.utxo.get_info",
                std::slice::from_ref(&valid_hash)
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.utxo.get_info",
                &[valid_hash.clone(), Value::integer(-1)],
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.utxo.get_info",
                &[valid_hash.clone(), Value::unsigned(u64::from(u32::MAX) + 1)],
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.utxo.get_info",
                &[valid_hash, Value::String(String::from("0"))],
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
    }

    #[test]
    fn tx_status_rpcs_reject_disabled_txindex_without_leaking_subscription() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let script_pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(1).unwrap(),
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
                crate::chainparams::Network::Regtest,
                crate::chain::DEFAULT_MEMPOOL_BYTES,
                script_pool,
            )
            .unwrap();
            let server = Server::new(handle, test_clock);
            let txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);

            let height_err = handle_transaction_get_height(&server, txid)
                .await
                .unwrap_err();
            assert_eq!(height_err.code, ERR_INTERNAL);
            assert_eq!(height_err.message, "transaction index is not available");

            let blockhash_err = handle_transaction_get_confirmed_blockhash(&server, txid, false)
                .await
                .unwrap_err();
            assert_eq!(blockhash_err.code, ERR_INTERNAL);
            assert_eq!(blockhash_err.message, "transaction index is not available");

            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas_rx = None;
            let Err(ExecuteError::Rpc(sub_err)) = handle_transaction_subscribe(
                &server,
                &mut state,
                &mut deltas_rx,
                txid,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            else {
                panic!("expected rpc error when txindex is disabled");
            };
            assert_eq!(sub_err.code, ERR_INTERNAL);
            assert_eq!(sub_err.message, "transaction index is not available");
            assert!(state.txs.active.is_empty());
            assert!(deltas_rx.is_none());

            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn transaction_index_misses_require_a_stable_synced_tip() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 0).await;
            let server = Server::new(handle.clone(), test_clock);
            let before = handle.snapshot();
            assert_eq!(synced_transaction_tip(before), Ok(before.best_block_hash()));
            let held = server
                .read_slots
                .acquire_many(u32::try_from(BLOCK_READ_CONCURRENCY_MAX).unwrap())
                .await
                .unwrap();
            let unknown = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
            let mut lookup = std::pin::pin!(lookup_transaction_status(&server, unknown));
            std::future::poll_fn(|context| {
                assert!(lookup.as_mut().poll(context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(held);

            let genesis = network.genesis();
            let (block, raw) = mine_regtest_coinbase_block(genesis, 1, vec![0x51], 1);
            let txid = block.transactions.unwrap().first.txid();
            handle
                .submit_block(raw, u64::from(genesis.time) + 600)
                .await
                .unwrap()
                .unwrap();
            let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
            let mut deltas = None;
            let Err(ExecuteError::Rpc(error)) = handle_transaction_subscribe(
                &server,
                &mut state,
                &mut deltas,
                txid,
                RequestId::Null,
                RESPONSE_BYTES_MAX,
            )
            .await
            else {
                panic!("a syncing index cannot establish the initial height");
            };
            assert_eq!(error.code, ERR_INTERNAL);
            assert_eq!(error.message, "transaction index is syncing");
            assert_eq!(state.subscription_count(), 0);
            assert!(deltas.is_none());
            state.txs.subscribe(txid, None);
            state.txs.pending.enqueue(txid);
            let mut writer = RecordingWriter::new();
            let mut stream = MessageStream::new(&mut writer, Framing::Newline);
            drain_pending_notification_batch(&server, &mut state, &mut stream)
                .await
                .unwrap();
            assert!(state.has_dirty_subscriptions());
            assert!(!state.has_pending_notifications());
            assert_eq!(state.txs.active[&txid], None);
            assert!(writer.writes.is_empty());

            runner.run_all_to_height(indexes, 1).await;
            let after = handle.snapshot();
            assert_eq!(synced_transaction_tip(after), Ok(after.best_block_hash()));
            assert_ne!(before.best_block_hash(), after.best_block_hash());
            assert_eq!(lookup.await, Err(TransactionLookupError::IndexSyncing));
            assert_eq!(
                lookup_transaction_status(&server, unknown).await,
                Ok(TransactionStatus::Unknown)
            );
            for lagging in [
                crate::chain::ActiveIndexHeights {
                    txpos: Some(0),
                    ..after.indexes
                },
                crate::chain::ActiveIndexHeights {
                    txid: Some(0),
                    ..after.indexes
                },
            ] {
                let mut syncing = after;
                syncing.indexes = lagging;
                assert_eq!(
                    synced_transaction_tip(syncing),
                    Err(TransactionLookupError::IndexSyncing)
                );
            }
            state.last_electrum_state = Some(ElectrumSnapshotState::from_snapshot(after));
            let mut stream = MessageStream::new(&mut writer, Framing::Newline);
            handle_snapshot_change(&server, &mut state, &mut stream)
                .await
                .unwrap();
            assert!(state.txs.pending.contains(&txid));
            drain_pending_notification_batch(&server, &mut state, &mut stream)
                .await
                .unwrap();
            assert!(!state.has_dirty_subscriptions());
            assert!(!state.has_pending_notifications());
            assert_eq!(state.txs.active[&txid], Some(1));
            assert_eq!(writer.writes.len(), 1);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn transaction_deltas_enqueue_only_subscribed_txids_once() {
        let mut state = ConnectionState::new(PeerConnectionGuard::Excluded);
        let txid = |byte| bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32]);
        state.txs.subscribe(txid(1), None);
        state.txs.subscribe(txid(3), None);
        let mut large_delta: Vec<_> = (0..=SUBSCRIPTIONS_PER_CONNECTION_MAX)
            .map(|index| {
                let mut bytes = [0; 32];
                bytes[24..].copy_from_slice(&usize_to_u64(index).to_be_bytes());
                bitcoin_hashes::sha256d::Hash::from_byte_array(bytes)
            })
            .chain([txid(3)])
            .collect();
        large_delta.sort_unstable();
        for txids in [vec![txid(3)], large_delta] {
            let delta = crate::mempool::ScriptDelta::Affected {
                scripts: [].into(),
                txids: txids.into(),
            };
            handle_mempool_delta(&mut state, Ok(delta.clone())).unwrap();
            handle_mempool_delta(&mut state, Ok(delta)).unwrap();
            assert_eq!(
                state.next_notification_kind(),
                NotificationKind::Transaction
            );
            assert_eq!(state.txs.pending.pop_batch(), [txid(3)]);
            assert!(!state.has_pending_notifications());
        }
    }

    #[test]
    fn tx_subscriptions_share_connection_and_ip_limits_and_idle_timeout() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
            let (_, raw1) = mine_regtest_coinbase_block(
                genesis,
                1,
                crate::mempool_accept::support::witness_script_hash(&[
                    crate::mempool_accept::support::OP_TRUE,
                ]),
                1,
            );
            handle
                .submit_block(raw1, u64::from(genesis.time) + 600)
                .await
                .unwrap()
                .unwrap();
            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 1).await;

            let limits = PerIpLimits::new(
                std::num::NonZeroUsize::new(4).unwrap(),
                std::num::NonZeroUsize::new(2).unwrap(),
                Vec::new(),
            );
            let server = Server::new(handle, test_clock)
                .with_per_ip_limits(limits)
                .with_limits(16, 2, RESPONSE_BYTES_MAX);
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 7));

            let mut state_a = ConnectionState::new(server.try_acquire_peer(ip).unwrap());
            let mut deltas_a = None;
            assert!(!state_a.has_subscriptions());
            assert_eq!(state_a.idle_timeout(), IDLE_TIMEOUT_UNSUBSCRIBED);

            let sh = crate::txindex::script_hash(b"shared-limit-script");
            let tx1 = bitcoin_hashes::sha256d::Hash::from_byte_array([0x21; 32]);
            let tx2 = bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]);

            handle_scripthash_subscribe(
                &server,
                &mut state_a,
                &mut deltas_a,
                sh,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            .unwrap();
            handle_transaction_subscribe(
                &server,
                &mut state_a,
                &mut deltas_a,
                tx1,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            .unwrap();
            assert!(state_a.has_subscriptions());
            assert_eq!(state_a.idle_timeout(), IDLE_TIMEOUT_SUBSCRIBED);
            assert_eq!(state_a.subscription_count(), 2);
            assert!(deltas_a.is_some());

            let Err(ExecuteError::Rpc(conn_limit)) = handle_transaction_subscribe(
                &server,
                &mut state_a,
                &mut deltas_a,
                tx2,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            else {
                panic!("expected connection subscription limit error");
            };
            assert_eq!(conn_limit.code, ERR_ELECTRUM);
            assert_eq!(
                conn_limit.message,
                "subscription limit reached for connection"
            );

            let mut state_b = ConnectionState::new(server.try_acquire_peer(ip).unwrap());
            let mut deltas_b = None;
            let Err(ExecuteError::Rpc(ip_limit)) = handle_transaction_subscribe(
                &server,
                &mut state_b,
                &mut deltas_b,
                tx2,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            else {
                panic!("expected IP subscription limit error");
            };
            assert_eq!(ip_limit.code, ERR_ELECTRUM);
            assert_eq!(ip_limit.message, "subscription limit reached for IP");
            assert!(deltas_b.is_none());

            let unsub_tx = handle_transaction_unsubscribe(
                &mut state_a,
                &mut deltas_a,
                tx1,
                RequestId::Null,
                server.response_bytes_max,
            )
            .unwrap();
            assert!(unsub_tx.contains("\"result\":true"));
            assert!(deltas_a.is_some());
            assert_eq!(state_a.subscription_count(), 1);

            handle_transaction_subscribe(
                &server,
                &mut state_b,
                &mut deltas_b,
                tx2,
                RequestId::Null,
                server.response_bytes_max,
            )
            .await
            .unwrap();
            assert_eq!(state_b.subscription_count(), 1);
            assert_eq!(state_b.idle_timeout(), IDLE_TIMEOUT_SUBSCRIBED);

            let unsub_sh = handle_scripthash_unsubscribe(
                &mut state_a,
                &mut deltas_a,
                sh,
                RequestId::Null,
                server.response_bytes_max,
            )
            .unwrap();
            assert!(unsub_sh.contains("\"result\":true"));
            assert!(deltas_a.is_none());
            assert!(!state_a.has_subscriptions());
            assert_eq!(state_a.idle_timeout(), IDLE_TIMEOUT_UNSUBSCRIBED);

            drop(state_a);
            drop(state_b);
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn fulcrum_tx_status_utxo_info_and_subscribe_reorg_lifecycle() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let network = crate::chainparams::Network::Regtest;
            let genesis = network.genesis();
            let spendable_script = crate::mempool_accept::support::witness_script_hash(&[
                crate::mempool_accept::support::OP_TRUE,
            ]);
            let spendable_sh = format_script_hash(crate::txindex::script_hash(&spendable_script));
            let dest_script_a = [&[0x00, 0x14][..], &[0xaa; 20]].concat();
            let dest_sh_a = format_script_hash(crate::txindex::script_hash(&dest_script_a));
            let dest_script_b = [&[0x00, 0x14][..], &[0xbb; 20]].concat();
            let dest_sh_b = format_script_hash(crate::txindex::script_hash(&dest_script_b));

            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);

            let (block1, raw1) =
                mine_regtest_template_block(genesis, 1, spendable_script.clone(), 0, Vec::new(), 10);
            let mut prev = block1.header;
            let mut clock = u64::from(prev.time) + 600;
            handle.submit_block(raw1, clock).await.unwrap().unwrap();
            let cb1_txid = block1.transactions.as_ref().unwrap().first.txid();
            let cb1_hex = crate::chain::hash_display(cb1_txid).to_string();
            let block1_hash_hex = crate::chain::hash_display(block1.header.hash()).to_string();
            let block1_header_hex = encode_header_hex(&block1.header);

            for height in 2..=101 {
                let (block, raw) = mine_regtest_template_block(
                    prev,
                    height,
                    dest_script_a.clone(),
                    0,
                    Vec::new(),
                    10,
                );
                prev = block.header;
                clock = u64::from(prev.time) + 600;
                handle.submit_block(raw, clock).await.unwrap().unwrap();
            }
            let tip101 = prev;

            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 101).await;

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let unknown_hex = "9".repeat(64);
            let null_hash_hex = "0".repeat(64);

            let h_confirmed = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"blockchain.transaction.get_height","params":["{cb1_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&h_confirmed, "result"), &Value::unsigned(1));

            let h_unknown = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"blockchain.transaction.get_height","params":["{unknown_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&h_unknown, "result"), &Value::Null);

            let bh_no_hdr = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":3,"method":"blockchain.transaction.get_confirmed_blockhash","params":["{cb1_hex}"]}}"#
                ),
            )
            .await;
            let bh_no_hdr_res = field(&bh_no_hdr, "result");
            assert_eq!(
                field(bh_no_hdr_res, "block_hash"),
                &Value::String(block1_hash_hex.clone())
            );
            assert_eq!(field(bh_no_hdr_res, "block_height"), &Value::unsigned(1));
            let Value::Object(bh_no_hdr_fields) = bh_no_hdr_res else {
                panic!("expected object");
            };
            assert!(find_field(bh_no_hdr_fields, "block_header").is_none());

            let bh_with_hdr = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":4,"method":"blockchain.transaction.get_confirmed_blockhash","params":["{cb1_hex}",true]}}"#
                ),
            )
            .await;
            let bh_with_hdr_res = field(&bh_with_hdr, "result");
            assert_eq!(
                field(bh_with_hdr_res, "block_hash"),
                &Value::String(block1_hash_hex)
            );
            assert_eq!(field(bh_with_hdr_res, "block_height"), &Value::unsigned(1));
            assert_eq!(
                field(bh_with_hdr_res, "block_header"),
                &Value::String(block1_header_hex)
            );

            let bh_unknown = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":5,"method":"blockchain.transaction.get_confirmed_blockhash","params":["{unknown_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(field(&bh_unknown, "error"), "code"),
                &Value::integer(ERR_ELECTRUM)
            );

            let utxo_cb = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":6,"method":"blockchain.utxo.get_info","params":["{cb1_hex}",0]}}"#
                ),
            )
            .await;
            let utxo_cb_res = field(&utxo_cb, "result");
            assert_eq!(field(utxo_cb_res, "value"), &Value::integer(5_000_000_000));
            assert_eq!(
                field(utxo_cb_res, "scripthash"),
                &Value::String(spendable_sh)
            );
            assert_eq!(field(utxo_cb_res, "confirmed_height"), &Value::unsigned(1));

            let utxo_oob = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":7,"method":"blockchain.utxo.get_info","params":["{cb1_hex}",1]}}"#
                ),
            )
            .await;
            assert_eq!(field(&utxo_oob, "result"), &Value::Null);

            let utxo_null = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":8,"method":"blockchain.utxo.get_info","params":["{null_hash_hex}",4294967295]}}"#
                ),
            )
            .await;
            assert_eq!(field(&utxo_null, "result"), &Value::Null);

            let spend_a = p2wsh_op_true_spend(
                cb1_txid,
                0,
                vec![
                    (4_999_990_000, dest_script_a.clone()),
                    (0, vec![crate::script::OP_RETURN, 1, 7]),
                ],
            );
            let spend_a_txid = spend_a.txid();
            let spend_a_hex = crate::chain::hash_display(spend_a_txid).to_string();

            let spend_b = p2wsh_op_true_spend(cb1_txid, 0, vec![(4_999_950_000, dest_script_b.clone())]);
            let spend_b_txid = spend_b.txid();
            let spend_b_hex = crate::chain::hash_display(spend_b_txid).to_string();

            let sub_a = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":9,"method":"blockchain.transaction.subscribe","params":["{spend_a_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&sub_a, "result"), &Value::Null);

            handle
                .accept_transaction(spend_a.clone(), clock)
                .await
                .unwrap()
                .unwrap();
            let notif_mempool = read_rpc_line(&mut reader).await;
            assert_eq!(
                field(&notif_mempool, "method"),
                &Value::String(String::from("blockchain.transaction.subscribe"))
            );
            assert_eq!(
                field(&notif_mempool, "params"),
                &Value::Array(vec![Value::String(spend_a_hex.clone()), Value::unsigned(0)])
            );

            let h_mempool = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":10,"method":"blockchain.transaction.get_height","params":["{spend_a_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&h_mempool, "result"), &Value::unsigned(0));

            let bh_mempool = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":11,"method":"blockchain.transaction.get_confirmed_blockhash","params":["{spend_a_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(field(&bh_mempool, "error"), "code"),
                &Value::integer(ERR_ELECTRUM)
            );

            let utxo_cb_spent_mempool = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":12,"method":"blockchain.utxo.get_info","params":["{cb1_hex}",0]}}"#
                ),
            )
            .await;
            assert_eq!(field(&utxo_cb_spent_mempool, "result"), &Value::Null);

            let data_output = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":20,"method":"blockchain.utxo.get_info","params":["{spend_a_hex}",1]}}"#
                ),
            )
            .await;
            assert_eq!(field(&data_output, "result"), &Value::Null);

            let utxo_mempool = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":13,"method":"blockchain.utxo.get_info","params":["{spend_a_hex}",0]}}"#
                ),
            )
            .await;
            let utxo_mempool_res = field(&utxo_mempool, "result");
            assert_eq!(
                field(utxo_mempool_res, "value"),
                &Value::integer(4_999_990_000)
            );
            assert_eq!(
                field(utxo_mempool_res, "scripthash"),
                &Value::String(dest_sh_a)
            );
            let Value::Object(utxo_mempool_fields) = utxo_mempool_res else {
                panic!("expected object");
            };
            assert!(find_field(utxo_mempool_fields, "confirmed_height").is_none());

            handle
                .accept_transaction(spend_b.clone(), clock)
                .await
                .unwrap()
                .unwrap();
            let notif_evicted = read_rpc_line(&mut reader).await;
            assert_eq!(
                field(&notif_evicted, "params"),
                &Value::Array(vec![Value::String(spend_a_hex.clone()), Value::Null])
            );

            let sub_b = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":14,"method":"blockchain.transaction.subscribe","params":["{spend_b_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&sub_b, "result"), &Value::unsigned(0));

            let (block102, raw102) = mine_regtest_template_block(
                tip101,
                102,
                dest_script_b.clone(),
                50_000,
                vec![spend_b.clone()],
                10,
            );
            clock = u64::from(block102.header.time) + 600;
            handle.submit_block(raw102, clock).await.unwrap().unwrap();
            runner.run_all_to_height(indexes, 102).await;

            let notif_confirmed = read_rpc_line(&mut reader).await;
            assert_eq!(
                field(&notif_confirmed, "params"),
                &Value::Array(vec![
                    Value::String(spend_b_hex.clone()),
                    Value::unsigned(102)
                ])
            );

            let utxo_b_confirmed = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":15,"method":"blockchain.utxo.get_info","params":["{spend_b_hex}",0]}}"#
                ),
            )
            .await;
            let utxo_b_res = field(&utxo_b_confirmed, "result");
            assert_eq!(field(utxo_b_res, "value"), &Value::integer(4_999_950_000));
            assert_eq!(field(utxo_b_res, "scripthash"), &Value::String(dest_sh_b));
            assert_eq!(field(utxo_b_res, "confirmed_height"), &Value::unsigned(102));

            let (alt102, raw_alt102) = mine_regtest_template_block(
                tip101,
                102,
                dest_script_a.clone(),
                0,
                Vec::new(),
                20,
            );
            let (alt103, raw_alt103) = mine_regtest_template_block(
                alt102.header,
                103,
                dest_script_b.clone(),
                50_000,
                vec![spend_b.clone()],
                10,
            );
            clock = u64::from(alt103.header.time) + 600;
            assert_eq!(
                handle.submit_block(raw_alt102, clock).await.unwrap(),
                Err(crate::submission::SubmitError::Reject(
                    crate::submission::Reject::Inconclusive
                ))
            );
            handle.submit_block(raw_alt103, clock).await.unwrap().unwrap();
            runner.run_all_to_height(indexes, 103).await;

            let notif_reorg_height = read_rpc_line(&mut reader).await;
            assert_eq!(
                field(&notif_reorg_height, "params"),
                &Value::Array(vec![
                    Value::String(spend_b_hex.clone()),
                    Value::unsigned(103)
                ])
            );

            let unsub_b = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":16,"method":"blockchain.transaction.unsubscribe","params":["{spend_b_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&unsub_b, "result"), &Value::Bool(true));

            let unsub_b_again = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":17,"method":"blockchain.transaction.unsubscribe","params":["{spend_b_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&unsub_b_again, "result"), &Value::Bool(false));

            let (reorg102, raw_reorg102) = mine_regtest_template_block(
                tip101,
                102,
                dest_script_a.clone(),
                0,
                Vec::new(),
                30,
            );
            let (reorg103, raw_reorg103) = mine_regtest_template_block(
                reorg102.header,
                103,
                dest_script_a.clone(),
                0,
                Vec::new(),
                10,
            );
            let (reorg104, raw_reorg104) = mine_regtest_template_block(
                reorg103.header,
                104,
                dest_script_a.clone(),
                0,
                Vec::new(),
                10,
            );
            clock = u64::from(reorg104.header.time) + 600;
            assert_eq!(
                handle.submit_block(raw_reorg102, clock).await.unwrap(),
                Err(crate::submission::SubmitError::Reject(
                    crate::submission::Reject::Inconclusive
                ))
            );
            assert_eq!(
                handle.submit_block(raw_reorg103, clock).await.unwrap(),
                Err(crate::submission::SubmitError::Reject(
                    crate::submission::Reject::Inconclusive
                ))
            );
            handle.submit_block(raw_reorg104, clock).await.unwrap().unwrap();
            runner.run_all_to_height(indexes, 104).await;

            let ping = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":18,"method":"server.ping","params":[]}"#,
            )
            .await;
            assert_eq!(field(&ping, "id"), &Value::unsigned(18));
            assert_eq!(field(&ping, "result"), &Value::Null);

            let h_back_in_mempool = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":19,"method":"blockchain.transaction.get_height","params":["{spend_b_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&h_back_in_mempool, "result"), &Value::unsigned(0));

            drop(reader);
            drop(writer);
            shutdown_tx.send(true).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), serve_task)
                .await
                .expect("server shutdown timed out")
                .unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn parse_scripthash_pagination_first_use_and_status() {
        let sh_hex = format_script_hash(crate::txindex::script_hash(&[0x51, 0x01, 0xaa]));
        let sh_val = Value::String(sh_hex);
        let expected_hash = crate::txindex::script_hash(&[0x51, 0x01, 0xaa]);

        match parse_method_request(
            "blockchain.scripthash.get_history",
            std::slice::from_ref(&sh_val),
        )
        .unwrap()
        {
            Request::ScriptHashGetHistory { script_hash, range } => {
                assert_eq!(script_hash, expected_hash);
                assert_eq!(range, HistoryHeightRange::ALL);
                assert_eq!(range.start_height(), 0);
                assert_eq!(range.end_height(), None);
                assert!(range.includes_mempool());
                assert!(range.contains_confirmed(0));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        match parse_method_request(
            "blockchain.scripthash.get_history",
            &[sh_val.clone(), Value::unsigned(5)],
        )
        .unwrap()
        {
            Request::ScriptHashGetHistory { script_hash, range } => {
                assert_eq!(script_hash, expected_hash);
                assert_eq!(range.start_height(), 5);
                assert_eq!(range.end_height(), None);
                assert!(range.includes_mempool());
                assert!(!range.contains_confirmed(4));
                assert!(range.contains_confirmed(5));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        match parse_method_request(
            "blockchain.scripthash.get_history",
            &[sh_val.clone(), Value::unsigned(5), Value::integer(-1)],
        )
        .unwrap()
        {
            Request::ScriptHashGetHistory { script_hash, range } => {
                assert_eq!(script_hash, expected_hash);
                assert_eq!(range.start_height(), 5);
                assert_eq!(range.end_height(), None);
                assert!(range.includes_mempool());
            }
            other => panic!("unexpected request: {other:?}"),
        }

        match parse_method_request(
            "blockchain.scripthash.get_history",
            &[sh_val.clone(), Value::unsigned(5), Value::unsigned(5)],
        )
        .unwrap()
        {
            Request::ScriptHashGetHistory { script_hash, range } => {
                assert_eq!(script_hash, expected_hash);
                assert_eq!(range.start_height(), 5);
                assert_eq!(range.end_height(), Some(5));
                assert!(!range.includes_mempool());
                assert!(!range.contains_confirmed(5));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        match parse_method_request(
            "blockchain.scripthash.get_history",
            &[sh_val.clone(), Value::unsigned(0), Value::unsigned(0)],
        )
        .unwrap()
        {
            Request::ScriptHashGetHistory { script_hash, range } => {
                assert_eq!(script_hash, expected_hash);
                assert_eq!(range.start_height(), 0);
                assert_eq!(range.end_height(), Some(0));
                assert!(!range.includes_mempool());
                assert!(!range.contains_confirmed(0));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        match parse_method_request(
            "blockchain.scripthash.get_history",
            &[sh_val.clone(), Value::unsigned(1), Value::unsigned(3)],
        )
        .unwrap()
        {
            Request::ScriptHashGetHistory { script_hash, range } => {
                assert_eq!(script_hash, expected_hash);
                assert_eq!(range.start_height(), 1);
                assert_eq!(range.end_height(), Some(3));
                assert!(!range.includes_mempool());
                assert!(!range.contains_confirmed(0));
                assert!(range.contains_confirmed(1));
                assert!(range.contains_confirmed(2));
                assert!(!range.contains_confirmed(3));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        for invalid_params in [
            vec![],
            vec![
                sh_val.clone(),
                Value::unsigned(0),
                Value::unsigned(1),
                Value::unsigned(2),
            ],
            vec![sh_val.clone(), Value::integer(-1)],
            vec![sh_val.clone(), Value::String(String::from("0"))],
            vec![sh_val.clone(), Value::Null],
            vec![sh_val.clone(), Value::unsigned(0), Value::integer(-2)],
            vec![sh_val.clone(), Value::unsigned(5), Value::unsigned(4)],
            vec![sh_val.clone(), Value::unsigned(0), Value::Bool(false)],
            vec![sh_val.clone(), Value::unsigned(0), Value::Null],
        ] {
            let err = parse_method_request("blockchain.scripthash.get_history", &invalid_params)
                .unwrap_err();
            assert_eq!(err.code, ERR_INVALID_PARAMS);
        }

        match parse_method_request(
            "blockchain.scripthash.get_first_use",
            std::slice::from_ref(&sh_val),
        )
        .unwrap()
        {
            Request::ScriptHashGetFirstUse(script_hash) => assert_eq!(script_hash, expected_hash),
            other => panic!("unexpected request: {other:?}"),
        }
        assert_eq!(
            parse_method_request("blockchain.scripthash.get_first_use", &[])
                .unwrap_err()
                .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.scripthash.get_first_use",
                &[sh_val.clone(), Value::unsigned(0)],
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );

        match parse_method_request(
            "blockchain.scripthash.get_status",
            std::slice::from_ref(&sh_val),
        )
        .unwrap()
        {
            Request::ScriptHashGetStatus(script_hash) => assert_eq!(script_hash, expected_hash),
            other => panic!("unexpected request: {other:?}"),
        }
        assert_eq!(
            parse_method_request("blockchain.scripthash.get_status", &[])
                .unwrap_err()
                .code,
            ERR_INVALID_PARAMS
        );
        assert_eq!(
            parse_method_request(
                "blockchain.scripthash.get_status",
                &[sh_val, Value::unsigned(0)],
            )
            .unwrap_err()
            .code,
            ERR_INVALID_PARAMS
        );
    }

    #[test]
    fn scripthash_first_use_prefers_unconfirmed_funder_over_earlier_txid_spender() {
        let spender_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x01; 32]);
        let reuse_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x02; 32]);
        let funder_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0xff; 32]);

        let spender_only = crate::mempool::ScriptHashTx {
            txid: spender_txid,
            fee_sats: 1_000,
            has_unconfirmed_parent: true,
            outputs: Vec::new(),
            spent_inputs: vec![(
                crate::transaction::OutPoint {
                    txid: funder_txid,
                    vout: 0,
                },
                50_000,
            )],
        };
        let reuse_spender = crate::mempool::ScriptHashTx {
            txid: reuse_txid,
            fee_sats: 1_000,
            has_unconfirmed_parent: true,
            outputs: vec![crate::mempool::ScriptHashOutput {
                vout: 0,
                value_sats: 49_000,
                is_spent_in_mempool: false,
            }],
            spent_inputs: vec![(
                crate::transaction::OutPoint {
                    txid: funder_txid,
                    vout: 0,
                },
                50_000,
            )],
        };
        let funder = crate::mempool::ScriptHashTx {
            txid: funder_txid,
            fee_sats: 1_000,
            has_unconfirmed_parent: true,
            outputs: vec![crate::mempool::ScriptHashOutput {
                vout: 0,
                value_sats: 50_000,
                is_spent_in_mempool: true,
            }],
            spent_inputs: Vec::new(),
        };

        let combined_spend = combine_script_hash_state(
            crate::chain::ConfirmedScriptHashState::default(),
            vec![funder.clone(), spender_only.clone()],
        );
        assert_eq!(combined_spend.mempool[0].txid, spender_txid);
        assert_eq!(
            select_scripthash_first_use(&combined_spend),
            Some(ScriptHashFirstUse::Mempool { txid: funder_txid })
        );

        let combined_reuse = combine_script_hash_state(
            crate::chain::ConfirmedScriptHashState::default(),
            vec![funder, reuse_spender.clone()],
        );
        assert_eq!(combined_reuse.mempool[0].txid, reuse_txid);
        assert_eq!(
            select_scripthash_first_use(&combined_reuse),
            Some(ScriptHashFirstUse::Mempool { txid: funder_txid })
        );

        let combined_fallback = combine_script_hash_state(
            crate::chain::ConfirmedScriptHashState::default(),
            vec![reuse_spender],
        );
        assert_eq!(
            select_scripthash_first_use(&combined_fallback),
            Some(ScriptHashFirstUse::Mempool { txid: reuse_txid })
        );

        let combined_spender_only = combine_script_hash_state(
            crate::chain::ConfirmedScriptHashState::default(),
            vec![spender_only],
        );
        assert_eq!(select_scripthash_first_use(&combined_spender_only), None);
        assert!(scripthash_first_use_to_json(None).is_null());
    }

    #[test]
    fn electrum_server_serves_scripthash_pagination_first_use_and_status() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async {
            let network = crate::chainparams::Network::Regtest;
            let witness_script = vec![0x51];
            let p2wsh_hash = bitcoin_hashes::sha256::Hash::hash(&witness_script);
            let mut script_p2wsh = Vec::with_capacity(34);
            script_p2wsh.extend_from_slice(&[0x00, 0x20]);
            script_p2wsh.extend_from_slice(p2wsh_hash.as_byte_array());

            let witness_script_mempool = vec![0x52, 0x51, 0x75];
            let p2wsh_mempool_hash = bitcoin_hashes::sha256::Hash::hash(&witness_script_mempool);
            let mut script_mempool_only = Vec::with_capacity(34);
            script_mempool_only.extend_from_slice(&[0x00, 0x20]);
            script_mempool_only.extend_from_slice(p2wsh_mempool_hash.as_byte_array());

            let p2wsh_child_hash = bitcoin_hashes::sha256::Hash::hash(&[0x53]);
            let mut script_child_only = Vec::with_capacity(34);
            script_child_only.extend_from_slice(&[0x00, 0x20]);
            script_child_only.extend_from_slice(p2wsh_child_hash.as_byte_array());
            let script_other = vec![0x51, 0x01, 0xbb];
            let script_unused = vec![0x51, 0x01, 0xdd];

            let sh_p2wsh = format_script_hash(crate::txindex::script_hash(&script_p2wsh));
            let sh_mempool_only =
                format_script_hash(crate::txindex::script_hash(&script_mempool_only));
            let sh_child_only = format_script_hash(crate::txindex::script_hash(&script_child_only));
            let sh_other = format_script_hash(crate::txindex::script_hash(&script_other));
            let sh_unused = format_script_hash(crate::txindex::script_hash(&script_unused));

            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let chain = crate::chain::Chain::open_with_storage(
                network,
                Box::new(shared),
                crate::fixtures::CLOCK,
            )
            .unwrap();
            let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);

            let mut prev = network.genesis();
            let mut block1_hash = None;
            let mut coinbase1_txid = None;
            let mut coinbase3_txid = None;
            for height in 1..=101 {
                let script = if height == 1 || height == 3 {
                    script_p2wsh.clone()
                } else {
                    script_other.clone()
                };
                let (block, raw) = mine_regtest_coinbase_block(prev, height, script, 0);
                if height == 1 {
                    block1_hash = Some(block.header.hash());
                    coinbase1_txid = Some(block.transactions.as_ref().unwrap().first.txid());
                }
                if height == 3 {
                    coinbase3_txid = Some(block.transactions.as_ref().unwrap().first.txid());
                }
                prev = block.header;
                handle
                    .submit_block(raw, u64::from(block.header.time))
                    .await
                    .unwrap()
                    .unwrap();
            }
            let block1_hash_hex = crate::chain::hash_display(block1_hash.unwrap()).to_string();
            let coinbase1_txid_hex =
                crate::chain::hash_display(coinbase1_txid.unwrap()).to_string();
            let coinbase3_txid_hex =
                crate::chain::hash_display(coinbase3_txid.unwrap()).to_string();

            let indexes = crate::index::IndexConfig {
                blockfilterindex: false,
                txindex: true,
                electrumindex: true,
            };
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 101).await;

            let mempool_tx = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: coinbase1_txid.unwrap(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::decode(&mut &[0x01, 0x01, 0x51][..])
                        .unwrap(),
                }],
                vec![crate::transaction::TxOut {
                    value: 4_999_990_000,
                    script_pubkey: script_mempool_only.clone(),
                }],
                0,
            )
            .unwrap();
            let mempool_txid = mempool_tx.txid();
            let mempool_txid_hex = crate::chain::hash_display(mempool_txid).to_string();
            let mut raw_mempool_tx = Vec::new();
            mempool_tx.encode(&mut raw_mempool_tx);
            let mempool_tx_hex = hex_lower(&raw_mempool_tx);

            let child_tx = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: mempool_txid,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::decode(
                        &mut &[0x01, 0x03, 0x52, 0x51, 0x75][..],
                    )
                    .unwrap(),
                }],
                vec![crate::transaction::TxOut {
                    value: 4_999_980_000,
                    script_pubkey: script_child_only.clone(),
                }],
                0,
            )
            .unwrap();
            let child_txid_hex = crate::chain::hash_display(child_tx.txid()).to_string();
            let mut raw_child_tx = Vec::new();
            child_tx.encode(&mut raw_child_tx);
            let child_tx_hex = hex_lower(&raw_child_tx);

            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock)
                .with_limits(SCRIPT_HASH_CANDIDATES_MAX, 1, RESPONSE_BYTES_MAX)
                .with_per_ip_limits(PerIpLimits::new(
                    std::num::NonZeroUsize::new(4).unwrap(),
                    std::num::NonZeroUsize::new(1).unwrap(),
                    Vec::new(),
                ));
            let tracker = std::sync::Arc::clone(&server.peer_tracker);
            let serve_task = tokio::task::spawn_local(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let b1 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"blockchain.transaction.broadcast","params":["{mempool_tx_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&b1, "result").as_str(), Some(mempool_txid_hex.as_str()));

            let b2 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"blockchain.transaction.broadcast","params":["{child_tx_hex}"]}}"#
                ),
            )
            .await;
            assert_eq!(field(&b2, "result").as_str(), Some(child_txid_hex.as_str()));

            let full = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":3,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}"]}}"#
                ),
            )
            .await;
            let Value::Array(ref full_items) = *field(&full, "result") else {
                panic!("expected array");
            };
            assert_eq!(full_items.len(), 3);
            assert_eq!(
                field(&full_items[0], "tx_hash").as_str(),
                Some(coinbase1_txid_hex.as_str())
            );
            assert_eq!(field(&full_items[0], "height").as_i64(), Some(1));
            assert_eq!(
                field(&full_items[1], "tx_hash").as_str(),
                Some(coinbase3_txid_hex.as_str())
            );
            assert_eq!(field(&full_items[1], "height").as_i64(), Some(3));
            assert_eq!(
                field(&full_items[2], "tx_hash").as_str(),
                Some(mempool_txid_hex.as_str())
            );
            assert_eq!(field(&full_items[2], "height").as_i64(), Some(0));

            let unbounded_from_2 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":4,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",2]}}"#
                ),
            )
            .await;
            let Value::Array(ref from2_items) = *field(&unbounded_from_2, "result") else {
                panic!("expected array");
            };
            assert_eq!(from2_items.len(), 2);
            assert_eq!(field(&from2_items[0], "height").as_i64(), Some(3));
            assert_eq!(field(&from2_items[1], "height").as_i64(), Some(0));

            let explicit_unbounded = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":5,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",2,-1]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(&explicit_unbounded, "result"),
                field(&unbounded_from_2, "result")
            );

            let bounded_1_3 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":6,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",1,3]}}"#
                ),
            )
            .await;
            let Value::Array(ref bounded_1_3_items) = *field(&bounded_1_3, "result") else {
                panic!("expected array");
            };
            assert_eq!(bounded_1_3_items.len(), 1);
            assert_eq!(field(&bounded_1_3_items[0], "height").as_i64(), Some(1));

            let bounded_1_4 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":21,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",1,4]}}"#
                ),
            )
            .await;
            let Value::Array(ref bounded_1_4_items) = *field(&bounded_1_4, "result") else {
                panic!("expected array");
            };
            assert_eq!(bounded_1_4_items.len(), 2);
            assert_eq!(field(&bounded_1_4_items[0], "height").as_i64(), Some(1));
            assert_eq!(field(&bounded_1_4_items[1], "height").as_i64(), Some(3));

            let page_second = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":22,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",3,-1]}}"#
                ),
            )
            .await;
            let Value::Array(ref page_second_items) = *field(&page_second, "result") else {
                panic!("expected array");
            };
            let mut stitched = bounded_1_3_items.clone();
            stitched.extend(page_second_items.iter().cloned());
            assert_eq!(&stitched, full_items);

            let bounded_1_1 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":7,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",1,1]}}"#
                ),
            )
            .await;
            assert_eq!(field(&bounded_1_1, "result"), &Value::Array(Vec::new()));

            let bounded_0_0 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":23,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",0,0]}}"#
                ),
            )
            .await;
            assert_eq!(field(&bounded_0_0, "result"), &Value::Array(Vec::new()));

            let bounded_empty = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":8,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",4,102]}}"#
                ),
            )
            .await;
            assert_eq!(field(&bounded_empty, "result"), &Value::Array(Vec::new()));

            let mempool_only_from_102 = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":9,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",102]}}"#
                ),
            )
            .await;
            let Value::Array(ref m102_items) = *field(&mempool_only_from_102, "result") else {
                panic!("expected array");
            };
            assert_eq!(m102_items.len(), 1);
            assert_eq!(
                field(&m102_items[0], "tx_hash").as_str(),
                Some(mempool_txid_hex.as_str())
            );

            let invalid_range = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":10,"method":"blockchain.scripthash.get_history","params":["{sh_p2wsh}",5,4]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(field(&invalid_range, "error"), "code").as_i64(),
                Some(ERR_INVALID_PARAMS)
            );

            let first_unused = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":11,"method":"blockchain.scripthash.get_first_use","params":["{sh_unused}"]}}"#
                ),
            )
            .await;
            assert!(field(&first_unused, "result").is_null());

            let first_confirmed = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":12,"method":"blockchain.scripthash.get_first_use","params":["{sh_p2wsh}"]}}"#
                ),
            )
            .await;
            let first_confirmed_res = field(&first_confirmed, "result");
            assert_eq!(
                field(first_confirmed_res, "block_hash").as_str(),
                Some(block1_hash_hex.as_str())
            );
            assert_eq!(field(first_confirmed_res, "height").as_i64(), Some(1));
            assert_eq!(field(first_confirmed_res, "block_height").as_i64(), Some(1));
            assert_eq!(
                field(first_confirmed_res, "tx_hash").as_str(),
                Some(coinbase1_txid_hex.as_str())
            );

            let zero_hash = "0000000000000000000000000000000000000000000000000000000000000000";
            let first_mempool = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":13,"method":"blockchain.scripthash.get_first_use","params":["{sh_mempool_only}"]}}"#
                ),
            )
            .await;
            let first_mempool_res = field(&first_mempool, "result");
            assert_eq!(field(first_mempool_res, "block_hash").as_str(), Some(zero_hash));
            assert_eq!(field(first_mempool_res, "height").as_i64(), Some(0));
            assert_eq!(field(first_mempool_res, "block_height").as_i64(), Some(0));
            assert_eq!(
                field(first_mempool_res, "tx_hash").as_str(),
                Some(mempool_txid_hex.as_str())
            );

            let first_child = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":14,"method":"blockchain.scripthash.get_first_use","params":["{sh_child_only}"]}}"#
                ),
            )
            .await;
            let first_child_res = field(&first_child, "result");
            assert_eq!(field(first_child_res, "block_hash").as_str(), Some(zero_hash));
            assert_eq!(field(first_child_res, "height").as_i64(), Some(0));
            assert_eq!(field(first_child_res, "block_height").as_i64(), Some(0));
            assert_eq!(
                field(first_child_res, "tx_hash").as_str(),
                Some(child_txid_hex.as_str())
            );

            let status_unused = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":15,"method":"blockchain.scripthash.get_status","params":["{sh_unused}"]}}"#
                ),
            )
            .await;
            assert!(field(&status_unused, "result").is_null());

            let status_other = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":16,"method":"blockchain.scripthash.get_status","params":["{sh_other}"]}}"#
                ),
            )
            .await;
            let status_other_hex = field(&status_other, "result").as_str().unwrap().to_owned();
            assert_eq!(status_other_hex.len(), 64);

            let sub_other = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":17,"method":"blockchain.scripthash.subscribe","params":["{sh_other}"]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(&sub_other, "result").as_str(),
                Some(status_other_hex.as_str())
            );
            assert_eq!(
                tracker.snapshot(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                Some(PeerIpCounts {
                    connections: 1,
                    subscriptions: 1,
                })
            );

            let sub_over_limit = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":18,"method":"blockchain.scripthash.subscribe","params":["{sh_p2wsh}"]}}"#
                ),
            )
            .await;
            assert_eq!(
                field(field(&sub_over_limit, "error"), "code").as_i64(),
                Some(ERR_ELECTRUM)
            );

            let status_p2wsh = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":19,"method":"blockchain.scripthash.get_status","params":["{sh_p2wsh}"]}}"#
                ),
            )
            .await;
            let status_p2wsh_hex = field(&status_p2wsh, "result").as_str().unwrap().to_owned();
            assert_eq!(status_p2wsh_hex.len(), 64);
            let expected_p2wsh_payload =
                format!("{coinbase1_txid_hex}:1:{coinbase3_txid_hex}:3:{mempool_txid_hex}:0:");
            let expected_p2wsh_status = hex_lower(
                bitcoin_hashes::sha256::Hash::hash(expected_p2wsh_payload.as_bytes())
                    .as_byte_array(),
            );
            assert_eq!(status_p2wsh_hex, expected_p2wsh_status);

            let status_child = send_rpc(
                &mut reader,
                &mut writer,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":20,"method":"blockchain.scripthash.get_status","params":["{sh_child_only}"]}}"#
                ),
            )
            .await;
            let expected_child_status = hex_lower(
                bitcoin_hashes::sha256::Hash::hash(format!("{child_txid_hex}:-1:").as_bytes())
                    .as_byte_array(),
            );
            assert_eq!(
                field(&status_child, "result").as_str(),
                Some(expected_child_status.as_str())
            );
            assert_eq!(
                tracker.snapshot(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                Some(PeerIpCounts {
                    connections: 1,
                    subscriptions: 1,
                })
            );

            drop(writer);
            drop(reader);
            let _ = shutdown_tx.send(true);
            serve_task.await.unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }
}

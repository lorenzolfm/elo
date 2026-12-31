use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const HEAD_LENGTH_MAX: usize = 8 * 1024;

pub(crate) const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

pub(crate) const EXCHANGES_MAX: usize = 8;

pub(crate) const WAITS_MAX: usize = 16;

const DRAIN_LENGTH: usize = 1024;

const DRAIN_READS_MAX: usize = 64;

const REFUSALS_MAX: usize = 8;

const REFUSAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

const REFUSAL_READS_MAX: usize = 16 * 1024;

pub(crate) const REFUSAL_LENGTH_MAX: usize = REFUSAL_READS_MAX * DRAIN_LENGTH;

const CHUNK_LINE_LENGTH_MAX: usize = 256;

const CHUNKS_COUNT_MAX: usize = 64 * 1024;

const TRAILERS_LENGTH_MAX: usize = 4 * 1024;

pub(crate) const CONNECTION_REQUESTS_MAX: usize = 128;

pub(crate) const FORBIDDEN_BODY_LENGTH_MAX: usize = 128;

pub(crate) const FORBIDDEN_ALLOWIP_BODY: &str = "forbidden: client IP not allowed\n";

const BAD_REQUEST_BODY_LENGTH_MAX: usize = 128;

const REQUEST_HEADER_FIELDS_TOO_LARGE_BODY_LENGTH_MAX: usize = 128;

const REQUEST_HEADER_FIELDS_TOO_LARGE_PREFIX: &str =
    "request headers too large: request head exceeds maximum size of ";

const REQUEST_HEADER_FIELDS_TOO_LARGE_SUFFIX: &str = " bytes\n";

const NOT_IMPLEMENTED_BODY_LENGTH_MAX: usize = 128;

const NOT_IMPLEMENTED_TRANSFER_ENCODING_BODY: &str =
    "not implemented: only Transfer-Encoding: chunked is supported\n";

pub(crate) const PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX: usize = 256;

const PAYLOAD_TOO_LARGE_SIZE_PREFIX: &str =
    "payload too large: request body exceeds maximum size of ";

const PAYLOAD_TOO_LARGE_SIZE_SUFFIX: &str = " bytes\n";

const PAYLOAD_TOO_LARGE_CHUNKS_PREFIX: &str =
    "payload too large: chunked request exceeds maximum of ";

const PAYLOAD_TOO_LARGE_CHUNKS_SUFFIX: &str = " chunks\n";

pub(crate) const SERVICE_UNAVAILABLE_RETRY_AFTER_SECS: std::num::NonZeroU64 =
    std::num::NonZeroU64::new(1).unwrap();

pub(crate) const fn decimal_digits(mut value: usize) -> usize {
    let mut digits = 1;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

const LISTEN_BACKLOG: u32 = 4;

pub(crate) const ACCEPT_ERROR_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

const HEAD_END: &[u8] = b"\r\n\r\n";

const LINE_END: &[u8] = b"\r\n";

const _: () = assert!(EXCHANGES_MAX > 0);
const _: () = assert!(WAITS_MAX > 0);
const _: () = assert!(DRAIN_LENGTH > 0);
const _: () = assert!(DRAIN_READS_MAX > 0);
const _: () = assert!(REFUSALS_MAX > 0);
const _: () = assert!(!REFUSAL_TIMEOUT.is_zero());
const _: () = assert!(REFUSAL_READS_MAX > 0);
const _: () = assert!(CHUNK_LINE_LENGTH_MAX > LINE_END.len());
const _: () = assert!(CHUNK_LINE_LENGTH_MAX < HEAD_LENGTH_MAX);
const _: () = assert!(CHUNKS_COUNT_MAX > 0);
const _: () = assert!(TRAILERS_LENGTH_MAX > LINE_END.len());
const _: () = assert!(TRAILERS_LENGTH_MAX < HEAD_LENGTH_MAX);
const _: () = assert!(HEAD_LENGTH_MAX > HEAD_END.len());
const _: () = assert!(CONNECTION_REQUESTS_MAX > 0);
const _: () = assert!(FORBIDDEN_BODY_LENGTH_MAX > 0);
const _: () = assert!(!FORBIDDEN_ALLOWIP_BODY.is_empty());
const _: () = assert!(FORBIDDEN_ALLOWIP_BODY.as_bytes()[FORBIDDEN_ALLOWIP_BODY.len() - 1] == b'\n');
const _: () = assert!(FORBIDDEN_ALLOWIP_BODY.len() <= FORBIDDEN_BODY_LENGTH_MAX);
const _: () = assert!(PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX > 0);
const _: () = assert!(
    PAYLOAD_TOO_LARGE_SIZE_PREFIX.len()
        + decimal_digits(usize::MAX)
        + PAYLOAD_TOO_LARGE_SIZE_SUFFIX.len()
        <= PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX
);
const _: () = assert!(
    PAYLOAD_TOO_LARGE_CHUNKS_PREFIX.len()
        + decimal_digits(CHUNKS_COUNT_MAX)
        + PAYLOAD_TOO_LARGE_CHUNKS_SUFFIX.len()
        <= PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX
);
const _: () = assert!(
    PAYLOAD_TOO_LARGE_SIZE_SUFFIX.as_bytes()[PAYLOAD_TOO_LARGE_SIZE_SUFFIX.len() - 1] == b'\n'
);
const _: () = assert!(
    PAYLOAD_TOO_LARGE_CHUNKS_SUFFIX.as_bytes()[PAYLOAD_TOO_LARGE_CHUNKS_SUFFIX.len() - 1] == b'\n'
);
const _: () = assert!(BAD_REQUEST_BODY_LENGTH_MAX > 0);
const _: () = {
    let mut index = 0;
    while index < BadRequestReason::ALL.len() {
        let body = BadRequestReason::ALL[index].body().as_bytes();
        assert!(!body.is_empty());
        assert!(body.len() <= BAD_REQUEST_BODY_LENGTH_MAX);
        assert!(body[body.len() - 1] == b'\n');
        index += 1;
    }
};
const _: () = assert!(REQUEST_HEADER_FIELDS_TOO_LARGE_BODY_LENGTH_MAX > 0);
const _: () = assert!(
    REQUEST_HEADER_FIELDS_TOO_LARGE_PREFIX.len()
        + decimal_digits(HEAD_LENGTH_MAX)
        + REQUEST_HEADER_FIELDS_TOO_LARGE_SUFFIX.len()
        <= REQUEST_HEADER_FIELDS_TOO_LARGE_BODY_LENGTH_MAX
);
const _: () = assert!(
    REQUEST_HEADER_FIELDS_TOO_LARGE_SUFFIX.as_bytes()
        [REQUEST_HEADER_FIELDS_TOO_LARGE_SUFFIX.len() - 1]
        == b'\n'
);
const _: () = assert!(NOT_IMPLEMENTED_BODY_LENGTH_MAX > 0);
const _: () = assert!(!NOT_IMPLEMENTED_TRANSFER_ENCODING_BODY.is_empty());
const _: () = assert!(
    NOT_IMPLEMENTED_TRANSFER_ENCODING_BODY.as_bytes()
        [NOT_IMPLEMENTED_TRANSFER_ENCODING_BODY.len() - 1]
        == b'\n'
);
const _: () =
    assert!(NOT_IMPLEMENTED_TRANSFER_ENCODING_BODY.len() <= NOT_IMPLEMENTED_BODY_LENGTH_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OverflowPolicy {
    EvictOldest,
    RejectBusy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) body_length_max: usize,
    pub(crate) exchange_timeout: std::time::Duration,
    pub(crate) exchanges_max: usize,
    pub(crate) overflow_policy: OverflowPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RequestHead<'a> {
    pub(crate) peer: std::net::SocketAddr,
    pub(crate) method: &'a str,
    pub(crate) target: &'a str,
    pub(crate) authorization: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HeadDecision {
    ReadBody(usize),
    Respond(Response),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Request<'a> {
    pub(crate) method: &'a str,
    pub(crate) target: &'a str,
    pub(crate) authorization: Option<&'a str>,
    pub(crate) body: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ErrorStatus {
    BadRequest,
    NotFound,
    InternalServerError,
}

impl ErrorStatus {
    fn text(self) -> &'static str {
        match self {
            ErrorStatus::BadRequest => "400 Bad Request",
            ErrorStatus::NotFound => "404 Not Found",
            ErrorStatus::InternalServerError => "500 Internal Server Error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheControl {
    NoStore,
    Immutable,
}

impl CacheControl {
    fn header(self) -> &'static str {
        match self {
            CacheControl::NoStore => "Cache-Control: no-store\r\n",
            CacheControl::Immutable => "Cache-Control: public, immutable, max-age=86400\r\n",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BadRequestReason {
    InvalidRequestLine,
    InvalidMethod,
    InvalidTarget,
    UnsupportedHttpVersion,
    InvalidHeader,
    DuplicateAuthorization,
    InvalidContentLength,
    DuplicateContentLength,
    TransferEncodingRequiresHttp11,
    DuplicateTransferEncoding,
    ConflictingFramingHeaders,
    MalformedChunkedBody,
}

impl BadRequestReason {
    const ALL: [BadRequestReason; 12] = [
        BadRequestReason::InvalidRequestLine,
        BadRequestReason::InvalidMethod,
        BadRequestReason::InvalidTarget,
        BadRequestReason::UnsupportedHttpVersion,
        BadRequestReason::InvalidHeader,
        BadRequestReason::DuplicateAuthorization,
        BadRequestReason::InvalidContentLength,
        BadRequestReason::DuplicateContentLength,
        BadRequestReason::TransferEncodingRequiresHttp11,
        BadRequestReason::DuplicateTransferEncoding,
        BadRequestReason::ConflictingFramingHeaders,
        BadRequestReason::MalformedChunkedBody,
    ];

    const fn body(self) -> &'static str {
        match self {
            BadRequestReason::InvalidRequestLine => "bad request: invalid request line\n",
            BadRequestReason::InvalidMethod => "bad request: invalid HTTP method\n",
            BadRequestReason::InvalidTarget => "bad request: invalid request target\n",
            BadRequestReason::UnsupportedHttpVersion => {
                "bad request: unsupported HTTP version; use HTTP/1.0 or HTTP/1.1\n"
            }
            BadRequestReason::InvalidHeader => "bad request: invalid header\n",
            BadRequestReason::DuplicateAuthorization => {
                "bad request: duplicate Authorization header\n"
            }
            BadRequestReason::InvalidContentLength => {
                "bad request: invalid Content-Length header\n"
            }
            BadRequestReason::DuplicateContentLength => {
                "bad request: duplicate Content-Length header\n"
            }
            BadRequestReason::TransferEncodingRequiresHttp11 => {
                "bad request: Transfer-Encoding requires HTTP/1.1\n"
            }
            BadRequestReason::DuplicateTransferEncoding => {
                "bad request: duplicate Transfer-Encoding header\n"
            }
            BadRequestReason::ConflictingFramingHeaders => {
                "bad request: conflicting Content-Length and Transfer-Encoding headers\n"
            }
            BadRequestReason::MalformedChunkedBody => {
                "bad request: malformed chunked request body\n"
            }
        }
    }

    fn as_bytes(self) -> &'static [u8] {
        let body = self.body();
        assert_single_line_body(body, BAD_REQUEST_BODY_LENGTH_MAX);
        body.as_bytes()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Response {
    Ok {
        content_type: &'static str,
        body: String,
    },
    Content {
        content_type: &'static str,
        cache_control: CacheControl,
        body: Vec<u8>,
    },
    NoContent,
    BadRequest(BadRequestReason),
    Unauthorized {
        authenticate: &'static str,
    },
    Forbidden(ForbiddenBody),
    NotFound,
    MethodNotAllowed {
        allow: &'static str,
    },
    PayloadTooLarge(PayloadTooLargeBody),
    RequestHeaderFieldsTooLarge,
    NotImplemented,
    ServiceUnavailable,
    JsonError {
        status: ErrorStatus,
        body: String,
    },
    TextError {
        status: ErrorStatus,
        body: String,
    },
}

pub(crate) struct Wait<'a> {
    pub(crate) permit: tokio::sync::SemaphorePermit<'a>,
    pub(crate) reply: std::pin::Pin<Box<dyn Future<Output = Response> + 'a>>,
}

pub(crate) enum Answer<'a> {
    Reply(Response),
    Wait(Wait<'a>),
}

impl From<Response> for Answer<'_> {
    fn from(response: Response) -> Self {
        Answer::Reply(response)
    }
}

fn assert_single_line_body(body: &str, length_max: usize) {
    assert!(length_max > 0);
    assert!(body.len() <= length_max);
    let text = body
        .strip_suffix('\n')
        .expect("single-line body ends with newline");
    assert!(!text.is_empty());
    assert!(!text.chars().any(char::is_control));
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForbiddenBody(std::borrow::Cow<'static, str>);

impl ForbiddenBody {
    fn new(body: impl Into<std::borrow::Cow<'static, str>>) -> ForbiddenBody {
        let body = body.into();
        assert_single_line_body(&body, FORBIDDEN_BODY_LENGTH_MAX);
        ForbiddenBody(body)
    }

    fn as_bytes(&self) -> &[u8] {
        assert_single_line_body(&self.0, FORBIDDEN_BODY_LENGTH_MAX);
        self.0.as_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PayloadTooLargeBody(std::borrow::Cow<'static, str>);

impl PayloadTooLargeBody {
    fn new(body: impl Into<std::borrow::Cow<'static, str>>) -> PayloadTooLargeBody {
        let body = body.into();
        assert_single_line_body(&body, PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX);
        PayloadTooLargeBody(body)
    }

    fn as_bytes(&self) -> &[u8] {
        assert_single_line_body(&self.0, PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX);
        self.0.as_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerDenial {
    Refused { peer: std::net::SocketAddr },
    Dropped { peer: std::net::SocketAddr },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Accept,
    Io,
    Timeout,
    Evicted,
    Busy,
}

#[derive(Debug)]
enum HeadError {
    Io,
    Closed,
    TooLong,
}

#[derive(Debug)]
enum BodyError {
    Io,
    Closed,
    Malformed,
    TooLarge,
    TooManyChunks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Connection {
    KeepAlive,
    KeepAliveHttp10,
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    ContentLength(usize),
    Chunked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedHead<'a> {
    method: &'a str,
    target: &'a str,
    authorization: Option<&'a str>,
    framing: BodyFraming,
    connection: Connection,
    expect_continue: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadParseError {
    BadRequest(BadRequestReason),
    NotImplemented,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExchangePhase {
    Idle,
    Active,
    Waits,
}

#[derive(Debug)]
enum ExchangeError<E> {
    Io,
    Timeout,
    Callback(E),
}

enum ExchangeOnceError<E> {
    Io,
    Callback(E),
}

impl<E> From<std::io::Error> for ExchangeOnceError<E> {
    fn from(_: std::io::Error) -> ExchangeOnceError<E> {
        ExchangeOnceError::Io
    }
}

enum Exchanged<'a> {
    Replied(Connection),
    Refused,
    Waits(Wait<'a>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopReply {
    Absent,
    Pending { slot_index: usize },
    Finished,
}

struct ActiveExchange<F> {
    sequence: u64,
    phase: std::rc::Rc<std::cell::Cell<ExchangePhase>>,
    future: std::pin::Pin<Box<F>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admission {
    Free { slot_index: usize },
    Reclaim { slot_index: usize },
    Evict { slot_index: usize },
    Refuse { refusal_index: usize },
}

pub(crate) fn listen(
    address: std::net::SocketAddr,
) -> Result<tokio::net::TcpListener, std::io::Error> {
    listen_with_backlog(address, LISTEN_BACKLOG)
}

pub(crate) fn listen_with_backlog(
    address: std::net::SocketAddr,
    backlog: u32,
) -> Result<tokio::net::TcpListener, std::io::Error> {
    bind(address)?.listen(backlog)
}

pub(crate) fn bind(address: std::net::SocketAddr) -> Result<tokio::net::TcpSocket, std::io::Error> {
    let socket = match address {
        std::net::SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    Ok(socket)
}

pub(crate) async fn serve(
    listener: tokio::net::TcpListener,
    answer: impl Fn(Request<'_>) -> Response,
    failed: impl Fn(Failure),
) -> std::convert::Infallible {
    let config = Config {
        body_length_max: 0,
        exchange_timeout: EXCHANGE_TIMEOUT,
        exchanges_max: EXCHANGES_MAX,
        overflow_policy: OverflowPolicy::EvictOldest,
    };
    let result = serve_until(
        listener,
        config,
        answer,
        |failure| -> Result<(), std::convert::Infallible> {
            failed(failure);
            Ok(())
        },
        || false,
    )
    .await;
    match result {
        Ok(()) => unreachable!("serve_until returned while should_stop is false"),
        Err(never) => match never {},
    }
}

fn poll_exchange<F, E>(
    index: usize,
    slot: &mut Option<ActiveExchange<F>>,
    stop_reply: &mut StopReply,
    should_stop: &impl Fn() -> bool,
    failed: &impl Fn(Failure) -> Result<(), E>,
    context: &mut std::task::Context<'_>,
) -> Result<(), E>
where
    F: Future<Output = Result<(), ExchangeError<E>>>,
{
    let Some(active) = slot.as_mut() else {
        return Ok(());
    };
    let was_stopped = should_stop();
    let polled = active.future.as_mut().poll(context);
    if !was_stopped && should_stop() {
        assert_eq!(*stop_reply, StopReply::Absent);
        *stop_reply = StopReply::Pending { slot_index: index };
    }
    let std::task::Poll::Ready(exchanged) = polled else {
        return Ok(());
    };
    *slot = None;
    if *stop_reply == (StopReply::Pending { slot_index: index }) {
        *stop_reply = StopReply::Finished;
    }
    match exchanged {
        Ok(()) => Ok(()),
        Err(ExchangeError::Io) => failed(Failure::Io),
        Err(ExchangeError::Timeout) => failed(Failure::Timeout),
        Err(ExchangeError::Callback(error)) => Err(error),
    }
}

pub(crate) async fn serve_until<E>(
    listener: tokio::net::TcpListener,
    config: Config,
    answer: impl Fn(Request<'_>) -> Response,
    failed: impl Fn(Failure) -> Result<(), E>,
    should_stop: impl Fn() -> bool,
) -> Result<(), E> {
    serve_until_async(
        listener,
        config,
        |_| true,
        |_| Ok(()),
        |_| Ok(HeadDecision::ReadBody(config.body_length_max)),
        async |request| Ok(Answer::Reply(answer(request))),
        failed,
        should_stop,
    )
    .await
}

pub(crate) async fn unless<T, I>(
    work: impl Future<Output = T>,
    interrupt: impl Future<Output = I>,
) -> Result<T, I> {
    let mut work = std::pin::pin!(work);
    let mut interrupt = std::pin::pin!(interrupt);
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(output) = work.as_mut().poll(context) {
            return std::task::Poll::Ready(Ok(output));
        }
        interrupt.as_mut().poll(context).map(Err)
    })
    .await
}

fn waits_count<F>(exchanges: &[Option<ActiveExchange<F>>]) -> usize {
    let count = exchanges
        .iter()
        .flatten()
        .filter(|active| active.phase.get() == ExchangePhase::Waits)
        .count();
    assert!(count <= WAITS_MAX);
    count
}

fn oldest_in_phase<F>(
    exchanges: &[Option<ActiveExchange<F>>],
    phase: ExchangePhase,
) -> Option<usize> {
    exchanges
        .iter()
        .enumerate()
        .filter_map(|(index, slot)| Some((index, slot.as_ref()?)))
        .filter(|(_, active)| active.phase.get() == phase)
        .min_by_key(|(_, active)| active.sequence)
        .map(|(index, _)| index)
}

fn admission<F, R>(
    exchanges: &[Option<ActiveExchange<F>>],
    refusals: &[Option<R>; REFUSALS_MAX],
    config: Config,
) -> Option<Admission> {
    assert_eq!(exchanges.len(), config.exchanges_max + WAITS_MAX);
    let active_count = exchanges.iter().flatten().count() - waits_count(exchanges);
    assert!(active_count <= config.exchanges_max);
    if active_count < config.exchanges_max {
        let Some(slot_index) = exchanges.iter().position(Option::is_none) else {
            unreachable!("fewer connections than slots");
        };
        return Some(Admission::Free { slot_index });
    }
    if let Some(slot_index) = oldest_in_phase(exchanges, ExchangePhase::Idle) {
        return Some(Admission::Reclaim { slot_index });
    }
    match config.overflow_policy {
        OverflowPolicy::EvictOldest => {
            let Some(slot_index) = oldest_in_phase(exchanges, ExchangePhase::Active) else {
                unreachable!("a full server with no idle connection has an active one");
            };
            Some(Admission::Evict { slot_index })
        }
        OverflowPolicy::RejectBusy => {
            let refusal_index = refusals.iter().position(Option::is_none)?;
            Some(Admission::Refuse { refusal_index })
        }
    }
}

fn poll_refusal<R: Future>(
    slot: &mut Option<std::pin::Pin<Box<R>>>,
    context: &mut std::task::Context<'_>,
) {
    if let Some(refusal) = slot
        && refusal.as_mut().poll(context).is_ready()
    {
        *slot = None;
    }
}

async fn refuse(mut stream: tokio::net::TcpStream, response: Response) {
    let refusal = async {
        write_response(&mut stream, &response, Connection::Close).await?;
        read_until_closed(&mut stream, REFUSAL_READS_MAX).await
    };
    drop(tokio::time::timeout(REFUSAL_TIMEOUT, refusal).await);
}

#[expect(clippy::too_many_arguments)]
pub(crate) async fn serve_until_async<'a, E>(
    listener: tokio::net::TcpListener,
    config: Config,
    peer_allowed: impl Fn(std::net::SocketAddr) -> bool,
    peer_denied: impl Fn(PeerDenial) -> Result<(), E>,
    check_head: impl Fn(RequestHead<'_>) -> Result<HeadDecision, E>,
    answer: impl AsyncFn(Request<'_>) -> Result<Answer<'a>, E>,
    failed: impl Fn(Failure) -> Result<(), E>,
    should_stop: impl Fn() -> bool,
) -> Result<(), E> {
    assert!(!config.exchange_timeout.is_zero());
    assert!(config.exchanges_max > 0);
    let check_head = &check_head;
    let answer = &answer;
    let should_stop = &should_stop;
    let mut exchanges: Vec<Option<ActiveExchange<_>>> = std::iter::repeat_with(|| None)
        .take(config.exchanges_max + WAITS_MAX)
        .collect();
    let mut refusals: [Option<std::pin::Pin<Box<_>>>; REFUSALS_MAX] = std::array::from_fn(|_| None);
    let mut next_sequence: u64 = 0;
    let mut accept_wait = std::pin::pin!(tokio::time::sleep(std::time::Duration::ZERO));
    let mut accept_waits = false;
    let mut stop_reply = StopReply::Absent;
    std::future::poll_fn(|context| {
        for (index, slot) in exchanges.iter_mut().enumerate() {
            if let Err(error) =
                poll_exchange(index, slot, &mut stop_reply, should_stop, &failed, context)
            {
                return std::task::Poll::Ready(Err(error));
            }
        }
        for slot in &mut refusals {
            poll_refusal(slot, context);
        }

        if !should_stop() {
            let mut hit_accept_limit = true;
            for _ in 0..config.exchanges_max {
                if accept_waits {
                    if accept_wait.as_mut().poll(context).is_pending() {
                        hit_accept_limit = false;
                        break;
                    }
                    accept_waits = false;
                }
                let Some(admission) = admission(&exchanges, &refusals, config) else {
                    hit_accept_limit = false;
                    break;
                };
                match listener.poll_accept(context) {
                    std::task::Poll::Ready(Ok((mut stream, peer))) => {
                        if !peer_allowed(peer) {
                            let denial = if let Some(slot) =
                                refusals.iter_mut().find(|slot| slot.is_none())
                            {
                                *slot = Some(Box::pin(refuse(
                                    stream,
                                    Response::forbidden(FORBIDDEN_ALLOWIP_BODY),
                                )));
                                poll_refusal(slot, context);
                                PeerDenial::Refused { peer }
                            } else {
                                PeerDenial::Dropped { peer }
                            };
                            if let Err(error) = peer_denied(denial) {
                                return std::task::Poll::Ready(Err(error));
                            }
                            continue;
                        }
                        let slot_index = match admission {
                            Admission::Free { slot_index } | Admission::Reclaim { slot_index } => {
                                slot_index
                            }
                            Admission::Evict { slot_index } => {
                                if let Err(error) = failed(Failure::Evicted) {
                                    return std::task::Poll::Ready(Err(error));
                                }
                                slot_index
                            }
                            Admission::Refuse { refusal_index } => {
                                if let Err(error) = failed(Failure::Busy) {
                                    return std::task::Poll::Ready(Err(error));
                                }
                                let slot = &mut refusals[refusal_index];
                                *slot =
                                    Some(Box::pin(refuse(stream, Response::ServiceUnavailable)));
                                poll_refusal(slot, context);
                                continue;
                            }
                        };
                        let sequence = next_sequence;
                        next_sequence = next_sequence
                            .checked_add(1)
                            .expect("exchange sequence overflow");
                        let phase = std::rc::Rc::new(std::cell::Cell::new(ExchangePhase::Active));
                        exchanges[slot_index] = Some(ActiveExchange {
                            sequence,
                            phase: std::rc::Rc::clone(&phase),
                            future: Box::pin(async move {
                                exchange(
                                    &mut stream,
                                    peer,
                                    config,
                                    check_head,
                                    answer,
                                    should_stop,
                                    &phase,
                                )
                                .await
                            }),
                        });
                        if let Err(error) = poll_exchange(
                            slot_index,
                            &mut exchanges[slot_index],
                            &mut stop_reply,
                            should_stop,
                            &failed,
                            context,
                        ) {
                            return std::task::Poll::Ready(Err(error));
                        }
                        if should_stop() {
                            hit_accept_limit = false;
                            break;
                        }
                    }
                    std::task::Poll::Ready(Err(_)) => {
                        if let Err(error) = failed(Failure::Accept) {
                            return std::task::Poll::Ready(Err(error));
                        }
                        accept_wait.set(tokio::time::sleep(ACCEPT_ERROR_WAIT));
                        accept_waits = true;
                    }
                    std::task::Poll::Pending => {
                        hit_accept_limit = false;
                        break;
                    }
                }
            }
            if hit_accept_limit {
                context.waker().wake_by_ref();
            }
        }
        let is_finished = match stop_reply {
            StopReply::Absent => should_stop() && exchanges.iter().all(Option::is_none),
            StopReply::Pending { .. } => false,
            StopReply::Finished => waits_count(&exchanges) == 0,
        };
        if is_finished {
            return std::task::Poll::Ready(Ok(()));
        }
        std::task::Poll::Pending
    })
    .await
}

async fn exchange<'a, E>(
    stream: &mut tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    config: Config,
    check_head: &impl Fn(RequestHead<'_>) -> Result<HeadDecision, E>,
    answer: &impl AsyncFn(Request<'_>) -> Result<Answer<'a>, E>,
    should_stop: impl Fn() -> bool,
    phase: &std::cell::Cell<ExchangePhase>,
) -> Result<(), ExchangeError<E>> {
    assert!(!config.exchange_timeout.is_zero());
    let mut pending = Vec::new();
    for request_index in 0..CONNECTION_REQUESTS_MAX {
        phase.set(if request_index == 0 {
            ExchangePhase::Active
        } else {
            ExchangePhase::Idle
        });
        let is_last_request = request_index + 1 == CONNECTION_REQUESTS_MAX;
        let step = tokio::time::timeout(
            config.exchange_timeout,
            exchange_once_async(
                stream,
                peer,
                config,
                check_head,
                answer,
                &should_stop,
                is_last_request,
                &mut pending,
                phase,
            ),
        )
        .await;
        match step {
            Ok(Ok(Exchanged::Replied(Connection::KeepAlive | Connection::KeepAliveHttp10))) => {
                assert!(!is_last_request);
            }
            Ok(Ok(Exchanged::Replied(Connection::Close))) => return Ok(()),
            Ok(Ok(Exchanged::Refused)) => {
                phase.set(ExchangePhase::Idle);
                let unread = read_until_closed(stream, REFUSAL_READS_MAX);
                drop(tokio::time::timeout(REFUSAL_TIMEOUT, unread).await);
                return Ok(());
            }
            Ok(Ok(Exchanged::Waits(wait))) => {
                phase.set(ExchangePhase::Waits);
                return finish_wait(stream, config, wait).await;
            }
            Ok(Err(ExchangeOnceError::Io)) => return Err(ExchangeError::Io),
            Ok(Err(ExchangeOnceError::Callback(error))) => {
                return Err(ExchangeError::Callback(error));
            }
            Err(_) => {
                return match phase.get() {
                    ExchangePhase::Idle => Ok(()),
                    ExchangePhase::Active => Err(ExchangeError::Timeout),
                    ExchangePhase::Waits => unreachable!("a wait has no exchange timeout"),
                };
            }
        }
    }
    unreachable!("last request forces Connection::Close")
}

async fn finish_wait<E>(
    stream: &mut tokio::net::TcpStream,
    config: Config,
    wait: Wait<'_>,
) -> Result<(), ExchangeError<E>> {
    let Wait {
        permit: _permit,
        reply,
    } = wait;
    let response = match unless(reply, read_until_closed(stream, DRAIN_READS_MAX)).await {
        Ok(response) => response,
        Err(Ok(())) => return Ok(()),
        Err(Err(_)) => return Err(ExchangeError::Io),
    };
    match tokio::time::timeout(
        config.exchange_timeout,
        write_response(stream, &response, Connection::Close),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(ExchangeError::Io),
        Err(_) => Err(ExchangeError::Timeout),
    }
}

async fn read_until_closed(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    reads_max: usize,
) -> Result<(), std::io::Error> {
    let mut discarded = [0; DRAIN_LENGTH];
    for _ in 0..reads_max {
        if stream.read(&mut discarded).await? == 0 {
            return Ok(());
        }
    }
    Err(std::io::ErrorKind::InvalidData.into())
}

#[expect(clippy::too_many_arguments)]
async fn exchange_once_async<'a, E>(
    stream: &mut tokio::net::TcpStream,
    peer: std::net::SocketAddr,
    config: Config,
    check_head: &impl Fn(RequestHead<'_>) -> Result<HeadDecision, E>,
    answer: &impl AsyncFn(Request<'_>) -> Result<Answer<'a>, E>,
    should_stop: &impl Fn() -> bool,
    force_close: bool,
    pending: &mut Vec<u8>,
    phase: &std::cell::Cell<ExchangePhase>,
) -> Result<Exchanged<'a>, ExchangeOnceError<E>> {
    let refused = match read_head(stream, pending, phase).await {
        Ok(head) => match parse_head(&head) {
            Ok(parsed) => match check_head(RequestHead {
                peer,
                method: parsed.method,
                target: parsed.target,
                authorization: parsed.authorization,
            })
            .map_err(ExchangeOnceError::Callback)?
            {
                HeadDecision::Respond(response) => response,
                HeadDecision::ReadBody(body_length_max) => {
                    assert!(body_length_max >= config.body_length_max);
                    let has_body = match parsed.framing {
                        BodyFraming::ContentLength(length) => {
                            length > 0 && length <= body_length_max
                        }
                        BodyFraming::Chunked => true,
                    };
                    if parsed.expect_continue && has_body && pending.is_empty() {
                        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                    }
                    let body = match parsed.framing {
                        BodyFraming::ContentLength(length) if length > body_length_max => {
                            Err(BodyError::TooLarge)
                        }
                        BodyFraming::ContentLength(length) => {
                            read_body(stream, pending, length).await
                        }
                        BodyFraming::Chunked => {
                            read_chunked_body(stream, pending, body_length_max).await
                        }
                    };
                    match body {
                        Ok(body) => {
                            let request = Request {
                                method: parsed.method,
                                target: parsed.target,
                                authorization: parsed.authorization,
                                body: &body,
                            };
                            match answer(request).await.map_err(ExchangeOnceError::Callback)? {
                                Answer::Reply(response) => {
                                    let connection = response.connection(
                                        parsed.connection,
                                        force_close || should_stop(),
                                    );
                                    write_response(stream, &response, connection).await?;
                                    return Ok(Exchanged::Replied(connection));
                                }
                                Answer::Wait(wait) => return Ok(Exchanged::Waits(wait)),
                            }
                        }
                        Err(BodyError::Malformed) => {
                            Response::BadRequest(BadRequestReason::MalformedChunkedBody)
                        }
                        Err(BodyError::TooLarge) => {
                            Response::payload_too_large(payload_too_large_body(body_length_max))
                        }
                        Err(BodyError::TooManyChunks) => {
                            Response::payload_too_large(too_many_chunks_body())
                        }
                        Err(BodyError::Closed) => {
                            return Ok(Exchanged::Replied(Connection::Close));
                        }
                        Err(BodyError::Io) => return Err(ExchangeOnceError::Io),
                    }
                }
            },
            Err(HeadParseError::BadRequest(reason)) => Response::BadRequest(reason),
            Err(HeadParseError::NotImplemented) => Response::NotImplemented,
        },
        Err(HeadError::TooLong) => Response::RequestHeaderFieldsTooLarge,
        Err(HeadError::Closed) => return Ok(Exchanged::Replied(Connection::Close)),
        Err(HeadError::Io) => return Err(ExchangeOnceError::Io),
    };
    write_response(stream, &refused, Connection::Close).await?;
    Ok(Exchanged::Refused)
}

async fn write_response(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    response: &Response,
    connection: Connection,
) -> Result<(), std::io::Error> {
    if response.is_error() {
        assert_eq!(connection, Connection::Close);
    }
    let (head, body) = response.parts(connection);
    if body.is_empty() {
        stream.write_all(&head).await?;
    } else {
        let mut buffers = [std::io::IoSlice::new(&head), std::io::IoSlice::new(body)];
        let mut remaining = &mut buffers[..];
        while !remaining.is_empty() {
            let written = stream.write_vectored(remaining).await?;
            if written == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            std::io::IoSlice::advance_slices(&mut remaining, written);
        }
    }
    if connection == Connection::Close {
        stream.shutdown().await?;
    }
    Ok(())
}

async fn read_head(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    pending: &mut Vec<u8>,
    phase: &std::cell::Cell<ExchangePhase>,
) -> Result<Vec<u8>, HeadError> {
    assert!(pending.len() <= HEAD_LENGTH_MAX);
    let mut buffer = vec![0; HEAD_LENGTH_MAX];
    let mut filled: usize = 0;
    if !pending.is_empty() {
        phase.set(ExchangePhase::Active);
        let copied = pending.len();
        buffer[..copied].copy_from_slice(pending);
        filled = copied;
        let found = buffer[..filled]
            .windows(HEAD_END.len())
            .position(|window| window == HEAD_END);
        if let Some(position) = found {
            let head_end = position + HEAD_END.len();
            pending.drain(..head_end);
            buffer.truncate(head_end);
            assert!(pending.len() < HEAD_LENGTH_MAX);
            return Ok(buffer);
        }
        if filled == HEAD_LENGTH_MAX {
            return Err(HeadError::TooLong);
        }
        pending.clear();
    }
    loop {
        assert!(filled < HEAD_LENGTH_MAX);
        let read = stream
            .read(&mut buffer[filled..])
            .await
            .map_err(|_| HeadError::Io)?;
        if read == 0 {
            return Err(HeadError::Closed);
        }
        phase.set(ExchangePhase::Active);
        let search_start = filled.saturating_sub(HEAD_END.len());
        filled += read;
        assert!(filled <= HEAD_LENGTH_MAX);
        let found = buffer[search_start..filled]
            .windows(HEAD_END.len())
            .position(|window| window == HEAD_END);
        if let Some(position) = found {
            let head_end = search_start + position + HEAD_END.len();
            pending.extend_from_slice(&buffer[head_end..filled]);
            buffer.truncate(head_end);
            assert!(pending.len() < HEAD_LENGTH_MAX);
            return Ok(buffer);
        }
        if filled == HEAD_LENGTH_MAX {
            return Err(HeadError::TooLong);
        }
    }
}

async fn read_body(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    pending: &mut Vec<u8>,
    content_length: usize,
) -> Result<Vec<u8>, BodyError> {
    if content_length == 0 {
        return Ok(Vec::new());
    }
    let mut body = vec![0; content_length];
    let copied = pending.len().min(content_length);
    body[..copied].copy_from_slice(&pending[..copied]);
    pending.drain(..copied);
    let mut filled = copied;
    while filled < content_length {
        let read = stream
            .read(&mut body[filled..])
            .await
            .map_err(|_| BodyError::Io)?;
        if read == 0 {
            return Err(BodyError::Closed);
        }
        filled += read;
        assert!(filled <= content_length);
    }
    assert_eq!(body.len(), content_length);
    Ok(body)
}

struct ChunkReader<'a, S> {
    stream: &'a mut S,
    pending: &'a mut Vec<u8>,
    consumed: usize,
}

impl<S: tokio::io::AsyncRead + Unpin> ChunkReader<'_, S> {
    fn unread(&self) -> &[u8] {
        &self.pending[self.consumed..]
    }

    fn discard_consumed(&mut self) {
        self.pending.drain(..self.consumed);
        self.consumed = 0;
    }

    async fn fill(&mut self) -> Result<(), BodyError> {
        self.discard_consumed();
        let filled = self.pending.len();
        assert!(filled < HEAD_LENGTH_MAX);
        self.pending.resize(HEAD_LENGTH_MAX, 0);
        let read = self
            .stream
            .read(&mut self.pending[filled..])
            .await
            .map_err(|_| BodyError::Io)?;
        self.pending.truncate(filled + read);
        if read == 0 {
            return Err(BodyError::Closed);
        }
        Ok(())
    }

    async fn line(&mut self, length_max: usize) -> Result<&str, BodyError> {
        assert!(length_max < HEAD_LENGTH_MAX);
        let mut searched: usize = 0;
        let line_length = loop {
            let unread = self.unread();
            let window = &unread[..unread.len().min(length_max)];
            let search_start = searched.saturating_sub(1);
            let found = window[search_start..]
                .windows(LINE_END.len())
                .position(|bytes| bytes == LINE_END);
            if let Some(position) = found {
                break search_start + position;
            }
            searched = window.len();
            if searched == length_max {
                return Err(BodyError::Malformed);
            }
            self.fill().await?;
        };
        let line_start = self.consumed;
        self.consumed += line_length + LINE_END.len();
        let line = &self.pending[line_start..line_start + line_length];
        if !line.iter().copied().all(value_byte) {
            return Err(BodyError::Malformed);
        }
        std::str::from_utf8(line).map_err(|_| BodyError::Malformed)
    }

    async fn append(&mut self, body: &mut Vec<u8>, length: usize) -> Result<(), BodyError> {
        let end = body.len() + length;
        loop {
            let unread = self.unread();
            let copied = unread.len().min(end - body.len());
            body.extend_from_slice(&unread[..copied]);
            self.consumed += copied;
            if body.len() == end {
                return Ok(());
            }
            self.fill().await?;
        }
    }
}

async fn read_chunked_body(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    pending: &mut Vec<u8>,
    body_length_max: usize,
) -> Result<Vec<u8>, BodyError> {
    assert!(pending.len() < HEAD_LENGTH_MAX);
    let mut reader = ChunkReader {
        stream,
        pending,
        consumed: 0,
    };
    let mut body = Vec::new();
    let mut chunks_count: usize = 0;
    loop {
        let length = parse_chunk_length(reader.line(CHUNK_LINE_LENGTH_MAX).await?)?;
        if length == 0 {
            break;
        }
        assert!(body.len() <= body_length_max);
        assert!(chunks_count <= CHUNKS_COUNT_MAX);
        if length > body_length_max - body.len() {
            return Err(BodyError::TooLarge);
        }
        if chunks_count == CHUNKS_COUNT_MAX {
            return Err(BodyError::TooManyChunks);
        }
        chunks_count += 1;
        reader.append(&mut body, length).await?;
        assert!(body.len() <= body_length_max);
        let chunk_end = reader.line(LINE_END.len()).await?;
        assert!(chunk_end.is_empty());
    }
    let mut trailers_length_left = TRAILERS_LENGTH_MAX;
    loop {
        let line = reader.line(trailers_length_left).await?;
        if line.is_empty() {
            break;
        }
        if parse_header(line).is_none() {
            return Err(BodyError::Malformed);
        }
        trailers_length_left -= line.len() + LINE_END.len();
    }
    reader.discard_consumed();
    assert!(pending.len() < HEAD_LENGTH_MAX);
    Ok(body)
}

fn parse_chunk_length(line: &str) -> Result<usize, BodyError> {
    let digits = line
        .split_once(';')
        .map_or(line, |(digits, _)| digits.trim_end_matches([' ', '\t']));
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(BodyError::Malformed);
    }
    usize::from_str_radix(digits, 16).map_err(|_| BodyError::TooLarge)
}

fn parse_header(line: &str) -> Option<(&str, &str)> {
    let (name, raw_value) = line.split_once(':')?;
    let value = raw_value.trim_matches([' ', '\t']);
    (!name.is_empty() && name.bytes().all(token_byte) && value.bytes().all(value_byte))
        .then_some((name, value))
}

fn parse_head(head: &[u8]) -> Result<ParsedHead<'_>, HeadParseError> {
    assert!(head.ends_with(HEAD_END));
    assert!(head.len() <= HEAD_LENGTH_MAX);
    let line_end = head
        .array_windows()
        .position(|window| window == b"\r\n")
        .ok_or(HeadParseError::BadRequest(
            BadRequestReason::InvalidRequestLine,
        ))?;
    let line = std::str::from_utf8(&head[..line_end])
        .map_err(|_| HeadParseError::BadRequest(BadRequestReason::InvalidRequestLine))?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HeadParseError::BadRequest(
            BadRequestReason::InvalidRequestLine,
        ));
    };
    if method.is_empty() || !method.bytes().all(token_byte) {
        return Err(HeadParseError::BadRequest(BadRequestReason::InvalidMethod));
    }
    if target.is_empty() || !target.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(HeadParseError::BadRequest(BadRequestReason::InvalidTarget));
    }
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => {
            return Err(HeadParseError::BadRequest(
                BadRequestReason::UnsupportedHttpVersion,
            ));
        }
    };

    let mut authorization = None;
    let mut content_length: Option<&str> = None;
    let mut transfer_encoding: Option<&str> = None;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let mut expect_continue = false;
    let headers_start = line_end + 2;
    let headers_end = head.len() - HEAD_END.len();
    if let Some(headers_bytes) = head.get(headers_start..headers_end)
        && !headers_bytes.is_empty()
    {
        let headers_text = std::str::from_utf8(headers_bytes)
            .map_err(|_| HeadParseError::BadRequest(BadRequestReason::InvalidHeader))?;
        for header_line in headers_text.split("\r\n") {
            let (name, value) = parse_header(header_line)
                .ok_or(HeadParseError::BadRequest(BadRequestReason::InvalidHeader))?;
            if name.eq_ignore_ascii_case("authorization") {
                if authorization.is_some() {
                    return Err(HeadParseError::BadRequest(
                        BadRequestReason::DuplicateAuthorization,
                    ));
                }
                authorization = Some(value);
            } else if name.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() {
                    return Err(HeadParseError::BadRequest(
                        BadRequestReason::DuplicateContentLength,
                    ));
                }
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(HeadParseError::BadRequest(
                        BadRequestReason::InvalidContentLength,
                    ));
                }
                content_length = Some(value);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if !is_http11 {
                    return Err(HeadParseError::BadRequest(
                        BadRequestReason::TransferEncodingRequiresHttp11,
                    ));
                }
                if transfer_encoding.is_some() {
                    return Err(HeadParseError::BadRequest(
                        BadRequestReason::DuplicateTransferEncoding,
                    ));
                }
                transfer_encoding = Some(value);
            } else if name.eq_ignore_ascii_case("connection") {
                for token in value.split(',') {
                    let token = token.trim_matches([' ', '\t']);
                    if token.eq_ignore_ascii_case("close") {
                        connection_close = true;
                    } else if token.eq_ignore_ascii_case("keep-alive") {
                        connection_keep_alive = true;
                    }
                }
            } else if name.eq_ignore_ascii_case("expect")
                && value.eq_ignore_ascii_case("100-continue")
            {
                expect_continue = true;
            }
        }
    }

    let framing = match (content_length, transfer_encoding) {
        (Some(_), Some(_)) => {
            return Err(HeadParseError::BadRequest(
                BadRequestReason::ConflictingFramingHeaders,
            ));
        }
        (None, Some(coding)) if coding.eq_ignore_ascii_case("chunked") => BodyFraming::Chunked,
        (None, Some(_)) => return Err(HeadParseError::NotImplemented),
        (Some(length), None) => BodyFraming::ContentLength(length.parse().unwrap_or(usize::MAX)),
        (None, None) => BodyFraming::ContentLength(0),
    };

    let connection = if connection_close {
        Connection::Close
    } else if is_http11 {
        Connection::KeepAlive
    } else if connection_keep_alive {
        Connection::KeepAliveHttp10
    } else {
        Connection::Close
    };

    Ok(ParsedHead {
        method,
        target,
        authorization,
        framing,
        connection,
        expect_continue: is_http11 && expect_continue,
    })
}

fn value_byte(byte: u8) -> bool {
    byte == b'\t' || (0x20..0x7f).contains(&byte)
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn payload_too_large_body(body_length_max: usize) -> String {
    let body =
        format!("{PAYLOAD_TOO_LARGE_SIZE_PREFIX}{body_length_max}{PAYLOAD_TOO_LARGE_SIZE_SUFFIX}");
    assert!(body.len() <= PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX);
    assert!(body.ends_with('\n'));
    body
}

fn too_many_chunks_body() -> String {
    let body = format!(
        "{PAYLOAD_TOO_LARGE_CHUNKS_PREFIX}{CHUNKS_COUNT_MAX}{PAYLOAD_TOO_LARGE_CHUNKS_SUFFIX}"
    );
    assert!(body.len() <= PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX);
    assert!(body.ends_with('\n'));
    body
}

fn request_headers_too_large_body() -> String {
    let body = format!(
        "{REQUEST_HEADER_FIELDS_TOO_LARGE_PREFIX}{HEAD_LENGTH_MAX}{REQUEST_HEADER_FIELDS_TOO_LARGE_SUFFIX}"
    );
    assert_single_line_body(&body, REQUEST_HEADER_FIELDS_TOO_LARGE_BODY_LENGTH_MAX);
    body
}

impl Response {
    pub(crate) fn forbidden(body: impl Into<std::borrow::Cow<'static, str>>) -> Response {
        Response::Forbidden(ForbiddenBody::new(body))
    }

    pub(crate) fn payload_too_large(body: impl Into<std::borrow::Cow<'static, str>>) -> Response {
        Response::PayloadTooLarge(PayloadTooLargeBody::new(body))
    }

    fn is_error(&self) -> bool {
        !matches!(
            self,
            Response::Ok { .. } | Response::Content { .. } | Response::NoContent
        )
    }

    fn connection(&self, requested: Connection, force_close: bool) -> Connection {
        if self.is_error() || force_close {
            Connection::Close
        } else {
            requested
        }
    }

    fn parts(&self, connection: Connection) -> (Vec<u8>, &[u8]) {
        if self.is_error() {
            assert_eq!(connection, Connection::Close);
        }
        let connection = match connection {
            Connection::KeepAlive => "",
            Connection::KeepAliveHttp10 => "Connection: keep-alive\r\n",
            Connection::Close => "Connection: close\r\n",
        };
        let (status, headers, body) = match self {
            Response::Ok { content_type, body } => {
                assert!(!content_type.contains(['\r', '\n']), "{content_type:?}");
                (
                    "200 OK",
                    format!("Content-Type: {content_type}\r\n"),
                    body.as_bytes(),
                )
            }
            Response::Content {
                content_type,
                cache_control,
                body,
            } => {
                assert!(!content_type.contains(['\r', '\n']), "{content_type:?}");
                (
                    "200 OK",
                    format!("Content-Type: {content_type}\r\n{}", cache_control.header()),
                    body.as_slice(),
                )
            }
            Response::NoContent => {
                return (
                    format!("HTTP/1.1 204 No Content\r\n{connection}\r\n").into_bytes(),
                    b"",
                );
            }
            Response::BadRequest(reason) => (
                "400 Bad Request",
                String::from("Content-Type: text/plain\r\n"),
                reason.as_bytes(),
            ),
            Response::Unauthorized { authenticate } => {
                assert!(!authenticate.contains(['\r', '\n']), "{authenticate:?}");
                (
                    "401 Unauthorized",
                    format!("WWW-Authenticate: {authenticate}\r\n"),
                    b"".as_slice(),
                )
            }
            Response::Forbidden(body) => (
                "403 Forbidden",
                String::from("Content-Type: text/plain\r\n"),
                body.as_bytes(),
            ),
            Response::NotFound => ("404 Not Found", String::new(), b"".as_slice()),
            Response::MethodNotAllowed { allow } => {
                assert!(!allow.contains(['\r', '\n']), "{allow:?}");
                (
                    "405 Method Not Allowed",
                    format!("Allow: {allow}\r\n"),
                    b"".as_slice(),
                )
            }
            Response::PayloadTooLarge(body) => (
                "413 Payload Too Large",
                String::from("Content-Type: text/plain\r\n"),
                body.as_bytes(),
            ),
            Response::RequestHeaderFieldsTooLarge => {
                static BODY: std::sync::LazyLock<String> =
                    std::sync::LazyLock::new(request_headers_too_large_body);
                let body = BODY.as_str();
                assert_single_line_body(body, REQUEST_HEADER_FIELDS_TOO_LARGE_BODY_LENGTH_MAX);
                (
                    "431 Request Header Fields Too Large",
                    String::from("Content-Type: text/plain\r\n"),
                    body.as_bytes(),
                )
            }
            Response::NotImplemented => {
                assert_single_line_body(
                    NOT_IMPLEMENTED_TRANSFER_ENCODING_BODY,
                    NOT_IMPLEMENTED_BODY_LENGTH_MAX,
                );
                (
                    "501 Not Implemented",
                    String::from("Content-Type: text/plain\r\n"),
                    NOT_IMPLEMENTED_TRANSFER_ENCODING_BODY.as_bytes(),
                )
            }
            Response::ServiceUnavailable => (
                "503 Service Unavailable",
                format!(
                    "Content-Type: text/plain\r\nRetry-After: {SERVICE_UNAVAILABLE_RETRY_AFTER_SECS}\r\n"
                ),
                b"too many connections\n".as_slice(),
            ),
            Response::JsonError { status, body } => (
                status.text(),
                String::from("Content-Type: application/json\r\n"),
                body.as_bytes(),
            ),
            Response::TextError { status, body } => {
                assert!(body.ends_with("\r\n"));
                (
                    status.text(),
                    format!(
                        "Content-Type: text/plain\r\n{}",
                        CacheControl::NoStore.header()
                    ),
                    body.as_bytes(),
                )
            }
        };
        let head = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n{connection}\r\n",
            body.len()
        )
        .into_bytes();
        (head, body)
    }

    #[cfg(test)]
    fn bytes(&self, connection: Connection) -> Vec<u8> {
        let (mut head, body) = self.parts(connection);
        head.extend_from_slice(body);
        head
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn answer(request: super::Request<'_>) -> super::Response {
        super::Response::Ok {
            content_type: "text/plain",
            body: format!("{} {}", request.method, request.target),
        }
    }

    fn default_config() -> super::Config {
        super::Config {
            body_length_max: 0,
            exchange_timeout: super::EXCHANGE_TIMEOUT,
            exchanges_max: super::EXCHANGES_MAX,
            overflow_policy: super::OverflowPolicy::EvictOldest,
        }
    }

    async fn exchange_with(
        listener: &tokio::net::TcpListener,
        config: super::Config,
        handler: impl Fn(super::Request<'_>) -> super::Response,
        sent: &[u8],
    ) -> String {
        let address = listener.local_addr().unwrap();
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let (mut server, peer) = listener.accept().await.unwrap();
        let send = async {
            client.write_all(sent).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            received
        };
        let serve = async {
            let result = super::exchange(
                &mut server,
                peer,
                config,
                &|_| Ok(super::HeadDecision::ReadBody(config.body_length_max)),
                &async |request| {
                    Ok::<_, std::convert::Infallible>(super::Answer::Reply(handler(request)))
                },
                || false,
                &std::cell::Cell::new(super::ExchangePhase::Active),
            )
            .await;
            result.unwrap();
            drop(server);
        };
        let mut send = std::pin::pin!(send);
        let mut serve = std::pin::pin!(serve);
        let mut received = None;
        let mut serve_done = false;
        std::future::poll_fn(|context| {
            if received.is_none()
                && let std::task::Poll::Ready(bytes) = send.as_mut().poll(context)
            {
                received = Some(bytes);
            }
            if !serve_done && serve.as_mut().poll(context).is_ready() {
                serve_done = true;
            }
            if received.is_some() && serve_done {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;
        String::from_utf8(received.unwrap()).unwrap()
    }

    async fn exchange(listener: &tokio::net::TcpListener, sent: &[u8]) -> String {
        exchange_with(listener, default_config(), answer, sent).await
    }

    #[test]
    fn request_line_is_a_method_a_target_and_http_1() {
        use super::BadRequestReason::{
            InvalidMethod, InvalidRequestLine, InvalidTarget, UnsupportedHttpVersion,
        };
        use super::HeadParseError::BadRequest;
        for (head, expected) in [
            (
                &b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"[..],
                Ok(("GET", "/metrics")),
            ),
            (b"GET /metrics HTTP/1.0\r\n\r\n", Ok(("GET", "/metrics"))),
            (b"POST /a?b=c HTTP/1.1\r\n\r\n", Ok(("POST", "/a?b=c"))),
            (b"M-1 * HTTP/1.1\r\n\r\n", Ok(("M-1", "*"))),
            (
                b"GET /metrics HTTP/2\r\n\r\n",
                Err(BadRequest(UnsupportedHttpVersion)),
            ),
            (
                b"GET /metrics http/1.1\r\n\r\n",
                Err(BadRequest(UnsupportedHttpVersion)),
            ),
            (b"GET /metrics\r\n\r\n", Err(BadRequest(InvalidRequestLine))),
            (
                b"GET  /metrics HTTP/1.1\r\n\r\n",
                Err(BadRequest(InvalidRequestLine)),
            ),
            (
                b"GET /metrics HTTP/1.1 \r\n\r\n",
                Err(BadRequest(InvalidRequestLine)),
            ),
            (
                b" GET /metrics HTTP/1.1\r\n\r\n",
                Err(BadRequest(InvalidRequestLine)),
            ),
            (
                b" /metrics HTTP/1.1\r\n\r\n",
                Err(BadRequest(InvalidMethod)),
            ),
            (
                b"G(T /metrics HTTP/1.1\r\n\r\n",
                Err(BadRequest(InvalidMethod)),
            ),
            (b"GET  HTTP/1.1\r\n\r\n", Err(BadRequest(InvalidTarget))),
            (
                b"GET /m\x7fetrics HTTP/1.1\r\n\r\n",
                Err(BadRequest(InvalidTarget)),
            ),
            (
                b"GET /\xc3\xa9 HTTP/1.1\r\n\r\n",
                Err(BadRequest(InvalidTarget)),
            ),
            (
                b"GET /\xff HTTP/1.1\r\n\r\n",
                Err(BadRequest(InvalidRequestLine)),
            ),
            (b"\r\n\r\n", Err(BadRequest(InvalidRequestLine))),
        ] {
            let parsed = super::parse_head(head).map(|head| (head.method, head.target));
            assert_eq!(parsed, expected, "{:?}", String::from_utf8_lossy(head));
        }
    }

    #[test]
    fn headers_extract_authorization_and_content_length_and_reject_malformed() {
        let ok = super::parse_head(
            b"POST / HTTP/1.1\r\nhost: 127.0.0.1\r\naUtHoRiZaTiOn: \t Basic abc= \t\r\nCONTENT-LENGTH: 12\r\nExpect: 100-Continue\r\n\r\n",
        );
        assert_eq!(
            ok,
            Ok(super::ParsedHead {
                method: "POST",
                target: "/",
                authorization: Some("Basic abc="),
                framing: super::BodyFraming::ContentLength(12),
                connection: super::Connection::KeepAlive,
                expect_continue: true,
            })
        );

        let close_11 =
            super::parse_head(b"GET / HTTP/1.1\r\nConnection: keep-alive, Close\r\n\r\n").unwrap();
        assert_eq!(close_11.connection, super::Connection::Close);
        assert!(!close_11.expect_continue);

        let default_10 = super::parse_head(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        assert_eq!(default_10.connection, super::Connection::Close);

        let keep_10 =
            super::parse_head(b"GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n").unwrap();
        assert_eq!(keep_10.connection, super::Connection::KeepAliveHttp10);

        let expect_10 =
            super::parse_head(b"POST / HTTP/1.0\r\nExpect: 100-continue\r\n\r\n").unwrap();
        assert!(!expect_10.expect_continue);

        let other_expect =
            super::parse_head(b"POST / HTTP/1.1\r\nExpect: something-else\r\n\r\n").unwrap();
        assert!(!other_expect.expect_continue);

        let other_header =
            super::parse_head(b"POST / HTTP/1.1\r\nX-Other: 100-continue\r\n\r\n").unwrap();
        assert!(!other_header.expect_continue);

        use super::BadRequestReason::{
            DuplicateAuthorization, DuplicateContentLength, InvalidContentLength, InvalidHeader,
        };
        for (bad, reason) in [
            (&b"POST / HTTP/1.1\r\nNoColon\r\n\r\n"[..], InvalidHeader),
            (b"POST / HTTP/1.1\r\n: value\r\n\r\n", InvalidHeader),
            (b"POST / HTTP/1.1\r\nBad Name: value\r\n\r\n", InvalidHeader),
            (b"POST / HTTP/1.1\r\nX-Test: a\x01b\r\n\r\n", InvalidHeader),
            (b"POST / HTTP/1.1\r\nX-Test: a\x7fb\r\n\r\n", InvalidHeader),
            (b"POST / HTTP/1.1\r\nX-Test: \xff\r\n\r\n", InvalidHeader),
            (
                b"POST / HTTP/1.1\r\nAuthorization: Basic a\r\nAuthorization: Basic b\r\n\r\n",
                DuplicateAuthorization,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
                DuplicateContentLength,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: \r\n\r\n",
                InvalidContentLength,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
                InvalidContentLength,
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
                InvalidContentLength,
            ),
        ] {
            assert_eq!(
                super::parse_head(bad),
                Err(super::HeadParseError::BadRequest(reason)),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }

        let huge = b"POST / HTTP/1.1\r\nContent-Length: 999999999999999999999999999999\r\n\r\n";
        assert_eq!(
            super::parse_head(huge).map(|parsed| parsed.framing),
            Ok(super::BodyFraming::ContentLength(usize::MAX))
        );
    }

    #[test]
    fn framing_is_one_content_length_or_one_chunked_coding() {
        use super::BadRequestReason::{
            ConflictingFramingHeaders, DuplicateTransferEncoding, TransferEncodingRequiresHttp11,
        };
        use super::BodyFraming::{Chunked, ContentLength};
        use super::HeadParseError::{BadRequest, NotImplemented};
        for (version, headers, expected) in [
            ("1.1", "", Ok(ContentLength(0))),
            ("1.1", "Content-Length: 7\r\n", Ok(ContentLength(7))),
            ("1.1", "Transfer-Encoding: chunked\r\n", Ok(Chunked)),
            ("1.1", "transfer-encoding:\tCHUNKED \r\n", Ok(Chunked)),
            ("1.1", "Transfer-Encoding: gzip\r\n", Err(NotImplemented)),
            (
                "1.1",
                "Transfer-Encoding: gzip, chunked\r\n",
                Err(NotImplemented),
            ),
            ("1.1", "Transfer-Encoding: \r\n", Err(NotImplemented)),
            (
                "1.0",
                "Transfer-Encoding: chunked\r\n",
                Err(BadRequest(TransferEncodingRequiresHttp11)),
            ),
            (
                "1.1",
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
                Err(BadRequest(DuplicateTransferEncoding)),
            ),
            (
                "1.1",
                "Transfer-Encoding: chunked\r\nContent-Length: 7\r\n",
                Err(BadRequest(ConflictingFramingHeaders)),
            ),
            (
                "1.1",
                "Content-Length: 99999999999999999999999\r\nTransfer-Encoding: gzip\r\n",
                Err(BadRequest(ConflictingFramingHeaders)),
            ),
        ] {
            let head = format!("POST / HTTP/{version}\r\n{headers}\r\n");
            let framing = super::parse_head(head.as_bytes()).map(|parsed| parsed.framing);
            assert_eq!(framing, expected, "{head:?}");
        }
    }

    async fn chunked_body(
        sent: &[u8],
        split: usize,
        body_length_max: usize,
    ) -> (Result<Vec<u8>, super::BodyError>, Vec<u8>) {
        let (pending, rest) = sent.split_at(split);
        let mut pending = pending.to_vec();
        let (first, second) = rest.split_at(rest.len() / 2);
        let mut stream = AsyncReadExt::chain(first, second);
        let body = super::read_chunked_body(&mut stream, &mut pending, body_length_max).await;
        stream.read_to_end(&mut pending).await.unwrap();
        (body, pending)
    }

    #[test]
    fn chunks_join_into_the_body_and_leave_the_next_request() {
        block_on(async {
            for (chunks, expected) in [
                ("0\r\n\r\n", ""),
                ("5\r\nhello\r\n0\r\n\r\n", "hello"),
                ("2\r\nhe\r\n003\r\nllo\r\n000\r\n\r\n", "hello"),
                (
                    "A\r\n0123456789\r\na\r\n0123456789\r\n0\r\n\r\n",
                    "01234567890123456789",
                ),
                ("4\r\n\r\n\r\n\r\n0\r\n\r\n", "\r\n\r\n"),
                ("5;a=b\r\nhello\r\n0;c=\"d;e\"\r\n\r\n", "hello"),
                ("5 \t; a\r\nhello\r\n0\r\n\r\n", "hello"),
                ("5\r\nhello\r\n0\r\nA: b\r\nC:\r\n\r\n", "hello"),
            ] {
                let sent = format!("{chunks}GET /next");
                for split in 0..=sent.len() {
                    let (body, left) = chunked_body(sent.as_bytes(), split, 20).await;
                    assert_eq!(body.unwrap(), expected.as_bytes(), "{sent:?} {split}");
                    assert_eq!(left, b"GET /next", "{sent:?} {split}");
                }
            }
        });
    }

    #[test]
    fn malformed_chunks_are_refused_at_each_split() {
        block_on(async {
            for sent in [
                "\r\nhello\r\n0\r\n\r\n",
                ";a\r\nhello\r\n0\r\n\r\n",
                "+5\r\nhello\r\n0\r\n\r\n",
                "-5\r\nhello\r\n0\r\n\r\n",
                " 5\r\nhello\r\n0\r\n\r\n",
                "5 \r\nhello\r\n0\r\n\r\n",
                "0x5\r\nhello\r\n0\r\n\r\n",
                "5;a\nb\r\nhello\r\n0\r\n\r\n",
                "5\nhello\r\n0\r\n\r\n",
                "5\r\nhello0\r\n\r\n",
                "5\r\nhello!\r\n0\r\n\r\n",
                "5\r\nhello\r\r\n0\r\n\r\n",
                "0\r\nno colon\r\n\r\n",
                "0\r\n: value\r\n\r\n",
                "0\r\nA: b\x01\r\n\r\n",
            ] {
                for split in 0..=sent.len() {
                    let (body, _) = chunked_body(sent.as_bytes(), split, 20).await;
                    assert!(
                        matches!(body, Err(super::BodyError::Malformed)),
                        "{sent:?} {split}: {body:?}"
                    );
                }
            }

            let whole = "5\r\nhello\r\n0\r\nA: b\r\n\r\n";
            for length in 0..whole.len() {
                let (body, _) = chunked_body(&whole.as_bytes()[..length], 0, 20).await;
                assert!(
                    matches!(body, Err(super::BodyError::Closed)),
                    "{length}: {body:?}"
                );
            }
        });
    }

    #[test]
    fn chunked_body_has_a_bound_on_its_length_its_lines_its_chunks_and_its_trailers() {
        assert_eq!(super::CHUNK_LINE_LENGTH_MAX, 256);
        assert_eq!(super::CHUNKS_COUNT_MAX, 65_536);
        assert_eq!(super::TRAILERS_LENGTH_MAX, 4_096);
        block_on(async {
            let is_ok = |body: &Result<Vec<u8>, super::BodyError>| body.is_ok();
            let is_too_large = |body: &Result<Vec<u8>, super::BodyError>| {
                matches!(body, Err(super::BodyError::TooLarge))
            };
            let is_malformed = |body: &Result<Vec<u8>, super::BodyError>| {
                matches!(body, Err(super::BodyError::Malformed))
            };
            let extension =
                |length: usize| format!("1;{}\r\na\r\n0\r\n\r\n", "e".repeat(length - 4));
            let trailers = |length: usize| format!("0\r\nA:{}\r\n\r\n", "b".repeat(length - 6));
            let chunks = |count: usize| format!("{}0\r\n\r\n", "1\r\na\r\n".repeat(count));
            for (sent, expected) in [
                (
                    String::from("8\r\n12345678\r\n0\r\n\r\n"),
                    &is_ok as &dyn Fn(&_) -> bool,
                ),
                (String::from("9\r\n"), &is_too_large),
                (String::from("5\r\n12345\r\n3\r\n678\r\n0\r\n\r\n"), &is_ok),
                (String::from("5\r\n12345\r\n4\r\n"), &is_too_large),
                (String::from("ffffffffffffffff\r\n"), &is_too_large),
                (String::from("10000000000000000\r\n"), &is_too_large),
                (extension(super::CHUNK_LINE_LENGTH_MAX), &is_ok),
                (extension(super::CHUNK_LINE_LENGTH_MAX + 1), &is_malformed),
                (trailers(super::TRAILERS_LENGTH_MAX), &is_ok),
                (trailers(super::TRAILERS_LENGTH_MAX + 1), &is_malformed),
                (format!("0\r\n{}", "A: b\r\n".repeat(1024)), &is_malformed),
            ] {
                let (body, _) = chunked_body(sent.as_bytes(), 0, 8).await;
                assert!(expected(&body), "{sent:?}: {body:?}");
            }
            let is_too_many_chunks = |result: &Result<Vec<u8>, super::BodyError>| {
                matches!(result, Err(super::BodyError::TooManyChunks))
            };
            for (count, expected) in [
                (super::CHUNKS_COUNT_MAX, &is_ok as &dyn Fn(&_) -> bool),
                (super::CHUNKS_COUNT_MAX + 1, &is_too_many_chunks),
            ] {
                let (body, _) = chunked_body(chunks(count).as_bytes(), 0, usize::MAX).await;
                assert!(expected(&body), "{count}");
            }
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let too_many_chunks_config = super::Config {
                body_length_max: super::CHUNKS_COUNT_MAX + 1,
                ..default_config()
            };
            let sent = format!(
                "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{}",
                chunks(super::CHUNKS_COUNT_MAX + 1)
            );
            let received = exchange_with(
                &listener,
                too_many_chunks_config,
                |_| super::Response::NoContent,
                sent.as_bytes(),
            )
            .await;
            let expected_chunks_body = format!(
                "payload too large: chunked request exceeds maximum of {} chunks\n",
                super::CHUNKS_COUNT_MAX
            );
            assert!(
                received.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
                "{received}"
            );
            assert!(
                received.ends_with(&format!("\r\n\r\n{expected_chunks_body}")),
                "{received}"
            );
        });
    }

    #[test]
    fn exchange_answers_a_chunked_body_and_keeps_the_connection() {
        let config = super::Config {
            body_length_max: 8,
            ..default_config()
        };
        let echo = |request: super::Request<'_>| super::Response::Ok {
            content_type: "text/plain",
            body: String::from_utf8_lossy(request.body).into_owned(),
        };
        let chunked = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n";
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let two = format!(
                "{chunked}\r\n5\r\nhello\r\n0\r\n\r\n\
                 {chunked}Connection: close\r\n\r\n3\r\nbye\r\n0\r\nA: b\r\n\r\n"
            );
            assert_eq!(
                exchange_with(&listener, config, echo, two.as_bytes()).await,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello\
                 HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\
                 Connection: close\r\n\r\nbye"
            );
            for (body, expected) in [
                (
                    "9\r\n123456789\r\n0\r\n\r\n",
                    "HTTP/1.1 413 Payload Too Large\r\n",
                ),
                ("x\r\n", "HTTP/1.1 400 Bad Request\r\n"),
            ] {
                let sent = format!("{chunked}\r\n{body}");
                let received = exchange_with(&listener, config, echo, sent.as_bytes()).await;
                assert!(received.starts_with(expected), "{received}");
                assert!(received.contains("Connection: close\r\n"), "{received}");
            }
            let truncated = format!("{chunked}\r\n5\r\nhel");
            let received = exchange_with(&listener, config, echo, truncated.as_bytes()).await;
            assert_eq!(received, "");

            let expects = format!("{chunked}Expect: 100-continue\r\nConnection: close\r\n\r\n");
            let received = exchange_with(&listener, config, echo, expects.as_bytes()).await;
            assert_eq!(received, "HTTP/1.1 100 Continue\r\n\r\n");
            let with_body = format!("{expects}2\r\nhi\r\n0\r\n\r\n");
            let received = exchange_with(&listener, config, echo, with_body.as_bytes()).await;
            assert!(received.starts_with("HTTP/1.1 200 OK\r\n"), "{received}");
            assert!(received.ends_with("\r\n\r\nhi"), "{received}");
        });
    }

    #[test]
    fn each_response_has_its_status_its_headers_and_a_length() {
        for (response, requested, force_close, expected) in [
            (
                super::Response::Ok {
                    content_type: "text/plain",
                    body: String::from("ab"),
                },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nab",
            ),
            (
                super::Response::Ok {
                    content_type: "text/plain",
                    body: String::from("ab"),
                },
                super::Connection::KeepAliveHttp10,
                false,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\
                 Connection: keep-alive\r\n\r\nab",
            ),
            (
                super::Response::Ok {
                    content_type: "text/plain",
                    body: String::from("ab"),
                },
                super::Connection::KeepAlive,
                true,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\
                 Connection: close\r\n\r\nab",
            ),
            (
                super::Response::NoContent,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 204 No Content\r\n\r\n",
            ),
            (
                super::Response::NoContent,
                super::Connection::KeepAliveHttp10,
                false,
                "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n",
            ),
            (
                super::Response::NoContent,
                super::Connection::Close,
                false,
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            ),
            (
                super::Response::BadRequest(super::BadRequestReason::InvalidRequestLine),
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n\
                 Content-Length: 34\r\nConnection: close\r\n\r\nbad request: invalid request line\n",
            ),
            (
                super::Response::Unauthorized {
                    authenticate: "Basic realm=\"jsonrpc\"",
                },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"jsonrpc\"\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                super::Response::NotFound,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                super::Response::MethodNotAllowed { allow: "GET" },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n",
            ),
            (
                super::Response::payload_too_large(super::payload_too_large_body(1024)),
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\n\
                 Content-Length: 67\r\nConnection: close\r\n\r\n\
                 payload too large: request body exceeds maximum size of 1024 bytes\n",
            ),
            (
                super::Response::RequestHeaderFieldsTooLarge,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain\r\n\
                 Content-Length: 75\r\nConnection: close\r\n\r\n\
                 request headers too large: request head exceeds maximum size of 8192 bytes\n",
            ),
            (
                super::Response::NotImplemented,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain\r\n\
                 Content-Length: 62\r\nConnection: close\r\n\r\n\
                 not implemented: only Transfer-Encoding: chunked is supported\n",
            ),
            (
                super::Response::ServiceUnavailable,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\n\
                 Retry-After: 1\r\nContent-Length: 21\r\nConnection: close\r\n\r\n\
                 too many connections\n",
            ),
            (
                super::Response::JsonError {
                    status: super::ErrorStatus::BadRequest,
                    body: String::from("{}"),
                },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{}",
            ),
            (
                super::Response::JsonError {
                    status: super::ErrorStatus::NotFound,
                    body: String::from("{}"),
                },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{}",
            ),
            (
                super::Response::JsonError {
                    status: super::ErrorStatus::InternalServerError,
                    body: String::from("{}"),
                },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{}",
            ),
            (
                super::Response::Content {
                    content_type: "application/octet-stream",
                    cache_control: super::CacheControl::Immutable,
                    body: b"\0\r\n".to_vec(),
                },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                 Cache-Control: public, immutable, max-age=86400\r\nContent-Length: 3\r\n\r\n\0\r\n",
            ),
            (
                super::Response::Content {
                    content_type: "text/plain",
                    cache_control: super::CacheControl::NoStore,
                    body: b"a".to_vec(),
                },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\
                 Cache-Control: no-store\r\nContent-Length: 1\r\n\r\na",
            ),
            (
                super::Response::TextError {
                    status: super::ErrorStatus::InternalServerError,
                    body: String::from("a\r\n"),
                },
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\
                 Cache-Control: no-store\r\nContent-Length: 3\r\nConnection: close\r\n\r\na\r\n",
            ),
        ] {
            let connection = response.connection(requested, force_close);
            assert_eq!(
                String::from_utf8(response.bytes(connection)).unwrap(),
                expected
            );
        }

        let bad_keep_alive = std::panic::catch_unwind(|| {
            super::Response::BadRequest(super::BadRequestReason::InvalidRequestLine)
                .bytes(super::Connection::KeepAlive)
        });
        assert!(bad_keep_alive.is_err());
        let exact_max = format!(
            "{}\n",
            "a".repeat(super::PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX - 1)
        );
        assert_eq!(exact_max.len(), super::PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX);
        let exact_response = super::Response::payload_too_large(exact_max.clone());
        assert!(
            String::from_utf8(exact_response.bytes(super::Connection::Close))
                .unwrap()
                .ends_with(&format!("\r\n\r\n{exact_max}"))
        );
        let over_max = format!("{}\n", "a".repeat(super::PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX));
        for invalid in [
            "",
            "\n",
            "payload too large",
            "bad\rbody\n",
            "bad\nbody\n",
            over_max.as_str(),
        ] {
            let built = std::panic::catch_unwind(|| {
                super::Response::payload_too_large(String::from(invalid))
            });
            assert!(built.is_err(), "{invalid:?}");
        }
        let max_size_body = super::payload_too_large_body(usize::MAX);
        let max_size_response = super::Response::payload_too_large(max_size_body.clone());
        assert!(
            String::from_utf8(max_size_response.bytes(super::Connection::Close))
                .unwrap()
                .ends_with(&format!("\r\n\r\n{max_size_body}"))
        );
        let bad_text_error = std::panic::catch_unwind(|| {
            super::Response::TextError {
                status: super::ErrorStatus::NotFound,
                body: String::from("missing cr\n"),
            }
            .bytes(super::Connection::Close)
        });
        assert!(bad_text_error.is_err());
    }

    #[test]
    fn header_value_with_a_line_end_is_a_bug() {
        for value in ["a\rb", "a\nb", "a\r\nB: c"] {
            for response in [
                super::Response::Ok {
                    content_type: value,
                    body: String::new(),
                },
                super::Response::Content {
                    content_type: value,
                    cache_control: super::CacheControl::NoStore,
                    body: Vec::new(),
                },
                super::Response::MethodNotAllowed { allow: value },
                super::Response::Unauthorized {
                    authenticate: value,
                },
            ] {
                let written = std::panic::catch_unwind(|| response.bytes(super::Connection::Close));
                assert!(written.is_err(), "{value:?}");
            }
        }
    }

    #[test]
    fn exchange_answers_a_head_and_refuses_a_bad_or_long_one() {
        let fits = format!(
            "GET / HTTP/1.1\r\nA: {}\r\n\r\n",
            "a".repeat(super::HEAD_LENGTH_MAX - 23)
        );
        assert_eq!(fits.len(), 8 * 1024);
        let long = format!(
            "GET / HTTP/1.1\r\nA: {}\r\n\r\n",
            "a".repeat(super::HEAD_LENGTH_MAX - 22)
        );
        let ok = |body: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let bad = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n\
                   Content-Length: 34\r\nConnection: close\r\n\r\n\
                   bad request: invalid request line\n";
        let headers_too_large = "HTTP/1.1 431 Request Header Fields Too Large\r\n\
                                 Content-Type: text/plain\r\nContent-Length: 75\r\n\
                                 Connection: close\r\n\r\n\
                                 request headers too large: request head exceeds maximum size of 8192 bytes\n";
        let not_implemented = "HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain\r\n\
                               Content-Length: 62\r\nConnection: close\r\n\r\n\
                               not implemented: only Transfer-Encoding: chunked is supported\n";
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            for (sent, expected) in [
                (&b"GET /metrics HTTP/1.1\r\n\r\n"[..], ok("GET /metrics")),
                (b"GET /metrics HTTP/1.1\r\n\r\nbody", ok("GET /metrics")),
                (fits.as_bytes(), ok("GET /")),
                (long.as_bytes(), String::from(headers_too_large)),
                (b"GET /metrics\r\n\r\n", String::from(bad)),
                (
                    b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
                    String::from(not_implemented),
                ),
                (b"GET /metrics HTTP/1.1\r\n", String::new()),
                (b"", String::new()),
            ] {
                let received = exchange(&listener, sent).await;
                assert_eq!(received, expected, "{:?}", String::from_utf8_lossy(sent));
            }
        });
    }

    #[test]
    fn bad_request_reasons_and_diagnostic_error_bodies_match_each_failure() {
        use super::BadRequestReason;
        for (reason, expected_body) in [
            (
                BadRequestReason::InvalidRequestLine,
                "bad request: invalid request line\n",
            ),
            (
                BadRequestReason::InvalidMethod,
                "bad request: invalid HTTP method\n",
            ),
            (
                BadRequestReason::InvalidTarget,
                "bad request: invalid request target\n",
            ),
            (
                BadRequestReason::UnsupportedHttpVersion,
                "bad request: unsupported HTTP version; use HTTP/1.0 or HTTP/1.1\n",
            ),
            (
                BadRequestReason::InvalidHeader,
                "bad request: invalid header\n",
            ),
            (
                BadRequestReason::DuplicateAuthorization,
                "bad request: duplicate Authorization header\n",
            ),
            (
                BadRequestReason::InvalidContentLength,
                "bad request: invalid Content-Length header\n",
            ),
            (
                BadRequestReason::DuplicateContentLength,
                "bad request: duplicate Content-Length header\n",
            ),
            (
                BadRequestReason::TransferEncodingRequiresHttp11,
                "bad request: Transfer-Encoding requires HTTP/1.1\n",
            ),
            (
                BadRequestReason::DuplicateTransferEncoding,
                "bad request: duplicate Transfer-Encoding header\n",
            ),
            (
                BadRequestReason::ConflictingFramingHeaders,
                "bad request: conflicting Content-Length and Transfer-Encoding headers\n",
            ),
            (
                BadRequestReason::MalformedChunkedBody,
                "bad request: malformed chunked request body\n",
            ),
        ] {
            let expected = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{expected_body}",
                expected_body.len()
            );
            let actual = String::from_utf8(
                super::Response::BadRequest(reason).bytes(super::Connection::Close),
            )
            .unwrap();
            assert_eq!(actual, expected, "{reason:?}");
        }

        assert_eq!(
            super::request_headers_too_large_body(),
            format!(
                "request headers too large: request head exceeds maximum size of {} bytes\n",
                super::HEAD_LENGTH_MAX
            )
        );

        let secret = "UNTRUSTED_SENTINEL_12345";
        let long_head = format!(
            "GET / HTTP/1.1\r\nX-Secret: {secret}{}\r\n\r\n",
            "a".repeat(super::HEAD_LENGTH_MAX)
        );
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            for (sent, expected_status, expected_body) in [
                (
                    format!("GET /{secret}\r\n\r\n").into_bytes(),
                    "400 Bad Request",
                    "bad request: invalid request line\n",
                ),
                (
                    format!("G({secret} / HTTP/1.1\r\n\r\n").into_bytes(),
                    "400 Bad Request",
                    "bad request: invalid HTTP method\n",
                ),
                (
                    format!("GET /{secret}\x7f HTTP/1.1\r\n\r\n").into_bytes(),
                    "400 Bad Request",
                    "bad request: invalid request target\n",
                ),
                (
                    format!("GET /{secret} HTTP/2\r\n\r\n").into_bytes(),
                    "400 Bad Request",
                    "bad request: unsupported HTTP version; use HTTP/1.0 or HTTP/1.1\n",
                ),
                (
                    format!("GET / HTTP/1.1\r\n{secret}\r\n\r\n").into_bytes(),
                    "400 Bad Request",
                    "bad request: invalid header\n",
                ),
                (
                    format!(
                        "POST / HTTP/1.1\r\nAuthorization: Basic {secret}\r\n\
                         Authorization: Basic other\r\n\r\n"
                    )
                    .into_bytes(),
                    "400 Bad Request",
                    "bad request: duplicate Authorization header\n",
                ),
                (
                    format!("POST / HTTP/1.1\r\nContent-Length: {secret}\r\n\r\n").into_bytes(),
                    "400 Bad Request",
                    "bad request: invalid Content-Length header\n",
                ),
                (
                    b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n".to_vec(),
                    "400 Bad Request",
                    "bad request: duplicate Content-Length header\n",
                ),
                (
                    b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
                    "400 Bad Request",
                    "bad request: Transfer-Encoding requires HTTP/1.1\n",
                ),
                (
                    b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\
                      Transfer-Encoding: chunked\r\n\r\n"
                        .to_vec(),
                    "400 Bad Request",
                    "bad request: duplicate Transfer-Encoding header\n",
                ),
                (
                    b"POST / HTTP/1.1\r\nContent-Length: 1\r\n\
                      Transfer-Encoding: chunked\r\n\r\n"
                        .to_vec(),
                    "400 Bad Request",
                    "bad request: conflicting Content-Length and Transfer-Encoding headers\n",
                ),
                (
                    format!("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{secret}\r\n")
                        .into_bytes(),
                    "400 Bad Request",
                    "bad request: malformed chunked request body\n",
                ),
                (
                    long_head.into_bytes(),
                    "431 Request Header Fields Too Large",
                    "request headers too large: request head exceeds maximum size of 8192 bytes\n",
                ),
                (
                    format!("POST / HTTP/1.1\r\nTransfer-Encoding: {secret}\r\n\r\n").into_bytes(),
                    "501 Not Implemented",
                    "not implemented: only Transfer-Encoding: chunked is supported\n",
                ),
            ] {
                let expected = format!(
                    "HTTP/1.1 {expected_status}\r\nContent-Type: text/plain\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{expected_body}",
                    expected_body.len()
                );
                let received = exchange(&listener, &sent).await;
                assert_eq!(received, expected, "{:?}", String::from_utf8_lossy(&sent));
                assert!(!received.contains(secret), "{received}");
            }
        });
    }

    #[test]
    fn exchange_reads_post_body_and_enforces_body_length_limit() {
        let config = super::Config {
            body_length_max: 8,
            exchange_timeout: super::EXCHANGE_TIMEOUT,
            ..default_config()
        };
        let echo = |request: super::Request<'_>| super::Response::Ok {
            content_type: "text/plain",
            body: format!(
                "{}|{}",
                request.authorization.unwrap_or("-"),
                String::from_utf8_lossy(request.body)
            ),
        };
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let received = exchange_with(
                &listener,
                config,
                echo,
                b"POST / HTTP/1.1\r\nAuthorization: Basic tok\r\nContent-Length: 8\r\n\r\n12345678extra",
            )
            .await;
            assert!(
                received.ends_with("\r\n\r\nBasic tok|12345678"),
                "{received}"
            );

            let too_large = exchange_with(
                &listener,
                config,
                echo,
                b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\n123456789",
            )
            .await;
            assert!(
                too_large.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
                "{too_large}"
            );

            let truncated = exchange_with(
                &listener,
                config,
                echo,
                b"POST / HTTP/1.1\r\nContent-Length: 8\r\n\r\n1234",
            )
            .await;
            assert_eq!(truncated, "");
        });
    }

    #[test]
    fn body_split_across_reads_is_reassembled() {
        block_on(async {
            let mut reader = AsyncReadExt::chain(&b"cd"[..], &b"ef"[..]);
            let mut pending = b"ab".to_vec();
            let body = super::read_body(&mut reader, &mut pending, 6)
                .await
                .unwrap();
            assert_eq!(body, b"abcdef");
            assert!(pending.is_empty());
        });
    }

    fn served<F: Future>(
        clients: impl FnOnce(std::net::SocketAddr) -> F,
    ) -> (F::Output, Vec<super::Failure>) {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let failures = std::cell::RefCell::new(Vec::new());
            let output = {
                let serve = super::serve(listener, answer, |failure| {
                    failures.borrow_mut().push(failure);
                });
                let mut serve = std::pin::pin!(serve);
                let mut clients = std::pin::pin!(clients(address));
                std::future::poll_fn(|context| {
                    if let std::task::Poll::Ready(output) = clients.as_mut().poll(context) {
                        return std::task::Poll::Ready(output);
                    }
                    match serve.as_mut().poll(context) {
                        std::task::Poll::Ready(never) => match never {},
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    }
                })
                .await
            };
            (output, failures.into_inner())
        })
    }

    fn served_busy<F: Future>(
        exchanges_max: usize,
        clients: impl FnOnce(std::net::SocketAddr) -> F,
    ) -> (F::Output, Vec<super::Failure>) {
        served_full(exchanges_max, super::OverflowPolicy::RejectBusy, clients)
    }

    fn served_full<F: Future>(
        exchanges_max: usize,
        overflow_policy: super::OverflowPolicy,
        clients: impl FnOnce(std::net::SocketAddr) -> F,
    ) -> (F::Output, Vec<super::Failure>) {
        let config = super::Config {
            body_length_max: 0,
            exchange_timeout: std::time::Duration::from_secs(20),
            exchanges_max,
            overflow_policy,
        };
        block_on(async {
            let listener = super::listen_with_backlog("127.0.0.1:0".parse().unwrap(), 32).unwrap();
            let address = listener.local_addr().unwrap();
            let failures = std::cell::RefCell::new(Vec::new());
            let serve = super::serve_until(
                listener,
                config,
                answer,
                |failure| -> Result<(), std::convert::Infallible> {
                    failures.borrow_mut().push(failure);
                    Ok(())
                },
                || false,
            );
            let output = match super::unless(clients(address), serve).await {
                Ok(output) => output,
                Err(_) => panic!("the server stopped"),
            };
            (output, failures.take())
        })
    }

    async fn assert_open(client: &mut tokio::net::TcpStream) {
        let wait = std::time::Duration::from_millis(50);
        let read = tokio::time::timeout(wait, client.read(&mut [0; 1])).await;
        assert!(read.is_err(), "{read:?}");
    }

    async fn assert_refused(client: &mut tokio::net::TcpStream) {
        let mut received = String::new();
        client.read_to_string(&mut received).await.unwrap();
        assert!(
            received.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "{received}"
        );
        assert!(
            received.contains(&format!(
                "Retry-After: {}\r\n",
                super::SERVICE_UNAVAILABLE_RETRY_AFTER_SECS
            )),
            "{received}"
        );
        assert!(
            received.ends_with("\r\n\r\ntoo many connections\n"),
            "{received}"
        );
    }

    #[test]
    fn busy_server_refuses_a_new_connection_and_answers_the_ones_it_has() {
        let ((), failures) = served_busy(2, async |address| {
            let mut first = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut second = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut refused = connect_and_send(address, "/refused").await;
            for _ in 0..64 {
                refused.write_all(&[b'a'; 16 * 1024]).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            assert_refused(&mut refused).await;
            assert_open(&mut first).await;
            assert_open(&mut second).await;

            first
                .write_all(b"GET /first HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            assert!(reply_line(&mut first).await.ends_with("\r\n\r\nGET /first"));
            drop(second);
            assert!(scrape(address).await.ends_with("\r\n\r\nGET /"));
            assert_open(&mut first).await;
        });
        assert_eq!(failures, [super::Failure::Busy]);
    }

    #[test]
    fn busy_server_closes_the_oldest_idle_connection_before_it_refuses_one() {
        let ((), failures) = served_busy(3, async |address| {
            let mut silent = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut idle = Vec::new();
            for _ in 0..2 {
                let mut client = connect_and_send(address, "/idle").await;
                assert!(reply_line(&mut client).await.ends_with("\r\n\r\nGET /idle"));
                idle.push(client);
            }
            let mut third = tokio::net::TcpStream::connect(address).await.unwrap();
            assert_eq!(reply_line(&mut idle[0]).await, "");
            assert_open(&mut idle[1]).await;
            idle[1].write_all(b"GET /started ").await.unwrap();
            assert_open(&mut idle[1]).await;

            let mut refused = tokio::net::TcpStream::connect(address).await.unwrap();
            assert_refused(&mut refused).await;
            for client in [&mut silent, &mut idle[1], &mut third] {
                assert_open(client).await;
            }
        });
        assert_eq!(failures, [super::Failure::Busy]);
    }

    #[test]
    fn full_refusals_hold_new_connections_until_a_refusal_or_an_exchange_ends() {
        for exchange_ends in [false, true] {
            let ((), failures) = served_busy(1, async |address| {
                let start = std::time::Instant::now();
                let active = tokio::net::TcpStream::connect(address).await.unwrap();
                let mut refused = Vec::new();
                for _ in 0..super::REFUSALS_MAX {
                    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
                    assert_refused(&mut client).await;
                    refused.push(client);
                }
                let mut held = connect_and_send(address, "/held").await;
                assert_open(&mut held).await;
                if exchange_ends {
                    drop(active);
                    assert!(reply_line(&mut held).await.ends_with("\r\n\r\nGET /held"));
                    assert!(start.elapsed() < super::REFUSAL_TIMEOUT);
                } else {
                    assert_refused(&mut held).await;
                    assert!(start.elapsed() >= super::REFUSAL_TIMEOUT);
                }
            });
            let refused_count = super::REFUSALS_MAX + usize::from(!exchange_ends);
            assert_eq!(failures, vec![super::Failure::Busy; refused_count]);
        }
    }

    async fn scrape(address: std::net::SocketAddr) -> String {
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut received = String::new();
        client.read_to_string(&mut received).await.unwrap();
        received
    }

    #[test]
    fn serve_answers_a_head_while_a_connection_has_none_and_counts_its_timeout_and_a_reset() {
        let ((received, answered, idle_end), failures) = served(async |address| {
            let start = std::time::Instant::now();
            let mut idle = tokio::net::TcpStream::connect(address).await.unwrap();
            let reset = tokio::net::TcpStream::connect(address).await.unwrap();
            reset.set_zero_linger().unwrap();
            drop(reset);
            let received = scrape(address).await;
            let answered = start.elapsed();
            let read = idle.read(&mut [0; 1]).await.unwrap();
            assert_eq!(read, 0);
            (received, answered, start.elapsed())
        });
        assert!(received.starts_with("HTTP/1.1 200 OK\r\n"), "{received}");
        assert!(received.ends_with("\r\n\r\nGET /"), "{received}");
        assert!(answered < super::EXCHANGE_TIMEOUT / 2, "{answered:?}");
        assert!(idle_end >= super::EXCHANGE_TIMEOUT, "{idle_end:?}");
        assert_eq!(failures, [super::Failure::Io, super::Failure::Timeout]);
    }

    #[test]
    fn serve_until_finishes_writing_stop_reply_before_returning() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let stopped = std::cell::Cell::new(false);
            let config = super::Config {
                body_length_max: 64,
                exchange_timeout: super::EXCHANGE_TIMEOUT,
                ..default_config()
            };
            let serve = super::serve_until(
                listener,
                config,
                |request| {
                    if request.target == "/stop" {
                        stopped.set(true);
                    }
                    super::Response::Ok {
                        content_type: "text/plain",
                        body: String::from("bye"),
                    }
                },
                |_| Ok::<(), ()>(()),
                || stopped.get(),
            );
            let client = async {
                let _idle = tokio::net::TcpStream::connect(address).await.unwrap();
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                stream
                    .write_all(b"POST /stop HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).await.unwrap();
                response
            };
            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let mut serve_done = false;
            let mut reply = None;
            std::future::poll_fn(|context| {
                if reply.is_none()
                    && let std::task::Poll::Ready(text) = client.as_mut().poll(context)
                {
                    reply = Some(text);
                }
                if !serve_done && let std::task::Poll::Ready(result) = serve.as_mut().poll(context)
                {
                    result.unwrap();
                    serve_done = true;
                }
                if serve_done && reply.is_some() {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            assert!(stopped.get());
            let reply = reply.unwrap();
            assert!(reply.contains("Connection: close\r\n"), "{reply}");
            assert!(reply.ends_with("\r\n\r\nbye"), "{reply}");
        });
    }

    #[test]
    fn serve_until_does_not_abort_stop_reply_when_another_connection_finishes_first() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let stopped = std::cell::Cell::new(false);
            let large_reply = "x".repeat(4 * 1024 * 1024);
            let config = super::Config {
                body_length_max: 64,
                exchange_timeout: std::time::Duration::from_secs(5),
                ..default_config()
            };
            let serve = super::serve_until(
                listener,
                config,
                |request| {
                    if request.target == "/stop" {
                        stopped.set(true);
                        return super::Response::Ok {
                            content_type: "text/plain",
                            body: large_reply.clone(),
                        };
                    }
                    super::Response::Ok {
                        content_type: "text/plain",
                        body: String::from("ok"),
                    }
                },
                |_| Ok::<(), ()>(()),
                || stopped.get(),
            );
            let client = async {
                let mut stop_stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let mut other_stream = tokio::net::TcpStream::connect(address).await.unwrap();
                stop_stream
                    .write_all(b"POST /stop HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                other_stream
                    .write_all(
                        b"POST /other HTTP/1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut other_reply = String::new();
                other_stream.read_to_string(&mut other_reply).await.unwrap();
                let mut stop_reply = String::new();
                stop_stream.read_to_string(&mut stop_reply).await.unwrap();
                (other_reply, stop_reply)
            };
            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let mut serve_done = false;
            let mut replies = None;
            std::future::poll_fn(|context| {
                if replies.is_none()
                    && let std::task::Poll::Ready(pair) = client.as_mut().poll(context)
                {
                    replies = Some(pair);
                }
                if !serve_done && let std::task::Poll::Ready(result) = serve.as_mut().poll(context)
                {
                    result.unwrap();
                    serve_done = true;
                }
                if serve_done && replies.is_some() {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            let (other_reply, stop_reply) = replies.unwrap();
            assert!(other_reply.ends_with("\r\n\r\nok"), "{other_reply}");
            assert!(stop_reply.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(stop_reply.contains("Connection: close\r\n"));
            assert_eq!(
                stop_reply.split_once("\r\n\r\n").unwrap().1.len(),
                4 * 1024 * 1024
            );
        });
    }

    #[test]
    fn connection_with_as_many_newer_ones_as_the_maximum_is_evicted_for_the_newest() {
        for (idle_count, evicted) in [
            (super::EXCHANGES_MAX - 1, false),
            (super::EXCHANGES_MAX, true),
        ] {
            let ((received, oldest_end), failures) = served(async |address| {
                let mut idle = Vec::new();
                for _ in 0..idle_count {
                    idle.push(tokio::net::TcpStream::connect(address).await.unwrap());
                }
                let received = scrape(address).await;
                let wait = super::EXCHANGE_TIMEOUT / 10;
                let oldest_end = tokio::time::timeout(wait, idle[0].read(&mut [0; 1])).await;
                (received, oldest_end.map(Result::unwrap))
            });
            assert!(
                received.ends_with("\r\n\r\nGET /"),
                "{idle_count}: {received}"
            );
            assert_eq!(oldest_end.is_ok(), evicted, "{idle_count}: {oldest_end:?}");
            if evicted {
                assert_eq!(oldest_end, Ok(0), "{idle_count}");
                assert_eq!(failures, [super::Failure::Evicted], "{idle_count}");
            } else {
                assert_eq!(failures, [], "{idle_count}");
            }
        }
    }

    async fn connect_idle(address: std::net::SocketAddr) -> tokio::net::TcpStream {
        let mut client = connect_and_send(address, "/idle").await;
        assert!(reply_line(&mut client).await.ends_with("\r\n\r\nGET /idle"));
        client
    }

    async fn connect_silent(
        address: std::net::SocketAddr,
        count: usize,
    ) -> Vec<tokio::net::TcpStream> {
        let mut clients = Vec::new();
        for _ in 0..count {
            clients.push(tokio::net::TcpStream::connect(address).await.unwrap());
        }
        clients
    }

    #[test]
    fn full_server_closes_a_newer_idle_connection_and_answers_the_oldest_active_one() {
        let policy = super::OverflowPolicy::EvictOldest;
        let ((), failures) = served_full(super::EXCHANGES_MAX, policy, async |address| {
            let mut oldest = tokio::net::TcpStream::connect(address).await.unwrap();
            oldest.write_all(b"GET /oldest ").await.unwrap();
            let mut silent = connect_silent(address, super::EXCHANGES_MAX - 2).await;
            let mut idle = connect_idle(address).await;

            assert!(scrape(address).await.ends_with("\r\n\r\nGET /"));
            assert_eq!(reply_line(&mut idle).await, "");
            assert_open(&mut silent[0]).await;
            oldest.write_all(b"HTTP/1.1\r\n\r\n").await.unwrap();
            assert!(
                reply_line(&mut oldest)
                    .await
                    .ends_with("\r\n\r\nGET /oldest")
            );
        });
        assert_eq!(failures, []);
    }

    #[test]
    fn full_server_closes_idle_connections_from_the_oldest_to_the_newest() {
        let policy = super::OverflowPolicy::EvictOldest;
        let ((), failures) = served_full(super::EXCHANGES_MAX, policy, async |address| {
            let first = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut older = connect_idle(address).await;
            drop(first);
            let mut newer = connect_idle(address).await;
            older
                .write_all(b"GET /again HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            assert!(reply_line(&mut older).await.ends_with("\r\n\r\nGET /again"));
            let mut silent = connect_silent(address, super::EXCHANGES_MAX - 2).await;
            assert_open(&mut older).await;

            silent.extend(connect_silent(address, 1).await);
            assert_eq!(reply_line(&mut older).await, "");
            assert_open(&mut newer).await;

            silent.extend(connect_silent(address, 1).await);
            assert_eq!(reply_line(&mut newer).await, "");
            assert_open(&mut silent[0]).await;
        });
        assert_eq!(failures, []);
    }

    #[test]
    fn full_server_with_no_idle_connection_evicts_the_oldest_active_one() {
        let policy = super::OverflowPolicy::EvictOldest;
        let ((), failures) = served_full(super::EXCHANGES_MAX, policy, async |address| {
            let mut oldest = connect_idle(address).await;
            oldest.write_all(b"GET /started ").await.unwrap();
            let mut silent = connect_silent(address, super::EXCHANGES_MAX - 1).await;
            assert_open(&mut oldest).await;

            assert!(scrape(address).await.ends_with("\r\n\r\nGET /"));
            assert_eq!(reply_line(&mut oldest).await, "");
            for client in &mut silent {
                assert_open(client).await;
            }
        });
        assert_eq!(failures, [super::Failure::Evicted]);
    }

    #[test]
    fn head_end_over_two_reads_is_found() {
        let head = b"GET / HTTP/1.1\r\n\r\n";
        block_on(async {
            for split in 1..super::HEAD_END.len() {
                let (first, second) = head.split_at(head.len() - split);
                let mut reader = AsyncReadExt::chain(first, second);
                let mut pending = Vec::new();
                let phase = std::cell::Cell::new(super::ExchangePhase::Idle);
                let read = super::read_head(&mut reader, &mut pending, &phase)
                    .await
                    .unwrap();
                assert_eq!(read, head, "{split}");
                assert!(pending.is_empty(), "{split}");
                assert_eq!(phase.get(), super::ExchangePhase::Active, "{split}");
            }
        });
    }

    #[test]
    fn read_head_consumes_pending_bytes_before_reading_stream() {
        block_on(async {
            let mut empty = &b""[..];
            let mut pending = b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n".to_vec();
            let phase = std::cell::Cell::new(super::ExchangePhase::Idle);
            let first = super::read_head(&mut empty, &mut pending, &phase)
                .await
                .unwrap();
            assert_eq!(first, b"GET /a HTTP/1.1\r\n\r\n");
            assert_eq!(pending, b"GET /b HTTP/1.1\r\n\r\n");
            assert_eq!(phase.get(), super::ExchangePhase::Active);

            phase.set(super::ExchangePhase::Idle);
            let second = super::read_head(&mut empty, &mut pending, &phase)
                .await
                .unwrap();
            assert_eq!(second, b"GET /b HTTP/1.1\r\n\r\n");
            assert!(pending.is_empty());
            assert_eq!(phase.get(), super::ExchangePhase::Active);

            let mut rest = &b"HTTP/1.1\r\n\r\ntail"[..];
            let mut partial = b"GET /part ".to_vec();
            phase.set(super::ExchangePhase::Idle);
            let combined = super::read_head(&mut rest, &mut partial, &phase)
                .await
                .unwrap();
            assert_eq!(combined, b"GET /part HTTP/1.1\r\n\r\n");
            assert_eq!(partial, b"tail");
            assert_eq!(phase.get(), super::ExchangePhase::Active);

            let mut oversized = vec![b'a'; super::HEAD_LENGTH_MAX];
            phase.set(super::ExchangePhase::Idle);
            let too_long = super::read_head(&mut empty, &mut oversized, &phase).await;
            assert!(matches!(too_long, Err(super::HeadError::TooLong)));
            assert_eq!(phase.get(), super::ExchangePhase::Active);
        });
    }

    #[test]
    fn wrap_around_reuses_free_slots_without_evicting_active_connection() {
        let ((slow_still_open, oldest_evicted, newer_still_open), failures) =
            served(async |address| {
                let mut slow = tokio::net::TcpStream::connect(address).await.unwrap();
                for _ in 0..(super::EXCHANGES_MAX * 2) {
                    let reply = scrape(address).await;
                    assert!(reply.ends_with("\r\n\r\nGET /"), "{reply}");
                }
                let wait = super::EXCHANGE_TIMEOUT / 10;
                let slow_still_open = tokio::time::timeout(wait, slow.read(&mut [0; 1]))
                    .await
                    .is_err();

                let mut others = Vec::new();
                for _ in 0..(super::EXCHANGES_MAX - 1) {
                    others.push(tokio::net::TcpStream::connect(address).await.unwrap());
                }
                let reply = scrape(address).await;
                assert!(reply.ends_with("\r\n\r\nGET /"), "{reply}");
                let oldest_evicted = tokio::time::timeout(wait, slow.read(&mut [0; 1]))
                    .await
                    .map(Result::unwrap);
                let newer_still_open = tokio::time::timeout(wait, others[0].read(&mut [0; 1]))
                    .await
                    .is_err();
                (slow_still_open, oldest_evicted, newer_still_open)
            });
        assert!(slow_still_open);
        assert_eq!(oldest_evicted, Ok(0));
        assert!(newer_still_open);
        assert_eq!(failures, [super::Failure::Evicted]);
    }

    #[test]
    fn expect_100_continue_writes_interim_response_only_when_appropriate() {
        let config = super::Config {
            body_length_max: 8,
            exchange_timeout: super::EXCHANGE_TIMEOUT,
            ..default_config()
        };
        let echo = |request: super::Request<'_>| super::Response::Ok {
            content_type: "text/plain",
            body: String::from_utf8_lossy(request.body).into_owned(),
        };
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();

            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (mut server, peer) = listener.accept().await.unwrap();
            let echo_async = async |request: super::Request<'_>| {
                Ok::<_, std::convert::Infallible>(super::Answer::Reply(echo(request)))
            };
            let phase = std::cell::Cell::new(super::ExchangePhase::Active);
            let check_head = |_: super::RequestHead<'_>| {
                Ok::<_, std::convert::Infallible>(super::HeadDecision::ReadBody(
                    config.body_length_max,
                ))
            };
            let server_task = super::exchange(
                &mut server,
                peer,
                config,
                &check_head,
                &echo_async,
                || false,
                &phase,
            );
            let client_task = async {
                client
                    .write_all(
                        b"POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut interim = [0_u8; 25];
                client.read_exact(&mut interim).await.unwrap();
                assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
                client.write_all(b"hello").await.unwrap();
                let mut final_reply = String::new();
                client.read_to_string(&mut final_reply).await.unwrap();
                final_reply
            };
            let mut server_task = std::pin::pin!(server_task);
            let mut client_task = std::pin::pin!(client_task);
            let mut server_done = false;
            let mut reply = None;
            std::future::poll_fn(|context| {
                if reply.is_none()
                    && let std::task::Poll::Ready(text) = client_task.as_mut().poll(context)
                {
                    reply = Some(text);
                }
                if !server_done
                    && let std::task::Poll::Ready(result) = server_task.as_mut().poll(context)
                {
                    result.unwrap();
                    server_done = true;
                }
                if server_done && reply.is_some() {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            let reply = reply.unwrap();
            assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
            assert!(reply.ends_with("\r\n\r\nhello"), "{reply}");

            let with_leftover = exchange_with(
                &listener,
                config,
                echo,
                b"POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\
                  Connection: close\r\n\r\nhello",
            )
            .await;
            assert!(!with_leftover.contains("100 Continue"), "{with_leftover}");
            assert!(
                with_leftover.starts_with("HTTP/1.1 200 OK\r\n"),
                "{with_leftover}"
            );
            assert!(with_leftover.ends_with("\r\n\r\nhello"), "{with_leftover}");

            let too_large = exchange_with(
                &listener,
                config,
                echo,
                b"POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\n",
            )
            .await;
            assert!(!too_large.contains("100 Continue"), "{too_large}");
            assert!(
                too_large.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
                "{too_large}"
            );
            assert!(
                too_large.ends_with(
                    "\r\n\r\npayload too large: request body exceeds maximum size of 8 bytes\n"
                ),
                "{too_large}"
            );

            let http10 = exchange_with(
                &listener,
                config,
                echo,
                b"POST / HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi",
            )
            .await;
            assert!(!http10.contains("100 Continue"), "{http10}");
            assert!(http10.contains("Connection: close\r\n"), "{http10}");
            assert!(http10.ends_with("\r\n\r\nhi"), "{http10}");

            let zero_length = exchange_with(
                &listener,
                config,
                echo,
                b"POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\
                  Connection: close\r\n\r\n",
            )
            .await;
            assert!(!zero_length.contains("100 Continue"), "{zero_length}");
            assert!(
                zero_length.starts_with("HTTP/1.1 200 OK\r\n"),
                "{zero_length}"
            );
        });
    }

    #[test]
    fn keep_alive_serves_multiple_requests_and_bounds_idle_wait() {
        let config = super::Config {
            body_length_max: 64,
            exchange_timeout: std::time::Duration::from_millis(150),
            ..default_config()
        };
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let failures = std::cell::RefCell::new(Vec::new());
            {
                let serve = super::serve_until(
                    listener,
                    config,
                    answer,
                    |failure| {
                        failures.borrow_mut().push(failure);
                        Ok::<(), ()>(())
                    },
                    || false,
                );
                let client = async {
                    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    stream
                        .write_all(b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .await
                        .unwrap();
                    let expected_first = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\n\
                         GET /first";
                    let mut first = vec![0_u8; expected_first.len()];
                    stream.read_exact(&mut first).await.unwrap();
                    assert_eq!(String::from_utf8(first).unwrap(), expected_first);

                    stream
                        .write_all(
                            b"GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                    let mut second = String::new();
                    stream.read_to_string(&mut second).await.unwrap();
                    assert_eq!(
                        second,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\
                         Connection: close\r\n\r\nGET /second"
                    );

                    let mut idle = tokio::net::TcpStream::connect(address).await.unwrap();
                    idle.write_all(b"GET /idle HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .await
                        .unwrap();
                    let expected_idle = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\n\
                         GET /idle";
                    let mut idle_reply = vec![0_u8; expected_idle.len()];
                    idle.read_exact(&mut idle_reply).await.unwrap();
                    assert_eq!(String::from_utf8(idle_reply).unwrap(), expected_idle);
                    let start = std::time::Instant::now();
                    let eof = idle.read(&mut [0; 1]).await.unwrap();
                    assert_eq!(eof, 0);
                    assert!(start.elapsed() >= config.exchange_timeout);
                    assert_eq!(*failures.borrow(), []);

                    let mut partial = tokio::net::TcpStream::connect(address).await.unwrap();
                    partial
                        .write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .await
                        .unwrap();
                    let expected_ok = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\n\
                         GET /ok";
                    let mut ok_reply = vec![0_u8; expected_ok.len()];
                    partial.read_exact(&mut ok_reply).await.unwrap();
                    assert_eq!(String::from_utf8(ok_reply).unwrap(), expected_ok);
                    partial.write_all(b"GET /stalled ").await.unwrap();
                    let partial_eof = partial.read(&mut [0; 1]).await.unwrap();
                    assert_eq!(partial_eof, 0);
                };
                let mut serve = std::pin::pin!(serve);
                let mut client = std::pin::pin!(client);
                std::future::poll_fn(|context| {
                    if client.as_mut().poll(context).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                    let _ = serve.as_mut().poll(context);
                    std::task::Poll::Pending
                })
                .await;
            }
            assert_eq!(failures.into_inner(), [super::Failure::Timeout]);
        });
    }

    #[test]
    fn http10_keep_alive_sends_keep_alive_header_and_reuses_connection() {
        let ((first, second), failures) = served(async |address| {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream
                .write_all(b"GET /first HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
                .await
                .unwrap();
            let expected_first = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\
                 Connection: keep-alive\r\n\r\nGET /first";
            let mut first = vec![0_u8; expected_first.len()];
            stream.read_exact(&mut first).await.unwrap();
            let first = String::from_utf8(first).unwrap();

            stream
                .write_all(b"GET /second HTTP/1.0\r\n\r\n")
                .await
                .unwrap();
            let mut second = String::new();
            stream.read_to_string(&mut second).await.unwrap();
            (first, second)
        });
        assert_eq!(
            first,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\
             Connection: keep-alive\r\n\r\nGET /first"
        );
        assert_eq!(
            second,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\
             Connection: close\r\n\r\nGET /second"
        );
        assert_eq!(failures, []);
    }

    #[test]
    fn keep_alive_closes_after_connection_requests_max() {
        let (last_reply, failures) = served(async |address| {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let expected_keep_alive =
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nGET /a";
            let mut reply = vec![0_u8; expected_keep_alive.len()];
            for _ in 0..(super::CONNECTION_REQUESTS_MAX - 1) {
                stream
                    .write_all(b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .await
                    .unwrap();
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(String::from_utf8_lossy(&reply), expected_keep_alive);
            }
            stream
                .write_all(b"GET /last HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let mut last_reply = String::new();
            stream.read_to_string(&mut last_reply).await.unwrap();
            last_reply
        });
        assert_eq!(
            last_reply,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\
             Connection: close\r\n\r\nGET /last"
        );
        assert_eq!(failures, []);
    }

    #[test]
    fn serve_until_propagates_failure_callback_errors() {
        let config = super::Config {
            body_length_max: 64,
            exchange_timeout: std::time::Duration::from_millis(80),
            ..default_config()
        };
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let serve = super::serve_until(listener, config, answer, Err, || false);
            let client = async {
                let reset = tokio::net::TcpStream::connect(address).await.unwrap();
                reset.set_zero_linger().unwrap();
                drop(reset);
            };
            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let mut client_done = false;
            let io_error = std::future::poll_fn(|context| {
                if !client_done && client.as_mut().poll(context).is_ready() {
                    client_done = true;
                }
                serve.as_mut().poll(context)
            })
            .await;
            assert_eq!(io_error, Err(super::Failure::Io));

            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let serve = super::serve_until(listener, config, answer, Err, || false);
            let client = async {
                let mut streams = Vec::new();
                for _ in 0..=super::EXCHANGES_MAX {
                    streams.push(tokio::net::TcpStream::connect(address).await.unwrap());
                }
                std::future::pending::<()>().await;
                drop(streams);
            };
            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let evicted_error = std::future::poll_fn(|context| {
                let _ = client.as_mut().poll(context);
                serve.as_mut().poll(context)
            })
            .await;
            assert_eq!(evicted_error, Err(super::Failure::Evicted));

            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let serve = super::serve_until(listener, config, answer, Err, || false);
            let client = async {
                let _idle = tokio::net::TcpStream::connect(address).await.unwrap();
                std::future::pending::<()>().await;
            };
            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let timeout_error = std::future::poll_fn(|context| {
                let _ = client.as_mut().poll(context);
                serve.as_mut().poll(context)
            })
            .await;
            assert_eq!(timeout_error, Err(super::Failure::Timeout));
        });
    }

    #[test]
    fn serve_until_reaps_closed_slot_before_evicting_and_accepts_burst() {
        let ((oldest_still_open, reply), failures) = served(async |address| {
            let mut idle = Vec::new();
            for _ in 0..super::EXCHANGES_MAX {
                idle.push(tokio::net::TcpStream::connect(address).await.unwrap());
            }
            drop(idle.pop());
            let reply = scrape(address).await;
            let wait = super::EXCHANGE_TIMEOUT / 10;
            let oldest_still_open = tokio::time::timeout(wait, idle[0].read(&mut [0; 1]))
                .await
                .is_err();
            (oldest_still_open, reply)
        });
        assert!(oldest_still_open);
        assert!(reply.ends_with("\r\n\r\nGET /"), "{reply}");
        assert_eq!(failures, []);

        let (burst_reply, burst_failures) = served(async |address| {
            let mut burst = Vec::new();
            for _ in 0..(super::EXCHANGES_MAX + 2) {
                burst.push(tokio::net::TcpStream::connect(address).await.unwrap());
            }
            let reply = scrape(address).await;
            drop(burst);
            reply
        });
        assert!(burst_reply.ends_with("\r\n\r\nGET /"), "{burst_reply}");
        assert_eq!(
            burst_failures,
            [
                super::Failure::Evicted,
                super::Failure::Evicted,
                super::Failure::Evicted,
            ]
        );
    }

    async fn connect_and_send(address: std::net::SocketAddr, head: &str) -> tokio::net::TcpStream {
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(format!("GET {head} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        client
    }

    async fn reply_line(client: &mut tokio::net::TcpStream) -> String {
        let mut received = vec![0; 1024];
        let length = client.read(&mut received).await.unwrap();
        String::from(String::from_utf8_lossy(&received[..length]).trim_end())
    }

    #[test]
    fn a_wait_discards_a_bounded_number_of_reads_from_its_client() {
        block_on(async {
            let below = vec![0; (super::DRAIN_READS_MAX - 1) * super::DRAIN_LENGTH];
            assert!(
                super::read_until_closed(&mut &below[..], super::DRAIN_READS_MAX)
                    .await
                    .is_ok()
            );
            let mut flood = tokio::io::repeat(0);
            let error = super::read_until_closed(&mut flood, super::DRAIN_READS_MAX)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn waits_outlive_the_exchange_timeout_and_every_other_connection_until_the_stop() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let config = super::Config {
                body_length_max: 0,
                exchange_timeout: std::time::Duration::from_millis(200),
                ..default_config()
            };
            let permits = tokio::sync::Semaphore::new(super::WAITS_MAX);
            let stop = tokio::sync::watch::Sender::new(false);
            let failures = std::cell::RefCell::new(Vec::new());
            let ok = |body: &str| super::Response::Ok {
                content_type: "text/plain",
                body: String::from(body),
            };
            let serve = super::serve_until_async(
                listener,
                config,
                |_| true,
                |_| Ok(()),
                |_| Ok(super::HeadDecision::ReadBody(0)),
                async |request| {
                    Ok(match request.target {
                        "/wait" => {
                            let mut stopped = stop.subscribe();
                            super::Answer::Wait(super::Wait {
                                permit: permits.try_acquire().unwrap(),
                                reply: Box::pin(async move {
                                    stopped.wait_for(|stopped| *stopped).await.unwrap();
                                    ok("waited")
                                }),
                            })
                        }
                        "/stop" => {
                            stop.send_replace(true);
                            ok("stopped").into()
                        }
                        _ => ok("short").into(),
                    })
                },
                |failure| -> Result<(), std::convert::Infallible> {
                    failures.borrow_mut().push(failure);
                    Ok(())
                },
                || *stop.borrow(),
            );
            let available = async |count: usize| {
                while permits.available_permits() != count {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            };
            let clients = async {
                let mut waiting = Vec::new();
                for _ in 0..super::WAITS_MAX {
                    waiting.push(connect_and_send(address, "/wait").await);
                }
                available(0).await;

                let mut idle = Vec::new();
                for _ in 0..=super::EXCHANGES_MAX {
                    let mut client = connect_and_send(address, "/short").await;
                    assert!(reply_line(&mut client).await.ends_with("\r\n\r\nshort"));
                    idle.push(client);
                }
                assert_eq!(*failures.borrow(), []);
                assert_eq!(reply_line(&mut idle[0]).await, "");
                tokio::time::sleep(2 * config.exchange_timeout).await;
                assert_eq!(permits.available_permits(), 0);

                waiting[1].write_all(b"\r\nmore").await.unwrap();
                drop(waiting.remove(0));
                available(1).await;
                waiting.push(connect_and_send(address, "/wait").await);
                available(0).await;

                let mut stopper = connect_and_send(address, "/stop").await;
                assert!(reply_line(&mut stopper).await.ends_with("\r\n\r\nstopped"));
                for mut client in waiting {
                    let mut reply = String::new();
                    client.read_to_string(&mut reply).await.unwrap();
                    assert!(reply.contains("\r\nConnection: close\r\n"), "{reply}");
                    assert!(reply.ends_with("\r\n\r\nwaited"), "{reply}");
                }
            };
            let mut serve = std::pin::pin!(serve);
            let both = async {
                let mut clients = std::pin::pin!(clients);
                match super::unless(clients.as_mut(), serve.as_mut()).await {
                    Ok(()) => serve.await,
                    Err(served) => {
                        clients.await;
                        served
                    }
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(20), both)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(permits.available_permits(), super::WAITS_MAX);
            assert_eq!(*failures.borrow(), []);
        });
    }

    #[test]
    fn serve_until_async_awaits_handler_and_flushes_stop_reply() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let stop = std::cell::Cell::new(false);
            let config = super::Config {
                body_length_max: 64,
                exchange_timeout: super::EXCHANGE_TIMEOUT,
                ..default_config()
            };
            let serve = super::serve_until_async(
                listener,
                config,
                |_| true,
                |_| Ok(()),
                |_| Ok(super::HeadDecision::ReadBody(config.body_length_max)),
                async |request| {
                    tokio::task::yield_now().await;
                    if request.target == "/stop" {
                        stop.set(true);
                    }
                    Ok(super::Answer::Reply(super::Response::Ok {
                        content_type: "text/plain",
                        body: format!("async {}", request.target),
                    }))
                },
                |failure| -> Result<(), super::Failure> { Err(failure) },
                || stop.get(),
            );
            let client = async {
                let mut normal = tokio::net::TcpStream::connect(address).await.unwrap();
                normal
                    .write_all(b"GET /ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let mut normal_reply = String::new();
                normal.read_to_string(&mut normal_reply).await.unwrap();

                let mut stopper = tokio::net::TcpStream::connect(address).await.unwrap();
                stopper
                    .write_all(
                        b"GET /stop HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut stop_reply = String::new();
                stopper.read_to_string(&mut stop_reply).await.unwrap();
                (normal_reply, stop_reply)
            };
            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let mut serve_result = None;
            let mut replies = None;
            std::future::poll_fn(|context| {
                if serve_result.is_none()
                    && let std::task::Poll::Ready(done) = serve.as_mut().poll(context)
                {
                    serve_result = Some(done);
                }
                if replies.is_none()
                    && let std::task::Poll::Ready(done) = client.as_mut().poll(context)
                {
                    replies = Some(done);
                }
                if serve_result.is_some() && replies.is_some() {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            assert_eq!(serve_result, Some(Ok(())));
            let (normal_reply, stop_reply) = replies.unwrap();
            assert!(
                normal_reply.ends_with("\r\n\r\nasync /ok"),
                "{normal_reply}"
            );
            assert!(stop_reply.contains("Connection: close\r\n"), "{stop_reply}");
            assert!(stop_reply.ends_with("\r\n\r\nasync /stop"), "{stop_reply}");
        });
    }

    #[test]
    fn write_response_batches_headers_and_body_and_resumes_short_writes() {
        #[derive(Default)]
        struct RecordingWriter {
            bytes: Vec<u8>,
            writes: usize,
            first_write_limit: Option<usize>,
            shutdowns: usize,
        }

        impl tokio::io::AsyncWrite for RecordingWriter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<Result<usize, std::io::Error>> {
                self.writes += 1;
                self.bytes.extend_from_slice(buf);
                std::task::Poll::Ready(Ok(buf.len()))
            }

            fn poll_write_vectored(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buffers: &[std::io::IoSlice<'_>],
            ) -> std::task::Poll<Result<usize, std::io::Error>> {
                if self.writes == 0 {
                    assert_eq!(buffers.len(), 2);
                    assert!(buffers[0].ends_with(b"\r\n\r\n"));
                    assert!(!buffers[1].is_empty());
                }
                self.writes += 1;
                let limit = self.first_write_limit.take().unwrap_or(usize::MAX);
                let mut written = 0;
                for buffer in buffers {
                    let count = buffer.len().min(limit - written);
                    self.bytes.extend_from_slice(&buffer[..count]);
                    written += count;
                }
                std::task::Poll::Ready(Ok(written))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), std::io::Error>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Result<(), std::io::Error>> {
                self.shutdowns += 1;
                std::task::Poll::Ready(Ok(()))
            }
        }

        block_on(async {
            for (response, connection, expect_shutdown) in [
                (super::Response::NoContent, super::Connection::KeepAlive, 0),
                (
                    super::Response::Unauthorized {
                        authenticate: "Basic realm=\"jsonrpc\"",
                    },
                    super::Connection::Close,
                    1,
                ),
                (super::Response::NotFound, super::Connection::Close, 1),
                (
                    super::Response::MethodNotAllowed { allow: "POST" },
                    super::Connection::Close,
                    1,
                ),
                (
                    super::Response::Ok {
                        content_type: "application/json",
                        body: String::new(),
                    },
                    super::Connection::KeepAlive,
                    0,
                ),
            ] {
                let (head, body) = response.parts(connection);
                assert!(body.is_empty());
                assert_eq!(head, response.bytes(connection));

                let mut writer = RecordingWriter::default();
                super::write_response(&mut writer, &response, connection)
                    .await
                    .unwrap();
                assert_eq!(writer.writes, 1);
                assert_eq!(writer.bytes, head);
                assert_eq!(writer.shutdowns, expect_shutdown);
            }

            let response = super::Response::Ok {
                content_type: "application/json",
                body: "a".repeat(256 * 1024),
            };
            let connection = super::Connection::Close;
            let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: 262144\r\nConnection: close\r\n\r\n";
            let mut expected = head.to_vec();
            expected.resize(head.len() + 256 * 1024, b'a');
            for limit in [
                1,
                head.len() - 1,
                head.len(),
                head.len() + 1,
                expected.len() - 1,
                expected.len(),
            ] {
                let mut writer = RecordingWriter {
                    first_write_limit: Some(limit),
                    ..RecordingWriter::default()
                };
                super::write_response(&mut writer, &response, connection)
                    .await
                    .unwrap();
                assert_eq!(writer.bytes, expected);
                assert_eq!(writer.writes, if limit == expected.len() { 1 } else { 2 });
                assert_eq!(writer.shutdowns, 1);
            }

            let mut persistent = RecordingWriter::default();
            super::write_response(&mut persistent, &response, super::Connection::KeepAlive)
                .await
                .unwrap();
            assert_eq!(persistent.writes, 1);
            assert_eq!(persistent.shutdowns, 0);
            assert_eq!(
                persistent.bytes,
                response.bytes(super::Connection::KeepAlive)
            );

            let mut stalled = RecordingWriter {
                first_write_limit: Some(0),
                ..RecordingWriter::default()
            };
            let error = super::write_response(&mut stalled, &response, connection)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::WriteZero);
            assert_eq!(stalled.shutdowns, 0);
        });
    }

    #[test]
    fn head_guard_rejects_before_continue_or_body_read() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let answered = std::cell::Cell::new(0usize);
            let config = super::Config {
                body_length_max: 64,
                exchange_timeout: super::EXCHANGE_TIMEOUT,
                ..default_config()
            };
            let serve = super::serve_until_async(
                listener,
                config,
                |_| true,
                |_| Ok(()),
                |head| {
                    Ok(if head.target != "/" {
                        super::HeadDecision::Respond(super::Response::NotFound)
                    } else if head.method != "POST" {
                        super::HeadDecision::Respond(super::Response::MethodNotAllowed {
                            allow: "POST",
                        })
                    } else if head.authorization != Some("Basic b2s=") {
                        super::HeadDecision::Respond(super::Response::Unauthorized {
                            authenticate: "Basic realm=\"jsonrpc\"",
                        })
                    } else {
                        super::HeadDecision::ReadBody(config.body_length_max)
                    })
                },
                async |request| {
                    answered.set(answered.get() + 1);
                    Ok(super::Answer::Reply(super::Response::Ok {
                        content_type: "text/plain",
                        body: format!("{}", request.body.len()),
                    }))
                },
                |failure| -> Result<(), super::Failure> { Err(failure) },
                || false,
            );
            let check = async {
                for raw in [
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999\r\nExpect: 100-continue\r\n\r\n",
                    "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999999999999999999999999\r\nExpect: 100-continue\r\n\r\n",
                    "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n",
                ] {
                    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    stream.write_all(raw.as_bytes()).await.unwrap();
                    let mut reply = String::new();
                    tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        stream.read_to_string(&mut reply),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert!(
                        reply.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                        "{reply}"
                    );
                    assert!(
                        reply.contains("WWW-Authenticate: Basic realm=\"jsonrpc\"\r\n"),
                        "{reply}"
                    );
                    assert!(reply.contains("Connection: close\r\n"), "{reply}");
                    assert!(!reply.contains("100 Continue"), "{reply}");
                }

                let mut too_large = tokio::net::TcpStream::connect(address).await.unwrap();
                too_large
                    .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic b2s=\r\nContent-Length: 999999999999999999999999999999\r\n\r\n")
                    .await
                    .unwrap();
                let mut reply = String::new();
                too_large.read_to_string(&mut reply).await.unwrap();
                assert!(
                    reply.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
                    "{reply}"
                );

                let mut wrong_path = tokio::net::TcpStream::connect(address).await.unwrap();
                wrong_path
                    .write_all(b"POST /other HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999\r\n\r\n")
                    .await
                    .unwrap();
                let mut reply = String::new();
                tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    wrong_path.read_to_string(&mut reply),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(reply.starts_with("HTTP/1.1 404 Not Found\r\n"), "{reply}");
                assert!(reply.contains("Connection: close\r\n"), "{reply}");

                let mut wrong_method = tokio::net::TcpStream::connect(address).await.unwrap();
                wrong_method
                    .write_all(
                        b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999\r\n\r\n",
                    )
                    .await
                    .unwrap();
                reply.clear();
                tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    wrong_method.read_to_string(&mut reply),
                )
                .await
                .unwrap()
                .unwrap();
                assert!(
                    reply.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                    "{reply}"
                );
                assert!(reply.contains("Allow: POST\r\n"), "{reply}");
                assert!(reply.contains("Connection: close\r\n"), "{reply}");
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;
            assert_eq!(answered.get(), 0);
        });
    }

    #[test]
    fn a_new_connection_takes_the_place_of_a_refused_one_that_stays_open() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let config = super::Config {
                exchanges_max: 1,
                overflow_policy: super::OverflowPolicy::RejectBusy,
                ..default_config()
            };
            let serve = super::serve_until_async(
                listener,
                config,
                |_| true,
                |_| Ok(()),
                |_| Ok(super::HeadDecision::Respond(super::Response::NotFound)),
                async |_| unreachable!("the head guard refuses each request"),
                |failure| -> Result<(), super::Failure> { Err(failure) },
                || false,
            );
            let check = async {
                let mut open = Vec::new();
                for _ in 0..3 {
                    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    stream
                        .write_all(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\n")
                        .await
                        .unwrap();
                    let mut reply = String::new();
                    stream.read_to_string(&mut reply).await.unwrap();
                    assert!(reply.starts_with("HTTP/1.1 404 Not Found\r\n"), "{reply}");
                    open.push(stream);
                }
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;
        });
    }

    #[test]
    fn a_disallowed_peer_receives_403_without_reaching_the_handler() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let config = default_config();
            let denials = std::cell::RefCell::new(Vec::new());
            let serve = super::serve_until_async(
                listener,
                config,
                |peer| !peer.ip().is_loopback(),
                |denial| {
                    denials.borrow_mut().push(denial);
                    Ok(())
                },
                |_| unreachable!("disallowed peers never reach check_head"),
                async |_| unreachable!("disallowed peers never reach answer"),
                |failure| -> Result<(), super::Failure> { Err(failure) },
                || false,
            );
            let check = async {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                stream
                    .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}")
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
                let mut reply = String::new();
                stream.read_to_string(&mut reply).await.unwrap();
                assert!(
                    reply.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                    "unexpected reply: {reply}"
                );
                assert!(
                    reply.ends_with("\r\n\r\nforbidden: client IP not allowed\n"),
                    "unexpected reply body: {reply}"
                );
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;
            let denials = denials.borrow();
            assert_eq!(denials.len(), 1);
            assert!(matches!(
                denials[0],
                super::PeerDenial::Refused { peer } if peer.ip().is_loopback()
            ));
        });
    }

    #[test]
    fn disallowed_peers_that_fill_the_refusals_do_not_block_an_allowed_peer() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let is_allowed = std::cell::Cell::new(false);
            let denials = std::cell::RefCell::new(Vec::new());
            let serve = super::serve_until_async(
                listener,
                default_config(),
                |_| is_allowed.get(),
                |denial| {
                    denials.borrow_mut().push(denial);
                    Ok(())
                },
                |_| Ok(super::HeadDecision::ReadBody(0)),
                async |request| Ok(super::Answer::Reply(answer(request))),
                |failure| -> Result<(), super::Failure> { Err(failure) },
                || false,
            );
            let check = async {
                let start = std::time::Instant::now();
                let mut refused = Vec::new();
                for _ in 0..super::REFUSALS_MAX {
                    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
                    let reply = reply_line(&mut client).await;
                    assert!(reply.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{reply}");
                    assert!(
                        reply.ends_with("\r\n\r\nforbidden: client IP not allowed"),
                        "{reply}"
                    );
                    refused.push(client);
                }
                let mut closed = tokio::net::TcpStream::connect(address).await.unwrap();
                assert_eq!(reply_line(&mut closed).await, "");
                is_allowed.set(true);
                let mut allowed = connect_and_send(address, "/allowed").await;
                let reply = reply_line(&mut allowed).await;
                assert!(reply.ends_with("\r\n\r\nGET /allowed"), "{reply}");
                assert!(start.elapsed() < super::REFUSAL_TIMEOUT);
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;
            let denials = denials.borrow();
            assert_eq!(denials.len(), super::REFUSALS_MAX + 1);
            assert_eq!(
                denials
                    .iter()
                    .filter(|denial| matches!(denial, super::PeerDenial::Refused { .. }))
                    .count(),
                super::REFUSALS_MAX
            );
            assert!(matches!(
                denials[super::REFUSALS_MAX],
                super::PeerDenial::Dropped { .. }
            ));
        });
    }

    #[test]
    fn early_error_replies_drain_unread_bytes_and_reclaim_the_idle_slot() {
        let unread = vec![b'a'; 256 * 1024];
        let ((), failures) = served_busy(1, async |address| {
            let mut open = Vec::new();
            for (sent, expected) in [
                (
                    "POST / HTTP/1.1\r\nContent-Length: 524288\r\n\r\n",
                    super::Response::payload_too_large(super::payload_too_large_body(0)),
                ),
                (
                    "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n80000\r\n",
                    super::Response::payload_too_large(super::payload_too_large_body(0)),
                ),
                (
                    "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nx\r\n",
                    super::Response::BadRequest(super::BadRequestReason::MalformedChunkedBody),
                ),
                (
                    "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
                    super::Response::BadRequest(super::BadRequestReason::DuplicateContentLength),
                ),
                (
                    "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
                    super::Response::NotImplemented,
                ),
                (
                    "GET / HTTP/1.1\r\nA: ",
                    super::Response::RequestHeaderFieldsTooLarge,
                ),
            ] {
                let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
                client.write_all(sent.as_bytes()).await.unwrap();
                client.write_all(&unread).await.unwrap();
                client.readable().await.unwrap();
                client.write_all(&unread).await.expect(sent);
                let mut received = Vec::new();
                client.read_to_end(&mut received).await.unwrap();
                assert_eq!(
                    String::from_utf8_lossy(&received),
                    String::from_utf8_lossy(&expected.bytes(super::Connection::Close)),
                    "{sent:?}"
                );
                open.push(client);
            }
            assert!(scrape(address).await.ends_with("\r\n\r\nGET /"));
        });
        assert_eq!(failures, []);
    }

    #[test]
    fn check_head_receives_accepted_peer_and_propagates_callback_error() {
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let seen_peers = std::cell::RefCell::new(Vec::new());
            let fail_next = std::cell::Cell::new(false);
            let serve = super::serve_until_async(
                listener,
                default_config(),
                |_| true,
                |_| Ok(()),
                |head| {
                    seen_peers.borrow_mut().push(head.peer);
                    if fail_next.get() {
                        Err("head-callback-failed")
                    } else {
                        Ok(super::HeadDecision::Respond(
                            super::Response::Unauthorized {
                                authenticate: "Basic realm=\"jsonrpc\"",
                            },
                        ))
                    }
                },
                async |_| unreachable!("refused head never reaches answer"),
                |_| Ok(()),
                || false,
            );
            let client_peers = std::cell::RefCell::new(Vec::new());
            let clients = async {
                let mut first = tokio::net::TcpStream::connect(address).await.unwrap();
                client_peers.borrow_mut().push(first.local_addr().unwrap());
                first
                    .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}")
                    .await
                    .unwrap();
                let mut reply = String::new();
                first.read_to_string(&mut reply).await.unwrap();
                assert!(
                    reply.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                    "{reply}"
                );

                fail_next.set(true);
                let mut second = tokio::net::TcpStream::connect(address).await.unwrap();
                client_peers.borrow_mut().push(second.local_addr().unwrap());
                second
                    .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}")
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
                drop(second);
            };
            let mut serve = std::pin::pin!(serve);
            let mut clients = std::pin::pin!(clients);
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                std::future::poll_fn(|context| {
                    let _ = clients.as_mut().poll(context);
                    serve.as_mut().poll(context)
                }),
            )
            .await
            .expect("serve must abort immediately when check_head returns Err");
            assert_eq!(result, Err("head-callback-failed"));
            assert_eq!(*seen_peers.borrow(), *client_peers.borrow());
        });
    }
}

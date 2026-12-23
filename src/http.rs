use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const HEAD_LENGTH_MAX: usize = 8 * 1024;

pub(crate) const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

pub(crate) const EXCHANGES_MAX: usize = 8;

pub(crate) const WAITS_MAX: usize = 16;

const SLOTS_MAX: usize = EXCHANGES_MAX + WAITS_MAX;

const DRAIN_LENGTH: usize = 1024;

const DRAIN_READS_MAX: usize = 64;

pub(crate) const CONNECTION_REQUESTS_MAX: usize = 128;

const LISTEN_BACKLOG: u32 = 4;

pub(crate) const ACCEPT_ERROR_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

const HEAD_END: &[u8] = b"\r\n\r\n";

const _: () = assert!(EXCHANGES_MAX > 0);
const _: () = assert!(WAITS_MAX > 0);
const _: () = assert!(DRAIN_LENGTH > 0);
const _: () = assert!(DRAIN_READS_MAX > 0);
const _: () = assert!(SLOTS_MAX - WAITS_MAX == EXCHANGES_MAX);
const _: () = assert!(HEAD_LENGTH_MAX > HEAD_END.len());
const _: () = assert!(CONNECTION_REQUESTS_MAX > 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) body_length_max: usize,
    pub(crate) exchange_timeout: std::time::Duration,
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
    BadRequest,
    Unauthorized {
        authenticate: &'static str,
    },
    NotFound,
    MethodNotAllowed {
        allow: &'static str,
    },
    PayloadTooLarge,
    RequestHeaderFieldsTooLarge,
    NotImplemented,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Accept,
    Io,
    Timeout,
    Evicted,
}

impl Failure {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Failure::Accept => "accept",
            Failure::Io => "io",
            Failure::Timeout => "timeout",
            Failure::Evicted => "evicted",
        }
    }
}

#[derive(Debug)]
enum HeadError {
    Io(std::io::Error),
    Closed,
    TooLong,
}

#[derive(Debug)]
enum BodyError {
    Io(std::io::Error),
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Connection {
    KeepAlive,
    KeepAliveHttp10,
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedHead<'a> {
    method: &'a str,
    target: &'a str,
    authorization: Option<&'a str>,
    content_length: usize,
    connection: Connection,
    expect_continue: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadParseError {
    BadRequest,
    PayloadTooLarge,
    NotImplemented,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExchangePhase {
    Idle,
    Active,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExchangeError {
    Io,
    Timeout,
}

enum Exchanged<'a> {
    Replied(Connection),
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
    waits: std::rc::Rc<std::cell::Cell<bool>>,
    future: std::pin::Pin<Box<F>>,
}

pub(crate) fn listen(
    address: std::net::SocketAddr,
) -> Result<tokio::net::TcpListener, std::io::Error> {
    let socket = match address {
        std::net::SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(LISTEN_BACKLOG)
}

pub(crate) async fn serve(
    listener: tokio::net::TcpListener,
    answer: impl Fn(Request<'_>) -> Response,
    failed: impl Fn(Failure),
) -> std::convert::Infallible {
    let config = Config {
        body_length_max: 0,
        exchange_timeout: EXCHANGE_TIMEOUT,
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
    F: Future<Output = Result<(), ExchangeError>>,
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
        |_| config.body_length_max,
        async |request| Answer::Reply(answer(request)),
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

fn waits_count<F>(exchanges: &[Option<ActiveExchange<F>>; SLOTS_MAX]) -> usize {
    let count = exchanges
        .iter()
        .flatten()
        .filter(|active| active.waits.get())
        .count();
    assert!(count <= WAITS_MAX);
    count
}

pub(crate) async fn serve_until_async<'a, E>(
    listener: tokio::net::TcpListener,
    config: Config,
    body_length_max_for: impl Fn(Option<&str>) -> usize,
    answer: impl AsyncFn(Request<'_>) -> Answer<'a>,
    failed: impl Fn(Failure) -> Result<(), E>,
    should_stop: impl Fn() -> bool,
) -> Result<(), E> {
    assert!(!config.exchange_timeout.is_zero());
    let body_length_max_for = &body_length_max_for;
    let answer = &answer;
    let should_stop = &should_stop;
    let mut exchanges: [Option<ActiveExchange<_>>; SLOTS_MAX] = std::array::from_fn(|_| None);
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

        if !should_stop() {
            let mut hit_accept_limit = true;
            for _ in 0..EXCHANGES_MAX {
                if accept_waits {
                    if accept_wait.as_mut().poll(context).is_pending() {
                        hit_accept_limit = false;
                        break;
                    }
                    accept_waits = false;
                }
                match listener.poll_accept(context) {
                    std::task::Poll::Ready(Ok((mut stream, _))) => {
                        let active_count =
                            exchanges.iter().flatten().count() - waits_count(&exchanges);
                        assert!(active_count <= EXCHANGES_MAX);
                        let oldest_active = exchanges
                            .iter()
                            .enumerate()
                            .filter_map(|(index, slot)| Some((index, slot.as_ref()?)))
                            .filter(|(_, active)| !active.waits.get())
                            .min_by_key(|(_, active)| active.sequence)
                            .map(|(index, _)| index);
                        let slot_index = match oldest_active {
                            Some(index) if active_count == EXCHANGES_MAX => {
                                if let Err(error) = failed(Failure::Evicted) {
                                    return std::task::Poll::Ready(Err(error));
                                }
                                index
                            }
                            _ => {
                                let Some(index) = exchanges.iter().position(Option::is_none) else {
                                    unreachable!("fewer connections than slots");
                                };
                                index
                            }
                        };
                        let sequence = next_sequence;
                        next_sequence = next_sequence
                            .checked_add(1)
                            .expect("exchange sequence overflow");
                        let waits = std::rc::Rc::new(std::cell::Cell::new(false));
                        exchanges[slot_index] = Some(ActiveExchange {
                            sequence,
                            waits: std::rc::Rc::clone(&waits),
                            future: Box::pin(async move {
                                exchange(
                                    &mut stream,
                                    config,
                                    body_length_max_for,
                                    answer,
                                    should_stop,
                                    &waits,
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

async fn exchange<'a>(
    stream: &mut tokio::net::TcpStream,
    config: Config,
    body_length_max_for: &impl Fn(Option<&str>) -> usize,
    answer: &impl AsyncFn(Request<'_>) -> Answer<'a>,
    should_stop: impl Fn() -> bool,
    waits: &std::cell::Cell<bool>,
) -> Result<(), ExchangeError> {
    assert!(!config.exchange_timeout.is_zero());
    let mut pending = Vec::new();
    for request_index in 0..CONNECTION_REQUESTS_MAX {
        let mut phase = if request_index == 0 {
            ExchangePhase::Active
        } else {
            ExchangePhase::Idle
        };
        let is_last_request = request_index + 1 == CONNECTION_REQUESTS_MAX;
        let step = tokio::time::timeout(
            config.exchange_timeout,
            exchange_once_async(
                stream,
                config,
                body_length_max_for,
                answer,
                &should_stop,
                is_last_request,
                &mut pending,
                &mut phase,
            ),
        )
        .await;
        match step {
            Ok(Ok(Exchanged::Replied(Connection::KeepAlive | Connection::KeepAliveHttp10))) => {
                assert!(!is_last_request);
            }
            Ok(Ok(Exchanged::Replied(Connection::Close))) => return Ok(()),
            Ok(Ok(Exchanged::Waits(wait))) => {
                waits.set(true);
                return finish_wait(stream, config, wait).await;
            }
            Ok(Err(_)) => return Err(ExchangeError::Io),
            Err(_) => {
                return match phase {
                    ExchangePhase::Idle => Ok(()),
                    ExchangePhase::Active => Err(ExchangeError::Timeout),
                };
            }
        }
    }
    unreachable!("last request forces Connection::Close")
}

async fn finish_wait(
    stream: &mut tokio::net::TcpStream,
    config: Config,
    wait: Wait<'_>,
) -> Result<(), ExchangeError> {
    let Wait {
        permit: _permit,
        reply,
    } = wait;
    let response = match unless(reply, read_until_closed(stream)).await {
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
) -> Result<(), std::io::Error> {
    let mut discarded = [0; DRAIN_LENGTH];
    for _ in 0..DRAIN_READS_MAX {
        if stream.read(&mut discarded).await? == 0 {
            return Ok(());
        }
    }
    Err(std::io::ErrorKind::InvalidData.into())
}

#[expect(clippy::too_many_arguments)]
async fn exchange_once_async<'a>(
    stream: &mut tokio::net::TcpStream,
    config: Config,
    body_length_max_for: &impl Fn(Option<&str>) -> usize,
    answer: &impl AsyncFn(Request<'_>) -> Answer<'a>,
    should_stop: &impl Fn() -> bool,
    force_close: bool,
    pending: &mut Vec<u8>,
    phase: &mut ExchangePhase,
) -> Result<Exchanged<'a>, std::io::Error> {
    let (response, requested_connection) = match read_head(stream, pending, phase).await {
        Ok(head) => match parse_head(&head) {
            Ok(parsed) => {
                let body_length_max = body_length_max_for(parsed.authorization);
                assert!(body_length_max >= config.body_length_max);
                if parsed.content_length > body_length_max {
                    (Response::PayloadTooLarge, Connection::Close)
                } else {
                    if parsed.expect_continue && parsed.content_length > 0 && pending.is_empty() {
                        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                    }
                    match read_body(stream, pending, parsed.content_length).await {
                        Ok(body) => {
                            let request = Request {
                                method: parsed.method,
                                target: parsed.target,
                                authorization: parsed.authorization,
                                body: &body,
                            };
                            match answer(request).await {
                                Answer::Reply(response) => (response, parsed.connection),
                                Answer::Wait(wait) => return Ok(Exchanged::Waits(wait)),
                            }
                        }
                        Err(BodyError::Closed) => {
                            return Ok(Exchanged::Replied(Connection::Close));
                        }
                        Err(BodyError::Io(error)) => return Err(error),
                    }
                }
            }
            Err(HeadParseError::BadRequest) => (Response::BadRequest, Connection::Close),
            Err(HeadParseError::PayloadTooLarge) => (Response::PayloadTooLarge, Connection::Close),
            Err(HeadParseError::NotImplemented) => (Response::NotImplemented, Connection::Close),
        },
        Err(HeadError::TooLong) => (Response::RequestHeaderFieldsTooLarge, Connection::Close),
        Err(HeadError::Closed) => return Ok(Exchanged::Replied(Connection::Close)),
        Err(HeadError::Io(error)) => return Err(error),
    };
    let connection = response.connection(requested_connection, force_close || should_stop());
    write_response(stream, &response, connection).await?;
    Ok(Exchanged::Replied(connection))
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
    phase: &mut ExchangePhase,
) -> Result<Vec<u8>, HeadError> {
    assert!(pending.len() <= HEAD_LENGTH_MAX);
    let mut buffer = vec![0; HEAD_LENGTH_MAX];
    let mut filled: usize = 0;
    if !pending.is_empty() {
        *phase = ExchangePhase::Active;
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
            .map_err(HeadError::Io)?;
        if read == 0 {
            return Err(HeadError::Closed);
        }
        *phase = ExchangePhase::Active;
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
            .map_err(BodyError::Io)?;
        if read == 0 {
            return Err(BodyError::Closed);
        }
        filled += read;
        assert!(filled <= content_length);
    }
    assert_eq!(body.len(), content_length);
    Ok(body)
}

fn parse_head(head: &[u8]) -> Result<ParsedHead<'_>, HeadParseError> {
    assert!(head.ends_with(HEAD_END));
    assert!(head.len() <= HEAD_LENGTH_MAX);
    let line_end = head
        .array_windows()
        .position(|window| window == b"\r\n")
        .ok_or(HeadParseError::BadRequest)?;
    let line = std::str::from_utf8(&head[..line_end]).map_err(|_| HeadParseError::BadRequest)?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HeadParseError::BadRequest);
    };
    if method.is_empty() || !method.bytes().all(token_byte) {
        return Err(HeadParseError::BadRequest);
    }
    if target.is_empty() || !target.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(HeadParseError::BadRequest);
    }
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(HeadParseError::BadRequest),
    };

    let mut authorization = None;
    let mut content_length = None;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let mut expect_continue = false;
    let headers_start = line_end + 2;
    let headers_end = head.len() - HEAD_END.len();
    if let Some(headers_bytes) = head.get(headers_start..headers_end)
        && !headers_bytes.is_empty()
    {
        let headers_text =
            std::str::from_utf8(headers_bytes).map_err(|_| HeadParseError::BadRequest)?;
        for header_line in headers_text.split("\r\n") {
            let Some((name, raw_value)) = header_line.split_once(':') else {
                return Err(HeadParseError::BadRequest);
            };
            if name.is_empty() || !name.bytes().all(token_byte) {
                return Err(HeadParseError::BadRequest);
            }
            let value = raw_value.trim_matches([' ', '\t']);
            if !value
                .bytes()
                .all(|byte| byte == b'\t' || (0x20..0x7f).contains(&byte))
            {
                return Err(HeadParseError::BadRequest);
            }
            if name.eq_ignore_ascii_case("authorization") {
                if authorization.is_some() {
                    return Err(HeadParseError::BadRequest);
                }
                authorization = Some(value);
            } else if name.eq_ignore_ascii_case("content-length") {
                if content_length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(HeadParseError::BadRequest);
                }
                let parsed: usize = value.parse().map_err(|_| HeadParseError::PayloadTooLarge)?;
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(HeadParseError::NotImplemented);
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
        content_length: content_length.unwrap_or(0),
        connection,
        expect_continue: is_http11 && expect_continue,
    })
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

impl Response {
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
            Response::BadRequest => (
                "400 Bad Request",
                String::from("Content-Type: text/plain\r\n"),
                b"bad request\n".as_slice(),
            ),
            Response::Unauthorized { authenticate } => {
                assert!(!authenticate.contains(['\r', '\n']), "{authenticate:?}");
                (
                    "401 Unauthorized",
                    format!("WWW-Authenticate: {authenticate}\r\n"),
                    b"".as_slice(),
                )
            }
            Response::NotFound => ("404 Not Found", String::new(), b"".as_slice()),
            Response::MethodNotAllowed { allow } => {
                assert!(!allow.contains(['\r', '\n']), "{allow:?}");
                (
                    "405 Method Not Allowed",
                    format!("Allow: {allow}\r\n"),
                    b"".as_slice(),
                )
            }
            Response::PayloadTooLarge => (
                "413 Payload Too Large",
                String::from("Content-Type: text/plain\r\n"),
                b"payload too large\n".as_slice(),
            ),
            Response::RequestHeaderFieldsTooLarge => (
                "431 Request Header Fields Too Large",
                String::from("Content-Type: text/plain\r\n"),
                b"request headers too large\n".as_slice(),
            ),
            Response::NotImplemented => (
                "501 Not Implemented",
                String::from("Content-Type: text/plain\r\n"),
                b"transfer-encoding is not supported\n".as_slice(),
            ),
            Response::JsonError { status, body } => (
                status.text(),
                String::from("Content-Type: application/json\r\n"),
                body.as_bytes(),
            ),
            Response::TextError { status, body } => (
                status.text(),
                format!(
                    "Content-Type: text/plain\r\n{}",
                    CacheControl::NoStore.header()
                ),
                body.as_bytes(),
            ),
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
        client.write_all(sent).await.unwrap();
        client.shutdown().await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let result = super::exchange(
            &mut server,
            config,
            &|_| config.body_length_max,
            &async |request| super::Answer::Reply(handler(request)),
            || false,
            &std::cell::Cell::new(false),
        )
        .await;
        result.unwrap();
        drop(server);
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        String::from_utf8(received).unwrap()
    }

    async fn exchange(listener: &tokio::net::TcpListener, sent: &[u8]) -> String {
        exchange_with(listener, default_config(), answer, sent).await
    }

    #[test]
    fn request_line_is_a_method_a_target_and_http_1() {
        for (head, expected) in [
            (
                &b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"[..],
                Some(("GET", "/metrics")),
            ),
            (b"GET /metrics HTTP/1.0\r\n\r\n", Some(("GET", "/metrics"))),
            (b"POST /a?b=c HTTP/1.1\r\n\r\n", Some(("POST", "/a?b=c"))),
            (b"M-1 * HTTP/1.1\r\n\r\n", Some(("M-1", "*"))),
            (b"GET /metrics HTTP/2\r\n\r\n", None),
            (b"GET /metrics http/1.1\r\n\r\n", None),
            (b"GET /metrics\r\n\r\n", None),
            (b"GET  /metrics HTTP/1.1\r\n\r\n", None),
            (b"GET /metrics HTTP/1.1 \r\n\r\n", None),
            (b" GET /metrics HTTP/1.1\r\n\r\n", None),
            (b"G(T /metrics HTTP/1.1\r\n\r\n", None),
            (b"GET /m\x7fetrics HTTP/1.1\r\n\r\n", None),
            (b"GET /\xc3\xa9 HTTP/1.1\r\n\r\n", None),
            (b"GET /\xff HTTP/1.1\r\n\r\n", None),
            (b"\r\n\r\n", None),
        ] {
            let parsed = super::parse_head(head)
                .ok()
                .map(|head| (head.method, head.target));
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
                content_length: 12,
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

        for bad in [
            &b"POST / HTTP/1.1\r\nNoColon\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\n: value\r\n\r\n",
            b"POST / HTTP/1.1\r\nBad Name: value\r\n\r\n",
            b"POST / HTTP/1.1\r\nX-Test: a\x01b\r\n\r\n",
            b"POST / HTTP/1.1\r\nX-Test: a\x7fb\r\n\r\n",
            b"POST / HTTP/1.1\r\nAuthorization: Basic a\r\nAuthorization: Basic b\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: \r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
        ] {
            assert_eq!(
                super::parse_head(bad),
                Err(super::HeadParseError::BadRequest),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }

        assert_eq!(
            super::parse_head(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(super::HeadParseError::NotImplemented)
        );

        let huge = b"POST / HTTP/1.1\r\nContent-Length: 999999999999999999999999999999\r\n\r\n";
        assert_eq!(
            super::parse_head(huge),
            Err(super::HeadParseError::PayloadTooLarge)
        );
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
                super::Response::BadRequest,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n\
                 Content-Length: 12\r\nConnection: close\r\n\r\nbad request\n",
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
                super::Response::PayloadTooLarge,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\n\
                 Content-Length: 18\r\nConnection: close\r\n\r\npayload too large\n",
            ),
            (
                super::Response::RequestHeaderFieldsTooLarge,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain\r\n\
                 Content-Length: 26\r\nConnection: close\r\n\r\nrequest headers too large\n",
            ),
            (
                super::Response::NotImplemented,
                super::Connection::KeepAlive,
                false,
                "HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain\r\n\
                 Content-Length: 35\r\nConnection: close\r\n\r\ntransfer-encoding is not supported\n",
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
            super::Response::BadRequest.bytes(super::Connection::KeepAlive)
        });
        assert!(bad_keep_alive.is_err());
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
                   Content-Length: 12\r\nConnection: close\r\n\r\nbad request\n";
        let headers_too_large = "HTTP/1.1 431 Request Header Fields Too Large\r\n\
                                 Content-Type: text/plain\r\nContent-Length: 26\r\n\
                                 Connection: close\r\n\r\nrequest headers too large\n";
        let not_implemented = "HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain\r\n\
                               Content-Length: 35\r\nConnection: close\r\n\r\n\
                               transfer-encoding is not supported\n";
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            for (sent, expected) in [
                (&b"GET /metrics HTTP/1.1\r\n\r\n"[..], ok("GET /metrics")),
                (b"GET /metrics HTTP/1.1\r\n\r\nbody", ok("GET /metrics")),
                (fits.as_bytes(), ok("GET /")),
                (long.as_bytes(), String::from(headers_too_large)),
                (b"GET /metrics\r\n\r\n", String::from(bad)),
                (
                    b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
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
    fn exchange_reads_post_body_and_enforces_body_length_limit() {
        let config = super::Config {
            body_length_max: 8,
            exchange_timeout: super::EXCHANGE_TIMEOUT,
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

    #[test]
    fn head_end_over_two_reads_is_found() {
        let head = b"GET / HTTP/1.1\r\n\r\n";
        block_on(async {
            for split in 1..super::HEAD_END.len() {
                let (first, second) = head.split_at(head.len() - split);
                let mut reader = AsyncReadExt::chain(first, second);
                let mut pending = Vec::new();
                let mut phase = super::ExchangePhase::Idle;
                let read = super::read_head(&mut reader, &mut pending, &mut phase)
                    .await
                    .unwrap();
                assert_eq!(read, head, "{split}");
                assert!(pending.is_empty(), "{split}");
                assert_eq!(phase, super::ExchangePhase::Active, "{split}");
            }
        });
    }

    #[test]
    fn read_head_consumes_pending_bytes_before_reading_stream() {
        block_on(async {
            let mut empty = &b""[..];
            let mut pending = b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n".to_vec();
            let mut phase = super::ExchangePhase::Idle;
            let first = super::read_head(&mut empty, &mut pending, &mut phase)
                .await
                .unwrap();
            assert_eq!(first, b"GET /a HTTP/1.1\r\n\r\n");
            assert_eq!(pending, b"GET /b HTTP/1.1\r\n\r\n");
            assert_eq!(phase, super::ExchangePhase::Active);

            phase = super::ExchangePhase::Idle;
            let second = super::read_head(&mut empty, &mut pending, &mut phase)
                .await
                .unwrap();
            assert_eq!(second, b"GET /b HTTP/1.1\r\n\r\n");
            assert!(pending.is_empty());
            assert_eq!(phase, super::ExchangePhase::Active);

            let mut rest = &b"HTTP/1.1\r\n\r\ntail"[..];
            let mut partial = b"GET /part ".to_vec();
            phase = super::ExchangePhase::Idle;
            let combined = super::read_head(&mut rest, &mut partial, &mut phase)
                .await
                .unwrap();
            assert_eq!(combined, b"GET /part HTTP/1.1\r\n\r\n");
            assert_eq!(partial, b"tail");
            assert_eq!(phase, super::ExchangePhase::Active);

            let mut oversized = vec![b'a'; super::HEAD_LENGTH_MAX];
            phase = super::ExchangePhase::Idle;
            let too_long = super::read_head(&mut empty, &mut oversized, &mut phase).await;
            assert!(matches!(too_long, Err(super::HeadError::TooLong)));
            assert_eq!(phase, super::ExchangePhase::Active);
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
        };
        let echo = |request: super::Request<'_>| super::Response::Ok {
            content_type: "text/plain",
            body: String::from_utf8_lossy(request.body).into_owned(),
        };
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();

            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            let echo_async =
                async |request: super::Request<'_>| super::Answer::Reply(echo(request));
            let waits = std::cell::Cell::new(false);
            let body_length_max = |_: Option<&str>| config.body_length_max;
            let server_task = super::exchange(
                &mut server,
                config,
                &body_length_max,
                &echo_async,
                || false,
                &waits,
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
                too_large.ends_with("\r\n\r\npayload too large\n"),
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
            assert!(super::read_until_closed(&mut &below[..]).await.is_ok());
            let mut flood = tokio::io::repeat(0);
            let error = super::read_until_closed(&mut flood).await.unwrap_err();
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
                |_| 0,
                async |request| match request.target {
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
                assert_eq!(*failures.borrow(), [super::Failure::Evicted]);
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
            assert_eq!(*failures.borrow(), [super::Failure::Evicted]);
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
            };
            let serve = super::serve_until_async(
                listener,
                config,
                |_| config.body_length_max,
                async |request| {
                    tokio::task::yield_now().await;
                    if request.target == "/stop" {
                        stop.set(true);
                    }
                    super::Answer::Reply(super::Response::Ok {
                        content_type: "text/plain",
                        body: format!("async {}", request.target),
                    })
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
}

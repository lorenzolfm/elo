use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) const HEAD_LENGTH_MAX: usize = 8 * 1024;

pub(crate) const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

pub(crate) const EXCHANGES_MAX: usize = 8;

const LISTEN_BACKLOG: u32 = 4;

pub(crate) const ACCEPT_ERROR_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

const HEAD_END: &[u8] = b"\r\n\r\n";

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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Response {
    Ok {
        content_type: &'static str,
        body: String,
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
    JsonError {
        status: ErrorStatus,
        body: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Accept,
    Io,
    Timeout,
    Evicted,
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
struct ParsedHead<'a> {
    method: &'a str,
    target: &'a str,
    authorization: Option<&'a str>,
    content_length: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeadParseError {
    BadRequest,
    PayloadTooLarge,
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
    serve_until(listener, config, answer, failed, || false).await;
    std::future::pending().await
}

pub(crate) async fn serve_until(
    listener: tokio::net::TcpListener,
    config: Config,
    answer: impl Fn(Request<'_>) -> Response,
    failed: impl Fn(Failure),
    should_stop: impl Fn() -> bool,
) {
    let answer = &answer;
    serve_until_async(
        listener,
        config,
        async move |request| answer(request),
        failed,
        should_stop,
    )
    .await
}

pub(crate) async fn serve_until_async(
    listener: tokio::net::TcpListener,
    config: Config,
    answer: impl AsyncFn(Request<'_>) -> Response,
    failed: impl Fn(Failure),
    should_stop: impl Fn() -> bool,
) {
    let answer = &answer;
    let mut exchanges: [Option<_>; EXCHANGES_MAX] = std::array::from_fn(|_| None);
    let mut next: usize = 0;
    let mut accept_wait = std::pin::pin!(tokio::time::sleep(std::time::Duration::ZERO));
    let mut accept_waits = false;
    let mut stop_slot: Option<usize> = None;
    std::future::poll_fn(|context| {
        if !should_stop() {
            loop {
                if accept_waits {
                    if accept_wait.as_mut().poll(context).is_pending() {
                        break;
                    }
                    accept_waits = false;
                }
                match listener.poll_accept(context) {
                    std::task::Poll::Ready(Ok((mut stream, _))) => {
                        let slot = &mut exchanges[next];
                        if slot.is_some() {
                            failed(Failure::Evicted);
                        }
                        *slot = Some(Box::pin(tokio::time::timeout(
                            config.exchange_timeout,
                            async move { exchange_async(&mut stream, config, answer).await },
                        )));
                        next = (next + 1) % EXCHANGES_MAX;
                    }
                    std::task::Poll::Ready(Err(_)) => {
                        failed(Failure::Accept);
                        accept_wait.set(tokio::time::sleep(ACCEPT_ERROR_WAIT));
                        accept_waits = true;
                    }
                    std::task::Poll::Pending => break,
                }
            }
        }
        let mut stop_finished = false;
        for (index, slot) in exchanges.iter_mut().enumerate() {
            let Some(exchange) = slot else {
                continue;
            };
            let was_stopped = should_stop();
            let polled = exchange.as_mut().poll(context);
            if !was_stopped && should_stop() {
                assert!(stop_slot.is_none());
                stop_slot = Some(index);
            }
            let std::task::Poll::Ready(exchanged) = polled else {
                continue;
            };
            match exchanged {
                Ok(Ok(())) => {}
                Ok(Err(_)) => failed(Failure::Io),
                Err(_) => failed(Failure::Timeout),
            }
            *slot = None;
            if stop_slot == Some(index) {
                stop_finished = true;
            }
        }
        if stop_finished
            || (stop_slot.is_none() && should_stop() && exchanges.iter().all(Option::is_none))
        {
            return std::task::Poll::Ready(());
        }
        std::task::Poll::Pending
    })
    .await
}

#[cfg(test)]
async fn exchange(
    stream: &mut tokio::net::TcpStream,
    config: Config,
    answer: impl Fn(Request<'_>) -> Response,
) -> Result<(), std::io::Error> {
    exchange_async(stream, config, async move |request| answer(request)).await
}

async fn exchange_async(
    stream: &mut tokio::net::TcpStream,
    config: Config,
    answer: impl AsyncFn(Request<'_>) -> Response,
) -> Result<(), std::io::Error> {
    let response = match read_head(stream).await {
        Ok((head, leftover)) => match parse_head(&head) {
            Ok(parsed) => {
                if parsed.content_length > config.body_length_max {
                    Response::PayloadTooLarge
                } else {
                    assert!(parsed.content_length <= config.body_length_max);
                    match read_body(stream, &leftover, parsed.content_length).await {
                        Ok(body) => {
                            answer(Request {
                                method: parsed.method,
                                target: parsed.target,
                                authorization: parsed.authorization,
                                body: &body,
                            })
                            .await
                        }
                        Err(BodyError::Closed) => return Ok(()),
                        Err(BodyError::Io(error)) => return Err(error),
                    }
                }
            }
            Err(HeadParseError::BadRequest) => Response::BadRequest,
            Err(HeadParseError::PayloadTooLarge) => Response::PayloadTooLarge,
        },
        Err(HeadError::TooLong) => Response::BadRequest,
        Err(HeadError::Closed) => return Ok(()),
        Err(HeadError::Io(error)) => return Err(error),
    };
    write_response(stream, &response).await
}

async fn write_response(
    stream: &mut tokio::net::TcpStream,
    response: &Response,
) -> Result<(), std::io::Error> {
    stream.write_all(&response.bytes()).await?;
    stream.shutdown().await
}

async fn read_head(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Result<(Vec<u8>, Vec<u8>), HeadError> {
    let mut buffer = vec![0; HEAD_LENGTH_MAX];
    let mut filled: usize = 0;
    loop {
        let read = stream
            .read(&mut buffer[filled..])
            .await
            .map_err(HeadError::Io)?;
        if read == 0 {
            return Err(HeadError::Closed);
        }
        let search_start = filled.saturating_sub(HEAD_END.len());
        filled += read;
        assert!(filled <= HEAD_LENGTH_MAX);
        let found = buffer[search_start..filled]
            .windows(HEAD_END.len())
            .position(|window| window == HEAD_END);
        if let Some(position) = found {
            let head_end = search_start + position + HEAD_END.len();
            let leftover = buffer[head_end..filled].to_vec();
            buffer.truncate(head_end);
            return Ok((buffer, leftover));
        }
        if filled == HEAD_LENGTH_MAX {
            return Err(HeadError::TooLong);
        }
    }
}

async fn read_body(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    leftover: &[u8],
    content_length: usize,
) -> Result<Vec<u8>, BodyError> {
    if content_length == 0 {
        return Ok(Vec::new());
    }
    let mut body = vec![0; content_length];
    let copied = leftover.len().min(content_length);
    body[..copied].copy_from_slice(&leftover[..copied]);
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
    let line_end = head
        .windows(2)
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
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(HeadParseError::BadRequest);
    }

    let mut authorization = None;
    let mut content_length = None;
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
                return Err(HeadParseError::BadRequest);
            }
        }
    }

    Ok(ParsedHead {
        method,
        target,
        authorization,
        content_length: content_length.unwrap_or(0),
    })
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

impl Response {
    fn bytes(&self) -> Vec<u8> {
        let (status, headers, body) = match self {
            Response::Ok { content_type, body } => {
                assert!(!content_type.contains(['\r', '\n']), "{content_type:?}");
                (
                    "200 OK",
                    format!("Content-Type: {content_type}\r\n"),
                    body.as_str(),
                )
            }
            Response::NoContent => {
                return b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_vec();
            }
            Response::BadRequest => ("400 Bad Request", String::new(), ""),
            Response::Unauthorized { authenticate } => {
                assert!(!authenticate.contains(['\r', '\n']), "{authenticate:?}");
                (
                    "401 Unauthorized",
                    format!("WWW-Authenticate: {authenticate}\r\n"),
                    "",
                )
            }
            Response::NotFound => ("404 Not Found", String::new(), ""),
            Response::MethodNotAllowed { allow } => {
                assert!(!allow.contains(['\r', '\n']), "{allow:?}");
                ("405 Method Not Allowed", format!("Allow: {allow}\r\n"), "")
            }
            Response::PayloadTooLarge => ("413 Payload Too Large", String::new(), ""),
            Response::JsonError { status, body } => {
                let status_text = match status {
                    ErrorStatus::BadRequest => "400 Bad Request",
                    ErrorStatus::NotFound => "404 Not Found",
                    ErrorStatus::InternalServerError => "500 Internal Server Error",
                };
                (
                    status_text,
                    String::from("Content-Type: application/json\r\n"),
                    body.as_str(),
                )
            }
        };
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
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
        let result = super::exchange(&mut server, config, handler).await;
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
            b"POST / HTTP/1.1\r\nhost: 127.0.0.1\r\naUtHoRiZaTiOn: \t Basic abc= \t\r\nCONTENT-LENGTH: 12\r\n\r\n",
        );
        assert_eq!(
            ok,
            Ok(super::ParsedHead {
                method: "POST",
                target: "/",
                authorization: Some("Basic abc="),
                content_length: 12,
            })
        );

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
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert_eq!(
                super::parse_head(bad),
                Err(super::HeadParseError::BadRequest),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }

        let huge = b"POST / HTTP/1.1\r\nContent-Length: 999999999999999999999999999999\r\n\r\n";
        assert_eq!(
            super::parse_head(huge),
            Err(super::HeadParseError::PayloadTooLarge)
        );
    }

    #[test]
    fn each_response_has_its_status_its_headers_and_a_length() {
        for (response, expected) in [
            (
                super::Response::Ok {
                    content_type: "text/plain",
                    body: String::from("ab"),
                },
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\
                 Connection: close\r\n\r\nab",
            ),
            (
                super::Response::NoContent,
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
            ),
            (
                super::Response::BadRequest,
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                super::Response::Unauthorized {
                    authenticate: "Basic realm=\"jsonrpc\"",
                },
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"jsonrpc\"\r\n\
                 Content-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                super::Response::NotFound,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                super::Response::MethodNotAllowed { allow: "GET" },
                "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n",
            ),
            (
                super::Response::PayloadTooLarge,
                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
            (
                super::Response::JsonError {
                    status: super::ErrorStatus::BadRequest,
                    body: String::from("{}"),
                },
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{}",
            ),
            (
                super::Response::JsonError {
                    status: super::ErrorStatus::NotFound,
                    body: String::from("{}"),
                },
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{}",
            ),
            (
                super::Response::JsonError {
                    status: super::ErrorStatus::InternalServerError,
                    body: String::from("{}"),
                },
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\
                 Content-Length: 2\r\nConnection: close\r\n\r\n{}",
            ),
        ] {
            assert_eq!(String::from_utf8(response.bytes()).unwrap(), expected);
        }
    }

    #[test]
    fn header_value_with_a_line_end_is_a_bug() {
        for value in ["a\rb", "a\nb", "a\r\nB: c"] {
            for response in [
                super::Response::Ok {
                    content_type: value,
                    body: String::new(),
                },
                super::Response::MethodNotAllowed { allow: value },
                super::Response::Unauthorized {
                    authenticate: value,
                },
            ] {
                let written = std::panic::catch_unwind(|| response.bytes());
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
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let bad = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        block_on(async {
            let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            for (sent, expected) in [
                (&b"GET /metrics HTTP/1.1\r\n\r\n"[..], ok("GET /metrics")),
                (b"GET /metrics HTTP/1.1\r\n\r\nbody", ok("GET /metrics")),
                (fits.as_bytes(), ok("GET /")),
                (long.as_bytes(), String::from(bad)),
                (b"GET /metrics\r\n\r\n", String::from(bad)),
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
            let body = super::read_body(&mut reader, b"ab", 6).await.unwrap();
            assert_eq!(body, b"abcdef");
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
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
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
                |_| {},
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
                if !serve_done && serve.as_mut().poll(context).is_ready() {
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
            assert!(reply.unwrap().ends_with("\r\n\r\nbye"));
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
                |_| {},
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
                    .write_all(b"POST /other HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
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
                if !serve_done && serve.as_mut().poll(context).is_ready() {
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
                let (read, leftover) = super::read_head(&mut reader).await.unwrap();
                assert_eq!(read, head, "{split}");
                assert!(leftover.is_empty(), "{split}");
            }
        });
    }
}

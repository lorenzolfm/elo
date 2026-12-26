use std::fmt::Write;
use std::future::Future;

use tokio::io::AsyncWriteExt;

use crate::json::{Value, hex_lower};
use crate::serialize::{Decode, Encode};

pub const CONNECTIONS_MAX: usize = 64;

const LISTEN_BACKLOG: u32 = 64;

pub const SUBSCRIPTIONS_PER_CONNECTION_MAX: usize = 4_096;

pub const REQUEST_LINE_BYTES_MAX: usize = 1_048_576;

pub const BATCH_REQUESTS_MAX: usize = 64;

pub const SCRIPT_HASH_CANDIDATES_MAX: usize = 10_000;

pub const RESPONSE_BYTES_MAX: usize = 4 * 1024 * 1024;

pub const BLOCK_HEADERS_COUNT_MAX: usize = 2_016;

const BLOCK_READ_CONCURRENCY_MAX: usize = 4;

const READ_CHUNK_BYTES: usize = 8_192;

const FEE_RATE_SAT_PER_KVB_MAX_DEFAULT: u64 = crate::transaction::COIN as u64 / 10;

const FEE_HISTOGRAM_BIN_VSIZE: usize = 50_000;

const SERVER_VERSION: &str = concat!("elo ", env!("CARGO_PKG_VERSION"));

const PROTOCOL_VERSION: &str = "1.4";

const PROTOCOL_MAJOR: u32 = 1;

const PROTOCOL_MINOR: u32 = 4;

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL: i64 = -32603;
const ERR_ELECTRUM: i64 = 1;

const _: () = assert!(LISTEN_BACKLOG as usize == CONNECTIONS_MAX);
const _: () = assert!(CONNECTIONS_MAX >= 1);
const _: () = assert!(SUBSCRIPTIONS_PER_CONNECTION_MAX >= 1);
const _: () = assert!(REQUEST_LINE_BYTES_MAX >= 2 * crate::policy::STANDARD_TX_WEIGHT_MAX);
const _: () = assert!(BATCH_REQUESTS_MAX >= 1);
const _: () = assert!(SCRIPT_HASH_CANDIDATES_MAX >= 1);
const _: () = assert!(SCRIPT_HASH_CANDIDATES_MAX <= crate::txindex::ELECTRUM_PREFIX_CANDIDATES_MAX);
const _: () = assert!(RESPONSE_BYTES_MAX >= REQUEST_LINE_BYTES_MAX);
const _: () = assert!(BLOCK_HEADERS_COUNT_MAX == 2_016);
const _: () = assert!(BLOCK_READ_CONCURRENCY_MAX >= 1);
const _: () = assert!(BLOCK_READ_CONCURRENCY_MAX <= CONNECTIONS_MAX);
const _: () = assert!(READ_CHUNK_BYTES <= REQUEST_LINE_BYTES_MAX);
const _: () = assert!(FEE_HISTOGRAM_BIN_VSIZE >= 1);
const _: () = assert!(usize::BITS <= u64::BITS);

pub fn listen(
    address: std::net::SocketAddr,
) -> Result<(tokio::net::TcpListener, std::net::SocketAddr), std::io::Error> {
    let socket = match address {
        std::net::SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    let listener = socket.listen(LISTEN_BACKLOG)?;
    let bound = listener.local_addr()?;
    Ok((listener, bound))
}

#[derive(Clone)]
pub struct Server {
    chain: crate::chain::ChainHandle,
    clock: fn() -> u64,
    read_slots: std::sync::Arc<tokio::sync::Semaphore>,
    candidates_max: usize,
    subscriptions_max: usize,
    response_bytes_max: usize,
}

impl Server {
    pub fn new(chain: crate::chain::ChainHandle, clock: fn() -> u64) -> Self {
        Self {
            chain,
            clock,
            read_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(
                BLOCK_READ_CONCURRENCY_MAX,
            )),
            candidates_max: SCRIPT_HASH_CANDIDATES_MAX,
            subscriptions_max: SUBSCRIPTIONS_PER_CONNECTION_MAX,
            response_bytes_max: RESPONSE_BYTES_MAX,
        }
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
        assert!(response_bytes_max >= 128);
        self.candidates_max = candidates_max;
        self.subscriptions_max = subscriptions_max;
        self.response_bytes_max = response_bytes_max;
        self
    }

    pub async fn serve(
        self,
        listener: tokio::net::TcpListener,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let connections = std::sync::Arc::new(tokio::sync::Semaphore::new(CONNECTIONS_MAX));
        let mut active = tokio::task::JoinSet::new();
        loop {
            while active.try_join_next().is_some() {}
            let accepted = {
                let accept = listener.accept();
                let wait_shutdown = wait_for_shutdown(&mut shutdown);
                let mut accept = std::pin::pin!(accept);
                let mut wait_shutdown = std::pin::pin!(wait_shutdown);
                std::future::poll_fn(|context| {
                    if wait_shutdown.as_mut().poll(context).is_ready() {
                        return std::task::Poll::Ready(None);
                    }
                    match accept.as_mut().poll(context) {
                        std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    }
                })
                .await
            };
            let Some(result) = accepted else {
                break;
            };
            let Ok((stream, _peer)) = result else {
                continue;
            };
            let Ok(permit) = std::sync::Arc::clone(&connections).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let server = self.clone();
            let conn_shutdown = shutdown.clone();
            active.spawn(serve_connection(server, stream, conn_shutdown, permit));
        }
        while active.join_next().await.is_some() {}
    }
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

#[derive(Debug, Default)]
struct ConnectionState {
    headers_subscribed: bool,
    last_tip: Option<(usize, bitcoin_hashes::sha256d::Hash)>,
    script_subscriptions: std::collections::BTreeMap<crate::mempool::ScriptHash, Option<String>>,
}

enum ConnectionEvent {
    Shutdown,
    Readable,
    TipChanged,
    MempoolDelta(Result<crate::mempool::ScriptDelta, tokio::sync::broadcast::error::RecvError>),
}

async fn serve_connection(
    server: Server,
    mut stream: tokio::net::TcpStream,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let _ = stream.set_nodelay(true);
    let mut snapshot_rx = server.chain.watch_receiver();
    let mut deltas_rx = server.chain.watch_mempool_deltas();
    let mut state = ConnectionState::default();
    let mut buffer = Vec::<u8>::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];

    loop {
        let event = next_connection_event(
            &stream,
            &mut shutdown,
            &mut snapshot_rx,
            &mut deltas_rx,
            state.headers_subscribed || !state.script_subscriptions.is_empty(),
        )
        .await;

        match event {
            ConnectionEvent::Shutdown => break,
            ConnectionEvent::Readable => match stream.try_read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    assert!(n <= chunk.len());
                    if buffer.len().saturating_add(n) > REQUEST_LINE_BYTES_MAX + 1 {
                        let error = error_response(
                            &Value::Null,
                            ERR_INVALID_REQUEST,
                            "request line exceeds maximum length",
                        );
                        let _ = write_line(&mut stream, &error).await;
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                    if !process_buffered_lines(&server, &mut state, &mut stream, &mut buffer).await
                    {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            },
            ConnectionEvent::TipChanged => {
                if !handle_tip_change(&server, &mut state, &mut stream).await {
                    break;
                }
            }
            ConnectionEvent::MempoolDelta(delta) => {
                if !handle_mempool_delta(&server, &mut state, &mut stream, delta).await {
                    break;
                }
            }
        }
    }
}

async fn next_connection_event(
    stream: &tokio::net::TcpStream,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    snapshot_rx: &mut tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    deltas_rx: &mut tokio::sync::broadcast::Receiver<crate::mempool::ScriptDelta>,
    has_subscriptions: bool,
) -> ConnectionEvent {
    let wait_stop = wait_for_shutdown(shutdown);
    let wait_tip = snapshot_rx.changed();
    let wait_delta = deltas_rx.recv();
    let mut wait_stop = std::pin::pin!(wait_stop);
    let mut wait_tip = std::pin::pin!(wait_tip);
    let mut wait_delta = std::pin::pin!(wait_delta);
    std::future::poll_fn(|context| {
        if wait_stop.as_mut().poll(context).is_ready() {
            return std::task::Poll::Ready(ConnectionEvent::Shutdown);
        }
        if stream.poll_read_ready(context).is_ready() {
            return std::task::Poll::Ready(ConnectionEvent::Readable);
        }
        if has_subscriptions {
            if let std::task::Poll::Ready(Ok(())) = wait_tip.as_mut().poll(context) {
                return std::task::Poll::Ready(ConnectionEvent::TipChanged);
            }
            if let std::task::Poll::Ready(result) = wait_delta.as_mut().poll(context) {
                return std::task::Poll::Ready(ConnectionEvent::MempoolDelta(result));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

async fn process_buffered_lines(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut tokio::net::TcpStream,
    buffer: &mut Vec<u8>,
) -> bool {
    while let Some(newline_pos) = buffer.iter().position(|&byte| byte == b'\n') {
        let mut line: Vec<u8> = buffer.drain(..=newline_pos).collect();
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.len() > REQUEST_LINE_BYTES_MAX {
            let error = error_response(
                &Value::Null,
                ERR_INVALID_REQUEST,
                "request line exceeds maximum length",
            );
            let _ = write_line(stream, &error).await;
            return false;
        }
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        let reply = handle_request_line(server, state, &line).await;
        if let Some(reply) = reply
            && write_line(stream, &reply).await.is_err()
        {
            return false;
        }
    }
    if buffer.len() > REQUEST_LINE_BYTES_MAX {
        let error = error_response(
            &Value::Null,
            ERR_INVALID_REQUEST,
            "request line exceeds maximum length",
        );
        let _ = write_line(stream, &error).await;
        return false;
    }
    true
}

async fn write_line(stream: &mut tokio::net::TcpStream, line: &str) -> std::io::Result<()> {
    assert!(!line.is_empty());
    let mut payload = Vec::with_capacity(line.len() + 1);
    payload.extend_from_slice(line.as_bytes());
    payload.push(b'\n');
    stream.write_all(&payload).await?;
    stream.flush().await
}

async fn handle_tip_change(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut tokio::net::TcpStream,
) -> bool {
    let snapshot = server.chain.snapshot();
    let tip_height = snapshot.block_count();
    let tip_hash = snapshot.best_block_hash();
    if state.last_tip == Some((tip_height, tip_hash)) {
        return true;
    }
    state.last_tip = Some((tip_height, tip_hash));
    if state.headers_subscribed {
        let notification = match server.chain.headers_range(tip_height, 1).await {
            Ok(headers) => headers.first().and_then(|header| {
                encode_notification(
                    "blockchain.headers.subscribe",
                    vec![header_notification_value(tip_height, header)],
                    server.response_bytes_max,
                )
            }),
            Err(_) => None,
        };
        if let Some(line) = notification
            && write_line(stream, &line).await.is_err()
        {
            return false;
        }
    }
    let subscribed: Vec<crate::mempool::ScriptHash> =
        state.script_subscriptions.keys().copied().collect();
    notify_script_hashes(server, state, stream, &subscribed).await
}

async fn handle_mempool_delta(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut tokio::net::TcpStream,
    delta: Result<crate::mempool::ScriptDelta, tokio::sync::broadcast::error::RecvError>,
) -> bool {
    if state.script_subscriptions.is_empty() {
        return true;
    }
    let targets: Vec<crate::mempool::ScriptHash> = match delta {
        Ok(crate::mempool::ScriptDelta::Affected(affected)) => affected
            .iter()
            .copied()
            .filter(|hash| state.script_subscriptions.contains_key(hash))
            .collect(),
        Ok(crate::mempool::ScriptDelta::Reset)
        | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
            state.script_subscriptions.keys().copied().collect()
        }
        Err(tokio::sync::broadcast::error::RecvError::Closed) => return false,
    };
    notify_script_hashes(server, state, stream, &targets).await
}

async fn notify_script_hashes(
    server: &Server,
    state: &mut ConnectionState,
    stream: &mut tokio::net::TcpStream,
    targets: &[crate::mempool::ScriptHash],
) -> bool {
    for &script_hash in targets {
        let Ok(status) = compute_script_hash_status(server, script_hash).await else {
            continue;
        };
        let changed = state
            .script_subscriptions
            .get(&script_hash)
            .is_some_and(|previous| previous != &status);
        if !changed {
            continue;
        }
        state
            .script_subscriptions
            .insert(script_hash, status.clone());
        let status_value = match status {
            Some(hex) => Value::String(hex),
            None => Value::Null,
        };
        let notification = encode_notification(
            "blockchain.scripthash.subscribe",
            vec![Value::String(format_script_hash(script_hash)), status_value],
            server.response_bytes_max,
        );
        if let Some(line) = notification
            && write_line(stream, &line).await.is_err()
        {
            return false;
        }
    }
    true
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

static NULL_VALUE: Value = Value::Null;

#[derive(Debug)]
struct ParsedRequest<'a> {
    id: &'a Value,
    method: &'a str,
    params: &'a [Value],
}

fn parse_single_request(value: &Value) -> Result<ParsedRequest<'_>, (Value, RpcError)> {
    let Value::Object(fields) = value else {
        return Err((
            Value::Null,
            RpcError::new(ERR_INVALID_REQUEST, "request must be a JSON object"),
        ));
    };
    let id = find_field(fields, "id").unwrap_or(&NULL_VALUE);
    if !matches!(id, Value::Null | Value::Number(_) | Value::String(_)) {
        return Err((
            Value::Null,
            RpcError::new(ERR_INVALID_REQUEST, "id must be a string, number, or null"),
        ));
    }
    if let Some(version) = find_field(fields, "jsonrpc")
        && version.as_str() != Some("2.0")
    {
        return Err((
            id.clone(),
            RpcError::new(ERR_INVALID_REQUEST, "jsonrpc must be \"2.0\""),
        ));
    }
    let Some(method_value) = find_field(fields, "method") else {
        return Err((
            id.clone(),
            RpcError::new(ERR_INVALID_REQUEST, "missing method"),
        ));
    };
    let Some(method) = method_value.as_str() else {
        return Err((
            id.clone(),
            RpcError::new(ERR_INVALID_REQUEST, "method must be a string"),
        ));
    };
    let params = match find_field(fields, "params") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(items)) => items.as_slice(),
        Some(_) => {
            return Err((
                id.clone(),
                RpcError::new(ERR_INVALID_PARAMS, "params must be an array"),
            ));
        }
    };
    Ok(ParsedRequest { id, method, params })
}

fn find_field<'a>(fields: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    fields
        .iter()
        .rev()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

async fn handle_request_line(
    server: &Server,
    state: &mut ConnectionState,
    line: &[u8],
) -> Option<String> {
    assert!(line.len() <= REQUEST_LINE_BYTES_MAX);
    let parsed = match crate::json::parse(line) {
        Ok(value) => value,
        Err(_) => {
            return Some(error_response(&Value::Null, ERR_PARSE, "parse error"));
        }
    };
    match &parsed {
        Value::Array(items) => {
            if items.is_empty() {
                return Some(error_response(
                    &Value::Null,
                    ERR_INVALID_REQUEST,
                    "empty batch",
                ));
            }
            if items.len() > BATCH_REQUESTS_MAX {
                return Some(error_response(
                    &Value::Null,
                    ERR_INVALID_REQUEST,
                    "batch exceeds maximum length",
                ));
            }
            let mut out = crate::json::Writer::new(server.response_bytes_max);
            if out.write_str("[").is_err() {
                return Some(error_response(
                    &Value::Null,
                    ERR_ELECTRUM,
                    "response exceeds maximum size",
                ));
            }
            for (index, item) in items.iter().enumerate() {
                if index > 0 && out.write_str(",").is_err() {
                    return Some(error_response(
                        &Value::Null,
                        ERR_ELECTRUM,
                        "response exceeds maximum size",
                    ));
                }
                let encoded = dispatch_single(server, state, item).await;
                if out.write_str(&encoded).is_err() {
                    return Some(error_response(
                        &Value::Null,
                        ERR_ELECTRUM,
                        "response exceeds maximum size",
                    ));
                }
            }
            if out.write_str("]").is_err() {
                return Some(error_response(
                    &Value::Null,
                    ERR_ELECTRUM,
                    "response exceeds maximum size",
                ));
            }
            Some(out.into_string())
        }
        _ => Some(dispatch_single(server, state, &parsed).await),
    }
}

async fn dispatch_single(server: &Server, state: &mut ConnectionState, value: &Value) -> String {
    let request = match parse_single_request(value) {
        Ok(request) => request,
        Err((id, error)) => return error_response(&id, error.code, &error.message),
    };
    match dispatch_method(server, state, request.method, request.params).await {
        Ok(result) => encode_result_response(request.id, &result, server.response_bytes_max),
        Err(error) => error_response(request.id, error.code, &error.message),
    }
}

fn encode_result_response(id: &Value, result: &Value, bytes_max: usize) -> String {
    let envelope = Value::Object(vec![
        (String::from("jsonrpc"), Value::String(String::from("2.0"))),
        (String::from("result"), result.clone()),
        (String::from("id"), id.clone()),
    ]);
    match crate::json::Encoded::from_value(&envelope, bytes_max) {
        Ok(encoded) => encoded.into_string(),
        Err(_) => error_response(id, ERR_ELECTRUM, "response exceeds maximum size"),
    }
}

fn error_response(id: &Value, code: i64, message: &str) -> String {
    let envelope = Value::Object(vec![
        (String::from("jsonrpc"), Value::String(String::from("2.0"))),
        (
            String::from("error"),
            Value::Object(vec![
                (String::from("code"), Value::integer(code)),
                (
                    String::from("message"),
                    Value::String(String::from(message)),
                ),
            ]),
        ),
        (String::from("id"), id.clone()),
    ]);
    envelope.to_json()
}

async fn dispatch_method(
    server: &Server,
    state: &mut ConnectionState,
    method: &str,
    params: &[Value],
) -> Result<Value, RpcError> {
    match method {
        "server.version" => handle_server_version(params),
        "server.banner" => handle_server_banner(params),
        "server.donation_address" => handle_server_donation_address(params),
        "server.peers.subscribe" => handle_server_peers_subscribe(params),
        "server.ping" => handle_server_ping(params),
        "server.features" => handle_server_features(server, params),
        "blockchain.headers.subscribe" => handle_headers_subscribe(server, state, params).await,
        "blockchain.block.header" => handle_block_header(server, params).await,
        "blockchain.block.headers" => handle_block_headers(server, params).await,
        "blockchain.scripthash.get_history" => handle_scripthash_get_history(server, params).await,
        "blockchain.scripthash.get_balance" => handle_scripthash_get_balance(server, params).await,
        "blockchain.scripthash.listunspent" => handle_scripthash_listunspent(server, params).await,
        "blockchain.scripthash.get_mempool" => handle_scripthash_get_mempool(server, params).await,
        "blockchain.scripthash.subscribe" => {
            handle_scripthash_subscribe(server, state, params).await
        }
        "blockchain.scripthash.unsubscribe" => handle_scripthash_unsubscribe(state, params),
        "blockchain.transaction.get" => handle_transaction_get(server, params).await,
        "blockchain.transaction.get_merkle" => handle_transaction_get_merkle(server, params).await,
        "blockchain.transaction.id_from_pos" => {
            handle_transaction_id_from_pos(server, params).await
        }
        "blockchain.transaction.broadcast" => handle_transaction_broadcast(server, params).await,
        "blockchain.estimatefee" => handle_estimatefee(server, params).await,
        "blockchain.relayfee" => handle_relayfee(params),
        "mempool.get_fee_histogram" => handle_mempool_fee_histogram(server, params).await,
        _ => Err(RpcError::new(
            ERR_METHOD_NOT_FOUND,
            format!("unknown method {method}"),
        )),
    }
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

fn parse_version_tuple(value: &Value) -> Option<(u32, u32)> {
    let text = match value {
        Value::String(text) => text.as_str(),
        Value::Number(number) => number.as_str(),
        _ => return None,
    };
    let mut parts = text.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = match parts.next() {
        Some(part) => part.parse().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor))
}

fn protocol_supports_1_4(value: &Value) -> bool {
    let target = (PROTOCOL_MAJOR, PROTOCOL_MINOR);
    match value {
        Value::Array(range) if range.len() == 2 => {
            let Some(min) = parse_version_tuple(&range[0]) else {
                return false;
            };
            let Some(max) = parse_version_tuple(&range[1]) else {
                return false;
            };
            min <= target && target <= max
        }
        other => parse_version_tuple(other).is_some_and(|version| version == target),
    }
}

fn handle_server_version(params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 0, 2)?;
    if let Some(client) = params.first()
        && client.as_str().is_none()
    {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            "client_name must be a string",
        ));
    }
    if let Some(version) = params.get(1)
        && !protocol_supports_1_4(version)
    {
        return Err(RpcError::new(
            ERR_ELECTRUM,
            "unsupported protocol version; only 1.4 is supported",
        ));
    }
    Ok(Value::Array(vec![
        Value::String(String::from(SERVER_VERSION)),
        Value::String(String::from(PROTOCOL_VERSION)),
    ]))
}

fn handle_server_ping(params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 0, 0)?;
    Ok(Value::Null)
}

fn handle_server_banner(params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 0, 0)?;
    Ok(Value::String(format!("Welcome to {SERVER_VERSION}")))
}

fn handle_server_donation_address(params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 0, 0)?;
    Ok(Value::String(String::new()))
}

fn handle_server_peers_subscribe(params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 0, 0)?;
    Ok(Value::Array(Vec::new()))
}

fn handle_scripthash_unsubscribe(
    state: &mut ConnectionState,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 1, 1)?;
    let script_hash = parse_script_hash(&params[0])?;
    Ok(Value::Bool(
        state.script_subscriptions.remove(&script_hash).is_some(),
    ))
}

fn handle_server_features(server: &Server, params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 0, 0)?;
    let genesis_hash = server.chain.network().genesis().hash();
    Ok(Value::Object(vec![
        (
            String::from("genesis_hash"),
            Value::String(crate::chain::hash_display(genesis_hash).to_string()),
        ),
        (String::from("hosts"), Value::Object(Vec::new())),
        (
            String::from("protocol_max"),
            Value::String(String::from(PROTOCOL_VERSION)),
        ),
        (
            String::from("protocol_min"),
            Value::String(String::from(PROTOCOL_VERSION)),
        ),
        (String::from("pruning"), Value::Null),
        (
            String::from("server_version"),
            Value::String(String::from(SERVER_VERSION)),
        ),
        (
            String::from("hash_function"),
            Value::String(String::from("sha256")),
        ),
    ]))
}

fn encode_header_hex(header: &crate::block::BlockHeader) -> String {
    let mut bytes = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
    header.encode(&mut bytes);
    assert_eq!(bytes.len(), crate::block::BLOCK_HEADER_SIZE);
    hex_lower(&bytes)
}

fn header_notification_value(height: usize, header: &crate::block::BlockHeader) -> Value {
    Value::Object(vec![
        (String::from("height"), Value::unsigned(height as u64)),
        (
            String::from("hex"),
            Value::String(encode_header_hex(header)),
        ),
    ])
}

async fn handle_headers_subscribe(
    server: &Server,
    state: &mut ConnectionState,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 0, 0)?;
    let snapshot = server.chain.snapshot();
    let tip_height = snapshot.block_count();
    let tip_hash = snapshot.best_block_hash();
    let headers = server
        .chain
        .headers_range(tip_height, 1)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    let header = headers
        .first()
        .ok_or_else(|| RpcError::new(ERR_INTERNAL, "tip header missing"))?;
    state.headers_subscribed = true;
    state.last_tip = Some((tip_height, tip_hash));
    Ok(header_notification_value(tip_height, header))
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

fn parse_bool_param(value: &Value, name: &str) -> Result<bool, RpcError> {
    value
        .as_bool()
        .ok_or_else(|| RpcError::new(ERR_INVALID_PARAMS, format!("{name} must be a boolean")))
}

fn format_reversed_hash(bytes: [u8; 32]) -> String {
    let mut reversed = bytes;
    reversed.reverse();
    hex_lower(&reversed)
}

fn merkle_branch_json(siblings: &[[u8; 32]]) -> Value {
    Value::Array(
        siblings
            .iter()
            .map(|&hash| Value::String(format_reversed_hash(hash)))
            .collect(),
    )
}

async fn handle_block_header(server: &Server, params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 1, 2)?;
    let height = parse_usize_param(&params[0], "height")?;
    let cp_height = match params.get(1) {
        Some(value) => parse_usize_param(value, "cp_height")?,
        None => 0,
    };
    let headers = server
        .chain
        .headers_range(height, 1)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    let Some(header) = headers.first() else {
        return Err(RpcError::new(ERR_ELECTRUM, "header height out of range"));
    };
    let header_hex = encode_header_hex(header);
    if cp_height == 0 {
        return Ok(Value::String(header_hex));
    }
    if height > cp_height {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            "cp_height must be at least height",
        ));
    }
    let Some(branch) = server
        .chain
        .header_merkle_branch(height, cp_height)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
    else {
        return Err(RpcError::new(
            ERR_ELECTRUM,
            "cp_height exceeds current chain tip",
        ));
    };
    Ok(Value::Object(vec![
        (String::from("branch"), merkle_branch_json(&branch.siblings)),
        (String::from("header"), Value::String(header_hex)),
        (
            String::from("root"),
            Value::String(format_reversed_hash(branch.root)),
        ),
    ]))
}

async fn handle_block_headers(server: &Server, params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 2, 3)?;
    let start_height = parse_usize_param(&params[0], "start_height")?;
    let count = parse_usize_param(&params[1], "count")?.min(BLOCK_HEADERS_COUNT_MAX);
    let cp_height = match params.get(2) {
        Some(value) => parse_usize_param(value, "cp_height")?,
        None => 0,
    };
    let headers = server
        .chain
        .headers_range(start_height, count)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    let actual_count = headers.len();
    assert!(actual_count <= BLOCK_HEADERS_COUNT_MAX);
    let mut raw = Vec::with_capacity(actual_count * crate::block::BLOCK_HEADER_SIZE);
    for header in &headers {
        header.encode(&mut raw);
    }
    let hex = hex_lower(&raw);
    let mut fields = vec![
        (String::from("count"), Value::unsigned(actual_count as u64)),
        (String::from("hex"), Value::String(hex)),
        (
            String::from("max"),
            Value::unsigned(BLOCK_HEADERS_COUNT_MAX as u64),
        ),
    ];
    if cp_height > 0 {
        if actual_count == 0 {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                "cp_height requires at least one header",
            ));
        }
        let last_height = start_height
            .checked_add(actual_count - 1)
            .ok_or_else(|| RpcError::new(ERR_INVALID_PARAMS, "height overflow"))?;
        if last_height > cp_height {
            return Err(RpcError::new(
                ERR_INVALID_PARAMS,
                "cp_height must be at least start_height + count - 1",
            ));
        }
        let Some(branch) = server
            .chain
            .header_merkle_branch(last_height, cp_height)
            .await
            .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        else {
            return Err(RpcError::new(
                ERR_ELECTRUM,
                "cp_height exceeds current chain tip",
            ));
        };
        fields.push((
            String::from("root"),
            Value::String(format_reversed_hash(branch.root)),
        ));
        fields.push((String::from("branch"), merkle_branch_json(&branch.siblings)));
    }
    Ok(Value::Object(fields))
}

fn decode_hex_bytes(hex: &str, bytes_max: usize) -> Option<Vec<u8>> {
    let raw = hex.as_bytes();
    if !raw.len().is_multiple_of(2) || raw.len() / 2 > bytes_max {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let (pairs, remainder) = raw.as_chunks::<2>();
    assert!(remainder.is_empty());
    for &[high, low] in pairs {
        let hi = hex_nibble(high)?;
        let lo = hex_nibble(low)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_reversed_32(value: &Value, name: &str) -> Result<[u8; 32], RpcError> {
    let Some(hex) = value.as_str() else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} must be a 64-character hex string"),
        ));
    };
    if hex.len() != 64 {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} must be a 64-character hex string"),
        ));
    }
    let Some(mut bytes) = decode_hex_bytes(hex, 32) else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            format!("{name} contains invalid hex"),
        ));
    };
    assert_eq!(bytes.len(), 32);
    bytes.reverse();
    let mut array = [0u8; 32];
    array.copy_from_slice(&bytes);
    Ok(array)
}

fn parse_script_hash(value: &Value) -> Result<crate::mempool::ScriptHash, RpcError> {
    let bytes = parse_reversed_32(value, "scripthash")?;
    Ok(bitcoin_hashes::sha256::Hash::from_byte_array(bytes))
}

fn format_script_hash(hash: crate::mempool::ScriptHash) -> String {
    format_reversed_hash(hash.to_byte_array())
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
                RpcError::new(ERR_ELECTRUM, "history too large")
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

async fn load_combined_script_hash(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
) -> Result<CombinedScriptHash, RpcError> {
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
    let mut mempool = server
        .chain
        .mempool_script_hash(script_hash)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    let confirmed_txids: std::collections::HashSet<bitcoin_hashes::sha256d::Hash> =
        confirmed.history.iter().map(|tx| tx.txid).collect();
    mempool.retain(|tx| !confirmed_txids.contains(&tx.txid));
    mempool.sort_unstable_by(|left, right| {
        let left_height = if left.has_unconfirmed_parent { -1 } else { 0 };
        let right_height = if right.has_unconfirmed_parent { -1 } else { 0 };
        right_height
            .cmp(&left_height)
            .then_with(|| left.txid.cmp(&right.txid))
    });
    Ok(CombinedScriptHash { confirmed, mempool })
}

fn script_hash_status(combined: &CombinedScriptHash) -> Option<String> {
    if combined.confirmed.history.is_empty() && combined.mempool.is_empty() {
        return None;
    }
    let mut payload = String::new();
    for tx in &combined.confirmed.history {
        let _ = write!(
            payload,
            "{}:{}:",
            crate::chain::hash_display(tx.txid),
            tx.height
        );
    }
    for tx in &combined.mempool {
        let height: i64 = if tx.has_unconfirmed_parent { -1 } else { 0 };
        let _ = write!(
            payload,
            "{}:{}:",
            crate::chain::hash_display(tx.txid),
            height
        );
    }
    let digest = bitcoin_hashes::sha256::Hash::hash(payload.as_bytes());
    Some(hex_lower(digest.as_byte_array()))
}

async fn compute_script_hash_status(
    server: &Server,
    script_hash: crate::mempool::ScriptHash,
) -> Result<Option<String>, RpcError> {
    let combined = load_combined_script_hash(server, script_hash).await?;
    Ok(script_hash_status(&combined))
}

async fn handle_scripthash_get_history(
    server: &Server,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 1, 1)?;
    let script_hash = parse_script_hash(&params[0])?;
    let combined = load_combined_script_hash(server, script_hash).await?;
    let mut items = Vec::with_capacity(combined.confirmed.history.len() + combined.mempool.len());
    for tx in &combined.confirmed.history {
        items.push(Value::Object(vec![
            (
                String::from("tx_hash"),
                Value::String(crate::chain::hash_display(tx.txid).to_string()),
            ),
            (String::from("height"), Value::unsigned(tx.height as u64)),
        ]));
    }
    for tx in &combined.mempool {
        let height: i64 = if tx.has_unconfirmed_parent { -1 } else { 0 };
        items.push(Value::Object(vec![
            (
                String::from("tx_hash"),
                Value::String(crate::chain::hash_display(tx.txid).to_string()),
            ),
            (String::from("height"), Value::integer(height)),
            (String::from("fee"), Value::unsigned(tx.fee_sats)),
        ]));
    }
    Ok(Value::Array(items))
}

async fn handle_scripthash_get_balance(
    server: &Server,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 1, 1)?;
    let script_hash = parse_script_hash(&params[0])?;
    let combined = load_combined_script_hash(server, script_hash).await?;
    let mut confirmed_sats: u64 = 0;
    for output in &combined.confirmed.outputs {
        let outpoint = crate::transaction::OutPoint {
            txid: output.txid,
            vout: output.vout,
        };
        if !combined.confirmed.spent_outpoints.contains(&outpoint) {
            confirmed_sats = confirmed_sats.saturating_add(output.value_sats);
        }
    }
    let mut unconfirmed_sats: i64 = 0;
    for tx in &combined.mempool {
        for output in &tx.outputs {
            let value = i64::try_from(output.value_sats).unwrap_or(i64::MAX);
            unconfirmed_sats = unconfirmed_sats.saturating_add(value);
        }
        for &(_, spent_value) in &tx.spent_inputs {
            let value = i64::try_from(spent_value).unwrap_or(i64::MAX);
            unconfirmed_sats = unconfirmed_sats.saturating_sub(value);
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
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 1, 1)?;
    let script_hash = parse_script_hash(&params[0])?;
    let combined = load_combined_script_hash(server, script_hash).await?;
    let mempool_spent: std::collections::HashSet<crate::transaction::OutPoint> = combined
        .mempool
        .iter()
        .flat_map(|tx| tx.spent_inputs.iter().map(|&(outpoint, _)| outpoint))
        .collect();
    let mut utxos = Vec::new();
    for output in &combined.confirmed.outputs {
        let outpoint = crate::transaction::OutPoint {
            txid: output.txid,
            vout: output.vout,
        };
        if !combined.confirmed.spent_outpoints.contains(&outpoint)
            && !mempool_spent.contains(&outpoint)
        {
            utxos.push(Value::Object(vec![
                (
                    String::from("tx_hash"),
                    Value::String(crate::chain::hash_display(output.txid).to_string()),
                ),
                (
                    String::from("tx_pos"),
                    Value::unsigned(u64::from(output.vout)),
                ),
                (
                    String::from("height"),
                    Value::unsigned(output.height as u64),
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
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 1, 1)?;
    let script_hash = parse_script_hash(&params[0])?;
    let mut mempool = server
        .chain
        .mempool_script_hash(script_hash)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    mempool.sort_unstable_by(|left, right| {
        let left_height = if left.has_unconfirmed_parent { -1 } else { 0 };
        let right_height = if right.has_unconfirmed_parent { -1 } else { 0 };
        right_height
            .cmp(&left_height)
            .then_with(|| left.txid.cmp(&right.txid))
    });
    let items = mempool
        .iter()
        .map(|tx| {
            let height: i64 = if tx.has_unconfirmed_parent { -1 } else { 0 };
            Value::Object(vec![
                (
                    String::from("tx_hash"),
                    Value::String(crate::chain::hash_display(tx.txid).to_string()),
                ),
                (String::from("height"), Value::integer(height)),
                (String::from("fee"), Value::unsigned(tx.fee_sats)),
            ])
        })
        .collect();
    Ok(Value::Array(items))
}

async fn handle_scripthash_subscribe(
    server: &Server,
    state: &mut ConnectionState,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 1, 1)?;
    let script_hash = parse_script_hash(&params[0])?;
    if !state.script_subscriptions.contains_key(&script_hash)
        && state.script_subscriptions.len() >= server.subscriptions_max
    {
        return Err(RpcError::new(
            ERR_ELECTRUM,
            "subscription limit reached for connection",
        ));
    }
    let status = compute_script_hash_status(server, script_hash).await?;
    state
        .script_subscriptions
        .insert(script_hash, status.clone());
    assert!(state.script_subscriptions.len() <= server.subscriptions_max);
    Ok(match status {
        Some(hex) => Value::String(hex),
        None => Value::Null,
    })
}

async fn handle_transaction_get(server: &Server, params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 1, 2)?;
    let txid = parse_txid(&params[0])?;
    let verbose = match params.get(1) {
        Some(value) => parse_bool_param(value, "verbose")?,
        None => false,
    };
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

async fn read_block_txids(server: &Server, height: usize) -> Result<Vec<[u8; 32]>, RpcError> {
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
    let raw = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        plan.read_raw()
    })
    .await
    .map_err(|_| RpcError::new(ERR_INTERNAL, "block read task failed"))?
    .map_err(|_| RpcError::new(ERR_ELECTRUM, "block read failed"))?;
    let frame = crate::txindex::RawBlockFrame::open(&raw)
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
    Ok(txids)
}

async fn handle_transaction_get_merkle(
    server: &Server,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 2, 2)?;
    let txid = parse_txid(&params[0])?;
    let height = parse_usize_param(&params[1], "height")?;
    let txids = read_block_txids(server, height).await?;
    let target = txid.to_byte_array();
    let Some(pos) = txids.iter().position(|&candidate| candidate == target) else {
        return Err(RpcError::new(
            ERR_ELECTRUM,
            "transaction not found in block",
        ));
    };
    let branch = crate::merkle::branch(txids, pos);
    Ok(Value::Object(vec![
        (String::from("block_height"), Value::unsigned(height as u64)),
        (String::from("merkle"), merkle_branch_json(&branch.siblings)),
        (String::from("pos"), Value::unsigned(pos as u64)),
    ]))
}

async fn handle_transaction_id_from_pos(
    server: &Server,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 2, 3)?;
    let height = parse_usize_param(&params[0], "height")?;
    let tx_pos = parse_usize_param(&params[1], "tx_pos")?;
    let merkle = match params.get(2) {
        Some(value) => parse_bool_param(value, "merkle")?,
        None => false,
    };
    let txids = read_block_txids(server, height).await?;
    let Some(&txid_bytes) = txids.get(tx_pos) else {
        return Err(RpcError::new(
            ERR_ELECTRUM,
            "transaction position out of range",
        ));
    };
    let tx_hash = format_reversed_hash(txid_bytes);
    if !merkle {
        return Ok(Value::String(tx_hash));
    }
    let branch = crate::merkle::branch(txids, tx_pos);
    Ok(Value::Object(vec![
        (String::from("tx_hash"), Value::String(tx_hash)),
        (String::from("merkle"), merkle_branch_json(&branch.siblings)),
    ]))
}

async fn handle_transaction_broadcast(
    server: &Server,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 1, 1)?;
    let Some(raw_hex) = params[0].as_str() else {
        return Err(RpcError::new(
            ERR_INVALID_PARAMS,
            "raw_tx must be a hex string",
        ));
    };
    let Some(raw) = decode_hex_bytes(raw_hex, crate::transaction::BLOCK_WEIGHT_MAX) else {
        return Err(RpcError::new(ERR_INVALID_PARAMS, "raw_tx is not valid hex"));
    };
    let mut slice = raw.as_slice();
    let transaction = crate::transaction::Transaction::decode(&mut slice)
        .map_err(|_| RpcError::new(ERR_ELECTRUM, "transaction decode failed"))?;
    if !slice.is_empty() {
        return Err(RpcError::new(
            ERR_ELECTRUM,
            "trailing bytes after transaction",
        ));
    }
    let txid = crate::transaction::HashedTransaction::new(transaction.clone()).txid();
    let now = (server.clock)();
    let _sent = server
        .chain
        .send_transaction(transaction, FEE_RATE_SAT_PER_KVB_MAX_DEFAULT, now)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?
        .map_err(map_send_error)?;
    Ok(Value::String(crate::chain::hash_display(txid).to_string()))
}

fn map_send_error(error: crate::mempool_accept::SendError) -> RpcError {
    match error {
        crate::mempool_accept::SendError::Confirmed => {
            RpcError::new(ERR_ELECTRUM, "transaction already in block chain")
        }
        crate::mempool_accept::SendError::FeeTooHigh { .. } => {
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

async fn handle_estimatefee(server: &Server, params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 1, 1)?;
    let target = parse_usize_param(&params[0], "number")?;
    if target == 0 || target > crate::fee_estimator::TARGET_MAX {
        return Ok(Value::integer(-1));
    }
    let now = (server.clock)();
    let estimate = server
        .chain
        .estimate_fee(target, crate::fee_estimator::Mode::Economical, now)
        .await
        .map_err(|_| RpcError::new(ERR_INTERNAL, "chain unavailable"))?;
    Ok(match estimate.sat_per_kvb {
        Some(rate) => Value::btc_amount(i64::try_from(rate.get()).unwrap_or(i64::MAX)),
        None => Value::integer(-1),
    })
}

const _: () = assert!(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB <= i64::MAX as u64);

fn handle_relayfee(params: &[Value]) -> Result<Value, RpcError> {
    check_params_range(params, 0, 0)?;
    Ok(Value::btc_amount(
        crate::policy::MIN_RELAY_FEE_SAT_PER_KVB as i64,
    ))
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
            histogram.push((bin_rate, bin_vsize));
            bin_vsize = 0;
        }
    }
    if bin_vsize > 0 {
        histogram.push((bin_rate, bin_vsize));
    }
    histogram
}

async fn handle_mempool_fee_histogram(
    server: &Server,
    params: &[Value],
) -> Result<Value, RpcError> {
    check_params_range(params, 0, 0)?;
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
                Value::Array(vec![Value::float(rate), Value::unsigned(vsize as u64)])
            })
            .collect(),
    ))
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub mod fuzz {
    use super::*;

    pub fn electrum(data: &[u8]) {
        if data.is_empty() {
            return;
        }
        for line in data.split(|&byte| byte == b'\n').take(BATCH_REQUESTS_MAX) {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() || line.len() > REQUEST_LINE_BYTES_MAX {
                continue;
            }
            let Ok(parsed) = crate::json::parse(line) else {
                let _ = error_response(&Value::Null, ERR_PARSE, "parse error");
                continue;
            };
            match &parsed {
                Value::Array(items) => {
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
    }

    fn fuzz_request(value: &Value) {
        let request = match parse_single_request(value) {
            Ok(request) => request,
            Err((id, error)) => {
                let _ = error_response(&id, error.code, &error.message);
                return;
            }
        };
        let result = match request.method {
            "server.version" => handle_server_version(request.params),
            "server.ping" => handle_server_ping(request.params),
            "blockchain.relayfee" => handle_relayfee(request.params),
            "blockchain.scripthash.get_history"
            | "blockchain.scripthash.get_balance"
            | "blockchain.scripthash.listunspent"
            | "blockchain.scripthash.get_mempool"
            | "blockchain.scripthash.subscribe" => check_params_range(request.params, 1, 1)
                .and_then(|()| parse_script_hash(&request.params[0]))
                .map(|hash| Value::String(format_script_hash(hash))),
            "blockchain.block.header" => check_params_range(request.params, 1, 2)
                .and_then(|()| parse_usize_param(&request.params[0], "height"))
                .and_then(|height| {
                    let cp = match request.params.get(1) {
                        Some(v) => parse_usize_param(v, "cp_height")?,
                        None => 0,
                    };
                    Ok(Value::Array(vec![
                        Value::unsigned(height as u64),
                        Value::unsigned(cp as u64),
                    ]))
                }),
            "blockchain.block.headers" => check_params_range(request.params, 2, 3).and_then(|()| {
                let start = parse_usize_param(&request.params[0], "start_height")?;
                let count = parse_usize_param(&request.params[1], "count")?;
                let cp = match request.params.get(2) {
                    Some(v) => parse_usize_param(v, "cp_height")?,
                    None => 0,
                };
                Ok(Value::Array(vec![
                    Value::unsigned(start as u64),
                    Value::unsigned(count as u64),
                    Value::unsigned(cp as u64),
                ]))
            }),
            "blockchain.transaction.get" => {
                check_params_range(request.params, 1, 2).and_then(|()| {
                    let txid = parse_txid(&request.params[0])?;
                    let verbose = match request.params.get(1) {
                        Some(v) => parse_bool_param(v, "verbose")?,
                        None => false,
                    };
                    Ok(Value::Array(vec![
                        Value::String(crate::chain::hash_display(txid).to_string()),
                        Value::Bool(verbose),
                    ]))
                })
            }
            "blockchain.transaction.get_merkle" => check_params_range(request.params, 2, 2)
                .and_then(|()| {
                    let txid = parse_txid(&request.params[0])?;
                    let height = parse_usize_param(&request.params[1], "height")?;
                    Ok(Value::Array(vec![
                        Value::String(crate::chain::hash_display(txid).to_string()),
                        Value::unsigned(height as u64),
                    ]))
                }),
            "blockchain.transaction.id_from_pos" => check_params_range(request.params, 2, 3)
                .and_then(|()| {
                    let height = parse_usize_param(&request.params[0], "height")?;
                    let pos = parse_usize_param(&request.params[1], "tx_pos")?;
                    let merkle = match request.params.get(2) {
                        Some(v) => parse_bool_param(v, "merkle")?,
                        None => false,
                    };
                    Ok(Value::Array(vec![
                        Value::unsigned(height as u64),
                        Value::unsigned(pos as u64),
                        Value::Bool(merkle),
                    ]))
                }),
            "blockchain.transaction.broadcast" => check_params_range(request.params, 1, 1)
                .and_then(|()| {
                    let raw_hex = request.params[0]
                        .as_str()
                        .ok_or_else(|| RpcError::new(ERR_INVALID_PARAMS, "raw_tx"))?;
                    let raw = decode_hex_bytes(raw_hex, crate::transaction::BLOCK_WEIGHT_MAX)
                        .ok_or_else(|| RpcError::new(ERR_INVALID_PARAMS, "hex"))?;
                    let mut slice = raw.as_slice();
                    let _ = crate::transaction::Transaction::decode(&mut slice);
                    Ok(Value::Null)
                }),
            "blockchain.estimatefee" => check_params_range(request.params, 1, 1)
                .and_then(|()| parse_usize_param(&request.params[0], "number"))
                .map(|n| Value::unsigned(n as u64)),
            _ => Err(RpcError::new(ERR_METHOD_NOT_FOUND, "unknown method")),
        };
        match result {
            Ok(value) => {
                let _ = encode_result_response(request.id, &value, RESPONSE_BYTES_MAX);
            }
            Err(error) => {
                let _ = error_response(request.id, error.code, &error.message);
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
        let mut line = String::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_line(&mut line),
        )
        .await
        .expect("electrum response timed out")
        .unwrap();
        assert!(read > 0, "unexpected EOF");
        crate::json::parse(line.trim_end().as_bytes()).unwrap()
    }

    fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
        let Value::Object(fields) = value else {
            panic!("expected JSON object, got {value:?}");
        };
        find_field(fields, key).unwrap_or_else(|| panic!("missing field {key} in {value:?}"))
    }

    #[test]
    fn protocol_version_negotiation_handles_strings_and_ranges() {
        assert!(protocol_supports_1_4(&Value::String(String::from("1.4"))));
        assert!(protocol_supports_1_4(&Value::Array(vec![
            Value::String(String::from("1.2")),
            Value::String(String::from("1.4")),
        ])));
        assert!(protocol_supports_1_4(&Value::Array(vec![
            Value::String(String::from("1.4")),
            Value::String(String::from("1.6")),
        ])));
        assert!(!protocol_supports_1_4(&Value::String(String::from("1.3"))));
        assert!(!protocol_supports_1_4(&Value::String(String::from("1.5"))));
        assert!(!protocol_supports_1_4(&Value::Array(vec![
            Value::String(String::from("1.5")),
            Value::String(String::from("1.6")),
        ])));
    }

    #[test]
    fn fee_histogram_merges_bins_descending() {
        let entries = vec![(1000, 100), (200, 100), (500, 100), (600_000, 60_000)];
        let histogram = build_fee_histogram(&entries);
        assert_eq!(histogram.len(), 2);
        assert_eq!(histogram[0].1, 60_000);
        assert!((histogram[0].0 - 10.0).abs() < 1e-6);
        assert_eq!(histogram[1].1, 300);
        assert!((histogram[1].0 - 2.0).abs() < 1e-6);
    }

    #[test]
    fn electrum_server_serves_core_methods_batching_and_limits() {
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
            let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
            let (listener, bound) = listen(addr).unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
            let server = Server::new(handle.clone(), test_clock).with_limits(16, 2, 1024 * 1024);
            let serve_task = tokio::spawn(server.serve(listener, shutdown_rx));

            let stream = tokio::net::TcpStream::connect(bound).await.unwrap();
            let (read_half, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(read_half);

            let version = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":1,"method":"server.version","params":["wallet","1.4"]}"#,
            )
            .await;
            assert_eq!(
                field(&version, "result"),
                &Value::Array(vec![
                    Value::String(String::from(SERVER_VERSION)),
                    Value::String(String::from("1.4")),
                ])
            );

            let bad_version = send_rpc(
                &mut reader,
                &mut writer,
                r#"{"jsonrpc":"2.0","id":2,"method":"server.version","params":["wallet","1.9"]}"#,
            )
            .await;
            assert_eq!(field(field(&bad_version, "error"), "code").as_i64(), Some(ERR_ELECTRUM));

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
            assert_eq!(field(features_result, "hash_function").as_str(), Some("sha256"));
            assert_eq!(field(features_result, "protocol_min").as_str(), Some("1.4"));
            assert_eq!(field(features_result, "protocol_max").as_str(), Some("1.4"));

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

            drop(reader);
            drop(writer);
            let _ = shutdown_tx.send(true);
            serve_task.await.unwrap();
            owner.shutdown_without_flush().await.unwrap();
        });
    }

    #[test]
    fn fuzz_entrypoint_handles_arbitrary_inputs() {
        fuzz::electrum(b"");
        fuzz::electrum(b"not json\n");
        fuzz::electrum(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.version\",\"params\":[\"c\",\"1.4\"]}\n");
        fuzz::electrum(b"[{\"id\":1,\"method\":\"blockchain.scripthash.get_history\",\"params\":[\"abcd\"]}]\n");
    }
}

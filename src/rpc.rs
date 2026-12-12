use crate::serialize::Encode;
use std::fmt::Write;
use std::io::{Read, Write as IoWrite};
use std::os::unix::fs::OpenOptionsExt;

const COOKIE_USER: &str = "__cookie__";

const COOKIE_SECRET_BYTES: usize = 32;

const RANDOM_SOURCE: &str = "/dev/urandom";

const WWW_AUTHENTICATE: &str = "Basic realm=\"jsonrpc\"";

const CONTENT_TYPE_JSON: &str = "application/json";

const BODY_LENGTH_MAX: usize = 64 * 1024;

const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const BATCH_REQUESTS_MAX: usize = 64;

const RPC_INVALID_REQUEST: i64 = -32600;
const RPC_METHOD_NOT_FOUND: i64 = -32601;
const RPC_PARSE_ERROR: i64 = -32700;
const RPC_MISC_ERROR: i64 = -1;
const RPC_TYPE_ERROR: i64 = -3;
const RPC_INVALID_ADDRESS_OR_KEY: i64 = -5;
const RPC_INVALID_PARAMETER: i64 = -8;

const STOP_RESULT: &str = "elo stopping";

#[derive(Debug)]
struct CookieFile {
    path: std::path::PathBuf,
    credentials: String,
}

impl CookieFile {
    fn create(path: std::path::PathBuf) -> Result<CookieFile, std::io::Error> {
        let mut secret = [0_u8; COOKIE_SECRET_BYTES];
        let mut random = std::fs::File::open(RANDOM_SOURCE)?;
        random.read_exact(&mut secret)?;
        let credentials = format!("{COOKIE_USER}:{}", hex_lower(&secret));
        assert_eq!(
            credentials.len(),
            COOKIE_USER.len() + 1 + COOKIE_SECRET_BYTES * 2
        );

        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = std::path::PathBuf::from(tmp_os);

        match std::fs::remove_file(&tmp_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let write_result = (|| -> Result<(), std::io::Error> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(credentials.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error);
        }
        if let Err(error) = std::fs::rename(&tmp_path, &path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error);
        }
        Ok(CookieFile { path, credentials })
    }
}

impl Drop for CookieFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Debug)]
pub struct Server {
    chain: crate::chain::ChainView,
    cookie: CookieFile,
    stop: std::cell::Cell<bool>,
}

impl Server {
    pub fn start(
        chain: crate::chain::ChainView,
        cookie_path: std::path::PathBuf,
    ) -> Result<Server, std::io::Error> {
        let cookie = CookieFile::create(cookie_path)?;
        Ok(Server {
            chain,
            cookie,
            stop: std::cell::Cell::new(false),
        })
    }

    pub fn listen(
        address: std::net::SocketAddr,
    ) -> Result<tokio::net::TcpListener, std::io::Error> {
        crate::http::listen(address)
    }

    pub async fn serve(&self, listener: tokio::net::TcpListener) {
        let config = crate::http::Config {
            body_length_max: BODY_LENGTH_MAX,
            exchange_timeout: EXCHANGE_TIMEOUT,
        };
        crate::http::serve_until(
            listener,
            config,
            |request| self.answer(request),
            |_| {},
            || self.stop.get(),
        )
        .await;
    }

    fn authorized(&self, header: Option<&str>) -> bool {
        let Some(header) = header else {
            return false;
        };
        let Some((scheme, encoded)) = header.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("Basic") {
            return false;
        }
        let Some(decoded) = decode_base64(encoded.trim_matches([' ', '\t'])) else {
            return false;
        };
        constant_time_eq(&decoded, self.cookie.credentials.as_bytes())
    }

    fn answer(&self, request: crate::http::Request<'_>) -> crate::http::Response {
        if request.target != "/" {
            return crate::http::Response::NotFound;
        }
        if request.method != "POST" {
            return crate::http::Response::MethodNotAllowed { allow: "POST" };
        }
        if !self.authorized(request.authorization) {
            return crate::http::Response::Unauthorized {
                authenticate: WWW_AUTHENTICATE,
            };
        }

        let mut value = match crate::json::parse(request.body) {
            Ok(value) => value,
            Err(_) => {
                return legacy_error_response(
                    RpcError::new(RPC_PARSE_ERROR, "Parse error"),
                    crate::json::Value::Null,
                );
            }
        };

        match &mut value {
            crate::json::Value::Object(entries) => self.handle_singleton(std::mem::take(entries)),
            crate::json::Value::Array(items) => self.handle_batch(std::mem::take(items)),
            _ => legacy_error_response(
                RpcError::new(RPC_PARSE_ERROR, "Top-level object parse error"),
                crate::json::Value::Null,
            ),
        }
    }

    fn handle_singleton(
        &self,
        entries: Vec<(String, crate::json::Value)>,
    ) -> crate::http::Response {
        let request = match parse_rpc_request(entries) {
            Ok(request) => request,
            Err((version, id, error)) => {
                return match version {
                    JsonRpcVersion::V2 => crate::http::Response::Ok {
                        content_type: CONTENT_TYPE_JSON,
                        body: format!("{}\n", reply_error(version, error, id).to_json()),
                    },
                    JsonRpcVersion::V1 => legacy_error_response(error, id),
                };
            }
        };

        let result = self.dispatch(&request.method, request.params);
        match request.reply {
            ReplyMode::V2Notification => crate::http::Response::NoContent,
            ReplyMode::V2 { id } => {
                let body = match result {
                    Ok(value) => reply_ok(JsonRpcVersion::V2, value, id),
                    Err(error) => reply_error(JsonRpcVersion::V2, error, id),
                };
                crate::http::Response::Ok {
                    content_type: CONTENT_TYPE_JSON,
                    body: format!("{}\n", body.to_json()),
                }
            }
            ReplyMode::V1 { id } => match result {
                Ok(value) => crate::http::Response::Ok {
                    content_type: CONTENT_TYPE_JSON,
                    body: format!("{}\n", reply_ok(JsonRpcVersion::V1, value, id).to_json()),
                },
                Err(error) => legacy_error_response(error, id),
            },
        }
    }

    fn handle_batch(&self, items: Vec<crate::json::Value>) -> crate::http::Response {
        if items.len() > BATCH_REQUESTS_MAX {
            return legacy_error_response(
                RpcError::new(RPC_INVALID_REQUEST, "Too many requests in batch"),
                crate::json::Value::Null,
            );
        }
        if items.is_empty() {
            return crate::http::Response::Ok {
                content_type: CONTENT_TYPE_JSON,
                body: String::from("[]\n"),
            };
        }

        let mut replies = Vec::with_capacity(items.len());
        for mut item in items {
            let entries = match &mut item {
                crate::json::Value::Object(entries) => std::mem::take(entries),
                _ => {
                    replies.push(reply_error(
                        JsonRpcVersion::V1,
                        RpcError::new(RPC_INVALID_REQUEST, "Invalid Request object"),
                        crate::json::Value::Null,
                    ));
                    continue;
                }
            };
            let request = match parse_rpc_request(entries) {
                Ok(request) => request,
                Err((version, id, error)) => {
                    replies.push(reply_error(version, error, id));
                    continue;
                }
            };
            let result = self.dispatch(&request.method, request.params);
            let (version, id) = match request.reply {
                ReplyMode::V2Notification => continue,
                ReplyMode::V2 { id } => (JsonRpcVersion::V2, id),
                ReplyMode::V1 { id } => (JsonRpcVersion::V1, id),
            };
            let reply = match result {
                Ok(value) => reply_ok(version, value, id),
                Err(error) => reply_error(version, error, id),
            };
            replies.push(reply);
        }

        if replies.is_empty() {
            return crate::http::Response::NoContent;
        }
        crate::http::Response::Ok {
            content_type: CONTENT_TYPE_JSON,
            body: format!("{}\n", crate::json::Value::Array(replies).to_json()),
        }
    }

    fn dispatch(&self, method: &str, params: Params) -> Result<crate::json::Value, RpcError> {
        match method {
            "getblockcount" => {
                require_no_params(params)?;
                let count = u64::try_from(self.chain.block_count()).expect("usize fits in u64");
                Ok(crate::json::Value::unsigned(count))
            }
            "getbestblockhash" => {
                require_no_params(params)?;
                let hash = crate::chain::hash_display(self.chain.best_block_hash()).to_string();
                Ok(crate::json::Value::String(hash))
            }
            "getblockhash" => self.get_block_hash(params),
            "getblockheader" => self.get_block_header(params),
            "getblockchaininfo" => {
                require_no_params(params)?;
                Ok(self.get_blockchain_info())
            }
            "stop" => {
                require_no_params(params)?;
                self.stop.set(true);
                Ok(crate::json::Value::String(String::from(STOP_RESULT)))
            }
            _ => Err(RpcError::new(RPC_METHOD_NOT_FOUND, "Method not found")),
        }
    }

    fn get_block_hash(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [height_value] = take_params(params, &["height"])?;
        let height_value = height_value
            .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Missing parameter: height"))?;
        let Some(height) = height_value.as_i64() else {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "JSON value is not an integer as expected",
            ));
        };
        let hash = usize::try_from(height)
            .ok()
            .and_then(|height| self.chain.block_hash(height))
            .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range"))?;
        Ok(crate::json::Value::String(
            crate::chain::hash_display(hash).to_string(),
        ))
    }

    fn get_block_header(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hash_value, verbose_value] = take_params(params, &["blockhash", "verbose"])?;
        let hash_value = hash_value
            .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Missing parameter: blockhash"))?;
        let Some(hash_str) = hash_value.as_str() else {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ));
        };
        let hash = parse_display_hash(hash_str)?;
        let verbose = match verbose_value {
            None => true,
            Some(value) if value.is_null() => true,
            Some(value) => value.as_bool().ok_or_else(|| {
                RpcError::new(RPC_TYPE_ERROR, "JSON value is not a boolean as expected")
            })?,
        };
        let info = self
            .chain
            .header_info(hash)
            .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"))?;

        if !verbose {
            let mut raw = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
            info.header.encode(&mut raw);
            return Ok(crate::json::Value::String(hex_lower(&raw)));
        }

        let (confirmations, tx_count, next_hash) = match info.status {
            crate::chain::HeaderStatus::Connected {
                confirmations,
                tx_count,
                next_hash,
            } => (
                crate::json::Value::unsigned(confirmations.get()),
                tx_count.get(),
                next_hash,
            ),
            crate::chain::HeaderStatus::Unconnected => (crate::json::Value::integer(-1), 0, None),
        };

        let mut fields = Vec::with_capacity(16);
        fields.push((
            String::from("hash"),
            crate::json::Value::String(crate::chain::hash_display(info.hash).to_string()),
        ));
        fields.push((String::from("confirmations"), confirmations));
        fields.push((
            String::from("height"),
            crate::json::Value::unsigned(u64::try_from(info.height).expect("usize fits in u64")),
        ));
        fields.push((
            String::from("version"),
            crate::json::Value::integer(i64::from(info.header.version)),
        ));
        fields.push((
            String::from("versionHex"),
            crate::json::Value::String(format!(
                "{:08x}",
                u32::from_ne_bytes(info.header.version.to_ne_bytes())
            )),
        ));
        fields.push((
            String::from("merkleroot"),
            crate::json::Value::String(hex_lower_reversed(&info.header.merkle_root)),
        ));
        fields.push((
            String::from("time"),
            crate::json::Value::unsigned(u64::from(info.header.time)),
        ));
        fields.push((
            String::from("mediantime"),
            crate::json::Value::unsigned(u64::from(info.median_time)),
        ));
        fields.push((
            String::from("nonce"),
            crate::json::Value::unsigned(u64::from(info.header.nonce)),
        ));
        fields.push((
            String::from("bits"),
            crate::json::Value::String(format!("{:08x}", info.header.bits)),
        ));
        fields.push((
            String::from("target"),
            crate::json::Value::String(hex_lower(&info.target)),
        ));
        fields.push((
            String::from("difficulty"),
            crate::json::Value::float(crate::pow::difficulty(info.header.bits)),
        ));
        fields.push((
            String::from("chainwork"),
            crate::json::Value::String(info.chain_work.to_string()),
        ));
        fields.push((
            String::from("nTx"),
            crate::json::Value::unsigned(u64::from(tx_count)),
        ));
        if let Some(prev) = info.prev_hash {
            fields.push((
                String::from("previousblockhash"),
                crate::json::Value::String(crate::chain::hash_display(prev).to_string()),
            ));
        }
        if let Some(next) = next_hash {
            fields.push((
                String::from("nextblockhash"),
                crate::json::Value::String(crate::chain::hash_display(next).to_string()),
            ));
        }
        Ok(crate::json::Value::Object(fields))
    }

    fn get_blockchain_info(&self) -> crate::json::Value {
        let info = self.chain.blockchain_info();
        crate::json::Value::Object(vec![
            (
                String::from("chain"),
                crate::json::Value::String(String::from(info.network.rpc_chain_name())),
            ),
            (
                String::from("blocks"),
                crate::json::Value::unsigned(
                    u64::try_from(info.blocks).expect("usize fits in u64"),
                ),
            ),
            (
                String::from("headers"),
                crate::json::Value::unsigned(
                    u64::try_from(info.headers).expect("usize fits in u64"),
                ),
            ),
            (
                String::from("bestblockhash"),
                crate::json::Value::String(
                    crate::chain::hash_display(info.best_block_hash).to_string(),
                ),
            ),
            (
                String::from("bits"),
                crate::json::Value::String(format!("{:08x}", info.bits)),
            ),
            (
                String::from("target"),
                crate::json::Value::String(hex_lower(&info.target)),
            ),
            (
                String::from("difficulty"),
                crate::json::Value::float(crate::pow::difficulty(info.bits)),
            ),
            (
                String::from("time"),
                crate::json::Value::unsigned(u64::from(info.time)),
            ),
            (
                String::from("mediantime"),
                crate::json::Value::unsigned(u64::from(info.median_time)),
            ),
            (
                String::from("chainwork"),
                crate::json::Value::String(info.chain_work.to_string()),
            ),
            (String::from("pruned"), crate::json::Value::Bool(false)),
            (
                String::from("warnings"),
                crate::json::Value::Array(Vec::new()),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsonRpcVersion {
    V1,
    V2,
}

#[derive(Debug)]
enum ReplyMode {
    V1 { id: crate::json::Value },
    V2 { id: crate::json::Value },
    V2Notification,
}

#[derive(Debug)]
struct RpcRequest {
    reply: ReplyMode,
    method: String,
    params: Params,
}

#[derive(Debug)]
enum Params {
    Positional(Vec<crate::json::Value>),
    Named(Vec<(String, crate::json::Value)>),
}

#[derive(Debug, PartialEq, Eq)]
struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
        }
    }
}

fn parse_rpc_request(
    entries: Vec<(String, crate::json::Value)>,
) -> Result<RpcRequest, (JsonRpcVersion, crate::json::Value, RpcError)> {
    let mut id_entry = None;
    let mut jsonrpc_entry = None;
    let mut method_entry = None;
    let mut params_entry = None;

    for (key, value) in entries {
        match key.as_str() {
            "id" if id_entry.is_none() => id_entry = Some(value),
            "jsonrpc" if jsonrpc_entry.is_none() => jsonrpc_entry = Some(value),
            "method" if method_entry.is_none() => method_entry = Some(value),
            "params" if params_entry.is_none() => params_entry = Some(value),
            _ => {}
        }
    }

    let version = match jsonrpc_entry.as_ref() {
        None | Some(crate::json::Value::Null) => JsonRpcVersion::V1,
        Some(crate::json::Value::String(text)) if text == "1.0" => JsonRpcVersion::V1,
        Some(crate::json::Value::String(text)) if text == "2.0" => JsonRpcVersion::V2,
        Some(crate::json::Value::String(_)) => {
            return Err((
                JsonRpcVersion::V1,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "JSON-RPC version not supported"),
            ));
        }
        Some(_) => {
            return Err((
                JsonRpcVersion::V1,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "jsonrpc field must be a string"),
            ));
        }
    };

    if version == JsonRpcVersion::V2
        && let Some(id) = &id_entry
        && !matches!(
            id,
            crate::json::Value::Null
                | crate::json::Value::Number(_)
                | crate::json::Value::String(_)
        )
    {
        return Err((
            JsonRpcVersion::V2,
            crate::json::Value::Null,
            RpcError::new(
                RPC_INVALID_REQUEST,
                "JSON-RPC 2.0 id must be a string, number, or null",
            ),
        ));
    }

    let method = match &mut method_entry {
        None | Some(crate::json::Value::Null) => {
            return Err((
                version,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "Missing method"),
            ));
        }
        Some(crate::json::Value::String(method)) => std::mem::take(method),
        Some(_) => {
            return Err((
                version,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "Method must be a string"),
            ));
        }
    };

    let params = match &mut params_entry {
        None | Some(crate::json::Value::Null) => Params::Positional(Vec::new()),
        Some(crate::json::Value::Array(values)) => Params::Positional(std::mem::take(values)),
        Some(crate::json::Value::Object(entries)) => Params::Named(std::mem::take(entries)),
        Some(_) => {
            return Err((
                version,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "Params must be an array or object"),
            ));
        }
    };

    let reply = match (version, id_entry) {
        (JsonRpcVersion::V1, id) => ReplyMode::V1 {
            id: id.unwrap_or(crate::json::Value::Null),
        },
        (JsonRpcVersion::V2, Some(id)) => ReplyMode::V2 { id },
        (JsonRpcVersion::V2, None) => ReplyMode::V2Notification,
    };

    Ok(RpcRequest {
        reply,
        method,
        params,
    })
}

fn require_no_params(params: Params) -> Result<(), RpcError> {
    let empty = match params {
        Params::Positional(values) => values.is_empty(),
        Params::Named(entries) => entries.is_empty(),
    };
    if empty {
        Ok(())
    } else {
        Err(RpcError::new(RPC_MISC_ERROR, "Too many parameters"))
    }
}

fn take_params<const N: usize>(
    params: Params,
    names: &[&str; N],
) -> Result<[Option<crate::json::Value>; N], RpcError> {
    let mut slots: [Option<crate::json::Value>; N] = std::array::from_fn(|_| None);
    match params {
        Params::Positional(values) => {
            if values.len() > N {
                return Err(RpcError::new(RPC_MISC_ERROR, "Too many parameters"));
            }
            for (slot, value) in slots.iter_mut().zip(values) {
                *slot = Some(value);
            }
        }
        Params::Named(entries) => {
            for (key, value) in entries {
                let Some(index) = names.iter().position(|&name| name == key) else {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        format!("Unknown named parameter {key}"),
                    ));
                };
                if slots[index].is_some() {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        format!("Duplicate named parameter {key}"),
                    ));
                }
                slots[index] = Some(value);
            }
        }
    }
    Ok(slots)
}

fn reply_ok(
    version: JsonRpcVersion,
    result: crate::json::Value,
    id: crate::json::Value,
) -> crate::json::Value {
    let mut fields = Vec::with_capacity(4);
    if version == JsonRpcVersion::V2 {
        fields.push((
            String::from("jsonrpc"),
            crate::json::Value::String(String::from("2.0")),
        ));
    }
    fields.push((String::from("result"), result));
    if version == JsonRpcVersion::V1 {
        fields.push((String::from("error"), crate::json::Value::Null));
    }
    fields.push((String::from("id"), id));
    crate::json::Value::Object(fields)
}

fn reply_error(
    version: JsonRpcVersion,
    error: RpcError,
    id: crate::json::Value,
) -> crate::json::Value {
    let error_obj = crate::json::Value::Object(vec![
        (
            String::from("code"),
            crate::json::Value::integer(error.code),
        ),
        (
            String::from("message"),
            crate::json::Value::String(error.message),
        ),
    ]);
    let mut fields = Vec::with_capacity(4);
    if version == JsonRpcVersion::V2 {
        fields.push((
            String::from("jsonrpc"),
            crate::json::Value::String(String::from("2.0")),
        ));
    }
    if version == JsonRpcVersion::V1 {
        fields.push((String::from("result"), crate::json::Value::Null));
    }
    fields.push((String::from("error"), error_obj));
    fields.push((String::from("id"), id));
    crate::json::Value::Object(fields)
}

fn legacy_error_response(error: RpcError, id: crate::json::Value) -> crate::http::Response {
    let status = match error.code {
        RPC_INVALID_REQUEST => crate::http::ErrorStatus::BadRequest,
        RPC_METHOD_NOT_FOUND => crate::http::ErrorStatus::NotFound,
        _ => crate::http::ErrorStatus::InternalServerError,
    };
    crate::http::Response::JsonError {
        status,
        body: format!("{}\n", reply_error(JsonRpcVersion::V1, error, id).to_json()),
    }
}

fn parse_display_hash(text: &str) -> Result<bitcoin_hashes::sha256d::Hash, RpcError> {
    if text.len() != 64 {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("blockhash must be of length 64 (not {})", text.len()),
        ));
    }
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert_eq!(remainder.len(), 0);
    assert_eq!(pairs.len(), 32);
    let mut out = [0_u8; 32];
    for (&[high_byte, low_byte], slot) in pairs.iter().zip(out.iter_mut().rev()) {
        let high = hex_nibble(high_byte).ok_or_else(|| {
            RpcError::new(
                RPC_INVALID_PARAMETER,
                "blockhash must be hexadecimal string",
            )
        })?;
        let low = hex_nibble(low_byte).ok_or_else(|| {
            RpcError::new(
                RPC_INVALID_PARAMETER,
                "blockhash must be hexadecimal string",
            )
        })?;
        *slot = (high << 4) + low;
    }
    Ok(bitcoin_hashes::sha256d::Hash::from_byte_array(out))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let written = write!(out, "{byte:02x}");
        assert!(written.is_ok());
    }
    out
}

fn hex_lower_reversed(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &byte in bytes.iter().rev() {
        let written = write!(out, "{byte:02x}");
        assert!(written.is_ok());
    }
    out
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let (chunks, remainder) = input.as_bytes().as_chunks::<4>();
    if !remainder.is_empty() {
        return None;
    }
    assert_eq!(remainder.len(), 0);
    let mut out = Vec::with_capacity(chunks.len() * 3);
    let chunks_count = chunks.len();
    for (chunk_index, &[a, b, c, d]) in chunks.iter().enumerate() {
        let is_last = chunk_index + 1 == chunks_count;
        let v0 = base64_value(a)?;
        let v1 = base64_value(b)?;
        match (c, d) {
            (b'=', b'=') if is_last => {
                if v1 & 0x0f != 0 {
                    return None;
                }
                out.push((v0 << 2) + (v1 >> 4));
            }
            (c, b'=') if is_last => {
                let v2 = base64_value(c)?;
                if v2 & 0x03 != 0 {
                    return None;
                }
                out.push((v0 << 2) + (v1 >> 4));
                out.push((v1 << 4) + (v2 >> 2));
            }
            (c, d) => {
                let v2 = base64_value(c)?;
                let v3 = base64_value(d)?;
                out.push((v0 << 2) + (v1 >> 4));
                out.push((v1 << 4) + (v2 >> 2));
                out.push((v2 << 6) + v3);
            }
        }
    }
    assert!(out.len() <= chunks_count * 3);
    Some(out)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= std::hint::black_box(a ^ b);
    }
    std::hint::black_box(diff) == 0
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const FUZZ_CREDENTIALS: &str =
        "__cookie__:0000000000000000000000000000000000000000000000000000000000000000";

    thread_local! {
        static SERVER: (super::Server, String) = {
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let server = super::Server {
                chain: chain.view(),
                cookie: super::CookieFile {
                    path: std::path::PathBuf::new(),
                    credentials: String::from(FUZZ_CREDENTIALS),
                },
                stop: std::cell::Cell::new(false),
            };
            let auth = format!("Basic {}", encode_base64(FUZZ_CREDENTIALS.as_bytes()));
            (server, auth)
        };
    }

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let (chunks, remainder) = input.as_chunks::<3>();
        for &[a, b, c] in chunks {
            out.push(char::from(TABLE[usize::from(a >> 2)]));
            out.push(char::from(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))]));
            out.push(char::from(TABLE[usize::from(((b & 0x0f) << 2) | (c >> 6))]));
            out.push(char::from(TABLE[usize::from(c & 0x3f)]));
        }
        match remainder {
            [] => {}
            [a] => {
                out.push(char::from(TABLE[usize::from(a >> 2)]));
                out.push(char::from(TABLE[usize::from((a & 0x03) << 4)]));
                out.push('=');
                out.push('=');
            }
            [a, b] => {
                out.push(char::from(TABLE[usize::from(a >> 2)]));
                out.push(char::from(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))]));
                out.push(char::from(TABLE[usize::from((b & 0x0f) << 2)]));
                out.push('=');
            }
            _ => unreachable!(),
        }
        assert_eq!(out.len(), input.len().div_ceil(3) * 4);
        assert!(out.len().is_multiple_of(4));
        out
    }

    fn json_container_depth(root: &crate::json::Value) -> usize {
        let mut max_depth = 0usize;
        let mut stack = vec![(root, 0usize)];
        while let Some((value, depth)) = stack.pop() {
            match value {
                crate::json::Value::Array(items) => {
                    let next_depth = depth + 1;
                    max_depth = max_depth.max(next_depth);
                    for item in items {
                        stack.push((item, next_depth));
                    }
                }
                crate::json::Value::Object(entries) => {
                    let next_depth = depth + 1;
                    max_depth = max_depth.max(next_depth);
                    for (_, child) in entries {
                        stack.push((child, next_depth));
                    }
                }
                crate::json::Value::Null
                | crate::json::Value::Bool(_)
                | crate::json::Value::Number(_)
                | crate::json::Value::String(_) => {}
            }
        }
        assert_eq!(
            max_depth > 0,
            matches!(
                root,
                crate::json::Value::Array(_) | crate::json::Value::Object(_)
            )
        );
        max_depth
    }

    fn check_json(data: &[u8]) -> Option<crate::json::Value> {
        let Ok(value) = crate::json::parse(data) else {
            return None;
        };
        assert!(json_container_depth(&value) <= crate::json::DEPTH_MAX);
        assert_eq!(value.is_null(), matches!(value, crate::json::Value::Null));
        assert_eq!(
            value.as_bool().is_some(),
            matches!(value, crate::json::Value::Bool(_))
        );
        assert_eq!(
            value.as_str().is_some(),
            matches!(value, crate::json::Value::String(_))
        );
        if !matches!(value, crate::json::Value::Number(_)) {
            assert!(value.as_i64().is_none());
        }
        let encoded = value.to_json();
        let reparsed = crate::json::parse(encoded.as_bytes());
        assert_eq!(reparsed, Ok(value.clone()));
        if let Ok(reparsed_value) = reparsed {
            assert_eq!(reparsed_value.to_json(), encoded);
        }
        Some(value)
    }

    fn check_response_body(body: &str) {
        assert!(body.ends_with('\n'));
        let Ok(reply) = crate::json::parse(body.as_bytes()) else {
            panic!("RPC response is not valid JSON");
        };
        assert!(json_container_depth(&reply) <= crate::json::DEPTH_MAX);
        let reencoded = reply.to_json();
        assert_eq!(body.len(), reencoded.len() + 1);
        assert_eq!(&body[..reencoded.len()], reencoded);
        assert_eq!(crate::json::parse(reencoded.as_bytes()), Ok(reply));
    }

    fn check_text_decoders(data: &[u8]) {
        let encoded = encode_base64(data);
        assert_eq!(super::decode_base64(&encoded), Some(data.to_vec()));

        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        if let Ok(hash) = super::parse_display_hash(text) {
            assert_eq!(text.len(), 64);
            let canonical = super::hex_lower_reversed(hash.as_byte_array());
            assert_eq!(canonical.len(), 64);
            assert_eq!(super::parse_display_hash(&canonical), Ok(hash));
            assert!(text.eq_ignore_ascii_case(&canonical));
        }
        if let Some(decoded) = super::decode_base64(text) {
            assert!(text.len().is_multiple_of(4));
            assert!(decoded.len() <= (text.len() / 4) * 3);
            assert_eq!(encode_base64(&decoded), text);
        }
    }

    pub fn rpc(data: &[u8]) {
        check_text_decoders(data);
        let parsed = check_json(data);

        let mut parsed_for_req = parsed.clone();
        if let Some(crate::json::Value::Object(entries)) = &mut parsed_for_req {
            match super::parse_rpc_request(std::mem::take(entries)) {
                Ok(request) => {
                    if let super::ReplyMode::V2 { id } = &request.reply {
                        assert!(matches!(
                            id,
                            crate::json::Value::Null
                                | crate::json::Value::Number(_)
                                | crate::json::Value::String(_)
                        ));
                    }
                }
                Err((super::JsonRpcVersion::V2, id, _)) => {
                    assert!(matches!(
                        id,
                        crate::json::Value::Null
                            | crate::json::Value::Number(_)
                            | crate::json::Value::String(_)
                    ));
                }
                Err((super::JsonRpcVersion::V1, _, _)) => {}
            }
        }

        SERVER.with(|(server, auth)| {
            server.stop.set(false);
            assert!(server.authorized(Some(auth.as_str())));
            assert!(!server.authorized(None));
            if let Ok(text) = std::str::from_utf8(data)
                && server.authorized(Some(text))
            {
                let (scheme, encoded) = text
                    .split_once(' ')
                    .expect("authorized header contains Basic scheme");
                assert!(scheme.eq_ignore_ascii_case("Basic"));
                assert_eq!(
                    super::decode_base64(encoded.trim_matches([' ', '\t'])),
                    Some(FUZZ_CREDENTIALS.as_bytes().to_vec())
                );
            }
            let response = server.answer(crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(auth.as_str()),
                body: data,
            });
            server.stop.set(false);
            if let Some(crate::json::Value::Array(items)) = &parsed
                && items.len() > super::BATCH_REQUESTS_MAX
            {
                assert!(matches!(
                    response,
                    crate::http::Response::JsonError {
                        status: crate::http::ErrorStatus::BadRequest,
                        ..
                    }
                ));
            }
            match response {
                crate::http::Response::Ok { body, .. }
                | crate::http::Response::JsonError { body, .. } => check_response_body(&body),
                crate::http::Response::NoContent => {}
                other => panic!("unexpected HTTP response for authorized POST /: {other:?}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        let (chunks, remainder) = input.as_chunks::<3>();
        for &[a, b, c] in chunks {
            out.push(char::from(TABLE[usize::from(a >> 2)]));
            out.push(char::from(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))]));
            out.push(char::from(TABLE[usize::from(((b & 0x0f) << 2) | (c >> 6))]));
            out.push(char::from(TABLE[usize::from(c & 0x3f)]));
        }
        match remainder {
            [] => {}
            [a] => {
                out.push(char::from(TABLE[usize::from(a >> 2)]));
                out.push(char::from(TABLE[usize::from((a & 0x03) << 4)]));
                out.push('=');
                out.push('=');
            }
            [a, b] => {
                out.push(char::from(TABLE[usize::from(a >> 2)]));
                out.push(char::from(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))]));
                out.push(char::from(TABLE[usize::from((b & 0x0f) << 2)]));
                out.push('=');
            }
            _ => unreachable!(),
        }
        out
    }

    fn temp_cookie(tag: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "elo-rpc-test-{}-{}-{id}.cookie",
            std::process::id(),
            tag
        ))
    }

    fn chain_with_connected_block() -> (crate::chain::Chain, crate::block::Block) {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut script_sig = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig.push(0x00);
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
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase.txid().to_byte_array(),
            time: genesis.time + 10,
            ..genesis
        });
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        };
        let mut chain = crate::chain::Chain::new(regtest);
        chain
            .extend(
                crate::fixtures::headers_batch(&[header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let position = chain.block_position(std::num::NonZeroUsize::MIN).unwrap();
        let checked = crate::block::CheckedBlock::from_checked(
            position,
            crate::block::PositionedBlock::new(block.clone(), position.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        chain.connect_blocks(&checked, &[]).unwrap();
        (chain, block)
    }

    fn post(server: &super::Server, auth: Option<&str>, body: &str) -> crate::http::Response {
        server.answer(crate::http::Request {
            method: "POST",
            target: "/",
            authorization: auth,
            body: body.as_bytes(),
        })
    }

    fn ok_json(response: crate::http::Response) -> crate::json::Value {
        match response {
            crate::http::Response::Ok { content_type, body } => {
                assert_eq!(content_type, "application/json");
                assert!(body.ends_with('\n'), "{body:?}");
                crate::json::parse(body.as_bytes()).unwrap()
            }
            other => panic!("expected 200 OK JSON, got {other:?}"),
        }
    }

    fn field<'a>(object: &'a crate::json::Value, key: &str) -> &'a crate::json::Value {
        let crate::json::Value::Object(entries) = object else {
            panic!("not an object: {object:?}");
        };
        &entries
            .iter()
            .find(|(name, _)| name == key)
            .unwrap_or_else(|| panic!("missing key {key} in {object:?}"))
            .1
    }

    fn has_field(object: &crate::json::Value, key: &str) -> bool {
        let crate::json::Value::Object(entries) = object else {
            panic!("not an object: {object:?}");
        };
        entries.iter().any(|(name, _)| name == key)
    }

    #[test]
    fn base64_decoder_matches_standard_vectors_and_rejects_invalid_inputs() {
        for (plain, encoded) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0xff, 0x01, 0xff], "/wH/"),
            (&[0xfb, 0xef, 0xbe], "++++"),
        ] {
            assert_eq!(encode_base64(plain), encoded);
            assert_eq!(super::decode_base64(encoded).as_deref(), Some(plain));
        }
        assert!(super::decode_base64("nQB/pZw=").is_some());
        assert!(super::decode_base64("YQ==").is_some());
        assert!(super::decode_base64("YWE=").is_some());

        for bad in [
            "====",
            "a===",
            "Zg=",
            "Z===",
            "YR==",
            "YWF=",
            "invalid\0",
            "nQB/pZw=\0invalid",
            "nQB/pZw=invalid\0",
            "Zg==Zg==",
            "Zm8=Zm8=",
            "Zm9!",
            "abc",
        ] {
            assert_eq!(super::decode_base64(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn cookie_file_has_owner_only_permissions_and_is_deleted_on_drop() {
        let path = temp_cookie("perms");
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        {
            let server = super::Server::start(chain.view(), path.clone()).unwrap();
            let contents = std::fs::read_to_string(&path).unwrap();
            assert_eq!(contents, server.cookie.credentials);
            let secret = contents.strip_prefix("__cookie__:").unwrap();
            assert_eq!(secret.len(), 64);
            assert!(
                secret
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            );
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(!path.exists());
    }

    #[test]
    fn http_method_path_and_auth_are_checked() {
        let path = temp_cookie("auth");
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let server = super::Server::start(chain.view(), path).unwrap();

        assert_eq!(
            server.answer(crate::http::Request {
                method: "POST",
                target: "/other",
                authorization: None,
                body: b"",
            }),
            crate::http::Response::NotFound
        );
        assert_eq!(
            server.answer(crate::http::Request {
                method: "GET",
                target: "/",
                authorization: None,
                body: b"",
            }),
            crate::http::Response::MethodNotAllowed { allow: "POST" }
        );
        for bad_auth in [
            None,
            Some("Bearer abc"),
            Some("Basic not-valid-base64!"),
            Some(&format!("Basic {}", encode_base64(b"__cookie__:wrong"))),
        ] {
            assert_eq!(
                post(
                    &server,
                    bad_auth,
                    r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#
                ),
                crate::http::Response::Unauthorized {
                    authenticate: super::WWW_AUTHENTICATE,
                }
            );
        }

        for scheme in ["Basic", "basic", "BASIC"] {
            let good_auth = format!(
                "{scheme} {}",
                encode_base64(server.cookie.credentials.as_bytes())
            );
            let reply = ok_json(post(
                &server,
                Some(&good_auth),
                r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#,
            ));
            assert_eq!(field(&reply, "result").as_i64(), Some(0));
        }
    }

    #[test]
    fn rpc_methods_return_chain_state_and_errors() {
        let path = temp_cookie("methods");
        let (mut chain, block_1) = chain_with_connected_block();
        let server = super::Server::start(chain.view(), path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(server.cookie.credentials.as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let genesis_hash =
            crate::chain::hash_display(crate::chainparams::Network::Regtest.genesis().hash())
                .to_string();
        let block_1_hash = crate::chain::hash_display(block_1.header.hash()).to_string();

        let count = call(r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#);
        assert_eq!(field(&count, "jsonrpc").as_str(), Some("2.0"));
        assert_eq!(field(&count, "result").as_i64(), Some(1));
        assert_eq!(field(&count, "id").as_i64(), Some(1));

        let best = call(r#"{"jsonrpc":"2.0","id":2,"method":"getbestblockhash","params":[]}"#);
        assert_eq!(field(&best, "result").as_str(), Some(block_1_hash.as_str()));

        let hash_0 = call(r#"{"jsonrpc":"2.0","id":3,"method":"getblockhash","params":[0]}"#);
        assert_eq!(
            field(&hash_0, "result").as_str(),
            Some(genesis_hash.as_str())
        );

        let hash_1_named =
            call(r#"{"jsonrpc":"2.0","id":4,"method":"getblockhash","params":{"height":1}}"#);
        assert_eq!(
            field(&hash_1_named, "result").as_str(),
            Some(block_1_hash.as_str())
        );

        let out_of_range = call(r#"{"jsonrpc":"2.0","id":5,"method":"getblockhash","params":[2]}"#);
        assert_eq!(
            field(field(&out_of_range, "error"), "code").as_i64(),
            Some(-8)
        );

        let negative = call(r#"{"jsonrpc":"2.0","id":6,"method":"getblockhash","params":[-1]}"#);
        assert_eq!(field(field(&negative, "error"), "code").as_i64(), Some(-8));

        let bad_height_type =
            call(r#"{"jsonrpc":"2.0","id":7,"method":"getblockhash","params":["1"]}"#);
        assert_eq!(
            field(field(&bad_height_type, "error"), "code").as_i64(),
            Some(-3)
        );

        let header_gen = call(&format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"getblockheader","params":["{genesis_hash}"]}}"#
        ));
        let gen_obj = field(&header_gen, "result");
        assert_eq!(field(gen_obj, "hash").as_str(), Some(genesis_hash.as_str()));
        assert_eq!(field(gen_obj, "confirmations").as_i64(), Some(2));
        assert_eq!(field(gen_obj, "height").as_i64(), Some(0));
        assert_eq!(field(gen_obj, "version").as_i64(), Some(1));
        assert_eq!(field(gen_obj, "versionHex").as_str(), Some("00000001"));
        assert_eq!(field(gen_obj, "nTx").as_i64(), Some(1));
        assert!(!has_field(gen_obj, "previousblockhash"));
        assert_eq!(
            field(gen_obj, "nextblockhash").as_str(),
            Some(block_1_hash.as_str())
        );

        let header_1 = call(&format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"getblockheader","params":["{block_1_hash}",true]}}"#
        ));
        let h1_obj = field(&header_1, "result");
        assert_eq!(field(h1_obj, "confirmations").as_i64(), Some(1));
        assert_eq!(field(h1_obj, "height").as_i64(), Some(1));
        assert_eq!(
            field(h1_obj, "previousblockhash").as_str(),
            Some(genesis_hash.as_str())
        );
        assert!(!has_field(h1_obj, "nextblockhash"));

        let header_hex = call(&format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"getblockheader","params":{{"blockhash":"{block_1_hash}","verbose":false}}}}"#
        ));
        let mut raw = Vec::new();
        crate::serialize::Encode::encode(&block_1.header, &mut raw);
        assert_eq!(
            field(&header_hex, "result").as_str(),
            Some(super::hex_lower(&raw).as_str())
        );

        let unknown_hash = "0".repeat(64);
        let not_found = call(&format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"getblockheader","params":["{unknown_hash}"]}}"#
        ));
        assert_eq!(field(field(&not_found, "error"), "code").as_i64(), Some(-5));

        let bad_hex = call(
            r#"{"jsonrpc":"2.0","id":12,"method":"getblockheader","params":["zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"]}"#,
        );
        assert_eq!(field(field(&bad_hex, "error"), "code").as_i64(), Some(-8));

        let short_hash =
            call(r#"{"jsonrpc":"2.0","id":13,"method":"getblockheader","params":["abcd"]}"#);
        assert_eq!(
            field(field(&short_hash, "error"), "code").as_i64(),
            Some(-8)
        );

        let info = call(r#"{"jsonrpc":"2.0","id":14,"method":"getblockchaininfo","params":[]}"#);
        let info_obj = field(&info, "result");
        assert_eq!(field(info_obj, "chain").as_str(), Some("regtest"));
        assert_eq!(field(info_obj, "blocks").as_i64(), Some(1));
        assert_eq!(field(info_obj, "headers").as_i64(), Some(1));
        assert_eq!(
            field(info_obj, "bestblockhash").as_str(),
            Some(block_1_hash.as_str())
        );
        assert_eq!(field(info_obj, "bits").as_str(), Some("207fffff"));
        assert_eq!(field(info_obj, "pruned").as_bool(), Some(false));
        assert_eq!(
            field(info_obj, "warnings"),
            &crate::json::Value::Array(Vec::new())
        );

        let header_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: block_1.header.hash(),
            merkle_root: [0x22; 32],
            time: block_1.header.time + 10,
            ..block_1.header
        });
        chain
            .extend(
                crate::fixtures::headers_batch(&[header_2]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let header_2_hash = crate::chain::hash_display(header_2.hash()).to_string();
        let header_2_reply = call(&format!(
            r#"{{"jsonrpc":"2.0","id":15,"method":"getblockheader","params":["{header_2_hash}"]}}"#
        ));
        let h2_obj = field(&header_2_reply, "result");
        assert_eq!(field(h2_obj, "hash").as_str(), Some(header_2_hash.as_str()));
        assert_eq!(field(h2_obj, "confirmations").as_i64(), Some(-1));
        assert_eq!(field(h2_obj, "height").as_i64(), Some(2));
        assert_eq!(field(h2_obj, "nTx").as_i64(), Some(0));
        assert_eq!(
            field(h2_obj, "previousblockhash").as_str(),
            Some(block_1_hash.as_str())
        );
        assert!(!has_field(h2_obj, "nextblockhash"));

        let info_ahead =
            call(r#"{"jsonrpc":"2.0","id":16,"method":"getblockchaininfo","params":[]}"#);
        let info_ahead_obj = field(&info_ahead, "result");
        assert_eq!(field(info_ahead_obj, "blocks").as_i64(), Some(1));
        assert_eq!(field(info_ahead_obj, "headers").as_i64(), Some(2));

        assert!(!server.stop.get());
        let stopped = call(r#"{"jsonrpc":"2.0","id":17,"method":"stop","params":[]}"#);
        assert_eq!(field(&stopped, "result").as_str(), Some(super::STOP_RESULT));
        assert!(server.stop.get());
    }

    #[test]
    fn jsonrpc_v1_errors_batch_and_notifications_follow_protocol() {
        let path = temp_cookie("proto");
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        let server = super::Server::start(chain.view(), path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(server.cookie.credentials.as_bytes())
        );

        let parse_err = post(&server, Some(&auth), "{not json");
        match parse_err {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::InternalServerError);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-32700));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let missing_method = post(&server, Some(&auth), r#"{"id":1}"#);
        match missing_method {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::BadRequest);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-32600));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let unknown_v1 = post(
            &server,
            Some(&auth),
            r#"{"id":1,"method":"nope","params":[]}"#,
        );
        match unknown_v1 {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::NotFound);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-32601));
                assert!(field(&val, "result").is_null());
            }
            other => panic!("unexpected: {other:?}"),
        }

        let v1_ok = ok_json(post(
            &server,
            Some(&auth),
            r#"{"id":"x","method":"getblockcount","params":[]}"#,
        ));
        assert_eq!(field(&v1_ok, "result").as_i64(), Some(0));
        assert!(field(&v1_ok, "error").is_null());
        assert_eq!(field(&v1_ok, "id").as_str(), Some("x"));

        let notif = post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","method":"getblockcount","params":[]}"#,
        );
        assert_eq!(notif, crate::http::Response::NoContent);

        let batch = ok_json(post(
            &server,
            Some(&auth),
            r#"[{"jsonrpc":"2.0","id":1,"method":"getblockcount"},{"jsonrpc":"2.0","method":"getblockcount"},{"jsonrpc":"2.0","id":2,"method":"nope"}]"#,
        ));
        let crate::json::Value::Array(ref items) = batch else {
            panic!("expected array");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(field(&items[0], "result").as_i64(), Some(0));
        assert_eq!(
            field(field(&items[1], "error"), "code").as_i64(),
            Some(-32601)
        );

        let all_notif_batch = post(
            &server,
            Some(&auth),
            r#"[{"jsonrpc":"2.0","method":"getblockcount"}]"#,
        );
        assert_eq!(all_notif_batch, crate::http::Response::NoContent);

        let empty_batch = ok_json(post(&server, Some(&auth), "[]"));
        assert_eq!(empty_batch, crate::json::Value::Array(Vec::new()));
    }

    #[test]
    fn param_validation_request_edge_cases_and_batch_limits_are_enforced() {
        let path = temp_cookie("edges");
        let (chain, block_1) = chain_with_connected_block();
        let server = super::Server::start(chain.view(), path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(server.cookie.credentials.as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let block_1_hash = crate::chain::hash_display(block_1.header.hash()).to_string();
        let block_1_upper = block_1_hash.to_ascii_uppercase();

        for method in [
            "getblockcount",
            "getbestblockhash",
            "getblockchaininfo",
            "stop",
        ] {
            for params in ["[1]", "{\"extra\":1}"] {
                let err = call(&format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#
                ));
                assert_eq!(
                    field(field(&err, "error"), "code").as_i64(),
                    Some(-1),
                    "{method} {params}"
                );
            }
        }
        assert!(!server.stop.get());

        for (params, expected_code) in [
            ("[]", -1),
            ("[0,1]", -1),
            ("{\"unknown\":0}", -8),
            ("{\"height\":0,\"height\":1}", -8),
        ] {
            let err = call(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblockhash","params":{params}}}"#
            ));
            assert_eq!(
                field(field(&err, "error"), "code").as_i64(),
                Some(expected_code),
                "getblockhash {params}"
            );
        }

        let bad_low_nibble = format!("{}z", "0".repeat(63));
        for (params, expected_code) in [
            ("[]".to_owned(), -1),
            (format!("[\"{block_1_hash}\",true,1]"), -1),
            ("[123]".to_owned(), -3),
            (format!("[\"{block_1_hash}\",\"yes\"]"), -3),
            (format!("[\"{bad_low_nibble}\"]"), -8),
        ] {
            let err = call(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblockheader","params":{params}}}"#
            ));
            assert_eq!(
                field(field(&err, "error"), "code").as_i64(),
                Some(expected_code),
                "getblockheader {params}"
            );
        }

        let upper_and_null_verbose = call(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getblockheader","params":["{block_1_upper}",null]}}"#
        ));
        let hdr = field(&upper_and_null_verbose, "result");
        assert_eq!(field(hdr, "hash").as_str(), Some(block_1_hash.as_str()));
        assert_eq!(
            field(hdr, "merkleroot").as_str(),
            Some(super::hex_lower_reversed(&block_1.header.merkle_root).as_str())
        );
        assert_eq!(
            field(hdr, "time").as_i64(),
            Some(i64::from(block_1.header.time))
        );
        assert_eq!(
            field(hdr, "mediantime").as_i64(),
            Some(i64::from(block_1.header.time))
        );
        assert_eq!(
            field(hdr, "nonce").as_i64(),
            Some(i64::from(block_1.header.nonce))
        );
        assert_eq!(field(hdr, "bits").as_str(), Some("207fffff"));
        assert_eq!(
            field(hdr, "target").as_str(),
            Some("7fffff0000000000000000000000000000000000000000000000000000000000")
        );
        let diff: f64 = match field(hdr, "difficulty") {
            crate::json::Value::Number(number) => number.as_str().parse().unwrap(),
            other => panic!("{other:?}"),
        };
        assert!((diff - crate::pow::difficulty(block_1.header.bits)).abs() < 1e-24);
        assert_eq!(
            field(hdr, "chainwork").as_str(),
            Some("0000000000000000000000000000000000000000000000000000000000000004")
        );

        let top_level_primitive = post(&server, Some(&auth), "42");
        assert!(matches!(
            top_level_primitive,
            crate::http::Response::JsonError {
                status: crate::http::ErrorStatus::InternalServerError,
                ..
            }
        ));

        let v1_explicit = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":null}"#,
        ));
        assert!(!has_field(&v1_explicit, "jsonrpc"));
        assert!(field(&v1_explicit, "error").is_null());
        assert_eq!(field(&v1_explicit, "result").as_i64(), Some(1));

        let v1_app_err = post(
            &server,
            Some(&auth),
            r#"{"id":1,"method":"getblockhash","params":[99]}"#,
        );
        match v1_app_err {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::InternalServerError);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-8));
            }
            other => panic!("unexpected: {other:?}"),
        }

        for bad_v1 in [
            r#"{"jsonrpc":"3.0","id":1,"method":"getblockcount"}"#,
            r#"{"jsonrpc":2,"id":1,"method":"getblockcount"}"#,
            r#"{"id":1,"method":123}"#,
            r#"{"id":1,"method":"getblockcount","params":123}"#,
        ] {
            let reply = post(&server, Some(&auth), bad_v1);
            match reply {
                crate::http::Response::JsonError { status, body } => {
                    assert_eq!(status, crate::http::ErrorStatus::BadRequest, "{bad_v1}");
                    let val = crate::json::parse(body.as_bytes()).unwrap();
                    assert_eq!(
                        field(field(&val, "error"), "code").as_i64(),
                        Some(-32600),
                        "{bad_v1}"
                    );
                }
                other => panic!("unexpected for {bad_v1}: {other:?}"),
            }
        }

        let bad_v2 = call(r#"{"jsonrpc":"2.0"}"#);
        assert_eq!(field(&bad_v2, "jsonrpc").as_str(), Some("2.0"));
        assert_eq!(
            field(field(&bad_v2, "error"), "code").as_i64(),
            Some(-32600)
        );
        assert!(field(&bad_v2, "id").is_null());

        for bad_v2_id in [
            r#"{"jsonrpc":"2.0","id":true,"method":"getblockcount"}"#,
            r#"{"jsonrpc":"2.0","id":[1],"method":"getblockcount"}"#,
            r#"{"jsonrpc":"2.0","id":{"a":1},"method":"getblockcount"}"#,
        ] {
            let reply = call(bad_v2_id);
            assert_eq!(
                field(&reply, "jsonrpc").as_str(),
                Some("2.0"),
                "{bad_v2_id}"
            );
            assert_eq!(
                field(field(&reply, "error"), "code").as_i64(),
                Some(-32600),
                "{bad_v2_id}"
            );
            assert!(field(&reply, "id").is_null(), "{bad_v2_id}");
        }

        let v2_null_id = call(r#"{"jsonrpc":"2.0","id":null,"method":"getblockcount"}"#);
        assert_eq!(field(&v2_null_id, "result").as_i64(), Some(1));
        assert!(field(&v2_null_id, "id").is_null());

        let v2_unknown_notif = post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","method":"doesnotexist"}"#,
        );
        assert_eq!(v2_unknown_notif, crate::http::Response::NoContent);

        let v1_no_id = ok_json(post(
            &server,
            Some(&auth),
            r#"{"method":"getblockcount","params":[]}"#,
        ));
        assert_eq!(field(&v1_no_id, "result").as_i64(), Some(1));
        assert!(field(&v1_no_id, "error").is_null());
        assert!(field(&v1_no_id, "id").is_null());

        let v1_err_no_id = post(&server, Some(&auth), r#"{}"#);
        match v1_err_no_id {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::BadRequest);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-32600));
                assert!(field(&val, "id").is_null());
            }
            other => panic!("unexpected: {other:?}"),
        }

        let dup_keys = call(
            r#"{"jsonrpc":"2.0","jsonrpc":"1.0","id":1,"id":2,"method":"getblockcount","method":"stop","params":[],"params":[1]}"#,
        );
        assert_eq!(field(&dup_keys, "jsonrpc").as_str(), Some("2.0"));
        assert_eq!(field(&dup_keys, "id").as_i64(), Some(1));
        assert_eq!(field(&dup_keys, "result").as_i64(), Some(1));
        assert!(!server.stop.get());

        let batch_errors = call(r#"[42,{"jsonrpc":"2.0"}]"#);
        let crate::json::Value::Array(ref items) = batch_errors else {
            panic!("expected array");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(
            field(field(&items[0], "error"), "code").as_i64(),
            Some(-32600)
        );
        assert_eq!(
            field(field(&items[1], "error"), "code").as_i64(),
            Some(-32600)
        );
        assert!(field(&items[1], "id").is_null());

        let at_limit = format!(
            "[{}]",
            vec![r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount"}"#; super::BATCH_REQUESTS_MAX]
                .join(",")
        );
        let ok_batch = call(&at_limit);
        let crate::json::Value::Array(ref ok_items) = ok_batch else {
            panic!("expected array");
        };
        assert_eq!(ok_items.len(), super::BATCH_REQUESTS_MAX);

        let over_limit = format!(
            "[{}]",
            vec![
                r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount"}"#;
                super::BATCH_REQUESTS_MAX + 1
            ]
            .join(",")
        );
        assert!(matches!(
            post(&server, Some(&auth), &over_limit),
            crate::http::Response::JsonError {
                status: crate::http::ErrorStatus::BadRequest,
                ..
            }
        ));

        assert!(super::constant_time_eq(b"abc", b"abc"));
        assert!(!super::constant_time_eq(b"abc", b"abd"));
        assert!(!super::constant_time_eq(b"abc", b"bbc"));
        assert!(!super::constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn cookie_file_handles_stale_temp_and_cleans_up_on_errors() {
        let path = temp_cookie("stale-tmp");
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = std::path::PathBuf::from(tmp_os);
        std::fs::write(&tmp_path, b"stale").unwrap();
        let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
        {
            let server = super::Server::start(chain.view(), path.clone()).unwrap();
            assert!(!tmp_path.exists());
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                server.cookie.credentials
            );
        }
        assert!(!path.exists());

        let dir_tmp = temp_cookie("dir-tmp");
        let mut dir_tmp_os = dir_tmp.as_os_str().to_os_string();
        dir_tmp_os.push(".tmp");
        let dir_tmp_path = std::path::PathBuf::from(dir_tmp_os);
        std::fs::create_dir(&dir_tmp_path).unwrap();
        let dir_error = super::Server::start(chain.view(), dir_tmp).unwrap_err();
        assert!(
            matches!(
                dir_error.kind(),
                std::io::ErrorKind::IsADirectory | std::io::ErrorKind::PermissionDenied
            ),
            "{dir_error:?}"
        );
        std::fs::remove_dir(&dir_tmp_path).unwrap();

        let target_dir = temp_cookie("target-dir");
        let mut target_tmp_os = target_dir.as_os_str().to_os_string();
        target_tmp_os.push(".tmp");
        let target_tmp_path = std::path::PathBuf::from(target_tmp_os);
        std::fs::create_dir(&target_dir).unwrap();
        assert!(super::Server::start(chain.view(), target_dir.clone()).is_err());
        assert!(!target_tmp_path.exists());
        std::fs::remove_dir(&target_dir).unwrap();
    }

    #[test]
    fn server_serve_enforces_body_limit_and_stops_on_stop_rpc() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let path = temp_cookie("serve");
            let chain = crate::chain::Chain::new(crate::chainparams::Network::Regtest);
            let server = super::Server::start(chain.view(), path).unwrap();
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let auth = format!(
                "Basic {}",
                encode_base64(server.cookie.credentials.as_bytes())
            );

            let send = async |body: String| {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let request = format!(
                    "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\n\
                     Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).await.unwrap();
                response
            };

            assert_eq!(super::BODY_LENGTH_MAX, 65_536);
            let base = r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#;
            let exact_fit = format!("{base}{}", " ".repeat(super::BODY_LENGTH_MAX - base.len()));
            assert_eq!(exact_fit.len(), super::BODY_LENGTH_MAX);
            let too_big = format!("{exact_fit} ");

            let serve = server.serve(listener);
            let client = async {
                let ok_reply = send(exact_fit).await;
                assert!(ok_reply.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_reply}");
                assert!(ok_reply.contains("\"result\":0"), "{ok_reply}");

                let big_reply = send(too_big).await;
                assert!(
                    big_reply.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
                    "{big_reply}"
                );

                let stop_reply = send(String::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"stop","params":[]}"#,
                ))
                .await;
                assert!(
                    stop_reply.starts_with("HTTP/1.1 200 OK\r\n"),
                    "{stop_reply}"
                );
                assert!(stop_reply.contains(super::STOP_RESULT), "{stop_reply}");
            };

            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let mut serve_done = false;
            let mut client_done = false;
            std::future::poll_fn(|context| {
                if !client_done && client.as_mut().poll(context).is_ready() {
                    client_done = true;
                }
                if !serve_done && serve.as_mut().poll(context).is_ready() {
                    serve_done = true;
                }
                if serve_done && client_done {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
        });
    }
}

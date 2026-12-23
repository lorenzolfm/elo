use crate::http::{CacheControl, ErrorStatus, Response};
use crate::json::{Value, hex_lower};

pub(crate) const PREFIX: &str = "/rest/";

const HEADERS_COUNT_MAX: usize = 2_000;

const HEADERS_COUNT_DEFAULT: &str = "5";

const BLOCK_DETAILS_UNDO_LENGTH_MAX: u32 = 4 * 1024 * 1024;

const CONTENT_TYPE_BINARY: &str = "application/octet-stream";

const CONTENT_TYPE_HEX: &str = "text/plain";

const CONTENT_TYPE_JSON: &str = "application/json";

const FORMATS: &str = "output format not found (available: .bin, .hex, .json)";

const ENDPOINTS: &str = "REST endpoint not found (available: /rest/chaininfo.json, /rest/blockhashbyheight/<height>.<ext>, /rest/headers/<hash>.<ext>?count=<count>, /rest/block/<hash>.<ext>, /rest/block/notxdetails/<hash>.<ext>, /rest/blockpart/<hash>.<ext>?offset=<offset>&size=<size>)";

#[derive(Debug, PartialEq, Eq)]
struct Failure {
    status: ErrorStatus,
    message: String,
}

impl Failure {
    fn bad_request(message: impl Into<String>) -> Failure {
        Failure {
            status: ErrorStatus::BadRequest,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Failure {
        Failure {
            status: ErrorStatus::NotFound,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Failure {
        Failure {
            status: ErrorStatus::InternalServerError,
            message: message.into(),
        }
    }
}

impl From<Failure> for Response {
    fn from(failure: Failure) -> Response {
        Response::TextError {
            status: failure.status,
            body: format!("{}\r\n", failure.message),
        }
    }
}

impl From<crate::chain_owner::ChainCallError> for Failure {
    fn from(_: crate::chain_owner::ChainCallError) -> Failure {
        Failure::internal("Chain service unavailable")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Binary,
    Hex,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Resource<'a> {
    name: &'a str,
    format: Option<Format>,
    query: &'a str,
}

impl<'a> Resource<'a> {
    fn parse(target: &'a str) -> Resource<'a> {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (name, format) = match path.rsplit_once('.') {
            Some((name, "bin")) => (name, Some(Format::Binary)),
            Some((name, "hex")) => (name, Some(Format::Hex)),
            Some((name, "json")) => (name, Some(Format::Json)),
            Some((name, "")) => (name, None),
            _ => (path, None),
        };
        Resource {
            name,
            format,
            query,
        }
    }

    fn parameter(self, key: &str) -> Option<&'a str> {
        self.query.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (name == key).then_some(value)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransactionsView {
    Details,
    Txids,
}

fn require_format(format: Option<Format>) -> Result<Format, Failure> {
    format.ok_or_else(|| Failure::not_found(FORMATS))
}

pub(crate) async fn answer(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    chain_info: impl FnOnce() -> Value,
    target: &str,
) -> Response {
    let Some(path) = target.strip_prefix(PREFIX) else {
        return Failure::not_found(ENDPOINTS).into();
    };
    let result = if let Some(rest) = path.strip_prefix("block/notxdetails/") {
        block(
            chain,
            block_reads,
            Resource::parse(rest),
            TransactionsView::Txids,
        )
        .await
    } else if let Some(rest) = path.strip_prefix("block/") {
        block(
            chain,
            block_reads,
            Resource::parse(rest),
            TransactionsView::Details,
        )
        .await
    } else if let Some(rest) = path.strip_prefix("blockpart/") {
        block_part(chain, block_reads, Resource::parse(rest)).await
    } else if let Some(rest) = path.strip_prefix("headers/") {
        headers(chain, Resource::parse(rest)).await
    } else if let Some(rest) = path.strip_prefix("blockhashbyheight/") {
        block_hash_by_height(chain, Resource::parse(rest)).await
    } else {
        match Resource::parse(path) {
            Resource {
                name: "chaininfo",
                format: Some(Format::Json),
                ..
            } => Ok(json_response(chain_info().to_json())),
            Resource { name, .. } if name.split('.').next() == Some("chaininfo") => Err(
                Failure::not_found("output format not found (available: json)"),
            ),
            _ => Err(Failure::not_found(ENDPOINTS)),
        }
    };
    result.unwrap_or_else(Response::from)
}

fn json_response(mut json: String) -> Response {
    json.push('\n');
    Response::Content {
        content_type: CONTENT_TYPE_JSON,
        cache_control: CacheControl::NoStore,
        body: json.into_bytes(),
    }
}

fn binary_response(body: Vec<u8>, cache_control: CacheControl) -> Response {
    Response::Content {
        content_type: CONTENT_TYPE_BINARY,
        cache_control,
        body,
    }
}

fn hex_response(mut hex: String, cache_control: CacheControl) -> Response {
    hex.push('\n');
    Response::Content {
        content_type: CONTENT_TYPE_HEX,
        cache_control,
        body: hex.into_bytes(),
    }
}

fn parse_digits<T: std::str::FromStr>(text: &str) -> Option<T> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse().ok())?
}

fn parse_hash(text: &str) -> Result<bitcoin_hashes::sha256d::Hash, Failure> {
    crate::rpc::display_hash(text)
        .ok_or_else(|| Failure::bad_request(format!("Invalid hash: {text}")))
}

async fn block_hash_by_height(
    chain: &crate::chain::ChainHandle,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let height = parse_digits::<i32>(resource.name)
        .and_then(|height| usize::try_from(height).ok())
        .ok_or_else(|| Failure::bad_request(format!("Invalid height: {}", resource.name)))?;
    let hash = chain
        .block_hash(height)
        .await?
        .ok_or_else(|| Failure::not_found("Block height out of range"))?;
    let display = crate::chain::hash_display(hash).to_string();
    Ok(match require_format(resource.format)? {
        Format::Binary => binary_response(hash.as_byte_array().to_vec(), CacheControl::NoStore),
        Format::Hex => hex_response(display, CacheControl::NoStore),
        Format::Json => {
            json_response(Value::Object(vec![field("blockhash", Value::String(display))]).to_json())
        }
    })
}

async fn headers(
    chain: &crate::chain::ChainHandle,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let mut parts = resource.name.split('/');
    let (raw_count, raw_hash) = match (parts.next(), parts.next(), parts.next()) {
        (Some(hash), None, _) => (
            resource.parameter("count").unwrap_or(HEADERS_COUNT_DEFAULT),
            hash,
        ),
        (Some(count), Some(hash), None) => (count, hash),
        _ => {
            return Err(Failure::bad_request(
                "Invalid URI format. Expected /rest/headers/<hash>.<ext>?count=<count>",
            ));
        }
    };
    let count = parse_digits::<usize>(raw_count)
        .filter(|count| (1..=HEADERS_COUNT_MAX).contains(count))
        .ok_or_else(|| {
            Failure::bad_request(format!(
                "Header count is invalid or out of acceptable range (1-{HEADERS_COUNT_MAX}): {raw_count}"
            ))
        })?;
    let hash = parse_hash(raw_hash)?;
    let format = require_format(resource.format)?;
    let headers = chain.connected_headers(hash, count).await?;
    tokio::task::spawn_blocking(move || encode_headers(headers, format))
        .await
        .map_err(|_| Failure::internal("Headers could not be encoded"))
}

fn encode_headers(headers: Vec<crate::chain::HeaderInfo>, format: Format) -> Response {
    let raw = || -> Vec<u8> {
        headers
            .iter()
            .flat_map(|info| info.header.to_bytes())
            .collect()
    };
    match format {
        Format::Binary => binary_response(raw(), CacheControl::NoStore),
        Format::Hex => hex_response(hex_lower(&raw()), CacheControl::NoStore),
        Format::Json => json_response(
            Value::Array(
                headers
                    .into_iter()
                    .map(|info| Value::Object(crate::rpc::header_fields(info)))
                    .collect(),
            )
            .to_json(),
        ),
    }
}

async fn block_part(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let parameter = |key| {
        resource
            .parameter(key)
            .and_then(parse_digits::<usize>)
            .ok_or_else(|| Failure::bad_request(format!("Block part {key} missing or invalid")))
    };
    let offset = parameter("offset")?;
    let size = parameter("size")?;
    let format = resource.format;
    with_block(chain, block_reads, resource.name, move |plan, name| {
        let raw = plan.read_raw().map_err(|error| read_failure(error, name))?;
        let part = offset
            .checked_add(size)
            .filter(|_| size > 0)
            .and_then(|end| raw.get(offset..end))
            .ok_or_else(|| {
                Failure::bad_request(format!(
                    "Bad block part offset/size {offset}/{size} for {name}"
                ))
            })?;
        match require_format(format)? {
            Format::Binary => Ok(binary_response(part.to_vec(), CacheControl::Immutable)),
            Format::Hex => Ok(hex_response(hex_lower(part), CacheControl::Immutable)),
            Format::Json => Err(Failure::bad_request(
                "JSON output is not supported for this request type",
            )),
        }
    })
    .await
}

async fn block(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    resource: Resource<'_>,
    transactions: TransactionsView,
) -> Result<Response, Failure> {
    let network = chain.network();
    let format = resource.format;
    with_block(chain, block_reads, resource.name, move |plan, name| {
        let read_failure = |error| read_failure(error, name);
        match (require_format(format)?, transactions) {
            (Format::Binary, _) => Ok(binary_response(
                plan.read_raw().map_err(read_failure)?,
                CacheControl::Immutable,
            )),
            (Format::Hex, _) => Ok(hex_response(
                hex_lower(&plan.read_raw().map_err(read_failure)?),
                CacheControl::Immutable,
            )),
            (Format::Json, TransactionsView::Txids) => {
                let raw = plan.read_raw().map_err(read_failure)?;
                crate::rpc::block_json(&raw, plan.info())
                    .map(|value| json_response(value.to_json()))
                    .map_err(Failure::internal)
            }
            (Format::Json, TransactionsView::Details) => {
                let (raw, spent) = plan
                    .read_raw_and_spent(BLOCK_DETAILS_UNDO_LENGTH_MAX)
                    .map_err(read_failure)?
                    .ok_or_else(|| {
                        Failure::internal(format!(
                            "The outputs that {name} spends are too large for JSON"
                        ))
                    })?;
                block_details_json(&raw, spent, plan.info(), network)
                    .map(json_response)
                    .map_err(Failure::internal)
            }
        }
    })
    .await
}

async fn with_block(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    name: &str,
    encode: impl FnOnce(&crate::chain::BlockReadPlan, &str) -> Result<Response, Failure>
    + Send
    + 'static,
) -> Result<Response, Failure> {
    let hash = parse_hash(name)?;
    let permit = block_reads
        .clone()
        .acquire_owned()
        .await
        .expect("the block read semaphore is never closed");
    let plan = chain
        .block_read_plan(hash)
        .await?
        .map_err(|error| read_failure(error, name))?;
    let owned_name = String::from(name);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        encode(&plan, &owned_name)
    })
    .await
    .map_err(|_| read_failure(crate::chain::ReadStoredBlockError::ReadFailed, name))?
}

fn read_failure(error: crate::chain::ReadStoredBlockError, name: &str) -> Failure {
    use crate::chain::ReadStoredBlockError;
    match error {
        ReadStoredBlockError::NotFound => Failure::not_found(format!("{name} not found")),
        ReadStoredBlockError::NoDatadir => {
            Failure::not_found(format!("{name} not available (no datadir)"))
        }
        ReadStoredBlockError::NotStored => {
            Failure::not_found(format!("{name} not available (not fully downloaded)"))
        }
        ReadStoredBlockError::ReadFailed => Failure::internal(format!("I/O error reading {name}")),
    }
}

struct SpentCoin {
    generated: bool,
    height: u64,
    value: i64,
    script_pubkey: Vec<u8>,
}

fn block_details_json(
    raw: &[u8],
    spent: crate::utxo::UndoCoins,
    info: crate::chain::HeaderInfo,
    network: crate::chainparams::Network,
) -> Result<String, &'static str> {
    let (fields, txids) = crate::rpc::block_fields(raw, info)?;
    let height = u64::try_from(info.height).expect("a height fits in u64");
    let mut coins: std::collections::BTreeMap<crate::transaction::OutPoint, SpentCoin> = spent
        .into_iter()
        .map(|(outpoint, coin)| {
            let coin = SpentCoin {
                generated: coin.is_coinbase(),
                height: u64::from(coin.height().get()),
                value: coin.value().satoshis(),
                script_pubkey: coin.script_pubkey().as_slice().to_vec(),
            };
            (outpoint.outpoint(), coin)
        })
        .collect();
    let mut json = Value::Object(fields).to_json();
    let closing = json.pop();
    assert_eq!(closing, Some('}'));
    json.push_str(",\"tx\":[");
    let mut input = &raw[crate::block::BLOCK_HEADER_SIZE..];
    let count = crate::serialize::read_compact_size(&mut input).expect("a scanned block decodes");
    assert_eq!(count, txids.len());
    for (index, txid) in txids.into_iter().enumerate() {
        let start = input;
        let transaction =
            <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut input)
                .expect("a scanned transaction decodes");
        let raw_transaction = &start[..start.len() - input.len()];
        let hashed = crate::transaction::HashedTransaction::new(transaction);
        assert_eq!(hashed.txid(), txid);
        if index > 0 {
            json.push(',');
        }
        let value = transaction_details(&hashed, raw_transaction, &mut coins, network)?;
        json.push_str(&value.to_json());
        for (vout, output) in (0_u32..).zip(hashed.transaction().outputs()) {
            coins.insert(
                crate::transaction::OutPoint { txid, vout },
                SpentCoin {
                    generated: index == 0,
                    height,
                    value: output.value,
                    script_pubkey: output.script_pubkey.clone(),
                },
            );
        }
    }
    assert!(input.is_empty());
    json.push_str("]}");
    Ok(json)
}

fn transaction_details(
    hashed: &crate::transaction::HashedTransaction,
    raw: &[u8],
    coins: &mut std::collections::BTreeMap<crate::transaction::OutPoint, SpentCoin>,
    network: crate::chainparams::Network,
) -> Result<Value, &'static str> {
    let transaction = hashed.transaction();
    let is_coinbase = transaction.coinbase_input().is_some();
    let mut fee = -transaction
        .outputs()
        .iter()
        .map(|output| output.value)
        .sum::<i64>();
    let mut vin = Vec::with_capacity(transaction.inputs().len());
    for input in transaction.inputs() {
        let mut fields = if is_coinbase {
            vec![field(
                "coinbase",
                Value::String(hex_lower(&input.script_sig)),
            )]
        } else {
            let previous = input.previous_output;
            vec![
                field(
                    "txid",
                    Value::String(crate::chain::hash_display(previous.txid).to_string()),
                ),
                field("vout", Value::unsigned(u64::from(previous.vout))),
                field(
                    "scriptSig",
                    crate::script_text::script_sig_json(&input.script_sig),
                ),
            ]
        };
        if !input.witness.is_empty() {
            fields.push(field(
                "txinwitness",
                Value::hex_array(input.witness.items()),
            ));
        }
        if !is_coinbase {
            let coin = coins
                .remove(&input.previous_output)
                .ok_or("Undo data does not have a spent output")?;
            fee += coin.value;
            fields.push(field(
                "prevout",
                Value::Object(vec![
                    field("generated", Value::Bool(coin.generated)),
                    field("height", Value::unsigned(coin.height)),
                    field("value", Value::btc_amount(coin.value)),
                    field(
                        "scriptPubKey",
                        crate::script_text::script_pubkey_json(&coin.script_pubkey, network),
                    ),
                ]),
            ));
        }
        fields.push(field(
            "sequence",
            Value::unsigned(u64::from(input.sequence)),
        ));
        vin.push(Value::Object(fields));
    }
    let vout = (0_u32..)
        .zip(transaction.outputs())
        .map(|(index, output)| {
            Value::Object(vec![
                field("value", Value::btc_amount(output.value)),
                field("n", Value::unsigned(u64::from(index))),
                field(
                    "scriptPubKey",
                    crate::script_text::script_pubkey_json(&output.script_pubkey, network),
                ),
            ])
        })
        .collect();
    let mut fields = crate::rpc::transaction_head_fields(hashed, raw);
    fields.push(field("vin", Value::Array(vin)));
    fields.push(field("vout", Value::Array(vout)));
    if !is_coinbase {
        assert!(fee >= 0);
        fields.push(field("fee", Value::btc_amount(fee)));
    }
    fields.push(field("hex", Value::String(hex_lower(raw))));
    Ok(Value::Object(fields))
}

fn field(name: &str, value: Value) -> (String, Value) {
    (String::from(name), value)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_failed_block_read_has_a_status_and_a_reason() {
        use crate::chain::ReadStoredBlockError;
        use crate::http::ErrorStatus;
        for (error, status, body) in [
            (
                ReadStoredBlockError::NotFound,
                ErrorStatus::NotFound,
                "ab not found\r\n",
            ),
            (
                ReadStoredBlockError::NoDatadir,
                ErrorStatus::NotFound,
                "ab not available (no datadir)\r\n",
            ),
            (
                ReadStoredBlockError::NotStored,
                ErrorStatus::NotFound,
                "ab not available (not fully downloaded)\r\n",
            ),
            (
                ReadStoredBlockError::ReadFailed,
                ErrorStatus::InternalServerError,
                "I/O error reading ab\r\n",
            ),
        ] {
            assert_eq!(
                crate::http::Response::from(super::read_failure(error, "ab")),
                crate::http::Response::TextError {
                    status,
                    body: String::from(body),
                }
            );
        }
    }
}

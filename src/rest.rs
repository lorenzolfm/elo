use crate::http::{CacheControl, ErrorStatus, Response};
use crate::json::{Value, hex_lower};

pub(crate) const PREFIX: &str = "/rest/";

const HEADERS_COUNT_MAX: usize = 2_000;

const HEADERS_COUNT_DEFAULT: &str = "5";

const CONTENT_TYPE_BINARY: &str = "application/octet-stream";

const CONTENT_TYPE_HEX: &str = "text/plain";

const CONTENT_TYPE_JSON: &str = "application/json";

const FORMATS: &str = "output format not found (available: .bin, .hex, .json)";

const ENDPOINTS: &str = "REST endpoint not found (available: /rest/chaininfo.json, /rest/blockhashbyheight/<height>.<ext>, /rest/headers/<hash>.<ext>?count=<count>, /rest/block/<hash>.<ext>, /rest/block/notxdetails/<hash>.<ext>, /rest/blockpart/<hash>.<ext>?offset=<offset>&size=<size>, /rest/tx/<txid>.<ext>, /rest/mempool/info.json, /rest/mempool/contents.json, /rest/getutxos/[checkmempool/]<txid>-<n>.<ext>, /rest/blockfilter/<filtertype>/<hash>.<ext>, /rest/blockfilterheaders/<filtertype>/<hash>.<ext>?count=<count>, /rest/spenttxouts/<hash>.<ext>)";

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
    indexes: crate::index::IndexConfig,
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
    } else if let Some(rest) = path.strip_prefix("tx/") {
        transaction(chain, block_reads, indexes, Resource::parse(rest)).await
    } else if let Some(rest) = path.strip_prefix("mempool/") {
        mempool(chain, Resource::parse(rest)).await
    } else if let Some(rest) = path.strip_prefix("getutxos/") {
        get_utxos(chain, Resource::parse(rest)).await
    } else if let Some(rest) = path.strip_prefix("blockfilter/") {
        block_filter(chain, block_reads, indexes, Resource::parse(rest)).await
    } else if let Some(rest) = path.strip_prefix("blockfilterheaders/") {
        block_filter_headers(chain, block_reads, indexes, Resource::parse(rest)).await
    } else if let Some(rest) = path.strip_prefix("spenttxouts/") {
        spent_txouts(chain, block_reads, Resource::parse(rest)).await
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
                let block = crate::rpc::block_details::BlockWithSpent::read(plan, network)
                    .map_err(read_failure)?
                    .ok_or_else(|| {
                        Failure::internal(format!(
                            "The outputs that {name} spends are too large for JSON"
                        ))
                    })?;
                block
                    .into_json(crate::rpc::block_details::TransactionDetails::FeeAndPrevouts)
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
        ReadStoredBlockError::Pruned => {
            Failure::not_found(format!("{name} not available (pruned data)"))
        }
        ReadStoredBlockError::ReadFailed => Failure::internal(format!("I/O error reading {name}")),
    }
}

fn field(name: &str, value: Value) -> (String, Value) {
    (String::from(name), value)
}

async fn block_read_slot(
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
) -> std::sync::Arc<tokio::sync::OwnedSemaphorePermit> {
    let permit = block_reads
        .clone()
        .acquire_owned()
        .await
        .expect("the block read semaphore is never closed");
    std::sync::Arc::new(permit)
}

fn read_index_failure(error: crate::chain::ReadIndexError, name: &str) -> Failure {
    use crate::chain::ReadIndexError;
    match error {
        ReadIndexError::BlockNotFound
        | ReadIndexError::BlockNotConnected
        | ReadIndexError::FilterNotFound
        | ReadIndexError::TransactionNotFound => Failure::not_found(format!("{name} not found")),
        ReadIndexError::CommitInFlight => Failure::internal("Storage commit in flight"),
        ReadIndexError::ElectrumIndexSyncing => Failure::internal("Electrum index is syncing"),
        ReadIndexError::Index(error) => Failure::internal(error.to_string()),
    }
}

fn read_utxo_failure(error: crate::chain::ReadUtxoError) -> Failure {
    use crate::chain::ReadUtxoError;
    match error {
        ReadUtxoError::CommitInFlight => Failure::internal("Storage commit in flight"),
        ReadUtxoError::ChangedDuringScan => {
            Failure::internal("The UTXO set on disk changed during the scan. Try again.")
        }
        ReadUtxoError::ScanTaskFailed => Failure::internal("Unable to read UTXO set"),
        ReadUtxoError::MissingDuringReorg => Failure::internal(
            "An output is not available during a chain reorganization. Try again.",
        ),
        ReadUtxoError::Storage(error) => {
            Failure::internal(format!("Unable to read UTXO set: {error}"))
        }
    }
}

fn mempool_failure(error: &crate::mempool::Error) -> Failure {
    Failure::internal(error.to_string())
}

async fn transaction(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    indexes: crate::index::IndexConfig,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let txid = parse_hash(resource.name)?;
    let network = chain.network();
    if txid.as_byte_array() == &network.genesis().merkle_root {
        return Err(Failure::not_found(format!("{} not found", resource.name)));
    }
    if let Some(raw) = chain.raw_mempool_transaction(txid).await? {
        let format = require_format(resource.format)?;
        return match format {
            Format::Binary => Ok(binary_response(raw, CacheControl::NoStore)),
            Format::Hex => tokio::task::spawn_blocking(move || {
                hex_response(hex_lower(&raw), CacheControl::NoStore)
            })
            .await
            .map_err(|_| Failure::internal("Transaction could not be encoded")),
            Format::Json => tokio::task::spawn_blocking(move || {
                let decoded =
                    <crate::transaction::Transaction as crate::serialize::Decode>::decode(
                        &mut raw.as_slice(),
                    )
                    .map_err(|_| Failure::internal("Transaction decode failed"))?;
                let hashed = crate::transaction::HashedTransaction::new(decoded);
                Ok(json_response(
                    crate::rpc::rest_transaction_json(&hashed, &raw, None, network).to_json(),
                ))
            })
            .await
            .map_err(|_| Failure::internal("Transaction could not be encoded"))?,
        };
    }
    if !indexes.txindex {
        return Err(Failure::not_found(format!("{} not found", resource.name)));
    }
    let format = resource.format;
    let read_slot = block_read_slot(block_reads).await;
    chain
        .read_indexed_transaction(txid, read_slot, move |indexed| {
            encode_confirmed_transaction(&indexed, format, network)
        })
        .await?
        .map_err(|error| read_index_failure(error, resource.name))?
}

fn encode_confirmed_transaction(
    indexed: &crate::chain::IndexedTransaction,
    format: Option<Format>,
    network: crate::chainparams::Network,
) -> Result<Response, Failure> {
    let bytes = indexed.stored.bytes();
    match require_format(format)? {
        Format::Binary => Ok(binary_response(bytes.to_vec(), CacheControl::Immutable)),
        Format::Hex => Ok(hex_response(hex_lower(bytes), CacheControl::Immutable)),
        Format::Json => Ok(json_response(
            crate::rpc::rest_transaction_json(
                &indexed.transaction,
                bytes,
                Some(indexed.stored.block_hash),
                network,
            )
            .to_json(),
        )),
    }
}

async fn mempool(
    chain: &crate::chain::ChainHandle,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    match resource {
        Resource {
            name: "info",
            format: Some(Format::Json),
            ..
        } => {
            let info = chain.mempool_info(crate::net::clock()).await?;
            Ok(json_response(
                crate::rpc::mempool::info_json(info).to_json(),
            ))
        }
        Resource { name, .. } if name.split('.').next() == Some("info") => Err(Failure::not_found(
            "output format not found (available: json)",
        )),
        Resource {
            name: "contents",
            format: Some(Format::Json),
            ..
        } => mempool_contents(chain, resource).await,
        Resource { name, .. } if name.split('.').next() == Some("contents") => Err(
            Failure::not_found("output format not found (available: json)"),
        ),
        _ => Err(Failure::not_found(ENDPOINTS)),
    }
}

fn parse_bool_parameter(resource: Resource<'_>, key: &str, default: bool) -> Result<bool, Failure> {
    match resource.parameter(key) {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(value) => Err(Failure::bad_request(format!(
            "Invalid boolean parameter {key}: {value}"
        ))),
    }
}

async fn mempool_contents(
    chain: &crate::chain::ChainHandle,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let is_verbose = parse_bool_parameter(resource, "verbose", true)?;
    let has_sequence = parse_bool_parameter(resource, "mempool_sequence", false)?;
    if is_verbose && has_sequence {
        return Err(Failure::bad_request(
            "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")",
        ));
    }
    if is_verbose {
        let entries = chain
            .mempool_entries()
            .await?
            .map_err(|error| mempool_failure(&error))?;
        return tokio::task::spawn_blocking(move || {
            let object = Value::Object(
                entries
                    .iter()
                    .map(|entry| {
                        let txid = crate::chain::hash_display(entry.txid).to_string();
                        (txid, crate::rpc::mempool::entry_json(entry))
                    })
                    .collect(),
            );
            json_response(object.to_json())
        })
        .await
        .map_err(|_| Failure::internal("Mempool contents could not be encoded"));
    }
    if has_sequence {
        let (txids, sequence) = chain
            .mempool_txids_with_sequence()
            .await?
            .map_err(|error| mempool_failure(&error))?;
        return tokio::task::spawn_blocking(move || {
            let object = Value::Object(vec![
                field("txids", crate::rpc::mempool::hashes_value(txids)),
                field("mempool_sequence", Value::unsigned(sequence)),
            ]);
            json_response(object.to_json())
        })
        .await
        .map_err(|_| Failure::internal("Mempool contents could not be encoded"));
    }
    let txids = chain
        .mempool_txids()
        .await?
        .map_err(|error| mempool_failure(&error))?;
    tokio::task::spawn_blocking(move || {
        json_response(crate::rpc::mempool::hashes_value(txids).to_json())
    })
    .await
    .map_err(|_| Failure::internal("Mempool contents could not be encoded"))
}

fn parse_getutxos_request(
    name: &str,
) -> Result<
    (
        crate::mempool_desk::CoinView,
        Vec<crate::transaction::OutPoint>,
    ),
    Failure,
> {
    if name.is_empty() {
        return Err(Failure::bad_request("Error: empty request"));
    }
    let parts: Vec<&str> = name.split('/').collect();
    let (view, outpoint_parts) = match parts.first().copied() {
        Some("checkmempool") => (crate::mempool_desk::CoinView::ChainAndMempool, &parts[1..]),
        _ => (crate::mempool_desk::CoinView::Chain, parts.as_slice()),
    };
    if outpoint_parts.is_empty() {
        return Err(Failure::bad_request("Error: empty request"));
    }
    if outpoint_parts.len() > crate::mempool_desk::UNSPENT_BATCH_MAX {
        return Err(Failure::bad_request(format!(
            "Error: max outpoints exceeded (max: {}, tried: {})",
            crate::mempool_desk::UNSPENT_BATCH_MAX,
            outpoint_parts.len()
        )));
    }
    let mut outpoints = Vec::with_capacity(outpoint_parts.len());
    for part in outpoint_parts {
        let Some((raw_txid, raw_vout)) = part.split_once('-') else {
            return Err(Failure::bad_request("Parse error"));
        };
        let Some(txid) = crate::rpc::display_hash(raw_txid) else {
            return Err(Failure::bad_request("Parse error"));
        };
        let Some(vout) = parse_digits::<u32>(raw_vout) else {
            return Err(Failure::bad_request("Parse error"));
        };
        outpoints.push(crate::transaction::OutPoint { txid, vout });
    }
    assert_eq!(outpoints.len(), outpoint_parts.len());
    Ok((view, outpoints))
}

async fn get_utxos(
    chain: &crate::chain::ChainHandle,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let (view, outpoints) = parse_getutxos_request(resource.name)?;
    let format = require_format(resource.format)?;
    let batch = chain
        .unspent_outputs(outpoints, view)
        .await?
        .map_err(read_utxo_failure)?;
    let network = chain.network();
    tokio::task::spawn_blocking(move || encode_getutxos(batch, format, network))
        .await
        .map_err(|_| Failure::internal("UTXO response could not be encoded"))?
}

fn encode_getutxos(
    batch: crate::mempool_desk::UnspentBatch,
    format: Format,
    network: crate::chainparams::Network,
) -> Result<Response, Failure> {
    let chain_height = i32::try_from(batch.chain_height)
        .map_err(|_| Failure::internal("Chain height exceeds i32"))?;
    match format {
        Format::Binary | Format::Hex => {
            let mut bitmap = vec![0u8; batch.coins.len().div_ceil(8)];
            let mut hit_count = 0usize;
            for (index, coin) in batch.coins.iter().enumerate() {
                if coin.is_some() {
                    bitmap[index / 8] |= 1u8 << (index % 8);
                    hit_count += 1;
                }
            }
            let mut out = Vec::new();
            out.extend_from_slice(&chain_height.to_le_bytes());
            out.extend_from_slice(batch.chain_tip_hash.as_byte_array());
            crate::serialize::write_compact_size(&mut out, bitmap.len());
            out.extend_from_slice(&bitmap);
            crate::serialize::write_compact_size(&mut out, hit_count);
            for coin in batch.coins.iter().flatten() {
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&coin.height.to_le_bytes());
                out.extend_from_slice(&coin.value.satoshis().to_le_bytes());
                crate::serialize::write_compact_size(&mut out, coin.script_pubkey.len());
                out.extend_from_slice(&coin.script_pubkey);
            }
            Ok(match format {
                Format::Binary => binary_response(out, CacheControl::NoStore),
                Format::Hex => hex_response(hex_lower(&out), CacheControl::NoStore),
                Format::Json => unreachable!(),
            })
        }
        Format::Json => {
            let mut bitmap = String::with_capacity(batch.coins.len());
            let mut utxos = Vec::new();
            for coin in &batch.coins {
                if let Some(coin) = coin {
                    bitmap.push('1');
                    utxos.push(Value::Object(vec![
                        field("height", Value::unsigned(u64::from(coin.height))),
                        field("value", Value::btc_amount(coin.value.satoshis())),
                        field(
                            "scriptPubKey",
                            crate::script_text::script_pubkey_json(&coin.script_pubkey, network),
                        ),
                    ]));
                } else {
                    bitmap.push('0');
                }
            }
            let object = Value::Object(vec![
                field("chainHeight", Value::integer(i64::from(chain_height))),
                field(
                    "chaintipHash",
                    Value::String(crate::chain::hash_display(batch.chain_tip_hash).to_string()),
                ),
                field("bitmap", Value::String(bitmap)),
                field("utxos", Value::Array(utxos)),
            ]);
            Ok(json_response(object.to_json()))
        }
    }
}

async fn block_filter(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    indexes: crate::index::IndexConfig,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let mut parts = resource.name.split('/');
    let (filtertype, raw_hash) = match (parts.next(), parts.next(), parts.next()) {
        (Some(filtertype), Some(hash), None) => (filtertype, hash),
        _ => {
            return Err(Failure::bad_request(
                "Invalid URI format. Expected /rest/blockfilter/<filtertype>/<blockhash>",
            ));
        }
    };
    if filtertype != "basic" {
        return Err(Failure::bad_request(format!(
            "Unknown filtertype {filtertype}"
        )));
    }
    let hash = parse_hash(raw_hash)?;
    if !indexes.blockfilterindex {
        return Err(Failure::not_found(
            "Block filter index is not enabled for filtertype basic",
        ));
    }
    let format = resource.format;
    let read_slot = block_read_slot(block_reads).await;
    chain
        .read_filter_by_hash(hash, read_slot, move |stored| {
            encode_block_filter(stored, format)
        })
        .await?
        .map_err(|error| read_index_failure(error, raw_hash))?
}

fn encode_block_filter(
    stored: crate::index::StoredFilter,
    format: Option<Format>,
) -> Result<Response, Failure> {
    let bytes = stored.bytes();
    let serialized = || -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len() + 9);
        crate::serialize::write_compact_size(&mut out, bytes.len());
        out.extend_from_slice(bytes);
        out
    };
    match require_format(format)? {
        Format::Binary => Ok(binary_response(serialized(), CacheControl::Immutable)),
        Format::Hex => Ok(hex_response(
            hex_lower(&serialized()),
            CacheControl::Immutable,
        )),
        Format::Json => Ok(json_response(
            Value::Object(vec![field("filter", Value::String(hex_lower(bytes)))]).to_json(),
        )),
    }
}

async fn block_filter_headers(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    indexes: crate::index::IndexConfig,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let mut parts = resource.name.split('/');
    let (filtertype, raw_count, raw_hash) = match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some(filtertype), Some(hash), None, _) => (
            filtertype,
            resource.parameter("count").unwrap_or(HEADERS_COUNT_DEFAULT),
            hash,
        ),
        (Some(filtertype), Some(count), Some(hash), None) => (filtertype, count, hash),
        _ => {
            return Err(Failure::bad_request(
                "Invalid URI format. Expected /rest/blockfilterheaders/<filtertype>/<blockhash>.<ext>?count=<count>",
            ));
        }
    };
    if filtertype != "basic" {
        return Err(Failure::bad_request(format!(
            "Unknown filtertype {filtertype}"
        )));
    }
    let count = parse_digits::<usize>(raw_count)
        .filter(|count| (1..=HEADERS_COUNT_MAX).contains(count))
        .ok_or_else(|| {
            Failure::bad_request(format!(
                "Header count is invalid or out of acceptable range (1-{HEADERS_COUNT_MAX}): {raw_count}"
            ))
        })?;
    let hash = parse_hash(raw_hash)?;
    let format = require_format(resource.format)?;
    if !indexes.blockfilterindex {
        return Err(Failure::not_found(
            "Block filter index is not enabled for filtertype basic",
        ));
    }
    let read_slot = block_read_slot(block_reads).await;
    let headers = chain
        .read_connected_filter_headers(hash, count, read_slot)
        .await?
        .map_err(|error| read_index_failure(error, raw_hash))?;
    tokio::task::spawn_blocking(move || encode_filter_headers(headers, format))
        .await
        .map_err(|_| Failure::internal("Filter headers could not be encoded"))
}

fn encode_filter_headers(headers: Vec<bitcoin_hashes::sha256d::Hash>, format: Format) -> Response {
    let raw = || -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 32);
        for header in &headers {
            out.extend_from_slice(header.as_byte_array());
        }
        out
    };
    match format {
        Format::Binary => binary_response(raw(), CacheControl::NoStore),
        Format::Hex => hex_response(hex_lower(&raw()), CacheControl::NoStore),
        Format::Json => json_response(
            Value::Array(
                headers
                    .into_iter()
                    .map(|header| Value::String(crate::chain::hash_display(header).to_string()))
                    .collect(),
            )
            .to_json(),
        ),
    }
}

async fn spent_txouts(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let network = chain.network();
    let format = resource.format;
    with_block(chain, block_reads, resource.name, move |plan, name| {
        let read_failure = |error| read_failure(error, name);
        let block = crate::rpc::block_details::BlockWithSpent::read(plan, network)
            .map_err(read_failure)?
            .ok_or_else(|| {
                Failure::internal(format!("The outputs that {name} spends are too large"))
            })?;
        match require_format(format)? {
            Format::Binary => block
                .into_spent_txouts_binary()
                .map(|bytes| binary_response(bytes, CacheControl::Immutable))
                .map_err(Failure::internal),
            Format::Hex => block
                .into_spent_txouts_binary()
                .map(|bytes| hex_response(hex_lower(&bytes), CacheControl::Immutable))
                .map_err(Failure::internal),
            Format::Json => block
                .into_spent_txouts_json()
                .map(json_response)
                .map_err(Failure::internal),
        }
    })
    .await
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
                ReadStoredBlockError::Pruned,
                ErrorStatus::NotFound,
                "ab not available (pruned data)\r\n",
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

    #[test]
    fn parse_getutxos_request_validates_checkmempool_format_and_cap() {
        let txid = "aa".repeat(32);
        let parsed_txid = crate::rpc::display_hash(&txid).unwrap();

        let (view, outpoints) = super::parse_getutxos_request(&format!("{txid}-0")).unwrap();
        assert_eq!(view, crate::mempool_desk::CoinView::Chain);
        assert_eq!(
            outpoints,
            vec![crate::transaction::OutPoint {
                txid: parsed_txid,
                vout: 0,
            }]
        );

        let (view, outpoints) =
            super::parse_getutxos_request(&format!("checkmempool/{txid}-1/{txid}-2")).unwrap();
        assert_eq!(view, crate::mempool_desk::CoinView::ChainAndMempool);
        assert_eq!(outpoints.len(), 2);
        assert_eq!(outpoints[0].vout, 1);
        assert_eq!(outpoints[1].vout, 2);

        let fifteen = (0..15)
            .map(|i| format!("{txid}-{i}"))
            .collect::<Vec<_>>()
            .join("/");
        assert_eq!(super::parse_getutxos_request(&fifteen).unwrap().1.len(), 15);

        let sixteen = (0..16)
            .map(|i| format!("{txid}-{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let err = super::parse_getutxos_request(&sixteen).unwrap_err();
        assert_eq!(err.status, crate::http::ErrorStatus::BadRequest);
        assert!(err.message.contains("max outpoints exceeded"), "{err:?}");

        for invalid in [
            "",
            "checkmempool",
            "checkmempool/",
            &txid,
            &format!("{txid}-"),
            &format!("{txid}--1"),
            &format!("{txid}-4294967296"),
            &format!("zz{}-0", &txid[2..]),
            &format!("{txid}-0/"),
        ] {
            let err = super::parse_getutxos_request(invalid).unwrap_err();
            assert_eq!(
                err.status,
                crate::http::ErrorStatus::BadRequest,
                "{invalid}"
            );
        }
    }

    #[test]
    fn encode_getutxos_encodes_binary_hex_and_json_with_multibyte_bitmap() {
        let tip = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let coin =
            |height: u32, satoshis: i64, script: &[u8]| crate::mempool_desk::UnspentBatchCoin {
                height,
                value: crate::transaction::Amount::from_satoshis(satoshis).unwrap(),
                script_pubkey: script.to_vec(),
            };
        let coins = vec![
            Some(coin(10, 5_000, &[0x51])),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(coin(
                crate::mempool_desk::MEMPOOL_COIN_HEIGHT,
                1_000,
                &[0x52],
            )),
        ];
        let batch = crate::mempool_desk::UnspentBatch {
            chain_height: 105,
            chain_tip_hash: tip,
            coins,
        };
        let crate::http::Response::Content {
            content_type,
            cache_control,
            body: bin_body,
        } = super::encode_getutxos(
            batch.clone(),
            super::Format::Binary,
            crate::chainparams::Network::Regtest,
        )
        .unwrap()
        else {
            panic!("expected content response");
        };
        assert_eq!(content_type, "application/octet-stream");
        assert_eq!(cache_control, crate::http::CacheControl::NoStore);

        let mut expected_bin = Vec::new();
        expected_bin.extend_from_slice(&105i32.to_le_bytes());
        expected_bin.extend_from_slice(&[0x11; 32]);
        expected_bin.extend_from_slice(&[0x02, 0x01, 0x01]);
        expected_bin.push(0x02);
        expected_bin.extend_from_slice(&0u32.to_le_bytes());
        expected_bin.extend_from_slice(&10u32.to_le_bytes());
        expected_bin.extend_from_slice(&5_000i64.to_le_bytes());
        expected_bin.extend_from_slice(&[0x01, 0x51]);
        expected_bin.extend_from_slice(&0u32.to_le_bytes());
        expected_bin.extend_from_slice(&crate::mempool_desk::MEMPOOL_COIN_HEIGHT.to_le_bytes());
        expected_bin.extend_from_slice(&1_000i64.to_le_bytes());
        expected_bin.extend_from_slice(&[0x01, 0x52]);
        assert_eq!(bin_body, expected_bin);

        let crate::http::Response::Content {
            content_type,
            cache_control,
            body: hex_body,
        } = super::encode_getutxos(
            batch.clone(),
            super::Format::Hex,
            crate::chainparams::Network::Regtest,
        )
        .unwrap()
        else {
            panic!("expected content response");
        };
        assert_eq!(content_type, "text/plain");
        assert_eq!(cache_control, crate::http::CacheControl::NoStore);
        assert_eq!(
            String::from_utf8(hex_body).unwrap(),
            format!("{}\n", crate::json::hex_lower(&expected_bin))
        );

        let crate::http::Response::Content {
            content_type,
            cache_control,
            body: json_body,
        } = super::encode_getutxos(
            batch,
            super::Format::Json,
            crate::chainparams::Network::Regtest,
        )
        .unwrap()
        else {
            panic!("expected content response");
        };
        assert_eq!(content_type, "application/json");
        assert_eq!(cache_control, crate::http::CacheControl::NoStore);
        let json = String::from_utf8(json_body).unwrap();
        assert!(json.contains("\"chainHeight\":105,"), "{json}");
        assert!(json.contains("\"bitmap\":\"100000001\","), "{json}");
        assert!(json.contains("\"height\":10,"), "{json}");
        assert!(json.contains("\"height\":2147483647,"), "{json}");
    }

    #[test]
    fn encode_block_filter_and_headers_match_formats_and_cache_control() {
        let filter = crate::index::StoredFilter {
            block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array([0x01; 32]),
            filter_hash: bitcoin_hashes::sha256d::Hash::from_byte_array([0x02; 32]),
            filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array([0x03; 32]),
            bytes: vec![0x01, 0xaa, 0xbb],
        };
        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_block_filter(filter.clone(), Some(super::Format::Binary)).unwrap()
        else {
            panic!("expected content");
        };
        assert_eq!(content_type, "application/octet-stream");
        assert_eq!(cache_control, crate::http::CacheControl::Immutable);
        assert_eq!(body, vec![0x03, 0x01, 0xaa, 0xbb]);

        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_block_filter(filter.clone(), Some(super::Format::Hex)).unwrap()
        else {
            panic!("expected content");
        };
        assert_eq!(content_type, "text/plain");
        assert_eq!(cache_control, crate::http::CacheControl::Immutable);
        assert_eq!(body, b"0301aabb\n");

        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_block_filter(filter, Some(super::Format::Json)).unwrap()
        else {
            panic!("expected content");
        };
        assert_eq!(content_type, "application/json");
        assert_eq!(cache_control, crate::http::CacheControl::NoStore);
        assert_eq!(body, b"{\"filter\":\"01aabb\"}\n");

        let h1 = bitcoin_hashes::sha256d::Hash::from_byte_array([0x10; 32]);
        let mut h2_bytes = [0x20; 32];
        h2_bytes[0] = 0x21;
        let h2 = bitcoin_hashes::sha256d::Hash::from_byte_array(h2_bytes);
        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_filter_headers(vec![h1, h2], super::Format::Binary)
        else {
            panic!("expected content");
        };
        assert_eq!(content_type, "application/octet-stream");
        assert_eq!(cache_control, crate::http::CacheControl::NoStore);
        assert_eq!(body.len(), 64);
        assert_eq!(&body[..32], &[0x10; 32]);
        assert_eq!(&body[32..], &h2_bytes);

        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_filter_headers(vec![h1, h2], super::Format::Json)
        else {
            panic!("expected content");
        };
        assert_eq!(content_type, "application/json");
        assert_eq!(cache_control, crate::http::CacheControl::NoStore);
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!(
                "[\"{}\",\"{}\"]\n",
                crate::chain::hash_display(h1),
                crate::chain::hash_display(h2)
            )
        );
    }

    #[test]
    fn parse_bool_parameter_handles_defaults_and_rejects_invalid_values() {
        let empty = super::Resource::parse("contents.json");
        assert_eq!(
            super::parse_bool_parameter(empty, "verbose", true),
            Ok(true)
        );
        assert_eq!(
            super::parse_bool_parameter(empty, "mempool_sequence", false),
            Ok(false)
        );
        let explicit = super::Resource::parse("contents.json?verbose=false&mempool_sequence=true");
        assert_eq!(
            super::parse_bool_parameter(explicit, "verbose", true),
            Ok(false)
        );
        assert_eq!(
            super::parse_bool_parameter(explicit, "mempool_sequence", false),
            Ok(true)
        );
        let invalid = super::Resource::parse("contents.json?verbose=1");
        assert_eq!(
            super::parse_bool_parameter(invalid, "verbose", true)
                .unwrap_err()
                .status,
            crate::http::ErrorStatus::BadRequest
        );
    }
}

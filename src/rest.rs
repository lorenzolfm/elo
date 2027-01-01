use crate::http::{CacheControl, ErrorStatus, Response};
use crate::json::{Value, hex_lower};

pub(crate) const PREFIX: &str = "/rest/";

const HEADERS_COUNT_MAX: usize = 2_000;

const _: () = assert!(HEADERS_COUNT_MAX == crate::p2p_bounds::CFHEADERS_COUNT_MAX);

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

    fn service_unavailable(message: impl Into<String>) -> Failure {
        Failure {
            status: ErrorStatus::ServiceUnavailable,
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
    fn from(error: crate::chain_owner::ChainCallError) -> Failure {
        match error {
            crate::chain_owner::ChainCallError::Closed => {
                Failure::service_unavailable("Chain service unavailable. Try again.")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Bytes(ByteEncoding),
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByteEncoding {
    Binary,
    Hex,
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
            Some((name, "bin")) => (name, Some(Format::Bytes(ByteEncoding::Binary))),
            Some((name, "hex")) => (name, Some(Format::Bytes(ByteEncoding::Hex))),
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
            } => Ok(json_response(chain_info().to_json(), CacheControl::NoStore)),
            Resource { name, .. } if name.split('.').next() == Some("chaininfo") => Err(
                Failure::not_found("output format not found (available: json)"),
            ),
            _ => Err(Failure::not_found(ENDPOINTS)),
        }
    };
    result.unwrap_or_else(Response::from)
}

fn json_response(mut json: String, cache_control: CacheControl) -> Response {
    json.push('\n');
    Response::Content {
        content_type: CONTENT_TYPE_JSON,
        cache_control,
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

fn binary_or_hex_response<'a>(
    encoding: ByteEncoding,
    bytes: impl Into<std::borrow::Cow<'a, [u8]>>,
    cache_control: CacheControl,
) -> Response {
    let bytes = bytes.into();
    match encoding {
        ByteEncoding::Binary => binary_response(bytes.into_owned(), cache_control),
        ByteEncoding::Hex => hex_response(hex_lower(&bytes), cache_control),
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

fn parse_header_count(raw_count: &str) -> Result<usize, Failure> {
    parse_digits::<usize>(raw_count)
        .filter(|count| (1..=HEADERS_COUNT_MAX).contains(count))
        .ok_or_else(|| {
            Failure::bad_request(format!(
                "Header count is invalid or out of acceptable range (1-{HEADERS_COUNT_MAX}): {raw_count}"
            ))
        })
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
        Format::Bytes(ByteEncoding::Binary) => {
            binary_response(hash.as_byte_array().to_vec(), CacheControl::NoStore)
        }
        Format::Bytes(ByteEncoding::Hex) => hex_response(display, CacheControl::NoStore),
        Format::Json => json_response(
            Value::Object(vec![field("blockhash", Value::String(display))]).to_json(),
            CacheControl::NoStore,
        ),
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
    let count = parse_header_count(raw_count)?;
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
        Format::Bytes(encoding) => binary_or_hex_response(encoding, raw(), CacheControl::NoStore),
        Format::Json => json_response(
            Value::Array(
                headers
                    .into_iter()
                    .map(|info| Value::Object(crate::rpc::header_fields(info)))
                    .collect(),
            )
            .to_json(),
            CacheControl::NoStore,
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
            Format::Bytes(encoding) => Ok(binary_or_hex_response(
                encoding,
                part,
                CacheControl::Immutable,
            )),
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
            (Format::Bytes(encoding), _) => Ok(binary_or_hex_response(
                encoding,
                plan.read_raw().map_err(read_failure)?,
                CacheControl::Immutable,
            )),
            (Format::Json, TransactionsView::Txids) => {
                let raw = plan.read_raw().map_err(read_failure)?;
                crate::rpc::block_json(&raw, plan.info())
                    .map(|value| json_response(value.to_json(), CacheControl::NoStore))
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
                    .map(|json| json_response(json, CacheControl::NoStore))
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
    use crate::index::{IndexError, IndexErrorKind};
    const CHANGED_DURING_READ: IndexError = IndexError::new(IndexErrorKind::ChangedDuringRead);
    match error {
        ReadIndexError::BlockNotFound
        | ReadIndexError::BlockNotConnected
        | ReadIndexError::FilterNotFound
        | ReadIndexError::TransactionNotFound => Failure::not_found(format!("{name} not found")),
        ReadIndexError::CommitInFlight => {
            Failure::service_unavailable("Node storage is busy. Try again.")
        }
        ReadIndexError::ElectrumIndexSyncing => {
            Failure::service_unavailable("Electrum index is syncing. Try again.")
        }
        ReadIndexError::Index(CHANGED_DURING_READ) => {
            Failure::service_unavailable(CHANGED_DURING_READ.to_string())
        }
        ReadIndexError::Index(error) => Failure::internal(error.to_string()),
    }
}

fn read_utxo_failure(error: crate::chain::ReadUtxoError) -> Failure {
    use crate::chain::ReadUtxoError;
    match error {
        ReadUtxoError::CommitInFlight => {
            Failure::service_unavailable("Node storage is busy. Try again.")
        }
        ReadUtxoError::ChangedDuringScan => {
            Failure::service_unavailable("The UTXO set on disk changed during the scan. Try again.")
        }
        ReadUtxoError::ScanTaskFailed => Failure::internal("Unable to read UTXO set"),
        ReadUtxoError::MissingDuringReorg => Failure::service_unavailable(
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
    let format = require_format(resource.format)?;
    if let Some(raw) = chain.raw_mempool_transaction(txid).await? {
        return match format {
            Format::Bytes(ByteEncoding::Binary) => Ok(binary_response(raw, CacheControl::NoStore)),
            Format::Bytes(ByteEncoding::Hex) => tokio::task::spawn_blocking(move || {
                hex_response(hex_lower(&raw), CacheControl::NoStore)
            })
            .await
            .map_err(|_| Failure::internal("Transaction could not be encoded")),
            Format::Json => tokio::task::spawn_blocking(move || {
                let mut input = raw.as_slice();
                let decoded =
                    <crate::transaction::Transaction as crate::serialize::Decode>::decode(
                        &mut input,
                    )
                    .map_err(|_| Failure::internal("Transaction decode failed"))?;
                assert!(input.is_empty());
                let hashed = crate::transaction::HashedTransaction::new(decoded);
                assert_eq!(hashed.txid(), txid);
                Ok(json_response(
                    crate::rpc::rest_transaction_json(&hashed, &raw, None, network).to_json(),
                    CacheControl::NoStore,
                ))
            })
            .await
            .map_err(|_| Failure::internal("Transaction could not be encoded"))?,
        };
    }
    if !indexes.txindex {
        return Err(Failure::not_found(format!(
            "{} not found (enable --txindex to serve confirmed transactions)",
            resource.name
        )));
    }
    let read_slot = block_read_slot(block_reads).await;
    chain
        .read_indexed_transaction(txid, read_slot, move |indexed| {
            encode_confirmed_transaction(&indexed, format, network)
        })
        .await?
        .map_err(|error| read_index_failure(error, resource.name))
}

fn encode_confirmed_transaction(
    indexed: &crate::chain::IndexedTransaction,
    format: Format,
    network: crate::chainparams::Network,
) -> Response {
    let bytes = indexed.stored.bytes();
    assert!(!bytes.is_empty());
    assert_eq!(indexed.transaction.txid(), indexed.stored.txid);
    match format {
        Format::Bytes(encoding) => binary_or_hex_response(encoding, bytes, CacheControl::NoStore),
        Format::Json => json_response(
            crate::rpc::rest_transaction_json(
                &indexed.transaction,
                bytes,
                Some(indexed.stored.block_hash),
                network,
            )
            .to_json(),
            CacheControl::NoStore,
        ),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MempoolContentsMode {
    Verbose,
    Txids,
    TxidsWithSequence,
}

fn is_mempool_resource_with_wrong_format(resource: Resource<'_>, expected: &str) -> bool {
    if resource.name == expected {
        return resource.format != Some(Format::Json);
    }
    resource.format.is_none()
        && resource
            .name
            .strip_prefix(expected)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|extension| !extension.contains('.'))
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
                CacheControl::NoStore,
            ))
        }
        Resource {
            name: "contents",
            format: Some(Format::Json),
            ..
        } => mempool_contents(chain, resource).await,
        _ if is_mempool_resource_with_wrong_format(resource, "info")
            || is_mempool_resource_with_wrong_format(resource, "contents") =>
        {
            Err(Failure::not_found(
                "output format not found (available: json)",
            ))
        }
        _ => Err(Failure::bad_request(
            "Invalid URI format. Expected /rest/mempool/<info|contents>.json",
        )),
    }
}

fn parse_bool_parameter(resource: Resource<'_>, key: &str, default: bool) -> Result<bool, Failure> {
    assert!(!key.is_empty());
    match resource.parameter(key) {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(Failure::bad_request(format!(
            "The \"{key}\" query parameter must be either \"true\" or \"false\"."
        ))),
    }
}

fn parse_mempool_contents_mode(resource: Resource<'_>) -> Result<MempoolContentsMode, Failure> {
    let is_verbose = parse_bool_parameter(resource, "verbose", true)?;
    let has_sequence = parse_bool_parameter(resource, "mempool_sequence", false)?;
    match (is_verbose, has_sequence) {
        (true, false) => Ok(MempoolContentsMode::Verbose),
        (false, false) => Ok(MempoolContentsMode::Txids),
        (false, true) => Ok(MempoolContentsMode::TxidsWithSequence),
        (true, true) => Err(Failure::bad_request(
            "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")",
        )),
    }
}

async fn encode_mempool_json(
    encode: impl FnOnce() -> Value + Send + 'static,
) -> Result<Response, Failure> {
    tokio::task::spawn_blocking(move || json_response(encode().to_json(), CacheControl::NoStore))
        .await
        .map_err(|_| Failure::internal("Mempool contents could not be encoded"))
}

async fn mempool_contents(
    chain: &crate::chain::ChainHandle,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    match parse_mempool_contents_mode(resource)? {
        MempoolContentsMode::Verbose => {
            let entries = chain
                .mempool_entries()
                .await?
                .map_err(|error| mempool_failure(&error))?;
            encode_mempool_json(move || {
                Value::Object(
                    entries
                        .iter()
                        .map(|entry| {
                            let txid = crate::chain::hash_display(entry.txid).to_string();
                            (txid, crate::rpc::mempool::entry_json(entry))
                        })
                        .collect(),
                )
            })
            .await
        }
        MempoolContentsMode::TxidsWithSequence => {
            let (txids, sequence) = chain
                .mempool_txids_with_sequence()
                .await?
                .map_err(|error| mempool_failure(&error))?;
            encode_mempool_json(move || {
                Value::Object(vec![
                    field("txids", crate::rpc::mempool::hashes_value(txids)),
                    field("mempool_sequence", Value::unsigned(sequence.get())),
                ])
            })
            .await
        }
        MempoolContentsMode::Txids => {
            let txids = chain
                .mempool_txids()
                .await?
                .map_err(|error| mempool_failure(&error))?;
            encode_mempool_json(move || crate::rpc::mempool::hashes_value(txids)).await
        }
    }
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
    let mut parts = name.split('/');
    let first = parts.next().expect("split yields at least one segment");
    let (view, first_outpoint) = if first == "checkmempool" {
        (crate::mempool_desk::CoinView::ChainAndMempool, None)
    } else {
        (crate::mempool_desk::CoinView::Chain, Some(first))
    };
    let count = usize::from(first_outpoint.is_some()) + parts.clone().count();
    if count == 0 {
        return Err(Failure::bad_request("Error: empty request"));
    }
    if count > crate::mempool_desk::UNSPENT_BATCH_MAX {
        return Err(Failure::bad_request(format!(
            "Error: max outpoints exceeded (max: {}, tried: {count})",
            crate::mempool_desk::UNSPENT_BATCH_MAX,
        )));
    }
    let mut outpoints = Vec::with_capacity(count);
    for part in first_outpoint.into_iter().chain(parts) {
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
    assert!(!outpoints.is_empty());
    assert_eq!(outpoints.len(), count);
    assert!(outpoints.len() <= crate::mempool_desk::UNSPENT_BATCH_MAX);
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

fn encode_getutxos_binary(batch: &crate::mempool_desk::UnspentBatch, chain_height: i32) -> Vec<u8> {
    assert!(!batch.coins.is_empty());
    assert!(batch.coins.len() <= crate::mempool_desk::UNSPENT_BATCH_MAX);
    let mut bitmap = vec![0u8; batch.coins.len().div_ceil(8)];
    let mut hit_count = 0usize;
    for (index, coin) in batch.coins.iter().enumerate() {
        if coin.is_some() {
            bitmap[index / 8] |= 1u8 << (index % 8);
            hit_count += 1;
        }
    }
    assert!(hit_count <= batch.coins.len());
    let mut out = Vec::new();
    out.extend_from_slice(&chain_height.to_le_bytes());
    out.extend_from_slice(batch.chain_tip_hash.as_byte_array());
    crate::serialize::write_compact_size(&mut out, bitmap.len());
    out.extend_from_slice(&bitmap);
    crate::serialize::write_compact_size(&mut out, hit_count);
    for coin in batch.coins.iter().flatten() {
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&coin.height.wire_height().to_le_bytes());
        out.extend_from_slice(&coin.value.satoshis().to_le_bytes());
        crate::serialize::write_compact_size(&mut out, coin.script_pubkey.len());
        out.extend_from_slice(&coin.script_pubkey);
    }
    out
}

fn encode_getutxos(
    batch: crate::mempool_desk::UnspentBatch,
    format: Format,
    network: crate::chainparams::Network,
) -> Result<Response, Failure> {
    assert!(!batch.coins.is_empty());
    assert!(batch.coins.len() <= crate::mempool_desk::UNSPENT_BATCH_MAX);
    let chain_height = i32::try_from(batch.chain_height)
        .map_err(|_| Failure::internal("Chain height exceeds i32"))?;
    match format {
        Format::Bytes(encoding) => Ok(binary_or_hex_response(
            encoding,
            encode_getutxos_binary(&batch, chain_height),
            CacheControl::NoStore,
        )),
        Format::Json => {
            let mut bitmap = String::with_capacity(batch.coins.len());
            let mut utxos = Vec::new();
            for coin in &batch.coins {
                if let Some(coin) = coin {
                    bitmap.push('1');
                    utxos.push(Value::Object(vec![
                        field(
                            "height",
                            Value::unsigned(u64::from(coin.height.wire_height())),
                        ),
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
            assert_eq!(bitmap.len(), batch.coins.len());
            assert!(utxos.len() <= batch.coins.len());
            let object = Value::Object(vec![
                field("chainHeight", Value::integer(i64::from(chain_height))),
                field(
                    "chaintipHash",
                    Value::String(crate::chain::hash_display(batch.chain_tip_hash).to_string()),
                ),
                field("bitmap", Value::String(bitmap)),
                field("utxos", Value::Array(utxos)),
            ]);
            Ok(json_response(object.to_json(), CacheControl::NoStore))
        }
    }
}

fn require_indexed_filter_type(
    raw: &str,
    indexes: crate::index::IndexConfig,
) -> Result<crate::protocol::BlockFilterType, Failure> {
    match (raw, indexes.blockfilterindex) {
        ("basic", true) => Ok(crate::protocol::BlockFilterType::Basic),
        ("basic", false) => Err(Failure::bad_request(
            "Index is not enabled for filtertype basic (enable --blockfilterindex)",
        )),
        _ => Err(Failure::bad_request(format!(
            "Unknown filtertype {raw} (available: basic)"
        ))),
    }
}

struct BlockFilterRequest {
    hash: bitcoin_hashes::sha256d::Hash,
    filter_type: crate::protocol::BlockFilterType,
    format: Format,
    read_slot: std::sync::Arc<tokio::sync::OwnedSemaphorePermit>,
}

async fn block_filter_request(
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    indexes: crate::index::IndexConfig,
    raw_filtertype: &str,
    raw_hash: &str,
    format: Option<Format>,
) -> Result<BlockFilterRequest, Failure> {
    let hash = parse_hash(raw_hash)?;
    let filter_type = require_indexed_filter_type(raw_filtertype, indexes)?;
    let format = require_format(format)?;
    let read_slot = block_read_slot(block_reads).await;
    Ok(BlockFilterRequest {
        hash,
        filter_type,
        format,
        read_slot,
    })
}

async fn block_filter(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    indexes: crate::index::IndexConfig,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let mut parts = resource.name.split('/');
    let (raw_filtertype, raw_hash) = match (parts.next(), parts.next(), parts.next()) {
        (Some(filtertype), Some(hash), None) => (filtertype, hash),
        _ => {
            return Err(Failure::bad_request(
                "Invalid URI format. Expected /rest/blockfilter/<filtertype>/<blockhash>.<ext>",
            ));
        }
    };
    let request = block_filter_request(
        block_reads,
        indexes,
        raw_filtertype,
        raw_hash,
        resource.format,
    )
    .await?;
    chain
        .read_filter_by_hash(request.hash, request.read_slot, move |stored| {
            encode_block_filter(request.filter_type, stored, request.format)
        })
        .await?
        .map_err(|error| read_index_failure(error, raw_hash))
}

fn encode_block_filter(
    filter_type: crate::protocol::BlockFilterType,
    stored: crate::index::StoredFilter,
    format: Format,
) -> Response {
    let bytes = stored.bytes();
    let serialized = || -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 32 + 9 + bytes.len());
        out.push(filter_type.to_wire());
        out.extend_from_slice(stored.block_hash.as_byte_array());
        crate::serialize::write_compact_size(&mut out, bytes.len());
        out.extend_from_slice(bytes);
        assert!(out.len() >= 1 + 32 + 1 + bytes.len());
        out
    };
    match format {
        Format::Bytes(encoding) => {
            binary_or_hex_response(encoding, serialized(), CacheControl::Immutable)
        }
        Format::Json => json_response(
            Value::Object(vec![field("filter", Value::String(hex_lower(bytes)))]).to_json(),
            CacheControl::Immutable,
        ),
    }
}

async fn block_filter_headers(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    indexes: crate::index::IndexConfig,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    let mut parts = resource.name.split('/');
    let (raw_filtertype, raw_count, raw_hash) = match (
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
    let count = parse_header_count(raw_count)?;
    let request = block_filter_request(
        block_reads,
        indexes,
        raw_filtertype,
        raw_hash,
        resource.format,
    )
    .await?;
    let headers = chain
        .read_connected_filter_headers(request.hash, count, request.read_slot)
        .await?
        .map_err(|error| read_index_failure(error, raw_hash))?;
    tokio::task::spawn_blocking(move || encode_filter_headers(headers, request.format))
        .await
        .map_err(|_| Failure::internal("Filter headers could not be encoded"))
}

fn encode_filter_headers(headers: Vec<bitcoin_hashes::sha256d::Hash>, format: Format) -> Response {
    assert!(headers.len() <= HEADERS_COUNT_MAX);
    let raw = || -> Vec<u8> {
        let mut out = Vec::with_capacity(headers.len() * 32);
        for header in &headers {
            out.extend_from_slice(header.as_byte_array());
        }
        assert_eq!(out.len(), headers.len() * 32);
        out
    };
    match format {
        Format::Bytes(encoding) => binary_or_hex_response(encoding, raw(), CacheControl::NoStore),
        Format::Json => json_response(
            Value::Array(
                headers
                    .into_iter()
                    .map(|header| Value::String(crate::chain::hash_display(header).to_string()))
                    .collect(),
            )
            .to_json(),
            CacheControl::NoStore,
        ),
    }
}

async fn spent_txouts(
    chain: &crate::chain::ChainHandle,
    block_reads: &std::sync::Arc<tokio::sync::Semaphore>,
    resource: Resource<'_>,
) -> Result<Response, Failure> {
    if resource.name.contains('/') {
        return Err(Failure::bad_request(
            "Invalid URI format. Expected /rest/spenttxouts/<hash>.<ext>",
        ));
    }
    let _hash = parse_hash(resource.name)?;
    let format = require_format(resource.format)?;
    let network = chain.network();
    with_block(chain, block_reads, resource.name, move |plan, name| {
        let read_failure = |error| read_failure(error, name);
        let block = crate::rpc::block_details::BlockWithSpent::read(plan, network)
            .map_err(read_failure)?
            .ok_or_else(|| {
                Failure::internal(format!("The outputs that {name} spends are too large"))
            })?;
        match format {
            Format::Bytes(encoding) => block
                .into_spent_txouts_binary()
                .map(|bytes| binary_or_hex_response(encoding, bytes, CacheControl::Immutable))
                .map_err(Failure::internal),
            Format::Json => block
                .into_spent_txouts_json()
                .map(|json| json_response(json, CacheControl::Immutable))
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
    fn a_failed_index_read_has_a_status_and_a_reason() {
        use crate::chain::ReadIndexError;
        use crate::http::ErrorStatus;
        use crate::index::{IndexError, IndexErrorKind};
        let storage_error = crate::storage::StorageError::NeedsRecovery;
        let index_error = IndexError::from(storage_error);
        let index_body = format!("{index_error}\r\n");
        for (error, status, body) in [
            (
                ReadIndexError::BlockNotFound,
                ErrorStatus::NotFound,
                String::from("ab not found\r\n"),
            ),
            (
                ReadIndexError::BlockNotConnected,
                ErrorStatus::NotFound,
                String::from("ab not found\r\n"),
            ),
            (
                ReadIndexError::FilterNotFound,
                ErrorStatus::NotFound,
                String::from("ab not found\r\n"),
            ),
            (
                ReadIndexError::TransactionNotFound,
                ErrorStatus::NotFound,
                String::from("ab not found\r\n"),
            ),
            (
                ReadIndexError::CommitInFlight,
                ErrorStatus::ServiceUnavailable,
                String::from("Node storage is busy. Try again.\r\n"),
            ),
            (
                ReadIndexError::ElectrumIndexSyncing,
                ErrorStatus::ServiceUnavailable,
                String::from("Electrum index is syncing. Try again.\r\n"),
            ),
            (
                ReadIndexError::Index(IndexError::new(IndexErrorKind::ChangedDuringRead)),
                ErrorStatus::ServiceUnavailable,
                String::from("index changed during the read, try again\r\n"),
            ),
            (
                ReadIndexError::Index(IndexError::new(IndexErrorKind::CorruptTxid)),
                ErrorStatus::InternalServerError,
                String::from("stored txid index is corrupt\r\n"),
            ),
            (
                ReadIndexError::Index(IndexError::new(IndexErrorKind::ReadTaskFailed)),
                ErrorStatus::InternalServerError,
                String::from("index read task failed\r\n"),
            ),
            (
                ReadIndexError::Index(index_error),
                ErrorStatus::InternalServerError,
                index_body,
            ),
        ] {
            assert_eq!(
                crate::http::Response::from(super::read_index_failure(error, "ab")),
                crate::http::Response::TextError { status, body }
            );
        }
    }

    #[test]
    fn a_failed_utxo_read_has_a_status_and_a_reason() {
        use crate::chain::ReadUtxoError;
        use crate::http::ErrorStatus;
        let storage_error = crate::storage::StorageError::NeedsRecovery;
        let storage_body = format!("Unable to read UTXO set: {storage_error}\r\n");
        for (error, status, body) in [
            (
                ReadUtxoError::CommitInFlight,
                ErrorStatus::ServiceUnavailable,
                String::from("Node storage is busy. Try again.\r\n"),
            ),
            (
                ReadUtxoError::ChangedDuringScan,
                ErrorStatus::ServiceUnavailable,
                String::from("The UTXO set on disk changed during the scan. Try again.\r\n"),
            ),
            (
                ReadUtxoError::MissingDuringReorg,
                ErrorStatus::ServiceUnavailable,
                String::from(
                    "An output is not available during a chain reorganization. Try again.\r\n",
                ),
            ),
            (
                ReadUtxoError::ScanTaskFailed,
                ErrorStatus::InternalServerError,
                String::from("Unable to read UTXO set\r\n"),
            ),
            (
                ReadUtxoError::Storage(storage_error),
                ErrorStatus::InternalServerError,
                storage_body,
            ),
        ] {
            assert_eq!(
                crate::http::Response::from(super::read_utxo_failure(error)),
                crate::http::Response::TextError { status, body }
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
        let coin = |height: crate::mempool_desk::UnspentCoinHeight,
                    satoshis: i64,
                    script: &[u8]| crate::mempool_desk::UnspentBatchCoin {
            height,
            value: crate::transaction::Amount::from_satoshis(satoshis).unwrap(),
            script_pubkey: script.to_vec(),
        };
        let coins = vec![
            Some(coin(
                crate::mempool_desk::UnspentCoinHeight::Confirmed(
                    std::num::NonZeroU32::new(10).unwrap(),
                ),
                5_000,
                &[0x51],
            )),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(coin(
                crate::mempool_desk::UnspentCoinHeight::Mempool,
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
            super::Format::Bytes(super::ByteEncoding::Binary),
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
            super::Format::Bytes(super::ByteEncoding::Hex),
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
        let block_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x01; 32]);
        let filter = crate::index::StoredFilter {
            block_hash,
            filter_hash: bitcoin_hashes::sha256d::Hash::from_byte_array([0x02; 32]),
            filter_header: bitcoin_hashes::sha256d::Hash::from_byte_array([0x03; 32]),
            bytes: vec![0x01, 0xaa, 0xbb],
        };
        let mut expected_bin = Vec::with_capacity(1 + 32 + 4);
        expected_bin.push(crate::blockfilter::BASIC_FILTER_TYPE);
        expected_bin.extend_from_slice(block_hash.as_byte_array());
        expected_bin.extend_from_slice(&[0x03, 0x01, 0xaa, 0xbb]);

        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_block_filter(
            crate::protocol::BlockFilterType::Basic,
            filter.clone(),
            super::Format::Bytes(super::ByteEncoding::Binary),
        )
        else {
            panic!("expected content");
        };
        assert_eq!(content_type, "application/octet-stream");
        assert_eq!(cache_control, crate::http::CacheControl::Immutable);
        assert_eq!(body, expected_bin);

        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_block_filter(
            crate::protocol::BlockFilterType::Basic,
            filter.clone(),
            super::Format::Bytes(super::ByteEncoding::Hex),
        )
        else {
            panic!("expected content");
        };
        assert_eq!(content_type, "text/plain");
        assert_eq!(cache_control, crate::http::CacheControl::Immutable);
        assert_eq!(
            String::from_utf8(body).unwrap(),
            format!("{}\n", crate::json::hex_lower(&expected_bin))
        );

        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_block_filter(
            crate::protocol::BlockFilterType::Basic,
            filter,
            super::Format::Json,
        )
        else {
            panic!("expected content");
        };
        assert_eq!(content_type, "application/json");
        assert_eq!(cache_control, crate::http::CacheControl::Immutable);
        assert_eq!(body, b"{\"filter\":\"01aabb\"}\n");

        let h1 = bitcoin_hashes::sha256d::Hash::from_byte_array([0x10; 32]);
        let mut h2_bytes = [0x20; 32];
        h2_bytes[0] = 0x21;
        let h2 = bitcoin_hashes::sha256d::Hash::from_byte_array(h2_bytes);
        let crate::http::Response::Content {
            content_type,
            cache_control,
            body,
        } = super::encode_filter_headers(
            vec![h1, h2],
            super::Format::Bytes(super::ByteEncoding::Binary),
        )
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
    fn parse_mempool_contents_mode_handles_defaults_and_rejects_invalid_values() {
        let empty = super::Resource::parse("contents.json");
        assert_eq!(
            super::parse_mempool_contents_mode(empty),
            Ok(super::MempoolContentsMode::Verbose)
        );
        let txids_only = super::Resource::parse("contents.json?verbose=false");
        assert_eq!(
            super::parse_mempool_contents_mode(txids_only),
            Ok(super::MempoolContentsMode::Txids)
        );
        let with_sequence =
            super::Resource::parse("contents.json?verbose=false&mempool_sequence=true");
        assert_eq!(
            super::parse_mempool_contents_mode(with_sequence),
            Ok(super::MempoolContentsMode::TxidsWithSequence)
        );
        let conflict = super::Resource::parse("contents.json?verbose=true&mempool_sequence=true");
        assert_eq!(
            super::parse_mempool_contents_mode(conflict)
                .unwrap_err()
                .status,
            crate::http::ErrorStatus::BadRequest
        );
        let invalid = super::Resource::parse("contents.json?verbose=1");
        let err = super::parse_mempool_contents_mode(invalid).unwrap_err();
        assert_eq!(err.status, crate::http::ErrorStatus::BadRequest);
        assert_eq!(
            err.message,
            "The \"verbose\" query parameter must be either \"true\" or \"false\"."
        );
        assert!(super::is_mempool_resource_with_wrong_format(
            super::Resource::parse("info.bin"),
            "info"
        ));
        assert!(super::is_mempool_resource_with_wrong_format(
            super::Resource::parse("info.xml"),
            "info"
        ));
        assert!(!super::is_mempool_resource_with_wrong_format(
            super::Resource::parse("info.bin.json"),
            "info"
        ));
    }

    #[test]
    fn only_basic_with_the_index_enabled_is_available() {
        let enabled = crate::index::IndexConfig {
            blockfilterindex: true,
            ..crate::index::IndexConfig::default()
        };
        let disabled = crate::index::IndexConfig::default();
        assert_eq!(
            super::require_indexed_filter_type("basic", enabled),
            Ok(crate::protocol::BlockFilterType::Basic)
        );
        let err = super::require_indexed_filter_type("basic", disabled).unwrap_err();
        assert_eq!(err.status, crate::http::ErrorStatus::BadRequest);
        assert_eq!(
            err.message,
            "Index is not enabled for filtertype basic (enable --blockfilterindex)"
        );
        for indexes in [enabled, disabled] {
            let err = super::require_indexed_filter_type("unknown", indexes).unwrap_err();
            assert_eq!(err.status, crate::http::ErrorStatus::BadRequest);
            assert_eq!(err.message, "Unknown filtertype unknown (available: basic)");
        }
    }

    #[test]
    fn parse_header_count_enforces_bounds_and_rejects_invalid_values() {
        assert_eq!(super::parse_header_count("1"), Ok(1));
        assert_eq!(super::parse_header_count("5"), Ok(5));
        assert_eq!(
            super::parse_header_count("2000"),
            Ok(super::HEADERS_COUNT_MAX)
        );
        for invalid in ["0", "2001", "", "abc", "-1", "+1", " 1"] {
            let err = super::parse_header_count(invalid).unwrap_err();
            assert_eq!(
                err.status,
                crate::http::ErrorStatus::BadRequest,
                "{invalid}"
            );
            assert_eq!(
                err.message,
                format!("Header count is invalid or out of acceptable range (1-2000): {invalid}")
            );
        }
    }

    #[test]
    fn block_filter_request_validates_in_order_before_acquiring_read_slot() {
        use crate::http::ErrorStatus;
        use std::task::{Context, Poll, Waker};

        let raw_hash = "ab".repeat(32);
        let block_reads = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let disabled = crate::index::IndexConfig::default();
        let enabled = crate::index::IndexConfig {
            blockfilterindex: true,
            ..disabled
        };
        let mut context = Context::from_waker(Waker::noop());
        for (indexes, filter_type, hash, status, message) in [
            (
                disabled,
                "unknown",
                "not-a-hash",
                ErrorStatus::BadRequest,
                "Invalid hash: not-a-hash",
            ),
            (
                disabled,
                "unknown",
                raw_hash.as_str(),
                ErrorStatus::BadRequest,
                "Unknown filtertype unknown (available: basic)",
            ),
            (
                disabled,
                "basic",
                raw_hash.as_str(),
                ErrorStatus::BadRequest,
                "Index is not enabled for filtertype basic (enable --blockfilterindex)",
            ),
            (
                enabled,
                "basic",
                raw_hash.as_str(),
                ErrorStatus::NotFound,
                super::FORMATS,
            ),
        ] {
            let request = std::pin::pin!(super::block_filter_request(
                &block_reads,
                indexes,
                filter_type,
                hash,
                None,
            ));
            let Poll::Ready(Err(error)) = request.poll(&mut context) else {
                panic!("invalid request must fail before waiting for a read slot");
            };
            assert_eq!(error.status, status);
            assert_eq!(error.message, message);
        }

        let format = super::Format::Bytes(super::ByteEncoding::Binary);
        let mut request = std::pin::pin!(super::block_filter_request(
            &block_reads,
            enabled,
            "basic",
            &raw_hash,
            Some(format),
        ));
        assert!(request.as_mut().poll(&mut context).is_pending());
        block_reads.add_permits(1);
        let Poll::Ready(Ok(request)) = request.poll(&mut context) else {
            panic!("valid request must acquire the available read slot");
        };
        assert_eq!(request.hash, crate::rpc::display_hash(&raw_hash).unwrap());
        assert_eq!(request.filter_type, crate::protocol::BlockFilterType::Basic);
        assert_eq!(request.format, format);
        assert_eq!(block_reads.available_permits(), 0);
        drop(request);
        assert_eq!(block_reads.available_permits(), 1);
    }

    #[test]
    fn encode_mempool_json_encodes_no_store_json_and_maps_join_errors() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let crate::http::Response::Content {
                content_type,
                cache_control,
                body,
            } = super::encode_mempool_json(|| {
                crate::json::Value::Object(vec![super::field(
                    "mempool_sequence",
                    crate::json::Value::unsigned(7),
                )])
            })
            .await
            .unwrap()
            else {
                panic!("expected content response");
            };
            assert_eq!(content_type, "application/json");
            assert_eq!(cache_control, crate::http::CacheControl::NoStore);
            assert_eq!(body, b"{\"mempool_sequence\":7}\n");

            let err = super::encode_mempool_json(|| panic!("simulated encoding failure"))
                .await
                .unwrap_err();
            assert_eq!(err.status, crate::http::ErrorStatus::InternalServerError);
            assert_eq!(err.message, "Mempool contents could not be encoded");
        });
    }

    #[test]
    fn binary_or_hex_response_preserves_format_and_cache_control() {
        for cache_control in [
            crate::http::CacheControl::NoStore,
            crate::http::CacheControl::Immutable,
        ] {
            let crate::http::Response::Content {
                content_type,
                cache_control: bin_cache,
                body,
            } = super::binary_or_hex_response(
                super::ByteEncoding::Binary,
                vec![0x01, 0xab, 0xff],
                cache_control,
            )
            else {
                panic!("expected binary content response");
            };
            assert_eq!(content_type, "application/octet-stream");
            assert_eq!(bin_cache, cache_control);
            assert_eq!(body, vec![0x01, 0xab, 0xff]);

            let crate::http::Response::Content {
                content_type,
                cache_control: hex_cache,
                body,
            } = super::binary_or_hex_response(
                super::ByteEncoding::Hex,
                &[0x01u8, 0xab, 0xff][..],
                cache_control,
            )
            else {
                panic!("expected hex content response");
            };
            assert_eq!(content_type, "text/plain");
            assert_eq!(hex_cache, cache_control);
            assert_eq!(body, b"01abff\n");
        }
    }
}

use super::RPC_CLIENT_IN_INITIAL_DOWNLOAD;
use crate::json::hex_lower;

const RPC_CLIENT_NOT_CONNECTED: i64 = -9;

const NETWORK_HASH_PS_NBLOCKS_DEFAULT: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(120).unwrap();

const TEMPLATE_RULES_MAX: usize = 64;
const TEMPLATE_CAPABILITIES_MAX: usize = 64;
const LONGPOLLID_HASH_HEX_BYTES: usize = 64;
const LONGPOLLID_SEQUENCE_DIGITS_MAX: usize = 20;
const LONGPOLLID_LENGTH_MIN: usize = LONGPOLLID_HASH_HEX_BYTES + 1;
const LONGPOLLID_LENGTH_MAX: usize = LONGPOLLID_HASH_HEX_BYTES + LONGPOLLID_SEQUENCE_DIGITS_MAX;

const _: () = assert!(TEMPLATE_RULES_MAX >= 1);
const _: () = assert!(TEMPLATE_CAPABILITIES_MAX >= 1);
const _: () = assert!(LONGPOLLID_HASH_HEX_BYTES == 64);
const _: () = assert!(LONGPOLLID_SEQUENCE_DIGITS_MAX == 20);
const _: () = assert!(LONGPOLLID_LENGTH_MIN == 65);
const _: () = assert!(LONGPOLLID_LENGTH_MAX == 84);

const GET_BLOCK_TEMPLATE_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "template_request",
    aliases: &[],
    arg_type: "json object",
    requirement: super::Requirement::Optional { default: "{}" },
    description: "Format of the template: {\"mode\": \"template\"|\"proposal\", \"capabilities\": [...], \"rules\": [\"segwit\", ...], \"longpollid\": \"str\", \"data\": \"hex\"}",
}];

const GET_NETWORK_HASH_PS_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "nblocks",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional { default: "120" },
        description: "The number of blocks, or -1 for blocks since last difficulty change",
    },
    super::HelpArg {
        name: "height",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional { default: "-1" },
        description: "To estimate at the time of the given height",
    },
];

const PRIORITISE_TRANSACTION_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "txid",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The transaction id as 64 hexadecimal digits",
    },
    super::HelpArg {
        name: "dummy",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional { default: "null" },
        description: "API-compatibility for previous API. Must be zero or null",
    },
    super::HelpArg {
        name: "fee_delta",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Required,
        description: "The fee value (in satoshis) to add (or subtract, if negative)",
    },
];

const SUBMIT_HEADER_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "hexdata",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "the hex-encoded block header data",
}];

pub(super) const GET_BLOCK_TEMPLATE_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Mining,
    name: "getblocktemplate",
    synopsis: "getblocktemplate ( \"template_request\" )",
    description: "Returns data needed to construct a block to work on, or validates a block proposal when mode is \"proposal\". Requests with longpollid are not available in a batch.",
    args: &GET_BLOCK_TEMPLATE_ARGS,
    result: "\
{
  \"capabilities\": [ \"str\", ... ], (json array) Supported client capabilities
  \"version\": n,                     (numeric) The preferred block version
  \"rules\": [ \"str\", ... ],        (json array) Specific block rules that are to be enforced
  \"vbavailable\": { ... },           (json object) Set of pending, supported versionbit softfork deployments
  \"vbrequired\": n,                  (numeric) Bit mask of versionbits the server requires set in submissions
  \"previousblockhash\": \"hex\",     (string) The hash of current highest block
  \"transactions\": [                 (json array) Contents of non-coinbase transactions that should be included in the next block
    {
      \"data\": \"hex\",              (string) Transaction data encoded in hexadecimal
      \"txid\": \"hex\",              (string) Transaction id encoded in little-endian hexadecimal
      \"hash\": \"hex\",              (string) Hash encoded in little-endian hexadecimal (including witness data)
      \"depends\": [ n, ... ],        (json array) Array of 1-based indexes of transactions in this array that this transaction depends on
      \"fee\": n,                     (numeric) Difference in value between transaction inputs and outputs (in satoshis)
      \"sigops\": n,                  (numeric) Total sigops cost of this transaction
      \"weight\": n                   (numeric) Weight of this transaction
    },
    ...
  ],
  \"coinbaseaux\": { ... },           (json object) Data that should be included in the coinbase's scriptSig content
  \"coinbasevalue\": n,               (numeric) Maximum allowable input to coinbase transaction, including the generation award and transaction fees (in satoshis)
  \"longpollid\": \"str\",            (string) An id to include with a request to longpoll on an update to this template
  \"target\": \"hex\",                (string) The hash target
  \"mintime\": n,                     (numeric) The minimum timestamp appropriate for the next block time, expressed in UNIX epoch time
  \"mutable\": [ \"str\", ... ],      (json array) List of ways the block template may be changed
  \"noncerange\": \"hex\",            (string) A range of valid nonces
  \"sigoplimit\": n,                  (numeric) Limit of sigops in blocks
  \"sizelimit\": n,                   (numeric) Limit of block size
  \"weightlimit\": n,                 (numeric) Limit of block weight
  \"curtime\": n,                     (numeric) Current timestamp in UNIX epoch time
  \"bits\": \"hex\",                  (string) Compressed target of next block
  \"height\": n,                      (numeric) The height of the next block
  \"default_witness_commitment\": \"hex\", (string, optional) A valid witness commitment for the unmodified block template
  \"signet_challenge\": \"hex\"       (string, optional) The block challenge (aka. block script), in hexadecimal (only present if the current network is a signet)
}

Or null / \"str\" when mode is \"proposal\".",
};

pub(super) const GET_MINING_INFO_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Mining,
    name: "getmininginfo",
    synopsis: "getmininginfo",
    description: "Returns a json object containing mining-related information.",
    args: &[],
    result: "\
{
  \"blocks\": n,                      (numeric) The current block
  \"currentblockweight\": n,          (numeric, optional) The block weight (including reserved weight for block header, txs count and coinbase tx) of the last assembled block
  \"currentblocktx\": n,              (numeric, optional) The number of block transactions (excluding coinbase) of the last assembled block
  \"bits\": \"hex\",                  (string) The current nBits, compact representation of the block difficulty target
  \"difficulty\": n,                  (numeric) The current difficulty
  \"target\": \"hex\",                (string) The current target
  \"networkhashps\": n,               (numeric) The network hashes per second
  \"pooledtx\": n,                    (numeric) The size of the mempool
  \"blockmintxfee\": n,               (numeric) Minimum fee rate for transaction packages in block templates, in BTC per kvB
  \"chain\": \"str\",                 (string) Current network name (main, testnet4, signet, regtest)
  \"signet_challenge\": \"hex\",      (string, optional) The block challenge (aka. block script), in hexadecimal (only present if the current network is a signet)
  \"next\": {                         (json object) The next block
    \"height\": n,                    (numeric) The next height
    \"bits\": \"hex\",                (string) The next target nBits
    \"difficulty\": n,                (numeric) The next difficulty
    \"target\": \"hex\"               (string) The next target
  },
  \"warnings\": [ \"str\", ... ]      (json array) Any network and blockchain warnings
}",
};

pub(super) const GET_NETWORK_HASH_PS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Mining,
    name: "getnetworkhashps",
    synopsis: "getnetworkhashps ( nblocks height )",
    description: "Returns the estimated network hashes per second based on the last n blocks.",
    args: &GET_NETWORK_HASH_PS_ARGS,
    result: "n    (numeric) Hashes per second estimated",
};

pub(super) const GET_PRIORITISED_TRANSACTIONS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Mining,
    name: "getprioritisedtransactions",
    synopsis: "getprioritisedtransactions",
    description: "Returns a map of all user-created (see prioritisetransaction) fee deltas by txid, and whether the tx is present in mempool.",
    args: &[],
    result: "\
{
  \"<txid>\": {                       (json object) Prioritised transaction id
    \"fee_delta\": n,                 (numeric) Transaction fee delta in satoshis
    \"in_mempool\": bool,             (boolean) Whether this transaction is currently in mempool
    \"modified_fee\": n               (numeric, optional) Modified fee in satoshis. Only returned if in_mempool=true
  },
  ...
}",
};

pub(super) const PRIORITISE_TRANSACTION_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Mining,
    name: "prioritisetransaction",
    synopsis: "prioritisetransaction \"txid\" ( dummy ) fee_delta",
    description: "Accepts the transaction into mined blocks at a higher (or lower) priority.",
    args: &PRIORITISE_TRANSACTION_ARGS,
    result: "true    (boolean) Returns true",
};

pub(super) const SUBMIT_HEADER_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Mining,
    name: "submitheader",
    synopsis: "submitheader \"hexdata\"",
    description: "Decode the given hexdata as a header and submit it as a candidate chain tip if valid. Throws when the header is invalid.",
    args: &SUBMIT_HEADER_ARGS,
    result: "null    (json null)",
};

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct LastTemplateStats {
    pub(super) tx_count: usize,
    pub(super) weight: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TemplateMode {
    Template,
    Proposal,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ClientRules {
    segwit: bool,
    signet: bool,
}

impl ClientRules {
    fn check(
        self,
        network: crate::chainparams::Network,
        next_height: usize,
    ) -> Result<(), super::RpcError> {
        if network.signet_challenge().is_some() && !self.signet {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "getblocktemplate must be called with the signet rule set (call with {\"rules\": [\"segwit\", \"signet\"]})",
            ));
        }
        if next_height >= network.segwit_height() && !self.segwit {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})",
            ));
        }
        Ok(())
    }
}

enum TemplateRequest {
    Template {
        client_rules: ClientRules,
        longpoll: Option<LongPollTarget>,
    },
    Proposal {
        data: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LongPollTarget {
    prev_hash: bitcoin_hashes::sha256d::Hash,
    mempool_updates: u64,
}

impl super::Server {
    pub(super) async fn answer_block_template(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let request = match parse_template_request(params) {
            Ok(request) => request,
            Err(error) => {
                return super::reply_singleton(reply, async |_| Err(error.into()))
                    .await
                    .into();
            }
        };
        match request {
            TemplateRequest::Proposal { data } => {
                return super::reply_singleton(reply, async |target| {
                    let value = self.check_proposal(data).await?;
                    super::encode_reply(&value, target)
                })
                .await
                .into();
            }
            TemplateRequest::Template {
                client_rules,
                longpoll,
            } => {
                if let Err(error) = self.check_template_readiness(client_rules) {
                    return super::reply_singleton(reply, async |_| Err(error.into()))
                        .await
                        .into();
                }
                if let Some(target_poll) = longpoll {
                    let current_hash = self.chain.snapshot().best_block_hash();
                    let current_updates = self.chain.watch_mempool().borrow().updates;
                    if current_hash == target_poll.prev_hash
                        && current_updates == target_poll.mempool_updates
                        && !self.is_stopping()
                    {
                        let permit = match self.wait_permit() {
                            Ok(permit) => permit,
                            Err(error) => {
                                return super::reply_singleton(reply, async |_| Err(error.into()))
                                    .await
                                    .into();
                            }
                        };
                        return crate::http::Answer::Wait(crate::http::Wait {
                            permit,
                            reply: Box::pin(super::reply_singleton(reply, async move |target| {
                                self.wait_for_template_change(target_poll).await?;
                                self.check_template_readiness(client_rules)?;
                                self.encode_block_template(target).await
                            })),
                        });
                    }
                }
                super::reply_singleton(reply, async |target| {
                    self.encode_block_template(target).await
                })
                .await
                .into()
            }
        }
    }

    pub(super) async fn get_block_template_in_batch(
        &self,
        params: super::Params,
        target: super::ReplyTarget,
    ) -> Result<super::DispatchReply, super::DispatchError> {
        match parse_template_request(params)? {
            TemplateRequest::Proposal { data } => {
                let value = self.check_proposal(data).await?;
                super::encode_reply(&value, target)
            }
            TemplateRequest::Template {
                client_rules,
                longpoll,
            } => {
                if longpoll.is_some() {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_REQUEST,
                        "getblocktemplate with longpollid is not available in a batch",
                    )
                    .into());
                }
                self.check_template_readiness(client_rules)?;
                self.encode_block_template(target).await
            }
        }
    }

    fn check_template_readiness(&self, client_rules: ClientRules) -> Result<(), super::RpcError> {
        let network = self.chain.network();
        let clock = crate::net::clock();
        if network != crate::chainparams::Network::Regtest {
            if (self.peers)().is_empty() {
                return Err(super::RpcError::new(
                    RPC_CLIENT_NOT_CONNECTED,
                    "elo is not connected!",
                ));
            }
            if self.chain.snapshot().is_initial_download(clock) {
                return Err(super::RpcError::new(
                    RPC_CLIENT_IN_INITIAL_DOWNLOAD,
                    "elo is in initial sync and waiting for blocks...",
                ));
            }
        }
        let next_height = self.chain.snapshot().block_count().saturating_add(1);
        client_rules.check(network, next_height)
    }

    async fn wait_for_template_change(
        &self,
        target: LongPollTarget,
    ) -> Result<(), super::RpcError> {
        let mut stop = self.stop.subscribe();
        let stopped = async {
            let _ = stop.wait_for(|stopping| *stopping).await;
        };
        let changed = async {
            let mut snapshots = self.chain.watch_receiver();
            let mut mempool = self.chain.watch_mempool();
            loop {
                if snapshots.borrow_and_update().best_block_hash() != target.prev_hash {
                    return Ok(());
                }
                if mempool.borrow_and_update().updates != target.mempool_updates {
                    return Ok(());
                }
                match crate::http::unless(snapshots.changed(), mempool.changed()).await {
                    Ok(Ok(())) | Err(Ok(())) => {}
                    Ok(Err(_)) | Err(Err(_)) => {
                        return Err(super::RpcError::new(
                            super::RPC_MISC_ERROR,
                            "Server is shutting down",
                        ));
                    }
                }
            }
        };
        match crate::http::unless(changed, stopped).await {
            Ok(result) => result,
            Err(()) => Err(super::RpcError::new(
                super::RPC_MISC_ERROR,
                "Server is shutting down",
            )),
        }
    }

    async fn check_proposal(&self, data: String) -> Result<crate::json::Value, super::RpcError> {
        let segwit_height = self.chain.network().segwit_height();
        let next_height = self.chain.snapshot().block_count().saturating_add(1);
        let has_segwit = next_height >= segwit_height;
        let raw = super::run_blocking(move || {
            let mut block = super::hex_bytes(&data)
                .and_then(|raw| crate::block::Block::decode_exact(&raw))
                .ok_or_else(|| {
                    super::RpcError::new(super::RPC_DESERIALIZATION_ERROR, "Block decode failed")
                })?;
            if has_segwit {
                crate::mining::fill_witness_reserved_value(&mut block);
            }
            Ok::<Vec<u8>, super::RpcError>(crate::mining::encode_block(&block))
        })
        .await??;
        assert!(raw.len() >= crate::block::BLOCK_HEADER_SIZE);
        let clock = crate::net::clock();
        match self
            .chain
            .check_block_proposal(raw, clock)
            .await
            .map_err(super::chain_unavailable)?
        {
            Ok(()) => Ok(crate::json::Value::Null),
            Err(crate::submission::SubmitError::Reject(reject)) => {
                Ok(crate::json::Value::String(reject.to_string()))
            }
            Err(crate::submission::SubmitError::Storage(error)) => {
                Err(proposal_storage_error(&error))
            }
        }
    }

    async fn fetch_block_template(
        &self,
    ) -> Result<(crate::chain::MiningBase, crate::mempool::TemplateSelection), super::RpcError>
    {
        let clock = crate::net::clock();
        let (base, selection) = self
            .chain
            .block_template(clock)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|error| template_assembly_error(&error))?;

        let tx_count = selection.transactions.len();
        assert!(tx_count < crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
        assert!(selection.total_weight <= crate::mempool::BLOCK_TEMPLATE_WEIGHT_MAX);
        let assembled_weight = selection
            .total_weight
            .checked_add(crate::mempool::BLOCK_RESERVED_WEIGHT)
            .expect("template weight plus reserved weight fits in usize");
        assert!(assembled_weight <= crate::transaction::BLOCK_WEIGHT_MAX);
        *self
            .last_template
            .lock()
            .expect("last_template lock is not poisoned") = Some(LastTemplateStats {
            tx_count,
            weight: assembled_weight,
        });

        Ok((base, selection))
    }

    async fn encode_block_template(
        &self,
        target: super::ReplyTarget,
    ) -> Result<super::DispatchReply, super::DispatchError> {
        let (base, selection) = self.fetch_block_template().await?;
        let super::ReplyTarget::Encode {
            envelope,
            bytes_max,
        } = target
        else {
            return Ok(super::DispatchReply::Omitted);
        };
        super::run_blocking(move || {
            let value = format_block_template(base, selection);
            Ok(super::DispatchReply::Encoded(
                envelope.encode_value(&value, bytes_max)?,
            ))
        })
        .await?
    }

    pub(super) async fn get_mining_info(&self) -> Result<crate::json::Value, super::RpcError> {
        let clock = crate::net::clock();
        let info = self
            .chain
            .mining_info(
                clock,
                crate::chain::HashRateWindow::Blocks(NETWORK_HASH_PS_NBLOCKS_DEFAULT),
            )
            .await
            .map_err(super::chain_unavailable)?;
        assert_eq!(info.next.height.get(), info.blocks + 1);
        let pooledtx = self.chain.watch_mempool().borrow().transactions;
        let peers = (self.peers)();
        let warnings = self.warnings(&peers);
        let next_target = crate::pow::target_bytes(info.next.bits, info.next.network)
            .expect("mining base bits produce a valid target");

        let mut fields = vec![(
            String::from("blocks"),
            crate::json::Value::unsigned(super::usize_to_u64(info.blocks)),
        )];
        if let Some(stats) = *self
            .last_template
            .lock()
            .expect("last_template lock is not poisoned")
        {
            fields.push((
                String::from("currentblockweight"),
                crate::json::Value::unsigned(super::usize_to_u64(stats.weight)),
            ));
            fields.push((
                String::from("currentblocktx"),
                crate::json::Value::unsigned(super::usize_to_u64(stats.tx_count)),
            ));
        }
        fields.extend([
            (
                String::from("bits"),
                crate::json::Value::String(format!("{:08x}", info.bits)),
            ),
            (
                String::from("difficulty"),
                crate::json::Value::float(crate::pow::difficulty(info.bits)),
            ),
            (
                String::from("target"),
                crate::json::Value::String(hex_lower(&info.target)),
            ),
            (
                String::from("networkhashps"),
                crate::json::Value::float(info.network_hash_ps),
            ),
            (
                String::from("pooledtx"),
                crate::json::Value::unsigned(super::usize_to_u64(pooledtx)),
            ),
            (
                String::from("blockmintxfee"),
                super::mempool::rate_value(crate::policy::BLOCK_MIN_TX_FEE_SAT_PER_KVB),
            ),
            (
                String::from("chain"),
                crate::json::Value::String(String::from(info.network.rpc_chain_name())),
            ),
        ]);
        if let Some(challenge) = info.network.signet_challenge() {
            fields.push((
                String::from("signet_challenge"),
                crate::json::Value::String(hex_lower(challenge.as_slice())),
            ));
        }
        fields.push((
            String::from("next"),
            super::object([
                (
                    "height",
                    crate::json::Value::unsigned(super::usize_to_u64(info.next.height.get())),
                ),
                (
                    "bits",
                    crate::json::Value::String(format!("{:08x}", info.next.bits)),
                ),
                (
                    "difficulty",
                    crate::json::Value::float(crate::pow::difficulty(info.next.bits)),
                ),
                (
                    "target",
                    crate::json::Value::String(hex_lower(&next_target)),
                ),
            ]),
        ));
        fields.push((
            String::from("warnings"),
            crate::json::Value::Array(warnings),
        ));
        Ok(crate::json::Value::Object(fields))
    }

    pub(super) async fn get_network_hash_ps(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [nblocks_value, height_value] = super::take_params(params, &GET_NETWORK_HASH_PS_ARGS)?;
        let optional_int = |value: Option<&crate::json::Value>| {
            value
                .filter(|value| !value.is_null())
                .map(super::int_param)
                .transpose()
        };
        let nblocks = optional_int(nblocks_value.as_ref())?;
        let height = optional_int(height_value.as_ref())?;
        let window = parse_hash_rate_window(nblocks)?;
        let height = match height {
            None | Some(-1) => crate::chain::HashRateHeight::Tip,
            Some(height) => crate::chain::HashRateHeight::At(
                usize::try_from(height).map_err(|_| invalid_hash_rate_height())?,
            ),
        };
        let hashps = self
            .chain
            .network_hash_ps(window, height)
            .await
            .map_err(super::chain_unavailable)?
            .ok_or_else(invalid_hash_rate_height)?;
        Ok(crate::json::Value::float(hashps))
    }

    pub(super) async fn prioritise_transaction(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txid_value, dummy_value, fee_delta_value] =
            super::take_params(params, &PRIORITISE_TRANSACTION_ARGS)?;
        let txid = super::require_hash_param(txid_value.as_ref(), "txid")?;
        if let Some(dummy) = dummy_value.filter(|value| !value.is_null()) {
            match dummy {
                crate::json::Value::Number(ref text) => {
                    let parsed: f64 = text.as_str().parse().map_err(|_| {
                        super::RpcError::new(
                            super::RPC_TYPE_ERROR,
                            "JSON value is not a number as expected",
                        )
                    })?;
                    if parsed != 0.0 {
                        return Err(super::RpcError::new(
                            super::RPC_INVALID_PARAMETER,
                            "Priority is no longer supported, dummy argument to prioritisetransaction must be 0.",
                        ));
                    }
                }
                _ => {
                    return Err(super::RpcError::new(
                        super::RPC_TYPE_ERROR,
                        "JSON value is not a number as expected",
                    ));
                }
            }
        }
        let fee_delta = fee_delta_value
            .ok_or_else(|| {
                super::RpcError::new(super::RPC_MISC_ERROR, "Missing parameter: fee_delta")
            })?
            .as_i64()
            .ok_or_else(|| {
                super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "JSON value is not an integer as expected",
                )
            })?;
        self.chain
            .prioritise_transaction(txid, fee_delta)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|error| match error {
                crate::mempool::PrioritiseError::FeeOutOfRange => {
                    super::RpcError::new(super::RPC_INVALID_PARAMETER, "Fee delta out of range")
                }
                crate::mempool::PrioritiseError::DustOutputs => super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Priority is not supported for transactions with dust outputs.",
                ),
                crate::mempool::PrioritiseError::TooManyDeltas => super::RpcError::new(
                    super::RPC_MISC_ERROR,
                    format!(
                        "Too many prioritised transactions, at most {} allowed",
                        crate::mempool::FEE_DELTAS_MAX
                    ),
                ),
                crate::mempool::PrioritiseError::Graph(error) => prioritise_graph_error(&error),
            })?;
        Ok(crate::json::Value::Bool(true))
    }

    pub(super) async fn submit_header(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [hex_value] = super::take_params(params, &SUBMIT_HEADER_ARGS)?;
        let hex = super::require_str_param(hex_value.as_ref(), "hexdata")?;
        let header = decode_header_hex(hex).ok_or_else(|| {
            super::RpcError::new(
                super::RPC_DESERIALIZATION_ERROR,
                "Block header decode failed",
            )
        })?;
        let clock = crate::net::clock();
        let outcome = if let Some(controller) = &self.peer_controller {
            controller
                .call(|reply| crate::peer_control::Command::SubmitHeader {
                    header,
                    clock,
                    reply,
                })
                .await
                .ok_or_else(|| {
                    super::RpcError::new(super::RPC_INTERNAL_ERROR, "Peer service unavailable")
                })?
        } else {
            self.chain
                .submit_header(header, clock)
                .await
                .map_err(super::chain_unavailable)?
                .map(|_| ())
        };
        outcome.map_err(|error| match error {
            crate::submission::HeaderSubmitError::Reject(reject) => {
                super::RpcError::new(super::RPC_VERIFY_ERROR, reject.to_string())
            }
            crate::submission::HeaderSubmitError::Storage(error) => super::RpcError::new(
                super::RPC_INTERNAL_ERROR,
                format!("Failed to submit header: {error}"),
            ),
        })?;
        Ok(crate::json::Value::Null)
    }

    pub(super) async fn get_prioritised_transactions(
        &self,
    ) -> Result<crate::json::Value, super::RpcError> {
        let entries = self
            .chain
            .prioritised_transactions()
            .await
            .map_err(super::chain_unavailable)?;
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut fields = vec![
                (
                    String::from("fee_delta"),
                    crate::json::Value::integer(entry.fee_delta),
                ),
                (
                    String::from("in_mempool"),
                    crate::json::Value::Bool(entry.modified_fee.is_some()),
                ),
            ];
            if let Some(modified_fee) = entry.modified_fee {
                fields.push((
                    String::from("modified_fee"),
                    crate::json::Value::integer(modified_fee),
                ));
            }
            items.push((
                crate::chain::hash_display(entry.txid).to_string(),
                crate::json::Value::Object(fields),
            ));
        }
        Ok(crate::json::Value::Object(items))
    }
}

fn decode_header_hex(hex: &str) -> Option<crate::block::BlockHeader> {
    const HEADER_HEX_LEN: usize = crate::block::BLOCK_HEADER_SIZE * 2;
    let bytes: &[u8; HEADER_HEX_LEN] = hex.as_bytes().try_into().ok()?;
    let (pairs, remainder) = bytes.as_chunks::<2>();
    assert_eq!(remainder.len(), 0);
    assert_eq!(pairs.len(), crate::block::BLOCK_HEADER_SIZE);
    let mut raw = [0_u8; crate::block::BLOCK_HEADER_SIZE];
    for (&[high_byte, low_byte], slot) in pairs.iter().zip(raw.iter_mut()) {
        let high = super::hex_nibble(high_byte)?;
        let low = super::hex_nibble(low_byte)?;
        *slot = (high << 4) | low;
    }
    let header = crate::block::BlockHeader::decode_exact(&raw)
        .expect("exact 80-byte buffer decodes as a block header");
    assert_eq!(header.to_bytes(), raw);
    Some(header)
}

fn format_block_template(
    base: crate::chain::MiningBase,
    selection: crate::mempool::TemplateSelection,
) -> crate::json::Value {
    assert!(base.time >= base.time_min);
    assert!(selection.transactions.len() < crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    assert!(selection.total_weight <= crate::mempool::BLOCK_TEMPLATE_WEIGHT_MAX);

    let network = base.network;
    let height = base.height.get();
    let subsidy = crate::utxo::block_subsidy(network, base.height);
    let coinbase_value = subsidy
        .checked_add(selection.total_fees)
        .expect("the subsidy plus the fees of a valid block is money");
    let target = crate::pow::target_bytes(base.bits, network)
        .expect("mining base bits produce a valid target");

    let mut rules = Vec::with_capacity(4);
    if height >= network.csv_height().get() {
        rules.push(crate::json::Value::String(String::from("csv")));
    }
    let segwit_active = height >= network.segwit_height();
    if segwit_active {
        rules.push(crate::json::Value::String(String::from("!segwit")));
    }
    if height >= network.taproot_height() {
        rules.push(crate::json::Value::String(String::from("taproot")));
    }
    let signet_challenge = network.signet_challenge();
    if signet_challenge.is_some() {
        rules.push(crate::json::Value::String(String::from("!signet")));
    }

    let default_witness_commitment = segwit_active.then(|| {
        let script = crate::block::witness_commitment_script(
            selection.transactions.iter().map(|tx| tx.wtxid),
            crate::mining::WITNESS_RESERVED_VALUE,
        );
        hex_lower(&script)
    });

    let mut transactions = Vec::with_capacity(selection.transactions.len());
    for (pos, tx) in selection.transactions.iter().enumerate() {
        assert!(!tx.raw.is_empty());
        assert!(tx.fee_sats >= 0);
        assert!(tx.sigops_cost <= crate::mempool::BLOCK_TEMPLATE_SIGOPS_MAX);
        assert!(tx.weight > 0);
        assert!(tx.weight <= crate::mempool::BLOCK_TEMPLATE_WEIGHT_MAX);
        assert!(tx.depends.len() <= pos);
        let mut depends = Vec::with_capacity(tx.depends.len());
        for &index in &tx.depends {
            assert!((1..=pos).contains(&index));
            depends.push(crate::json::Value::unsigned(super::usize_to_u64(index)));
        }
        transactions.push(super::object([
            ("data", crate::json::Value::String(hex_lower(&tx.raw))),
            (
                "txid",
                crate::json::Value::String(crate::chain::hash_display(tx.txid).to_string()),
            ),
            (
                "hash",
                crate::json::Value::String(crate::chain::hash_display(tx.wtxid).to_string()),
            ),
            ("depends", crate::json::Value::Array(depends)),
            ("fee", crate::json::Value::integer(tx.fee_sats)),
            (
                "sigops",
                crate::json::Value::unsigned(super::usize_to_u64(tx.sigops_cost)),
            ),
            (
                "weight",
                crate::json::Value::unsigned(super::usize_to_u64(tx.weight)),
            ),
        ]));
    }
    assert_eq!(transactions.len(), selection.transactions.len());

    let prev_hash_hex = crate::chain::hash_display(base.prev_hash).to_string();
    assert_eq!(prev_hash_hex.len(), LONGPOLLID_HASH_HEX_BYTES);
    let longpollid = format!("{prev_hash_hex}{}", selection.updates);
    assert!(longpollid.is_ascii());
    assert!((LONGPOLLID_LENGTH_MIN..=LONGPOLLID_LENGTH_MAX).contains(&longpollid.len()));

    let mut fields = vec![
        (
            String::from("capabilities"),
            crate::json::Value::Array(vec![crate::json::Value::String(String::from("proposal"))]),
        ),
        (
            String::from("version"),
            crate::json::Value::integer(i64::from(crate::mining::BLOCK_VERSION)),
        ),
        (String::from("rules"), crate::json::Value::Array(rules)),
        (
            String::from("vbavailable"),
            crate::json::Value::Object(Vec::new()),
        ),
        (String::from("vbrequired"), crate::json::Value::unsigned(0)),
        (
            String::from("previousblockhash"),
            crate::json::Value::String(prev_hash_hex),
        ),
        (
            String::from("transactions"),
            crate::json::Value::Array(transactions),
        ),
        (
            String::from("coinbaseaux"),
            crate::json::Value::Object(Vec::new()),
        ),
        (
            String::from("coinbasevalue"),
            crate::json::Value::integer(coinbase_value.satoshis()),
        ),
        (
            String::from("longpollid"),
            crate::json::Value::String(longpollid),
        ),
        (
            String::from("target"),
            crate::json::Value::String(hex_lower(&target)),
        ),
        (
            String::from("mintime"),
            crate::json::Value::unsigned(u64::from(base.time_min)),
        ),
        (
            String::from("mutable"),
            crate::json::Value::Array(vec![
                crate::json::Value::String(String::from("time")),
                crate::json::Value::String(String::from("transactions")),
                crate::json::Value::String(String::from("prevblock")),
            ]),
        ),
        (
            String::from("noncerange"),
            crate::json::Value::String(String::from("00000000ffffffff")),
        ),
        (
            String::from("sigoplimit"),
            crate::json::Value::unsigned(super::usize_to_u64(crate::block::SIGOPS_COST_MAX)),
        ),
        (
            String::from("sizelimit"),
            crate::json::Value::unsigned(super::usize_to_u64(crate::transaction::BLOCK_WEIGHT_MAX)),
        ),
        (
            String::from("weightlimit"),
            crate::json::Value::unsigned(super::usize_to_u64(crate::transaction::BLOCK_WEIGHT_MAX)),
        ),
        (
            String::from("curtime"),
            crate::json::Value::unsigned(u64::from(base.time)),
        ),
        (
            String::from("bits"),
            crate::json::Value::String(format!("{:08x}", base.bits)),
        ),
        (
            String::from("height"),
            crate::json::Value::unsigned(super::usize_to_u64(height)),
        ),
    ];
    if let Some(commitment) = default_witness_commitment {
        fields.push((
            String::from("default_witness_commitment"),
            crate::json::Value::String(commitment),
        ));
    }
    if let Some(challenge) = signet_challenge {
        fields.push((
            String::from("signet_challenge"),
            crate::json::Value::String(hex_lower(challenge.as_slice())),
        ));
    }
    crate::json::Value::Object(fields)
}

fn parse_template_request(params: super::Params) -> Result<TemplateRequest, super::RpcError> {
    let [request_value] = super::take_params(params, &GET_BLOCK_TEMPLATE_ARGS)?;
    let entries: &[(String, crate::json::Value)] =
        match request_value.as_ref().filter(|value| !value.is_null()) {
            None => &[],
            Some(crate::json::Value::Object(entries)) => entries.as_slice(),
            Some(_) => {
                return Err(super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "JSON value is not an object as expected",
                ));
            }
        };

    let mut mode = TemplateMode::Template;
    let mut client_rules = ClientRules::default();
    let mut longpoll = None;
    let mut data = None;

    for (key, value) in entries {
        match key.as_str() {
            "mode" => {
                if !value.is_null() {
                    mode = match super::parse_str_param(value)? {
                        "template" => TemplateMode::Template,
                        "proposal" => TemplateMode::Proposal,
                        _ => {
                            return Err(super::RpcError::new(
                                super::RPC_INVALID_PARAMETER,
                                "Invalid mode, expected \"template\" or \"proposal\"",
                            ));
                        }
                    };
                }
            }
            "capabilities" => {
                if !value.is_null() {
                    let crate::json::Value::Array(items) = value else {
                        return Err(super::RpcError::new(
                            super::RPC_TYPE_ERROR,
                            "JSON value is not an array as expected",
                        ));
                    };
                    if items.len() > TEMPLATE_CAPABILITIES_MAX {
                        return Err(super::RpcError::new(
                            super::RPC_INVALID_PARAMETER,
                            format!(
                                "Too many capabilities, at most {TEMPLATE_CAPABILITIES_MAX} allowed"
                            ),
                        ));
                    }
                    for item in items {
                        let _ = super::parse_str_param(item)?;
                    }
                }
            }
            "rules" => {
                if !value.is_null() {
                    let crate::json::Value::Array(items) = value else {
                        return Err(super::RpcError::new(
                            super::RPC_TYPE_ERROR,
                            "JSON value is not an array as expected",
                        ));
                    };
                    if items.len() > TEMPLATE_RULES_MAX {
                        return Err(super::RpcError::new(
                            super::RPC_INVALID_PARAMETER,
                            format!("Too many rules, at most {TEMPLATE_RULES_MAX} allowed"),
                        ));
                    }
                    for item in items {
                        match super::parse_str_param(item)? {
                            "segwit" => client_rules.segwit = true,
                            "signet" => client_rules.signet = true,
                            _ => {}
                        }
                    }
                }
            }
            "longpollid" => {
                if !value.is_null() {
                    let text = super::parse_str_param(value)?;
                    longpoll = Some(parse_longpollid(text)?);
                }
            }
            "data" if !value.is_null() => {
                data = Some(super::parse_str_param(value)?.to_owned());
            }
            "data" => {}
            _ => {}
        }
    }

    match mode {
        TemplateMode::Template => Ok(TemplateRequest::Template {
            client_rules,
            longpoll,
        }),
        TemplateMode::Proposal => {
            let data = data.ok_or_else(|| {
                super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "Missing data String key for proposal",
                )
            })?;
            Ok(TemplateRequest::Proposal { data })
        }
    }
}

fn parse_hash_rate_window(
    nblocks: Option<i32>,
) -> Result<crate::chain::HashRateWindow, super::RpcError> {
    let blocks = match nblocks {
        None => NETWORK_HASH_PS_NBLOCKS_DEFAULT,
        Some(-1) => return Ok(crate::chain::HashRateWindow::SinceRetarget),
        Some(count) => usize::try_from(count)
            .ok()
            .and_then(std::num::NonZeroUsize::new)
            .ok_or_else(|| {
                super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Invalid nblocks. Must be a positive number or -1.",
                )
            })?,
    };
    Ok(crate::chain::HashRateWindow::Blocks(blocks))
}

fn invalid_hash_rate_height() -> super::RpcError {
    super::RpcError::new(
        super::RPC_INVALID_PARAMETER,
        "Block does not exist at specified height",
    )
}

fn internal_mining_error(prefix: &str, error: &dyn std::fmt::Display) -> super::RpcError {
    assert!(!prefix.is_empty());
    let message = format!("{prefix}: {error}");
    assert!(message.len() > prefix.len() + 2);
    super::RpcError::new(super::RPC_INTERNAL_ERROR, message)
}

fn proposal_storage_error(error: &crate::storage::StorageError) -> super::RpcError {
    internal_mining_error("Block proposal check failed due to storage error", error)
}

fn template_assembly_error(error: &crate::mempool_desk::BlockTemplateError) -> super::RpcError {
    match error {
        crate::mempool_desk::BlockTemplateError::UnsettledReorg => super::RpcError::new(
            RPC_CLIENT_IN_INITIAL_DOWNLOAD,
            "elo is waiting for blocks to settle a chain reorganization...",
        ),
        crate::mempool_desk::BlockTemplateError::Mempool(error) => {
            internal_mining_error("Failed to assemble block template", error)
        }
    }
}

fn prioritise_graph_error(error: &crate::txgraph::Error) -> super::RpcError {
    internal_mining_error("Failed to update mempool fee delta", error)
}

fn invalid_longpollid() -> super::RpcError {
    super::RpcError::new(
        super::RPC_INVALID_PARAMETER,
        format!(
            "Invalid longpollid: expected {LONGPOLLID_HASH_HEX_BYTES} hex digits followed by an unsigned 64-bit decimal sequence number (at most {LONGPOLLID_LENGTH_MAX} ASCII bytes)"
        ),
    )
}

fn parse_longpollid(text: &str) -> Result<LongPollTarget, super::RpcError> {
    if !text.is_ascii() {
        return Err(invalid_longpollid());
    }
    if !(LONGPOLLID_LENGTH_MIN..=LONGPOLLID_LENGTH_MAX).contains(&text.len()) {
        return Err(invalid_longpollid());
    }
    let (hash_bytes, sequence_bytes) = text
        .as_bytes()
        .split_first_chunk::<LONGPOLLID_HASH_HEX_BYTES>()
        .expect("longpollid is at least LONGPOLLID_LENGTH_MIN ASCII bytes");
    assert!(!sequence_bytes.is_empty());
    assert!(sequence_bytes.len() <= LONGPOLLID_SEQUENCE_DIGITS_MAX);
    if !sequence_bytes.iter().all(u8::is_ascii_digit) {
        return Err(invalid_longpollid());
    }
    let prev_bytes = super::hex_reversed_32(hash_bytes).ok_or_else(invalid_longpollid)?;
    let prev_hash = bitcoin_hashes::sha256d::Hash::from_byte_array(prev_bytes);
    let sequence_text =
        std::str::from_utf8(sequence_bytes).expect("ASCII sequence digits are valid UTF-8");
    let mempool_updates = sequence_text
        .parse::<u64>()
        .map_err(|_| invalid_longpollid())?;
    Ok(LongPollTarget {
        prev_hash,
        mempool_updates,
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        basic_auth, field, has_field, ok_json, post, start_server, temp_cookie,
    };
    use crate::serialize::Decode;

    const SIGNET_RULE_MISSING: &str = "getblocktemplate must be called with the signet rule set (call with {\"rules\": [\"segwit\", \"signet\"]})";
    const SEGWIT_RULE_MISSING: &str = "getblocktemplate must be called with the segwit rule set (call with {\"rules\": [\"segwit\"]})";

    fn rpc_call(server: &super::super::Server, method: &str, params: &str) -> crate::json::Value {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        ok_json(post(server, Some(&basic_auth(server)), &body))
    }

    fn rpc_result(server: &super::super::Server, method: &str, params: &str) -> crate::json::Value {
        let reply = rpc_call(server, method, params);
        assert!(!has_field(&reply, "error"), "{method}: {reply:?}");
        field(&reply, "result").clone()
    }

    fn rpc_error(server: &super::super::Server, method: &str, params: &str) -> (i64, String) {
        let reply = rpc_call(server, method, params);
        let error = field(&reply, "error");
        (
            field(error, "code").as_i64().unwrap(),
            field(error, "message").as_str().unwrap().to_owned(),
        )
    }

    fn build_block_from_template(
        template: &crate::json::Value,
        mine_pow: bool,
    ) -> crate::block::Block {
        let version = i32::try_from(field(template, "version").as_i64().unwrap()).unwrap();
        let prev_hex = field(template, "previousblockhash").as_str().unwrap();
        let prev = super::super::parse_hash_argument("prev", prev_hex).unwrap();
        let height = std::num::NonZeroUsize::new(
            usize::try_from(field(template, "height").as_i64().unwrap()).unwrap(),
        )
        .unwrap();
        let curtime = u32::try_from(field(template, "curtime").as_i64().unwrap()).unwrap();
        let bits = u32::from_str_radix(field(template, "bits").as_str().unwrap(), 16).unwrap();
        let coinbase_value = field(template, "coinbasevalue").as_i64().unwrap();
        let commitment_hex = field(template, "default_witness_commitment")
            .as_str()
            .unwrap();
        let commitment = super::super::hex_bytes(commitment_hex).unwrap();

        let crate::json::Value::Array(tx_items) = field(template, "transactions") else {
            panic!("transactions is not an array");
        };
        let mut rest = Vec::with_capacity(tx_items.len());
        for item in tx_items {
            let raw = super::super::hex_bytes(field(item, "data").as_str().unwrap()).unwrap();
            let tx = crate::transaction::Transaction::decode(&mut raw.as_slice()).unwrap();
            rest.push(tx);
        }

        let mut script_sig = crate::block::encode_bip34_height(height)
            .as_slice()
            .to_vec();
        script_sig.push(crate::script::OP_0);
        let coinbase = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint::NULL,
                script_sig,
                sequence: u32::MAX,
                witness: crate::transaction::Witness::from_reserved_value(
                    crate::mining::WITNESS_RESERVED_VALUE,
                ),
            }],
            vec![
                crate::transaction::TxOut {
                    value: coinbase_value,
                    script_pubkey: vec![crate::script::OP_1],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: commitment,
                },
            ],
            0,
        )
        .unwrap();

        let txids = std::iter::once(&coinbase)
            .chain(&rest)
            .map(|tx| tx.txid().to_byte_array())
            .collect();
        let header = crate::block::BlockHeader {
            version,
            prev,
            merkle_root: crate::merkle::root(txids).hash,
            time: curtime,
            bits,
            nonce: 0,
        };
        let header = if mine_pow {
            let mut mined = header;
            let mut found = None;
            for nonce in 0..=u32::MAX {
                mined.nonce = nonce;
                if crate::pow::proven(&mined, crate::chainparams::Network::Regtest).is_some() {
                    found = Some(mined);
                    break;
                }
            }
            found.expect("regtest nonce found")
        } else {
            let mut bad = header;
            for nonce in 0..=u32::MAX {
                bad.nonce = nonce;
                if crate::pow::proven(&bad, crate::chainparams::Network::Regtest).is_none() {
                    break;
                }
            }
            bad
        };
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        }
    }

    async fn join2<A, B, FA, FB>(a: FA, b: FB) -> (A, B)
    where
        FA: std::future::Future<Output = A>,
        FB: std::future::Future<Output = B>,
    {
        let mut a = std::pin::pin!(a);
        let mut b = std::pin::pin!(b);
        let mut out_a = None;
        let mut out_b = None;
        std::future::poll_fn(|cx| {
            if out_a.is_none()
                && let std::task::Poll::Ready(value) = a.as_mut().poll(cx)
            {
                out_a = Some(value);
            }
            if out_b.is_none()
                && let std::task::Poll::Ready(value) = b.as_mut().poll(cx)
            {
                out_b = Some(value);
            }
            if out_a.is_some() && out_b.is_some() {
                std::task::Poll::Ready((out_a.take().unwrap(), out_b.take().unwrap()))
            } else {
                std::task::Poll::Pending
            }
        })
        .await
    }

    #[test]
    fn getblocktemplate_builds_valid_segwit_block_and_proposal_mode_validates_without_connecting() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let (submitter, mut submissions) = crate::submission::channel();
        let server = start_server(&chain, temp_cookie("gbt-segwit"))
            .unwrap()
            .with_submitter(submitter);

        let (code, _) = rpc_error(&server, "getblocktemplate", "[]");
        assert_eq!(code, super::super::RPC_INVALID_PARAMETER);

        let (code, _) = rpc_error(&server, "getblocktemplate", r#"[{"mode":"unknown"}]"#);
        assert_eq!(code, super::super::RPC_INVALID_PARAMETER);

        let template = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        assert_eq!(
            field(&template, "version").as_i64(),
            Some(i64::from(crate::mining::BLOCK_VERSION))
        );
        assert_eq!(
            field(&template, "sigoplimit").as_i64(),
            Some(i64::try_from(crate::block::SIGOPS_COST_MAX).unwrap())
        );
        assert_eq!(
            field(&template, "weightlimit").as_i64(),
            Some(i64::try_from(crate::transaction::BLOCK_WEIGHT_MAX).unwrap())
        );
        assert!(has_field(&template, "default_witness_commitment"));
        assert!(has_field(&template, "longpollid"));
        assert!(has_field(&template, "target"));
        assert!(has_field(&template, "mintime"));
        assert!(has_field(&template, "curtime"));
        assert!(has_field(&template, "bits"));
        assert!(has_field(&template, "coinbasevalue"));

        let height_before = chain.handle.snapshot().block_count();
        let unmined_proposal = build_block_from_template(&template, false);
        let proposal_hex = super::hex_lower(&crate::mining::encode_block(&unmined_proposal));
        let proposal_result = rpc_result(
            &server,
            "getblocktemplate",
            &format!(r#"[{{"mode":"proposal","data":"{proposal_hex}"}}]"#),
        );
        assert!(proposal_result.is_null());
        assert_eq!(chain.handle.snapshot().block_count(), height_before);

        let mut bad_cb = unmined_proposal.clone();
        let orig_cb = &bad_cb.transactions.as_ref().unwrap().first;
        let mut bad_outputs = orig_cb.outputs().to_vec();
        bad_outputs[0].value += 1;
        let bad_cb_tx = crate::transaction::Transaction::new(
            orig_cb.version(),
            orig_cb.inputs().to_vec(),
            bad_outputs,
            0,
        )
        .unwrap();
        bad_cb.transactions.as_mut().unwrap().first = bad_cb_tx;
        let txids = std::iter::once(&bad_cb.transactions.as_ref().unwrap().first)
            .chain(&bad_cb.transactions.as_ref().unwrap().rest)
            .map(|tx| tx.txid().to_byte_array())
            .collect();
        bad_cb.header.merkle_root = crate::merkle::root(txids).hash;
        let bad_hex = super::hex_lower(&crate::mining::encode_block(&bad_cb));
        let bad_result = rpc_result(
            &server,
            "getblocktemplate",
            &format!(r#"[{{"mode":"proposal","data":"{bad_hex}"}}]"#),
        );
        assert_eq!(bad_result.as_str(), Some("bad-cb-amount"));

        let mut wrong_prev = unmined_proposal;
        wrong_prev.header.prev = bitcoin_hashes::sha256d::Hash::from_byte_array([0xaa; 32]);
        let wrong_prev_hex = super::hex_lower(&crate::mining::encode_block(&wrong_prev));
        let wrong_prev_result = rpc_result(
            &server,
            "getblocktemplate",
            &format!(r#"[{{"mode":"proposal","data":"{wrong_prev_hex}"}}]"#),
        );
        assert_eq!(
            wrong_prev_result.as_str(),
            Some("inconclusive-not-best-prevblk")
        );

        let mined = build_block_from_template(&template, true);
        let mined_hex = super::hex_lower(&crate::mining::encode_block(&mined));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let handle = chain.handle.clone();
        let submitted = runtime.block_on(async {
            let submit_task = async {
                let body = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"submitblock","params":["{mined_hex}"]}}"#
                );
                let answer = server
                    .answer(crate::http::Request {
                        method: "POST",
                        target: "/",
                        authorization: Some(&basic_auth(&server)),
                        body: body.as_bytes(),
                    })
                    .await;
                let crate::http::Answer::Reply(response) = answer else {
                    panic!("submitblock waited");
                };
                ok_json(response)
            };
            let forward_task = async {
                let submission = std::future::poll_fn(|cx| submissions.poll_next(cx))
                    .await
                    .unwrap();
                let (crate::submission::SubmissionPayload::Block(raw), reply) =
                    submission.into_parts()
                else {
                    panic!("expected block submission");
                };
                let result = handle
                    .submit_block(raw, crate::net::clock())
                    .await
                    .unwrap()
                    .map(|_| ())
                    .map_err(|error| match error {
                        crate::submission::SubmitError::Reject(reject) => reject,
                        crate::submission::SubmitError::Storage(_) => {
                            crate::submission::Reject::Inconclusive
                        }
                    });
                reply.send(result);
            };
            let (reply, ()) = join2(submit_task, forward_task).await;
            reply
        });
        assert!(!has_field(&submitted, "error"), "{submitted:?}");
        assert!(field(&submitted, "result").is_null());
        assert_eq!(chain.handle.snapshot().block_count(), height_before + 1);
    }

    #[test]
    fn getblocktemplate_rejects_disconnected_and_ibd_on_non_regtest() {
        let signet_chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Signet);
        let disconnected = start_server(&signet_chain, temp_cookie("gbt-signet-disconn")).unwrap();
        let (code, _) = rpc_error(
            &disconnected,
            "getblocktemplate",
            r#"[{"rules":["segwit"]}]"#,
        );
        assert_eq!(code, super::RPC_CLIENT_NOT_CONNECTED);

        let connected_ibd = super::super::Server::start_with_handle(
            signet_chain.handle.clone(),
            temp_cookie("gbt-signet-ibd"),
            std::time::Instant::now(),
            connected_peer,
            || false,
        )
        .unwrap();
        let (code, _) = rpc_error(
            &connected_ibd,
            "getblocktemplate",
            r#"[{"rules":["segwit"]}]"#,
        );
        assert_eq!(code, super::RPC_CLIENT_IN_INITIAL_DOWNLOAD);

        let mining_info = rpc_result(&disconnected, "getmininginfo", "[]");
        assert_eq!(field(&mining_info, "chain").as_str(), Some("signet"));
        assert!(has_field(&mining_info, "signet_challenge"));
    }

    #[test]
    fn getblocktemplate_longpoll_waits_and_wakes_on_prioritise_tip_change_and_shutdown() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("gbt-longpoll")).unwrap();
        let initial = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        let longpollid = field(&initial, "longpollid").as_str().unwrap().to_owned();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let auth = basic_auth(&server);
        let poll_body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[{{"rules":["segwit"],"longpollid":"{longpollid}"}}]}}"#
        );

        let woken = runtime.block_on(async {
            let answer = server
                .answer(crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(&auth),
                    body: poll_body.as_bytes(),
                })
                .await;
            let crate::http::Answer::Wait(wait) = answer else {
                panic!("expected longpoll request to enter Wait phase");
            };
            let handle = chain.handle.clone();
            let trigger = async move {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                let txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
                handle
                    .prioritise_transaction(txid, 1_000)
                    .await
                    .unwrap()
                    .unwrap();
            };
            let (response, ()) = join2(wait.reply, trigger).await;
            ok_json(response)
        });
        assert!(!has_field(&woken, "error"), "{woken:?}");
        let after_prioritise_id = field(field(&woken, "result"), "longpollid")
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(after_prioritise_id, longpollid);

        let mined = build_block_from_template(field(&woken, "result"), true);
        let mined_raw = crate::mining::encode_block(&mined);
        let tip_body = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"getblocktemplate","params":[{{"rules":["segwit"],"longpollid":"{after_prioritise_id}"}}]}}"#
        );
        let tip_woken = runtime.block_on(async {
            let answer = server
                .answer(crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(&auth),
                    body: tip_body.as_bytes(),
                })
                .await;
            let crate::http::Answer::Wait(wait) = answer else {
                panic!("expected longpoll request to enter Wait phase");
            };
            let handle = chain.handle.clone();
            let trigger = async move {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                handle
                    .submit_block(mined_raw, crate::net::clock())
                    .await
                    .unwrap()
                    .unwrap();
            };
            let (response, ()) = join2(wait.reply, trigger).await;
            ok_json(response)
        });
        assert!(!has_field(&tip_woken, "error"), "{tip_woken:?}");
        let after_tip_id = field(field(&tip_woken, "result"), "longpollid")
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(after_tip_id, after_prioritise_id);

        let shutdown_body = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"getblocktemplate","params":[{{"rules":["segwit"],"longpollid":"{after_tip_id}"}}]}}"#
        );
        let shutdown_reply = runtime.block_on(async {
            let answer = server
                .answer(crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(&auth),
                    body: shutdown_body.as_bytes(),
                })
                .await;
            let crate::http::Answer::Wait(wait) = answer else {
                panic!("expected longpoll request to enter Wait phase");
            };
            let stopper = async {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                server.stop();
            };
            let (response, ()) = join2(wait.reply, stopper).await;
            ok_json(response)
        });
        assert!(has_field(&shutdown_reply, "error"), "{shutdown_reply:?}");
    }

    #[test]
    fn prioritisetransaction_getprioritisedtransactions_and_getmininginfo() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("mining-rpcs")).unwrap();

        let mining_before = rpc_result(&server, "getmininginfo", "[]");
        assert_eq!(field(&mining_before, "chain").as_str(), Some("regtest"));
        assert!(!has_field(&mining_before, "currentblockweight"));
        assert!(!has_field(&mining_before, "currentblocktx"));
        assert!(has_field(&mining_before, "blocks"));
        assert!(has_field(&mining_before, "bits"));
        assert!(has_field(&mining_before, "difficulty"));
        assert!(has_field(&mining_before, "target"));
        assert!(has_field(&mining_before, "networkhashps"));
        assert!(has_field(&mining_before, "pooledtx"));
        assert_eq!(
            field(&mining_before, "blockmintxfee").to_json(),
            "0.00000001"
        );
        assert!(has_field(&mining_before, "next"));
        assert!(has_field(&mining_before, "warnings"));

        let _ = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        let mining_after = rpc_result(&server, "getmininginfo", "[]");
        assert!(has_field(&mining_after, "currentblockweight"));
        assert_eq!(field(&mining_after, "currentblocktx").as_i64(), Some(0));
        assert_eq!(
            field(&mining_after, "blockmintxfee").to_json(),
            "0.00000001"
        );

        let txid_hex = "11".repeat(32);
        let (code, _) = rpc_error(
            &server,
            "prioritisetransaction",
            &format!(r#"["{txid_hex}", 1, 500]"#),
        );
        assert_eq!(code, super::super::RPC_INVALID_PARAMETER);

        let ok = rpc_result(
            &server,
            "prioritisetransaction",
            &format!(r#"["{txid_hex}", null, 1234]"#),
        );
        assert_eq!(ok.as_bool(), Some(true));

        let prioritised = rpc_result(&server, "getprioritisedtransactions", "[]");
        let entry = field(&prioritised, &txid_hex);
        assert_eq!(field(entry, "fee_delta").as_i64(), Some(1234));
        assert_eq!(field(entry, "in_mempool").as_bool(), Some(false));
        assert!(!has_field(entry, "modified_fee"));

        let utf8_boundary = format!("{}é", "0".repeat(63));
        assert_eq!(utf8_boundary.len(), 65);
        let (code, _) = rpc_error(
            &server,
            "getblocktemplate",
            &format!(r#"[{{"rules":["segwit"],"longpollid":"{utf8_boundary}"}}]"#),
        );
        assert_eq!(code, super::super::RPC_INVALID_PARAMETER);

        let plus_seq = format!("{}+0", "0".repeat(64));
        let (code, _) = rpc_error(
            &server,
            "getblocktemplate",
            &format!(r#"[{{"rules":["segwit"],"longpollid":"{plus_seq}"}}]"#),
        );
        assert_eq!(code, super::super::RPC_INVALID_PARAMETER);

        let blocks = field(&mining_after, "blocks").as_i64().unwrap();
        let next_height = field(field(&mining_after, "next"), "height")
            .as_i64()
            .unwrap();
        assert_eq!(next_height, blocks + 1);
    }

    #[test]
    fn getnetworkhashps_uses_the_requested_window_and_height() {
        let genesis = crate::mempool_accept::support::NETWORK.genesis().time;
        let mut times: Vec<_> = (1..=2018).map(|height| genesis + 2 * height).collect();
        *times.last_mut().unwrap() += 2;
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::chain_at(&times, Vec::new()),
        );
        let server = start_server(&chain, temp_cookie("hash-rate")).unwrap();

        let work_per_block = 2.0;
        let default_rate = 120.0 * work_per_block / 242.0;
        let since_retarget = 3.0 * work_per_block / 8.0;
        for (params, expected) in [
            ("[]", default_rate),
            ("[null, null]", default_rate),
            ("[120, -1]", default_rate),
            ("[120, 2018]", default_rate),
            ("[1, -1]", 0.5),
            ("[-1, -1]", since_retarget),
            ("[2147483647]", 2018.0 * work_per_block / 4038.0),
            (r#"{"height":2017}"#, 1.0),
            ("[120, 0]", 0.0),
        ] {
            assert_eq!(
                rpc_result(&server, "getnetworkhashps", params),
                crate::json::Value::float(expected),
                "{params}"
            );
        }
        let mining = rpc_result(&server, "getmininginfo", "[]");
        assert_eq!(
            field(&mining, "networkhashps"),
            &crate::json::Value::float(default_rate)
        );
    }

    #[test]
    fn getnetworkhashps_rejects_invalid_arguments() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("hash-rate-errors")).unwrap();

        for params in ["[0, -1]", "[-2, -1]", "[-2147483648]"] {
            let (code, message) = rpc_error(&server, "getnetworkhashps", params);
            assert_eq!(code, super::super::RPC_INVALID_PARAMETER, "{params}");
            assert_eq!(message, "Invalid nblocks. Must be a positive number or -1.");
        }
        for params in [
            "[120, -2]",
            "[120, 1]",
            "[120, 999999]",
            r#"{"height":2147483647}"#,
        ] {
            let (code, message) = rpc_error(&server, "getnetworkhashps", params);
            assert_eq!(code, super::super::RPC_INVALID_PARAMETER, "{params}");
            assert_eq!(message, "Block does not exist at specified height");
        }
        let (code, _) = rpc_error(&server, "getnetworkhashps", "[0, 2147483648]");
        assert_eq!(code, super::super::RPC_MISC_ERROR);
        let (code, _) = rpc_error(&server, "getnetworkhashps", "[0, false]");
        assert_eq!(code, super::super::RPC_TYPE_ERROR);
    }

    #[test]
    fn getblocktemplate_help_documents_longpollid_batch_restriction() {
        assert!(
            super::GET_BLOCK_TEMPLATE_HELP
                .description
                .contains("Requests with longpollid are not available in a batch.")
        );

        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("gbt-help-batch")).unwrap();

        let help = rpc_result(&server, "help", r#"["getblocktemplate"]"#);
        let help_text = help.as_str().unwrap();
        assert!(help_text.contains("Requests with longpollid are not available in a batch."));

        let initial = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        let longpollid = field(&initial, "longpollid").as_str().unwrap();
        let batch_body = format!(
            r#"[{{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[{{"rules":["segwit"],"longpollid":"{longpollid}"}}]}},{{"jsonrpc":"2.0","id":2,"method":"getblocktemplate","params":[{{"rules":["segwit"]}}]}}]"#
        );
        let batch_reply = ok_json(post(&server, Some(&basic_auth(&server)), &batch_body));
        let crate::json::Value::Array(items) = &batch_reply else {
            panic!("expected batch array reply");
        };
        assert_eq!(items.len(), 2);
        let error = field(&items[0], "error");
        assert_eq!(
            field(error, "code").as_i64(),
            Some(super::super::RPC_INVALID_REQUEST)
        );
        assert_eq!(
            field(error, "message").as_str(),
            Some("getblocktemplate with longpollid is not available in a batch")
        );
        assert!(!has_field(&items[1], "error"), "{:?}", items[1]);
        assert_eq!(
            field(field(&items[1], "result"), "longpollid").as_str(),
            Some(longpollid)
        );
    }

    #[test]
    fn getblocktemplate_parameter_errors_include_valid_modes_limits_and_longpollid_format() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("gbt-param-errors")).unwrap();

        let (code, message) = rpc_error(&server, "getblocktemplate", r#"[{"mode":"unknown"}]"#);
        assert_eq!(code, super::super::RPC_INVALID_PARAMETER);
        assert_eq!(
            message,
            "Invalid mode, expected \"template\" or \"proposal\""
        );

        let too_many_caps = format!(
            r#"[{{"rules":["segwit"],"capabilities":[{}]}}]"#,
            std::iter::repeat_n("1", super::TEMPLATE_CAPABILITIES_MAX + 1)
                .collect::<Vec<_>>()
                .join(",")
        );
        let (code, message) = rpc_error(&server, "getblocktemplate", &too_many_caps);
        assert_eq!(code, super::super::RPC_INVALID_PARAMETER);
        assert_eq!(
            message,
            format!(
                "Too many capabilities, at most {} allowed",
                super::TEMPLATE_CAPABILITIES_MAX
            )
        );

        let max_caps = format!(
            r#"[{{"rules":["segwit"],"capabilities":[{}]}}]"#,
            std::iter::repeat_n(r#""coinbasetxn""#, super::TEMPLATE_CAPABILITIES_MAX)
                .collect::<Vec<_>>()
                .join(",")
        );
        let _ = rpc_result(&server, "getblocktemplate", &max_caps);

        let too_many_rules = format!(
            r#"[{{"rules":[{}]}}]"#,
            std::iter::repeat_n("1", super::TEMPLATE_RULES_MAX + 1)
                .collect::<Vec<_>>()
                .join(",")
        );
        let (code, message) = rpc_error(&server, "getblocktemplate", &too_many_rules);
        assert_eq!(code, super::super::RPC_INVALID_PARAMETER);
        assert_eq!(
            message,
            format!(
                "Too many rules, at most {} allowed",
                super::TEMPLATE_RULES_MAX
            )
        );

        let max_rules = format!(
            r#"[{{"rules":[{}]}}]"#,
            std::iter::repeat_n(r#""segwit""#, super::TEMPLATE_RULES_MAX)
                .collect::<Vec<_>>()
                .join(",")
        );
        let _ = rpc_result(&server, "getblocktemplate", &max_rules);

        let expected_longpoll = format!(
            "Invalid longpollid: expected 64 hex digits followed by an unsigned 64-bit decimal sequence number (at most {} ASCII bytes)",
            super::LONGPOLLID_LENGTH_MAX
        );
        let too_short = "0".repeat(64);
        let too_long = format!("{}{}", "0".repeat(64), "0".repeat(21));
        let utf8_boundary = format!("{}é", "0".repeat(63));
        assert_eq!(utf8_boundary.len(), 65);
        let plus_seq = format!("{}+0", "0".repeat(64));
        let u64_overflow = format!("{}18446744073709551616", "0".repeat(64));
        assert_eq!(u64_overflow.len(), super::LONGPOLLID_LENGTH_MAX);
        let non_hex_prefix = format!("{}0", "g".repeat(64));
        let non_hex_tail = format!("{}z0", "0".repeat(63));

        for invalid in [
            too_short,
            too_long,
            utf8_boundary,
            plus_seq,
            u64_overflow,
            non_hex_prefix,
            non_hex_tail,
        ] {
            let error = super::parse_longpollid(&invalid).unwrap_err();
            assert_eq!(error.code, super::super::RPC_INVALID_PARAMETER);
            assert_eq!(error.message, expected_longpoll);
        }

        let max_u64 = format!("01{}{}", "00".repeat(31), u64::MAX);
        assert_eq!(max_u64.len(), super::LONGPOLLID_LENGTH_MAX);
        let parsed = super::parse_longpollid(&max_u64).unwrap();
        let mut expected_prev = [0_u8; 32];
        expected_prev[31] = 0x01;
        assert_eq!(
            parsed.prev_hash,
            bitcoin_hashes::sha256d::Hash::from_byte_array(expected_prev)
        );
        assert_eq!(parsed.mempool_updates, u64::MAX);
    }

    #[test]
    fn getblocktemplate_rejects_unsettled_reorg_and_resumes_after_settlement() {
        let mut inner = crate::chain::ChainInner::new_with_config(
            crate::chainparams::Network::Regtest,
            crate::script_pool::ScriptPool::single_thread(),
        );
        let mut pool = crate::submission::BlockPool::default();
        let genesis = inner.header(inner.header_hash_at(0)).unwrap();
        let mut prev = genesis;
        let first = crate::submission::support::block_on(prev, 1, 0, 0, Vec::new());
        crate::submission::support::submit(&mut inner, &mut pool, &first).unwrap();
        prev = first.header;
        for height in 2..=101 {
            let block = crate::submission::support::block_on(prev, height, 0, 0, Vec::new());
            crate::submission::support::submit(&mut inner, &mut pool, &block).unwrap();
            prev = block.header;
        }
        let fork_header = prev;
        let fork_height = 101;
        let coinbase_txid = first.transactions.unwrap().first.txid();

        let chain = crate::chain_owner::test_support::TestChain::from_inner(inner);
        let server = start_server(&chain, temp_cookie("gbt-unsettled-reorg")).unwrap();

        let script_pubkey = crate::mempool_accept::support::witness_script_hash(&[
            crate::mempool_accept::support::OP_TRUE,
        ]);
        let parent = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: coinbase_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(&[]),
            }],
            vec![crate::transaction::TxOut {
                value: 1_000_000,
                script_pubkey: script_pubkey.clone(),
            }],
            0,
        )
        .unwrap();
        let child = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(&[vec![
                    crate::mempool_accept::support::OP_TRUE,
                ]]),
            }],
            vec![crate::transaction::TxOut {
                value: 999_000,
                script_pubkey: script_pubkey.clone(),
            }],
            0,
        )
        .unwrap();

        let old_1 =
            crate::submission::support::block_on(fork_header, fork_height + 1, 0, 0, vec![parent]);
        let old_2 =
            crate::submission::support::block_on(old_1.header, fork_height + 2, 0, 0, Vec::new());
        let clock = crate::submission::support::clock();
        chain
            .block_on(
                chain
                    .handle
                    .submit_block(crate::mining::encode_block(&old_1), clock),
            )
            .unwrap()
            .unwrap();
        chain
            .block_on(
                chain
                    .handle
                    .submit_block(crate::mining::encode_block(&old_2), clock),
            )
            .unwrap()
            .unwrap();

        let child_hex = super::super::mempool::tests::hex(&child);
        let sent = rpc_result(
            &server,
            "sendrawtransaction",
            &format!(r#"["{child_hex}"]"#),
        );
        assert_eq!(
            sent.as_str(),
            Some(
                crate::chain::hash_display(child.txid())
                    .to_string()
                    .as_str()
            )
        );

        let before_reorg = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        let crate::json::Value::Array(before_txs) = field(&before_reorg, "transactions") else {
            panic!("transactions is not an array");
        };
        assert_eq!(before_txs.len(), 1);
        assert_eq!(
            field(&before_txs[0], "txid").as_str(),
            Some(
                crate::chain::hash_display(child.txid())
                    .to_string()
                    .as_str()
            )
        );

        let conflict = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: coinbase_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(&[]),
            }],
            vec![crate::transaction::TxOut {
                value: 900_000,
                script_pubkey,
            }],
            0,
        )
        .unwrap();
        let new_1 = crate::submission::support::block_on(
            fork_header,
            fork_height + 1,
            1,
            0,
            vec![conflict],
        );
        let new_2 =
            crate::submission::support::block_on(new_1.header, fork_height + 2, 1, 0, Vec::new());
        let new_3 =
            crate::submission::support::block_on(new_2.header, fork_height + 3, 1, 0, Vec::new());

        let longpollid = field(&before_reorg, "longpollid").as_str().unwrap();
        let poll_body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[{{"rules":["segwit"],"longpollid":"{longpollid}"}}]}}"#
        );
        let auth = basic_auth(&server);
        let woken = chain.block_on(async {
            let answer = server
                .answer(crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(&auth),
                    body: poll_body.as_bytes(),
                })
                .await;
            let crate::http::Answer::Wait(wait) = answer else {
                panic!("expected longpoll request to enter Wait phase");
            };
            let reorg = chain.handle.extend_on_locator(
                crate::fixtures::headers_batch(&[new_1.header, new_2.header, new_3.header]),
                clock,
                crate::pow::Work::ZERO,
            );
            let (response, extended) = join2(wait.reply, reorg).await;
            extended.unwrap().unwrap();
            ok_json(response)
        });
        assert_eq!(
            field(field(&woken, "error"), "code").as_i64(),
            Some(super::RPC_CLIENT_IN_INITIAL_DOWNLOAD)
        );

        let (code, message) = rpc_error(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        assert_eq!(code, super::RPC_CLIENT_IN_INITIAL_DOWNLOAD);
        assert!(message.contains("waiting for blocks"), "{message}");

        let batch_body = r#"[{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[{"rules":["segwit"]}]}]"#;
        let batch_reply = ok_json(post(&server, Some(&basic_auth(&server)), batch_body));
        let crate::json::Value::Array(batch_items) = &batch_reply else {
            panic!("expected batch array reply");
        };
        assert_eq!(batch_items.len(), 1);
        assert_eq!(
            field(field(&batch_items[0], "error"), "code").as_i64(),
            Some(super::RPC_CLIENT_IN_INITIAL_DOWNLOAD)
        );

        chain.connect_range(fork_height + 1, &[new_1]);
        let (code, _) = rpc_error(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        assert_eq!(code, super::RPC_CLIENT_IN_INITIAL_DOWNLOAD);

        chain.connect_range(fork_height + 2, std::slice::from_ref(&new_2));
        let after_settle = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        assert_eq!(
            field(&after_settle, "previousblockhash").as_str(),
            Some(
                crate::chain::hash_display(new_2.header.hash())
                    .to_string()
                    .as_str()
            )
        );
        assert_eq!(
            field(&after_settle, "height").as_i64(),
            Some(i64::try_from(fork_height + 3).unwrap())
        );
        let crate::json::Value::Array(settled_txs) = field(&after_settle, "transactions") else {
            panic!("transactions is not an array");
        };
        assert!(settled_txs.is_empty());

        let proposal = build_block_from_template(&after_settle, false);
        let proposal_hex = super::hex_lower(&crate::mining::encode_block(&proposal));
        let proposal_result = rpc_result(
            &server,
            "getblocktemplate",
            &format!(r#"[{{"mode":"proposal","data":"{proposal_hex}"}}]"#),
        );
        assert!(proposal_result.is_null(), "{proposal_result:?}");

        chain.connect_range(fork_height + 3, std::slice::from_ref(&new_3));
        let on_tip = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        assert_eq!(
            field(&on_tip, "previousblockhash").as_str(),
            Some(
                crate::chain::hash_display(new_3.header.hash())
                    .to_string()
                    .as_str()
            )
        );
        let mined = build_block_from_template(&on_tip, true);
        chain
            .block_on(
                chain
                    .handle
                    .submit_block(crate::mining::encode_block(&mined), crate::net::clock()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(chain.handle.snapshot().block_count(), fork_height + 4);
    }

    #[test]
    fn internal_mining_errors_preserve_underlying_display_causes() {
        let io_err = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        for storage_err in [
            crate::storage::StorageError::needs_recovery(),
            crate::storage::StorageError::from_io(
                crate::storage::FileId::BlockMeta,
                crate::storage::Operation::Read,
                &io_err,
            ),
        ] {
            let rpc_err = super::proposal_storage_error(&storage_err);
            assert_eq!(rpc_err.code, super::super::RPC_INTERNAL_ERROR);
            assert_eq!(
                rpc_err.message,
                format!("Block proposal check failed due to storage error: {storage_err}")
            );
        }

        let reorg_err = super::template_assembly_error(
            &crate::mempool_desk::BlockTemplateError::UnsettledReorg,
        );
        assert_eq!(reorg_err.code, super::RPC_CLIENT_IN_INITIAL_DOWNLOAD);
        assert!(reorg_err.message.contains("waiting for blocks"));

        for mempool_err in [
            crate::mempool::Error::Oversized,
            crate::mempool::Error::Graph(crate::txgraph::Error::UnknownTransaction),
        ] {
            let rpc_err = super::template_assembly_error(
                &crate::mempool_desk::BlockTemplateError::Mempool(mempool_err),
            );
            assert_eq!(rpc_err.code, super::super::RPC_INTERNAL_ERROR);
            assert_eq!(
                rpc_err.message,
                format!("Failed to assemble block template: {mempool_err}")
            );
        }

        let graph_err = crate::txgraph::Error::UnknownTransaction;
        let rpc_err = super::prioritise_graph_error(&graph_err);
        assert_eq!(rpc_err.code, super::super::RPC_INTERNAL_ERROR);
        assert_eq!(
            rpc_err.message,
            format!("Failed to update mempool fee delta: {graph_err}")
        );
    }

    fn rule_names(template: &crate::json::Value) -> Vec<&str> {
        let crate::json::Value::Array(items) = field(template, "rules") else {
            panic!("rules is not an array");
        };
        items
            .iter()
            .map(|item| item.as_str().expect("rule is a string"))
            .collect()
    }

    fn connected_peer() -> Vec<super::super::PeerInfo> {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 38333));
        let version = crate::protocol::Version {
            version: 70016,
            services: crate::protocol::ServiceFlags::NONE,
            timestamp: 1_700_000_000,
            addr_recv: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr),
            addr_from: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr),
            nonce: 1,
            user_agent: crate::protocol::UserAgent::try_from(b"/elo/".to_vec()).unwrap(),
            start_height: 0,
            relay: true,
        };
        vec![super::super::PeerInfo::outbound(
            1,
            addr,
            &version,
            1_700_000_000,
            None,
            super::super::ConnectionType::OutboundFullRelay,
            None,
        )]
    }

    #[test]
    fn getblocktemplate_proposal_requires_string_data_with_type_error() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("gbt-proposal-missing-data")).unwrap();

        for params in [
            r#"[{"mode":"proposal"}]"#,
            r#"[{"mode":"proposal","data":null}]"#,
        ] {
            let (code, message) = rpc_error(&server, "getblocktemplate", params);
            assert_eq!(code, super::super::RPC_TYPE_ERROR);
            assert_eq!(message, "Missing data String key for proposal");
        }

        let batch_body = r#"[{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[{"mode":"proposal"}]}]"#;
        let batch_reply = ok_json(post(&server, Some(&basic_auth(&server)), batch_body));
        let crate::json::Value::Array(items) = &batch_reply else {
            panic!("expected batch array reply");
        };
        assert_eq!(items.len(), 1);
        let error = field(&items[0], "error");
        assert_eq!(
            field(error, "code").as_i64(),
            Some(super::super::RPC_TYPE_ERROR)
        );
        assert_eq!(
            field(error, "message").as_str(),
            Some("Missing data String key for proposal")
        );
    }

    fn trivial_signet() -> crate::chainparams::Network {
        crate::chainparams::SignetConfig::from_hex("51")
            .unwrap()
            .into_network()
    }

    #[test]
    fn client_rules_require_signet_before_segwit_on_every_signet() {
        let neither = super::ClientRules::default();
        let segwit = super::ClientRules {
            segwit: true,
            signet: false,
        };
        let signet = super::ClientRules {
            segwit: false,
            signet: true,
        };
        let both = super::ClientRules {
            segwit: true,
            signet: true,
        };
        let message = |rules: super::ClientRules, network, height| {
            rules.check(network, height).err().map(|error| {
                assert_eq!(error.code, super::super::RPC_INVALID_PARAMETER);
                error.message
            })
        };

        for network in [
            crate::chainparams::Network::Signet,
            trivial_signet(),
            crate::fixtures::mutinynet(),
        ] {
            assert_eq!(
                message(neither, network, 1).as_deref(),
                Some(SIGNET_RULE_MISSING)
            );
            assert_eq!(
                message(segwit, network, 1).as_deref(),
                Some(SIGNET_RULE_MISSING)
            );
            assert_eq!(
                message(signet, network, 1).as_deref(),
                Some(SEGWIT_RULE_MISSING)
            );
            assert_eq!(message(both, network, 1), None);
        }

        for network in [
            crate::chainparams::Network::Regtest,
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
        ] {
            let height = network.segwit_height().max(1);
            assert_eq!(
                message(signet, network, height).as_deref(),
                Some(SEGWIT_RULE_MISSING)
            );
            assert_eq!(message(segwit, network, height), None);
        }
        let mainnet = crate::chainparams::Network::Mainnet;
        assert_eq!(message(neither, mainnet, mainnet.segwit_height() - 1), None);
    }

    #[test]
    fn block_template_has_signet_fields_only_on_a_signet() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let default_challenge = super::hex_lower(&crate::chainparams::SIGNET_CHALLENGE_DEFAULT);
        for (network, challenge) in [
            (
                crate::chainparams::Network::Signet,
                Some(default_challenge.as_str()),
            ),
            (
                crate::fixtures::mutinynet(),
                Some(crate::fixtures::MUTINYNET_CHALLENGE),
            ),
            (crate::chainparams::Network::Regtest, None),
            (crate::chainparams::Network::Mainnet, None),
            (crate::chainparams::Network::Testnet4, None),
        ] {
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let server = start_server(&chain, temp_cookie("gbt-signet-fields")).unwrap();
            let (base, selection) = runtime.block_on(server.fetch_block_template()).unwrap();
            let template = super::format_block_template(base, selection);
            assert_eq!(
                rule_names(&template).contains(&"!signet"),
                challenge.is_some(),
                "{network:?}"
            );
            assert_eq!(
                has_field(&template, "signet_challenge"),
                challenge.is_some(),
                "{network:?}"
            );
            if let Some(challenge) = challenge {
                assert_eq!(
                    field(&template, "signet_challenge").as_str(),
                    Some(challenge)
                );
            }
        }
    }

    #[test]
    fn getblocktemplate_requires_the_signet_rule_alone_and_in_a_batch() {
        let network = trivial_signet();
        let genesis = network.genesis();
        let tip = crate::block::BlockHeader {
            prev: genesis.hash(),
            time: u32::try_from(crate::net::clock()).unwrap(),
            ..genesis
        };
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::chain::ChainInner::with_coins(network, &[tip], Vec::new()),
        );
        let server = super::super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("gbt-signet-rule"),
            std::time::Instant::now(),
            connected_peer,
            || false,
        )
        .unwrap();

        for (params, expected) in [
            ("[]", SIGNET_RULE_MISSING),
            (r#"[{"rules":["segwit"]}]"#, SIGNET_RULE_MISSING),
            (r#"[{"rules":["signet"]}]"#, SEGWIT_RULE_MISSING),
        ] {
            let (code, message) = rpc_error(&server, "getblocktemplate", params);
            assert_eq!(code, super::super::RPC_INVALID_PARAMETER);
            assert_eq!(message, expected);
        }
        let template = rpc_result(
            &server,
            "getblocktemplate",
            r#"[{"rules":["segwit","signet"]}]"#,
        );
        assert_eq!(field(&template, "signet_challenge").as_str(), Some("51"));

        let batch_body = r#"[{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[{"rules":["segwit"]}]},{"jsonrpc":"2.0","id":2,"method":"getblocktemplate","params":[{"rules":["segwit","signet"]}]}]"#;
        let batch_reply = ok_json(post(&server, Some(&basic_auth(&server)), batch_body));
        let crate::json::Value::Array(items) = &batch_reply else {
            panic!("expected batch array reply");
        };
        assert_eq!(items.len(), 2);
        let error = field(&items[0], "error");
        assert_eq!(
            field(error, "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        assert_eq!(field(error, "message").as_str(), Some(SIGNET_RULE_MISSING));
        assert!(!has_field(&items[1], "error"), "{:?}", items[1]);
        assert_eq!(
            field(field(&items[1], "result"), "signet_challenge").as_str(),
            Some("51")
        );
    }

    #[test]
    fn prioritisetransaction_rejects_in_mempool_dust_transaction() {
        let witness_script = vec![0x51];
        let output_script = crate::mempool_accept::support::witness_script_hash(&witness_script);
        let anchor_script = vec![0x51, 0x02, 0x4e, 0x73];
        let fund_outpoint = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([7; 32]),
            vout: 0,
        };
        let value = 100_000_i64;
        let inner = crate::mempool_accept::support::chain_at(
            &[1_800_000_000],
            vec![(
                fund_outpoint,
                crate::mempool_accept::support::coin(output_script.clone(), value, 1, false),
            )],
        );
        let chain = crate::chain_owner::test_support::TestChain::from_inner(inner);
        let server = start_server(&chain, temp_cookie("prioritise-dust")).unwrap();

        let dust_parent = crate::transaction::Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: fund_outpoint,
                script_sig: vec![],
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(std::slice::from_ref(
                    &witness_script,
                )),
            }],
            vec![
                crate::transaction::TxOut {
                    value,
                    script_pubkey: output_script.clone(),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: anchor_script,
                },
            ],
            0,
        )
        .unwrap();
        let child = crate::transaction::Transaction::new(
            3,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: dust_parent.txid(),
                        vout: 0,
                    },
                    script_sig: vec![],
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[witness_script]),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: dust_parent.txid(),
                        vout: 1,
                    },
                    script_sig: vec![],
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: value - 5_000,
                script_pubkey: output_script,
            }],
            0,
        )
        .unwrap();

        let encode_hex = |tx: &crate::transaction::Transaction| {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(tx, &mut raw);
            super::hex_lower(&raw)
        };
        let parent_hex = encode_hex(&dust_parent);
        let child_hex = encode_hex(&child);
        let submitted = rpc_result(
            &server,
            "submitpackage",
            &format!(r#"[["{parent_hex}","{child_hex}"]]"#),
        );
        assert_eq!(field(&submitted, "package_msg").as_str(), Some("success"));

        let dust_txid_hex = crate::chain::hash_display(dust_parent.txid()).to_string();
        for delta in [1_000_i64, -1_000, 0] {
            let (code, message) = rpc_error(
                &server,
                "prioritisetransaction",
                &format!(r#"["{dust_txid_hex}", 0, {delta}]"#),
            );
            assert_eq!(code, super::super::RPC_INVALID_PARAMETER);
            assert_eq!(
                message,
                "Priority is not supported for transactions with dust outputs."
            );
        }

        let child_txid_hex = crate::chain::hash_display(child.txid()).to_string();
        let child_ok = rpc_result(
            &server,
            "prioritisetransaction",
            &format!(r#"["{child_txid_hex}", 0, 500]"#),
        );
        assert_eq!(child_ok.as_bool(), Some(true));

        let unknown_txid_hex = "22".repeat(32);
        let unknown_ok = rpc_result(
            &server,
            "prioritisetransaction",
            &format!(r#"["{unknown_txid_hex}", 0, 700]"#),
        );
        assert_eq!(unknown_ok.as_bool(), Some(true));

        let prioritised = rpc_result(&server, "getprioritisedtransactions", "[]");
        assert!(!has_field(&prioritised, &dust_txid_hex));
        assert!(has_field(&prioritised, &child_txid_hex));
        assert!(has_field(&prioritised, &unknown_txid_hex));
    }

    #[test]
    fn getblocktemplate_notification_updates_last_template_and_omits_reply() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("gbt-notify")).unwrap();

        let mining_before = rpc_result(&server, "getmininginfo", "[]");
        assert!(!has_field(&mining_before, "currentblockweight"));
        assert!(!has_field(&mining_before, "currentblocktx"));

        let notify_body =
            r#"{"jsonrpc":"2.0","method":"getblocktemplate","params":[{"rules":["segwit"]}]}"#;
        let response = post(&server, Some(&basic_auth(&server)), notify_body);
        assert!(matches!(response, crate::http::Response::NoContent));

        let mining_after = rpc_result(&server, "getmininginfo", "[]");
        assert_eq!(
            field(&mining_after, "currentblockweight").as_i64(),
            Some(i64::try_from(crate::mempool::BLOCK_RESERVED_WEIGHT).unwrap())
        );
        assert_eq!(field(&mining_after, "currentblocktx").as_i64(), Some(0));
    }

    #[test]
    fn getblocktemplate_singleton_and_batch_return_identical_templates() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("gbt-singleton-batch")).unwrap();

        let singleton = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        let batch_body = r#"[{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[{"rules":["segwit"]}]}]"#;
        let batch_reply = ok_json(post(&server, Some(&basic_auth(&server)), batch_body));
        let crate::json::Value::Array(items) = &batch_reply else {
            panic!("expected batch array reply");
        };
        assert_eq!(items.len(), 1);
        assert!(!has_field(&items[0], "error"), "{:?}", items[0]);
        let batch_result = field(&items[0], "result");
        let singleton_curtime = field(&singleton, "curtime").as_i64().unwrap();
        let batch_curtime = field(batch_result, "curtime").as_i64().unwrap();
        let mintime = field(&singleton, "mintime").as_i64().unwrap();
        assert!(singleton_curtime >= mintime);
        assert!(batch_curtime >= singleton_curtime);
        let crate::json::Value::Object(singleton_fields) = &singleton else {
            panic!("expected singleton template object");
        };
        let crate::json::Value::Object(batch_fields) = batch_result else {
            panic!("expected batch template object");
        };
        assert_eq!(batch_fields.len(), singleton_fields.len());
        for ((batch_key, batch_value), (singleton_key, singleton_value)) in
            batch_fields.iter().zip(singleton_fields.iter())
        {
            assert_eq!(batch_key, singleton_key);
            if batch_key != "curtime" {
                assert_eq!(batch_value.to_json(), singleton_value.to_json());
            }
        }
    }

    #[test]
    fn getblocktemplate_batch_notification_and_size_limit() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("gbt-batch-notify-limit")).unwrap();

        let mining_before = rpc_result(&server, "getmininginfo", "[]");
        assert!(!has_field(&mining_before, "currentblockweight"));
        assert!(!has_field(&mining_before, "currentblocktx"));

        let notify_batch =
            r#"[{"jsonrpc":"2.0","method":"getblocktemplate","params":[{"rules":["segwit"]}]}]"#;
        let response = post(&server, Some(&basic_auth(&server)), notify_batch);
        assert!(matches!(response, crate::http::Response::NoContent));

        let mining_after = rpc_result(&server, "getmininginfo", "[]");
        assert_eq!(
            field(&mining_after, "currentblockweight").as_i64(),
            Some(i64::try_from(crate::mempool::BLOCK_RESERVED_WEIGHT).unwrap())
        );
        assert_eq!(field(&mining_after, "currentblocktx").as_i64(), Some(0));

        let mut raw_batch = crate::json::parse(
            br#"[{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[{"rules":["segwit"]}]}]"#,
        )
        .unwrap();
        let crate::json::Value::Array(items) = &mut raw_batch else {
            panic!("expected JSON array");
        };
        let items = std::mem::take(items);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let limited = runtime.block_on(server.handle_batch_with_limit(items, 128));
        let crate::http::Response::JsonError { status, body } = limited else {
            panic!("expected batch size limit error, got {limited:?}");
        };
        assert_eq!(status, crate::http::ErrorStatus::BadRequest);
        let parsed = crate::json::parse(body.as_bytes()).unwrap();
        let error = field(&parsed, "error");
        assert_eq!(
            field(error, "code").as_i64(),
            Some(super::super::RPC_INVALID_REQUEST)
        );
        assert_eq!(
            field(error, "message").as_str(),
            Some("Batch response too large (maximum 128 bytes)")
        );
    }

    #[test]
    fn format_block_template_formats_transactions_fees_and_segwit_rules() {
        let prev_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0xab; 32]);
        let tx1_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let tx1_wtxid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x12; 32]);
        let tx2_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x21; 32]);
        let tx2_wtxid = bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]);
        let height = std::num::NonZeroUsize::new(101).unwrap();
        let base = crate::chain::MiningBase {
            network: crate::chainparams::Network::Regtest,
            height,
            prev_hash,
            time: 1_700_000_100,
            time_min: 1_700_000_050,
            bits: 0x207f_ffff,
            recent_times: crate::chain::RecentTimes::single(1_700_000_000),
        };
        let selection = crate::mempool::TemplateSelection {
            transactions: vec![
                crate::mempool::TemplateTransaction {
                    raw: vec![0x01, 0x02, 0x03],
                    txid: tx1_txid,
                    wtxid: tx1_wtxid,
                    fee_sats: 1_500,
                    sigops_cost: 4,
                    weight: 440,
                    depends: Vec::new(),
                },
                crate::mempool::TemplateTransaction {
                    raw: vec![0xde, 0xad, 0xbe, 0xef],
                    txid: tx2_txid,
                    wtxid: tx2_wtxid,
                    fee_sats: 2_500,
                    sigops_cost: 8,
                    weight: 600,
                    depends: vec![1],
                },
            ],
            total_fees: crate::transaction::Amount::from_satoshis(4_000).unwrap(),
            total_weight: 1_040,
            updates: 7,
        };

        let template = super::format_block_template(base, selection);
        let expected_subsidy =
            crate::utxo::block_subsidy(crate::chainparams::Network::Regtest, height);
        assert_eq!(
            field(&template, "coinbasevalue").as_i64(),
            Some(expected_subsidy.satoshis() + 4_000)
        );
        let prev_hex = crate::chain::hash_display(prev_hash).to_string();
        assert_eq!(
            field(&template, "previousblockhash").as_str(),
            Some(prev_hex.as_str())
        );
        assert_eq!(
            field(&template, "longpollid").as_str(),
            Some(format!("{prev_hex}7").as_str())
        );
        let expected_commitment = super::hex_lower(&crate::block::witness_commitment_script(
            [tx1_wtxid, tx2_wtxid].into_iter(),
            crate::mining::WITNESS_RESERVED_VALUE,
        ));
        assert_eq!(
            field(&template, "default_witness_commitment").as_str(),
            Some(expected_commitment.as_str())
        );

        let crate::json::Value::Array(txs) = field(&template, "transactions") else {
            panic!("transactions is not an array");
        };
        assert_eq!(txs.len(), 2);
        assert_eq!(field(&txs[0], "data").as_str(), Some("010203"));
        assert_eq!(
            field(&txs[0], "txid").as_str(),
            Some(crate::chain::hash_display(tx1_txid).to_string().as_str())
        );
        assert_eq!(
            field(&txs[0], "hash").as_str(),
            Some(crate::chain::hash_display(tx1_wtxid).to_string().as_str())
        );
        assert_eq!(field(&txs[0], "fee").as_i64(), Some(1_500));
        assert_eq!(field(&txs[0], "sigops").as_i64(), Some(4));
        assert_eq!(field(&txs[0], "weight").as_i64(), Some(440));
        assert_eq!(field(&txs[0], "depends").to_json(), "[]");

        assert_eq!(field(&txs[1], "data").as_str(), Some("deadbeef"));
        assert_eq!(field(&txs[1], "fee").as_i64(), Some(2_500));
        assert_eq!(field(&txs[1], "depends").to_json(), "[1]");

        let pre_segwit_base = crate::chain::MiningBase {
            network: crate::chainparams::Network::Mainnet,
            height: std::num::NonZeroUsize::new(1).unwrap(),
            prev_hash,
            time: 1_231_006_506,
            time_min: 1_231_006_505,
            bits: 0x1d00_ffff,
            recent_times: crate::chain::RecentTimes::single(1_231_006_505),
        };
        let empty_selection = crate::mempool::TemplateSelection {
            transactions: Vec::new(),
            total_fees: crate::transaction::Amount::ZERO,
            total_weight: 0,
            updates: 0,
        };
        let pre_segwit = super::format_block_template(pre_segwit_base, empty_selection);
        assert!(!has_field(&pre_segwit, "default_witness_commitment"));
        assert_eq!(field(&pre_segwit, "rules").to_json(), "[]");
    }

    #[test]
    fn submitheader_extends_tip_accepts_duplicates_and_rejects_invalid_headers() {
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::core_chain(),
        );
        let server = start_server(&chain, temp_cookie("submitheader-rpc")).unwrap();

        let genesis = crate::chainparams::Network::Regtest.genesis();
        let genesis_hex = super::hex_lower(&genesis.to_bytes());
        assert_eq!(
            rpc_result(&server, "submitheader", &format!(r#"["{genesis_hex}"]"#)),
            crate::json::Value::Null
        );

        let template = rpc_result(&server, "getblocktemplate", r#"[{"rules":["segwit"]}]"#);
        let next_height = field(&template, "height").as_i64().unwrap();
        let valid_header = build_block_from_template(&template, true).header;
        let valid_hex = super::hex_lower(&valid_header.to_bytes());
        let valid_hash = crate::chain::hash_display(valid_header.hash()).to_string();

        assert_eq!(
            rpc_result(&server, "submitheader", &format!(r#"["{valid_hex}"]"#)),
            crate::json::Value::Null
        );
        assert_eq!(
            rpc_result(&server, "submitheader", &format!(r#"["{valid_hex}"]"#)),
            crate::json::Value::Null
        );

        let header_info = rpc_result(&server, "getblockheader", &format!(r#"["{valid_hash}"]"#));
        assert_eq!(field(&header_info, "height").as_i64(), Some(next_height));
        assert_eq!(
            field(&header_info, "hash").as_str(),
            Some(valid_hash.as_str())
        );

        for bad_hex in [
            String::new(),
            String::from("0"),
            String::from("zz"),
            super::hex_lower(&valid_header.to_bytes()[..79]),
            format!("{valid_hex}00"),
            "00".repeat(crate::block::BLOCK_HEADER_SIZE * 4),
        ] {
            let (code, message) = rpc_error(&server, "submitheader", &format!(r#"["{bad_hex}"]"#));
            assert_eq!(code, super::super::RPC_DESERIALIZATION_ERROR);
            assert_eq!(message, "Block header decode failed");
        }

        let (missing_code, missing_message) = rpc_error(&server, "submitheader", "[]");
        assert_eq!(missing_code, super::super::RPC_MISC_ERROR);
        assert_eq!(missing_message, "Missing parameter: hexdata");

        let (type_code, _) = rpc_error(&server, "submitheader", "[123]");
        assert_eq!(type_code, super::super::RPC_TYPE_ERROR);

        let mut orphan_header = valid_header;
        orphan_header.prev = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
        let orphan_hex = super::hex_lower(&orphan_header.to_bytes());
        let (orphan_code, orphan_message) =
            rpc_error(&server, "submitheader", &format!(r#"["{orphan_hex}"]"#));
        assert_eq!(orphan_code, super::super::RPC_VERIFY_ERROR);
        assert_eq!(orphan_message, "prev-blk-not-found");

        let competing_valid = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: valid_header.version,
            prev: valid_header.prev,
            merkle_root: [0x99; 32],
            time: valid_header.time,
            bits: valid_header.bits,
            nonce: 0,
        });
        assert_ne!(competing_valid.hash(), valid_header.hash());
        let competing_valid_hex = super::hex_lower(&competing_valid.to_bytes());
        let (fork_code, fork_message) = rpc_error(
            &server,
            "submitheader",
            &format!(r#"["{competing_valid_hex}"]"#),
        );
        assert_eq!(fork_code, super::super::RPC_VERIFY_ERROR);
        assert_eq!(fork_message, "inconclusive");

        let mut competing_bad_pow = competing_valid;
        competing_bad_pow.merkle_root = [0x9a; 32];
        for nonce in 0..=u32::MAX {
            competing_bad_pow.nonce = nonce;
            if crate::pow::proven(&competing_bad_pow, crate::chainparams::Network::Regtest)
                .is_none()
            {
                break;
            }
        }
        assert!(
            crate::pow::proven(&competing_bad_pow, crate::chainparams::Network::Regtest).is_none()
        );
        let competing_bad_pow_hex = super::hex_lower(&competing_bad_pow.to_bytes());
        let (fork_pow_code, fork_pow_message) = rpc_error(
            &server,
            "submitheader",
            &format!(r#"["{competing_bad_pow_hex}"]"#),
        );
        assert_eq!(fork_pow_code, super::super::RPC_VERIFY_ERROR);
        assert_eq!(fork_pow_message, "high-hash");

        let mut bad_pow_header = valid_header;
        bad_pow_header.prev = valid_header.hash();
        bad_pow_header.time = valid_header.time + 1;
        for nonce in 0..=u32::MAX {
            bad_pow_header.nonce = nonce;
            if crate::pow::proven(&bad_pow_header, crate::chainparams::Network::Regtest).is_none() {
                break;
            }
        }
        assert!(
            crate::pow::proven(&bad_pow_header, crate::chainparams::Network::Regtest).is_none()
        );
        let bad_pow_hex = super::hex_lower(&bad_pow_header.to_bytes());
        let (pow_code, pow_message) =
            rpc_error(&server, "submitheader", &format!(r#"["{bad_pow_hex}"]"#));
        assert_eq!(pow_code, super::super::RPC_VERIFY_ERROR);
        assert_eq!(pow_message, "high-hash");
    }

    #[test]
    fn submitheader_rejects_below_work_min_and_maps_storage_errors_via_peer_controller() {
        let low_work_chain = crate::chain_owner::test_support::TestChain::from_chain(
            crate::chain::Chain::new(crate::chainparams::Network::Mainnet),
        );
        let low_work_server =
            start_server(&low_work_chain, temp_cookie("submitheader-low-work")).unwrap();
        let mainnet_genesis_hex =
            super::hex_lower(&crate::chainparams::Network::Mainnet.genesis().to_bytes());
        let (code, message) = rpc_error(
            &low_work_server,
            "submitheader",
            &format!(r#"["{mainnet_genesis_hex}"]"#),
        );
        assert_eq!(code, super::super::RPC_VERIFY_ERROR);
        assert_eq!(message, "inconclusive");

        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let (controller, mut commands) = crate::peer_control::channel();
        let server = start_server(&chain, temp_cookie("submitheader-peer-control"))
            .unwrap()
            .with_peer_controller(controller);
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let header_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0x51; 32],
            time: genesis.time + 1,
            ..genesis
        });
        let header_hex = super::hex_lower(&header_1.to_bytes());

        let responder = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut seen = 0_usize;
                while let Some(command) = std::future::poll_fn(|cx| commands.poll_next(cx)).await {
                    if let crate::peer_control::Command::SubmitHeader { header, reply, .. } =
                        command
                    {
                        assert_eq!(header, header_1);
                        seen += 1;
                        match seen {
                            1 => reply.send(Ok(())),
                            2 => reply.send(Err(crate::submission::HeaderSubmitError::Reject(
                                crate::submission::HeaderReject::Inconclusive,
                            ))),
                            3 => reply.send(Err(crate::submission::HeaderSubmitError::Storage(
                                crate::storage::StorageError::needs_recovery(),
                            ))),
                            _ => unreachable!("unexpected SubmitHeader call count {seen}"),
                        }
                        if seen == 3 {
                            break;
                        }
                    }
                }
            });
        });

        assert_eq!(
            rpc_result(&server, "submitheader", &format!(r#"["{header_hex}"]"#)),
            crate::json::Value::Null
        );
        let (reject_code, reject_message) =
            rpc_error(&server, "submitheader", &format!(r#"["{header_hex}"]"#));
        assert_eq!(reject_code, super::super::RPC_VERIFY_ERROR);
        assert_eq!(reject_message, "inconclusive");

        let (storage_code, storage_message) =
            rpc_error(&server, "submitheader", &format!(r#"["{header_hex}"]"#));
        assert_eq!(storage_code, super::super::RPC_INTERNAL_ERROR);
        assert!(
            storage_message.starts_with("Failed to submit header:"),
            "unexpected storage error message: {storage_message}"
        );

        responder.join().unwrap();
    }
}

use std::fmt::Write;

use crate::json::{Value, hex_lower};

pub(super) const UNDO_LENGTH_MAX: u32 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransactionDetails {
    Fee,
    FeeAndPrevouts,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Invalid(&'static str),
    ReplyTooLarge,
}

impl From<&'static str> for Error {
    fn from(message: &'static str) -> Error {
        Error::Invalid(message)
    }
}

impl From<std::fmt::Error> for Error {
    fn from(_: std::fmt::Error) -> Error {
        Error::ReplyTooLarge
    }
}

struct SpentCoin {
    generated: bool,
    height: u64,
    value: i64,
    script_pubkey: Vec<u8>,
}

impl From<crate::utxo_forest::ForestCoin> for SpentCoin {
    fn from(coin: crate::utxo_forest::ForestCoin) -> SpentCoin {
        SpentCoin {
            generated: coin.is_coinbase(),
            height: u64::from(coin.height().get()),
            value: coin.value().satoshis(),
            script_pubkey: coin.script_pubkey().as_slice().to_vec(),
        }
    }
}

impl From<crate::mempool::Coin> for SpentCoin {
    fn from(coin: crate::mempool::Coin) -> SpentCoin {
        match coin {
            crate::mempool::Coin::Unconfirmed(output) => SpentCoin {
                generated: false,
                height: 0,
                value: output.value().satoshis(),
                script_pubkey: output.script_pubkey().as_slice().to_vec(),
            },
            crate::mempool::Coin::Confirmed(coin) => SpentCoin::from(coin),
        }
    }
}

type SpentCoins = std::collections::BTreeMap<crate::transaction::OutPoint, SpentCoin>;

#[cfg(test)]
std::thread_local! {
    static DECODED_TRANSACTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INTRA_BLOCK_OUTPUTS_INSERTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn decoded_transactions() -> usize {
    DECODED_TRANSACTIONS.get()
}

#[cfg(test)]
fn intra_block_outputs_inserted() -> usize {
    INTRA_BLOCK_OUTPUTS_INSERTED.get()
}

#[derive(Clone, Copy)]
struct EarlierTransaction<'a> {
    span: crate::transaction::RawTransactionSpan<'a>,
    generated: bool,
}

struct DecodedTransaction<'a> {
    hashed: crate::transaction::HashedTransaction,
    raw: &'a [u8],
}

impl<'a> DecodedTransaction<'a> {
    fn from_identified(
        transaction: crate::transaction::IdentifiedRawTransaction<'a>,
    ) -> DecodedTransaction<'a> {
        let raw = transaction.raw();
        let hashed = decode_identified(transaction);
        assert_eq!(hashed.txid(), transaction.txid());
        assert_eq!(
            hashed.size_without_witness() + hashed.witness_bytes(),
            raw.len()
        );
        DecodedTransaction { hashed, raw }
    }
}

pub(super) struct RawBlockScan<'a> {
    first: DecodedTransaction<'a>,
    rest: Vec<crate::transaction::IdentifiedRawTransaction<'a>>,
    intra_block_spent: std::collections::HashSet<crate::transaction::OutPoint>,
    sizes: super::BlockSizes,
}

impl<'a> RawBlockScan<'a> {
    pub(super) fn transactions_count(&self) -> std::num::NonZeroUsize {
        let count = std::num::NonZeroUsize::MIN
            .checked_add(self.rest.len())
            .expect("transaction count fits in usize");
        assert!(count.get() <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
        count
    }

    pub(super) fn first(&self) -> &crate::transaction::HashedTransaction {
        &self.first.hashed
    }

    pub(super) fn intra_block_spent(
        &self,
    ) -> &std::collections::HashSet<crate::transaction::OutPoint> {
        &self.intra_block_spent
    }

    pub(super) fn into_rest_and_intra_block_spent(
        self,
    ) -> (
        Vec<crate::transaction::IdentifiedRawTransaction<'a>>,
        std::collections::HashSet<crate::transaction::OutPoint>,
    ) {
        (self.rest, self.intra_block_spent)
    }

    fn coinbase_input(&self) -> &crate::transaction::TxIn {
        self.first
            .hashed
            .transaction()
            .coinbase_input()
            .expect("validated scanned block has a coinbase input")
    }
}

struct ScannedBlock<'a> {
    fields: Vec<(String, Value)>,
    first: DecodedTransaction<'a>,
    rest: Vec<crate::transaction::IdentifiedRawTransaction<'a>>,
    intra_block_spent: std::collections::HashSet<crate::transaction::OutPoint>,
}

pub(crate) struct BlockWithSpent {
    raw: Vec<u8>,
    spent: crate::undo::UndoCoins,
    info: crate::chain::HeaderInfo,
    network: crate::chainparams::Network,
}

impl BlockWithSpent {
    pub(crate) fn read(
        plan: &crate::chain::BlockReadPlan,
        network: crate::chainparams::Network,
    ) -> Result<Option<Self>, crate::chain::ReadStoredBlockError> {
        let stored = plan.read_raw_and_spent(UNDO_LENGTH_MAX)?;
        Ok(stored.map(|(raw, spent)| Self {
            raw,
            spent,
            info: plan.info(),
            network,
        }))
    }

    pub(crate) fn into_json(self, details: TransactionDetails) -> Result<String, &'static str> {
        let mut out = crate::json::Writer::new(usize::MAX);
        match self.write_to(details, &mut out) {
            Ok(()) => Ok(out.into_string()),
            Err(Error::Invalid(message)) => Err(message),
            Err(Error::ReplyTooLarge) => unreachable!("unlimited JSON output"),
        }
    }

    pub(crate) fn write_to(
        self,
        details: TransactionDetails,
        out: &mut crate::json::Writer,
    ) -> Result<(), Error> {
        let BlockWithSpent {
            raw,
            spent,
            info,
            network,
        } = self;
        let ScannedBlock {
            fields,
            first,
            rest,
            intra_block_spent,
        } = scan_block(&raw, info)?;
        assert!(first.hashed.transaction().coinbase_input().is_some());
        let height = super::usize_to_u64(info.height);
        let mut coins = spent_coins(spent);
        let mut head = Value::Object(fields).to_json();
        let closing = head.pop();
        assert_eq!(closing, Some('}'));
        out.write_str(&head)?;
        out.write_str(",\"tx\":[")?;
        let first_fields =
            transaction_fields(&first.hashed, first.raw, &mut coins, network, details)?;
        Value::Object(first_fields).write_to(out)?;
        insert_outputs(&mut coins, &first.hashed, height, true, &intra_block_spent);
        for raw_transaction in rest {
            out.write_str(",")?;
            let decoded = DecodedTransaction::from_identified(raw_transaction);
            let fields =
                transaction_fields(&decoded.hashed, decoded.raw, &mut coins, network, details)?;
            Value::Object(fields).write_to(out)?;
            insert_outputs(
                &mut coins,
                &decoded.hashed,
                height,
                false,
                &intra_block_spent,
            );
        }
        out.write_str("]}")?;
        Ok(())
    }

    fn walk_spent_txouts(
        self,
        mut visit: impl FnMut(SpentTxoutsEvent<'_>),
    ) -> Result<(), &'static str> {
        let BlockWithSpent {
            raw,
            spent,
            info,
            network: _,
        } = self;
        let ScannedBlock {
            fields: _,
            first,
            rest,
            intra_block_spent,
        } = scan_block(&raw, info)?;
        assert!(first.hashed.transaction().coinbase_input().is_some());
        let height = super::usize_to_u64(info.height);
        let mut coins = spent_coins(spent);
        insert_outputs(&mut coins, &first.hashed, height, true, &intra_block_spent);
        let tx_count = rest
            .len()
            .checked_add(1)
            .expect("block transaction count fits in usize");
        visit(SpentTxoutsEvent::Start { tx_count });
        for raw_transaction in rest {
            let decoded = DecodedTransaction::from_identified(raw_transaction);
            let inputs = decoded.hashed.transaction().inputs();
            let mut tx_prevouts = Vec::with_capacity(inputs.len());
            for input in inputs {
                let coin = coins
                    .remove(&input.previous_output)
                    .ok_or("Undo data does not have a spent output")?;
                assert!((0..=crate::transaction::MONEY_MAX).contains(&coin.value));
                tx_prevouts.push(coin);
            }
            assert_eq!(tx_prevouts.len(), inputs.len());
            visit(SpentTxoutsEvent::Transaction(&tx_prevouts));
            insert_outputs(
                &mut coins,
                &decoded.hashed,
                height,
                false,
                &intra_block_spent,
            );
        }
        Ok(())
    }

    pub(crate) fn into_spent_txouts_binary(self) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        self.walk_spent_txouts(|event| match event {
            SpentTxoutsEvent::Start { tx_count } => {
                assert!(tx_count >= 1);
                crate::serialize::write_compact_size(&mut out, tx_count);
                crate::serialize::write_compact_size(&mut out, 0);
            }
            SpentTxoutsEvent::Transaction(prevouts) => {
                crate::serialize::write_compact_size(&mut out, prevouts.len());
                for coin in prevouts {
                    out.extend_from_slice(&coin.value.to_le_bytes());
                    crate::serialize::write_compact_size(&mut out, coin.script_pubkey.len());
                    out.extend_from_slice(&coin.script_pubkey);
                }
            }
        })?;
        assert!(out.len() >= 2);
        Ok(out)
    }

    pub(crate) fn into_spent_txouts_json(self) -> Result<String, &'static str> {
        let network = self.network;
        let mut out = crate::json::Writer::new(usize::MAX);
        self.walk_spent_txouts(|event| match event {
            SpentTxoutsEvent::Start { tx_count } => {
                assert!(tx_count >= 1);
                out.write_str("[[]").expect("unlimited JSON writer");
            }
            SpentTxoutsEvent::Transaction(prevouts) => {
                out.write_str(",").expect("unlimited JSON writer");
                let tx_prevouts = prevouts
                    .iter()
                    .map(|coin| prevout_json(coin, network))
                    .collect();
                Value::Array(tx_prevouts)
                    .write_to(&mut out)
                    .expect("unlimited JSON writer");
            }
        })?;
        out.write_str("]").expect("unlimited JSON writer");
        Ok(out.into_string())
    }

    pub(super) fn transaction_json(
        self,
        txid: bitcoin_hashes::sha256d::Hash,
        source: super::TransactionSource,
    ) -> Result<Option<Value>, &'static str> {
        let BlockWithSpent {
            raw,
            spent,
            info,
            network,
        } = self;
        let mut input = raw.as_slice();
        let header = <crate::block::BlockHeader as crate::serialize::Decode>::decode(&mut input)
            .map_err(|_| "Block data could not be decoded")?;
        let count = crate::serialize::read_compact_size(&mut input)
            .map_err(|_| "Block data could not be decoded")?;
        if count == 0 && !input.is_empty() {
            return Err("Block data could not be decoded");
        }
        if header.hash() != info.hash {
            return Err("Block data hash mismatch");
        }
        if count == 0 {
            return Err("Block data has no transactions");
        }
        check_tx_count(info.status, count)?;
        let height = super::usize_to_u64(info.height);
        let coinbase_span = scan_coinbase_span(&mut input)?;
        let coinbase = coinbase_span.identify();
        if coinbase.txid() == txid {
            let decoded = DecodedTransaction::from_identified(coinbase);
            assert_eq!(decoded.hashed.txid(), txid);
            assert!(decoded.hashed.transaction().coinbase_input().is_some());
            let mut coins = SpentCoins::new();
            let details = TransactionDetails::FeeAndPrevouts;
            let mut fields =
                transaction_fields(&decoded.hashed, decoded.raw, &mut coins, network, details)?;
            let location = super::TransactionLocation::in_block(&info, source);
            fields.extend(super::location_fields(location));
            return Ok(Some(Value::Object(fields)));
        }
        let mut earlier = std::collections::HashMap::new();
        earlier.insert(
            coinbase.txid(),
            EarlierTransaction {
                span: coinbase_span,
                generated: true,
            },
        );
        for _ in 1..count {
            let span = crate::transaction::scan_raw(&mut input)
                .map_err(|_| "Block data could not be decoded")?;
            let identified = span.identify();
            if identified.txid() != txid {
                earlier.insert(
                    identified.txid(),
                    EarlierTransaction {
                        span,
                        generated: false,
                    },
                );
                continue;
            }
            let decoded = DecodedTransaction::from_identified(identified);
            assert_eq!(decoded.hashed.txid(), txid);
            let mut coins = spent_coins_for_inputs(spent, decoded.hashed.transaction().inputs());
            resolve_intra_block_inputs(&decoded.hashed, height, &mut coins, &mut earlier);
            let details = TransactionDetails::FeeAndPrevouts;
            let mut fields =
                transaction_fields(&decoded.hashed, decoded.raw, &mut coins, network, details)?;
            let location = super::TransactionLocation::in_block(&info, source);
            fields.extend(super::location_fields(location));
            return Ok(Some(Value::Object(fields)));
        }
        if !input.is_empty() {
            return Err("Block data could not be decoded");
        }
        assert!(earlier.len() <= count);
        Ok(None)
    }
}

pub(super) fn mempool_transaction_json(
    transaction: crate::mempool_desk::RawWithCoins,
    network: crate::chainparams::Network,
) -> Result<Value, &'static str> {
    let crate::mempool_desk::RawWithCoins { raw, fee, coins } = transaction;
    let transaction =
        <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut raw.as_slice())
            .map_err(|_| "Transaction decode failed")?;
    let hashed = crate::transaction::HashedTransaction::new(transaction);
    let inputs = hashed.transaction().inputs();
    assert_eq!(inputs.len(), coins.len());
    let outpoints = inputs.iter().map(|input| input.previous_output);
    let mut coins: SpentCoins = outpoints
        .zip(coins.into_iter().map(SpentCoin::from))
        .collect();
    let value_in: i64 = coins.values().map(|coin| coin.value).sum();
    let outputs = hashed.transaction().outputs();
    let value_out: i64 = outputs.iter().map(|output| output.value).sum();
    assert_eq!(value_in - value_out, fee.satoshis());
    let details = TransactionDetails::FeeAndPrevouts;
    transaction_fields(&hashed, &raw, &mut coins, network, details).map(Value::Object)
}

pub(super) fn check_tx_count(
    status: crate::chain::HeaderStatus,
    count: usize,
) -> Result<(), &'static str> {
    assert!(count > 0);
    if let crate::chain::HeaderStatus::Connected {
        tx_count: Some(tx_count),
        ..
    } = status
        && super::usize_to_u64(count) != u64::from(tx_count.get())
    {
        return Err("Block data transaction count mismatch");
    }
    Ok(())
}

fn scan_coinbase_span<'a>(
    input: &mut &'a [u8],
) -> Result<crate::transaction::RawTransactionSpan<'a>, &'static str> {
    let mut input_count = 0_usize;
    let mut first_input_is_null = false;
    let span = crate::transaction::scan_raw_with_inputs_and_outputs(
        input,
        |outpoint| {
            if input_count == 0 {
                first_input_is_null = outpoint.is_null();
            }
            input_count += 1;
        },
        |_| {},
    )
    .map_err(|_| "Block data could not be decoded")?;
    if input_count != 1 || !first_input_is_null {
        return Err("Block data has no coinbase input");
    }
    assert_eq!(input_count, 1);
    assert!(first_input_is_null);
    Ok(span)
}

pub(super) fn scan_raw_block<'a>(
    raw: &'a [u8],
    info: crate::chain::HeaderInfo,
) -> Result<RawBlockScan<'a>, &'static str> {
    let mut input = raw;
    let header = <crate::block::BlockHeader as crate::serialize::Decode>::decode(&mut input)
        .map_err(|_| "Block data could not be decoded")?;
    let count = crate::serialize::read_compact_size(&mut input)
        .map_err(|_| "Block data could not be decoded")?;
    if count == 0 {
        if !input.is_empty() {
            return Err("Block data could not be decoded");
        }
        if header.hash() != info.hash {
            return Err("Block data hash mismatch");
        }
        return Err("Block data has no transactions");
    }
    if count > crate::block::BLOCK_TRANSACTIONS_COUNT_MAX {
        return Err("Block data has too many transactions");
    }
    assert!(count > 0);
    assert!(count <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    let mut size_without_witness = raw.len() - input.len();
    let mut witness_bytes = 0_usize;
    let capacity = count.min(
        input.len() / <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN,
    );
    let first_span =
        crate::transaction::scan_raw(&mut input).map_err(|_| "Block data could not be decoded")?;
    size_without_witness += first_span.size_without_witness();
    witness_bytes += first_span.witness_bytes();
    let first_identified = first_span.identify();
    let mut rest = Vec::with_capacity(capacity.saturating_sub(1));
    let mut seen_txids = std::collections::HashSet::with_capacity(capacity);
    seen_txids.insert(first_identified.txid());
    let mut intra_block_spent = std::collections::HashSet::new();
    for _ in 1..count {
        let span = crate::transaction::scan_raw_with_inputs_and_outputs(
            &mut input,
            |outpoint| {
                if seen_txids.contains(&outpoint.txid) {
                    intra_block_spent.insert(outpoint);
                }
            },
            |_| {},
        )
        .map_err(|_| "Block data could not be decoded")?;
        size_without_witness += span.size_without_witness();
        witness_bytes += span.witness_bytes();
        let identified = span.identify();
        seen_txids.insert(identified.txid());
        rest.push(identified);
    }
    if !input.is_empty() {
        return Err("Block data could not be decoded");
    }
    assert_eq!(rest.len() + 1, count);
    assert_eq!(size_without_witness + witness_bytes, raw.len());
    assert!(size_without_witness > crate::block::BLOCK_HEADER_SIZE);
    assert!(matches!(witness_bytes, 0 | 4..));
    if header.hash() != info.hash {
        return Err("Block data hash mismatch");
    }
    check_tx_count(info.status, count)?;
    let first = DecodedTransaction::from_identified(first_identified);
    if first.hashed.transaction().coinbase_input().is_none() {
        return Err("Block data has no coinbase input");
    }
    let sizes = super::BlockSizes::from_base_and_witness(size_without_witness, witness_bytes);
    Ok(RawBlockScan {
        first,
        rest,
        intra_block_spent,
        sizes,
    })
}

fn scan_block<'a>(
    raw: &'a [u8],
    info: crate::chain::HeaderInfo,
) -> Result<ScannedBlock<'a>, &'static str> {
    let scanned = scan_raw_block(raw, info)?;
    let fields = super::block_summary_fields(
        info,
        scanned.sizes,
        scanned.first.hashed.transaction(),
        scanned.coinbase_input(),
    );
    assert!(!fields.is_empty());
    Ok(ScannedBlock {
        fields,
        first: scanned.first,
        rest: scanned.rest,
        intra_block_spent: scanned.intra_block_spent,
    })
}

fn decode_identified(
    transaction: crate::transaction::IdentifiedRawTransaction<'_>,
) -> crate::transaction::HashedTransaction {
    #[cfg(test)]
    DECODED_TRANSACTIONS.set(DECODED_TRANSACTIONS.get() + 1);
    transaction.decode()
}

fn decode_raw_span(
    span: crate::transaction::RawTransactionSpan<'_>,
) -> crate::transaction::Transaction {
    #[cfg(test)]
    DECODED_TRANSACTIONS.set(DECODED_TRANSACTIONS.get() + 1);
    span.decode_transaction()
}

fn spent_coins(spent: crate::undo::UndoCoins) -> SpentCoins {
    spent
        .into_iter()
        .map(|(outpoint, coin)| (outpoint.outpoint(), SpentCoin::from(coin)))
        .collect()
}

fn spent_coins_for_inputs(
    spent: crate::undo::UndoCoins,
    inputs: &[crate::transaction::TxIn],
) -> SpentCoins {
    if inputs.is_empty() {
        return SpentCoins::new();
    }
    let needed: std::collections::HashSet<_> =
        inputs.iter().map(|input| input.previous_output).collect();
    assert!(needed.len() <= inputs.len());
    let coins: SpentCoins = spent
        .into_iter()
        .filter(|(outpoint, _)| needed.contains(&outpoint.outpoint()))
        .map(|(outpoint, coin)| (outpoint.outpoint(), SpentCoin::from(coin)))
        .collect();
    assert!(coins.len() <= needed.len());
    coins
}

fn resolve_intra_block_inputs(
    hashed: &crate::transaction::HashedTransaction,
    height: u64,
    coins: &mut SpentCoins,
    earlier: &mut std::collections::HashMap<bitcoin_hashes::sha256d::Hash, EarlierTransaction<'_>>,
) {
    let inputs = hashed.transaction().inputs();
    if earlier.is_empty() || inputs.is_empty() {
        return;
    }
    let coins_before = coins.len();
    let mut needed_by_parent: std::collections::HashMap<_, (_, Vec<u32>)> =
        std::collections::HashMap::new();
    for input in inputs {
        let previous = input.previous_output;
        if let Some((_, vouts)) = needed_by_parent.get_mut(&previous.txid) {
            vouts.push(previous.vout);
        } else if let Some(parent) = earlier.remove(&previous.txid) {
            needed_by_parent.insert(previous.txid, (parent, vec![previous.vout]));
        }
    }
    assert!(needed_by_parent.len() <= inputs.len());
    for (txid, (parent, vouts)) in needed_by_parent {
        let transaction = decode_raw_span(parent.span);
        let outputs = transaction.outputs();
        for vout in vouts {
            let Some(output) = usize::try_from(vout)
                .ok()
                .and_then(|index| outputs.get(index))
            else {
                continue;
            };
            coins.insert(
                crate::transaction::OutPoint { txid, vout },
                SpentCoin {
                    generated: parent.generated,
                    height,
                    value: output.value,
                    script_pubkey: output.script_pubkey.clone(),
                },
            );
        }
    }
    assert!(coins.len() <= coins_before + inputs.len());
}

fn insert_outputs(
    coins: &mut SpentCoins,
    hashed: &crate::transaction::HashedTransaction,
    height: u64,
    generated: bool,
    intra_block_spent: &std::collections::HashSet<crate::transaction::OutPoint>,
) {
    let outputs = hashed.transaction().outputs();
    if intra_block_spent.is_empty() || outputs.is_empty() {
        return;
    }
    let coins_before = coins.len();
    let txid = hashed.txid();
    for (vout, output) in (0_u32..).zip(outputs) {
        let outpoint = crate::transaction::OutPoint { txid, vout };
        if intra_block_spent.contains(&outpoint) {
            #[cfg(test)]
            INTRA_BLOCK_OUTPUTS_INSERTED.set(INTRA_BLOCK_OUTPUTS_INSERTED.get() + 1);
            coins.insert(
                outpoint,
                SpentCoin {
                    generated,
                    height,
                    value: output.value,
                    script_pubkey: output.script_pubkey.clone(),
                },
            );
        }
    }
    assert!(coins.len() >= coins_before);
    assert!(coins.len() <= coins_before + outputs.len());
}

fn transaction_fields(
    hashed: &crate::transaction::HashedTransaction,
    raw: &[u8],
    coins: &mut SpentCoins,
    network: crate::chainparams::Network,
    details: TransactionDetails,
) -> Result<Vec<(String, Value)>, &'static str> {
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
            match details {
                TransactionDetails::Fee => {}
                TransactionDetails::FeeAndPrevouts => {
                    fields.push(field("prevout", prevout_json(&coin, network)));
                }
            }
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
    let mut fields = super::transaction_head_fields(hashed, raw);
    fields.push(field("vin", Value::Array(vin)));
    fields.push(field("vout", Value::Array(vout)));
    if !is_coinbase {
        assert!(fee >= 0);
        fields.push(field("fee", Value::btc_amount(fee)));
    }
    fields.push(field("hex", Value::String(hex_lower(raw))));
    Ok(fields)
}

fn field(name: &str, value: Value) -> (String, Value) {
    (String::from(name), value)
}

enum SpentTxoutsEvent<'a> {
    Start { tx_count: usize },
    Transaction(&'a [SpentCoin]),
}

fn prevout_json(coin: &SpentCoin, network: crate::chainparams::Network) -> Value {
    Value::Object(vec![
        field("generated", Value::Bool(coin.generated)),
        field("height", Value::unsigned(coin.height)),
        field("value", Value::btc_amount(coin.value)),
        field(
            "scriptPubKey",
            crate::script_text::script_pubkey_json(&coin.script_pubkey, network),
        ),
    ])
}

pub(super) const GET_CHAIN_TX_STATS_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "nblocks",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional {
            default: "one month",
        },
        description: "Size of the window in number of blocks",
    },
    super::HelpArg {
        name: "blockhash",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "chain tip",
        },
        description: "The hash of the block that ends the window.",
    },
];

pub(super) const GET_DEPLOYMENT_INFO_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "blockhash",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Optional {
        default: "hash of current chain tip",
    },
    description: "The block hash at which to query deployment state",
}];

fn buried_deployment_json(height: usize, activation_height: usize) -> Value {
    let active = height.saturating_add(1) >= activation_height;
    Value::Object(vec![
        field("type", Value::String(String::from("buried"))),
        field("active", Value::Bool(active)),
        field(
            "height",
            Value::unsigned(super::usize_to_u64(activation_height)),
        ),
    ])
}

fn signalling_json(
    deployment: &crate::versionbits::Deployment,
    signalling: &crate::versionbits::Signalling,
) -> [(String, Value); 2] {
    let count = |count: usize| Value::unsigned(super::usize_to_u64(count));
    let signals_count = signalling.blocks.iter().filter(|block| **block).count();
    let mut statistics = vec![
        field("period", count(deployment.period.get())),
        field("elapsed", count(signalling.blocks.len())),
        field("count", count(signals_count)),
    ];
    if let Some(goal) = signalling.goal {
        statistics.push(field("threshold", count(goal.threshold)));
        statistics.push(field("possible", Value::Bool(goal.possible)));
    }
    let blocks = signalling
        .blocks
        .iter()
        .map(|block| if *block { '#' } else { '-' })
        .collect();
    [
        field("statistics", Value::Object(statistics)),
        field("signalling", Value::String(blocks)),
    ]
}

fn signalled_deployment_json(
    height: usize,
    deployment: &crate::versionbits::Deployment,
    status: &crate::versionbits::Status,
) -> Value {
    let (start_time, timeout, activation_height_min) = match deployment.schedule {
        crate::versionbits::Schedule::AlwaysActive => (-1, i64::MAX, 0),
        crate::versionbits::Schedule::Signalled {
            start_time,
            timeout,
            activation_height_min,
        } => (start_time, timeout, activation_height_min),
    };
    let mut bip9 = Vec::new();
    if status.signalling.is_some() {
        bip9.push(field("bit", Value::unsigned(u64::from(deployment.bit))));
    }
    bip9.extend([
        field("start_time", Value::integer(start_time)),
        field("timeout", Value::integer(timeout)),
        field(
            "min_activation_height",
            Value::unsigned(super::usize_to_u64(activation_height_min)),
        ),
        field("status", Value::String(String::from(status.state.name()))),
        field("since", Value::unsigned(super::usize_to_u64(status.since))),
        field(
            "status_next",
            Value::String(String::from(status.state_next.name())),
        ),
    ]);
    if let Some(signalling) = &status.signalling {
        bip9.extend(signalling_json(deployment, signalling));
    }
    let mut entry = vec![field("type", Value::String(String::from("bip9")))];
    if let Some(active_since) = status.active_since {
        assert!(active_since <= height + 1);
        entry.push(field(
            "height",
            Value::unsigned(super::usize_to_u64(active_since)),
        ));
    }
    entry.push(field("active", Value::Bool(status.active_since.is_some())));
    entry.push(field("bip9", Value::Object(bip9)));
    Value::Object(entry)
}

fn deployment_info_json(
    network: crate::chainparams::Network,
    info: &crate::chain::DeploymentInfo,
) -> Value {
    let height = info.height;
    let flags = crate::chainparams::script_flag_names(network, height, info.hash)
        .into_iter()
        .map(|name| Value::String(String::from(name)))
        .collect();
    let mut deployments: Vec<(String, Value)> = [
        ("bip34", network.bip34_height().get()),
        ("bip66", network.bip66_height().get()),
        ("bip65", network.bip65_height().get()),
        ("csv", network.csv_height().get()),
        ("segwit", network.segwit_height()),
    ]
    .into_iter()
    .map(|(name, activation_height)| field(name, buried_deployment_json(height, activation_height)))
    .collect();
    deployments.extend(info.signalled.iter().map(|(deployment, status)| {
        field(
            deployment.name,
            signalled_deployment_json(height, deployment, status),
        )
    }));

    Value::Object(vec![
        field(
            "hash",
            Value::String(crate::chain::hash_display(info.hash).to_string()),
        ),
        field("height", Value::unsigned(super::usize_to_u64(height))),
        field("script_flags", Value::Array(flags)),
        field("deployments", Value::Object(deployments)),
    ])
}

fn optional_block_hash(
    value: Option<&Value>,
) -> Result<Option<bitcoin_hashes::sha256d::Hash>, super::RpcError> {
    super::optional_str_param(value)?
        .map(super::parse_display_hash)
        .transpose()
}

impl super::Server {
    pub(super) async fn get_chain_tx_stats(
        &self,
        params: super::Params,
    ) -> Result<Value, super::RpcError> {
        let [nblocks_val, blockhash_val] = super::take_params(params, &GET_CHAIN_TX_STATS_ARGS)?;
        let blocks_count = nblocks_val
            .as_ref()
            .filter(|value| !value.is_null())
            .map(super::int_param)
            .transpose()?;
        let block_hash = optional_block_hash(blockhash_val.as_ref())?;
        let stats = self
            .chain
            .chain_tx_stats(block_hash, blocks_count)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|err| match err {
                crate::chain::ChainTxStatsError::BlockNotFound => {
                    super::RpcError::new(super::RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
                }
                crate::chain::ChainTxStatsError::NotInMainChain => {
                    super::RpcError::new(super::RPC_INVALID_PARAMETER, "Block is not in main chain")
                }
                crate::chain::ChainTxStatsError::InvalidBlockCount => super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Invalid block count: should be between 0 and the block's height - 1",
                ),
            })?;

        let mut fields = vec![field("time", Value::unsigned(u64::from(stats.time)))];
        if let Some(tx_count) = stats.tx_count {
            fields.push(field("txcount", Value::unsigned(tx_count)));
        }
        let blocks_count = stats.window.map_or(0, |window| window.blocks_count.get());
        fields.extend([
            field(
                "window_final_block_hash",
                Value::String(crate::chain::hash_display(stats.final_hash).to_string()),
            ),
            field(
                "window_final_block_height",
                Value::unsigned(super::usize_to_u64(stats.final_height)),
            ),
            field(
                "window_block_count",
                Value::unsigned(super::usize_to_u64(blocks_count)),
            ),
        ]);
        if let Some(window) = stats.window {
            fields.push(field(
                "window_interval",
                Value::integer(window.interval_seconds),
            ));
            if let Some(tx_count) = window.tx_count {
                fields.push(field("window_tx_count", Value::unsigned(tx_count)));
                if window.interval_seconds > 0 {
                    let rate = (tx_count as f64) / (window.interval_seconds as f64);
                    fields.push(field("txrate", Value::float(rate)));
                }
            }
        }
        Ok(Value::Object(fields))
    }

    pub(super) async fn get_deployment_info(
        &self,
        params: super::Params,
    ) -> Result<Value, super::RpcError> {
        let [blockhash_val] = super::take_params(params, &GET_DEPLOYMENT_INFO_ARGS)?;
        let block_hash = optional_block_hash(blockhash_val.as_ref())?;
        let info = self
            .chain
            .deployment_info(block_hash)
            .await
            .map_err(super::chain_unavailable)?
            .ok_or_else(|| {
                super::RpcError::new(super::RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
            })?;
        Ok(deployment_info_json(self.chain.network(), &info))
    }
}

#[cfg(test)]
mod tests {
    const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    fn input(previous_output: crate::transaction::OutPoint) -> crate::transaction::TxIn {
        crate::transaction::TxIn {
            previous_output,
            script_sig: Vec::new(),
            sequence: 7,
            witness: crate::transaction::Witness::default(),
        }
    }

    fn transaction(
        inputs: &[crate::transaction::OutPoint],
        values: &[i64],
    ) -> crate::transaction::Transaction {
        let outputs = values
            .iter()
            .map(|&value| crate::transaction::TxOut {
                value,
                script_pubkey: vec![0x51],
            })
            .collect();
        let inputs = inputs.iter().map(|&outpoint| input(outpoint)).collect();
        crate::transaction::Transaction::new(2, inputs, outputs, 0).unwrap()
    }

    fn outpoint(txid: bitcoin_hashes::sha256d::Hash, vout: u32) -> crate::transaction::OutPoint {
        crate::transaction::OutPoint { txid, vout }
    }

    struct Block {
        raw: Vec<u8>,
        info: crate::chain::HeaderInfo,
        spent: crate::undo::UndoCoins,
        first: crate::transaction::Transaction,
        second: crate::transaction::Transaction,
    }

    impl Block {
        fn new() -> Block {
            let coinbase = transaction(
                &[outpoint(
                    bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    u32::MAX,
                )],
                &[5_000_000_000],
            );
            let stored = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"stored"), 3);
            let first = transaction(&[stored], &[600, 300]);
            let second = transaction(
                &[outpoint(first.txid(), 1), outpoint(coinbase.txid(), 0)],
                &[4_999_999_999],
            );
            let header = NETWORK.genesis();
            let mut raw = header.to_bytes().to_vec();
            crate::serialize::write_compact_size(&mut raw, 3);
            for transaction in [&coinbase, &first, &second] {
                crate::serialize::Encode::encode(transaction, &mut raw);
            }
            let info = crate::chain::HeaderInfo {
                header,
                hash: header.hash(),
                status: crate::chain::HeaderStatus::Connected {
                    confirmations: std::num::NonZeroU64::MIN,
                    tx_count: Some(std::num::NonZeroU32::new(3).unwrap()),
                    next_hash: None,
                },
                height: 150,
                median_time: header.time,
                target: [0xff; 32],
                chain_work: crate::pow::Work::ZERO,
                prev_hash: None,
            };
            let coin = crate::utxo_forest::ForestCoin::new(
                crate::transaction::Amount::from_satoshis(1_000).unwrap(),
                crate::transaction::SpendableScript::new(vec![0x52]).unwrap(),
                std::num::NonZeroU32::new(40).unwrap(),
                false,
                crate::utxo_forest::OutNum::new(0).unwrap(),
            );
            let stored = crate::transaction::NonNullOutPoint::new(stored).unwrap();
            Block {
                raw,
                info,
                spent: vec![(stored, coin)],
                first,
                second,
            }
        }

        fn write(
            &self,
            details: super::TransactionDetails,
            bytes_max: usize,
        ) -> Result<String, super::Error> {
            let mut out = crate::json::Writer::new(bytes_max);
            self.with_spent(self.spent.clone())
                .write_to(details, &mut out)?;
            Ok(out.into_string())
        }

        fn with_spent(&self, spent: crate::undo::UndoCoins) -> super::BlockWithSpent {
            super::BlockWithSpent {
                raw: self.raw.clone(),
                spent,
                info: self.info,
                network: NETWORK,
            }
        }
    }

    fn vin(previous: crate::transaction::OutPoint, prevout: &str) -> String {
        format!(
            r#"{{"txid":"{}","vout":{},"scriptSig":{{"asm":"","hex":""}},{prevout}"sequence":7}}"#,
            crate::chain::hash_display(previous.txid),
            previous.vout,
        )
    }

    fn prevout(generated: bool, height: usize, value: &str, script: &[u8]) -> String {
        let script = crate::script_text::script_pubkey_json(script, NETWORK).to_json();
        format!(
            r#""prevout":{{"generated":{generated},"height":{height},"value":{value},"scriptPubKey":{script}}},"#
        )
    }

    #[test]
    fn fees_and_prevouts_come_from_the_undo_data_and_from_the_block_itself() {
        let block = Block::new();
        let inputs = |transaction: &crate::transaction::Transaction| -> Vec<_> {
            transaction
                .inputs()
                .iter()
                .map(|input| input.previous_output)
                .collect()
        };
        let stored = inputs(&block.first)[0];
        let [in_block, coinbase] = inputs(&block.second)[..] else {
            panic!("the second transaction has two inputs");
        };
        let stored_prevout = prevout(false, 40, "0.00001000", &[0x52]);
        let in_block_prevout = prevout(false, 150, "0.00000300", &[0x51]);
        let coinbase_prevout = prevout(true, 150, "50.00000000", &[0x51]);
        for (details, [stored_prevout, in_block_prevout, coinbase_prevout]) in [
            (super::TransactionDetails::Fee, ["", "", ""]),
            (
                super::TransactionDetails::FeeAndPrevouts,
                [&stored_prevout, &in_block_prevout, &coinbase_prevout].map(String::as_str),
            ),
        ] {
            let json = block.write(details, usize::MAX).unwrap();
            assert_eq!(crate::json::parse(json.as_bytes()).unwrap().to_json(), json);
            for expected in [
                format!(r#""vin":[{}],"#, vin(stored, stored_prevout)),
                format!(
                    r#""vin":[{},{}],"#,
                    vin(in_block, in_block_prevout),
                    vin(coinbase, coinbase_prevout)
                ),
                String::from(r#""fee":0.00000100,"#),
                String::from(r#""fee":0.00000301,"#),
            ] {
                assert_eq!(json.matches(&expected).count(), 1, "{expected}: {json}");
            }
            assert_eq!(json.matches("\"fee\":").count(), 2);
            assert_eq!(
                json.matches("\"prevout\":").count(),
                if stored_prevout.is_empty() { 0 } else { 3 }
            );
            assert_eq!(
                block.with_spent(block.spent.clone()).into_json(details),
                Ok(json)
            );
        }
    }

    #[test]
    fn a_missing_spent_output_and_a_full_reply_are_errors() {
        let block = Block::new();
        for details in [
            super::TransactionDetails::Fee,
            super::TransactionDetails::FeeAndPrevouts,
        ] {
            assert_eq!(
                block.with_spent(Vec::new()).into_json(details),
                Err("Undo data does not have a spent output")
            );
            let json = block.write(details, usize::MAX).unwrap();
            assert_eq!(block.write(details, json.len()), Ok(json.clone()));
            for bytes_max in [0, json.len() / 2, json.len() - 1] {
                assert_eq!(
                    block.write(details, bytes_max),
                    Err(super::Error::ReplyTooLarge)
                );
            }
        }
    }

    #[test]
    fn single_transaction_json_includes_fees_prevouts_and_block_fields() {
        use super::super::TransactionSource;
        let block = Block::new();
        let coinbase_txid = {
            let mut input = &block.raw[crate::block::BLOCK_HEADER_SIZE..];
            let _ = crate::serialize::read_compact_size(&mut input).unwrap();
            <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut input)
                .unwrap()
                .txid()
        };
        let coinbase_explicit = block
            .with_spent(block.spent.clone())
            .transaction_json(coinbase_txid, TransactionSource::Explicit)
            .unwrap()
            .unwrap()
            .to_json();
        assert!(!coinbase_explicit.contains("\"fee\":"));
        assert!(!coinbase_explicit.contains("\"prevout\":"));
        assert!(coinbase_explicit.contains("\"in_active_chain\":true"));
        assert!(coinbase_explicit.contains("\"blockhash\":"));
        assert!(coinbase_explicit.contains("\"confirmations\":1"));

        let second_indexed = block
            .with_spent(block.spent.clone())
            .transaction_json(block.second.txid(), TransactionSource::Indexed)
            .unwrap()
            .unwrap()
            .to_json();
        assert!(!second_indexed.contains("\"in_active_chain\":"));
        assert!(second_indexed.contains("\"fee\":0.00000301"));
        assert_eq!(second_indexed.matches("\"prevout\":").count(), 2);
        assert!(second_indexed.contains(&prevout(false, 150, "0.00000300", &[0x51])));
        assert!(second_indexed.contains(&prevout(true, 150, "50.00000000", &[0x51])));

        let missing = bitcoin_hashes::sha256d::Hash::hash(b"missing");
        assert_eq!(
            block
                .with_spent(block.spent.clone())
                .transaction_json(missing, TransactionSource::Explicit),
            Ok(None)
        );
        assert_eq!(
            block
                .with_spent(Vec::new())
                .transaction_json(block.first.txid(), TransactionSource::Explicit),
            Err("Undo data does not have a spent output")
        );
    }

    #[test]
    fn write_to_hashes_each_transaction_once_and_inserts_only_intra_block_spent_outputs() {
        let block = Block::new();
        for details in [
            super::TransactionDetails::Fee,
            super::TransactionDetails::FeeAndPrevouts,
        ] {
            let hashes_before = crate::transaction::txid_hashes();
            let inserted_before = super::intra_block_outputs_inserted();
            let decoded_before = super::decoded_transactions();
            let json = block.write(details, usize::MAX).unwrap();
            assert_eq!(crate::transaction::txid_hashes() - hashes_before, 3);
            assert_eq!(super::intra_block_outputs_inserted() - inserted_before, 2);
            assert_eq!(super::decoded_transactions() - decoded_before, 3);
            let (expected_fields, _) = super::super::block_fields(&block.raw, block.info).unwrap();
            let mut expected_head = crate::json::Value::Object(expected_fields).to_json();
            let closing = expected_head.pop();
            assert_eq!(closing, Some('}'));
            assert!(json.starts_with(&format!("{expected_head},\"tx\":[")));
        }
    }

    #[test]
    fn write_to_matches_block_fields_for_witness_block_and_coinbase_witness() {
        let mut coinbase_in = input(outpoint(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            u32::MAX,
        ));
        coinbase_in.witness = crate::transaction::Witness::from_reserved_value([0xaa; 32]);
        let coinbase = crate::transaction::Transaction::new(
            2,
            vec![coinbase_in],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let stored = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"witness-stored"), 0);
        let mut regular_in = input(stored);
        regular_in.witness = crate::transaction::Witness::from_reserved_value([0x01; 32]);
        let regular = crate::transaction::Transaction::new(
            2,
            vec![regular_in],
            vec![
                crate::transaction::TxOut {
                    value: 600,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 300,
                    script_pubkey: vec![0x51],
                },
            ],
            0,
        )
        .unwrap();
        let header = NETWORK.genesis();
        let mut raw = header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut raw, 2);
        crate::serialize::Encode::encode(&coinbase, &mut raw);
        crate::serialize::Encode::encode(&regular, &mut raw);
        let info = crate::chain::HeaderInfo {
            header,
            hash: header.hash(),
            status: crate::chain::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::MIN,
                tx_count: Some(std::num::NonZeroU32::new(2).unwrap()),
                next_hash: None,
            },
            height: 200,
            median_time: header.time,
            target: [0xff; 32],
            chain_work: crate::pow::Work::ZERO,
            prev_hash: None,
        };
        let coin = crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(1_000).unwrap(),
            crate::transaction::SpendableScript::new(vec![0x52]).unwrap(),
            std::num::NonZeroU32::new(40).unwrap(),
            false,
            crate::utxo_forest::OutNum::new(0).unwrap(),
        );
        let stored_non_null = crate::transaction::NonNullOutPoint::new(stored).unwrap();
        let hashes_before = crate::transaction::txid_hashes();
        let inserted_before = super::intra_block_outputs_inserted();
        let json = super::BlockWithSpent {
            raw: raw.clone(),
            spent: vec![(stored_non_null, coin)],
            info,
            network: NETWORK,
        }
        .into_json(super::TransactionDetails::FeeAndPrevouts)
        .unwrap();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, 2);
        assert_eq!(super::intra_block_outputs_inserted() - inserted_before, 0);

        let (expected_fields, _) = super::super::block_fields(&raw, info).unwrap();
        let mut expected_head = crate::json::Value::Object(expected_fields).to_json();
        let closing = expected_head.pop();
        assert_eq!(closing, Some('}'));
        assert!(json.starts_with(&format!("{expected_head},\"tx\":[")));
        assert!(json.contains(&format!(r#""witness":"{}""#, "aa".repeat(32))));
        let summary = crate::block::Block::scan_summary(&raw).unwrap();
        assert!(summary.size_without_witness() < summary.size_with_witness());
        assert!(json.contains(&format!(
            r#""strippedsize":{}"#,
            summary.size_without_witness()
        )));
        assert!(json.contains(&format!(r#""size":{}"#, summary.size_with_witness())));
        assert!(json.contains(&format!(r#""weight":{}"#, summary.weight())));
    }

    #[test]
    fn transaction_json_stops_at_target_and_decodes_only_referenced_parents() {
        use super::super::TransactionSource;
        let coinbase = transaction(
            &[outpoint(
                bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                u32::MAX,
            )],
            &[5_000_000_000],
        );
        let ext_a = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"ext-a"), 0);
        let ext_b = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"ext-b"), 1);
        let ext_c = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"ext-c"), 2);
        let parent = transaction(&[ext_a], &[400, 300, 200]);
        let unrelated = transaction(&[ext_b], &[800]);
        let child_multi = transaction(
            &[outpoint(parent.txid(), 0), outpoint(parent.txid(), 2)],
            &[500],
        );
        let external_only = transaction(&[ext_c], &[900]);
        let bad_vout_child = transaction(&[outpoint(parent.txid(), 99)], &[100]);
        let txs = [
            &coinbase,
            &parent,
            &unrelated,
            &child_multi,
            &external_only,
            &bad_vout_child,
        ];
        let header = NETWORK.genesis();
        let mut raw = header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut raw, txs.len());
        for tx in txs {
            crate::serialize::Encode::encode(tx, &mut raw);
        }
        let info = crate::chain::HeaderInfo {
            header,
            hash: header.hash(),
            status: crate::chain::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::MIN,
                tx_count: Some(std::num::NonZeroU32::new(txs.len() as u32).unwrap()),
                next_hash: None,
            },
            height: 150,
            median_time: header.time,
            target: [0xff; 32],
            chain_work: crate::pow::Work::ZERO,
            prev_hash: None,
        };
        let make_coin = |sats: i64| {
            crate::utxo_forest::ForestCoin::new(
                crate::transaction::Amount::from_satoshis(sats).unwrap(),
                crate::transaction::SpendableScript::new(vec![0x52]).unwrap(),
                std::num::NonZeroU32::new(40).unwrap(),
                false,
                crate::utxo_forest::OutNum::new(0).unwrap(),
            )
        };
        let spent = vec![
            (
                crate::transaction::NonNullOutPoint::new(ext_a).unwrap(),
                make_coin(1_000),
            ),
            (
                crate::transaction::NonNullOutPoint::new(ext_b).unwrap(),
                make_coin(1_000),
            ),
            (
                crate::transaction::NonNullOutPoint::new(ext_c).unwrap(),
                make_coin(1_000),
            ),
        ];
        let filtered = super::spent_coins_for_inputs(spent.clone(), external_only.inputs());
        assert_eq!(filtered.len(), 1);
        assert!(filtered.contains_key(&ext_c));

        let coinbase_txid = coinbase.txid();
        let child_multi_txid = child_multi.txid();
        let external_only_txid = external_only.txid();
        let bad_vout_child_txid = bad_vout_child.txid();

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        let coinbase_json = super::BlockWithSpent {
            raw: raw.clone(),
            spent: spent.clone(),
            info,
            network: NETWORK,
        }
        .transaction_json(coinbase_txid, TransactionSource::Explicit)
        .unwrap()
        .unwrap()
        .to_json();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, 1);
        assert_eq!(super::decoded_transactions() - decoded_before, 1);
        assert!(!coinbase_json.contains("\"fee\":"));

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        let child_json = super::BlockWithSpent {
            raw: raw.clone(),
            spent: spent.clone(),
            info,
            network: NETWORK,
        }
        .transaction_json(child_multi_txid, TransactionSource::Indexed)
        .unwrap()
        .unwrap()
        .to_json();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, 4);
        assert_eq!(super::decoded_transactions() - decoded_before, 2);
        assert!(child_json.contains("\"fee\":0.00000100"));
        assert!(child_json.contains(&prevout(false, 150, "0.00000400", &[0x51])));
        assert!(child_json.contains(&prevout(false, 150, "0.00000200", &[0x51])));

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        let external_json = super::BlockWithSpent {
            raw: raw.clone(),
            spent: spent.clone(),
            info,
            network: NETWORK,
        }
        .transaction_json(external_only_txid, TransactionSource::Explicit)
        .unwrap()
        .unwrap()
        .to_json();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, 5);
        assert_eq!(super::decoded_transactions() - decoded_before, 1);
        assert!(external_json.contains("\"fee\":0.00000100"));

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        assert_eq!(
            super::BlockWithSpent {
                raw: raw.clone(),
                spent: spent.clone(),
                info,
                network: NETWORK,
            }
            .transaction_json(bad_vout_child_txid, TransactionSource::Explicit),
            Err("Undo data does not have a spent output")
        );
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, 6);
        assert_eq!(super::decoded_transactions() - decoded_before, 2);

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        let missing = bitcoin_hashes::sha256d::Hash::hash(b"not-in-block");
        assert_eq!(
            super::BlockWithSpent {
                raw,
                spent,
                info,
                network: NETWORK,
            }
            .transaction_json(missing, TransactionSource::Explicit),
            Ok(None)
        );
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, 6);
        assert_eq!(super::decoded_transactions() - decoded_before, 0);
    }

    #[test]
    fn malformed_blocks_return_expected_errors_for_write_to_and_transaction_json() {
        use super::super::TransactionSource;
        let block = Block::new();
        let target = block.first.txid();
        let missing = bitcoin_hashes::sha256d::Hash::hash(b"absent");

        let mut wrong_hash_info = block.info;
        wrong_hash_info.hash = bitcoin_hashes::sha256d::Hash::hash(b"wrong-hash");
        assert_eq!(
            super::BlockWithSpent {
                raw: block.raw.clone(),
                spent: block.spent.clone(),
                info: wrong_hash_info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data hash mismatch")
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: block.raw.clone(),
                spent: block.spent.clone(),
                info: wrong_hash_info,
                network: NETWORK,
            }
            .transaction_json(target, TransactionSource::Explicit),
            Err("Block data hash mismatch")
        );

        let mut wrong_count_info = block.info;
        wrong_count_info.status = crate::chain::HeaderStatus::Connected {
            confirmations: std::num::NonZeroU64::MIN,
            tx_count: Some(std::num::NonZeroU32::new(99).unwrap()),
            next_hash: None,
        };
        assert_eq!(
            super::BlockWithSpent {
                raw: block.raw.clone(),
                spent: block.spent.clone(),
                info: wrong_count_info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data transaction count mismatch")
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: block.raw.clone(),
                spent: block.spent.clone(),
                info: wrong_count_info,
                network: NETWORK,
            }
            .transaction_json(target, TransactionSource::Explicit),
            Err("Block data transaction count mismatch")
        );

        let mut empty_block = block.info.header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut empty_block, 0);
        assert_eq!(
            super::BlockWithSpent {
                raw: empty_block.clone(),
                spent: Vec::new(),
                info: block.info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data has no transactions")
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: empty_block.clone(),
                spent: Vec::new(),
                info: block.info,
                network: NETWORK,
            }
            .transaction_json(target, TransactionSource::Explicit),
            Err("Block data has no transactions")
        );

        assert_eq!(
            super::scan_raw_block(&empty_block, wrong_hash_info).err(),
            Some("Block data hash mismatch")
        );
        let scanned = super::scan_raw_block(&block.raw, block.info).unwrap();
        assert_eq!(scanned.transactions_count().get(), 3);

        let mut at_max_raw = block.info.header.to_bytes().to_vec();
        crate::serialize::write_compact_size(
            &mut at_max_raw,
            crate::block::BLOCK_TRANSACTIONS_COUNT_MAX,
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: at_max_raw,
                spent: Vec::new(),
                info: block.info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data could not be decoded")
        );

        let mut too_many_raw = block.info.header.to_bytes().to_vec();
        crate::serialize::write_compact_size(
            &mut too_many_raw,
            crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 1,
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: too_many_raw,
                spent: Vec::new(),
                info: block.info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data has too many transactions")
        );

        let mut empty_with_trailing = empty_block;
        empty_with_trailing.push(0x00);
        assert_eq!(
            super::BlockWithSpent {
                raw: empty_with_trailing.clone(),
                spent: Vec::new(),
                info: wrong_hash_info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data could not be decoded")
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: empty_with_trailing,
                spent: Vec::new(),
                info: wrong_hash_info,
                network: NETWORK,
            }
            .transaction_json(target, TransactionSource::Explicit),
            Err("Block data could not be decoded")
        );

        let mut no_coinbase_raw = block.info.header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut no_coinbase_raw, 1);
        crate::serialize::Encode::encode(&block.first, &mut no_coinbase_raw);
        let mut single_tx_info = block.info;
        single_tx_info.status = crate::chain::HeaderStatus::Connected {
            confirmations: std::num::NonZeroU64::MIN,
            tx_count: Some(std::num::NonZeroU32::new(1).unwrap()),
            next_hash: None,
        };
        assert_eq!(
            super::BlockWithSpent {
                raw: no_coinbase_raw.clone(),
                spent: block.spent.clone(),
                info: single_tx_info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data has no coinbase input")
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: no_coinbase_raw,
                spent: block.spent.clone(),
                info: single_tx_info,
                network: NETWORK,
            }
            .transaction_json(target, TransactionSource::Explicit),
            Err("Block data has no coinbase input")
        );

        let two_input_coinbase = transaction(
            &[
                outpoint(
                    bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    u32::MAX,
                ),
                block.first.inputs()[0].previous_output,
            ],
            &[5_000_000_000],
        );
        let mut two_input_coinbase_raw = block.info.header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut two_input_coinbase_raw, 1);
        crate::serialize::Encode::encode(&two_input_coinbase, &mut two_input_coinbase_raw);
        assert_eq!(
            super::BlockWithSpent {
                raw: two_input_coinbase_raw.clone(),
                spent: block.spent.clone(),
                info: single_tx_info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data has no coinbase input")
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: two_input_coinbase_raw,
                spent: block.spent.clone(),
                info: single_tx_info,
                network: NETWORK,
            }
            .transaction_json(two_input_coinbase.txid(), TransactionSource::Explicit),
            Err("Block data has no coinbase input")
        );

        for truncated in [
            block.raw[..10].to_vec(),
            block.raw[..crate::block::BLOCK_HEADER_SIZE].to_vec(),
            block.raw[..block.raw.len() - 5].to_vec(),
        ] {
            assert_eq!(
                super::BlockWithSpent {
                    raw: truncated.clone(),
                    spent: block.spent.clone(),
                    info: block.info,
                    network: NETWORK,
                }
                .into_json(super::TransactionDetails::Fee),
                Err("Block data could not be decoded")
            );
            assert_eq!(
                super::BlockWithSpent {
                    raw: truncated,
                    spent: block.spent.clone(),
                    info: block.info,
                    network: NETWORK,
                }
                .transaction_json(missing, TransactionSource::Explicit),
                Err("Block data could not be decoded")
            );
        }

        let mut trailing = block.raw.clone();
        trailing.push(0x42);
        assert_eq!(
            super::BlockWithSpent {
                raw: trailing.clone(),
                spent: block.spent.clone(),
                info: block.info,
                network: NETWORK,
            }
            .into_json(super::TransactionDetails::Fee),
            Err("Block data could not be decoded")
        );
        assert_eq!(
            super::BlockWithSpent {
                raw: trailing,
                spent: block.spent.clone(),
                info: block.info,
                network: NETWORK,
            }
            .transaction_json(missing, TransactionSource::Explicit),
            Err("Block data could not be decoded")
        );
    }

    #[test]
    fn large_synthetic_block_avoids_redundant_hashing_decoding_and_output_insertion() {
        let tx_count = 3_000_usize;
        let coinbase = transaction(
            &[outpoint(
                bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                u32::MAX,
            )],
            &[5_000_000_000],
        );
        let mut txs = Vec::with_capacity(tx_count);
        txs.push(coinbase);
        let mut spent = Vec::with_capacity(tx_count);
        let mut prev_txid = txs[0].txid();
        for index in 1..tx_count {
            let tx = if index % 100 == 0 {
                transaction(&[outpoint(prev_txid, 0)], &[200, 100])
            } else {
                let external = outpoint(
                    bitcoin_hashes::sha256d::Hash::hash(&(index as u64).to_le_bytes()),
                    0,
                );
                let coin = crate::utxo_forest::ForestCoin::new(
                    crate::transaction::Amount::from_satoshis(1_000).unwrap(),
                    crate::transaction::SpendableScript::new(vec![0x52; 25]).unwrap(),
                    std::num::NonZeroU32::new(40).unwrap(),
                    false,
                    crate::utxo_forest::OutNum::new(0).unwrap(),
                );
                spent.push((
                    crate::transaction::NonNullOutPoint::new(external).unwrap(),
                    coin,
                ));
                transaction(&[external], &[500, 200, 100])
            };
            prev_txid = tx.txid();
            txs.push(tx);
        }
        let header = NETWORK.genesis();
        let mut raw = header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut raw, txs.len());
        for tx in &txs {
            crate::serialize::Encode::encode(tx, &mut raw);
        }
        let info = crate::chain::HeaderInfo {
            header,
            hash: header.hash(),
            status: crate::chain::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::MIN,
                tx_count: Some(std::num::NonZeroU32::new(txs.len() as u32).unwrap()),
                next_hash: None,
            },
            height: 150,
            median_time: header.time,
            target: [0xff; 32],
            chain_work: crate::pow::Work::ZERO,
            prev_hash: None,
        };
        let target_early = txs[50].txid();
        let target_mid = txs[1_500].txid();
        let target_late = txs[tx_count - 1].txid();

        let hashes_before = crate::transaction::txid_hashes();
        let inserted_before = super::intra_block_outputs_inserted();
        let json = super::BlockWithSpent {
            raw: raw.clone(),
            spent: spent.clone(),
            info,
            network: NETWORK,
        }
        .into_json(super::TransactionDetails::FeeAndPrevouts)
        .unwrap();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, tx_count);
        assert_eq!(super::intra_block_outputs_inserted() - inserted_before, 29);

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        let early = super::BlockWithSpent {
            raw: raw.clone(),
            spent: spent.clone(),
            info,
            network: NETWORK,
        }
        .transaction_json(target_early, super::super::TransactionSource::Explicit)
        .unwrap()
        .unwrap();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, 51);
        assert_eq!(super::decoded_transactions() - decoded_before, 1);

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        let mid = super::BlockWithSpent {
            raw: raw.clone(),
            spent: spent.clone(),
            info,
            network: NETWORK,
        }
        .transaction_json(target_mid, super::super::TransactionSource::Explicit)
        .unwrap()
        .unwrap();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, 1_501);
        assert_eq!(super::decoded_transactions() - decoded_before, 2);

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        let late = super::BlockWithSpent {
            raw,
            spent,
            info,
            network: NETWORK,
        }
        .transaction_json(target_late, super::super::TransactionSource::Explicit)
        .unwrap()
        .unwrap();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, tx_count);
        assert_eq!(super::decoded_transactions() - decoded_before, 1);

        assert!(!json.is_empty());
        assert!(!early.to_json().is_empty());
        assert!(!mid.to_json().is_empty());
        assert!(!late.to_json().is_empty());
    }

    #[test]
    fn transaction_json_resolves_many_intra_block_parents_once_each() {
        let parents_count = 200_usize;
        let coinbase = transaction(
            &[outpoint(
                bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                u32::MAX,
            )],
            &[5_000_000_000],
        );
        let mut txs = Vec::with_capacity(parents_count + 2);
        txs.push(coinbase);
        let mut spent = Vec::with_capacity(parents_count);
        let mut consolidation_inputs = Vec::with_capacity(parents_count * 2);
        for index in 0..parents_count {
            let external = outpoint(
                bitcoin_hashes::sha256d::Hash::hash(&(index as u64).to_le_bytes()),
                0,
            );
            let coin = crate::utxo_forest::ForestCoin::new(
                crate::transaction::Amount::from_satoshis(1_000).unwrap(),
                crate::transaction::SpendableScript::new(vec![0x52]).unwrap(),
                std::num::NonZeroU32::new(40).unwrap(),
                false,
                crate::utxo_forest::OutNum::new(0).unwrap(),
            );
            spent.push((
                crate::transaction::NonNullOutPoint::new(external).unwrap(),
                coin,
            ));
            let parent = transaction(&[external], &[400, 300]);
            let parent_txid = parent.txid();
            consolidation_inputs.push(outpoint(parent_txid, 0));
            consolidation_inputs.push(outpoint(parent_txid, 1));
            txs.push(parent);
        }
        let consolidation =
            transaction(&consolidation_inputs, &[(parents_count as i64) * 700 - 500]);
        let consolidation_txid = consolidation.txid();
        txs.push(consolidation);

        let header = NETWORK.genesis();
        let mut raw = header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut raw, txs.len());
        for tx in &txs {
            crate::serialize::Encode::encode(tx, &mut raw);
        }
        let info = crate::chain::HeaderInfo {
            header,
            hash: header.hash(),
            status: crate::chain::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::MIN,
                tx_count: Some(std::num::NonZeroU32::new(txs.len() as u32).unwrap()),
                next_hash: None,
            },
            height: 150,
            median_time: header.time,
            target: [0xff; 32],
            chain_work: crate::pow::Work::ZERO,
            prev_hash: None,
        };

        let hashes_before = crate::transaction::txid_hashes();
        let decoded_before = super::decoded_transactions();
        let value = super::BlockWithSpent {
            raw,
            spent,
            info,
            network: NETWORK,
        }
        .transaction_json(
            consolidation_txid,
            super::super::TransactionSource::Explicit,
        )
        .unwrap()
        .unwrap()
        .to_json();
        assert_eq!(crate::transaction::txid_hashes() - hashes_before, txs.len());
        assert_eq!(
            super::decoded_transactions() - decoded_before,
            parents_count + 1
        );
        assert!(value.contains("\"fee\":0.00000500"));
        assert_eq!(value.matches("\"prevout\":").count(), parents_count * 2);
    }

    #[test]
    fn spent_txouts_binary_and_json_include_coinbase_external_and_intra_block_spends() {
        let block = Block::new();
        let binary = block
            .with_spent(block.spent.clone())
            .into_spent_txouts_binary()
            .unwrap();
        let mut expected = Vec::new();
        crate::serialize::write_compact_size(&mut expected, 3);
        crate::serialize::write_compact_size(&mut expected, 0);
        crate::serialize::write_compact_size(&mut expected, 1);
        expected.extend_from_slice(&1_000i64.to_le_bytes());
        expected.extend_from_slice(&[0x01, 0x52]);
        crate::serialize::write_compact_size(&mut expected, 2);
        expected.extend_from_slice(&300i64.to_le_bytes());
        expected.extend_from_slice(&[0x01, 0x51]);
        expected.extend_from_slice(&5_000_000_000i64.to_le_bytes());
        expected.extend_from_slice(&[0x01, 0x51]);
        assert_eq!(binary, expected);

        let json = block
            .with_spent(block.spent.clone())
            .into_spent_txouts_json()
            .unwrap();
        assert!(json.starts_with("[[],[{"), "{json}");
        assert!(
            json.contains("\"generated\":false,\"height\":40,\"value\":0.00001000,"),
            "{json}"
        );
        assert!(
            json.contains("\"generated\":false,\"height\":150,\"value\":0.00000300,"),
            "{json}"
        );
        assert!(
            json.contains("\"generated\":true,\"height\":150,\"value\":50.00000000,"),
            "{json}"
        );
        assert!(!json.contains("\"coinbase\":"), "{json}");

        let header = NETWORK.genesis();
        let genesis_raw = NETWORK.genesis_block_bytes();
        let genesis_info = crate::chain::HeaderInfo {
            header,
            hash: header.hash(),
            status: crate::chain::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::MIN,
                tx_count: Some(std::num::NonZeroU32::MIN),
                next_hash: None,
            },
            height: 0,
            median_time: header.time,
            target: [0xff; 32],
            chain_work: crate::pow::Work::ZERO,
            prev_hash: None,
        };
        let genesis_bin = super::BlockWithSpent {
            raw: genesis_raw.clone(),
            spent: Vec::new(),
            info: genesis_info,
            network: NETWORK,
        }
        .into_spent_txouts_binary()
        .unwrap();
        assert_eq!(genesis_bin, vec![0x01, 0x00]);
        let genesis_json = super::BlockWithSpent {
            raw: genesis_raw,
            spent: Vec::new(),
            info: genesis_info,
            network: NETWORK,
        }
        .into_spent_txouts_json()
        .unwrap();
        assert_eq!(genesis_json, "[[]]");
    }

    struct Signals {
        version: fn(usize) -> i32,
        time: fn(usize) -> u32,
    }

    impl crate::versionbits::Headers for Signals {
        fn version(&self, height: usize) -> i32 {
            (self.version)(height)
        }

        fn median_time_past(&self, height: usize) -> u32 {
            (self.time)(height)
        }
    }

    fn deployment_info(
        network: crate::chainparams::Network,
        signals: &Signals,
        height: usize,
    ) -> String {
        let signalled = network
            .signalled_deployments()
            .into_iter()
            .map(|deployment| (deployment, deployment.status(signals, height)))
            .collect();
        let info = crate::chain::DeploymentInfo {
            hash: network.genesis().hash(),
            height,
            signalled,
        };
        super::deployment_info_json(network, &info).to_json()
    }

    #[test]
    fn regtest_deployment_info_follows_the_buried_heights_and_the_test_deployment() {
        let signals = Signals {
            version: |height| {
                if height % 4 == 0 {
                    0x2000_0000
                } else {
                    0x3000_0000
                }
            },
            time: |_| 1,
        };
        let info = |height| deployment_info(NETWORK, &signals, height);
        let genesis = info(0);
        for part in [
            r#""script_flags":["NULLDUMMY","P2SH","TAPROOT","WITNESS"]"#,
            r#""bip34":{"type":"buried","active":true,"height":1}"#,
            r#""segwit":{"type":"buried","active":true,"height":0}"#,
            r#""testdummy":{"type":"bip9","active":false,"bip9":{"start_time":0,"timeout":9223372036854775807,"min_activation_height":0,"status":"defined","since":0,"status_next":"defined"}}"#,
            r#""taproot":{"type":"bip9","height":0,"active":true,"bip9":{"start_time":-1,"timeout":9223372036854775807,"min_activation_height":0,"status":"active","since":0,"status_next":"active"}}"#,
        ] {
            assert!(genesis.contains(part), "{part}: {genesis}");
        }
        for (height, part) in [
            (
                5,
                r#""script_flags":["CHECKLOCKTIMEVERIFY","CHECKSEQUENCEVERIFY","DERSIG","NULLDUMMY","P2SH","TAPROOT","WITNESS"]"#,
            ),
            (
                145,
                r#""testdummy":{"type":"bip9","active":false,"bip9":{"bit":28,"start_time":0,"timeout":9223372036854775807,"min_activation_height":0,"status":"started","since":144,"status_next":"started","statistics":{"period":144,"elapsed":2,"count":1,"threshold":108,"possible":true},"signalling":"-#"}}"#,
            ),
            (
                152,
                r#""elapsed":9,"count":6,"threshold":108,"possible":true}"#,
            ),
            (
                288,
                r#""status":"locked_in","since":288,"status_next":"locked_in","statistics":{"period":144,"elapsed":1,"count":0},"signalling":"-""#,
            ),
            (
                431,
                r#""testdummy":{"type":"bip9","height":432,"active":true"#,
            ),
            (
                500,
                r#""testdummy":{"type":"bip9","height":432,"active":true"#,
            ),
        ] {
            let info = info(height);
            assert!(info.contains(part), "{part}: {info}");
        }
    }

    #[test]
    fn mainnet_deployment_info_replays_the_taproot_signalling() {
        let signals = Signals {
            version: |_| 0x2000_0004,
            time: |height| {
                if height < 681_407 {
                    1_619_222_399
                } else {
                    1_619_222_400
                }
            },
        };
        let mainnet = crate::chainparams::Network::Mainnet;
        for (height, parts) in [
            (
                100_000,
                [
                    r#""script_flags":["P2SH","TAPROOT","WITNESS"]"#,
                    r#""bip34":{"type":"buried","active":false,"height":227931}"#,
                    r#""status":"defined","since":0"#,
                ],
            ),
            (
                681_408,
                [
                    r#""status":"started","since":681408"#,
                    r#""statistics":{"period":2016,"elapsed":1,"count":1,"threshold":1815,"possible":true}"#,
                    r##""signalling":"#""##,
                ],
            ),
            (
                709_630,
                [
                    r#""taproot":{"type":"bip9","active":false,"bip9":{"bit":2"#,
                    r#""min_activation_height":709632"#,
                    r#""status":"locked_in","since":683424,"status_next":"locked_in""#,
                ],
            ),
            (
                709_631,
                [
                    r#""taproot":{"type":"bip9","height":709632,"active":true"#,
                    r#""status":"locked_in","since":683424,"status_next":"active""#,
                    r#""segwit":{"type":"buried","active":true"#,
                ],
            ),
            (
                800_000,
                [
                    r#""script_flags":["CHECKLOCKTIMEVERIFY","CHECKSEQUENCEVERIFY","DERSIG","NULLDUMMY","P2SH","TAPROOT","WITNESS"]"#,
                    r#""taproot":{"type":"bip9","height":709632,"active":true"#,
                    r#""status":"active","since":709632,"status_next":"active""#,
                ],
            ),
        ] {
            let info = deployment_info(mainnet, &signals, height);
            assert!(!info.contains("testdummy"), "{info}");
            for part in parts {
                assert!(info.contains(part), "{height} {part}: {info}");
            }
        }
    }

    #[test]
    fn getchaintxstats_and_getdeploymentinfo_rpc_handle_genesis_and_errors() {
        let rpc = super::super::mempool::tests::Rpc::new();
        let stats = rpc.result("getchaintxstats", "[]");
        assert!(stats.contains(r#""txcount":121"#), "{stats}");
        assert!(
            stats.contains(r#""window_final_block_height":120"#),
            "{stats}"
        );
        assert!(stats.contains(r#""window_block_count":119"#), "{stats}");
        assert!(stats.contains(r#""window_tx_count":119"#), "{stats}");

        let number = |json: &str, key: &str| {
            let (_, rest) = json.split_once(&format!(r#""{key}":"#)).unwrap();
            let end = rest.find([',', '}']).unwrap();
            rest[..end].parse::<i64>().unwrap()
        };
        let hash_at = |height: usize| rpc.result("getblockhash", &format!("[{height}]"));
        let median_time = |height: usize| {
            let header = rpc.result("getblockheader", &format!("[{}]", hash_at(height)));
            number(&header, "mediantime")
        };
        let window = rpc.result("getchaintxstats", &format!("[30,{}]", hash_at(100)));
        assert_eq!(number(&window, "txcount"), 101, "{window}");
        assert_eq!(number(&window, "window_block_count"), 30, "{window}");
        assert_eq!(number(&window, "window_tx_count"), 30, "{window}");
        let interval = median_time(100) - median_time(70);
        assert!(interval > 0);
        assert_eq!(number(&window, "window_interval"), interval, "{window}");
        let (_, rate) = window.split_once(r#""txrate":"#).unwrap();
        let rate: f64 = rate.trim_end_matches('}').parse().unwrap();
        assert!((rate * interval as f64 - 30.0).abs() < 1e-6, "{window}");

        let genesis_hash =
            crate::chain::hash_display(crate::chainparams::Network::Regtest.genesis().hash())
                .to_string();
        let genesis_stats = rpc.result("getchaintxstats", &format!(r#"[0,"{genesis_hash}"]"#));
        assert!(genesis_stats.contains(r#""txcount":1"#), "{genesis_stats}");
        assert!(
            genesis_stats.contains(r#""window_final_block_height":0"#),
            "{genesis_stats}"
        );
        assert!(
            genesis_stats.contains(r#""window_block_count":0"#),
            "{genesis_stats}"
        );
        assert!(
            !genesis_stats.contains(r#""window_tx_count""#),
            "{genesis_stats}"
        );

        assert_eq!(
            rpc.error("getchaintxstats", "[120]").0,
            super::super::RPC_INVALID_PARAMETER
        );
        assert_eq!(
            rpc.error("getchaintxstats", "[-1]").0,
            super::super::RPC_INVALID_PARAMETER
        );
        assert_eq!(
            rpc.error("getchaintxstats", "[2147483648]"),
            (
                super::super::RPC_MISC_ERROR,
                String::from("JSON integer out of range")
            )
        );
        assert_eq!(
            rpc.error(
                "getchaintxstats",
                r#"[0,"0000000000000000000000000000000000000000000000000000000000000000"]"#
            )
            .0,
            super::super::RPC_INVALID_ADDRESS_OR_KEY
        );

        let info = rpc.result("getdeploymentinfo", "[]");
        assert!(info.contains(r#""height":120"#), "{info}");
        let genesis_info = rpc.result("getdeploymentinfo", &format!(r#"["{genesis_hash}"]"#));
        assert!(genesis_info.contains(r#""height":0"#), "{genesis_info}");
        assert_eq!(
            rpc.error(
                "getdeploymentinfo",
                r#"["0000000000000000000000000000000000000000000000000000000000000000"]"#
            )
            .0,
            super::super::RPC_INVALID_ADDRESS_OR_KEY
        );
    }
}

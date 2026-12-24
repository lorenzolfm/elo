use std::fmt::Write;

use crate::json::{Value, hex_lower};

const UNDO_LENGTH_MAX: u32 = 4 * 1024 * 1024;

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
        let (fields, txids) = super::block_fields(&raw, info)?;
        let height = super::usize_to_u64(info.height);
        let mut coins = spent_coins_map(spent);
        let mut head = Value::Object(fields).to_json();
        let closing = head.pop();
        assert_eq!(closing, Some('}'));
        out.write_str(&head)?;
        out.write_str(",\"tx\":[")?;
        let mut input = &raw[crate::block::BLOCK_HEADER_SIZE..];
        let count =
            crate::serialize::read_compact_size(&mut input).expect("a scanned block decodes");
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
                out.write_str(",")?;
            }
            transaction_details(&hashed, raw_transaction, &mut coins, network, details)?
                .write_to(out)?;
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
        out.write_str("]}")?;
        Ok(())
    }

    pub(crate) fn transaction_json(
        self,
        txid: bitcoin_hashes::sha256d::Hash,
        include_in_active_chain: bool,
    ) -> Result<Option<Value>, &'static str> {
        let BlockWithSpent {
            raw,
            spent,
            info,
            network,
        } = self;
        let (_, txids) = super::block_fields(&raw, info)?;
        if !txids.contains(&txid) {
            return Ok(None);
        }
        let crate::chain::HeaderStatus::Connected { confirmations, .. } = info.status else {
            return Err("Block is not connected");
        };
        let height = super::usize_to_u64(info.height);
        let mut coins = spent_coins_map(spent);
        let mut input = &raw[crate::block::BLOCK_HEADER_SIZE..];
        let count =
            crate::serialize::read_compact_size(&mut input).expect("a scanned block decodes");
        assert_eq!(count, txids.len());
        for (index, current_txid) in txids.into_iter().enumerate() {
            let start = input;
            let transaction =
                <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut input)
                    .expect("a scanned transaction decodes");
            let raw_transaction = &start[..start.len() - input.len()];
            let hashed = crate::transaction::HashedTransaction::new(transaction);
            assert_eq!(hashed.txid(), current_txid);
            if current_txid == txid {
                let mut fields = transaction_detail_fields(
                    &hashed,
                    raw_transaction,
                    &mut coins,
                    network,
                    TransactionDetails::FeeAndPrevouts,
                )?;
                let block_time = u64::from(info.header.time);
                fields.extend([
                    field(
                        "blockhash",
                        Value::String(crate::chain::hash_display(info.hash).to_string()),
                    ),
                    field("confirmations", Value::unsigned(confirmations.get())),
                    field("time", Value::unsigned(block_time)),
                    field("blocktime", Value::unsigned(block_time)),
                ]);
                if include_in_active_chain {
                    fields.push(field("in_active_chain", Value::Bool(true)));
                }
                return Ok(Some(Value::Object(fields)));
            }
            if index > 0 {
                for tx_input in hashed.transaction().inputs() {
                    coins.remove(&tx_input.previous_output);
                }
            }
            for (vout, output) in (0_u32..).zip(hashed.transaction().outputs()) {
                coins.insert(
                    crate::transaction::OutPoint {
                        txid: current_txid,
                        vout,
                    },
                    SpentCoin {
                        generated: index == 0,
                        height,
                        value: output.value,
                        script_pubkey: output.script_pubkey.clone(),
                    },
                );
            }
        }
        unreachable!("txid was found in txids")
    }
}

pub(crate) fn mempool_transaction_json(
    details: &crate::mempool_desk::MempoolTransactionDetails,
    network: crate::chainparams::Network,
) -> Result<Value, &'static str> {
    let mut raw = details.raw.as_slice();
    let transaction =
        <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut raw)
            .map_err(|_| "Transaction decode failed")?;
    if !raw.is_empty() {
        return Err("Transaction decode failed");
    }
    let hashed = crate::transaction::HashedTransaction::new(transaction);
    let input_total: i64 = details
        .prevouts
        .iter()
        .map(|(_, prevout)| prevout.value.satoshis())
        .sum();
    let output_total: i64 = hashed
        .transaction()
        .outputs()
        .iter()
        .map(|output| output.value)
        .sum();
    assert_eq!(input_total - output_total, details.fee.satoshis());
    let mut coins: std::collections::BTreeMap<crate::transaction::OutPoint, SpentCoin> = details
        .prevouts
        .iter()
        .map(|(outpoint, prevout)| {
            (
                *outpoint,
                SpentCoin {
                    generated: prevout.generated,
                    height: prevout.height,
                    value: prevout.value.satoshis(),
                    script_pubkey: prevout.script_pubkey.clone(),
                },
            )
        })
        .collect();
    transaction_details(
        &hashed,
        &details.raw,
        &mut coins,
        network,
        TransactionDetails::FeeAndPrevouts,
    )
}

fn spent_coins_map(
    spent: crate::undo::UndoCoins,
) -> std::collections::BTreeMap<crate::transaction::OutPoint, SpentCoin> {
    spent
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
        .collect()
}

fn transaction_details(
    hashed: &crate::transaction::HashedTransaction,
    raw: &[u8],
    coins: &mut std::collections::BTreeMap<crate::transaction::OutPoint, SpentCoin>,
    network: crate::chainparams::Network,
    details: TransactionDetails,
) -> Result<Value, &'static str> {
    transaction_detail_fields(hashed, raw, coins, network, details).map(Value::Object)
}

fn transaction_detail_fields(
    hashed: &crate::transaction::HashedTransaction,
    raw: &[u8],
    coins: &mut std::collections::BTreeMap<crate::transaction::OutPoint, SpentCoin>,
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
                TransactionDetails::FeeAndPrevouts => fields.push(field(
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
                )),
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
                    tx_count: std::num::NonZeroU32::new(3).unwrap(),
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
            .transaction_json(coinbase_txid, true)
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
            .transaction_json(block.second.txid(), false)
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
                .transaction_json(missing, true),
            Ok(None)
        );
        assert_eq!(
            block
                .with_spent(Vec::new())
                .transaction_json(block.first.txid(), true),
            Err("Undo data does not have a spent output")
        );
    }
}

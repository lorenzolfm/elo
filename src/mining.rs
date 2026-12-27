use crate::serialize::Encode;

const COINBASE_VERSION: u32 = 2;

pub(crate) const BLOCK_VERSION: i32 = 0x2000_0000;

pub(crate) const WITNESS_RESERVED_VALUE: [u8; 32] = [0; 32];

const _: () = assert!(BLOCK_VERSION > 4);

pub(crate) struct Template {
    base: crate::chain::MiningBase,
    script_pubkey: Vec<u8>,
    transactions: Vec<crate::transaction::Transaction>,
}

impl Template {
    pub(crate) fn new(
        base: crate::chain::MiningBase,
        script_pubkey: Vec<u8>,
        transactions: Vec<crate::transaction::Transaction>,
    ) -> Template {
        assert!(transactions.len() < crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
        Template {
            base,
            script_pubkey,
            transactions,
        }
    }

    pub(crate) fn mine(
        &self,
        fees: crate::transaction::Amount,
        tries: &mut u64,
    ) -> Option<crate::block::Block> {
        let coinbase = self.coinbase(fees);
        let txids = std::iter::once(&coinbase)
            .chain(&self.transactions)
            .map(|transaction| transaction.txid().to_byte_array())
            .collect();
        let header = crate::block::BlockHeader {
            version: BLOCK_VERSION,
            prev: self.base.prev_hash,
            merkle_root: crate::merkle::root(txids).hash,
            time: self.base.time,
            bits: self.base.bits,
            nonce: 0,
        };
        let header = search_nonce(header, self.base.network, tries)?;
        Some(crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: self.transactions.clone(),
            }),
        })
    }

    fn coinbase(&self, fees: crate::transaction::Amount) -> crate::transaction::Transaction {
        let subsidy = crate::utxo::block_subsidy(self.base.network, self.base.height);
        let value = subsidy
            .checked_add(fees)
            .expect("the subsidy plus the fees of a valid block is money");
        let mut script_sig = crate::block::encode_bip34_height(self.base.height)
            .as_slice()
            .to_vec();
        script_sig.push(crate::script::OP_0);
        let mut outputs = vec![crate::transaction::TxOut {
            value: value.satoshis(),
            script_pubkey: self.script_pubkey.clone(),
        }];
        let has_witness = self
            .transactions
            .iter()
            .any(crate::transaction::Transaction::has_witness);
        let witness = if has_witness {
            outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: crate::block::witness_commitment_script(
                    self.transactions
                        .iter()
                        .map(crate::transaction::Transaction::wtxid),
                    WITNESS_RESERVED_VALUE,
                ),
            });
            crate::transaction::Witness::from_reserved_value(WITNESS_RESERVED_VALUE)
        } else {
            crate::transaction::Witness::default()
        };
        crate::transaction::Transaction::new(
            COINBASE_VERSION,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint::NULL,
                script_sig,
                sequence: u32::MAX,
                witness,
            }],
            outputs,
            0,
        )
        .expect("a coinbase has an input")
    }
}

fn search_nonce(
    header: crate::block::BlockHeader,
    network: crate::chainparams::Network,
    tries: &mut u64,
) -> Option<crate::block::BlockHeader> {
    for nonce in 0..=u32::MAX {
        if *tries == 0 {
            return None;
        }
        let candidate = crate::block::BlockHeader { nonce, ..header };
        if crate::pow::proven(&candidate, network).is_some() {
            return Some(candidate);
        }
        *tries -= 1;
    }
    None
}

pub(crate) fn encode_block(block: &crate::block::Block) -> Vec<u8> {
    let mut raw = Vec::new();
    block.encode(&mut raw);
    raw
}

pub(crate) fn fill_witness_reserved_value(block: &mut crate::block::Block) {
    let Some(transactions) = &mut block.transactions else {
        return;
    };
    if crate::block::witness_commitment(&transactions.first).is_some()
        && !transactions.first.has_witness()
        && let Some(coinbase) = transactions.first.with_coinbase_witness(
            crate::transaction::Witness::from_reserved_value(WITNESS_RESERVED_VALUE),
        )
    {
        transactions.first = coinbase;
    }
}

#[cfg(test)]
mod tests {
    const EASY_BITS: u32 = 0x207f_ffff;

    fn template(height: usize) -> super::Template {
        super::Template::new(
            crate::chain::MiningBase {
                network: crate::chainparams::Network::Regtest,
                height: std::num::NonZeroUsize::new(height).unwrap(),
                prev_hash: bitcoin_hashes::sha256d::Hash::from_byte_array([3; 32]),
                time: 1_700_000_000,
                time_min: 1_700_000_000,
                bits: EASY_BITS,
                recent_times: crate::chain::RecentTimes::single(1_699_999_999),
            },
            vec![0x51],
            Vec::new(),
        )
    }

    #[test]
    fn each_failed_nonce_costs_one_try() {
        let mut costs = std::collections::BTreeSet::new();
        for height in 1..40 {
            let template = template(height);
            let mut tries = 100;
            let block = template
                .mine(crate::transaction::Amount::ZERO, &mut tries)
                .unwrap();
            let failed = u64::from(block.header.nonce);
            assert_eq!(tries, 100 - failed);
            costs.insert(failed);

            let mut exact = failed;
            assert_eq!(
                template
                    .mine(crate::transaction::Amount::ZERO, &mut exact)
                    .is_some(),
                failed > 0 && exact > 0
            );
            assert_eq!(exact, 0);
            let mut enough = failed + 1;
            assert_eq!(
                template.mine(crate::transaction::Amount::ZERO, &mut enough),
                Some(block)
            );
            assert_eq!(enough, 1);
        }
        assert!(costs.contains(&0));
        assert!(costs.len() > 1);
    }

    #[test]
    fn a_coinbase_holds_the_height_and_the_subsidy_and_no_commitment_without_a_witness() {
        for (height, script_sig, value) in [
            (1, &[0x51, 0x00][..], 5_000_000_007),
            (16, &[0x60, 0x00], 5_000_000_007),
            (17, &[0x01, 0x11, 0x00], 5_000_000_007),
            (150, &[0x02, 0x96, 0x00, 0x00], 2_500_000_007),
        ] {
            let fees = crate::transaction::Amount::from_satoshis(7).unwrap();
            let coinbase = template(height).coinbase(fees);
            assert_eq!(coinbase.inputs()[0].script_sig, script_sig);
            assert_eq!(coinbase.outputs().len(), 1);
            assert_eq!(coinbase.outputs()[0].value, value);
            assert!(!coinbase.has_witness());
        }
    }
}

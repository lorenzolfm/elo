const HISTORY_BYTES_MAX: usize = 20_000_000;

const HISTORY_BLOCKS_MAX: usize = 144;

const CONFIRMED_MAX: usize = 48_000;

const _: () = assert!(HISTORY_BYTES_MAX >= crate::transaction::BLOCK_WEIGHT_MAX);
const _: () = assert!(HISTORY_BLOCKS_MAX >= 1);

type Hash = crate::mempool::Hash;

#[derive(Debug)]
struct Reorg {
    height_before: usize,
    disconnected: Vec<crate::chain::LoggedBlock>,
    unconfirmed: std::collections::HashSet<Hash>,
    coins_check: crate::mempool_accept::CoinsCheck,
}

impl Reorg {
    fn new(
        height_before: usize,
        disconnected: Vec<crate::chain::LoggedBlock>,
        coins_check: crate::mempool_accept::CoinsCheck,
    ) -> Reorg {
        let unconfirmed = disconnected
            .iter()
            .flat_map(|block| &*block.transactions)
            .map(crate::transaction::CheckedRegularTransaction::txid)
            .collect();
        Reorg {
            height_before,
            disconnected,
            unconfirmed,
            coins_check,
        }
    }

    fn after(self, before: Reorg) -> Reorg {
        let mut disconnected = self.disconnected;
        disconnected.extend(before.disconnected);
        let mut bytes: usize = disconnected.iter().map(|block| block.bytes).sum();
        let mut coins_check = self.coins_check.max(before.coins_check);
        while bytes > HISTORY_BYTES_MAX
            && let Some(newest) = disconnected.pop()
        {
            bytes -= newest.bytes;
            coins_check = crate::mempool_accept::CoinsCheck::All;
        }
        let mut merged = Reorg::new(
            self.height_before.max(before.height_before),
            disconnected,
            coins_check,
        );
        merged
            .unconfirmed
            .retain(|txid| self.unconfirmed.contains(txid) || before.unconfirmed.contains(txid));
        merged
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Wipe {
    pub(crate) evicted: u64,
    pub(crate) height: usize,
    pub(crate) fault: crate::mempool_accept::Fault,
}

#[derive(Debug)]
pub(crate) struct MempoolFollower {
    history: std::collections::VecDeque<crate::chain::LoggedBlock>,
    history_bytes: usize,
    height: usize,
    hash: Hash,
    reorg: Option<Reorg>,
    confirmed: crate::rolling_set::RollingSet<Hash, CONFIRMED_MAX>,
}

impl MempoolFollower {
    pub(crate) fn new(chain: &mut crate::chain::ChainInner) -> MempoolFollower {
        chain.start_connect_log();
        let height = chain.connected_height();
        MempoolFollower {
            history: std::collections::VecDeque::new(),
            history_bytes: 0,
            height,
            hash: chain.header_hash_at(height),
            reorg: None,
            confirmed: crate::rolling_set::RollingSet::default(),
        }
    }

    pub(crate) fn is_confirmed(&self, hash: &Hash) -> bool {
        self.confirmed.contains(hash)
    }

    pub(crate) fn has_unsettled_reorg(&self) -> bool {
        self.reorg.is_some()
    }

    pub(crate) fn reset_to_chain(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        mempool: &mut crate::mempool::Mempool,
        now: u64,
    ) -> Option<Wipe> {
        let _ = chain.take_connected();
        self.history.clear();
        self.history_bytes = 0;
        self.reorg = None;
        self.confirmed.clear();
        let height = chain.connected_height();
        self.height = height;
        self.hash = chain.header_hash_at(height);
        match mempool.drop_invalid_in_next_block(chain, crate::mempool_accept::CoinsCheck::All, now)
        {
            Ok(()) => None,
            Err(fault) => {
                let evicted = mempool.clear_on_fault();
                Some(Wipe {
                    evicted,
                    height: self.height,
                    fault,
                })
            }
        }
    }

    pub(crate) fn follow(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        mempool: &mut crate::mempool::Mempool,
        now: u64,
    ) -> Option<Wipe> {
        match self.sync(chain, mempool, now) {
            Ok(()) => None,
            Err(fault) => {
                self.reorg = None;
                let evicted = mempool.clear_on_fault();
                Some(Wipe {
                    evicted,
                    height: self.height,
                    fault,
                })
            }
        }
    }

    fn sync(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        mempool: &mut crate::mempool::Mempool,
        now: u64,
    ) -> Result<(), crate::mempool_accept::Fault> {
        let connected = chain.take_connected();
        let fork_height = match connected.first() {
            Some(first) => first.height - 1,
            None => chain.connected_height(),
        };
        self.disconnect(chain, fork_height);
        let mut followed = Ok(());
        for block in connected {
            followed = followed.and(self.connect(block, mempool, now));
        }
        assert_eq!(self.height, chain.connected_height());
        assert_eq!(self.hash, chain.header_hash_at(self.height));
        followed?;
        let tip_height = crate::chain::ChainAccess::tip(chain).height();
        let is_settled = self
            .reorg
            .as_ref()
            .is_some_and(|reorg| self.height >= reorg.height_before.min(tip_height));
        if is_settled && let Some(reorg) = self.reorg.take() {
            let transactions = reorg
                .disconnected
                .iter()
                .flat_map(|block| &*block.transactions)
                .filter(|transaction| reorg.unconfirmed.contains(&transaction.txid()));
            mempool.restore_reorg(chain, transactions, reorg.coins_check, now)?;
        }
        Ok(())
    }

    fn disconnect(&mut self, chain: &crate::chain::ChainInner, height: usize) {
        let is_on_chain = |height: usize, hash: Hash| {
            chain.connected_height() >= height && chain.header_hash_at(height) == hash
        };
        if is_on_chain(self.height, self.hash) {
            return;
        }
        let height_before = self.height;
        let mut disconnected = Vec::new();
        while let Some(block) = self
            .history
            .pop_back_if(|block| !is_on_chain(block.height, block.hash))
        {
            self.history_bytes -= block.bytes;
            self.height = block.height - 1;
            disconnected.push(block);
        }
        disconnected.reverse();
        self.confirmed.clear();
        let has_history = self.height <= height;
        self.height = height.min(self.height);
        self.hash = chain.header_hash_at(self.height);
        let coins_check = if has_history {
            crate::mempool_accept::CoinsCheck::Changed
        } else {
            crate::mempool_accept::CoinsCheck::All
        };
        let reorg = Reorg::new(height_before, disconnected, coins_check);
        self.reorg = Some(match self.reorg.take() {
            Some(before) => reorg.after(before),
            None => reorg,
        });
    }

    fn connect(
        &mut self,
        block: crate::chain::LoggedBlock,
        mempool: &mut crate::mempool::Mempool,
        now: u64,
    ) -> Result<(), crate::mempool::Error> {
        assert_eq!(block.height, self.height + 1);
        for transaction in &*block.transactions {
            let txid = transaction.txid();
            if let Some(entry) = mempool.get(txid) {
                self.confirmed.insert(entry.transaction.wtxid());
            }
            self.confirmed.insert(txid);
            if let Some(reorg) = &mut self.reorg {
                reorg.unconfirmed.remove(&txid);
            }
        }
        let connected = mempool.connect_block(block.height, &block.transactions, now);
        self.height = block.height;
        self.hash = block.hash;
        self.history_bytes += block.bytes;
        self.history.push_back(block);
        while (self.history_bytes > HISTORY_BYTES_MAX || self.history.len() > HISTORY_BLOCKS_MAX)
            && let Some(oldest) = self.history.pop_front()
        {
            self.history_bytes -= oldest.bytes;
        }
        connected
    }
}

#[cfg(test)]
mod tests {
    use crate::mempool_accept::support::{OP_TRUE, witness, witness_script_hash};
    use crate::submission::support::{NETWORK, block_on, clock, submit};

    type OutPoint = crate::transaction::OutPoint;

    type Transaction = crate::transaction::Transaction;

    const VALUE: i64 = 1_000_000;

    const OUTPUTS_COUNT: usize = 8;

    struct Node {
        chain: crate::chain::ChainInner,
        blocks: crate::submission::BlockPool,
        mempool: crate::mempool::Mempool,
        follower: super::MempoolFollower,
        coins: super::Hash,
    }

    fn pay(inputs: &[(OutPoint, u32)], outputs: &[i64]) -> Transaction {
        pay_version(2, inputs, plain_outputs(outputs))
    }

    fn pay_version(
        version: u32,
        inputs: &[(OutPoint, u32)],
        outputs: Vec<crate::transaction::TxOut>,
    ) -> Transaction {
        let inputs = inputs
            .iter()
            .map(|&(previous_output, sequence)| crate::transaction::TxIn {
                previous_output,
                script_sig: Vec::new(),
                sequence,
                witness: witness(&[vec![OP_TRUE]]),
            })
            .collect();
        Transaction::new(version, inputs, outputs, 0).unwrap()
    }

    fn plain_outputs(values: &[i64]) -> Vec<crate::transaction::TxOut> {
        let output = |&value| crate::transaction::TxOut {
            value,
            script_pubkey: witness_script_hash(&[OP_TRUE]),
        };
        values.iter().map(output).collect()
    }

    impl Node {
        fn new() -> Node {
            let mut chain = crate::chain::ChainInner::new_with_config(
                NETWORK,
                crate::script_pool::ScriptPool::single_thread(),
            );
            let bytes_max = std::num::NonZeroUsize::new(10_000_000).unwrap();
            let mut node = Node {
                follower: super::MempoolFollower::new(&mut chain),
                chain,
                blocks: crate::submission::BlockPool::default(),
                mempool: crate::mempool::Mempool::new(bytes_max, 7),
                coins: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            };
            let first = node.mine(Vec::new());
            for _ in 0..99 {
                node.mine(Vec::new());
            }
            let coinbase = first.transactions.unwrap().first.txid();
            let spend = Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: OutPoint {
                        txid: coinbase,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[]),
                }],
                plain_outputs(&[VALUE; OUTPUTS_COUNT]),
                0,
            )
            .unwrap();
            node.coins = spend.txid();
            node.mine(vec![spend]);
            node
        }

        fn header_at(&self, height: usize) -> crate::block::BlockHeader {
            self.chain
                .header(self.chain.header_hash_at(height))
                .unwrap()
        }

        fn tip(&self) -> (crate::block::BlockHeader, usize) {
            let height = self.chain.connected_height();
            (self.header_at(height), height)
        }

        fn submit(&mut self, block: &crate::block::Block) {
            let _ = submit(&mut self.chain, &mut self.blocks, block);
            self.follower
                .follow(&mut self.chain, &mut self.mempool, clock());
            self.mempool.assert_consistent();
            let blocks = self.follower.history.iter();
            let bytes: usize = blocks.map(|block| block.bytes).sum();
            assert_eq!(self.follower.history_bytes, bytes);
        }

        fn mine(&mut self, transactions: Vec<Transaction>) -> crate::block::Block {
            let (prev, height) = self.tip();
            let block = block_on(prev, height + 1, 0, 0, transactions);
            self.submit(&block);
            assert_eq!(self.tip(), (block.header, height + 1));
            block
        }

        fn replace_tip(&mut self, branch: [Vec<Transaction>; 2]) {
            let (_, height) = self.tip();
            let mut prev = self.header_at(height - 1);
            for (at, transactions) in (height..).zip(branch) {
                let block = block_on(prev, at, 1, 0, transactions);
                self.submit(&block);
                prev = block.header;
            }
            assert_eq!(self.tip(), (prev, height + 1));
        }

        fn coin(&self, vout: u32) -> (OutPoint, u32) {
            let outpoint = OutPoint {
                txid: self.coins,
                vout,
            };
            (outpoint, u32::MAX)
        }

        fn accept(&mut self, transaction: &Transaction) {
            let result = self
                .mempool
                .accept(&mut self.chain, transaction.clone(), clock());
            assert_eq!(result, Ok(()));
        }

        fn has(&self, transaction: &Transaction) -> bool {
            self.mempool.get(transaction.txid()).is_some()
        }

        fn evictions(&self) -> crate::mempool::Evictions {
            self.mempool.watch_stats().borrow().evictions
        }
    }

    fn output(transaction: &Transaction, sequence: u32) -> (OutPoint, u32) {
        let outpoint = OutPoint {
            txid: transaction.txid(),
            vout: 0,
        };
        (outpoint, sequence)
    }

    #[test]
    fn a_block_takes_out_its_transactions_and_their_conflicts() {
        let mut node = Node::new();
        let mined = pay(&[node.coin(0)], &[VALUE - 1_000]);
        let child = pay(&[output(&mined, u32::MAX)], &[VALUE - 2_000]);
        let loser = pay(&[node.coin(1)], &[VALUE - 1_000]);
        let loser_child = pay(&[output(&loser, u32::MAX)], &[VALUE - 2_000]);
        let other = pay(&[node.coin(2)], &[VALUE - 1_000]);
        for transaction in [&mined, &child, &loser, &loser_child, &other] {
            node.accept(transaction);
        }
        let winner = pay(&[node.coin(1)], &[VALUE]);
        node.mine(vec![mined.clone(), winner.clone()]);
        assert!(!node.has(&mined));
        assert!(node.has(&child));
        assert!(!node.has(&loser));
        assert!(!node.has(&loser_child));
        assert!(node.has(&other));
        assert_eq!(node.evictions().conflict, 2);
        for hash in [mined.txid(), mined.wtxid(), winner.txid()] {
            assert!(node.follower.is_confirmed(&hash));
        }
        assert!(!node.follower.is_confirmed(&loser.txid()));
    }

    #[test]
    fn block_conflicts_clear_fee_deltas_in_input_order() {
        for [first, second] in [[0, 1], [1, 0]] {
            let mut node = Node::new();
            let parent = pay(&[node.coin(0)], &[VALUE - 1_000]);
            let child = pay(
                &[output(&parent, u32::MAX), node.coin(1)],
                &[2 * VALUE - 2_000],
            );
            for transaction in [&parent, &child] {
                node.accept(transaction);
                node.mempool
                    .prioritise_transaction(transaction.txid(), -500)
                    .unwrap();
            }

            let winner = pay(&[node.coin(first), node.coin(second)], &[2 * VALUE]);
            node.mine(vec![winner]);

            assert!(!node.has(&parent));
            assert!(!node.has(&child));
            assert_eq!(node.evictions().conflict, 2);
            let deltas = node.mempool.prioritised_transactions();
            if first == 0 {
                assert_eq!(
                    deltas,
                    [crate::mempool::PrioritisedTransaction {
                        txid: child.txid(),
                        fee_delta: -500,
                        modified_fee: None,
                    }]
                );
            } else {
                assert!(deltas.is_empty());
            }
        }
    }

    #[test]
    fn a_reorg_returns_disconnected_transactions_that_are_still_valid() {
        let mut node = Node::new();
        let returned = pay(&[node.coin(0)], &[VALUE - 1_000]);
        let returned_child = pay(&[output(&returned, u32::MAX)], &[VALUE - 2_000]);
        let too_early = pay(&[output(&returned_child, 1)], &[VALUE - 3_000]);
        let double_spent = pay(&[node.coin(1)], &[VALUE - 1_000]);
        let orphaned = pay(&[output(&double_spent, u32::MAX)], &[VALUE - 2_000]);
        let mined_again = pay(&[node.coin(2)], &[VALUE - 1_000]);
        let free = pay(&[node.coin(3)], &[VALUE]);
        node.mine(vec![
            returned.clone(),
            returned_child.clone(),
            double_spent.clone(),
            mined_again.clone(),
            free.clone(),
        ]);
        node.accept(&too_early);
        node.accept(&orphaned);
        let winner = pay(&[node.coin(1)], &[VALUE]);
        node.replace_tip([vec![winner], vec![mined_again.clone()]]);
        assert!(node.has(&returned));
        assert!(node.has(&returned_child));
        assert!(node.has(&free));
        assert!(!node.has(&too_early));
        assert!(!node.has(&double_spent));
        assert!(!node.has(&orphaned));
        assert!(!node.has(&mined_again));
        assert_eq!(node.evictions().reorg, 2);
        assert!(!node.follower.is_confirmed(&returned.txid()));
        assert!(node.follower.is_confirmed(&mined_again.txid()));
        node.mine(vec![returned.clone(), returned_child]);
        assert!(!node.has(&returned));
    }

    #[test]
    fn a_reorg_returns_transactions_that_break_the_truc_and_dust_rules_for_new_ones() {
        let output_at = |transaction: &Transaction, vout| {
            let (outpoint, sequence) = output(transaction, u32::MAX);
            (OutPoint { vout, ..outpoint }, sequence)
        };
        let truc = |inputs: &[(OutPoint, u32)], values: &[i64]| {
            pay_version(3, inputs, plain_outputs(values))
        };
        let mut node = Node::new();
        let plain = pay(&[node.coin(0)], &[VALUE - 1_000]);
        let truc_of_plain = truc(&[output(&plain, u32::MAX)], &[VALUE - 2_000]);
        let parent = truc(&[node.coin(1)], &[VALUE / 4; 3]);
        let mined_child = truc(&[output_at(&parent, 0)], &[VALUE / 4 - 1_000]);
        let pool_child = truc(&[output_at(&parent, 1)], &[VALUE / 4 - 2_000]);
        let shared = truc(&[node.coin(2)], &[VALUE / 2, VALUE / 2 - 1_000]);
        let joined = truc(&[node.coin(3)], &[VALUE - 1_000]);
        let joined_child = truc(
            &[output(&shared, u32::MAX), output(&joined, u32::MAX)],
            &[VALUE],
        );
        let dusty = truc(&[node.coin(4)], &[VALUE - 1, 1]);
        let other_dusty = truc(&[node.coin(5)], &[VALUE - 1, 1]);
        let skips_dust = truc(&[output_at(&other_dusty, 0)], &[VALUE - 1_000]);
        let chain_parent = truc(&[node.coin(6)], &[VALUE / 2, VALUE / 2 - 1_000]);
        let chain_child = truc(&[output_at(&chain_parent, 0)], &[VALUE / 2 - 1_000]);
        let chain_grandchild = truc(&[output_at(&chain_child, 0)], &[VALUE / 2 - 2_000]);
        let mined = [
            &plain,
            &truc_of_plain,
            &parent,
            &mined_child,
            &shared,
            &joined,
            &dusty,
            &other_dusty,
            &skips_dust,
            &chain_parent,
            &chain_child,
            &chain_grandchild,
        ];
        node.mine(mined.map(Transaction::clone).to_vec());
        for transaction in [&pool_child, &joined_child] {
            node.accept(transaction);
        }
        node.replace_tip([Vec::new(), Vec::new()]);
        for transaction in mined.into_iter().chain([&pool_child, &joined_child]) {
            assert!(node.has(transaction));
        }
        assert_eq!(node.evictions(), crate::mempool::Evictions::default());

        let refused = [
            (
                truc(&[output_at(&parent, 2)], &[VALUE / 4 - 100_000]),
                crate::mempool_accept::RejectDetail::TrucTooManySiblings {
                    parent: parent.txid(),
                    sibling_count: 2,
                },
                "TRUC-violation",
                format!(
                    "TRUC-violation, parent {} already has 2 unconfirmed children",
                    crate::chain::hash_display(parent.txid())
                ),
            ),
            (
                truc(&[output_at(&shared, 1)], &[VALUE / 2 - 100_000]),
                crate::mempool_accept::RejectDetail::TrucSiblingNotEvictable {
                    parent: shared.txid(),
                    sibling: joined_child.txid(),
                    sibling_parent_count: 2,
                    sibling_child_count: 0,
                },
                "TRUC-violation",
                format!(
                    "TRUC-violation, sibling {} of parent {} cannot be evicted (2 unconfirmed parents, 0 unconfirmed children)",
                    crate::chain::hash_display(joined_child.txid()),
                    crate::chain::hash_display(shared.txid())
                ),
            ),
            (
                truc(&[output_at(&chain_parent, 1)], &[VALUE / 2 - 100_000]),
                crate::mempool_accept::RejectDetail::TrucSiblingNotEvictable {
                    parent: chain_parent.txid(),
                    sibling: chain_child.txid(),
                    sibling_parent_count: 1,
                    sibling_child_count: 1,
                },
                "TRUC-violation",
                format!(
                    "TRUC-violation, sibling {} of parent {} cannot be evicted (1 unconfirmed parents, 1 unconfirmed children)",
                    crate::chain::hash_display(chain_child.txid()),
                    crate::chain::hash_display(chain_parent.txid())
                ),
            ),
            (
                truc(&[output(&dusty, u32::MAX)], &[VALUE - 1_000]),
                crate::mempool_accept::RejectDetail::MissingEphemeralSpend {
                    outpoint: crate::transaction::NonNullOutPoint::from_txid_vout(dusty.txid(), 1),
                },
                "missing-ephemeral-spends",
                format!(
                    "missing-ephemeral-spends, unspent ephemeral dust output {}:1",
                    crate::chain::hash_display(dusty.txid())
                ),
            ),
        ];
        for (transaction, detail, reason, text) in refused {
            let reject = crate::mempool_accept::Reject::Detailed(detail);
            let result = node.mempool.accept(&mut node.chain, transaction, clock());
            assert_eq!(result, Err(crate::mempool_accept::Error::Reject(reject)));
            assert_eq!(reject.reason(), reason);
            assert_eq!(reject.to_string(), text);
        }
        node.accept(&truc(
            &[output_at(&dusty, 0), output_at(&dusty, 1)],
            &[VALUE - 1_000],
        ));
        node.accept(&truc(&[output_at(&parent, 1)], &[VALUE / 4 - 100_000]));
        assert!(node.has(&mined_child));
        assert!(!node.has(&pool_child));
    }

    #[test]
    fn a_failed_block_update_empties_the_mempool_and_keeps_the_position() {
        let mut node = Node::new();
        let mut last_txids = Vec::new();
        for vout in 0..2 {
            let mut input = node.coin(vout);
            let mut value = VALUE;
            for _ in 0..crate::cluster_linearize::CLUSTER_COUNT_MAX / 2 + 1 {
                value -= 1_000;
                let transaction = pay(&[input], &[value]);
                node.accept(&transaction);
                input = output(&transaction, u32::MAX);
            }
            last_txids.push(input.0.txid);
        }
        let loser = pay(&[node.coin(2)], &[VALUE - 1_000]);
        node.accept(&loser);
        let before_count = u64::try_from(node.mempool.entries().count()).unwrap();
        assert!(before_count > 1);
        node.mempool.link(last_txids[0], last_txids[1]);
        let (_, height) = node.tip();
        let block = block_on(
            node.header_at(height),
            height + 1,
            1,
            0,
            vec![pay(&[node.coin(2)], &[VALUE])],
        );
        assert!(submit(&mut node.chain, &mut node.blocks, &block).is_ok());
        let wipe = node
            .follower
            .follow(&mut node.chain, &mut node.mempool, clock())
            .expect("sync fault triggers wipe report");
        assert_eq!(node.mempool.entries().count(), 0);
        assert_eq!(wipe.evicted, before_count);
        assert_eq!(wipe.height, height + 1);
        assert!(matches!(
            wipe.fault,
            crate::mempool_accept::Fault::Mempool(_)
        ));
        let stats = *node.mempool.watch_stats().borrow();
        assert_eq!(stats.evictions.fault, before_count);
        assert_eq!(stats.evictions.reorg, 0);
        assert_eq!(stats.errors.sync, 1);
        let next = pay(&[node.coin(3)], &[VALUE - 1_000]);
        node.accept(&next);
        node.mine(vec![next.clone()]);
        assert!(!node.has(&next));
    }

    #[test]
    fn a_returned_transaction_with_another_witness_keeps_its_children() {
        let mut node = Node::new();
        let parent = pay(&[node.coin(0)], &[VALUE - 1_000]);
        let child = pay(&[output(&parent, u32::MAX)], &[VALUE - 2_000]);
        node.accept(&parent);
        node.accept(&child);
        let (previous_output, sequence) = node.coin(0);
        let input = crate::transaction::TxIn {
            previous_output,
            script_sig: Vec::new(),
            sequence,
            witness: witness(&[vec![1], vec![OP_TRUE]]),
        };
        let outputs = plain_outputs(&[VALUE - 1_000]);
        let returned = Transaction::new(2, vec![input], outputs, 0).unwrap();
        assert_eq!(returned.txid(), parent.txid());
        assert_ne!(returned.wtxid(), parent.wtxid());
        let returned = crate::mempool::UnconfirmedTransaction::new(returned).unwrap();
        let restored = node.mempool.restore_reorg(
            &mut node.chain,
            [returned.checked()],
            crate::mempool_accept::CoinsCheck::Changed,
            clock(),
        );
        assert_eq!(restored, Ok(()));
        node.mempool.assert_consistent();
        assert!(node.has(&parent));
        assert!(node.has(&child));
    }

    #[test]
    fn a_reorg_below_the_history_drops_transactions_without_coins() {
        let mut node = Node::new();
        let parent = pay(&[node.coin(0)], &[VALUE - 1_000]);
        node.mine(vec![parent.clone()]);
        node.follower = super::MempoolFollower::new(&mut node.chain);
        let child = pay(&[output(&parent, u32::MAX)], &[VALUE - 2_000]);
        let other = pay(&[node.coin(1)], &[VALUE - 1_000]);
        node.accept(&child);
        node.accept(&other);
        node.replace_tip([Vec::new(), Vec::new()]);
        assert!(!node.has(&parent));
        assert!(!node.has(&child));
        assert!(node.has(&other));
        assert_eq!(node.evictions().reorg, 1);
    }

    #[test]
    fn the_history_keeps_a_bounded_number_of_blocks() {
        let mut node = Node::new();
        while node.chain.connected_height() < super::HISTORY_BLOCKS_MAX + 10 {
            node.mine(Vec::new());
        }
        assert_eq!(node.follower.history.len(), super::HISTORY_BLOCKS_MAX);
    }

    #[test]
    fn a_second_reorg_joins_the_first_and_drops_the_newest_blocks_above_the_byte_limit() {
        use crate::mempool_accept::CoinsCheck;
        let mut node = Node::new();
        let first = pay(&[node.coin(0)], &[VALUE - 1_000]);
        let second = pay(&[node.coin(1)], &[VALUE - 1_000]);
        node.mine(vec![first.clone()]);
        node.mine(vec![second.clone()]);
        let newest = node.follower.history.pop_back().unwrap();
        let oldest = node.follower.history.pop_back().unwrap();
        let join = |oldest_bytes, newest_bytes| {
            let sized = |block: &crate::chain::LoggedBlock, bytes| crate::chain::LoggedBlock {
                height: block.height,
                hash: block.hash,
                bytes,
                transactions: std::sync::Arc::clone(&block.transactions),
            };
            let before =
                super::Reorg::new(9, vec![sized(&newest, newest_bytes)], CoinsCheck::Changed);
            let reorg =
                super::Reorg::new(7, vec![sized(&oldest, oldest_bytes)], CoinsCheck::Changed);
            let joined = reorg.after(before);
            assert_eq!(joined.height_before, 9);
            let heights: Vec<usize> = joined
                .disconnected
                .iter()
                .map(|block| block.height)
                .collect();
            let has = |transaction: &Transaction| joined.unconfirmed.contains(&transaction.txid());
            (heights, [has(&first), has(&second)], joined.coins_check)
        };
        let max = super::HISTORY_BYTES_MAX;
        let both = vec![oldest.height, newest.height];
        assert_eq!(join(max - 1, 1), (both, [true, true], CoinsCheck::Changed));
        assert_eq!(
            join(max, 1),
            (vec![oldest.height], [true, false], CoinsCheck::All)
        );
        assert_eq!(
            join(max + 1, max),
            (Vec::new(), [false, false], CoinsCheck::All)
        );
    }

    #[test]
    fn a_reorg_into_a_full_mempool_keeps_a_restored_cpfp_package() {
        let mut node = Node::new();
        let parent = pay(&[node.coin(0)], &[VALUE - 1_000]);
        let child = pay(&[output(&parent, u32::MAX)], &[VALUE - 51_000]);
        node.mine(vec![parent.clone(), child.clone()]);
        let filler_a = pay(&[node.coin(1)], &[VALUE - 5_000]);
        let filler_b = pay(&[node.coin(2)], &[VALUE - 5_000]);
        node.accept(&filler_a);
        node.accept(&filler_b);
        let two_tx_bytes = node.mempool.watch_stats().borrow().bytes;
        let bytes_max = std::num::NonZeroUsize::new(two_tx_bytes + two_tx_bytes / 4).unwrap();
        node.mempool = crate::mempool::Mempool::new(bytes_max, 7);
        node.accept(&filler_a);
        node.accept(&filler_b);
        let low = pay(&[node.coin(3)], &[VALUE - 1_000]);
        assert_eq!(
            node.mempool.accept(&mut node.chain, low, clock()),
            Err(crate::mempool_accept::Error::Reject(
                crate::mempool_accept::Reject::Rule(crate::mempool_accept::Rule::MempoolFull),
            ))
        );
        let size_evictions_before = node.evictions().size;
        let mut deltas = node.mempool.deltas_sender().subscribe();
        node.replace_tip([Vec::new(), Vec::new()]);
        assert!(node.has(&parent));
        assert!(node.has(&child));
        assert!(!node.has(&filler_a));
        assert!(!node.has(&filler_b));
        assert_eq!(node.evictions().size, size_evictions_before + 2);
        assert_eq!(node.evictions().reorg, 0);
        assert!(matches!(
            deltas.try_recv(),
            Ok(crate::mempool::ScriptDelta::Affected { .. })
        ));
        assert_eq!(
            deltas.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        );
    }

    #[test]
    fn a_reorg_into_a_full_mempool_evicts_low_fee_restored_txs_and_publishes_once() {
        let mut node = Node::new();
        let parent = pay(&[node.coin(0)], &[VALUE - 1_000]);
        let child = pay(&[output(&parent, u32::MAX)], &[VALUE - 51_000]);
        let double_spent = pay(&[node.coin(1)], &[VALUE - 1_000]);
        let low_restored = pay(&[node.coin(2)], &[VALUE - 1_000]);
        node.mine(vec![
            parent.clone(),
            child.clone(),
            double_spent.clone(),
            low_restored.clone(),
        ]);
        let filler_a = pay(&[node.coin(3)], &[VALUE - 5_000]);
        let filler_b = pay(&[node.coin(4)], &[VALUE - 5_000]);
        node.accept(&filler_a);
        node.accept(&filler_b);
        let two_tx_bytes = node.mempool.watch_stats().borrow().bytes;
        let bytes_max = std::num::NonZeroUsize::new(two_tx_bytes + two_tx_bytes / 4).unwrap();
        node.mempool = crate::mempool::Mempool::new(bytes_max, 7);
        node.accept(&filler_a);
        node.accept(&filler_b);
        let winner = pay(&[node.coin(1)], &[VALUE]);
        let size_evictions_before = node.evictions().size;
        let mut deltas = node.mempool.deltas_sender().subscribe();
        node.replace_tip([vec![winner], Vec::new()]);
        assert!(node.has(&parent));
        assert!(node.has(&child));
        assert!(!node.has(&double_spent));
        assert!(!node.has(&low_restored));
        assert!(!node.has(&filler_a));
        assert!(!node.has(&filler_b));
        assert_eq!(node.evictions().size, size_evictions_before + 3);
        assert_eq!(node.evictions().reorg, 0);
        assert!(node.mempool.watch_stats().borrow().bytes <= bytes_max.get());
        assert!(matches!(
            deltas.try_recv(),
            Ok(crate::mempool::ScriptDelta::Affected { .. })
        ));
        assert_eq!(
            deltas.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        );
    }

    #[test]
    fn has_unsettled_reorg_tracks_disconnect_until_new_branch_settles() {
        let mut node = Node::new();
        assert!(!node.follower.has_unsettled_reorg());
        let parent = pay(&[node.coin(0)], &[VALUE - 1_000]);
        node.mine(vec![parent.clone()]);
        node.mine(Vec::new());
        let child = pay(&[output(&parent, u32::MAX)], &[VALUE - 2_000]);
        node.accept(&child);
        assert!(!node.follower.has_unsettled_reorg());

        let (_, height) = node.tip();
        let fork_height = height - 2;
        let fork_header = node.header_at(fork_height);
        let conflict = pay(&[node.coin(0)], &[VALUE]);
        let new_1 = block_on(fork_header, fork_height + 1, 1, 0, vec![conflict]);
        let new_2 = block_on(new_1.header, fork_height + 2, 1, 0, Vec::new());
        let new_3 = block_on(new_2.header, fork_height + 3, 1, 0, Vec::new());

        node.chain
            .commit_branch(fork_height, vec![new_1.header, new_2.header, new_3.header])
            .unwrap();
        assert!(
            node.follower
                .follow(&mut node.chain, &mut node.mempool, clock())
                .is_none()
        );
        assert!(node.follower.has_unsettled_reorg());
        assert!(node.has(&child));

        let checked_1 = crate::block::CheckedBlock::decode_raw(
            node.chain
                .block_position(std::num::NonZeroUsize::new(fork_height + 1).unwrap())
                .unwrap(),
            &crate::mining::encode_block(&new_1),
        )
        .unwrap();
        node.chain.connect_whole_batch(&checked_1, &[]).unwrap();
        assert!(
            node.follower
                .follow(&mut node.chain, &mut node.mempool, clock())
                .is_none()
        );
        assert!(node.follower.has_unsettled_reorg());
        assert!(node.has(&child));

        let checked_2 = crate::block::CheckedBlock::decode_raw(
            node.chain
                .block_position(std::num::NonZeroUsize::new(fork_height + 2).unwrap())
                .unwrap(),
            &crate::mining::encode_block(&new_2),
        )
        .unwrap();
        node.chain.connect_whole_batch(&checked_2, &[]).unwrap();
        assert!(
            node.follower
                .follow(&mut node.chain, &mut node.mempool, clock())
                .is_none()
        );
        assert!(!node.follower.has_unsettled_reorg());
        assert!(!node.has(&child));
    }
}

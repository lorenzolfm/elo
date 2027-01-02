use crate::serialize::Decode;

const POOL_BLOCKS_MAX: usize = 288;

const POOL_BYTES_MAX: usize = 32 * 1024 * 1024;

const REORG_DEPTH_MAX: usize = POOL_BLOCKS_MAX;

pub(crate) const BRANCH_BLOCKS_MAX: usize = 1_000;

const _: () = assert!(POOL_BLOCKS_MAX >= 1);
const _: () = assert!(POOL_BYTES_MAX >= crate::transaction::BLOCK_WEIGHT_MAX);
const _: () = assert!(BRANCH_BLOCKS_MAX >= 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reject {
    Duplicate,
    Inconclusive,
    ProposalNotBestPrevBlk,
    PrevBlockNotFound,
    Header(crate::chain::ExtendError, i32),
    Body(crate::block::CheckError),
    Connect(crate::utxo::ConnectError),
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reject::Duplicate => f.write_str("duplicate"),
            Reject::Inconclusive => f.write_str("inconclusive"),
            Reject::ProposalNotBestPrevBlk => f.write_str("inconclusive-not-best-prevblk"),
            Reject::PrevBlockNotFound => f.write_str("prev-blk-not-found"),
            Reject::Header(error, version) => write_header_reject(f, *error, *version),
            Reject::Body(error) => f.write_str(body_reject(*error)),
            Reject::Connect(error) => write_connect_reject(f, *error),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderAccepted {
    Duplicate,
    Extended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderReject {
    Inconclusive,
    PrevBlockNotFound,
    ProofOfWork,
    WrongBits,
    TimeTooOld,
    TimeTimewarpAttack,
    TimeTooNew,
    VersionTooLow(i32),
    Invalidated,
}

impl std::fmt::Display for HeaderReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HeaderReject::Inconclusive => "inconclusive",
            HeaderReject::PrevBlockNotFound => "prev-blk-not-found",
            HeaderReject::ProofOfWork => "high-hash",
            HeaderReject::WrongBits => "bad-diffbits",
            HeaderReject::TimeTooOld => "time-too-old",
            HeaderReject::TimeTimewarpAttack => "time-timewarp-attack",
            HeaderReject::TimeTooNew => "time-too-new",
            HeaderReject::VersionTooLow(version) => {
                return write!(f, "bad-version(0x{version:08x})");
            }
            HeaderReject::Invalidated => "invalid",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderSubmitError {
    Reject(HeaderReject),
    Storage(crate::storage::StorageError),
}

impl HeaderSubmitError {
    pub(crate) fn from_extend(error: crate::chain::ExtendError, version: i32) -> Self {
        use crate::chain::ExtendError;
        match error {
            ExtendError::NotOnTip => Self::Reject(HeaderReject::PrevBlockNotFound),
            ExtendError::ProofOfWork => Self::Reject(HeaderReject::ProofOfWork),
            ExtendError::WrongBits => Self::Reject(HeaderReject::WrongBits),
            ExtendError::TimeTooOld => Self::Reject(HeaderReject::TimeTooOld),
            ExtendError::TimeTimewarpAttack => Self::Reject(HeaderReject::TimeTimewarpAttack),
            ExtendError::TimeTooNew => Self::Reject(HeaderReject::TimeTooNew),
            ExtendError::VersionTooLow => Self::Reject(HeaderReject::VersionTooLow(version)),
            ExtendError::Invalidated => Self::Reject(HeaderReject::Invalidated),
            ExtendError::Storage(error) => Self::Storage(error),
            ExtendError::NotOnBranch | ExtendError::NotContinuous => {
                unreachable!("single-header submission does not produce {error:?}")
            }
        }
    }
}

fn write_header_reject(
    f: &mut std::fmt::Formatter<'_>,
    error: crate::chain::ExtendError,
    version: i32,
) -> std::fmt::Result {
    use crate::chain::ExtendError;
    f.write_str(match error {
        ExtendError::NotOnTip | ExtendError::NotOnBranch | ExtendError::NotContinuous => {
            "prev-blk-not-found"
        }
        ExtendError::ProofOfWork => "high-hash",
        ExtendError::WrongBits => "bad-diffbits",
        ExtendError::TimeTooOld => "time-too-old",
        ExtendError::TimeTimewarpAttack => "time-timewarp-attack",
        ExtendError::TimeTooNew => "time-too-new",
        ExtendError::VersionTooLow => return write!(f, "bad-version(0x{version:08x})"),
        ExtendError::Invalidated => "invalid",
        ExtendError::Storage(_) => "rejected",
    })
}

fn body_reject(error: crate::block::CheckError) -> &'static str {
    use crate::block::{BlockError, CheckError, MutationError};
    match error {
        CheckError::Mutated(error) => match error {
            MutationError::MerkleRoot => "bad-txnmrklroot",
            MutationError::DuplicateTransactions => "bad-txns-duplicate",
            MutationError::TransactionOf64Bytes => "bad-cb-missing",
            MutationError::WitnessReservedValue => "bad-witness-nonce-size",
            MutationError::WitnessMerkleRoot => "bad-witness-merkle-match",
            MutationError::UnexpectedWitness => "unexpected-witness",
        },
        CheckError::Invalid(error) => match error {
            BlockError::Empty | BlockError::BaseSizeTooLarge => "bad-blk-length",
            BlockError::CoinbaseMissing => "bad-cb-missing",
            BlockError::MultipleCoinbases => "bad-cb-multiple",
            BlockError::SignetSolution(_) => "bad-signet-blksig",
            BlockError::Transaction(error) => crate::mempool_accept::Rule::from(
                crate::mempool::InvalidTransaction::Transaction(error),
            )
            .name(),
            BlockError::SigOpsTooMany => "bad-blk-sigops",
            BlockError::NonFinalTransaction => "bad-txns-nonfinal",
            BlockError::CoinbaseHeight => "bad-cb-height",
            BlockError::WeightTooLarge => "bad-blk-weight",
        },
    }
}

fn write_connect_reject(
    f: &mut std::fmt::Formatter<'_>,
    error: crate::utxo::ConnectError,
) -> std::fmt::Result {
    use crate::utxo::ConnectError;
    f.write_str(match error {
        ConnectError::DuplicateTxId => "bad-txns-BIP30",
        ConnectError::MissingInputs => "bad-txns-inputs-missingorspent",
        ConnectError::PrematureCoinbaseSpend => "bad-txns-premature-spend-of-coinbase",
        ConnectError::InputsBelowOutputs => "bad-txns-in-belowout",
        ConnectError::NonFinalSequence => "bad-txns-nonfinal",
        ConnectError::SigOpsTooMany => "bad-blk-sigops",
        ConnectError::CoinbaseAmount => "bad-cb-amount",
        ConnectError::OutNumOverflow | ConnectError::Storage(_) => "rejected",
        ConnectError::Script(error) => {
            return write!(
                f,
                "{}",
                crate::mempool_accept::Reject::ConsensusScript(error)
            );
        }
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Accepted {
    pub(crate) fork_height: Option<usize>,
    pub(crate) connected: Vec<crate::utxo::ConnectedBlock>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SubmitError {
    Reject(Reject),
    Storage(crate::storage::StorageError),
}

impl From<Reject> for SubmitError {
    fn from(reject: Reject) -> SubmitError {
        SubmitError::Reject(reject)
    }
}

pub(crate) type SubmitReply = Result<(), Reject>;

const SUBMISSIONS_CAPACITY: usize = 4;

const _: () = assert!(SUBMISSIONS_CAPACITY >= 1);

#[derive(Debug)]
pub(crate) struct ReplySender(tokio::sync::oneshot::Sender<SubmitReply>);

impl ReplySender {
    pub(crate) fn send(self, reply: SubmitReply) {
        let _ = self.0.send(reply);
    }
}

#[derive(Debug)]
pub(crate) struct RawBranch(Vec<Vec<u8>>);

impl RawBranch {
    pub(crate) fn new(blocks: Vec<Vec<u8>>) -> Option<RawBranch> {
        assert!(blocks.len() <= BRANCH_BLOCKS_MAX);
        (!blocks.is_empty()).then_some(RawBranch(blocks))
    }

    pub(crate) fn blocks(&self) -> &[Vec<u8>] {
        assert!(!self.0.is_empty());
        assert!(self.0.len() <= BRANCH_BLOCKS_MAX);
        &self.0
    }

    fn first(&self) -> &[u8] {
        self.blocks().first().expect("a branch has a block")
    }
}

#[derive(Debug)]
pub(crate) enum SubmissionPayload {
    Block(Vec<u8>),
    Branch(RawBranch),
}

#[derive(Debug)]
pub(crate) struct BlockSubmission {
    payload: SubmissionPayload,
    reply: ReplySender,
}

impl BlockSubmission {
    pub(crate) fn into_parts(self) -> (SubmissionPayload, ReplySender) {
        (self.payload, self.reply)
    }

    pub(crate) fn reply(self, reply: SubmitReply) {
        self.reply.send(reply);
    }
}

#[derive(Clone, Debug)]
pub struct BlockSubmitter(tokio::sync::mpsc::Sender<BlockSubmission>);

#[derive(Debug)]
pub struct BlockSubmissions(tokio::sync::mpsc::Receiver<BlockSubmission>);

pub fn channel() -> (BlockSubmitter, BlockSubmissions) {
    let (tx, rx) = tokio::sync::mpsc::channel(SUBMISSIONS_CAPACITY);
    (BlockSubmitter(tx), BlockSubmissions(rx))
}

impl BlockSubmitter {
    pub(crate) async fn submit(&self, payload: SubmissionPayload) -> Option<SubmitReply> {
        let (reply, result) = tokio::sync::oneshot::channel();
        let submission = BlockSubmission {
            payload,
            reply: ReplySender(reply),
        };
        self.0.send(submission).await.ok()?;
        result.await.ok()
    }
}

impl BlockSubmissions {
    pub(crate) fn poll_next(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<BlockSubmission>> {
        self.0.poll_recv(context)
    }
}

type SharedBlock = std::rc::Rc<crate::block::CheckedBlock>;

#[derive(Debug, Default)]
pub(crate) struct BlockPool {
    blocks: std::collections::VecDeque<SharedBlock>,
    bytes: usize,
}

impl BlockPool {
    fn get(&self, hash: bitcoin_hashes::sha256d::Hash) -> Option<&SharedBlock> {
        self.blocks
            .iter()
            .find(|block| block.position().hash() == hash)
    }

    fn insert(&mut self, block: SharedBlock) {
        assert!(self.get(block.position().hash()).is_none());
        self.bytes += block.buffered_bytes();
        self.blocks.push_back(block);
        while self.blocks.len() > POOL_BLOCKS_MAX || self.bytes > POOL_BYTES_MAX {
            let evicted = self.blocks.pop_front().expect("a full pool has a block");
            self.bytes -= evicted.buffered_bytes();
        }
        assert!(!self.blocks.is_empty());
        assert!(self.bytes <= POOL_BYTES_MAX);
    }

    fn remove(&mut self, hash: bitcoin_hashes::sha256d::Hash) {
        if let Some(index) = self
            .blocks
            .iter()
            .position(|block| block.position().hash() == hash)
            && let Some(removed) = self.blocks.remove(index)
        {
            self.bytes -= removed.buffered_bytes();
        }
    }

    fn branch_below(
        &self,
        chain: &crate::chain::ChainInner,
        prev_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<(usize, Vec<SharedBlock>)> {
        let mut hash = prev_hash;
        let mut branch = Vec::new();
        for _ in 0..=self.blocks.len() {
            if let Some(fork_height) = chain.height_of(hash) {
                branch.reverse();
                return Some((fork_height, branch));
            }
            let block = self.get(hash)?;
            hash = block.header().prev;
            branch.push(std::rc::Rc::clone(block));
        }
        unreachable!("a branch has no more blocks than the pool");
    }
}

fn decode_header(raw: &[u8]) -> crate::block::BlockHeader {
    crate::block::BlockHeader::decode(&mut &*raw).expect("a decoded block has a header")
}

fn check_body(
    position: crate::chain::BlockPosition,
    header: crate::block::BlockHeader,
    raw: &[u8],
) -> Result<crate::block::CheckedBlock, Reject> {
    let mut body = &raw[crate::block::BLOCK_HEADER_SIZE..];
    let checked = crate::block::MatchedHeader::new(position, header)
        .expect("the position is of this header")
        .decode_body(&mut body)
        .expect("the block is decoded before its submission")
        .check()
        .map_err(Reject::Body)?;
    assert!(body.is_empty());
    Ok(checked)
}

fn check_on_branch(
    chain: &crate::chain::ChainInner,
    fork_height: usize,
    headers: &[crate::block::BlockHeader],
    raw: &[u8],
    clock: u64,
) -> Result<crate::block::CheckedBlock, Reject> {
    let header = *headers.last().expect("a branch has a header");
    let position = chain
        .check_branch_tip(fork_height, headers, clock)
        .map_err(|error| Reject::Header(error, header.version))?;
    check_body(position, header, raw)
}

fn block_refs(branch: &[SharedBlock]) -> Vec<&crate::block::CheckedBlock> {
    assert!(!branch.is_empty());
    branch.iter().map(std::convert::AsRef::as_ref).collect()
}

fn trial_connect_pooled<'a, 'b>(
    chain: &mut crate::chain::ChainInner,
    pool: &mut BlockPool,
    fork_height: usize,
    headers: &[crate::block::BlockHeader],
    blocks: &'b [&'a crate::block::CheckedBlock],
    index_submitted: usize,
) -> Result<&'b [&'a crate::block::CheckedBlock], SubmitError> {
    assert!(!blocks.is_empty());
    assert!(blocks.len() <= POOL_BLOCKS_MAX + 1);
    assert_eq!(headers.len(), blocks.len());
    assert!(fork_height <= chain.connected_height());
    assert!(index_submitted < blocks.len());
    let valid = match chain.trial_connect(fork_height, headers, blocks) {
        Ok(_) => blocks,
        Err(crate::chain::ConnectBlocksError::Block { index, error }) => {
            assert!(index < blocks.len());
            for invalid in &blocks[index..] {
                pool.remove(invalid.position().hash());
                assert!(pool.get(invalid.position().hash()).is_none());
            }
            match index.cmp(&index_submitted) {
                std::cmp::Ordering::Less => return Err(Reject::Inconclusive.into()),
                std::cmp::Ordering::Equal => return Err(Reject::Connect(error).into()),
                std::cmp::Ordering::Greater => &blocks[..index],
            }
        }
        Err(crate::chain::ConnectBlocksError::Storage(error)) => {
            return Err(SubmitError::Storage(error));
        }
    };
    assert!(valid.len() > index_submitted);
    assert!(valid.len() <= blocks.len());
    Ok(valid)
}

fn trial_connect(
    chain: &mut crate::chain::ChainInner,
    fork_height: usize,
    headers: &[crate::block::BlockHeader],
    blocks: &[&crate::block::CheckedBlock],
) -> Result<crate::transaction::Amount, SubmitError> {
    assert!(!blocks.is_empty());
    assert!(blocks.len() <= BRANCH_BLOCKS_MAX);
    assert_eq!(headers.len(), blocks.len());
    assert!(fork_height <= chain.connected_height());
    match chain.trial_connect(fork_height, headers, blocks) {
        Ok(fees) => Ok(fees),
        Err(crate::chain::ConnectBlocksError::Block { index, error }) => {
            assert!(index < blocks.len());
            Err(Reject::Connect(error).into())
        }
        Err(crate::chain::ConnectBlocksError::Storage(error)) => Err(SubmitError::Storage(error)),
    }
}

fn connect(
    chain: &mut crate::chain::ChainInner,
    blocks: &[&crate::block::CheckedBlock],
) -> Result<Vec<crate::utxo::ConnectedBlock>, SubmitError> {
    let Some((first, rest)) = blocks.split_first() else {
        return Ok(Vec::new());
    };
    match chain.connect_whole_batch(first, rest) {
        Ok((first, rest)) => {
            let connected: Vec<_> = std::iter::once(first).chain(rest).collect();
            assert_eq!(connected.len(), blocks.len());
            Ok(connected)
        }
        Err(crate::chain::ConnectBlocksError::Block { error, .. }) => {
            unreachable!("a block that passed its trial does not connect: {error:?}");
        }
        Err(crate::chain::ConnectBlocksError::Storage(error)) => Err(SubmitError::Storage(error)),
    }
}

fn commit_and_connect(
    chain: &mut crate::chain::ChainInner,
    fork_height: usize,
    headers: Vec<crate::block::BlockHeader>,
    blocks: &[&crate::block::CheckedBlock],
) -> Result<Accepted, SubmitError> {
    assert_eq!(headers.len(), blocks.len());
    let tip_height = chain.snapshot().tip().height();
    chain
        .commit_branch(fork_height, headers)
        .map_err(|error| match error {
            crate::chain::ExtendError::Storage(error) => SubmitError::Storage(error),
            error => unreachable!("a checked branch does not extend the chain: {error:?}"),
        })?;
    let connected = connect(chain, blocks)?;
    assert_eq!(chain.connected_height(), fork_height + blocks.len());
    Ok(Accepted {
        fork_height: (fork_height < tip_height).then_some(fork_height),
        connected,
    })
}

fn submit_known(
    chain: &mut crate::chain::ChainInner,
    pool: &mut BlockPool,
    height: usize,
    header: crate::block::BlockHeader,
    raw: &[u8],
) -> Result<Accepted, SubmitError> {
    let connected_height = chain.connected_height();
    assert!(height > connected_height);
    let is_pooled = pool.get(header.hash()).is_some();
    if !is_pooled {
        let position = std::num::NonZeroUsize::new(height)
            .and_then(|height| chain.block_position(height))
            .expect("a header of the chain above genesis has a position");
        pool.insert(std::rc::Rc::new(check_body(position, header, raw)?));
    }

    let tip_height = chain.snapshot().tip().height();
    let branch: Vec<SharedBlock> = (connected_height + 1..=tip_height)
        .map_while(|height| pool.get(chain.header_hash_at(height)))
        .map(std::rc::Rc::clone)
        .collect();
    let index_submitted = height - connected_height - 1;
    if branch.len() <= index_submitted {
        return Err(if is_pooled {
            Reject::Duplicate.into()
        } else {
            Reject::Inconclusive.into()
        });
    }
    let headers: Vec<crate::block::BlockHeader> =
        branch.iter().map(|block| block.header()).collect();
    let blocks = block_refs(&branch);
    let valid = trial_connect_pooled(
        chain,
        pool,
        connected_height,
        &headers,
        &blocks,
        index_submitted,
    )?;
    Ok(Accepted {
        fork_height: None,
        connected: connect(chain, valid)?,
    })
}

pub(crate) fn submit(
    chain: &mut crate::chain::ChainInner,
    pool: &mut BlockPool,
    raw: &[u8],
    clock: u64,
) -> Result<Accepted, SubmitError> {
    let header = decode_header(raw);
    let hash = header.hash();
    let connected_height = chain.connected_height();
    if !chain.is_work_min_reached() {
        return Err(Reject::Inconclusive.into());
    }
    if let Some(height) = chain.height_of(hash) {
        if height <= connected_height {
            return Err(Reject::Duplicate.into());
        }
        return submit_known(chain, pool, height, header, raw);
    }
    if pool.get(hash).is_some() {
        return Err(Reject::Duplicate.into());
    }
    let (fork_height, mut branch) = pool
        .branch_below(chain, header.prev)
        .ok_or(Reject::PrevBlockNotFound)?;
    let mut headers: Vec<crate::block::BlockHeader> =
        branch.iter().map(|block| block.header()).collect();
    headers.push(header);
    let block = std::rc::Rc::new(check_on_branch(chain, fork_height, &headers, raw, clock)?);
    branch.push(std::rc::Rc::clone(&block));
    pool.insert(block);

    if fork_height > connected_height
        || connected_height - fork_height > REORG_DEPTH_MAX
        || !chain.is_branch_heavier(fork_height, &headers)
    {
        return Err(Reject::Inconclusive.into());
    }
    let blocks = block_refs(&branch);
    let index_submitted = blocks
        .len()
        .checked_sub(1)
        .expect("a submitted branch has a block");
    let valid = trial_connect_pooled(chain, pool, fork_height, &headers, &blocks, index_submitted)?;
    assert_eq!(valid.len(), blocks.len());

    commit_and_connect(chain, fork_height, headers, valid)
}

pub(crate) fn submit_branch(
    chain: &mut crate::chain::ChainInner,
    pool: &mut BlockPool,
    branch: &RawBranch,
    clock: u64,
) -> Result<Accepted, SubmitError> {
    assert_eq!(chain.network(), crate::chainparams::Network::Regtest);
    if !chain.is_work_min_reached() {
        return Err(Reject::Inconclusive.into());
    }
    let connected_height = chain.connected_height();
    let first = decode_header(branch.first());
    if first.prev != chain.header_hash_at(connected_height) {
        return Err(Reject::Inconclusive.into());
    }
    if chain.height_of(first.hash()).is_some() {
        return Err(Reject::Duplicate.into());
    }
    let raw_blocks = branch.blocks();
    let mut headers = Vec::with_capacity(raw_blocks.len());
    let mut checked: Vec<SharedBlock> = Vec::with_capacity(raw_blocks.len());
    for raw in raw_blocks {
        headers.push(decode_header(raw));
        let block = check_on_branch(chain, connected_height, &headers, raw, clock)?;
        checked.push(std::rc::Rc::new(block));
    }
    if !chain.is_branch_heavier(connected_height, &headers) {
        return Err(Reject::Inconclusive.into());
    }
    let blocks = block_refs(&checked);
    trial_connect(chain, connected_height, &headers, &blocks)?;
    let accepted = commit_and_connect(chain, connected_height, headers, &blocks)?;
    for block in checked {
        if pool.get(block.position().hash()).is_none() {
            pool.insert(block);
        }
    }
    Ok(accepted)
}

pub(crate) fn check_on_tip(
    chain: &mut crate::chain::ChainInner,
    raw: &[u8],
    clock: u64,
) -> Result<crate::transaction::Amount, SubmitError> {
    let header = decode_header(raw);
    let connected_height = chain.connected_height();
    if chain.height_of(header.prev) != Some(connected_height) {
        return Err(Reject::Inconclusive.into());
    }
    let block = check_on_branch(chain, connected_height, &[header], raw, clock)?;
    trial_connect(chain, connected_height, &[header], &[&block])
}

pub(crate) fn check_proposal_on_tip(
    chain: &mut crate::chain::ChainInner,
    raw: &[u8],
    clock: u64,
) -> Result<(), SubmitError> {
    assert!(raw.len() >= crate::block::BLOCK_HEADER_SIZE);
    let header = decode_header(raw);
    let connected_height = chain.connected_height();
    if header.prev != chain.header_hash_at(connected_height) {
        return Err(Reject::ProposalNotBestPrevBlk.into());
    }
    let position = chain
        .check_proposal_header(header, clock)
        .map_err(|error| Reject::Header(error, header.version))?;
    let block = check_body(position, header, raw)?;
    assert_eq!(block.position().hash(), header.hash());
    match chain.trial_connect_proposal(header, &block) {
        Ok(_) => Ok(()),
        Err(crate::chain::ConnectBlocksError::Block { index, error }) => {
            assert_eq!(index, 0);
            Err(Reject::Connect(error).into())
        }
        Err(crate::chain::ConnectBlocksError::Storage(error)) => Err(SubmitError::Storage(error)),
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod support {
    pub(crate) const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    const STEPS_MAX: usize = 64;

    pub(crate) fn clock() -> u64 {
        u64::from(NETWORK.genesis().time) + 1_000_000
    }

    pub(super) fn sats(value: i64) -> crate::transaction::Amount {
        crate::transaction::Amount::from_satoshis(value).unwrap()
    }

    pub(crate) fn block_on(
        prev: crate::block::BlockHeader,
        height: usize,
        tag: u8,
        fees: i64,
        transactions: Vec<crate::transaction::Transaction>,
    ) -> crate::block::Block {
        let base = crate::chain::MiningBase {
            network: NETWORK,
            height: std::num::NonZeroUsize::new(height).unwrap(),
            prev_hash: prev.hash(),
            time: prev.time + 1 + u32::from(tag),
            time_min: prev.time + 1,
            bits: prev.bits,
            recent_times: crate::chain::RecentTimes::single(prev.time),
        };
        let script_pubkey = if tag == 0 {
            vec![0x51]
        } else {
            vec![0x01, tag]
        };
        let mut tries = 10_000;
        crate::mining::Template::new(base, script_pubkey, transactions)
            .mine(sats(fees), &mut tries)
            .unwrap()
    }

    pub(crate) fn submit(
        chain: &mut crate::chain::ChainInner,
        pool: &mut super::BlockPool,
        block: &crate::block::Block,
    ) -> Result<super::Accepted, super::SubmitError> {
        super::submit(chain, pool, &crate::mining::encode_block(block), clock())
    }

    pub(super) fn coinbase_outpoint(
        block: &crate::block::Block,
    ) -> crate::transaction::NonNullOutPoint {
        let coinbase = &block.transactions.as_ref().unwrap().first;
        crate::transaction::NonNullOutPoint::from_txid_vout(coinbase.txid(), 0)
    }

    struct ModelBlock {
        block: crate::block::Block,
        parent: Option<usize>,
        height: usize,
        is_overpaid: bool,
        is_stored: bool,
    }

    #[derive(Default)]
    pub(super) struct Model {
        blocks: Vec<ModelBlock>,
        tip: Option<usize>,
        pub(super) accepted: usize,
        pub(super) reorged: usize,
        pub(super) refused: usize,
    }

    impl Model {
        fn height(&self, index: Option<usize>) -> usize {
            index.map_or(0, |index| self.blocks[index].height)
        }

        fn header(&self, index: Option<usize>) -> crate::block::BlockHeader {
            index.map_or(NETWORK.genesis(), |index| self.blocks[index].block.header)
        }

        fn path(&self, index: Option<usize>) -> Vec<usize> {
            let mut path = Vec::new();
            let mut next = index;
            while let Some(index) = next {
                path.push(index);
                next = self.blocks[index].parent;
            }
            path.reverse();
            path
        }

        fn expect(&mut self, index: usize) -> Result<Option<usize>, super::Reject> {
            if self.blocks[index].is_stored {
                return Err(super::Reject::Duplicate);
            }
            let path = self.path(Some(index));
            let below = &path[..path.len() - 1];
            if below.iter().any(|&below| !self.blocks[below].is_stored) {
                return Err(super::Reject::PrevBlockNotFound);
            }
            self.blocks[index].is_stored = true;
            let connected_height = self.height(self.tip);
            if self.blocks[index].height <= connected_height {
                return Err(super::Reject::Inconclusive);
            }
            if let Some(first) = path
                .iter()
                .position(|&index| self.blocks[index].is_overpaid)
            {
                for &invalid in &path[first..] {
                    self.blocks[invalid].is_stored = false;
                }
                return Err(if path[first] == index {
                    super::Reject::Connect(crate::utxo::ConnectError::CoinbaseAmount)
                } else {
                    super::Reject::Inconclusive
                });
            }
            let active = self.path(self.tip);
            let fork_height = active.iter().zip(&path).take_while(|(a, b)| a == b).count();
            self.tip = Some(index);
            Ok((fork_height < connected_height).then_some(fork_height))
        }

        pub(super) fn run(&mut self, chain: &mut crate::chain::ChainInner, data: &[u8]) {
            let mut pool = super::BlockPool::default();
            let (steps, _) = data.as_chunks::<2>();
            for &[select, kind] in steps.iter().take(STEPS_MAX) {
                let select = usize::from(select);
                let index = if kind & 0x80 != 0 && !self.blocks.is_empty() {
                    select % self.blocks.len()
                } else {
                    let parent = match select {
                        0 => self.tip,
                        1 => self.blocks.len().checked_sub(1),
                        _ => (select % (self.blocks.len() + 1)).checked_sub(1),
                    };
                    let height = self.height(parent) + 1;
                    let is_overpaid = kind & 0x40 != 0;
                    let tag = u8::try_from(self.blocks.len()).unwrap();
                    self.blocks.push(ModelBlock {
                        block: block_on(
                            self.header(parent),
                            height,
                            tag,
                            i64::from(is_overpaid),
                            Vec::new(),
                        ),
                        parent,
                        height,
                        is_overpaid,
                        is_stored: false,
                    });
                    self.blocks.len() - 1
                };
                let blocks_connected = chain.blocks_connected();
                let connected_height = chain.connected_height();
                let expected = self.expect(index);
                let result = submit(chain, &mut pool, &self.blocks[index].block);
                match expected {
                    Ok(fork_height) => {
                        let accepted = result.unwrap();
                        assert_eq!(accepted.fork_height, fork_height);
                        let start = fork_height.unwrap_or(connected_height);
                        assert_eq!(accepted.connected.len(), self.blocks[index].height - start);
                        self.accepted += 1;
                        self.reorged += usize::from(fork_height.is_some());
                    }
                    Err(reject) => {
                        assert_eq!(result, Err(super::SubmitError::Reject(reject)));
                        assert_eq!(chain.blocks_connected(), blocks_connected);
                        self.refused += 1;
                    }
                }
                self.check(chain);
            }
        }

        pub(super) fn check(&self, chain: &crate::chain::ChainInner) {
            let tip = self.header(self.tip).hash();
            assert_eq!(chain.snapshot().tip().hash(), tip);
            assert_eq!(chain.snapshot().best_block_hash(), tip);
            assert_eq!(chain.connected_height(), self.height(self.tip));
            let active = self.path(self.tip);
            assert_eq!(
                chain.snapshot().utxo().coins_count(),
                u64::try_from(active.len()).unwrap()
            );
            for (index, entry) in self.blocks.iter().enumerate() {
                let outpoint = coinbase_outpoint(&entry.block);
                assert_eq!(
                    chain.coins(&[outpoint]).unwrap().is_some(),
                    active.contains(&index)
                );
            }
        }
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    pub fn submission(data: &[u8]) {
        let Some((&kind, rest)) = data.split_first() else {
            return;
        };
        let mut chain = crate::chain::ChainInner::new_with_config(
            super::support::NETWORK,
            crate::script_pool::ScriptPool::single_thread(),
        );
        if kind % 2 == 0 {
            super::support::Model::default().run(&mut chain, rest);
            return;
        }
        let Some(block) = crate::block::Block::decode_exact(rest) else {
            return;
        };
        assert_eq!(crate::mining::encode_block(&block), rest);
        let mut pool = super::BlockPool::default();
        let fees = super::check_on_tip(&mut chain, rest, super::support::clock());
        let result = super::submit(&mut chain, &mut pool, rest, super::support::clock());
        assert_eq!(result.is_ok(), chain.connected_height() == 1);
        match result {
            Ok(_) => {
                assert_eq!(fees, Ok(crate::transaction::Amount::ZERO));
                assert_eq!(chain.snapshot().tip().hash(), block.header.hash());
            }
            Err(error) => {
                assert!(matches!(error, super::SubmitError::Reject(_)));
                assert_eq!(
                    chain.snapshot().tip().hash(),
                    super::support::NETWORK.genesis().hash()
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::support::{NETWORK, block_on, clock, coinbase_outpoint, submit};

    fn memory_chain() -> crate::chain::ChainInner {
        crate::chain::ChainInner::new_with_config(
            NETWORK,
            crate::script_pool::ScriptPool::single_thread(),
        )
    }

    fn persistent_chain(
        storage: &crate::storage::test_support::SharedSimStorage,
    ) -> crate::chain::ChainInner {
        crate::chain::Chain::open_with_storage(NETWORK, Box::new(storage.clone()), clock())
            .unwrap()
            .into_inner()
    }

    fn sim_storage() -> crate::storage::test_support::SharedSimStorage {
        crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        )
    }

    fn tip_header(chain: &crate::chain::ChainInner) -> crate::block::BlockHeader {
        chain.header(chain.snapshot().tip().hash()).unwrap()
    }

    fn extend(
        chain: &mut crate::chain::ChainInner,
        pool: &mut super::BlockPool,
        count: usize,
    ) -> Vec<crate::block::Block> {
        let mut prev = tip_header(chain);
        let mut blocks = Vec::with_capacity(count);
        for _ in 0..count {
            let block = block_on(prev, chain.connected_height() + 1, 0, 0, Vec::new());
            prev = block.header;
            let accepted = submit(chain, pool, &block).unwrap();
            assert_eq!(accepted.connected.len(), 1);
            assert_eq!(accepted.fork_height, None);
            blocks.push(block);
        }
        blocks
    }

    fn remined(mut block: crate::block::Block) -> crate::block::Block {
        block.header = crate::pow::mined_for_regtest(block.header);
        block
    }

    fn reject(result: Result<super::Accepted, super::SubmitError>) -> String {
        match result {
            Err(super::SubmitError::Reject(reject)) => reject.to_string(),
            other => panic!("expected a reject, got {other:?}"),
        }
    }

    fn spend(
        block: &crate::block::Block,
        fees: i64,
        script_pubkey: Vec<u8>,
        witness: crate::transaction::Witness,
    ) -> crate::transaction::Transaction {
        let coinbase = &block.transactions.as_ref().unwrap().first;
        crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: coinbase.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness,
            }],
            vec![crate::transaction::TxOut {
                value: coinbase.outputs()[0].value - fees,
                script_pubkey,
            }],
            0,
        )
        .unwrap()
    }

    fn submit_branch(
        chain: &mut crate::chain::ChainInner,
        pool: &mut super::BlockPool,
        blocks: &[&crate::block::Block],
    ) -> Result<super::Accepted, super::SubmitError> {
        let raw_blocks = blocks
            .iter()
            .map(|block| crate::mining::encode_block(block))
            .collect();
        let branch = super::RawBranch::new(raw_blocks).unwrap();
        super::submit_branch(chain, pool, &branch, clock())
    }

    #[test]
    fn random_branches_match_the_model_in_memory_and_on_disk() {
        let mut accepted = 0;
        let mut reorged = 0;
        let mut refused = 0;
        for seed in 0..12_u32 {
            let data: Vec<u8> = (0..4_u32)
                .flat_map(|part| {
                    let mut input = seed.to_le_bytes().to_vec();
                    input.extend(part.to_le_bytes());
                    bitcoin_hashes::sha256d::Hash::hash(&input).to_byte_array()
                })
                .enumerate()
                .map(|(index, byte)| {
                    if index % 2 == 0 && byte < 192 {
                        u8::from(byte >= 48)
                    } else if index % 2 == 1 && byte & 0x30 != 0 {
                        byte & 0xbf
                    } else {
                        byte
                    }
                })
                .collect();
            let mut memory = super::support::Model::default();
            memory.run(&mut memory_chain(), &data);

            let storage = sim_storage();
            let mut chain = persistent_chain(&storage);
            let mut disk = super::support::Model::default();
            disk.run(&mut chain, &data);
            chain.flush().unwrap();
            drop(chain);
            let mut chain = persistent_chain(&storage);
            disk.check(&chain);
            assert_eq!(chain.drop_unconnected_headers().unwrap(), 0);

            assert_eq!(memory.accepted, disk.accepted);
            accepted += disk.accepted;
            reorged += disk.reorged;
            refused += disk.refused;
        }
        assert!(accepted > 50, "{accepted}");
        assert!(reorged > 10, "{reorged}");
        assert!(refused > 50, "{refused}");
    }

    #[test]
    fn an_invalid_block_gives_its_reason_and_changes_nothing() {
        type Edit = fn(&mut crate::block::Block);
        let cases: [(&str, Edit); 9] = [
            ("bad-diffbits", |block| block.header.bits = 0x207f_fffe),
            ("time-too-old", |block| {
                block.header.time = NETWORK.genesis().time;
            }),
            ("time-too-new", |block| {
                block.header.time = u32::try_from(clock()).unwrap() + 7_201;
            }),
            ("bad-version(0x00000001)", |block| block.header.version = 1),
            ("prev-blk-not-found", |block| {
                block.header.prev = bitcoin_hashes::sha256d::Hash::from_byte_array([7; 32]);
            }),
            ("bad-txnmrklroot", |block| {
                block.header.merkle_root[0] ^= 1;
            }),
            ("bad-cb-missing", |block| {
                let missing = bitcoin_hashes::sha256d::Hash::from_byte_array([7; 32]);
                replace_coinbase(block, Some(missing), None);
            }),
            ("bad-cb-height", |block| {
                replace_coinbase(block, None, Some(vec![0x51, 0x00]));
            }),
            ("bad-blk-length", |block| {
                block.transactions = None;
                block.header.merkle_root = [0; 32];
            }),
        ];
        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        extend(&mut chain, &mut pool, 20);
        let before = chain.snapshot();
        let good = block_on(tip_header(&chain), 21, 0, 0, Vec::new());
        for (expected, edit) in cases {
            let mut block = good.clone();
            edit(&mut block);
            assert_eq!(
                reject(submit(&mut chain, &mut pool, &remined(block))),
                expected
            );
            assert_eq!(chain.snapshot(), before, "{expected}");
        }

        let mut unproven = good.clone();
        while crate::pow::proven(&unproven.header, NETWORK).is_some() {
            unproven.header.nonce += 1;
        }
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &unproven)),
            "high-hash"
        );
        let overpaid = block_on(tip_header(&chain), 21, 0, 1, Vec::new());
        for _ in 0..2 {
            assert_eq!(
                reject(submit(&mut chain, &mut pool, &overpaid)),
                "bad-cb-amount"
            );
        }
        assert_eq!(chain.snapshot(), before);
        assert!(submit(&mut chain, &mut pool, &good).is_ok());
    }

    fn replace_coinbase(
        block: &mut crate::block::Block,
        txid: Option<bitcoin_hashes::sha256d::Hash>,
        script_sig: Option<Vec<u8>>,
    ) {
        let transactions = block.transactions.as_mut().unwrap();
        let mut input = transactions.first.inputs()[0].clone();
        if let Some(txid) = txid {
            input.previous_output = crate::transaction::OutPoint { txid, vout: 0 };
        }
        if let Some(script_sig) = script_sig {
            input.script_sig = script_sig;
        }
        transactions.first = crate::transaction::Transaction::new(
            2,
            vec![input],
            transactions.first.outputs().to_vec(),
            0,
        )
        .unwrap();
        block.header.merkle_root = transactions.first.txid().to_byte_array();
    }

    #[test]
    fn a_block_confirms_spends_with_fees_and_a_witness_commitment() {
        let storage = sim_storage();
        for mut chain in [memory_chain(), persistent_chain(&storage)] {
            let mut pool = super::BlockPool::default();
            let blocks = extend(&mut chain, &mut pool, 102);
            let mut script_pubkey = vec![0x00, 0x20];
            script_pubkey.extend(bitcoin_hashes::sha256::Hash::hash(&[0x51]).to_byte_array());
            let first = spend(
                &blocks[0],
                1_000,
                script_pubkey,
                crate::transaction::Witness::default(),
            );
            let second = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: first.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::serialize::Decode::decode(&mut &[1, 1, 0x51][..]).unwrap(),
                }],
                vec![crate::transaction::TxOut {
                    value: first.outputs()[0].value - 500,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            assert!(second.has_witness());
            let spends = vec![first.clone(), second.clone()];
            let tip = tip_header(&chain);
            let before = chain.snapshot();

            let draft = block_on(tip, 103, 0, 0, spends.clone());
            let raw = crate::mining::encode_block(&draft);
            let fees = super::check_on_tip(&mut chain, &raw, clock()).unwrap();
            assert_eq!(fees.satoshis(), 1_500);
            assert_eq!(chain.snapshot(), before);

            let greedy = block_on(tip, 103, 0, 1_501, spends.clone());
            assert_eq!(
                reject(submit(&mut chain, &mut pool, &greedy)),
                "bad-cb-amount"
            );
            let mut mutated = draft.clone();
            mutated.transactions.as_mut().unwrap().rest[1] = second.clone();
            let coinbase = &mut mutated.transactions.as_mut().unwrap().first;
            *coinbase = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    witness: crate::transaction::Witness::default(),
                    ..coinbase.inputs()[0].clone()
                }],
                coinbase.outputs().to_vec(),
                0,
            )
            .unwrap();
            assert_eq!(
                reject(submit(&mut chain, &mut pool, &mutated)),
                "bad-witness-nonce-size"
            );
            let young = spend(
                &blocks[60],
                0,
                vec![0x51],
                crate::transaction::Witness::default(),
            );
            assert_eq!(
                reject(submit(
                    &mut chain,
                    &mut pool,
                    &block_on(tip, 103, 1, 0, vec![young])
                )),
                "bad-txns-premature-spend-of-coinbase"
            );
            assert_eq!(chain.snapshot(), before);

            let block = block_on(tip, 103, 0, 1_500, spends);
            submit(&mut chain, &mut pool, &block).unwrap();
            let unspent = |transaction: &crate::transaction::Transaction| {
                let outpoint =
                    crate::transaction::NonNullOutPoint::from_txid_vout(transaction.txid(), 0);
                chain.coins(&[outpoint]).unwrap().is_some()
            };
            assert!(!unspent(&first));
            assert!(unspent(&second));
            assert!(
                chain
                    .coins(&[coinbase_outpoint(&blocks[0])])
                    .unwrap()
                    .is_none()
            );
            let again = spend(
                &blocks[0],
                0,
                vec![0x51],
                crate::transaction::Witness::default(),
            );
            let next = block_on(block.header, 104, 0, 0, vec![again]);
            assert_eq!(
                reject(submit(&mut chain, &mut pool, &next)),
                "bad-txns-inputs-missingorspent"
            );
        }
    }

    #[test]
    fn headers_above_the_connected_block_take_their_blocks_in_order_or_are_dropped() {
        let storage = sim_storage();
        let mut chain = persistent_chain(&storage);
        let mut pool = super::BlockPool::default();
        let first = block_on(NETWORK.genesis(), 1, 0, 0, Vec::new());
        let second = block_on(first.header, 2, 0, 0, Vec::new());
        let third = block_on(second.header, 3, 0, 0, Vec::new());
        chain
            .commit_branch(0, vec![first.header, second.header, third.header])
            .unwrap();
        let mut chain_overpaid = memory_chain();
        let mut pool_overpaid = super::BlockPool::default();
        let overpaid = block_on(first.header, 2, 1, 1, Vec::new());
        chain_overpaid
            .commit_branch(0, vec![first.header, overpaid.header])
            .unwrap();
        assert_eq!(
            reject(submit(&mut chain_overpaid, &mut pool_overpaid, &overpaid)),
            "inconclusive"
        );
        let accepted = submit(&mut chain_overpaid, &mut pool_overpaid, &first).unwrap();
        assert_eq!(accepted.connected.len(), 1);
        assert_eq!(
            reject(submit(&mut chain_overpaid, &mut pool_overpaid, &overpaid)),
            "bad-cb-amount"
        );
        assert_eq!(chain_overpaid.connected_height(), 1);

        assert_eq!(
            reject(submit(&mut chain, &mut pool, &second)),
            "inconclusive"
        );
        assert_eq!(reject(submit(&mut chain, &mut pool, &second)), "duplicate");
        let accepted = submit(&mut chain, &mut pool, &first).unwrap();
        assert_eq!(accepted.connected.len(), 2);
        assert_eq!(accepted.fork_height, None);
        assert_eq!(reject(submit(&mut chain, &mut pool, &first)), "duplicate");
        let above = block_on(third.header, 4, 0, 0, Vec::new());
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &above)),
            "inconclusive"
        );
        assert_eq!(
            (chain.connected_height(), chain.snapshot().tip().height()),
            (2, 3)
        );

        assert_eq!(chain.drop_unconnected_headers().unwrap(), 1);
        assert_eq!(chain.snapshot().tip().hash(), second.header.hash());
        assert_eq!(chain.drop_unconnected_headers().unwrap(), 0);
        chain.flush().unwrap();
        drop(chain);
        let mut chain = persistent_chain(&storage);
        assert_eq!(chain.snapshot().tip().hash(), second.header.hash());
        assert!(submit(&mut chain, &mut pool, &third).is_ok());
    }

    #[test]
    fn a_branch_that_replaces_headers_without_blocks_reports_its_fork() {
        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        let first = extend(&mut chain, &mut pool, 1).remove(0);
        let ours = block_on(first.header, 2, 0, 0, Vec::new());
        chain.commit_branch(1, vec![ours.header]).unwrap();
        let second = block_on(first.header, 2, 1, 0, Vec::new());
        let third = block_on(second.header, 3, 1, 0, Vec::new());
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &second)),
            "inconclusive"
        );
        let accepted = submit(&mut chain, &mut pool, &third).unwrap();
        assert_eq!(accepted.connected.len(), 2);
        assert_eq!(accepted.fork_height, Some(1));
        assert_eq!(chain.snapshot().tip().hash(), third.header.hash());
    }

    #[test]
    fn a_clock_that_steps_back_does_not_refuse_a_pooled_block_again() {
        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        let ours = extend(&mut chain, &mut pool, 5);
        let mut first = block_on(ours[3].header, 5, 1, 0, Vec::new());
        first.header.time = u32::try_from(clock()).unwrap() + 7_200;
        let first = remined(first);
        let mut second = block_on(first.header, 6, 1, 0, Vec::new());
        second.header.time = ours[4].header.time;
        let second = remined(second);
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &first)),
            "inconclusive"
        );
        let raw = crate::mining::encode_block(&second);
        let accepted = super::submit(&mut chain, &mut pool, &raw, clock() - 60).unwrap();
        assert_eq!(accepted.connected.len(), 2);
        assert_eq!(chain.snapshot().tip().hash(), second.header.hash());
    }

    #[test]
    fn a_chain_below_the_minimum_work_takes_no_block() {
        let mut work_min = [0; 32];
        work_min[31] = 100;
        let mut chain =
            crate::chain::Chain::with_work_min(NETWORK, crate::pow::Work::from_be_bytes(work_min))
                .into_inner();
        let mut pool = super::BlockPool::default();
        let block = block_on(NETWORK.genesis(), 1, 0, 0, Vec::new());
        for result in [
            submit(&mut chain, &mut pool, &block),
            submit_branch(&mut chain, &mut pool, &[&block]),
        ] {
            assert_eq!(reject(result), "inconclusive");
        }
        assert_eq!(chain.connected_height(), 0);
        assert!(pool.blocks.is_empty());
    }

    #[test]
    fn the_pool_evicts_its_oldest_blocks() {
        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        let blocks = extend(&mut chain, &mut pool, super::POOL_BLOCKS_MAX + 2);
        assert_eq!(pool.blocks.len(), super::POOL_BLOCKS_MAX);
        assert!(pool.get(blocks[1].header.hash()).is_none());
        assert!(pool.get(blocks[2].header.hash()).is_some());
        let bytes: usize = pool.blocks.iter().map(|block| block.buffered_bytes()).sum();
        assert_eq!(pool.bytes, bytes);
        pool.remove(blocks[2].header.hash());
        let bytes: usize = pool.blocks.iter().map(|block| block.buffered_bytes()).sum();
        assert_eq!(pool.bytes, bytes);
        for block in &blocks {
            pool.remove(block.header.hash());
        }
        assert_eq!(pool.bytes, 0);

        let deep = block_on(NETWORK.genesis(), 1, 1, 0, Vec::new());
        assert_eq!(reject(submit(&mut chain, &mut pool, &deep)), "inconclusive");
    }

    #[test]
    fn the_pool_evicts_blocks_over_its_byte_bound() {
        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        let genesis = NETWORK.genesis();
        for tag in 0..40 {
            let base = crate::chain::MiningBase {
                network: NETWORK,
                height: std::num::NonZeroUsize::MIN,
                prev_hash: genesis.hash(),
                time: genesis.time + 1 + tag,
                time_min: genesis.time + 1,
                bits: genesis.bits,
                recent_times: crate::chain::RecentTimes::single(genesis.time),
            };
            let block = crate::mining::Template::new(base, vec![0x51; 990_000], Vec::new())
                .mine(super::support::sats(0), &mut 10_000)
                .unwrap();
            let result = submit(&mut chain, &mut pool, &block);
            assert_eq!(result.is_ok(), tag == 0);
        }
        assert!(pool.blocks.len() < 40);
        assert!(pool.bytes <= super::POOL_BYTES_MAX);
        assert!(pool.bytes + 1_000_000 > super::POOL_BYTES_MAX);
    }

    #[test]
    fn a_dropped_receiver_ends_the_submission() {
        let (submitter, submissions) = super::channel();
        drop(submissions);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for payload in [
            super::SubmissionPayload::Block(Vec::new()),
            super::SubmissionPayload::Branch(super::RawBranch::new(vec![Vec::new()]).unwrap()),
        ] {
            assert_eq!(runtime.block_on(submitter.submit(payload)), None);
        }
    }

    #[test]
    fn a_bad_signet_solution_has_the_reject_reason_of_core() {
        let error = crate::block::BlockError::SignetSolution(
            crate::signet::SolutionError::CommitmentMissing,
        );
        assert_eq!(
            super::body_reject(crate::block::CheckError::Invalid(error)),
            "bad-signet-blksig"
        );
    }

    #[test]
    fn submit_branch_commits_1000_regtest_blocks_in_at_most_two_syncs() {
        let storage = sim_storage();
        let mut chain = persistent_chain(&storage);
        let clock = clock();
        let mut base = chain.mining_base(clock);
        let mut raw_blocks = Vec::with_capacity(super::BRANCH_BLOCKS_MAX);
        let mut expected_hashes = Vec::with_capacity(super::BRANCH_BLOCKS_MAX);
        for _ in 0..super::BRANCH_BLOCKS_MAX {
            let mut tries = 10_000;
            let block = crate::mining::Template::new(base, vec![0x51], Vec::new())
                .mine(super::support::sats(0), &mut tries)
                .unwrap();
            expected_hashes.push(block.header.hash());
            base = base.advance_regtest(&block.header, clock);
            raw_blocks.push(crate::mining::encode_block(&block));
        }

        let ops_before = storage.disk().ops().len();
        let mut pool = super::BlockPool::default();
        let branch = super::RawBranch::new(raw_blocks).unwrap();
        let accepted = super::submit_branch(&mut chain, &mut pool, &branch, clock).unwrap();
        assert_eq!(accepted.fork_height, None);
        assert_eq!(accepted.connected.len(), super::BRANCH_BLOCKS_MAX);
        assert_eq!(chain.connected_height(), super::BRANCH_BLOCKS_MAX);
        assert_eq!(
            chain.snapshot().best_block_hash(),
            *expected_hashes.last().unwrap()
        );

        let disk = storage.disk();
        let new_ops = &disk.ops()[ops_before..];
        let header_syncs = new_ops
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    crate::storage::test_support::RecordedOp::Sync {
                        file: crate::storage::FileId::Headers
                    }
                )
            })
            .count();
        let superblock_syncs = new_ops
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    crate::storage::test_support::RecordedOp::Sync {
                        file: crate::storage::FileId::Superblock
                    }
                )
            })
            .count();
        let total_syncs = new_ops
            .iter()
            .filter(|op| matches!(op, crate::storage::test_support::RecordedOp::Sync { .. }))
            .count();
        assert_eq!(header_syncs, 1);
        assert_eq!(superblock_syncs, 1);
        assert_eq!(total_syncs, 2);
        drop(disk);

        chain.flush().unwrap();
        let reopened = persistent_chain(&crate::storage::test_support::SharedSimStorage::new(
            storage.disk().reboot(),
        ));
        assert_eq!(reopened.connected_height(), super::BRANCH_BLOCKS_MAX);
        assert_eq!(
            reopened.snapshot().best_block_hash(),
            *expected_hashes.last().unwrap()
        );
    }

    #[test]
    fn a_generated_branch_that_lost_a_reorganization_comes_back_with_more_work() {
        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        let ours_1 = block_on(NETWORK.genesis(), 1, 0, 0, Vec::new());
        let ours_2 = block_on(ours_1.header, 2, 0, 0, Vec::new());
        let ours_3 = block_on(ours_2.header, 3, 0, 0, Vec::new());
        let ours_4 = block_on(ours_3.header, 4, 0, 0, Vec::new());
        submit_branch(&mut chain, &mut pool, &[&ours_1, &ours_2]).unwrap();

        let theirs_1 = block_on(NETWORK.genesis(), 1, 1, 0, Vec::new());
        let theirs_2 = block_on(theirs_1.header, 2, 1, 0, Vec::new());
        let theirs_3 = block_on(theirs_2.header, 3, 1, 0, Vec::new());
        for block in [&theirs_1, &theirs_2] {
            assert_eq!(reject(submit(&mut chain, &mut pool, block)), "inconclusive");
        }
        let accepted = submit(&mut chain, &mut pool, &theirs_3).unwrap();
        assert_eq!(accepted.fork_height, Some(0));

        assert_eq!(reject(submit(&mut chain, &mut pool, &ours_2)), "duplicate");
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &ours_3)),
            "inconclusive"
        );
        let accepted = submit(&mut chain, &mut pool, &ours_4).unwrap();
        assert_eq!(accepted.fork_height, Some(0));
        assert_eq!(accepted.connected.len(), 4);
        assert_eq!(chain.snapshot().best_block_hash(), ours_4.header.hash());
    }

    #[test]
    fn submit_branch_rejections_commit_zero_blocks_and_reorg_over_unconnected_headers_reports_fork()
    {
        assert!(super::RawBranch::new(Vec::new()).is_none());

        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        let genesis = NETWORK.genesis();
        let b1 = block_on(genesis, 1, 0, 0, Vec::new());
        let b2 = block_on(b1.header, 2, 0, 0, Vec::new());
        let b3 = block_on(b2.header, 3, 0, 0, Vec::new());
        let overpaid = block_on(b1.header, 2, 1, 1, Vec::new());
        let before = chain.snapshot();
        for (blocks, expected) in [
            (&[&b2][..], "inconclusive"),
            (&[&b1, &b3][..], "prev-blk-not-found"),
            (&[&b1, &overpaid][..], "bad-cb-amount"),
        ] {
            assert_eq!(
                reject(submit_branch(&mut chain, &mut pool, blocks)),
                expected
            );
            assert_eq!(chain.snapshot(), before, "{expected}");
        }

        let unconnected_1 = block_on(genesis, 1, 2, 0, Vec::new());
        let unconnected_2 = block_on(unconnected_1.header, 2, 2, 0, Vec::new());
        chain
            .commit_branch(0, vec![unconnected_1.header, unconnected_2.header])
            .unwrap();
        assert_eq!(chain.connected_height(), 0);
        assert_eq!(chain.snapshot().tip().height(), 2);
        for (blocks, expected) in [
            (&[&unconnected_1][..], "duplicate"),
            (&[&b1, &b2][..], "inconclusive"),
        ] {
            assert_eq!(
                reject(submit_branch(&mut chain, &mut pool, blocks)),
                expected
            );
            assert_eq!(chain.connected_height(), 0);
            assert_eq!(chain.snapshot().tip().hash(), unconnected_2.header.hash());
        }
        assert!(pool.blocks.is_empty());

        let accepted = submit_branch(&mut chain, &mut pool, &[&b1, &b2, &b3]).unwrap();
        assert_eq!(accepted.fork_height, Some(0));
        assert_eq!(accepted.connected.len(), 3);
        assert_eq!(chain.connected_height(), 3);
        assert_eq!(chain.snapshot().best_block_hash(), b3.header.hash());
        assert_eq!(pool.blocks.len(), 3);
    }

    #[test]
    fn pooled_trial_connect_evicts_invalid_tails_for_all_index_orderings() {
        let genesis = NETWORK.genesis();

        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        let b1 = block_on(genesis, 1, 0, 0, Vec::new());
        let b2_overpaid = block_on(b1.header, 2, 0, 1, Vec::new());
        let b3_after = block_on(b2_overpaid.header, 3, 0, 0, Vec::new());
        chain
            .commit_branch(0, vec![b1.header, b2_overpaid.header, b3_after.header])
            .unwrap();
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &b2_overpaid)),
            "inconclusive"
        );
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &b3_after)),
            "inconclusive"
        );
        assert!(pool.get(b2_overpaid.header.hash()).is_some());
        assert!(pool.get(b3_after.header.hash()).is_some());

        let accepted = submit(&mut chain, &mut pool, &b1).unwrap();
        assert_eq!(accepted.connected.len(), 1);
        assert_eq!(chain.connected_height(), 1);
        assert!(pool.get(b1.header.hash()).is_some());
        assert!(pool.get(b2_overpaid.header.hash()).is_none());
        assert!(pool.get(b3_after.header.hash()).is_none());

        assert_eq!(
            reject(submit(&mut chain, &mut pool, &b3_after)),
            "inconclusive"
        );
        assert!(pool.get(b3_after.header.hash()).is_some());
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &b2_overpaid)),
            "bad-cb-amount"
        );
        assert_eq!(chain.connected_height(), 1);
        assert!(pool.get(b2_overpaid.header.hash()).is_none());
        assert!(pool.get(b3_after.header.hash()).is_none());

        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        let h1 = block_on(genesis, 1, 0, 0, Vec::new());
        let h2 = block_on(h1.header, 2, 0, 0, Vec::new());
        chain.commit_branch(0, vec![h1.header, h2.header]).unwrap();
        let k1_overpaid = block_on(genesis, 1, 1, 1, Vec::new());
        let k2_valid = block_on(k1_overpaid.header, 2, 1, 0, Vec::new());
        let k3_valid = block_on(k2_valid.header, 3, 1, 0, Vec::new());
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &k1_overpaid)),
            "inconclusive"
        );
        assert!(pool.get(k1_overpaid.header.hash()).is_some());
        chain
            .commit_branch(
                0,
                vec![k1_overpaid.header, k2_valid.header, k3_valid.header],
            )
            .unwrap();
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &k3_valid)),
            "inconclusive"
        );
        assert!(pool.get(k3_valid.header.hash()).is_some());
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &k2_valid)),
            "inconclusive"
        );
        assert_eq!(chain.connected_height(), 0);
        assert!(pool.get(k1_overpaid.header.hash()).is_none());
        assert!(pool.get(k2_valid.header.hash()).is_none());
        assert!(pool.get(k3_valid.header.hash()).is_none());

        let mut chain = memory_chain();
        let mut pool = super::BlockPool::default();
        extend(&mut chain, &mut pool, 1);
        let fork1_overpaid = block_on(genesis, 1, 2, 1, Vec::new());
        let fork2_valid = block_on(fork1_overpaid.header, 2, 2, 0, Vec::new());
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &fork1_overpaid)),
            "inconclusive"
        );
        assert!(pool.get(fork1_overpaid.header.hash()).is_some());
        assert_eq!(
            reject(submit(&mut chain, &mut pool, &fork2_valid)),
            "inconclusive"
        );
        assert_eq!(chain.connected_height(), 1);
        assert!(pool.get(fork1_overpaid.header.hash()).is_none());
        assert!(pool.get(fork2_valid.header.hash()).is_none());
    }
}

type Coin = crate::mempool::Coin;
type Resolved<'a> = crate::transaction::ResolvedInputs<'a, &'a Coin>;

const BELOW_MEMPOOL_MIN_FEE: &str = "mempool min fee not met";

const BELOW_MIN_RELAY_FEE: &str = "min relay fee not met";

const REPLACEMENT_FEE_TOO_LOW: &str = "insufficient fee";

const POLICY_SCRIPT: &str = "mempool-script-verify-flag-failed";

const CONSENSUS_SCRIPT: &str = "block-script-verify-flag-failed";

macro_rules! rules {
    ($($rule:ident = $name:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Rule {
            $($rule,)*
        }

        impl Rule {
            const ALL: &[Rule] = &[$(Rule::$rule),*];

            pub(crate) fn name(self) -> &'static str {
                match self {
                    $(Rule::$rule => $name,)*
                }
            }
        }
    };
}

rules! {
    InputsEmpty = "bad-txns-vin-empty",
    OutputsEmpty = "bad-txns-vout-empty",
    BaseSizeTooLarge = "bad-txns-oversize",
    OutputNegative = "bad-txns-vout-negative",
    OutputTooLarge = "bad-txns-vout-toolarge",
    OutputsTotalTooLarge = "bad-txns-txouttotal-toolarge",
    DuplicateInputs = "bad-txns-inputs-duplicate",
    CoinbaseScriptSize = "bad-cb-length",
    NullOutPoint = "bad-txns-prevout-null",
    Coinbase = "coinbase",
    Version = "version",
    TxSize = "tx-size",
    ScriptSigSize = "scriptsig-size",
    ScriptSigNotPushOnly = "scriptsig-not-pushonly",
    ScriptPubKey = "scriptpubkey",
    Dust = "dust",
    TxSizeSmall = "tx-size-small",
    NonFinal = "non-final",
    Known = "txn-already-in-mempool",
    KnownWithOtherWitness = "txn-same-nonwitness-data-in-mempool",
    Conflict = "bip125-replacement-disallowed",
    Confirmed = "txn-already-known",
    MissingInputs = "bad-txns-inputs-missingorspent",
    NonFinalSequence = "non-BIP68-final",
    PrematureCoinbaseSpend = "bad-txns-premature-spend-of-coinbase",
    InputValuesOutOfRange = "bad-txns-inputvalues-outofrange",
    InputsBelowOutputs = "bad-txns-in-belowout",
    NonStandardInputs = "bad-txns-nonstandard-inputs",
    NonStandardWitness = "bad-witness-nonstandard",
    SigOpsCostTooHigh = "bad-txns-too-many-sigops",
    TooManyReplacements = "too many potential replacements",
    SpendsConflict = "bad-txns-spends-conflicting-tx",
    ClusterTooLarge = "too-large-cluster",
    DiagramNotBetter = "replacement-failed",
    MempoolFull = "mempool full",
    TrucTxSize = "TRUC-tx-too-large",
    TrucChildTxSize = "TRUC-child-too-large",
    TrucNonTrucParent = "TRUC-non-truc-parent",
    NonTrucTrucParent = "non-TRUC-truc-parent",
    TrucAncestorLimit = "TRUC-ancestor-limit",
    TrucDescendantLimit = "TRUC-descendant-limit",
    EphemeralDustFee = "tx with dust output must be 0-fee",
    MissingEphemeralSpends = "missing-ephemeral-spends",
}

impl From<crate::mempool::InvalidTransaction> for Rule {
    fn from(invalid: crate::mempool::InvalidTransaction) -> Rule {
        use crate::transaction::TransactionError;
        match invalid {
            crate::mempool::InvalidTransaction::Coinbase => Rule::Coinbase,
            crate::mempool::InvalidTransaction::Transaction(error) => match error {
                TransactionError::InputsEmpty => Rule::InputsEmpty,
                TransactionError::OutputsEmpty => Rule::OutputsEmpty,
                TransactionError::BaseSizeTooLarge => Rule::BaseSizeTooLarge,
                TransactionError::WeightTooLarge => Rule::TxSize,
                TransactionError::OutputNegative => Rule::OutputNegative,
                TransactionError::OutputTooLarge => Rule::OutputTooLarge,
                TransactionError::OutputsTotalTooLarge => Rule::OutputsTotalTooLarge,
                TransactionError::DuplicateInputs => Rule::DuplicateInputs,
                TransactionError::CoinbaseScriptSize => Rule::CoinbaseScriptSize,
                TransactionError::NullOutPoint => Rule::NullOutPoint,
            },
        }
    }
}

impl From<crate::policy::Reject> for Rule {
    fn from(reject: crate::policy::Reject) -> Rule {
        match reject {
            crate::policy::Reject::Version => Rule::Version,
            crate::policy::Reject::TxSize => Rule::TxSize,
            crate::policy::Reject::ScriptSigSize => Rule::ScriptSigSize,
            crate::policy::Reject::ScriptSigNotPushOnly => Rule::ScriptSigNotPushOnly,
            crate::policy::Reject::ScriptPubKey => Rule::ScriptPubKey,
            crate::policy::Reject::Dust => Rule::Dust,
            crate::policy::Reject::TxSizeSmall => Rule::TxSizeSmall,
            crate::policy::Reject::NonStandardInputs => Rule::NonStandardInputs,
            crate::policy::Reject::NonStandardWitness => Rule::NonStandardWitness,
            crate::policy::Reject::SigOpsCostTooHigh => Rule::SigOpsCostTooHigh,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RejectDetail {
    BelowMempoolMinFee {
        fee: crate::transaction::Amount,
        fee_sats_min: u64,
    },
    BelowMinRelayFee {
        fee: crate::transaction::Amount,
        fee_sats_min: u64,
    },
    ReplacementFeeTooLow {
        fee: crate::transaction::Amount,
        replaced_fee_sats: i64,
        additional_fee_sats_min: u64,
    },
}

impl RejectDetail {
    const fn name(self) -> &'static str {
        match self {
            RejectDetail::BelowMempoolMinFee { .. } => BELOW_MEMPOOL_MIN_FEE,
            RejectDetail::BelowMinRelayFee { .. } => BELOW_MIN_RELAY_FEE,
            RejectDetail::ReplacementFeeTooLow { .. } => REPLACEMENT_FEE_TOO_LOW,
        }
    }
}

impl std::fmt::Display for RejectDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RejectDetail::BelowMempoolMinFee { fee, fee_sats_min }
            | RejectDetail::BelowMinRelayFee { fee, fee_sats_min } => {
                write!(f, "{} < {fee_sats_min}", fee.satoshis())
            }
            RejectDetail::ReplacementFeeTooLow {
                fee,
                replaced_fee_sats,
                additional_fee_sats_min,
            } => write!(
                f,
                "{} < {replaced_fee_sats} + {additional_fee_sats_min}",
                fee.satoshis()
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reject {
    Rule(Rule),
    Detailed(RejectDetail),
    PolicyScript(crate::script::ScriptError),
    ConsensusScript(crate::script::ScriptError),
}

impl Reject {
    pub(crate) fn reason(self) -> String {
        match self {
            Reject::Detailed(detail) => String::from(detail.name()),
            Reject::Rule(_) | Reject::PolicyScript(_) | Reject::ConsensusScript(_) => {
                self.to_string()
            }
        }
    }
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reject::Rule(rule) => f.write_str(rule.name()),
            Reject::Detailed(detail) => write!(f, "{}, {detail}", detail.name()),
            Reject::PolicyScript(error) => write!(f, "{POLICY_SCRIPT} ({error})"),
            Reject::ConsensusScript(error) => write!(f, "{CONSENSUS_SCRIPT} ({error})"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rejects {
    rules: [u64; Rule::ALL.len()],
    below_mempool_min_fee: u64,
    below_min_relay_fee: u64,
    replacement_fee_too_low: u64,
    policy_script: u64,
    consensus_script: u64,
}

impl Rejects {
    pub(crate) const NONE: Rejects = Rejects {
        rules: [0; Rule::ALL.len()],
        below_mempool_min_fee: 0,
        below_min_relay_fee: 0,
        replacement_fee_too_low: 0,
        policy_script: 0,
        consensus_script: 0,
    };

    pub(crate) fn count(&mut self, reject: Reject) {
        let count = match reject {
            Reject::Rule(rule) => &mut self.rules[rule as usize],
            Reject::Detailed(detail) => match detail {
                RejectDetail::BelowMempoolMinFee { .. } => &mut self.below_mempool_min_fee,
                RejectDetail::BelowMinRelayFee { .. } => &mut self.below_min_relay_fee,
                RejectDetail::ReplacementFeeTooLow { .. } => &mut self.replacement_fee_too_low,
            },
            Reject::PolicyScript(_) => &mut self.policy_script,
            Reject::ConsensusScript(_) => &mut self.consensus_script,
        };
        *count = count.saturating_add(1);
    }

    pub(crate) fn by_reason(&self) -> impl Iterator<Item = (&'static str, u64)> {
        Rule::ALL
            .iter()
            .map(|rule| rule.name())
            .zip(self.rules)
            .chain([
                (BELOW_MEMPOOL_MIN_FEE, self.below_mempool_min_fee),
                (BELOW_MIN_RELAY_FEE, self.below_min_relay_fee),
                (REPLACEMENT_FEE_TOO_LOW, self.replacement_fee_too_low),
                (POLICY_SCRIPT, self.policy_script),
                (CONSENSUS_SCRIPT, self.consensus_script),
            ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Storage(crate::storage::StorageError),
    Mempool(crate::mempool::Error),
}

impl Fault {
    pub(crate) const fn kind(self) -> &'static str {
        match self {
            Fault::Storage(_) => "storage",
            Fault::Mempool(_) => "mempool",
        }
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fault::Storage(error) => write!(f, "{error}"),
            Fault::Mempool(error) => write!(f, "{error}"),
        }
    }
}

impl From<crate::storage::StorageError> for Fault {
    fn from(error: crate::storage::StorageError) -> Fault {
        Fault::Storage(error)
    }
}

impl From<crate::mempool::Error> for Fault {
    fn from(error: crate::mempool::Error) -> Fault {
        Fault::Mempool(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Reject(Reject),
    Fault(Fault),
}

impl From<Rule> for Error {
    fn from(rule: Rule) -> Error {
        Error::Reject(Reject::Rule(rule))
    }
}

impl From<RejectDetail> for Error {
    fn from(detail: RejectDetail) -> Error {
        Error::Reject(Reject::Detailed(detail))
    }
}

impl From<Reject> for Error {
    fn from(reject: Reject) -> Error {
        Error::Reject(reject)
    }
}

impl From<crate::storage::StorageError> for Error {
    fn from(error: crate::storage::StorageError) -> Error {
        Error::Fault(error.into())
    }
}

impl From<crate::mempool::Error> for Error {
    fn from(error: crate::mempool::Error) -> Error {
        Error::Fault(error.into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NextBlock {
    height: std::num::NonZeroUsize,
    prev_median_time_past: u32,
}

impl NextBlock {
    fn on(chain: &crate::chain::ChainInner) -> NextBlock {
        let tip_height = chain.connected_height();
        NextBlock {
            height: std::num::NonZeroUsize::MIN.saturating_add(tip_height),
            prev_median_time_past: chain.median_time_past(tip_height),
        }
    }

    fn coin_height(self, coin: &Coin) -> usize {
        const { assert!(usize::BITS >= u32::BITS) };
        match coin {
            Coin::Unconfirmed(_) => self.height.get(),
            Coin::Confirmed(coin) => {
                let height = coin.height().get() as usize;
                assert!(height < self.height.get());
                height
            }
        }
    }

    fn is_final(self, transaction: &crate::transaction::CheckedRegularTransaction) -> bool {
        transaction.is_final(self.height.get(), self.prev_median_time_past)
    }

    fn satisfies(self, lock_points: crate::mempool::LockPoints) -> bool {
        self.height.get() >= lock_points.height_min
            && u64::from(self.prev_median_time_past) >= lock_points.median_time_past_min
    }
}

fn is_coinbase(coin: &Coin) -> bool {
    match coin {
        Coin::Unconfirmed(_) => false,
        Coin::Confirmed(coin) => coin.is_coinbase(),
    }
}

fn lock_points(
    chain: &crate::chain::ChainInner,
    next: NextBlock,
    resolved: &Resolved<'_>,
) -> crate::mempool::LockPoints {
    let mut points = crate::mempool::LockPoints {
        height_min: 0,
        median_time_past_min: 0,
        highest_input: None,
    };
    if resolved.transaction().version() < 2 {
        return points;
    }
    let mut highest = None;
    for (input, coin) in resolved.pairs() {
        let height = next.coin_height(coin);
        match input.relative_lock_time() {
            crate::transaction::RelativeLockTime::Disabled => continue,
            crate::transaction::RelativeLockTime::Blocks(blocks) => {
                points.height_min = points.height_min.max(height + usize::from(blocks));
            }
            crate::transaction::RelativeLockTime::Seconds(seconds) => {
                let coin_time = u64::from(chain.median_time_past(height - 1));
                points.median_time_past_min = points.median_time_past_min.max(coin_time + seconds);
            }
        }
        if let Coin::Confirmed(_) = coin {
            highest = highest.max(Some(height));
        }
    }
    points.highest_input = highest.map(|height| crate::mempool::InputBlock {
        height,
        hash: chain.header_hash_at(height),
    });
    points
}

fn fee(next: NextBlock, resolved: &Resolved<'_>) -> Result<crate::transaction::Amount, Rule> {
    let mut value_in = crate::transaction::Amount::ZERO;
    for (_, coin) in resolved.pairs() {
        if is_coinbase(coin)
            && next.height.get() - next.coin_height(coin) < crate::utxo::COINBASE_MATURITY_BLOCKS
        {
            return Err(Rule::PrematureCoinbaseSpend);
        }
        value_in = value_in
            .checked_add(coin.output().value())
            .ok_or(Rule::InputValuesOutOfRange)?;
    }
    value_in
        .checked_sub(resolved.transaction().value_out())
        .ok_or(Rule::InputsBelowOutputs)
}

fn check_fee(
    fee: crate::transaction::Amount,
    virtual_size: usize,
    mempool_min_sat_per_kvb: u64,
) -> Result<(), RejectDetail> {
    let fee_sats = u64::try_from(fee.satoshis()).unwrap_or(0);
    let fee_sats_min = crate::policy::fee_at_rate(mempool_min_sat_per_kvb, virtual_size);
    if fee_sats < fee_sats_min {
        return Err(RejectDetail::BelowMempoolMinFee { fee, fee_sats_min });
    }
    let fee_sats_min = crate::policy::min_relay_fee(virtual_size);
    if fee_sats < fee_sats_min {
        return Err(RejectDetail::BelowMinRelayFee { fee, fee_sats_min });
    }
    Ok(())
}

fn is_confirmed(
    chain: &crate::chain::ChainInner,
    transaction: &crate::transaction::CheckedRegularTransaction,
) -> bool {
    (0..).zip(transaction.outputs().iter()).any(|(vout, _)| {
        chain.has_nursery_coin(crate::transaction::NonNullOutPoint::from_txid_vout(
            transaction.txid(),
            vout,
        ))
    })
}

fn has_confirmed_output(
    chain: &crate::chain::ChainInner,
    txid: crate::mempool::Hash,
    outputs_count: usize,
) -> Result<bool, crate::storage::StorageError> {
    for (vout, _) in (0..).zip(0..outputs_count) {
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
        if chain.coins(&[outpoint])?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScriptCheckFlags {
    standard: crate::script::ScriptFlags,
    consensus: crate::script::ScriptFlags,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScriptPasses {
    StandardOnly,
    StandardAndConsensus,
}

fn enqueue_script_pass(
    session: &mut crate::script_pool::ScriptSession<'_>,
    transaction: &std::sync::Arc<[crate::transaction::CheckedRegularTransaction; 1]>,
    coins: &[Coin],
    flags: crate::script::ScriptFlags,
) {
    let [checked] = &**transaction;
    assert_eq!(coins.len(), checked.inputs_count().get());
    let mut coins = coins.iter();
    let resolved = checked
        .resolve_inputs(|_| coins.next())
        .expect("one coin per transaction input");
    assert!(coins.next().is_none());
    let transactions = std::sync::Arc::<[_; 1]>::clone(transaction);
    let mut batch = session.begin_block(transactions, flags);
    batch.enqueue(0, resolved, Coin::output);
    batch.submit();
}

fn check_scripts_with_flags(
    pool: &mut crate::script_pool::ScriptPool,
    flags: ScriptCheckFlags,
    transaction: &std::sync::Arc<[crate::transaction::CheckedRegularTransaction; 1]>,
    coins: &[Coin],
) -> Result<ScriptPasses, Reject> {
    let mut session = pool.begin_session();
    enqueue_script_pass(&mut session, transaction, coins, flags.standard);
    let passes = if flags.standard.contains(flags.consensus) {
        ScriptPasses::StandardOnly
    } else {
        enqueue_script_pass(&mut session, transaction, coins, flags.consensus);
        ScriptPasses::StandardAndConsensus
    };
    session
        .finish()
        .map(|()| passes)
        .map_err(|failure| match failure.block_index {
            0 => Reject::PolicyScript(failure.error),
            index => {
                assert_eq!(passes, ScriptPasses::StandardAndConsensus);
                assert_eq!(index, 1);
                Reject::ConsensusScript(failure.error)
            }
        })
}

fn check_scripts(
    chain: &mut crate::chain::ChainInner,
    next: NextBlock,
    transaction: &std::sync::Arc<[crate::transaction::CheckedRegularTransaction; 1]>,
    coins: &[Coin],
) -> Result<(), Reject> {
    let consensus = crate::chainparams::next_script_flags(chain.network(), next.height);
    check_scripts_with_flags(
        chain.script_pool(),
        ScriptCheckFlags {
            standard: crate::script::ScriptFlags::STANDARD,
            consensus,
        },
        transaction,
        coins,
    )?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FeeFloor {
    Enforced,
    Bypassed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Replacement {
    Allowed,
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EphemeralDust {
    Disallowed,
    AllowedInPackage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StageRules {
    fee_floor: FeeFloor,
    replacement: Replacement,
    ephemeral_dust: EphemeralDust,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Staged {
    tested: Tested,
    ephemeral_dust: Option<crate::transaction::OutPoint>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tested {
    pub(crate) fee: crate::transaction::Amount,
    pub(crate) virtual_size: usize,
}

impl Tested {
    pub(crate) fn sat_per_kvb(self) -> u64 {
        crate::mempool::sat_per_kvb(self.fee, self.virtual_size)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendError {
    Accept(Error),
    Confirmed,
    FeeTooHigh {
        tested: Tested,
        sat_per_kvb_max: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    Accepted,
    AlreadyInMempool,
}

pub(crate) fn exceeds_fee_rate(
    fee: crate::transaction::Amount,
    virtual_size: usize,
    sat_per_kvb_max: u64,
) -> bool {
    let fee_max = crate::policy::fee_at_rate(sat_per_kvb_max, virtual_size);
    let fee = u64::try_from(fee.satoshis()).unwrap_or(0);
    fee_max > 0 && fee > fee_max
}

fn check_unknown(
    changes: &crate::mempool::ChangeSet<'_>,
    transaction: &crate::mempool::UnconfirmedTransaction,
) -> Result<(), Rule> {
    if changes.has_wtxid(transaction.wtxid()) {
        return Err(Rule::Known);
    }
    if changes.has_txid(transaction.txid()) {
        return Err(Rule::KnownWithOtherWitness);
    }
    Ok(())
}

pub(crate) fn find_coins(
    unconfirmed: impl Fn(crate::transaction::NonNullOutPoint) -> crate::mempool::UnconfirmedCoin,
    chain: &crate::chain::ChainInner,
    transaction: &crate::transaction::CheckedRegularTransaction,
) -> Result<Option<Vec<Coin>>, crate::storage::StorageError> {
    let mut slots = Vec::with_capacity(transaction.inputs_count().get());
    let mut confirmed_outpoints = Vec::new();
    for input in transaction.inputs() {
        let outpoint = input.previous_output();
        match unconfirmed(outpoint) {
            crate::mempool::UnconfirmedCoin::Found(output) => slots.push(Some(output)),
            crate::mempool::UnconfirmedCoin::Missing => return Ok(None),
            crate::mempool::UnconfirmedCoin::NotInMempool => {
                slots.push(None);
                confirmed_outpoints.push(outpoint);
            }
        }
    }
    assert_eq!(slots.len(), transaction.inputs_count().get());
    let Some(confirmed) = chain.coins(&confirmed_outpoints)? else {
        return Ok(None);
    };
    assert_eq!(confirmed.len(), confirmed_outpoints.len());
    let mut confirmed = confirmed.into_iter();
    let coins = slots
        .into_iter()
        .map(|slot| match slot {
            Some(output) => Coin::Unconfirmed(output),
            None => Coin::Confirmed(confirmed.next().expect("one coin per confirmed outpoint")),
        })
        .collect();
    assert!(confirmed.next().is_none());
    Ok(Some(coins))
}

fn replace_conflicts(
    changes: &mut crate::mempool::ChangeSet<'_>,
    conflicts: &[crate::mempool::Hash],
    tested: Tested,
) -> Result<(), Error> {
    let replaced = match changes.conflict_totals(conflicts)? {
        crate::mempool::ConflictTotals::TooManyClusters => {
            return Err(Rule::TooManyReplacements.into());
        }
        crate::mempool::ConflictTotals::Replaced(replaced) => replaced,
    };
    let relay_fee = crate::policy::fee_at_rate(
        crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB,
        tested.virtual_size,
    );
    let additional = tested.fee.satoshis().saturating_sub(replaced.fee_sats);
    if u64::try_from(additional).is_ok_and(|additional| additional >= relay_fee) {
        for &txid in conflicts {
            changes.remove(txid)?;
        }
        return Ok(());
    }
    Err(RejectDetail::ReplacementFeeTooLow {
        fee: tested.fee,
        replaced_fee_sats: replaced.fee_sats,
        additional_fee_sats_min: relay_fee,
    }
    .into())
}

fn stage(
    changes: &mut crate::mempool::ChangeSet<'_>,
    entry: crate::mempool::Entry,
    conflicts: &[crate::mempool::Hash],
    tested: Tested,
) -> Result<(), Error> {
    if !conflicts.is_empty() {
        replace_conflicts(changes, conflicts, tested)?;
    }
    changes.add(entry).map_err(|error| match error {
        crate::mempool::Error::ParentRemoved => Rule::SpendsConflict.into(),
        error => Error::from(error),
    })?;
    if changes.is_oversized() {
        return Err(Rule::ClusterTooLarge.into());
    }
    if !conflicts.is_empty() && !changes.improves_diagram()? {
        return Err(Rule::DiagramNotBetter.into());
    }
    Ok(())
}

fn pre_check_ephemeral(
    transaction: &crate::transaction::CheckedRegularTransaction,
    fee: crate::transaction::Amount,
    ephemeral_dust: EphemeralDust,
) -> Result<Option<crate::transaction::OutPoint>, Rule> {
    let mut dust = crate::policy::dust_outputs(transaction);
    let Some(vout) = dust.next() else {
        return Ok(None);
    };
    assert!(dust.next().is_none());
    if fee != crate::transaction::Amount::ZERO {
        return Err(Rule::EphemeralDustFee);
    }
    if ephemeral_dust == EphemeralDust::Disallowed {
        return Err(Rule::MissingEphemeralSpends);
    }
    Ok(Some(crate::transaction::OutPoint {
        txid: transaction.txid(),
        vout,
    }))
}

fn check_truc(
    changes: &crate::mempool::ChangeSet<'_>,
    transaction: &crate::mempool::UnconfirmedTransaction,
    virtual_size: usize,
    replacement: Replacement,
    conflicts: &mut Vec<crate::mempool::Hash>,
) -> Result<(), Rule> {
    let parents = changes.unconfirmed_parents(transaction);
    if transaction.checked().version() != crate::policy::TRUC_VERSION {
        if parents
            .iter()
            .any(|parent| parent.transaction.checked().version() == crate::policy::TRUC_VERSION)
        {
            return Err(Rule::NonTrucTrucParent);
        }
        return Ok(());
    }
    if virtual_size > crate::policy::TRUC_MAX_VSIZE {
        return Err(Rule::TrucTxSize);
    }
    if parents
        .iter()
        .any(|parent| parent.transaction.checked().version() != crate::policy::TRUC_VERSION)
    {
        return Err(Rule::TrucNonTrucParent);
    }
    match parents.as_slice() {
        [] => Ok(()),
        [parent] => {
            let parent_txid = parent.transaction.txid();
            if changes.ancestor_count(parent_txid) >= crate::policy::TRUC_ANCESTOR_LIMIT {
                return Err(Rule::TrucAncestorLimit);
            }
            if virtual_size > crate::policy::TRUC_CHILD_MAX_VSIZE {
                return Err(Rule::TrucChildTxSize);
            }
            let siblings: Vec<crate::mempool::Hash> = changes
                .unconfirmed_children(parent_txid)
                .into_iter()
                .map(|child| child.transaction.txid())
                .filter(|txid| !conflicts.contains(txid))
                .collect();
            match siblings.as_slice() {
                [] => Ok(()),
                [sibling]
                    if replacement == Replacement::Allowed
                        && changes.is_committed(*sibling)
                        && changes.descendant_count(*sibling)
                            < crate::policy::TRUC_DESCENDANT_LIMIT =>
                {
                    conflicts.push(*sibling);
                    Ok(())
                }
                _ => Err(Rule::TrucDescendantLimit),
            }
        }
        [_, _, ..] => Err(Rule::TrucAncestorLimit),
    }
}

fn check_and_stage(
    changes: &mut crate::mempool::ChangeSet<'_>,
    chain: &mut crate::chain::ChainInner,
    transaction: crate::transaction::Transaction,
    entry_time: u64,
    now: u64,
    rules: StageRules,
) -> Result<Staged, Error> {
    let standard = crate::policy::check_transaction(&transaction);
    let transaction =
        crate::mempool::UnconfirmedTransaction::new(transaction).map_err(Rule::from)?;
    standard.map_err(Rule::from)?;
    let next = NextBlock::on(chain);
    if !next.is_final(transaction.checked()) {
        return Err(Rule::NonFinal.into());
    }
    check_unknown(changes, &transaction)?;
    let mut conflicts = changes.conflicts(&transaction);
    if rules.replacement == Replacement::Refused && !conflicts.is_empty() {
        return Err(Rule::Conflict.into());
    }

    let unconfirmed = |outpoint| changes.unconfirmed_coin(outpoint);
    let Some(coins) = find_coins(unconfirmed, chain, transaction.checked())? else {
        return Err(if is_confirmed(chain, transaction.checked()) {
            Rule::Confirmed.into()
        } else {
            Rule::MissingInputs.into()
        });
    };
    let resolved = resolve(transaction.checked(), &coins);
    let lock_points = lock_points(chain, next, &resolved);
    if !next.satisfies(lock_points) {
        return Err(Rule::NonFinalSequence.into());
    }
    let fee = fee(next, &resolved)?;
    crate::policy::check_inputs(&resolved, |coin| coin.output()).map_err(Rule::from)?;
    let sigops_cost = crate::policy::sigops_cost(&resolved, |coin| coin.output());
    crate::policy::check_sigops_cost(sigops_cost).map_err(Rule::from)?;

    let entry = crate::mempool::Entry {
        transaction,
        fee,
        sigops_cost,
        time: entry_time,
        height: next.height.get() - 1,
        spends_coinbase: coins.iter().any(is_coinbase),
        lock_points,
    };
    let tested = Tested {
        fee,
        virtual_size: entry.virtual_size(),
    };
    let dust_outpoint =
        pre_check_ephemeral(entry.transaction.checked(), fee, rules.ephemeral_dust)?;
    if rules.fee_floor == FeeFloor::Enforced && dust_outpoint.is_none() {
        check_fee(fee, tested.virtual_size, changes.min_fee_rate(now))?;
    }
    check_truc(
        changes,
        &entry.transaction,
        tested.virtual_size,
        rules.replacement,
        &mut conflicts,
    )?;
    let transaction = entry.transaction.checked_arc();
    stage(changes, entry, &conflicts, tested)?;
    check_scripts(chain, next, &transaction, &coins)?;
    Ok(Staged {
        tested,
        ephemeral_dust: dust_outpoint,
    })
}

fn resolve<'a>(
    transaction: &'a crate::transaction::CheckedRegularTransaction,
    coins: &'a [Coin],
) -> Resolved<'a> {
    let mut found = coins.iter();
    let resolved = transaction
        .resolve_inputs(|_| found.next())
        .expect("one coin per transaction input");
    assert!(found.next().is_none());
    resolved
}

impl crate::mempool::Mempool {
    pub(crate) fn accept(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: crate::transaction::Transaction,
        now: u64,
    ) -> Result<(), Error> {
        let txid = transaction.txid();
        let result = self.check_and_add(chain, transaction, now, now, FeeFloor::Enforced);
        match result {
            Ok(()) => {
                if chain.is_current(now) {
                    self.track_fee(txid);
                }
                self.count_accept();
            }
            Err(Error::Reject(reject)) => self.count_reject(reject),
            Err(Error::Fault(_)) => self.count_accept_error(),
        }
        result
    }

    fn check_and_add(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: crate::transaction::Transaction,
        entry_time: u64,
        now: u64,
        fee_floor: FeeFloor,
    ) -> Result<(), Error> {
        let txid = transaction.txid();
        let mut changes = self.change_set()?;
        let rules = StageRules {
            fee_floor,
            replacement: Replacement::Allowed,
            ephemeral_dust: EphemeralDust::Disallowed,
        };
        check_and_stage(&mut changes, chain, transaction, entry_time, now, rules)?;
        changes.commit(now)?;
        if self.get(txid).is_none() {
            return Err(Rule::MempoolFull.into());
        }
        Ok(())
    }

    pub(crate) fn reload<E>(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        entries: Vec<crate::mempool_persist::SavedEntry>,
        now: u64,
        mut on_entry: impl FnMut() -> Result<(), E>,
    ) -> Result<(), crate::chain::OpenProgressError<E>> {
        let cutoff = now.saturating_sub(crate::mempool::EXPIRY_SECS);
        for saved in entries {
            on_entry().map_err(crate::chain::OpenProgressError::Progress)?;
            if saved.time < cutoff {
                continue;
            }
            let txid = saved.transaction.txid();
            match self.check_and_add(
                chain,
                saved.transaction,
                saved.time,
                now,
                FeeFloor::Enforced,
            ) {
                Ok(()) => {
                    if saved.unbroadcast {
                        self.mark_unbroadcast(txid);
                    }
                }
                Err(Error::Reject(_)) => {}
                Err(Error::Fault(Fault::Mempool(_))) => self.count_accept_error(),
                Err(Error::Fault(Fault::Storage(error))) => {
                    return Err(crate::storage::OpenError::Io(error).into());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn test_accept(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transactions: Vec<crate::transaction::Transaction>,
        now: u64,
    ) -> Result<Vec<Result<Tested, Reject>>, Fault> {
        assert!(!transactions.is_empty());
        let (replacement, ephemeral_dust) = if transactions.len() == 1 {
            (Replacement::Allowed, EphemeralDust::Disallowed)
        } else {
            (Replacement::Refused, EphemeralDust::AllowedInPackage)
        };
        let rules = StageRules {
            fee_floor: FeeFloor::Enforced,
            replacement,
            ephemeral_dust,
        };
        let mut results = Vec::with_capacity(transactions.len());
        let mut unspent_dust = std::collections::BTreeMap::new();
        let mut ephemeral_fee = crate::transaction::Amount::ZERO;
        let mut ephemeral_vsize: usize = 0;
        let mut changes = self.change_set()?;
        for (index, transaction) in transactions.into_iter().enumerate() {
            let spent_inputs: Vec<crate::transaction::OutPoint> = transaction
                .inputs()
                .iter()
                .map(|input| input.previous_output)
                .collect();
            let staged = check_and_stage(&mut changes, chain, transaction, now, now, rules);
            match staged {
                Ok(staged) => {
                    let mut touches_ephemeral = false;
                    for outpoint in spent_inputs {
                        if unspent_dust.remove(&outpoint).is_some() {
                            touches_ephemeral = true;
                        }
                    }
                    if let Some(dust) = staged.ephemeral_dust {
                        unspent_dust.insert(dust, index);
                        touches_ephemeral = true;
                    }
                    if touches_ephemeral {
                        ephemeral_fee = ephemeral_fee
                            .checked_add(staged.tested.fee)
                            .unwrap_or(ephemeral_fee);
                        ephemeral_vsize =
                            ephemeral_vsize.saturating_add(staged.tested.virtual_size);
                    }
                    results.push(Ok(staged.tested));
                }
                Err(Error::Reject(reject)) => {
                    results.push(Err(reject));
                    return Ok(results);
                }
                Err(Error::Fault(fault)) => return Err(fault),
            }
        }
        if let Some(&first_unspent) = unspent_dust.values().min() {
            results.truncate(first_unspent + 1);
            results[first_unspent] = Err(Reject::Rule(Rule::MissingEphemeralSpends));
            return Ok(results);
        }
        if ephemeral_vsize > 0
            && let Err(detail) =
                check_fee(ephemeral_fee, ephemeral_vsize, changes.min_fee_rate(now))
            && let Some(last) = results.last_mut()
        {
            *last = Err(Reject::Detailed(detail));
        }
        Ok(results)
    }

    fn send_fault(&mut self, fault: Fault) -> SendError {
        self.count_accept_error();
        SendError::Accept(Error::Fault(fault))
    }

    pub(crate) fn send(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: crate::transaction::Transaction,
        sat_per_kvb_max: u64,
        now: u64,
    ) -> Result<Sent, SendError> {
        let txid = transaction.txid();
        let outputs_count = transaction.outputs().len();
        if self.get(txid).is_some() {
            return Ok(Sent::AlreadyInMempool);
        }
        if sat_per_kvb_max > 0 {
            let results = self
                .test_accept(chain, vec![transaction.clone()], now)
                .map_err(|fault| self.send_fault(fault))?;
            if let Some(&Ok(tested)) = results.first()
                && exceeds_fee_rate(tested.fee, tested.virtual_size, sat_per_kvb_max)
            {
                return Err(SendError::FeeTooHigh {
                    tested,
                    sat_per_kvb_max,
                });
            }
        }
        match self.accept(chain, transaction, now) {
            Ok(()) => {
                self.mark_unbroadcast(txid);
                Ok(Sent::Accepted)
            }
            Err(Error::Reject(Reject::Rule(Rule::Confirmed))) => Err(SendError::Confirmed),
            Err(error @ Error::Reject(Reject::Rule(Rule::MissingInputs))) => {
                let has_coin = has_confirmed_output(chain, txid, outputs_count)
                    .map_err(|error| self.send_fault(error.into()))?;
                Err(if has_coin {
                    SendError::Confirmed
                } else {
                    SendError::Accept(error)
                })
            }
            Err(error) => Err(SendError::Accept(error)),
        }
    }

    pub(crate) fn restore(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: &crate::transaction::CheckedRegularTransaction,
        now: u64,
    ) -> Result<(), Fault> {
        let restored = self.check_and_add(
            chain,
            transaction.to_transaction(),
            now,
            now,
            FeeFloor::Bypassed,
        );
        match restored {
            Ok(())
            | Err(Error::Reject(Reject::Rule(Rule::Known | Rule::KnownWithOtherWitness))) => Ok(()),
            Err(Error::Reject(_)) => {
                let spenders = self.spenders(transaction.txid());
                Ok(self.evict_unspendable(&spenders)?)
            }
            Err(Error::Fault(fault)) => Err(fault),
        }
    }

    pub(crate) fn drop_invalid_in_next_block(
        &mut self,
        chain: &crate::chain::ChainInner,
        coins_check: CoinsCheck,
        now: u64,
    ) -> Result<(), Fault> {
        let next = NextBlock::on(chain);
        let mut invalid = Vec::new();
        let mut moved = Vec::new();
        for entry in self.entries() {
            let transaction = entry.transaction.checked();
            if !next.is_final(transaction) {
                invalid.push(transaction.txid());
                continue;
            }
            let has_moved = entry.lock_points.highest_input.is_some_and(|block| {
                block.height >= next.height.get()
                    || chain.header_hash_at(block.height) != block.hash
            });
            if !has_moved && !entry.spends_coinbase && coins_check == CoinsCheck::Changed {
                if !next.satisfies(entry.lock_points) {
                    invalid.push(transaction.txid());
                }
                continue;
            }
            let unconfirmed = |outpoint| self.unconfirmed_coin(outpoint);
            let Some(coins) = find_coins(unconfirmed, chain, transaction)? else {
                invalid.push(transaction.txid());
                continue;
            };
            let resolved = resolve(transaction, &coins);
            let lock_points = lock_points(chain, next, &resolved);
            if !next.satisfies(lock_points) || fee(next, &resolved).is_err() {
                invalid.push(transaction.txid());
            } else if lock_points != entry.lock_points {
                moved.push((transaction.txid(), lock_points));
            }
        }
        for (txid, lock_points) in moved {
            self.set_lock_points(txid, lock_points);
        }
        self.evict_unspendable(&invalid)?;
        self.limit(now)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CoinsCheck {
    Changed,
    All,
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod support {
    use super::{Error, Reject, Rule};
    use crate::serialize::Decode;

    type OutPoint = crate::transaction::OutPoint;

    type Input<'a> = crate::mempool::support::Input<'a>;

    type Set = std::collections::BTreeSet<usize>;

    type Reasons = std::collections::BTreeSet<&'static str>;

    pub(crate) const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    pub(crate) const OP_TRUE: u8 = 0x51;

    const FINAL: u32 = u32::MAX;

    const STEPS_MAX: usize = 100;

    const HEIGHT_MAX: u8 = 128;

    const COINS_MAX: u8 = 24;

    const START: u64 = 1_800_000_000;

    pub(crate) fn chain_at(
        times: &[u32],
        coins: Vec<(OutPoint, crate::utxo_forest::ForestCoin)>,
    ) -> crate::chain::ChainInner {
        let mut prev = NETWORK.genesis();
        let headers: Vec<crate::block::BlockHeader> = times
            .iter()
            .map(|&time| {
                prev = crate::block::BlockHeader {
                    prev: prev.hash(),
                    time,
                    ..prev
                };
                prev
            })
            .collect();
        let coins = coins
            .into_iter()
            .map(|(outpoint, coin)| {
                let key = crate::transaction::NonNullOutPoint::new(outpoint).unwrap();
                (key, coin)
            })
            .collect();
        crate::chain::ChainInner::with_coins(NETWORK, &headers, coins)
    }

    pub(crate) fn coin(
        script: Vec<u8>,
        value: i64,
        height: u32,
        is_coinbase: bool,
    ) -> crate::utxo_forest::ForestCoin {
        crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(value).unwrap(),
            crate::transaction::SpendableScript::new(script).unwrap(),
            std::num::NonZeroU32::new(height).unwrap(),
            is_coinbase,
            crate::utxo_forest::OutNum::new(0).unwrap(),
        )
    }

    pub(crate) fn witness(items: &[Vec<u8>]) -> crate::transaction::Witness {
        let mut stack = Vec::new();
        crate::serialize::write_compact_size(&mut stack, items.len());
        for item in items {
            crate::serialize::write_string(&mut stack, item);
        }
        crate::transaction::Witness::decode(&mut stack.as_slice()).unwrap()
    }

    pub(crate) fn witness_script_hash(script: &[u8]) -> Vec<u8> {
        let hash = bitcoin_hashes::sha256::Hash::hash(script);
        [&[0, 32], hash.as_byte_array().as_slice()].concat()
    }

    #[cfg(test)]
    pub(crate) fn core_chain() -> crate::chain::ChainInner {
        let genesis = NETWORK.genesis().time;
        let times: Vec<u32> = (1..=crate::fixtures::mempool_accept::TIP_HEIGHT)
            .map(|height| genesis + height * crate::fixtures::mempool_accept::BLOCK_SECONDS)
            .collect();
        let coins = crate::fixtures::mempool_accept::CONFIRMED
            .iter()
            .flat_map(|&(height, hex)| {
                let transaction = crate::fixtures::transaction(hex);
                let txid = transaction.txid();
                let is_coinbase = transaction.coinbase_input().is_some();
                (0..)
                    .zip(transaction.outputs().to_vec())
                    .filter(|(_, output)| {
                        crate::transaction::is_spendable_script(&output.script_pubkey)
                    })
                    .map(move |(vout, output)| {
                        let coin = coin(output.script_pubkey, output.value, height, is_coinbase);
                        (OutPoint { txid, vout }, coin)
                    })
            })
            .collect();
        chain_at(&times, coins)
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        WitnessScript,
        ScriptHash,
        Anchor,
        Bare,
        KeyHash,
        ReservedNop,
        SigOps,
        Data,
    }

    impl Kind {
        fn new(byte: u8) -> Kind {
            match byte {
                0..=3 => Kind::Bare,
                4..=11 => Kind::KeyHash,
                12..=19 => Kind::ReservedNop,
                20..=69 => Kind::SigOps,
                70..=99 => Kind::ScriptHash,
                100..=129 => Kind::Anchor,
                130..=133 => Kind::Data,
                _ => Kind::WitnessScript,
            }
        }

        fn inner_script(self) -> Vec<u8> {
            match self {
                Kind::ReservedNop => vec![0xb9, OP_TRUE],
                Kind::SigOps => [&[0, 0x63], [0xae; 199].as_slice(), &[0x68, OP_TRUE]].concat(),
                _ => vec![OP_TRUE],
            }
        }

        fn script_pubkey(self) -> Vec<u8> {
            let inner = self.inner_script();
            match self {
                Kind::WitnessScript | Kind::ReservedNop | Kind::SigOps => {
                    witness_script_hash(&inner)
                }
                Kind::ScriptHash => {
                    let hash = bitcoin_hashes::hash160::Hash::hash(&inner);
                    [&[0xa9, 20], hash.as_byte_array().as_slice(), &[0x87]].concat()
                }
                Kind::Anchor => vec![OP_TRUE, 2, 0x4e, 0x73],
                Kind::Bare => inner,
                Kind::KeyHash => [[0, 20].as_slice(), &[7; 20]].concat(),
                Kind::Data => vec![crate::script::OP_RETURN, 1, 7],
            }
        }

        fn script_sig(self) -> Vec<u8> {
            match self {
                Kind::ScriptHash => vec![1, OP_TRUE],
                _ => Vec::new(),
            }
        }

        fn sigops_cost(self) -> usize {
            match self {
                Kind::SigOps => 199 * 20,
                Kind::KeyHash => 1,
                _ => 0,
            }
        }

        fn dust_below(self) -> i64 {
            match self {
                Kind::WitnessScript | Kind::ReservedNop | Kind::SigOps => 330,
                Kind::ScriptHash => 540,
                Kind::Anchor => 240,
                Kind::KeyHash => 294,
                Kind::Bare | Kind::Data => 0,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum WitnessShape {
        Right,
        Missing,
        OneMore,
        LargeItem,
    }

    impl WitnessShape {
        fn new(byte: u8) -> WitnessShape {
            match byte & 15 {
                0 => WitnessShape::Missing,
                1 => WitnessShape::OneMore,
                2 => WitnessShape::LargeItem,
                _ => WitnessShape::Right,
            }
        }

        fn items(self, kind: Kind) -> Vec<Vec<u8>> {
            let script = kind.inner_script();
            match (kind, self) {
                (Kind::ReservedNop | Kind::SigOps, _)
                | (Kind::WitnessScript, WitnessShape::Right) => vec![script],
                (Kind::WitnessScript, WitnessShape::OneMore) => vec![vec![1], script],
                (Kind::WitnessScript, WitnessShape::LargeItem) => vec![vec![7; 81], script],
                _ => Vec::new(),
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    struct Source {
        kind: Kind,
        value: i64,
        confirmed: Option<(u32, bool)>,
    }

    #[derive(Clone, Debug)]
    struct Plan {
        version: u32,
        inputs: Vec<(OutPoint, Kind, u32)>,
        outputs: Vec<(Kind, i64)>,
        lock_time: u32,
        witness: WitnessShape,
    }

    impl Plan {
        fn transaction(&self) -> crate::transaction::Transaction {
            crate::transaction::Transaction::new(
                self.version,
                self.inputs
                    .iter()
                    .map(
                        |&(previous_output, kind, sequence)| crate::transaction::TxIn {
                            previous_output,
                            script_sig: kind.script_sig(),
                            sequence,
                            witness: witness(&self.witness.items(kind)),
                        },
                    )
                    .collect(),
                self.outputs
                    .iter()
                    .map(|&(kind, value)| crate::transaction::TxOut {
                        value,
                        script_pubkey: kind.script_pubkey(),
                    })
                    .collect(),
                self.lock_time,
            )
            .unwrap()
        }

        fn stripped_size(&self) -> usize {
            let inputs: usize = self
                .inputs
                .iter()
                .map(|(_, kind, _)| 41 + kind.script_sig().len())
                .sum();
            let outputs: usize = self
                .outputs
                .iter()
                .map(|(kind, _)| 9 + kind.script_pubkey().len())
                .sum();
            10 + inputs + outputs
        }

        fn sigops_cost(&self) -> usize {
            self.inputs
                .iter()
                .map(|(_, kind, _)| kind.sigops_cost())
                .sum()
        }

        fn weight(&self) -> usize {
            self.transaction().weight().max(self.sigops_cost() * 20)
        }

        fn virtual_size(&self) -> usize {
            self.weight().div_ceil(4)
        }

        fn dust_count(&self) -> usize {
            self.outputs
                .iter()
                .filter(|(kind, value)| *value < kind.dust_below())
                .count()
        }

        fn fee_at(&self, sat_per_kvb: u64) -> i64 {
            let virtual_size = u64::try_from(self.virtual_size()).unwrap();
            i64::try_from((sat_per_kvb * virtual_size).div_ceil(1_000)).unwrap()
        }

        fn context_free_reasons(&self) -> Reasons {
            let mut reasons = Reasons::new();
            let outpoints: std::collections::BTreeSet<OutPoint> = self
                .inputs
                .iter()
                .map(|&(outpoint, _, _)| outpoint)
                .collect();
            let has_null = outpoints.iter().any(OutPoint::is_null);
            let dust = self.dust_count();
            let rules = [
                (
                    "bad-txns-inputs-duplicate",
                    outpoints.len() < self.inputs.len(),
                ),
                ("bad-txns-prevout-null", has_null && self.inputs.len() > 1),
                ("bad-cb-length", has_null && self.inputs.len() == 1),
                (
                    "bad-txns-vout-negative",
                    self.outputs.iter().any(|&(_, value)| value < 0),
                ),
                ("version", !(1..=3).contains(&self.version)),
                (
                    "scriptpubkey",
                    self.outputs.iter().any(|&(kind, _)| kind == Kind::Bare),
                ),
                ("dust", dust > 1),
                ("tx-size-small", self.stripped_size() < 65),
            ];
            reasons.extend(
                rules
                    .iter()
                    .filter(|(_, broken)| *broken)
                    .map(|(name, _)| *name),
            );
            reasons
        }
    }

    struct Made {
        plan: Plan,
        txid: bitcoin_hashes::sha256d::Hash,
        wtxid: bitcoin_hashes::sha256d::Hash,
    }

    struct Run {
        chain: crate::chain::ChainInner,
        times: Vec<u32>,
        coins: std::collections::BTreeMap<OutPoint, Source>,
        confirmed_txid: bitcoin_hashes::sha256d::Hash,
        pool: crate::mempool::Mempool,
        cluster_count_max: usize,
        made: Vec<Made>,
        inside: Set,
        counts: std::collections::BTreeMap<&'static str, u64>,
        accepts: u64,
        now: u64,
    }

    fn name(reject: Reject) -> &'static str {
        match reject {
            Reject::Rule(rule) => rule.name(),
            Reject::Detailed(detail) => detail.name(),
            Reject::PolicyScript(_) => super::POLICY_SCRIPT,
            Reject::ConsensusScript(_) => super::CONSENSUS_SCRIPT,
        }
    }

    impl Run {
        fn next_height(&self) -> u32 {
            u32::try_from(self.times.len()).unwrap()
        }

        fn median_time(&self, height: u32) -> u32 {
            let end = usize::try_from(height).unwrap() + 1;
            let mut times = self.times[end.saturating_sub(11)..end].to_vec();
            times.sort_unstable();
            times[times.len() / 2]
        }

        fn source(&self, outpoint: OutPoint) -> Option<Source> {
            if let Some(&source) = self.coins.get(&outpoint) {
                return Some(source);
            }
            let &parent = self
                .inside
                .iter()
                .find(|&&at| self.made[at].txid == outpoint.txid)?;
            let vout = usize::try_from(outpoint.vout).unwrap();
            let &(kind, value) = self.made[parent].plan.outputs.get(vout)?;
            (kind != Kind::Data).then_some(Source {
                kind,
                value,
                confirmed: None,
            })
        }

        fn is_spent(&self, wanted: OutPoint) -> bool {
            self.inside
                .iter()
                .flat_map(|&at| &self.made[at].plan.inputs)
                .any(|&(outpoint, _, _)| outpoint == wanted)
        }

        fn is_below_lock(&self, source: Source, sequence: u32) -> bool {
            if sequence >> 31 == 1 {
                return false;
            }
            let value = sequence & 0xffff;
            let next = self.next_height();
            let height = source.confirmed.map_or(next, |(height, _)| height);
            if (sequence >> 22) & 1 == 1 {
                self.median_time(next - 1) - self.median_time(height - 1) < value * 512
            } else {
                next - height < value
            }
        }

        fn unconfirmed_parents(&self, plan: &Plan) -> Vec<usize> {
            let mut parents = Vec::new();
            for (outpoint, _, _) in &plan.inputs {
                if let Some(&parent) = self
                    .inside
                    .iter()
                    .find(|&&at| self.made[at].txid == outpoint.txid)
                    && !parents.contains(&parent)
                {
                    parents.push(parent);
                }
            }
            parents
        }

        fn unconfirmed_children(&self, parent: usize) -> Vec<usize> {
            let txid = self.made[parent].txid;
            self.inside
                .iter()
                .copied()
                .filter(|&at| {
                    self.made[at]
                        .plan
                        .inputs
                        .iter()
                        .any(|(outpoint, _, _)| outpoint.txid == txid)
                })
                .collect()
        }

        fn replaced(&self, plan: &Plan) -> Set {
            let spends = |child: usize, parent: usize| {
                let inputs = &self.made[child].plan.inputs;
                inputs
                    .iter()
                    .any(|(outpoint, _, _)| outpoint.txid == self.made[parent].txid)
            };
            let shares_input = |at: usize| {
                let inputs = &self.made[at].plan.inputs;
                inputs
                    .iter()
                    .any(|(theirs, _, _)| plan.inputs.iter().any(|(ours, _, _)| ours == theirs))
            };
            let mut replaced: Set = self
                .inside
                .iter()
                .copied()
                .filter(|&at| shares_input(at))
                .collect();
            if plan.version == crate::policy::TRUC_VERSION
                && let [parent] = self.unconfirmed_parents(plan).as_slice()
                && self.made[*parent].plan.version == crate::policy::TRUC_VERSION
                && self
                    .unconfirmed_parents(&self.made[*parent].plan)
                    .is_empty()
                && plan.virtual_size() <= crate::policy::TRUC_CHILD_MAX_VSIZE
            {
                let siblings: Vec<usize> = self
                    .unconfirmed_children(*parent)
                    .into_iter()
                    .filter(|at| !replaced.contains(at))
                    .collect();
                if let [sibling] = siblings.as_slice()
                    && self.unconfirmed_children(*sibling).is_empty()
                {
                    replaced.insert(*sibling);
                }
            }
            loop {
                let more: Set = self
                    .inside
                    .iter()
                    .copied()
                    .filter(|at| !replaced.contains(at))
                    .filter(|&at| replaced.iter().any(|&parent| spends(at, parent)))
                    .collect();
                if more.is_empty() {
                    return replaced;
                }
                replaced.extend(more);
            }
        }

        fn has_unconfirmed_parent(&self, plan: &Plan) -> bool {
            plan.inputs.iter().any(|(outpoint, _, _)| {
                self.inside
                    .iter()
                    .any(|&at| self.made[at].txid == outpoint.txid)
            })
        }

        fn is_known_worse(&self, plan: &Plan, replaced: &Set) -> Option<bool> {
            let mut replaced = replaced.iter();
            let (Some(&only), None) = (replaced.next(), replaced.next()) else {
                return None;
            };
            let old = &self.made[only].plan;
            if self.has_unconfirmed_parent(plan) || self.has_unconfirmed_parent(old) {
                return None;
            }
            let rate = |fee: i64, weight: usize| i128::from(fee) * i128::try_from(weight).unwrap();
            Some(rate(self.fee(plan), old.weight()) < rate(self.fee(old), plan.weight()))
        }

        fn cluster(&self, plan: &Plan, replaced: &Set) -> (usize, usize) {
            let spends = |child: &Plan, parent: usize| {
                let txid = self.made[parent].txid;
                child
                    .inputs
                    .iter()
                    .any(|(outpoint, _, _)| outpoint.txid == txid)
            };
            let mut todo: Set = self.inside.difference(replaced).copied().collect();
            let mut cluster: Vec<usize> = todo
                .iter()
                .copied()
                .filter(|&at| spends(plan, at))
                .collect();
            todo.retain(|at| !cluster.contains(at));
            let mut next = 0;
            while let Some(&at) = cluster.get(next) {
                let found: Set = todo
                    .iter()
                    .copied()
                    .filter(|&other| {
                        spends(&self.made[at].plan, other) || spends(&self.made[other].plan, at)
                    })
                    .collect();
                todo.retain(|other| !found.contains(other));
                cluster.extend(found);
                next += 1;
            }
            let weight: usize = cluster.iter().map(|&at| self.made[at].plan.weight()).sum();
            (cluster.len() + 1, weight + plan.weight())
        }

        fn reasons(&self, made: &Made) -> Reasons {
            let plan = &made.plan;
            let mut reasons = plan.context_free_reasons();
            let next = self.next_height();
            let clock = if plan.lock_time < 500_000_000 {
                next
            } else {
                self.median_time(next - 1)
            };
            if plan.lock_time != 0
                && plan.lock_time >= clock
                && plan
                    .inputs
                    .iter()
                    .any(|&(_, _, sequence)| sequence != FINAL)
            {
                reasons.insert("non-final");
            }
            if let Some(&twin) = self
                .inside
                .iter()
                .find(|&&at| self.made[at].txid == made.txid)
            {
                reasons.insert(if self.made[twin].wtxid == made.wtxid {
                    "txn-already-in-mempool"
                } else {
                    "txn-same-nonwitness-data-in-mempool"
                });
                return reasons;
            }
            let replaced = self.replaced(plan);
            let found: Option<Vec<(Source, u32)>> = plan
                .inputs
                .iter()
                .map(|&(outpoint, _, sequence)| Some((self.source(outpoint)?, sequence)))
                .collect();
            let Some(found) = found else {
                reasons.insert(if made.txid == self.confirmed_txid {
                    "txn-already-known"
                } else {
                    "bad-txns-inputs-missingorspent"
                });
                return reasons;
            };
            let is_premature = |source: &Source| {
                source
                    .confirmed
                    .is_some_and(|(height, is_coinbase)| is_coinbase && next - height < 100)
            };
            let fee = self.fee(plan);
            let sigops_cost = plan.sigops_cost();
            let (cluster_count, cluster_weight) = self.cluster(plan, &replaced);
            let replaced_fees: i64 = replaced
                .iter()
                .map(|&at| self.fee(&self.made[at].plan))
                .sum();
            let spends_replaced = plan.inputs.iter().any(|(outpoint, _, _)| {
                replaced
                    .iter()
                    .any(|&at| self.made[at].txid == outpoint.txid)
            });
            let has = |kind: Kind| found.iter().any(|(source, _)| source.kind == kind);
            let has_shape = plan.witness != WitnessShape::Right && has(Kind::WitnessScript);
            let dust = plan.dust_count();
            let parents = self.unconfirmed_parents(plan);
            let is_truc = plan.version == crate::policy::TRUC_VERSION;
            let truc_ancestor_limit = is_truc
                && (parents.len() > 1
                    || parents.iter().any(|&parent| {
                        !self.unconfirmed_parents(&self.made[parent].plan).is_empty()
                    }));
            let rules = [
                (
                    "non-BIP68-final",
                    plan.version >= 2
                        && found
                            .iter()
                            .any(|&(source, sequence)| self.is_below_lock(source, sequence)),
                ),
                (
                    "bad-txns-premature-spend-of-coinbase",
                    found.iter().any(|(source, _)| is_premature(source)),
                ),
                ("bad-txns-in-belowout", fee < 0),
                ("bad-txns-nonstandard-inputs", has(Kind::Bare)),
                (
                    "bad-witness-nonstandard",
                    plan.witness == WitnessShape::LargeItem && has(Kind::WitnessScript),
                ),
                ("bad-txns-too-many-sigops", sigops_cost > 16_000),
                ("tx with dust output must be 0-fee", dust == 1 && fee > 0),
                ("missing-ephemeral-spends", dust == 1 && fee == 0),
                (
                    "mempool min fee not met",
                    fee < plan.fee_at(self.pool.min_fee_rate(self.now)),
                ),
                ("min relay fee not met", fee < plan.fee_at(100)),
                (
                    "non-TRUC-truc-parent",
                    !is_truc
                        && parents.iter().any(|&parent| {
                            self.made[parent].plan.version == crate::policy::TRUC_VERSION
                        }),
                ),
                (
                    "TRUC-tx-too-large",
                    is_truc && plan.virtual_size() > crate::policy::TRUC_MAX_VSIZE,
                ),
                (
                    "TRUC-non-truc-parent",
                    is_truc
                        && parents.iter().any(|&parent| {
                            self.made[parent].plan.version != crate::policy::TRUC_VERSION
                        }),
                ),
                ("TRUC-ancestor-limit", truc_ancestor_limit),
                (
                    "TRUC-child-too-large",
                    is_truc
                        && parents.len() == 1
                        && plan.virtual_size() > crate::policy::TRUC_CHILD_MAX_VSIZE,
                ),
                (
                    "insufficient fee",
                    !replaced.is_empty() && fee < replaced_fees + plan.fee_at(100),
                ),
                ("bad-txns-spends-conflicting-tx", spends_replaced),
                (
                    "replacement-failed",
                    self.is_known_worse(plan, &replaced) == Some(true),
                ),
                (
                    "too-large-cluster",
                    cluster_count > self.cluster_count_max || cluster_weight > 404_000,
                ),
                (
                    "mempool-script-verify-flag-failed",
                    has_shape || has(Kind::KeyHash) || has(Kind::ReservedNop),
                ),
            ];
            reasons.extend(
                rules
                    .iter()
                    .filter(|(_, broken)| *broken)
                    .map(|(name, _)| *name),
            );
            reasons
        }

        fn fee(&self, plan: &Plan) -> i64 {
            let value_in: i64 = plan
                .inputs
                .iter()
                .filter_map(|&(outpoint, _, _)| self.source(outpoint))
                .map(|source| source.value)
                .sum();
            let value_out: i64 = plan.outputs.iter().map(|(_, value)| value).sum();
            value_in - value_out
        }

        fn any_outpoint(&self, input: &mut Input) -> OutPoint {
            let byte = input.u8();
            let parent = match byte & 7 {
                0..=2 => input
                    .index(self.inside.len())
                    .and_then(|at| self.inside.iter().nth(at).copied()),
                3 => input.index(self.made.len()),
                _ => None,
            };
            if let Some(at) = parent {
                let outputs = u32::try_from(self.made[at].plan.outputs.len()).unwrap();
                let vout = u32::from(byte >> 3 & 3);
                return OutPoint {
                    txid: self.made[at].txid,
                    vout: if byte >> 5 == 0 { vout } else { vout % outputs },
                };
            }
            if byte == u8::MAX {
                return OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: FINAL,
                };
            }
            let at = input.index(self.coins.len() + 1).unwrap_or(0);
            let coin = self
                .coins
                .keys()
                .skip(at)
                .find(|&&outpoint| byte >> 5 == 0 || !self.is_spent(outpoint));
            match coin {
                Some(&outpoint) => outpoint,
                None => OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32]),
                    vout: 0,
                },
            }
        }

        fn plan(&self, input: &mut Input) -> Plan {
            let shape = input.u8();
            let inputs_count = match shape & 7 {
                count @ 0..=5 => 1 + count / 2,
                count => count - 1,
            };
            let mut inputs: Vec<(OutPoint, Kind, u32)> = (0..inputs_count)
                .map(|_| {
                    let outpoint = self.any_outpoint(input);
                    let kind = self
                        .source(outpoint)
                        .map_or(Kind::WitnessScript, |source| source.kind);
                    let sequence = match input.u8() & 15 {
                        0 => u32::from(input.u8()),
                        1 => 1 << 22 | u32::from(input.u8()),
                        2 => 1 << 31 | u32::from(input.u8()),
                        3 => 0,
                        4..=9 => FINAL - 1,
                        _ => FINAL,
                    };
                    (outpoint, kind, sequence)
                })
                .collect();
            if shape >> 5 & 1 == 0 {
                let mut seen = std::collections::BTreeSet::new();
                inputs.retain(|&(outpoint, _, _)| seen.insert(outpoint));
            }
            if shape >> 5 == 7 {
                let sigops: Vec<(OutPoint, Kind, u32)> = self
                    .coins
                    .iter()
                    .filter(|(_, source)| source.kind == Kind::SigOps)
                    .map(|(&outpoint, source)| (outpoint, source.kind, FINAL))
                    .take(inputs.len())
                    .collect();
                if !sigops.is_empty() {
                    inputs = sigops;
                }
            }
            let next = self.next_height();
            let near = |clock: u32, byte: u8| clock - 2 + u32::from(byte & 3);
            let lock_time = match input.u8() {
                byte if byte & 7 == 0 => near(next, byte >> 3),
                byte if byte & 7 == 1 => near(self.median_time(next - 1), byte >> 3),
                _ => 0,
            };
            let outputs = (0..1 + (shape >> 3 & 3))
                .map(|_| match input.u8() {
                    byte if byte & 31 == 31 => (Kind::Data, 0),
                    byte => (Kind::new(byte), 0),
                })
                .collect();
            let mut plan = Plan {
                version: match input.u8() & 31 {
                    0 => 0,
                    1 => 4,
                    2 => 3,
                    3..=8 => 1,
                    _ => 2,
                },
                inputs,
                outputs,
                lock_time,
                witness: WitnessShape::new(input.u8()),
            };
            let rate = self.pool.min_fee_rate(self.now).max(100);
            let fee = match input.u8() & 15 {
                0 => -1,
                1 => plan.fee_at(rate) - 1,
                2 => plan.fee_at(100),
                3..=7 => plan.fee_at(rate),
                _ => i64::from(input.u16() >> 3),
            };
            let rest = self.fee(&plan) - fee;
            let shares = i64::try_from(plan.outputs.len()).unwrap();
            for (_, value) in &mut plan.outputs {
                *value += rest / shares;
            }
            if let Some((_, value)) = plan.outputs.last_mut() {
                *value += rest % shares;
            }
            if shape >> 5 == 5 {
                let moved: i64 = plan.outputs[1..]
                    .iter_mut()
                    .map(|(_, value)| std::mem::take(value))
                    .sum();
                plan.outputs[0].1 += moved;
            }
            plan
        }

        fn submit(&mut self, plan: Plan) {
            let transaction = plan.transaction();
            let made = Made {
                txid: transaction.txid(),
                wtxid: transaction.wtxid(),
                plan,
            };
            let expected = self.reasons(&made);
            let fee = self.fee(&made.plan);
            let spends_coinbase = made.plan.inputs.iter().any(|&(outpoint, _, _)| {
                self.source(outpoint)
                    .and_then(|source| source.confirmed)
                    .is_some_and(|(_, is_coinbase)| is_coinbase)
            });
            let replaced = self.replaced(&made.plan);
            let replaced_txids: Vec<_> = replaced.iter().map(|&at| self.made[at].txid).collect();
            let is_known_better = self.is_known_worse(&made.plan, &replaced) == Some(false);
            let stats = self.pool.watch_stats();
            let before = *stats.borrow();
            let tested =
                self.pool
                    .test_accept(&mut self.chain, vec![transaction.clone()], self.now);
            self.pool.assert_consistent();
            assert_eq!(*stats.borrow(), before);
            let result = self.pool.accept(&mut self.chain, transaction, self.now);
            self.pool.assert_consistent();
            let after = *stats.borrow();
            let is_full = match result {
                Ok(()) => {
                    assert_eq!(expected, Reasons::new());
                    self.accepts += 1;
                    let entry = self.pool.get(made.txid).unwrap();
                    let accepted = super::Tested {
                        fee: entry.fee,
                        virtual_size: entry.virtual_size(),
                    };
                    assert_eq!(tested, Ok(vec![Ok(accepted)]));
                    let mut gone = replaced_txids.iter();
                    assert!(gone.all(|&txid| self.pool.get(txid).is_none()));
                    let replaced_count = u64::try_from(replaced.len()).unwrap();
                    assert_eq!(
                        after.evictions.replaced,
                        before.evictions.replaced + replaced_count
                    );
                    assert_eq!(entry.transaction.wtxid(), made.wtxid);
                    assert_eq!(entry.fee.satoshis(), fee);
                    assert_eq!(entry.sigops_cost, made.plan.sigops_cost());
                    assert_eq!(entry.time, self.now);
                    assert_eq!(entry.height + 1, self.times.len());
                    assert_eq!(entry.spends_coinbase, spends_coinbase);
                    false
                }
                Err(Error::Reject(reject)) => {
                    *self.counts.entry(name(reject)).or_default() += 1;
                    let is_full = reject == Reject::Rule(Rule::MempoolFull);
                    if is_full {
                        assert!(matches!(tested.as_deref(), Ok([Ok(_)])));
                    } else {
                        assert_eq!(tested, Ok(vec![Err(reject)]));
                    }
                    if is_full {
                        assert_eq!(expected, Reasons::new());
                        assert_ne!(after.evictions, before.evictions);
                        assert!(self.pool.get(made.txid).is_none());
                    } else if reject == Reject::Rule(Rule::DiagramNotBetter) {
                        assert!(!replaced.is_empty());
                        assert!(!is_known_better);
                    } else {
                        assert!(expected.contains(name(reject)), "{reject} {expected:?}");
                    }
                    is_full
                }
                Err(error) => panic!("{error:?}"),
            };
            if result.is_err() && !is_full {
                let unchanged = crate::mempool::Stats {
                    rejects: after.rejects,
                    ..before
                };
                assert_eq!(after, unchanged);
            }
            self.made.push(made);
            if result.is_ok() {
                self.inside.insert(self.made.len() - 1);
            }
            self.after_limit();
        }

        fn after_limit(&mut self) {
            let (made, pool) = (&self.made, &self.pool);
            self.inside.retain(|&at| pool.get(made[at].txid).is_some());
            assert_eq!(
                self.inside.len(),
                self.pool.watch_stats().borrow().transactions
            );
        }

        fn step(&mut self, input: &mut Input) {
            match input.u8() & 15 {
                0..=10 => {
                    let plan = self.plan(input);
                    self.submit(plan);
                }
                11 | 12 => {
                    if let Some(at) = input.index(self.made.len()) {
                        let mut plan = self.made[at].plan.clone();
                        for (outpoint, kind, _) in &mut plan.inputs {
                            *kind = self.source(*outpoint).map_or(*kind, |source| source.kind);
                        }
                        if input.u8() & 1 == 1 {
                            plan.witness = WitnessShape::new(input.u8());
                        }
                        self.submit(plan);
                    }
                }
                13 => self.now += u64::from(input.u16()) * 16,
                14 => self.pool.block_connected(self.now),
                _ => {
                    assert_eq!(self.pool.limit(self.now), Ok(()));
                    self.after_limit();
                }
            }
        }
    }

    pub(super) fn mempool_accept(data: &[u8]) -> Reasons {
        let mut input = crate::mempool::support::Input(data);
        let bytes_max = match input.u16() {
            u16::MAX => 100_000_000,
            bytes => 1 + usize::from(bytes) * 4,
        };
        let limits = crate::txgraph::Limits {
            tx_count: 1 + usize::from(input.u8() & 15),
            ..crate::txgraph::LIMITS
        };
        let height = 1 + input.u8() % HEIGHT_MAX;
        let mut times = vec![NETWORK.genesis().time];
        let pace = input.u8();
        for at in 0..height {
            let last = times[times.len() - 1];
            let step = u32::from(pace) * 8 + u32::from(at % 5) * 100;
            times.push(last + step - u32::from(at % 5 == 4) * 350);
        }
        let confirmed = Plan {
            version: 2,
            inputs: vec![(
                OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xff; 32]),
                    vout: 0,
                },
                Kind::WitnessScript,
                FINAL,
            )],
            outputs: vec![(Kind::WitnessScript, 100_000), (Kind::Anchor, 50_000)],
            lock_time: 0,
            witness: WitnessShape::Right,
        };
        let transaction = confirmed.transaction();
        let confirmed_txid = transaction.txid();
        let mut coins: std::collections::BTreeMap<OutPoint, Source> = (0..)
            .zip(&confirmed.outputs)
            .map(|(vout, &(kind, value))| {
                let source = Source {
                    kind,
                    value,
                    confirmed: Some((1, false)),
                };
                (
                    OutPoint {
                        txid: confirmed_txid,
                        vout,
                    },
                    source,
                )
            })
            .collect();
        for tag in 1..=COINS_MAX {
            let kind = match Kind::new(input.u8()) {
                Kind::Data => Kind::WitnessScript,
                kind => kind,
            };
            let age = input.u8();
            let source = Source {
                kind,
                value: 20_000 << (tag % 12),
                confirmed: Some((u32::from(1 + age % 128 % height), age >> 5 == 7)),
            };
            let outpoint = OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([tag; 32]),
                vout: u32::from(tag),
            };
            coins.insert(outpoint, source);
        }
        let forest_coins = coins
            .iter()
            .map(|(&outpoint, source)| {
                let (height, is_coinbase) = source.confirmed.unwrap();
                let script = source.kind.script_pubkey();
                (outpoint, coin(script, source.value, height, is_coinbase))
            })
            .collect();
        let mut run = Run {
            chain: chain_at(&times[1..], forest_coins),
            times,
            coins,
            confirmed_txid,
            pool: crate::mempool::Mempool::with_limits(
                std::num::NonZeroUsize::new(bytes_max).unwrap(),
                limits,
                u64::from(input.u8()),
            ),
            cluster_count_max: limits.tx_count,
            made: vec![Made {
                txid: confirmed_txid,
                wtxid: transaction.wtxid(),
                plan: confirmed,
            }],
            inside: Set::new(),
            counts: std::collections::BTreeMap::new(),
            accepts: 0,
            now: START,
        };
        for _ in 0..STEPS_MAX {
            if input.0.is_empty() {
                break;
            }
            run.step(&mut input);
        }
        let stats = *run.pool.watch_stats().borrow();
        assert_eq!(stats.accepts, run.accepts);
        let counts = stats.rejects.by_reason().filter(|&(_, count)| count > 0);
        assert_eq!(
            counts.collect::<std::collections::BTreeMap<_, _>>(),
            run.counts
        );
        let mut outcomes: Reasons = run.counts.into_keys().collect();
        if run.accepts > 0 {
            outcomes.insert("ok");
        }
        outcomes
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    pub fn mempool_accept(data: &[u8]) {
        super::support::mempool_accept(data);
    }
}

#[cfg(test)]
mod tests {
    use super::support::{self, OP_TRUE, chain_at, coin, core_chain, witness, witness_script_hash};

    type OutPoint = crate::transaction::OutPoint;

    const VALUE: i64 = 100_000;

    const OUTCOMES: [&str; 32] = [
        "TRUC-non-truc-parent",
        "TRUC-tx-too-large",
        "bad-cb-length",
        "bad-txns-in-belowout",
        "bad-txns-inputs-duplicate",
        "bad-txns-inputs-missingorspent",
        "bad-txns-nonstandard-inputs",
        "bad-txns-premature-spend-of-coinbase",
        "bad-txns-prevout-null",
        "bad-txns-spends-conflicting-tx",
        "bad-txns-too-many-sigops",
        "bad-txns-vout-negative",
        "bad-witness-nonstandard",
        "dust",
        "insufficient fee",
        "mempool full",
        "mempool min fee not met",
        "mempool-script-verify-flag-failed",
        "min relay fee not met",
        "non-BIP68-final",
        "non-TRUC-truc-parent",
        "non-final",
        "ok",
        "replacement-failed",
        "scriptpubkey",
        "too-large-cluster",
        "tx with dust output must be 0-fee",
        "tx-size-small",
        "txn-already-in-mempool",
        "txn-already-known",
        "txn-same-nonwitness-data-in-mempool",
        "version",
    ];

    fn pool(bytes_max: usize) -> crate::mempool::Mempool {
        crate::mempool::Mempool::new(std::num::NonZeroUsize::new(bytes_max).unwrap(), 7)
    }

    fn answer(result: Result<(), super::Error>) -> String {
        match result {
            Ok(()) => String::from("ok"),
            Err(super::Error::Reject(reject)) => reject.reason(),
            Err(error) => panic!("{error:?}"),
        }
    }

    #[test]
    fn the_answers_are_those_of_core() {
        let mut chain = core_chain();
        let mut pool = pool(100_000_000);
        let mut counts = std::collections::BTreeMap::new();
        for &(name, hex, expected) in &crate::fixtures::mempool_accept::TRANSACTIONS {
            let result = pool.accept(&mut chain, crate::fixtures::transaction(hex), 0);
            assert_eq!(answer(result), expected, "{name}");
            pool.assert_consistent();
            let reason = expected.split(" (").next().unwrap();
            *counts.entry(reason).or_insert(0) += 1;
        }
        let stats = *pool.watch_stats().borrow();
        assert_eq!(counts.remove("ok"), Some(stats.accepts));
        let rejects: std::collections::BTreeMap<&str, u64> = stats
            .rejects
            .by_reason()
            .filter(|&(_, count)| count > 0)
            .collect();
        assert_eq!(rejects, counts);
        let unseen: Vec<&str> = stats
            .rejects
            .by_reason()
            .filter(|&(_, count)| count == 0)
            .map(|(reason, _)| reason)
            .collect();
        assert_eq!(
            unseen,
            [
                "bad-txns-vin-empty",
                "bad-txns-oversize",
                "tx-size",
                "bip125-replacement-disallowed",
                "bad-txns-inputvalues-outofrange",
                "too many potential replacements",
                "too-large-cluster",
                "mempool full",
                "TRUC-tx-too-large",
                "TRUC-child-too-large",
                "TRUC-non-truc-parent",
                "non-TRUC-truc-parent",
                "TRUC-ancestor-limit",
                "TRUC-descendant-limit",
                "tx with dust output must be 0-fee",
                "missing-ephemeral-spends",
                "mempool min fee not met",
                "block-script-verify-flag-failed",
            ]
        );
    }

    fn confirmed(tag: u8) -> OutPoint {
        OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([tag; 32]),
            vout: 0,
        }
    }

    fn chain_with(values: &[i64]) -> crate::chain::ChainInner {
        let genesis = support::NETWORK.genesis().time;
        let coins = (1..)
            .zip(values)
            .map(|(tag, &value)| {
                let script = witness_script_hash(&[OP_TRUE]);
                (confirmed(tag), coin(script, value, 1, false))
            })
            .collect();
        chain_at(&[genesis + 1, genesis + 2], coins)
    }

    fn spend(inputs: &[OutPoint], values: &[i64]) -> crate::transaction::Transaction {
        let outputs = values
            .iter()
            .map(|&value| crate::transaction::TxOut {
                value,
                script_pubkey: witness_script_hash(&[OP_TRUE]),
            })
            .collect();
        spend_to(inputs, vec![vec![OP_TRUE]], outputs)
    }

    fn spend_to(
        inputs: &[OutPoint],
        stack: Vec<Vec<u8>>,
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        let inputs = inputs
            .iter()
            .map(|&previous_output| crate::transaction::TxIn {
                previous_output,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&stack),
            })
            .collect();
        crate::transaction::Transaction::new(2, inputs, outputs, 0).unwrap()
    }

    fn output_of(transaction: &crate::transaction::Transaction) -> OutPoint {
        OutPoint {
            txid: transaction.txid(),
            vout: 0,
        }
    }

    #[test]
    fn sizes_and_amounts_out_of_range_are_rejected() {
        let mut chain = chain_with(&[crate::transaction::MONEY_MAX, 1]);
        let mut pool = pool(100_000_000);
        let large_script = crate::transaction::TxOut {
            value: 1,
            script_pubkey: vec![crate::script::OP_RETURN; 1_000_000],
        };
        let small_script = crate::transaction::TxOut {
            value: VALUE,
            script_pubkey: witness_script_hash(&[OP_TRUE]),
        };
        let stack = vec![vec![7; 400_000], vec![OP_TRUE]];
        let rows = [
            (spend(&[], &[]), "bad-txns-vin-empty"),
            (
                spend_to(&[confirmed(1)], Vec::new(), vec![large_script]),
                "bad-txns-oversize",
            ),
            (
                spend_to(&[confirmed(1)], stack, vec![small_script]),
                "tx-size",
            ),
            (
                spend(&[confirmed(1), confirmed(2)], &[VALUE]),
                "bad-txns-inputvalues-outofrange",
            ),
            (spend(&[confirmed(1)], &[VALUE]), "ok"),
        ];
        for (transaction, expected) in rows {
            assert_eq!(answer(pool.accept(&mut chain, transaction, 0)), expected);
            pool.assert_consistent();
        }
    }

    #[test]
    fn a_cluster_holds_64_transactions() {
        let mut chain = chain_with(&[VALUE]);
        let mut pool = pool(100_000_000);
        let mut parent = confirmed(1);
        for count in 1..=65 {
            let transaction = spend(&[parent], &[VALUE - count * 100]);
            parent = output_of(&transaction);
            let expected = if count == 65 {
                "too-large-cluster"
            } else {
                "ok"
            };
            assert_eq!(answer(pool.accept(&mut chain, transaction, 0)), expected);
            pool.assert_consistent();
        }
        assert_eq!(pool.watch_stats().borrow().transactions, 64);
    }

    #[test]
    fn a_full_pool_rejects_the_worst_transaction_and_then_its_fee() {
        let mut chain = chain_with(&[VALUE; 3]);
        let mut wide = pool(100_000_000);
        let [good, cheap, middle] = [(1, 5_000), (2, 1_000), (3, 1_050)]
            .map(|(tag, fee)| spend(&[confirmed(tag)], &[VALUE - fee]));
        for transaction in [&good, &cheap] {
            assert_eq!(wide.accept(&mut chain, transaction.clone(), 0), Ok(()));
        }
        let bytes = wide.watch_stats().borrow().bytes;

        let mut pool = pool(bytes - 1);
        let rows = [
            (&good, "ok"),
            (&cheap, "mempool full"),
            (&cheap, "mempool min fee not met"),
            (&middle, "mempool full"),
        ];
        for (transaction, expected) in rows {
            let result = pool.accept(&mut chain, transaction.clone(), 0);
            assert_eq!(answer(result), expected);
            pool.assert_consistent();
        }
        assert!(pool.get(good.txid()).is_some());
        let stats = *pool.watch_stats().borrow();
        assert_eq!((stats.accepts, stats.evictions.size), (1, 2));
    }

    #[test]
    fn a_consensus_script_failure_has_its_own_reason() {
        let reject = super::Reject::ConsensusScript(crate::script::ScriptError::EvalFalse);
        assert_eq!(
            reject.to_string(),
            "block-script-verify-flag-failed (Script evaluated without error but finished with \
             a false/empty top stack element)"
        );
        let mut rejects = super::Rejects::NONE;
        rejects.count(reject);
        let counted: Vec<_> = rejects
            .by_reason()
            .filter(|&(_, count)| count > 0)
            .collect();
        assert_eq!(counted, [("block-script-verify-flag-failed", 1)]);
    }

    #[test]
    fn check_scripts_skips_redundant_consensus_pass_and_runs_it_when_needed() {
        let mut pool = crate::script_pool::ScriptPool::single_thread();
        let consensus = crate::chainparams::next_script_flags(
            support::NETWORK,
            std::num::NonZeroUsize::new(1).unwrap(),
        );
        let valid_tx =
            crate::mempool::UnconfirmedTransaction::new(spend(&[confirmed(1)], &[VALUE - 1_000]))
                .unwrap();
        let valid_coins = [super::Coin::Confirmed(coin(
            witness_script_hash(&[OP_TRUE]),
            VALUE,
            1,
            false,
        ))];
        assert_eq!(
            super::check_scripts_with_flags(
                &mut pool,
                super::ScriptCheckFlags {
                    standard: crate::script::ScriptFlags::STANDARD,
                    consensus,
                },
                &valid_tx.checked_arc(),
                &valid_coins,
            ),
            Ok(super::ScriptPasses::StandardOnly)
        );

        let bare = crate::script::ScriptFlags::consensus(
            crate::script::Redeem::Bare,
            crate::script::EvalFlags {
                dersig: false,
                nulldummy: false,
                checklocktimeverify: false,
                checksequenceverify: false,
            },
        );
        assert_eq!(
            super::check_scripts_with_flags(
                &mut pool,
                super::ScriptCheckFlags {
                    standard: bare,
                    consensus,
                },
                &valid_tx.checked_arc(),
                &valid_coins,
            ),
            Ok(super::ScriptPasses::StandardAndConsensus)
        );

        let failing_tx = crate::mempool::UnconfirmedTransaction::new(spend_to(
            &[confirmed(1)],
            vec![vec![0x00]],
            vec![crate::transaction::TxOut {
                value: VALUE - 1_000,
                script_pubkey: witness_script_hash(&[OP_TRUE]),
            }],
        ))
        .unwrap();
        let failing_coins = [super::Coin::Confirmed(coin(
            witness_script_hash(&[0x00]),
            VALUE,
            1,
            false,
        ))];
        assert_eq!(
            super::check_scripts_with_flags(
                &mut pool,
                super::ScriptCheckFlags {
                    standard: crate::script::ScriptFlags::STANDARD,
                    consensus,
                },
                &failing_tx.checked_arc(),
                &failing_coins,
            ),
            Err(super::Reject::PolicyScript(
                crate::script::ScriptError::EvalFalse,
            ))
        );
        assert_eq!(
            super::check_scripts_with_flags(
                &mut pool,
                super::ScriptCheckFlags {
                    standard: bare,
                    consensus,
                },
                &failing_tx.checked_arc(),
                &failing_coins,
            ),
            Err(super::Reject::ConsensusScript(
                crate::script::ScriptError::EvalFalse,
            ))
        );
    }

    #[test]
    fn an_entry_keeps_the_first_block_that_its_locks_permit() {
        let genesis = support::NETWORK.genesis().time;
        let times: Vec<u32> = (1..=120).map(|height| genesis + height * 1_000).collect();
        let script = witness_script_hash(&[OP_TRUE]);
        let coins = [
            (1, 10, true),
            (2, 50, false),
            (3, 90, false),
            (4, 100, false),
        ]
        .map(|(tag, height, is_coinbase)| {
            let coin = coin(script.clone(), VALUE, height, is_coinbase);
            (confirmed(tag), coin)
        })
        .to_vec();
        let mut chain = chain_at(&times, coins);
        let parent = spend(&[confirmed(4)], &[VALUE - 1_000]);
        let unconfirmed = output_of(&parent);
        const DISABLED: u32 = 1 << 31;
        const TIME: u32 = 1 << 22;
        let rows = [
            (
                2,
                vec![
                    (confirmed(1), 70),
                    (confirmed(2), DISABLED + 9),
                    (confirmed(3), u32::MAX),
                ],
                (80, 0, Some(10)),
                true,
            ),
            (
                2,
                vec![(confirmed(2), TIME + 10), (confirmed(3), 20)],
                (110, 44_000 + 5_120, Some(90)),
                false,
            ),
            (
                2,
                vec![(unconfirmed, 0), (confirmed(2), 0)],
                (121, 0, Some(50)),
                false,
            ),
            (2, vec![(unconfirmed, TIME)], (0, 115_000, None), false),
            (1, vec![(confirmed(1), 70)], (0, 0, None), true),
        ];
        for (version, inputs, (height_min, time_min, highest), spends_coinbase) in rows {
            let mut pool = pool(100_000_000);
            assert_eq!(pool.accept(&mut chain, parent.clone(), 5), Ok(()));
            let outputs = spend(&[confirmed(1)], &[VALUE / 2]).outputs().to_vec();
            let inputs = inputs
                .into_iter()
                .map(|(previous_output, sequence)| crate::transaction::TxIn {
                    previous_output,
                    script_sig: Vec::new(),
                    sequence,
                    witness: witness(&[vec![OP_TRUE]]),
                })
                .collect();
            let transaction =
                crate::transaction::Transaction::new(version, inputs, outputs, 0).unwrap();
            let txid = transaction.txid();
            assert_eq!(pool.accept(&mut chain, transaction, 9), Ok(()));
            let entry = pool.get(txid).unwrap();
            let median_time_past_min = if time_min == 0 {
                0
            } else {
                u64::from(genesis) + time_min
            };
            assert_eq!(
                entry.lock_points,
                crate::mempool::LockPoints {
                    height_min,
                    median_time_past_min,
                    highest_input: highest.map(|height| crate::mempool::InputBlock {
                        height,
                        hash: chain.header_hash_at(height),
                    }),
                }
            );
            assert_eq!(entry.spends_coinbase, spends_coinbase);
            assert_eq!((entry.time, entry.height), (9, 120));
        }
    }

    #[test]
    fn random_transactions_agree_with_the_model() {
        let mut rng = crate::cluster_linearize::Rng::new(378);
        let mut outcomes = std::collections::BTreeSet::new();
        for run in 0..400 {
            let mut data = Vec::new();
            for _ in 0..120 {
                data.extend(rng.next().to_le_bytes());
            }
            match run % 3 {
                0 => data[..2].fill(0xff),
                1 => data[1] = 0x10,
                _ => {}
            }
            outcomes.extend(support::mempool_accept(&data));
        }
        assert!(outcomes.iter().eq(&OUTCOMES), "{outcomes:?}");
    }

    #[test]
    fn cold_multi_input_transaction_batches_utxo_prefetch_and_storage_lock() {
        let genesis = support::NETWORK.genesis();
        let mut prev = genesis;
        let headers: Vec<crate::block::BlockHeader> = (1..=10u32)
            .map(|height| {
                prev = crate::block::BlockHeader {
                    prev: prev.hash(),
                    time: genesis.time + height * 600,
                    ..prev
                };
                prev
            })
            .collect();
        let script = witness_script_hash(&[OP_TRUE]);
        let make_outpoint = |tag: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&tag.to_le_bytes());
            crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array(bytes),
                vout: 0,
            }
        };
        let make_key = |outpoint| crate::transaction::NonNullOutPoint::new(outpoint).unwrap();
        let make_forest_coin = |value: i64, out_num: u64| {
            crate::utxo_forest::ForestCoin::new(
                crate::transaction::Amount::from_satoshis(value).unwrap(),
                crate::transaction::SpendableScript::new(script.clone()).unwrap(),
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                crate::utxo_forest::OutNum::new(out_num).unwrap(),
            )
        };

        let cold_count = 64u32;
        let mut flushed_coins = Vec::with_capacity(cold_count as usize);
        for index in 0..cold_count {
            let outpoint = make_outpoint(index + 1);
            flushed_coins.push((
                make_key(outpoint),
                make_forest_coin(VALUE, u64::from(index)),
            ));
        }
        let nursery_spent_outpoint = make_outpoint(1);
        let nursery_live_1 = make_outpoint(500);
        let nursery_live_2 = make_outpoint(501);
        let nursery_live_3 = make_outpoint(502);
        let nursery_coins = vec![
            (
                make_key(nursery_live_1),
                make_forest_coin(VALUE, u64::from(cold_count)),
            ),
            (
                make_key(nursery_live_2),
                make_forest_coin(VALUE, u64::from(cold_count) + 1),
            ),
            (
                make_key(nursery_live_3),
                make_forest_coin(VALUE, u64::from(cold_count) + 2),
            ),
        ];

        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let nursery_spent_entry = flushed_coins[0].clone();
        let mut chain = crate::chain::ChainInner::with_forest_coins(
            support::NETWORK,
            &headers,
            storage.clone(),
            flushed_coins,
            nursery_coins,
            vec![nursery_spent_entry],
        );
        let mut pool = pool(100_000_000);

        let parent_inputs = vec![crate::transaction::TxIn {
            previous_output: nursery_live_1,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: witness(&[vec![OP_TRUE]]),
        }];
        let parent_outputs = vec![
            crate::transaction::TxOut {
                value: VALUE - 2_000,
                script_pubkey: script.clone(),
            },
            crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0x42],
            },
        ];
        let parent =
            crate::transaction::Transaction::new(2, parent_inputs, parent_outputs, 0).unwrap();
        let parent_spendable = crate::transaction::OutPoint {
            txid: parent.txid(),
            vout: 0,
        };
        let parent_unspendable = crate::transaction::OutPoint {
            txid: parent.txid(),
            vout: 1,
        };
        let parent_oob = crate::transaction::OutPoint {
            txid: parent.txid(),
            vout: 9,
        };

        let locks_before = chain.persistent_lock_count();
        let prefetches_before = chain.forest_prefetch_calls();
        let sectors_before = storage.disk().reads.sectors;
        assert_eq!(pool.accept(&mut chain, parent, 0), Ok(()));
        assert_eq!(chain.persistent_lock_count(), locks_before);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before);
        assert_eq!(storage.disk().reads.sectors, sectors_before);

        let unconfirmed_only = spend(&[parent_spendable], &[VALUE - 4_000]);
        let unconfirmed_child_out = output_of(&unconfirmed_only);
        assert_eq!(pool.accept(&mut chain, unconfirmed_only, 0), Ok(()));
        assert_eq!(chain.persistent_lock_count(), locks_before);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before);
        assert_eq!(storage.disk().reads.sectors, sectors_before);

        let tombstone_tx = spend(&[nursery_spent_outpoint], &[VALUE - 2_000]);
        assert_eq!(
            pool.accept(&mut chain, tombstone_tx, 0),
            Err(super::Rule::MissingInputs.into())
        );
        assert_eq!(chain.persistent_lock_count(), locks_before);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before);
        assert_eq!(storage.disk().reads.sectors, sectors_before);

        storage
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::Other);
        for inputs in [
            [nursery_spent_outpoint, make_outpoint(2)],
            [make_outpoint(2), nursery_spent_outpoint],
        ] {
            let transaction = spend(&inputs, &[VALUE - 2_000]);
            assert_eq!(
                pool.accept(&mut chain, transaction, 0),
                Err(super::Rule::MissingInputs.into())
            );
            assert_eq!(chain.persistent_lock_count(), locks_before);
            assert_eq!(chain.forest_prefetch_calls(), prefetches_before);
        }
        storage.disk().clear_fail();

        for invalid_unconfirmed in [parent_unspendable, parent_oob] {
            let short_circuit_tx = spend(
                &[make_outpoint(2), invalid_unconfirmed, make_outpoint(3)],
                &[VALUE - 2_000],
            );
            assert_eq!(
                pool.accept(&mut chain, short_circuit_tx, 0),
                Err(super::Rule::MissingInputs.into())
            );
            assert_eq!(chain.persistent_lock_count(), locks_before);
            assert_eq!(chain.forest_prefetch_calls(), prefetches_before);
            assert_eq!(storage.disk().reads.sectors, sectors_before);
        }

        let mut mixed_inputs = Vec::new();
        mixed_inputs.push(unconfirmed_child_out);
        for index in 2..42u32 {
            mixed_inputs.push(make_outpoint(index));
        }
        mixed_inputs.push(nursery_live_2);
        let total_in = (VALUE - 4_000) + 41 * VALUE;
        let cold_tx = spend(&mixed_inputs, &[total_in - 20_000]);
        assert_eq!(pool.accept(&mut chain, cold_tx, 0), Ok(()));
        assert_eq!(chain.persistent_lock_count(), locks_before + 1);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before + 1);
        assert_eq!(
            chain.last_forest_prefetch_in_flight_max(),
            crate::utxo_forest::PREFETCH_IN_FLIGHT_MAX
        );
        assert!(storage.disk().reads.sectors > sectors_before);

        let locks_before = chain.persistent_lock_count();
        let prefetches_before = chain.forest_prefetch_calls();
        let missing_cold_tx = spend(
            &[make_outpoint(42), make_outpoint(999), make_outpoint(43)],
            &[VALUE - 2_000],
        );
        assert_eq!(
            pool.accept(&mut chain, missing_cold_tx, 0),
            Err(super::Rule::MissingInputs.into())
        );
        assert_eq!(chain.persistent_lock_count(), locks_before + 1);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before + 1);

        let stats_before = *pool.watch_stats().borrow();
        storage
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::Other);
        let io_err_tx = spend(&[make_outpoint(44), make_outpoint(45)], &[VALUE - 2_000]);
        let result = pool.accept(&mut chain, io_err_tx, 0);
        storage.disk().clear_fail();
        assert!(matches!(
            result,
            Err(super::Error::Fault(super::Fault::Storage(_)))
        ));
        let stats_after = *pool.watch_stats().borrow();
        assert_eq!(stats_after.accepts, stats_before.accepts);
        assert_eq!(stats_after.rejects, stats_before.rejects);
        assert_eq!(stats_after.errors.accept, stats_before.errors.accept + 1);
        assert_eq!(stats_after.errors.sync, stats_before.errors.sync);

        storage
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::Other);
        let capped_tx = spend(&[make_outpoint(44), make_outpoint(45)], &[VALUE - 2_000]);
        let saved = crate::mempool_persist::SavedEntry {
            transaction: capped_tx.clone(),
            time: 0,
            unbroadcast: false,
        };
        let result = pool.send(&mut chain, capped_tx, u64::MAX, 0);
        storage.disk().clear_fail();
        storage
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::Other);
        let reloaded = pool.reload(&mut chain, vec![saved], 0, || {
            Ok::<(), std::convert::Infallible>(())
        });
        storage.disk().clear_fail();
        assert!(matches!(
            reloaded,
            Err(crate::chain::OpenProgressError::Open(
                crate::storage::OpenError::Io(_)
            ))
        ));
        assert!(matches!(
            result,
            Err(super::SendError::Accept(super::Error::Fault(
                super::Fault::Storage(_)
            )))
        ));
        let stats_capped = *pool.watch_stats().borrow();
        assert_eq!(stats_capped.errors.accept, stats_after.errors.accept + 1);

        let nursery_only_tx = spend(&[nursery_live_3], &[VALUE - 2_000]);
        let locks_before = chain.persistent_lock_count();
        let prefetches_before = chain.forest_prefetch_calls();
        assert_eq!(pool.accept(&mut chain, nursery_only_tx, 0), Ok(()));
        assert_eq!(chain.persistent_lock_count(), locks_before);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before);
    }

    fn spend_version(
        version: u32,
        inputs: &[OutPoint],
        values: &[i64],
    ) -> crate::transaction::Transaction {
        let outputs = values
            .iter()
            .map(|&value| crate::transaction::TxOut {
                value,
                script_pubkey: witness_script_hash(&[OP_TRUE]),
            })
            .collect();
        spend_version_to(version, inputs, vec![vec![OP_TRUE]], outputs)
    }

    fn spend_version_to(
        version: u32,
        inputs: &[OutPoint],
        stack: Vec<Vec<u8>>,
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        let inputs = inputs
            .iter()
            .map(|&previous_output| crate::transaction::TxIn {
                previous_output,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&stack),
            })
            .collect();
        crate::transaction::Transaction::new(version, inputs, outputs, 0).unwrap()
    }

    fn padded_op_return(size: usize) -> crate::transaction::TxOut {
        let mut script = vec![crate::script::OP_RETURN];
        let mut remaining = size;
        while remaining > 0 {
            let chunk = remaining.min(75);
            script.push(u8::try_from(chunk).unwrap());
            script.extend(std::iter::repeat_n(0x42, chunk));
            remaining -= chunk;
        }
        crate::transaction::TxOut {
            value: 0,
            script_pubkey: script,
        }
    }

    fn tx_with_exact_vsize(
        version: u32,
        inputs: &[OutPoint],
        value: i64,
        target_vsize: usize,
    ) -> crate::transaction::Transaction {
        let base_output = crate::transaction::TxOut {
            value,
            script_pubkey: witness_script_hash(&[OP_TRUE]),
        };
        let mut padding = target_vsize.saturating_sub(150);
        loop {
            let tx = spend_version_to(
                version,
                inputs,
                vec![vec![OP_TRUE]],
                vec![base_output.clone(), padded_op_return(padding)],
            );
            let vsize = crate::policy::virtual_size(tx.weight(), 0);
            if vsize == target_vsize {
                return tx;
            }
            if vsize < target_vsize {
                padding += 1;
            } else {
                padding -= 1;
            }
        }
    }

    #[test]
    fn truc_version_inheritance_is_enforced() {
        let mut chain = chain_with(&[VALUE, VALUE]);
        let mut pool = pool(100_000_000);

        let v3_parent = spend_version(3, &[confirmed(1)], &[VALUE - 1_000]);
        let v3_out = output_of(&v3_parent);
        assert_eq!(pool.accept(&mut chain, v3_parent, 0), Ok(()));

        let v2_child = spend_version(2, &[v3_out], &[VALUE - 2_000]);
        assert_eq!(
            answer(pool.accept(&mut chain, v2_child, 0)),
            "non-TRUC-truc-parent"
        );

        let v2_parent = spend_version(2, &[confirmed(2)], &[VALUE - 1_000]);
        let v2_out = output_of(&v2_parent);
        assert_eq!(pool.accept(&mut chain, v2_parent, 0), Ok(()));

        let v3_child_of_v2 = spend_version(3, &[v2_out], &[VALUE - 2_000]);
        assert_eq!(
            answer(pool.accept(&mut chain, v3_child_of_v2, 0)),
            "TRUC-non-truc-parent"
        );

        let v3_child = spend_version(3, &[v3_out], &[VALUE - 2_000]);
        assert_eq!(pool.accept(&mut chain, v3_child, 0), Ok(()));
        pool.assert_consistent();
    }

    #[test]
    fn truc_size_limits_are_enforced() {
        let mut chain = chain_with(&[VALUE, VALUE]);
        let mut pool = pool(100_000_000);

        let too_big_parent = tx_with_exact_vsize(3, &[confirmed(1)], VALUE - 20_000, 10_001);
        assert_eq!(
            answer(pool.accept(&mut chain, too_big_parent, 0)),
            "TRUC-tx-too-large"
        );

        let max_parent = tx_with_exact_vsize(3, &[confirmed(1)], VALUE - 20_000, 10_000);
        let parent_out = output_of(&max_parent);
        assert_eq!(pool.accept(&mut chain, max_parent, 0), Ok(()));

        let too_big_child = tx_with_exact_vsize(3, &[parent_out], VALUE - 25_000, 1_001);
        assert_eq!(
            answer(pool.accept(&mut chain, too_big_child, 0)),
            "TRUC-child-too-large"
        );

        let max_child = tx_with_exact_vsize(3, &[parent_out], VALUE - 25_000, 1_000);
        assert_eq!(pool.accept(&mut chain, max_child, 0), Ok(()));
        pool.assert_consistent();
    }

    #[test]
    fn truc_ancestor_and_descendant_limits_are_enforced() {
        let mut chain = chain_with(&[VALUE, VALUE, VALUE]);
        let mut pool = pool(100_000_000);

        let p1 = spend_version(3, &[confirmed(1)], &[VALUE / 2 - 1_000, VALUE / 2 - 1_000]);
        let p2 = spend_version(3, &[confirmed(2)], &[VALUE - 1_000]);
        let p1_out0 = OutPoint {
            txid: p1.txid(),
            vout: 0,
        };
        let p1_out1 = OutPoint {
            txid: p1.txid(),
            vout: 1,
        };
        let p2_out0 = output_of(&p2);
        assert_eq!(pool.accept(&mut chain, p1, 0), Ok(()));
        assert_eq!(pool.accept(&mut chain, p2, 0), Ok(()));

        let two_parents = spend_version(3, &[p1_out0, p2_out0], &[VALUE - 3_000]);
        assert_eq!(
            answer(pool.accept(&mut chain, two_parents, 0)),
            "TRUC-ancestor-limit"
        );

        let child = spend_version(3, &[p1_out0], &[VALUE / 2 - 2_000]);
        let child_out = output_of(&child);
        assert_eq!(pool.accept(&mut chain, child, 0), Ok(()));

        let grandchild = spend_version(3, &[child_out], &[VALUE / 2 - 3_000]);
        assert_eq!(
            answer(pool.accept(&mut chain, grandchild, 0)),
            "TRUC-ancestor-limit"
        );

        let sibling = spend_version(3, &[p1_out1], &[VALUE / 2 - 5_000]);
        let unrelated = spend_version(3, &[confirmed(3)], &[VALUE - 1_000]);
        let tested = pool
            .test_accept(&mut chain, vec![sibling, unrelated], 0)
            .unwrap();
        assert_eq!(
            tested,
            vec![Err(super::Reject::Rule(super::Rule::TrucDescendantLimit))]
        );

        let pkg_parent = spend_version(3, &[confirmed(3)], &[VALUE / 2 - 1_000, VALUE / 2 - 1_000]);
        let pkg_c1 = spend_version(
            3,
            &[OutPoint {
                txid: pkg_parent.txid(),
                vout: 0,
            }],
            &[VALUE / 2 - 2_000],
        );
        let pkg_c2 = spend_version(
            3,
            &[OutPoint {
                txid: pkg_parent.txid(),
                vout: 1,
            }],
            &[VALUE / 2 - 5_000],
        );
        let pkg_tested = pool
            .test_accept(&mut chain, vec![pkg_parent, pkg_c1, pkg_c2], 0)
            .unwrap();
        assert_eq!(pkg_tested.len(), 3);
        assert!(pkg_tested[0].is_ok());
        assert!(pkg_tested[1].is_ok());
        assert_eq!(
            pkg_tested[2],
            Err(super::Reject::Rule(super::Rule::TrucDescendantLimit))
        );
        pool.assert_consistent();
    }

    #[test]
    fn truc_sibling_eviction_runs_feerate_diagram_rbf() {
        let mut chain = chain_with(&[VALUE]);
        let mut pool = pool(100_000_000);

        let parent = spend_version(3, &[confirmed(1)], &[VALUE / 2 - 1_000, VALUE / 2 - 1_000]);
        let p_out0 = OutPoint {
            txid: parent.txid(),
            vout: 0,
        };
        let p_out1 = OutPoint {
            txid: parent.txid(),
            vout: 1,
        };
        assert_eq!(pool.accept(&mut chain, parent.clone(), 0), Ok(()));

        let child1 = spend_version(3, &[p_out0], &[VALUE / 2 - 2_000]);
        let child1_txid = child1.txid();
        assert_eq!(pool.accept(&mut chain, child1, 0), Ok(()));

        let low_fee_sibling = spend_version(3, &[p_out1], &[VALUE / 2 - 2_000]);
        assert_eq!(
            answer(pool.accept(&mut chain, low_fee_sibling, 0)),
            "insufficient fee"
        );
        assert!(pool.get(child1_txid).is_some());

        let worse_diagram_sibling = tx_with_exact_vsize(3, &[p_out1], VALUE / 2 - 2_200, 900);
        assert_eq!(
            answer(pool.accept(&mut chain, worse_diagram_sibling, 0)),
            "replacement-failed"
        );
        assert!(pool.get(child1_txid).is_some());

        let better_sibling = spend_version(3, &[p_out1], &[VALUE / 2 - 4_000]);
        let better_txid = better_sibling.txid();
        assert_eq!(pool.accept(&mut chain, better_sibling, 0), Ok(()));
        assert!(pool.get(parent.txid()).is_some());
        assert!(pool.get(child1_txid).is_none());
        assert!(pool.get(better_txid).is_some());
        assert_eq!(pool.watch_stats().borrow().evictions.replaced, 1);
        pool.assert_consistent();
    }

    #[test]
    fn ephemeral_dust_requires_zero_fee_and_same_package_spend() {
        let mut chain = chain_with(&[VALUE, VALUE]);
        let mut pool = pool(100_000_000);
        let script = witness_script_hash(&[OP_TRUE]);
        let anchor = vec![OP_TRUE, 2, 0x4e, 0x73];

        let fee_paying_dust = spend_version_to(
            3,
            &[confirmed(1)],
            vec![vec![OP_TRUE]],
            vec![
                crate::transaction::TxOut {
                    value: VALUE - 1_000,
                    script_pubkey: script.clone(),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: anchor.clone(),
                },
            ],
        );
        assert_eq!(
            answer(pool.accept(&mut chain, fee_paying_dust.clone(), 0)),
            "tx with dust output must be 0-fee"
        );

        let zero_fee_dust = spend_version_to(
            3,
            &[confirmed(1)],
            vec![vec![OP_TRUE]],
            vec![
                crate::transaction::TxOut {
                    value: VALUE,
                    script_pubkey: script.clone(),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: anchor.clone(),
                },
            ],
        );
        assert_eq!(
            answer(pool.accept(&mut chain, zero_fee_dust.clone(), 0)),
            "missing-ephemeral-spends"
        );
        assert_eq!(
            pool.test_accept(&mut chain, vec![zero_fee_dust.clone()], 0)
                .unwrap(),
            vec![Err(super::Reject::Rule(
                super::Rule::MissingEphemeralSpends
            ))]
        );

        let dust_out = OutPoint {
            txid: zero_fee_dust.txid(),
            vout: 1,
        };
        let non_dust_out = OutPoint {
            txid: zero_fee_dust.txid(),
            vout: 0,
        };

        let child_skips_dust = spend_version(3, &[non_dust_out], &[VALUE - 1_000]);
        let res = pool
            .test_accept(&mut chain, vec![zero_fee_dust.clone(), child_skips_dust], 0)
            .unwrap();
        assert_eq!(
            res,
            vec![Err(super::Reject::Rule(
                super::Rule::MissingEphemeralSpends
            ))]
        );

        let child_spends_dust_low_fee = spend_version_to(
            3,
            &[non_dust_out, dust_out],
            vec![vec![OP_TRUE]],
            vec![crate::transaction::TxOut {
                value: VALUE - 20,
                script_pubkey: script.clone(),
            }],
        );
        let child_spends_dust_low_fee = crate::transaction::Transaction::new(
            3,
            vec![
                crate::transaction::TxIn {
                    previous_output: non_dust_out,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                },
                crate::transaction::TxIn {
                    previous_output: dust_out,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[]),
                },
            ],
            child_spends_dust_low_fee.outputs().to_vec(),
            0,
        )
        .unwrap();
        let ephemeral_vsize =
            zero_fee_dust.weight().div_ceil(4) + child_spends_dust_low_fee.weight().div_ceil(4);
        let low_fee_reject = Err(super::Reject::Detailed(
            super::RejectDetail::BelowMinRelayFee {
                fee: satoshis(20),
                fee_sats_min: crate::policy::min_relay_fee(ephemeral_vsize),
            },
        ));
        let res = pool
            .test_accept(
                &mut chain,
                vec![zero_fee_dust.clone(), child_spends_dust_low_fee.clone()],
                0,
            )
            .unwrap();
        assert_eq!(res.len(), 2);
        assert!(res[0].is_ok());
        assert_eq!(res[1], low_fee_reject);

        let unrelated = spend_version(2, &[confirmed(2)], &[VALUE - 50_000]);
        let res = pool
            .test_accept(
                &mut chain,
                vec![unrelated, zero_fee_dust.clone(), child_spends_dust_low_fee],
                0,
            )
            .unwrap();
        assert_eq!(res.len(), 3);
        assert_eq!(res[2], low_fee_reject);

        let child_spends_dust = crate::transaction::Transaction::new(
            3,
            vec![
                crate::transaction::TxIn {
                    previous_output: non_dust_out,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                },
                crate::transaction::TxIn {
                    previous_output: dust_out,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[]),
                },
            ],
            vec![crate::transaction::TxOut {
                value: VALUE - 1_000,
                script_pubkey: script,
            }],
            0,
        )
        .unwrap();
        let res = pool
            .test_accept(&mut chain, vec![zero_fee_dust, child_spends_dust], 0)
            .unwrap();
        assert_eq!(res.len(), 2);
        assert!(res[0].is_ok());
        assert!(res[1].is_ok());
        assert_eq!(res[0].unwrap().fee.satoshis(), 0);
        assert_eq!(res[1].unwrap().fee.satoshis(), 1_000);
        pool.assert_consistent();
    }

    fn satoshis(value: i64) -> crate::transaction::Amount {
        crate::transaction::Amount::from_satoshis(value).unwrap()
    }

    #[test]
    fn a_fee_reject_carries_the_fee_and_the_least_fee() {
        let mut chain = chain_with(&[VALUE; 3]);
        let good = spend(&[confirmed(1)], &[VALUE - 5_000]);
        let cheap = spend(&[confirmed(2)], &[VALUE - 1_000]);
        let free = spend(&[confirmed(3)], &[VALUE]);
        let bumped = spend(&[confirmed(1)], &[VALUE - 5_001]);
        let costly = spend(&[confirmed(2)], &[VALUE - 50_000]);
        let virtual_size = good.weight().div_ceil(4);
        for transaction in [&cheap, &free, &bumped, &costly] {
            assert_eq!(transaction.weight().div_ceil(4), virtual_size);
        }
        let relay_fee = crate::policy::min_relay_fee(virtual_size);

        let mut open = pool(100_000_000);
        assert_eq!(open.accept(&mut chain, good.clone(), 0), Ok(()));
        for (transaction, detail, text) in [
            (
                free,
                super::RejectDetail::BelowMinRelayFee {
                    fee: satoshis(0),
                    fee_sats_min: relay_fee,
                },
                format!("min relay fee not met, 0 < {relay_fee}"),
            ),
            (
                bumped,
                super::RejectDetail::ReplacementFeeTooLow {
                    fee: satoshis(5_001),
                    replaced_fee_sats: 5_000,
                    additional_fee_sats_min: relay_fee,
                },
                format!("insufficient fee, 5001 < 5000 + {relay_fee}"),
            ),
        ] {
            let reject = super::Reject::Detailed(detail);
            assert_eq!(
                open.accept(&mut chain, transaction, 0),
                Err(super::Error::Reject(reject))
            );
            assert_eq!(reject.to_string(), text);
        }
        assert_eq!(
            open.send(&mut chain, costly, 10_000, 0),
            Err(super::SendError::FeeTooHigh {
                tested: super::Tested {
                    fee: satoshis(50_000),
                    virtual_size,
                },
                sat_per_kvb_max: 10_000,
            })
        );

        assert_eq!(open.accept(&mut chain, cheap.clone(), 0), Ok(()));
        let bytes = open.watch_stats().borrow().bytes;
        let mut full = pool(bytes - 1);
        assert_eq!(full.accept(&mut chain, good, 0), Ok(()));
        assert_eq!(
            full.accept(&mut chain, cheap.clone(), 0),
            Err(super::Rule::MempoolFull.into())
        );
        let fee_sats_min = crate::policy::fee_at_rate(full.min_fee_rate(0), virtual_size);
        assert!(fee_sats_min > 1_000);
        let reject = super::Reject::Detailed(super::RejectDetail::BelowMempoolMinFee {
            fee: satoshis(1_000),
            fee_sats_min,
        });
        assert_eq!(
            full.accept(&mut chain, cheap, 0),
            Err(super::Error::Reject(reject))
        );
        assert_eq!(
            reject.to_string(),
            format!("mempool min fee not met, 1000 < {fee_sats_min}")
        );
    }

    #[test]
    fn reload_preserves_times_and_unbroadcast_and_skips_expired_and_rejected() {
        let mut chain = chain_with(&[VALUE, VALUE, VALUE]);
        let now = 2_000_000;
        let parent_time = now - 500;
        let child_time = now - 200;
        let oldest_time = now - crate::mempool::EXPIRY_SECS;
        let expired_time = oldest_time - 1;

        let parent = spend(&[confirmed(1)], &[VALUE - 2_000]);
        let parent_txid = parent.txid();
        let child = spend(&[output_of(&parent)], &[VALUE - 4_000]);
        let child_txid = child.txid();
        let expired = spend(&[confirmed(2)], &[VALUE - 2_000]);
        let expired_txid = expired.txid();
        let missing = spend(&[confirmed(99)], &[VALUE - 2_000]);
        let missing_txid = missing.txid();
        let valid_after = spend(&[confirmed(3)], &[VALUE - 2_000]);
        let valid_after_txid = valid_after.txid();

        let entries = vec![
            crate::mempool_persist::SavedEntry {
                transaction: parent,
                time: parent_time,
                unbroadcast: true,
            },
            crate::mempool_persist::SavedEntry {
                transaction: child,
                time: child_time,
                unbroadcast: false,
            },
            crate::mempool_persist::SavedEntry {
                transaction: expired,
                time: expired_time,
                unbroadcast: true,
            },
            crate::mempool_persist::SavedEntry {
                transaction: missing,
                time: now - 100,
                unbroadcast: false,
            },
            crate::mempool_persist::SavedEntry {
                transaction: valid_after,
                time: oldest_time,
                unbroadcast: true,
            },
        ];

        let mut pool = crate::mempool::Mempool::new(crate::mempool::DEFAULT_MEMPOOL_BYTES, 1);
        let stopped = pool.reload(&mut chain, entries.clone(), now, || Err("stopped"));
        assert!(matches!(
            stopped,
            Err(crate::chain::OpenProgressError::Progress("stopped"))
        ));
        assert_eq!(pool.info(now).total.count, 0);

        let mut visited = 0;
        let count_entry = || {
            visited += 1;
            Ok::<(), std::convert::Infallible>(())
        };
        pool.reload(&mut chain, entries.clone(), now, count_entry)
            .unwrap();
        assert_eq!(visited, entries.len());
        assert_eq!(pool.info(now).total.count, 3);

        assert_eq!(pool.get(parent_txid).unwrap().time, parent_time);
        assert_eq!(pool.get(child_txid).unwrap().time, child_time);
        assert!(pool.get(expired_txid).is_none());
        assert!(pool.get(missing_txid).is_none());
        assert_eq!(pool.get(valid_after_txid).unwrap().time, oldest_time);

        assert!(pool.describe(parent_txid).unwrap().unwrap().is_unbroadcast);
        assert!(!pool.describe(child_txid).unwrap().unwrap().is_unbroadcast);
        assert!(
            pool.describe(valid_after_txid)
                .unwrap()
                .unwrap()
                .is_unbroadcast
        );

        let snapshot = pool.snapshot_for_persist().unwrap();
        let parent_pos = snapshot
            .iter()
            .position(|entry| entry.transaction.txid() == parent_txid)
            .unwrap();
        let child_pos = snapshot
            .iter()
            .position(|entry| entry.transaction.txid() == child_txid)
            .unwrap();
        assert!(parent_pos < child_pos);
    }

    #[test]
    fn fuzz_seeds_agree_with_the_model() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/mempool_accept");
        let mut outcomes = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(directory).unwrap() {
            let data = std::fs::read(entry.unwrap().path()).unwrap();
            outcomes.extend(support::mempool_accept(&data));
        }
        assert!(outcomes.iter().eq(&OUTCOMES), "{outcomes:?}");
    }
}

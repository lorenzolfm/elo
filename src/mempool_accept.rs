type Coin = crate::mempool::Coin;
type Resolved<'a> = crate::transaction::ResolvedInputs<'a, &'a Coin>;

pub(crate) const PACKAGE_COUNT_MAX: usize = 25;

pub(crate) const PACKAGE_WEIGHT_MAX: usize = 404_000;

const _: () = assert!(PACKAGE_COUNT_MAX == 25);
const _: () = assert!(PACKAGE_WEIGHT_MAX == 404_000);
const _: () = assert!(PACKAGE_WEIGHT_MAX >= crate::policy::STANDARD_TX_WEIGHT_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PackageError {
    TooManyTransactions,
    TooLarge,
    ContainsDuplicates,
    NotSorted,
    ConflictInPackage,
    NotChildWithParents,
}

impl PackageError {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            PackageError::TooManyTransactions => "package-too-many-transactions",
            PackageError::TooLarge => "package-too-large",
            PackageError::ContainsDuplicates => "package-contains-duplicates",
            PackageError::NotSorted => "package-not-sorted",
            PackageError::ConflictInPackage => "conflict-in-package",
            PackageError::NotChildWithParents => "package-not-child-with-parents",
        }
    }
}

pub(crate) fn is_child_with_parents(transactions: &[crate::transaction::Transaction]) -> bool {
    let Some((child, parents)) = transactions.split_last() else {
        return false;
    };
    if parents.is_empty() {
        return false;
    }
    let child_inputs: std::collections::HashSet<crate::mempool::Hash> = child
        .inputs()
        .iter()
        .map(|input| input.previous_output.txid)
        .collect();
    parents
        .iter()
        .all(|parent| child_inputs.contains(&parent.txid()))
}

pub(crate) fn is_child_with_parents_tree(transactions: &[crate::transaction::Transaction]) -> bool {
    if !is_child_with_parents(transactions) {
        return false;
    }
    let parents = &transactions[..transactions.len() - 1];
    let parent_txids: std::collections::HashSet<crate::mempool::Hash> = parents
        .iter()
        .map(crate::transaction::Transaction::txid)
        .collect();
    parents.iter().all(|parent| {
        parent
            .inputs()
            .iter()
            .all(|input| !parent_txids.contains(&input.previous_output.txid))
    })
}

pub(crate) fn check_package(
    transactions: &[crate::transaction::Transaction],
) -> Result<(), PackageError> {
    assert!(!transactions.is_empty());
    if transactions.len() > PACKAGE_COUNT_MAX {
        return Err(PackageError::TooManyTransactions);
    }
    if transactions.len() == 1 {
        return Ok(());
    }
    let weight: usize = transactions
        .iter()
        .map(crate::transaction::Transaction::weight)
        .fold(0_usize, usize::saturating_add);
    if weight > PACKAGE_WEIGHT_MAX {
        return Err(PackageError::TooLarge);
    }
    let txids: Vec<crate::mempool::Hash> = transactions
        .iter()
        .map(crate::transaction::Transaction::txid)
        .collect();
    assert_eq!(txids.len(), transactions.len());
    let mut later: std::collections::HashSet<crate::mempool::Hash> =
        txids.iter().copied().collect();
    if later.len() != txids.len() {
        return Err(PackageError::ContainsDuplicates);
    }
    for (transaction, txid) in transactions.iter().zip(&txids) {
        if transaction
            .inputs()
            .iter()
            .any(|input| later.contains(&input.previous_output.txid))
        {
            return Err(PackageError::NotSorted);
        }
        assert!(later.remove(txid));
    }
    assert!(later.is_empty());
    let mut spent = std::collections::HashSet::new();
    for transaction in transactions {
        let outpoints: Vec<_> = transaction
            .inputs()
            .iter()
            .map(|input| input.previous_output)
            .collect();
        if outpoints.iter().any(|outpoint| spent.contains(outpoint)) {
            return Err(PackageError::ConflictInPackage);
        }
        spent.extend(outpoints);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PackageTxReject {
    Policy(Reject),
    FeeTooHigh(FeeTooHigh),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PackageTxOutcome {
    Accepted {
        tested: Tested,
        effective_fee_sats: i64,
        effective_vsize: usize,
        effective_includes: Vec<crate::mempool::Hash>,
    },
    AlreadyInMempool {
        tested: Tested,
    },
    AlreadyInMempoolOtherWitness {
        other_wtxid: crate::mempool::Hash,
    },
    Rejected(PackageTxReject),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PackageTxResult {
    pub(crate) txid: crate::mempool::Hash,
    pub(crate) wtxid: crate::mempool::Hash,
    pub(crate) outcome: PackageTxOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SubmittedTx {
    pub(crate) txid: crate::mempool::Hash,
    pub(crate) wtxid: crate::mempool::Hash,
}

impl SubmittedTx {
    fn new(transaction: &crate::transaction::Transaction) -> SubmittedTx {
        SubmittedTx {
            txid: transaction.txid(),
            wtxid: transaction.wtxid(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PackageResult {
    Invalid {
        error: PackageError,
        submitted: Vec<SubmittedTx>,
    },
    Evaluated {
        tx_results: Vec<PackageTxResult>,
        replaced_transactions: Vec<crate::mempool::Hash>,
        accepted_txids: Vec<crate::mempool::Hash>,
    },
}

impl PackageResult {
    pub(crate) fn is_success(&self) -> bool {
        match self {
            PackageResult::Invalid { .. } => false,
            PackageResult::Evaluated { tx_results, .. } => tx_results
                .iter()
                .all(|result| !matches!(result.outcome, PackageTxOutcome::Rejected(_))),
        }
    }

    pub(crate) fn package_msg(&self) -> &'static str {
        match self {
            PackageResult::Invalid { error, .. } => error.name(),
            PackageResult::Evaluated { .. } if self.is_success() => "success",
            PackageResult::Evaluated { .. } => "transaction failed",
        }
    }

    pub(crate) fn tx_results(&self) -> &[PackageTxResult] {
        match self {
            PackageResult::Invalid { .. } => &[],
            PackageResult::Evaluated { tx_results, .. } => tx_results,
        }
    }

    pub(crate) fn replaced_transactions(&self) -> &[crate::mempool::Hash] {
        match self {
            PackageResult::Invalid { .. } => &[],
            PackageResult::Evaluated {
                replaced_transactions,
                ..
            } => replaced_transactions,
        }
    }

    pub(crate) fn accepted_txids(&self) -> &[crate::mempool::Hash] {
        match self {
            PackageResult::Invalid { .. } => &[],
            PackageResult::Evaluated { accepted_txids, .. } => accepted_txids,
        }
    }
}

pub(crate) fn is_fee_reject(reject: Reject) -> bool {
    matches!(
        reject,
        Reject::Detailed(
            RejectDetail::BelowMempoolMinFee { .. }
                | RejectDetail::BelowMinRelayFee { .. }
                | RejectDetail::ReplacementFeeTooLow { .. }
        ) | Reject::Rule(Rule::DiagramNotBetter)
    )
}

pub(crate) fn is_single_tx_reconsiderable(reject: Reject) -> bool {
    is_fee_reject(reject) || reject == Reject::Rule(Rule::MempoolFull)
}

const TRUC_VIOLATION: &str = "TRUC-violation";

const MISSING_EPHEMERAL_SPENDS: &str = "missing-ephemeral-spends";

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

            pub(crate) const fn name(self) -> &'static str {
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
        fee_sats: i64,
        fee_sats_min: u64,
    },
    BelowMinRelayFee {
        fee_sats: i64,
        fee_sats_min: u64,
    },
    ReplacementFeeTooLow {
        fee_sats: i64,
        replaced_fee_sats: i64,
        additional_fee_sats_min: u64,
    },
    TrucVersionMismatch {
        version: u32,
        parent: crate::mempool::Hash,
        parent_version: u32,
    },
    TrucTxSizeTooLarge {
        virtual_size: usize,
    },
    TrucTooManyParents {
        parent_count: usize,
    },
    TrucChildSizeTooLarge {
        parent: crate::mempool::Hash,
        virtual_size: usize,
    },
    TrucHasGrandparent {
        parent: crate::mempool::Hash,
        grandparent: crate::mempool::Hash,
    },
    TrucTooManySiblings {
        parent: crate::mempool::Hash,
        sibling_count: usize,
    },
    TrucSiblingNotEvictable {
        parent: crate::mempool::Hash,
        sibling: crate::mempool::Hash,
        sibling_parent_count: usize,
        sibling_child_count: usize,
    },
    TrucPackageSiblingConflict {
        sibling: crate::mempool::Hash,
    },
    EphemeralDustWithFee {
        fee_sats: i64,
        outpoint: crate::transaction::NonNullOutPoint,
    },
    MissingEphemeralSpend {
        outpoint: crate::transaction::NonNullOutPoint,
    },
    PackageRbfHasMempoolParents {
        parent: crate::mempool::Hash,
    },
    PackageRbfFeerateNotHigher,
    PackageRbfTooManyParents {
        parent_count: usize,
    },
}

impl RejectDetail {
    const fn name(self) -> &'static str {
        match self {
            RejectDetail::BelowMempoolMinFee { .. } => BELOW_MEMPOOL_MIN_FEE,
            RejectDetail::BelowMinRelayFee { .. } => BELOW_MIN_RELAY_FEE,
            RejectDetail::ReplacementFeeTooLow { .. } => REPLACEMENT_FEE_TOO_LOW,
            RejectDetail::TrucVersionMismatch { .. }
            | RejectDetail::TrucTxSizeTooLarge { .. }
            | RejectDetail::TrucTooManyParents { .. }
            | RejectDetail::TrucChildSizeTooLarge { .. }
            | RejectDetail::TrucHasGrandparent { .. }
            | RejectDetail::TrucTooManySiblings { .. }
            | RejectDetail::TrucSiblingNotEvictable { .. }
            | RejectDetail::TrucPackageSiblingConflict { .. } => TRUC_VIOLATION,
            RejectDetail::EphemeralDustWithFee { .. } => Rule::Dust.name(),
            RejectDetail::MissingEphemeralSpend { .. } => MISSING_EPHEMERAL_SPENDS,
            RejectDetail::PackageRbfHasMempoolParents { .. }
            | RejectDetail::PackageRbfFeerateNotHigher
            | RejectDetail::PackageRbfTooManyParents { .. } => Rule::DiagramNotBetter.name(),
        }
    }
}

impl std::fmt::Display for RejectDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RejectDetail::BelowMempoolMinFee {
                fee_sats,
                fee_sats_min,
            }
            | RejectDetail::BelowMinRelayFee {
                fee_sats,
                fee_sats_min,
            } => {
                write!(f, "{fee_sats} < {fee_sats_min}")
            }
            RejectDetail::ReplacementFeeTooLow {
                fee_sats,
                replaced_fee_sats,
                additional_fee_sats_min,
            } => write!(
                f,
                "{fee_sats} < {replaced_fee_sats} + {additional_fee_sats_min}",
            ),
            RejectDetail::TrucVersionMismatch {
                version,
                parent,
                parent_version,
            } => {
                assert_ne!(
                    *version == crate::policy::TRUC_VERSION,
                    *parent_version == crate::policy::TRUC_VERSION
                );
                write!(
                    f,
                    "version {version} transaction cannot spend version {parent_version} unconfirmed parent {}",
                    crate::chain::hash_display(*parent)
                )
            }
            RejectDetail::TrucTxSizeTooLarge { virtual_size } => {
                assert!(*virtual_size > crate::policy::TRUC_VSIZE_MAX);
                write!(
                    f,
                    "tx vsize {virtual_size} > {}",
                    crate::policy::TRUC_VSIZE_MAX
                )
            }
            RejectDetail::TrucTooManyParents { parent_count } => {
                assert!(*parent_count > 1);
                write!(f, "{parent_count} unconfirmed parents exceeds limit 1")
            }
            RejectDetail::TrucChildSizeTooLarge {
                parent,
                virtual_size,
            } => {
                assert!(*virtual_size > crate::policy::TRUC_CHILD_VSIZE_MAX);
                write!(
                    f,
                    "child tx vsize {virtual_size} > {} for parent {}",
                    crate::policy::TRUC_CHILD_VSIZE_MAX,
                    crate::chain::hash_display(*parent)
                )
            }
            RejectDetail::TrucHasGrandparent {
                parent,
                grandparent,
            } => {
                assert_ne!(parent, grandparent);
                write!(
                    f,
                    "parent {} already has unconfirmed parent {}",
                    crate::chain::hash_display(*parent),
                    crate::chain::hash_display(*grandparent)
                )
            }
            RejectDetail::TrucTooManySiblings {
                parent,
                sibling_count,
            } => {
                assert!(*sibling_count > 1);
                write!(
                    f,
                    "parent {} already has {sibling_count} unconfirmed children",
                    crate::chain::hash_display(*parent)
                )
            }
            RejectDetail::TrucSiblingNotEvictable {
                parent,
                sibling,
                sibling_parent_count,
                sibling_child_count,
            } => {
                assert_ne!(parent, sibling);
                assert!(*sibling_parent_count >= 1);
                assert!(*sibling_parent_count > 1 || *sibling_child_count > 0);
                write!(
                    f,
                    "sibling {} of parent {} cannot be evicted ({sibling_parent_count} unconfirmed parents, {sibling_child_count} unconfirmed children)",
                    crate::chain::hash_display(*sibling),
                    crate::chain::hash_display(*parent)
                )
            }
            RejectDetail::TrucPackageSiblingConflict { sibling } => write!(
                f,
                "package cannot evict sibling {}",
                crate::chain::hash_display(*sibling)
            ),
            RejectDetail::EphemeralDustWithFee { fee_sats, outpoint } => {
                assert_ne!(*fee_sats, 0);
                let outpoint = outpoint.outpoint();
                write!(
                    f,
                    "ephemeral dust output {}:{} requires 0 fee, got {fee_sats}",
                    crate::chain::hash_display(outpoint.txid),
                    outpoint.vout,
                )
            }
            RejectDetail::MissingEphemeralSpend { outpoint } => {
                let outpoint = outpoint.outpoint();
                write!(
                    f,
                    "unspent ephemeral dust output {}:{}",
                    crate::chain::hash_display(outpoint.txid),
                    outpoint.vout
                )
            }
            RejectDetail::PackageRbfHasMempoolParents { parent } => write!(
                f,
                "package RBF cannot spend unconfirmed parent {}",
                crate::chain::hash_display(*parent)
            ),
            RejectDetail::PackageRbfFeerateNotHigher => {
                f.write_str("package feerate does not exceed parent feerate")
            }
            RejectDetail::PackageRbfTooManyParents { parent_count } => {
                assert!(*parent_count > 1);
                write!(f, "package RBF requires 1 parent, got {parent_count}")
            }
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
    truc: u64,
    missing_ephemeral_spends: u64,
    below_mempool_min_fee: u64,
    below_min_relay_fee: u64,
    replacement_fee_too_low: u64,
    policy_script: u64,
    consensus_script: u64,
}

impl Rejects {
    pub(crate) const NONE: Rejects = Rejects {
        rules: [0; Rule::ALL.len()],
        truc: 0,
        missing_ephemeral_spends: 0,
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
                RejectDetail::TrucVersionMismatch { .. }
                | RejectDetail::TrucTxSizeTooLarge { .. }
                | RejectDetail::TrucTooManyParents { .. }
                | RejectDetail::TrucChildSizeTooLarge { .. }
                | RejectDetail::TrucHasGrandparent { .. }
                | RejectDetail::TrucTooManySiblings { .. }
                | RejectDetail::TrucSiblingNotEvictable { .. }
                | RejectDetail::TrucPackageSiblingConflict { .. } => &mut self.truc,
                RejectDetail::EphemeralDustWithFee { .. } => &mut self.rules[Rule::Dust as usize],
                RejectDetail::MissingEphemeralSpend { .. } => &mut self.missing_ephemeral_spends,
                RejectDetail::PackageRbfHasMempoolParents { .. }
                | RejectDetail::PackageRbfFeerateNotHigher
                | RejectDetail::PackageRbfTooManyParents { .. } => {
                    &mut self.rules[Rule::DiagramNotBetter as usize]
                }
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
                (TRUC_VIOLATION, self.truc),
                (MISSING_EPHEMERAL_SPENDS, self.missing_ephemeral_spends),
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
    fee_sats: i64,
    virtual_size: usize,
    mempool_min_sat_per_kvb: u64,
) -> Result<(), RejectDetail> {
    let fee_sats_min = crate::policy::fee_at_rate(mempool_min_sat_per_kvb, virtual_size);
    if fee_sats_min > 0 && i128::from(fee_sats) < i128::from(fee_sats_min) {
        return Err(RejectDetail::BelowMempoolMinFee {
            fee_sats,
            fee_sats_min,
        });
    }
    let fee_sats_min = crate::policy::min_relay_fee(virtual_size);
    if i128::from(fee_sats) < i128::from(fee_sats_min) {
        return Err(RejectDetail::BelowMinRelayFee {
            fee_sats,
            fee_sats_min,
        });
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
enum Origin {
    Single,
    PackageTestAccept,
    Reorg,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tested {
    pub(crate) fee: crate::transaction::Amount,
    pub(crate) modified_fee_sats: i64,
    pub(crate) virtual_size: usize,
}

impl Tested {
    pub(crate) fn effective_sat_per_kvb(self) -> u64 {
        crate::mempool::sat_per_kvb(self.modified_fee_sats, self.virtual_size)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FeeTooHigh {
    fee_sats: i64,
    virtual_size: usize,
    sat_per_kvb_max: std::num::NonZeroU64,
}

impl FeeTooHigh {
    pub(crate) fn check_base(
        tested: Tested,
        sat_per_kvb_max: Option<std::num::NonZeroU64>,
    ) -> Result<(), FeeTooHigh> {
        FeeTooHigh::check(tested.fee.satoshis(), tested.virtual_size, sat_per_kvb_max)
    }

    pub(crate) fn check_modified(
        tested: Tested,
        sat_per_kvb_max: Option<std::num::NonZeroU64>,
    ) -> Result<(), FeeTooHigh> {
        FeeTooHigh::check(
            tested.modified_fee_sats,
            tested.virtual_size,
            sat_per_kvb_max,
        )
    }

    fn check(
        fee_sats: i64,
        virtual_size: usize,
        sat_per_kvb_max: Option<std::num::NonZeroU64>,
    ) -> Result<(), FeeTooHigh> {
        assert!(virtual_size > 0);
        let Some(sat_per_kvb_max) = sat_per_kvb_max else {
            return Ok(());
        };
        let fee_sats_max = crate::policy::fee_at_rate(sat_per_kvb_max.get(), virtual_size);
        assert!(fee_sats_max > 0);
        if i128::from(fee_sats) <= i128::from(fee_sats_max) {
            return Ok(());
        }
        Err(FeeTooHigh {
            fee_sats,
            virtual_size,
            sat_per_kvb_max,
        })
    }

    pub(crate) fn sat_per_kvb(self) -> u64 {
        crate::mempool::sat_per_kvb(self.fee_sats, self.virtual_size)
    }

    pub(crate) fn sat_per_kvb_max(self) -> std::num::NonZeroU64 {
        self.sat_per_kvb_max
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendError {
    Accept(Error),
    Confirmed,
    FeeTooHigh(FeeTooHigh),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    Accepted,
    AlreadyInMempool,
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

fn check_replacement_fee(
    changes: &mut crate::mempool::ChangeSet<'_>,
    conflicts: &[crate::mempool::Hash],
    tested: Tested,
) -> Result<crate::mempool::Replacements, Error> {
    assert!(!conflicts.is_empty());
    assert!(tested.virtual_size > 0);
    let replaced = match changes.conflict_totals(conflicts)? {
        crate::mempool::ConflictTotals::TooManyClusters
        | crate::mempool::ConflictTotals::TooManyTransactions => {
            return Err(Rule::TooManyReplacements.into());
        }
        crate::mempool::ConflictTotals::Replaced(replaced) => replaced,
    };
    let relay_fee = crate::policy::fee_at_rate(
        crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB,
        tested.virtual_size,
    );
    let additional = i128::from(tested.modified_fee_sats) - i128::from(replaced.total.fee_sats);
    if additional >= i128::from(relay_fee) {
        return Ok(replaced);
    }
    Err(RejectDetail::ReplacementFeeTooLow {
        fee_sats: tested.modified_fee_sats,
        replaced_fee_sats: replaced.total.fee_sats,
        additional_fee_sats_min: relay_fee,
    }
    .into())
}

fn stage(
    changes: &mut crate::mempool::ChangeSet<'_>,
    entries: impl ExactSizeIterator<Item = ScriptCheckedEntry>,
    replacements: Option<crate::mempool::Replacements>,
) -> Result<(), Error> {
    assert!(entries.len() > 0);
    assert!(entries.len() <= PACKAGE_COUNT_MAX);
    let replacing = replacements.is_some();
    if let Some(replacements) = replacements {
        assert!(entries.len() <= 2);
        changes.remove_replacements(replacements)?;
    }
    for ScriptCheckedEntry(entry) in entries {
        let txid = entry.transaction.txid();
        changes.add(entry).map_err(|error| match error {
            crate::mempool::Error::ParentRemoved => Rule::SpendsConflict.into(),
            error => Error::from(error),
        })?;
        assert!(changes.has_txid(txid));
    }
    if changes.is_oversized() {
        return Err(Rule::ClusterTooLarge.into());
    }
    if replacing && !changes.improves_diagram()? {
        return Err(Rule::DiagramNotBetter.into());
    }
    Ok(())
}

fn dust_outpoint(
    transaction: &crate::transaction::CheckedRegularTransaction,
) -> Option<crate::transaction::NonNullOutPoint> {
    let mut dust = crate::policy::dust_outputs(transaction);
    let vout = dust.next()?;
    assert!(dust.next().is_none());
    Some(crate::transaction::NonNullOutPoint::from_txid_vout(
        transaction.txid(),
        vout,
    ))
}

fn check_dust_spends(
    changes: &crate::mempool::ChangeSet<'_>,
    transaction: &crate::transaction::CheckedRegularTransaction,
    extra_parents: &[&crate::mempool::Entry],
) -> Result<(), RejectDetail> {
    let spends = |dust| {
        transaction
            .inputs()
            .any(|input| input.previous_output() == dust)
    };
    let unspent = changes
        .unconfirmed_parents(transaction, extra_parents)
        .into_iter()
        .filter_map(|parent| dust_outpoint(parent.transaction.checked()))
        .find(|&dust| !spends(dust));
    match unspent {
        None => Ok(()),
        Some(outpoint) => {
            assert_ne!(outpoint.outpoint().txid, transaction.txid());
            Err(RejectDetail::MissingEphemeralSpend { outpoint })
        }
    }
}

fn is_truc(transaction: &crate::transaction::CheckedRegularTransaction) -> bool {
    transaction.version() == crate::policy::TRUC_VERSION
}

fn check_truc(
    changes: &crate::mempool::ChangeSet<'_>,
    transaction: &crate::transaction::CheckedRegularTransaction,
    virtual_size: usize,
    conflicts: &[crate::mempool::Hash],
    extra_parents: &[&crate::mempool::Entry],
) -> Result<Option<crate::mempool::Hash>, RejectDetail> {
    assert!(virtual_size > 0);
    let parents = changes.unconfirmed_parents(transaction, extra_parents);
    if let Some(parent) = parents
        .iter()
        .map(|parent| parent.transaction.checked())
        .find(|parent| is_truc(parent) != is_truc(transaction))
    {
        assert_ne!(transaction.version(), parent.version());
        assert_ne!(parent.txid(), transaction.txid());
        return Err(RejectDetail::TrucVersionMismatch {
            version: transaction.version(),
            parent: parent.txid(),
            parent_version: parent.version(),
        });
    }
    if !is_truc(transaction) {
        return Ok(None);
    }
    if virtual_size > crate::policy::TRUC_VSIZE_MAX {
        return Err(RejectDetail::TrucTxSizeTooLarge { virtual_size });
    }
    let parent = match parents.as_slice() {
        [] => return Ok(None),
        [parent] => parent.transaction.checked(),
        [_, _, ..] => {
            return Err(RejectDetail::TrucTooManyParents {
                parent_count: parents.len(),
            });
        }
    };
    assert_ne!(parent.txid(), transaction.txid());
    if virtual_size > crate::policy::TRUC_CHILD_VSIZE_MAX {
        return Err(RejectDetail::TrucChildSizeTooLarge {
            parent: parent.txid(),
            virtual_size,
        });
    }
    let grandparents = changes.unconfirmed_parents(parent, &[]);
    if let Some(grandparent) = grandparents.first() {
        assert_ne!(grandparent.transaction.txid(), parent.txid());
        assert_ne!(grandparent.transaction.txid(), transaction.txid());
        return Err(RejectDetail::TrucHasGrandparent {
            parent: parent.txid(),
            grandparent: grandparent.transaction.txid(),
        });
    }
    let siblings = changes.unconfirmed_children(parent.txid());
    let is_sibling_replaced = siblings
        .iter()
        .any(|sibling| conflicts.contains(&sibling.transaction.txid()));
    if is_sibling_replaced {
        return Ok(None);
    }
    let sibling = match siblings.as_slice() {
        [] => return Ok(None),
        [sibling] => sibling.transaction.checked(),
        [_, _, ..] => {
            return Err(RejectDetail::TrucTooManySiblings {
                parent: parent.txid(),
                sibling_count: siblings.len(),
            });
        }
    };
    assert_ne!(sibling.txid(), parent.txid());
    assert_ne!(sibling.txid(), transaction.txid());
    let sibling_parent_count = changes.unconfirmed_parents(sibling, &[]).len();
    let sibling_child_count = changes.unconfirmed_children(sibling.txid()).len();
    assert!(sibling_parent_count >= 1);
    if sibling_parent_count > 1 || sibling_child_count > 0 {
        return Err(RejectDetail::TrucSiblingNotEvictable {
            parent: parent.txid(),
            sibling: sibling.txid(),
            sibling_parent_count,
            sibling_child_count,
        });
    }
    assert!(!conflicts.contains(&sibling.txid()));
    Ok(Some(sibling.txid()))
}

struct PreparedEntry {
    entry: crate::mempool::Entry,
    tested: Tested,
    dust: Option<crate::transaction::NonNullOutPoint>,
    conflicts: Vec<crate::mempool::Hash>,
    next: NextBlock,
    coins: Vec<Coin>,
}

struct ScriptCheckedEntry(crate::mempool::Entry);

impl PreparedEntry {
    fn verify_scripts(
        self,
        chain: &mut crate::chain::ChainInner,
    ) -> Result<ScriptCheckedEntry, Reject> {
        check_scripts(
            chain,
            self.next,
            &self.entry.transaction.checked_arc(),
            &self.coins,
        )?;
        Ok(ScriptCheckedEntry(self.entry))
    }
}

fn prepare_entry(
    changes: &crate::mempool::ChangeSet<'_>,
    chain: &mut crate::chain::ChainInner,
    transaction: crate::transaction::Transaction,
    entry_time: u64,
    allow_conflicts: bool,
    extra_parents: &[&crate::mempool::Entry],
) -> Result<PreparedEntry, Error> {
    let standard = crate::policy::check_transaction(&transaction);
    let transaction =
        crate::mempool::UnconfirmedTransaction::new(transaction).map_err(Rule::from)?;
    standard.map_err(Rule::from)?;
    let next = NextBlock::on(chain);
    if !next.is_final(transaction.checked()) {
        return Err(Rule::NonFinal.into());
    }
    check_unknown(changes, &transaction)?;
    let conflicts = match changes.conflicts(&transaction) {
        Some(conflicts) if allow_conflicts || conflicts.is_empty() => conflicts,
        None if allow_conflicts => return Err(Rule::TooManyReplacements.into()),
        _ => return Err(Rule::Conflict.into()),
    };

    let unconfirmed = |outpoint| changes.unconfirmed_coin(outpoint, extra_parents);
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
    let fee_delta = changes.fee_delta_sats(transaction.txid());
    let modified_fee_sats = crate::mempool::modified_fee_sats(fee, fee_delta);
    crate::policy::check_inputs(&resolved, |coin| coin.output()).map_err(Rule::from)?;
    let dust = dust_outpoint(transaction.checked());
    if let Some(outpoint) = dust
        && (fee != crate::transaction::Amount::ZERO || modified_fee_sats != 0)
    {
        assert_eq!(outpoint.outpoint().txid, transaction.txid());
        let fee_sats = if fee != crate::transaction::Amount::ZERO {
            fee.satoshis()
        } else {
            modified_fee_sats
        };
        assert_ne!(fee_sats, 0);
        return Err(RejectDetail::EphemeralDustWithFee { fee_sats, outpoint }.into());
    }
    let sigops_cost = crate::policy::sigops_cost(&resolved, |coin| coin.output());
    crate::policy::check_sigops_cost(sigops_cost).map_err(Rule::from)?;

    let input_coins: Box<[(crate::mempool::ScriptHash, crate::transaction::Amount)]> = coins
        .iter()
        .map(|coin| {
            let output = coin.output();
            (
                crate::txindex::script_hash(output.script_pubkey().as_slice()),
                output.value(),
            )
        })
        .collect();
    assert_eq!(
        input_coins.len(),
        transaction.checked().inputs_count().get()
    );
    let entry = crate::mempool::Entry {
        transaction,
        fee,
        sigops_cost,
        time: entry_time,
        height: next.height.get() - 1,
        spends_coinbase: coins.iter().any(is_coinbase),
        lock_points,
        input_coins,
    };
    let tested = Tested {
        fee,
        modified_fee_sats,
        virtual_size: entry.virtual_size(),
    };
    assert!(tested.virtual_size > 0);
    Ok(PreparedEntry {
        entry,
        tested,
        dust,
        conflicts,
        next,
        coins,
    })
}

fn check_and_stage(
    changes: &mut crate::mempool::ChangeSet<'_>,
    chain: &mut crate::chain::ChainInner,
    transaction: crate::transaction::Transaction,
    entry_time: u64,
    now: u64,
    origin: Origin,
) -> Result<Tested, Error> {
    let prepared = prepare_entry(
        changes,
        chain,
        transaction,
        entry_time,
        origin != Origin::PackageTestAccept,
        &[],
    )?;
    check_prepared_and_stage(changes, chain, prepared, now, origin)
}

fn check_prepared_and_stage(
    changes: &mut crate::mempool::ChangeSet<'_>,
    chain: &mut crate::chain::ChainInner,
    mut prepared: PreparedEntry,
    now: u64,
    origin: Origin,
) -> Result<Tested, Error> {
    let tested = prepared.tested;
    let checked = prepared.entry.transaction.checked();
    let conflicts = &mut prepared.conflicts;
    if origin != Origin::Reorg {
        const { assert!(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB > 0) };
        check_fee(
            tested.modified_fee_sats,
            tested.virtual_size,
            changes.min_fee_rate(now),
        )?;
        assert!(prepared.dust.is_none());
        if let Some(sibling) = check_truc(changes, checked, tested.virtual_size, conflicts, &[])? {
            if origin == Origin::PackageTestAccept {
                return Err(RejectDetail::TrucPackageSiblingConflict { sibling }.into());
            }
            conflicts.push(sibling);
        }
    }
    let replacements = if conflicts.is_empty() {
        None
    } else {
        Some(check_replacement_fee(changes, conflicts, tested)?)
    };
    if origin != Origin::Reorg {
        check_dust_spends(changes, checked, &[])?;
    }
    let entry = prepared.verify_scripts(chain)?;
    stage(changes, std::iter::once(entry), replacements)?;
    Ok(tested)
}

fn prepare_subpackage_tx(
    changes: &crate::mempool::ChangeSet<'_>,
    chain: &mut crate::chain::ChainInner,
    transaction: crate::transaction::Transaction,
    now: u64,
    extra_parents: &[&crate::mempool::Entry],
) -> Result<PreparedEntry, Error> {
    let prepared = prepare_entry(changes, chain, transaction, now, true, extra_parents)?;
    let checked = prepared.entry.transaction.checked();
    if let Some(sibling) = check_truc(
        changes,
        checked,
        prepared.tested.virtual_size,
        &prepared.conflicts,
        extra_parents,
    )? {
        return Err(RejectDetail::TrucPackageSiblingConflict { sibling }.into());
    }
    check_dust_spends(changes, checked, extra_parents)?;
    Ok(prepared)
}

enum SingleAttemptError {
    Reject(Reject),
    FeeTooHigh(FeeTooHigh),
    Fault(Fault),
}

impl From<Error> for SingleAttemptError {
    fn from(error: Error) -> Self {
        match error {
            Error::Reject(reject) => Self::Reject(reject),
            Error::Fault(fault) => Self::Fault(fault),
        }
    }
}

struct SubPackageAccepted<'a> {
    parents: Vec<(&'a DeferredTx, Tested)>,
    child: Tested,
    package: Tested,
    replaced: Vec<crate::mempool::Hash>,
}

enum SubPackageFailure<'a> {
    Parent {
        parent: &'a DeferredTx,
        reject: PackageTxReject,
    },
    Child(PackageTxReject),
    Package(Reject),
    Fault(Fault),
}

struct DeferredTx {
    index: usize,
    transaction: crate::transaction::Transaction,
    txid: crate::mempool::Hash,
    wtxid: crate::mempool::Hash,
    reject: Reject,
}

fn deferred_parents<'a>(
    deferred: &'a [DeferredTx],
    child: &crate::transaction::Transaction,
) -> Vec<&'a DeferredTx> {
    assert!(deferred.len() < PACKAGE_COUNT_MAX);
    assert!(!child.inputs().is_empty());
    deferred
        .iter()
        .filter(|parent| {
            child
                .inputs()
                .iter()
                .any(|input| input.previous_output.txid == parent.txid)
        })
        .collect()
}

fn package_rbf_mempool_parent(
    changes: &crate::mempool::ChangeSet<'_>,
    parent: &crate::transaction::CheckedRegularTransaction,
    child: &crate::transaction::CheckedRegularTransaction,
) -> Option<crate::mempool::Hash> {
    let parent_txid = parent.txid();
    let child_txid = child.txid();
    assert_ne!(parent_txid, child_txid);
    if let Some(entry) = changes.unconfirmed_parents(parent, &[]).into_iter().next() {
        let txid = entry.transaction.txid();
        assert_ne!(txid, parent_txid);
        assert_ne!(txid, child_txid);
        return Some(txid);
    }
    let entry = changes
        .unconfirmed_parents(child, &[])
        .into_iter()
        .find(|entry| entry.transaction.txid() != parent_txid)?;
    let txid = entry.transaction.txid();
    assert_ne!(txid, parent_txid);
    assert_ne!(txid, child_txid);
    Some(txid)
}

fn package_feerate_exceeds_parent(parent: Tested, package: Tested) -> bool {
    assert!(parent.virtual_size > 0);
    assert!(package.virtual_size > parent.virtual_size);
    const { assert!(usize::BITS < i128::BITS) };
    let parent_vsize = i128::try_from(parent.virtual_size).expect("usize fits in i128");
    let package_vsize = i128::try_from(package.virtual_size).expect("usize fits in i128");
    let package_lhs = i128::from(package.modified_fee_sats)
        .checked_mul(parent_vsize)
        .expect("package feerate cross-product fits in i128");
    let parent_rhs = i128::from(parent.modified_fee_sats)
        .checked_mul(package_vsize)
        .expect("parent feerate cross-product fits in i128");
    package_lhs > parent_rhs
}

fn push_unique_hashes(
    target: &mut Vec<crate::mempool::Hash>,
    additions: impl IntoIterator<Item = crate::mempool::Hash>,
) {
    for hash in additions {
        if !target.contains(&hash) {
            target.push(hash);
        }
    }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ImportOptions {
    pub(crate) use_current_time: bool,
    pub(crate) apply_unbroadcast_set: bool,
    pub(crate) broadcast_transactions: bool,
}

impl Default for ImportOptions {
    fn default() -> ImportOptions {
        ImportOptions {
            use_current_time: true,
            apply_unbroadcast_set: false,
            broadcast_transactions: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImportResult {
    pub(crate) report: crate::mempool_persist::ReloadReport,
    pub(crate) accepted_txids: Vec<crate::mempool::Hash>,
}

#[derive(Debug)]
pub(crate) struct ImportStorageError {
    pub(crate) accepted_txids: Vec<crate::mempool::Hash>,
    pub(crate) error: crate::storage::StorageError,
}

enum IngestSavedMode<'a> {
    Import {
        use_current_time: bool,
        apply_unbroadcast_set: bool,
        accepted_txids: &'a mut Vec<crate::mempool::Hash>,
    },
    Reload,
}

enum IngestSavedError<E> {
    Progress(E),
    Storage(crate::storage::StorageError),
}

impl crate::mempool::Mempool {
    pub(crate) fn accept(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: crate::transaction::Transaction,
        now: u64,
    ) -> Result<(), Error> {
        let result = self.check_and_add(chain, transaction, now, now);
        self.record_accept_result(chain, now, result);
        result.map(|_| ())
    }

    fn record_accept_result(
        &mut self,
        chain: &crate::chain::ChainInner,
        now: u64,
        result: Result<crate::mempool::Hash, Error>,
    ) {
        match result {
            Ok(txid) => {
                if chain.is_current(now) {
                    self.track_fee(txid);
                }
                self.count_accepts(1);
            }
            Err(Error::Reject(reject)) => self.count_reject(reject),
            Err(Error::Fault(_)) => self.count_accept_error(),
        }
    }

    fn check_and_add(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: crate::transaction::Transaction,
        entry_time: u64,
        now: u64,
    ) -> Result<crate::mempool::Hash, Error> {
        let txid = transaction.txid();
        let (changes, _) = self.stage_single(chain, transaction, entry_time, now)?;
        changes.commit(now)?;
        self.verify_committed(txid)
    }

    fn stage_single(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: crate::transaction::Transaction,
        entry_time: u64,
        now: u64,
    ) -> Result<(crate::mempool::ChangeSet<'_>, Tested), Error> {
        assert!(entry_time >= now.saturating_sub(crate::mempool::EXPIRY_SECS));
        let mut changes = self.change_set()?;
        let tested = check_and_stage(
            &mut changes,
            chain,
            transaction,
            entry_time,
            now,
            Origin::Single,
        )?;
        Ok((changes, tested))
    }

    fn verify_committed(&self, txid: crate::mempool::Hash) -> Result<crate::mempool::Hash, Error> {
        let entry = self.get(txid).ok_or(Rule::MempoolFull)?;
        assert_eq!(entry.transaction.txid(), txid);
        Ok(txid)
    }

    fn ingest_saved_entries<E>(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        entries: Vec<crate::mempool_persist::SavedEntry>,
        now: u64,
        mut mode: IngestSavedMode<'_>,
        mut on_entry: impl FnMut() -> Result<(), E>,
    ) -> Result<crate::mempool_persist::ReloadReport, IngestSavedError<E>> {
        assert!(entries.len() <= crate::mempool_persist::ENTRIES_MAX);
        if let IngestSavedMode::Import { accepted_txids, .. } = &mode {
            assert!(accepted_txids.is_empty());
        }
        let total = u64::try_from(entries.len()).expect("entry count fits in u64");
        let cutoff = now.saturating_sub(crate::mempool::EXPIRY_SECS);
        let mut report = crate::mempool_persist::ReloadReport::default();
        for saved in entries {
            on_entry().map_err(IngestSavedError::Progress)?;
            let entry_time = match mode {
                IngestSavedMode::Import {
                    use_current_time: true,
                    ..
                } => now,
                IngestSavedMode::Import {
                    use_current_time: false,
                    ..
                }
                | IngestSavedMode::Reload => {
                    if saved.time < cutoff {
                        report.expired += 1;
                        continue;
                    }
                    saved.time
                }
            };
            assert!(entry_time >= cutoff);
            let added = self.check_and_add(chain, saved.transaction, entry_time, now);
            if matches!(mode, IngestSavedMode::Reload) {
                self.reset_sequence();
            }
            match added {
                Ok(txid) => {
                    match &mut mode {
                        IngestSavedMode::Import {
                            apply_unbroadcast_set,
                            accepted_txids,
                            ..
                        } => {
                            if *apply_unbroadcast_set && saved.unbroadcast {
                                self.mark_unbroadcast(txid);
                            }
                            accepted_txids.push(txid);
                        }
                        IngestSavedMode::Reload => {
                            if saved.unbroadcast {
                                self.mark_unbroadcast(txid);
                            }
                        }
                    }
                    report.loaded += 1;
                }
                Err(Error::Reject(_)) => {
                    report.rejected += 1;
                }
                Err(Error::Fault(Fault::Mempool(_))) => {
                    self.count_accept_error();
                    report.errors += 1;
                }
                Err(Error::Fault(Fault::Storage(error))) => {
                    if let IngestSavedMode::Import { accepted_txids, .. } = &mode {
                        assert_eq!(
                            u64::try_from(accepted_txids.len())
                                .expect("accepted count fits in u64"),
                            report.loaded
                        );
                    }
                    return Err(IngestSavedError::Storage(error));
                }
            }
        }
        assert_eq!(
            report.loaded + report.expired + report.rejected + report.errors,
            total
        );
        if let IngestSavedMode::Import {
            use_current_time,
            accepted_txids,
            ..
        } = &mode
        {
            if *use_current_time {
                assert_eq!(report.expired, 0);
            }
            assert_eq!(
                u64::try_from(accepted_txids.len()).expect("accepted count fits in u64"),
                report.loaded
            );
        }
        Ok(report)
    }

    pub(crate) fn import(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        entries: Vec<crate::mempool_persist::SavedEntry>,
        now: u64,
        options: ImportOptions,
    ) -> Result<ImportResult, ImportStorageError> {
        let entry_count = entries.len();
        assert!(entry_count <= crate::mempool_persist::ENTRIES_MAX);
        let mut accepted_txids = Vec::new();
        match self.ingest_saved_entries(
            chain,
            entries,
            now,
            IngestSavedMode::Import {
                use_current_time: options.use_current_time,
                apply_unbroadcast_set: options.apply_unbroadcast_set,
                accepted_txids: &mut accepted_txids,
            },
            || Ok::<(), std::convert::Infallible>(()),
        ) {
            Ok(report) => {
                assert_eq!(
                    u64::try_from(accepted_txids.len()).expect("accepted count fits in u64"),
                    report.loaded
                );
                Ok(ImportResult {
                    report,
                    accepted_txids,
                })
            }
            Err(IngestSavedError::Progress(never)) => match never {},
            Err(IngestSavedError::Storage(error)) => {
                assert!(accepted_txids.len() < entry_count);
                Err(ImportStorageError {
                    accepted_txids,
                    error,
                })
            }
        }
    }

    pub(crate) fn reload<E>(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        entries: Vec<crate::mempool_persist::SavedEntry>,
        now: u64,
        on_entry: impl FnMut() -> Result<(), E>,
    ) -> Result<crate::mempool_persist::ReloadReport, crate::chain::OpenProgressError<E>> {
        assert!(entries.len() <= crate::mempool_persist::ENTRIES_MAX);
        let report =
            match self.ingest_saved_entries(chain, entries, now, IngestSavedMode::Reload, on_entry)
            {
                Ok(report) => report,
                Err(IngestSavedError::Progress(error)) => {
                    return Err(crate::chain::OpenProgressError::Progress(error));
                }
                Err(IngestSavedError::Storage(error)) => {
                    return Err(crate::storage::OpenError::Io(error).into());
                }
            };
        self.reset_sequence();
        assert!(!self.has_pending_sequence_events());
        Ok(report)
    }

    pub(crate) fn test_accept(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transactions: Vec<crate::transaction::Transaction>,
        now: u64,
    ) -> Result<Vec<Result<Tested, Reject>>, Fault> {
        assert!(!transactions.is_empty());
        assert!(transactions.len() <= PACKAGE_COUNT_MAX);
        let origin = if transactions.len() == 1 {
            Origin::Single
        } else {
            Origin::PackageTestAccept
        };
        let mut results = Vec::with_capacity(transactions.len());
        let mut changes = self.change_set()?;
        for transaction in transactions {
            match check_and_stage(&mut changes, chain, transaction, now, now, origin) {
                Ok(tested) => results.push(Ok(tested)),
                Err(Error::Reject(reject)) => {
                    results.push(Err(reject));
                    break;
                }
                Err(Error::Fault(fault)) => return Err(fault),
            }
        }
        Ok(results)
    }

    fn accept_single_for_package(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: crate::transaction::Transaction,
        sat_per_kvb_max: Option<std::num::NonZeroU64>,
        now: u64,
    ) -> Result<(Tested, Vec<crate::mempool::Hash>), SingleAttemptError> {
        let txid = transaction.txid();
        let mut changes = self
            .change_set()
            .map_err(|e| SingleAttemptError::Fault(e.into()))?;
        let prepared = prepare_entry(&changes, chain, transaction, now, true, &[])?;
        FeeTooHigh::check_modified(prepared.tested, sat_per_kvb_max)
            .map_err(SingleAttemptError::FeeTooHigh)?;
        let tested = check_prepared_and_stage(&mut changes, chain, prepared, now, Origin::Single)?;
        let replaced = changes.removed_txids();
        changes
            .commit_without_limit()
            .map_err(|e| SingleAttemptError::Fault(e.into()))?;
        assert!(self.get(txid).is_some());
        if chain.is_current(now) {
            self.track_fee(txid);
        }
        self.count_accepts(1);
        Ok((tested, replaced))
    }

    fn accept_subpackage<'a>(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        parents: Vec<&'a DeferredTx>,
        child: crate::transaction::Transaction,
        sat_per_kvb_max: Option<std::num::NonZeroU64>,
        now: u64,
    ) -> Result<SubPackageAccepted<'a>, SubPackageFailure<'a>> {
        assert!(!parents.is_empty());
        assert!(parents.len() < PACKAGE_COUNT_MAX);
        let mut changes = self
            .change_set()
            .map_err(|e| SubPackageFailure::Fault(e.into()))?;
        let mut prepared_parents = Vec::with_capacity(parents.len());
        for parent in parents {
            let parent_prepared =
                prepare_subpackage_tx(&changes, chain, parent.transaction.clone(), now, &[])
                    .map_err(|error| match error {
                        Error::Reject(reject) => SubPackageFailure::Parent {
                            parent,
                            reject: PackageTxReject::Policy(reject),
                        },
                        Error::Fault(fault) => SubPackageFailure::Fault(fault),
                    })?;
            FeeTooHigh::check_modified(parent_prepared.tested, sat_per_kvb_max).map_err(
                |error| SubPackageFailure::Parent {
                    parent,
                    reject: PackageTxReject::FeeTooHigh(error),
                },
            )?;
            assert_eq!(parent_prepared.entry.transaction.txid(), parent.txid);
            prepared_parents.push((parent, parent_prepared));
        }
        let parent_entries: Vec<&crate::mempool::Entry> = prepared_parents
            .iter()
            .map(|(_, prepared)| &prepared.entry)
            .collect();
        let child_prepared = prepare_subpackage_tx(&changes, chain, child, now, &parent_entries)
            .map_err(|error| match error {
                Error::Reject(reject) => SubPackageFailure::Child(PackageTxReject::Policy(reject)),
                Error::Fault(fault) => SubPackageFailure::Fault(fault),
            })?;
        let child_txid = child_prepared.entry.transaction.txid();
        if let Some(outpoint) = child_prepared.dust {
            return Err(SubPackageFailure::Child(PackageTxReject::Policy(
                Reject::Detailed(RejectDetail::MissingEphemeralSpend { outpoint }),
            )));
        }
        const {
            assert!(
                (PACKAGE_COUNT_MAX as i128) * (crate::cluster_linearize::FEE_MAX as i128)
                    <= i64::MAX as i128
            );
        }
        let mut package_fee = crate::transaction::Amount::ZERO;
        let mut package_modified_fee_sats: i64 = 0;
        let mut package_vsize: usize = 0;
        for prepared in prepared_parents
            .iter()
            .map(|(_, prepared)| prepared)
            .chain(std::iter::once(&child_prepared))
        {
            package_fee =
                package_fee
                    .checked_add(prepared.tested.fee)
                    .ok_or(SubPackageFailure::Package(Reject::Rule(
                        Rule::InputValuesOutOfRange,
                    )))?;
            package_modified_fee_sats = package_modified_fee_sats
                .checked_add(prepared.tested.modified_fee_sats)
                .expect("package modified fees within FEE_MAX fit in i64");
            package_vsize = package_vsize
                .checked_add(prepared.tested.virtual_size)
                .expect("package virtual size fits in usize");
        }
        assert!(package_vsize > child_prepared.tested.virtual_size);
        let package_tested = Tested {
            fee: package_fee,
            modified_fee_sats: package_modified_fee_sats,
            virtual_size: package_vsize,
        };
        let min_fee_rate = changes.min_fee_rate(now);
        if let Err(detail) = check_fee(package_modified_fee_sats, package_vsize, min_fee_rate) {
            return Err(SubPackageFailure::Package(Reject::Detailed(detail)));
        }
        if let Err(detail) = check_fee(
            child_prepared.tested.modified_fee_sats,
            child_prepared.tested.virtual_size,
            min_fee_rate,
        ) {
            return Err(SubPackageFailure::Child(PackageTxReject::Policy(
                Reject::Detailed(detail),
            )));
        }
        FeeTooHigh::check_modified(child_prepared.tested, sat_per_kvb_max)
            .map_err(|error| SubPackageFailure::Child(PackageTxReject::FeeTooHigh(error)))?;
        let package_failure = |error| match error {
            Error::Reject(reject) => SubPackageFailure::Package(reject),
            Error::Fault(fault) => SubPackageFailure::Fault(fault),
        };
        let has_conflicts = prepared_parents
            .iter()
            .any(|(_, parent)| !parent.conflicts.is_empty())
            || !child_prepared.conflicts.is_empty();
        let replacements = if has_conflicts {
            let [(_, parent_prepared)] = prepared_parents.as_slice() else {
                return Err(SubPackageFailure::Package(Reject::Detailed(
                    RejectDetail::PackageRbfTooManyParents {
                        parent_count: prepared_parents.len(),
                    },
                )));
            };
            if let Some(parent) = package_rbf_mempool_parent(
                &changes,
                parent_prepared.entry.transaction.checked(),
                child_prepared.entry.transaction.checked(),
            ) {
                return Err(SubPackageFailure::Package(Reject::Detailed(
                    RejectDetail::PackageRbfHasMempoolParents { parent },
                )));
            }
            let mut conflicts = [
                parent_prepared.conflicts.as_slice(),
                child_prepared.conflicts.as_slice(),
            ]
            .concat();
            conflicts.sort_unstable();
            conflicts.dedup();
            let replacements = check_replacement_fee(&mut changes, &conflicts, package_tested)
                .map_err(package_failure)?;
            if !package_feerate_exceeds_parent(parent_prepared.tested, package_tested) {
                return Err(SubPackageFailure::Package(Reject::Detailed(
                    RejectDetail::PackageRbfFeerateNotHigher,
                )));
            }
            Some(replacements)
        } else {
            None
        };
        let parent_count = prepared_parents.len();
        let mut parent_tested = Vec::with_capacity(parent_count);
        let mut checked_entries = Vec::with_capacity(parent_count + 1);
        for (parent, parent_prepared) in prepared_parents {
            parent_tested.push((parent, parent_prepared.tested));
            let entry = parent_prepared.verify_scripts(chain).map_err(|reject| {
                SubPackageFailure::Parent {
                    parent,
                    reject: PackageTxReject::Policy(reject),
                }
            })?;
            checked_entries.push(entry);
        }
        let child_tested = child_prepared.tested;
        let child_entry = child_prepared
            .verify_scripts(chain)
            .map_err(|reject| SubPackageFailure::Child(PackageTxReject::Policy(reject)))?;
        checked_entries.push(child_entry);
        stage(&mut changes, checked_entries.into_iter(), replacements).map_err(package_failure)?;
        let replaced = changes.removed_txids();
        changes
            .commit_without_limit()
            .map_err(|e| SubPackageFailure::Fault(e.into()))?;
        let current = chain.is_current(now);
        for txid in parent_tested
            .iter()
            .map(|(parent, _)| parent.txid)
            .chain(std::iter::once(child_txid))
        {
            assert!(self.get(txid).is_some());
            if current {
                self.track_fee(txid);
            }
        }
        self.count_accepts(parent_count + 1);
        Ok(SubPackageAccepted {
            parents: parent_tested,
            child: child_tested,
            package: package_tested,
            replaced,
        })
    }

    fn abort_package(&mut self, fault: Fault, accepted_count: usize, now: u64) -> Fault {
        assert!(accepted_count < PACKAGE_COUNT_MAX);
        self.count_accept_error();
        if accepted_count > 0 && self.limit(now).is_err() {
            self.count_accept_error();
        }
        fault
    }

    pub(crate) fn accept_package(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transactions: Vec<crate::transaction::Transaction>,
        sat_per_kvb_max: u64,
        now: u64,
    ) -> Result<PackageResult, Fault> {
        assert!(!transactions.is_empty());
        let package_check = check_package(&transactions).and_then(|()| {
            if transactions.len() > 1 && !is_child_with_parents(&transactions) {
                Err(PackageError::NotChildWithParents)
            } else {
                Ok(())
            }
        });
        if let Err(error) = package_check {
            let submitted = transactions.iter().map(SubmittedTx::new).collect();
            return Ok(PackageResult::Invalid { error, submitted });
        }
        let tx_count = transactions.len();
        assert!(tx_count <= PACKAGE_COUNT_MAX);
        let sat_per_kvb_max = std::num::NonZeroU64::new(sat_per_kvb_max);

        let mut tx_results: Vec<Option<PackageTxResult>> = vec![None; tx_count];
        let mut replaced_transactions: Vec<crate::mempool::Hash> = Vec::new();
        let mut accepted_txids: Vec<crate::mempool::Hash> = Vec::new();
        let mut deferred: Vec<DeferredTx> = Vec::new();

        for (index, transaction) in transactions.into_iter().enumerate() {
            let txid = transaction.txid();
            let wtxid = transaction.wtxid();
            if let Some(entry) = self.get_by_wtxid(wtxid) {
                let tested = Tested {
                    fee: entry.fee,
                    modified_fee_sats: self.modified_fee_sats(entry),
                    virtual_size: entry.virtual_size(),
                };
                tx_results[index] = Some(PackageTxResult {
                    txid,
                    wtxid,
                    outcome: PackageTxOutcome::AlreadyInMempool { tested },
                });
                continue;
            }
            if let Some(entry) = self.get(txid) {
                let other_wtxid = entry.transaction.wtxid();
                assert_ne!(other_wtxid, wtxid);
                tx_results[index] = Some(PackageTxResult {
                    txid,
                    wtxid,
                    outcome: PackageTxOutcome::AlreadyInMempoolOtherWitness { other_wtxid },
                });
                continue;
            }
            match self.accept_single_for_package(chain, transaction.clone(), sat_per_kvb_max, now) {
                Ok((tested, replaced)) => {
                    accepted_txids.push(txid);
                    push_unique_hashes(&mut replaced_transactions, replaced);
                    tx_results[index] = Some(PackageTxResult {
                        txid,
                        wtxid,
                        outcome: PackageTxOutcome::Accepted {
                            tested,
                            effective_fee_sats: tested.modified_fee_sats,
                            effective_vsize: tested.virtual_size,
                            effective_includes: vec![wtxid],
                        },
                    });
                }
                Err(SingleAttemptError::Fault(fault)) => {
                    return Err(self.abort_package(fault, accepted_txids.len(), now));
                }
                Err(SingleAttemptError::FeeTooHigh(fee_too_high)) => {
                    assert_eq!(Some(fee_too_high.sat_per_kvb_max()), sat_per_kvb_max);
                    assert!(tx_results[index].is_none());
                    tx_results[index] = Some(PackageTxResult {
                        txid,
                        wtxid,
                        outcome: PackageTxOutcome::Rejected(PackageTxReject::FeeTooHigh(
                            fee_too_high,
                        )),
                    });
                }
                Err(SingleAttemptError::Reject(reject)) => {
                    if is_fee_reject(reject) {
                        deferred.push(DeferredTx {
                            index,
                            transaction,
                            txid,
                            wtxid,
                            reject,
                        });
                    } else if reject == Reject::Rule(Rule::MissingInputs)
                        && let parents = deferred_parents(&deferred, &transaction)
                        && !parents.is_empty()
                    {
                        match self.accept_subpackage(
                            chain,
                            parents,
                            transaction,
                            sat_per_kvb_max,
                            now,
                        ) {
                            Ok(SubPackageAccepted {
                                parents: parents_tested,
                                child: child_tested,
                                package,
                                replaced,
                            }) => {
                                let mut includes = Vec::with_capacity(parents_tested.len() + 1);
                                includes
                                    .extend(parents_tested.iter().map(|(parent, _)| parent.wtxid));
                                includes.push(wtxid);
                                for (parent, parent_tested) in parents_tested {
                                    accepted_txids.push(parent.txid);
                                    assert!(tx_results[parent.index].is_none());
                                    tx_results[parent.index] = Some(PackageTxResult {
                                        txid: parent.txid,
                                        wtxid: parent.wtxid,
                                        outcome: PackageTxOutcome::Accepted {
                                            tested: parent_tested,
                                            effective_fee_sats: package.modified_fee_sats,
                                            effective_vsize: package.virtual_size,
                                            effective_includes: includes.clone(),
                                        },
                                    });
                                }
                                accepted_txids.push(txid);
                                push_unique_hashes(&mut replaced_transactions, replaced);
                                assert!(tx_results[index].is_none());
                                tx_results[index] = Some(PackageTxResult {
                                    txid,
                                    wtxid,
                                    outcome: PackageTxOutcome::Accepted {
                                        tested: child_tested,
                                        effective_fee_sats: package.modified_fee_sats,
                                        effective_vsize: package.virtual_size,
                                        effective_includes: includes,
                                    },
                                });
                            }
                            Err(SubPackageFailure::Fault(fault)) => {
                                return Err(self.abort_package(fault, accepted_txids.len(), now));
                            }
                            Err(SubPackageFailure::Parent {
                                parent,
                                reject: parent_reject,
                            }) => {
                                match parent_reject {
                                    PackageTxReject::Policy(policy) => self.count_reject(policy),
                                    PackageTxReject::FeeTooHigh(fee_too_high) => {
                                        assert_eq!(
                                            Some(fee_too_high.sat_per_kvb_max()),
                                            sat_per_kvb_max
                                        );
                                    }
                                }
                                self.count_reject(reject);
                                assert!(tx_results[parent.index].is_none());
                                assert!(tx_results[index].is_none());
                                tx_results[parent.index] = Some(PackageTxResult {
                                    txid: parent.txid,
                                    wtxid: parent.wtxid,
                                    outcome: PackageTxOutcome::Rejected(parent_reject),
                                });
                                tx_results[index] = Some(PackageTxResult {
                                    txid,
                                    wtxid,
                                    outcome: PackageTxOutcome::Rejected(PackageTxReject::Policy(
                                        reject,
                                    )),
                                });
                            }
                            Err(SubPackageFailure::Child(child_reject)) => {
                                match child_reject {
                                    PackageTxReject::Policy(policy) => self.count_reject(policy),
                                    PackageTxReject::FeeTooHigh(fee_too_high) => {
                                        assert_eq!(
                                            Some(fee_too_high.sat_per_kvb_max()),
                                            sat_per_kvb_max
                                        );
                                    }
                                }
                                assert!(tx_results[index].is_none());
                                tx_results[index] = Some(PackageTxResult {
                                    txid,
                                    wtxid,
                                    outcome: PackageTxOutcome::Rejected(child_reject),
                                });
                            }
                            Err(SubPackageFailure::Package(package_reject)) => {
                                self.count_reject(package_reject);
                                assert!(tx_results[index].is_none());
                                tx_results[index] = Some(PackageTxResult {
                                    txid,
                                    wtxid,
                                    outcome: PackageTxOutcome::Rejected(PackageTxReject::Policy(
                                        package_reject,
                                    )),
                                });
                            }
                        }
                        deferred.retain(|parent| tx_results[parent.index].is_none());
                    } else {
                        self.count_reject(reject);
                        tx_results[index] = Some(PackageTxResult {
                            txid,
                            wtxid,
                            outcome: PackageTxOutcome::Rejected(PackageTxReject::Policy(reject)),
                        });
                    }
                }
            }
        }

        for item in deferred {
            self.count_reject(item.reject);
            tx_results[item.index] = Some(PackageTxResult {
                txid: item.txid,
                wtxid: item.wtxid,
                outcome: PackageTxOutcome::Rejected(PackageTxReject::Policy(item.reject)),
            });
        }

        let mut tx_results: Vec<PackageTxResult> = tx_results
            .into_iter()
            .map(|slot| slot.expect("every package transaction has a result"))
            .collect();
        if !accepted_txids.is_empty() {
            self.limit(now).map_err(|error| {
                self.count_accept_error();
                Fault::from(error)
            })?;
            accepted_txids.retain(|&txid| self.get(txid).is_some());
            for result in &mut tx_results {
                let was_in_mempool = !matches!(result.outcome, PackageTxOutcome::Rejected(_));
                if was_in_mempool && self.get(result.txid).is_none() {
                    let reject = Reject::Rule(Rule::MempoolFull);
                    self.count_reject(reject);
                    result.outcome = PackageTxOutcome::Rejected(PackageTxReject::Policy(reject));
                }
            }
        }
        assert_eq!(tx_results.len(), tx_count);
        let accepted_count = tx_results
            .iter()
            .filter(|result| matches!(result.outcome, PackageTxOutcome::Accepted { .. }))
            .count();
        assert_eq!(accepted_txids.len(), accepted_count);
        Ok(PackageResult::Evaluated {
            tx_results,
            replaced_transactions,
            accepted_txids,
        })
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
        let sat_per_kvb_max = std::num::NonZeroU64::new(sat_per_kvb_max);
        let committed = match self.stage_single(chain, transaction, now, now) {
            Ok((changes, tested)) => {
                FeeTooHigh::check_base(tested, sat_per_kvb_max).map_err(SendError::FeeTooHigh)?;
                changes.commit(now).map_err(Error::from)
            }
            Err(error) => Err(error),
        };
        let result = committed.and_then(|()| self.verify_committed(txid));
        self.record_accept_result(chain, now, result);
        match result {
            Ok(txid) => {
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

    pub(crate) fn restore_reorg<'a>(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transactions: impl IntoIterator<Item = &'a crate::transaction::CheckedRegularTransaction>,
        coins_check: CoinsCheck,
        now: u64,
    ) -> Result<(), Fault> {
        for transaction in transactions {
            self.restore_one(chain, transaction, now)?;
        }
        self.drop_invalid_in_next_block(chain, coins_check, now)
    }

    fn stage_and_commit_reorg(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: &crate::transaction::CheckedRegularTransaction,
        now: u64,
    ) -> Result<(), Error> {
        let txid = transaction.txid();
        let mut changes = self.change_set()?;
        check_and_stage(
            &mut changes,
            chain,
            transaction.to_transaction(),
            now,
            now,
            Origin::Reorg,
        )?;
        changes.commit_without_limit()?;
        assert!(self.get(txid).is_some());
        Ok(())
    }

    fn restore_one(
        &mut self,
        chain: &mut crate::chain::ChainInner,
        transaction: &crate::transaction::CheckedRegularTransaction,
        now: u64,
    ) -> Result<(), Fault> {
        match self.stage_and_commit_reorg(chain, transaction, now) {
            Ok(())
            | Err(Error::Reject(Reject::Rule(Rule::Known | Rule::KnownWithOtherWitness))) => Ok(()),
            Err(Error::Reject(_)) => {
                let spenders = self.spenders(transaction.txid());
                Ok(self.evict_unspendable_without_publish(&spenders)?)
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
        self.evict_unspendable_without_publish(&invalid)?;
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
        let tip_time = genesis
            + crate::fixtures::mempool_accept::TIP_HEIGHT
                * crate::fixtures::mempool_accept::BLOCK_SECONDS;
        core_chain_at(tip_time)
    }

    #[cfg(test)]
    pub(crate) fn core_chain_at(tip_time: u32) -> crate::chain::ChainInner {
        let span = crate::fixtures::mempool_accept::TIP_HEIGHT
            * crate::fixtures::mempool_accept::BLOCK_SECONDS;
        let base_time = tip_time
            .checked_sub(span)
            .expect("tip time covers core chain span");
        let times: Vec<u32> = (1..=crate::fixtures::mempool_accept::TIP_HEIGHT)
            .map(|height| base_time + height * crate::fixtures::mempool_accept::BLOCK_SECONDS)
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

        fn is_truc_violation(&self, plan: &Plan) -> bool {
            let parents = self.unconfirmed_parents(plan);
            let is_child = !parents.is_empty();
            let mut parent_plans = parents.iter().map(|&at| &self.made[at].plan);
            if plan.version != 3 {
                return parent_plans.any(|parent| parent.version == 3);
            }
            plan.virtual_size() > 10_000
                || parents.len() > 1
                || (is_child && plan.virtual_size() > 1_000)
                || parent_plans.any(|parent| {
                    parent.version != 3 || !self.unconfirmed_parents(parent).is_empty()
                })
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
            if plan.version == 3 && !self.is_truc_violation(plan) {
                for parent in self.unconfirmed_parents(plan) {
                    replaced.extend(self.unconfirmed_children(parent));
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
                ("dust", plan.dust_count() == 1 && fee > 0),
                (
                    "mempool min fee not met",
                    fee < plan.fee_at(self.pool.min_fee_rate(self.now)),
                ),
                ("min relay fee not met", fee < plan.fee_at(100)),
                ("TRUC-violation", self.is_truc_violation(plan)),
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
                        modified_fee_sats: entry.fee.satoshis(),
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

    const OUTCOMES: [&str; 29] = [
        "TRUC-violation",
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
        "non-final",
        "ok",
        "replacement-failed",
        "scriptpubkey",
        "too-large-cluster",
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
                "TRUC-violation",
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
        spend_version(2, inputs, values)
    }

    fn spend_to(
        inputs: &[OutPoint],
        stack: Vec<Vec<u8>>,
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        let inputs: Vec<(OutPoint, Vec<Vec<u8>>)> = inputs
            .iter()
            .map(|&outpoint| (outpoint, stack.clone()))
            .collect();
        spend_with(2, &inputs, outputs)
    }

    fn spend_with(
        version: u32,
        inputs: &[(OutPoint, Vec<Vec<u8>>)],
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        let inputs = inputs
            .iter()
            .map(|(previous_output, stack)| crate::transaction::TxIn {
                previous_output: *previous_output,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(stack),
            })
            .collect();
        crate::transaction::Transaction::new(version, inputs, outputs, 0).unwrap()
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
        let nursery_only_outpoint = output_of(&nursery_only_tx);
        let locks_before = chain.persistent_lock_count();
        let prefetches_before = chain.forest_prefetch_calls();
        assert_eq!(pool.accept(&mut chain, nursery_only_tx, 0), Ok(()));
        assert_eq!(chain.persistent_lock_count(), locks_before);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before);

        let partial_ok_tx = spend(&[nursery_only_outpoint], &[VALUE - 4_000]);
        let partial_ok_txid = partial_ok_tx.txid();
        let partial_fail_tx = spend(&[make_outpoint(44), make_outpoint(45)], &[VALUE - 2_000]);
        storage
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::Other);
        let partial_import = pool.import(
            &mut chain,
            vec![
                crate::mempool_persist::SavedEntry {
                    transaction: partial_ok_tx,
                    time: 0,
                    unbroadcast: false,
                },
                crate::mempool_persist::SavedEntry {
                    transaction: partial_fail_tx,
                    time: 0,
                    unbroadcast: false,
                },
            ],
            0,
            super::ImportOptions::default(),
        );
        storage.disk().clear_fail();
        let failed = partial_import.expect_err("second entry hits injected storage error");
        assert_eq!(failed.accepted_txids, vec![partial_ok_txid]);
        assert!(pool.get(partial_ok_txid).is_some());
    }

    fn plain_outputs(values: &[i64]) -> Vec<crate::transaction::TxOut> {
        let output = |&value| crate::transaction::TxOut {
            value,
            script_pubkey: witness_script_hash(&[OP_TRUE]),
        };
        values.iter().map(output).collect()
    }

    fn spend_version(
        version: u32,
        inputs: &[OutPoint],
        values: &[i64],
    ) -> crate::transaction::Transaction {
        let inputs: Vec<(OutPoint, Vec<Vec<u8>>)> = inputs
            .iter()
            .map(|&outpoint| (outpoint, vec![vec![OP_TRUE]]))
            .collect();
        spend_with(version, &inputs, plain_outputs(values))
    }

    fn outputs_of<const COUNT: usize>(
        transaction: &crate::transaction::Transaction,
    ) -> [OutPoint; COUNT] {
        assert_eq!(transaction.outputs().len(), COUNT);
        let txid = transaction.txid();
        std::array::from_fn(|vout| OutPoint {
            txid,
            vout: u32::try_from(vout).unwrap(),
        })
    }

    fn virtual_size(transaction: &crate::transaction::Transaction) -> usize {
        transaction.weight().div_ceil(4)
    }

    fn spend_sized(
        version: u32,
        input: OutPoint,
        value: i64,
        size: usize,
    ) -> crate::transaction::Transaction {
        (size - 400..size)
            .map(|padding| {
                let mut script_pubkey = vec![crate::script::OP_RETURN];
                for chunk in vec![0x42; padding].chunks(75) {
                    script_pubkey.push(u8::try_from(chunk.len()).unwrap());
                    script_pubkey.extend(chunk);
                }
                let mut outputs = plain_outputs(&[value]);
                outputs.push(crate::transaction::TxOut {
                    value: 0,
                    script_pubkey,
                });
                spend_with(version, &[(input, vec![vec![OP_TRUE]])], outputs)
            })
            .find(|transaction| virtual_size(transaction) == size)
            .expect("one padding gives the size")
    }

    fn anchored(
        version: u32,
        inputs: &[(OutPoint, Vec<Vec<u8>>)],
        value: i64,
    ) -> crate::transaction::Transaction {
        let mut outputs = plain_outputs(&[value]);
        outputs.push(crate::transaction::TxOut {
            value: 0,
            script_pubkey: vec![OP_TRUE, 2, 0x4e, 0x73],
        });
        spend_with(version, inputs, outputs)
    }

    fn inputs_of(anchored: &crate::transaction::Transaction) -> [(OutPoint, Vec<Vec<u8>>); 2] {
        let [plain, anchor] = outputs_of(anchored);
        [(plain, vec![vec![OP_TRUE]]), (anchor, Vec::new())]
    }

    #[test]
    fn a_truc_transaction_and_its_unconfirmed_parents_have_the_same_version() {
        let mut chain = chain_with(&[VALUE, VALUE]);
        let mut pool = pool(100_000_000);
        let truc = spend_version(3, &[confirmed(1)], &[VALUE - 1_000]);
        let plain = spend_version(2, &[confirmed(2)], &[VALUE - 1_000]);
        assert_eq!(pool.accept(&mut chain, truc.clone(), 0), Ok(()));
        assert_eq!(pool.accept(&mut chain, plain.clone(), 0), Ok(()));
        for (transaction, detail, text) in [
            (
                spend_version(2, &[output_of(&truc)], &[VALUE - 2_000]),
                super::RejectDetail::TrucVersionMismatch {
                    version: 2,
                    parent: truc.txid(),
                    parent_version: 3,
                },
                format!(
                    "TRUC-violation, version 2 transaction cannot spend version 3 unconfirmed parent {}",
                    crate::chain::hash_display(truc.txid())
                ),
            ),
            (
                spend_version(3, &[output_of(&plain)], &[VALUE - 2_000]),
                super::RejectDetail::TrucVersionMismatch {
                    version: 3,
                    parent: plain.txid(),
                    parent_version: 2,
                },
                format!(
                    "TRUC-violation, version 3 transaction cannot spend version 2 unconfirmed parent {}",
                    crate::chain::hash_display(plain.txid())
                ),
            ),
        ] {
            let reject = super::Reject::Detailed(detail);
            assert_eq!(
                pool.accept(&mut chain, transaction, 0),
                Err(super::Error::Reject(reject))
            );
            assert_eq!(reject.reason(), "TRUC-violation");
            assert_eq!(reject.to_string(), text);
            pool.assert_consistent();
        }
        let truc_rejects = pool
            .watch_stats()
            .borrow()
            .rejects
            .by_reason()
            .find(|&(reason, _)| reason == "TRUC-violation");
        assert_eq!(truc_rejects, Some(("TRUC-violation", 2)));
        for transaction in [
            spend_version(3, &[output_of(&truc)], &[VALUE - 2_000]),
            spend_version(2, &[output_of(&plain)], &[VALUE - 2_000]),
        ] {
            assert_eq!(pool.accept(&mut chain, transaction, 0), Ok(()));
            pool.assert_consistent();
        }
    }

    #[test]
    fn a_truc_transaction_has_10_000_vbytes_and_its_child_1_000() {
        let mut chain = chain_with(&[VALUE, VALUE]);
        let mut pool = pool(100_000_000);
        let parent = spend_sized(3, confirmed(1), VALUE - 20_000, 10_000);
        let oversize = super::Reject::Detailed(super::RejectDetail::TrucTxSizeTooLarge {
            virtual_size: 10_001,
        });
        assert_eq!(
            pool.accept(
                &mut chain,
                spend_sized(3, confirmed(1), VALUE - 20_000, 10_001),
                0
            ),
            Err(super::Error::Reject(oversize))
        );
        assert_eq!(oversize.reason(), "TRUC-violation");
        assert_eq!(
            oversize.to_string(),
            "TRUC-violation, tx vsize 10001 > 10000"
        );
        assert_eq!(
            pool.accept(
                &mut chain,
                spend_sized(2, confirmed(2), VALUE - 20_000, 10_001),
                0
            ),
            Ok(())
        );
        assert_eq!(pool.accept(&mut chain, parent.clone(), 0), Ok(()));
        let oversize_child = super::Reject::Detailed(super::RejectDetail::TrucChildSizeTooLarge {
            parent: parent.txid(),
            virtual_size: 1_001,
        });
        assert_eq!(
            pool.accept(
                &mut chain,
                spend_sized(3, output_of(&parent), VALUE - 25_000, 1_001),
                0
            ),
            Err(super::Error::Reject(oversize_child))
        );
        assert_eq!(oversize_child.reason(), "TRUC-violation");
        assert_eq!(
            oversize_child.to_string(),
            format!(
                "TRUC-violation, child tx vsize 1001 > 1000 for parent {}",
                crate::chain::hash_display(parent.txid())
            )
        );
        assert_eq!(
            pool.accept(
                &mut chain,
                spend_sized(3, output_of(&parent), VALUE - 25_000, 1_000),
                0
            ),
            Ok(())
        );
        pool.assert_consistent();
    }

    #[test]
    fn a_truc_transaction_has_one_unconfirmed_ancestor() {
        let mut chain = chain_with(&[VALUE, VALUE]);
        let mut pool = pool(100_000_000);
        let first = spend_version(3, &[confirmed(1)], &[VALUE / 2, VALUE / 2 - 1_000]);
        let second = spend_version(3, &[confirmed(2)], &[VALUE - 1_000]);
        let [first_output, _] = outputs_of(&first);
        let child = spend_version(3, &[first_output], &[VALUE / 2 - 1_000]);
        assert_eq!(pool.accept(&mut chain, first.clone(), 0), Ok(()));
        assert_eq!(pool.accept(&mut chain, second.clone(), 0), Ok(()));
        let two_parents =
            super::Reject::Detailed(super::RejectDetail::TrucTooManyParents { parent_count: 2 });
        assert_eq!(
            pool.accept(
                &mut chain,
                spend_version(3, &[first_output, output_of(&second)], &[VALUE]),
                0
            ),
            Err(super::Error::Reject(two_parents))
        );
        assert_eq!(two_parents.reason(), "TRUC-violation");
        assert_eq!(
            two_parents.to_string(),
            "TRUC-violation, 2 unconfirmed parents exceeds limit 1"
        );
        assert_eq!(pool.accept(&mut chain, child.clone(), 0), Ok(()));
        let has_grandparent = super::Reject::Detailed(super::RejectDetail::TrucHasGrandparent {
            parent: child.txid(),
            grandparent: first.txid(),
        });
        assert_eq!(
            pool.accept(
                &mut chain,
                spend_version(3, &[output_of(&child)], &[VALUE / 2 - 2_000]),
                0
            ),
            Err(super::Error::Reject(has_grandparent))
        );
        assert_eq!(has_grandparent.reason(), "TRUC-violation");
        assert_eq!(
            has_grandparent.to_string(),
            format!(
                "TRUC-violation, parent {} already has unconfirmed parent {}",
                crate::chain::hash_display(child.txid()),
                crate::chain::hash_display(first.txid())
            )
        );
        pool.assert_consistent();
    }

    #[test]
    fn a_package_gives_a_truc_parent_one_child_and_evicts_no_sibling() {
        let mut chain = chain_with(&[VALUE, VALUE]);
        let mut pool = pool(100_000_000);
        let family = |tag| {
            let parent = spend_version(3, &[confirmed(tag)], &[VALUE / 2, VALUE / 2 - 1_000]);
            let [first, second] = outputs_of(&parent);
            (
                parent,
                spend_version(3, &[first], &[VALUE / 2 - 1_000]),
                spend_version(3, &[second], &[VALUE / 2 - 10_000]),
            )
        };
        let (parent, child, sibling) = family(1);
        let sibling_conflict =
            super::Reject::Detailed(super::RejectDetail::TrucPackageSiblingConflict {
                sibling: child.txid(),
            });
        assert_eq!(sibling_conflict.reason(), "TRUC-violation");
        assert_eq!(
            sibling_conflict.to_string(),
            format!(
                "TRUC-violation, package cannot evict sibling {}",
                crate::chain::hash_display(child.txid())
            )
        );
        let tests = pool
            .test_accept(
                &mut chain,
                vec![parent.clone(), child.clone(), sibling.clone()],
                0,
            )
            .unwrap();
        assert!(matches!(tests[..], [Ok(_), Ok(_), Err(_)]));
        assert_eq!(tests[2], Err(sibling_conflict));

        for transaction in [parent, child] {
            assert_eq!(pool.accept(&mut chain, transaction, 0), Ok(()));
        }
        let (other, _, _) = family(2);
        let tests = pool
            .test_accept(&mut chain, vec![other.clone(), sibling.clone()], 0)
            .unwrap();
        assert!(matches!(tests[..], [Ok(_), Err(_)]));
        assert_eq!(tests[1], Err(sibling_conflict));
        let tests = pool.test_accept(&mut chain, vec![sibling], 0).unwrap();
        assert!(matches!(tests[..], [Ok(_)]));
        pool.assert_consistent();
    }

    #[test]
    fn a_truc_child_evicts_its_sibling_when_it_improves_the_diagram() {
        let mut chain = chain_with(&[VALUE]);
        let mut pool = pool(100_000_000);
        let parent = spend_version(3, &[confirmed(1)], &[VALUE / 2, VALUE / 2 - 1_000]);
        let [first, second] = outputs_of(&parent);
        let child = spend_version(3, &[first], &[VALUE / 2 - 1_000]);
        let better = spend_version(3, &[second], &[VALUE / 2 - 4_000]);
        let rows = [
            (parent.clone(), "ok"),
            (child.clone(), "ok"),
            (
                spend_version(3, &[second], &[VALUE / 2 - 2_000]),
                "insufficient fee",
            ),
            (
                spend_sized(3, second, VALUE / 2 - 2_200, 900),
                "replacement-failed",
            ),
        ];
        for (transaction, expected) in rows {
            assert_eq!(answer(pool.accept(&mut chain, transaction, 0)), expected);
            assert!(pool.get(parent.txid()).is_some());
            pool.assert_consistent();
        }
        assert!(pool.get(child.txid()).is_some());
        assert_eq!(pool.accept(&mut chain, better.clone(), 0), Ok(()));
        assert!(pool.get(parent.txid()).is_some());
        assert!(pool.get(child.txid()).is_none());
        assert!(pool.get(better.txid()).is_some());
        assert_eq!(pool.watch_stats().borrow().evictions.replaced, 1);
        pool.assert_consistent();
    }

    #[test]
    fn a_transaction_with_dust_has_no_fee_and_does_not_enter_alone() {
        let mut chain = chain_with(&[VALUE]);
        let mut pool = pool(100_000_000);
        let coin = [(confirmed(1), vec![vec![OP_TRUE]])];
        for fee in [1, 1_000] {
            let transaction = anchored(3, &coin, VALUE - fee);
            let outpoint =
                crate::transaction::NonNullOutPoint::from_txid_vout(transaction.txid(), 1);
            let expected = super::Reject::Detailed(super::RejectDetail::EphemeralDustWithFee {
                fee_sats: fee,
                outpoint,
            });
            let tests = pool.test_accept(&mut chain, vec![transaction.clone()], 0);
            let result = pool.accept(&mut chain, transaction, 0);
            assert_eq!(result, Err(super::Error::Reject(expected)));
            assert_eq!(expected.reason(), "dust");
            assert_eq!(
                expected.to_string(),
                format!(
                    "dust, ephemeral dust output {}:1 requires 0 fee, got {fee}",
                    crate::chain::hash_display(outpoint.outpoint().txid)
                )
            );
            assert_eq!(tests, Ok(vec![Err(expected)]));
        }
        let dust_counts: Vec<_> = pool
            .watch_stats()
            .borrow()
            .rejects
            .by_reason()
            .filter(|&(reason, _)| reason == "dust")
            .collect();
        assert_eq!(dust_counts, vec![("dust", 2)]);

        let free = anchored(3, &coin, VALUE);
        let tests = pool.test_accept(&mut chain, vec![free.clone()], 0);
        let result = pool.accept(&mut chain, free, 0);
        let Err(super::Error::Reject(reject)) = result else {
            panic!("{result:?}");
        };
        assert_eq!(reject.reason(), "min relay fee not met");
        assert_eq!(tests, Ok(vec![Err(reject)]));
        pool.assert_consistent();
    }

    #[test]
    fn only_reorg_restoration_can_skip_an_unconfirmed_parents_dust() {
        let mut chain = chain_with(&[VALUE]);
        let mut pool = pool(100_000_000);
        let parent = anchored(3, &[(confirmed(1), vec![vec![OP_TRUE]])], VALUE);
        let child = spend_version(3, &[output_of(&parent)], &[VALUE - 1_000]);
        let dust = crate::transaction::NonNullOutPoint::from_txid_vout(parent.txid(), 1);
        let parent = crate::mempool::UnconfirmedTransaction::new(parent).unwrap();
        pool.restore_reorg(&mut chain, [parent.checked()], super::CoinsCheck::All, 0)
            .unwrap();
        assert!(pool.get(parent.txid()).is_some());

        let before = pool.staging_activity();
        assert_eq!(
            pool.accept(&mut chain, child.clone(), 0),
            Err(super::Error::Reject(super::Reject::Detailed(
                super::RejectDetail::MissingEphemeralSpend { outpoint: dust }
            )))
        );
        assert_eq!(pool.staging_activity(), before);
        assert!(pool.get(child.txid()).is_none());

        let child = crate::mempool::UnconfirmedTransaction::new(child).unwrap();
        pool.restore_reorg(&mut chain, [child.checked()], super::CoinsCheck::All, 0)
            .unwrap();
        assert!(pool.get(child.txid()).is_some());
        pool.assert_consistent();
    }

    #[test]
    fn a_package_spends_the_dust_of_its_parents_and_pays_for_them() {
        let mut chain = chain_with(&[VALUE; 2]);
        let mut pool = pool(100_000_000);
        let coin = (confirmed(1), vec![vec![OP_TRUE]]);
        let sweep = |parent, fee| spend_with(3, &inputs_of(parent), plain_outputs(&[VALUE - fee]));
        let dusty = anchored(3, &[coin], VALUE);
        let other = spend(&[confirmed(2)], &[VALUE - 50_000]);
        let family_size = virtual_size(&dusty) + virtual_size(&sweep(&dusty, 0));
        let fee_sats_min = crate::policy::min_relay_fee(family_size);
        let fee_min = i64::try_from(fee_sats_min).unwrap();
        let dusty_fee_sats_min = crate::policy::min_relay_fee(virtual_size(&dusty));
        let too_low = |fee_sats, fee_sats_min| {
            super::Reject::Detailed(super::RejectDetail::BelowMinRelayFee {
                fee_sats,
                fee_sats_min,
            })
        };

        let dusty_too_low = too_low(0, dusty_fee_sats_min);
        assert_eq!(dusty_too_low.reason(), "min relay fee not met");
        let tests = pool
            .test_accept(&mut chain, vec![dusty.clone(), sweep(&dusty, fee_min)], 0)
            .unwrap();
        assert_eq!(tests, vec![Err(dusty_too_low)]);

        let other_txid = other.txid();
        let tests = pool
            .test_accept(
                &mut chain,
                vec![other, dusty.clone(), sweep(&dusty, fee_min)],
                0,
            )
            .unwrap();
        assert!(matches!(tests[..], [Ok(_), Err(_)]));
        assert_eq!(tests[1], Err(dusty_too_low));
        assert!(pool.get(other_txid).is_none());

        let underpaid = pool
            .accept_package(
                &mut chain,
                vec![dusty.clone(), sweep(&dusty, fee_min - 1)],
                0,
                0,
            )
            .unwrap();
        assert_eq!(underpaid.package_msg(), "transaction failed");
        assert_eq!(
            underpaid.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(dusty_too_low))
        );
        assert_eq!(
            underpaid.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(too_low(
                fee_min - 1,
                fee_sats_min,
            )))
        );

        let dusty_unspent = super::Reject::Detailed(super::RejectDetail::MissingEphemeralSpend {
            outpoint: crate::transaction::NonNullOutPoint::from_txid_vout(dusty.txid(), 1),
        });
        assert_eq!(dusty_unspent.reason(), "missing-ephemeral-spends");
        assert_eq!(
            dusty_unspent.to_string(),
            format!(
                "missing-ephemeral-spends, unspent ephemeral dust output {}:1",
                crate::chain::hash_display(dusty.txid())
            )
        );
        let skips_dust = spend_version(3, &[output_of(&dusty)], &[VALUE - 1_000]);
        let skipped = pool
            .accept_package(&mut chain, vec![dusty.clone(), skips_dust], 0, 0)
            .unwrap();
        assert_eq!(skipped.package_msg(), "transaction failed");
        assert_eq!(
            skipped.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(dusty_unspent))
        );

        let valid_sweep = sweep(&dusty, fee_min);
        let accepted = pool
            .accept_package(&mut chain, vec![dusty.clone(), valid_sweep.clone()], 0, 0)
            .unwrap();
        assert_eq!(accepted.package_msg(), "success");
        assert_eq!(
            accepted.accepted_txids(),
            &[dusty.txid(), valid_sweep.txid()]
        );
        assert_eq!(pool.get(dusty.txid()).unwrap().fee, satoshis(0));
        assert_eq!(pool.get(valid_sweep.txid()).unwrap().fee, satoshis(fee_min));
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
                    fee_sats: 0,
                    fee_sats_min: relay_fee,
                },
                format!("min relay fee not met, 0 < {relay_fee}"),
            ),
            (
                bumped,
                super::RejectDetail::ReplacementFeeTooLow {
                    fee_sats: 5_001,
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
        let max_rate = std::num::NonZeroU64::new(10_000).unwrap();
        let expected_fee_too_high = super::FeeTooHigh::check_modified(
            super::Tested {
                fee: satoshis(50_000),
                modified_fee_sats: 50_000,
                virtual_size,
            },
            Some(max_rate),
        )
        .unwrap_err();
        assert_eq!(
            open.send(&mut chain, costly, max_rate.get(), 0),
            Err(super::SendError::FeeTooHigh(expected_fee_too_high))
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
            fee_sats: 1_000,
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

        let dusty = anchored(3, &[(confirmed(3), vec![vec![OP_TRUE]])], VALUE);
        let sweep = spend_with(3, &inputs_of(&dusty), plain_outputs(&[VALUE - 50_000]));
        let fee_sats_min =
            crate::policy::fee_at_rate(full.min_fee_rate(0), self::virtual_size(&dusty));
        let tests = full.test_accept(&mut chain, vec![dusty, sweep], 0).unwrap();
        assert_eq!(
            tests,
            vec![Err(super::Reject::Detailed(
                super::RejectDetail::BelowMempoolMinFee {
                    fee_sats: 0,
                    fee_sats_min,
                }
            ))]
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
        let empty = pool
            .reload(&mut chain, Vec::new(), now, || {
                Ok::<(), std::convert::Infallible>(())
            })
            .unwrap();
        assert_eq!(empty, crate::mempool_persist::ReloadReport::default());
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
        let report = pool
            .reload(&mut chain, entries.clone(), now, count_entry)
            .unwrap();
        assert_eq!(visited, entries.len());
        assert_eq!(
            report,
            crate::mempool_persist::ReloadReport {
                loaded: 3,
                expired: 1,
                rejected: 1,
                errors: 0,
            }
        );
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
        assert!(!pool.has_pending_sequence_events());
        pool.evict_unspendable_without_publish(&[valid_after_txid])
            .unwrap();
        assert_eq!(
            pool.take_sequence_events(),
            vec![crate::mempool::SequenceEvent {
                kind: crate::mempool::SequenceEventKind::Removed,
                txid: valid_after_txid,
                sequence: std::num::NonZeroU64::MIN,
            }]
        );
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

    #[test]
    fn accept_package_commits_zero_fee_truc_parent_with_ephemeral_dust_and_child() {
        let mut chain = chain_with(&[VALUE; 2]);
        let mut pool = pool(100_000_000);
        let coin = |tag| (confirmed(tag), vec![vec![OP_TRUE]]);
        let parent = anchored(3, &[coin(1)], VALUE);
        let child = spend_with(3, &inputs_of(&parent), plain_outputs(&[VALUE - 5_000]));

        assert!(pool.accept(&mut chain, parent.clone(), 0).is_err());
        assert!(pool.get(parent.txid()).is_none());

        let result = pool
            .accept_package(&mut chain, vec![parent.clone(), child.clone()], 0, 0)
            .unwrap();
        assert_eq!(result.package_msg(), "success");
        assert_eq!(result.accepted_txids(), &[parent.txid(), child.txid()]);
        assert!(pool.get(parent.txid()).is_some());
        assert!(pool.get(child.txid()).is_some());
        assert!(matches!(
            result.tx_results()[0].outcome,
            super::PackageTxOutcome::Accepted { ref effective_includes, .. }
                if effective_includes == &[parent.wtxid(), child.wtxid()]
        ));

        let unspent_dust_parent = anchored(3, &[coin(2)], VALUE);
        let skips_dust = spend_version(3, &[output_of(&unspent_dust_parent)], &[VALUE - 5_000]);
        let failed = pool
            .accept_package(
                &mut chain,
                vec![unspent_dust_parent.clone(), skips_dust.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(failed.package_msg(), "transaction failed");
        assert_eq!(
            failed.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::MissingEphemeralSpend {
                    outpoint: crate::transaction::NonNullOutPoint::from_txid_vout(
                        unspent_dust_parent.txid(),
                        1,
                    ),
                })
            ))
        );
        assert!(pool.get(unspent_dust_parent.txid()).is_none());
        assert!(pool.get(skips_dust.txid()).is_none());

        let dusty_child = anchored(3, &inputs_of(&unspent_dust_parent), VALUE);
        let child_dust_failed = pool
            .accept_package(
                &mut chain,
                vec![unspent_dust_parent.clone(), dusty_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(child_dust_failed.package_msg(), "transaction failed");
        assert_eq!(
            child_dust_failed.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::MissingEphemeralSpend {
                    outpoint: crate::transaction::NonNullOutPoint::from_txid_vout(
                        dusty_child.txid(),
                        1,
                    ),
                })
            ))
        );
        assert!(pool.get(unspent_dust_parent.txid()).is_none());
        assert!(pool.get(dusty_child.txid()).is_none());
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_supports_package_rbf_and_rejects_insufficient_fee() {
        let mut chain = chain_with(&[VALUE; 2]);
        let mut pool = pool(100_000_000);
        let coin = |tag| (confirmed(tag), vec![vec![OP_TRUE]]);

        let incumbent = spend(&[confirmed(1)], &[VALUE - 2_000]);
        assert_eq!(pool.accept(&mut chain, incumbent.clone(), 0), Ok(()));

        let low_parent = anchored(3, &[coin(1)], VALUE);
        let low_child = spend_with(3, &inputs_of(&low_parent), plain_outputs(&[VALUE - 1_500]));
        let rejected = pool
            .accept_package(
                &mut chain,
                vec![low_parent.clone(), low_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(rejected.package_msg(), "transaction failed");
        assert!(pool.get(incumbent.txid()).is_some());
        assert!(pool.get(low_parent.txid()).is_none());
        assert!(pool.get(low_child.txid()).is_none());

        let high_child = spend_with(3, &inputs_of(&low_parent), plain_outputs(&[VALUE - 10_000]));
        let replaced = pool
            .accept_package(
                &mut chain,
                vec![low_parent.clone(), high_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(replaced.package_msg(), "success");
        assert_eq!(replaced.replaced_transactions(), &[incumbent.txid()]);
        assert!(pool.get(incumbent.txid()).is_none());
        assert!(pool.get(low_parent.txid()).is_some());
        assert!(pool.get(high_child.txid()).is_some());
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_enforces_package_limits_and_topology() {
        let mut chain = chain_with(&[VALUE; 2]);
        let mut pool = pool(100_000_000);
        let parent = spend(&[confirmed(1)], &[VALUE - 1_000]);
        let child = spend(&[output_of(&parent)], &[VALUE - 2_000]);
        let rival = spend(&[confirmed(1)], &[VALUE - 3_000]);

        let unsorted = pool
            .accept_package(&mut chain, vec![child.clone(), parent.clone()], 0, 0)
            .unwrap();
        assert_eq!(unsorted.package_msg(), "package-not-sorted");
        assert!(unsorted.tx_results().is_empty());

        let duplicate = pool
            .accept_package(&mut chain, vec![parent.clone(), parent.clone()], 0, 0)
            .unwrap();
        assert_eq!(duplicate.package_msg(), "package-contains-duplicates");

        let conflict = pool
            .accept_package(&mut chain, vec![parent.clone(), rival], 0, 0)
            .unwrap();
        assert_eq!(conflict.package_msg(), "conflict-in-package");

        let too_many = vec![parent; super::PACKAGE_COUNT_MAX + 1];
        let count_err = pool.accept_package(&mut chain, too_many, 0, 0).unwrap();
        assert_eq!(count_err.package_msg(), "package-too-many-transactions");
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_handles_three_tx_chain_and_error_attribution_and_low_fee_child() {
        let mut chain = chain_with(&[VALUE; 4]);
        let mut pool = pool(100_000_000);
        let coin = |tag| (confirmed(tag), vec![vec![OP_TRUE]]);

        let parent = anchored(2, &[coin(1)], VALUE);
        let child = spend_with(2, &inputs_of(&parent), plain_outputs(&[VALUE - 5_000]));
        let grandchild = spend(&[output_of(&child)], &[VALUE - 10_000]);
        let chain_result = pool
            .accept_package(
                &mut chain,
                vec![parent.clone(), child.clone(), grandchild.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(chain_result.package_msg(), "package-not-child-with-parents");
        assert!(chain_result.accepted_txids().is_empty());
        assert!(chain_result.tx_results().is_empty());
        assert!(pool.get(parent.txid()).is_none());
        assert!(pool.get(child.txid()).is_none());
        assert!(pool.get(grandchild.txid()).is_none());

        let bad_parent = spend_with(
            2,
            &[(confirmed(2), vec![vec![0x00]])],
            plain_outputs(&[VALUE]),
        );
        let good_child = spend(&[output_of(&bad_parent)], &[VALUE - 5_000]);
        let bad_result = pool
            .accept_package(
                &mut chain,
                vec![bad_parent.clone(), good_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(bad_result.package_msg(), "transaction failed");
        assert!(matches!(
            bad_result.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::PolicyScript(_)
            ))
        ));
        assert!(matches!(
            bad_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::MissingInputs
            )))
        ));

        let incumbent = spend(&[confirmed(3)], &[VALUE - 2_000]);
        assert_eq!(pool.accept(&mut chain, incumbent.clone(), 0), Ok(()));
        let rbf_parent = spend(&[confirmed(3)], &[VALUE - 1_500]);
        let zero_fee_child = spend(&[output_of(&rbf_parent)], &[VALUE - 1_500]);
        let low_child_result = pool
            .accept_package(
                &mut chain,
                vec![rbf_parent.clone(), zero_fee_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(low_child_result.package_msg(), "transaction failed");
        assert!(pool.get(incumbent.txid()).is_some());
        assert!(pool.get(rbf_parent.txid()).is_none());
        assert!(pool.get(zero_fee_child.txid()).is_none());
        assert!(matches!(
            low_child_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::BelowMinRelayFee { .. })
            ))
        ));

        let rejects_before: u64 = pool
            .watch_stats()
            .borrow()
            .rejects
            .by_reason()
            .map(|(_, count)| count)
            .sum();
        let low_single = spend(&[confirmed(4)], &[VALUE]);
        let low_single_result = pool
            .accept_package(&mut chain, vec![low_single], 0, 0)
            .unwrap();
        assert_eq!(low_single_result.package_msg(), "transaction failed");
        let rejects_after: u64 = pool
            .watch_stats()
            .borrow()
            .rejects
            .by_reason()
            .map(|(_, count)| count)
            .sum();
        assert!(rejects_after > rejects_before);
        pool.assert_consistent();
    }

    #[test]
    fn reject_details_count_under_their_reason_without_duplicate_labels() {
        let mut seen = std::collections::BTreeSet::new();
        for (reason, count) in super::Rejects::NONE.by_reason() {
            assert_eq!(count, 0);
            assert!(seen.insert(reason), "duplicate reject label: {reason}");
        }
        let parent = bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]);
        let grandparent = bitcoin_hashes::sha256d::Hash::from_byte_array([2; 32]);
        let sibling = bitcoin_hashes::sha256d::Hash::from_byte_array([3; 32]);
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(parent, 1);
        let details = [
            super::RejectDetail::BelowMempoolMinFee {
                fee_sats: 100,
                fee_sats_min: 200,
            },
            super::RejectDetail::BelowMinRelayFee {
                fee_sats: 0,
                fee_sats_min: 100,
            },
            super::RejectDetail::ReplacementFeeTooLow {
                fee_sats: 200,
                replaced_fee_sats: 150,
                additional_fee_sats_min: 100,
            },
            super::RejectDetail::TrucVersionMismatch {
                version: 2,
                parent,
                parent_version: 3,
            },
            super::RejectDetail::TrucTxSizeTooLarge {
                virtual_size: crate::policy::TRUC_VSIZE_MAX + 1,
            },
            super::RejectDetail::TrucTooManyParents { parent_count: 2 },
            super::RejectDetail::TrucChildSizeTooLarge {
                parent,
                virtual_size: crate::policy::TRUC_CHILD_VSIZE_MAX + 1,
            },
            super::RejectDetail::TrucHasGrandparent {
                parent,
                grandparent,
            },
            super::RejectDetail::TrucTooManySiblings {
                parent,
                sibling_count: 2,
            },
            super::RejectDetail::TrucSiblingNotEvictable {
                parent,
                sibling,
                sibling_parent_count: 1,
                sibling_child_count: 1,
            },
            super::RejectDetail::TrucPackageSiblingConflict { sibling },
            super::RejectDetail::EphemeralDustWithFee {
                fee_sats: 1,
                outpoint,
            },
            super::RejectDetail::MissingEphemeralSpend { outpoint },
            super::RejectDetail::PackageRbfHasMempoolParents { parent },
            super::RejectDetail::PackageRbfFeerateNotHigher,
            super::RejectDetail::PackageRbfTooManyParents { parent_count: 2 },
        ];
        for detail in details {
            let reject = super::Reject::Detailed(detail);
            let reason = reject.reason();
            assert_eq!(reason, detail.name());
            let prefix = format!("{reason}, ");
            assert!(reject.to_string().starts_with(&prefix), "{reject}");
            let mut rejects = super::Rejects::NONE;
            rejects.count(reject);
            let counted: Vec<_> = rejects
                .by_reason()
                .filter(|&(_, count)| count > 0)
                .collect();
            assert_eq!(counted, [(detail.name(), 1)]);
        }
    }

    #[test]
    fn accept_package_fee_too_high_enforces_limit_boundaries_for_single_and_1p1c() {
        let mut chain = chain_with(&[VALUE; 4]);
        let mut pool = pool(100_000_000);
        let max_rate = std::num::NonZeroU64::new(10_000).unwrap();

        let boundary_vsize = 200;
        let boundary_fee = crate::policy::fee_at_rate(max_rate.get(), boundary_vsize);
        let boundary_fee_sats = i64::try_from(boundary_fee).unwrap();
        let at_limit = super::Tested {
            fee: satoshis(boundary_fee_sats),
            modified_fee_sats: boundary_fee_sats,
            virtual_size: boundary_vsize,
        };
        let over_limit = super::Tested {
            fee: satoshis(boundary_fee_sats + 1),
            modified_fee_sats: boundary_fee_sats + 1,
            virtual_size: boundary_vsize,
        };
        assert_eq!(super::FeeTooHigh::check_modified(over_limit, None), Ok(()));
        assert_eq!(
            super::FeeTooHigh::check_modified(at_limit, Some(max_rate)),
            Ok(())
        );
        let rejected = super::FeeTooHigh::check_modified(over_limit, Some(max_rate)).unwrap_err();
        assert_eq!(
            rejected.sat_per_kvb(),
            crate::mempool::sat_per_kvb(boundary_fee_sats + 1, boundary_vsize)
        );
        assert_eq!(rejected.sat_per_kvb_max(), max_rate);

        let single = spend(&[confirmed(1)], &[VALUE - 50_000]);
        let single_vsize = single.weight().div_ceil(4);
        let before = pool.staging_activity();
        let single_result = pool
            .accept_package(&mut chain, vec![single.clone()], max_rate.get(), 0)
            .unwrap();
        assert_eq!(single_result.package_msg(), "transaction failed");
        let expected_single = super::FeeTooHigh::check_modified(
            super::Tested {
                fee: satoshis(50_000),
                modified_fee_sats: 50_000,
                virtual_size: single_vsize,
            },
            Some(max_rate),
        )
        .unwrap_err();
        assert_eq!(
            single_result.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::FeeTooHigh(expected_single))
        );
        assert!(pool.get(single.txid()).is_none());

        assert_eq!(pool.staging_activity(), before);
        let invalid_script = spend_to(
            &[confirmed(1)],
            Vec::new(),
            plain_outputs(&[VALUE - 50_000]),
        );
        let rejected = pool
            .accept_package(&mut chain, vec![invalid_script], max_rate.get(), 0)
            .unwrap();
        assert!(matches!(
            rejected.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::FeeTooHigh(_))
        ));
        assert_eq!(pool.staging_activity(), before);

        let big_parent = spend_sized(2, confirmed(2), VALUE, 1_000);
        let big_parent_vsize = virtual_size(&big_parent);
        let small_child = spend(&[output_of(&big_parent)], &[VALUE - 2_000]);
        let small_child_vsize = virtual_size(&small_child);
        let combined_vsize = big_parent_vsize + small_child_vsize;
        assert_eq!(
            super::FeeTooHigh::check(2_000, combined_vsize, Some(max_rate)),
            Ok(())
        );
        let expected_child = super::FeeTooHigh::check_modified(
            super::Tested {
                fee: satoshis(2_000),
                modified_fee_sats: 2_000,
                virtual_size: small_child_vsize,
            },
            Some(max_rate),
        )
        .unwrap_err();
        let child_too_high_result = pool
            .accept_package(
                &mut chain,
                vec![big_parent.clone(), small_child.clone()],
                max_rate.get(),
                0,
            )
            .unwrap();
        assert_eq!(child_too_high_result.package_msg(), "transaction failed");
        assert_eq!(
            child_too_high_result.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::BelowMinRelayFee {
                    fee_sats: 0,
                    fee_sats_min: crate::policy::min_relay_fee(big_parent_vsize),
                })
            ))
        );
        assert_eq!(
            child_too_high_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::FeeTooHigh(expected_child))
        );
        assert!(pool.get(big_parent.txid()).is_none());
        assert!(pool.get(small_child.txid()).is_none());

        let victim = spend_sized(2, confirmed(3), VALUE - 20_000, 1_000);
        assert_eq!(pool.accept(&mut chain, victim.clone(), 0), Ok(()));
        let hot_parent = spend(&[confirmed(3)], &[VALUE - 15_000]);
        let hot_parent_vsize = virtual_size(&hot_parent);
        let big_child = spend_sized(2, output_of(&hot_parent), VALUE - 15_000 - 1_000, 2_000);
        let hot_combined_vsize = hot_parent_vsize + virtual_size(&big_child);
        assert_eq!(
            super::FeeTooHigh::check(16_000, hot_combined_vsize, Some(max_rate)),
            Ok(())
        );
        let expected_parent = super::FeeTooHigh::check_modified(
            super::Tested {
                fee: satoshis(15_000),
                modified_fee_sats: 15_000,
                virtual_size: hot_parent_vsize,
            },
            Some(max_rate),
        )
        .unwrap_err();
        let parent_too_high_result = pool
            .accept_package(
                &mut chain,
                vec![hot_parent.clone(), big_child.clone()],
                max_rate.get(),
                0,
            )
            .unwrap();
        assert_eq!(parent_too_high_result.package_msg(), "transaction failed");
        assert_eq!(
            parent_too_high_result.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::FeeTooHigh(expected_parent))
        );
        assert_eq!(
            parent_too_high_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::MissingInputs
            )))
        );
        assert!(pool.get(victim.txid()).is_some());
        assert!(pool.get(hot_parent.txid()).is_none());
        assert!(pool.get(big_child.txid()).is_none());

        let split_parent = spend(&[confirmed(4)], &[VALUE / 2, VALUE / 2]);
        let [first_out, second_out] = outputs_of(&split_parent);
        let expensive_child = spend(&[first_out], &[VALUE / 2 - 2_000]);
        let expected_expensive_child = super::FeeTooHigh::check_modified(
            super::Tested {
                fee: satoshis(2_000),
                modified_fee_sats: 2_000,
                virtual_size: virtual_size(&expensive_child),
            },
            Some(max_rate),
        )
        .unwrap_err();
        let rescue_child = spend(&[second_out], &[VALUE / 2 - 500]);
        let multi_child_result = pool
            .accept_package(
                &mut chain,
                vec![
                    split_parent.clone(),
                    expensive_child.clone(),
                    rescue_child.clone(),
                ],
                max_rate.get(),
                0,
            )
            .unwrap();
        assert_eq!(
            multi_child_result.package_msg(),
            "package-not-child-with-parents"
        );
        assert!(pool.get(split_parent.txid()).is_none());
        assert!(pool.get(expensive_child.txid()).is_none());
        assert!(pool.get(rescue_child.txid()).is_none());

        let grandchild = spend(
            &[second_out, output_of(&expensive_child)],
            &[VALUE - 2_000 - 500],
        );
        let dag_result = pool
            .accept_package(
                &mut chain,
                vec![
                    split_parent.clone(),
                    expensive_child.clone(),
                    grandchild.clone(),
                ],
                max_rate.get(),
                0,
            )
            .unwrap();
        assert_eq!(dag_result.package_msg(), "transaction failed");
        assert_eq!(
            dag_result.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::BelowMinRelayFee {
                    fee_sats: 0,
                    fee_sats_min: crate::policy::min_relay_fee(virtual_size(&split_parent)),
                })
            ))
        );
        assert_eq!(
            dag_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::FeeTooHigh(
                expected_expensive_child
            ))
        );
        assert_eq!(
            dag_result.tx_results()[2].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::MissingInputs
            )))
        );
        assert!(pool.get(split_parent.txid()).is_none());
        assert!(pool.get(expensive_child.txid()).is_none());
        assert!(pool.get(grandchild.txid()).is_none());
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_1p1c_rejects_truc_sibling_conflict_without_eviction() {
        let mut chain = chain_with(&[VALUE]);
        let mut pool = pool(100_000_000);
        let mempool_parent = spend_version(3, &[confirmed(1)], &[VALUE / 2, VALUE / 2 - 1_000]);
        let [first, second] = outputs_of(&mempool_parent);
        let sibling = spend_version(3, &[first], &[VALUE / 2 - 5_000]);
        assert_eq!(pool.accept(&mut chain, mempool_parent.clone(), 0), Ok(()));
        assert_eq!(pool.accept(&mut chain, sibling.clone(), 0), Ok(()));

        let rival_parent = spend_version(3, &[second], &[VALUE / 2 - 2_000]);
        let rival_child = spend_version(3, &[output_of(&rival_parent)], &[VALUE / 2 - 22_000]);
        let result = pool
            .accept_package(
                &mut chain,
                vec![rival_parent.clone(), rival_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(result.package_msg(), "transaction failed");
        assert_eq!(
            result.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::TrucPackageSiblingConflict {
                    sibling: sibling.txid(),
                })
            ))
        );
        assert_eq!(
            result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::MissingInputs
            )))
        );
        assert!(pool.get(mempool_parent.txid()).is_some());
        assert!(pool.get(sibling.txid()).is_some());
        assert!(pool.get(rival_parent.txid()).is_none());
        assert!(pool.get(rival_child.txid()).is_none());
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_1p1c_rbf_rejects_in_mempool_parents() {
        let mut chain = chain_with(&[VALUE; 2]);
        let mut pool = pool(100_000_000);
        let mempool_parent = spend(&[confirmed(1)], &[VALUE - 1_000]);
        let victim = spend_sized(2, confirmed(2), VALUE - 5_000, 1_000);
        assert_eq!(pool.accept(&mut chain, mempool_parent.clone(), 0), Ok(()));
        assert_eq!(pool.accept(&mut chain, victim.clone(), 0), Ok(()));

        let expected = super::Reject::Detailed(super::RejectDetail::PackageRbfHasMempoolParents {
            parent: mempool_parent.txid(),
        });
        assert_eq!(expected.reason(), "replacement-failed");
        assert_eq!(
            expected.to_string(),
            format!(
                "replacement-failed, package RBF cannot spend unconfirmed parent {}",
                crate::chain::hash_display(mempool_parent.txid())
            )
        );

        let parent_with_ancestor = spend(
            &[output_of(&mempool_parent), confirmed(2)],
            &[2 * VALUE - 2_000],
        );
        let child_of_ancestor = spend(&[output_of(&parent_with_ancestor)], &[2 * VALUE - 22_000]);
        let parent_ancestor_result = pool
            .accept_package(
                &mut chain,
                vec![parent_with_ancestor.clone(), child_of_ancestor.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(parent_ancestor_result.package_msg(), "transaction failed");
        assert_eq!(
            parent_ancestor_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(expected))
        );
        assert!(pool.get(victim.txid()).is_some());
        assert!(pool.get(parent_with_ancestor.txid()).is_none());
        assert!(pool.get(child_of_ancestor.txid()).is_none());

        let clean_parent = spend(&[confirmed(2)], &[VALUE - 1_000]);
        let child_with_ancestor = spend(
            &[output_of(&clean_parent), output_of(&mempool_parent)],
            &[2 * VALUE - 22_000],
        );
        let child_ancestor_result = pool
            .accept_package(
                &mut chain,
                vec![clean_parent.clone(), child_with_ancestor.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(child_ancestor_result.package_msg(), "transaction failed");
        assert_eq!(
            child_ancestor_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(expected))
        );
        assert!(pool.get(victim.txid()).is_some());
        assert!(pool.get(clean_parent.txid()).is_none());
        assert!(pool.get(child_with_ancestor.txid()).is_none());

        let non_rbf_parent = spend(&[output_of(&mempool_parent)], &[VALUE - 1_000]);
        let non_rbf_child = spend(&[output_of(&non_rbf_parent)], &[VALUE - 3_000]);
        let non_rbf_result = pool
            .accept_package(
                &mut chain,
                vec![non_rbf_parent.clone(), non_rbf_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(non_rbf_result.package_msg(), "success");
        assert!(pool.get(non_rbf_parent.txid()).is_some());
        assert!(pool.get(non_rbf_child.txid()).is_some());
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_1p1c_rbf_requires_package_feerate_above_parent() {
        let parent_tested = super::Tested {
            fee: satoshis(1_001),
            modified_fee_sats: 1_001,
            virtual_size: 500,
        };
        assert!(!super::package_feerate_exceeds_parent(
            parent_tested,
            super::Tested {
                fee: satoshis(2_001),
                modified_fee_sats: 2_001,
                virtual_size: 1_000,
            }
        ));
        assert!(!super::package_feerate_exceeds_parent(
            parent_tested,
            super::Tested {
                fee: satoshis(2_002),
                modified_fee_sats: 2_002,
                virtual_size: 1_000,
            }
        ));
        assert!(super::package_feerate_exceeds_parent(
            parent_tested,
            super::Tested {
                fee: satoshis(2_003),
                modified_fee_sats: 2_003,
                virtual_size: 1_000,
            }
        ));

        let mut chain = chain_with(&[VALUE]);
        let mut pool = pool(100_000_000);
        let victim = spend_sized(2, confirmed(1), VALUE - 5_000, 1_000);
        assert_eq!(pool.accept(&mut chain, victim.clone(), 0), Ok(()));

        let expected = super::Reject::Detailed(super::RejectDetail::PackageRbfFeerateNotHigher);
        assert_eq!(expected.reason(), "replacement-failed");
        assert_eq!(
            expected.to_string(),
            "replacement-failed, package feerate does not exceed parent feerate"
        );

        let parent = spend_sized(2, confirmed(1), VALUE - 4_000, 500);
        let child_lower = spend_sized(2, output_of(&parent), VALUE - 4_000 - 3_999, 500);
        let lower_result = pool
            .accept_package(&mut chain, vec![parent.clone(), child_lower.clone()], 0, 0)
            .unwrap();
        assert_eq!(lower_result.package_msg(), "transaction failed");
        assert_eq!(
            lower_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(expected))
        );
        assert!(pool.get(victim.txid()).is_some());
        assert!(pool.get(parent.txid()).is_none());
        assert!(pool.get(child_lower.txid()).is_none());

        let child_equal = spend_sized(2, output_of(&parent), VALUE - 4_000 - 4_000, 500);
        let equal_result = pool
            .accept_package(&mut chain, vec![parent.clone(), child_equal.clone()], 0, 0)
            .unwrap();
        assert_eq!(equal_result.package_msg(), "transaction failed");
        assert_eq!(
            equal_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(expected))
        );
        assert!(pool.get(victim.txid()).is_some());
        assert!(pool.get(parent.txid()).is_none());
        assert!(pool.get(child_equal.txid()).is_none());

        let child_higher = spend_sized(2, output_of(&parent), VALUE - 4_000 - 4_001, 500);
        let higher_result = pool
            .accept_package(&mut chain, vec![parent.clone(), child_higher.clone()], 0, 0)
            .unwrap();
        assert_eq!(higher_result.package_msg(), "success");
        assert_eq!(higher_result.replaced_transactions(), &[victim.txid()]);
        assert!(pool.get(victim.txid()).is_none());
        assert!(pool.get(parent.txid()).is_some());
        assert!(pool.get(child_higher.txid()).is_some());
        pool.assert_consistent();
    }

    #[test]
    fn pre_prioritised_ephemeral_dust_is_rejected_for_non_zero_base_or_modified_fee() {
        let mut chain = chain_with(&[VALUE; 3]);
        let mut pool = pool(100_000_000);
        let coin = |tag| (confirmed(tag), vec![vec![OP_TRUE]]);

        for (tag, delta) in [(1, 1_000_i64), (2, -1_000_i64)] {
            let dust_tx = anchored(3, &[coin(tag)], VALUE);
            let child = spend_with(3, &inputs_of(&dust_tx), plain_outputs(&[VALUE - 5_000]));
            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(dust_tx.txid(), 1);
            let expected = super::Reject::Detailed(super::RejectDetail::EphemeralDustWithFee {
                fee_sats: delta,
                outpoint,
            });
            pool.prioritise_transaction(dust_tx.txid(), delta).unwrap();
            assert_eq!(
                pool.accept(&mut chain, dust_tx.clone(), 0),
                Err(super::Error::Reject(expected))
            );
            assert_eq!(
                pool.test_accept(&mut chain, vec![dust_tx.clone()], 0),
                Ok(vec![Err(expected)])
            );
            let package = pool
                .accept_package(&mut chain, vec![dust_tx.clone(), child], 0, 0)
                .unwrap();
            assert_eq!(package.package_msg(), "transaction failed");
            assert_eq!(
                package.tx_results()[0].outcome,
                super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(expected))
            );
            assert!(pool.get(dust_tx.txid()).is_none());
        }

        let paid_dust = anchored(3, &[coin(3)], VALUE - 1_000);
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(paid_dust.txid(), 1);
        pool.prioritise_transaction(paid_dust.txid(), -1_000)
            .unwrap();
        let expected = super::Reject::Detailed(super::RejectDetail::EphemeralDustWithFee {
            fee_sats: 1_000,
            outpoint,
        });
        assert_eq!(
            pool.accept(&mut chain, paid_dust, 0),
            Err(super::Error::Reject(expected))
        );
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_enforces_child_with_parents_and_tree_topologies() {
        let mut chain = chain_with(&[VALUE; 4]);
        let mut pool = pool(100_000_000);
        let parent_a = spend(&[confirmed(1)], &[VALUE - 12_000, 10_000]);
        let parent_b = spend(&[confirmed(2)], &[VALUE - 2_000]);
        let child_ab = spend(
            &[output_of(&parent_a), output_of(&parent_b)],
            &[VALUE * 2 - 20_000],
        );
        let child_a1 = spend(&[output_of(&parent_a)], &[VALUE - 15_000]);
        let child_a2 = spend(
            &[crate::transaction::OutPoint {
                txid: parent_a.txid(),
                vout: 1,
            }],
            &[5_000],
        );
        let parent_b_from_a = spend(&[output_of(&parent_a)], &[VALUE - 15_000]);
        let child_dag = spend(
            &[
                crate::transaction::OutPoint {
                    txid: parent_a.txid(),
                    vout: 1,
                },
                output_of(&parent_b_from_a),
            ],
            &[VALUE - 10_000],
        );
        let grandchild = spend(&[output_of(&child_a1)], &[VALUE - 18_000]);

        assert!(!super::is_child_with_parents(&[]));
        assert!(!super::is_child_with_parents_tree(&[]));
        assert!(!super::is_child_with_parents(std::slice::from_ref(
            &parent_a
        )));
        assert!(!super::is_child_with_parents_tree(std::slice::from_ref(
            &parent_a
        )));

        assert!(super::is_child_with_parents(&[
            parent_a.clone(),
            child_a1.clone()
        ]));
        assert!(super::is_child_with_parents_tree(&[
            parent_a.clone(),
            child_a1.clone()
        ]));

        assert!(super::is_child_with_parents(&[
            parent_a.clone(),
            parent_b.clone(),
            child_ab.clone()
        ]));
        assert!(super::is_child_with_parents_tree(&[
            parent_a.clone(),
            parent_b.clone(),
            child_ab.clone()
        ]));

        assert!(super::is_child_with_parents(&[
            parent_a.clone(),
            parent_b_from_a.clone(),
            child_dag.clone()
        ]));
        assert!(!super::is_child_with_parents_tree(&[
            parent_a.clone(),
            parent_b_from_a,
            child_dag
        ]));

        assert!(!super::is_child_with_parents(&[
            parent_a.clone(),
            child_a1.clone(),
            grandchild.clone()
        ]));
        assert!(!super::is_child_with_parents(&[
            parent_a.clone(),
            parent_b.clone()
        ]));
        assert!(!super::is_child_with_parents(&[
            parent_a.clone(),
            child_a1.clone(),
            child_a2.clone()
        ]));

        for bad in [
            vec![parent_a.clone(), parent_b.clone()],
            vec![parent_a.clone(), child_a1.clone(), child_a2],
            vec![parent_a.clone(), child_a1, grandchild],
        ] {
            let expected_submitted: Vec<_> = bad.iter().map(super::SubmittedTx::new).collect();
            let result = pool.accept_package(&mut chain, bad, 0, 0).unwrap();
            assert_eq!(result.package_msg(), "package-not-child-with-parents");
            assert!(result.tx_results().is_empty());
            assert!(result.accepted_txids().is_empty());
            assert_eq!(
                result,
                super::PackageResult::Invalid {
                    error: super::PackageError::NotChildWithParents,
                    submitted: expected_submitted,
                }
            );
        }

        let valid_2p1c = pool
            .accept_package(
                &mut chain,
                vec![parent_a.clone(), parent_b.clone(), child_ab.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(valid_2p1c.package_msg(), "success");
        assert_eq!(
            valid_2p1c.accepted_txids(),
            &[parent_a.txid(), parent_b.txid(), child_ab.txid()]
        );
        pool.assert_consistent();
    }

    #[test]
    fn modified_fees_govern_single_tx_min_and_max_feerate() {
        let mut chain = chain_with(&[VALUE; 5]);
        let mut pool = pool(100_000_000);
        let max_rate = std::num::NonZeroU64::new(10_000).unwrap();

        let boosted_free = spend(&[confirmed(1)], &[VALUE]);
        let vsize = virtual_size(&boosted_free);
        let relay_fee = crate::policy::min_relay_fee(vsize);
        let relay_fee_sats = i64::try_from(relay_fee).unwrap();
        pool.prioritise_transaction(boosted_free.txid(), relay_fee_sats)
            .unwrap();
        let tested = pool
            .test_accept(&mut chain, vec![boosted_free.clone()], 0)
            .unwrap();
        assert_eq!(
            tested,
            vec![Ok(super::Tested {
                fee: satoshis(0),
                modified_fee_sats: relay_fee_sats,
                virtual_size: vsize,
            })]
        );
        assert_eq!(pool.accept(&mut chain, boosted_free.clone(), 0), Ok(()));
        assert!(pool.get(boosted_free.txid()).is_some());

        let penalized_positive = spend(&[confirmed(2)], &[VALUE - 1_000]);
        let delta_low = -(1_000 - (relay_fee_sats - 1));
        pool.prioritise_transaction(penalized_positive.txid(), delta_low)
            .unwrap();
        assert_eq!(
            pool.accept(&mut chain, penalized_positive.clone(), 0),
            Err(super::Error::Reject(super::Reject::Detailed(
                super::RejectDetail::BelowMinRelayFee {
                    fee_sats: relay_fee_sats - 1,
                    fee_sats_min: relay_fee,
                }
            )))
        );

        let penalized_negative = spend(&[confirmed(3)], &[VALUE - 500]);
        pool.prioritise_transaction(penalized_negative.txid(), -1_000)
            .unwrap();
        let neg_reject = pool.accept(&mut chain, penalized_negative, 0).unwrap_err();
        assert_eq!(
            neg_reject,
            super::Error::Reject(super::Reject::Detailed(
                super::RejectDetail::BelowMinRelayFee {
                    fee_sats: -500,
                    fee_sats_min: relay_fee,
                }
            ))
        );

        let boosted_too_high = spend(&[confirmed(4)], &[VALUE - 500]);
        pool.prioritise_transaction(boosted_too_high.txid(), 50_000)
            .unwrap();
        let expected_high = super::FeeTooHigh::check_modified(
            super::Tested {
                fee: satoshis(500),
                modified_fee_sats: 50_500,
                virtual_size: vsize,
            },
            Some(max_rate),
        )
        .unwrap_err();
        let single_pkg = pool
            .accept_package(
                &mut chain,
                vec![boosted_too_high.clone()],
                max_rate.get(),
                0,
            )
            .unwrap();
        assert_eq!(
            single_pkg.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::FeeTooHigh(expected_high))
        );
        assert!(pool.get(boosted_too_high.txid()).is_none());
        assert_eq!(
            pool.send(&mut chain, boosted_too_high.clone(), max_rate.get(), 0),
            Ok(super::Sent::Accepted)
        );

        let high_base_penalized = spend(&[confirmed(5)], &[VALUE - 50_000]);
        pool.prioritise_transaction(high_base_penalized.txid(), -49_500)
            .unwrap();
        let penalized_tested = super::Tested {
            fee: satoshis(50_000),
            modified_fee_sats: 500,
            virtual_size: vsize,
        };
        let expected_base_high =
            super::FeeTooHigh::check_base(penalized_tested, Some(max_rate)).unwrap_err();
        assert_eq!(
            expected_base_high.sat_per_kvb(),
            crate::mempool::sat_per_kvb(50_000, vsize)
        );
        assert_eq!(
            pool.send(&mut chain, high_base_penalized.clone(), max_rate.get(), 0),
            Err(super::SendError::FeeTooHigh(expected_base_high))
        );
        assert!(pool.get(high_base_penalized.txid()).is_none());
        let penalized_pkg = pool
            .accept_package(
                &mut chain,
                vec![high_base_penalized.clone()],
                max_rate.get(),
                0,
            )
            .unwrap();
        assert_eq!(
            penalized_pkg.tx_results()[0].outcome,
            super::PackageTxOutcome::Accepted {
                tested: penalized_tested,
                effective_fee_sats: 500,
                effective_vsize: vsize,
                effective_includes: vec![high_base_penalized.wtxid()],
            }
        );
        assert!(pool.get(high_base_penalized.txid()).is_some());
        pool.assert_consistent();
    }

    #[test]
    fn modified_fees_govern_1p1c_package_feerate_and_maxfeerate() {
        let mut chain = chain_with(&[VALUE; 4]);
        let mut pool = pool(100_000_000);
        let max_rate = std::num::NonZeroU64::new(10_000).unwrap();

        let parent1 = spend(&[confirmed(1)], &[VALUE]);
        let child1 = spend(&[output_of(&parent1)], &[VALUE]);
        let pkg_vsize = virtual_size(&parent1) + virtual_size(&child1);
        let pkg_min = i64::try_from(crate::policy::min_relay_fee(pkg_vsize)).unwrap();
        pool.prioritise_transaction(child1.txid(), pkg_min).unwrap();
        let accepted = pool
            .accept_package(&mut chain, vec![parent1.clone(), child1.clone()], 0, 0)
            .unwrap();
        assert_eq!(accepted.package_msg(), "success");
        for result in accepted.tx_results() {
            let super::PackageTxOutcome::Accepted {
                effective_fee_sats,
                effective_vsize,
                ..
            } = &result.outcome
            else {
                panic!("expected accepted package transaction");
            };
            assert_eq!(*effective_fee_sats, pkg_min);
            assert_eq!(*effective_vsize, pkg_vsize);
        }
        assert!(pool.get(parent1.txid()).is_some());
        assert!(pool.get(child1.txid()).is_some());

        let parent2 = spend(&[confirmed(2)], &[VALUE]);
        let child2 = spend(&[output_of(&parent2)], &[VALUE - 5_000]);
        pool.prioritise_transaction(parent2.txid(), -6_000).unwrap();
        let rejected_pkg = pool
            .accept_package(&mut chain, vec![parent2.clone(), child2.clone()], 0, 0)
            .unwrap();
        assert_eq!(rejected_pkg.package_msg(), "transaction failed");
        assert!(matches!(
            rejected_pkg.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::BelowMinRelayFee {
                    fee_sats: -1_000,
                    ..
                })
            ))
        ));
        assert!(pool.get(parent2.txid()).is_none());
        assert!(pool.get(child2.txid()).is_none());

        let parent3 = spend(&[confirmed(3)], &[VALUE]);
        let child3 = spend(&[output_of(&parent3)], &[VALUE - 5_000]);
        pool.prioritise_transaction(child3.txid(), -6_000).unwrap();
        let rejected_child = pool
            .accept_package(&mut chain, vec![parent3.clone(), child3.clone()], 0, 0)
            .unwrap();
        assert_eq!(rejected_child.package_msg(), "transaction failed");
        assert!(pool.get(parent3.txid()).is_none());
        assert!(pool.get(child3.txid()).is_none());

        let parent4 = spend(&[confirmed(4)], &[VALUE]);
        let child4 = spend(&[output_of(&parent4)], &[VALUE - 1_000]);
        pool.prioritise_transaction(child4.txid(), 50_000).unwrap();
        let expected_child_high = super::FeeTooHigh::check_modified(
            super::Tested {
                fee: satoshis(1_000),
                modified_fee_sats: 51_000,
                virtual_size: virtual_size(&child4),
            },
            Some(max_rate),
        )
        .unwrap_err();
        let rejected_high = pool
            .accept_package(
                &mut chain,
                vec![parent4.clone(), child4.clone()],
                max_rate.get(),
                0,
            )
            .unwrap();
        assert_eq!(rejected_high.package_msg(), "transaction failed");
        assert_eq!(
            rejected_high.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::BelowMinRelayFee {
                    fee_sats: 0,
                    fee_sats_min: crate::policy::min_relay_fee(virtual_size(&parent4)),
                })
            ))
        );
        assert_eq!(
            rejected_high.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::FeeTooHigh(
                expected_child_high
            ))
        );
        assert!(pool.get(parent4.txid()).is_none());
        assert!(pool.get(child4.txid()).is_none());
        pool.assert_consistent();
    }

    #[test]
    fn modified_fees_govern_single_and_package_rbf() {
        let mut chain = chain_with(&[VALUE; 4]);
        let mut pool = pool(100_000_000);

        let orig1 = spend(&[confirmed(1)], &[VALUE - 2_000]);
        let vsize = virtual_size(&orig1);
        let inc_fee =
            crate::policy::fee_at_rate(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB, vsize);
        assert_eq!(pool.accept(&mut chain, orig1.clone(), 0), Ok(()));
        pool.prioritise_transaction(orig1.txid(), 10_000).unwrap();

        let repl1_too_low = spend(&[confirmed(1)], &[VALUE - 5_000]);
        assert_eq!(
            pool.accept(&mut chain, repl1_too_low.clone(), 0),
            Err(super::Error::Reject(super::Reject::Detailed(
                super::RejectDetail::ReplacementFeeTooLow {
                    fee_sats: 5_000,
                    replaced_fee_sats: 12_000,
                    additional_fee_sats_min: inc_fee,
                }
            )))
        );
        assert!(pool.get(orig1.txid()).is_some());

        pool.prioritise_transaction(repl1_too_low.txid(), 10_000)
            .unwrap();
        assert_eq!(pool.accept(&mut chain, repl1_too_low.clone(), 0), Ok(()));
        assert!(pool.get(orig1.txid()).is_none());
        assert!(pool.get(repl1_too_low.txid()).is_some());

        let orig2 = spend(&[confirmed(2)], &[VALUE - 10_000]);
        assert_eq!(pool.accept(&mut chain, orig2.clone(), 0), Ok(()));
        pool.prioritise_transaction(orig2.txid(), -9_000).unwrap();
        let repl2 = spend(&[confirmed(2)], &[VALUE - 2_000]);
        assert_eq!(pool.accept(&mut chain, repl2.clone(), 0), Ok(()));
        assert!(pool.get(orig2.txid()).is_none());
        assert!(pool.get(repl2.txid()).is_some());

        let orig3 = spend(&[confirmed(3)], &[VALUE - 2_000]);
        assert_eq!(pool.accept(&mut chain, orig3.clone(), 0), Ok(()));
        let repl3_neg = spend(&[confirmed(3)], &[VALUE - 5_000]);
        pool.prioritise_transaction(repl3_neg.txid(), -6_000)
            .unwrap();
        assert!(matches!(
            pool.accept(&mut chain, repl3_neg, 0),
            Err(super::Error::Reject(super::Reject::Detailed(
                super::RejectDetail::BelowMinRelayFee {
                    fee_sats: -1_000,
                    ..
                }
            )))
        ));
        let repl3_low = spend(&[confirmed(3)], &[VALUE - 4_500]);
        pool.prioritise_transaction(repl3_low.txid(), -3_500)
            .unwrap();
        assert_eq!(
            pool.accept(&mut chain, repl3_low, 0),
            Err(super::Error::Reject(super::Reject::Detailed(
                super::RejectDetail::ReplacementFeeTooLow {
                    fee_sats: 1_000,
                    replaced_fee_sats: 2_000,
                    additional_fee_sats_min: inc_fee,
                }
            )))
        );

        let orig4 = spend(&[confirmed(4)], &[VALUE - 2_000]);
        assert_eq!(pool.accept(&mut chain, orig4.clone(), 0), Ok(()));
        pool.prioritise_transaction(orig4.txid(), 10_000).unwrap();
        let pkg_parent = spend(&[confirmed(4)], &[VALUE]);
        let pkg_child = spend(&[output_of(&pkg_parent)], &[VALUE - 5_000]);
        let pkg_vsize = virtual_size(&pkg_parent) + virtual_size(&pkg_child);
        let pkg_inc_fee =
            crate::policy::fee_at_rate(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB, pkg_vsize);
        let rejected_rbf = pool
            .accept_package(
                &mut chain,
                vec![pkg_parent.clone(), pkg_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(rejected_rbf.package_msg(), "transaction failed");
        assert_eq!(
            rejected_rbf.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::ReplacementFeeTooLow {
                    fee_sats: 5_000,
                    replaced_fee_sats: 12_000,
                    additional_fee_sats_min: pkg_inc_fee,
                })
            ))
        );
        assert!(pool.get(orig4.txid()).is_some());

        pool.prioritise_transaction(pkg_child.txid(), 25_000)
            .unwrap();
        let accepted_rbf = pool
            .accept_package(
                &mut chain,
                vec![pkg_parent.clone(), pkg_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(accepted_rbf.package_msg(), "success");
        assert_eq!(accepted_rbf.replaced_transactions(), &[orig4.txid()]);
        assert!(pool.get(orig4.txid()).is_none());
        assert!(pool.get(pkg_parent.txid()).is_some());
        assert!(pool.get(pkg_child.txid()).is_some());

        let neg_parent = super::Tested {
            fee: satoshis(100),
            modified_fee_sats: -500,
            virtual_size: 500,
        };
        assert!(super::package_feerate_exceeds_parent(
            neg_parent,
            super::Tested {
                fee: satoshis(100),
                modified_fee_sats: 0,
                virtual_size: 1_000,
            }
        ));
        assert!(!super::package_feerate_exceeds_parent(
            neg_parent,
            super::Tested {
                fee: satoshis(1_000),
                modified_fee_sats: -1_000,
                virtual_size: 1_000,
            }
        ));
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_defers_mempool_trimming_until_end_and_reconciles_evictions() {
        let mut chain = chain_with(&[VALUE; 6]);
        let filler1 = spend(&[confirmed(1)], &[VALUE - 10_000]);
        let filler2 = spend(&[confirmed(2)], &[VALUE - 10_000]);
        let parent = spend(&[confirmed(3)], &[VALUE - 2_000]);
        let child = spend(&[output_of(&parent)], &[VALUE - 50_000]);

        let mut measure = pool(100_000_000);
        assert_eq!(measure.accept(&mut chain, filler1.clone(), 0), Ok(()));
        assert_eq!(measure.accept(&mut chain, filler2.clone(), 0), Ok(()));
        let bytes_two_fillers = measure.watch_stats().borrow().bytes;
        assert_eq!(measure.accept(&mut chain, parent.clone(), 0), Ok(()));
        let bytes_with_parent = measure.watch_stats().borrow().bytes;
        assert!(bytes_with_parent > bytes_two_fillers);

        let mut full = pool(bytes_with_parent - 1);
        assert_eq!(full.accept(&mut chain, filler1.clone(), 0), Ok(()));
        assert_eq!(full.accept(&mut chain, filler2.clone(), 0), Ok(()));
        assert_eq!(full.min_fee_rate(0), 0);

        let cpfp_result = full
            .accept_package(&mut chain, vec![parent.clone(), child.clone()], 0, 0)
            .unwrap();
        assert_eq!(cpfp_result.package_msg(), "success");
        assert_eq!(cpfp_result.accepted_txids(), &[parent.txid(), child.txid()]);
        assert!(full.get(parent.txid()).is_some());
        assert!(full.get(child.txid()).is_some());
        assert!(full.get(filler1.txid()).is_none() || full.get(filler2.txid()).is_none());
        full.assert_consistent();

        let high_filler1 = spend(&[confirmed(4)], &[VALUE - 80_000]);
        let high_filler2 = spend(&[confirmed(5)], &[VALUE - 80_000]);
        let low_parent = spend(&[confirmed(6)], &[VALUE - 2_000]);
        let low_child = spend(&[output_of(&low_parent)], &[VALUE - 4_000]);

        let mut measure_evict = pool(100_000_000);
        assert_eq!(
            measure_evict.accept(&mut chain, high_filler1.clone(), 0),
            Ok(())
        );
        assert_eq!(
            measure_evict.accept(&mut chain, high_filler2.clone(), 0),
            Ok(())
        );
        let bytes_high_fillers = measure_evict.watch_stats().borrow().bytes;
        assert_eq!(
            measure_evict.accept(&mut chain, low_parent.clone(), 0),
            Ok(())
        );
        let bytes_with_low_parent = measure_evict.watch_stats().borrow().bytes;
        assert!(bytes_with_low_parent > bytes_high_fillers);

        let mut evict_pool = pool(bytes_with_low_parent - 1);
        assert_eq!(
            evict_pool.accept(&mut chain, high_filler1.clone(), 0),
            Ok(())
        );
        assert_eq!(
            evict_pool.accept(&mut chain, high_filler2.clone(), 0),
            Ok(())
        );
        let evicted = evict_pool
            .accept_package(
                &mut chain,
                vec![low_parent.clone(), low_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(evicted.package_msg(), "transaction failed");
        assert!(evicted.accepted_txids().is_empty());
        assert!(evict_pool.get(low_parent.txid()).is_none());
        assert!(evict_pool.get(low_child.txid()).is_none());
        assert!(evict_pool.get(high_filler1.txid()).is_some());
        assert!(evict_pool.get(high_filler2.txid()).is_some());
        assert_eq!(
            evicted.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::MempoolFull
            )))
        );
        assert_eq!(
            evicted.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::MempoolFull
            )))
        );
        evict_pool.assert_consistent();
    }

    #[test]
    fn accept_package_rejects_mempool_parents_that_the_final_trim_evicts() {
        let mut chain = chain_with(&[VALUE; 3]);
        let filler1 = spend(&[confirmed(1)], &[VALUE - 80_000]);
        let filler2 = spend(&[confirmed(2)], &[VALUE - 80_000]);
        let parent = spend(&[confirmed(3)], &[VALUE - 1_000]);
        let parent_other_witness = spend_to(
            &[confirmed(3)],
            vec![vec![1], vec![OP_TRUE]],
            plain_outputs(&[VALUE - 1_000]),
        );
        assert_eq!(parent.txid(), parent_other_witness.txid());
        assert_ne!(parent.wtxid(), parent_other_witness.wtxid());
        let child = spend(&[output_of(&parent)], &[VALUE - 4_000]);

        let mut measure = pool(100_000_000);
        for transaction in [&filler1, &filler2, &parent] {
            assert_eq!(measure.accept(&mut chain, transaction.clone(), 0), Ok(()));
        }
        let bytes_with_parent = measure.watch_stats().borrow().bytes;

        for submitted_parent in [&parent, &parent_other_witness] {
            let mut full = pool(bytes_with_parent);
            for transaction in [&filler1, &filler2, &parent] {
                assert_eq!(full.accept(&mut chain, transaction.clone(), 0), Ok(()));
            }
            assert!(full.get(parent.txid()).is_some());

            let result = full
                .accept_package(
                    &mut chain,
                    vec![submitted_parent.clone(), child.clone()],
                    0,
                    0,
                )
                .unwrap();
            assert!(full.get(parent.txid()).is_none());
            assert!(full.get(child.txid()).is_none());
            assert_eq!(result.package_msg(), "transaction failed");
            assert!(result.accepted_txids().is_empty());
            for entry in result.tx_results() {
                assert_eq!(
                    entry.outcome,
                    super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                        super::Reject::Rule(super::Rule::MempoolFull)
                    ))
                );
            }
            full.assert_consistent();
        }
    }

    #[test]
    fn send_validates_and_commits_flushed_coin_in_one_pass() {
        let genesis = support::NETWORK.genesis();
        let header = crate::block::BlockHeader {
            prev: genesis.hash(),
            time: genesis.time + 600,
            ..genesis
        };
        let flushed_coins = (1..=2u8)
            .map(|tag| {
                let key = crate::transaction::NonNullOutPoint::new(confirmed(tag)).unwrap();
                let coin = crate::utxo_forest::ForestCoin::new(
                    satoshis(VALUE),
                    crate::transaction::SpendableScript::new(witness_script_hash(&[OP_TRUE]))
                        .unwrap(),
                    std::num::NonZeroU32::MIN,
                    false,
                    crate::utxo_forest::OutNum::new(u64::from(tag - 1)).unwrap(),
                );
                (key, coin)
            })
            .collect();
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::ChainInner::with_forest_coins(
            support::NETWORK,
            &[header],
            storage,
            flushed_coins,
            Vec::new(),
            Vec::new(),
        );
        let mut open = pool(100_000_000);
        open.connect_block(chain.connected_height(), &[], 0)
            .unwrap();
        assert_eq!(
            open.fee_estimator_snapshot(),
            crate::fee_estimator::SavedFeeEstimator::Empty
        );

        let accepted_tx = spend(&[confirmed(1)], &[VALUE - 2_000]);
        let accepted_txid = accepted_tx.txid();
        let locks_before = chain.persistent_lock_count();
        let prefetches_before = chain.forest_prefetch_calls();
        let stats = open.watch_stats();
        let stats_before = *stats.borrow();
        let staged_before = open.staging_activity();
        assert_eq!(
            open.send(&mut chain, accepted_tx, 10_000_000, 0),
            Ok(super::Sent::Accepted)
        );
        assert_eq!(chain.persistent_lock_count(), locks_before + 1);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before + 1);
        assert_eq!(open.staging_activity().adds, staged_before.adds + 1);
        assert!(open.get(accepted_txid).is_some());
        assert!(
            open.unbroadcast()
                .any(|entry| entry.transaction.txid() == accepted_txid)
        );
        assert!(matches!(
            open.fee_estimator_snapshot(),
            crate::fee_estimator::SavedFeeEstimator::Populated(_)
        ));
        let stats_after_accept = *stats.borrow();
        assert_eq!(stats_after_accept.accepts, stats_before.accepts + 1);
        assert_eq!(stats_after_accept.rejects, stats_before.rejects);
        assert_eq!(stats_after_accept.errors.accept, stats_before.errors.accept);

        let high_fee_tx = spend(&[confirmed(1)], &[VALUE - 50_000]);
        let high_fee_txid = high_fee_tx.txid();
        let locks_before = chain.persistent_lock_count();
        let prefetches_before = chain.forest_prefetch_calls();
        let sequence = open.sequence();
        let staged_before = open.staging_activity();
        assert!(matches!(
            open.send(&mut chain, high_fee_tx, 10_000, 0),
            Err(super::SendError::FeeTooHigh(_))
        ));
        assert_eq!(chain.persistent_lock_count(), locks_before + 1);
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before + 1);
        assert_eq!(open.staging_activity().removes, staged_before.removes + 1);
        assert_eq!(open.staging_activity().adds, staged_before.adds + 1);
        assert!(open.get(high_fee_txid).is_none());
        assert_eq!(
            open.spender(confirmed(1)).unwrap().transaction.txid(),
            accepted_txid
        );
        assert!(
            open.unbroadcast()
                .map(|entry| entry.transaction.txid())
                .eq([accepted_txid])
        );
        assert_eq!(open.sequence(), sequence);
        assert_eq!(*stats.borrow(), stats_after_accept);
        open.assert_consistent();

        let mut full = pool(stats_after_accept.bytes);
        let high_pay = spend(&[confirmed(1)], &[VALUE - 5_000]);
        let high_pay_txid = high_pay.txid();
        assert_eq!(full.accept(&mut chain, high_pay, 0), Ok(()));
        let low_pay = spend(&[confirmed(2)], &[VALUE - 2_000]);
        let low_pay_txid = low_pay.txid();
        let prefetches_before = chain.forest_prefetch_calls();
        let full_stats = full.watch_stats();
        let full_stats_before = *full_stats.borrow();
        assert_eq!(
            full.send(&mut chain, low_pay, 10_000_000, 0),
            Err(super::SendError::Accept(super::Rule::MempoolFull.into()))
        );
        assert_eq!(chain.forest_prefetch_calls(), prefetches_before + 1);
        assert!(full.get(low_pay_txid).is_none());
        assert!(full.get(high_pay_txid).is_some());
        assert!(full.unbroadcast().next().is_none());
        let full_stats_after = *full_stats.borrow();
        let mut expected_rejects = full_stats_before.rejects;
        expected_rejects.count(super::Reject::Rule(super::Rule::MempoolFull));
        assert_eq!(full_stats_after.accepts, full_stats_before.accepts);
        assert_eq!(full_stats_after.rejects, expected_rejects);
        assert_eq!(
            full_stats_after.errors.accept,
            full_stats_before.errors.accept
        );
        full.assert_consistent();
    }

    #[test]
    fn accept_package_commits_multi_parent_cpfp_from_two_up_to_package_max() {
        let mut chain = chain_with(&[VALUE; 26]);
        let mut pool = pool(100_000_000);

        let parent1 = spend(&[confirmed(1)], &[VALUE]);
        let parent2 = spend(&[confirmed(2)], &[VALUE]);
        let child_fee = 20_000;
        let child = spend(
            &[output_of(&parent1), output_of(&parent2)],
            &[VALUE * 2 - child_fee],
        );
        let accepted_before = pool.watch_stats().borrow().accepts;

        let result = pool
            .accept_package(
                &mut chain,
                vec![parent1.clone(), parent2.clone(), child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(result.package_msg(), "success");
        assert_eq!(
            result.accepted_txids(),
            &[parent1.txid(), parent2.txid(), child.txid()]
        );
        assert_eq!(pool.watch_stats().borrow().accepts, accepted_before + 3);
        let expected_vsize = virtual_size(&parent1) + virtual_size(&parent2) + virtual_size(&child);
        let expected_includes = vec![parent1.wtxid(), parent2.wtxid(), child.wtxid()];
        for tx_result in result.tx_results() {
            assert!(matches!(
                tx_result.outcome,
                super::PackageTxOutcome::Accepted {
                    effective_fee_sats,
                    effective_vsize,
                    ref effective_includes,
                    ..
                } if effective_fee_sats == child_fee
                    && effective_vsize == expected_vsize
                    && effective_includes == &expected_includes
            ));
        }
        assert!(pool.get(parent1.txid()).is_some());
        assert!(pool.get(parent2.txid()).is_some());
        assert!(pool.get(child.txid()).is_some());

        let mut max_parents = Vec::with_capacity(super::PACKAGE_COUNT_MAX - 1);
        let mut max_inputs = Vec::with_capacity(super::PACKAGE_COUNT_MAX - 1);
        for index in 3..=26 {
            let parent = spend(&[confirmed(index)], &[VALUE]);
            max_inputs.push(output_of(&parent));
            max_parents.push(parent);
        }
        let max_child_fee = 100_000;
        let max_child = spend(
            &max_inputs,
            &[VALUE * i64::try_from(max_parents.len()).unwrap() - max_child_fee],
        );
        let mut max_package = max_parents.clone();
        max_package.push(max_child.clone());
        assert_eq!(max_package.len(), super::PACKAGE_COUNT_MAX);

        let accepted_before_max = pool.watch_stats().borrow().accepts;
        let max_result = pool.accept_package(&mut chain, max_package, 0, 0).unwrap();
        assert_eq!(max_result.package_msg(), "success");
        assert_eq!(max_result.accepted_txids().len(), super::PACKAGE_COUNT_MAX);
        assert_eq!(
            pool.watch_stats().borrow().accepts,
            accepted_before_max + u64::try_from(super::PACKAGE_COUNT_MAX).unwrap()
        );
        let expected_max_vsize: usize =
            max_parents.iter().map(virtual_size).sum::<usize>() + virtual_size(&max_child);
        let expected_max_includes: Vec<_> = max_parents
            .iter()
            .map(crate::transaction::Transaction::wtxid)
            .chain(std::iter::once(max_child.wtxid()))
            .collect();
        for tx_result in max_result.tx_results() {
            assert!(matches!(
                tx_result.outcome,
                super::PackageTxOutcome::Accepted {
                    effective_fee_sats,
                    effective_vsize,
                    ref effective_includes,
                    ..
                } if effective_fee_sats == max_child_fee
                    && effective_vsize == expected_max_vsize
                    && effective_includes == &expected_max_includes
            ));
        }
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_multi_parent_excludes_in_mempool_parent_from_subpackage_feerate() {
        let mut chain = chain_with(&[VALUE; 3]);
        let mut pool = pool(100_000_000);

        let in_mempool_parent = spend(&[confirmed(1)], &[VALUE - 10_000]);
        assert_eq!(
            pool.accept(&mut chain, in_mempool_parent.clone(), 0),
            Ok(())
        );

        let deferred_parent1 = spend(&[confirmed(2)], &[VALUE]);
        let deferred_parent2 = spend(&[confirmed(3)], &[VALUE]);
        let child_fee = 20_000;
        let child = spend(
            &[
                output_of(&in_mempool_parent),
                output_of(&deferred_parent1),
                output_of(&deferred_parent2),
            ],
            &[VALUE * 3 - 10_000 - child_fee],
        );

        let result = pool
            .accept_package(
                &mut chain,
                vec![
                    in_mempool_parent.clone(),
                    deferred_parent1.clone(),
                    deferred_parent2.clone(),
                    child.clone(),
                ],
                0,
                0,
            )
            .unwrap();
        assert_eq!(result.package_msg(), "success");
        assert_eq!(
            result.accepted_txids(),
            &[
                deferred_parent1.txid(),
                deferred_parent2.txid(),
                child.txid()
            ]
        );
        assert!(matches!(
            result.tx_results()[0].outcome,
            super::PackageTxOutcome::AlreadyInMempool { .. }
        ));
        let expected_vsize = virtual_size(&deferred_parent1)
            + virtual_size(&deferred_parent2)
            + virtual_size(&child);
        let expected_includes = vec![
            deferred_parent1.wtxid(),
            deferred_parent2.wtxid(),
            child.wtxid(),
        ];
        for tx_result in &result.tx_results()[1..] {
            assert!(matches!(
                tx_result.outcome,
                super::PackageTxOutcome::Accepted {
                    effective_fee_sats,
                    effective_vsize,
                    ref effective_includes,
                    ..
                } if effective_fee_sats == child_fee
                    && effective_vsize == expected_vsize
                    && effective_includes == &expected_includes
            ));
        }
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_counts_each_deferred_parent_once_at_the_modified_fee_floor() {
        let mut chain = chain_with(&[VALUE; 3]);
        let mut pool = pool(100_000_000);
        let first = spend(&[confirmed(1)], &[VALUE]);
        let independent = spend(&[confirmed(2)], &[VALUE - 5_000]);
        let last = spend(&[confirmed(3)], &[VALUE / 2, VALUE / 2 - 1]);
        let [left, right] = outputs_of(&last);
        let inputs = [right, output_of(&independent), output_of(&first), left];
        let value_in = VALUE * 3 - 5_001;
        let child_vsize = virtual_size(&spend(&inputs, &[value_in]));
        let package_vsize = virtual_size(&first) + virtual_size(&last) + child_vsize;
        let minimum = i64::try_from(crate::policy::min_relay_fee(package_vsize)).unwrap();
        let child = spend(&inputs, &[value_in - minimum + 1]);
        let transactions = vec![
            first.clone(),
            independent.clone(),
            last.clone(),
            child.clone(),
        ];

        pool.prioritise_transaction(first.txid(), -2).unwrap();
        pool.prioritise_transaction(last.txid(), 1).unwrap();
        let rejected = pool
            .accept_package(&mut chain, transactions.clone(), 0, 0)
            .unwrap();
        assert_eq!(rejected.accepted_txids(), &[independent.txid()]);
        assert_eq!(
            rejected.tx_results()[3].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::BelowMinRelayFee {
                    fee_sats: minimum - 1,
                    fee_sats_min: crate::policy::min_relay_fee(package_vsize),
                })
            ))
        );
        assert!(pool.get(first.txid()).is_none());
        assert!(pool.get(last.txid()).is_none());

        pool.prioritise_transaction(first.txid(), 1).unwrap();
        let accepted = pool.accept_package(&mut chain, transactions, 0, 0).unwrap();
        assert_eq!(accepted.package_msg(), "success");
        assert_eq!(
            accepted.accepted_txids(),
            &[first.txid(), last.txid(), child.txid()]
        );
        let includes = [first.wtxid(), last.wtxid(), child.wtxid()];
        for (index, transaction, base, modified) in [
            (0, &first, 0, -1),
            (2, &last, 1, 2),
            (3, &child, minimum - 1, minimum - 1),
        ] {
            assert_eq!(
                accepted.tx_results()[index].outcome,
                super::PackageTxOutcome::Accepted {
                    tested: super::Tested {
                        fee: satoshis(base),
                        modified_fee_sats: modified,
                        virtual_size: virtual_size(transaction),
                    },
                    effective_fee_sats: minimum,
                    effective_vsize: package_vsize,
                    effective_includes: includes.to_vec(),
                }
            );
        }
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_preserves_unspent_deferred_parents_for_a_later_child() {
        let mut chain = chain_with(&[VALUE; 3]);
        let mut pool = pool(100_000_000);
        let first = spend(&[confirmed(1)], &[VALUE / 2, VALUE / 2]);
        let middle = spend(&[confirmed(2)], &[VALUE]);
        let last = spend(&[confirmed(3)], &[VALUE / 2, VALUE / 2]);
        let [first_left, first_right] = outputs_of(&first);
        let [last_left, last_right] = outputs_of(&last);
        let early = spend(&[last_left, first_left], &[VALUE - 1_000]);
        let child = spend(
            &[
                first_right,
                last_right,
                output_of(&middle),
                output_of(&early),
            ],
            &[VALUE * 3 - 2_000],
        );
        let early_group = [first.wtxid(), last.wtxid(), early.wtxid()];
        let final_group = [middle.wtxid(), child.wtxid()];
        let expected = [
            first.txid(),
            last.txid(),
            early.txid(),
            middle.txid(),
            child.txid(),
        ];
        let result = pool
            .accept_package(&mut chain, vec![first, middle, last, early, child], 0, 0)
            .unwrap();
        assert_eq!(result.accepted_txids(), expected);
        for (index, tx) in result.tx_results().iter().enumerate() {
            let super::PackageTxOutcome::Accepted {
                effective_includes, ..
            } = &tx.outcome
            else {
                panic!("expected acceptance at index {index}");
            };
            match index {
                0 | 2 | 3 => assert_eq!(effective_includes, &early_group),
                1 | 4 => assert_eq!(effective_includes, &final_group),
                _ => unreachable!(),
            }
        }
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_multi_parent_ephemeral_dust_requires_spending_every_parent_dust() {
        let mut chain = chain_with(&[VALUE; 2]);
        let mut pool = pool(100_000_000);
        let coin = |tag| (confirmed(tag), vec![vec![OP_TRUE]]);

        let parent1 = anchored(2, &[coin(1)], VALUE);
        let parent2 = anchored(2, &[coin(2)], VALUE);

        let mut partial_inputs = inputs_of(&parent1).to_vec();
        partial_inputs.push((output_of(&parent2), vec![vec![OP_TRUE]]));
        let partial_child = spend_with(2, &partial_inputs, plain_outputs(&[VALUE * 2 - 20_000]));

        let rejected = pool
            .accept_package(
                &mut chain,
                vec![parent1.clone(), parent2.clone(), partial_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(rejected.package_msg(), "transaction failed");
        assert!(rejected.accepted_txids().is_empty());
        assert_eq!(
            rejected.tx_results()[2].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::MissingEphemeralSpend {
                    outpoint: crate::transaction::NonNullOutPoint::from_txid_vout(
                        parent2.txid(),
                        1,
                    ),
                })
            ))
        );
        assert!(pool.get(parent1.txid()).is_none());
        assert!(pool.get(parent2.txid()).is_none());
        assert!(pool.get(partial_child.txid()).is_none());

        let mut full_inputs = inputs_of(&parent1).to_vec();
        full_inputs.extend(inputs_of(&parent2));
        let full_child = spend_with(2, &full_inputs, plain_outputs(&[VALUE * 2 - 20_000]));
        let accepted = pool
            .accept_package(
                &mut chain,
                vec![parent1.clone(), parent2.clone(), full_child.clone()],
                0,
                0,
            )
            .unwrap();
        assert_eq!(accepted.package_msg(), "success");
        assert_eq!(
            accepted.accepted_txids(),
            &[parent1.txid(), parent2.txid(), full_child.txid()]
        );
        assert!(pool.get(parent1.txid()).is_some());
        assert!(pool.get(parent2.txid()).is_some());
        assert!(pool.get(full_child.txid()).is_some());
        pool.assert_consistent();
    }

    #[test]
    fn accept_package_multi_parent_rejects_package_rbf_truc_cluster_and_attributes_parent_errors() {
        let mut chain = chain_with(&[VALUE; 70]);
        let mut pool = pool(100_000_000);

        let victim = spend(&[confirmed(1)], &[VALUE - 1_000]);
        assert_eq!(pool.accept(&mut chain, victim.clone(), 0), Ok(()));

        let conflicting_parent = spend(&[confirmed(1)], &[VALUE]);
        let clean_parent = spend(&[confirmed(2)], &[VALUE]);
        let rbf_child = spend(
            &[output_of(&conflicting_parent), output_of(&clean_parent)],
            &[VALUE * 2 - 50_000],
        );
        let expected_rbf_reject =
            super::Reject::Detailed(super::RejectDetail::PackageRbfTooManyParents {
                parent_count: 2,
            });
        let rbf_result = pool
            .accept_package(
                &mut chain,
                vec![
                    conflicting_parent.clone(),
                    clean_parent.clone(),
                    rbf_child.clone(),
                ],
                0,
                0,
            )
            .unwrap();
        assert_eq!(rbf_result.package_msg(), "transaction failed");
        assert!(rbf_result.accepted_txids().is_empty());
        assert_eq!(
            rbf_result.tx_results()[2].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(expected_rbf_reject))
        );
        assert!(pool.get(victim.txid()).is_some());
        assert!(pool.get(conflicting_parent.txid()).is_none());
        assert!(pool.get(clean_parent.txid()).is_none());
        assert!(pool.get(rbf_child.txid()).is_none());

        let child_conflict_parent1 = spend(&[confirmed(3)], &[VALUE]);
        let child_conflict_parent2 = spend(&[confirmed(4)], &[VALUE]);
        let child_conflict_child = spend(
            &[
                output_of(&child_conflict_parent1),
                output_of(&child_conflict_parent2),
                confirmed(1),
            ],
            &[VALUE * 3 - 50_000],
        );
        let child_rbf_result = pool
            .accept_package(
                &mut chain,
                vec![
                    child_conflict_parent1.clone(),
                    child_conflict_parent2.clone(),
                    child_conflict_child.clone(),
                ],
                0,
                0,
            )
            .unwrap();
        assert_eq!(child_rbf_result.package_msg(), "transaction failed");
        assert_eq!(
            child_rbf_result.tx_results()[2].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(expected_rbf_reject))
        );
        assert!(pool.get(victim.txid()).is_some());

        let truc_parent1 = spend_version(3, &[confirmed(5)], &[VALUE]);
        let truc_parent2 = spend_version(3, &[confirmed(6)], &[VALUE]);
        let truc_child = spend_version(
            3,
            &[output_of(&truc_parent1), output_of(&truc_parent2)],
            &[VALUE * 2 - 20_000],
        );
        let truc_result = pool
            .accept_package(
                &mut chain,
                vec![
                    truc_parent1.clone(),
                    truc_parent2.clone(),
                    truc_child.clone(),
                ],
                0,
                0,
            )
            .unwrap();
        assert_eq!(truc_result.package_msg(), "transaction failed");
        assert_eq!(
            truc_result.tx_results()[2].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::TrucTooManyParents {
                    parent_count: 2,
                })
            ))
        );
        assert!(pool.get(truc_parent1.txid()).is_none());
        assert!(pool.get(truc_parent2.txid()).is_none());
        assert!(pool.get(truc_child.txid()).is_none());

        let good_parent = spend(&[confirmed(7)], &[VALUE]);
        let bad_script_parent =
            spend_to(&[confirmed(8)], vec![vec![0x00]], plain_outputs(&[VALUE]));
        let attr_child = spend(
            &[output_of(&good_parent), output_of(&bad_script_parent)],
            &[VALUE * 2 - 20_000],
        );
        let attr_result = pool
            .accept_package(
                &mut chain,
                vec![
                    good_parent.clone(),
                    bad_script_parent.clone(),
                    attr_child.clone(),
                ],
                0,
                0,
            )
            .unwrap();
        assert_eq!(attr_result.package_msg(), "transaction failed");
        assert!(matches!(
            attr_result.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::Detailed(super::RejectDetail::BelowMinRelayFee { .. })
            ))
        ));
        assert!(matches!(
            attr_result.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::PolicyScript(_)
            ))
        ));
        assert_eq!(
            attr_result.tx_results()[2].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::MissingInputs
            )))
        );

        let mut chain_a_out = confirmed(9);
        let mut chain_a_val = VALUE;
        for _ in 0..32 {
            chain_a_val -= 1_000;
            let tx = spend(&[chain_a_out], &[chain_a_val]);
            assert_eq!(pool.accept(&mut chain, tx.clone(), 0), Ok(()));
            chain_a_out = output_of(&tx);
        }
        let mut chain_b_out = confirmed(10);
        let mut chain_b_val = VALUE;
        for _ in 0..31 {
            chain_b_val -= 1_000;
            let tx = spend(&[chain_b_out], &[chain_b_val]);
            assert_eq!(pool.accept(&mut chain, tx.clone(), 0), Ok(()));
            chain_b_out = output_of(&tx);
        }
        let cluster_parent1 = spend(&[chain_a_out], &[chain_a_val]);
        let cluster_parent2 = spend(&[chain_b_out], &[chain_b_val]);
        let cluster_child = spend(
            &[output_of(&cluster_parent1), output_of(&cluster_parent2)],
            &[chain_a_val + chain_b_val - 20_000],
        );
        let cluster_result = pool
            .accept_package(
                &mut chain,
                vec![
                    cluster_parent1.clone(),
                    cluster_parent2.clone(),
                    cluster_child.clone(),
                ],
                0,
                0,
            )
            .unwrap();
        assert_eq!(cluster_result.package_msg(), "transaction failed");
        assert_eq!(
            cluster_result.tx_results()[2].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::ClusterTooLarge
            )))
        );
        assert!(pool.get(cluster_parent1.txid()).is_none());
        assert!(pool.get(cluster_parent2.txid()).is_none());
        assert!(pool.get(cluster_child.txid()).is_none());
        pool.assert_consistent();
    }

    fn populate_chain(
        pool: &mut crate::mempool::Mempool,
        chain: &mut crate::chain::ChainInner,
        root: OutPoint,
        start_value: i64,
        count: usize,
    ) {
        assert!(count <= crate::txgraph::LIMITS.tx_count);
        let mut prev = root;
        let mut value = start_value;
        for _ in 0..count {
            value -= 500;
            let tx = spend(&[prev], &[value]);
            assert_eq!(pool.accept(chain, tx.clone(), 0), Ok(()));
            prev = output_of(&tx);
        }
    }

    #[test]
    fn single_and_1p1c_rbf_bound_replaced_transactions_before_staging() {
        const COIN_VALUE: i64 = 1_000_000;
        let mut chain = chain_with(&[COIN_VALUE; 4]);
        let mut over = pool(100_000_000);
        populate_chain(&mut over, &mut chain, confirmed(1), COIN_VALUE, 64);
        populate_chain(&mut over, &mut chain, confirmed(2), COIN_VALUE, 37);

        let single_over = spend(&[confirmed(1), confirmed(2)], &[2 * COIN_VALUE - 200_000]);
        let before = over.staging_activity();
        assert_eq!(
            over.accept(&mut chain, single_over, 0),
            Err(super::Error::Reject(super::Reject::Rule(
                super::Rule::TooManyReplacements
            )))
        );
        assert_eq!(over.staging_activity(), before);

        let parent_over = spend(&[confirmed(1)], &[COIN_VALUE - 10]);
        let child_over = spend(
            &[output_of(&parent_over), confirmed(2)],
            &[2 * COIN_VALUE - 10 - 200_000],
        );
        let before = over.staging_activity();
        let pkg_over = over
            .accept_package(&mut chain, vec![parent_over, child_over], 0, 0)
            .unwrap();
        assert!(pkg_over.accepted_txids().is_empty());
        assert_eq!(pkg_over.package_msg(), "transaction failed");
        assert_eq!(
            pkg_over.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(super::Reject::Rule(
                super::Rule::TooManyReplacements
            )))
        );
        assert_eq!(over.staging_activity(), before);
        over.assert_consistent();

        let mut at_limit = pool(100_000_000);
        populate_chain(&mut at_limit, &mut chain, confirmed(1), COIN_VALUE, 64);
        populate_chain(&mut at_limit, &mut chain, confirmed(2), COIN_VALUE, 36);
        let single_exact = spend(&[confirmed(1), confirmed(2)], &[2 * COIN_VALUE - 200_000]);
        let before = at_limit.staging_activity();
        assert_eq!(at_limit.accept(&mut chain, single_exact.clone(), 0), Ok(()));
        let after = at_limit.staging_activity();
        assert!(after.removes > before.removes);
        assert!(after.adds > before.adds);
        assert!(after.diagrams > before.diagrams);
        assert!(at_limit.get(single_exact.txid()).is_some());
        at_limit.assert_consistent();
    }

    #[test]
    fn package_replaces_a_shared_conflict_and_its_descendants_once_at_the_limit() {
        let mut chain = chain_with(&[VALUE; 3]);
        let mut pool = pool(100_000_000);
        let shared = spend(&[confirmed(1), confirmed(2)], &[2 * VALUE - 500]);
        assert_eq!(pool.accept(&mut chain, shared.clone(), 0), Ok(()));
        populate_chain(
            &mut pool,
            &mut chain,
            output_of(&shared),
            2 * VALUE - 500,
            63,
        );
        populate_chain(&mut pool, &mut chain, confirmed(3), VALUE, 36);

        let parent = spend(&[confirmed(1)], &[VALUE]);
        let child = spend(
            &[output_of(&parent), confirmed(2), confirmed(3)],
            &[3 * VALUE - 100_000],
        );
        let expected = [parent.txid(), child.txid()];
        let before = pool.staging_activity();
        let result = pool
            .accept_package(&mut chain, vec![parent, child], 0, 0)
            .unwrap();
        assert_eq!(result.accepted_txids(), expected);
        assert_eq!(result.replaced_transactions().len(), 100);
        assert!(result.replaced_transactions().contains(&shared.txid()));
        assert_eq!(pool.staging_activity().removes, before.removes + 1);
        assert_eq!(pool.watch_stats().borrow().transactions, 2);
        pool.assert_consistent();
    }

    #[test]
    fn direct_conflicts_are_bounded_before_resolving_inputs() {
        let mut chain = chain_with(&[VALUE; 101]);
        let mut pool = pool(100_000_000);
        let mut inputs = Vec::with_capacity(102);
        for tag in 1..=101 {
            let input = confirmed(tag);
            let incumbent = spend(&[input], &[VALUE - 500]);
            assert_eq!(pool.accept(&mut chain, incumbent, 0), Ok(()));
            inputs.push(input);
        }
        inputs.push(confirmed(102));
        let before = pool.staging_activity();
        let replacement = spend(&inputs, &[VALUE]);
        assert_eq!(
            pool.accept(&mut chain, replacement, 0),
            Err(super::Error::Reject(super::Reject::Rule(
                super::Rule::TooManyReplacements
            )))
        );
        assert_eq!(pool.staging_activity(), before);
        assert_eq!(pool.watch_stats().borrow().transactions, 101);
        for count in [100, 101] {
            let candidate = spend(&inputs[..count], &[VALUE]);
            let child = spend(&[output_of(&candidate)], &[VALUE - 500]);
            assert_eq!(
                pool.test_accept(&mut chain, vec![candidate, child], 0),
                Ok(vec![Err(super::Reject::Rule(super::Rule::Conflict))])
            );
        }
        assert_eq!(pool.staging_activity(), before);
        let at_limit = spend(&inputs[..100], &[VALUE]);
        assert_eq!(pool.accept(&mut chain, at_limit, 0), Ok(()));
        assert_eq!(pool.watch_stats().borrow().transactions, 2);
        pool.assert_consistent();
    }

    #[test]
    fn invalid_script_rbf_and_1p1c_reject_before_staging_and_diagrams() {
        let mut chain = chain_with(&[VALUE; 4]);
        let mut mempool = pool(100_000_000);
        populate_chain(&mut mempool, &mut chain, confirmed(1), VALUE, 10);
        populate_chain(&mut mempool, &mut chain, confirmed(2), VALUE, 10);

        let bad_single = spend_to(
            &[confirmed(1), confirmed(2)],
            Vec::new(),
            plain_outputs(&[2 * VALUE - 100_000]),
        );
        let before = mempool.staging_activity();
        assert!(matches!(
            mempool.accept(&mut chain, bad_single, 0),
            Err(super::Error::Reject(
                super::Reject::PolicyScript(_) | super::Reject::ConsensusScript(_)
            ))
        ));
        assert_eq!(mempool.staging_activity(), before);

        let bad_parent = spend_to(&[confirmed(1)], Vec::new(), plain_outputs(&[VALUE - 10]));
        let good_child = spend(
            &[output_of(&bad_parent), confirmed(2)],
            &[2 * VALUE - 10 - 100_000],
        );
        let before = mempool.staging_activity();
        let bad_parent_pkg = mempool
            .accept_package(&mut chain, vec![bad_parent, good_child], 0, 0)
            .unwrap();
        assert!(bad_parent_pkg.accepted_txids().is_empty());
        assert!(matches!(
            bad_parent_pkg.tx_results()[0].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::PolicyScript(_) | super::Reject::ConsensusScript(_)
            ))
        ));
        assert_eq!(mempool.staging_activity(), before);

        let good_parent = spend(&[confirmed(1)], &[VALUE - 10]);
        let bad_child = spend_to(
            &[output_of(&good_parent), confirmed(2)],
            Vec::new(),
            plain_outputs(&[2 * VALUE - 10 - 100_000]),
        );
        let before = mempool.staging_activity();
        let bad_child_pkg = mempool
            .accept_package(&mut chain, vec![good_parent, bad_child], 0, 0)
            .unwrap();
        assert!(bad_child_pkg.accepted_txids().is_empty());
        assert!(matches!(
            bad_child_pkg.tx_results()[1].outcome,
            super::PackageTxOutcome::Rejected(super::PackageTxReject::Policy(
                super::Reject::PolicyScript(_) | super::Reject::ConsensusScript(_)
            ))
        ));
        assert_eq!(mempool.staging_activity(), before);
        mempool.assert_consistent();
    }
}

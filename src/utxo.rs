use crate::serialize::Encode;
use crate::utxo_forest::PrefetchSource;

pub(crate) const COINBASE_MATURITY_BLOCKS: usize = 100;

pub(crate) const BLOCK_SUBSIDY_INITIAL: i64 = 50 * crate::transaction::COIN;

const SUBSIDY_HALVINGS_MAX: u32 = 64;

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(BLOCK_SUBSIDY_INITIAL == 5_000_000_000);
const _: () = assert!(BLOCK_SUBSIDY_INITIAL <= crate::transaction::MONEY_MAX);

const _: () = assert!(
    BLOCK_SUBSIDY_INITIAL
        * 2
        * (crate::chainparams::Network::Mainnet
            .subsidy_halving_interval()
            .get() as i64)
        <= crate::transaction::MONEY_MAX
);
const _: () = assert!(
    BLOCK_SUBSIDY_INITIAL
        * 2
        * (crate::chainparams::Network::Regtest
            .subsidy_halving_interval()
            .get() as i64)
        <= crate::transaction::MONEY_MAX
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    DuplicateTxId,
    MissingInputs,
    PrematureCoinbaseSpend,
    InputsBelowOutputs,
    NonFinalSequence,
    SigOpsTooMany,
    CoinbaseAmount,
    OutNumOverflow,
    Script(crate::script::ScriptError),
    Storage(crate::storage::StorageError),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::DuplicateTxId => {
                write!(f, "a transaction overwrites an unspent transaction id")
            }
            ConnectError::MissingInputs => {
                write!(f, "a transaction input is missing or already spent")
            }
            ConnectError::PrematureCoinbaseSpend => {
                write!(
                    f,
                    "a transaction spends a coinbase output before {COINBASE_MATURITY_BLOCKS} confirmations"
                )
            }
            ConnectError::InputsBelowOutputs => {
                write!(f, "a transaction spends less than its outputs pay")
            }
            ConnectError::NonFinalSequence => {
                write!(f, "a transaction does not satisfy its relative lock-time")
            }
            ConnectError::SigOpsTooMany => {
                write!(
                    f,
                    "the block sigop cost is above {}",
                    crate::block::SIGOPS_COST_MAX
                )
            }
            ConnectError::CoinbaseAmount => {
                write!(f, "the coinbase pays more than the subsidy plus fees")
            }
            ConnectError::OutNumOverflow => {
                write!(f, "global output number exceeds 40-bit limit")
            }
            ConnectError::Script(error) => {
                write!(f, "a transaction input script fails with {error:?}")
            }
            ConnectError::Storage(error) => write!(f, "storage: {error}"),
        }
    }
}

impl std::error::Error for ConnectError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bip30Check {
    Enforce,
    SkipPostBip34,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectedBlock {
    position: crate::chain::BlockPosition,
    transactions_count: std::num::NonZeroUsize,
}

impl ConnectedBlock {
    pub fn height(&self) -> std::num::NonZeroUsize {
        self.position.height()
    }

    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.position.hash()
    }

    pub(crate) fn hash_display(&self) -> impl std::fmt::Display {
        self.position.hash_display()
    }

    pub(crate) fn transactions_count(&self) -> std::num::NonZeroUsize {
        self.transactions_count
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UtxoSummary {
    Genesis,
    Connected {
        height: std::num::NonZeroUsize,
        coins_count: u64,
    },
}

impl UtxoSummary {
    pub(crate) fn height(self) -> usize {
        match self {
            UtxoSummary::Genesis => 0,
            UtxoSummary::Connected { height, .. } => height.get(),
        }
    }

    pub(crate) fn coins_count(self) -> u64 {
        match self {
            UtxoSummary::Genesis => 0,
            UtxoSummary::Connected { coins_count, .. } => coins_count,
        }
    }
}

fn duration_nanos(elapsed: std::time::Duration) -> u64 {
    u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UtxoForestCounters {
    pub(crate) prefetches_total: u64,
    pub(crate) prefetch_nanos_total: u64,
    pub(crate) block_connects_total: u64,
    pub(crate) block_connect_nanos_total: u64,
    pub(crate) script_waits_total: u64,
    pub(crate) script_wait_nanos_total: u64,
    pub(crate) flushes_total: u64,
    pub(crate) flush_bytes_total: u64,
    pub(crate) flush_nanos_total: u64,
    pub(crate) compactions_total: u64,
    pub(crate) compaction_bytes_total: u64,
    pub(crate) compaction_nanos_total: u64,
    pub(crate) checkpoints_total: u64,
    pub(crate) checkpoint_nanos_total: u64,
    pub(crate) forest_lookups_total: u64,
    pub(crate) forest_grid_reads_total: u64,
    pub(crate) forest_filter_false_positives_total: u64,
}

impl UtxoForestCounters {
    pub(crate) fn assert_invariants(self) {
        assert_eq!(self.flushes_total == 0, self.flush_bytes_total == 0);
        if self.flushes_total == 0 {
            assert_eq!(self.flush_nanos_total, 0);
        }
        if self.prefetches_total == 0 {
            assert_eq!(self.prefetch_nanos_total, 0);
            assert_eq!(self.forest_lookups_total, 0);
            assert_eq!(self.forest_grid_reads_total, 0);
            assert_eq!(self.forest_filter_false_positives_total, 0);
        }
        if self.block_connects_total == 0 {
            assert_eq!(self.block_connect_nanos_total, 0);
        }
        if self.script_waits_total == 0 {
            assert_eq!(self.script_wait_nanos_total, 0);
        }
        if self.compactions_total == 0 {
            assert_eq!(self.compaction_bytes_total, 0);
            assert_eq!(self.compaction_nanos_total, 0);
        }
        if self.checkpoints_total == 0 {
            assert_eq!(self.checkpoint_nanos_total, 0);
        }
        if self.forest_lookups_total == 0 {
            assert_eq!(self.forest_grid_reads_total, 0);
            assert_eq!(self.forest_filter_false_positives_total, 0);
        }
        if self.forest_grid_reads_total == 0 {
            assert_eq!(self.forest_filter_false_positives_total, 0);
        }
    }

    pub(crate) fn assert_disk_zero(self) {
        assert_eq!(self.prefetches_total, 0);
        assert_eq!(self.prefetch_nanos_total, 0);
        assert_eq!(self.flushes_total, 0);
        assert_eq!(self.flush_bytes_total, 0);
        assert_eq!(self.flush_nanos_total, 0);
        assert_eq!(self.compactions_total, 0);
        assert_eq!(self.compaction_bytes_total, 0);
        assert_eq!(self.compaction_nanos_total, 0);
        assert_eq!(self.checkpoints_total, 0);
        assert_eq!(self.checkpoint_nanos_total, 0);
        assert_eq!(self.forest_lookups_total, 0);
        assert_eq!(self.forest_grid_reads_total, 0);
        assert_eq!(self.forest_filter_false_positives_total, 0);
    }

    pub(crate) fn assert_monotonic_since(self, before: UtxoForestCounters) {
        assert!(self.prefetches_total >= before.prefetches_total);
        assert!(self.prefetch_nanos_total >= before.prefetch_nanos_total);
        assert!(self.block_connects_total >= before.block_connects_total);
        assert!(self.block_connect_nanos_total >= before.block_connect_nanos_total);
        assert!(self.script_waits_total >= before.script_waits_total);
        assert!(self.script_wait_nanos_total >= before.script_wait_nanos_total);
        assert!(self.flushes_total >= before.flushes_total);
        assert!(self.flush_bytes_total >= before.flush_bytes_total);
        assert!(
            self.flushes_total == before.flushes_total
                || before.flush_bytes_total == u64::MAX
                || self.flush_bytes_total > before.flush_bytes_total
        );
        assert!(self.flush_nanos_total >= before.flush_nanos_total);
        assert!(self.compactions_total >= before.compactions_total);
        assert!(self.compaction_bytes_total >= before.compaction_bytes_total);
        assert!(self.compaction_nanos_total >= before.compaction_nanos_total);
        assert!(self.checkpoints_total >= before.checkpoints_total);
        assert!(self.checkpoint_nanos_total >= before.checkpoint_nanos_total);
        assert!(self.forest_lookups_total >= before.forest_lookups_total);
        assert!(self.forest_grid_reads_total >= before.forest_grid_reads_total);
        assert!(
            self.forest_filter_false_positives_total >= before.forest_filter_false_positives_total
        );
    }

    pub(crate) fn saturating_add(self, other: UtxoForestCounters) -> UtxoForestCounters {
        UtxoForestCounters {
            prefetches_total: self.prefetches_total.saturating_add(other.prefetches_total),
            prefetch_nanos_total: self
                .prefetch_nanos_total
                .saturating_add(other.prefetch_nanos_total),
            block_connects_total: self
                .block_connects_total
                .saturating_add(other.block_connects_total),
            block_connect_nanos_total: self
                .block_connect_nanos_total
                .saturating_add(other.block_connect_nanos_total),
            script_waits_total: self
                .script_waits_total
                .saturating_add(other.script_waits_total),
            script_wait_nanos_total: self
                .script_wait_nanos_total
                .saturating_add(other.script_wait_nanos_total),
            flushes_total: self.flushes_total.saturating_add(other.flushes_total),
            flush_bytes_total: self
                .flush_bytes_total
                .saturating_add(other.flush_bytes_total),
            flush_nanos_total: self
                .flush_nanos_total
                .saturating_add(other.flush_nanos_total),
            compactions_total: self
                .compactions_total
                .saturating_add(other.compactions_total),
            compaction_bytes_total: self
                .compaction_bytes_total
                .saturating_add(other.compaction_bytes_total),
            compaction_nanos_total: self
                .compaction_nanos_total
                .saturating_add(other.compaction_nanos_total),
            checkpoints_total: self
                .checkpoints_total
                .saturating_add(other.checkpoints_total),
            checkpoint_nanos_total: self
                .checkpoint_nanos_total
                .saturating_add(other.checkpoint_nanos_total),
            forest_lookups_total: self
                .forest_lookups_total
                .saturating_add(other.forest_lookups_total),
            forest_grid_reads_total: self
                .forest_grid_reads_total
                .saturating_add(other.forest_grid_reads_total),
            forest_filter_false_positives_total: self
                .forest_filter_false_positives_total
                .saturating_add(other.forest_filter_false_positives_total),
        }
    }

    pub(crate) fn delta_since(self, earlier: UtxoForestCounters) -> UtxoForestCounters {
        self.assert_monotonic_since(earlier);
        UtxoForestCounters {
            prefetches_total: self.prefetches_total - earlier.prefetches_total,
            prefetch_nanos_total: self.prefetch_nanos_total - earlier.prefetch_nanos_total,
            block_connects_total: self.block_connects_total - earlier.block_connects_total,
            block_connect_nanos_total: self.block_connect_nanos_total
                - earlier.block_connect_nanos_total,
            script_waits_total: self.script_waits_total - earlier.script_waits_total,
            script_wait_nanos_total: self.script_wait_nanos_total - earlier.script_wait_nanos_total,
            flushes_total: self.flushes_total - earlier.flushes_total,
            flush_bytes_total: self.flush_bytes_total - earlier.flush_bytes_total,
            flush_nanos_total: self.flush_nanos_total - earlier.flush_nanos_total,
            compactions_total: self.compactions_total - earlier.compactions_total,
            compaction_bytes_total: self.compaction_bytes_total - earlier.compaction_bytes_total,
            compaction_nanos_total: self.compaction_nanos_total - earlier.compaction_nanos_total,
            checkpoints_total: self.checkpoints_total - earlier.checkpoints_total,
            checkpoint_nanos_total: self.checkpoint_nanos_total - earlier.checkpoint_nanos_total,
            forest_lookups_total: self.forest_lookups_total - earlier.forest_lookups_total,
            forest_grid_reads_total: self.forest_grid_reads_total - earlier.forest_grid_reads_total,
            forest_filter_false_positives_total: self.forest_filter_false_positives_total
                - earlier.forest_filter_false_positives_total,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct UtxoForestMetrics {
    pub(crate) nursery_bytes: usize,
    pub(crate) counters: UtxoForestCounters,
}

impl UtxoForestMetrics {
    pub(crate) fn assert_monotonic_since(self, before: UtxoForestMetrics) {
        self.counters.assert_monotonic_since(before.counters);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UtxoSetStats {
    height: usize,
    best_block: bitcoin_hashes::sha256d::Hash,
    transactions: u64,
    txouts: u64,
    bogosize: u64,
    total_amount: i64,
    hash_serialized_3: Option<bitcoin_hashes::sha256d::Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UtxoSetHash {
    None,
    Serialized3,
}

#[derive(Debug)]
pub(crate) struct UtxoSetTally {
    engine: Option<bitcoin_hashes::sha256d::HashEngine>,
    prev_txid: Option<bitcoin_hashes::sha256d::Hash>,
    transactions: u64,
    txouts: u64,
    bogosize: u64,
    total_amount: i64,
    buf: Vec<u8>,
}

impl UtxoSetTally {
    pub(crate) fn new(hash: UtxoSetHash) -> UtxoSetTally {
        UtxoSetTally {
            engine: match hash {
                UtxoSetHash::None => None,
                UtxoSetHash::Serialized3 => Some(bitcoin_hashes::sha256d::Hash::engine()),
            },
            prev_txid: None,
            transactions: 0,
            txouts: 0,
            bogosize: 0,
            total_amount: 0,
            buf: Vec::with_capacity(64 + crate::script::SCRIPT_SIZE_MAX),
        }
    }

    pub(crate) fn visit(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        coin: &crate::utxo_forest::ForestCoin,
    ) {
        let raw = outpoint.outpoint();
        if self.prev_txid != Some(raw.txid) {
            self.prev_txid = Some(raw.txid);
            self.transactions = self.transactions.saturating_add(1);
        }
        self.txouts = self.txouts.saturating_add(1);
        self.total_amount = self
            .total_amount
            .checked_add(coin.value().satoshis())
            .expect("utxo set total amount fits in i64");
        let script_len = coin.script_pubkey().as_slice().len();
        const { assert!(usize::BITS <= u64::BITS) };
        self.bogosize = self.bogosize.saturating_add(50 + script_len as u64);
        let coin_height = coin.height().get();
        assert!(coin_height <= crate::undo::COIN_HEIGHT_MAX);
        let Some(engine) = &mut self.engine else {
            return;
        };
        self.buf.clear();
        raw.encode(&mut self.buf);
        let height_code = (coin_height << 1) + u32::from(coin.is_coinbase());
        height_code.encode(&mut self.buf);
        coin.output().encode(&mut self.buf);
        bitcoin_hashes::HashEngine::input(engine, &self.buf);
    }

    pub(crate) fn finish_hash(self) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.engine.map(bitcoin_hashes::sha256d::Hash::from_engine)
    }
}

#[derive(Debug)]
struct StoppableReader {
    reader: std::sync::Arc<dyn crate::storage::SectorReader>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl StoppableReader {
    fn check(&self) -> Result<(), crate::storage::StorageError> {
        if self.stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(crate::storage::StorageError::from_io(
                crate::storage::FileId::UtxoGrid,
                crate::storage::Operation::Read,
                &std::io::ErrorKind::Interrupted.into(),
            ));
        }
        Ok(())
    }
}

impl crate::storage::SectorReader for StoppableReader {
    fn read_sectors(
        &self,
        start_sector: u64,
        out: &mut [crate::storage::Sector],
    ) -> Result<(), crate::storage::StorageError> {
        self.check()?;
        self.reader.read_sectors(start_sector, out)
    }

    fn read_aligned_bytes(
        &self,
        start_sector: u64,
        out: crate::storage::AlignedReadBuffer<'_>,
    ) -> Result<(), crate::storage::StorageError> {
        self.check()?;
        self.reader.read_aligned_bytes(start_sector, out)
    }
}

#[must_use]
#[derive(Debug)]
pub(crate) struct UtxoScan {
    height: usize,
    best_block: bitcoin_hashes::sha256d::Hash,
    coins_count: u64,
    next_out_num: u64,
    coins: crate::utxo_forest::CoinScan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScannedUtxo {
    pub(crate) outpoint: crate::transaction::OutPoint,
    pub(crate) script_pubkey: Vec<u8>,
    pub(crate) desc: String,
    pub(crate) amount: i64,
    pub(crate) coinbase: bool,
    pub(crate) height: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TxOutSetScanOutcome {
    Completed {
        unspents: Vec<ScannedUtxo>,
        total_amount: i64,
    },
    Aborted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TxOutSetScanResult {
    pub(crate) outcome: TxOutSetScanOutcome,
    pub(crate) txouts: u64,
    pub(crate) height: usize,
    pub(crate) best_block: bitcoin_hashes::sha256d::Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DumpTxOutSetInfo {
    pub(crate) coins_written: u64,
    pub(crate) base_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) base_height: usize,
    pub(crate) path: std::path::PathBuf,
    pub(crate) txoutset_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) nchaintx: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DumpSwiftSyncHintsInfo {
    pub(crate) path: std::path::PathBuf,
    pub(crate) height: u32,
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) unspent_outputs: u64,
    pub(crate) bytes_written: u64,
    pub(crate) sha256: [u8; 32],
}

#[derive(Debug)]
pub(crate) enum DumpSnapshotError {
    FileExists,
    Interrupted,
    Storage(crate::storage::StorageError),
    Snapshot(crate::swiftsync::SnapshotIoError),
}

#[derive(Debug)]
pub(crate) enum DumpHintsError {
    FileExists,
    Interrupted,
    UtxoStorage(crate::storage::StorageError),
    BlockMetaStorage(crate::storage::StorageError),
    CorruptBlockMeta,
    Io(std::io::Error),
}

#[derive(Debug)]
pub(crate) enum BlockOutRangeSource {
    InMemory(Vec<crate::swiftsync::BlockOutRange>),
    Persistent(crate::storage::BlockOutRangeScan),
}

impl BlockOutRangeSource {
    pub(crate) fn reorg_epoch(&self) -> Option<u64> {
        match self {
            BlockOutRangeSource::InMemory(_) => None,
            BlockOutRangeSource::Persistent(scan) => Some(scan.reorg_epoch()),
        }
    }

    pub(crate) fn stop_height(&self) -> usize {
        match self {
            BlockOutRangeSource::InMemory(ranges) => ranges.len(),
            BlockOutRangeSource::Persistent(scan) => scan.stop_height(),
        }
    }

    fn try_for_each_range<E>(
        &self,
        mut visit: impl FnMut(crate::swiftsync::BlockOutRange) -> Result<(), E>,
    ) -> Result<(), crate::storage::BlockOutRangeVisitError<E>> {
        match self {
            BlockOutRangeSource::InMemory(ranges) => {
                for &range in ranges {
                    visit(range).map_err(crate::storage::BlockOutRangeVisitError::Visit)?;
                }
                Ok(())
            }
            BlockOutRangeSource::Persistent(scan) => scan.try_for_each_range(visit),
        }
    }
}

enum TempFileError {
    FileExists,
    Io(std::io::Error),
}

struct TempOutputFile {
    path: std::path::PathBuf,
    keep: bool,
}

impl TempOutputFile {
    fn new(path: std::path::PathBuf) -> TempOutputFile {
        assert!(!path.as_os_str().is_empty());
        TempOutputFile { path, keep: false }
    }

    fn disarm(&mut self) {
        assert!(!self.keep);
        self.keep = true;
    }
}

impl Drop for TempOutputFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

const SNAPSHOT_FILE_MODE: u32 = 0o600;
const _: () = assert!(SNAPSHOT_FILE_MODE == 0o600);

static DUMP_TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn temp_output_path(dest: &std::path::Path) -> std::path::PathBuf {
    let seq = DUMP_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = dest
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("snapshot"));
    let tmp_name = format!(".{file_name}.elo-tmp-{pid}-{seq}");
    match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => std::path::PathBuf::from(tmp_name),
    }
}

fn check_dest_absent(dest_path: &std::path::Path) -> Result<(), TempFileError> {
    assert!(!dest_path.as_os_str().is_empty());
    match std::fs::symlink_metadata(dest_path) {
        Ok(_) => Err(TempFileError::FileExists),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(TempFileError::Io(error)),
    }
}

fn create_temp_output_file(
    dest_path: &std::path::Path,
) -> Result<(std::fs::File, TempOutputFile), std::io::Error> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    assert!(!dest_path.as_os_str().is_empty());
    let tmp_path = temp_output_path(dest_path);
    assert_ne!(tmp_path, dest_path);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SNAPSHOT_FILE_MODE)
        .open(&tmp_path)?;
    let guard = TempOutputFile::new(tmp_path);
    file.set_permissions(std::fs::Permissions::from_mode(SNAPSHOT_FILE_MODE))?;
    Ok((file, guard))
}

fn install_temp_output_file(
    file: std::fs::File,
    dest_path: &std::path::Path,
    mut guard: TempOutputFile,
) -> Result<(), TempFileError> {
    assert!(!dest_path.as_os_str().is_empty());
    assert_ne!(guard.path, dest_path);
    assert!(!guard.keep);
    file.sync_all().map_err(TempFileError::Io)?;
    drop(file);
    match std::fs::hard_link(&guard.path, dest_path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&guard.path);
            guard.disarm();
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(TempFileError::FileExists);
        }
        Err(error) => return Err(TempFileError::Io(error)),
    }
    if let Some(parent) = dest_path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

impl UtxoScan {
    pub(crate) fn version(&self) -> Option<crate::utxo_forest::ForestVersion> {
        self.coins.version()
    }

    #[cfg(test)]
    pub(crate) fn collect_coins(
        self,
    ) -> Result<
        std::collections::BTreeMap<
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        >,
        crate::storage::StorageError,
    > {
        let mut out = std::collections::BTreeMap::new();
        self.coins
            .for_each_coin(|outpoint, coin| {
                let prev = out.insert(outpoint, coin.clone());
                assert!(prev.is_none());
            })
            .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
        Ok(out)
    }

    pub(crate) fn run(
        self,
        hash: UtxoSetHash,
    ) -> Result<UtxoSetStats, crate::storage::StorageError> {
        let mut tally = UtxoSetTally::new(hash);
        self.coins
            .for_each_coin(|outpoint, coin| tally.visit(outpoint, coin))
            .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
        Ok(UtxoSetStats::new(
            self.height,
            self.best_block,
            self.coins_count,
            tally,
        ))
    }

    pub(crate) fn scan_scripts(
        self,
        scripts: &std::collections::HashMap<Vec<u8>, String>,
        stop: &std::sync::atomic::AtomicBool,
        progress_per_mille: &std::sync::atomic::AtomicU64,
    ) -> Result<TxOutSetScanResult, crate::storage::StorageError> {
        struct Aborted;

        assert!(!scripts.is_empty());
        let total_coins = self.coins_count;
        let mut scanned = 0u64;
        let mut unspents = Vec::new();
        let mut total_amount = 0i64;
        let outcome = self.coins.try_for_each_coin(|outpoint, coin| {
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(Aborted);
            }
            scanned = scanned.saturating_add(1);
            if total_coins > 0 && (scanned & 0xff == 0 || scanned == total_coins) {
                let permille = (scanned.saturating_mul(1_000) / total_coins).min(1_000);
                assert!(permille <= 1_000);
                progress_per_mille.store(permille, std::sync::atomic::Ordering::Relaxed);
            }
            let spk = coin.script_pubkey().as_slice();
            if let Some(desc) = scripts.get(spk) {
                let amount = coin.value().satoshis();
                assert!(amount >= 0);
                total_amount = total_amount
                    .checked_add(amount)
                    .expect("scanned utxo total amount fits in i64");
                unspents.push(ScannedUtxo {
                    outpoint: outpoint.outpoint(),
                    script_pubkey: spk.to_vec(),
                    desc: desc.clone(),
                    amount,
                    coinbase: coin.is_coinbase(),
                    height: coin.height().get(),
                });
            }
            Ok(())
        });
        match outcome {
            Ok(()) => {
                assert!(total_amount >= 0);
                assert!(u64::try_from(unspents.len()).expect("len fits in u64") <= scanned);
                progress_per_mille.store(1_000, std::sync::atomic::Ordering::Relaxed);
                Ok(TxOutSetScanResult {
                    outcome: TxOutSetScanOutcome::Completed {
                        unspents,
                        total_amount,
                    },
                    txouts: scanned,
                    height: self.height,
                    best_block: self.best_block,
                })
            }
            Err(crate::utxo_forest::CoinVisitError::Visit(Aborted)) => Ok(TxOutSetScanResult {
                outcome: TxOutSetScanOutcome::Aborted,
                txouts: scanned,
                height: self.height,
                best_block: self.best_block,
            }),
            Err(crate::utxo_forest::CoinVisitError::Forest(error)) => {
                let storage_error = error.to_storage_error();
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(TxOutSetScanResult {
                        outcome: TxOutSetScanOutcome::Aborted,
                        txouts: scanned,
                        height: self.height,
                        best_block: self.best_block,
                    });
                }
                Err(storage_error)
            }
        }
    }

    pub(crate) fn dump_snapshot(
        self,
        network: crate::chainparams::Network,
        nchaintx: u64,
        dest_path: &std::path::Path,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<DumpTxOutSetInfo, DumpSnapshotError> {
        check_dest_absent(dest_path).map_err(|error| match error {
            TempFileError::FileExists => DumpSnapshotError::FileExists,
            TempFileError::Io(io) => DumpSnapshotError::Snapshot(io.into()),
        })?;
        let (file, guard) = create_temp_output_file(dest_path)
            .map_err(|error| DumpSnapshotError::Snapshot(error.into()))?;
        let header =
            crate::swiftsync::SnapshotHeader::new(network, self.best_block, self.coins_count)
                .map_err(|error| DumpSnapshotError::Snapshot(error.into()))?;
        let buffered = std::io::BufWriter::with_capacity(64 * 1024, file);
        let mut writer = crate::swiftsync::SnapshotFileWriter::new(buffered, header)
            .map_err(DumpSnapshotError::Snapshot)?;
        let mut tally = UtxoSetTally::new(UtxoSetHash::Serialized3);
        let scan_result = self.coins.try_for_each_coin(|outpoint, coin| {
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(DumpSnapshotError::Interrupted);
            }
            tally.visit(outpoint, coin);
            let raw = outpoint.outpoint();
            let amount = u64::try_from(coin.value().satoshis()).expect("Amount is non-negative");
            let snapshot_coin = crate::swiftsync::SnapshotCoin::from_parts(
                raw.txid,
                raw.vout,
                coin.height(),
                coin.is_coinbase(),
                amount,
                coin.script_pubkey().clone(),
            )
            .map_err(|error| DumpSnapshotError::Snapshot(error.into()))?;
            writer
                .push_coin(snapshot_coin)
                .map_err(DumpSnapshotError::Snapshot)
        });
        if let Err(error) = scan_result {
            return Err(match error {
                crate::utxo_forest::CoinVisitError::Visit(error) => error,
                crate::utxo_forest::CoinVisitError::Forest(error) => {
                    DumpSnapshotError::Storage(error.to_storage_error())
                }
            });
        }
        assert_eq!(tally.txouts, self.coins_count);
        let buffered = writer.finish().map_err(DumpSnapshotError::Snapshot)?;
        let file = buffered
            .into_inner()
            .map_err(|error| DumpSnapshotError::Snapshot(error.into_error().into()))?;
        install_temp_output_file(file, dest_path, guard).map_err(|error| match error {
            TempFileError::FileExists => DumpSnapshotError::FileExists,
            TempFileError::Io(io) => DumpSnapshotError::Snapshot(io.into()),
        })?;
        let txoutset_hash = tally
            .finish_hash()
            .expect("Serialized3 tally produces a hash");
        Ok(DumpTxOutSetInfo {
            coins_written: self.coins_count,
            base_hash: self.best_block,
            base_height: self.height,
            path: dest_path.to_path_buf(),
            txoutset_hash,
            nchaintx,
        })
    }

    pub(crate) fn dump_swiftsync_hints(
        self,
        network: crate::chainparams::Network,
        block_ranges: BlockOutRangeSource,
        dest_path: &std::path::Path,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<DumpSwiftSyncHintsInfo, DumpHintsError> {
        check_dest_absent(dest_path).map_err(|error| match error {
            TempFileError::FileExists => DumpHintsError::FileExists,
            TempFileError::Io(io) => DumpHintsError::Io(io),
        })?;
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(DumpHintsError::Interrupted);
        }
        let height = self.height;
        let block_hash = self.best_block;
        let coins_count = self.coins_count;
        let next_out_num = self.next_out_num;
        let stop_height = u32::try_from(height).expect("validated hintsfile height fits in u32");
        assert!(stop_height <= crate::swiftsync::HINTSFILE_HEIGHT_MAX);
        assert!(coins_count <= next_out_num);
        assert_eq!(block_ranges.stop_height(), height);

        let mut bitset = crate::swiftsync::SpentBitset::all_spent(next_out_num);
        let scan_result = self.coins.try_for_each_coin(|_, coin| {
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(DumpHintsError::Interrupted);
            }
            bitset.mark_unspent(coin.out_num());
            Ok(())
        });
        if let Err(error) = scan_result {
            return Err(match error {
                crate::utxo_forest::CoinVisitError::Visit(error) => error,
                crate::utxo_forest::CoinVisitError::Forest(_)
                    if stop.load(std::sync::atomic::Ordering::Relaxed) =>
                {
                    DumpHintsError::Interrupted
                }
                crate::utxo_forest::CoinVisitError::Forest(error) => {
                    DumpHintsError::UtxoStorage(error.to_storage_error())
                }
            });
        }
        assert_eq!(bitset.len(), next_out_num);
        assert_eq!(bitset.unspent_count(), coins_count);
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(DumpHintsError::Interrupted);
        }

        let (file, guard) = create_temp_output_file(dest_path).map_err(DumpHintsError::Io)?;
        let mut writer = crate::swiftsync::HintsfileFileWriter::new_for_network(
            file,
            network.magic(),
            stop_height,
        )
        .map_err(DumpHintsError::Io)?;
        let range_result = block_ranges.try_for_each_range(|block_range| {
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(DumpHintsError::Interrupted);
            }
            writer
                .push_block(&bitset, block_range)
                .map_err(|error| match error {
                    crate::swiftsync::HintsfileWriteError::Io(io) => DumpHintsError::Io(io),
                    crate::swiftsync::HintsfileWriteError::RangeMismatch => {
                        DumpHintsError::CorruptBlockMeta
                    }
                })
        });
        if let Err(error) = range_result {
            return Err(match error {
                crate::storage::BlockOutRangeVisitError::Visit(error) => error,
                crate::storage::BlockOutRangeVisitError::Read(
                    crate::storage::ReadBlockError::Io(io),
                ) => DumpHintsError::BlockMetaStorage(io),
                crate::storage::BlockOutRangeVisitError::Read(
                    crate::storage::ReadBlockError::Corrupt,
                ) => DumpHintsError::CorruptBlockMeta,
            });
        }
        let summary = writer.finish(&bitset).map_err(|error| match error {
            crate::swiftsync::HintsfileWriteError::Io(io) => DumpHintsError::Io(io),
            crate::swiftsync::HintsfileWriteError::RangeMismatch => {
                DumpHintsError::CorruptBlockMeta
            }
        })?;
        assert_eq!(summary.unspent_outputs, coins_count);
        assert!(
            summary.bytes_written
                >= u64::try_from(crate::swiftsync::HINTSFILE_HEADER_SIZE)
                    .expect("usize fits in u64")
        );
        install_temp_output_file(summary.writer, dest_path, guard).map_err(
            |error| match error {
                TempFileError::FileExists => DumpHintsError::FileExists,
                TempFileError::Io(io) => DumpHintsError::Io(io),
            },
        )?;
        Ok(DumpSwiftSyncHintsInfo {
            path: dest_path.to_path_buf(),
            height: stop_height,
            block_hash,
            unspent_outputs: summary.unspent_outputs,
            bytes_written: summary.bytes_written,
            sha256: summary.sha256,
        })
    }
}

impl UtxoSetStats {
    fn new(
        height: usize,
        best_block: bitcoin_hashes::sha256d::Hash,
        coins_count: u64,
        tally: UtxoSetTally,
    ) -> UtxoSetStats {
        assert_eq!(tally.txouts, coins_count);
        UtxoSetStats {
            height,
            best_block,
            transactions: tally.transactions,
            txouts: tally.txouts,
            bogosize: tally.bogosize,
            total_amount: tally.total_amount,
            hash_serialized_3: tally.engine.map(bitcoin_hashes::sha256d::Hash::from_engine),
        }
    }

    pub(crate) fn height(&self) -> usize {
        self.height
    }

    pub(crate) fn best_block(&self) -> bitcoin_hashes::sha256d::Hash {
        self.best_block
    }

    pub(crate) fn transactions(&self) -> u64 {
        self.transactions
    }

    pub(crate) fn txouts(&self) -> u64 {
        self.txouts
    }

    pub(crate) fn bogosize(&self) -> u64 {
        self.bogosize
    }

    pub(crate) fn total_amount(&self) -> i64 {
        self.total_amount
    }

    pub(crate) fn hash_serialized_3(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.hash_serialized_3
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisconnectTip {
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) prev_hash: bitcoin_hashes::sha256d::Hash,
}

#[cfg(any(test, fuzzing))]
pub(crate) const DEFAULT_TRACK_SPENT_BITSET: bool = true;

#[cfg_attr(any(test, fuzzing), derive(Clone))]
#[derive(Debug)]
enum CoinBackend {
    NurseryOnly {
        nursery: crate::utxo_forest::Nursery,
        undo: Vec<BlockUndo>,
    },
    Forest {
        forest: Box<crate::utxo_forest::ExternalCoinForest>,
    },
}

#[cfg_attr(any(test, fuzzing), derive(Clone))]
#[derive(Debug)]
pub(crate) struct UtxoSet {
    network: crate::chainparams::Network,
    height: usize,
    best_block: bitcoin_hashes::sha256d::Hash,
    coins_count: u64,
    next_out_num: u64,
    counters: UtxoForestCounters,
    #[cfg(any(test, fuzzing))]
    spent_bitset: Option<crate::swiftsync::SpentBitset>,
    backend: CoinBackend,
}

#[cfg(any(test, fuzzing))]
#[derive(Debug)]
pub(crate) struct BitsetDisconnect {
    pub(crate) out_range: crate::swiftsync::BlockOutRange,
    pub(crate) expected_removed_unspent: u64,
    pub(crate) restored_out_nums: Vec<crate::utxo_forest::OutNum>,
}

#[cfg(any(test, fuzzing))]
#[derive(Debug)]
pub(crate) enum BitsetReorg {
    ResetToGenesis,
    Disconnect(Vec<BitsetDisconnect>),
    Untracked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BlockUndo {
    block_hash: bitcoin_hashes::sha256d::Hash,
    prev_hash: bitcoin_hashes::sha256d::Hash,
    out_range: crate::swiftsync::BlockOutRange,
    nursery_undo: crate::utxo_forest::NurseryBlockUndo,
    created: Vec<crate::transaction::NonNullOutPoint>,
    spent: crate::undo::UndoCoins,
    overwritten: crate::undo::UndoCoins,
}

pub(crate) struct ConnectedBlockUndo {
    pub(crate) connected: ConnectedBlock,
    pub(crate) fees: crate::transaction::Amount,
    pub(crate) raw_undo: Vec<u8>,
    pub(crate) batch_rollback: BatchBlockRollback,
}

#[derive(Debug)]
pub(crate) struct TrialCheckpoint {
    fork_height: usize,
    height: usize,
    best_block: bitcoin_hashes::sha256d::Hash,
    coins_count: u64,
    next_out_num: u64,
    nursery: crate::utxo_forest::Nursery,
    undo_above_fork: Vec<BlockUndo>,
    #[cfg(any(test, fuzzing))]
    spent_bitset: Option<crate::swiftsync::SpentBitset>,
}

#[derive(Debug)]
pub(crate) struct BatchBlockRollback {
    prev_hash: bitcoin_hashes::sha256d::Hash,
    prev_coins_count: u64,
    prev_next_out_num: u64,
    #[cfg(any(test, fuzzing))]
    bitset_disconnect: Option<BitsetDisconnect>,
    nursery_undo: crate::utxo_forest::NurseryBlockUndo,
}

#[derive(Debug)]
pub(crate) struct DecodedBlockDisconnect {
    pub(crate) block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) created: Vec<crate::transaction::NonNullOutPoint>,
    pub(crate) spent: crate::undo::UndoCoins,
    pub(crate) overwritten: crate::undo::UndoCoins,
}

struct BlockDisconnect<'a> {
    tip: DisconnectTip,
    out_range: crate::swiftsync::BlockOutRange,
    created: &'a [crate::transaction::NonNullOutPoint],
    spent: &'a [crate::undo::UndoCoin],
    overwritten: &'a [crate::undo::UndoCoin],
}

pub(crate) fn decode_block_disconnect(
    block: &crate::block::CheckedBlock,
    raw_undo: &[u8],
) -> Option<DecodedBlockDisconnect> {
    let block_hash = block.position().hash();
    let spends = crate::undo::BlockSpends::from_checked(block)?;
    let decoded = crate::undo::decode_undo(&spends, raw_undo).ok()?;
    assert_eq!(decoded.block_hash(), block_hash);
    let crate::undo::DecodedUndo {
        spent, overwritten, ..
    } = decoded;
    if !overwritten.is_empty() && !crate::chainparams::is_bip30_repeat(block.position()) {
        return None;
    }
    let overwritten_keys: std::collections::BTreeSet<_> =
        overwritten.iter().map(|&(outpoint, _)| outpoint).collect();
    let mut created = std::collections::BTreeSet::new();
    let mut coinbase_spendable = std::collections::BTreeSet::new();
    let coinbase_txid = block.coinbase().txid();
    for (vout, output) in (0u32..).zip(block.coinbase().outputs().iter()) {
        if matches!(output, crate::transaction::CheckedOutput::Spendable(_)) {
            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(coinbase_txid, vout);
            let inserted_cb = coinbase_spendable.insert(outpoint);
            assert!(inserted_cb);
            if !overwritten_keys.contains(&outpoint) {
                let inserted = created.insert(outpoint);
                assert!(inserted);
            }
        }
    }
    if !overwritten_keys.is_subset(&coinbase_spendable) {
        return None;
    }
    let mut expected_spent = std::collections::BTreeSet::new();
    for transaction in block.rest() {
        for tx_in in transaction.inputs() {
            let prev = tx_in.previous_output();
            if overwritten_keys.contains(&prev) {
                return None;
            }
            if !created.remove(&prev) && !expected_spent.insert(prev) {
                return None;
            }
        }
        let txid = transaction.txid();
        for (vout, output) in (0u32..).zip(transaction.outputs().iter()) {
            if matches!(output, crate::transaction::CheckedOutput::Spendable(_)) {
                let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
                let inserted = created.insert(outpoint);
                assert!(inserted);
            }
        }
    }
    if expected_spent.len() != spent.len() {
        return None;
    }
    assert!(
        spent
            .iter()
            .all(|(outpoint, _)| expected_spent.contains(outpoint))
    );
    Some(DecodedBlockDisconnect {
        block_hash,
        created: created.into_iter().collect(),
        spent,
        overwritten,
    })
}

pub(crate) const PREFETCH_BATCH_BLOCKS_MAX: usize = 64;

const PREFETCH_BATCH_CANDIDATES_MAX: usize = 8_192;

fn scan_block_prefetch_outpoints(
    block: &crate::block::CheckedBlock,
    forest: &crate::utxo_forest::ExternalCoinForest,
    bip30_check: Bip30Check,
    created_in_batch: &mut std::collections::BTreeSet<crate::transaction::NonNullOutPoint>,
    spent_from_nursery: &mut std::collections::BTreeSet<crate::transaction::NonNullOutPoint>,
    block_keys: &mut Vec<crate::transaction::NonNullOutPoint>,
) -> (usize, bool) {
    let enforce_bip30 = bip30_check == Bip30Check::Enforce;
    let mut estimated_bytes = 0usize;
    let mut nursery_conflict = false;
    let coinbase = block.coinbase();
    let coinbase_txid = coinbase.txid();
    for (vout, output) in (0u32..).zip(coinbase.outputs().iter()) {
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(coinbase_txid, vout);
        if enforce_bip30 {
            if spent_from_nursery.contains(&outpoint) {
                nursery_conflict = true;
            } else if matches!(
                forest.nursery().get(outpoint),
                crate::utxo_forest::NurseryLookup::Miss
            ) && forest.might_exist_on_disk(outpoint)
            {
                block_keys.push(outpoint);
            }
        }
        if let crate::transaction::CheckedOutput::Spendable(spendable) = output {
            created_in_batch.insert(outpoint);
            estimated_bytes = estimated_bytes.saturating_add(
                crate::utxo_forest::NURSERY_COIN_FIXED_BYTES
                    + spendable.script_pubkey().as_slice().len(),
            );
        }
    }
    if enforce_bip30 {
        for transaction in block.rest() {
            let txid = transaction.txid();
            for (vout, _) in (0u32..).zip(transaction.outputs().iter()) {
                let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
                if spent_from_nursery.contains(&outpoint) {
                    nursery_conflict = true;
                } else if matches!(
                    forest.nursery().get(outpoint),
                    crate::utxo_forest::NurseryLookup::Miss
                ) && forest.might_exist_on_disk(outpoint)
                {
                    block_keys.push(outpoint);
                }
            }
        }
    }
    for transaction in block.rest() {
        for tx_in in transaction.inputs() {
            let prev = tx_in.previous_output();
            if created_in_batch.remove(&prev) {
                continue;
            }
            if spent_from_nursery.contains(&prev) {
                nursery_conflict = true;
                continue;
            }
            match forest.nursery().get(prev) {
                crate::utxo_forest::NurseryLookup::Coin(_) => {
                    spent_from_nursery.insert(prev);
                }
                crate::utxo_forest::NurseryLookup::Spent => {}
                crate::utxo_forest::NurseryLookup::Miss => {
                    block_keys.push(prev);
                    estimated_bytes =
                        estimated_bytes.saturating_add(crate::utxo_forest::NURSERY_TOMBSTONE_BYTES);
                }
            }
        }
        let txid = transaction.txid();
        for (vout, output) in (0u32..).zip(transaction.outputs().iter()) {
            if let crate::transaction::CheckedOutput::Spendable(spendable) = output {
                created_in_batch.insert(crate::transaction::NonNullOutPoint::from_txid_vout(
                    txid, vout,
                ));
                estimated_bytes = estimated_bytes.saturating_add(
                    crate::utxo_forest::NURSERY_COIN_FIXED_BYTES
                        + spendable.script_pubkey().as_slice().len(),
                );
            }
        }
    }
    (estimated_bytes, nursery_conflict)
}

fn plan_prefetch_block_batch(
    blocks: &[(&crate::block::CheckedBlock, Bip30Check)],
    forest: &crate::utxo_forest::ExternalCoinForest,
) -> (usize, Vec<crate::transaction::NonNullOutPoint>) {
    assert!(!blocks.is_empty());
    assert!(blocks.len() <= PREFETCH_BATCH_BLOCKS_MAX);
    let nursery_headroom = forest
        .nursery()
        .bytes_budget()
        .saturating_sub(forest.nursery().bytes_used());
    let mut created_in_batch = std::collections::BTreeSet::new();
    let mut spent_from_nursery = std::collections::BTreeSet::new();
    let mut seen_keys = std::collections::BTreeSet::new();
    let mut keys = Vec::new();
    let mut block_keys = Vec::new();
    let mut total_estimated_bytes = 0usize;
    let mut chunk_len = 0usize;

    for (offset, &(block, bip30_check)) in blocks.iter().enumerate() {
        block_keys.clear();
        let (estimated_bytes, nursery_conflict) = scan_block_prefetch_outpoints(
            block,
            forest,
            bip30_check,
            &mut created_in_batch,
            &mut spent_from_nursery,
            &mut block_keys,
        );
        if offset > 0 {
            if nursery_conflict {
                break;
            }
            let new_unique = block_keys
                .iter()
                .filter(|key| !seen_keys.contains(*key))
                .count();
            if seen_keys.len().saturating_add(new_unique) > PREFETCH_BATCH_CANDIDATES_MAX {
                break;
            }
            if total_estimated_bytes.saturating_add(estimated_bytes) > nursery_headroom {
                break;
            }
        }
        chunk_len += 1;
        total_estimated_bytes = total_estimated_bytes.saturating_add(estimated_bytes);
        for key in block_keys.drain(..) {
            if seen_keys.insert(key) {
                keys.push(key);
            }
        }
    }

    assert!(chunk_len >= 1);
    assert!(chunk_len <= blocks.len());
    (chunk_len, keys)
}

enum CoinSource<'a> {
    Live(&'a crate::utxo_forest::ForestCoin),
    Spent,
    Cold(crate::transaction::NonNullOutPoint),
}

pub(crate) struct CoinBatch<'a> {
    slots: Vec<CoinSource<'a>>,
    forest: Option<&'a crate::utxo_forest::ExternalCoinForest>,
}

impl CoinBatch<'_> {
    pub(crate) fn has_spent(&self) -> bool {
        self.slots
            .iter()
            .any(|slot| matches!(slot, CoinSource::Spent))
    }

    pub(crate) fn resolve(
        self,
        with_storage: impl FnOnce(
            &dyn Fn(
                Option<&dyn crate::storage::Storage>,
            )
                -> Result<crate::utxo_forest::PrefetchedCoins, crate::storage::StorageError>,
        ) -> Result<
            crate::utxo_forest::PrefetchedCoins,
            crate::storage::StorageError,
        >,
    ) -> Result<
        impl ExactSizeIterator<Item = Option<crate::utxo_forest::ForestCoin>>,
        crate::storage::StorageError,
    > {
        let mut misses = Vec::new();
        if self.forest.is_some() {
            for slot in &self.slots {
                if let CoinSource::Cold(outpoint) = slot {
                    misses.push(*outpoint);
                }
            }
        }
        assert!(misses.len() <= self.slots.len());
        let found = match self.forest {
            Some(forest) if !misses.is_empty() => Some(with_storage(&|storage| {
                forest
                    .prefetch(
                        storage.ok_or_else(missing_storage)?,
                        &misses,
                        crate::utxo_forest::PREFETCH_IN_FLIGHT_MAX,
                    )
                    .map_err(crate::utxo_forest::ForestError::to_storage_error)
            })?),
            _ => None,
        };
        Ok(self.slots.into_iter().map(move |slot| match slot {
            CoinSource::Live(coin) => Some(coin.clone()),
            CoinSource::Spent => None,
            CoinSource::Cold(outpoint) => found
                .as_ref()?
                .get(outpoint)
                .expect("prefetch covers every nursery miss")
                .cloned(),
        }))
    }
}

impl UtxoSet {
    #[cfg(test)]
    pub(crate) fn new(network: crate::chainparams::Network) -> UtxoSet {
        UtxoSet::new_with_nursery_bytes_and_tracking(
            network,
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET,
            DEFAULT_TRACK_SPENT_BITSET,
        )
    }

    pub(crate) fn new_with_nursery_bytes_and_tracking(
        network: crate::chainparams::Network,
        nursery_bytes_budget: std::num::NonZeroUsize,
        #[cfg(any(test, fuzzing))] track_spent_bitset: bool,
    ) -> UtxoSet {
        UtxoSet {
            network,
            height: 0,
            best_block: network.genesis().hash(),
            coins_count: 0,
            next_out_num: 0,
            counters: UtxoForestCounters::default(),
            #[cfg(any(test, fuzzing))]
            spent_bitset: track_spent_bitset.then(crate::swiftsync::SpentBitset::new),
            backend: CoinBackend::NurseryOnly {
                nursery: crate::utxo_forest::Nursery::new(nursery_bytes_budget.get()),
                undo: Vec::new(),
            },
        }
    }

    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn with_coins(
        network: crate::chainparams::Network,
        height: usize,
        best_block: bitcoin_hashes::sha256d::Hash,
        coins: Vec<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>,
    ) -> UtxoSet {
        let coins_count = coins.len() as u64;
        let next_out_num = coins_count.max(height as u64);
        let mut nursery = crate::utxo_forest::Nursery::new(
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET.get(),
        );
        let created_seed: Vec<_> = coins
            .into_iter()
            .enumerate()
            .map(|(index, (outpoint, coin))| {
                let renumbered = crate::utxo_forest::ForestCoin::from_output(
                    coin.output().clone(),
                    coin.height(),
                    coin.is_coinbase(),
                    crate::utxo_forest::OutNum::new(index as u64).unwrap(),
                );
                (outpoint, renumbered)
            })
            .collect();
        let mut prev_hash = network.genesis().hash();
        let mut undo = Vec::with_capacity(height);
        for index in 0..height {
            let block_hash = if index + 1 == height {
                best_block
            } else {
                bitcoin_hashes::sha256d::Hash::hash(&index.to_le_bytes())
            };
            let created = if index == 0 {
                created_seed.clone()
            } else {
                Vec::new()
            };
            let nursery_undo = nursery.apply_block(crate::utxo_forest::BlockChanges {
                created,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            undo.push(BlockUndo {
                block_hash,
                prev_hash,
                out_range: crate::swiftsync::BlockOutRange::new(
                    index as u64,
                    std::num::NonZeroU32::MIN,
                )
                .unwrap(),
                nursery_undo,
                created: Vec::new(),
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            prev_hash = block_hash;
        }
        let mut spent_bitset = crate::swiftsync::SpentBitset::all_spent(next_out_num);
        for (_, coin) in &created_seed {
            spent_bitset.mark_unspent(coin.out_num());
        }
        UtxoSet {
            network,
            height,
            best_block: if height == 0 {
                network.genesis().hash()
            } else {
                best_block
            },
            coins_count,
            next_out_num,
            counters: UtxoForestCounters::default(),
            spent_bitset: Some(spent_bitset),
            backend: CoinBackend::NurseryOnly { nursery, undo },
        }
    }

    pub(crate) fn from_forest(
        network: crate::chainparams::Network,
        height: usize,
        best_block: bitcoin_hashes::sha256d::Hash,
        coins_count: u64,
        next_out_num: u64,
        #[cfg(any(test, fuzzing))] spent_bitset: Option<crate::swiftsync::SpentBitset>,
        forest: crate::utxo_forest::ExternalCoinForest,
    ) -> UtxoSet {
        assert!(next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        assert!(coins_count <= next_out_num);
        #[cfg(any(test, fuzzing))]
        if let Some(bitset) = &spent_bitset {
            assert_eq!(bitset.len(), next_out_num);
            assert_eq!(bitset.unspent_count(), coins_count);
        }
        if height == 0 {
            assert_eq!(best_block, network.genesis().hash());
            assert_eq!(coins_count, 0);
            assert_eq!(next_out_num, 0);
        }
        UtxoSet {
            network,
            height,
            best_block,
            coins_count,
            next_out_num,
            counters: UtxoForestCounters::default(),
            #[cfg(any(test, fuzzing))]
            spent_bitset,
            backend: CoinBackend::Forest {
                forest: Box::new(forest),
            },
        }
    }

    pub(crate) fn network(&self) -> crate::chainparams::Network {
        self.network
    }

    pub(crate) fn height(&self) -> usize {
        self.height
    }

    pub(crate) fn coins_count(&self) -> u64 {
        self.coins_count
    }

    pub(crate) fn next_out_num(&self) -> u64 {
        assert!(self.next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        self.next_out_num
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn spent_bitset(&self) -> Option<&crate::swiftsync::SpentBitset> {
        let bitset = self.spent_bitset.as_ref();
        if let Some(bitset) = bitset {
            assert_eq!(bitset.len(), self.next_out_num);
            assert_eq!(bitset.unspent_count(), self.coins_count);
        }
        bitset
    }

    #[cfg(any(test, fuzzing))]
    fn spent_bitset_mut(&mut self) -> Option<&mut crate::swiftsync::SpentBitset> {
        let bitset = self.spent_bitset.as_mut()?;
        assert_eq!(bitset.len(), self.next_out_num);
        assert_eq!(bitset.unspent_count(), self.coins_count);
        Some(bitset)
    }

    #[cfg(test)]
    pub(crate) fn rebuild_spent_bitset(
        &self,
        storage: &dyn crate::storage::Storage,
    ) -> Result<crate::swiftsync::SpentBitset, crate::storage::StorageError> {
        let forest = match &self.backend {
            CoinBackend::NurseryOnly { .. } => {
                return Ok(match self.spent_bitset() {
                    Some(bitset) => bitset.clone(),
                    None => self.rebuild_nursery_spent_bitset(),
                });
            }
            CoinBackend::Forest { forest } => forest,
        };
        let mut bitset = crate::swiftsync::SpentBitset::all_spent(self.next_out_num);
        forest
            .for_each_coin(storage, |_, coin| {
                bitset.mark_unspent(coin.out_num());
            })
            .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
        assert_eq!(bitset.len(), self.next_out_num);
        assert_eq!(bitset.unspent_count(), self.coins_count);
        Ok(bitset)
    }

    pub(crate) fn nursery_out_ranges(&self) -> Option<Vec<crate::swiftsync::BlockOutRange>> {
        match &self.backend {
            CoinBackend::NurseryOnly { undo, .. } => {
                assert_eq!(undo.len(), self.height);
                Some(undo.iter().map(|block_undo| block_undo.out_range).collect())
            }
            CoinBackend::Forest { .. } => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn rebuild_nursery_spent_bitset(&self) -> crate::swiftsync::SpentBitset {
        assert!(matches!(self.backend, CoinBackend::NurseryOnly { .. }));
        let mut bitset = crate::swiftsync::SpentBitset::all_spent(self.next_out_num);
        for (_, coin) in self.nursery_live_coins() {
            bitset.mark_unspent(coin.out_num());
        }
        assert_eq!(bitset.len(), self.next_out_num);
        assert_eq!(bitset.unspent_count(), self.coins_count);
        bitset
    }

    pub(crate) fn forest_metrics(&self) -> UtxoForestMetrics {
        self.counters.assert_invariants();
        UtxoForestMetrics {
            nursery_bytes: self.nursery().bytes_used(),
            counters: self.counters,
        }
    }

    pub(crate) fn carry_over_counters(&mut self, prior: UtxoForestCounters) {
        assert_eq!(self.counters, UtxoForestCounters::default());
        prior.assert_invariants();
        if matches!(self.backend, CoinBackend::NurseryOnly { .. }) {
            prior.assert_disk_zero();
        }
        self.counters = self.counters.saturating_add(prior);
    }

    pub(crate) fn nursery(&self) -> &crate::utxo_forest::Nursery {
        match &self.backend {
            CoinBackend::NurseryOnly { nursery, .. } => nursery,
            CoinBackend::Forest { forest } => forest.nursery(),
        }
    }

    pub(crate) fn forest(&self) -> Option<&crate::utxo_forest::ExternalCoinForest> {
        match &self.backend {
            CoinBackend::NurseryOnly { .. } => None,
            CoinBackend::Forest { forest } => Some(forest),
        }
    }

    pub(crate) fn forest_mut(&mut self) -> Option<&mut crate::utxo_forest::ExternalCoinForest> {
        match &mut self.backend {
            CoinBackend::NurseryOnly { .. } => None,
            CoinBackend::Forest { forest } => Some(forest),
        }
    }

    pub(crate) fn clear_forest_nursery(&mut self) {
        assert!(matches!(self.backend, CoinBackend::Forest { .. }));
        if let CoinBackend::Forest { forest } = &mut self.backend {
            let budget = forest.nursery().bytes_budget();
            *forest.nursery_mut() = crate::utxo_forest::Nursery::new(budget);
        }
        assert!(self.nursery().is_empty());
    }

    pub(crate) fn needs_flush(&self) -> bool {
        match &self.backend {
            CoinBackend::NurseryOnly { .. } => false,
            CoinBackend::Forest { forest } => forest.needs_flush(),
        }
    }

    pub(crate) fn record_prefetch(
        &mut self,
        elapsed: std::time::Duration,
        stats: crate::utxo_forest::ForestLookupStats,
    ) {
        assert!(matches!(self.backend, CoinBackend::Forest { .. }));
        if stats.lookups == 0 {
            assert_eq!(stats.grid_reads, 0);
            assert_eq!(stats.filter_false_positives, 0);
        }
        if stats.grid_reads == 0 {
            assert_eq!(stats.filter_false_positives, 0);
        }
        self.counters.prefetches_total = self.counters.prefetches_total.saturating_add(1);
        self.counters.prefetch_nanos_total = self
            .counters
            .prefetch_nanos_total
            .saturating_add(duration_nanos(elapsed));
        self.counters.forest_lookups_total = self
            .counters
            .forest_lookups_total
            .saturating_add(stats.lookups);
        self.counters.forest_grid_reads_total = self
            .counters
            .forest_grid_reads_total
            .saturating_add(stats.grid_reads);
        self.counters.forest_filter_false_positives_total = self
            .counters
            .forest_filter_false_positives_total
            .saturating_add(stats.filter_false_positives);
    }

    pub(crate) fn record_block_connect(&mut self, elapsed: std::time::Duration) {
        self.counters.block_connects_total = self.counters.block_connects_total.saturating_add(1);
        self.counters.block_connect_nanos_total = self
            .counters
            .block_connect_nanos_total
            .saturating_add(duration_nanos(elapsed));
    }

    pub(crate) fn record_script_wait(&mut self, elapsed: std::time::Duration) {
        self.counters.script_waits_total = self.counters.script_waits_total.saturating_add(1);
        self.counters.script_wait_nanos_total = self
            .counters
            .script_wait_nanos_total
            .saturating_add(duration_nanos(elapsed));
    }

    pub(crate) fn record_flush(
        &mut self,
        flushes: u64,
        flush_bytes: u64,
        elapsed: std::time::Duration,
    ) {
        assert!(matches!(self.backend, CoinBackend::Forest { .. }));
        assert!(self.nursery().is_empty());
        assert_eq!(flushes == 0, flush_bytes == 0);
        if flushes == 0 {
            return;
        }
        self.counters.flushes_total = self.counters.flushes_total.saturating_add(flushes);
        self.counters.flush_bytes_total =
            self.counters.flush_bytes_total.saturating_add(flush_bytes);
        self.counters.flush_nanos_total = self
            .counters
            .flush_nanos_total
            .saturating_add(duration_nanos(elapsed));
    }

    pub(crate) fn record_compaction(
        &mut self,
        steps: std::num::NonZeroU64,
        compaction_bytes: u64,
        elapsed: std::time::Duration,
    ) {
        assert!(matches!(self.backend, CoinBackend::Forest { .. }));
        self.counters.compactions_total =
            self.counters.compactions_total.saturating_add(steps.get());
        self.counters.compaction_bytes_total = self
            .counters
            .compaction_bytes_total
            .saturating_add(compaction_bytes);
        self.counters.compaction_nanos_total = self
            .counters
            .compaction_nanos_total
            .saturating_add(duration_nanos(elapsed));
    }

    pub(crate) fn record_checkpoint(&mut self, elapsed: std::time::Duration) {
        assert!(matches!(self.backend, CoinBackend::Forest { .. }));
        self.counters.checkpoints_total = self.counters.checkpoints_total.saturating_add(1);
        self.counters.checkpoint_nanos_total = self
            .counters
            .checkpoint_nanos_total
            .saturating_add(duration_nanos(elapsed));
    }

    pub(crate) fn set_tip_after_reorg(
        &mut self,
        height: usize,
        best_block: bitcoin_hashes::sha256d::Hash,
        coins_count: u64,
        next_out_num: u64,
        #[cfg(any(test, fuzzing))] bitset_reorg: BitsetReorg,
    ) {
        assert!(height < self.height);
        assert!(next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        assert!(coins_count <= next_out_num);
        if height == 0 {
            assert_eq!(best_block, self.network.genesis().hash());
            assert_eq!(coins_count, 0);
            assert_eq!(next_out_num, 0);
        }
        let CoinBackend::Forest { forest } = &self.backend else {
            panic!("set_tip_after_reorg requires Forest backend");
        };
        assert!(forest.nursery().is_empty());
        #[cfg(any(test, fuzzing))]
        match bitset_reorg {
            BitsetReorg::ResetToGenesis => {
                assert_eq!(height, 0);
                if self.spent_bitset().is_some() {
                    self.spent_bitset = Some(crate::swiftsync::SpentBitset::new());
                }
            }
            BitsetReorg::Disconnect(steps) => {
                assert!(height >= 1);
                assert_eq!(steps.len(), self.height - height);
                let Some(bitset) = self.spent_bitset_mut() else {
                    panic!("bitset disconnects provided for untracked bitset");
                };
                for step in steps {
                    let removed_unspent =
                        bitset.disconnect_block(step.out_range, step.restored_out_nums);
                    assert_eq!(removed_unspent, step.expected_removed_unspent);
                }
            }
            BitsetReorg::Untracked => {
                assert!(height >= 1);
                assert!(self.spent_bitset.is_none());
            }
        }
        self.height = height;
        self.best_block = best_block;
        self.coins_count = coins_count;
        self.next_out_num = next_out_num;
        #[cfg(any(test, fuzzing))]
        if let Some(bitset) = self.spent_bitset() {
            assert_eq!(bitset.len(), self.next_out_num);
            assert_eq!(bitset.unspent_count(), self.coins_count);
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn coin_out_num(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Option<crate::utxo_forest::OutNum> {
        match self.nursery().get(outpoint) {
            crate::utxo_forest::NurseryLookup::Coin(coin) => Some(coin.out_num()),
            crate::utxo_forest::NurseryLookup::Spent | crate::utxo_forest::NurseryLookup::Miss => {
                None
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn coin(
        &self,
        storage: Option<&dyn crate::storage::Storage>,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Result<Option<crate::utxo_forest::ForestCoin>, crate::storage::StorageError> {
        if let Some(coin) = self.nursery_coin(outpoint) {
            return Ok(Some(coin.clone()));
        }
        let CoinBackend::Forest { forest } = &self.backend else {
            return Ok(None);
        };
        let found = forest
            .prefetch(storage.ok_or_else(missing_storage)?, &[outpoint], 1)
            .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
        Ok(found.get(outpoint).flatten().cloned())
    }

    #[cfg(test)]
    pub(crate) fn coins(
        &self,
        storage: Option<&dyn crate::storage::Storage>,
        outpoints: &[crate::transaction::NonNullOutPoint],
    ) -> Result<Vec<Option<crate::utxo_forest::ForestCoin>>, crate::storage::StorageError> {
        Ok(self
            .coin_batch(outpoints)
            .resolve(|read| read(storage))?
            .collect())
    }

    pub(crate) fn coin_batch(
        &self,
        outpoints: &[crate::transaction::NonNullOutPoint],
    ) -> CoinBatch<'_> {
        let nursery = self.nursery();
        let slots = outpoints
            .iter()
            .map(|&outpoint| match nursery.get(outpoint) {
                crate::utxo_forest::NurseryLookup::Coin(coin) => CoinSource::Live(coin),
                crate::utxo_forest::NurseryLookup::Spent => CoinSource::Spent,
                crate::utxo_forest::NurseryLookup::Miss => CoinSource::Cold(outpoint),
            })
            .collect::<Vec<_>>();
        assert_eq!(slots.len(), outpoints.len());
        CoinBatch {
            slots,
            forest: self.forest(),
        }
    }

    #[cfg(test)]
    pub(crate) fn forest_prefetch_calls(&self) -> u64 {
        match &self.backend {
            CoinBackend::Forest { forest } => forest.prefetch_calls(),
            CoinBackend::NurseryOnly { .. } => 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn last_forest_prefetch_in_flight_max(&self) -> usize {
        match &self.backend {
            CoinBackend::Forest { forest } => forest.last_prefetch_in_flight_max(),
            CoinBackend::NurseryOnly { .. } => 0,
        }
    }

    pub(crate) fn nursery_coin(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Option<&crate::utxo_forest::ForestCoin> {
        match self.nursery().get(outpoint) {
            crate::utxo_forest::NurseryLookup::Coin(coin) => Some(coin),
            crate::utxo_forest::NurseryLookup::Spent | crate::utxo_forest::NurseryLookup::Miss => {
                None
            }
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn nursery_live_coins(&self) -> crate::undo::UndoCoins {
        self.nursery()
            .sorted_entries()
            .into_iter()
            .filter_map(|entry| match entry.value() {
                crate::utxo_forest::TableValue::Coin(coin) => {
                    Some((entry.outpoint(), coin.clone()))
                }
                crate::utxo_forest::TableValue::Tombstone => None,
            })
            .collect()
    }

    pub(crate) fn summary(&self) -> UtxoSummary {
        match std::num::NonZeroUsize::new(self.height) {
            None => {
                assert_eq!(self.coins_count, 0);
                UtxoSummary::Genesis
            }
            Some(height) => UtxoSummary::Connected {
                height,
                coins_count: self.coins_count,
            },
        }
    }

    pub(crate) fn best_block(&self) -> bitcoin_hashes::sha256d::Hash {
        self.best_block
    }

    pub(crate) fn coins_db_cache_bytes(&self) -> u64 {
        const { assert!(usize::BITS <= u64::BITS) };
        u64::try_from(self.nursery().bytes_used()).expect("usize fits in u64")
    }

    pub(crate) fn coins_tip_cache_bytes(&self) -> u64 {
        const { assert!(usize::BITS <= u64::BITS) };
        u64::try_from(self.nursery().bytes_used()).expect("usize fits in u64")
    }

    pub(crate) fn from_snapshot_nursery(
        network: crate::chainparams::Network,
        height: usize,
        best_block: bitcoin_hashes::sha256d::Hash,
        coins_count: u64,
        nursery: crate::utxo_forest::Nursery,
    ) -> UtxoSet {
        UtxoSet {
            network,
            height,
            best_block,
            coins_count,
            next_out_num: coins_count,
            counters: UtxoForestCounters::default(),
            #[cfg(any(test, fuzzing))]
            spent_bitset: None,
            backend: CoinBackend::NurseryOnly {
                nursery,
                undo: Vec::new(),
            },
        }
    }

    pub(crate) fn from_snapshot_forest(
        network: crate::chainparams::Network,
        height: usize,
        best_block: bitcoin_hashes::sha256d::Hash,
        coins_count: u64,
        next_out_num: u64,
        forest: crate::utxo_forest::ExternalCoinForest,
    ) -> UtxoSet {
        assert!(coins_count <= next_out_num);
        assert!(next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        UtxoSet {
            network,
            height,
            best_block,
            coins_count,
            next_out_num,
            counters: UtxoForestCounters::default(),
            #[cfg(any(test, fuzzing))]
            spent_bitset: None,
            backend: CoinBackend::Forest {
                forest: Box::new(forest),
            },
        }
    }

    pub(crate) fn compute_hash_serialized_3(
        &self,
        reader: Option<std::sync::Arc<dyn crate::storage::SectorReader>>,
    ) -> Result<bitcoin_hashes::sha256d::Hash, crate::storage::StorageError> {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let scan = self.scan(reader, &stop)?;
        let stats = scan.run(UtxoSetHash::Serialized3)?;
        Ok(stats
            .hash_serialized_3
            .expect("Serialized3 scan produces a hash"))
    }

    pub(crate) fn scan(
        &self,
        reader: Option<std::sync::Arc<dyn crate::storage::SectorReader>>,
        stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<UtxoScan, crate::storage::StorageError> {
        let coins = match &self.backend {
            CoinBackend::NurseryOnly { nursery, .. } => {
                crate::utxo_forest::CoinScan::from_nursery_entries(nursery.sorted_entries())
            }
            CoinBackend::Forest { forest } => {
                let reader = reader.map(|reader| {
                    let stop = std::sync::Arc::clone(stop);
                    std::sync::Arc::new(StoppableReader { reader, stop })
                        as std::sync::Arc<dyn crate::storage::SectorReader>
                });
                forest
                    .coin_scan(reader)
                    .map_err(crate::utxo_forest::ForestError::to_storage_error)?
            }
        };
        Ok(UtxoScan {
            height: self.height,
            best_block: self.best_block,
            coins_count: self.coins_count,
            next_out_num: self.next_out_num,
            coins,
        })
    }

    #[cfg(test)]
    pub(crate) fn stats(
        &self,
        storage: Option<&dyn crate::storage::Storage>,
    ) -> Result<UtxoSetStats, crate::storage::StorageError> {
        let mut tally = UtxoSetTally::new(UtxoSetHash::Serialized3);
        match &self.backend {
            CoinBackend::NurseryOnly { nursery, .. } => {
                for entry in nursery.sorted_entries() {
                    if let crate::utxo_forest::TableValue::Coin(coin) = entry.value() {
                        tally.visit(entry.outpoint(), coin);
                    }
                }
            }
            CoinBackend::Forest { forest } => {
                forest
                    .for_each_coin(storage.ok_or_else(missing_storage)?, |outpoint, coin| {
                        tally.visit(outpoint, coin);
                    })
                    .map_err(crate::utxo_forest::ForestError::to_storage_error)?;
            }
        }
        Ok(UtxoSetStats::new(
            self.height,
            self.best_block,
            self.coins_count,
            tally,
        ))
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn connect_block(
        &mut self,
        block: &crate::block::CheckedBlock,
        ancestor_median_time_past: impl Fn(usize) -> u32,
    ) -> Result<ConnectedBlock, ConnectError> {
        let mut pool = crate::script_pool::ScriptPool::single_thread();
        self.connect_block_with_pool(block, ancestor_median_time_past, &mut pool)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn connect_block_with_pool(
        &mut self,
        block: &crate::block::CheckedBlock,
        ancestor_median_time_past: impl Fn(usize) -> u32,
        script_pool: &mut crate::script_pool::ScriptPool,
    ) -> Result<ConnectedBlock, ConnectError> {
        let bip30_check = match self.network {
            crate::chainparams::Network::Mainnet => Bip30Check::Enforce,
            crate::chainparams::Network::Testnet4
            | crate::chainparams::Network::Signet
            | crate::chainparams::Network::Regtest
            | crate::chainparams::Network::CustomSignet(_) => Bip30Check::SkipPostBip34,
        };
        let outcome = self.connect_block_with_storage(
            None,
            block,
            bip30_check,
            ancestor_median_time_past,
            script_pool,
        )?;
        Ok(outcome.connected)
    }

    pub(crate) fn prefetch_blocks<'block>(
        &self,
        source: Option<PrefetchSource<'_>>,
        blocks: &[(&'block crate::block::CheckedBlock, Bip30Check)],
    ) -> Result<PrefetchedBlocks<'block>, ConnectError> {
        assert!(!blocks.is_empty());
        assert!(blocks.len() <= PREFETCH_BATCH_BLOCKS_MAX);
        let mut expected_prev = self.best_block();
        for (expected_height, &(block, _)) in (self.height() + 1..).zip(blocks) {
            let position = block.position();
            assert_eq!(position.network(), self.network);
            assert_eq!(position.height().get(), expected_height);
            assert_eq!(block.header().prev, expected_prev);
            expected_prev = position.hash();
        }
        match (&self.backend, source) {
            (CoinBackend::Forest { forest }, Some(source)) => {
                let (blocks_count, keys) = plan_prefetch_block_batch(blocks, forest);
                let coins = forest
                    .prefetch_nursery_misses(
                        source,
                        &keys,
                        crate::utxo_forest::PREFETCH_IN_FLIGHT_MAX,
                    )
                    .map_err(|error| ConnectError::Storage(error.to_storage_error()))?;
                Ok(PrefetchedBlocks {
                    blocks: blocks[..blocks_count].to_vec(),
                    coins: Some(coins),
                })
            }
            (CoinBackend::NurseryOnly { .. }, _) => Ok(PrefetchedBlocks {
                blocks: blocks.to_vec(),
                coins: None,
            }),
            (CoinBackend::Forest { .. }, None) => Err(ConnectError::Storage(missing_storage())),
        }
    }

    pub(crate) fn connect_block_with_storage(
        &mut self,
        storage: Option<&dyn crate::storage::Storage>,
        block: &crate::block::CheckedBlock,
        bip30_check: Bip30Check,
        ancestor_median_time_past: impl Fn(usize) -> u32,
        script_pool: &mut crate::script_pool::ScriptPool,
    ) -> Result<ConnectedBlockUndo, ConnectError> {
        let prefetched = self.prefetch_blocks(
            storage.map(PrefetchSource::Storage),
            &[(block, bip30_check)],
        )?;
        let prefetched = PrefetchedBlock {
            block,
            bip30_check,
            coins: prefetched.coins.as_ref(),
        };
        let mut session = script_pool.begin_session();
        let prepared = self.prepare_block(&prefetched, ancestor_median_time_past, &mut session)?;
        session.finish().map_err(|failure| {
            assert_eq!(failure.block_index, 0);
            ConnectError::Script(failure.error)
        })?;
        Ok(self.apply_prepared_block(prepared))
    }

    pub(crate) fn connect_prefetched_block(
        &mut self,
        prefetched: &PrefetchedBlock<'_>,
        ancestor_median_time_past: impl Fn(usize) -> u32,
        session: &mut crate::script_pool::ScriptSession<'_>,
    ) -> Result<ConnectedBlockUndo, ConnectError> {
        let prepared = self.prepare_block(prefetched, ancestor_median_time_past, session)?;
        Ok(self.apply_prepared_block(prepared))
    }

    fn prepare_block(
        &self,
        prefetched: &PrefetchedBlock<'_>,
        ancestor_median_time_past: impl Fn(usize) -> u32,
        session: &mut crate::script_pool::ScriptSession<'_>,
    ) -> Result<PreparedBlock, ConnectError> {
        let &PrefetchedBlock {
            block,
            bip30_check,
            coins,
        } = prefetched;
        let position = block.position();
        assert_eq!(position.network(), self.network);
        let height = position.height();
        let prev_hash = self.best_block();
        assert_eq!(height.get(), self.height() + 1);
        assert_eq!(block.header().prev, prev_hash);
        assert_eq!(
            ancestor_median_time_past(height.get() - 1),
            position.prev_median_time_past()
        );
        let height_u32 = std::num::NonZeroU32::try_from(height)
            .ok()
            .filter(|h| h.get() <= crate::undo::COIN_HEIGHT_MAX)
            .ok_or_else(|| {
                let io = std::io::Error::from(std::io::ErrorKind::InvalidInput);
                ConnectError::Storage(crate::storage::StorageError::from_io(
                    crate::storage::FileId::UtxoGrid,
                    crate::storage::Operation::Write,
                    &io,
                ))
            })?;

        let coinbase = block.coinbase();
        let rest = block.rest();
        let coinbase_txid = coinbase.txid();
        let bip30_repeat = crate::chainparams::is_bip30_repeat(position);
        if bip30_repeat {
            assert_eq!(self.network, crate::chainparams::Network::Mainnet);
            assert_eq!(bip30_check, Bip30Check::Enforce);
        }
        if bip30_check == Bip30Check::SkipPostBip34 {
            assert!(!bip30_repeat);
            if self.network == crate::chainparams::Network::Mainnet {
                assert!(height > self.network.bip34_height());
                assert!(height < crate::chainparams::BIP34_IMPLIES_BIP30_LIMIT);
            } else {
                assert_eq!(self.network.bip34_height(), std::num::NonZeroUsize::MIN);
            }
        }

        let base = match (&self.backend, coins) {
            (CoinBackend::NurseryOnly { nursery, .. }, None) => OverlayBase::NurseryOnly(nursery),
            (CoinBackend::Forest { forest }, Some(prefetched)) => {
                OverlayBase::Forest { forest, prefetched }
            }
            _ => unreachable!("prefetched state matches backend"),
        };

        match bip30_check {
            Bip30Check::Enforce => {
                if !bip30_repeat
                    && has_unspent_output(&base, coinbase_txid, coinbase.outputs().len())
                {
                    return Err(ConnectError::DuplicateTxId);
                }
                for transaction in rest {
                    if has_unspent_output(&base, transaction.txid(), transaction.outputs().len()) {
                        return Err(ConnectError::DuplicateTxId);
                    }
                }
            }
            Bip30Check::SkipPostBip34 => {
                assert!(!bip30_repeat);
                if has_unspent_nursery_output(&base, coinbase_txid, coinbase.outputs().len()) {
                    return Err(ConnectError::DuplicateTxId);
                }
                for transaction in rest {
                    if has_unspent_nursery_output(
                        &base,
                        transaction.txid(),
                        transaction.outputs().len(),
                    ) {
                        return Err(ConnectError::DuplicateTxId);
                    }
                }
            }
        }

        assert!(self.next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        let out_count = std::num::NonZeroU32::new(block.outputs_count())
            .expect("checked block has at least one output");
        let first_out_num = crate::utxo_forest::OutNum::new(self.next_out_num)
            .ok_or(ConnectError::OutNumOverflow)?;
        let mut next_out_num = first_out_num.get();
        let outputs_count =
            usize::try_from(out_count.get()).expect("block output count fits in usize");
        let inputs_count: usize = rest
            .iter()
            .map(|transaction| transaction.inputs_count().get())
            .sum();
        assert!(inputs_count <= crate::transaction::TX_INPUTS_COUNT_MAX);
        let mut overlay = Overlay::with_capacity(base, outputs_count, inputs_count);
        overlay.add_coinbase(
            coinbase_txid,
            coinbase.outputs(),
            height_u32,
            bip30_repeat,
            &mut next_out_num,
        )?;

        let mut validation = BlockValidation::new(block, session);
        let mut spends = Vec::new();
        for (tx_index, transaction) in rest.iter().enumerate() {
            let resolved = transaction
                .resolve_inputs(|previous_output| {
                    let found = overlay.get(previous_output)?;
                    spends.push((previous_output, found.base_coin()));
                    Some(found.coin())
                })
                .ok_or(ConnectError::MissingInputs)?;

            validation.check_transaction(tx_index, resolved, &ancestor_median_time_past)?;

            assert_eq!(spends.len(), transaction.inputs_count().get());
            for (outpoint, base_coin) in spends.drain(..) {
                overlay.spend(outpoint, base_coin);
            }
            overlay.add_regular(
                transaction.txid(),
                transaction.outputs(),
                height_u32,
                &mut next_out_num,
            )?;
        }

        assert_eq!(
            next_out_num,
            first_out_num.get() + u64::from(out_count.get())
        );
        assert!(next_out_num <= crate::utxo_forest::OUT_NUM_COUNT_MAX);
        let fees = validation.finish()?;

        Ok(PreparedBlock {
            position,
            fees,
            prev_hash,
            transactions_count: block.transactions_count(),
            bip30_repeat,
            first_out_num,
            out_count,
            next_out_num,
            outputs_count,
            spent: overlay.spent,
            changes: overlay.changes,
        })
    }

    fn apply_prepared_block(&mut self, prepared: PreparedBlock) -> ConnectedBlockUndo {
        let PreparedBlock {
            position,
            fees,
            prev_hash,
            transactions_count,
            bip30_repeat,
            first_out_num,
            out_count,
            next_out_num,
            outputs_count,
            spent,
            changes,
        } = prepared;
        let height = position.height();
        assert_eq!(height.get(), self.height() + 1);
        assert_eq!(prev_hash, self.best_block());
        assert_eq!(first_out_num.get(), self.next_out_num);
        let block_hash = position.hash();
        let coins_count_before = self.coins_count;
        let changes_len = changes.len();
        let mut created_pairs = Vec::with_capacity(changes_len.min(outputs_count));
        let mut overwritten = Vec::new();
        let mut overwritten_changes = Vec::new();
        for (outpoint, entry) in changes {
            match entry {
                OverlayEntry::Added(coin) => {
                    created_pairs.push((outpoint, coin));
                }
                OverlayEntry::Spent => {}
                OverlayEntry::Overwritten {
                    previous,
                    replacement,
                } => {
                    overwritten.push((outpoint, previous.clone()));
                    overwritten_changes.push(crate::utxo_forest::OverwrittenCoin {
                        outpoint,
                        previous,
                        replacement,
                    });
                }
            }
        }
        assert_eq!(
            created_pairs.len() + spent.len() + overwritten.len(),
            changes_len
        );
        if !bip30_repeat {
            assert!(overwritten.is_empty());
        }
        created_pairs.sort_unstable_by_key(|(outpoint, _)| *outpoint);
        overwritten.sort_unstable_by_key(|(outpoint, _)| *outpoint);
        overwritten_changes.sort_unstable_by_key(|change| change.outpoint);
        let raw_undo = crate::undo::encode_undo(block_hash, &spent, &overwritten);

        const { assert!(usize::BITS <= u64::BITS) };
        let created_count = created_pairs.len() as u64;
        let spent_count = spent.len() as u64;
        assert!(spent_count <= coins_count_before);
        let next_coins_count = coins_count_before
            .checked_add(created_count)
            .and_then(|total| total.checked_sub(spent_count))
            .expect("coins count invariant");

        let out_range = crate::swiftsync::BlockOutRange::new(first_out_num.get(), out_count)
            .expect("validated block output range fits in OutNum space");
        assert_eq!(out_range.end_out_num(), next_out_num);

        #[cfg(any(test, fuzzing))]
        let bitset_disconnect = if let Some(bitset) = self.spent_bitset_mut() {
            let restored_out_nums: Vec<crate::utxo_forest::OutNum> = spent
                .iter()
                .chain(&overwritten)
                .map(|(_, coin)| coin.out_num())
                .collect();
            bitset.connect_block(
                out_range,
                created_pairs.iter().map(|(_, coin)| coin.out_num()).chain(
                    overwritten_changes
                        .iter()
                        .map(|change| change.replacement.out_num()),
                ),
                restored_out_nums.iter().copied(),
            );
            Some(BitsetDisconnect {
                out_range,
                expected_removed_unspent: created_count + overwritten.len() as u64,
                restored_out_nums,
            })
        } else {
            None
        };

        let block_changes = crate::utxo_forest::BlockChanges {
            created: created_pairs,
            spent,
            overwritten: overwritten_changes,
        };
        let nursery_undo = match &mut self.backend {
            CoinBackend::NurseryOnly { nursery, undo } => {
                let created_keys = block_changes
                    .created
                    .iter()
                    .map(|(outpoint, _)| *outpoint)
                    .collect();
                let spent = block_changes.spent.clone();
                let nursery_undo = nursery.apply_block(block_changes);
                undo.push(BlockUndo {
                    block_hash,
                    prev_hash,
                    out_range,
                    nursery_undo: nursery_undo.clone(),
                    created: created_keys,
                    spent,
                    overwritten,
                });
                nursery_undo
            }
            CoinBackend::Forest { forest } => forest.nursery_mut().apply_block(block_changes),
        };

        self.height = height.get();
        self.best_block = block_hash;
        self.coins_count = next_coins_count;
        self.next_out_num = next_out_num;

        assert_eq!(self.height(), height.get());
        assert_eq!(self.best_block(), block_hash);
        assert!(self.coins_count <= self.next_out_num);
        #[cfg(any(test, fuzzing))]
        if let Some(bitset) = self.spent_bitset() {
            assert_eq!(bitset.len(), self.next_out_num);
            assert_eq!(bitset.unspent_count(), self.coins_count);
        }

        ConnectedBlockUndo {
            connected: ConnectedBlock {
                position,
                transactions_count,
            },
            fees,
            raw_undo,
            batch_rollback: BatchBlockRollback {
                prev_hash,
                prev_coins_count: coins_count_before,
                prev_next_out_num: first_out_num.get(),
                #[cfg(any(test, fuzzing))]
                bitset_disconnect,
                nursery_undo,
            },
        }
    }

    pub(crate) fn checkpoint_above(&self, fork_height: usize) -> TrialCheckpoint {
        assert!(fork_height < self.height);
        let undo_above_fork = match &self.backend {
            CoinBackend::NurseryOnly { undo, .. } => {
                assert_eq!(undo.len(), self.height);
                undo[fork_height..].to_vec()
            }
            CoinBackend::Forest { .. } => Vec::new(),
        };
        TrialCheckpoint {
            fork_height,
            height: self.height,
            best_block: self.best_block,
            coins_count: self.coins_count,
            next_out_num: self.next_out_num,
            nursery: self.nursery().clone(),
            undo_above_fork,
            #[cfg(any(test, fuzzing))]
            spent_bitset: self.spent_bitset().cloned(),
        }
    }

    pub(crate) fn restore_checkpoint(&mut self, checkpoint: TrialCheckpoint) {
        assert_eq!(self.height, checkpoint.fork_height);
        match &mut self.backend {
            CoinBackend::NurseryOnly { nursery, undo } => {
                assert_eq!(undo.len(), checkpoint.fork_height);
                undo.extend(checkpoint.undo_above_fork);
                assert_eq!(undo.len(), checkpoint.height);
                *nursery = checkpoint.nursery;
            }
            CoinBackend::Forest { forest } => {
                assert!(checkpoint.undo_above_fork.is_empty());
                *forest.nursery_mut() = checkpoint.nursery;
            }
        }
        #[cfg(any(test, fuzzing))]
        {
            assert_eq!(
                self.spent_bitset().is_some(),
                checkpoint.spent_bitset.is_some()
            );
            self.spent_bitset = checkpoint.spent_bitset;
        }
        self.height = checkpoint.height;
        self.best_block = checkpoint.best_block;
        self.coins_count = checkpoint.coins_count;
        self.next_out_num = checkpoint.next_out_num;
        #[cfg(any(test, fuzzing))]
        if let Some(bitset) = self.spent_bitset() {
            assert_eq!(bitset.len(), self.next_out_num);
            assert_eq!(bitset.unspent_count(), self.coins_count);
        }
    }

    pub(crate) fn rollback_batch_block(&mut self, rollback: BatchBlockRollback) {
        let height_before = self.height;
        assert!(height_before >= 1);
        match &mut self.backend {
            CoinBackend::NurseryOnly { nursery, undo } => {
                let popped = undo.pop();
                assert!(popped.is_some());
                nursery.disconnect_block(rollback.nursery_undo);
            }
            CoinBackend::Forest { forest } => {
                forest.nursery_mut().disconnect_block(rollback.nursery_undo);
            }
        }
        #[cfg(any(test, fuzzing))]
        match (self.spent_bitset_mut(), rollback.bitset_disconnect) {
            (Some(bitset), Some(disconnect)) => {
                assert_eq!(
                    disconnect.out_range.first_out_num(),
                    rollback.prev_next_out_num
                );
                let removed_unspent =
                    bitset.disconnect_block(disconnect.out_range, disconnect.restored_out_nums);
                assert_eq!(removed_unspent, disconnect.expected_removed_unspent);
            }
            (None, None) => {}
            (Some(_), None) | (None, Some(_)) => {
                panic!("bitset tracking state changed during batch rollback");
            }
        }
        self.height = height_before - 1;
        self.best_block = rollback.prev_hash;
        self.coins_count = rollback.prev_coins_count;
        self.next_out_num = rollback.prev_next_out_num;
        #[cfg(any(test, fuzzing))]
        if let Some(bitset) = self.spent_bitset() {
            assert_eq!(bitset.len(), self.next_out_num);
            assert_eq!(bitset.unspent_count(), self.coins_count);
        }
    }

    fn disconnect_block_with(
        &mut self,
        block: BlockDisconnect<'_>,
        rollback_nursery: impl FnOnce(&mut crate::utxo_forest::Nursery),
    ) {
        let BlockDisconnect {
            tip,
            out_range,
            created,
            spent,
            overwritten,
        } = block;
        let height_before = self.height;
        assert!(height_before >= 1);
        assert_eq!(self.best_block, tip.block_hash);
        let first_out_num = out_range.first_out_num();
        assert_eq!(out_range.end_out_num(), self.next_out_num);
        let restored_height_max = height_before - 1;
        for (_, coin) in spent.iter().chain(overwritten) {
            assert!((coin.height().get() as usize) <= restored_height_max);
            assert!(coin.out_num().get() < first_out_num);
        }
        const { assert!(usize::BITS <= u64::BITS) };
        let created_count = created.len() as u64;
        let spent_count = spent.len() as u64;
        let Some(next_coins_count) = self
            .coins_count
            .checked_add(spent_count)
            .and_then(|total| total.checked_sub(created_count))
        else {
            panic!("coins count invariant during disconnect");
        };
        let nursery = match &mut self.backend {
            CoinBackend::NurseryOnly { nursery, .. } => nursery,
            CoinBackend::Forest { forest } => forest.nursery_mut(),
        };
        rollback_nursery(nursery);
        #[cfg(any(test, fuzzing))]
        if let Some(bitset) = self.spent_bitset_mut() {
            let removed_unspent = bitset.disconnect_block(
                out_range,
                spent
                    .iter()
                    .chain(overwritten)
                    .map(|(_, coin)| coin.out_num()),
            );
            assert_eq!(removed_unspent, created_count + overwritten.len() as u64);
        }
        self.height = restored_height_max;
        self.best_block = tip.prev_hash;
        self.coins_count = next_coins_count;
        self.next_out_num = first_out_num;
        assert!(self.coins_count <= self.next_out_num);
        #[cfg(any(test, fuzzing))]
        if let Some(bitset) = self.spent_bitset() {
            assert_eq!(bitset.len(), self.next_out_num);
            assert_eq!(bitset.unspent_count(), self.coins_count);
        }
        if self.height == 0 {
            assert_eq!(self.best_block, self.network.genesis().hash());
            assert_eq!(self.coins_count, 0);
            assert_eq!(self.next_out_num, 0);
        }
    }

    pub(crate) fn disconnect_decoded_in_nursery(
        &mut self,
        decoded: &DecodedBlockDisconnect,
        prev_hash: bitcoin_hashes::sha256d::Hash,
        out_range: crate::swiftsync::BlockOutRange,
    ) {
        assert!(matches!(self.backend, CoinBackend::Forest { .. }));
        self.disconnect_block_with(
            BlockDisconnect {
                tip: DisconnectTip {
                    block_hash: decoded.block_hash,
                    prev_hash,
                },
                out_range,
                created: &decoded.created,
                spent: &decoded.spent,
                overwritten: &decoded.overwritten,
            },
            |nursery| {
                nursery.disconnect_undo_delta(
                    &decoded.created,
                    &decoded.spent,
                    &decoded.overwritten,
                );
            },
        );
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn encode_tip_undo(&self) -> Vec<u8> {
        let CoinBackend::NurseryOnly { undo, .. } = &self.backend else {
            panic!("encode_tip_undo is only for NurseryOnly sets");
        };
        let Some(undo) = undo.last() else {
            panic!("cannot encode undo at genesis");
        };
        crate::undo::encode_undo(undo.block_hash, &undo.spent, &undo.overwritten)
    }

    pub(crate) fn disconnect_tip(&mut self, expected: DisconnectTip) {
        let CoinBackend::NurseryOnly { undo, .. } = &mut self.backend else {
            panic!("disconnect_tip is only for NurseryOnly sets");
        };
        let Some(block_undo) = undo.pop() else {
            panic!("cannot disconnect tip at genesis");
        };
        assert_eq!(block_undo.block_hash, expected.block_hash);
        assert_eq!(block_undo.prev_hash, expected.prev_hash);
        self.disconnect_block_with(
            BlockDisconnect {
                tip: expected,
                out_range: block_undo.out_range,
                created: &block_undo.created,
                spent: &block_undo.spent,
                overwritten: &block_undo.overwritten,
            },
            |nursery| nursery.disconnect_block(block_undo.nursery_undo),
        );
    }
}

#[cfg(any(test, fuzzing))]
impl PartialEq for UtxoSet {
    fn eq(&self, other: &Self) -> bool {
        self.network == other.network
            && self.height == other.height
            && self.best_block == other.best_block
            && self.coins_count == other.coins_count
            && self.next_out_num == other.next_out_num
            && self.counters == other.counters
            && self.spent_bitset == other.spent_bitset
            && match (&self.backend, &other.backend) {
                (
                    CoinBackend::NurseryOnly {
                        nursery: a_n,
                        undo: a_u,
                    },
                    CoinBackend::NurseryOnly {
                        nursery: b_n,
                        undo: b_u,
                    },
                ) => a_n == b_n && a_u == b_u,
                (CoinBackend::Forest { forest: a_f }, CoinBackend::Forest { forest: b_f }) => {
                    a_f.nursery() == b_f.nursery()
                }
                _ => false,
            }
    }
}

#[cfg(any(test, fuzzing))]
impl Eq for UtxoSet {}

fn missing_storage() -> crate::storage::StorageError {
    crate::storage::StorageError::from_io(
        crate::storage::FileId::UtxoGrid,
        crate::storage::Operation::Read,
        &std::io::Error::other("missing storage for the UTXO forest"),
    )
}

enum OverlayBase<'a> {
    NurseryOnly(&'a crate::utxo_forest::Nursery),
    Forest {
        forest: &'a crate::utxo_forest::ExternalCoinForest,
        prefetched: &'a crate::utxo_forest::PrefetchedCoins,
    },
}

impl<'a> OverlayBase<'a> {
    fn get(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> Option<&'a crate::utxo_forest::ForestCoin> {
        match self {
            OverlayBase::NurseryOnly(nursery) => match nursery.get(outpoint) {
                crate::utxo_forest::NurseryLookup::Coin(coin) => Some(coin),
                crate::utxo_forest::NurseryLookup::Spent
                | crate::utxo_forest::NurseryLookup::Miss => None,
            },
            OverlayBase::Forest { forest, prefetched } => match forest.nursery().get(outpoint) {
                crate::utxo_forest::NurseryLookup::Coin(coin) => Some(coin),
                crate::utxo_forest::NurseryLookup::Spent => None,
                crate::utxo_forest::NurseryLookup::Miss => match prefetched.get(outpoint) {
                    Some(found) => found,
                    None => {
                        assert!(!forest.might_exist_on_disk(outpoint));
                        None
                    }
                },
            },
        }
    }

    fn contains_key(&self, outpoint: crate::transaction::NonNullOutPoint) -> bool {
        self.get(outpoint).is_some()
    }

    fn contains_in_nursery(&self, outpoint: crate::transaction::NonNullOutPoint) -> bool {
        let nursery = match self {
            OverlayBase::NurseryOnly(nursery) => *nursery,
            OverlayBase::Forest { forest, .. } => forest.nursery(),
        };
        matches!(
            nursery.get(outpoint),
            crate::utxo_forest::NurseryLookup::Coin(_)
        )
    }
}

pub(crate) struct PrefetchedBlocks<'block> {
    blocks: Vec<(&'block crate::block::CheckedBlock, Bip30Check)>,
    coins: Option<crate::utxo_forest::PrefetchedCoins>,
}

impl PrefetchedBlocks<'_> {
    pub(crate) fn lookup_stats(&self) -> crate::utxo_forest::ForestLookupStats {
        self.coins
            .as_ref()
            .map(crate::utxo_forest::PrefetchedCoins::stats)
            .unwrap_or_default()
    }

    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = PrefetchedBlock<'_>> {
        assert!(!self.blocks.is_empty());
        self.blocks
            .iter()
            .map(|&(block, bip30_check)| PrefetchedBlock {
                block,
                bip30_check,
                coins: self.coins.as_ref(),
            })
    }
}

pub(crate) struct PrefetchedBlock<'a> {
    block: &'a crate::block::CheckedBlock,
    bip30_check: Bip30Check,
    coins: Option<&'a crate::utxo_forest::PrefetchedCoins>,
}

impl<'a> PrefetchedBlock<'a> {
    pub(crate) fn block(&self) -> &'a crate::block::CheckedBlock {
        self.block
    }
}

struct PreparedBlock {
    position: crate::chain::BlockPosition,
    fees: crate::transaction::Amount,
    prev_hash: bitcoin_hashes::sha256d::Hash,
    transactions_count: std::num::NonZeroUsize,
    bip30_repeat: bool,
    first_out_num: crate::utxo_forest::OutNum,
    out_count: std::num::NonZeroU32,
    next_out_num: u64,
    outputs_count: usize,
    spent: crate::undo::UndoCoins,
    changes: std::collections::HashMap<crate::transaction::NonNullOutPoint, OverlayEntry>,
}

enum OverlayEntry {
    Added(crate::utxo_forest::ForestCoin),
    Spent,
    Overwritten {
        previous: crate::utxo_forest::ForestCoin,
        replacement: crate::utxo_forest::ForestCoin,
    },
}

#[derive(Clone, Copy)]
enum OverlayCoin<'overlay, 'base> {
    Created(&'overlay crate::utxo_forest::ForestCoin),
    Base(&'base crate::utxo_forest::ForestCoin),
}

impl<'overlay, 'base: 'overlay> OverlayCoin<'overlay, 'base> {
    fn coin(self) -> &'overlay crate::utxo_forest::ForestCoin {
        match self {
            OverlayCoin::Created(coin) | OverlayCoin::Base(coin) => coin,
        }
    }

    fn base_coin(self) -> Option<&'base crate::utxo_forest::ForestCoin> {
        match self {
            OverlayCoin::Created(_) => None,
            OverlayCoin::Base(coin) => Some(coin),
        }
    }
}

struct Overlay<'a> {
    base: OverlayBase<'a>,
    spent: crate::undo::UndoCoins,
    changes: std::collections::HashMap<crate::transaction::NonNullOutPoint, OverlayEntry>,
}

impl<'a> Overlay<'a> {
    fn with_capacity(
        base: OverlayBase<'a>,
        outputs_count: usize,
        inputs_count: usize,
    ) -> Overlay<'a> {
        assert!(outputs_count > 0);
        assert!(outputs_count <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        assert!(inputs_count <= crate::transaction::TX_INPUTS_COUNT_MAX);
        Overlay {
            base,
            spent: Vec::with_capacity(inputs_count),
            changes: std::collections::HashMap::with_capacity(outputs_count + inputs_count),
        }
    }

    fn get(&self, outpoint: crate::transaction::NonNullOutPoint) -> Option<OverlayCoin<'_, 'a>> {
        match self.changes.get(&outpoint) {
            Some(
                OverlayEntry::Added(coin)
                | OverlayEntry::Overwritten {
                    replacement: coin, ..
                },
            ) => Some(OverlayCoin::Created(coin)),
            Some(OverlayEntry::Spent) => None,
            None => self.base.get(outpoint).map(OverlayCoin::Base),
        }
    }

    fn spend(
        &mut self,
        outpoint: crate::transaction::NonNullOutPoint,
        base_coin: Option<&'a crate::utxo_forest::ForestCoin>,
    ) {
        match base_coin {
            Some(coin) => {
                let previous = self.changes.insert(outpoint, OverlayEntry::Spent);
                assert!(previous.is_none());
                self.spent.push((outpoint, coin.clone()));
            }
            None => {
                let created = self.changes.remove(&outpoint);
                assert!(matches!(created, Some(OverlayEntry::Added(_))));
            }
        }
    }

    fn add_coinbase(
        &mut self,
        txid: bitcoin_hashes::sha256d::Hash,
        outputs: &crate::transaction::CheckedOutputs,
        height: std::num::NonZeroU32,
        allow_overwrite: bool,
        next_out_num: &mut u64,
    ) -> Result<(), ConnectError> {
        self.add_outputs(txid, outputs, height, true, allow_overwrite, next_out_num)
    }

    fn add_regular(
        &mut self,
        txid: bitcoin_hashes::sha256d::Hash,
        outputs: &crate::transaction::CheckedOutputs,
        height: std::num::NonZeroU32,
        next_out_num: &mut u64,
    ) -> Result<(), ConnectError> {
        self.add_outputs(txid, outputs, height, false, false, next_out_num)
    }

    fn add_outputs(
        &mut self,
        txid: bitcoin_hashes::sha256d::Hash,
        outputs: &crate::transaction::CheckedOutputs,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        allow_overwrite: bool,
        next_out_num: &mut u64,
    ) -> Result<(), ConnectError> {
        for (vout, output) in (0u32..).zip(outputs.iter()) {
            let out_num = crate::utxo_forest::OutNum::new(*next_out_num)
                .ok_or(ConnectError::OutNumOverflow)?;
            *next_out_num += 1;
            let crate::transaction::CheckedOutput::Spendable(output) = output else {
                continue;
            };
            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
            let coin = crate::utxo_forest::ForestCoin::from_output(
                output.clone(),
                height,
                is_coinbase,
                out_num,
            );
            let entry = if allow_overwrite {
                match self.base.get(outpoint) {
                    Some(previous) => OverlayEntry::Overwritten {
                        previous: previous.clone(),
                        replacement: coin,
                    },
                    None => OverlayEntry::Added(coin),
                }
            } else {
                OverlayEntry::Added(coin)
            };
            let previous = self.changes.insert(outpoint, entry);
            assert!(previous.is_none());
        }
        Ok(())
    }
}

fn has_unspent_output(
    base: &OverlayBase<'_>,
    txid: bitcoin_hashes::sha256d::Hash,
    outputs_count: std::num::NonZeroUsize,
) -> bool {
    assert!(outputs_count.get() <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
    (0u32..).take(outputs_count.get()).any(|vout| {
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
        base.contains_key(outpoint)
    })
}

fn has_unspent_nursery_output(
    base: &OverlayBase<'_>,
    txid: bitcoin_hashes::sha256d::Hash,
    outputs_count: std::num::NonZeroUsize,
) -> bool {
    assert!(outputs_count.get() <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
    (0u32..).take(outputs_count.get()).any(|vout| {
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
        base.contains_in_nursery(outpoint)
    })
}

pub(crate) fn block_subsidy(
    network: crate::chainparams::Network,
    height: std::num::NonZeroUsize,
) -> crate::transaction::Amount {
    let interval = network.subsidy_halving_interval().get();
    let halvings = height.get() / interval;
    assert!(height.get() - halvings * interval < interval);
    let satoshis = match u32::try_from(halvings) {
        Ok(halvings) if halvings < SUBSIDY_HALVINGS_MAX => BLOCK_SUBSIDY_INITIAL >> halvings,
        _ => 0,
    };
    crate::transaction::Amount::from_satoshis(satoshis).expect("block subsidy fits in MONEY_MAX")
}

pub(crate) trait CoinView {
    fn output(&self) -> &crate::transaction::SpendableOutput;
    fn height(&self) -> std::num::NonZeroU32;
    fn is_coinbase(&self) -> bool;

    fn value(&self) -> crate::transaction::Amount {
        self.output().value()
    }

    fn script_pubkey(&self) -> &crate::transaction::SpendableScript {
        self.output().script_pubkey()
    }
}

impl CoinView for crate::utxo_forest::ForestCoin {
    fn output(&self) -> &crate::transaction::SpendableOutput {
        crate::utxo_forest::ForestCoin::output(self)
    }

    fn height(&self) -> std::num::NonZeroU32 {
        crate::utxo_forest::ForestCoin::height(self)
    }

    fn is_coinbase(&self) -> bool {
        crate::utxo_forest::ForestCoin::is_coinbase(self)
    }
}

pub(crate) struct BlockValidation<'session, 'pool> {
    network: crate::chainparams::Network,
    height: std::num::NonZeroUsize,
    prev_median_time_past: u32,
    enforce_bip68: bool,
    coinbase_value_out: crate::transaction::Amount,
    transactions_count: usize,
    transactions_checked: usize,
    sigops_cost: usize,
    fees: crate::transaction::Amount,
    script_batch: crate::script_pool::SessionBlockBatch<'session, 'pool>,
}

impl<'session, 'pool> BlockValidation<'session, 'pool> {
    pub(crate) fn new(
        block: &crate::block::CheckedBlock,
        session: &'session mut crate::script_pool::ScriptSession<'pool>,
    ) -> BlockValidation<'session, 'pool> {
        let position = block.position();
        let network = position.network();
        let height = position.height();
        let enforce_bip68 = height >= network.csv_height();
        let script_flags = crate::chainparams::script_flags(position);
        let sigops_cost = block
            .coinbase()
            .legacy_sigop_count()
            .saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR);
        assert!(sigops_cost <= crate::block::SIGOPS_COST_MAX);
        let transactions_count = block.rest().len();
        let script_batch = session.begin_block(block.rest_shared(), script_flags);
        BlockValidation {
            network,
            height,
            prev_median_time_past: position.prev_median_time_past(),
            enforce_bip68,
            coinbase_value_out: block.coinbase().value_out(),
            transactions_count,
            transactions_checked: 0,
            sigops_cost,
            fees: crate::transaction::Amount::ZERO,
            script_batch,
        }
    }

    pub(crate) fn check_transaction<'tx, C: CoinView>(
        &mut self,
        tx_index: usize,
        resolved: crate::transaction::ResolvedInputs<'tx, &'tx C>,
        ancestor_median_time_past: &impl Fn(usize) -> u32,
    ) -> Result<(), ConnectError> {
        assert_eq!(tx_index, self.transactions_checked);
        assert!(self.transactions_checked < self.transactions_count);
        let transaction = resolved.transaction();
        let mut value_in = crate::transaction::Amount::ZERO;
        for (_, coin) in resolved.pairs() {
            const { assert!(usize::BITS >= u32::BITS) };
            let coin_height = coin.height().get() as usize;
            assert!(coin_height <= self.height.get());
            if coin.is_coinbase() {
                let age_blocks = self.height.get() - coin_height;
                if age_blocks < COINBASE_MATURITY_BLOCKS {
                    return Err(ConnectError::PrematureCoinbaseSpend);
                }
            }
            value_in = value_in
                .checked_add(coin.value())
                .ok_or(ConnectError::InputsBelowOutputs)?;
        }

        let transaction_fee = value_in
            .checked_sub(transaction.value_out())
            .ok_or(ConnectError::InputsBelowOutputs)?;
        self.fees = self
            .fees
            .checked_add(transaction_fee)
            .ok_or(ConnectError::CoinbaseAmount)?;

        if self.enforce_bip68 {
            check_sequence_locks(
                &resolved,
                self.height,
                self.prev_median_time_past,
                ancestor_median_time_past,
            )?;
        }

        self.sigops_cost = self.sigops_cost.saturating_add(
            transaction
                .legacy_sigop_count()
                .saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR),
        );
        for (input, coin) in resolved.pairs() {
            self.sigops_cost = self
                .sigops_cost
                .saturating_add(input.p2sh_and_witness_sigop_cost(coin.script_pubkey()));
        }
        if self.sigops_cost > crate::block::SIGOPS_COST_MAX {
            return Err(ConnectError::SigOpsTooMany);
        }
        assert!(self.sigops_cost <= crate::block::SIGOPS_COST_MAX);

        self.script_batch
            .enqueue(tx_index, resolved, |coin| coin.output());
        self.transactions_checked += 1;
        assert!(self.transactions_checked <= self.transactions_count);
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<crate::transaction::Amount, ConnectError> {
        assert_eq!(self.transactions_checked, self.transactions_count);
        assert!(self.sigops_cost <= crate::block::SIGOPS_COST_MAX);
        let block_reward = block_subsidy(self.network, self.height)
            .checked_add(self.fees)
            .ok_or(ConnectError::CoinbaseAmount)?;
        if self.coinbase_value_out > block_reward {
            return Err(ConnectError::CoinbaseAmount);
        }
        self.script_batch.submit();
        Ok(self.fees)
    }
}

fn check_sequence_locks<C: CoinView>(
    resolved: &crate::transaction::ResolvedInputs<'_, &C>,
    block_height: std::num::NonZeroUsize,
    prev_median_time_past: u32,
    ancestor_median_time_past: &impl Fn(usize) -> u32,
) -> Result<(), ConnectError> {
    if resolved.transaction().version() < 2 {
        return Ok(());
    }
    let block_height_value = block_height.get();
    let prev_median_time_past_seconds = u64::from(prev_median_time_past);
    for (input, coin) in resolved.pairs() {
        const { assert!(usize::BITS >= u32::BITS) };
        let coin_height = coin.height().get() as usize;
        assert!(coin_height <= block_height_value);
        match input.relative_lock_time() {
            crate::transaction::RelativeLockTime::Disabled => {}
            crate::transaction::RelativeLockTime::Blocks(blocks) => {
                if block_height_value - coin_height < usize::from(blocks) {
                    return Err(ConnectError::NonFinalSequence);
                }
            }
            crate::transaction::RelativeLockTime::Seconds(relative_seconds) => {
                let coin_median_time_past_seconds =
                    u64::from(ancestor_median_time_past(coin_height - 1));
                if prev_median_time_past_seconds < coin_median_time_past_seconds + relative_seconds
                {
                    return Err(ConnectError::NonFinalSequence);
                }
            }
        }
    }
    Ok(())
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use crate::serialize::{Decode, Encode};
    use bitcoin_hashes::HashEngine;

    const STEPS_MAX: usize = 64;

    const TRANSACTIONS_PER_BLOCK_MAX: usize = 4;

    const INPUTS_PER_TX_MAX: usize = 2;

    const LEGACY_SIGOPS_MAX: usize =
        crate::block::SIGOPS_COST_MAX / crate::transaction::WITNESS_SCALE_FACTOR;

    const _: () = assert!(
        crate::block::SIGOPS_COST_MAX.is_multiple_of(crate::transaction::WITNESS_SCALE_FACTOR)
    );
    const _: () = assert!(super::COINBASE_MATURITY_BLOCKS >= 2);

    const WITNESS_SCRIPT: [u8; 6] = [0x00, 0x63, 0x52, 0xae, 0x68, 0x51];

    struct Keys {
        secret: secp256k1::SecretKey,
        public_key: [u8; 33],
        pubkey_hash: [u8; 20],
        taproot_keypair: secp256k1::Keypair,
        taproot_xonly: [u8; 32],
    }

    fn keys() -> &'static Keys {
        static KEYS: std::sync::OnceLock<Keys> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| {
            let secret = secp256k1::SecretKey::from_secret_bytes([1; 32]).expect("valid secret");
            let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
            let pubkey_hash = bitcoin_hashes::hash160::Hash::hash(&public_key).to_byte_array();
            let taproot_keypair =
                secp256k1::Keypair::from_secret_bytes([2; 32]).expect("valid taproot keypair");
            let (xonly, _) = taproot_keypair.x_only_public_key();
            Keys {
                secret,
                public_key,
                pubkey_hash,
                taproot_keypair,
                taproot_xonly: xonly.to_byte_array(),
            }
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum ScriptKind {
        OpTrue,
        P2pkh,
        P2shMultisig,
        P2wpkh,
        P2wshMultisig,
        P2shP2wshMultisig,
        P2tr,
    }

    impl ScriptKind {
        pub(crate) const COUNT: usize = 7;

        pub(crate) const ALL: [ScriptKind; ScriptKind::COUNT] = [
            ScriptKind::OpTrue,
            ScriptKind::P2pkh,
            ScriptKind::P2shMultisig,
            ScriptKind::P2wpkh,
            ScriptKind::P2wshMultisig,
            ScriptKind::P2shP2wshMultisig,
            ScriptKind::P2tr,
        ];

        fn index(self) -> usize {
            let index = match self {
                ScriptKind::OpTrue => 0,
                ScriptKind::P2pkh => 1,
                ScriptKind::P2shMultisig => 2,
                ScriptKind::P2wpkh => 3,
                ScriptKind::P2wshMultisig => 4,
                ScriptKind::P2shP2wshMultisig => 5,
                ScriptKind::P2tr => 6,
            };
            assert_eq!(ScriptKind::ALL[index], self);
            index
        }

        pub(crate) fn script_pubkey(self) -> Vec<u8> {
            let keys = keys();
            match self {
                ScriptKind::OpTrue => vec![0x51],
                ScriptKind::P2pkh => {
                    let mut script = vec![0x76, 0xa9, 20];
                    script.extend_from_slice(&keys.pubkey_hash);
                    script.extend_from_slice(&[0x88, 0xac]);
                    script
                }
                ScriptKind::P2shMultisig => p2sh(&WITNESS_SCRIPT),
                ScriptKind::P2wpkh => {
                    let mut script = vec![0x00, 20];
                    script.extend_from_slice(&keys.pubkey_hash);
                    script
                }
                ScriptKind::P2wshMultisig => p2wsh(&WITNESS_SCRIPT),
                ScriptKind::P2shP2wshMultisig => p2sh(&p2wsh(&WITNESS_SCRIPT)),
                ScriptKind::P2tr => {
                    let mut script = vec![0x51, 32];
                    script.extend_from_slice(&keys.taproot_xonly);
                    script
                }
            }
        }

        fn legacy_sigop_count(self) -> usize {
            match self {
                ScriptKind::P2pkh => 1,
                ScriptKind::OpTrue
                | ScriptKind::P2shMultisig
                | ScriptKind::P2wpkh
                | ScriptKind::P2wshMultisig
                | ScriptKind::P2shP2wshMultisig
                | ScriptKind::P2tr => 0,
            }
        }

        fn spend_sigop_cost(self, allow_witness: bool, bad_script: bool) -> usize {
            match self {
                ScriptKind::OpTrue | ScriptKind::P2pkh | ScriptKind::P2tr => 0,
                ScriptKind::P2shMultisig => {
                    if bad_script {
                        0
                    } else {
                        8
                    }
                }
                ScriptKind::P2wpkh => 1,
                ScriptKind::P2wshMultisig | ScriptKind::P2shP2wshMultisig => {
                    if allow_witness && !bad_script { 2 } else { 0 }
                }
            }
        }

        fn expected_script_result(
            self,
            allow_witness: bool,
            bad_script: bool,
        ) -> Result<(), crate::script::ScriptError> {
            match self {
                ScriptKind::OpTrue => {
                    if bad_script {
                        Err(crate::script::ScriptError::OpReturn)
                    } else {
                        Ok(())
                    }
                }
                ScriptKind::P2pkh | ScriptKind::P2shMultisig => {
                    if bad_script {
                        Err(crate::script::ScriptError::EvalFalse)
                    } else {
                        Ok(())
                    }
                }
                ScriptKind::P2wpkh => {
                    if !allow_witness {
                        Err(crate::script::ScriptError::WitnessProgramMismatch)
                    } else if bad_script {
                        Err(crate::script::ScriptError::EvalFalse)
                    } else {
                        Ok(())
                    }
                }
                ScriptKind::P2wshMultisig | ScriptKind::P2shP2wshMultisig => {
                    if !allow_witness {
                        Err(crate::script::ScriptError::WitnessProgramWitnessEmpty)
                    } else if bad_script {
                        Err(crate::script::ScriptError::WitnessProgramMismatch)
                    } else {
                        Ok(())
                    }
                }
                ScriptKind::P2tr => {
                    if !allow_witness {
                        Err(crate::script::ScriptError::WitnessProgramWitnessEmpty)
                    } else if bad_script {
                        Err(crate::script::ScriptError::SchnorrSig)
                    } else {
                        Ok(())
                    }
                }
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum OutputScript {
        Spendable(ScriptKind),
        OpReturn,
    }

    impl OutputScript {
        fn from_selector(selector: u8) -> OutputScript {
            match selector % 8 {
                0 => OutputScript::Spendable(ScriptKind::OpTrue),
                1 => OutputScript::Spendable(ScriptKind::P2pkh),
                2 => OutputScript::Spendable(ScriptKind::P2shMultisig),
                3 => OutputScript::Spendable(ScriptKind::P2wpkh),
                4 => OutputScript::Spendable(ScriptKind::P2wshMultisig),
                5 => OutputScript::Spendable(ScriptKind::P2shP2wshMultisig),
                6 => OutputScript::Spendable(ScriptKind::P2tr),
                _ => OutputScript::OpReturn,
            }
        }

        pub(crate) fn script_pubkey(self) -> Vec<u8> {
            match self {
                OutputScript::Spendable(kind) => kind.script_pubkey(),
                OutputScript::OpReturn => vec![0x6a, 0x02, 0xaa, 0xbb],
            }
        }

        fn legacy_sigop_count(self) -> usize {
            match self {
                OutputScript::Spendable(kind) => kind.legacy_sigop_count(),
                OutputScript::OpReturn => 0,
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct PlannedOutput {
        value: crate::transaction::Amount,
        script: OutputScript,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum InputSource {
        IntraBlock { allow_double_spend: bool },
        Missing,
        Existing { allow_double_spend: bool },
    }

    impl InputSource {
        fn from_byte(byte: u8) -> InputSource {
            let allow_double_spend = byte & 0xf0 == 0xf0;
            match byte % 8 {
                0 | 4 => InputSource::IntraBlock { allow_double_spend },
                7 => InputSource::Missing,
                _ => InputSource::Existing { allow_double_spend },
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct ModelCoin {
        value: crate::transaction::Amount,
        height: std::num::NonZeroUsize,
        is_coinbase: bool,
        script_kind: ScriptKind,
    }

    type ModelCoins = std::collections::BTreeMap<crate::transaction::NonNullOutPoint, ModelCoin>;

    #[derive(Debug)]
    struct PredictedConnect {
        next_model: ModelCoins,
        spent_coinbase_count: usize,
        spent_by_kind: [usize; ScriptKind::COUNT],
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct InputPlan {
        pub(crate) outpoint: crate::transaction::NonNullOutPoint,
        pub(crate) coin_value: crate::transaction::Amount,
        pub(crate) script_kind: ScriptKind,
        pub(crate) sequence: u32,
        pub(crate) bad_script: bool,
    }

    struct PlannedTx {
        txid: bitcoin_hashes::sha256d::Hash,
        version: u32,
        inputs: Vec<InputPlan>,
        outputs: Vec<PlannedOutput>,
        legacy_sigops: usize,
    }

    struct PlannedBlock<'a> {
        coinbase_txid: bitcoin_hashes::sha256d::Hash,
        coinbase_outputs: &'a [PlannedOutput],
        coinbase_legacy_sigops: usize,
        rest: &'a [PlannedTx],
    }

    #[derive(Default)]
    struct RunStats {
        valid_spends: usize,
        mature_coinbase_spends: usize,
        valid_spends_by_kind: [usize; ScriptKind::COUNT],
        bad_signature_errors: usize,
        script_errors: usize,
        inputs_below_outputs_errors: usize,
        coinbase_amount_errors: usize,
        coinbase_amount_with_fees_errors: usize,
        sigops_too_many_errors: usize,
        non_final_sequence_errors: usize,
        premature_coinbase_errors: usize,
        missing_inputs_errors: usize,
        duplicate_txid_errors: usize,
        disconnects: usize,
    }

    impl RunStats {
        #[cfg(test)]
        fn accumulate(&mut self, other: RunStats) {
            let RunStats {
                valid_spends,
                mature_coinbase_spends,
                valid_spends_by_kind,
                bad_signature_errors,
                script_errors,
                inputs_below_outputs_errors,
                coinbase_amount_errors,
                coinbase_amount_with_fees_errors,
                sigops_too_many_errors,
                non_final_sequence_errors,
                premature_coinbase_errors,
                missing_inputs_errors,
                duplicate_txid_errors,
                disconnects,
            } = other;
            self.valid_spends += valid_spends;
            self.mature_coinbase_spends += mature_coinbase_spends;
            for (slot, count) in self
                .valid_spends_by_kind
                .iter_mut()
                .zip(valid_spends_by_kind)
            {
                *slot += count;
            }
            self.bad_signature_errors += bad_signature_errors;
            self.script_errors += script_errors;
            self.inputs_below_outputs_errors += inputs_below_outputs_errors;
            self.coinbase_amount_errors += coinbase_amount_errors;
            self.coinbase_amount_with_fees_errors += coinbase_amount_with_fees_errors;
            self.sigops_too_many_errors += sigops_too_many_errors;
            self.non_final_sequence_errors += non_final_sequence_errors;
            self.premature_coinbase_errors += premature_coinbase_errors;
            self.missing_inputs_errors += missing_inputs_errors;
            self.duplicate_txid_errors += duplicate_txid_errors;
            self.disconnects += disconnects;
        }
    }

    pub fn utxo(data: &[u8]) {
        let _ = run(data);
    }

    fn run(data: &[u8]) -> RunStats {
        let mut cursor = data;
        let network = match next_byte(&mut cursor) % 4 {
            0 => crate::chainparams::Network::Regtest,
            1 => crate::chainparams::Network::Mainnet,
            2 => crate::chainparams::Network::Testnet4,
            _ => crate::block::fuzz::op_true_signet(),
        };
        let (mut utxo, mut model_coins, mut headers, mut median_times_past) =
            initial_state(network);
        assert_model_matches(&utxo, &model_coins);
        let mut snapshots: Vec<(super::UtxoSet, ModelCoins)> = Vec::new();
        let mut tag: u32 = 0;
        let mut stats = RunStats::default();

        for _ in 0..STEPS_MAX {
            if cursor.is_empty() {
                break;
            }
            let action = next_byte(&mut cursor);
            if action.is_multiple_of(5) {
                if let Some((expected_utxo, expected_model)) = snapshots.pop() {
                    let tip = headers.pop().expect("connected tip exists");
                    median_times_past.pop().expect("connected mtp exists");
                    let prev = headers.last().expect("parent header exists");
                    utxo.disconnect_tip(super::DisconnectTip {
                        block_hash: tip.hash(),
                        prev_hash: prev.hash(),
                    });
                    assert_eq!(utxo, expected_utxo);
                    assert_eq!(utxo.height(), headers.len() - 1);
                    assert_eq!(utxo.best_block(), prev.hash());
                    model_coins = expected_model;
                    assert_model_matches(&utxo, &model_coins);
                    stats.disconnects += 1;
                }
                continue;
            }

            let height_usize = utxo.height() + 1;
            let height = std::num::NonZeroUsize::new(height_usize).expect("height is nonzero");
            let prev = *headers.last().expect("seed header exists");
            let prev_mtp = *median_times_past.last().expect("seed mtp exists");
            let time_step = u32::from(next_byte(&mut cursor)) * 64 + 1;
            let Some(block_time) = prev_mtp.checked_add(time_step) else {
                break;
            };

            let allow_witness = height_usize >= network.segwit_height();
            let existing: Vec<(crate::transaction::NonNullOutPoint, ModelCoin)> = model_coins
                .iter()
                .map(|(outpoint, coin)| (*outpoint, *coin))
                .collect();

            let tx_count = usize::from(next_byte(&mut cursor)) % (TRANSACTIONS_PER_BLOCK_MAX + 1);
            let mut rest = Vec::with_capacity(tx_count);
            let mut planned_txs = Vec::with_capacity(tx_count);
            let mut spent_in_block: std::collections::HashSet<crate::transaction::NonNullOutPoint> =
                std::collections::HashSet::new();
            let mut intra_block: Vec<(
                crate::transaction::NonNullOutPoint,
                crate::transaction::Amount,
                ScriptKind,
            )> = Vec::new();
            let mut expected_fees: i64 = 0;

            for _ in 0..tx_count {
                let version = match next_byte(&mut cursor) % 4 {
                    0 => 0,
                    1 => 1,
                    2 => 2,
                    _ => u32::MAX,
                };
                let inputs_target = if next_byte(&mut cursor).is_multiple_of(4) {
                    INPUTS_PER_TX_MAX
                } else {
                    1
                };
                let mut tx_inputs = Vec::with_capacity(inputs_target);
                let mut total_in: i64 = 0;
                for _ in 0..inputs_target {
                    let source = InputSource::from_byte(next_byte(&mut cursor));
                    let (chosen, allow_double_spend) = match source {
                        InputSource::IntraBlock { allow_double_spend } => {
                            if !intra_block.is_empty() {
                                let index = usize::from(next_byte(&mut cursor)) % intra_block.len();
                                (Some(intra_block[index]), allow_double_spend)
                            } else if !existing.is_empty() {
                                let index = usize::from(next_byte(&mut cursor)) % existing.len();
                                let (outpoint, coin) = existing[index];
                                (
                                    Some((outpoint, coin.value, coin.script_kind)),
                                    allow_double_spend,
                                )
                            } else {
                                (None, allow_double_spend)
                            }
                        }
                        InputSource::Missing => {
                            let byte = next_byte(&mut cursor);
                            let vout = u32::from(next_byte(&mut cursor) % 4);
                            let mut txid_bytes = [byte; 32];
                            txid_bytes[0] = 0xde;
                            txid_bytes[1] = 0xad;
                            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                                bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes),
                                vout,
                            );
                            if model_coins.contains_key(&outpoint)
                                || intra_block
                                    .iter()
                                    .any(|&(intra_outpoint, _, _)| intra_outpoint == outpoint)
                            {
                                (None, false)
                            } else {
                                (
                                    Some((
                                        outpoint,
                                        crate::transaction::Amount::from_satoshis(
                                            crate::transaction::COIN,
                                        )
                                        .expect("1 BTC fits in MONEY_MAX"),
                                        ScriptKind::OpTrue,
                                    )),
                                    false,
                                )
                            }
                        }
                        InputSource::Existing { allow_double_spend } => {
                            if !existing.is_empty() {
                                let index = usize::from(next_byte(&mut cursor)) % existing.len();
                                let (outpoint, coin) = existing[index];
                                (
                                    Some((outpoint, coin.value, coin.script_kind)),
                                    allow_double_spend,
                                )
                            } else {
                                (None, allow_double_spend)
                            }
                        }
                    };
                    let Some((outpoint, coin_value, script_kind)) = chosen else {
                        continue;
                    };
                    if tx_inputs
                        .iter()
                        .any(|input: &InputPlan| input.outpoint == outpoint)
                    {
                        continue;
                    }
                    if !allow_double_spend && spent_in_block.contains(&outpoint) {
                        continue;
                    }
                    let sequence_mode = next_byte(&mut cursor);
                    let sequence = match sequence_mode % 8 {
                        0 | 1 => u32::MAX,
                        2 => crate::transaction::SEQUENCE_LOCK_TIME_DISABLE_FLAG | 0xffff,
                        3 => u32::from(next_byte(&mut cursor) % 4),
                        4 => 200,
                        5 => {
                            crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG
                                | u32::from(next_byte(&mut cursor) % 4)
                        }
                        6 => 0x0001_0000 | u32::from(next_byte(&mut cursor) % 4),
                        _ => 0,
                    };
                    let bad_script = next_byte(&mut cursor).is_multiple_of(5);
                    total_in = total_in.saturating_add(coin_value.satoshis());
                    tx_inputs.push(InputPlan {
                        outpoint,
                        coin_value,
                        script_kind,
                        sequence,
                        bad_script,
                    });
                }
                if tx_inputs.is_empty() {
                    continue;
                }

                let value_mode = next_byte(&mut cursor);
                let (out_value_satoshis, fee) = match value_mode % 8 {
                    0 | 1 => (total_in, 0),
                    2..=4 => {
                        let fee = total_in.min(i64::from(next_byte(&mut cursor)) * 1_000 + 1);
                        (total_in - fee, fee)
                    }
                    5 => (0, total_in),
                    _ => {
                        let over = (total_in + 1).min(crate::transaction::MONEY_MAX);
                        (over, 0)
                    }
                };
                let out_value = crate::transaction::Amount::from_satoshis(out_value_satoshis)
                    .expect("output value fits in MONEY_MAX");
                let out_script_kind = OutputScript::from_selector(next_byte(&mut cursor));
                let mut outputs = vec![crate::transaction::TxOut {
                    value: out_value.satoshis(),
                    script_pubkey: out_script_kind.script_pubkey(),
                }];
                let mut planned_outputs = vec![PlannedOutput {
                    value: out_value,
                    script: out_script_kind,
                }];
                if next_byte(&mut cursor).is_multiple_of(4) {
                    outputs.push(crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![0x6a, 0x01, 0xaa],
                    });
                    planned_outputs.push(PlannedOutput {
                        value: crate::transaction::Amount::ZERO,
                        script: OutputScript::OpReturn,
                    });
                }

                if predicted_base_size(&tx_inputs, &outputs) == Some(64) {
                    outputs.push(crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![0x6a, 0x01, 0x00],
                    });
                    planned_outputs.push(PlannedOutput {
                        value: crate::transaction::Amount::ZERO,
                        script: OutputScript::OpReturn,
                    });
                }

                let signed_inputs: Vec<crate::transaction::TxIn> = tx_inputs
                    .iter()
                    .enumerate()
                    .map(|(index, input)| {
                        let (script_sig, witness) =
                            sign_input(version, &tx_inputs, &outputs, index, allow_witness);
                        crate::transaction::TxIn {
                            previous_output: input.outpoint.outpoint(),
                            script_sig,
                            sequence: input.sequence,
                            witness,
                        }
                    })
                    .collect();
                let predicted_size = predicted_base_size(&tx_inputs, &outputs);
                let tx = crate::transaction::Transaction::new(version, signed_inputs, outputs, 0)
                    .expect("non-empty inputs and outputs");
                if let Some(predicted) = predicted_size {
                    assert_eq!(tx.size_without_witness(), predicted);
                }
                assert_ne!(tx.size_without_witness(), 64);

                let txid = tx.txid();
                let legacy_sigops = planned_outputs
                    .iter()
                    .map(|output| output.script.legacy_sigop_count())
                    .sum();
                if tx_inputs
                    .iter()
                    .all(|input| !spent_in_block.contains(&input.outpoint))
                {
                    for input in &tx_inputs {
                        spent_in_block.insert(input.outpoint);
                    }
                    expected_fees = expected_fees.saturating_add(fee);
                    for (vout, output) in planned_outputs.iter().enumerate() {
                        if let OutputScript::Spendable(script_kind) = output.script {
                            intra_block.push((
                                crate::transaction::NonNullOutPoint::from_txid_vout(
                                    txid,
                                    u32::try_from(vout).expect("vout fits in u32"),
                                ),
                                output.value,
                                script_kind,
                            ));
                        }
                    }
                }
                planned_txs.push(PlannedTx {
                    txid,
                    version,
                    inputs: tx_inputs,
                    outputs: planned_outputs,
                    legacy_sigops,
                });
                rest.push(tx);
            }

            let subsidy = super::block_subsidy(network, height).satoshis();
            let reward_limit = subsidy
                .saturating_add(expected_fees)
                .min(crate::transaction::MONEY_MAX);
            let coinbase_mode = next_byte(&mut cursor);
            let coinbase_value_satoshis = match coinbase_mode % 6 {
                0 | 3 | 4 => reward_limit,
                1 => 0,
                2 => reward_limit / 2,
                _ => (reward_limit + 1).min(crate::transaction::MONEY_MAX),
            };
            let coinbase_value = crate::transaction::Amount::from_satoshis(coinbase_value_satoshis)
                .expect("coinbase value fits in MONEY_MAX");
            let coinbase_script_sig =
                if height < network.bip34_height() && coinbase_mode & 0x80 != 0 {
                    vec![0x51, 0x51]
                } else {
                    tag = tag.wrapping_add(1);
                    let mut script_sig = crate::block::encode_bip34_height(height)
                        .as_slice()
                        .to_vec();
                    script_sig.push(4);
                    script_sig.extend_from_slice(&tag.to_le_bytes());
                    script_sig
                };
            let coinbase_out_script = OutputScript::from_selector(next_byte(&mut cursor));
            let mut coinbase_outputs = vec![crate::transaction::TxOut {
                value: coinbase_value.satoshis(),
                script_pubkey: coinbase_out_script.script_pubkey(),
            }];
            let mut planned_coinbase_outputs = vec![PlannedOutput {
                value: coinbase_value,
                script: coinbase_out_script,
            }];
            let mut coinbase_legacy_sigops = coinbase_out_script.legacy_sigop_count();

            let sigop_pad_mode = next_byte(&mut cursor);
            let rest_legacy_sigops: usize = planned_txs.iter().map(|tx| tx.legacy_sigops).sum();
            let target_legacy_sigops = match sigop_pad_mode % 8 {
                7 => Some(LEGACY_SIGOPS_MAX),
                6 => Some(LEGACY_SIGOPS_MAX - 1),
                _ => None,
            };
            if let Some(target) = target_legacy_sigops {
                let used = coinbase_legacy_sigops + rest_legacy_sigops;
                if let Some(needed) = target.checked_sub(used)
                    && needed > 0
                {
                    let multisigs = needed / crate::script::MULTISIG_PUBKEYS_COUNT_MAX;
                    let singles = needed % crate::script::MULTISIG_PUBKEYS_COUNT_MAX;
                    let mut pad = Vec::with_capacity(1 + multisigs + singles);
                    pad.push(crate::script::OP_RETURN);
                    pad.resize(1 + multisigs, crate::script::OP_CHECKMULTISIG);
                    pad.resize(1 + multisigs + singles, crate::script::OP_CHECKSIG);
                    coinbase_outputs.push(crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: pad,
                    });
                    planned_coinbase_outputs.push(PlannedOutput {
                        value: crate::transaction::Amount::ZERO,
                        script: OutputScript::OpReturn,
                    });
                    coinbase_legacy_sigops += needed;
                }
            }

            let has_witness = rest
                .iter()
                .any(crate::transaction::Transaction::has_witness);
            let needs_commitment = has_witness || network.signet_challenge().is_some();
            let coinbase_witness = if needs_commitment && allow_witness {
                let reserved = [0; 32];
                let wtxids = std::iter::once([0; 32])
                    .chain(rest.iter().map(|tx| tx.wtxid().to_byte_array()))
                    .collect();
                let witness_root = crate::merkle::root(wtxids).hash;
                let commitment =
                    bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved].as_flattened());
                let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
                script.extend_from_slice(commitment.as_byte_array());
                coinbase_outputs.push(crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: script,
                });
                planned_coinbase_outputs.push(PlannedOutput {
                    value: crate::transaction::Amount::ZERO,
                    script: OutputScript::OpReturn,
                });
                encode_witness(&[&reserved])
            } else {
                crate::transaction::Witness::default()
            };
            let coinbase = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig: coinbase_script_sig,
                    sequence: u32::MAX,
                    witness: coinbase_witness,
                }],
                coinbase_outputs,
                0,
            )
            .expect("valid coinbase");
            assert_ne!(coinbase.size_without_witness(), 64);

            let coinbase_txid = coinbase.txid();
            let txids = std::iter::once(coinbase_txid.to_byte_array())
                .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
                .collect();
            let merkle_root = crate::merkle::root(txids).hash;
            let header = crate::block::BlockHeader {
                version: 4,
                prev: prev.hash(),
                merkle_root,
                time: block_time,
                bits: network.genesis().bits,
                nonce: tag,
            };
            let block = crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            };
            let position =
                crate::chain::BlockPosition::new(network, height, header.hash(), prev_mtp);
            let checked = match crate::block::PositionedBlock::new(block, position.position())
                .expect("matching header and time")
                .check()
            {
                Ok(checked) => checked,
                Err(crate::block::CheckError::Mutated(
                    crate::block::MutationError::DuplicateTransactions,
                )) => continue,
                Err(error) => panic!("unexpected block check failure: {error:?}"),
            };
            let checked_block = crate::block::CheckedBlock::from_checked(position, checked)
                .expect("matching position");
            assert_eq!(
                checked_block.coinbase().legacy_sigop_count(),
                coinbase_legacy_sigops
            );
            for (checked_tx, planned_tx) in checked_block.rest().iter().zip(&planned_txs) {
                assert_eq!(checked_tx.legacy_sigop_count(), planned_tx.legacy_sigops);
            }

            let planned_block = PlannedBlock {
                coinbase_txid,
                coinbase_outputs: &planned_coinbase_outputs,
                coinbase_legacy_sigops,
                rest: &planned_txs,
            };
            let expected =
                predict_connect(position, &median_times_past, &model_coins, &planned_block);
            let before = utxo.clone();
            let actual = utxo.connect_block(&checked_block, |h| median_times_past[h]);
            match (actual, expected) {
                (Err(actual_error), Err((expected_error, block_fees))) => {
                    assert_eq!(actual_error, expected_error);
                    assert_eq!(utxo, before);
                    match actual_error {
                        super::ConnectError::DuplicateTxId => stats.duplicate_txid_errors += 1,
                        super::ConnectError::MissingInputs => stats.missing_inputs_errors += 1,
                        super::ConnectError::PrematureCoinbaseSpend => {
                            stats.premature_coinbase_errors += 1;
                        }
                        super::ConnectError::InputsBelowOutputs => {
                            stats.inputs_below_outputs_errors += 1;
                        }
                        super::ConnectError::NonFinalSequence => {
                            stats.non_final_sequence_errors += 1;
                        }
                        super::ConnectError::SigOpsTooMany => stats.sigops_too_many_errors += 1,
                        super::ConnectError::CoinbaseAmount => {
                            stats.coinbase_amount_errors += 1;
                            if block_fees > crate::transaction::Amount::ZERO {
                                stats.coinbase_amount_with_fees_errors += 1;
                            }
                        }
                        super::ConnectError::Script(script_error) => {
                            stats.script_errors += 1;
                            if matches!(
                                script_error,
                                crate::script::ScriptError::EvalFalse
                                    | crate::script::ScriptError::SchnorrSig
                            ) {
                                stats.bad_signature_errors += 1;
                            }
                        }
                        super::ConnectError::OutNumOverflow => {
                            panic!("fuzz never approaches the 40-bit OutNum limit");
                        }
                        super::ConnectError::Storage(_) => {
                            panic!("in-memory connect_block never returns Storage");
                        }
                    }
                }
                (Ok(connected), Ok(predicted)) => {
                    assert_eq!(connected.height(), height);
                    assert_eq!(connected.hash(), header.hash());
                    assert_eq!(utxo.height(), height_usize);
                    assert_eq!(utxo.best_block(), header.hash());
                    assert_model_matches(&utxo, &predicted.next_model);
                    assert_eq!(
                        utxo.next_out_num(),
                        before.next_out_num() + u64::from(checked_block.outputs_count())
                    );
                    let mut seen_out_nums = std::collections::HashSet::new();
                    let live_coins = utxo.nursery_live_coins();
                    let bitset = utxo
                        .spent_bitset()
                        .expect("fuzz utxo tracks the spent bitset");
                    let ranges = utxo
                        .nursery_out_ranges()
                        .expect("fuzz utxo uses NurseryOnly");
                    for (_, coin) in &live_coins {
                        assert!(coin.out_num().get() < utxo.next_out_num());
                        assert!(!bitset.is_spent(coin.out_num().get()));
                        assert!(seen_out_nums.insert(coin.out_num()));
                    }
                    assert_eq!(bitset.len(), utxo.next_out_num());
                    assert_eq!(
                        bitset.unspent_count(),
                        u64::try_from(live_coins.len()).expect("usize fits in u64")
                    );
                    let hints = crate::swiftsync::Hintsfile::from_spent_bitset(bitset, &ranges)
                        .expect("fuzz hintsfile builds");
                    let mut hints_bytes = Vec::new();
                    hints.encode(&mut hints_bytes);
                    assert_eq!(
                        crate::swiftsync::Hintsfile::decode(&hints_bytes),
                        Ok(hints.clone())
                    );
                    let mut hinted_out_nums = std::collections::HashSet::new();
                    for (index, range) in ranges.iter().enumerate() {
                        let block_height = std::num::NonZeroU32::new(
                            u32::try_from(index + 1).expect("fuzz height fits in u32"),
                        )
                        .expect("nonzero height");
                        for offset in hints
                            .block_hints(block_height)
                            .expect("block hints present")
                            .iter()
                        {
                            let out_num =
                                crate::utxo_forest::OutNum::new(range.first_out_num() + offset)
                                    .expect("hinted out_num fits");
                            assert!(hinted_out_nums.insert(out_num));
                        }
                    }
                    assert_eq!(hinted_out_nums, seen_out_nums);
                    let encoded_undo = utxo.encode_tip_undo();
                    let decoded = super::decode_block_disconnect(&checked_block, &encoded_undo)
                        .expect("the tip undo decodes");
                    assert!(
                        decoded
                            .spent
                            .iter()
                            .all(|&(outpoint, ref coin)| before.coin_out_num(outpoint)
                                == Some(coin.out_num()))
                    );
                    let undo_v2 = crate::undo::test_support::encode_undo_v2(
                        header.hash(),
                        &decoded.spent,
                        &decoded.overwritten,
                    );
                    let decoded_v2 = super::decode_block_disconnect(&checked_block, &undo_v2)
                        .expect("the same undo decodes in format 2");
                    assert_eq!(decoded_v2.created, decoded.created);
                    assert_eq!(decoded_v2.spent, decoded.spent);
                    assert_eq!(decoded_v2.overwritten, decoded.overwritten);
                    let mut roundtrip = utxo.clone();
                    roundtrip.disconnect_tip(super::DisconnectTip {
                        block_hash: header.hash(),
                        prev_hash: prev.hash(),
                    });
                    assert_eq!(roundtrip, before);
                    let total: i64 = live_coins
                        .iter()
                        .map(|(_, coin)| coin.value().satoshis())
                        .sum();
                    assert!(total >= 0);
                    assert!(total < crate::transaction::MONEY_MAX);
                    stats.valid_spends += planned_txs.len();
                    stats.mature_coinbase_spends += predicted.spent_coinbase_count;
                    for (slot, count) in stats
                        .valid_spends_by_kind
                        .iter_mut()
                        .zip(predicted.spent_by_kind)
                    {
                        *slot += count;
                    }
                    snapshots.push((before, model_coins));
                    model_coins = predicted.next_model;
                    headers.push(header);
                    median_times_past.push(median_time_past(&headers));
                }
                (actual, expected) => {
                    panic!("connect_block mismatch: actual={actual:?} expected={expected:?}");
                }
            }
        }
        stats
    }

    fn initial_state(
        network: crate::chainparams::Network,
    ) -> (
        super::UtxoSet,
        ModelCoins,
        Vec<crate::block::BlockHeader>,
        Vec<u32>,
    ) {
        let genesis = network.genesis();
        let mut headers = Vec::with_capacity(super::COINBASE_MATURITY_BLOCKS + 1);
        let mut median_times_past = Vec::with_capacity(super::COINBASE_MATURITY_BLOCKS + 1);
        headers.push(genesis);
        median_times_past.push(genesis.time);
        for height in 1..=super::COINBASE_MATURITY_BLOCKS {
            let prev = *headers.last().expect("prev header exists");
            let step = u32::try_from(height).expect("seed height fits in u32");
            let header = crate::block::BlockHeader {
                version: 4,
                prev: prev.hash(),
                merkle_root: [0; 32],
                time: genesis.time + step * 600,
                bits: genesis.bits,
                nonce: step,
            };
            headers.push(header);
            median_times_past.push(median_time_past(&headers));
        }

        let mut next_out_num: u64 = 0;
        let mut seed_created_per_block: [Vec<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )>; 2] = [Vec::new(), Vec::new()];
        let mut model_coins = std::collections::BTreeMap::new();
        let mut insert_seed = |tag_byte: u8,
                               height: std::num::NonZeroUsize,
                               is_coinbase: bool,
                               value: crate::transaction::Amount,
                               script_kind: ScriptKind| {
            let out_num =
                crate::utxo_forest::OutNum::new(next_out_num).expect("seed out_num fits in OutNum");
            next_out_num += 1;
            let mut txid_bytes = [0u8; 32];
            txid_bytes[0] = 0xe1;
            txid_bytes[31] = tag_byte;
            let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, 0);
            let output = crate::transaction::SpendableOutput::new(
                value,
                crate::transaction::SpendableScript::new(script_kind.script_pubkey())
                    .expect("valid seed script"),
            );
            let coin = crate::utxo_forest::ForestCoin::from_output(
                output,
                std::num::NonZeroU32::try_from(height).expect("seed height fits in u32"),
                is_coinbase,
                out_num,
            );
            seed_created_per_block[height.get() - 1].push((outpoint, coin));
            assert!(
                model_coins
                    .insert(
                        outpoint,
                        ModelCoin {
                            value,
                            height,
                            is_coinbase,
                            script_kind,
                        },
                    )
                    .is_none()
            );
        };

        let height_one = std::num::NonZeroUsize::MIN;
        let height_two = std::num::NonZeroUsize::new(2).expect("2 is nonzero");
        let seed_coinbase_value =
            crate::transaction::Amount::from_satoshis(50 * crate::transaction::COIN)
                .expect("50 BTC fits in MONEY_MAX");
        let seed_regular_value =
            crate::transaction::Amount::from_satoshis(10 * crate::transaction::COIN)
                .expect("10 BTC fits in MONEY_MAX");

        insert_seed(
            0xa0,
            height_one,
            true,
            seed_coinbase_value,
            ScriptKind::OpTrue,
        );
        for (index, kind) in ScriptKind::ALL.into_iter().enumerate() {
            let tag_byte = 0xb0 + u8::try_from(index).expect("script kind index fits in u8");
            insert_seed(tag_byte, height_one, false, seed_regular_value, kind);
        }
        insert_seed(
            0xa1,
            height_two,
            true,
            seed_coinbase_value,
            ScriptKind::OpTrue,
        );
        let height_one_out_count = u32::try_from(seed_created_per_block[0].len())
            .ok()
            .and_then(std::num::NonZeroU32::new)
            .expect("height one seed count is nonzero u32");
        let height_two_out_count = u32::try_from(seed_created_per_block[1].len())
            .ok()
            .and_then(std::num::NonZeroU32::new)
            .expect("height two seed count is nonzero u32");
        assert_eq!(
            u64::from(height_one_out_count.get()) + u64::from(height_two_out_count.get()),
            next_out_num
        );

        let mut nursery = crate::utxo_forest::Nursery::new(
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET.get(),
        );
        let mut undo = Vec::with_capacity(super::COINBASE_MATURITY_BLOCKS);
        let mut spent_bitset = crate::swiftsync::SpentBitset::new();
        let mut cur_out_num: u64 = 0;
        for height in 1..=super::COINBASE_MATURITY_BLOCKS {
            let prev_hash = headers[height - 1].hash();
            let block_hash = headers[height].hash();
            let (created_pairs, out_count) = if height == 1 {
                (
                    std::mem::take(&mut seed_created_per_block[0]),
                    height_one_out_count,
                )
            } else if height == 2 {
                (
                    std::mem::take(&mut seed_created_per_block[1]),
                    height_two_out_count,
                )
            } else {
                (Vec::new(), std::num::NonZeroU32::MIN)
            };
            let out_range = crate::swiftsync::BlockOutRange::new(cur_out_num, out_count)
                .expect("seed out range fits");
            cur_out_num = out_range.end_out_num();
            spent_bitset.connect_block(
                out_range,
                created_pairs.iter().map(|(_, coin)| coin.out_num()),
                std::iter::empty(),
            );
            let mut created_keys: Vec<_> = created_pairs
                .iter()
                .map(|(outpoint, _)| *outpoint)
                .collect();
            created_keys.sort_unstable();
            let nursery_undo = nursery.apply_block(crate::utxo_forest::BlockChanges {
                created: created_pairs,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
            undo.push(super::BlockUndo {
                block_hash,
                prev_hash,
                out_range,
                nursery_undo,
                created: created_keys,
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        }
        next_out_num = cur_out_num;

        let utxo = super::UtxoSet {
            network,
            height: super::COINBASE_MATURITY_BLOCKS,
            best_block: headers[super::COINBASE_MATURITY_BLOCKS].hash(),
            coins_count: u64::try_from(model_coins.len()).expect("model coins count fits"),
            next_out_num,
            counters: super::UtxoForestCounters::default(),
            spent_bitset: Some(spent_bitset),
            backend: super::CoinBackend::NurseryOnly { nursery, undo },
        };
        assert_eq!(utxo.height(), super::COINBASE_MATURITY_BLOCKS);
        assert_eq!(headers.len(), utxo.height() + 1);
        assert_eq!(median_times_past.len(), headers.len());
        (utxo, model_coins, headers, median_times_past)
    }

    fn assert_model_matches(utxo: &super::UtxoSet, model_coins: &ModelCoins) {
        assert_eq!(utxo.coins_count() as usize, model_coins.len());
        for (outpoint, expected) in model_coins {
            let actual = utxo
                .nursery_coin(*outpoint)
                .expect("model coin exists in utxo");
            assert_eq!(actual.value(), expected.value);
            assert_eq!(actual.height().get() as usize, expected.height.get());
            assert_eq!(actual.is_coinbase(), expected.is_coinbase);
            assert_eq!(
                actual.script_pubkey().as_slice(),
                expected.script_kind.script_pubkey().as_slice()
            );
        }
    }

    fn predict_connect(
        position: crate::chain::BlockPosition,
        median_times_past: &[u32],
        model_coins: &ModelCoins,
        planned_block: &PlannedBlock<'_>,
    ) -> Result<PredictedConnect, (super::ConnectError, crate::transaction::Amount)> {
        let network = position.network();
        let height_nonzero = position.height();
        let height = height_nonzero.get();
        assert!(height <= median_times_past.len());
        assert_eq!(
            median_times_past[height - 1],
            position.prev_median_time_past()
        );
        assert!(!planned_block.coinbase_outputs.is_empty());

        let bip30_repeat = crate::chainparams::is_bip30_repeat(position);
        if !bip30_repeat
            && has_unspent_model_output(
                model_coins,
                planned_block.coinbase_txid,
                planned_block.coinbase_outputs.len(),
            )
        {
            return Err((
                super::ConnectError::DuplicateTxId,
                crate::transaction::Amount::ZERO,
            ));
        }
        for tx in planned_block.rest {
            if has_unspent_model_output(model_coins, tx.txid, tx.outputs.len()) {
                return Err((
                    super::ConnectError::DuplicateTxId,
                    crate::transaction::Amount::ZERO,
                ));
            }
        }

        let mut overlay = model_coins.clone();
        for (vout, output) in planned_block.coinbase_outputs.iter().enumerate() {
            let OutputScript::Spendable(script_kind) = output.script else {
                continue;
            };
            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                planned_block.coinbase_txid,
                u32::try_from(vout).expect("vout fits in u32"),
            );
            overlay.insert(
                outpoint,
                ModelCoin {
                    value: output.value,
                    height: height_nonzero,
                    is_coinbase: true,
                    script_kind,
                },
            );
        }

        let allow_witness = height >= network.segwit_height();
        let enforce_bip68 = height_nonzero >= network.csv_height();
        let prev_mtp = u64::from(position.prev_median_time_past());
        let mut sigops_cost = planned_block
            .coinbase_legacy_sigops
            .saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR);
        let mut fees = crate::transaction::Amount::ZERO;
        let mut spent_coinbase_count: usize = 0;
        let mut spent_by_kind = [0usize; ScriptKind::COUNT];
        let mut first_script_error = None;

        for tx in planned_block.rest {
            let mut resolved = Vec::with_capacity(tx.inputs.len());
            for input in &tx.inputs {
                let Some(&coin) = overlay.get(&input.outpoint) else {
                    return Err((super::ConnectError::MissingInputs, fees));
                };
                resolved.push((input, coin));
            }

            let mut value_in = crate::transaction::Amount::ZERO;
            for &(_, coin) in &resolved {
                assert!(coin.height <= height_nonzero);
                if coin.is_coinbase && height - coin.height.get() < super::COINBASE_MATURITY_BLOCKS
                {
                    return Err((super::ConnectError::PrematureCoinbaseSpend, fees));
                }
                value_in = value_in
                    .checked_add(coin.value)
                    .expect("value_in fits in MONEY_MAX");
            }

            let mut value_out = crate::transaction::Amount::ZERO;
            for output in &tx.outputs {
                value_out = value_out
                    .checked_add(output.value)
                    .expect("value_out fits in MONEY_MAX");
            }
            let Some(tx_fee) = value_in.checked_sub(value_out) else {
                return Err((super::ConnectError::InputsBelowOutputs, fees));
            };
            fees = fees.checked_add(tx_fee).expect("fees fit in MONEY_MAX");

            if enforce_bip68 && tx.version >= 2 {
                for &(input, coin) in &resolved {
                    if input.sequence & crate::transaction::SEQUENCE_LOCK_TIME_DISABLE_FLAG != 0 {
                        continue;
                    }
                    let masked = input.sequence & 0xffff;
                    if input.sequence & crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG == 0 {
                        let required_blocks =
                            usize::try_from(masked).expect("sequence blocks fit in usize");
                        if height - coin.height.get() < required_blocks {
                            return Err((super::ConnectError::NonFinalSequence, fees));
                        }
                    } else {
                        let required_seconds = u64::from(masked) * 512;
                        let coin_mtp = u64::from(median_times_past[coin.height.get() - 1]);
                        if prev_mtp < coin_mtp + required_seconds {
                            return Err((super::ConnectError::NonFinalSequence, fees));
                        }
                    }
                }
            }

            sigops_cost = sigops_cost.saturating_add(
                tx.legacy_sigops
                    .saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR),
            );
            for &(input, coin) in &resolved {
                sigops_cost = sigops_cost.saturating_add(
                    coin.script_kind
                        .spend_sigop_cost(allow_witness, input.bad_script),
                );
            }
            if sigops_cost > crate::block::SIGOPS_COST_MAX {
                return Err((super::ConnectError::SigOpsTooMany, fees));
            }

            for &(input, coin) in &resolved {
                if first_script_error.is_none()
                    && let Err(script_error) = coin
                        .script_kind
                        .expected_script_result(allow_witness, input.bad_script)
                {
                    first_script_error = Some(script_error);
                }
            }

            for &(input, coin) in &resolved {
                let removed = overlay.remove(&input.outpoint);
                assert!(removed.is_some());
                if coin.is_coinbase {
                    spent_coinbase_count += 1;
                }
                spent_by_kind[coin.script_kind.index()] += 1;
            }
            for (vout, output) in tx.outputs.iter().enumerate() {
                let OutputScript::Spendable(script_kind) = output.script else {
                    continue;
                };
                let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                    tx.txid,
                    u32::try_from(vout).expect("vout fits in u32"),
                );
                overlay.insert(
                    outpoint,
                    ModelCoin {
                        value: output.value,
                        height: height_nonzero,
                        is_coinbase: false,
                        script_kind,
                    },
                );
            }
        }

        let mut coinbase_value_out = crate::transaction::Amount::ZERO;
        for output in planned_block.coinbase_outputs {
            coinbase_value_out = coinbase_value_out
                .checked_add(output.value)
                .expect("coinbase_value_out fits in MONEY_MAX");
        }
        let subsidy = super::block_subsidy(network, height_nonzero);
        let reward_limit = subsidy
            .checked_add(fees)
            .expect("reward limit fits in MONEY_MAX");
        if coinbase_value_out > reward_limit {
            return Err((super::ConnectError::CoinbaseAmount, fees));
        }
        if let Some(script_error) = first_script_error {
            return Err((super::ConnectError::Script(script_error), fees));
        }

        Ok(PredictedConnect {
            next_model: overlay,
            spent_coinbase_count,
            spent_by_kind,
        })
    }

    fn has_unspent_model_output(
        model_coins: &ModelCoins,
        txid: bitcoin_hashes::sha256d::Hash,
        outputs_count: usize,
    ) -> bool {
        assert!(outputs_count <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        (0..outputs_count).any(|index| {
            let vout = u32::try_from(index).expect("vout fits in u32");
            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
            model_coins.contains_key(&outpoint)
        })
    }

    fn predicted_base_size(
        inputs: &[InputPlan],
        outputs: &[crate::transaction::TxOut],
    ) -> Option<usize> {
        assert!(!inputs.is_empty());
        assert!(!outputs.is_empty());
        let mut size = size_of::<u32>()
            + crate::serialize::compact_size_length(inputs.len())
            + crate::serialize::compact_size_length(outputs.len())
            + size_of::<u32>();
        for input in inputs {
            let script_sig_len = match input.script_kind {
                ScriptKind::OpTrue => usize::from(input.bad_script),
                ScriptKind::P2pkh => return None,
                ScriptKind::P2shMultisig => {
                    if input.bad_script {
                        2
                    } else {
                        1 + WITNESS_SCRIPT.len()
                    }
                }
                ScriptKind::P2wpkh | ScriptKind::P2wshMultisig | ScriptKind::P2tr => 0,
                ScriptKind::P2shP2wshMultisig => 35,
            };
            size += 36
                + crate::serialize::compact_size_length(script_sig_len)
                + script_sig_len
                + size_of::<u32>();
        }
        for output in outputs {
            size += size_of::<i64>()
                + crate::serialize::compact_size_length(output.script_pubkey.len())
                + output.script_pubkey.len();
        }
        Some(size)
    }

    pub(crate) fn sign_input(
        version: u32,
        inputs: &[InputPlan],
        outputs: &[crate::transaction::TxOut],
        index: usize,
        allow_witness: bool,
    ) -> (Vec<u8>, crate::transaction::Witness) {
        assert!(index < inputs.len());
        assert!(!outputs.is_empty());
        let keys = keys();
        let input = inputs[index];
        match input.script_kind {
            ScriptKind::OpTrue => {
                let script_sig = if input.bad_script {
                    vec![crate::script::OP_RETURN]
                } else {
                    Vec::new()
                };
                (script_sig, crate::transaction::Witness::default())
            }
            ScriptKind::P2pkh => {
                let script_code = ScriptKind::P2pkh.script_pubkey();
                let mut digest = legacy_sighash_all(version, inputs, outputs, index, &script_code);
                if input.bad_script {
                    digest[0] ^= 0x01;
                }
                let mut signature =
                    secp256k1::ecdsa::sign(secp256k1::Message::from_digest(digest), &keys.secret)
                        .serialize_der()
                        .to_vec();
                signature.push(0x01);
                let mut script_sig = push(&signature);
                script_sig.extend_from_slice(&push(&keys.public_key));
                (script_sig, crate::transaction::Witness::default())
            }
            ScriptKind::P2shMultisig => {
                let redeem = if input.bad_script {
                    push(&[0x00])
                } else {
                    push(&WITNESS_SCRIPT)
                };
                (redeem, crate::transaction::Witness::default())
            }
            ScriptKind::P2wpkh => {
                if !allow_witness {
                    return (Vec::new(), crate::transaction::Witness::default());
                }
                let script_code = ScriptKind::P2pkh.script_pubkey();
                let mut digest =
                    segwit_v0_sighash_all(version, inputs, outputs, index, &script_code);
                if input.bad_script {
                    digest[0] ^= 0x01;
                }
                let mut signature =
                    secp256k1::ecdsa::sign(secp256k1::Message::from_digest(digest), &keys.secret)
                        .serialize_der()
                        .to_vec();
                signature.push(0x01);
                (Vec::new(), encode_witness(&[&signature, &keys.public_key]))
            }
            ScriptKind::P2wshMultisig => {
                let witness = if !allow_witness {
                    crate::transaction::Witness::default()
                } else if input.bad_script {
                    encode_witness(&[&[0x00]])
                } else {
                    encode_witness(&[&WITNESS_SCRIPT])
                };
                (Vec::new(), witness)
            }
            ScriptKind::P2shP2wshMultisig => {
                let script_sig = push(&p2wsh(&WITNESS_SCRIPT));
                let witness = if !allow_witness {
                    crate::transaction::Witness::default()
                } else if input.bad_script {
                    encode_witness(&[&[0x00]])
                } else {
                    encode_witness(&[&WITNESS_SCRIPT])
                };
                (script_sig, witness)
            }
            ScriptKind::P2tr => {
                if !allow_witness {
                    return (Vec::new(), crate::transaction::Witness::default());
                }
                let digest = taproot_keypath_sighash_default(version, inputs, outputs, index);
                let mut signature =
                    secp256k1::schnorr::sign_no_aux_rand(&digest, &keys.taproot_keypair)
                        .to_byte_array();
                if input.bad_script {
                    signature[0] ^= 0x01;
                }
                (Vec::new(), encode_witness(&[&signature]))
            }
        }
    }

    fn legacy_sighash_all(
        version: u32,
        inputs: &[InputPlan],
        outputs: &[crate::transaction::TxOut],
        index: usize,
        script_code: &[u8],
    ) -> [u8; 32] {
        assert!(index < inputs.len());
        assert!(!outputs.is_empty());
        assert!(!script_code.is_empty());
        let mut bytes = Vec::new();
        version.encode(&mut bytes);
        crate::serialize::write_compact_size(&mut bytes, inputs.len());
        for (position, input) in inputs.iter().enumerate() {
            input.outpoint.encode(&mut bytes);
            if position == index {
                crate::serialize::write_string(&mut bytes, script_code);
            } else {
                crate::serialize::write_compact_size(&mut bytes, 0);
            }
            input.sequence.encode(&mut bytes);
        }
        crate::serialize::write_compact_size(&mut bytes, outputs.len());
        for output in outputs {
            output.encode(&mut bytes);
        }
        0u32.encode(&mut bytes);
        1u32.encode(&mut bytes);
        bitcoin_hashes::sha256d::Hash::hash(&bytes).to_byte_array()
    }

    fn segwit_v0_sighash_all(
        version: u32,
        inputs: &[InputPlan],
        outputs: &[crate::transaction::TxOut],
        index: usize,
        script_code: &[u8],
    ) -> [u8; 32] {
        assert!(index < inputs.len());
        assert!(!outputs.is_empty());
        assert!(!script_code.is_empty());
        let mut prevouts = Vec::new();
        let mut sequences = Vec::new();
        for input in inputs {
            input.outpoint.encode(&mut prevouts);
            input.sequence.encode(&mut sequences);
        }
        let mut encoded_outputs = Vec::new();
        for output in outputs {
            output.encode(&mut encoded_outputs);
        }
        let hash_prevouts = bitcoin_hashes::sha256d::Hash::hash(&prevouts).to_byte_array();
        let hash_sequence = bitcoin_hashes::sha256d::Hash::hash(&sequences).to_byte_array();
        let hash_outputs = bitcoin_hashes::sha256d::Hash::hash(&encoded_outputs).to_byte_array();
        let input = &inputs[index];
        let mut bytes = Vec::new();
        version.encode(&mut bytes);
        bytes.extend_from_slice(&hash_prevouts);
        bytes.extend_from_slice(&hash_sequence);
        input.outpoint.encode(&mut bytes);
        crate::serialize::write_string(&mut bytes, script_code);
        input.coin_value.encode(&mut bytes);
        input.sequence.encode(&mut bytes);
        bytes.extend_from_slice(&hash_outputs);
        0u32.encode(&mut bytes);
        1u32.encode(&mut bytes);
        bitcoin_hashes::sha256d::Hash::hash(&bytes).to_byte_array()
    }

    fn taproot_keypath_sighash_default(
        version: u32,
        inputs: &[InputPlan],
        outputs: &[crate::transaction::TxOut],
        index: usize,
    ) -> [u8; 32] {
        assert!(index < inputs.len());
        assert!(!outputs.is_empty());
        let mut prevouts = Vec::new();
        let mut amounts = Vec::new();
        let mut script_pubkeys = Vec::new();
        let mut sequences = Vec::new();
        for input in inputs {
            input.outpoint.encode(&mut prevouts);
            input.coin_value.encode(&mut amounts);
            crate::serialize::write_string(&mut script_pubkeys, &input.script_kind.script_pubkey());
            input.sequence.encode(&mut sequences);
        }
        let mut encoded_outputs = Vec::new();
        for output in outputs {
            output.encode(&mut encoded_outputs);
        }
        let tag_hash = bitcoin_hashes::sha256::Hash::hash(b"TapSighash").to_byte_array();
        let mut engine = bitcoin_hashes::sha256::HashEngine::new();
        engine.input(&tag_hash);
        engine.input(&tag_hash);
        engine.input(&[0x00, 0x00]);
        engine.input(&version.to_le_bytes());
        engine.input(&0u32.to_le_bytes());
        engine.input(&bitcoin_hashes::sha256::Hash::hash(&prevouts).to_byte_array());
        engine.input(&bitcoin_hashes::sha256::Hash::hash(&amounts).to_byte_array());
        engine.input(&bitcoin_hashes::sha256::Hash::hash(&script_pubkeys).to_byte_array());
        engine.input(&bitcoin_hashes::sha256::Hash::hash(&sequences).to_byte_array());
        engine.input(&bitcoin_hashes::sha256::Hash::hash(&encoded_outputs).to_byte_array());
        engine.input(&[0x00]);
        let input_index = u32::try_from(index).expect("input index fits in u32");
        engine.input(&input_index.to_le_bytes());
        bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
    }

    pub(crate) fn encode_witness(items: &[&[u8]]) -> crate::transaction::Witness {
        let mut raw = Vec::new();
        crate::serialize::write_compact_size(&mut raw, items.len());
        for item in items {
            crate::serialize::write_string(&mut raw, item);
        }
        crate::transaction::Witness::decode(&mut raw.as_slice()).expect("valid witness")
    }

    fn next_byte(cursor: &mut &[u8]) -> u8 {
        match cursor.split_first() {
            Some((byte, rest)) => {
                *cursor = rest;
                *byte
            }
            None => 0,
        }
    }

    pub(crate) fn median_time_past(headers: &[crate::block::BlockHeader]) -> u32 {
        assert!(!headers.is_empty());
        let start = headers.len().saturating_sub(11);
        let mut times: Vec<u32> = headers[start..].iter().map(|header| header.time).collect();
        times.sort_unstable();
        times[times.len() / 2]
    }

    fn p2sh(redeem: &[u8]) -> Vec<u8> {
        let mut script = vec![0xa9, 20];
        script.extend_from_slice(&bitcoin_hashes::hash160::Hash::hash(redeem).to_byte_array());
        script.push(0x87);
        assert_eq!(script.len(), 23);
        script
    }

    fn p2wsh(witness_script: &[u8]) -> Vec<u8> {
        let mut script = vec![0x00, 32];
        script
            .extend_from_slice(&bitcoin_hashes::sha256::Hash::hash(witness_script).to_byte_array());
        assert_eq!(script.len(), 34);
        script
    }

    fn push(data: &[u8]) -> Vec<u8> {
        assert!(!data.is_empty());
        assert!(data.len() < usize::from(crate::script::OP_PUSHDATA1));
        let mut script = vec![u8::try_from(data.len()).expect("push fits in one byte")];
        script.extend_from_slice(data);
        assert_eq!(script.len(), data.len() + 1);
        script
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn corpus_seeds_reach_valid_spends_and_every_error_class() {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/utxo");
            let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            assert!(!entries.is_empty());

            let mut total = super::RunStats::default();
            for path in entries {
                let data = std::fs::read(&path).unwrap();
                total.accumulate(super::run(&data));
            }

            assert!(total.valid_spends > 0);
            assert!(total.mature_coinbase_spends > 0);
            for (index, count) in total.valid_spends_by_kind.into_iter().enumerate() {
                assert!(count > 0, "script kind {index} never spent validly");
            }
            assert!(total.bad_signature_errors >= 3);
            assert!(total.script_errors >= 6);
            assert!(total.inputs_below_outputs_errors > 0);
            assert!(total.coinbase_amount_errors > 0);
            assert!(total.coinbase_amount_with_fees_errors > 0);
            assert!(total.sigops_too_many_errors > 0);
            assert!(total.non_final_sequence_errors > 0);
            assert!(total.premature_coinbase_errors > 0);
            assert!(total.missing_inputs_errors > 0);
            assert!(total.duplicate_txid_errors > 0);
            assert!(total.disconnects > 0);
        }

        #[test]
        fn intra_block_double_spend_is_reachable_and_matches_model() {
            let data = [
                0x00, 0x01, 0x01, 0x02, 0x02, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x01,
                0x01, 0xf1, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            ];
            let stats = super::run(&data);
            assert_eq!(stats.missing_inputs_errors, 1);
            assert_eq!(stats.valid_spends, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Decode;

    #[test]
    fn a_stoppable_reader_reads_until_the_stop() {
        use crate::storage::{SectorReader, Storage};
        let mut sector = crate::storage::Sector::ZERO;
        sector.as_bytes_mut().fill(7);
        let mut storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let file = crate::storage::FileId::UtxoGrid;
        storage.write_sectors(file, 0, &[sector]).unwrap();
        let reader = super::StoppableReader {
            reader: storage.sector_reader(file).unwrap(),
            stop: Default::default(),
        };
        let mut out = [crate::storage::Sector::ZERO];
        reader.read_sectors(0, &mut out).unwrap();
        assert_eq!(out, [sector]);

        reader
            .stop
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut out = [crate::storage::Sector::ZERO];
        let error = reader.read_sectors(0, &mut out).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
        assert_eq!(out, [crate::storage::Sector::ZERO]);
    }

    fn nonzero(value: usize) -> std::num::NonZeroUsize {
        std::num::NonZeroUsize::new(value).unwrap()
    }

    fn witness_from(items: &[&[u8]]) -> crate::transaction::Witness {
        let mut bytes = Vec::new();
        crate::serialize::write_compact_size(&mut bytes, items.len());
        for item in items {
            crate::serialize::write_string(&mut bytes, item);
        }
        crate::transaction::Witness::decode(&mut bytes.as_slice()).unwrap()
    }

    fn p2sh_script() -> Vec<u8> {
        let mut script = vec![0xa9, 20];
        script.extend_from_slice(&[0x11; 20]);
        script.push(0x87);
        script
    }

    fn p2wpkh_script() -> Vec<u8> {
        let mut script = vec![0x00, 20];
        script.extend_from_slice(&[0x22; 20]);
        script
    }

    fn p2wsh_script() -> Vec<u8> {
        let mut script = vec![0x00, 32];
        script.extend_from_slice(&[0x33; 32]);
        script
    }

    fn coinbase_tx(
        network: crate::chainparams::Network,
        height: usize,
        tag: u32,
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        let mut script_sig = if height >= network.bip34_height().get() {
            crate::block::encode_bip34_height(nonzero(height))
                .as_slice()
                .to_vec()
        } else {
            Vec::new()
        };
        script_sig.extend_from_slice(&tag.to_le_bytes());
        if script_sig.len() < 2 {
            script_sig.resize(2, 0);
        }
        crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig,
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            outputs,
            0,
        )
        .unwrap()
    }

    fn build_checked_block(
        network: crate::chainparams::Network,
        height: usize,
        prev: bitcoin_hashes::sha256d::Hash,
        prev_mtp: u32,
        mut coinbase: crate::transaction::Transaction,
        rest: Vec<crate::transaction::Transaction>,
    ) -> crate::block::CheckedBlock {
        if rest
            .iter()
            .any(crate::transaction::Transaction::has_witness)
            && height >= network.segwit_height()
        {
            let reserved = [0; 32];
            let wtxids = std::iter::once([0; 32])
                .chain(rest.iter().map(|tx| tx.wtxid().to_byte_array()))
                .collect();
            let witness_root = crate::merkle::root(wtxids).hash;
            let commitment =
                bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved].as_flattened());
            let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
            script.extend_from_slice(commitment.as_byte_array());
            let mut outputs = coinbase.outputs().to_vec();
            outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: script,
            });
            let mut input = coinbase.inputs()[0].clone();
            input.witness = witness_from(&[&reserved]);
            coinbase =
                crate::transaction::Transaction::new(coinbase.version, vec![input], outputs, 0)
                    .unwrap();
        }
        let txids = std::iter::once(coinbase.txid().to_byte_array())
            .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
            .collect();
        let merkle_root = crate::merkle::root(txids).hash;
        let header = crate::block::BlockHeader {
            version: 4,
            prev,
            merkle_root,
            time: prev_mtp + 1,
            bits: network.genesis().bits,
            nonce: 0,
        };
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        };
        let position =
            crate::chain::BlockPosition::new(network, nonzero(height), header.hash(), prev_mtp);
        let checked = crate::block::PositionedBlock::new(block, position.position())
            .unwrap()
            .check()
            .unwrap();
        crate::block::CheckedBlock::from_checked(position, checked).unwrap()
    }

    fn coin(
        value: i64,
        script_pubkey: Vec<u8>,
        height: usize,
        is_coinbase: bool,
    ) -> crate::utxo_forest::ForestCoin {
        crate::utxo_forest::ForestCoin::from_output(
            crate::transaction::SpendableOutput::new(
                crate::transaction::Amount::from_satoshis(value).unwrap(),
                crate::transaction::SpendableScript::new(script_pubkey).unwrap(),
            ),
            std::num::NonZeroU32::new(u32::try_from(height).unwrap()).unwrap(),
            is_coinbase,
            crate::utxo_forest::OutNum::new(0).unwrap(),
        )
    }

    fn key(outpoint: crate::transaction::OutPoint) -> crate::transaction::NonNullOutPoint {
        crate::transaction::NonNullOutPoint::new(outpoint).unwrap()
    }

    fn block_prefetch_outpoints(
        block: &crate::block::CheckedBlock,
        forest: &crate::utxo_forest::ExternalCoinForest,
        bip30_check: super::Bip30Check,
    ) -> Vec<crate::transaction::NonNullOutPoint> {
        let (blocks_count, keys) =
            super::plan_prefetch_block_batch(&[(block, bip30_check)], forest);
        assert_eq!(blocks_count, 1);
        keys
    }

    fn utxo_at(
        network: crate::chainparams::Network,
        height: usize,
        best_block: bitcoin_hashes::sha256d::Hash,
        coins: Vec<(crate::transaction::OutPoint, crate::utxo_forest::ForestCoin)>,
    ) -> super::UtxoSet {
        let coins = coins
            .into_iter()
            .map(|(outpoint, coin)| (key(outpoint), coin))
            .collect();
        super::UtxoSet::with_coins(network, height, best_block, coins)
    }

    #[test]
    fn connect_error_display_covers_all_variants() {
        let messages = [
            (
                super::ConnectError::DuplicateTxId,
                "a transaction overwrites an unspent transaction id",
            ),
            (
                super::ConnectError::MissingInputs,
                "a transaction input is missing or already spent",
            ),
            (
                super::ConnectError::PrematureCoinbaseSpend,
                "a transaction spends a coinbase output before 100 confirmations",
            ),
            (
                super::ConnectError::InputsBelowOutputs,
                "a transaction spends less than its outputs pay",
            ),
            (
                super::ConnectError::NonFinalSequence,
                "a transaction does not satisfy its relative lock-time",
            ),
            (
                super::ConnectError::SigOpsTooMany,
                "the block sigop cost is above 80000",
            ),
            (
                super::ConnectError::CoinbaseAmount,
                "the coinbase pays more than the subsidy plus fees",
            ),
            (
                super::ConnectError::OutNumOverflow,
                "global output number exceeds 40-bit limit",
            ),
        ];
        for (error, expected) in messages {
            assert_eq!(error.to_string(), expected);
        }
    }

    #[test]
    fn block_subsidy_halves_on_schedule_and_reaches_zero() {
        for network in [
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
            crate::chainparams::Network::Signet,
        ] {
            assert_eq!(
                super::block_subsidy(network, nonzero(1)).satoshis(),
                5_000_000_000
            );
            assert_eq!(
                super::block_subsidy(network, nonzero(209_999)).satoshis(),
                5_000_000_000
            );
            assert_eq!(
                super::block_subsidy(network, nonzero(210_000)).satoshis(),
                2_500_000_000
            );
            assert_eq!(
                super::block_subsidy(network, nonzero(420_000)).satoshis(),
                1_250_000_000
            );
            assert_eq!(
                super::block_subsidy(network, nonzero(210_000 * 32)).satoshis(),
                1
            );
            assert_eq!(
                super::block_subsidy(network, nonzero(210_000 * 33)).satoshis(),
                0
            );
            assert_eq!(
                super::block_subsidy(network, nonzero(210_000 * 63)).satoshis(),
                0
            );
            assert_eq!(
                super::block_subsidy(network, nonzero(210_000 * 64)).satoshis(),
                0
            );
            assert_eq!(
                super::block_subsidy(network, nonzero(usize::MAX)).satoshis(),
                0
            );
        }

        let regtest = crate::chainparams::Network::Regtest;
        assert_eq!(
            super::block_subsidy(regtest, nonzero(1)).satoshis(),
            5_000_000_000
        );
        assert_eq!(
            super::block_subsidy(regtest, nonzero(149)).satoshis(),
            5_000_000_000
        );
        assert_eq!(
            super::block_subsidy(regtest, nonzero(150)).satoshis(),
            2_500_000_000
        );
        assert_eq!(
            super::block_subsidy(regtest, nonzero(299)).satoshis(),
            2_500_000_000
        );
        assert_eq!(
            super::block_subsidy(regtest, nonzero(300)).satoshis(),
            1_250_000_000
        );
        assert_eq!(
            super::block_subsidy(regtest, nonzero(150 * 32)).satoshis(),
            1
        );
        assert_eq!(
            super::block_subsidy(regtest, nonzero(150 * 33)).satoshis(),
            0
        );
        assert_eq!(
            super::block_subsidy(regtest, nonzero(150 * 64)).satoshis(),
            0
        );
        assert_eq!(
            super::block_subsidy(regtest, nonzero(usize::MAX)).satoshis(),
            0
        );

        for (network, expected) in [
            (
                crate::chainparams::Network::Mainnet,
                2_099_999_997_690_000_i64,
            ),
            (crate::chainparams::Network::Regtest, 1_499_999_998_350_i64),
        ] {
            let interval = network.subsidy_halving_interval().get();
            let total: i64 = (0..super::SUBSIDY_HALVINGS_MAX)
                .map(|halving| {
                    let height = (usize::try_from(halving).unwrap() * interval).max(1);
                    super::block_subsidy(network, nonzero(height)).satoshis()
                        * i64::try_from(interval).unwrap()
                })
                .sum();
            assert_eq!(total, expected);
            assert!(total < crate::transaction::MONEY_MAX);
        }
    }

    #[test]
    fn coinbase_amount_enforces_subsidy_plus_multi_tx_fees_across_halving() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut utxo = super::UtxoSet::new(regtest);
        let prev_mtp = genesis.time;

        let over = build_checked_block(
            regtest,
            1,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                1,
                1,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_001,
                    script_pubkey: vec![0x51],
                }],
            ),
            Vec::new(),
        );
        let before = utxo.clone();
        assert_eq!(
            utxo.connect_block(&over, |_| prev_mtp),
            Err(super::ConnectError::CoinbaseAmount)
        );
        assert_eq!(utxo, before);

        let exact = build_checked_block(
            regtest,
            1,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                1,
                2,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            ),
            Vec::new(),
        );
        let connected = utxo.connect_block(&exact, |_| prev_mtp).unwrap();
        assert_eq!(connected.height(), nonzero(1));
        assert_eq!(utxo.height(), 1);

        let burned = build_checked_block(
            regtest,
            2,
            utxo.best_block(),
            prev_mtp + 1,
            coinbase_tx(
                regtest,
                2,
                3,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            Vec::new(),
        );
        utxo.connect_block(&burned, |_| prev_mtp + 1).unwrap();
        assert_eq!(utxo.height(), 2);

        let out_a = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xaa; 32]),
            vout: 0,
        };
        let out_b = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xbb; 32]),
            vout: 0,
        };
        let mut halving_utxo = utxo_at(
            regtest,
            149,
            genesis.hash(),
            vec![
                (out_a, coin(10, vec![0x51], 10, false)),
                (out_b, coin(20, vec![0x51], 10, false)),
            ],
        );
        let tx_a = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: out_a,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 7,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let tx_b = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: out_b,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 15,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();

        let over_halving = build_checked_block(
            regtest,
            150,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                150,
                1,
                vec![crate::transaction::TxOut {
                    value: 2_500_000_000 + 8 + 1,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![tx_a.clone(), tx_b.clone()],
        );
        let snap = halving_utxo.clone();
        assert_eq!(
            halving_utxo.connect_block(&over_halving, |_| prev_mtp),
            Err(super::ConnectError::CoinbaseAmount)
        );
        assert_eq!(halving_utxo, snap);

        let exact_halving = build_checked_block(
            regtest,
            150,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                150,
                2,
                vec![crate::transaction::TxOut {
                    value: 2_500_000_000 + 8,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![tx_a, tx_b],
        );
        halving_utxo
            .connect_block(&exact_halving, |_| prev_mtp)
            .unwrap();
        assert_eq!(halving_utxo.height(), 150);
    }

    #[test]
    fn unspendable_outputs_are_omitted_and_max_size_output_is_spendable() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut utxo = super::UtxoSet::new(regtest);
        let prev_mtp = genesis.time;

        let coinbase = coinbase_tx(
            regtest,
            1,
            1,
            vec![
                crate::transaction::TxOut {
                    value: 100,
                    script_pubkey: vec![0x6a, 0x04, 1, 2, 3, 4],
                },
                crate::transaction::TxOut {
                    value: 200,
                    script_pubkey: vec![0x51; 10_001],
                },
                crate::transaction::TxOut {
                    value: 300,
                    script_pubkey: vec![0x51; 10_000],
                },
            ],
        );
        let coinbase_txid = coinbase.txid();
        let block = build_checked_block(regtest, 1, genesis.hash(), prev_mtp, coinbase, Vec::new());
        let block_hash = block.header().hash();
        let before = utxo.clone();
        utxo.connect_block(&block, |_| prev_mtp).unwrap();
        assert_eq!(utxo.coins_count(), 1);
        assert!(
            utxo.nursery_coin(key(crate::transaction::OutPoint {
                txid: coinbase_txid,
                vout: 0,
            }))
            .is_none()
        );
        assert!(
            utxo.nursery_coin(key(crate::transaction::OutPoint {
                txid: coinbase_txid,
                vout: 1,
            }))
            .is_none()
        );
        assert!(
            utxo.nursery_coin(key(crate::transaction::OutPoint {
                txid: coinbase_txid,
                vout: 2,
            }))
            .is_some()
        );
        utxo.disconnect_tip(super::DisconnectTip {
            block_hash,
            prev_hash: genesis.hash(),
        });
        assert_eq!(utxo, before);
    }

    #[test]
    fn missing_inputs_intra_block_spend_and_double_spend_rollback() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let prev_mtp = genesis.time;

        let genesis_block = crate::fixtures::block(crate::fixtures::REGTEST_GENESIS_BLOCK);
        let genesis_coinbase_txid = genesis_block.transactions.unwrap().first.txid();
        let spend_genesis = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: genesis_coinbase_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let mut utxo = super::UtxoSet::new(regtest);
        let block = build_checked_block(
            regtest,
            1,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                1,
                1,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![spend_genesis],
        );
        let before = utxo.clone();
        assert_eq!(
            utxo.connect_block(&block, |_| prev_mtp),
            Err(super::ConnectError::MissingInputs)
        );
        assert_eq!(utxo, before);

        let seed_out = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x12; 32]),
            vout: 0,
        };
        let mut utxo = utxo_at(
            regtest,
            1,
            genesis.hash(),
            vec![(seed_out, coin(1_000, vec![0x51], 1, false))],
        );

        let parent = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: seed_out,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 900,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let child = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 800,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();

        let wrong_order = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                2,
                1,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![child.clone(), parent.clone()],
        );
        let snap = utxo.clone();
        assert_eq!(
            utxo.connect_block(&wrong_order, |_| prev_mtp),
            Err(super::ConnectError::MissingInputs)
        );
        assert_eq!(utxo, snap);

        let double_spend = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: seed_out,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 500,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let double_block = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                2,
                2,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![parent.clone(), double_spend],
        );
        assert_eq!(
            utxo.connect_block(&double_block, |_| prev_mtp),
            Err(super::ConnectError::MissingInputs)
        );
        assert_eq!(utxo, snap);

        let valid = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                2,
                3,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_200,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![parent.clone(), child.clone()],
        );
        let valid_hash = valid.header().hash();
        utxo.connect_block(&valid, |_| prev_mtp).unwrap();
        assert!(utxo.nursery_coin(key(seed_out)).is_none());
        assert!(
            utxo.nursery_coin(key(crate::transaction::OutPoint {
                txid: parent.txid(),
                vout: 0,
            }))
            .is_none()
        );
        assert!(
            utxo.nursery_coin(key(crate::transaction::OutPoint {
                txid: child.txid(),
                vout: 0,
            }))
            .is_some()
        );
        utxo.disconnect_tip(super::DisconnectTip {
            block_hash: valid_hash,
            prev_hash: genesis.hash(),
        });
        assert_eq!(utxo, snap);
    }

    #[test]
    fn coinbase_maturity_inputs_below_outputs_and_error_precedence() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let prev_mtp = genesis.time;

        let coinbase_at_2 = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
            vout: 0,
        };
        let regular_at_2 = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x33; 32]),
            vout: 0,
        };
        let regular_b = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x44; 32]),
            vout: 0,
        };
        let missing = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x55; 32]),
            vout: 0,
        };

        let make_utxo = |height| {
            utxo_at(
                regtest,
                height,
                genesis.hash(),
                vec![
                    (coinbase_at_2, coin(100, vec![0x51], 2, true)),
                    (regular_at_2, coin(30, vec![0x51], 2, false)),
                    (regular_b, coin(20, vec![0x51], 2, false)),
                ],
            )
        };

        let spend_coinbase = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: coinbase_at_2,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();

        let mut at_100 = make_utxo(100);
        let depth_99 = build_checked_block(
            regtest,
            101,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                101,
                1,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![spend_coinbase.clone()],
        );
        assert_eq!(
            at_100.connect_block(&depth_99, |_| prev_mtp),
            Err(super::ConnectError::PrematureCoinbaseSpend)
        );

        let mut at_101 = make_utxo(101);
        let depth_100 = build_checked_block(
            regtest,
            102,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                102,
                2,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![spend_coinbase],
        );
        at_101.connect_block(&depth_100, |_| prev_mtp).unwrap();

        let same_block_cb = coinbase_tx(
            regtest,
            3,
            3,
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![0x51],
            }],
        );
        let spend_same_cb = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: same_block_cb.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let mut at_2 = make_utxo(2);
        let depth_0 = build_checked_block(
            regtest,
            3,
            genesis.hash(),
            prev_mtp,
            same_block_cb,
            vec![spend_same_cb],
        );
        assert_eq!(
            at_2.connect_block(&depth_0, |_| prev_mtp),
            Err(super::ConnectError::PrematureCoinbaseSpend)
        );

        let two_inputs_exact = crate::transaction::Transaction::new(
            1,
            vec![
                crate::transaction::TxIn {
                    previous_output: regular_at_2,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: regular_b,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 50,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let two_inputs_over = crate::transaction::Transaction::new(
            1,
            vec![
                crate::transaction::TxIn {
                    previous_output: regular_at_2,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: regular_b,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 51,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let mut at_2 = make_utxo(2);
        let over_block = build_checked_block(
            regtest,
            3,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                3,
                4,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![two_inputs_over],
        );
        assert_eq!(
            at_2.connect_block(&over_block, |_| prev_mtp),
            Err(super::ConnectError::InputsBelowOutputs)
        );
        let exact_block = build_checked_block(
            regtest,
            3,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                3,
                5,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![two_inputs_exact],
        );
        at_2.connect_block(&exact_block, |_| prev_mtp).unwrap();

        let missing_before_premature = crate::transaction::Transaction::new(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: coinbase_at_2,
                    script_sig: Vec::new(),
                    sequence: 99,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: missing,
                    script_sig: Vec::new(),
                    sequence: 99,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 999,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let mut at_2 = make_utxo(2);
        let prec_1 = build_checked_block(
            regtest,
            3,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                3,
                6,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![missing_before_premature],
        );
        assert_eq!(
            at_2.connect_block(&prec_1, |_| prev_mtp),
            Err(super::ConnectError::MissingInputs)
        );

        let premature_before_value = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: coinbase_at_2,
                script_sig: Vec::new(),
                sequence: 99,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 999,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let prec_2 = build_checked_block(
            regtest,
            3,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                3,
                7,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![premature_before_value],
        );
        assert_eq!(
            at_2.connect_block(&prec_2, |_| prev_mtp),
            Err(super::ConnectError::PrematureCoinbaseSpend)
        );

        let value_before_sequence = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: regular_at_2,
                script_sig: Vec::new(),
                sequence: 99,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 31,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let prec_3 = build_checked_block(
            regtest,
            3,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                3,
                8,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![value_before_sequence],
        );
        assert_eq!(
            at_2.connect_block(&prec_3, |_| prev_mtp),
            Err(super::ConnectError::InputsBelowOutputs)
        );
    }

    #[test]
    fn bip30_rejects_unspent_duplicates_and_allows_historical_mainnet_overwrites_with_clean_undo() {
        let mainnet = crate::chainparams::Network::Mainnet;
        let genesis = mainnet.genesis();
        let prev_mtp = genesis.time;

        let dup_cb = coinbase_tx(
            mainnet,
            1,
            7,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let mut utxo = super::UtxoSet::new(mainnet);
        let first = build_checked_block(
            mainnet,
            1,
            genesis.hash(),
            prev_mtp,
            dup_cb.clone(),
            Vec::new(),
        );
        utxo.connect_block(&first, |_| prev_mtp).unwrap();
        let second = build_checked_block(
            mainnet,
            2,
            utxo.best_block(),
            prev_mtp + 1,
            dup_cb,
            Vec::new(),
        );
        let before = utxo.clone();
        assert_eq!(
            utxo.connect_block(&second, |_| prev_mtp + 1),
            Err(super::ConnectError::DuplicateTxId)
        );
        assert_eq!(utxo, before);

        let unspendable_cb = coinbase_tx(
            mainnet,
            1,
            8,
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![0x6a],
            }],
        );
        let mut utxo_unspendable = super::UtxoSet::new(mainnet);
        let b1 = build_checked_block(
            mainnet,
            1,
            genesis.hash(),
            prev_mtp,
            unspendable_cb.clone(),
            Vec::new(),
        );
        utxo_unspendable.connect_block(&b1, |_| prev_mtp).unwrap();
        let b2 = build_checked_block(
            mainnet,
            2,
            utxo_unspendable.best_block(),
            prev_mtp + 1,
            unspendable_cb,
            Vec::new(),
        );
        utxo_unspendable
            .connect_block(&b2, |_| prev_mtp + 1)
            .unwrap();

        let seed_out = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x66; 32]),
            vout: 0,
        };
        let dup_tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: seed_out,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 10,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let mut utxo_dup_rest = utxo_at(
            mainnet,
            1,
            genesis.hash(),
            vec![
                (seed_out, coin(10, vec![0x51], 1, false)),
                (
                    crate::transaction::OutPoint {
                        txid: dup_tx.txid(),
                        vout: 0,
                    },
                    coin(10, vec![0x51], 1, false),
                ),
            ],
        );
        let dup_rest_block = build_checked_block(
            mainnet,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                mainnet,
                2,
                9,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![dup_tx],
        );
        assert_eq!(
            utxo_dup_rest.connect_block(&dup_rest_block, |_| prev_mtp),
            Err(super::ConnectError::DuplicateTxId)
        );

        let block_91842 = crate::fixtures::block(crate::fixtures::MAINNET_BLOCK_91842);
        let cb_91842_txid = block_91842.transactions.as_ref().unwrap().first.txid();
        let cb_91842_outpoint = crate::transaction::OutPoint {
            txid: cb_91842_txid,
            vout: 0,
        };
        let old_coin_91812 = coin(5_000_000_000, vec![0x51], 91_812, true);
        let mtp_91841 = block_91842.header.time - 1;
        let pos_91842 = crate::chain::BlockPosition::new(
            mainnet,
            nonzero(91_842),
            block_91842.header.hash(),
            mtp_91841,
        );
        let checked_91842 = crate::block::CheckedBlock::from_checked(
            pos_91842,
            crate::block::PositionedBlock::new(block_91842.clone(), pos_91842.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        let mut utxo_91842 = utxo_at(
            mainnet,
            91_841,
            block_91842.header.prev,
            vec![(cb_91842_outpoint, old_coin_91812.clone())],
        );
        let before_91842 = utxo_91842.clone();
        utxo_91842
            .connect_block(&checked_91842, |_| mtp_91841)
            .unwrap();
        assert_eq!(
            utxo_91842
                .nursery_coin(key(cb_91842_outpoint))
                .unwrap()
                .height()
                .get() as usize,
            nonzero(91_842).get()
        );
        utxo_91842.disconnect_tip(super::DisconnectTip {
            block_hash: block_91842.header.hash(),
            prev_hash: block_91842.header.prev,
        });
        assert_eq!(utxo_91842, before_91842);

        let wrong_height_pos = crate::chain::BlockPosition::new(
            mainnet,
            nonzero(91_841),
            block_91842.header.hash(),
            mtp_91841,
        );
        let wrong_height_91842 = crate::block::CheckedBlock::from_checked(
            wrong_height_pos,
            crate::block::PositionedBlock::new(block_91842.clone(), wrong_height_pos.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        let mut utxo_wrong = utxo_at(
            mainnet,
            91_840,
            block_91842.header.prev,
            vec![(cb_91842_outpoint, old_coin_91812)],
        );
        assert_eq!(
            utxo_wrong.connect_block(&wrong_height_91842, |_| { mtp_91841 }),
            Err(super::ConnectError::DuplicateTxId)
        );

        let block_91880 = crate::fixtures::block(crate::fixtures::MAINNET_BLOCK_91880);
        let txs_91880 = block_91880.transactions.as_ref().unwrap();
        let cb_91880_outpoint = crate::transaction::OutPoint {
            txid: txs_91880.first.txid(),
            vout: 0,
        };
        let spend_input = txs_91880.rest[0].inputs()[0].previous_output;
        let spend_out_value: i64 = txs_91880.rest[0]
            .outputs()
            .iter()
            .map(|output| output.value)
            .sum();
        let old_coin_91722 = coin(5_000_000_000, vec![0x51], 91_722, true);
        let spent_coin_91880 = coin(spend_out_value, vec![0x51], 91_000, false);
        let mtp_91879 = block_91880.header.time - 1;
        let pos_91880 = crate::chain::BlockPosition::new(
            mainnet,
            nonzero(91_880),
            block_91880.header.hash(),
            mtp_91879,
        );
        let checked_91880 = crate::block::CheckedBlock::from_checked(
            pos_91880,
            crate::block::PositionedBlock::new(block_91880.clone(), pos_91880.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        let mut utxo_91880 = utxo_at(
            mainnet,
            91_879,
            block_91880.header.prev,
            vec![
                (cb_91880_outpoint, old_coin_91722.clone()),
                (spend_input, spent_coin_91880.clone()),
            ],
        );
        let before_91880 = utxo_91880.clone();
        utxo_91880
            .connect_block(&checked_91880, |_| mtp_91879)
            .unwrap();
        assert_eq!(
            utxo_91880
                .nursery_coin(key(cb_91880_outpoint))
                .unwrap()
                .height()
                .get() as usize,
            nonzero(91_880).get()
        );
        assert!(utxo_91880.nursery_coin(key(spend_input)).is_none());
        utxo_91880.disconnect_tip(super::DisconnectTip {
            block_hash: block_91880.header.hash(),
            prev_hash: block_91880.header.prev,
        });
        assert_eq!(utxo_91880, before_91880);

        let mut utxo_91880_dup_rest = utxo_at(
            mainnet,
            91_879,
            block_91880.header.prev,
            vec![
                (cb_91880_outpoint, old_coin_91722),
                (spend_input, spent_coin_91880),
                (
                    crate::transaction::OutPoint {
                        txid: txs_91880.rest[0].txid(),
                        vout: 0,
                    },
                    coin(1, vec![0x51], 91_000, false),
                ),
            ],
        );
        assert_eq!(
            utxo_91880_dup_rest.connect_block(&checked_91880, |_| mtp_91879),
            Err(super::ConnectError::DuplicateTxId)
        );
    }

    #[test]
    fn bip68_sequence_locks_enforce_activation_version_flags_height_and_time() {
        let mainnet = crate::chainparams::Network::Mainnet;
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let out_a = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x71; 32]),
            vout: 0,
        };

        let make_spend = |version: u32, sequence: u32| {
            crate::transaction::Transaction::new(
                version,
                vec![crate::transaction::TxIn {
                    previous_output: out_a,
                    script_sig: Vec::new(),
                    sequence,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 100,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap()
        };

        let run = |network: crate::chainparams::Network,
                   coin_height: usize,
                   block_height: usize,
                   version: u32,
                   sequence: u32,
                   mtp_fn: &dyn Fn(usize) -> u32| {
            let prev_hash = network.genesis().hash();
            let prev_mtp = mtp_fn(block_height - 1);
            let mut utxo = utxo_at(
                network,
                block_height - 1,
                prev_hash,
                vec![(out_a, coin(100, vec![0x51], coin_height, false))],
            );
            let block = build_checked_block(
                network,
                block_height,
                prev_hash,
                prev_mtp,
                coinbase_tx(
                    network,
                    block_height,
                    1,
                    vec![crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![0x51],
                    }],
                ),
                vec![make_spend(version, sequence)],
            );
            utxo.connect_block(&block, mtp_fn).map(|_| ())
        };

        let fixed_mtp = |_: usize| 1_000_000_u32;
        assert_eq!(run(mainnet, 419_320, 419_327, 2, 100, &fixed_mtp), Ok(()));
        assert_eq!(
            run(mainnet, 419_320, 419_328, 2, 100, &fixed_mtp),
            Err(super::ConnectError::NonFinalSequence)
        );
        assert_eq!(
            run(mainnet, 419_320, 419_329, 2, 100, &fixed_mtp),
            Err(super::ConnectError::NonFinalSequence)
        );

        assert_eq!(run(regtest, 2, 3, 0, 100, &fixed_mtp), Ok(()));
        assert_eq!(run(regtest, 2, 3, 1, 100, &fixed_mtp), Ok(()));
        assert_eq!(
            run(regtest, 2, 3, 2, 100, &fixed_mtp),
            Err(super::ConnectError::NonFinalSequence)
        );
        assert_eq!(
            run(regtest, 2, 3, u32::MAX, 100, &fixed_mtp),
            Err(super::ConnectError::NonFinalSequence)
        );
        assert_eq!(
            run(
                regtest,
                2,
                3,
                2,
                crate::transaction::SEQUENCE_LOCK_TIME_DISABLE_FLAG | 100,
                &fixed_mtp
            ),
            Ok(())
        );
        assert_eq!(
            run(
                regtest,
                2,
                3,
                2,
                crate::transaction::SEQUENCE_LOCK_TIME_DISABLE_FLAG
                    | crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG
                    | 100,
                &fixed_mtp
            ),
            Ok(())
        );

        assert_eq!(run(regtest, 2, 3, 2, 1, &fixed_mtp), Ok(()));
        assert_eq!(run(regtest, 2, 3, 2, 0x0001_0001, &fixed_mtp), Ok(()));
        assert_eq!(
            run(regtest, 2, 3, 2, 2, &fixed_mtp),
            Err(super::ConnectError::NonFinalSequence)
        );
        assert_eq!(run(regtest, 2, 5, 2, 3, &fixed_mtp), Ok(()));
        assert_eq!(
            run(regtest, 2, 5, 2, 4, &fixed_mtp),
            Err(super::ConnectError::NonFinalSequence)
        );

        let same_block_utxo = utxo_at(
            regtest,
            1,
            genesis.hash(),
            vec![(out_a, coin(100, vec![0x51], 1, false))],
        );
        let parent = make_spend(2, 0);
        let child_ok = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let child_fail = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 1,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let child_time_fail = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG | 1,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let child_time_ok = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        for (child, expected) in [
            (child_fail, Err(super::ConnectError::NonFinalSequence)),
            (child_time_fail, Err(super::ConnectError::NonFinalSequence)),
            (child_ok, Ok(())),
            (child_time_ok, Ok(())),
        ] {
            let mut copy = same_block_utxo.clone();
            let block = build_checked_block(
                regtest,
                2,
                genesis.hash(),
                1_000_000,
                coinbase_tx(
                    regtest,
                    2,
                    2,
                    vec![crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![0x51],
                    }],
                ),
                vec![parent.clone(), child],
            );
            assert_eq!(
                copy.connect_block(&block, |_| 1_000_000).map(|_| ()),
                expected
            );
        }
        same_block_utxo.height();

        let step_mtp = |h: usize| match h {
            0 => 1_000,
            1 => 2_000,
            2 => 3_000,
            3 => 5_000,
            4 => 3_512,
            _ => 3_511,
        };
        assert_eq!(
            run(
                regtest,
                3,
                5,
                2,
                crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG | 1,
                &step_mtp
            ),
            Ok(())
        );
        assert_eq!(
            run(
                regtest,
                3,
                6,
                2,
                crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG | 1,
                &step_mtp
            ),
            Err(super::ConnectError::NonFinalSequence)
        );
        let genesis_time_mtp = |h: usize| if h == 0 { 10_000 } else { 10_512 };
        assert_eq!(
            run(
                regtest,
                1,
                2,
                2,
                crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG | 1,
                &genesis_time_mtp
            ),
            Ok(())
        );
        let genesis_time_short = |h: usize| if h == 0 { 10_000 } else { 10_511 };
        assert_eq!(
            run(
                regtest,
                1,
                2,
                2,
                crate::transaction::SEQUENCE_LOCK_TIME_TYPE_FLAG | 1,
                &genesis_time_short
            ),
            Err(super::ConnectError::NonFinalSequence)
        );
    }

    #[test]
    fn block_sigops_cost_combines_coinbase_legacy_p2sh_and_witness_at_80000_boundary() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let prev_mtp = genesis.time;

        let out_p2sh = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x81; 32]),
            vout: 0,
        };
        let out_p2wpkh = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x82; 32]),
            vout: 0,
        };
        let out_p2wsh = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x83; 32]),
            vout: 0,
        };
        let make_utxo = || {
            utxo_at(
                regtest,
                1,
                genesis.hash(),
                vec![
                    (out_p2sh, coin(100, p2sh_script(), 1, false)),
                    (out_p2wpkh, coin(100, p2wpkh_script(), 1, false)),
                    (out_p2wsh, coin(100, p2wsh_script(), 1, false)),
                ],
            )
        };

        let make_block = |witness_checksigs: usize| {
            let coinbase = coinbase_tx(
                regtest,
                2,
                1,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0xac],
                }],
            );
            let mut tx_legacy_script = vec![0xae; 999];
            tx_legacy_script.extend(std::iter::repeat_n(0xac, 17));
            let tx = crate::transaction::Transaction::new(
                1,
                vec![
                    crate::transaction::TxIn {
                        previous_output: out_p2sh,
                        script_sig: vec![0x02, 0x51, 0xae],
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    },
                    crate::transaction::TxIn {
                        previous_output: out_p2wpkh,
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    },
                    crate::transaction::TxIn {
                        previous_output: out_p2wsh,
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: witness_from(&[&vec![0xac; witness_checksigs]]),
                    },
                ],
                vec![crate::transaction::TxOut {
                    value: 300,
                    script_pubkey: tx_legacy_script,
                }],
                0,
            )
            .unwrap();
            build_checked_block(regtest, 2, genesis.hash(), prev_mtp, coinbase, vec![tx])
        };

        let mut utxo = make_utxo();
        assert_eq!(
            utxo.connect_block(&make_block(3), |_| prev_mtp),
            Err(super::ConnectError::Script(
                crate::script::ScriptError::EvalFalse
            ))
        );

        let mut utxo = make_utxo();
        let before = utxo.clone();
        assert_eq!(
            utxo.connect_block(&make_block(4), |_| prev_mtp),
            Err(super::ConnectError::SigOpsTooMany)
        );
        assert_eq!(utxo, before);
    }

    #[test]
    fn block_with_a_bad_signature_fails_to_connect_and_rolls_back() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let prev_mtp = genesis.time;
        let secret = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
        let mut pay_to_key = vec![u8::try_from(public_key.len()).unwrap()];
        pay_to_key.extend_from_slice(&public_key);
        pay_to_key.push(0xac);
        let mut signature =
            secp256k1::ecdsa::sign(secp256k1::Message::from_digest([7; 32]), &secret)
                .serialize_der()
                .to_vec();
        signature.push(0x01);
        let mut bad_script_sig = vec![u8::try_from(signature.len()).unwrap()];
        bad_script_sig.extend_from_slice(&signature);

        let out_true = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x91; 32]),
            vout: 0,
        };
        let out_key = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x92; 32]),
            vout: 0,
        };
        let utxo = utxo_at(
            regtest,
            1,
            genesis.hash(),
            vec![
                (out_true, coin(100, vec![0x51], 1, false)),
                (out_key, coin(100, pay_to_key, 1, false)),
            ],
        );
        let spend = |previous_output, script_sig| {
            crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output,
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 100,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap()
        };
        let coinbase = || {
            coinbase_tx(
                regtest,
                2,
                1,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            )
        };

        let valid = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase(),
            vec![spend(out_true, Vec::new())],
        );
        utxo.clone().connect_block(&valid, |_| prev_mtp).unwrap();

        let bad = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase(),
            vec![spend(out_true, Vec::new()), spend(out_key, bad_script_sig)],
        );
        let mut after_bad = utxo.clone();
        assert_eq!(
            after_bad.connect_block(&bad, |_| prev_mtp),
            Err(super::ConnectError::Script(
                crate::script::ScriptError::EvalFalse
            ))
        );
        assert_eq!(after_bad, utxo);
    }

    #[test]
    fn checklocktimeverify_fails_a_spend_from_the_bip65_height() {
        let mainnet = crate::chainparams::Network::Mainnet;
        let bip65_height = mainnet.bip65_height().get();
        let prev_mtp = 1_000_000;
        let prev_hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x93; 32]);
        let out_cltv = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x94; 32]),
            vout: 0,
        };
        let block_at = |height| {
            let spend = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: out_cltv,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 100,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let coinbase = coinbase_tx(
                mainnet,
                height,
                1,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                }],
            );
            build_checked_block(mainnet, height, prev_hash, prev_mtp, coinbase, vec![spend])
        };
        let utxo_below = |height| {
            utxo_at(
                mainnet,
                height - 1,
                prev_hash,
                vec![(out_cltv, coin(100, vec![0x51, 0xb1], 1, false))],
            )
        };

        utxo_below(bip65_height - 1)
            .connect_block(&block_at(bip65_height - 1), |_| prev_mtp)
            .unwrap();
        assert_eq!(
            utxo_below(bip65_height).connect_block(&block_at(bip65_height), |_| prev_mtp),
            Err(super::ConnectError::Script(
                crate::script::ScriptError::UnsatisfiedLockTime
            ))
        );
    }

    #[test]
    fn disconnect_tip_unwinds_multiple_blocks_back_to_earlier_snapshots() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut utxo = super::UtxoSet::new(regtest);
        let snap_0 = utxo.clone();

        let cb1 = coinbase_tx(
            regtest,
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b1 = build_checked_block(regtest, 1, genesis.hash(), genesis.time, cb1, Vec::new());
        let h1 = b1.header().hash();
        utxo.connect_block(&b1, |_| genesis.time).unwrap();
        let snap_1 = utxo.clone();

        let cb2 = coinbase_tx(
            regtest,
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b2 = build_checked_block(regtest, 2, h1, genesis.time + 1, cb2, Vec::new());
        let h2 = b2.header().hash();
        utxo.connect_block(&b2, |_| genesis.time + 1).unwrap();

        assert_eq!(utxo.height(), 2);
        assert_eq!(utxo.best_block(), h2);
        utxo.disconnect_tip(super::DisconnectTip {
            block_hash: h2,
            prev_hash: h1,
        });
        assert_eq!(utxo, snap_1);
        utxo.disconnect_tip(super::DisconnectTip {
            block_hash: h1,
            prev_hash: genesis.hash(),
        });
        assert_eq!(utxo, snap_0);
        assert_eq!(utxo.height(), 0);
        assert_eq!(utxo.best_block(), genesis.hash());
    }

    #[test]
    fn connect_block_produces_deterministic_undo_across_independent_sets() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let prev_mtp = genesis.time;

        let out_a = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
            vout: 0,
        };
        let out_b = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
            vout: 1,
        };
        let out_c = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x33; 32]),
            vout: 0,
        };
        let seed_coins = vec![
            (out_a, coin(100, vec![0x51], 1, false)),
            (out_b, coin(200, vec![0x51], 1, false)),
            (out_c, coin(300, vec![0x51], 1, false)),
        ];
        let spend = |input: crate::transaction::OutPoint, value_a: i64, value_b: i64| {
            crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: input,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![
                    crate::transaction::TxOut {
                        value: value_a,
                        script_pubkey: vec![0x51],
                    },
                    crate::transaction::TxOut {
                        value: value_b,
                        script_pubkey: vec![0x51],
                    },
                ],
                0,
            )
            .unwrap()
        };
        let block = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                2,
                1,
                vec![
                    crate::transaction::TxOut {
                        value: 10,
                        script_pubkey: vec![0x51],
                    },
                    crate::transaction::TxOut {
                        value: 20,
                        script_pubkey: vec![0x51],
                    },
                ],
            ),
            vec![
                spend(out_c, 150, 150),
                spend(out_a, 40, 60),
                spend(out_b, 80, 120),
            ],
        );

        let mut first = utxo_at(regtest, 1, genesis.hash(), seed_coins.clone());
        first.connect_block(&block, |_| prev_mtp).unwrap();
        let super::CoinBackend::NurseryOnly { undo, .. } = &first.backend else {
            panic!("expected NurseryOnly");
        };
        let undo = undo.last().unwrap();
        assert!(undo.created.is_sorted_by(|a, b| a < b));
        assert_eq!(
            undo.spent
                .iter()
                .map(|(outpoint, _)| outpoint.outpoint())
                .collect::<Vec<_>>(),
            [out_c, out_a, out_b]
        );
        for _ in 0..8 {
            let mut other = utxo_at(regtest, 1, genesis.hash(), seed_coins.clone());
            other.connect_block(&block, |_| prev_mtp).unwrap();
            assert_eq!(other, first);
        }
    }

    type DecodedUndoCoin = (
        crate::transaction::NonNullOutPoint,
        u32,
        bool,
        crate::utxo_forest::OutNum,
        i64,
        Vec<u8>,
    );

    fn decode_tip_undo(
        block: &crate::block::CheckedBlock,
        raw_undo: &[u8],
    ) -> (Vec<DecodedUndoCoin>, Vec<DecodedUndoCoin>) {
        let spends = crate::undo::BlockSpends::from_checked(block).unwrap();
        let decoded = crate::undo::decode_undo(&spends, raw_undo).unwrap();
        let fields = |coins: crate::undo::UndoCoins| {
            coins
                .into_iter()
                .map(|(outpoint, coin)| {
                    (
                        outpoint,
                        coin.height().get(),
                        coin.is_coinbase(),
                        coin.out_num(),
                        coin.value().satoshis(),
                        coin.script_pubkey().as_slice().to_vec(),
                    )
                })
                .collect()
        };
        (fields(decoded.spent), fields(decoded.overwritten))
    }

    #[test]
    fn out_num_tracks_across_blocks_coinbases_unspendables_reorg_and_undo_bytes() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut utxo = super::UtxoSet::new(regtest);
        assert_eq!(utxo.next_out_num(), 0);

        let cb1 = coinbase_tx(
            regtest,
            1,
            1,
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x6a, 0x02, 0xaa, 0xbb],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                },
            ],
        );
        let cb1_txid = cb1.txid();
        let b1 = build_checked_block(regtest, 1, genesis.hash(), genesis.time, cb1, Vec::new());
        let h1 = b1.header().hash();
        utxo.connect_block(&b1, |_| genesis.time).unwrap();
        assert_eq!(utxo.next_out_num(), 3);
        let cb1_v0 = key(crate::transaction::OutPoint {
            txid: cb1_txid,
            vout: 0,
        });
        let cb1_v1 = key(crate::transaction::OutPoint {
            txid: cb1_txid,
            vout: 1,
        });
        let cb1_v2 = key(crate::transaction::OutPoint {
            txid: cb1_txid,
            vout: 2,
        });
        assert_eq!(
            utxo.coin_out_num(cb1_v0),
            Some(crate::utxo_forest::OutNum::new(0).unwrap())
        );
        assert_eq!(utxo.coin_out_num(cb1_v1), None);
        assert_eq!(
            utxo.coin_out_num(cb1_v2),
            Some(crate::utxo_forest::OutNum::new(2).unwrap())
        );
        let (spent1, over1) = decode_tip_undo(&b1, &utxo.encode_tip_undo());
        assert!(spent1.is_empty());
        assert!(over1.is_empty());

        let cb2 = coinbase_tx(
            regtest,
            2,
            2,
            vec![
                crate::transaction::TxOut {
                    value: 3_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 2_000_000_000,
                    script_pubkey: vec![0x51],
                },
            ],
        );
        let cb2_txid = cb2.txid();
        let b2 = build_checked_block(regtest, 2, h1, genesis.time + 1, cb2, Vec::new());
        let h2 = b2.header().hash();
        utxo.connect_block(&b2, |_| genesis.time + 1).unwrap();
        assert_eq!(utxo.next_out_num(), 5);
        let cb2_v0 = key(crate::transaction::OutPoint {
            txid: cb2_txid,
            vout: 0,
        });
        let cb2_v1 = key(crate::transaction::OutPoint {
            txid: cb2_txid,
            vout: 1,
        });
        assert_eq!(
            utxo.coin_out_num(cb2_v0),
            Some(crate::utxo_forest::OutNum::new(3).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(cb2_v1),
            Some(crate::utxo_forest::OutNum::new(4).unwrap())
        );

        let mut prev_hash = h2;
        let mut prev_mtp = genesis.time + 2;
        for height in 3..=101 {
            let cb = coinbase_tx(
                regtest,
                height,
                u32::try_from(height).unwrap(),
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = build_checked_block(regtest, height, prev_hash, prev_mtp, cb, Vec::new());
            prev_hash = block.header().hash();
            utxo.connect_block(&block, |_| prev_mtp).unwrap();
            prev_mtp += 1;
        }
        assert_eq!(utxo.next_out_num(), 104);
        let snap_101 = utxo.clone();

        let tx1 = crate::transaction::Transaction::new(
            1,
            vec![
                crate::transaction::TxIn {
                    previous_output: cb1_v0.outpoint(),
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: cb2_v1.outpoint(),
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![
                crate::transaction::TxOut {
                    value: 4_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x6a, 0x01, 0xcc],
                },
                crate::transaction::TxOut {
                    value: 3_000_000_000,
                    script_pubkey: vec![0x51],
                },
            ],
            0,
        )
        .unwrap();
        let tx1_txid = tx1.txid();
        let tx2 = crate::transaction::Transaction::new(
            1,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: tx1_txid,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: cb1_v2.outpoint(),
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 4_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let tx2_txid = tx2.txid();
        let cb102 = coinbase_tx(
            regtest,
            102,
            102,
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x6a, 0x01, 0xdd],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                },
            ],
        );
        let cb102_txid = cb102.txid();
        let b102 = build_checked_block(regtest, 102, prev_hash, prev_mtp, cb102, vec![tx1, tx2]);
        let h102 = b102.header().hash();
        utxo.connect_block(&b102, |_| prev_mtp).unwrap();

        assert_eq!(utxo.next_out_num(), 111);
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: cb102_txid,
                vout: 0,
            })),
            Some(crate::utxo_forest::OutNum::new(104).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: cb102_txid,
                vout: 1,
            })),
            None
        );
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: cb102_txid,
                vout: 2,
            })),
            Some(crate::utxo_forest::OutNum::new(106).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: tx1_txid,
                vout: 0,
            })),
            None
        );
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: tx1_txid,
                vout: 1,
            })),
            None
        );
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: tx1_txid,
                vout: 2,
            })),
            Some(crate::utxo_forest::OutNum::new(109).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: tx2_txid,
                vout: 0,
            })),
            Some(crate::utxo_forest::OutNum::new(110).unwrap())
        );

        let (spent102, over102) = decode_tip_undo(&b102, &utxo.encode_tip_undo());
        assert!(over102.is_empty());
        let expected_spent = vec![
            (
                cb1_v0,
                1u32,
                true,
                crate::utxo_forest::OutNum::new(0).unwrap(),
                5_000_000_000i64,
                vec![0x51],
            ),
            (
                cb2_v1,
                2u32,
                true,
                crate::utxo_forest::OutNum::new(4).unwrap(),
                2_000_000_000i64,
                vec![0x51],
            ),
            (
                cb1_v2,
                1u32,
                true,
                crate::utxo_forest::OutNum::new(2).unwrap(),
                0i64,
                vec![0x51],
            ),
        ];
        assert_eq!(spent102, expected_spent);

        utxo.disconnect_tip(super::DisconnectTip {
            block_hash: h102,
            prev_hash,
        });
        assert_eq!(utxo, snap_101);
        assert_eq!(utxo.next_out_num(), 104);
        assert_eq!(
            utxo.coin_out_num(cb1_v0),
            Some(crate::utxo_forest::OutNum::new(0).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(cb1_v2),
            Some(crate::utxo_forest::OutNum::new(2).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(cb2_v1),
            Some(crate::utxo_forest::OutNum::new(4).unwrap())
        );

        let reorg_tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: cb2_v0.outpoint(),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 3_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let reorg_txid = reorg_tx.txid();
        let cb102_alt = coinbase_tx(
            regtest,
            102,
            202,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb102_alt_txid = cb102_alt.txid();
        let b102_alt =
            build_checked_block(regtest, 102, prev_hash, prev_mtp, cb102_alt, vec![reorg_tx]);
        utxo.connect_block(&b102_alt, |_| prev_mtp).unwrap();

        assert_eq!(utxo.next_out_num(), 106);
        assert_eq!(
            utxo.coin_out_num(cb1_v0),
            Some(crate::utxo_forest::OutNum::new(0).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(cb1_v2),
            Some(crate::utxo_forest::OutNum::new(2).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(cb2_v1),
            Some(crate::utxo_forest::OutNum::new(4).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: cb102_alt_txid,
                vout: 0,
            })),
            Some(crate::utxo_forest::OutNum::new(104).unwrap())
        );
        assert_eq!(
            utxo.coin_out_num(key(crate::transaction::OutPoint {
                txid: reorg_txid,
                vout: 0,
            })),
            Some(crate::utxo_forest::OutNum::new(105).unwrap())
        );
        let (spent_alt, over_alt) = decode_tip_undo(&b102_alt, &utxo.encode_tip_undo());
        assert!(over_alt.is_empty());
        assert_eq!(
            spent_alt,
            vec![(
                cb2_v0,
                2u32,
                true,
                crate::utxo_forest::OutNum::new(3).unwrap(),
                3_000_000_000i64,
                vec![0x51],
            )]
        );
    }

    #[test]
    fn bip30_overwrite_preserves_old_out_num_in_undo_and_restores_on_disconnect() {
        let mainnet = crate::chainparams::Network::Mainnet;
        let block_91842 = crate::fixtures::block(crate::fixtures::MAINNET_BLOCK_91842);
        let cb_txid = block_91842.transactions.as_ref().unwrap().first.txid();
        let cb_outpoint = crate::transaction::OutPoint {
            txid: cb_txid,
            vout: 0,
        };
        let cb_key = key(cb_outpoint);
        let mtp_91841 = block_91842.header.time - 1;
        let pos_91842 = crate::chain::BlockPosition::new(
            mainnet,
            nonzero(91842),
            block_91842.header.hash(),
            mtp_91841,
        );
        let checked_91842 = crate::block::CheckedBlock::from_checked(
            pos_91842,
            crate::block::PositionedBlock::new(block_91842.clone(), pos_91842.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();

        let old_out_num = crate::utxo_forest::OutNum::new(77).unwrap();
        let seed_coin = crate::utxo_forest::ForestCoin::from_output(
            crate::transaction::SpendableOutput::new(
                crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
                crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
            ),
            std::num::NonZeroU32::new(91722).unwrap(),
            true,
            old_out_num,
        );
        let mut utxo = utxo_at(mainnet, 91841, block_91842.header.prev, Vec::new());
        let super::CoinBackend::NurseryOnly { nursery, .. } = &mut utxo.backend else {
            panic!("expected NurseryOnly");
        };
        let _ = nursery.apply_block(crate::utxo_forest::BlockChanges {
            created: vec![(cb_key, seed_coin.clone())],
            spent: Vec::new(),
            overwritten: Vec::new(),
        });
        let mut bip30_bitset = crate::swiftsync::SpentBitset::all_spent(100_000);
        bip30_bitset.mark_unspent(old_out_num);
        utxo.spent_bitset = Some(bip30_bitset);
        utxo.coins_count = 1;
        utxo.next_out_num = 100_000;
        let before = utxo.clone();

        utxo.connect_block(&checked_91842, |_| mtp_91841).unwrap();
        assert_eq!(utxo.next_out_num(), 100_001);
        assert_eq!(
            utxo.coin_out_num(cb_key),
            Some(crate::utxo_forest::OutNum::new(100_000).unwrap())
        );

        let tip_undo = utxo.encode_tip_undo();
        let decoded_bip30 = super::decode_block_disconnect(&checked_91842, &tip_undo).unwrap();
        assert!(decoded_bip30.spent.is_empty());
        assert_eq!(decoded_bip30.overwritten, [(cb_key, seed_coin)]);

        let wrong_height_pos = crate::chain::BlockPosition::new(
            mainnet,
            nonzero(91843),
            block_91842.header.hash(),
            mtp_91841,
        );
        let wrong_height_91842 = crate::block::CheckedBlock::from_checked(
            wrong_height_pos,
            crate::block::PositionedBlock::new(block_91842.clone(), wrong_height_pos.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        assert!(super::decode_block_disconnect(&wrong_height_91842, &tip_undo).is_none());

        let same_height_coin = crate::utxo_forest::ForestCoin::from_output(
            crate::transaction::SpendableOutput::new(
                crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
                crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
            ),
            std::num::NonZeroU32::new(91842).unwrap(),
            true,
            old_out_num,
        );
        let same_height_undo = crate::undo::encode_undo(
            block_91842.header.hash(),
            &[],
            &[(cb_key, same_height_coin)],
        );
        assert!(super::decode_block_disconnect(&checked_91842, &same_height_undo).is_none());

        let (spent, overwritten) = decode_tip_undo(&checked_91842, &tip_undo);
        assert!(spent.is_empty());
        assert_eq!(
            overwritten,
            vec![(
                cb_key,
                91722u32,
                true,
                old_out_num,
                5_000_000_000i64,
                vec![0x51],
            )]
        );

        utxo.disconnect_tip(super::DisconnectTip {
            block_hash: block_91842.header.hash(),
            prev_hash: block_91842.header.prev,
        });
        assert_eq!(utxo, before);
        assert_eq!(utxo.coin_out_num(cb_key), Some(old_out_num));
        assert_eq!(utxo.next_out_num(), 100_000);
    }

    #[test]
    fn connect_block_enforces_out_num_max_boundary_without_mutating_state() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();

        let mut utxo = super::UtxoSet::new(regtest);
        utxo.next_out_num = crate::utxo_forest::OUT_NUM_MAX;
        utxo.spent_bitset = Some(crate::swiftsync::SpentBitset::all_spent(
            crate::utxo_forest::OUT_NUM_MAX,
        ));
        let cb1 = coinbase_tx(
            regtest,
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb1_key = key(crate::transaction::OutPoint {
            txid: cb1.txid(),
            vout: 0,
        });
        let b1 = build_checked_block(regtest, 1, genesis.hash(), genesis.time, cb1, Vec::new());
        let h1 = b1.header().hash();
        utxo.connect_block(&b1, |_| genesis.time).unwrap();
        assert_eq!(
            utxo.coin_out_num(cb1_key),
            Some(crate::utxo_forest::OutNum::new(crate::utxo_forest::OUT_NUM_MAX).unwrap())
        );
        assert_eq!(utxo.next_out_num(), crate::utxo_forest::OUT_NUM_MAX + 1);

        let before_overflow = utxo.clone();
        let cb2 = coinbase_tx(
            regtest,
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b2 = build_checked_block(regtest, 2, h1, genesis.time + 1, cb2, Vec::new());
        assert_eq!(
            utxo.connect_block(&b2, |_| genesis.time + 1),
            Err(super::ConnectError::OutNumOverflow)
        );
        assert_eq!(utxo, before_overflow);

        let mut utxo_unspendable = super::UtxoSet::new(regtest);
        utxo_unspendable.next_out_num = crate::utxo_forest::OUT_NUM_MAX;
        utxo_unspendable.spent_bitset = Some(crate::swiftsync::SpentBitset::all_spent(
            crate::utxo_forest::OUT_NUM_MAX,
        ));
        let before_unspendable = utxo_unspendable.clone();
        let cb_unspendable = coinbase_tx(
            regtest,
            1,
            3,
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x6a, 0x01, 0xee],
                },
            ],
        );
        let b_unspendable = build_checked_block(
            regtest,
            1,
            genesis.hash(),
            genesis.time,
            cb_unspendable,
            Vec::new(),
        );
        assert_eq!(
            utxo_unspendable.connect_block(&b_unspendable, |_| genesis.time),
            Err(super::ConnectError::OutNumOverflow)
        );
        assert_eq!(utxo_unspendable, before_unspendable);

        let seed_outpoint = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x44; 32]),
            vout: 0,
        };
        let mut utxo_regular = utxo_at(
            regtest,
            1,
            genesis.hash(),
            vec![(seed_outpoint, coin(1_000, vec![0x51], 1, false))],
        );
        utxo_regular.next_out_num = crate::utxo_forest::OUT_NUM_MAX - 1;
        let mut regular_bitset =
            crate::swiftsync::SpentBitset::all_spent(crate::utxo_forest::OUT_NUM_MAX - 1);
        regular_bitset.mark_unspent(crate::utxo_forest::OutNum::new(0).unwrap());
        utxo_regular.spent_bitset = Some(regular_bitset);
        let before_regular = utxo_regular.clone();
        let regular_tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: seed_outpoint,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 500,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 500,
                    script_pubkey: vec![0x51],
                },
            ],
            0,
        )
        .unwrap();
        let cb_regular = coinbase_tx(
            regtest,
            2,
            4,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b_regular = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            genesis.time,
            cb_regular,
            vec![regular_tx],
        );
        assert_eq!(
            utxo_regular.connect_block(&b_regular, |_| genesis.time),
            Err(super::ConnectError::OutNumOverflow)
        );
        assert_eq!(utxo_regular, before_regular);
    }

    #[test]
    fn parallel_script_pool_matches_single_thread_on_valid_blocks_two_bad_inputs_and_cancel() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let prev_mtp = genesis.time;

        let secret = secp256k1::SecretKey::from_secret_bytes([5; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
        let mut pay_to_key = vec![u8::try_from(public_key.len()).unwrap()];
        pay_to_key.extend_from_slice(&public_key);
        pay_to_key.push(0xac);
        let mut bad_sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest([9; 32]), &secret)
            .serialize_der()
            .to_vec();
        bad_sig.push(0x01);
        let mut bad_script_sig = vec![u8::try_from(bad_sig.len()).unwrap()];
        bad_script_sig.extend_from_slice(&bad_sig);

        let out_a = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xa1; 32]),
            vout: 0,
        };
        let out_b = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xa2; 32]),
            vout: 0,
        };
        let out_c = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xa3; 32]),
            vout: 0,
        };
        let out_d = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xa4; 32]),
            vout: 0,
        };
        let base_utxo = utxo_at(
            regtest,
            1,
            genesis.hash(),
            vec![
                (out_a, coin(500, vec![0x51], 1, false)),
                (out_b, coin(500, pay_to_key.clone(), 1, false)),
                (out_c, coin(500, vec![0x51, 0x6a], 1, false)),
                (out_d, coin(500, vec![0x51], 1, false)),
            ],
        );

        let coinbase_ok = || {
            coinbase_tx(
                regtest,
                2,
                1,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            )
        };
        let tx_parent = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: out_a,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 400,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let tx_child = crate::transaction::Transaction::new(
            1,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: tx_parent.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: out_d,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 800,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let valid_block = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_ok(),
            vec![tx_parent.clone(), tx_child],
        );

        let spend_bad_ecdsa = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: out_b,
                script_sig: bad_script_sig.clone(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 500,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let spend_bad_return = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: out_c,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 500,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let two_bad_txs_block = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_ok(),
            vec![
                tx_parent.clone(),
                spend_bad_ecdsa.clone(),
                spend_bad_return.clone(),
            ],
        );
        let two_bad_reversed_block = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_ok(),
            vec![spend_bad_return, spend_bad_ecdsa.clone()],
        );
        let two_bad_same_tx = crate::transaction::Transaction::new(
            1,
            vec![
                crate::transaction::TxIn {
                    previous_output: out_b,
                    script_sig: bad_script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: out_c,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 900,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let two_bad_same_tx_block = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_ok(),
            vec![two_bad_same_tx],
        );

        let spend_missing = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xff; 32]),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let bad_script_then_missing = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_ok(),
            vec![spend_bad_ecdsa.clone(), spend_missing],
        );
        let bad_script_and_coinbase_over = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            coinbase_tx(
                regtest,
                2,
                2,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_001,
                    script_pubkey: vec![0x51],
                }],
            ),
            vec![spend_bad_ecdsa],
        );

        let mut single_valid = base_utxo.clone();
        let expected_connected = single_valid
            .connect_block(&valid_block, |_| prev_mtp)
            .unwrap();
        let expected_undo = single_valid.encode_tip_undo();

        for threads in [1usize, 2, 4, 8] {
            let mut pool = crate::script_pool::ScriptPool::new(
                crate::script_pool::ScriptThreads::new(threads).unwrap(),
            )
            .unwrap();

            let mut utxo_bad = base_utxo.clone();
            assert_eq!(
                utxo_bad.connect_block_with_pool(&two_bad_txs_block, |_| prev_mtp, &mut pool,),
                Err(super::ConnectError::Script(
                    crate::script::ScriptError::EvalFalse
                )),
                "threads={threads}"
            );
            assert_eq!(utxo_bad, base_utxo);

            assert_eq!(
                utxo_bad.connect_block_with_pool(&two_bad_reversed_block, |_| prev_mtp, &mut pool,),
                Err(super::ConnectError::Script(
                    crate::script::ScriptError::OpReturn
                )),
                "threads={threads}"
            );
            assert_eq!(utxo_bad, base_utxo);

            assert_eq!(
                utxo_bad.connect_block_with_pool(&two_bad_same_tx_block, |_| prev_mtp, &mut pool,),
                Err(super::ConnectError::Script(
                    crate::script::ScriptError::EvalFalse
                )),
                "threads={threads}"
            );
            assert_eq!(utxo_bad, base_utxo);

            assert_eq!(
                utxo_bad
                    .connect_block_with_pool(&bad_script_then_missing, |_| prev_mtp, &mut pool,),
                Err(super::ConnectError::MissingInputs),
                "threads={threads}"
            );
            assert_eq!(utxo_bad, base_utxo);

            assert_eq!(
                utxo_bad.connect_block_with_pool(
                    &bad_script_and_coinbase_over,
                    |_| prev_mtp,
                    &mut pool,
                ),
                Err(super::ConnectError::CoinbaseAmount),
                "threads={threads}"
            );
            assert_eq!(utxo_bad, base_utxo);

            let connected = utxo_bad
                .connect_block_with_pool(&valid_block, |_| prev_mtp, &mut pool)
                .unwrap();
            assert_eq!(connected, expected_connected);
            assert_eq!(utxo_bad, single_valid);
            assert_eq!(utxo_bad.encode_tip_undo(), expected_undo);
        }
    }

    #[test]
    fn decode_block_disconnect_refuses_a_spend_of_an_output_the_block_does_not_have() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let transaction = |previous_output, outputs: &[&[u8]]| {
            crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                outputs
                    .iter()
                    .map(|script_pubkey| crate::transaction::TxOut {
                        value: 1_000,
                        script_pubkey: script_pubkey.to_vec(),
                    })
                    .collect(),
                0,
            )
            .unwrap()
        };
        let old_output = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([7; 32]),
            vout: 0,
        };
        let parent = transaction(old_output, &[&[0x51], &[0x6a]]);
        let parent_output = |vout| crate::transaction::OutPoint {
            txid: parent.txid(),
            vout,
        };
        let is_accepted = |vouts: &[u32]| {
            let children = vouts.iter().enumerate().map(|(index, &vout)| {
                transaction(parent_output(vout), &vec![[0x51].as_slice(); index + 1])
            });
            let coinbase = coinbase_tx(
                regtest,
                2,
                1,
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = build_checked_block(
                regtest,
                2,
                genesis.hash(),
                genesis.time,
                coinbase,
                std::iter::once(parent.clone()).chain(children).collect(),
            );
            let spent = [(
                crate::transaction::NonNullOutPoint::new(old_output).unwrap(),
                coin(3_000, vec![0x51], 1, false),
            )];
            let raw_undo = crate::undo::encode_undo(block.position().hash(), &spent, &[]);
            super::decode_block_disconnect(&block, &raw_undo).is_some()
        };

        assert!(is_accepted(&[0]));
        assert!(!is_accepted(&[1]));
        assert!(!is_accepted(&[2]));
        assert!(!is_accepted(&[0, 0]));
    }

    #[test]
    fn decode_block_disconnect_and_stats_cover_spends_overwrites_and_corrupt_undo() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let cb1 = coinbase_tx(
            regtest,
            1,
            10,
            vec![
                crate::transaction::TxOut {
                    value: 3_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 2_000_000_000,
                    script_pubkey: vec![0x6a, 0x01, 0x42],
                },
            ],
        );
        let cb1_txid = cb1.txid();
        let b1 = build_checked_block(regtest, 1, genesis.hash(), genesis.time, cb1, Vec::new());

        let mut utxo = super::UtxoSet::new(regtest);
        let stats_genesis = utxo.stats(None).unwrap();
        assert_eq!(stats_genesis.height(), 0);
        assert_eq!(stats_genesis.best_block(), genesis.hash());
        assert_eq!(stats_genesis.transactions(), 0);
        assert_eq!(stats_genesis.txouts(), 0);
        assert_eq!(stats_genesis.bogosize(), 0);
        assert_eq!(stats_genesis.total_amount(), 0);

        utxo.connect_block(&b1, |_| genesis.time).unwrap();
        let undo_1 = utxo.encode_tip_undo();
        let decoded_1 = super::decode_block_disconnect(&b1, &undo_1).unwrap();
        assert_eq!(decoded_1.block_hash, b1.position().hash());
        assert_eq!(decoded_1.created.len(), 1);
        assert!(decoded_1.spent.is_empty());
        assert!(decoded_1.overwritten.is_empty());

        let stats_1 = utxo.stats(None).unwrap();
        assert_eq!(stats_1.height(), 1);
        assert_eq!(stats_1.best_block(), b1.position().hash());
        assert_eq!(stats_1.transactions(), 1);
        assert_eq!(stats_1.txouts(), 1);
        assert_eq!(stats_1.bogosize(), 51);
        assert_eq!(stats_1.total_amount(), 3_000_000_000);
        assert_ne!(
            stats_1.hash_serialized_3(),
            stats_genesis.hash_serialized_3()
        );
        let mut expected_bytes = Vec::new();
        crate::serialize::Encode::encode(
            &crate::transaction::OutPoint {
                txid: cb1_txid,
                vout: 0,
            },
            &mut expected_bytes,
        );
        crate::serialize::Encode::encode(&3u32, &mut expected_bytes);
        crate::serialize::Encode::encode(&3_000_000_000i64, &mut expected_bytes);
        crate::serialize::write_compact_size(&mut expected_bytes, 1);
        expected_bytes.push(0x51);
        assert_eq!(
            stats_1.hash_serialized_3(),
            Some(bitcoin_hashes::sha256d::Hash::hash(&expected_bytes))
        );

        let mut bad_version = undo_1.clone();
        bad_version[0] ^= 0xFF;
        assert!(super::decode_block_disconnect(&b1, &bad_version).is_none());

        let mut bad_hash = undo_1.clone();
        bad_hash[4] ^= 0x01;
        assert!(super::decode_block_disconnect(&b1, &bad_hash).is_none());

        let mut trailing = undo_1.clone();
        trailing.push(0x00);
        assert!(super::decode_block_disconnect(&b1, &trailing).is_none());

        assert!(super::decode_block_disconnect(&b1, &undo_1[..10]).is_none());

        let seed_op = crate::transaction::OutPoint {
            txid: cb1_txid,
            vout: 0,
        };
        let mut utxo_spend = utxo_at(
            regtest,
            101,
            b1.position().hash(),
            vec![(seed_op, coin(3_000_000_000, vec![0x51], 1, true))],
        );
        let tx_a = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: seed_op,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 1_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 2_000_000_000,
                    script_pubkey: vec![0x51, 0x51],
                },
            ],
            0,
        )
        .unwrap();
        let tx_a_id = tx_a.txid();
        let tx_b = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: tx_a_id,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 900_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let cb102 = coinbase_tx(
            regtest,
            102,
            20,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b102 = build_checked_block(
            regtest,
            102,
            b1.position().hash(),
            genesis.time + 100,
            cb102,
            vec![tx_a, tx_b],
        );
        let stats_before_102 = utxo_spend.stats(None).unwrap();
        utxo_spend
            .connect_block(&b102, |_| genesis.time + 100)
            .unwrap();
        let undo_102 = utxo_spend.encode_tip_undo();
        let decoded_102 = super::decode_block_disconnect(&b102, &undo_102).unwrap();
        assert_eq!(decoded_102.spent.len(), 1);
        assert_eq!(decoded_102.created.len(), 3);
        let stats_102 = utxo_spend.stats(None).unwrap();
        assert_eq!(stats_102.transactions(), 3);
        assert_eq!(stats_102.txouts(), 3);
        assert_eq!(stats_102.total_amount(), 7_900_000_000);
        assert_eq!(stats_102.bogosize(), 51 + 52 + 51);

        let mut utxo_regular_spend = utxo_at(
            regtest,
            101,
            b1.position().hash(),
            vec![(seed_op, coin(3_000_000_000, vec![0x51], 1, false))],
        );
        utxo_regular_spend
            .connect_block(&b102, |_| genesis.time + 100)
            .unwrap();
        let undo_reg = utxo_regular_spend.encode_tip_undo();
        let decoded_reg = super::decode_block_disconnect(&b102, &undo_reg).unwrap();
        assert_eq!(decoded_reg.spent.len(), 1);
        assert!(!decoded_reg.spent[0].1.is_coinbase());

        let not_a_repeat = crate::undo::encode_undo(
            b102.position().hash(),
            &decoded_102.spent,
            &decoded_102.spent,
        );
        assert!(super::decode_block_disconnect(&b102, &not_a_repeat).is_none());

        let mut forest_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            64,
            crate::utxo_forest::ForestConfig::for_chain(std::num::NonZeroUsize::new(256).unwrap()),
        )
        .unwrap();
        let seed_nn = crate::transaction::NonNullOutPoint::new(seed_op).unwrap();
        let _ = forest
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: vec![(
                    seed_nn,
                    crate::utxo_forest::ForestCoin::new(
                        crate::transaction::Amount::from_satoshis(3_000_000_000).unwrap(),
                        crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                        std::num::NonZeroU32::new(1).unwrap(),
                        true,
                        crate::utxo_forest::OutNum::new(0).unwrap(),
                    ),
                )],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let keys_in_nursery =
            block_prefetch_outpoints(&b102, &forest, super::Bip30Check::SkipPostBip34);
        assert!(keys_in_nursery.is_empty());

        let prep = forest
            .prepare_flush_all(&mut forest_storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);
        let keys_on_disk =
            block_prefetch_outpoints(&b102, &forest, super::Bip30Check::SkipPostBip34);
        assert_eq!(keys_on_disk, vec![seed_nn]);

        let mut seed_bitset = crate::swiftsync::SpentBitset::all_spent(1);
        seed_bitset.mark_unspent(crate::utxo_forest::OutNum::new(0).unwrap());
        let mut forest_utxo = super::UtxoSet::from_forest(
            regtest,
            101,
            b1.position().hash(),
            1,
            1,
            Some(seed_bitset.clone()),
            forest,
        );
        let forest_stats_before = forest_utxo.stats(Some(&forest_storage)).unwrap();
        assert_eq!(forest_stats_before, stats_before_102);
        let mut script_pool = crate::script_pool::ScriptPool::single_thread();
        let connected_102 = forest_utxo
            .connect_block_with_storage(
                Some(&forest_storage),
                &b102,
                super::Bip30Check::SkipPostBip34,
                |_| genesis.time + 100,
                &mut script_pool,
            )
            .unwrap();
        let decoded_forest_102 =
            super::decode_block_disconnect(&b102, &connected_102.raw_undo).unwrap();
        let first_out_num_102 = forest_utxo.next_out_num() - u64::from(b102.outputs_count());
        let range_102 = crate::swiftsync::BlockOutRange::new(
            first_out_num_102,
            std::num::NonZeroU32::new(b102.outputs_count()).unwrap(),
        )
        .unwrap();
        forest_utxo.disconnect_decoded_in_nursery(
            &decoded_forest_102,
            b1.position().hash(),
            range_102,
        );
        assert_eq!(
            forest_utxo.stats(Some(&forest_storage)).unwrap(),
            stats_before_102
        );
        assert_eq!(forest_utxo, forest_utxo);
        let mut other_forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            64,
            crate::utxo_forest::ForestConfig::for_chain(std::num::NonZeroUsize::new(256).unwrap()),
        )
        .unwrap();
        let _ = other_forest
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: vec![(
                    seed_nn,
                    crate::utxo_forest::ForestCoin::new(
                        crate::transaction::Amount::from_satoshis(1).unwrap(),
                        crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                        std::num::NonZeroU32::new(1).unwrap(),
                        true,
                        crate::utxo_forest::OutNum::new(0).unwrap(),
                    ),
                )],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let other_forest_utxo = super::UtxoSet::from_forest(
            regtest,
            101,
            b1.position().hash(),
            1,
            1,
            Some(seed_bitset),
            other_forest,
        );
        assert_ne!(forest_utxo, other_forest_utxo);
        let mut forest_without_bitset = forest_utxo.clone();
        forest_without_bitset.spent_bitset = None;
        assert_ne!(forest_utxo, forest_without_bitset);

        let live_coins = utxo.nursery_live_coins();
        assert_eq!(live_coins.len() as u64, utxo.coins_count());
        assert!(
            live_coins
                .iter()
                .all(|(_, coin)| coin.value().satoshis() > 0)
        );

        let mut other_net = utxo.clone();
        other_net.network = crate::chainparams::Network::Mainnet;
        assert_ne!(utxo, other_net);
        let mut other_height = utxo.clone();
        other_height.height = 99;
        assert_ne!(utxo, other_height);
        let mut other_best = utxo.clone();
        other_best.best_block = genesis.hash();
        assert_ne!(utxo, other_best);
        let mut other_coins = utxo.clone();
        other_coins.coins_count = 99;
        assert_ne!(utxo, other_coins);
        let mut other_out = utxo.clone();
        other_out.next_out_num = 99;
        assert_ne!(utxo, other_out);
        let mut other_bitset = utxo.clone();
        other_bitset.spent_bitset = Some(crate::swiftsync::SpentBitset::new());
        assert_ne!(utxo, other_bitset);
        let mut other_metrics = utxo.clone();
        other_metrics.counters.flushes_total = 1;
        assert_ne!(utxo, other_metrics);
        let mut other_undo = utxo.clone();
        if let super::CoinBackend::NurseryOnly { undo, .. } = &mut other_undo.backend {
            undo.clear();
        }
        assert_ne!(utxo, other_undo);
    }

    #[test]
    fn spent_bitset_connect_disconnect_reconnect_matches_across_spends_op_return_and_intra_block() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut utxo = super::UtxoSet::new(regtest);
        let mut prev_hash = genesis.hash();
        let mut cb1_txid = bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
        for height in 1..=101usize {
            let outputs = if height == 1 {
                vec![
                    crate::transaction::TxOut {
                        value: 5_000_000_000,
                        script_pubkey: vec![0x51],
                    },
                    crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0xaa],
                    },
                ]
            } else {
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }]
            };
            let cb = coinbase_tx(regtest, height, height as u32, outputs);
            if height == 1 {
                cb1_txid = cb.txid();
            }
            let block = build_checked_block(
                regtest,
                height,
                prev_hash,
                genesis.time + (height as u32) - 1,
                cb,
                Vec::new(),
            );
            prev_hash = block.header().hash();
            utxo.connect_block(&block, |h| genesis.time + (h as u32))
                .unwrap();
        }

        let bitset_101 = utxo.spent_bitset().unwrap().clone();
        assert_eq!(bitset_101.len(), 102);
        assert_eq!(bitset_101.unspent_count(), 101);
        assert!(!bitset_101.is_spent(0));
        assert!(bitset_101.is_spent(1));

        let tx_a = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: cb1_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 2_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 2_500_000_000,
                    script_pubkey: vec![0x51],
                },
            ],
            0,
        )
        .unwrap();
        let tx_b = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: tx_a.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 1_900_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xbb, 0xcc],
                },
            ],
            0,
        )
        .unwrap();
        let cb102 = coinbase_tx(
            regtest,
            102,
            102,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b102 = build_checked_block(
            regtest,
            102,
            prev_hash,
            genesis.time + 101,
            cb102,
            vec![tx_a, tx_b],
        );
        utxo.connect_block(&b102, |h| genesis.time + (h as u32))
            .unwrap();
        let after_first_connect = utxo.spent_bitset().unwrap().clone();
        assert_eq!(after_first_connect.len(), 107);
        assert!(after_first_connect.is_spent(0));
        assert!(after_first_connect.is_spent(1));
        assert!(!after_first_connect.is_spent(102));
        assert!(after_first_connect.is_spent(103));
        assert!(!after_first_connect.is_spent(104));
        assert!(!after_first_connect.is_spent(105));
        assert!(after_first_connect.is_spent(106));

        utxo.disconnect_tip(super::DisconnectTip {
            block_hash: b102.header().hash(),
            prev_hash,
        });
        assert_eq!(utxo.spent_bitset().unwrap(), &bitset_101);

        utxo.connect_block(&b102, |h| genesis.time + (h as u32))
            .unwrap();
        assert_eq!(utxo.spent_bitset().unwrap(), &after_first_connect);
    }

    #[test]
    fn post_bip34_blocks_issue_zero_bip30_output_disk_probes() {
        let regtest = crate::chainparams::Network::Regtest;
        let mainnet = crate::chainparams::Network::Mainnet;
        let genesis = regtest.genesis();
        let prev_mtp = genesis.time;

        let mut storage = crate::grid::sim::SimStorage::new();
        let cfg = crate::utxo_forest::ForestConfig::for_chain(
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET,
        );
        let mut forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            256,
            cfg,
        )
        .unwrap();

        let cb1 = coinbase_tx(
            regtest,
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb1_outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(cb1.txid(), 0);
        let cb2 = coinbase_tx(
            regtest,
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb2_outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(cb2.txid(), 0);

        let _ = forest
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: vec![
                    (
                        cb1_outpoint,
                        crate::utxo_forest::ForestCoin::new(
                            crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
                            crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                            std::num::NonZeroU32::new(1).unwrap(),
                            true,
                            crate::utxo_forest::OutNum::new(0).unwrap(),
                        ),
                    ),
                    (
                        cb2_outpoint,
                        crate::utxo_forest::ForestCoin::new(
                            crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
                            crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                            std::num::NonZeroU32::new(1).unwrap(),
                            true,
                            crate::utxo_forest::OutNum::new(1).unwrap(),
                        ),
                    ),
                ],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);
        assert!(forest.might_exist_on_disk(cb2_outpoint));

        let b2_regtest = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            cb2.clone(),
            Vec::new(),
        );
        assert!(b2_regtest.height() >= regtest.bip34_height());
        let post_bip34_keys =
            block_prefetch_outpoints(&b2_regtest, &forest, super::Bip30Check::SkipPostBip34);
        assert!(post_bip34_keys.is_empty());

        let pre_bip34_keys =
            block_prefetch_outpoints(&b2_regtest, &forest, super::Bip30Check::Enforce);
        assert_eq!(pre_bip34_keys, vec![cb2_outpoint]);

        let reg_tx_on_disk = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: cb1.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_ffff,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 1_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 2_000_000,
                    script_pubkey: vec![0x51],
                },
            ],
            0,
        )
        .unwrap();
        let reg_out_disk =
            crate::transaction::NonNullOutPoint::from_txid_vout(reg_tx_on_disk.txid(), 0);
        let reg_out_absent =
            crate::transaction::NonNullOutPoint::from_txid_vout(reg_tx_on_disk.txid(), 1);
        let mut forest_with_reg = forest.clone();
        let mut storage_with_reg = storage.clone();
        let _ = forest_with_reg
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: vec![(
                    reg_out_disk,
                    crate::utxo_forest::ForestCoin::new(
                        crate::transaction::Amount::from_satoshis(1_000_000).unwrap(),
                        crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                        std::num::NonZeroU32::new(1).unwrap(),
                        false,
                        crate::utxo_forest::OutNum::new(2).unwrap(),
                    ),
                )],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let prep_reg = forest_with_reg
            .prepare_flush_all(&mut storage_with_reg, true)
            .unwrap()
            .unwrap();
        forest_with_reg.finish_flush(prep_reg);
        assert!(forest_with_reg.might_exist_on_disk(reg_out_disk));
        assert!(!forest_with_reg.might_exist_on_disk(reg_out_absent));

        let b2_with_reg = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            cb2.clone(),
            vec![reg_tx_on_disk.clone()],
        );
        let post_reg_keys = block_prefetch_outpoints(
            &b2_with_reg,
            &forest_with_reg,
            super::Bip30Check::SkipPostBip34,
        );
        assert_eq!(post_reg_keys, vec![cb1_outpoint]);
        let pre_reg_keys =
            block_prefetch_outpoints(&b2_with_reg, &forest_with_reg, super::Bip30Check::Enforce);
        assert_eq!(pre_reg_keys, vec![cb2_outpoint, reg_out_disk, cb1_outpoint]);

        let mut forest_in_nursery = forest_with_reg.clone();
        let _ = forest_in_nursery
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: vec![
                    (
                        cb2_outpoint,
                        crate::utxo_forest::ForestCoin::new(
                            crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
                            crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                            std::num::NonZeroU32::new(2).unwrap(),
                            true,
                            crate::utxo_forest::OutNum::new(3).unwrap(),
                        ),
                    ),
                    (
                        reg_out_disk,
                        crate::utxo_forest::ForestCoin::new(
                            crate::transaction::Amount::from_satoshis(1_000_000).unwrap(),
                            crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                            std::num::NonZeroU32::new(2).unwrap(),
                            false,
                            crate::utxo_forest::OutNum::new(4).unwrap(),
                        ),
                    ),
                ],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let nursery_shadowed_keys =
            block_prefetch_outpoints(&b2_with_reg, &forest_in_nursery, super::Bip30Check::Enforce);
        assert_eq!(nursery_shadowed_keys, vec![cb1_outpoint]);

        let mut script_pool = crate::script_pool::ScriptPool::single_thread();
        let mut utxo_nursery_dup_cb = super::UtxoSet::from_forest(
            regtest,
            1,
            genesis.hash(),
            4,
            5,
            None,
            forest_in_nursery.clone(),
        );
        assert_eq!(
            utxo_nursery_dup_cb
                .connect_block_with_storage(
                    Some(&storage_with_reg),
                    &b2_regtest,
                    super::Bip30Check::SkipPostBip34,
                    |_| prev_mtp,
                    &mut script_pool,
                )
                .err(),
            Some(super::ConnectError::DuplicateTxId)
        );

        let cb3 = coinbase_tx(
            regtest,
            2,
            3,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b2_dup_reg_in_nursery = build_checked_block(
            regtest,
            2,
            genesis.hash(),
            prev_mtp,
            cb3,
            vec![reg_tx_on_disk],
        );
        let mut utxo_nursery_dup_reg =
            super::UtxoSet::from_forest(regtest, 1, genesis.hash(), 4, 5, None, forest_in_nursery);
        assert_eq!(
            utxo_nursery_dup_reg
                .connect_block_with_storage(
                    Some(&storage_with_reg),
                    &b2_dup_reg_in_nursery,
                    super::Bip30Check::SkipPostBip34,
                    |_| prev_mtp,
                    &mut script_pool,
                )
                .err(),
            Some(super::ConnectError::DuplicateTxId)
        );

        let bip34_h = mainnet.bip34_height().get();
        let cb_at_bip34 = coinbase_tx(
            mainnet,
            bip34_h,
            bip34_h as u32,
            vec![crate::transaction::TxOut {
                value: 1_250_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb_at_bip34_out =
            crate::transaction::NonNullOutPoint::from_txid_vout(cb_at_bip34.txid(), 0);
        let mut storage_at_bip34 = crate::grid::sim::SimStorage::new();
        let mut forest_at_bip34 = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            256,
            cfg,
        )
        .unwrap();
        let _ = forest_at_bip34
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: vec![(
                    cb_at_bip34_out,
                    crate::utxo_forest::ForestCoin::new(
                        crate::transaction::Amount::from_satoshis(1_250_000_000).unwrap(),
                        crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                        std::num::NonZeroU32::new(1).unwrap(),
                        true,
                        crate::utxo_forest::OutNum::new(0).unwrap(),
                    ),
                )],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let prep_bip34 = forest_at_bip34
            .prepare_flush_all(&mut storage_at_bip34, true)
            .unwrap()
            .unwrap();
        forest_at_bip34.finish_flush(prep_bip34);
        let b_at_bip34 = build_checked_block(
            mainnet,
            bip34_h,
            mainnet.genesis().hash(),
            mainnet.genesis().time,
            cb_at_bip34,
            Vec::new(),
        );
        assert_eq!(b_at_bip34.height(), mainnet.bip34_height());
        let mut utxo_at_bip34 = super::UtxoSet::from_forest(
            mainnet,
            bip34_h - 1,
            mainnet.genesis().hash(),
            1,
            1,
            None,
            forest_at_bip34,
        );
        assert_eq!(
            utxo_at_bip34
                .connect_block_with_storage(
                    Some(&storage_at_bip34),
                    &b_at_bip34,
                    super::Bip30Check::Enforce,
                    |_| mainnet.genesis().time,
                    &mut script_pool,
                )
                .err(),
            Some(super::ConnectError::DuplicateTxId)
        );

        let after_bip34_h = bip34_h + 1;
        let cb_after_bip34 = coinbase_tx(
            mainnet,
            after_bip34_h,
            after_bip34_h as u32,
            vec![crate::transaction::TxOut {
                value: 1_250_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let b_after_bip34 = build_checked_block(
            mainnet,
            after_bip34_h,
            mainnet.genesis().hash(),
            mainnet.genesis().time,
            cb_after_bip34,
            Vec::new(),
        );
        let mut utxo_after_bip34 = super::UtxoSet::from_forest(
            mainnet,
            bip34_h,
            mainnet.genesis().hash(),
            2,
            2,
            None,
            forest.clone(),
        );
        utxo_after_bip34
            .connect_block_with_storage(
                Some(&storage),
                &b_after_bip34,
                super::Bip30Check::SkipPostBip34,
                |_| mainnet.genesis().time,
                &mut script_pool,
            )
            .unwrap();

        let mut utxo_post_bip34 =
            super::UtxoSet::from_forest(regtest, 1, genesis.hash(), 2, 2, None, forest.clone());
        utxo_post_bip34
            .connect_block_with_storage(
                Some(&storage),
                &b2_regtest,
                super::Bip30Check::SkipPostBip34,
                |_| prev_mtp,
                &mut script_pool,
            )
            .unwrap();

        let mainnet_genesis = mainnet.genesis();
        let cb2_mainnet = coinbase_tx(
            mainnet,
            2,
            2,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let cb2_mainnet_out =
            crate::transaction::NonNullOutPoint::from_txid_vout(cb2_mainnet.txid(), 0);
        let mut mainnet_storage = crate::grid::sim::SimStorage::new();
        let mut mainnet_forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            256,
            cfg,
        )
        .unwrap();
        let _ = mainnet_forest
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: vec![(
                    cb2_mainnet_out,
                    crate::utxo_forest::ForestCoin::new(
                        crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
                        crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                        std::num::NonZeroU32::new(1).unwrap(),
                        true,
                        crate::utxo_forest::OutNum::new(0).unwrap(),
                    ),
                )],
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let prep_m = mainnet_forest
            .prepare_flush_all(&mut mainnet_storage, true)
            .unwrap()
            .unwrap();
        mainnet_forest.finish_flush(prep_m);
        let b2_mainnet = build_checked_block(
            mainnet,
            2,
            mainnet_genesis.hash(),
            mainnet_genesis.time,
            cb2_mainnet,
            Vec::new(),
        );
        assert!(b2_mainnet.height() < mainnet.bip34_height());
        let mut utxo_pre_bip34 = super::UtxoSet::from_forest(
            mainnet,
            1,
            mainnet_genesis.hash(),
            1,
            1,
            None,
            mainnet_forest,
        );
        assert_eq!(
            utxo_pre_bip34
                .connect_block_with_storage(
                    Some(&mainnet_storage),
                    &b2_mainnet,
                    super::Bip30Check::Enforce,
                    |_| mainnet_genesis.time,
                    &mut script_pool,
                )
                .err(),
            Some(super::ConnectError::DuplicateTxId)
        );
    }

    #[test]
    fn nursery_only_and_forest_connect_block_match_undo_and_nursery_state() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let storage = crate::grid::sim::SimStorage::new();
        let cfg = crate::utxo_forest::ForestConfig::for_chain(
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET,
        );
        let forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            256,
            cfg,
        )
        .unwrap();

        let mut nursery_utxo = super::UtxoSet::new(regtest);
        let mut forest_utxo = super::UtxoSet::from_forest(
            regtest,
            0,
            genesis.hash(),
            0,
            0,
            Some(crate::swiftsync::SpentBitset::new()),
            forest,
        );
        let mut script_pool = crate::script_pool::ScriptPool::single_thread();

        let output = |value| crate::transaction::TxOut {
            value,
            script_pubkey: vec![0x51],
        };
        let spend = |inputs: Vec<_>, values: &[i64]| {
            crate::transaction::Transaction::new(
                1,
                inputs
                    .into_iter()
                    .map(|(txid, vout)| crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint { txid, vout },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    })
                    .collect(),
                values.iter().copied().map(output).collect(),
                0,
            )
            .unwrap()
        };
        let mut connect =
            |nursery: &mut super::UtxoSet, forest: &mut super::UtxoSet, outputs, transactions| {
                let height = nursery.height() + 1;
                let block = build_checked_block(
                    regtest,
                    height,
                    nursery.best_block(),
                    genesis.time,
                    coinbase_tx(regtest, height, u32::try_from(height).unwrap(), outputs),
                    transactions,
                );
                let nursery_outcome = nursery
                    .connect_block_with_storage(
                        None,
                        &block,
                        super::Bip30Check::Enforce,
                        |_| genesis.time,
                        &mut script_pool,
                    )
                    .unwrap();
                let forest_outcome = forest
                    .connect_block_with_storage(
                        Some(&storage),
                        &block,
                        super::Bip30Check::Enforce,
                        |_| genesis.time,
                        &mut script_pool,
                    )
                    .unwrap();
                assert_eq!(nursery_outcome.raw_undo, forest_outcome.raw_undo);
                assert_eq!(
                    nursery_outcome.batch_rollback.nursery_undo,
                    forest_outcome.batch_rollback.nursery_undo
                );
                assert_eq!(nursery.height(), forest.height());
                assert_eq!(nursery.best_block(), forest.best_block());
                assert_eq!(nursery.coins_count(), forest.coins_count());
                assert_eq!(nursery.next_out_num(), forest.next_out_num());
                assert_eq!(nursery.spent_bitset(), forest.spent_bitset());
                assert_eq!(nursery.nursery(), forest.nursery());

                let decoded =
                    super::decode_block_disconnect(&block, &forest_outcome.raw_undo).unwrap();
                let super::CoinBackend::NurseryOnly { undo, .. } = &nursery.backend else {
                    panic!("expected NurseryOnly");
                };
                let tip = undo.last().unwrap();
                assert_eq!(tip.created, decoded.created);
                assert_eq!(tip.spent, decoded.spent);
                assert_eq!(tip.overwritten, decoded.overwritten);
                assert_eq!(tip.spent.capacity(), tip.spent.len());
                (
                    block.coinbase().txid(),
                    nursery_outcome.batch_rollback,
                    forest_outcome.batch_rollback,
                )
            };

        let (first, _, _) = connect(
            &mut nursery_utxo,
            &mut forest_utxo,
            vec![
                output(2_000_000_000),
                output(3_000_000_000),
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0x42],
                },
            ],
            Vec::new(),
        );
        let reward = || vec![output(5_000_000_000)];
        let (second, _, _) = connect(&mut nursery_utxo, &mut forest_utxo, reward(), Vec::new());
        for _ in 3..=super::COINBASE_MATURITY_BLOCKS {
            connect(&mut nursery_utxo, &mut forest_utxo, reward(), Vec::new());
        }
        let absent = crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
            txid: first,
            vout: 9,
        })
        .unwrap();
        assert_eq!(nursery_utxo.coin(None, absent), Ok(None));
        let created = crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint {
            txid: first,
            vout: 1,
        })
        .unwrap();
        let coin = nursery_utxo.coin(None, created).unwrap().unwrap();
        assert_eq!(coin.output().value().satoshis(), 3_000_000_000);
        assert_eq!(forest_utxo.coin(Some(&storage), created), Ok(Some(coin)));
        assert_eq!(forest_utxo.coin(Some(&storage), absent), Ok(None));
        assert_eq!(
            forest_utxo.coin(None, absent),
            Err(super::missing_storage())
        );

        let before_spends = nursery_utxo.clone();

        let split = spend(
            vec![(first, 0), (first, 1)],
            &[2_500_000_000, 2_400_000_000],
        );
        let split_id = split.txid();
        let child = spend(
            vec![(split_id, 0)],
            &[800_000_000, 700_000_000, 900_000_000],
        );
        let child_id = child.txid();
        connect(
            &mut nursery_utxo,
            &mut forest_utxo,
            reward(),
            vec![split, child],
        );
        let nursery_before = nursery_utxo.clone();
        let forest_before = forest_utxo.clone();

        let combine = spend(
            vec![(split_id, 1), (child_id, 0), (child_id, 2), (second, 0)],
            &[4_000_000_000, 5_000_000_000],
        );
        let (_, nursery_rollback, forest_rollback) =
            connect(&mut nursery_utxo, &mut forest_utxo, reward(), vec![combine]);
        nursery_utxo.rollback_batch_block(nursery_rollback);
        forest_utxo.rollback_batch_block(forest_rollback);
        assert_eq!(nursery_utxo, nursery_before);
        assert_eq!(forest_utxo, forest_before);

        nursery_utxo.disconnect_tip(super::DisconnectTip {
            block_hash: nursery_before.best_block(),
            prev_hash: before_spends.best_block(),
        });
        assert_eq!(nursery_utxo, before_spends);
    }

    #[test]
    fn untracked_utxo_set_skips_bitset_across_connect_rollback_disconnect_and_reorg() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let storage = crate::grid::sim::SimStorage::new();
        let cfg = crate::utxo_forest::ForestConfig::for_chain(
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET,
        );
        let forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            256,
            cfg,
        )
        .unwrap();

        let mut nursery_utxo = super::UtxoSet::new_with_nursery_bytes_and_tracking(
            regtest,
            crate::utxo_forest::DEFAULT_NURSERY_BYTES_BUDGET,
            false,
        );
        let mut forest_utxo =
            super::UtxoSet::from_forest(regtest, 0, genesis.hash(), 0, 0, None, forest);
        assert!(nursery_utxo.spent_bitset().is_none());
        assert!(forest_utxo.spent_bitset().is_none());

        let mut script_pool = crate::script_pool::ScriptPool::single_thread();
        let reward = || {
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }]
        };
        let b1 = build_checked_block(
            regtest,
            1,
            genesis.hash(),
            genesis.time,
            coinbase_tx(regtest, 1, 1, reward()),
            Vec::new(),
        );
        let b2 = build_checked_block(
            regtest,
            2,
            b1.header().hash(),
            genesis.time,
            coinbase_tx(regtest, 2, 2, reward()),
            Vec::new(),
        );

        let n1 = nursery_utxo
            .connect_block_with_storage(
                None,
                &b1,
                super::Bip30Check::Enforce,
                |_| genesis.time,
                &mut script_pool,
            )
            .unwrap();
        let f1 = forest_utxo
            .connect_block_with_storage(
                Some(&storage),
                &b1,
                super::Bip30Check::Enforce,
                |_| genesis.time,
                &mut script_pool,
            )
            .unwrap();
        assert!(n1.batch_rollback.bitset_disconnect.is_none());
        assert!(f1.batch_rollback.bitset_disconnect.is_none());
        assert!(nursery_utxo.spent_bitset().is_none());
        assert!(forest_utxo.spent_bitset().is_none());

        let n2 = nursery_utxo
            .connect_block_with_storage(
                None,
                &b2,
                super::Bip30Check::Enforce,
                |_| genesis.time,
                &mut script_pool,
            )
            .unwrap();
        let f2 = forest_utxo
            .connect_block_with_storage(
                Some(&storage),
                &b2,
                super::Bip30Check::Enforce,
                |_| genesis.time,
                &mut script_pool,
            )
            .unwrap();
        assert!(n2.batch_rollback.bitset_disconnect.is_none());
        assert!(f2.batch_rollback.bitset_disconnect.is_none());

        let rebuilt_nursery = nursery_utxo.rebuild_nursery_spent_bitset();
        assert_eq!(rebuilt_nursery.len(), 2);
        assert_eq!(rebuilt_nursery.unspent_count(), 2);
        assert!(!rebuilt_nursery.is_spent(0));
        assert!(!rebuilt_nursery.is_spent(1));

        nursery_utxo.rollback_batch_block(n2.batch_rollback);
        forest_utxo.rollback_batch_block(f2.batch_rollback);
        assert!(nursery_utxo.spent_bitset().is_none());
        assert!(forest_utxo.spent_bitset().is_none());

        nursery_utxo.disconnect_tip(super::DisconnectTip {
            block_hash: b1.header().hash(),
            prev_hash: genesis.hash(),
        });
        assert_eq!(nursery_utxo.height(), 0);
        assert!(nursery_utxo.spent_bitset().is_none());

        forest_utxo.clear_forest_nursery();
        forest_utxo.set_tip_after_reorg(
            0,
            genesis.hash(),
            0,
            0,
            super::BitsetReorg::ResetToGenesis,
        );
        assert!(forest_utxo.spent_bitset().is_none());
    }

    #[test]
    fn coins_resolves_nursery_and_forest_in_one_batch() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let make_outpoint = |tag: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&tag.to_le_bytes());
            crate::transaction::NonNullOutPoint::from_txid_vout(
                bitcoin_hashes::sha256d::Hash::from_byte_array(bytes),
                0,
            )
        };
        let make_coin = |value: i64, out_num: u64| {
            crate::utxo_forest::ForestCoin::new(
                crate::transaction::Amount::from_satoshis(value).unwrap(),
                crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                crate::utxo_forest::OutNum::new(out_num).unwrap(),
            )
        };

        let mut storage = crate::grid::sim::SimStorage::new();
        let cfg = crate::utxo_forest::ForestConfig::for_chain(
            std::num::NonZeroUsize::new(1 << 20).unwrap(),
        );
        let mut forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            256,
            cfg,
        )
        .unwrap();

        let mut cold_entries = Vec::new();
        for index in 0..32u32 {
            cold_entries.push((
                make_outpoint(index + 1),
                make_coin(10_000 + i64::from(index), u64::from(index)),
            ));
        }
        let _ = forest
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: cold_entries.clone(),
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let prep = forest
            .prepare_flush_all(&mut storage, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);

        let nursery_live_key = make_outpoint(100);
        let nursery_live_coin = make_coin(55_000, 32);
        let nursery_spent_key = cold_entries[0].0;
        let _ = forest
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: vec![(nursery_live_key, nursery_live_coin.clone())],
                spent: vec![cold_entries[0].clone()],
                overwritten: Vec::new(),
            });

        let forest_utxo =
            super::UtxoSet::from_forest(regtest, 1, genesis.hash(), 32, 33, None, forest);

        let memory_only = forest_utxo
            .coins(None, &[nursery_live_key, nursery_spent_key])
            .unwrap();
        assert_eq!(memory_only, vec![Some(nursery_live_coin.clone()), None]);
        assert_eq!(forest_utxo.forest_prefetch_calls(), 0);

        let cold_a = cold_entries[1].0;
        let cold_b = cold_entries[17].0;
        let cold_c = cold_entries[31].0;
        let absent = make_outpoint(999);
        let batch_keys = [
            nursery_live_key,
            cold_a,
            nursery_spent_key,
            cold_b,
            absent,
            cold_a,
            cold_c,
        ];
        let batch = forest_utxo.coins(Some(&storage), &batch_keys).unwrap();
        assert_eq!(
            batch,
            vec![
                Some(nursery_live_coin.clone()),
                Some(cold_entries[1].1.clone()),
                None,
                Some(cold_entries[17].1.clone()),
                None,
                Some(cold_entries[1].1.clone()),
                Some(cold_entries[31].1.clone()),
            ]
        );
        assert_eq!(forest_utxo.forest_prefetch_calls(), 1);
        assert_eq!(
            forest_utxo.last_forest_prefetch_in_flight_max(),
            crate::utxo_forest::PREFETCH_IN_FLIGHT_MAX
        );

        assert_eq!(
            forest_utxo.coins(None, &[cold_a]),
            Err(super::missing_storage())
        );

        let nursery_only_coin = make_coin(55_000, 0);
        let nursery_only = super::UtxoSet::with_coins(
            regtest,
            1,
            genesis.hash(),
            vec![(nursery_live_key, nursery_only_coin.clone())],
        );
        let mut storage_callback_called = false;
        let nursery_only_result = nursery_only
            .coin_batch(&[nursery_live_key, absent])
            .resolve(|_| {
                storage_callback_called = true;
                Err(super::missing_storage())
            })
            .unwrap()
            .collect::<Vec<_>>();
        assert!(!storage_callback_called);
        assert_eq!(nursery_only_result, vec![Some(nursery_only_coin), None]);
    }

    #[test]
    fn coins_batch_benchmark_reduces_latency_and_reads() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let make_outpoint = |tag: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&tag.to_le_bytes());
            crate::transaction::NonNullOutPoint::from_txid_vout(
                bitcoin_hashes::sha256d::Hash::from_byte_array(bytes),
                0,
            )
        };
        let make_coin = |value: i64, out_num: u64| {
            crate::utxo_forest::ForestCoin::new(
                crate::transaction::Amount::from_satoshis(value).unwrap(),
                crate::transaction::SpendableScript::new(vec![0x51; 34]).unwrap(),
                std::num::NonZeroU32::new(1).unwrap(),
                false,
                crate::utxo_forest::OutNum::new(out_num).unwrap(),
            )
        };

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut writer = shared.clone();
        let cfg = crate::utxo_forest::ForestConfig::for_chain(
            std::num::NonZeroUsize::new(16 * 1024 * 1024).unwrap(),
        );
        let mut forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            1024,
            cfg,
        )
        .unwrap();

        let total_coins = 2_000u32;
        let mut entries = Vec::with_capacity(total_coins as usize);
        for index in 0..total_coins {
            entries.push((
                make_outpoint(index + 1),
                make_coin(10_000 + i64::from(index), u64::from(index)),
            ));
        }
        let _ = forest
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: entries.clone(),
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        let prep = forest
            .prepare_flush_all(&mut writer, true)
            .unwrap()
            .unwrap();
        forest.finish_flush(prep);

        let utxo = super::UtxoSet::from_forest(
            regtest,
            1,
            genesis.hash(),
            u64::from(total_coins),
            u64::from(total_coins),
            None,
            forest,
        );

        let lookup_keys: Vec<_> = (0..200usize).map(|i| entries[i * 10].0).collect();
        let warmup = utxo.coins(Some(&shared), &lookup_keys).unwrap();
        assert_eq!(warmup.len(), lookup_keys.len());

        let iterations = 10usize;

        let prefetches_before_single = utxo.forest_prefetch_calls();
        let sectors_before_single = shared.disk().reads.sectors;
        let single_start = std::time::Instant::now();
        let mut single_results = Vec::new();
        for _ in 0..iterations {
            single_results = lookup_keys
                .iter()
                .map(|&key| utxo.coin(Some(&shared), key).unwrap())
                .collect();
        }
        let single_elapsed = single_start.elapsed();
        let single_sectors = shared.disk().reads.sectors - sectors_before_single;
        let single_prefetches = utxo.forest_prefetch_calls() - prefetches_before_single;

        let prefetches_before_batch = utxo.forest_prefetch_calls();
        let sectors_before_batch = shared.disk().reads.sectors;
        let batch_start = std::time::Instant::now();
        let mut batch_results = Vec::new();
        for _ in 0..iterations {
            batch_results = utxo.coins(Some(&shared), &lookup_keys).unwrap();
        }
        let batch_elapsed = batch_start.elapsed();
        let batch_sectors = shared.disk().reads.sectors - sectors_before_batch;
        let batch_prefetches = utxo.forest_prefetch_calls() - prefetches_before_batch;

        eprintln!(
            "coins_batch_benchmark: keys={} iterations={iterations} single_ms={:.3} batch_ms={:.3} single_sectors={single_sectors} batch_sectors={batch_sectors} single_prefetches={single_prefetches} batch_prefetches={batch_prefetches}",
            lookup_keys.len(),
            single_elapsed.as_secs_f64() * 1000.0,
            batch_elapsed.as_secs_f64() * 1000.0,
        );

        assert_eq!(batch_results, single_results);
        assert!(batch_results.iter().all(Option::is_some));
        assert_eq!(
            single_prefetches,
            u64::try_from(iterations * lookup_keys.len()).unwrap()
        );
        assert_eq!(batch_prefetches, u64::try_from(iterations).unwrap());
        assert!(batch_sectors > 0);
        assert!(batch_sectors < single_sectors / 10);
    }

    fn plan_test_transaction(
        inputs: &[crate::transaction::OutPoint],
        script_pubkey_bytes: usize,
    ) -> crate::transaction::Transaction {
        crate::transaction::Transaction::new(
            1,
            inputs
                .iter()
                .map(|&previous_output| crate::transaction::TxIn {
                    previous_output,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                })
                .collect(),
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![0x51; script_pubkey_bytes],
            }],
            0,
        )
        .unwrap()
    }

    fn plan_test_block(
        height: usize,
        rest: Vec<crate::transaction::Transaction>,
    ) -> crate::block::CheckedBlock {
        let regtest = crate::chainparams::Network::Regtest;
        let coinbase = coinbase_tx(
            regtest,
            height,
            0,
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![0x51; 10],
            }],
        );
        build_checked_block(
            regtest,
            height,
            regtest.genesis().hash(),
            regtest.genesis().time,
            coinbase,
            rest,
        )
    }

    fn plan_test_forest(
        nursery_bytes_budget: usize,
        live: &[crate::transaction::OutPoint],
    ) -> crate::utxo_forest::ExternalCoinForest {
        let mut forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            64,
            crate::utxo_forest::ForestConfig::for_chain(nonzero(nursery_bytes_budget)),
        )
        .unwrap();
        let _ = forest
            .nursery_mut()
            .apply_block(crate::utxo_forest::BlockChanges {
                created: live
                    .iter()
                    .map(|&outpoint| (key(outpoint), coin(1, vec![0x51], 1, false)))
                    .collect(),
                spent: Vec::new(),
                overwritten: Vec::new(),
            });
        forest
    }

    fn plan_test_outpoints(tag: u8, count: u32) -> Vec<crate::transaction::OutPoint> {
        (0..count)
            .map(|vout| crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([tag; 32]),
                vout,
            })
            .collect()
    }

    fn multi_level_utxo(
        coins_per_flush: u32,
        config: crate::utxo_forest::ForestConfig,
    ) -> (
        crate::storage::test_support::SharedSimStorage,
        super::UtxoSet,
        Vec<crate::transaction::OutPoint>,
    ) {
        let mut storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut forest = crate::utxo_forest::ExternalCoinForest::new_empty(
            crate::storage::FileId::UtxoGrid,
            16_384,
            config,
        )
        .unwrap();
        let mut outpoints = Vec::new();
        let mut l0_only_flushes = 0;
        while l0_only_flushes < config.l0_tables_max {
            assert!(outpoints.len() < 1_000_000);
            let mut created = Vec::new();
            for _ in 0..coins_per_flush {
                let out_num = u64::try_from(outpoints.len()).unwrap();
                let outpoint = crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::hash(&out_num.to_le_bytes()),
                    vout: 0,
                };
                outpoints.push(outpoint);
                created.push((
                    key(outpoint),
                    crate::utxo_forest::ForestCoin::new(
                        crate::transaction::Amount::from_satoshis(10_000).unwrap(),
                        crate::transaction::SpendableScript::new(vec![0x51; 25]).unwrap(),
                        std::num::NonZeroU32::MIN,
                        false,
                        crate::utxo_forest::OutNum::new(out_num).unwrap(),
                    ),
                ));
            }
            let _ = forest
                .nursery_mut()
                .apply_block(crate::utxo_forest::BlockChanges {
                    created,
                    spent: Vec::new(),
                    overwritten: Vec::new(),
                });
            let prepared = forest
                .prepare_flush_all(&mut storage, true)
                .unwrap()
                .unwrap();
            forest.finish_flush(prepared);
            if forest.level_table_counts()[1..=3].contains(&0) {
                while let Some(compaction) = forest.prepare_compact_step(&mut storage).unwrap() {
                    let _ = forest.finish_compact_step(compaction);
                }
            } else {
                l0_only_flushes += 1;
            }
        }
        assert!(!forest.level_table_counts()[..=3].contains(&0));
        let regtest = crate::chainparams::Network::Regtest;
        let coins_count = u64::try_from(outpoints.len()).unwrap();
        let utxo = super::UtxoSet::from_forest(
            regtest,
            1,
            regtest.genesis().hash(),
            coins_count,
            coins_count,
            None,
            forest,
        );
        (storage, utxo, outpoints)
    }

    fn small_multi_level_utxo() -> (
        crate::storage::test_support::SharedSimStorage,
        super::UtxoSet,
        Vec<crate::transaction::OutPoint>,
    ) {
        multi_level_utxo(
            10,
            crate::utxo_forest::ForestConfig {
                nursery_bytes_budget: 1 << 20,
                flush_bytes_max: 8_192,
                compaction_bytes_max: 16_384,
                target_table_bytes: 512,
                l0_tables_max: 2,
                l1_bytes_max: 1_024,
                level_size_multiplier: 2,
            },
        )
    }

    #[test]
    fn prepare_block_reads_prefetched_inputs_without_probing_disk_filters() {
        let (storage, utxo, outpoints) = small_multi_level_utxo();
        let creates = plan_test_transaction(&outpoints, 1);
        let created = crate::transaction::OutPoint {
            txid: creates.txid(),
            vout: 0,
        };
        let spends_created = plan_test_transaction(&[created], 1);
        let block = plan_test_block(2, vec![creates, spends_created]);
        let mtp = block.position().prev_median_time_past();

        crate::utxo_forest::take_filter_probe_counters();
        let prefetched = utxo
            .prefetch_blocks(
                Some(super::PrefetchSource::Storage(&storage)),
                &[(&block, super::Bip30Check::SkipPostBip34)],
            )
            .unwrap();
        let counters = crate::utxo_forest::take_filter_probe_counters();
        assert_eq!(counters.key_hashes, outpoints.len());

        let mut pool = crate::script_pool::ScriptPool::single_thread();
        let mut session = pool.begin_session();
        let prepared = utxo
            .prepare_block(&prefetched.iter().next().unwrap(), |_| mtp, &mut session)
            .unwrap();
        session.finish().unwrap();
        assert_eq!(
            crate::utxo_forest::take_filter_probe_counters(),
            crate::utxo_forest::FilterProbeCounters::default()
        );
        let spent: Vec<_> = prepared
            .spent
            .iter()
            .map(|(outpoint, coin)| (*outpoint, coin.out_num().get()))
            .collect();
        let expected: Vec<_> = outpoints.iter().copied().map(key).zip(0u64..).collect();
        assert_eq!(spent, expected);
        assert!(!prepared.changes.contains_key(&key(created)));
    }

    #[test]
    fn overlay_base_checks_disk_filters_only_for_keys_that_were_not_prefetched() {
        let (storage, utxo, outpoints) = small_multi_level_utxo();
        let forest = utxo.forest().unwrap();
        let on_disk = key(outpoints[0]);
        let absent = (0..1_000)
            .map(|vout| {
                crate::transaction::NonNullOutPoint::from_txid_vout(outpoints[0].txid, vout)
            })
            .find(|&outpoint| !forest.might_exist_on_disk(outpoint))
            .unwrap();
        let prefetched = forest.prefetch(&storage, &[on_disk], 1).unwrap();
        let base = super::OverlayBase::Forest {
            forest,
            prefetched: &prefetched,
        };

        crate::utxo_forest::take_filter_probe_counters();
        assert_eq!(base.get(on_disk).unwrap().out_num().get(), 0);
        assert_eq!(
            crate::utxo_forest::take_filter_probe_counters(),
            crate::utxo_forest::FilterProbeCounters::default()
        );
        assert_eq!(base.get(absent), None);
        assert_eq!(
            crate::utxo_forest::take_filter_probe_counters().key_hashes,
            1
        );

        let nothing_prefetched = super::OverlayBase::Forest {
            forest,
            prefetched: &crate::utxo_forest::PrefetchedCoins::default(),
        };
        let missed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            nothing_prefetched.get(on_disk).is_some()
        }));
        assert!(missed.is_err());
    }

    #[test]
    #[ignore]
    fn benchmark_prefetch_and_prepare_on_a_multi_level_forest() {
        let (storage, utxo, outpoints) = multi_level_utxo(
            2_000,
            crate::utxo_forest::ForestConfig {
                nursery_bytes_budget: 1 << 30,
                flush_bytes_max: 1 << 20,
                compaction_bytes_max: 1 << 23,
                target_table_bytes: 1 << 15,
                l0_tables_max: 4,
                l1_bytes_max: 1 << 18,
                level_size_multiplier: 4,
            },
        );
        let inputs_count = 4_000usize;
        let stride = outpoints.len() / inputs_count;
        let inputs: Vec<crate::transaction::OutPoint> = outpoints
            .iter()
            .step_by(stride)
            .take(inputs_count)
            .copied()
            .collect();
        assert_eq!(inputs.len(), inputs_count);
        let block = plan_test_block(
            2,
            inputs
                .chunks(2)
                .map(|inputs| plan_test_transaction(inputs, 25))
                .collect(),
        );
        let blocks = [(&block, super::Bip30Check::SkipPostBip34)];
        let mtp = block.position().prev_median_time_past();
        let mut pool = crate::script_pool::ScriptPool::single_thread();
        let mut prefetch_times = Vec::new();
        let mut prepare_times = Vec::new();
        for _ in 0..200 {
            let start = std::time::Instant::now();
            let prefetched = utxo
                .prefetch_blocks(Some(super::PrefetchSource::Storage(&storage)), &blocks)
                .unwrap();
            prefetch_times.push(start.elapsed());
            let prefetched_block = prefetched.iter().next().unwrap();
            let mut session = pool.begin_session();
            let start = std::time::Instant::now();
            let prepared = utxo
                .prepare_block(&prefetched_block, |_| mtp, &mut session)
                .unwrap();
            prepare_times.push(start.elapsed());
            assert_eq!(prepared.spent.len(), inputs_count);
            session.finish().unwrap();
        }
        prefetch_times.sort_unstable();
        prepare_times.sort_unstable();
        eprintln!(
            "prefetch and prepare: inputs={inputs_count} coins={} levels={:?} prefetch min={:?} median={:?} | prepare min={:?} median={:?}",
            outpoints.len(),
            utxo.forest().unwrap().level_table_counts(),
            prefetch_times[0],
            prefetch_times[prefetch_times.len() / 2],
            prepare_times[0],
            prepare_times[prepare_times.len() / 2],
        );
    }

    #[test]
    fn prefetch_batch_ends_before_the_candidate_limit() {
        let skip = super::Bip30Check::SkipPostBip34;
        let forest = plan_test_forest(1 << 30, &[]);
        let limit = u32::try_from(super::PREFETCH_BATCH_CANDIDATES_MAX).unwrap();
        let first_inputs = plan_test_outpoints(1, 5_000);
        let second_inputs = plan_test_outpoints(2, limit - 5_000 + 1);
        let first = plan_test_block(2, vec![plan_test_transaction(&first_inputs, 1)]);
        let fits = plan_test_block(
            3,
            vec![plan_test_transaction(
                &second_inputs[..second_inputs.len() - 1],
                1,
            )],
        );
        let exceeds = plan_test_block(3, vec![plan_test_transaction(&second_inputs, 1)]);
        let repeats = plan_test_block(3, vec![plan_test_transaction(&first_inputs, 2)]);

        let (count, keys) =
            super::plan_prefetch_block_batch(&[(&first, skip), (&fits, skip)], &forest);
        assert_eq!((count, keys.len()), (2, 8_192));
        let (count, keys) =
            super::plan_prefetch_block_batch(&[(&first, skip), (&exceeds, skip)], &forest);
        assert_eq!((count, keys.len()), (1, 5_000));
        let (count, keys) =
            super::plan_prefetch_block_batch(&[(&first, skip), (&repeats, skip)], &forest);
        assert_eq!((count, keys.len()), (2, 5_000));
    }

    #[test]
    fn prefetch_batch_ends_before_the_nursery_budget() {
        let skip = super::Bip30Check::SkipPostBip34;
        let live = plan_test_outpoints(1, 1);
        let inputs = plan_test_outpoints(2, 2);
        let first = plan_test_block(2, vec![plan_test_transaction(&inputs[..1], 20)]);
        let second = plan_test_block(3, vec![plan_test_transaction(&inputs[1..], 30)]);
        let used = plan_test_forest(1 << 20, &live).nursery().bytes_used();
        assert!(used > 0);
        let blocks_bytes = 4 * crate::utxo_forest::NURSERY_COIN_FIXED_BYTES
            + 2 * crate::utxo_forest::NURSERY_TOMBSTONE_BYTES
            + (10 + 20)
            + (10 + 30);
        for (budget, expected_count) in [(used + blocks_bytes, 2), (used + blocks_bytes - 1, 1)] {
            let (count, keys) = super::plan_prefetch_block_batch(
                &[(&first, skip), (&second, skip)],
                &plan_test_forest(budget, &live),
            );
            assert_eq!(count, expected_count);
            assert_eq!(keys.len(), expected_count);
        }
    }

    #[test]
    fn prefetch_batch_skips_created_outputs_and_ends_before_a_nursery_conflict() {
        let skip = super::Bip30Check::SkipPostBip34;
        let enforce = super::Bip30Check::Enforce;
        let cold = plan_test_outpoints(1, 2);
        let created = plan_test_transaction(&cold[..1], 1);
        let created_outpoint = crate::transaction::OutPoint {
            txid: created.txid(),
            vout: 0,
        };
        let spends_created = plan_test_transaction(&[created_outpoint, cold[1]], 1);
        let first = plan_test_block(2, vec![created.clone()]);
        let second = plan_test_block(3, vec![spends_created]);

        let (count, keys) = super::plan_prefetch_block_batch(
            &[(&first, skip), (&second, skip)],
            &plan_test_forest(1 << 20, &[]),
        );
        assert_eq!(count, 2);
        assert_eq!(keys, vec![key(cold[0]), key(cold[1])]);

        let spent_twice = plan_test_block(
            4,
            vec![plan_test_transaction(&[created_outpoint, cold[1]], 2)],
        );
        let (count, _) = super::plan_prefetch_block_batch(
            &[(&second, skip), (&spent_twice, skip)],
            &plan_test_forest(1 << 20, &[created_outpoint]),
        );
        assert_eq!(count, 1);

        let coinbase_outpoint = crate::transaction::OutPoint {
            txid: first.coinbase().txid(),
            vout: 0,
        };
        for live in [created_outpoint, coinbase_outpoint] {
            let spends_live = plan_test_block(3, vec![plan_test_transaction(&[live], 1)]);
            for (bip30_check, expected_count) in [(enforce, 1), (skip, 2)] {
                let (count, _) = super::plan_prefetch_block_batch(
                    &[(&spends_live, bip30_check), (&first, bip30_check)],
                    &plan_test_forest(1 << 20, &[live]),
                );
                assert_eq!(count, expected_count);
            }
        }
    }
}

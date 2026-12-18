pub const SCRIPT_THREADS_MAX: usize = 64;

const WORKER_BATCH_SIZE_MAX: usize = 64;

const BLOCK_INPUTS_COUNT_MAX: usize = crate::transaction::TX_INPUTS_COUNT_MAX;

const _: () = assert!(SCRIPT_THREADS_MAX >= 1);
const _: () = assert!(WORKER_BATCH_SIZE_MAX >= 1);
const _: () = assert!(BLOCK_INPUTS_COUNT_MAX >= 1);
const _: () = assert!(BLOCK_INPUTS_COUNT_MAX < usize::MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptThreads(std::num::NonZeroUsize);

impl ScriptThreads {
    pub fn new(count: usize) -> Option<ScriptThreads> {
        let count = std::num::NonZeroUsize::new(count)?;
        (count.get() <= SCRIPT_THREADS_MAX).then_some(ScriptThreads(count))
    }

    pub fn default_count() -> ScriptThreads {
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        ScriptThreads::default_from_cpus(cpus)
    }

    fn default_from_cpus(cpus: usize) -> ScriptThreads {
        let count = cpus.saturating_sub(1).clamp(1, SCRIPT_THREADS_MAX);
        assert!(count >= 1);
        assert!(count <= SCRIPT_THREADS_MAX);
        ScriptThreads(std::num::NonZeroUsize::new(count).expect("clamped script threads nonzero"))
    }

    pub(crate) fn get(self) -> usize {
        assert!(self.0.get() <= SCRIPT_THREADS_MAX);
        self.0.get()
    }
}

struct ScriptJob {
    tx_data: std::sync::Arc<crate::transaction::SharedTransactionData>,
    input_index: usize,
    job_id: usize,
}

enum BatchRun {
    Running {
        jobs: std::collections::VecDeque<ScriptJob>,
        earliest_failure: Option<(usize, crate::script::ScriptError)>,
    },
    Cancelled,
}

struct ActiveBatch {
    flags: crate::script::ScriptFlags,
    in_flight: usize,
    run: BatchRun,
}

enum PoolState {
    Idle,
    Active(ActiveBatch),
    Panicked,
    Stopped,
}

struct QueueState {
    phase: PoolState,
    idle_workers: usize,
    worker_count: usize,
}

struct SharedPool {
    state: std::sync::Mutex<QueueState>,
    worker_cv: std::sync::Condvar,
    caller_cv: std::sync::Condvar,
    stop_at: std::sync::atomic::AtomicUsize,
}

struct PanicGuard<'a> {
    shared: &'a SharedPool,
    armed: bool,
}

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            mark_panicked(self.shared);
        }
    }
}

struct WorkerPool {
    shared: std::sync::Arc<SharedPool>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for WorkerPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerPool")
            .field("workers", &self.workers.len())
            .finish()
    }
}

impl WorkerPool {
    fn spawn(worker_count: usize) -> Result<WorkerPool, std::io::Error> {
        assert!(worker_count >= 1);
        assert!(worker_count < SCRIPT_THREADS_MAX);
        let shared = std::sync::Arc::new(SharedPool {
            state: std::sync::Mutex::new(QueueState {
                phase: PoolState::Idle,
                idle_workers: 0,
                worker_count,
            }),
            worker_cv: std::sync::Condvar::new(),
            caller_cv: std::sync::Condvar::new(),
            stop_at: std::sync::atomic::AtomicUsize::new(usize::MAX),
        });
        let mut pool = WorkerPool {
            shared,
            workers: Vec::with_capacity(worker_count),
        };
        for index in 0..worker_count {
            let shared = std::sync::Arc::clone(&pool.shared);
            let handle = std::thread::Builder::new()
                .name(format!("script-{index}"))
                .spawn(move || worker_loop(shared))?;
            pool.workers.push(handle);
        }
        assert_eq!(pool.workers.len(), worker_count);
        Ok(pool)
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        {
            let mut state = lock_for_cleanup(&self.shared.state);
            match state.phase {
                PoolState::Idle => {
                    state.phase = PoolState::Stopped;
                }
                PoolState::Panicked => {
                    assert!(std::thread::panicking(), "script worker thread panicked");
                }
                PoolState::Active(_) | PoolState::Stopped => {
                    assert!(
                        std::thread::panicking(),
                        "script pool dropped in unexpected state"
                    );
                    state.phase = PoolState::Stopped;
                }
            }
        }
        self.shared.worker_cv.notify_all();
        for handle in self.workers.drain(..) {
            let joined = handle.join();
            assert!(
                std::thread::panicking() || joined.is_ok(),
                "script worker thread panicked"
            );
        }
    }
}

#[derive(Debug)]
pub struct ScriptPool {
    workers: Option<WorkerPool>,
}

impl ScriptPool {
    pub fn new(threads: ScriptThreads) -> Result<ScriptPool, std::io::Error> {
        let worker_count = threads.get() - 1;
        if worker_count == 0 {
            return Ok(ScriptPool::single_thread());
        }
        Ok(ScriptPool {
            workers: Some(WorkerPool::spawn(worker_count)?),
        })
    }

    pub(crate) fn single_thread() -> ScriptPool {
        ScriptPool { workers: None }
    }

    #[cfg(test)]
    pub(crate) fn threads_count(&self) -> usize {
        match &self.workers {
            None => 1,
            Some(pool) => pool.workers.len() + 1,
        }
    }

    pub(crate) fn begin<'a>(
        &'a mut self,
        transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
        flags: crate::script::ScriptFlags,
    ) -> BlockScriptBatch<'a> {
        let mode = match &self.workers {
            None => BatchMode::SingleThread { first_error: None },
            Some(pool) => {
                {
                    let mut state = lock_state(&pool.shared.state);
                    assert!(matches!(state.phase, PoolState::Idle));
                    pool.shared
                        .stop_at
                        .store(usize::MAX, std::sync::atomic::Ordering::Relaxed);
                    state.phase = PoolState::Active(ActiveBatch {
                        flags,
                        in_flight: 0,
                        run: BatchRun::Running {
                            jobs: std::collections::VecDeque::new(),
                            earliest_failure: None,
                        },
                    });
                }
                BatchMode::Parallel {
                    shared: &pool.shared,
                    next_job_id: 0,
                }
            }
        };
        BlockScriptBatch {
            transactions,
            flags,
            mode,
        }
    }
}

enum BatchMode<'a> {
    SingleThread {
        first_error: Option<crate::script::ScriptError>,
    },
    Parallel {
        shared: &'a SharedPool,
        next_job_id: usize,
    },
}

pub(crate) struct BlockScriptBatch<'a> {
    transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
    flags: crate::script::ScriptFlags,
    mode: BatchMode<'a>,
}

impl BlockScriptBatch<'_> {
    pub(crate) fn enqueue<'tx, C>(
        &mut self,
        tx_index: usize,
        resolved: crate::transaction::ResolvedInputs<'tx, C>,
        spent_output: impl Fn(C) -> &'tx crate::transaction::SpendableOutput,
    ) {
        assert!(tx_index < self.transactions.len());
        match &mut self.mode {
            BatchMode::SingleThread { first_error } => {
                if first_error.is_none() {
                    let precomputed = resolved.precompute(spent_output);
                    for spending in precomputed.spending_inputs() {
                        if let Err(error) = crate::script::verify_script(spending, self.flags) {
                            *first_error = Some(error);
                            break;
                        }
                    }
                }
            }
            BatchMode::Parallel {
                shared,
                next_job_id,
            } => {
                let base_job_id = *next_job_id;
                let inputs_count = resolved.transaction().inputs_count();
                let next_id = base_job_id
                    .checked_add(inputs_count.get())
                    .expect("block script job count fits in usize");
                assert!(next_id <= BLOCK_INPUTS_COUNT_MAX);
                *next_job_id = next_id;
                if base_job_id >= shared.stop_at.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                let tx_data = resolved.precompute_shared(
                    std::sync::Arc::clone(&self.transactions),
                    tx_index,
                    |coin| spent_output(coin).clone(),
                );
                assert_eq!(tx_data.inputs_count(), inputs_count);
                let shared_tx = std::sync::Arc::new(tx_data);
                let wake = {
                    let mut state = lock_state(&shared.state);
                    let batch = active_batch_mut(&mut state.phase);
                    let BatchRun::Running { jobs, .. } = &mut batch.run else {
                        unreachable!("parallel script batch cannot be cancelled during enqueue");
                    };
                    if let Some(last) = jobs.back() {
                        assert!(last.job_id < base_job_id);
                    }
                    assert!(jobs.len() + inputs_count.get() <= BLOCK_INPUTS_COUNT_MAX);
                    for input_index in 0..inputs_count.get() {
                        jobs.push_back(ScriptJob {
                            tx_data: std::sync::Arc::clone(&shared_tx),
                            input_index,
                            job_id: base_job_id + input_index,
                        });
                    }
                    wake_workers(state.idle_workers, inputs_count)
                };
                match wake {
                    Wake::None => {}
                    Wake::One => shared.worker_cv.notify_one(),
                    Wake::All => shared.worker_cv.notify_all(),
                }
            }
        }
    }

    pub(crate) fn finish(mut self) -> Result<(), crate::script::ScriptError> {
        let mode = std::mem::replace(
            &mut self.mode,
            BatchMode::SingleThread { first_error: None },
        );
        match mode {
            BatchMode::SingleThread { first_error } => match first_error {
                Some(error) => Err(error),
                None => Ok(()),
            },
            BatchMode::Parallel { shared, .. } => finish_parallel(shared),
        }
    }
}

impl Drop for BlockScriptBatch<'_> {
    fn drop(&mut self) {
        if let BatchMode::Parallel { shared, .. } = &self.mode {
            cancel_and_drain(shared);
        }
    }
}

fn lock_state(mutex: &std::sync::Mutex<QueueState>) -> std::sync::MutexGuard<'_, QueueState> {
    mutex.lock().expect("script pool mutex poisoned")
}

fn wait_condvar<'a>(
    condvar: &std::sync::Condvar,
    guard: std::sync::MutexGuard<'a, QueueState>,
) -> std::sync::MutexGuard<'a, QueueState> {
    condvar.wait(guard).expect("script pool mutex poisoned")
}

fn lock_for_cleanup(mutex: &std::sync::Mutex<QueueState>) -> std::sync::MutexGuard<'_, QueueState> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn wait_for_cleanup<'a>(
    condvar: &std::sync::Condvar,
    guard: std::sync::MutexGuard<'a, QueueState>,
) -> std::sync::MutexGuard<'a, QueueState> {
    match condvar.wait(guard) {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn mark_panicked(shared: &SharedPool) {
    shared
        .stop_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let mut state = lock_for_cleanup(&shared.state);
    state.phase = PoolState::Panicked;
    shared.worker_cv.notify_all();
    shared.caller_cv.notify_all();
}

fn active_batch_mut(phase: &mut PoolState) -> &mut ActiveBatch {
    match phase {
        PoolState::Active(batch) => batch,
        PoolState::Panicked => panic!("script worker thread panicked"),
        PoolState::Idle | PoolState::Stopped => {
            panic!("script pool left active state unexpectedly")
        }
    }
}

fn active_in_flight(phase: &PoolState) -> usize {
    match phase {
        PoolState::Active(batch) => batch.in_flight,
        PoolState::Panicked => panic!("script worker thread panicked"),
        PoolState::Idle | PoolState::Stopped => {
            panic!("script pool left active state unexpectedly")
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wake {
    None,
    One,
    All,
}

fn wake_workers(idle_workers: usize, inputs_count: std::num::NonZeroUsize) -> Wake {
    if idle_workers == 0 {
        Wake::None
    } else if inputs_count.get() == 1 {
        Wake::One
    } else {
        Wake::All
    }
}

fn worker_batch_len(jobs_len: usize, worker_count: usize, idle_workers: usize) -> usize {
    assert!(jobs_len >= 1);
    assert!(worker_count >= 1);
    assert!(worker_count < SCRIPT_THREADS_MAX);
    assert!(idle_workers <= worker_count);
    let total_threads = worker_count + 1;
    let divisor = total_threads + idle_workers + 1;
    let target = jobs_len / divisor;
    let batch_len = target.clamp(1, WORKER_BATCH_SIZE_MAX).min(jobs_len);
    assert!(batch_len >= 1);
    assert!(batch_len <= WORKER_BATCH_SIZE_MAX);
    assert!(batch_len <= jobs_len);
    batch_len
}

fn prune_unneeded_jobs(run: &mut BatchRun) {
    if let BatchRun::Running {
        jobs,
        earliest_failure: Some((failed_id, _)),
    } = run
    {
        let failed_id = *failed_id;
        while let Some(back) = jobs.back() {
            if back.job_id >= failed_id {
                jobs.pop_back();
            } else {
                break;
            }
        }
        if let Some(back) = jobs.back() {
            assert!(back.job_id < failed_id);
        }
    }
}

fn merge_earliest_failure(
    current: &mut Option<(usize, crate::script::ScriptError)>,
    candidate: (usize, crate::script::ScriptError),
) -> bool {
    match current {
        Some((existing_id, _)) if *existing_id <= candidate.0 => false,
        _ => {
            *current = Some(candidate);
            true
        }
    }
}

fn record_failure(
    batch: &mut ActiveBatch,
    local_failure: Option<(usize, crate::script::ScriptError)>,
    stop_at: &std::sync::atomic::AtomicUsize,
) {
    let Some(failure) = local_failure else {
        return;
    };
    stop_at.fetch_min(failure.0, std::sync::atomic::Ordering::Relaxed);
    assert!(stop_at.load(std::sync::atomic::Ordering::Relaxed) <= failure.0);
    if let BatchRun::Running {
        earliest_failure, ..
    } = &mut batch.run
        && merge_earliest_failure(earliest_failure, failure)
    {
        prune_unneeded_jobs(&mut batch.run);
    }
}

fn take_batch(
    state: &mut QueueState,
    local_batch: &mut Vec<ScriptJob>,
) -> crate::script::ScriptFlags {
    assert!(local_batch.is_empty());
    let worker_count = state.worker_count;
    let idle_workers = state.idle_workers;
    let PoolState::Active(batch) = &mut state.phase else {
        unreachable!("take_batch requires active batch");
    };
    let BatchRun::Running { jobs, .. } = &mut batch.run else {
        unreachable!("take_batch requires running batch");
    };
    assert!(!jobs.is_empty());
    let count = worker_batch_len(jobs.len(), worker_count, idle_workers);
    assert!(count >= 1);
    assert!(count <= WORKER_BATCH_SIZE_MAX);
    assert!(count <= jobs.len());
    local_batch.extend(jobs.drain(..count));
    assert_eq!(local_batch.len(), count);
    batch.in_flight += count;
    batch.flags
}

fn run_batch(
    batch: &[ScriptJob],
    flags: crate::script::ScriptFlags,
    stop_at: &std::sync::atomic::AtomicUsize,
) -> Option<(usize, crate::script::ScriptError)> {
    assert!(!batch.is_empty());
    assert!(batch.len() <= WORKER_BATCH_SIZE_MAX);
    for job in batch {
        if job.job_id >= stop_at.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let precomputed = job.tx_data.precomputed();
        let spending = precomputed.spending_input_at(job.input_index);
        if let Err(error) = crate::script::verify_script(spending, flags) {
            stop_at.fetch_min(job.job_id, std::sync::atomic::Ordering::Relaxed);
            return Some((job.job_id, error));
        }
    }
    None
}

fn worker_loop(shared: std::sync::Arc<SharedPool>) {
    let mut panic_guard = PanicGuard {
        shared: &shared,
        armed: true,
    };
    let mut local_batch: Vec<ScriptJob> = Vec::with_capacity(WORKER_BATCH_SIZE_MAX);
    loop {
        let flags = {
            let mut state = lock_state(&shared.state);
            loop {
                match &mut state.phase {
                    PoolState::Stopped | PoolState::Panicked => {
                        panic_guard.armed = false;
                        return;
                    }
                    PoolState::Active(batch) => {
                        prune_unneeded_jobs(&mut batch.run);
                        if matches!(&batch.run, BatchRun::Running { jobs, .. } if !jobs.is_empty())
                        {
                            break;
                        }
                    }
                    PoolState::Idle => {}
                }
                assert!(state.idle_workers < state.worker_count);
                state.idle_workers += 1;
                state = wait_condvar(&shared.worker_cv, state);
                assert!(state.idle_workers >= 1);
                state.idle_workers -= 1;
            }
            take_batch(&mut state, &mut local_batch)
        };
        let batch_len = local_batch.len();
        let local_failure = run_batch(&local_batch, flags, &shared.stop_at);
        local_batch.clear();

        let mut state = lock_state(&shared.state);
        match &mut state.phase {
            PoolState::Active(batch) => {
                record_failure(batch, local_failure, &shared.stop_at);
                assert!(batch.in_flight >= batch_len);
                batch.in_flight -= batch_len;
                if batch.in_flight == 0 {
                    shared.caller_cv.notify_one();
                }
            }
            PoolState::Panicked => {
                panic_guard.armed = false;
                return;
            }
            PoolState::Idle | PoolState::Stopped => {
                unreachable!("active worker cannot observe idle or stopped pool");
            }
        }
    }
}

fn finish_parallel(shared: &SharedPool) -> Result<(), crate::script::ScriptError> {
    let mut panic_guard = PanicGuard {
        shared,
        armed: true,
    };
    let mut local_batch: Vec<ScriptJob> = Vec::with_capacity(WORKER_BATCH_SIZE_MAX);
    for _ in 0..=BLOCK_INPUTS_COUNT_MAX {
        let flags = {
            let mut state = lock_state(&shared.state);
            let batch = active_batch_mut(&mut state.phase);
            prune_unneeded_jobs(&mut batch.run);
            let is_empty = match &batch.run {
                BatchRun::Running { jobs, .. } => jobs.is_empty(),
                BatchRun::Cancelled => {
                    unreachable!("finish_parallel cannot run on cancelled batch")
                }
            };
            if is_empty {
                while active_in_flight(&state.phase) > 0 {
                    state = wait_condvar(&shared.caller_cv, state);
                }
                let PoolState::Active(finished) =
                    std::mem::replace(&mut state.phase, PoolState::Idle)
                else {
                    unreachable!("active_in_flight proved pool is active");
                };
                assert_eq!(finished.in_flight, 0);
                let BatchRun::Running {
                    jobs,
                    earliest_failure,
                } = finished.run
                else {
                    unreachable!("finish_parallel cannot end on cancelled batch");
                };
                assert!(jobs.is_empty());
                panic_guard.armed = false;
                return match earliest_failure {
                    Some((_, error)) => Err(error),
                    None => Ok(()),
                };
            }
            take_batch(&mut state, &mut local_batch)
        };
        let batch_len = local_batch.len();
        let local_failure = run_batch(&local_batch, flags, &shared.stop_at);
        local_batch.clear();

        let mut state = lock_state(&shared.state);
        let batch = active_batch_mut(&mut state.phase);
        record_failure(batch, local_failure, &shared.stop_at);
        assert!(batch.in_flight >= batch_len);
        batch.in_flight -= batch_len;
    }
    unreachable!("finish_parallel cannot exceed BLOCK_INPUTS_COUNT_MAX batches")
}

fn cancel_and_drain(shared: &SharedPool) {
    shared
        .stop_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let mut state = lock_for_cleanup(&shared.state);
    match &mut state.phase {
        PoolState::Active(batch) => {
            batch.run = BatchRun::Cancelled;
        }
        PoolState::Panicked => {
            assert!(std::thread::panicking(), "script worker thread panicked");
            return;
        }
        PoolState::Idle | PoolState::Stopped => {
            assert!(
                std::thread::panicking(),
                "script pool left active state unexpectedly"
            );
            return;
        }
    }
    loop {
        match &state.phase {
            PoolState::Active(batch) if batch.in_flight > 0 => {
                state = wait_for_cleanup(&shared.caller_cv, state);
            }
            PoolState::Active(batch) => {
                assert_eq!(batch.in_flight, 0);
                state.phase = PoolState::Idle;
                return;
            }
            PoolState::Panicked => {
                assert!(std::thread::panicking(), "script worker thread panicked");
                return;
            }
            PoolState::Idle | PoolState::Stopped => {
                assert!(
                    std::thread::panicking(),
                    "script pool left active state unexpectedly"
                );
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    const ALL_FLAGS: crate::script::ScriptFlags = crate::script::ScriptFlags {
        redeem: crate::script::Redeem::P2shWitnessAndTaproot,
        eval: crate::script::EvalFlags {
            dersig: true,
            nulldummy: true,
            checklocktimeverify: true,
            checksequenceverify: true,
        },
        policy: crate::script::PolicyFlags::NONE,
    };

    fn spendable_output(value: i64, script_pubkey: Vec<u8>) -> crate::transaction::SpendableOutput {
        crate::transaction::SpendableOutput::new(
            crate::transaction::Amount::from_satoshis(value).unwrap(),
            crate::transaction::SpendableScript::new(script_pubkey).unwrap(),
        )
    }

    fn checked_tx(
        inputs: Vec<(u8, u32, Vec<u8>)>,
        lock_time: u32,
    ) -> crate::transaction::CheckedRegularTransaction {
        let tx_inputs = inputs
            .into_iter()
            .map(|(tag, vout, script_sig)| crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([tag; 32]),
                    vout,
                },
                script_sig,
                sequence: 0,
                witness: crate::transaction::Witness::default(),
            })
            .collect();
        let tx = crate::transaction::Transaction::new(
            1,
            tx_inputs,
            vec![crate::transaction::TxOut {
                value: 100,
                script_pubkey: vec![crate::script::OP_1],
            }],
            lock_time,
        )
        .unwrap();
        crate::transaction::HashedTransaction::new(tx)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap()
    }

    fn bad_ecdsa_input(tag: u8, vout: u32) -> (u8, u32, Vec<u8>, Vec<u8>) {
        let secret = secp256k1::SecretKey::from_secret_bytes([tag.max(1); 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
        let mut script_pubkey = vec![u8::try_from(public_key.len()).unwrap()];
        script_pubkey.extend_from_slice(&public_key);
        script_pubkey.push(0xac);
        let mut signature =
            secp256k1::ecdsa::sign(secp256k1::Message::from_digest([tag; 32]), &secret)
                .serialize_der()
                .to_vec();
        signature.push(0x01);
        let mut script_sig = vec![u8::try_from(signature.len()).unwrap()];
        script_sig.extend_from_slice(&signature);
        (tag, vout, script_sig, script_pubkey)
    }

    fn signed_p2pk_tx_and_output(
        tag: u8,
        vout: u32,
    ) -> (
        crate::transaction::CheckedRegularTransaction,
        crate::transaction::SpendableOutput,
    ) {
        let secret = secp256k1::SecretKey::from_secret_bytes([tag.max(1); 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
        let mut script_pubkey = vec![u8::try_from(public_key.len()).unwrap()];
        script_pubkey.extend_from_slice(&public_key);
        script_pubkey.push(0xac);
        let unsigned = checked_tx(vec![(tag, vout, Vec::new())], 0);
        let sighash = legacy_p2pk_sighash(&unsigned, &script_pubkey);
        let mut signature =
            secp256k1::ecdsa::sign(secp256k1::Message::from_digest(sighash), &secret)
                .serialize_der()
                .to_vec();
        signature.push(0x01);
        let mut script_sig = vec![u8::try_from(signature.len()).unwrap()];
        script_sig.extend_from_slice(&signature);
        let signed = checked_tx(vec![(tag, vout, script_sig)], 0);
        (signed, spendable_output(100, script_pubkey))
    }

    fn legacy_p2pk_sighash(
        tx: &crate::transaction::CheckedRegularTransaction,
        script_code: &[u8],
    ) -> [u8; 32] {
        use crate::serialize::Encode;
        let mut preimage = Vec::new();
        tx.version().encode(&mut preimage);
        crate::serialize::write_compact_size(&mut preimage, 1);
        let input = tx.inputs().next().unwrap();
        input.previous_output().encode(&mut preimage);
        crate::serialize::write_string(&mut preimage, script_code);
        input.sequence().encode(&mut preimage);
        crate::serialize::write_compact_size(&mut preimage, 1);
        tx.outputs().iter().next().unwrap().encode(&mut preimage);
        tx.lock_time().to_u32().encode(&mut preimage);
        1u32.encode(&mut preimage);
        bitcoin_hashes::sha256d::Hash::hash(&preimage).to_byte_array()
    }

    fn make_job(
        transactions: &std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
        tx_index: usize,
        outputs: Vec<crate::transaction::SpendableOutput>,
        input_index: usize,
        job_id: usize,
    ) -> super::ScriptJob {
        let mut iter = outputs.into_iter();
        let resolved = transactions[tx_index]
            .resolve_inputs(|_| iter.next())
            .unwrap();
        let tx_data = std::sync::Arc::new(resolved.precompute_shared(
            std::sync::Arc::clone(transactions),
            tx_index,
            |output| output,
        ));
        super::ScriptJob {
            tx_data,
            input_index,
            job_id,
        }
    }

    #[test]
    fn script_threads_bounds_and_default_from_cpus() {
        assert_eq!(super::ScriptThreads::new(0), None);
        assert_eq!(super::ScriptThreads::new(1).unwrap().get(), 1);
        assert_eq!(
            super::ScriptThreads::new(super::SCRIPT_THREADS_MAX)
                .unwrap()
                .get(),
            super::SCRIPT_THREADS_MAX
        );
        assert_eq!(
            super::ScriptThreads::new(super::SCRIPT_THREADS_MAX + 1),
            None
        );
        assert_eq!(super::ScriptThreads::new(usize::MAX), None);

        for (cpus, expected) in [
            (0, 1),
            (1, 1),
            (2, 1),
            (3, 2),
            (4, 3),
            (8, 7),
            (super::SCRIPT_THREADS_MAX, super::SCRIPT_THREADS_MAX - 1),
            (super::SCRIPT_THREADS_MAX + 1, super::SCRIPT_THREADS_MAX),
            (1000, super::SCRIPT_THREADS_MAX),
        ] {
            assert_eq!(
                super::ScriptThreads::default_from_cpus(cpus).get(),
                expected,
                "cpus={cpus}"
            );
        }

        let host_cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        assert_eq!(
            super::ScriptThreads::default_count(),
            super::ScriptThreads::default_from_cpus(host_cpus)
        );
    }

    #[test]
    fn wake_workers_picks_none_one_or_all() {
        let one = std::num::NonZeroUsize::new(1).unwrap();
        let two = std::num::NonZeroUsize::new(2).unwrap();
        let four = std::num::NonZeroUsize::new(4).unwrap();
        assert_eq!(super::wake_workers(0, one), super::Wake::None);
        assert_eq!(super::wake_workers(0, four), super::Wake::None);
        assert_eq!(super::wake_workers(1, one), super::Wake::One);
        assert_eq!(super::wake_workers(5, one), super::Wake::One);
        assert_eq!(super::wake_workers(1, two), super::Wake::All);
        assert_eq!(super::wake_workers(5, four), super::Wake::All);
    }

    #[test]
    fn worker_batch_len_scales_with_queue_size_and_clamps() {
        assert_eq!(super::worker_batch_len(1, 3, 2), 1);
        assert_eq!(super::worker_batch_len(10, 3, 2), 1);
        assert_eq!(super::worker_batch_len(21, 3, 2), 3);
        assert_eq!(super::worker_batch_len(21, 3, 0), 4);
        assert_eq!(super::worker_batch_len(20, 1, 1), 5);
        assert_eq!(super::worker_batch_len(20, 1, 0), 6);
        assert_eq!(
            super::worker_batch_len(10_000, 3, 0),
            super::WORKER_BATCH_SIZE_MAX
        );
        assert_eq!(
            super::worker_batch_len(10_000, 1, 0),
            super::WORKER_BATCH_SIZE_MAX
        );
    }

    #[test]
    fn merge_earliest_failure_keeps_lowest_job_id() {
        let mut current = None;
        assert!(super::merge_earliest_failure(
            &mut current,
            (5, crate::script::ScriptError::EvalFalse),
        ));
        assert_eq!(current, Some((5, crate::script::ScriptError::EvalFalse)));
        assert!(!super::merge_earliest_failure(
            &mut current,
            (6, crate::script::ScriptError::OpReturn),
        ));
        assert_eq!(current, Some((5, crate::script::ScriptError::EvalFalse)));
        assert!(!super::merge_earliest_failure(
            &mut current,
            (5, crate::script::ScriptError::OpReturn),
        ));
        assert_eq!(current, Some((5, crate::script::ScriptError::EvalFalse)));
        assert!(super::merge_earliest_failure(
            &mut current,
            (2, crate::script::ScriptError::UnsatisfiedLockTime),
        ));
        assert_eq!(
            current,
            Some((2, crate::script::ScriptError::UnsatisfiedLockTime))
        );
    }

    #[test]
    fn prune_unneeded_jobs_and_run_batch_respect_stop_at_and_cancel() {
        let tx_ok = checked_tx(vec![(1, 0, Vec::new())], 0);
        let tx_bad_false = checked_tx(vec![(2, 0, Vec::new())], 0);
        let tx_bad_return = checked_tx(vec![(3, 0, Vec::new())], 0);
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![tx_ok, tx_bad_false, tx_bad_return]);

        let ok_out = || vec![spendable_output(100, vec![crate::script::OP_1])];
        let false_out = || vec![spendable_output(100, vec![crate::script::OP_0])];
        let return_out = || {
            vec![spendable_output(
                100,
                vec![crate::script::OP_1, crate::script::OP_RETURN],
            )]
        };

        let mut run = super::BatchRun::Running {
            jobs: std::collections::VecDeque::from(vec![
                make_job(&transactions, 0, ok_out(), 0, 0),
                make_job(&transactions, 0, ok_out(), 0, 1),
                make_job(&transactions, 1, false_out(), 0, 2),
                make_job(&transactions, 2, return_out(), 0, 3),
            ]),
            earliest_failure: Some((2, crate::script::ScriptError::EvalFalse)),
        };
        super::prune_unneeded_jobs(&mut run);
        let super::BatchRun::Running { jobs, .. } = &run else {
            panic!("expected running batch");
        };
        let remaining_ids: Vec<usize> = jobs.iter().map(|job| job.job_id).collect();
        assert_eq!(remaining_ids, vec![0, 1]);

        let batch = vec![
            make_job(&transactions, 0, ok_out(), 0, 0),
            make_job(&transactions, 1, false_out(), 0, 1),
            make_job(&transactions, 2, return_out(), 0, 2),
        ];
        let stop_at = std::sync::atomic::AtomicUsize::new(1);
        assert_eq!(super::run_batch(&batch, ALL_FLAGS, &stop_at), None);
        assert_eq!(stop_at.load(std::sync::atomic::Ordering::Relaxed), 1);

        let stop_at = std::sync::atomic::AtomicUsize::new(2);
        assert_eq!(
            super::run_batch(&batch, ALL_FLAGS, &stop_at),
            Some((1, crate::script::ScriptError::EvalFalse))
        );
        assert_eq!(stop_at.load(std::sync::atomic::Ordering::Relaxed), 1);

        let bad_first = vec![
            make_job(&transactions, 1, false_out(), 0, 0),
            make_job(&transactions, 2, return_out(), 0, 1),
        ];
        let stop_at = std::sync::atomic::AtomicUsize::new(1);
        assert_eq!(
            super::run_batch(&bad_first, ALL_FLAGS, &stop_at),
            Some((0, crate::script::ScriptError::EvalFalse))
        );
        assert_eq!(stop_at.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn pool_runs_one_transaction_with_standard_flags_and_reports_its_policy_error() {
        let inputs_count: u32 = 40;
        let nonstandard_index: u32 = 25;
        let minimal_push = vec![0x55];
        let nonminimal_push = vec![crate::script::OP_PUSHDATA1, 0x01, 0x05];
        let script_pubkey = vec![0x75, crate::script::OP_1];
        let build = |nonstandard: Option<u32>| {
            let inputs = (0..inputs_count)
                .map(|vout| {
                    let script_sig = if Some(vout) == nonstandard {
                        nonminimal_push.clone()
                    } else {
                        minimal_push.clone()
                    };
                    (3, vout, script_sig)
                })
                .collect();
            let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
                std::sync::Arc::from(vec![checked_tx(inputs, 0)]);
            transactions
        };
        let outputs: Vec<crate::transaction::SpendableOutput> = (0..inputs_count)
            .map(|_| spendable_output(100, script_pubkey.clone()))
            .collect();
        let run =
            |pool: &mut super::ScriptPool,
             transactions: &std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
             flags: crate::script::ScriptFlags| {
                let mut batch = pool.begin(std::sync::Arc::clone(transactions), flags);
                let mut iter = outputs.iter();
                let resolved = transactions[0].resolve_inputs(|_| iter.next()).unwrap();
                batch.enqueue(0, resolved, |output| output);
                batch.finish()
            };
        let standard = build(None);
        let nonstandard = build(Some(nonstandard_index));
        for threads in [1usize, 4] {
            let mut pool =
                super::ScriptPool::new(super::ScriptThreads::new(threads).unwrap()).unwrap();
            assert_eq!(pool.threads_count(), threads);
            let standard_flags = crate::script::ScriptFlags::STANDARD;
            assert_eq!(run(&mut pool, &standard, standard_flags), Ok(()));
            assert_eq!(run(&mut pool, &nonstandard, ALL_FLAGS), Ok(()));
            assert_eq!(
                run(&mut pool, &nonstandard, standard_flags),
                Err(crate::script::ScriptError::MinimalData),
                "{threads}"
            );
            assert_eq!(run(&mut pool, &standard, ALL_FLAGS), Ok(()));
        }
    }

    #[test]
    fn pool_checks_valid_blocks_reports_earliest_bad_input_and_recovers_after_drop() {
        let mut valid_txs = Vec::new();
        let mut valid_outputs = Vec::new();
        for index in 0u32..160 {
            let tag = u8::try_from((index % 200) + 1).unwrap();
            let (tx, output) = signed_p2pk_tx_and_output(tag, index);
            valid_txs.push(tx);
            valid_outputs.push(vec![output]);
        }
        let valid_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(valid_txs);

        let (tag0, vout0, bad_sig, bad_pk) = bad_ecdsa_input(7, 0);
        let slow_bad_tx = checked_tx(vec![(tag0, vout0, bad_sig.clone())], 0);
        let fast_bad_tx = checked_tx(vec![(8, 0, Vec::new())], 0);
        let two_bad_txs: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![slow_bad_tx, fast_bad_tx]);
        let two_bad_outputs = [
            vec![spendable_output(100, bad_pk.clone())],
            vec![spendable_output(
                100,
                vec![crate::script::OP_1, crate::script::OP_RETURN],
            )],
        ];

        let two_bad_same_tx = checked_tx(vec![(tag0, 10, bad_sig), (9, 11, Vec::new())], 0);
        let same_tx_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![two_bad_same_tx]);
        let same_tx_outputs = [
            spendable_output(100, bad_pk),
            spendable_output(100, vec![crate::script::OP_1, crate::script::OP_RETURN]),
        ];

        let empty_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(Vec::new());

        for threads in [1usize, 2, 4, 8] {
            let mut pool =
                super::ScriptPool::new(super::ScriptThreads::new(threads).unwrap()).unwrap();
            assert_eq!(pool.threads_count(), threads);
            let debug_text = format!("{pool:?}");
            assert!(debug_text.contains("ScriptPool"));
            if threads > 1 {
                assert!(
                    debug_text.contains(&format!("WorkerPool {{ workers: {} }}", threads - 1)),
                    "{debug_text}"
                );
            }

            let empty_batch = pool.begin(std::sync::Arc::clone(&empty_arc), ALL_FLAGS);
            assert_eq!(empty_batch.finish(), Ok(()));

            let mut batch = pool.begin(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
            for (tx_index, outputs) in valid_outputs.iter().enumerate() {
                let mut iter = outputs.iter();
                let resolved = valid_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
                batch.enqueue(tx_index, resolved, |output| output);
            }
            assert_eq!(batch.finish(), Ok(()));

            for _ in 0..8 {
                let mut batch = pool.begin(std::sync::Arc::clone(&two_bad_txs), ALL_FLAGS);
                for (tx_index, outputs) in two_bad_outputs.iter().enumerate() {
                    let mut iter = outputs.iter();
                    let resolved = two_bad_txs[tx_index]
                        .resolve_inputs(|_| iter.next())
                        .unwrap();
                    batch.enqueue(tx_index, resolved, |output| output);
                }
                assert_eq!(
                    batch.finish(),
                    Err(crate::script::ScriptError::EvalFalse),
                    "threads={threads}"
                );
            }

            for _ in 0..8 {
                let mut batch = pool.begin(std::sync::Arc::clone(&same_tx_arc), ALL_FLAGS);
                let mut iter = same_tx_outputs.iter();
                let resolved = same_tx_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                batch.enqueue(0, resolved, |output| output);
                assert_eq!(
                    batch.finish(),
                    Err(crate::script::ScriptError::EvalFalse),
                    "threads={threads}"
                );
            }

            {
                let mut dropped_batch = pool.begin(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
                for (tx_index, outputs) in valid_outputs.iter().enumerate() {
                    let mut iter = outputs.iter();
                    let resolved = valid_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
                    dropped_batch.enqueue(tx_index, resolved, |output| output);
                }
            }

            let mut after_drop = pool.begin(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
            for (tx_index, outputs) in valid_outputs.iter().take(12).enumerate() {
                let mut iter = outputs.iter();
                let resolved = valid_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
                after_drop.enqueue(tx_index, resolved, |output| output);
            }
            assert_eq!(after_drop.finish(), Ok(()));
        }
    }

    #[test]
    fn parallel_enqueue_skips_jobs_at_or_after_stop_at() {
        let tx_0 = checked_tx(vec![(1, 0, Vec::new())], 0);
        let tx_1 = checked_tx(vec![(2, 0, Vec::new())], 0);
        let tx_2 = checked_tx(vec![(3, 0, Vec::new())], 0);
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![tx_0, tx_1, tx_2]);
        let bad_false = spendable_output(100, vec![crate::script::OP_0]);
        let bad_return = spendable_output(100, vec![crate::script::OP_1, crate::script::OP_RETURN]);

        let mut pool = super::ScriptPool::new(super::ScriptThreads::new(2).unwrap()).unwrap();
        let shared = std::sync::Arc::clone(&pool.workers.as_ref().unwrap().shared);

        let mut batch = pool.begin(std::sync::Arc::clone(&transactions), ALL_FLAGS);
        shared
            .stop_at
            .store(1, std::sync::atomic::Ordering::Relaxed);
        let mut iter_0 = std::iter::once(&bad_false);
        let resolved_0 = transactions[0].resolve_inputs(|_| iter_0.next()).unwrap();
        batch.enqueue(0, resolved_0, |output| output);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            {
                let state = super::lock_state(&shared.state);
                if matches!(
                    &state.phase,
                    super::PoolState::Active(super::ActiveBatch {
                        in_flight: 0,
                        run: super::BatchRun::Running {
                            jobs,
                            earliest_failure: Some((0, crate::script::ScriptError::EvalFalse)),
                        },
                        ..
                    }) if jobs.is_empty()
                ) {
                    break;
                }
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }

        shared
            .stop_at
            .store(1, std::sync::atomic::Ordering::Relaxed);
        let mut iter_1 = std::iter::once(&bad_return);
        let resolved_1 = transactions[1].resolve_inputs(|_| iter_1.next()).unwrap();
        batch.enqueue(1, resolved_1, |output| output);

        shared
            .stop_at
            .store(0, std::sync::atomic::Ordering::Relaxed);
        let mut iter_2 = std::iter::once(&bad_return);
        let resolved_2 = transactions[2].resolve_inputs(|_| iter_2.next()).unwrap();
        batch.enqueue(2, resolved_2, |output| output);

        {
            let state = super::lock_state(&shared.state);
            assert!(matches!(
                &state.phase,
                super::PoolState::Active(super::ActiveBatch {
                    in_flight: 0,
                    run: super::BatchRun::Running { jobs, .. },
                    ..
                }) if jobs.is_empty()
            ));
        }

        assert_eq!(batch.finish(), Err(crate::script::ScriptError::EvalFalse));
    }

    #[test]
    fn worker_panic_wakes_caller_and_propagates_without_deadlock() {
        let tx = checked_tx(vec![(1, 0, Vec::new())], 0);
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![tx]);
        let output = spendable_output(100, vec![crate::script::OP_1]);

        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let transactions_worker = std::sync::Arc::clone(&transactions);
        let output_worker = output.clone();
        std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut pool =
                    super::ScriptPool::new(super::ScriptThreads::new(3).unwrap()).unwrap();
                let shared = std::sync::Arc::clone(&pool.workers.as_ref().unwrap().shared);
                let batch = pool.begin(std::sync::Arc::clone(&transactions_worker), ALL_FLAGS);
                let bad_job = make_job(&transactions_worker, 0, vec![output_worker], usize::MAX, 0);
                {
                    let mut state = super::lock_state(&shared.state);
                    let active = super::active_batch_mut(&mut state.phase);
                    let super::BatchRun::Running { jobs, .. } = &mut active.run else {
                        panic!("expected running batch");
                    };
                    jobs.push_back(bad_job);
                }
                shared.worker_cv.notify_one();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    {
                        let state = super::lock_for_cleanup(&shared.state);
                        if matches!(state.phase, super::PoolState::Panicked) {
                            break;
                        }
                    }
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
                let _ = batch.finish();
            }));
            let _ = done_tx.send(outcome.is_err());
        });
        assert_eq!(
            done_rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(true)
        );
    }

    #[test]
    fn worker_threads_drain_enqueued_work_track_idle_wake_caller_and_join_on_drop() {
        let mut pool = super::ScriptPool::new(super::ScriptThreads::new(4).unwrap()).unwrap();
        let shared = std::sync::Arc::clone(&pool.workers.as_ref().unwrap().shared);
        let weak = std::sync::Arc::downgrade(&shared);

        let wait_until = |predicate: &dyn Fn(&super::QueueState) -> bool| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                {
                    let state = super::lock_state(&shared.state);
                    if predicate(&state) {
                        return;
                    }
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        };

        wait_until(&|state| state.idle_workers == 3);

        let mut txs = Vec::new();
        let mut outputs = Vec::new();
        for index in 0u32..16 {
            let tag = u8::try_from(index + 1).unwrap();
            let (tx, output) = signed_p2pk_tx_and_output(tag, index);
            txs.push(tx);
            outputs.push(output);
        }
        let tx_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(txs);
        let mut batch = pool.begin(std::sync::Arc::clone(&tx_arc), ALL_FLAGS);
        for (tx_index, output) in outputs.iter().enumerate() {
            let mut iter = std::iter::once(output);
            let resolved = tx_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
            batch.enqueue(tx_index, resolved, |output| output);
        }
        wait_until(&|state| {
            state.idle_workers == 3
                && matches!(
                    &state.phase,
                    super::PoolState::Active(super::ActiveBatch {
                        in_flight: 0,
                        run: super::BatchRun::Running { jobs, .. },
                        ..
                    }) if jobs.is_empty()
                )
        });
        assert_eq!(batch.finish(), Ok(()));

        drop(shared);
        drop(pool);
        assert_eq!(weak.strong_count(), 0);

        let secret = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
        let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
        let mut heavy_script = Vec::new();
        let sig_checks = 40usize;
        for _ in 0..sig_checks {
            heavy_script.push(0x76);
            heavy_script.push(u8::try_from(public_key.len()).unwrap());
            heavy_script.extend_from_slice(&public_key);
            heavy_script.push(0xad);
        }
        heavy_script.push(0x75);
        heavy_script.push(crate::script::OP_1);
        let unsigned = checked_tx(vec![(42, 0, Vec::new())], 0);
        let sighash = legacy_p2pk_sighash(&unsigned, &heavy_script);
        let mut signature =
            secp256k1::ecdsa::sign(secp256k1::Message::from_digest(sighash), &secret)
                .serialize_der()
                .to_vec();
        signature.push(0x01);
        let mut script_sig = vec![u8::try_from(signature.len()).unwrap()];
        script_sig.extend_from_slice(&signature);
        let heavy_tx = checked_tx(vec![(42, 0, script_sig)], 0);
        let heavy_out = spendable_output(100, heavy_script);
        let heavy_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![heavy_tx]);

        let heavy_arc_drop = std::sync::Arc::clone(&heavy_arc);
        let heavy_out_drop = heavy_out.clone();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut two_pool =
                super::ScriptPool::new(super::ScriptThreads::new(2).unwrap()).unwrap();
            let shared_two = std::sync::Arc::clone(&two_pool.workers.as_ref().unwrap().shared);
            {
                let mut drop_batch =
                    two_pool.begin(std::sync::Arc::clone(&heavy_arc_drop), ALL_FLAGS);
                let mut iter = std::iter::once(&heavy_out_drop);
                let resolved = heavy_arc_drop[0].resolve_inputs(|_| iter.next()).unwrap();
                drop_batch.enqueue(0, resolved, |output| output);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    {
                        let state = super::lock_state(&shared_two.state);
                        if matches!(
                            &state.phase,
                            super::PoolState::Active(super::ActiveBatch {
                                in_flight: 1,
                                run: super::BatchRun::Running { jobs, .. },
                                ..
                            }) if jobs.is_empty()
                        ) {
                            break;
                        }
                    }
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
            }
            let mut batch = two_pool.begin(std::sync::Arc::clone(&heavy_arc), ALL_FLAGS);
            let mut iter = std::iter::once(&heavy_out);
            let resolved = heavy_arc[0].resolve_inputs(|_| iter.next()).unwrap();
            batch.enqueue(0, resolved, |output| output);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                {
                    let state = super::lock_state(&shared_two.state);
                    if matches!(
                        &state.phase,
                        super::PoolState::Active(super::ActiveBatch {
                            in_flight: 0 | 1,
                            run: super::BatchRun::Running { jobs, .. },
                            ..
                        }) if jobs.is_empty()
                    ) {
                        break;
                    }
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now();
            }
            let result = batch.finish();
            let _ = done_tx.send(result);
        });
        assert_eq!(
            done_rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(Ok(()))
        );
    }
}

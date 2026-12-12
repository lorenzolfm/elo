pub const SCRIPT_THREADS_MAX: usize = 64;

const WORKER_BATCH_SIZE_MAX: usize = 64;

const _: () = assert!(SCRIPT_THREADS_MAX >= 1);
const _: () = assert!(WORKER_BATCH_SIZE_MAX >= 1);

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
        ScriptThreads(std::num::NonZeroUsize::MIN.saturating_add(count - 1))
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

struct QueueState {
    jobs: std::collections::VecDeque<ScriptJob>,
    flags: crate::script::ScriptFlags,
    in_flight: usize,
    idle_workers: usize,
    worker_count: usize,
    earliest_failure: Option<(usize, crate::script::ScriptError)>,
    cancelled: bool,
    stop: bool,
}

struct SharedPool {
    state: std::sync::Mutex<QueueState>,
    worker_cv: std::sync::Condvar,
    caller_cv: std::sync::Condvar,
    stop_at: std::sync::atomic::AtomicUsize,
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
                jobs: std::collections::VecDeque::new(),
                flags: crate::script::ScriptFlags {
                    redeem: crate::script::Redeem::Bare,
                    eval: crate::script::EvalFlags {
                        dersig: false,
                        nulldummy: false,
                        checklocktimeverify: false,
                        checksequenceverify: false,
                    },
                },
                in_flight: 0,
                idle_workers: 0,
                worker_count,
                earliest_failure: None,
                cancelled: false,
                stop: false,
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
            let mut state = lock_state(&self.shared.state);
            assert!(state.jobs.is_empty());
            assert_eq!(state.in_flight, 0);
            state.stop = true;
        }
        self.shared.worker_cv.notify_all();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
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
            None => BatchMode::SingleThread {
                pending: Vec::new(),
            },
            Some(pool) => {
                {
                    let mut state = lock_state(&pool.shared.state);
                    assert!(state.jobs.is_empty());
                    assert_eq!(state.in_flight, 0);
                    assert!(state.earliest_failure.is_none());
                    assert!(!state.cancelled);
                    assert!(!state.stop);
                    state.flags = flags;
                }
                pool.shared
                    .stop_at
                    .store(usize::MAX, std::sync::atomic::Ordering::Relaxed);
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
        pending: Vec<crate::transaction::SharedTransactionData>,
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
    pub(crate) fn enqueue<C>(
        &mut self,
        tx_index: usize,
        resolved: crate::transaction::ResolvedInputs<'_, C>,
        spent_output: impl Fn(C) -> crate::transaction::SpendableOutput,
    ) {
        let tx_data = resolved.precompute_shared(
            std::sync::Arc::clone(&self.transactions),
            tx_index,
            spent_output,
        );
        match &mut self.mode {
            BatchMode::SingleThread { pending } => {
                pending.push(tx_data);
            }
            BatchMode::Parallel {
                shared,
                next_job_id,
            } => {
                let inputs_count = tx_data.inputs_count();
                let shared_tx = std::sync::Arc::new(tx_data);
                let base_job_id = *next_job_id;
                *next_job_id = base_job_id.saturating_add(inputs_count);
                let wake = {
                    let mut state = lock_state(&shared.state);
                    for input_index in 0..inputs_count {
                        state.jobs.push_back(ScriptJob {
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
            BatchMode::SingleThread {
                pending: Vec::new(),
            },
        );
        match mode {
            BatchMode::SingleThread { pending } => {
                for tx_data in pending {
                    let precomputed = tx_data.precomputed();
                    for spending in precomputed.spending_inputs() {
                        crate::script::verify_script(spending, self.flags)?;
                    }
                }
                Ok(())
            }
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
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn wait_condvar<'a>(
    condvar: &std::sync::Condvar,
    guard: std::sync::MutexGuard<'a, QueueState>,
) -> std::sync::MutexGuard<'a, QueueState> {
    match condvar.wait(guard) {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wake {
    None,
    One,
    All,
}

fn wake_workers(idle_workers: usize, inputs_count: usize) -> Wake {
    if idle_workers == 0 {
        Wake::None
    } else if inputs_count == 1 {
        Wake::One
    } else {
        Wake::All
    }
}

fn worker_batch_len(jobs_len: usize, worker_count: usize, idle_workers: usize) -> usize {
    assert!(jobs_len >= 1);
    assert!(worker_count >= 1);
    let total_threads = worker_count + 1;
    let divisor = total_threads + idle_workers + 1;
    let target = jobs_len / divisor;
    target.clamp(1, WORKER_BATCH_SIZE_MAX).min(jobs_len)
}

fn prune_unneeded_jobs(state: &mut QueueState) {
    if state.cancelled {
        state.jobs.clear();
        return;
    }
    if let Some((failed_id, _)) = state.earliest_failure {
        while let Some(back) = state.jobs.back() {
            if back.job_id >= failed_id {
                state.jobs.pop_back();
            } else {
                break;
            }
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
    state: &mut QueueState,
    local_failure: Option<(usize, crate::script::ScriptError)>,
    stop_at: &std::sync::atomic::AtomicUsize,
) {
    if let Some(failure) = local_failure {
        stop_at.fetch_min(failure.0, std::sync::atomic::Ordering::Relaxed);
        if merge_earliest_failure(&mut state.earliest_failure, failure) {
            prune_unneeded_jobs(state);
        }
    }
}

fn take_batch(
    state: &mut QueueState,
    local_batch: &mut Vec<ScriptJob>,
) -> crate::script::ScriptFlags {
    assert!(local_batch.is_empty());
    assert!(!state.jobs.is_empty());
    let count = worker_batch_len(state.jobs.len(), state.worker_count, state.idle_workers);
    assert!(count >= 1);
    assert!(count <= state.jobs.len());
    local_batch.extend(state.jobs.drain(..count));
    state.in_flight += local_batch.len();
    state.flags
}

fn run_batch(
    batch: &[ScriptJob],
    flags: crate::script::ScriptFlags,
    stop_at: &std::sync::atomic::AtomicUsize,
) -> Option<(usize, crate::script::ScriptError)> {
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
    let mut local_batch: Vec<ScriptJob> = Vec::with_capacity(WORKER_BATCH_SIZE_MAX);
    loop {
        let flags = {
            let mut state = lock_state(&shared.state);
            loop {
                if state.stop {
                    return;
                }
                prune_unneeded_jobs(&mut state);
                if !state.jobs.is_empty() {
                    break;
                }
                state.idle_workers += 1;
                state = wait_condvar(&shared.worker_cv, state);
                state.idle_workers -= 1;
            }
            take_batch(&mut state, &mut local_batch)
        };
        let batch_len = local_batch.len();
        let local_failure = run_batch(&local_batch, flags, &shared.stop_at);
        local_batch.clear();

        let mut state = lock_state(&shared.state);
        record_failure(&mut state, local_failure, &shared.stop_at);
        assert!(state.in_flight >= batch_len);
        state.in_flight -= batch_len;
        if state.in_flight == 0 {
            shared.caller_cv.notify_one();
        }
    }
}

fn finish_parallel(shared: &SharedPool) -> Result<(), crate::script::ScriptError> {
    let mut local_batch: Vec<ScriptJob> = Vec::with_capacity(WORKER_BATCH_SIZE_MAX);
    loop {
        let flags = {
            let mut state = lock_state(&shared.state);
            prune_unneeded_jobs(&mut state);
            if state.jobs.is_empty() {
                while state.in_flight > 0 {
                    state = wait_condvar(&shared.caller_cv, state);
                }
                assert!(state.jobs.is_empty());
                assert_eq!(state.in_flight, 0);
                let failure = state.earliest_failure.take();
                state.cancelled = false;
                return match failure {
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
        record_failure(&mut state, local_failure, &shared.stop_at);
        assert!(state.in_flight >= batch_len);
        state.in_flight -= batch_len;
    }
}

fn cancel_and_drain(shared: &SharedPool) {
    shared
        .stop_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let mut state = lock_state(&shared.state);
    state.cancelled = true;
    state.jobs.clear();
    while state.in_flight > 0 {
        state = wait_condvar(&shared.caller_cv, state);
    }
    assert!(state.jobs.is_empty());
    assert_eq!(state.in_flight, 0);
    state.earliest_failure = None;
    state.cancelled = false;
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
        assert_eq!(super::wake_workers(0, 1), super::Wake::None);
        assert_eq!(super::wake_workers(0, 4), super::Wake::None);
        assert_eq!(super::wake_workers(1, 1), super::Wake::One);
        assert_eq!(super::wake_workers(5, 1), super::Wake::One);
        assert_eq!(super::wake_workers(1, 2), super::Wake::All);
        assert_eq!(super::wake_workers(5, 4), super::Wake::All);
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

        let mut state = super::QueueState {
            jobs: std::collections::VecDeque::from(vec![
                make_job(&transactions, 0, ok_out(), 0, 0),
                make_job(&transactions, 0, ok_out(), 0, 1),
                make_job(&transactions, 1, false_out(), 0, 2),
                make_job(&transactions, 2, return_out(), 0, 3),
            ]),
            flags: ALL_FLAGS,
            in_flight: 0,
            idle_workers: 0,
            worker_count: 2,
            earliest_failure: Some((2, crate::script::ScriptError::EvalFalse)),
            cancelled: false,
            stop: false,
        };
        super::prune_unneeded_jobs(&mut state);
        let remaining_ids: Vec<usize> = state.jobs.iter().map(|job| job.job_id).collect();
        assert_eq!(remaining_ids, vec![0, 1]);

        state.cancelled = true;
        super::prune_unneeded_jobs(&mut state);
        assert!(state.jobs.is_empty());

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
                batch.enqueue(tx_index, resolved, Clone::clone);
            }
            assert_eq!(batch.finish(), Ok(()));

            for _ in 0..8 {
                let mut batch = pool.begin(std::sync::Arc::clone(&two_bad_txs), ALL_FLAGS);
                for (tx_index, outputs) in two_bad_outputs.iter().enumerate() {
                    let mut iter = outputs.iter();
                    let resolved = two_bad_txs[tx_index]
                        .resolve_inputs(|_| iter.next())
                        .unwrap();
                    batch.enqueue(tx_index, resolved, Clone::clone);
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
                batch.enqueue(0, resolved, Clone::clone);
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
                    dropped_batch.enqueue(tx_index, resolved, Clone::clone);
                }
            }

            let mut after_drop = pool.begin(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
            for (tx_index, outputs) in valid_outputs.iter().take(12).enumerate() {
                let mut iter = outputs.iter();
                let resolved = valid_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
                after_drop.enqueue(tx_index, resolved, Clone::clone);
            }
            assert_eq!(after_drop.finish(), Ok(()));
        }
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
            batch.enqueue(tx_index, resolved, Clone::clone);
        }
        wait_until(&|state| {
            state.jobs.is_empty() && state.in_flight == 0 && state.idle_workers == 3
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
                drop_batch.enqueue(0, resolved, Clone::clone);
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    {
                        let state = super::lock_state(&shared_two.state);
                        if state.jobs.is_empty() && state.in_flight == 1 {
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
            batch.enqueue(0, resolved, Clone::clone);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                {
                    let state = super::lock_state(&shared_two.state);
                    if state.jobs.is_empty() && state.in_flight == 1 {
                        break;
                    }
                    if state.jobs.is_empty() && state.in_flight == 0 {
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

pub const SCRIPT_THREADS_MAX: usize = 64;

const WORKER_BATCH_SIZE_MAX: usize = 64;

const PRODUCER_CHUNK_SIZE_MAX: usize = 64;

const QUEUED_JOBS_MAX: usize = 16_384;

const BLOCK_INPUTS_COUNT_MAX: usize = crate::transaction::TX_INPUTS_COUNT_MAX;

const SESSION_BLOCKS_MAX: usize = 2 * crate::p2p_bounds::BLOCK_DOWNLOAD_WINDOW;

const _: () = assert!(SCRIPT_THREADS_MAX >= 1);
const _: () = assert!(WORKER_BATCH_SIZE_MAX >= 1);
const _: () = assert!(PRODUCER_CHUNK_SIZE_MAX >= 1);
const _: () = assert!(PRODUCER_CHUNK_SIZE_MAX <= QUEUED_JOBS_MAX);
const _: () = assert!(PRODUCER_CHUNK_SIZE_MAX <= WORKER_BATCH_SIZE_MAX);
const _: () = assert!(
    QUEUED_JOBS_MAX >= PRODUCER_CHUNK_SIZE_MAX + WORKER_BATCH_SIZE_MAX * SCRIPT_THREADS_MAX
);
const _: () = assert!(BLOCK_INPUTS_COUNT_MAX >= 1);
const _: () = assert!(BLOCK_INPUTS_COUNT_MAX < u32::MAX as usize);
const _: () = assert!(SESSION_BLOCKS_MAX == 2_048);
const _: () = assert!(SESSION_BLOCKS_MAX < u32::MAX as usize);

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ScriptSessionError {
    pub(crate) block_index: usize,
    pub(crate) error: crate::script::ScriptError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct JobKey {
    block_index: u32,
    input_job_id: u32,
}

impl JobKey {
    fn new(block_index: usize, input_job_id: usize) -> JobKey {
        assert!(block_index < SESSION_BLOCKS_MAX);
        assert!(input_job_id < BLOCK_INPUTS_COUNT_MAX);
        JobKey {
            block_index: u32::try_from(block_index).expect("block_index fits in u32"),
            input_job_id: u32::try_from(input_job_id).expect("input_job_id fits in u32"),
        }
    }

    fn block_start(block_index: usize) -> JobKey {
        assert!(block_index <= SESSION_BLOCKS_MAX);
        JobKey {
            block_index: u32::try_from(block_index).expect("block_index fits in u32"),
            input_job_id: 0,
        }
    }

    fn to_u64(self) -> u64 {
        let packed = (u64::from(self.block_index) << 32) + u64::from(self.input_job_id);
        assert!(packed < u64::MAX);
        packed
    }
}

struct ScriptJob {
    tx_data: std::sync::Arc<crate::transaction::SharedTransactionData>,
    flags: crate::script::ScriptFlags,
    input_index: usize,
    key: JobKey,
}

enum BatchRun {
    Running {
        earliest_failure: Option<(JobKey, crate::script::ScriptError)>,
    },
    Cancelled,
}

struct ActiveBatch {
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
    jobs: std::collections::VecDeque<ScriptJob>,
    idle_workers: usize,
    worker_count: usize,
    producer_waiting_for_space: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CompletedBatch {
    count: std::num::NonZeroUsize,
    failure: Option<(JobKey, crate::script::ScriptError)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkerBatchCompletion {
    Completed { freed_space: bool, drained: bool },
    Panicked,
}

struct SharedPool {
    state: std::sync::Mutex<QueueState>,
    worker_cv: std::sync::Condvar,
    caller_cv: std::sync::Condvar,
    stop_at: std::sync::atomic::AtomicU64,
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
    pending: Vec<ScriptJob>,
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
                jobs: std::collections::VecDeque::new(),
                idle_workers: 0,
                worker_count,
                producer_waiting_for_space: false,
            }),
            worker_cv: std::sync::Condvar::new(),
            caller_cv: std::sync::Condvar::new(),
            stop_at: std::sync::atomic::AtomicU64::new(u64::MAX),
        });
        let mut pool = WorkerPool {
            shared,
            workers: Vec::with_capacity(worker_count),
            pending: Vec::with_capacity(PRODUCER_CHUNK_SIZE_MAX),
        };
        assert!(pool.pending.capacity() >= PRODUCER_CHUNK_SIZE_MAX);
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
                    assert!(self.pending.is_empty());
                    assert!(state.jobs.is_empty());
                    state.phase = PoolState::Stopped;
                }
                PoolState::Panicked => {
                    assert!(state.jobs.is_empty());
                    assert!(std::thread::panicking(), "script worker thread panicked");
                }
                PoolState::Active(_) | PoolState::Stopped => {
                    assert!(
                        std::thread::panicking(),
                        "script pool dropped in unexpected state"
                    );
                    state.jobs.clear();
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

    pub(crate) fn begin_session(&mut self) -> ScriptSession<'_> {
        let mode = match &mut self.workers {
            None => SessionMode::SingleThread { first_error: None },
            Some(pool) => {
                assert!(pool.pending.is_empty());
                {
                    let mut state = lock_state(&pool.shared.state);
                    assert!(matches!(state.phase, PoolState::Idle));
                    assert!(state.jobs.is_empty());
                    assert!(!state.producer_waiting_for_space);
                    pool.shared
                        .stop_at
                        .store(u64::MAX, std::sync::atomic::Ordering::Relaxed);
                    state.phase = PoolState::Active(ActiveBatch {
                        in_flight: 0,
                        run: BatchRun::Running {
                            earliest_failure: None,
                        },
                    });
                }
                SessionMode::Parallel {
                    shared: &pool.shared,
                    pending: &mut pool.pending,
                }
            }
        };
        ScriptSession {
            mode,
            blocks_begun: 0,
            blocks_submitted: 0,
        }
    }
}

enum SessionMode<'a> {
    SingleThread {
        first_error: Option<ScriptSessionError>,
    },
    Parallel {
        shared: &'a SharedPool,
        pending: &'a mut Vec<ScriptJob>,
    },
}

pub(crate) struct ScriptSession<'a> {
    mode: SessionMode<'a>,
    blocks_begun: usize,
    blocks_submitted: usize,
}

impl<'a> ScriptSession<'a> {
    pub(crate) fn has_failure_before(&self, block_index: usize) -> bool {
        assert!(block_index <= SESSION_BLOCKS_MAX);
        match &self.mode {
            SessionMode::SingleThread { first_error } => {
                first_error.is_some_and(|failure| failure.block_index < block_index)
            }
            SessionMode::Parallel { shared, .. } => {
                shared.stop_at.load(std::sync::atomic::Ordering::Relaxed)
                    < JobKey::block_start(block_index).to_u64()
            }
        }
    }

    pub(crate) fn begin_block<'session>(
        &'session mut self,
        transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
        flags: crate::script::ScriptFlags,
    ) -> SessionBlockBatch<'session, 'a> {
        assert_eq!(
            self.blocks_begun, self.blocks_submitted,
            "script session has an unsubmitted block"
        );
        assert!(self.blocks_begun < SESSION_BLOCKS_MAX);
        if let SessionMode::Parallel { pending, .. } = &self.mode {
            assert!(pending.is_empty());
        }
        let block_index = self.blocks_begun;
        self.blocks_begun += 1;
        SessionBlockBatch {
            session: self,
            block_index,
            transactions,
            flags,
            next_input_job_id: 0,
        }
    }

    pub(crate) fn finish(self) -> Result<(), ScriptSessionError> {
        assert_eq!(
            self.blocks_begun, self.blocks_submitted,
            "script session has an unsubmitted block"
        );
        let stop_block_index = self.blocks_submitted;
        self.finish_before(stop_block_index)
    }

    pub(crate) fn finish_before(
        mut self,
        stop_block_index: usize,
    ) -> Result<(), ScriptSessionError> {
        assert!(stop_block_index <= self.blocks_submitted);
        assert!(self.blocks_submitted <= SESSION_BLOCKS_MAX);
        let mode = std::mem::replace(
            &mut self.mode,
            SessionMode::SingleThread { first_error: None },
        );
        match mode {
            SessionMode::SingleThread { first_error } => match first_error {
                Some(failure) if failure.block_index < stop_block_index => Err(failure),
                _ => Ok(()),
            },
            SessionMode::Parallel { shared, pending } => {
                assert!(pending.is_empty());
                finish_parallel(shared, stop_block_index)
            }
        }
    }
}

impl Drop for ScriptSession<'_> {
    fn drop(&mut self) {
        if let SessionMode::Parallel { shared, pending } = &mut self.mode {
            pending.clear();
            cancel_and_drain(shared);
        }
    }
}

pub(crate) struct SessionBlockBatch<'session, 'pool> {
    session: &'session mut ScriptSession<'pool>,
    block_index: usize,
    transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
    flags: crate::script::ScriptFlags,
    next_input_job_id: usize,
}

impl SessionBlockBatch<'_, '_> {
    pub(crate) fn enqueue<'tx, C>(
        &mut self,
        tx_index: usize,
        resolved: crate::transaction::ResolvedInputs<'tx, C>,
        spent_output: impl Fn(C) -> &'tx crate::transaction::SpendableOutput,
    ) {
        assert!(tx_index < self.transactions.len());
        match &mut self.session.mode {
            SessionMode::SingleThread { first_error } => {
                if first_error.is_none() {
                    let precomputed = resolved.precompute(spent_output);
                    for spending in precomputed.spending_inputs() {
                        if let Err(error) = crate::script::verify_script(spending, self.flags) {
                            *first_error = Some(ScriptSessionError {
                                block_index: self.block_index,
                                error,
                            });
                            break;
                        }
                    }
                }
            }
            SessionMode::Parallel { shared, pending } => {
                assert!(pending.len() < PRODUCER_CHUNK_SIZE_MAX);
                let base_job_id = self.next_input_job_id;
                let inputs_count = resolved.transaction().inputs_count();
                let next_id = base_job_id
                    .checked_add(inputs_count.get())
                    .expect("block script job count fits in usize");
                assert!(next_id <= BLOCK_INPUTS_COUNT_MAX);
                self.next_input_job_id = next_id;
                let base_key = JobKey::new(self.block_index, base_job_id);
                if base_key.to_u64() >= shared.stop_at.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                let tx_data = resolved.precompute_shared(
                    std::sync::Arc::clone(&self.transactions),
                    tx_index,
                    |coin| spent_output(coin).clone(),
                );
                assert_eq!(tx_data.inputs_count(), inputs_count);
                let shared_tx = std::sync::Arc::new(tx_data);
                for input_index in 0..inputs_count.get() {
                    let key = JobKey::new(self.block_index, base_job_id + input_index);
                    if key.to_u64() >= shared.stop_at.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    assert!(pending.len() < PRODUCER_CHUNK_SIZE_MAX);
                    pending.push(ScriptJob {
                        tx_data: std::sync::Arc::clone(&shared_tx),
                        flags: self.flags,
                        input_index,
                        key,
                    });
                    if pending.len() == PRODUCER_CHUNK_SIZE_MAX {
                        flush_pending(shared, pending);
                    }
                }
            }
        }
    }

    fn flush(&mut self) {
        if let SessionMode::Parallel { shared, pending } = &mut self.session.mode {
            flush_pending(shared, pending);
            assert!(pending.is_empty());
        }
    }

    #[cfg(test)]
    fn pending_len(&self) -> usize {
        match &self.session.mode {
            SessionMode::SingleThread { .. } => 0,
            SessionMode::Parallel { pending, .. } => pending.len(),
        }
    }

    pub(crate) fn submit(mut self) {
        self.flush();
        assert_eq!(self.session.blocks_submitted, self.block_index);
        self.session.blocks_submitted += 1;
        assert_eq!(self.session.blocks_submitted, self.session.blocks_begun);
    }
}

impl Drop for SessionBlockBatch<'_, '_> {
    fn drop(&mut self) {
        if let SessionMode::Parallel { pending, .. } = &mut self.session.mode {
            pending.clear();
        }
    }
}

fn trim_pending_to_stop_at(pending: &mut Vec<ScriptJob>, stop_at: u64) {
    while let Some(last) = pending.last() {
        if last.key.to_u64() >= stop_at {
            pending.pop();
        } else {
            break;
        }
    }
    if let Some(last) = pending.last() {
        assert!(last.key.to_u64() < stop_at);
    }
}

fn flush_pending(shared: &SharedPool, pending: &mut Vec<ScriptJob>) {
    assert!(pending.len() <= PRODUCER_CHUNK_SIZE_MAX);
    let stop_at = shared.stop_at.load(std::sync::atomic::Ordering::Relaxed);
    trim_pending_to_stop_at(pending, stop_at);
    if pending.is_empty() {
        return;
    }
    let wake_count = {
        let mut state = lock_state(&shared.state);
        loop {
            let stop_at = shared.stop_at.load(std::sync::atomic::Ordering::Relaxed);
            trim_pending_to_stop_at(pending, stop_at);
            if pending.is_empty() {
                state.producer_waiting_for_space = false;
                return;
            }
            let queue = &mut *state;
            let idle_workers = queue.idle_workers;
            let batch = active_batch_mut(&mut queue.phase);
            let _ = prune_unneeded_jobs(&mut queue.jobs, &batch.run);
            if matches!(batch.run, BatchRun::Cancelled) {
                unreachable!("parallel script batch cannot be cancelled during enqueue");
            }
            if queue.jobs.len() + pending.len() <= QUEUED_JOBS_MAX {
                if let Some(last) = queue.jobs.back() {
                    assert!(last.key < pending[0].key);
                }
                let enqueued = std::num::NonZeroUsize::new(pending.len())
                    .expect("non-empty pending chunk has nonzero length");
                queue.jobs.extend(pending.drain(..));
                assert!(queue.jobs.len() <= QUEUED_JOBS_MAX);
                queue.producer_waiting_for_space = false;
                break wake_workers_count(idle_workers, enqueued);
            }
            queue.producer_waiting_for_space = true;
            for _ in 0..idle_workers {
                shared.worker_cv.notify_one();
            }
            state = wait_condvar(&shared.caller_cv, state);
        }
    };
    assert!(wake_count < SCRIPT_THREADS_MAX);
    assert!(pending.is_empty());
    for _ in 0..wake_count {
        shared.worker_cv.notify_one();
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
    state.jobs.clear();
    state.producer_waiting_for_space = false;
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

fn wake_workers_count(idle_workers: usize, enqueued_count: std::num::NonZeroUsize) -> usize {
    assert!(idle_workers < SCRIPT_THREADS_MAX);
    if idle_workers == 0 {
        return 0;
    }
    let count = enqueued_count.get().min(idle_workers);
    assert!(count >= 1);
    assert!(count <= idle_workers);
    assert!(count <= enqueued_count.get());
    count
}

fn worker_batch_len(jobs_len: usize, worker_count: usize) -> usize {
    assert!(jobs_len >= 1);
    assert!(worker_count >= 1);
    assert!(worker_count < SCRIPT_THREADS_MAX);
    let total_threads = worker_count + 1;
    let target = jobs_len.div_ceil(total_threads);
    let batch_len = target.clamp(1, WORKER_BATCH_SIZE_MAX).min(jobs_len);
    assert!(batch_len >= 1);
    assert!(batch_len <= WORKER_BATCH_SIZE_MAX);
    assert!(batch_len <= jobs_len);
    batch_len
}

fn prune_jobs_from(jobs: &mut std::collections::VecDeque<ScriptJob>, limit: JobKey) -> bool {
    let before = jobs.len();
    while jobs.back().is_some_and(|back| back.key >= limit) {
        jobs.pop_back();
    }
    if let Some(back) = jobs.back() {
        assert!(back.key < limit);
    }
    jobs.len() < before
}

fn prune_unneeded_jobs(jobs: &mut std::collections::VecDeque<ScriptJob>, run: &BatchRun) -> bool {
    if let BatchRun::Running {
        earliest_failure: Some((failed_key, _)),
    } = run
    {
        return prune_jobs_from(jobs, *failed_key);
    }
    false
}

fn merge_earliest_failure(
    current: &mut Option<(JobKey, crate::script::ScriptError)>,
    candidate: (JobKey, crate::script::ScriptError),
) -> bool {
    match current {
        Some((existing_key, _)) if *existing_key <= candidate.0 => false,
        _ => {
            *current = Some(candidate);
            true
        }
    }
}

fn record_failure(
    jobs: &mut std::collections::VecDeque<ScriptJob>,
    batch: &mut ActiveBatch,
    local_failure: Option<(JobKey, crate::script::ScriptError)>,
    stop_at: &std::sync::atomic::AtomicU64,
) -> bool {
    let Some(failure) = local_failure else {
        return false;
    };
    let failure_raw = failure.0.to_u64();
    stop_at.fetch_min(failure_raw, std::sync::atomic::Ordering::Relaxed);
    assert!(stop_at.load(std::sync::atomic::Ordering::Relaxed) <= failure_raw);
    if let BatchRun::Running { earliest_failure } = &mut batch.run
        && merge_earliest_failure(earliest_failure, failure)
    {
        return prune_unneeded_jobs(jobs, &batch.run);
    }
    false
}

fn complete_worker_batch(
    state: &mut QueueState,
    completed: CompletedBatch,
    stop_at: &std::sync::atomic::AtomicU64,
) -> WorkerBatchCompletion {
    let completed_count = completed.count.get();
    assert!(completed_count <= WORKER_BATCH_SIZE_MAX);
    let producer_waiting = state.producer_waiting_for_space;
    match &mut state.phase {
        PoolState::Active(batch) => {
            let pruned = record_failure(&mut state.jobs, batch, completed.failure, stop_at);
            assert!(batch.in_flight >= completed_count);
            batch.in_flight -= completed_count;
            WorkerBatchCompletion::Completed {
                freed_space: producer_waiting && pruned,
                drained: batch.in_flight == 0,
            }
        }
        PoolState::Panicked => WorkerBatchCompletion::Panicked,
        PoolState::Idle | PoolState::Stopped => {
            unreachable!("active worker cannot observe idle or stopped pool");
        }
    }
}

fn take_batch(state: &mut QueueState, local_batch: &mut Vec<ScriptJob>) -> bool {
    assert!(local_batch.is_empty());
    let worker_count = state.worker_count;
    let producer_waiting = state.producer_waiting_for_space;
    let PoolState::Active(batch) = &mut state.phase else {
        unreachable!("take_batch requires active batch");
    };
    if matches!(batch.run, BatchRun::Cancelled) {
        unreachable!("take_batch requires running batch");
    }
    assert!(!state.jobs.is_empty());
    let count = worker_batch_len(state.jobs.len(), worker_count);
    assert!(count >= 1);
    assert!(count <= WORKER_BATCH_SIZE_MAX);
    assert!(count <= state.jobs.len());
    local_batch.extend(state.jobs.drain(..count));
    assert_eq!(local_batch.len(), count);
    batch.in_flight += count;
    if producer_waiting {
        assert!(state.jobs.len() + PRODUCER_CHUNK_SIZE_MAX <= QUEUED_JOBS_MAX);
    }
    producer_waiting
}

fn run_batch(batch: &[ScriptJob], stop_at: &std::sync::atomic::AtomicU64) -> CompletedBatch {
    let count = std::num::NonZeroUsize::new(batch.len()).expect("worker batch must be non-empty");
    assert!(count.get() <= WORKER_BATCH_SIZE_MAX);
    for job in batch {
        if job.key.to_u64() >= stop_at.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let precomputed = job.tx_data.precomputed();
        let spending = precomputed.spending_input_at(job.input_index);
        if let Err(error) = crate::script::verify_script(spending, job.flags) {
            stop_at.fetch_min(job.key.to_u64(), std::sync::atomic::Ordering::Relaxed);
            return CompletedBatch {
                count,
                failure: Some((job.key, error)),
            };
        }
    }
    CompletedBatch {
        count,
        failure: None,
    }
}

fn worker_loop(shared: std::sync::Arc<SharedPool>) {
    let mut panic_guard = PanicGuard {
        shared: &shared,
        armed: true,
    };
    let mut local_batch: Vec<ScriptJob> = Vec::with_capacity(WORKER_BATCH_SIZE_MAX);
    let mut completed: Option<CompletedBatch> = None;
    loop {
        let notify_space = {
            let mut state = lock_state(&shared.state);
            let mut notify_space = false;
            let mut notify_drained = false;
            if let Some(done) = completed.take() {
                match complete_worker_batch(&mut state, done, &shared.stop_at) {
                    WorkerBatchCompletion::Completed {
                        freed_space,
                        drained,
                    } => {
                        notify_space = freed_space;
                        notify_drained = drained;
                    }
                    WorkerBatchCompletion::Panicked => {
                        panic_guard.armed = false;
                        return;
                    }
                }
            }
            loop {
                let queue = &mut *state;
                match &mut queue.phase {
                    PoolState::Stopped | PoolState::Panicked => {
                        panic_guard.armed = false;
                        return;
                    }
                    PoolState::Active(batch) => {
                        assert!(!prune_unneeded_jobs(&mut queue.jobs, &batch.run));
                        if matches!(batch.run, BatchRun::Running { .. }) && !queue.jobs.is_empty() {
                            break;
                        }
                    }
                    PoolState::Idle => {}
                }
                if notify_space || notify_drained {
                    shared.caller_cv.notify_one();
                    notify_space = false;
                    notify_drained = false;
                }
                assert!(state.idle_workers < state.worker_count);
                state.idle_workers += 1;
                state = wait_condvar(&shared.worker_cv, state);
                assert!(state.idle_workers >= 1);
                state.idle_workers -= 1;
            }
            if take_batch(&mut state, &mut local_batch) {
                notify_space = true;
            }
            notify_space
        };
        if notify_space {
            shared.caller_cv.notify_one();
        }
        completed = Some(run_batch(&local_batch, &shared.stop_at));
        local_batch.clear();
        assert!(local_batch.is_empty());
    }
}

fn finish_parallel(shared: &SharedPool, stop_block_index: usize) -> Result<(), ScriptSessionError> {
    let mut panic_guard = PanicGuard {
        shared,
        armed: true,
    };
    let stop_key = JobKey::block_start(stop_block_index);
    shared
        .stop_at
        .fetch_min(stop_key.to_u64(), std::sync::atomic::Ordering::Relaxed);
    let mut local_batch: Vec<ScriptJob> = Vec::with_capacity(WORKER_BATCH_SIZE_MAX);
    let mut completed: Option<CompletedBatch> = None;
    for iteration in 0..=QUEUED_JOBS_MAX {
        {
            let mut state = lock_state(&shared.state);
            let queue = &mut *state;
            assert!(!queue.producer_waiting_for_space);
            let batch = active_batch_mut(&mut queue.phase);
            if matches!(batch.run, BatchRun::Cancelled) {
                unreachable!("finish_parallel cannot run on cancelled batch");
            }
            match completed.take() {
                None => {
                    assert_eq!(iteration, 0);
                    let _ = prune_jobs_from(&mut queue.jobs, stop_key);
                }
                Some(done) => {
                    assert!(iteration >= 1);
                    let done_count = done.count.get();
                    assert!(done_count <= WORKER_BATCH_SIZE_MAX);
                    let _ = record_failure(&mut queue.jobs, batch, done.failure, &shared.stop_at);
                    assert!(batch.in_flight >= done_count);
                    batch.in_flight -= done_count;
                }
            }
            let _ = prune_unneeded_jobs(&mut queue.jobs, &batch.run);
            if queue.jobs.is_empty() {
                while active_in_flight(&state.phase) > 0 {
                    state = wait_condvar(&shared.caller_cv, state);
                }
                let PoolState::Active(finished) =
                    std::mem::replace(&mut state.phase, PoolState::Idle)
                else {
                    unreachable!("active_in_flight proved pool is active");
                };
                assert_eq!(finished.in_flight, 0);
                assert!(!state.producer_waiting_for_space);
                assert!(state.jobs.is_empty());
                let BatchRun::Running { earliest_failure } = finished.run else {
                    unreachable!("finish_parallel cannot end on cancelled batch");
                };
                panic_guard.armed = false;
                return match earliest_failure {
                    Some((key, error)) if key < stop_key => Err(ScriptSessionError {
                        block_index: key.block_index as usize,
                        error,
                    }),
                    _ => Ok(()),
                };
            }
            let _ = take_batch(&mut state, &mut local_batch);
        }
        completed = Some(run_batch(&local_batch, &shared.stop_at));
        local_batch.clear();
        assert!(local_batch.is_empty());
    }
    unreachable!("finish_parallel cannot exceed QUEUED_JOBS_MAX batches")
}

fn cancel_and_drain(shared: &SharedPool) {
    shared
        .stop_at
        .store(0, std::sync::atomic::Ordering::Relaxed);
    let mut state = lock_for_cleanup(&shared.state);
    state.producer_waiting_for_space = false;
    match &mut state.phase {
        PoolState::Active(batch) => {
            batch.run = BatchRun::Cancelled;
            state.jobs.clear();
        }
        PoolState::Panicked => {
            assert!(state.jobs.is_empty());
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
                assert!(state.jobs.is_empty());
                state.phase = PoolState::Idle;
                return;
            }
            PoolState::Panicked => {
                assert!(state.jobs.is_empty());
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
    const ALL_FLAGS: crate::script::ScriptFlags = crate::script::ScriptFlags::consensus(
        crate::script::Redeem::P2shWitnessAndTaproot,
        crate::script::EvalFlags {
            dersig: true,
            nulldummy: true,
            checklocktimeverify: true,
            checksequenceverify: true,
        },
    );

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
        make_block_job(
            transactions,
            tx_index,
            outputs,
            input_index,
            0,
            job_id,
            ALL_FLAGS,
        )
    }

    fn make_block_job(
        transactions: &std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
        tx_index: usize,
        outputs: Vec<crate::transaction::SpendableOutput>,
        input_index: usize,
        block_index: usize,
        job_id: usize,
        flags: crate::script::ScriptFlags,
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
            flags,
            input_index,
            key: super::JobKey::new(block_index, job_id),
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
    fn wake_workers_count_is_bounded_by_idle_and_enqueued() {
        let one = std::num::NonZeroUsize::new(1).unwrap();
        let two = std::num::NonZeroUsize::new(2).unwrap();
        let four = std::num::NonZeroUsize::new(4).unwrap();
        assert_eq!(super::wake_workers_count(0, one), 0);
        assert_eq!(super::wake_workers_count(0, four), 0);
        assert_eq!(super::wake_workers_count(1, one), 1);
        assert_eq!(super::wake_workers_count(5, one), 1);
        assert_eq!(super::wake_workers_count(1, two), 1);
        assert_eq!(super::wake_workers_count(5, two), 2);
        assert_eq!(super::wake_workers_count(5, four), 4);
        assert_eq!(super::wake_workers_count(3, four), 3);
    }

    #[test]
    fn worker_batch_len_scales_with_queue_size_and_clamps() {
        assert_eq!(super::worker_batch_len(1, 3), 1);
        assert_eq!(super::worker_batch_len(4, 3), 1);
        assert_eq!(super::worker_batch_len(10, 3), 3);
        assert_eq!(super::worker_batch_len(21, 3), 6);
        assert_eq!(super::worker_batch_len(21, 3), 6);
        assert_eq!(super::worker_batch_len(20, 1), 10);
        assert_eq!(super::worker_batch_len(20, 1), 10);
        assert_eq!(
            super::worker_batch_len(10_000, 3),
            super::WORKER_BATCH_SIZE_MAX
        );
        assert_eq!(
            super::worker_batch_len(10_000, 1),
            super::WORKER_BATCH_SIZE_MAX
        );
    }

    #[test]
    fn merge_earliest_failure_keeps_lowest_job_key() {
        let mut current = None;
        let key_1_5 = super::JobKey::new(1, 5);
        let key_1_6 = super::JobKey::new(1, 6);
        let key_2_0 = super::JobKey::new(2, 0);
        let key_0_99 = super::JobKey::new(0, 99);
        assert!(super::merge_earliest_failure(
            &mut current,
            (key_1_5, crate::script::ScriptError::EvalFalse),
        ));
        assert_eq!(
            current,
            Some((key_1_5, crate::script::ScriptError::EvalFalse))
        );
        assert!(!super::merge_earliest_failure(
            &mut current,
            (key_1_6, crate::script::ScriptError::OpReturn),
        ));
        assert!(!super::merge_earliest_failure(
            &mut current,
            (key_2_0, crate::script::ScriptError::OpReturn),
        ));
        assert!(!super::merge_earliest_failure(
            &mut current,
            (key_1_5, crate::script::ScriptError::OpReturn),
        ));
        assert_eq!(
            current,
            Some((key_1_5, crate::script::ScriptError::EvalFalse))
        );
        assert!(super::merge_earliest_failure(
            &mut current,
            (key_0_99, crate::script::ScriptError::UnsatisfiedLockTime),
        ));
        assert_eq!(
            current,
            Some((key_0_99, crate::script::ScriptError::UnsatisfiedLockTime))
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

        let mut jobs = std::collections::VecDeque::from(vec![
            make_job(&transactions, 0, ok_out(), 0, 0),
            make_job(&transactions, 0, ok_out(), 0, 1),
            make_job(&transactions, 1, false_out(), 0, 2),
            make_job(&transactions, 2, return_out(), 0, 3),
            make_block_job(&transactions, 0, ok_out(), 0, 1, 0, ALL_FLAGS),
        ]);
        let run = super::BatchRun::Running {
            earliest_failure: Some((
                super::JobKey::new(0, 2),
                crate::script::ScriptError::EvalFalse,
            )),
        };
        assert!(super::prune_unneeded_jobs(&mut jobs, &run));
        assert!(!super::prune_unneeded_jobs(&mut jobs, &run));
        let remaining_keys: Vec<super::JobKey> = jobs.iter().map(|job| job.key).collect();
        assert_eq!(
            remaining_keys,
            vec![super::JobKey::new(0, 0), super::JobKey::new(0, 1)]
        );

        let batch = vec![
            make_job(&transactions, 0, ok_out(), 0, 0),
            make_job(&transactions, 1, false_out(), 0, 1),
            make_job(&transactions, 2, return_out(), 0, 2),
        ];
        let stop_at = std::sync::atomic::AtomicU64::new(super::JobKey::new(0, 1).to_u64());
        assert_eq!(
            super::run_batch(&batch, &stop_at),
            super::CompletedBatch {
                count: std::num::NonZeroUsize::new(3).unwrap(),
                failure: None,
            }
        );
        assert_eq!(
            stop_at.load(std::sync::atomic::Ordering::Relaxed),
            super::JobKey::new(0, 1).to_u64()
        );

        let stop_at = std::sync::atomic::AtomicU64::new(super::JobKey::new(0, 2).to_u64());
        assert_eq!(
            super::run_batch(&batch, &stop_at),
            super::CompletedBatch {
                count: std::num::NonZeroUsize::new(3).unwrap(),
                failure: Some((
                    super::JobKey::new(0, 1),
                    crate::script::ScriptError::EvalFalse,
                )),
            }
        );
        assert_eq!(
            stop_at.load(std::sync::atomic::Ordering::Relaxed),
            super::JobKey::new(0, 1).to_u64()
        );

        let bad_first = vec![
            make_job(&transactions, 1, false_out(), 0, 0),
            make_job(&transactions, 2, return_out(), 0, 1),
        ];
        let stop_at = std::sync::atomic::AtomicU64::new(super::JobKey::new(0, 1).to_u64());
        assert_eq!(
            super::run_batch(&bad_first, &stop_at),
            super::CompletedBatch {
                count: std::num::NonZeroUsize::new(2).unwrap(),
                failure: Some((
                    super::JobKey::new(0, 0),
                    crate::script::ScriptError::EvalFalse,
                )),
            }
        );
        assert_eq!(
            stop_at.load(std::sync::atomic::Ordering::Relaxed),
            super::JobKey::new(0, 0).to_u64()
        );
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
                let mut session = pool.begin_session();
                let mut batch = session.begin_block(std::sync::Arc::clone(transactions), flags);
                let mut iter = outputs.iter();
                let resolved = transactions[0].resolve_inputs(|_| iter.next()).unwrap();
                batch.enqueue(0, resolved, |output| output);
                batch.submit();
                session.finish().map_err(|failure| failure.error)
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

            let mut session = pool.begin_session();
            let empty_batch = session.begin_block(std::sync::Arc::clone(&empty_arc), ALL_FLAGS);
            empty_batch.submit();
            assert_eq!(session.finish(), Ok(()));

            let mut session = pool.begin_session();
            let mut batch = session.begin_block(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
            for (tx_index, outputs) in valid_outputs.iter().enumerate() {
                let mut iter = outputs.iter();
                let resolved = valid_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
                batch.enqueue(tx_index, resolved, |output| output);
            }
            batch.submit();
            assert_eq!(session.finish(), Ok(()));

            for _ in 0..8 {
                let mut session = pool.begin_session();
                let mut batch = session.begin_block(std::sync::Arc::clone(&two_bad_txs), ALL_FLAGS);
                for (tx_index, outputs) in two_bad_outputs.iter().enumerate() {
                    let mut iter = outputs.iter();
                    let resolved = two_bad_txs[tx_index]
                        .resolve_inputs(|_| iter.next())
                        .unwrap();
                    batch.enqueue(tx_index, resolved, |output| output);
                }
                batch.submit();
                assert_eq!(
                    session.finish(),
                    Err(super::ScriptSessionError {
                        block_index: 0,
                        error: crate::script::ScriptError::EvalFalse,
                    }),
                    "threads={threads}"
                );
            }

            for _ in 0..8 {
                let mut session = pool.begin_session();
                let mut batch = session.begin_block(std::sync::Arc::clone(&same_tx_arc), ALL_FLAGS);
                let mut iter = same_tx_outputs.iter();
                let resolved = same_tx_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                batch.enqueue(0, resolved, |output| output);
                batch.submit();
                assert_eq!(
                    session.finish(),
                    Err(super::ScriptSessionError {
                        block_index: 0,
                        error: crate::script::ScriptError::EvalFalse,
                    }),
                    "threads={threads}"
                );
            }

            {
                let mut session = pool.begin_session();
                let mut dropped_batch =
                    session.begin_block(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
                for (tx_index, outputs) in valid_outputs.iter().enumerate() {
                    let mut iter = outputs.iter();
                    let resolved = valid_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
                    dropped_batch.enqueue(tx_index, resolved, |output| output);
                }
            }

            let mut session = pool.begin_session();
            let mut batch = session.begin_block(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
            for (tx_index, outputs) in valid_outputs.iter().take(12).enumerate() {
                let mut iter = outputs.iter();
                let resolved = valid_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
                batch.enqueue(tx_index, resolved, |output| output);
            }
            batch.submit();
            assert_eq!(session.finish(), Ok(()));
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

        let mut session = pool.begin_session();
        let mut batch = session.begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS);
        shared
            .stop_at
            .store(1, std::sync::atomic::Ordering::Relaxed);
        let mut iter_0 = std::iter::once(&bad_false);
        let resolved_0 = transactions[0].resolve_inputs(|_| iter_0.next()).unwrap();
        batch.enqueue(0, resolved_0, |output| output);
        batch.flush();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            {
                let state = super::lock_state(&shared.state);
                if state.jobs.is_empty()
                    && matches!(
                        &state.phase,
                        super::PoolState::Active(super::ActiveBatch {
                            in_flight: 0,
                            run: super::BatchRun::Running {
                                earliest_failure: Some((
                                    super::JobKey {
                                        block_index: 0,
                                        input_job_id: 0,
                                    },
                                    crate::script::ScriptError::EvalFalse,
                                )),
                            },
                        })
                    )
                {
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
        batch.flush();

        {
            let state = super::lock_state(&shared.state);
            assert!(state.jobs.is_empty());
            assert!(matches!(
                &state.phase,
                super::PoolState::Active(super::ActiveBatch {
                    in_flight: 0,
                    run: super::BatchRun::Running { .. },
                })
            ));
        }

        batch.submit();
        assert_eq!(
            session.finish(),
            Err(super::ScriptSessionError {
                block_index: 0,
                error: crate::script::ScriptError::EvalFalse,
            })
        );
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
                let mut session = pool.begin_session();
                let batch =
                    session.begin_block(std::sync::Arc::clone(&transactions_worker), ALL_FLAGS);
                let bad_job = make_job(&transactions_worker, 0, vec![output_worker], usize::MAX, 0);
                {
                    let mut state = super::lock_state(&shared.state);
                    let active = super::active_batch_mut(&mut state.phase);
                    assert!(matches!(active.run, super::BatchRun::Running { .. }));
                    state.jobs.push_back(bad_job);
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
                batch.submit();
                let _ = session.finish();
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
        let mut session = pool.begin_session();
        let mut batch = session.begin_block(std::sync::Arc::clone(&tx_arc), ALL_FLAGS);
        for (tx_index, output) in outputs.iter().enumerate() {
            let mut iter = std::iter::once(output);
            let resolved = tx_arc[tx_index].resolve_inputs(|_| iter.next()).unwrap();
            batch.enqueue(tx_index, resolved, |output| output);
        }
        batch.flush();
        wait_until(&|state| {
            state.idle_workers == 3
                && state.jobs.is_empty()
                && matches!(
                    &state.phase,
                    super::PoolState::Active(super::ActiveBatch {
                        in_flight: 0,
                        run: super::BatchRun::Running { .. },
                    })
                )
        });
        batch.submit();
        assert_eq!(session.finish(), Ok(()));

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
                let mut session = two_pool.begin_session();
                let mut drop_batch =
                    session.begin_block(std::sync::Arc::clone(&heavy_arc_drop), ALL_FLAGS);
                let mut iter = std::iter::once(&heavy_out_drop);
                let resolved = heavy_arc_drop[0].resolve_inputs(|_| iter.next()).unwrap();
                drop_batch.enqueue(0, resolved, |output| output);
                drop_batch.flush();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    {
                        let state = super::lock_state(&shared_two.state);
                        if state.jobs.is_empty()
                            && matches!(
                                &state.phase,
                                super::PoolState::Active(super::ActiveBatch {
                                    in_flight: 0 | 1,
                                    run: super::BatchRun::Running { .. },
                                })
                            )
                        {
                            break;
                        }
                    }
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
            }
            let mut session = two_pool.begin_session();
            let mut batch = session.begin_block(std::sync::Arc::clone(&heavy_arc), ALL_FLAGS);
            let mut iter = std::iter::once(&heavy_out);
            let resolved = heavy_arc[0].resolve_inputs(|_| iter.next()).unwrap();
            batch.enqueue(0, resolved, |output| output);
            batch.flush();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                {
                    let state = super::lock_state(&shared_two.state);
                    if state.jobs.is_empty()
                        && matches!(
                            &state.phase,
                            super::PoolState::Active(super::ActiveBatch {
                                in_flight: 0 | 1,
                                run: super::BatchRun::Running { .. },
                            })
                        )
                    {
                        break;
                    }
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now();
            }
            batch.submit();
            let result = session.finish();
            let _ = done_tx.send(result);
        });
        assert_eq!(
            done_rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(Ok(()))
        );
    }

    #[test]
    fn multi_block_session_isolates_flags_orders_failures_and_supports_finish_before() {
        let nonminimal_push = vec![crate::script::OP_PUSHDATA1, 0x01, 0x05];
        let drop_ok_script = vec![0x75, crate::script::OP_1];
        let nonminimal_tx = checked_tx(vec![(11, 0, nonminimal_push)], 0);
        let nonminimal_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![nonminimal_tx]);
        let drop_ok_out = spendable_output(100, drop_ok_script);

        let (tag0, vout0, bad_sig, bad_pk) = bad_ecdsa_input(7, 0);
        let slow_bad_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![checked_tx(vec![(tag0, vout0, bad_sig)], 0)]);
        let slow_bad_out = spendable_output(100, bad_pk);

        let fast_bad_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![checked_tx(vec![(8, 0, Vec::new())], 0)]);
        let fast_bad_out =
            spendable_output(100, vec![crate::script::OP_1, crate::script::OP_RETURN]);

        let valid_arc: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![checked_tx(vec![(1, 0, Vec::new())], 0)]);
        let valid_out = spendable_output(100, vec![crate::script::OP_1]);

        for threads in [1usize, 4] {
            let mut pool =
                super::ScriptPool::new(super::ScriptThreads::new(threads).unwrap()).unwrap();

            let mut session = pool.begin_session();
            {
                let mut b0 = session.begin_block(std::sync::Arc::clone(&nonminimal_arc), ALL_FLAGS);
                let mut iter = std::iter::once(&drop_ok_out);
                let resolved = nonminimal_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                b0.enqueue(0, resolved, |o| o);
                b0.submit();
            }
            {
                let mut b1 = session.begin_block(
                    std::sync::Arc::clone(&nonminimal_arc),
                    crate::script::ScriptFlags::STANDARD,
                );
                let mut iter = std::iter::once(&drop_ok_out);
                let resolved = nonminimal_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                b1.enqueue(0, resolved, |o| o);
                b1.submit();
            }
            assert_eq!(
                session.finish(),
                Err(super::ScriptSessionError {
                    block_index: 1,
                    error: crate::script::ScriptError::MinimalData,
                }),
                "threads={threads}"
            );

            for _ in 0..8 {
                let mut session = pool.begin_session();
                {
                    let mut b0 = session.begin_block(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
                    let mut iter = std::iter::once(&valid_out);
                    let resolved = valid_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                    b0.enqueue(0, resolved, |o| o);
                    b0.submit();
                }
                {
                    let mut b1 =
                        session.begin_block(std::sync::Arc::clone(&slow_bad_arc), ALL_FLAGS);
                    let mut iter = std::iter::once(&slow_bad_out);
                    let resolved = slow_bad_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                    b1.enqueue(0, resolved, |o| o);
                    b1.submit();
                }
                {
                    let mut b2 =
                        session.begin_block(std::sync::Arc::clone(&fast_bad_arc), ALL_FLAGS);
                    let mut iter = std::iter::once(&fast_bad_out);
                    let resolved = fast_bad_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                    b2.enqueue(0, resolved, |o| o);
                    b2.submit();
                }
                assert_eq!(
                    session.finish(),
                    Err(super::ScriptSessionError {
                        block_index: 1,
                        error: crate::script::ScriptError::EvalFalse,
                    }),
                    "threads={threads}"
                );
            }

            {
                let mut session = pool.begin_session();
                {
                    let mut b0 = session.begin_block(std::sync::Arc::clone(&valid_arc), ALL_FLAGS);
                    let mut iter = std::iter::once(&valid_out);
                    let resolved = valid_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                    b0.enqueue(0, resolved, |o| o);
                    b0.submit();
                }
                {
                    let mut b1 =
                        session.begin_block(std::sync::Arc::clone(&fast_bad_arc), ALL_FLAGS);
                    let mut iter = std::iter::once(&fast_bad_out);
                    let resolved = fast_bad_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                    b1.enqueue(0, resolved, |o| o);
                    b1.submit();
                }
                assert_eq!(session.finish_before(1), Ok(()), "threads={threads}");
            }

            {
                let mut session = pool.begin_session();
                {
                    let mut b0 =
                        session.begin_block(std::sync::Arc::clone(&slow_bad_arc), ALL_FLAGS);
                    let mut iter = std::iter::once(&slow_bad_out);
                    let resolved = slow_bad_arc[0].resolve_inputs(|_| iter.next()).unwrap();
                    b0.enqueue(0, resolved, |o| o);
                    b0.submit();
                }
                assert_eq!(
                    session.finish_before(1),
                    Err(super::ScriptSessionError {
                        block_index: 0,
                        error: crate::script::ScriptError::EvalFalse,
                    }),
                    "threads={threads}"
                );
            }
        }
    }

    #[test]
    fn multi_block_session_handles_more_than_queued_jobs_max_with_backpressure() {
        let inputs_per_tx: u32 = 128;
        let txs_per_block: usize = 32;
        let blocks_count: usize = 5;
        let total_jobs = usize::try_from(inputs_per_tx).unwrap() * txs_per_block * blocks_count;
        assert!(total_jobs > super::QUEUED_JOBS_MAX);

        let inputs: Vec<(u8, u32, Vec<u8>)> = (0..inputs_per_tx)
            .map(|vout| (1, vout, Vec::new()))
            .collect();
        let tx = checked_tx(inputs, 0);
        let txs: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![tx; txs_per_block]);
        let outputs: Vec<crate::transaction::SpendableOutput> = (0..inputs_per_tx)
            .map(|_| spendable_output(100, vec![crate::script::OP_1]))
            .collect();

        let mut pool = super::ScriptPool::new(super::ScriptThreads::new(4).unwrap()).unwrap();
        let mut session = pool.begin_session();
        for _ in 0..blocks_count {
            let mut block_batch = session.begin_block(std::sync::Arc::clone(&txs), ALL_FLAGS);
            for tx_index in 0..txs_per_block {
                let mut iter = outputs.iter();
                let resolved = txs[tx_index].resolve_inputs(|_| iter.next()).unwrap();
                block_batch.enqueue(tx_index, resolved, |o| o);
            }
            block_batch.submit();
        }
        assert_eq!(session.finish(), Ok(()));
    }

    #[test]
    fn enqueue_flushes_only_full_chunks() {
        let chunk_inputs = u32::try_from(super::PRODUCER_CHUNK_SIZE_MAX).unwrap();
        let inputs = (0..chunk_inputs)
            .map(|vout| (2, vout, Vec::new()))
            .collect();
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![
                checked_tx(vec![(1, 0, Vec::new())], 0),
                checked_tx(inputs, 0),
            ]);
        let output = spendable_output(100, vec![crate::script::OP_1]);
        let mut pool = super::ScriptPool::new(super::ScriptThreads::new(2).unwrap()).unwrap();
        let mut session = pool.begin_session();
        let mut batch = session.begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS);
        for (tx_index, transaction) in transactions.iter().enumerate() {
            let resolved = transaction.resolve_inputs(|_| Some(&output)).unwrap();
            batch.enqueue(tx_index, resolved, |output| output);
            assert_eq!(batch.pending_len(), 1);
        }
        batch.submit();
        assert_eq!(session.finish(), Ok(()));
    }

    #[test]
    fn session_reports_a_failure_only_before_later_blocks() {
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![checked_tx(vec![(1, 0, Vec::new())], 0)]);
        let valid_output = spendable_output(100, vec![crate::script::OP_1]);
        let bad_output = spendable_output(100, vec![crate::script::OP_0]);
        for threads in [1usize, 4] {
            let mut pool =
                super::ScriptPool::new(super::ScriptThreads::new(threads).unwrap()).unwrap();
            for (stop_block_index, expected) in [
                (
                    2,
                    Err(super::ScriptSessionError {
                        block_index: 1,
                        error: crate::script::ScriptError::EvalFalse,
                    }),
                ),
                (1, Ok(())),
            ] {
                let mut session = pool.begin_session();
                assert!(!session.has_failure_before(super::SESSION_BLOCKS_MAX));
                for output in [&valid_output, &bad_output] {
                    let mut batch =
                        session.begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS);
                    let mut iter = std::iter::once(output);
                    let resolved = transactions[0].resolve_inputs(|_| iter.next()).unwrap();
                    batch.enqueue(0, resolved, |output| output);
                    batch.submit();
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !session.has_failure_before(2) {
                    assert!(std::time::Instant::now() < deadline, "threads={threads}");
                    std::thread::yield_now();
                }
                assert!(session.has_failure_before(3), "threads={threads}");
                assert!(!session.has_failure_before(1), "threads={threads}");
                assert!(!session.has_failure_before(0), "threads={threads}");
                assert_eq!(
                    session.finish_before(stop_block_index),
                    expected,
                    "threads={threads}"
                );
            }
        }
    }

    #[test]
    fn session_finish_panics_when_a_block_was_not_submitted() {
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![checked_tx(vec![(1, 0, Vec::new())], 0)]);
        let bad_output = spendable_output(100, vec![crate::script::OP_0]);
        for threads in [1usize, 4] {
            for begin_next_block in [false, true] {
                let outcome = std::panic::catch_unwind(|| {
                    let mut pool =
                        super::ScriptPool::new(super::ScriptThreads::new(threads).unwrap())
                            .unwrap();
                    let mut session = pool.begin_session();
                    {
                        let mut abandoned =
                            session.begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS);
                        let mut iter = std::iter::once(&bad_output);
                        let resolved = transactions[0].resolve_inputs(|_| iter.next()).unwrap();
                        abandoned.enqueue(0, resolved, |output| output);
                    }
                    if begin_next_block {
                        session
                            .begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS)
                            .submit();
                        session.finish_before(0)
                    } else {
                        session.finish()
                    }
                });
                let payload = outcome.unwrap_err();
                let message = payload.downcast_ref::<String>().unwrap();
                assert!(
                    message.contains("script session has an unsubmitted block"),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn full_queue_blocks_the_producer_until_a_worker_takes_jobs_or_records_a_failure() {
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![checked_tx(vec![(1, 0, Vec::new())], 0)]);
        let tx_data = make_job(
            &transactions,
            0,
            vec![spendable_output(100, vec![crate::script::OP_1])],
            0,
            0,
        )
        .tx_data;
        let job = |block_index: usize, job_id: usize| super::ScriptJob {
            tx_data: std::sync::Arc::clone(&tx_data),
            flags: ALL_FLAGS,
            input_index: 0,
            key: super::JobKey::new(block_index, job_id),
        };

        for record_failure in [false, true] {
            let shared = super::SharedPool {
                state: std::sync::Mutex::new(super::QueueState {
                    phase: super::PoolState::Active(super::ActiveBatch {
                        in_flight: 0,
                        run: super::BatchRun::Running {
                            earliest_failure: None,
                        },
                    }),
                    jobs: (0..super::QUEUED_JOBS_MAX).map(|id| job(0, id)).collect(),
                    idle_workers: 0,
                    worker_count: 1,
                    producer_waiting_for_space: false,
                }),
                worker_cv: std::sync::Condvar::new(),
                caller_cv: std::sync::Condvar::new(),
                stop_at: std::sync::atomic::AtomicU64::new(u64::MAX),
            };
            std::thread::scope(|scope| {
                let producer = scope.spawn(|| {
                    let mut pending: Vec<super::ScriptJob> = (0..super::PRODUCER_CHUNK_SIZE_MAX)
                        .map(|id| job(1, id))
                        .collect();
                    super::flush_pending(&shared, &mut pending);
                    pending.len()
                });
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !super::lock_state(&shared.state).producer_waiting_for_space {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
                {
                    let mut state = super::lock_state(&shared.state);
                    let queue = &mut *state;
                    if record_failure {
                        assert!(super::record_failure(
                            &mut queue.jobs,
                            super::active_batch_mut(&mut queue.phase),
                            Some((
                                super::JobKey::new(0, 7),
                                crate::script::ScriptError::EvalFalse,
                            )),
                            &shared.stop_at,
                        ));
                    } else {
                        let mut taken = Vec::new();
                        assert!(super::take_batch(queue, &mut taken));
                        assert_eq!(taken.len(), super::WORKER_BATCH_SIZE_MAX);
                    }
                }
                shared.caller_cv.notify_one();
                assert_eq!(producer.join().unwrap(), 0);
            });

            let mut state = super::lock_state(&shared.state);
            assert!(!state.producer_waiting_for_space);
            assert!(matches!(
                &super::active_batch_mut(&mut state.phase).run,
                super::BatchRun::Running { .. }
            ));
            if record_failure {
                assert_eq!(state.jobs.len(), 7);
                assert_eq!(state.jobs.back().unwrap().key, super::JobKey::new(0, 6));
            } else {
                assert_eq!(state.jobs.len(), super::QUEUED_JOBS_MAX);
                assert_eq!(
                    state.jobs.back().unwrap().key,
                    super::JobKey::new(1, super::PRODUCER_CHUNK_SIZE_MAX - 1)
                );
            }
        }
    }

    #[test]
    fn retained_queue_and_pending_buffers_reuse_capacity_across_sessions_and_blocks() {
        let inputs_per_tx = u32::try_from(super::PRODUCER_CHUNK_SIZE_MAX).unwrap();
        let inputs = (0..inputs_per_tx)
            .map(|vout| (1, vout, Vec::new()))
            .collect();
        let tx = checked_tx(inputs, 0);
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![tx; 4]);
        let output = spendable_output(100, vec![crate::script::OP_1]);

        let mut pool = super::ScriptPool::new(super::ScriptThreads::new(2).unwrap()).unwrap();
        let initial_pending_ptr = pool.workers.as_ref().unwrap().pending.as_ptr();
        let initial_pending_cap = pool.workers.as_ref().unwrap().pending.capacity();
        assert!(initial_pending_cap >= super::PRODUCER_CHUNK_SIZE_MAX);

        {
            let mut session = pool.begin_session();
            for _ in 0..2 {
                let mut batch =
                    session.begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS);
                for (tx_index, transaction) in transactions.iter().enumerate() {
                    let resolved = transaction.resolve_inputs(|_| Some(&output)).unwrap();
                    batch.enqueue(tx_index, resolved, |o| o);
                }
                batch.submit();
            }
            assert_eq!(session.finish(), Ok(()));
        }

        let warm_jobs_cap = {
            let shared = &pool.workers.as_ref().unwrap().shared;
            let state = super::lock_state(&shared.state);
            assert!(state.jobs.is_empty());
            assert!(state.jobs.capacity() >= super::PRODUCER_CHUNK_SIZE_MAX);
            state.jobs.capacity()
        };
        assert!(pool.workers.as_ref().unwrap().pending.is_empty());
        assert_eq!(
            pool.workers.as_ref().unwrap().pending.as_ptr(),
            initial_pending_ptr
        );
        assert_eq!(
            pool.workers.as_ref().unwrap().pending.capacity(),
            initial_pending_cap
        );

        for _ in 0..3 {
            let mut session = pool.begin_session();
            let mut batch = session.begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS);
            let resolved = transactions[0].resolve_inputs(|_| Some(&output)).unwrap();
            batch.enqueue(0, resolved, |o| o);
            batch.submit();
            assert_eq!(session.finish(), Ok(()));

            let shared = &pool.workers.as_ref().unwrap().shared;
            let state = super::lock_state(&shared.state);
            assert!(state.jobs.is_empty());
            assert_eq!(state.jobs.capacity(), warm_jobs_cap);
            assert!(pool.workers.as_ref().unwrap().pending.is_empty());
            assert_eq!(
                pool.workers.as_ref().unwrap().pending.as_ptr(),
                initial_pending_ptr
            );
            assert_eq!(
                pool.workers.as_ref().unwrap().pending.capacity(),
                initial_pending_cap
            );
        }
    }

    #[test]
    fn cancellation_abandoned_block_and_panic_release_transaction_arcs_while_retaining_capacity() {
        let output = spendable_output(100, vec![crate::script::OP_1]);
        let mut pool = super::ScriptPool::new(super::ScriptThreads::new(2).unwrap()).unwrap();

        let weak_cancel = {
            let inputs_per_tx = u32::try_from(super::PRODUCER_CHUNK_SIZE_MAX + 5).unwrap();
            let inputs = (0..inputs_per_tx)
                .map(|vout| (1, vout, Vec::new()))
                .collect();
            let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
                std::sync::Arc::from(vec![checked_tx(inputs, 0)]);
            let weak = std::sync::Arc::downgrade(&transactions);
            let mut session = pool.begin_session();
            let mut batch = session.begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS);
            let resolved = transactions[0].resolve_inputs(|_| Some(&output)).unwrap();
            batch.enqueue(0, resolved, |o| o);
            drop(transactions);
            weak
        };
        assert_eq!(weak_cancel.strong_count(), 0);
        {
            let shared = &pool.workers.as_ref().unwrap().shared;
            let state = super::lock_state(&shared.state);
            assert!(state.jobs.is_empty());
            assert!(state.jobs.capacity() >= super::PRODUCER_CHUNK_SIZE_MAX);
        }
        assert!(pool.workers.as_ref().unwrap().pending.is_empty());

        {
            let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
                std::sync::Arc::from(vec![checked_tx(vec![(2, 0, Vec::new())], 0)]);
            let weak_abandoned = std::sync::Arc::downgrade(&transactions);
            let mut session = pool.begin_session();
            {
                let mut batch =
                    session.begin_block(std::sync::Arc::clone(&transactions), ALL_FLAGS);
                let resolved = transactions[0].resolve_inputs(|_| Some(&output)).unwrap();
                batch.enqueue(0, resolved, |o| o);
                assert_eq!(batch.pending_len(), 1);
                drop(transactions);
            }
            assert_eq!(weak_abandoned.strong_count(), 0);
        }

        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![checked_tx(vec![(3, 0, Vec::new())], 0)]);
        let weak_panic = std::sync::Arc::downgrade(&transactions);
        let queued_job = make_job(&transactions, 0, vec![output], 0, 0);
        drop(transactions);
        let shared = super::SharedPool {
            state: std::sync::Mutex::new(super::QueueState {
                phase: super::PoolState::Active(super::ActiveBatch {
                    in_flight: 1,
                    run: super::BatchRun::Running {
                        earliest_failure: None,
                    },
                }),
                jobs: std::collections::VecDeque::from(vec![queued_job]),
                idle_workers: 0,
                worker_count: 1,
                producer_waiting_for_space: true,
            }),
            worker_cv: std::sync::Condvar::new(),
            caller_cv: std::sync::Condvar::new(),
            stop_at: std::sync::atomic::AtomicU64::new(u64::MAX),
        };
        super::mark_panicked(&shared);
        assert_eq!(weak_panic.strong_count(), 0);
        let state = super::lock_state(&shared.state);
        assert!(matches!(state.phase, super::PoolState::Panicked));
        assert!(state.jobs.is_empty());
        assert!(!state.producer_waiting_for_space);
    }

    #[test]
    fn complete_worker_batch_notifies_caller_only_on_drain_or_pruned_space() {
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![checked_tx(vec![(1, 0, Vec::new())], 0)]);
        let ok_out = || vec![spendable_output(100, vec![crate::script::OP_1])];
        let stop_at = std::sync::atomic::AtomicU64::new(u64::MAX);
        let mut state = super::QueueState {
            phase: super::PoolState::Active(super::ActiveBatch {
                in_flight: 10,
                run: super::BatchRun::Running {
                    earliest_failure: None,
                },
            }),
            jobs: std::collections::VecDeque::from(vec![
                make_job(&transactions, 0, ok_out(), 0, 2),
                make_job(&transactions, 0, ok_out(), 0, 5),
                make_job(&transactions, 0, ok_out(), 0, 8),
            ]),
            idle_workers: 0,
            worker_count: 2,
            producer_waiting_for_space: true,
        };

        let completed = |count: usize, failure| super::CompletedBatch {
            count: std::num::NonZeroUsize::new(count).unwrap(),
            failure,
        };

        assert_eq!(
            super::complete_worker_batch(&mut state, completed(4, None), &stop_at),
            super::WorkerBatchCompletion::Completed {
                freed_space: false,
                drained: false,
            }
        );
        assert_eq!(state.jobs.len(), 3);

        assert_eq!(
            super::complete_worker_batch(
                &mut state,
                completed(
                    2,
                    Some((
                        super::JobKey::new(0, 9),
                        crate::script::ScriptError::EvalFalse,
                    )),
                ),
                &stop_at,
            ),
            super::WorkerBatchCompletion::Completed {
                freed_space: false,
                drained: false,
            }
        );
        assert_eq!(state.jobs.len(), 3);

        assert_eq!(
            super::complete_worker_batch(
                &mut state,
                completed(
                    2,
                    Some((
                        super::JobKey::new(0, 5),
                        crate::script::ScriptError::EvalFalse,
                    )),
                ),
                &stop_at,
            ),
            super::WorkerBatchCompletion::Completed {
                freed_space: true,
                drained: false,
            }
        );
        assert_eq!(state.jobs.len(), 1);
        assert_eq!(state.jobs.back().unwrap().key, super::JobKey::new(0, 2));

        state.producer_waiting_for_space = false;
        assert_eq!(
            super::complete_worker_batch(
                &mut state,
                completed(
                    1,
                    Some((
                        super::JobKey::new(0, 2),
                        crate::script::ScriptError::OpReturn,
                    )),
                ),
                &stop_at,
            ),
            super::WorkerBatchCompletion::Completed {
                freed_space: false,
                drained: false,
            }
        );
        assert!(state.jobs.is_empty());

        assert_eq!(
            super::complete_worker_batch(&mut state, completed(1, None), &stop_at),
            super::WorkerBatchCompletion::Completed {
                freed_space: false,
                drained: true,
            }
        );

        state.phase = super::PoolState::Panicked;
        assert_eq!(
            super::complete_worker_batch(&mut state, completed(1, None), &stop_at),
            super::WorkerBatchCompletion::Panicked
        );
    }

    #[test]
    fn finish_parallel_prunes_earliest_failure_across_multiple_batches_under_merged_lock() {
        let tx_ok = checked_tx(vec![(1, 0, Vec::new())], 0);
        let tx_false = checked_tx(vec![(2, 0, Vec::new())], 0);
        let tx_return = checked_tx(vec![(3, 0, Vec::new())], 0);
        let transactions: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> =
            std::sync::Arc::from(vec![tx_ok, tx_false, tx_return]);
        let ok_out = || vec![spendable_output(100, vec![crate::script::OP_1])];
        let false_out = || vec![spendable_output(100, vec![crate::script::OP_0])];
        let return_out = || {
            vec![spendable_output(
                100,
                vec![crate::script::OP_1, crate::script::OP_RETURN],
            )]
        };

        let mut jobs = std::collections::VecDeque::new();
        for id in 0..200 {
            let job = match id {
                5 => make_block_job(&transactions, 1, false_out(), 0, 0, id, ALL_FLAGS),
                130 => make_block_job(&transactions, 2, return_out(), 0, 0, id, ALL_FLAGS),
                _ => make_block_job(&transactions, 0, ok_out(), 0, 0, id, ALL_FLAGS),
            };
            jobs.push_back(job);
        }
        let shared = super::SharedPool {
            state: std::sync::Mutex::new(super::QueueState {
                phase: super::PoolState::Active(super::ActiveBatch {
                    in_flight: 0,
                    run: super::BatchRun::Running {
                        earliest_failure: None,
                    },
                }),
                jobs,
                idle_workers: 0,
                worker_count: 1,
                producer_waiting_for_space: false,
            }),
            worker_cv: std::sync::Condvar::new(),
            caller_cv: std::sync::Condvar::new(),
            stop_at: std::sync::atomic::AtomicU64::new(u64::MAX),
        };
        assert_eq!(
            super::finish_parallel(&shared, 1),
            Err(super::ScriptSessionError {
                block_index: 0,
                error: crate::script::ScriptError::EvalFalse,
            })
        );
        let retained_cap = {
            let state = super::lock_state(&shared.state);
            assert!(matches!(state.phase, super::PoolState::Idle));
            assert!(state.jobs.is_empty());
            assert!(state.jobs.capacity() >= 200);
            state.jobs.capacity()
        };

        {
            let mut state = super::lock_state(&shared.state);
            shared
                .stop_at
                .store(u64::MAX, std::sync::atomic::Ordering::Relaxed);
            state.phase = super::PoolState::Active(super::ActiveBatch {
                in_flight: 0,
                run: super::BatchRun::Running {
                    earliest_failure: None,
                },
            });
            for id in 0..150 {
                state.jobs.push_back(make_block_job(
                    &transactions,
                    0,
                    ok_out(),
                    0,
                    0,
                    id,
                    ALL_FLAGS,
                ));
            }
            state.jobs.push_back(make_block_job(
                &transactions,
                2,
                return_out(),
                0,
                1,
                0,
                ALL_FLAGS,
            ));
        }
        assert_eq!(super::finish_parallel(&shared, 1), Ok(()));
        let state = super::lock_state(&shared.state);
        assert!(matches!(state.phase, super::PoolState::Idle));
        assert!(state.jobs.is_empty());
        assert_eq!(state.jobs.capacity(), retained_cap);
    }
}

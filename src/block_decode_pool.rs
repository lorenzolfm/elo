pub(crate) const DECODE_WORKERS_MAX: usize = 4;

pub(crate) const DECODE_QUEUE_BLOCKS_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX * 2;

pub(crate) const DECODE_QUEUE_BYTES_MAX: usize = 32 * 1024 * 1024;

pub(crate) const DECODE_QUEUE_HIGH_WATER_BYTES: usize =
    DECODE_QUEUE_BYTES_MAX - crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;

const _: () = assert!(DECODE_WORKERS_MAX >= 1);
const _: () = assert!(DECODE_QUEUE_BLOCKS_MAX >= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
const _: () =
    assert!(DECODE_QUEUE_BYTES_MAX >= 2 * (crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize));
const _: () = assert!(DECODE_QUEUE_HIGH_WATER_BYTES < DECODE_QUEUE_BYTES_MAX);
const _: () = assert!(
    DECODE_QUEUE_BYTES_MAX + crate::p2p_bounds::OUT_OF_ORDER_BUFFER_BYTES_MAX
        <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeSubmitError {
    Full,
    Stopped,
}

pub(crate) struct DecodeJob {
    pub(crate) peer_id: crate::p2p_bounds::PeerId,
    pub(crate) matched: crate::block::MatchedHeader,
    pub(crate) message: crate::transport::Message,
    pub(crate) rest_offset: usize,
    pub(crate) bytes: usize,
    pub(crate) priority: bool,
}

#[derive(Debug)]
pub(crate) struct DecodeOutcome {
    pub(crate) peer_id: crate::p2p_bounds::PeerId,
    pub(crate) position: crate::chain::BlockPosition,
    pub(crate) bytes: usize,
    pub(crate) result: Result<crate::block::CheckedBlock, crate::net_processing::PeerError>,
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct DecodePauseGate {
    inner: std::sync::Arc<(std::sync::Mutex<DecodePauseState>, std::sync::Condvar)>,
}

#[cfg(test)]
struct DecodePauseState {
    paused: bool,
    entered: usize,
}

#[cfg(test)]
impl DecodePauseGate {
    pub(crate) fn new_paused() -> Self {
        Self {
            inner: std::sync::Arc::new((
                std::sync::Mutex::new(DecodePauseState {
                    paused: true,
                    entered: 0,
                }),
                std::sync::Condvar::new(),
            )),
        }
    }

    pub(crate) fn wait_until_entered(&self, count: usize, timeout: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.entered < count {
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
                return false;
            };
            let (next, result) = self
                .inner
                .1
                .wait_timeout(guard, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next;
            if result.timed_out() && guard.entered < count {
                return false;
            }
        }
        true
    }

    pub(crate) fn release(&self) {
        let mut guard = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.paused = false;
        self.inner.1.notify_all();
    }

    pub(crate) fn wait_if_paused_for_chain(&self, stopped: &std::sync::atomic::AtomicBool) {
        self.wait_if_paused(stopped);
    }

    fn wait_if_paused(&self, stopped: &std::sync::atomic::AtomicBool) {
        let mut guard = self
            .inner
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entered += 1;
        self.inner.1.notify_all();
        while guard.paused && !stopped.load(std::sync::atomic::Ordering::Acquire) {
            let (next, _) = self
                .inner
                .1
                .wait_timeout(guard, std::time::Duration::from_millis(5))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next;
        }
    }
}

struct DecodeQueueState {
    queue: std::collections::VecDeque<DecodeJob>,
    stopped: bool,
    panicked: bool,
}

struct SharedDecodePool {
    state: std::sync::Mutex<DecodeQueueState>,
    worker_cv: std::sync::Condvar,
    stopped_flag: std::sync::atomic::AtomicBool,
    outcome_tx: tokio::sync::mpsc::Sender<DecodeOutcome>,
    #[cfg(test)]
    pause_gate: std::sync::Mutex<Option<DecodePauseGate>>,
}

struct WorkerPanicGuard<'a> {
    shared: &'a SharedDecodePool,
    armed: bool,
}

impl Drop for WorkerPanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = lock_queue(&self.shared.state);
            state.panicked = true;
            state.stopped = true;
            state.queue.clear();
            self.shared
                .stopped_flag
                .store(true, std::sync::atomic::Ordering::Release);
            self.shared.worker_cv.notify_all();
        }
    }
}

fn lock_queue(
    mutex: &std::sync::Mutex<DecodeQueueState>,
) -> std::sync::MutexGuard<'_, DecodeQueueState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn default_worker_count() -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let count = cpus.clamp(1, DECODE_WORKERS_MAX);
    assert!(count >= 1);
    assert!(count <= DECODE_WORKERS_MAX);
    count
}

fn decode_and_check_job(job: DecodeJob) -> DecodeOutcome {
    let position = job.matched.position();
    let payload = job.message.payload();
    assert!(job.rest_offset <= payload.len());
    let mut rest = &payload[job.rest_offset..];
    let result = job
        .matched
        .decode_body(&mut rest)
        .map_err(crate::net_processing::PeerError::Block)
        .and_then(|block| {
            block.check().map_err(|error| match error {
                crate::block::CheckError::Mutated(error) => {
                    crate::net_processing::PeerError::BlockMutation(error)
                }
                crate::block::CheckError::Invalid(error) => {
                    crate::net_processing::PeerError::BlockInvalid(error)
                }
            })
        });
    DecodeOutcome {
        peer_id: job.peer_id,
        position,
        bytes: job.bytes,
        result,
    }
}

fn worker_loop(shared: std::sync::Arc<SharedDecodePool>) {
    let mut guard = WorkerPanicGuard {
        shared: &shared,
        armed: true,
    };
    loop {
        let job = {
            let mut state = lock_queue(&shared.state);
            loop {
                if state.stopped {
                    guard.armed = false;
                    return;
                }
                if let Some(job) = state.queue.pop_front() {
                    break job;
                }
                state = shared
                    .worker_cv
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        };
        #[cfg(test)]
        {
            let gate = shared
                .pause_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(gate) = gate {
                gate.wait_if_paused(&shared.stopped_flag);
            }
        }
        if shared
            .stopped_flag
            .load(std::sync::atomic::Ordering::Acquire)
        {
            guard.armed = false;
            return;
        }
        let outcome = decode_and_check_job(job);
        match shared.outcome_tx.try_send(outcome) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                guard.armed = false;
                return;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                unreachable!("decode outcome channel capacity covers all in-flight jobs");
            }
        }
    }
}

pub(crate) struct BlockDecodePool {
    shared: std::sync::Arc<SharedDecodePool>,
    workers: Vec<std::thread::JoinHandle<()>>,
    in_flight_jobs: usize,
    in_flight_bytes: usize,
}

impl BlockDecodePool {
    pub(crate) fn spawn_default()
    -> Result<(Self, tokio::sync::mpsc::Receiver<DecodeOutcome>), std::io::Error> {
        Self::spawn(default_worker_count())
    }

    pub(crate) fn spawn(
        worker_count: usize,
    ) -> Result<(Self, tokio::sync::mpsc::Receiver<DecodeOutcome>), std::io::Error> {
        assert!(worker_count >= 1);
        assert!(worker_count <= DECODE_WORKERS_MAX);
        let (outcome_tx, outcome_rx) = tokio::sync::mpsc::channel(DECODE_QUEUE_BLOCKS_MAX);
        let shared = std::sync::Arc::new(SharedDecodePool {
            state: std::sync::Mutex::new(DecodeQueueState {
                queue: std::collections::VecDeque::with_capacity(DECODE_QUEUE_BLOCKS_MAX),
                stopped: false,
                panicked: false,
            }),
            worker_cv: std::sync::Condvar::new(),
            stopped_flag: std::sync::atomic::AtomicBool::new(false),
            outcome_tx,
            #[cfg(test)]
            pause_gate: std::sync::Mutex::new(None),
        });
        let mut pool = Self {
            shared,
            workers: Vec::with_capacity(worker_count),
            in_flight_jobs: 0,
            in_flight_bytes: 0,
        };
        for index in 0..worker_count {
            let shared = std::sync::Arc::clone(&pool.shared);
            let handle = std::thread::Builder::new()
                .name(format!("block-decode-{index}"))
                .spawn(move || worker_loop(shared))?;
            pool.workers.push(handle);
        }
        assert_eq!(pool.workers.len(), worker_count);
        Ok((pool, outcome_rx))
    }

    #[cfg(test)]
    pub(crate) fn in_flight_jobs(&self) -> usize {
        assert!(self.in_flight_jobs <= DECODE_QUEUE_BLOCKS_MAX);
        self.in_flight_jobs
    }

    pub(crate) fn in_flight_bytes(&self) -> usize {
        assert!(self.in_flight_bytes <= DECODE_QUEUE_BYTES_MAX);
        self.in_flight_bytes
    }

    pub(crate) fn try_submit(
        &mut self,
        job: DecodeJob,
        downloader_buffered_bytes: usize,
    ) -> Result<(), DecodeSubmitError> {
        assert!(self.in_flight_jobs <= DECODE_QUEUE_BLOCKS_MAX);
        assert!(self.in_flight_bytes <= DECODE_QUEUE_BYTES_MAX);
        assert!(job.bytes <= crate::p2p_bounds::RECEIVE_BUFFER_BYTES_MAX);

        if self.in_flight_jobs >= DECODE_QUEUE_BLOCKS_MAX {
            return Err(DecodeSubmitError::Full);
        }
        let byte_limit = if job.priority {
            DECODE_QUEUE_BYTES_MAX
        } else {
            DECODE_QUEUE_HIGH_WATER_BYTES
        };
        let Some(next_bytes) = self.in_flight_bytes.checked_add(job.bytes) else {
            return Err(DecodeSubmitError::Full);
        };
        if next_bytes > byte_limit {
            return Err(DecodeSubmitError::Full);
        }
        let combined_fits = next_bytes
            .checked_add(downloader_buffered_bytes)
            .is_some_and(|total| total <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX);
        if !combined_fits {
            return Err(DecodeSubmitError::Full);
        }

        let priority = job.priority;
        {
            let mut state = lock_queue(&self.shared.state);
            if state.stopped {
                return Err(DecodeSubmitError::Stopped);
            }
            assert!(state.queue.len() < DECODE_QUEUE_BLOCKS_MAX);
            if priority {
                state.queue.push_front(job);
            } else {
                state.queue.push_back(job);
            }
        }
        self.in_flight_jobs += 1;
        self.in_flight_bytes = next_bytes;
        assert!(self.in_flight_jobs <= DECODE_QUEUE_BLOCKS_MAX);
        assert!(self.in_flight_bytes <= DECODE_QUEUE_BYTES_MAX);
        self.shared.worker_cv.notify_one();
        Ok(())
    }

    pub(crate) fn complete_accounting(&mut self, bytes: usize) {
        assert!(self.in_flight_jobs >= 1);
        assert!(self.in_flight_bytes >= bytes);
        self.in_flight_jobs -= 1;
        self.in_flight_bytes -= bytes;
        if self.in_flight_jobs == 0 {
            assert_eq!(self.in_flight_bytes, 0);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_pause_gate(&self, gate: Option<DecodePauseGate>) {
        *self
            .shared
            .pause_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = gate;
    }

    pub(crate) fn shutdown(&mut self) {
        {
            let mut state = lock_queue(&self.shared.state);
            state.stopped = true;
            state.queue.clear();
        }
        self.shared
            .stopped_flag
            .store(true, std::sync::atomic::Ordering::Release);
        #[cfg(test)]
        {
            let gate = self
                .shared
                .pause_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(gate) = gate {
                gate.release();
            }
        }
        self.shared.worker_cv.notify_all();
        for handle in self.workers.drain(..) {
            let joined = handle.join();
            assert!(
                std::thread::panicking() || joined.is_ok(),
                "block decode worker thread panicked"
            );
        }
        self.in_flight_jobs = 0;
        self.in_flight_bytes = 0;
    }
}

impl Drop for BlockDecodePool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn regtest_block_at(
        height: usize,
        prev: crate::block::BlockHeader,
        tag: u32,
    ) -> crate::block::Block {
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&tag.to_le_bytes());
        let coinbase = crate::transaction::Transaction::new(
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
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root: coinbase.txid().to_byte_array(),
            time: prev.time + 1,
            ..genesis
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        }
    }

    fn make_job(
        chain: &crate::chain::Chain,
        height: usize,
        block: &crate::block::Block,
        peer_id: crate::p2p_bounds::PeerId,
        bytes: usize,
        priority: bool,
    ) -> super::DecodeJob {
        let mut payload = Vec::new();
        block.encode(&mut payload);
        let frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::BLOCK,
            &payload,
        );
        let (header, rest) = frame.split_first_chunk().unwrap();
        let header =
            crate::transport::decode_header(crate::chainparams::Network::Regtest, header).unwrap();
        let message = crate::transport::check_payload(header, rest.to_vec()).unwrap();
        let position = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        let matched = crate::block::MatchedHeader::new(position, block.header).unwrap();
        super::DecodeJob {
            peer_id,
            matched,
            message,
            rest_offset: crate::block::BLOCK_HEADER_SIZE,
            bytes,
            priority,
        }
    }

    #[test]
    fn decode_pool_validates_valid_and_invalid_blocks_and_shuts_down_cleanly() {
        let network = crate::chainparams::Network::Regtest;
        let b1 = regtest_block_at(1, network.genesis(), 1);
        let mut b2 = regtest_block_at(2, b1.header, 2);
        let clock = u64::from(b2.header.time) + 10;
        let mut chain = crate::chain::Chain::new(network);
        chain
            .extend(
                crate::fixtures::headers_batch(&[b1.header, b2.header]),
                clock,
            )
            .unwrap();

        let (mut pool, mut rx) = super::BlockDecodePool::spawn(2).unwrap();
        let valid_job = make_job(&chain, 1, &b1, crate::p2p_bounds::PeerId::new(1), 512, true);
        pool.try_submit(valid_job, 0).unwrap();

        let tx = b2.transactions.as_ref().unwrap().first.clone();
        b2.transactions.as_mut().unwrap().rest.push(tx);
        let mutated_job = make_job(
            &chain,
            2,
            &b2,
            crate::p2p_bounds::PeerId::new(2),
            512,
            false,
        );
        pool.try_submit(mutated_job, 0).unwrap();
        assert_eq!(pool.in_flight_jobs(), 2);
        assert_eq!(pool.in_flight_bytes(), 1024);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut outcomes = rt.block_on(async {
            let first = rx.recv().await.unwrap();
            let second = rx.recv().await.unwrap();
            vec![first, second]
        });
        outcomes.sort_by_key(|outcome| outcome.position.height().get());
        for outcome in &outcomes {
            pool.complete_accounting(outcome.bytes);
        }
        assert_eq!(pool.in_flight_jobs(), 0);
        assert_eq!(pool.in_flight_bytes(), 0);
        assert!(outcomes[0].result.is_ok());
        assert!(matches!(
            outcomes[1].result,
            Err(crate::net_processing::PeerError::BlockMutation(_))
        ));
        pool.shutdown();
    }

    #[test]
    fn decode_pool_enforces_high_water_for_non_priority_and_reserves_room_for_priority() {
        let network = crate::chainparams::Network::Regtest;
        let b1 = regtest_block_at(1, network.genesis(), 10);
        let b2 = regtest_block_at(2, b1.header, 20);
        let clock = u64::from(b2.header.time) + 10;
        let mut chain = crate::chain::Chain::new(network);
        chain
            .extend(
                crate::fixtures::headers_batch(&[b1.header, b2.header]),
                clock,
            )
            .unwrap();

        let (mut pool, mut rx) = super::BlockDecodePool::spawn(1).unwrap();
        let gate = super::DecodePauseGate::new_paused();
        pool.set_pause_gate(Some(gate.clone()));

        let chunk = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
        let count = super::DECODE_QUEUE_HIGH_WATER_BYTES / chunk;
        for _ in 0..count {
            let job = make_job(
                &chain,
                2,
                &b2,
                crate::p2p_bounds::PeerId::new(2),
                chunk,
                false,
            );
            pool.try_submit(job, 0).unwrap();
        }
        let overflow_non_priority = make_job(
            &chain,
            2,
            &b2,
            crate::p2p_bounds::PeerId::new(2),
            chunk,
            false,
        );
        assert_eq!(
            pool.try_submit(overflow_non_priority, 0),
            Err(super::DecodeSubmitError::Full)
        );

        let priority_job = make_job(
            &chain,
            1,
            &b1,
            crate::p2p_bounds::PeerId::new(1),
            chunk,
            true,
        );
        pool.try_submit(priority_job, 0).unwrap();
        assert!(pool.in_flight_bytes() <= super::DECODE_QUEUE_BYTES_MAX);

        gate.release();
        pool.shutdown();
        while rx.try_recv().is_ok() {}
    }
}

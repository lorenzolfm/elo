pub(crate) const DECODE_WORKERS_MAX: usize = 4;

pub(crate) const DECODE_QUEUE_BLOCKS_MAX: usize = crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX * 2;

pub(crate) const DECODE_QUEUE_BYTES_MAX: usize = 32 * 1024 * 1024;

pub(crate) const DECODE_QUEUE_HIGH_WATER_BYTES: usize =
    DECODE_QUEUE_BYTES_MAX - crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;

pub(crate) const DECODE_QUEUE_HIGH_WATER_BLOCKS: usize = DECODE_QUEUE_BLOCKS_MAX - 1;

const _: () = assert!(DECODE_WORKERS_MAX >= 1);
const _: () = assert!(DECODE_QUEUE_BLOCKS_MAX >= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
const _: () =
    assert!(DECODE_QUEUE_BYTES_MAX >= 2 * (crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize));
const _: () = assert!(DECODE_QUEUE_HIGH_WATER_BYTES < DECODE_QUEUE_BYTES_MAX);
const _: () = assert!(DECODE_QUEUE_HIGH_WATER_BLOCKS >= crate::p2p_bounds::BLOCKS_IN_FLIGHT_MAX);
const _: () = assert!(
    DECODE_QUEUE_BYTES_MAX + crate::block_download::WINDOW_BLOCK_BYTES_MAX
        <= crate::p2p_bounds::GLOBAL_MEMORY_BYTES_MAX
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodeQueueFull;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodePanicked;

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
    pub(crate) result: Result<crate::block::CheckedBlock, crate::net_processing::PeerError>,
}

struct CompletedJob {
    bytes: usize,
    outcome: Result<DecodeOutcome, DecodePanicked>,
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

struct SharedDecodePool {
    queue: std::sync::Mutex<std::collections::VecDeque<DecodeJob>>,
    worker_cv: std::sync::Condvar,
    stopped: std::sync::atomic::AtomicBool,
    completed_tx: tokio::sync::mpsc::Sender<CompletedJob>,
    #[cfg(test)]
    pause_gate: std::sync::Mutex<Option<DecodePauseGate>>,
}

impl SharedDecodePool {
    fn lock_queue(&self) -> std::sync::MutexGuard<'_, std::collections::VecDeque<DecodeJob>> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn next_job(&self) -> Option<DecodeJob> {
        let mut queue = self.lock_queue();
        loop {
            if self.stopped.load(std::sync::atomic::Ordering::Acquire) {
                return None;
            }
            assert!(queue.len() <= DECODE_QUEUE_BLOCKS_MAX);
            if let Some(job) = queue.pop_front() {
                return Some(job);
            }
            queue = self
                .worker_cv
                .wait(queue)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    #[cfg(test)]
    fn pause_gate(&self) -> Option<DecodePauseGate> {
        self.pause_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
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
        result,
    }
}

fn worker_loop(shared: &SharedDecodePool) {
    while let Some(job) = shared.next_job() {
        #[cfg(test)]
        if let Some(gate) = shared.pause_gate() {
            gate.wait_if_paused(&shared.stopped);
        }
        let bytes = job.bytes;
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decode_and_check_job(job)))
                .map_err(|_| DecodePanicked);
        match shared
            .completed_tx
            .try_send(CompletedJob { bytes, outcome })
        {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                unreachable!("decode outcome channel capacity covers all in-flight jobs");
            }
        }
    }
}

pub(crate) struct BlockDecodePool {
    shared: std::sync::Arc<SharedDecodePool>,
    completed_rx: tokio::sync::mpsc::Receiver<CompletedJob>,
    workers: Vec<std::thread::JoinHandle<()>>,
    in_flight_jobs: usize,
    in_flight_bytes: usize,
}

impl BlockDecodePool {
    pub(crate) fn spawn_default() -> Result<Self, std::io::Error> {
        Self::spawn(default_worker_count())
    }

    pub(crate) fn spawn(worker_count: usize) -> Result<Self, std::io::Error> {
        assert!(worker_count >= 1);
        assert!(worker_count <= DECODE_WORKERS_MAX);
        let (completed_tx, completed_rx) = tokio::sync::mpsc::channel(DECODE_QUEUE_BLOCKS_MAX);
        let shared = std::sync::Arc::new(SharedDecodePool {
            queue: std::sync::Mutex::new(std::collections::VecDeque::with_capacity(
                DECODE_QUEUE_BLOCKS_MAX,
            )),
            worker_cv: std::sync::Condvar::new(),
            stopped: std::sync::atomic::AtomicBool::new(false),
            completed_tx,
            #[cfg(test)]
            pause_gate: std::sync::Mutex::new(None),
        });
        let mut pool = Self {
            shared,
            completed_rx,
            workers: Vec::with_capacity(worker_count),
            in_flight_jobs: 0,
            in_flight_bytes: 0,
        };
        for index in 0..worker_count {
            let shared = std::sync::Arc::clone(&pool.shared);
            let handle = std::thread::Builder::new()
                .name(format!("block-decode-{index}"))
                .spawn(move || worker_loop(&shared))?;
            pool.workers.push(handle);
        }
        assert_eq!(pool.workers.len(), worker_count);
        Ok(pool)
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

    pub(crate) fn try_submit(&mut self, job: DecodeJob) -> Result<(), DecodeQueueFull> {
        assert!(self.in_flight_jobs <= DECODE_QUEUE_BLOCKS_MAX);
        assert!(self.in_flight_bytes <= DECODE_QUEUE_BYTES_MAX);
        assert!(job.bytes <= crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize);

        let (jobs_limit, bytes_limit) = if job.priority {
            (DECODE_QUEUE_BLOCKS_MAX, DECODE_QUEUE_BYTES_MAX)
        } else {
            (
                DECODE_QUEUE_HIGH_WATER_BLOCKS,
                DECODE_QUEUE_HIGH_WATER_BYTES,
            )
        };
        let jobs_next = self.in_flight_jobs + 1;
        let bytes_next = self.in_flight_bytes + job.bytes;
        if jobs_next > jobs_limit || bytes_next > bytes_limit {
            return Err(DecodeQueueFull);
        }

        {
            let mut queue = self.shared.lock_queue();
            assert!(queue.len() < DECODE_QUEUE_BLOCKS_MAX);
            if job.priority {
                queue.push_front(job);
            } else {
                queue.push_back(job);
            }
        }
        self.in_flight_jobs = jobs_next;
        self.in_flight_bytes = bytes_next;
        self.shared.worker_cv.notify_one();
        Ok(())
    }

    pub(crate) fn poll_outcome(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<DecodeOutcome, DecodePanicked>> {
        let std::task::Poll::Ready(received) = self.completed_rx.poll_recv(context) else {
            return std::task::Poll::Pending;
        };
        let completed = received.expect("pool holds a completed job sender");
        assert!(self.in_flight_jobs >= 1);
        assert!(self.in_flight_bytes >= completed.bytes);
        self.in_flight_jobs -= 1;
        self.in_flight_bytes -= completed.bytes;
        if self.in_flight_jobs == 0 {
            assert_eq!(self.in_flight_bytes, 0);
        }
        std::task::Poll::Ready(completed.outcome)
    }

    #[cfg(test)]
    pub(crate) async fn next_outcome(&mut self) -> Result<DecodeOutcome, DecodePanicked> {
        std::future::poll_fn(|context| self.poll_outcome(context)).await
    }

    #[cfg(test)]
    pub(crate) fn set_pause_gate(&self, gate: Option<DecodePauseGate>) {
        *self
            .shared
            .pause_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = gate;
    }
}

impl Drop for BlockDecodePool {
    fn drop(&mut self) {
        {
            let mut queue = self.shared.lock_queue();
            queue.clear();
            self.shared
                .stopped
                .store(true, std::sync::atomic::Ordering::Release);
        }
        #[cfg(test)]
        if let Some(gate) = self.shared.pause_gate() {
            gate.release();
        }
        self.shared.worker_cv.notify_all();
        for handle in self.workers.drain(..) {
            let joined = handle.join();
            assert!(
                std::thread::panicking() || joined.is_ok(),
                "block decode worker thread panicked"
            );
        }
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

        let mut pool = super::BlockDecodePool::spawn(2).unwrap();
        let valid_job = make_job(&chain, 1, &b1, crate::p2p_bounds::PeerId::new(1), 512, true);
        pool.try_submit(valid_job).unwrap();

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
        pool.try_submit(mutated_job).unwrap();
        assert_eq!(pool.in_flight_jobs(), 2);
        assert_eq!(pool.in_flight_bytes(), 1024);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut outcomes = rt.block_on(async {
            let first = pool.next_outcome().await.unwrap();
            let second = pool.next_outcome().await.unwrap();
            vec![first, second]
        });
        outcomes.sort_by_key(|outcome| outcome.position.height().get());
        assert_eq!(pool.in_flight_jobs(), 0);
        assert_eq!(pool.in_flight_bytes(), 0);
        assert!(outcomes[0].result.is_ok());
        assert!(matches!(
            outcomes[1].result,
            Err(crate::net_processing::PeerError::BlockMutation(_))
        ));
    }

    #[test]
    fn decode_pool_reports_a_panicked_job_and_keeps_serving() {
        let network = crate::chainparams::Network::Regtest;
        let b1 = regtest_block_at(1, network.genesis(), 1);
        let mut chain = crate::chain::Chain::new(network);
        chain
            .extend(
                crate::fixtures::headers_batch(&[b1.header]),
                u64::from(b1.header.time) + 10,
            )
            .unwrap();

        let mut pool = super::BlockDecodePool::spawn(1).unwrap();
        let peer_id = crate::p2p_bounds::PeerId::new(1);
        let mut broken = make_job(&chain, 1, &b1, peer_id, 512, true);
        broken.rest_offset = broken.message.payload().len() + 1;
        pool.try_submit(broken).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            assert_eq!(
                pool.next_outcome().await.unwrap_err(),
                super::DecodePanicked
            );
            assert_eq!(pool.in_flight_jobs(), 0);
            assert_eq!(pool.in_flight_bytes(), 0);

            pool.try_submit(make_job(&chain, 1, &b1, peer_id, 512, true))
                .unwrap();
            let outcome = pool.next_outcome().await.unwrap();
            assert_eq!(outcome.peer_id, peer_id);
            assert!(outcome.result.is_ok());
        });
    }

    #[test]
    fn decode_pool_reserves_one_job_for_priority() {
        let network = crate::chainparams::Network::Regtest;
        let b1 = regtest_block_at(1, network.genesis(), 1);
        let mut chain = crate::chain::Chain::new(network);
        chain
            .extend(
                crate::fixtures::headers_batch(&[b1.header]),
                u64::from(b1.header.time) + 10,
            )
            .unwrap();

        let mut pool = super::BlockDecodePool::spawn(1).unwrap();
        pool.set_pause_gate(Some(super::DecodePauseGate::new_paused()));
        let peer_id = crate::p2p_bounds::PeerId::new(1);
        for _ in 0..super::DECODE_QUEUE_HIGH_WATER_BLOCKS {
            pool.try_submit(make_job(&chain, 1, &b1, peer_id, 512, false))
                .unwrap();
        }
        assert_eq!(
            pool.try_submit(make_job(&chain, 1, &b1, peer_id, 512, false)),
            Err(super::DecodeQueueFull)
        );
        pool.try_submit(make_job(&chain, 1, &b1, peer_id, 512, true))
            .unwrap();
        assert_eq!(pool.in_flight_jobs(), super::DECODE_QUEUE_BLOCKS_MAX);
        assert_eq!(
            pool.try_submit(make_job(&chain, 1, &b1, peer_id, 512, true)),
            Err(super::DecodeQueueFull)
        );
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

        let mut pool = super::BlockDecodePool::spawn(1).unwrap();
        let gate = super::DecodePauseGate::new_paused();
        pool.set_pause_gate(Some(gate));

        let chunk = crate::p2p_bounds::PAYLOAD_LENGTH_MAX as usize;
        let count = super::DECODE_QUEUE_HIGH_WATER_BYTES / chunk;
        let remainder = super::DECODE_QUEUE_HIGH_WATER_BYTES % chunk;
        assert!(remainder >= 1);
        for bytes in std::iter::repeat_n(chunk, count).chain(std::iter::once(remainder)) {
            let job = make_job(
                &chain,
                2,
                &b2,
                crate::p2p_bounds::PeerId::new(2),
                bytes,
                false,
            );
            pool.try_submit(job).unwrap();
        }
        assert_eq!(pool.in_flight_bytes(), super::DECODE_QUEUE_HIGH_WATER_BYTES);
        let overflow_non_priority =
            make_job(&chain, 2, &b2, crate::p2p_bounds::PeerId::new(2), 1, false);
        assert_eq!(
            pool.try_submit(overflow_non_priority),
            Err(super::DecodeQueueFull)
        );

        let priority_job = make_job(
            &chain,
            1,
            &b1,
            crate::p2p_bounds::PeerId::new(1),
            chunk,
            true,
        );
        pool.try_submit(priority_job).unwrap();
        assert_eq!(pool.in_flight_bytes(), super::DECODE_QUEUE_BYTES_MAX);

        let shared = std::sync::Arc::downgrade(&pool.shared);
        drop(pool);
        assert!(shared.upgrade().is_none());
    }
}

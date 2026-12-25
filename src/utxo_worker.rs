const UTXO_THREAD_NAME: &str = "elo-utxo-io";

struct StartedJob {
    job: crate::chain::UtxoJob,
    completed: tokio::sync::oneshot::Sender<crate::chain::CompletedUtxoJob>,
}

#[derive(Debug)]
pub(crate) struct UtxoWorker {
    jobs: Option<std::sync::mpsc::SyncSender<StartedJob>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl UtxoWorker {
    pub(crate) fn spawn() -> Result<UtxoWorker, std::io::Error> {
        let (jobs, started) = std::sync::mpsc::sync_channel::<StartedJob>(1);
        let thread = std::thread::Builder::new()
            .name(String::from(UTXO_THREAD_NAME))
            .spawn(move || {
                for StartedJob { job, completed } in started {
                    let _ = completed.send(job.run());
                }
            })?;
        Ok(UtxoWorker {
            jobs: Some(jobs),
            thread: Some(thread),
        })
    }

    pub(crate) fn start(
        &self,
        job: crate::chain::UtxoJob,
    ) -> tokio::sync::oneshot::Receiver<crate::chain::CompletedUtxoJob> {
        let (completed, receiver) = tokio::sync::oneshot::channel();
        let sent = self
            .jobs
            .as_ref()
            .expect("a live worker takes jobs")
            .try_send(StartedJob { job, completed });
        if let Err(error) = sent {
            panic!("the UTXO worker does not take a job: {error}");
        }
        receiver
    }
}

impl Drop for UtxoWorker {
    fn drop(&mut self) {
        drop(self.jobs.take());
        if let Some(thread) = self.thread.take() {
            let joined = thread.join();
            if !std::thread::panicking() {
                joined.expect("the UTXO worker does not panic");
            }
        }
    }
}

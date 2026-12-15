const USAGE: &str = "usage: elo [OPTIONS] <mainnet|testnet4|signet|regtest> [<ip|name>[:port]]";

const VERSION: &str = concat!("elo ", env!("CARGO_PKG_VERSION"));

const HELP: &str = "\
usage: elo [OPTIONS] <mainnet|testnet4|signet|regtest> [<ip|name>[:port]]

A Bitcoin node daemon.

Arguments:
  <network>
      Network to connect to: mainnet (8333), testnet4 (48333), signet (38333),
      or regtest (18444).
  <peer>
      Optional peer as IPv4, [IPv6], or hostname with optional :port.
      Uses network DNS seeds when omitted; regtest has no seeds and requires a peer.

Options:
  --conf <path>
      Load TOML configuration from <path>.
      Default: <datadir>/elo.toml if present.
  --datadir <path>
      Store chain state, blocks, undo data, address table, and anchors under <path>/<network>/.
      Default: in-memory only.
  --blockfilterindex
      Enable BIP157/158 basic block filter index. Requires --datadir.
  --txindex
      Enable txpos and txid transaction indexes. Requires --datadir.
  --nursery-bytes <bytes>
      UTXO nursery memory budget in bytes (positive integer). Requires --datadir.
      Default: 67108864 (64 MiB).
  --metrics [<ip>:]<port>
      Serve Prometheus metrics at GET /metrics. Port alone binds 127.0.0.1:<port>.
  --rpc [<ip>:]<port>
      Serve JSON-RPC. Port alone binds 127.0.0.1:<port>.
      Requires --datadir or --rpc-cookie.
  --rpc-cookie <path>
      Path for RPC cookie authentication file. Requires --rpc.
      Default: <datadir>/[<network>/].cookie.
  --assumevalid <hash|0>
      Skip script checks up to the given block hash, or 0 to verify all scripts.
      Default: network-specific checkpoint.
  --v1
      Force v1 P2P transport. Default: BIP324 v2 with v1 fallback.
  --script-threads <count>
      Number of script verification threads (1..=64).
      Default: CPUs - 1 clamped to 1..=64.
  --asmap <path>
      Load a custom ASMap file. Mutually exclusive with --no-asmap.
      Default: embedded ASMap.
  --no-asmap
      Disable ASMap. Mutually exclusive with --asmap.
  -h, --help
      Print this help message and exit.
  -V, --version
      Print version information and exit.

Value options accept both --flag value and --flag=value. Options may appear
before, between, or after positional arguments. Use -- to end option parsing.

Configuration files use TOML with top-level global keys and optional [main],
[testnet4], [signet], and [regtest] sections. Supported keys match the runtime
flags (datadir, blockfilterindex, txindex, nursery-bytes, metrics, rpc,
rpc-cookie, assumevalid, v1, script-threads, asmap, no-asmap). Precedence from
highest to lowest: CLI flags, active network section, global section, built-in
defaults.

Exit codes:
  0    Clean stop (SIGINT/SIGTERM, stop RPC, --help, or --version)
  1    Host, runtime, or storage fault
  2    Invalid command-line arguments or configuration
  101  Internal panic
";

const EXIT_USAGE: u8 = 2;

const RECONNECT_WAIT_MIN: std::time::Duration = std::time::Duration::from_secs(5);

const RECONNECT_WAIT_MAX: std::time::Duration = std::time::Duration::from_secs(60);

const ADDRMAN_SELECT_ATTEMPTS_MAX: usize = 64;

const _: () = assert!(RECONNECT_WAIT_MIN.as_secs() > 0);
const _: () = assert!(RECONNECT_WAIT_MIN.as_secs() <= RECONNECT_WAIT_MAX.as_secs());
const _: () = assert!(ADDRMAN_SELECT_ATTEMPTS_MAX > 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReconnectBackoff {
    next: std::time::Duration,
}

impl ReconnectBackoff {
    fn new() -> Self {
        Self {
            next: RECONNECT_WAIT_MIN,
        }
    }

    fn wait_after(&mut self, end: &End) -> std::time::Duration {
        match end {
            End::Handshake(_) => {}
            End::Run(_) => self.next = RECONNECT_WAIT_MIN,
        }
        let wait = self.next;
        assert!(wait >= RECONNECT_WAIT_MIN, "{wait:?}");
        assert!(wait <= RECONNECT_WAIT_MAX, "{wait:?}");
        self.next = wait.saturating_mul(2).min(RECONNECT_WAIT_MAX);
        wait
    }
}

fn main() -> std::process::ExitCode {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        last(&elo::logging::Last::Panic { reason: info });
        default_hook(info);
    }));

    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let options = match parse(&args) {
        Ok(CliAction::Run(options)) => *options,
        Ok(CliAction::Help) => return print(format_args!("{HELP}")),
        Ok(CliAction::Version) => return print(format_args!("{VERSION}\n")),
        Err(ParseError::ConfigIo { path, message }) => {
            return exit(&format_args!("config: {}: {message}", path.display()));
        }
        Err(error) => {
            use std::io::Write;
            let _ = writeln!(
                std::io::stderr().lock(),
                "elo: {error}\n{USAGE}\nTry 'elo --help' for more information."
            );
            return std::process::ExitCode::from(EXIT_USAGE);
        }
    };

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return exit(&format_args!("runtime: {error}")),
    };
    let code = runtime.block_on(run(options));
    runtime.shutdown_background();
    code
}

#[derive(Debug, PartialEq, Eq)]
struct StorageOptions {
    datadir: std::path::PathBuf,
    blockfilterindex: bool,
    txindex: bool,
    nursery_bytes: std::num::NonZeroUsize,
}

#[derive(Debug, PartialEq, Eq)]
struct RpcOptions {
    address: std::net::SocketAddr,
    cookie: std::path::PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
enum AsmapOption {
    Embedded,
    File(std::path::PathBuf),
    Disabled,
}

#[derive(Debug, PartialEq, Eq)]
struct Options {
    network: elo::chainparams::Network,
    source: elo::net::Source,
    transport: elo::net::Transport,
    storage: Option<StorageOptions>,
    metrics: Option<std::net::SocketAddr>,
    rpc: Option<RpcOptions>,
    assume_valid: elo::chainparams::AssumeValid,
    script_threads: elo::script_pool::ScriptThreads,
    asmap: AsmapOption,
}

async fn run(options: Options) -> std::process::ExitCode {
    let started = std::time::Instant::now();
    let mut signals = match Signals::new() {
        Ok(signals) => signals,
        Err(error) => return exit(&format_args!("signals: {error}")),
    };
    let asmap = match load_asmap(&options.asmap) {
        Ok(asmap) => asmap,
        Err(error) => return exit(&format_args!("asmap: {error}")),
    };
    let listener = match options.metrics {
        None => None,
        Some(address) => match listen(address) {
            Ok((listener, address)) => {
                if let Err(error) = log(&elo::logging::Event::Metrics { address }) {
                    return exit_stdout(error);
                }
                Some(listener)
            }
            Err(error) => return exit(&format_args!("metrics: {address}: {error}")),
        },
    };
    let script_pool = match elo::script_pool::ScriptPool::new(options.script_threads) {
        Ok(pool) => pool,
        Err(error) => return exit(&format_args!("script threads: {error}")),
    };
    let (mut chain, mut index_runner) = match &options.storage {
        Some(storage) => {
            let network_dir = storage.datadir.join(options.network.dir_name());
            let chain = match signals
                .unless(
                    elo::chain::Chain::open_async_with_nursery_bytes_and_progress(
                        options.network,
                        network_dir.clone(),
                        clock(),
                        options.assume_valid,
                        storage.nursery_bytes,
                        script_pool,
                        |event| log(&elo::logging::Event::Migrate(event)),
                    ),
                )
                .await
            {
                Ok(Ok(chain)) => chain,
                Ok(Err(elo::chain::OpenProgressError::Open(error))) => {
                    return exit(&format_args!("storage: {}: {error}", network_dir.display()));
                }
                Ok(Err(elo::chain::OpenProgressError::Progress(error))) => {
                    return exit_stdout(error);
                }
                Err(signal) => return stop(signal),
            };
            let runner = if storage.blockfilterindex || storage.txindex {
                match elo::index::IndexRunner::open(
                    chain.view(),
                    elo::index::IndexConfig {
                        blockfilterindex: storage.blockfilterindex,
                        txindex: storage.txindex,
                    },
                ) {
                    Ok(runner) => Some(runner),
                    Err(error) => return exit(&format_args!("index: {error}")),
                }
            } else {
                None
            };
            (chain, runner)
        }
        None => (
            elo::chain::Chain::with_config(options.network, options.assume_valid, script_pool),
            None,
        ),
    };
    if let Some((map, source)) = &asmap
        && let Err(error) = log(&elo::logging::Event::Asmap {
            source: *source,
            asmap: map,
        })
    {
        return exit_stdout(error);
    }
    let net_group = elo::netgroup::NetGroupManager::new(asmap.map(|(map, _)| map));
    let secret_key = match elo::addrman::random_secret_key() {
        Ok(key) => key,
        Err(error) => return exit(&format_args!("addrman: {error}")),
    };
    let addr_rng = match elo::addrman::SystemAddrRng::from_urandom() {
        Ok(rng) => rng,
        Err(error) => return exit(&format_args!("addrman: {error}")),
    };
    let addrman_dir = addrman_dir(&options);
    let addrman = match &addrman_dir {
        Some(dir) => match elo::addrman::AddrMan::load(dir, options.network, net_group, secret_key)
        {
            Ok((addrman, _outcome)) => addrman,
            Err(error) => return exit(&format_args!("addrman: {error}")),
        },
        None => elo::addrman::AddrMan::new(secret_key, options.network, net_group),
    };
    let addrman = std::cell::RefCell::new(addrman);
    let anchors_dir = anchors_dir(&options);
    let anchors = match &anchors_dir {
        Some(dir) => match elo::anchors::load(dir, options.network) {
            Ok(anchors) => anchors,
            Err(error) => return exit(&format_args!("anchors: {error}")),
        },
        None => Vec::new(),
    };
    let connected = std::cell::Cell::new(None);
    let peer: std::rc::Rc<std::cell::RefCell<Option<elo::rpc::PeerInfo>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    let rpc = match options.rpc {
        None => None,
        Some(rpc_options) => {
            let (rpc_listener, address) = match listen_rpc(rpc_options.address) {
                Ok(bound) => bound,
                Err(error) => return exit(&format_args!("rpc: {}: {error}", rpc_options.address)),
            };
            let peer_view = std::rc::Rc::clone(&peer);
            let server = match elo::rpc::Server::start(
                chain.view(),
                rpc_options.cookie.clone(),
                started,
                move || peer_view.borrow().iter().cloned().collect(),
            ) {
                Ok(server) => server,
                Err(error) => {
                    return exit(&format_args!(
                        "rpc: {}: {error}",
                        rpc_options.cookie.display()
                    ));
                }
            };
            if let Err(error) = log(&elo::logging::Event::Rpc {
                address,
                cookie: &rpc_options.cookie,
            }) {
                return exit_stdout(error);
            }
            Some((server, rpc_listener))
        }
    };
    let metrics = elo::metrics::Metrics::new(&chain);
    let serve = async {
        match listener {
            Some(listener) => metrics.serve(listener).await,
            None => std::future::pending().await,
        }
    };
    let in_flight_addrman_save: InFlightAddrmanSave = std::cell::RefCell::new(None);
    let addrman_save = async {
        match &addrman_dir {
            Some(dir) => save_addrman_periodically(dir, &addrman, &in_flight_addrman_save).await,
            None => std::future::pending().await,
        }
    };
    let rpc_serve = async {
        match rpc {
            Some((server, listener)) => {
                server
                    .serve(listener, |kind| {
                        log(&elo::logging::Event::RpcFailure { kind })
                    })
                    .await
            }
            None => std::future::pending().await,
        }
    };
    let index_serve = async {
        match &mut index_runner {
            Some(runner) => {
                runner
                    .run(|name, height| log(&elo::logging::Event::Index { name, height }))
                    .await
            }
            None => std::future::pending().await,
        }
    };
    let done = beside(
        serve,
        either(
            addrman_save,
            either(
                index_serve,
                either(
                    rpc_serve,
                    node(
                        &options.source,
                        Anchors {
                            dial_first: anchors.into_iter(),
                            connected: &connected,
                        },
                        AddressBook {
                            addrman: &addrman,
                            rng: addr_rng,
                        },
                        options.transport,
                        &mut chain,
                        &metrics,
                        &peer,
                        &mut signals,
                    ),
                ),
            ),
        ),
    )
    .await;
    match done {
        Either::First(Err(error)) => {
            drain_in_flight_addrman_save(&in_flight_addrman_save).await;
            exit(&format_args!("addrman: {error}"))
        }
        Either::First(Ok(never)) => match never {},
        Either::Second(Either::First(Err(elo::index::RunError::Index(error)))) => {
            drain_in_flight_addrman_save(&in_flight_addrman_save).await;
            exit(&format_args!("index: {error}"))
        }
        Either::Second(Either::First(Err(elo::index::RunError::Stdout(error)))) => {
            drain_in_flight_addrman_save(&in_flight_addrman_save).await;
            exit_stdout(error)
        }
        Either::Second(Either::First(Ok(never))) => match never {},
        Either::Second(Either::Second(Either::First(Ok(())))) => {
            if let Err(error) = chain.flush() {
                drain_in_flight_addrman_save(&in_flight_addrman_save).await;
                return exit(&format_args!("storage: {error}"));
            }
            if let Err(error) = save_anchors(anchors_dir.as_deref(), options.network, &connected) {
                drain_in_flight_addrman_save(&in_flight_addrman_save).await;
                return exit(&format_args!("anchors: {error}"));
            }
            if let Some(connected_addr) = connected.get() {
                addrman.borrow_mut().connected(connected_addr, clock());
            }
            if let Err(error) =
                finish_and_save_addrman(addrman_dir.as_deref(), &addrman, &in_flight_addrman_save)
                    .await
            {
                return exit(&format_args!("addrman: {error}"));
            }
            last(&elo::logging::Last::StopRpc);
            std::process::ExitCode::SUCCESS
        }
        Either::Second(Either::Second(Either::First(Err(error)))) => {
            drain_in_flight_addrman_save(&in_flight_addrman_save).await;
            exit_stdout(error)
        }
        Either::Second(Either::Second(Either::Second(NodeEnd::Stop(signal)))) => {
            if let Err(error) = chain.flush() {
                drain_in_flight_addrman_save(&in_flight_addrman_save).await;
                return exit(&format_args!("storage: {error}"));
            }
            if let Err(error) = save_anchors(anchors_dir.as_deref(), options.network, &connected) {
                drain_in_flight_addrman_save(&in_flight_addrman_save).await;
                return exit(&format_args!("anchors: {error}"));
            }
            if let Some(connected_addr) = connected.get() {
                addrman.borrow_mut().connected(connected_addr, clock());
            }
            if let Err(error) =
                finish_and_save_addrman(addrman_dir.as_deref(), &addrman, &in_flight_addrman_save)
                    .await
            {
                return exit(&format_args!("addrman: {error}"));
            }
            stop(signal)
        }
        Either::Second(Either::Second(Either::Second(NodeEnd::Exit(code)))) => {
            drain_in_flight_addrman_save(&in_flight_addrman_save).await;
            code
        }
    }
}

type InFlightAddrmanSave = std::cell::RefCell<
    Option<tokio::task::JoinHandle<Result<elo::addrman::SavedGeneration, std::io::Error>>>,
>;

fn addrman_dir(options: &Options) -> Option<std::path::PathBuf> {
    options
        .storage
        .as_ref()
        .map(|storage| storage.datadir.join(options.network.dir_name()))
}

fn save_addrman(
    dir: Option<&std::path::Path>,
    addrman: &std::cell::RefCell<elo::addrman::AddrMan<elo::netgroup::NetGroupManager>>,
) -> Result<(), std::io::Error> {
    let Some(dir) = dir else {
        return Ok(());
    };
    let Some(snapshot) = addrman.borrow().snapshot_if_dirty() else {
        return Ok(());
    };
    let saved = snapshot.write(dir)?;
    addrman.borrow_mut().mark_saved(saved);
    Ok(())
}

async fn await_in_flight_addrman_save(
    in_flight: &InFlightAddrmanSave,
) -> Result<elo::addrman::SavedGeneration, std::io::Error> {
    std::future::poll_fn(|context| {
        let mut guard = in_flight.borrow_mut();
        let handle = guard.as_mut().expect("in-flight addrman save handle");
        match std::pin::Pin::new(handle).poll(context) {
            std::task::Poll::Ready(joined) => {
                let _ = guard.take();
                std::task::Poll::Ready(joined.expect("addrman save task panicked"))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

async fn finish_and_save_addrman(
    dir: Option<&std::path::Path>,
    addrman: &std::cell::RefCell<elo::addrman::AddrMan<elo::netgroup::NetGroupManager>>,
    in_flight: &InFlightAddrmanSave,
) -> Result<(), std::io::Error> {
    let pending = in_flight.borrow_mut().take();
    if let Some(handle) = pending {
        let saved = handle.await.expect("addrman save task panicked")?;
        addrman.borrow_mut().mark_saved(saved);
    }
    save_addrman(dir, addrman)
}

async fn drain_in_flight_addrman_save(in_flight: &InFlightAddrmanSave) {
    let pending = in_flight.borrow_mut().take();
    if let Some(handle) = pending {
        let _ = handle.await;
    }
}

async fn save_addrman_async(
    dir: &std::path::Path,
    addrman: &std::cell::RefCell<elo::addrman::AddrMan<elo::netgroup::NetGroupManager>>,
    in_flight: &InFlightAddrmanSave,
) -> Result<(), std::io::Error> {
    assert!(in_flight.borrow().is_none());
    let Some(snapshot) = addrman.borrow().snapshot_if_dirty() else {
        return Ok(());
    };
    let save_dir = dir.to_path_buf();
    let handle = tokio::task::spawn_blocking(move || snapshot.write(&save_dir));
    let replaced = in_flight.borrow_mut().replace(handle);
    assert!(replaced.is_none());
    let saved = await_in_flight_addrman_save(in_flight).await?;
    addrman.borrow_mut().mark_saved(saved);
    Ok(())
}

async fn save_addrman_periodically(
    dir: &std::path::Path,
    addrman: &std::cell::RefCell<elo::addrman::AddrMan<elo::netgroup::NetGroupManager>>,
    in_flight: &InFlightAddrmanSave,
) -> Result<std::convert::Infallible, std::io::Error> {
    let mut interval = tokio::time::interval(elo::addrman::SAVE_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        interval.tick().await;
        save_addrman_async(dir, addrman, in_flight).await?;
    }
}

fn anchors_dir(options: &Options) -> Option<std::path::PathBuf> {
    match (&options.storage, &options.source) {
        (Some(storage), elo::net::Source::Seeds(_)) => {
            Some(storage.datadir.join(options.network.dir_name()))
        }
        (_, elo::net::Source::Destination(_)) | (None, elo::net::Source::Seeds(_)) => None,
    }
}

fn save_anchors(
    dir: Option<&std::path::Path>,
    network: elo::chainparams::Network,
    connected: &std::cell::Cell<Option<std::net::SocketAddr>>,
) -> Result<(), std::io::Error> {
    match dir {
        Some(dir) => elo::anchors::save(dir, network, connected.get().as_slice()),
        None => Ok(()),
    }
}

fn load_asmap(
    option: &AsmapOption,
) -> Result<Option<(elo::asmap::Asmap, elo::logging::AsmapSource<'_>)>, elo::asmap::LoadError> {
    match option {
        AsmapOption::Embedded => {
            let map = elo::asmap::Asmap::embedded().map_err(elo::asmap::LoadError::Invalid)?;
            Ok(Some((map, elo::logging::AsmapSource::Embedded)))
        }
        AsmapOption::File(path) => {
            let map = elo::asmap::Asmap::from_file(path)?;
            Ok(Some((map, elo::logging::AsmapSource::File(path))))
        }
        AsmapOption::Disabled => Ok(None),
    }
}

fn clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn listen(
    address: std::net::SocketAddr,
) -> Result<(tokio::net::TcpListener, std::net::SocketAddr), std::io::Error> {
    let listener = elo::metrics::Metrics::listen(address)?;
    let address = listener.local_addr()?;
    Ok((listener, address))
}

fn listen_rpc(
    address: std::net::SocketAddr,
) -> Result<(tokio::net::TcpListener, std::net::SocketAddr), std::io::Error> {
    let listener = elo::rpc::Server::listen(address)?;
    let address = listener.local_addr()?;
    Ok((listener, address))
}

enum Either<A, B> {
    First(A),
    Second(B),
}

async fn either<A, B>(
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> Either<A, B> {
    let mut first = std::pin::pin!(first);
    let mut second = std::pin::pin!(second);
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(output) = second.as_mut().poll(context) {
            return std::task::Poll::Ready(Either::Second(output));
        }
        if let std::task::Poll::Ready(output) = first.as_mut().poll(context) {
            return std::task::Poll::Ready(Either::First(output));
        }
        std::task::Poll::Pending
    })
    .await
}

async fn beside<T>(
    background: impl Future<Output = std::convert::Infallible>,
    work: impl Future<Output = T>,
) -> T {
    let mut background = std::pin::pin!(background);
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(output) = work.as_mut().poll(context) {
            return std::task::Poll::Ready(output);
        }
        match background.as_mut().poll(context) {
            std::task::Poll::Ready(never) => match never {},
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

struct Anchors<'a> {
    dial_first: std::vec::IntoIter<elo::net::PeerAddress>,
    connected: &'a std::cell::Cell<Option<std::net::SocketAddr>>,
}

struct AddressBook<'a> {
    addrman: &'a std::cell::RefCell<elo::addrman::AddrMan<elo::netgroup::NetGroupManager>>,
    rng: elo::addrman::SystemAddrRng,
}

impl AddressBook<'_> {
    fn len(&self) -> usize {
        self.addrman.borrow().len()
    }

    fn select_dialable(
        &mut self,
        discouraged: &elo::misbehavior::Discouraged,
        now: u64,
    ) -> Option<elo::net::PeerAddress> {
        let am = self.addrman.borrow();
        if am.is_empty() {
            return None;
        }
        for _ in 0..ADDRMAN_SELECT_ATTEMPTS_MAX {
            let selected = am.select(false, now, &mut self.rng)?;
            if !discouraged.contains(selected.addr.ip()) {
                let peer = elo::net::PeerAddress::new(selected.addr)
                    .expect("addrman entries are acceptable peer addresses");
                return Some(peer);
            }
        }
        None
    }

    fn record_received(
        &mut self,
        source: std::net::IpAddr,
        addrs: &[elo::net::ReceivedAddr],
        now: u64,
    ) {
        let mut am = self.addrman.borrow_mut();
        for entry in addrs {
            let last_seen = elo::addrman::sanitize_addr_time(entry.time, now);
            am.add(
                entry.addr,
                entry.services,
                last_seen,
                source,
                elo::addrman::ADDR_TIME_PENALTY_SECS,
                now,
                &mut self.rng,
            );
        }
    }

    fn record_seed_addresses(&mut self, addrs: &[elo::net::PeerAddress], age_secs: u64, now: u64) {
        let mut am = self.addrman.borrow_mut();
        let source = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        let last_seen = now.saturating_sub(age_secs);
        for &peer in addrs {
            am.add(
                peer.socket_addr(),
                elo::seeds::SEED_SERVICES,
                last_seen,
                source,
                0,
                now,
                &mut self.rng,
            );
        }
    }

    fn record_fixed_seeds(
        &mut self,
        fixed_seeds: &[std::net::SocketAddr],
        discouraged: &elo::misbehavior::Discouraged,
        now: u64,
    ) -> Vec<elo::net::PeerAddress> {
        let mut candidates: Vec<elo::net::PeerAddress> = fixed_seeds
            .iter()
            .copied()
            .filter(|addr| !discouraged.contains(addr.ip()))
            .filter_map(elo::net::PeerAddress::new)
            .collect();
        for i in (1..candidates.len()).rev() {
            let bound = u64::try_from(i + 1).expect("seed count fits in u64");
            let j = usize::try_from(elo::addrman::AddrRng::next_u64(&mut self.rng) % bound)
                .expect("index fits in usize");
            candidates.swap(i, j);
        }
        self.record_seed_addresses(&candidates, elo::seeds::FIXED_SEED_AGE_SECS, now);
        candidates
    }

    fn record_attempt(&self, addr: std::net::SocketAddr, now: u64) {
        self.addrman.borrow_mut().attempt(addr, true, now);
    }

    fn record_good(&mut self, addr: std::net::SocketAddr, services: u64, now: u64) {
        let mut am = self.addrman.borrow_mut();
        if am.get(addr).is_none() {
            am.add(addr, services, now, addr.ip(), 0, now, &mut self.rng);
        } else {
            am.set_services(addr, services);
        }
        am.good(addr, true, now);
        am.resolve_collisions(now);
    }

    fn record_connected(&self, addr: std::net::SocketAddr, now: u64) {
        self.addrman.borrow_mut().connected(addr, now);
    }
}

enum NodeEnd {
    Stop(Signal),
    Exit(std::process::ExitCode),
}

fn next_priority_candidate(
    priority_candidates: &mut std::collections::VecDeque<elo::net::PeerAddress>,
    discouraged: &elo::misbehavior::Discouraged,
) -> Option<elo::net::PeerAddress> {
    while let Some(candidate) = priority_candidates.pop_front() {
        if !discouraged.contains(candidate.socket_addr().ip()) {
            return Some(candidate);
        }
    }
    None
}

#[expect(
    clippy::too_many_arguments,
    reason = "node coordinates anchors, address book, chain, metrics, rpc peer, and signals"
)]
async fn node(
    source: &elo::net::Source,
    mut anchors: Anchors<'_>,
    mut addresses: AddressBook<'_>,
    transport: elo::net::Transport,
    chain: &mut elo::chain::Chain,
    metrics: &elo::metrics::Metrics,
    peer: &std::cell::RefCell<Option<elo::rpc::PeerInfo>>,
    signals: &mut Signals,
) -> NodeEnd {
    let mut next_peer_id: u64 = 0;
    let mut backoff = ReconnectBackoff::new();
    let mut discouraged = elo::misbehavior::Discouraged::new();
    let mut seed_fallback = elo::seeds::SeedFallback::new(
        chain.network(),
        clock(),
        elo::addrman::AddrRng::next_u64(&mut addresses.rng),
    );
    let mut priority_candidates: std::collections::VecDeque<elo::net::PeerAddress> =
        std::collections::VecDeque::new();
    loop {
        let (destination, discouraging) = match (anchors.dial_first.next(), source) {
            (Some(anchor), _) => {
                addresses.record_attempt(anchor.socket_addr(), clock());
                (
                    std::borrow::Cow::Owned(elo::net::Destination::Anchor(anchor)),
                    Some(&mut discouraged),
                )
            }
            (None, elo::net::Source::Destination(destination)) => {
                (std::borrow::Cow::Borrowed(destination), None)
            }
            (None, elo::net::Source::Seeds(_)) => {
                if let Some(peer) = next_priority_candidate(&mut priority_candidates, &discouraged)
                {
                    addresses.record_attempt(peer.socket_addr(), clock());
                    (
                        std::borrow::Cow::Owned(elo::net::Destination::Address(peer)),
                        Some(&mut discouraged),
                    )
                } else {
                    let now = clock();
                    let table_len = addresses.len();
                    match seed_fallback.next_action(
                        table_len,
                        || addresses.select_dialable(&discouraged, now),
                        now,
                    ) {
                        elo::seeds::SeedAction::DialAddrMan(peer) => {
                            addresses.record_attempt(peer.socket_addr(), now);
                            (
                                std::borrow::Cow::Owned(elo::net::Destination::Address(peer)),
                                Some(&mut discouraged),
                            )
                        }
                        elo::seeds::SeedAction::QueryDnsSeed { seed, port } => {
                            let seed_dest = elo::net::Destination::seed(seed, port);
                            if let Err(error) = log(&elo::logging::Event::Dial {
                                destination: &seed_dest,
                                failure: None,
                            }) {
                                return NodeEnd::Exit(exit_stdout(error));
                            }
                            match signals
                                .unless(elo::net::lookup_seed(seed, port, Some(&discouraged)))
                                .await
                            {
                                Ok(Ok(resolved)) => {
                                    assert!(!resolved.is_empty());
                                    assert!(priority_candidates.is_empty());
                                    let resolved_count = resolved.len();
                                    let resolved_now = clock();
                                    addresses.record_seed_addresses(
                                        &resolved,
                                        elo::seeds::DNS_SEED_AGE_SECS,
                                        resolved_now,
                                    );
                                    priority_candidates.extend(resolved);
                                    seed_fallback.on_dns_result(resolved_count, resolved_now);
                                    continue;
                                }
                                Ok(Err(error)) => {
                                    let reason =
                                        End::Handshake(elo::net::HandshakeError::Lookup(error));
                                    if let Err(stdout_error) = log(&elo::logging::Event::End {
                                        destination: &seed_dest,
                                        reason: &reason,
                                        wait: std::time::Duration::ZERO,
                                    }) {
                                        return NodeEnd::Exit(exit_stdout(stdout_error));
                                    }
                                    seed_fallback.on_dns_result(0, clock());
                                    continue;
                                }
                                Err(signal) => return NodeEnd::Stop(signal),
                            }
                        }
                        elo::seeds::SeedAction::UseFixedSeeds(fixed_seeds) => {
                            assert!(priority_candidates.is_empty());
                            let candidates =
                                addresses.record_fixed_seeds(fixed_seeds, &discouraged, now);
                            priority_candidates.extend(candidates);
                            continue;
                        }
                        elo::seeds::SeedAction::Wait => {
                            let reason = End::Handshake(elo::net::HandshakeError::Lookup(
                                elo::net::LookupError::Empty,
                            ));
                            let wait = backoff.wait_after(&reason);
                            metrics.peer_wait(chain);
                            let dest = source.destination();
                            if let Err(error) = log(&elo::logging::Event::End {
                                destination: &dest,
                                reason: &reason,
                                wait,
                            }) {
                                return NodeEnd::Exit(exit_stdout(error));
                            }
                            if let Err(signal) = signals.unless(tokio::time::sleep(wait)).await {
                                return NodeEnd::Stop(signal);
                            }
                            metrics.peer_dial();
                            continue;
                        }
                    }
                }
            }
        };
        let target = Target {
            destination: &destination,
            discouraged: discouraging,
        };
        let end = match signals
            .unless(dial(
                target,
                transport,
                chain,
                metrics,
                peer,
                anchors.connected,
                &mut addresses,
                &mut seed_fallback,
                &mut next_peer_id,
            ))
            .await
        {
            Ok(Ok(end)) => {
                if let Some(connected_addr) = anchors.connected.take() {
                    let now = clock();
                    addresses.record_connected(connected_addr, now);
                    seed_fallback.on_disconnected(now);
                    priority_candidates.clear();
                }
                end
            }
            Ok(Err(error)) => return NodeEnd::Exit(exit_stdout(error)),
            Err(signal) => return NodeEnd::Stop(signal),
        };
        if !end.retries(source) {
            return NodeEnd::Exit(exit(&end));
        }
        let wait = backoff.wait_after(&end);
        metrics.peer_wait(chain);
        let logged = log(&elo::logging::Event::End {
            destination: &destination,
            reason: &end,
            wait,
        });
        if let Err(error) = logged {
            return NodeEnd::Exit(exit_stdout(error));
        }
        if let Err(signal) = signals.unless(tokio::time::sleep(wait)).await {
            return NodeEnd::Stop(signal);
        }
        metrics.peer_dial();
    }
}

fn stop(signal: Signal) -> std::process::ExitCode {
    last(&elo::logging::Last::Stop { signal: &signal });
    std::process::ExitCode::SUCCESS
}

fn exit(reason: &dyn std::fmt::Display) -> std::process::ExitCode {
    last(&elo::logging::Last::Exit { reason });
    std::process::ExitCode::FAILURE
}

fn exit_stdout(error: std::io::Error) -> std::process::ExitCode {
    last(&elo::logging::Last::Stdout { error: &error });
    std::process::ExitCode::FAILURE
}

fn print(text: std::fmt::Arguments<'_>) -> std::process::ExitCode {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    match stdout.write_fmt(text).and_then(|()| stdout.flush()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => exit_stdout(error),
    }
}

fn log(event: &elo::logging::Event<'_>) -> Result<(), std::io::Error> {
    event.write(&mut std::io::stdout().lock())
}

fn last(event: &elo::logging::Last<'_>) {
    event.write(&mut std::io::stdout().lock(), &mut std::io::stderr().lock());
}

#[derive(Clone, Copy, Debug)]
enum Signal {
    Terminate,
    Interrupt,
}

impl std::fmt::Display for Signal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Signal::Terminate => write!(f, "SIGTERM"),
            Signal::Interrupt => write!(f, "SIGINT"),
        }
    }
}

struct Signals {
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

impl Signals {
    fn new() -> Result<Self, std::io::Error> {
        Ok(Self {
            terminate: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
            interrupt: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?,
        })
    }

    async fn unless<T>(&mut self, work: impl Future<Output = T>) -> Result<T, Signal> {
        let mut work = std::pin::pin!(work);
        std::future::poll_fn(|context| {
            if let std::task::Poll::Ready(signal) = self.poll_next(context) {
                return std::task::Poll::Ready(Err(signal));
            }
            work.as_mut().poll(context).map(Ok)
        })
        .await
    }

    fn poll_next(&mut self, context: &mut std::task::Context<'_>) -> std::task::Poll<Signal> {
        for (handler, signal) in [
            (&mut self.terminate, Signal::Terminate),
            (&mut self.interrupt, Signal::Interrupt),
        ] {
            if let std::task::Poll::Ready(received) = handler.poll_recv(context) {
                assert!(received.is_some(), "{signal}: the signal driver ended");
                return std::task::Poll::Ready(signal);
            }
        }
        std::task::Poll::Pending
    }
}

#[derive(Debug)]
enum End {
    Handshake(elo::net::HandshakeError),
    Run(elo::net::RunError),
}

impl End {
    fn retries(&self, source: &elo::net::Source) -> bool {
        match self {
            End::Handshake(
                elo::net::HandshakeError::Salt(_)
                | elo::net::HandshakeError::Entropy(_)
                | elo::net::HandshakeError::Storage(_),
            )
            | End::Run(elo::net::RunError::Storage(_)) => false,
            End::Handshake(
                elo::net::HandshakeError::Transport(elo::net::TransportError::WrongMagic {
                    ..
                })
                | elo::net::HandshakeError::NetProcessing(
                    elo::net::PeerHandshakeError::Obsolete(_)
                    | elo::net::PeerHandshakeError::MissingServices(_),
                ),
            ) => matches!(source, elo::net::Source::Seeds(_)),
            End::Handshake(
                elo::net::HandshakeError::Lookup(
                    elo::net::LookupError::Failed(_)
                    | elo::net::LookupError::Timeout { .. }
                    | elo::net::LookupError::Empty,
                )
                | elo::net::HandshakeError::Connect {
                    error: elo::net::ConnectError::Io(_) | elo::net::ConnectError::Timeout,
                    ..
                }
                | elo::net::HandshakeError::HandshakeTimeout
                | elo::net::HandshakeError::Io(_)
                | elo::net::HandshakeError::Closed
                | elo::net::HandshakeError::Transport(
                    elo::net::TransportError::InvalidMessageType(_)
                    | elo::net::TransportError::TooLarge(_)
                    | elo::net::TransportError::BadChecksum
                    | elo::net::TransportError::MissingGarbageTerminator
                    | elo::net::TransportError::PacketTooLarge(_)
                    | elo::net::TransportError::DecryptionFailed
                    | elo::net::TransportError::MalformedV2Message,
                )
                | elo::net::HandshakeError::NetProcessing(
                    elo::net::PeerHandshakeError::Version(_)
                    | elo::net::PeerHandshakeError::SelfConnection
                    | elo::net::PeerHandshakeError::TooManyMessages,
                ),
            ) => true,
            End::Run(
                elo::net::RunError::SendTimeout
                | elo::net::RunError::Io(_)
                | elo::net::RunError::Closed
                | elo::net::RunError::Transport(_)
                | elo::net::RunError::NetProcessing(_)
                | elo::net::RunError::Addr(_),
            ) => true,
        }
    }
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            End::Handshake(error) => write!(f, "{error}"),
            End::Run(error) => write!(f, "{error}"),
        }
    }
}

struct ActivePeer<'a>(&'a std::cell::RefCell<Option<elo::rpc::PeerInfo>>);

impl<'a> ActivePeer<'a> {
    fn new(
        slot: &'a std::cell::RefCell<Option<elo::rpc::PeerInfo>>,
        info: elo::rpc::PeerInfo,
    ) -> ActivePeer<'a> {
        let previous = slot.borrow_mut().replace(info);
        assert!(previous.is_none());
        ActivePeer(slot)
    }

    fn set_synced_headers(&self, height: usize) {
        let mut guard = self.0.borrow_mut();
        let info = guard.as_mut().expect("active peer slot is occupied");
        info.set_synced_headers(height);
    }

    fn set_synced_blocks(&self, height: usize) {
        let mut guard = self.0.borrow_mut();
        let info = guard.as_mut().expect("active peer slot is occupied");
        info.set_synced_blocks(height);
    }

    fn update_stats(&self, stats: elo::net::PeerStats) {
        let mut guard = self.0.borrow_mut();
        let info = guard.as_mut().expect("active peer slot is occupied");
        info.update_stats(stats);
    }
}

impl Drop for ActivePeer<'_> {
    fn drop(&mut self) {
        let previous = self.0.borrow_mut().take();
        assert!(previous.is_some());
    }
}

struct Target<'a> {
    destination: &'a elo::net::Destination,
    discouraged: Option<&'a mut elo::misbehavior::Discouraged>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "dial updates connection state, metrics, rpc peer, address book, and seed fallback"
)]
async fn dial(
    target: Target<'_>,
    transport: elo::net::Transport,
    chain: &mut elo::chain::Chain,
    metrics: &elo::metrics::Metrics,
    peer: &std::cell::RefCell<Option<elo::rpc::PeerInfo>>,
    connected: &std::cell::Cell<Option<std::net::SocketAddr>>,
    addresses: &mut AddressBook<'_>,
    seed_fallback: &mut elo::seeds::SeedFallback,
    next_peer_id: &mut u64,
) -> Result<End, std::io::Error> {
    log(&elo::logging::Event::Dial {
        destination: target.destination,
        failure: None,
    })?;
    let (connection, version) = match elo::net::handshake_with_progress(
        target.destination,
        transport,
        target.discouraged,
        chain,
        metrics,
        |attempt| {
            log(&elo::logging::Event::Dial {
                destination: target.destination,
                failure: Some(attempt),
            })
        },
    )
    .await?
    {
        Ok(handshake) => handshake,
        Err(error) => return Ok(End::Handshake(error)),
    };
    metrics.peer_sync();
    let address = connection.address();
    connected.set(Some(address));
    seed_fallback.on_connected();
    addresses.record_good(address, version.service_bits(), clock());
    let peer_id = *next_peer_id;
    *next_peer_id = next_peer_id.saturating_add(1);
    let active_peer = ActivePeer::new(
        peer,
        elo::rpc::PeerInfo::outbound(
            peer_id,
            address,
            &version,
            clock(),
            connection.session_id(),
            elo::rpc::ConnectionType::from_addr_relay(connection.addr_relay()),
        ),
    );
    active_peer.update_stats(connection.stats());
    log(&elo::logging::Event::Version {
        peer: address,
        version: &version,
    })?;

    let (mut synced, tip) = match connection
        .sync_with_handlers(
            |progress| {
                log(&elo::logging::Event::Sync {
                    peer: address,
                    progress,
                })
            },
            |stall| {
                log(&elo::logging::Event::Stall {
                    peer: address,
                    stall,
                })
            },
            |received| addresses.record_received(address.ip(), received, clock()),
            |stats| active_peer.update_stats(stats),
        )
        .await?
    {
        Ok(sync) => sync,
        Err(error) => return Ok(End::Run(error)),
    };
    let mut tip_height = tip.height();
    active_peer.set_synced_headers(tip_height);
    active_peer.update_stats(synced.stats());
    metrics.peer_synced();
    log(&elo::logging::Event::Tip {
        peer: address,
        tip: &tip,
    })?;
    let mut block_throttle = elo::net::BlockProgressThrottle::default();
    loop {
        let event;
        (synced, event) = match synced
            .next_with_handlers(
                |received| {
                    addresses.record_received(address.ip(), received, clock());
                },
                |stats| active_peer.update_stats(stats),
            )
            .await
        {
            Ok(next) => next,
            Err(error) => return Ok(End::Run(error)),
        };
        match event {
            elo::net::Event::Tip(tip) => {
                tip_height = tip.height();
                active_peer.set_synced_headers(tip_height);
                log(&elo::logging::Event::Tip {
                    peer: address,
                    tip: &tip,
                })?;
            }
            elo::net::Event::Block(block) => {
                let height = block.height().get();
                active_peer.set_synced_blocks(height);
                if block_throttle.should_emit(height, tip_height, tokio::time::Instant::now()) {
                    log(&elo::logging::Event::Block {
                        peer: address,
                        block: &block,
                    })?;
                }
            }
            elo::net::Event::Stall(stall) => {
                log(&elo::logging::Event::Stall {
                    peer: address,
                    stall,
                })?;
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Run(Box<Options>),
    Help,
    Version,
}

#[derive(Debug, PartialEq, Eq)]
enum ParseError {
    UnknownFlag(String),
    UnexpectedValue(&'static str),
    DuplicateFlag(&'static str),
    ConflictingFlags(&'static str, &'static str),
    MissingValue(&'static str),
    EmptyPath(&'static str),
    InvalidAddress {
        flag: &'static str,
        value: String,
    },
    InvalidAssumeValid(String),
    InvalidNurseryBytes(String),
    InvalidScriptThreads(String),
    MissingNetwork,
    UnknownNetwork(String),
    UnexpectedPositional(String),
    InvalidPeer(String),
    MissingRegtestPeer,
    RpcRequiresDatadirOrCookie,
    RpcCookieRequiresRpc,
    RequiresDatadir(&'static str),
    Config(elo::config::ConfigError),
    ConfigIo {
        path: std::path::PathBuf,
        message: String,
    },
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::UnknownFlag(flag) => write!(f, "unknown flag '{flag}'"),
            ParseError::UnexpectedValue(flag) => write!(f, "flag '{flag}' does not take a value"),
            ParseError::DuplicateFlag(flag) => write!(f, "duplicate flag '{flag}'"),
            ParseError::ConflictingFlags(first, second) => {
                write!(f, "flags '{first}' and '{second}' cannot be used together")
            }
            ParseError::MissingValue(flag) => write!(f, "flag '{flag}' requires a value"),
            ParseError::EmptyPath(flag) => write!(f, "flag '{flag}' requires a non-empty path"),
            ParseError::InvalidAddress { flag, value } => write!(
                f,
                "invalid address '{value}' for '{flag}' (expected <port> or <ip>:<port>)"
            ),
            ParseError::InvalidAssumeValid(value) => write!(
                f,
                "invalid value '{value}' for '--assumevalid' (expected 64-hex block hash or 0)"
            ),
            ParseError::InvalidNurseryBytes(value) => write!(
                f,
                "invalid value '{value}' for '--nursery-bytes' (expected positive integer)"
            ),
            ParseError::InvalidScriptThreads(value) => write!(
                f,
                "invalid value '{value}' for '--script-threads' (expected 1..={})",
                elo::script_pool::SCRIPT_THREADS_MAX
            ),
            ParseError::MissingNetwork => write!(
                f,
                "missing required <network> argument (expected mainnet, testnet4, signet, or regtest)"
            ),
            ParseError::UnknownNetwork(network) => write!(
                f,
                "unknown network '{network}' (expected mainnet, testnet4, signet, or regtest)"
            ),
            ParseError::UnexpectedPositional(arg) => {
                write!(f, "unexpected positional argument '{arg}'")
            }
            ParseError::InvalidPeer(peer) => write!(
                f,
                "invalid peer '{peer}' (expected IPv4, [IPv6], or hostname with optional :port)"
            ),
            ParseError::MissingRegtestPeer => {
                write!(f, "regtest has no DNS seeds and requires a <peer> argument")
            }
            ParseError::RpcRequiresDatadirOrCookie => {
                write!(f, "'--rpc' requires '--datadir' or '--rpc-cookie'")
            }
            ParseError::RpcCookieRequiresRpc => write!(f, "'--rpc-cookie' requires '--rpc'"),
            ParseError::RequiresDatadir(flag) => write!(f, "'{flag}' requires '--datadir'"),
            ParseError::Config(error) => write!(f, "{error}"),
            ParseError::ConfigIo { path, message } => {
                write!(f, "config: {}: {message}", path.display())
            }
        }
    }
}

fn take_value<'a>(
    flag: &'static str,
    inline: Option<&'a std::ffi::OsStr>,
    args: &'a [std::ffi::OsString],
    index: &mut usize,
) -> Result<&'a std::ffi::OsStr, ParseError> {
    if let Some(value) = inline {
        return Ok(value);
    }
    let Some(value) = args.get(*index) else {
        return Err(ParseError::MissingValue(flag));
    };
    *index += 1;
    Ok(value.as_os_str())
}

fn parse_path(
    flag: &'static str,
    value: &std::ffi::OsStr,
) -> Result<std::path::PathBuf, ParseError> {
    if value.is_empty() {
        return Err(ParseError::EmptyPath(flag));
    }
    Ok(std::path::PathBuf::from(value))
}

fn parse_bind_address(
    flag: &'static str,
    value: &std::ffi::OsStr,
) -> Result<std::net::SocketAddr, ParseError> {
    value
        .to_str()
        .and_then(bind_address)
        .ok_or_else(|| ParseError::InvalidAddress {
            flag,
            value: value.to_string_lossy().into_owned(),
        })
}

fn parse_nursery_bytes(value: &std::ffi::OsStr) -> Result<std::num::NonZeroUsize, ParseError> {
    let invalid = || ParseError::InvalidNurseryBytes(value.to_string_lossy().into_owned());
    let text = value.to_str().ok_or_else(invalid)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse().map_err(|_| invalid())
}

fn parse_script_threads(
    value: &std::ffi::OsStr,
) -> Result<elo::script_pool::ScriptThreads, ParseError> {
    let invalid = || ParseError::InvalidScriptThreads(value.to_string_lossy().into_owned());
    let count: usize = value
        .to_str()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    elo::script_pool::ScriptThreads::new(count).ok_or_else(invalid)
}

fn parse_assume_valid(
    value: &std::ffi::OsStr,
) -> Result<elo::chainparams::AssumeValid, ParseError> {
    value
        .to_str()
        .and_then(elo::chainparams::AssumeValid::parse)
        .ok_or_else(|| ParseError::InvalidAssumeValid(value.to_string_lossy().into_owned()))
}

fn parse(args: &[std::ffi::OsString]) -> Result<CliAction, ParseError> {
    use std::os::unix::ffi::OsStrExt;

    let mut conf = None;
    let mut datadir = None;
    let mut blockfilterindex = false;
    let mut txindex = false;
    let mut nursery_bytes: Option<std::num::NonZeroUsize> = None;
    let mut metrics = None;
    let mut rpc_address = None;
    let mut rpc_cookie = None;
    let mut assume_valid = None;
    let mut force_v1 = false;
    let mut script_threads = None;
    let mut asmap = None;
    let mut positionals: Vec<&std::ffi::OsStr> = Vec::new();
    let mut after_double_dash = false;
    let mut index = 0;

    while index < args.len() {
        let arg = args[index].as_os_str();
        index += 1;
        if after_double_dash {
            positionals.push(arg);
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        let bytes = arg.as_bytes();
        match bytes {
            b"-h" => return Ok(CliAction::Help),
            b"-V" => return Ok(CliAction::Version),
            [b'-', b'-', ..] => {
                let (name, inline) = match bytes.iter().position(|&byte| byte == b'=') {
                    Some(eq) => (
                        &bytes[..eq],
                        Some(std::ffi::OsStr::from_bytes(&bytes[eq + 1..])),
                    ),
                    None => (bytes, None),
                };
                match name {
                    b"--help" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--help"));
                        }
                        return Ok(CliAction::Help);
                    }
                    b"--version" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--version"));
                        }
                        return Ok(CliAction::Version);
                    }
                    b"--conf" => {
                        if conf.is_some() {
                            return Err(ParseError::DuplicateFlag("--conf"));
                        }
                        let value = take_value("--conf", inline, args, &mut index)?;
                        conf = Some(parse_path("--conf", value)?);
                    }
                    b"--datadir" => {
                        if datadir.is_some() {
                            return Err(ParseError::DuplicateFlag("--datadir"));
                        }
                        let value = take_value("--datadir", inline, args, &mut index)?;
                        datadir = Some(parse_path("--datadir", value)?);
                    }
                    b"--blockfilterindex" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--blockfilterindex"));
                        }
                        if blockfilterindex {
                            return Err(ParseError::DuplicateFlag("--blockfilterindex"));
                        }
                        blockfilterindex = true;
                    }
                    b"--txindex" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--txindex"));
                        }
                        if txindex {
                            return Err(ParseError::DuplicateFlag("--txindex"));
                        }
                        txindex = true;
                    }
                    b"--nursery-bytes" => {
                        if nursery_bytes.is_some() {
                            return Err(ParseError::DuplicateFlag("--nursery-bytes"));
                        }
                        let value = take_value("--nursery-bytes", inline, args, &mut index)?;
                        nursery_bytes = Some(parse_nursery_bytes(value)?);
                    }
                    b"--metrics" => {
                        if metrics.is_some() {
                            return Err(ParseError::DuplicateFlag("--metrics"));
                        }
                        let value = take_value("--metrics", inline, args, &mut index)?;
                        metrics = Some(parse_bind_address("--metrics", value)?);
                    }
                    b"--rpc" => {
                        if rpc_address.is_some() {
                            return Err(ParseError::DuplicateFlag("--rpc"));
                        }
                        let value = take_value("--rpc", inline, args, &mut index)?;
                        rpc_address = Some(parse_bind_address("--rpc", value)?);
                    }
                    b"--rpc-cookie" => {
                        if rpc_cookie.is_some() {
                            return Err(ParseError::DuplicateFlag("--rpc-cookie"));
                        }
                        let value = take_value("--rpc-cookie", inline, args, &mut index)?;
                        rpc_cookie = Some(parse_path("--rpc-cookie", value)?);
                    }
                    b"--assumevalid" => {
                        if assume_valid.is_some() {
                            return Err(ParseError::DuplicateFlag("--assumevalid"));
                        }
                        let value = take_value("--assumevalid", inline, args, &mut index)?;
                        assume_valid = Some(parse_assume_valid(value)?);
                    }
                    b"--v1" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--v1"));
                        }
                        if force_v1 {
                            return Err(ParseError::DuplicateFlag("--v1"));
                        }
                        force_v1 = true;
                    }
                    b"--script-threads" => {
                        if script_threads.is_some() {
                            return Err(ParseError::DuplicateFlag("--script-threads"));
                        }
                        let value = take_value("--script-threads", inline, args, &mut index)?;
                        script_threads = Some(parse_script_threads(value)?);
                    }
                    b"--asmap" => match asmap {
                        Some(AsmapOption::File(_)) => {
                            return Err(ParseError::DuplicateFlag("--asmap"));
                        }
                        Some(AsmapOption::Disabled) => {
                            return Err(ParseError::ConflictingFlags("--asmap", "--no-asmap"));
                        }
                        Some(AsmapOption::Embedded) | None => {
                            let value = take_value("--asmap", inline, args, &mut index)?;
                            asmap = Some(AsmapOption::File(parse_path("--asmap", value)?));
                        }
                    },
                    b"--no-asmap" => {
                        if inline.is_some() {
                            return Err(ParseError::UnexpectedValue("--no-asmap"));
                        }
                        match asmap {
                            Some(AsmapOption::Disabled) => {
                                return Err(ParseError::DuplicateFlag("--no-asmap"));
                            }
                            Some(AsmapOption::File(_)) => {
                                return Err(ParseError::ConflictingFlags("--asmap", "--no-asmap"));
                            }
                            Some(AsmapOption::Embedded) | None => {
                                asmap = Some(AsmapOption::Disabled);
                            }
                        }
                    }
                    _ => {
                        return Err(ParseError::UnknownFlag(arg.to_string_lossy().into_owned()));
                    }
                }
            }
            [b'-', _, ..] => {
                return Err(ParseError::UnknownFlag(arg.to_string_lossy().into_owned()));
            }
            _ => {
                positionals.push(arg);
            }
        }
    }

    let (network, peer) = match positionals.as_slice() {
        [] => return Err(ParseError::MissingNetwork),
        [network] => (*network, None),
        [network, peer] => (*network, Some(*peer)),
        [_, _, extra, ..] => {
            return Err(ParseError::UnexpectedPositional(
                extra.to_string_lossy().into_owned(),
            ));
        }
    };
    let network = match network.to_str() {
        Some("mainnet") => elo::chainparams::Network::Mainnet,
        Some("testnet4") => elo::chainparams::Network::Testnet4,
        Some("signet") => elo::chainparams::Network::Signet,
        Some("regtest") => elo::chainparams::Network::Regtest,
        _ => {
            return Err(ParseError::UnknownNetwork(
                network.to_string_lossy().into_owned(),
            ));
        }
    };
    let loaded = match (&conf, &datadir) {
        (Some(path), _) => Some(elo::config::load_required(path)),
        (None, Some(dir)) => {
            let path = dir.join(elo::config::DEFAULT_FILE_NAME);
            match elo::config::load_optional(&path) {
                Ok(Some(config)) => Some(Ok(config)),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            }
        }
        (None, None) => None,
    };
    let config_section = match loaded {
        Some(Ok(config)) => config.for_network(network),
        Some(Err(elo::config::LoadError::Io { path, message })) => {
            return Err(ParseError::ConfigIo { path, message });
        }
        Some(Err(elo::config::LoadError::Parse(error))) => {
            return Err(ParseError::Config(error));
        }
        None => elo::config::Section::default(),
    };
    let datadir = match (datadir, config_section.datadir) {
        (Some(path), _) => Some(path),
        (None, Some(value)) => Some(parse_path("--datadir", std::ffi::OsStr::new(&value))?),
        (None, None) => None,
    };
    let blockfilterindex = blockfilterindex || config_section.blockfilterindex.unwrap_or(false);
    let txindex = txindex || config_section.txindex.unwrap_or(false);
    let nursery_bytes = match (nursery_bytes, config_section.nursery_bytes) {
        (Some(bytes), _) => Some(bytes),
        (None, Some(value)) => Some(parse_nursery_bytes(std::ffi::OsStr::new(&value))?),
        (None, None) => None,
    };
    let metrics = match (metrics, config_section.metrics) {
        (Some(address), _) => Some(address),
        (None, Some(value)) => Some(parse_bind_address(
            "--metrics",
            std::ffi::OsStr::new(&value),
        )?),
        (None, None) => None,
    };
    let rpc_address = match (rpc_address, config_section.rpc) {
        (Some(address), _) => Some(address),
        (None, Some(value)) => Some(parse_bind_address("--rpc", std::ffi::OsStr::new(&value))?),
        (None, None) => None,
    };
    let rpc_cookie = match (rpc_cookie, config_section.rpc_cookie) {
        (Some(path), _) => Some(path),
        (None, Some(value)) => Some(parse_path("--rpc-cookie", std::ffi::OsStr::new(&value))?),
        (None, None) => None,
    };
    let assume_valid = match (assume_valid, config_section.assumevalid) {
        (Some(value), _) => Some(value),
        (None, Some(value)) => Some(parse_assume_valid(std::ffi::OsStr::new(&value))?),
        (None, None) => None,
    };
    let force_v1 = force_v1 || config_section.v1.unwrap_or(false);
    let script_threads = match (script_threads, config_section.script_threads) {
        (Some(threads), _) => Some(threads),
        (None, Some(value)) => Some(parse_script_threads(std::ffi::OsStr::new(&value))?),
        (None, None) => None,
    };
    let asmap = match (asmap, config_section.asmap) {
        (Some(option), _) => Some(option),
        (None, Some(elo::config::AsmapConfig::Embedded)) => Some(AsmapOption::Embedded),
        (None, Some(elo::config::AsmapConfig::Disabled)) => Some(AsmapOption::Disabled),
        (None, Some(elo::config::AsmapConfig::File(value))) => Some(AsmapOption::File(parse_path(
            "--asmap",
            std::ffi::OsStr::new(&value),
        )?)),
        (None, None) => None,
    };
    let assume_valid = assume_valid.unwrap_or_else(|| network.default_assume_valid());
    let storage = match (datadir, blockfilterindex, txindex, nursery_bytes) {
        (Some(datadir), blockfilterindex, txindex, budget) => Some(StorageOptions {
            datadir,
            blockfilterindex,
            txindex,
            nursery_bytes: budget.unwrap_or(elo::chain::DEFAULT_NURSERY_BYTES_BUDGET),
        }),
        (None, true, _, _) => return Err(ParseError::RequiresDatadir("--blockfilterindex")),
        (None, false, true, _) => return Err(ParseError::RequiresDatadir("--txindex")),
        (None, false, false, Some(_)) => {
            return Err(ParseError::RequiresDatadir("--nursery-bytes"));
        }
        (None, false, false, None) => None,
    };
    let rpc = match (rpc_address, rpc_cookie) {
        (Some(address), Some(cookie)) => Some(RpcOptions { address, cookie }),
        (Some(address), None) => {
            let Some(storage) = storage.as_ref() else {
                return Err(ParseError::RpcRequiresDatadirOrCookie);
            };
            Some(RpcOptions {
                address,
                cookie: network.cookie_path(&storage.datadir),
            })
        }
        (None, Some(_)) => return Err(ParseError::RpcCookieRequiresRpc),
        (None, None) => None,
    };
    let source = match peer {
        Some(peer) => {
            let destination = peer
                .to_str()
                .and_then(|text| destination(text, network))
                .ok_or_else(|| ParseError::InvalidPeer(peer.to_string_lossy().into_owned()))?;
            elo::net::Source::Destination(destination)
        }
        None => {
            let Some(seeds) = elo::net::Seeds::new(network) else {
                return Err(ParseError::MissingRegtestPeer);
            };
            elo::net::Source::Seeds(seeds)
        }
    };
    let transport = if force_v1 {
        elo::net::Transport::V1Only
    } else {
        elo::net::Transport::V2FallbackV1
    };
    let asmap = asmap.unwrap_or(AsmapOption::Embedded);
    Ok(CliAction::Run(Box::new(Options {
        network,
        source,
        transport,
        storage,
        metrics,
        rpc,
        assume_valid,
        script_threads: script_threads
            .unwrap_or_else(elo::script_pool::ScriptThreads::default_count),
        asmap,
    })))
}

fn bind_address(text: &str) -> Option<std::net::SocketAddr> {
    if let Ok(port) = text.parse() {
        return Some(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            port,
        )));
    }
    text.parse().ok()
}

fn destination(peer: &str, network: elo::chainparams::Network) -> Option<elo::net::Destination> {
    let destination = if let Some(address) = address(peer, network.default_port()) {
        elo::net::Destination::Address(elo::net::PeerAddress::new(address)?)
    } else {
        let (host, port) = match peer.split_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (peer, network.default_port()),
        };
        elo::net::Destination::Name {
            name: elo::net::Name::new(host)?,
            port,
        }
    };
    Some(destination)
}

fn address(peer: &str, default_port: std::num::NonZeroU16) -> Option<std::net::SocketAddr> {
    if let Ok(address) = peer.parse() {
        return Some(address);
    }
    let ip = match peer.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) {
        Some(ip) => std::net::IpAddr::V6(ip.parse().ok()?),
        None => std::net::IpAddr::V4(peer.parse().ok()?),
    };
    Some(std::net::SocketAddr::from((ip, default_port.get())))
}

#[cfg(test)]
mod tests {
    fn parse_result(args: &[&str]) -> Result<super::CliAction, super::ParseError> {
        let args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
        super::parse(&args)
    }

    fn parse_options(args: &[&str]) -> Result<super::Options, super::ParseError> {
        match parse_result(args)? {
            super::CliAction::Run(options) => Ok(*options),
            other => panic!("expected Run action for {args:?}, got {other:?}"),
        }
    }

    fn parse(
        args: &[&str],
    ) -> Result<(elo::chainparams::Network, elo::net::Source), super::ParseError> {
        let options = parse_options(args)?;
        assert_eq!(
            options.transport,
            elo::net::Transport::V2FallbackV1,
            "{args:?}"
        );
        assert_eq!(options.storage, None, "{args:?}");
        assert_eq!(options.metrics, None, "{args:?}");
        assert_eq!(options.rpc, None, "{args:?}");
        assert_eq!(
            options.assume_valid,
            options.network.default_assume_valid(),
            "{args:?}"
        );
        assert_eq!(options.asmap, super::AsmapOption::Embedded, "{args:?}");
        Ok((options.network, options.source))
    }

    #[test]
    fn a_fault_of_this_host_ends_elo_and_a_failed_connect_or_lookup_retries() {
        let explicit = elo::net::Source::Destination(elo::net::Destination::Address(
            elo::net::PeerAddress::new(std::net::SocketAddr::from(([127, 0, 0, 1], 18444)))
                .unwrap(),
        ));
        let seeds = elo::net::Source::Seeds(
            elo::net::Seeds::new(elo::chainparams::Network::Mainnet).unwrap(),
        );
        for (end, retries_explicit, retries_seeds) in [
            (
                super::End::Handshake(elo::net::HandshakeError::Salt(std::io::Error::other(
                    "salt",
                ))),
                false,
                false,
            ),
            (
                super::End::Handshake(elo::net::HandshakeError::Entropy(std::io::Error::other(
                    "entropy",
                ))),
                false,
                false,
            ),
            (
                super::End::Handshake(elo::net::HandshakeError::Connect {
                    address: std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
                    addresses_count: 1,
                    error: elo::net::ConnectError::Timeout,
                }),
                true,
                true,
            ),
            (
                super::End::Handshake(elo::net::HandshakeError::Lookup(
                    elo::net::LookupError::Timeout {
                        host: String::from("localhost"),
                    },
                )),
                true,
                true,
            ),
            (
                super::End::Handshake(elo::net::HandshakeError::Transport(
                    elo::net::TransportError::WrongMagic {
                        expected: elo::chainparams::Network::Regtest,
                        found: [0, 0, 0, 0],
                    },
                )),
                false,
                true,
            ),
            (
                super::End::Handshake(elo::net::HandshakeError::NetProcessing(
                    elo::net::PeerHandshakeError::Obsolete(70015),
                )),
                false,
                true,
            ),
            (
                super::End::Handshake(elo::net::HandshakeError::NetProcessing(
                    elo::net::PeerHandshakeError::SelfConnection,
                )),
                true,
                true,
            ),
            (
                super::End::Handshake(elo::net::HandshakeError::Transport(
                    elo::net::TransportError::BadChecksum,
                )),
                true,
                true,
            ),
            (
                super::End::Handshake(elo::net::HandshakeError::NetProcessing(
                    elo::net::PeerHandshakeError::TooManyMessages,
                )),
                true,
                true,
            ),
        ] {
            assert_eq!(end.retries(&explicit), retries_explicit, "{end} explicit");
            assert_eq!(end.retries(&seeds), retries_seeds, "{end} seeds");
        }
    }

    #[test]
    fn reconnect_backoff_doubles_to_cap_and_resets_after_handshake() {
        let handshake = super::End::Handshake(elo::net::HandshakeError::Closed);
        let run = super::End::Run(elo::net::RunError::Closed);
        let mut backoff = super::ReconnectBackoff::new();
        for expected_secs in [5, 10, 20, 40, 60, 60] {
            assert_eq!(
                backoff.wait_after(&handshake),
                std::time::Duration::from_secs(expected_secs)
            );
        }
        for (end, expected_secs) in [(&run, 5), (&handshake, 10), (&handshake, 20), (&run, 5)] {
            assert_eq!(
                backoff.wait_after(end),
                std::time::Duration::from_secs(expected_secs)
            );
        }
    }

    #[test]
    fn a_fault_of_this_host_exits_with_1() {
        let code = super::exit(&"a test of the exit code");
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
    }

    #[test]
    fn each_network_has_a_name_and_a_default_port() {
        for (name, network, port) in [
            ("mainnet", elo::chainparams::Network::Mainnet, 8333),
            ("testnet4", elo::chainparams::Network::Testnet4, 48333),
            ("signet", elo::chainparams::Network::Signet, 38333),
            ("regtest", elo::chainparams::Network::Regtest, 18444),
        ] {
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let destination =
                elo::net::Destination::Address(elo::net::PeerAddress::new(address).unwrap());
            assert_eq!(
                parse(&[name, "127.0.0.1"]),
                Ok((network, elo::net::Source::Destination(destination))),
                "{name}"
            );
            let destination = elo::net::Destination::Name {
                name: elo::net::Name::new("localhost").unwrap(),
                port: std::num::NonZeroU16::new(port).unwrap(),
            };
            assert_eq!(
                parse(&[name, "localhost"]),
                Ok((network, elo::net::Source::Destination(destination))),
                "{name}"
            );
        }
    }

    #[test]
    fn peer_is_an_ip_literal_or_a_name_with_an_optional_port() {
        let localhost_v6 = std::net::Ipv6Addr::LOCALHOST;
        let address = |address| {
            let address = elo::net::PeerAddress::new(address).unwrap();
            Some(elo::net::Destination::Address(address))
        };
        let name = |host: &str, port| {
            Some(elo::net::Destination::Name {
                name: elo::net::Name::new(host).unwrap(),
                port: std::num::NonZeroU16::new(port).unwrap(),
            })
        };
        let label = "a".repeat(63);
        let long = [label.as_str(); 4].join(".");
        let longest = &long[..253];
        for (peer, expected) in [
            (
                "127.0.0.1:1",
                address(std::net::SocketAddr::from(([127, 0, 0, 1], 1))),
            ),
            (
                "[::1]",
                address(std::net::SocketAddr::from((localhost_v6, 18444))),
            ),
            (
                "[::1]:1",
                address(std::net::SocketAddr::from((localhost_v6, 1))),
            ),
            ("::1:8333", None),
            ("127.0.0.1:0", None),
            ("0.0.0.0", None),
            ("[::]", None),
            ("[::ffff:0.0.0.0]", None),
            ("[localhost]", None),
            ("localhost", name("localhost", 18444)),
            ("localhost:1", name("localhost", 1)),
            ("seed-1.example.org", name("seed-1.example.org", 18444)),
            ("x9.Seed.example", name("x9.Seed.example", 18444)),
            ("1a", name("1a", 18444)),
            (longest, name(longest, 18444)),
            (&long[..254], None),
            (&format!("{label}a"), None),
            ("localhost:0", None),
            ("localhost:65536", None),
            ("localhost:", None),
            ("localhost.", name("localhost.", 18444)),
            ("localhost..", None),
            (".", None),
            (&format!("{longest}."), name(&format!("{longest}."), 18444)),
            (".localhost", None),
            ("local..host", None),
            ("-localhost", None),
            ("localhost-", None),
            ("local_host", None),
            ("local host", None),
            ("127.1", None),
            ("999.0.0.1", None),
            ("0x7f000001", None),
            ("0X7F000001", None),
            ("127.0x1", None),
            ("0x0", None),
            ("0x7f000001.", None),
            ("0x7g", name("0x7g", 18444)),
            ("0x7f.example", name("0x7f.example", 18444)),
            ("", None),
        ] {
            let parsed = parse(&["regtest", "--", peer]).map(|(_, source)| source);
            let expected_result = expected
                .map(elo::net::Source::Destination)
                .ok_or_else(|| super::ParseError::InvalidPeer(peer.to_string()));
            assert_eq!(parsed, expected_result, "{peer}");
            if !peer.starts_with('-') {
                assert_eq!(
                    parse(&["regtest", peer]).map(|(_, source)| source),
                    expected_result,
                    "{peer}"
                );
            } else {
                assert_eq!(
                    parse(&["regtest", peer]),
                    Err(super::ParseError::UnknownFlag(peer.to_string())),
                    "{peer}"
                );
            }
        }
    }

    #[test]
    fn metrics_flag_takes_a_port_on_localhost_or_an_address_anywhere() {
        let localhost = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
        for (address, expected) in [
            ("9332", Some(localhost(9332))),
            ("0", Some(localhost(0))),
            ("127.0.0.1:9332", Some(localhost(9332))),
            (
                "0.0.0.0:9332",
                Some(std::net::SocketAddr::from(([0, 0, 0, 0], 9332))),
            ),
            (
                "[::1]:9332",
                Some(std::net::SocketAddr::from((
                    std::net::Ipv6Addr::LOCALHOST,
                    9332,
                ))),
            ),
            ("65536", None),
            ("-1", None),
            ("127.0.0.1", None),
            ("localhost:9332", None),
            (":9332", None),
            ("", None),
        ] {
            let expected_result =
                expected
                    .map(Some)
                    .ok_or_else(|| super::ParseError::InvalidAddress {
                        flag: "--metrics",
                        value: address.to_string(),
                    });
            let options = parse_options(&["--metrics", address, "regtest", "127.0.0.1"]);
            assert_eq!(
                options.map(|options| options.metrics),
                expected_result,
                "{address}"
            );
            let inline_flag = format!("--metrics={address}");
            let inline_options = parse_options(&[&inline_flag, "regtest", "127.0.0.1"]);
            assert_eq!(
                inline_options.map(|options| options.metrics),
                expected_result,
                "{inline_flag}"
            );
        }
        let options = parse_options(&["--metrics", "9332", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(options.network, elo::chainparams::Network::Regtest);
        assert_eq!(
            options.source,
            elo::net::Source::Destination(elo::net::Destination::Address(
                elo::net::PeerAddress::new(localhost(18444)).unwrap()
            ))
        );
        assert_eq!(
            parse_options(&["regtest", "127.0.0.1", "--metrics", "9332"]).unwrap(),
            options
        );
        assert_eq!(
            parse_options(&["regtest", "--metrics=9332", "127.0.0.1"]).unwrap(),
            options
        );
        assert_eq!(
            parse_options(&["--metrics"]),
            Err(super::ParseError::MissingValue("--metrics"))
        );
        assert_eq!(
            parse_options(&["--metrics", "9332"]),
            Err(super::ParseError::MissingNetwork)
        );
        assert_eq!(
            parse_options(&["--metric", "9332", "regtest", "127.0.0.1"]),
            Err(super::ParseError::UnknownFlag(String::from("--metric")))
        );
        assert_eq!(
            parse_options(&[
                "--metrics",
                "9332",
                "--metrics",
                "9333",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--metrics"))
        );
    }

    #[test]
    fn datadir_flag_works_alone_or_with_metrics_in_any_position() {
        let localhost = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let options =
            parse_options(&["--datadir", "/var/lib/elo", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(
            options.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/var/lib/elo"),
                blockfilterindex: false,
                txindex: false,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );
        assert_eq!(options.metrics, None);
        assert_eq!(options.network, elo::chainparams::Network::Regtest);
        assert_eq!(
            parse_options(&["--datadir=/var/lib/elo", "regtest", "127.0.0.1"]).unwrap(),
            options
        );
        assert_eq!(
            parse_options(&["regtest", "127.0.0.1", "--datadir", "/var/lib/elo"]).unwrap(),
            options
        );
        assert_eq!(
            parse_options(&["regtest", "--datadir=/var/lib/elo", "127.0.0.1"]).unwrap(),
            options
        );

        let first = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--metrics",
            "9332",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        let second = parse_options(&[
            "--metrics",
            "9332",
            "--datadir",
            "/tmp/elo",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: false,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );
        assert_eq!(first.metrics, Some(localhost(9332)));

        assert_eq!(
            parse_options(&["--datadir"]),
            Err(super::ParseError::MissingValue("--datadir"))
        );
        assert_eq!(
            parse_options(&["--datadir", ""]),
            Err(super::ParseError::EmptyPath("--datadir"))
        );
        assert_eq!(
            parse_options(&["--datadir=", "regtest", "127.0.0.1"]),
            Err(super::ParseError::EmptyPath("--datadir"))
        );
        assert_eq!(
            parse_options(&["--datadir", "", "regtest", "127.0.0.1"]),
            Err(super::ParseError::EmptyPath("--datadir"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/a",
                "--datadir",
                "/tmp/b",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--datadir"))
        );
    }

    #[test]
    fn no_peer_is_the_seeds_of_the_network() {
        for (name, network) in [
            ("mainnet", elo::chainparams::Network::Mainnet),
            ("testnet4", elo::chainparams::Network::Testnet4),
            ("signet", elo::chainparams::Network::Signet),
        ] {
            let seeds = elo::net::Seeds::new(network).unwrap();
            assert_eq!(
                parse(&[name]),
                Ok((network, elo::net::Source::Seeds(seeds))),
                "{name}"
            );
        }
    }

    #[test]
    fn usage_is_a_network_name_and_a_peer_and_regtest_needs_the_peer() {
        assert_eq!(parse(&[]), Err(super::ParseError::MissingNetwork));
        assert_eq!(
            parse(&["regtest"]),
            Err(super::ParseError::MissingRegtestPeer)
        );
        assert_eq!(
            parse(&["testnet3"]),
            Err(super::ParseError::UnknownNetwork(String::from("testnet3")))
        );
        assert_eq!(
            parse(&["testnet3", "127.0.0.1"]),
            Err(super::ParseError::UnknownNetwork(String::from("testnet3")))
        );
        assert_eq!(
            parse(&["regtest", "127.0.0.1", "127.0.0.1"]),
            Err(super::ParseError::UnexpectedPositional(String::from(
                "127.0.0.1"
            )))
        );
    }

    #[test]
    fn rpc_flag_binds_localhost_by_default_and_requires_datadir_or_cookie_path() {
        let localhost = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));

        let with_datadir = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--rpc",
            "18443",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            with_datadir.rpc,
            Some(super::RpcOptions {
                address: localhost(18443),
                cookie: std::path::PathBuf::from("/tmp/elo/regtest/.cookie"),
            })
        );
        assert_eq!(
            parse_options(&["regtest", "127.0.0.1", "--datadir=/tmp/elo", "--rpc=18443",]).unwrap(),
            with_datadir
        );

        let mainnet_with_datadir =
            parse_options(&["--rpc", "8332", "--datadir", "/tmp/elo", "mainnet"]).unwrap();
        assert_eq!(
            mainnet_with_datadir.rpc,
            Some(super::RpcOptions {
                address: localhost(8332),
                cookie: std::path::PathBuf::from("/tmp/elo/.cookie"),
            })
        );

        let with_cookie = parse_options(&[
            "--rpc",
            "[::1]:18443",
            "--rpc-cookie",
            "/tmp/custom.cookie",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            with_cookie.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 18443)),
                cookie: std::path::PathBuf::from("/tmp/custom.cookie"),
            })
        );
        assert_eq!(
            parse_options(&[
                "regtest",
                "--rpc=[::1]:18443",
                "127.0.0.1",
                "--rpc-cookie=/tmp/custom.cookie",
            ])
            .unwrap(),
            with_cookie
        );

        let override_cookie = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--metrics",
            "9332",
            "--rpc",
            "18443",
            "--rpc-cookie",
            "/tmp/override.cookie",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(override_cookie.metrics, Some(localhost(9332)));
        assert_eq!(
            override_cookie.rpc,
            Some(super::RpcOptions {
                address: localhost(18443),
                cookie: std::path::PathBuf::from("/tmp/override.cookie"),
            })
        );

        assert_eq!(
            parse_options(&["--rpc", "18443", "regtest", "127.0.0.1"]),
            Err(super::ParseError::RpcRequiresDatadirOrCookie)
        );
        assert_eq!(
            parse_options(&["--rpc", "18443", "--rpc-cookie", "", "regtest", "127.0.0.1"]),
            Err(super::ParseError::EmptyPath("--rpc-cookie"))
        );
        assert_eq!(
            parse_options(&["--rpc", "18443", "--rpc-cookie=", "regtest", "127.0.0.1"]),
            Err(super::ParseError::EmptyPath("--rpc-cookie"))
        );
        assert_eq!(
            parse_options(&["--rpc-cookie", "/tmp/c", "regtest", "127.0.0.1"]),
            Err(super::ParseError::RpcCookieRequiresRpc)
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--rpc",
                "18443",
                "--rpc",
                "18444",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--rpc"))
        );
        assert_eq!(
            parse_options(&[
                "--rpc",
                "18443",
                "--rpc-cookie",
                "/tmp/a",
                "--rpc-cookie",
                "/tmp/b",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--rpc-cookie"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--rpc",
                "notaport",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::InvalidAddress {
                flag: "--rpc",
                value: String::from("notaport"),
            })
        );
        assert_eq!(
            parse_options(&["--rpc"]),
            Err(super::ParseError::MissingValue("--rpc"))
        );
        assert_eq!(
            parse_options(&["--rpc-cookie"]),
            Err(super::ParseError::MissingValue("--rpc-cookie"))
        );
    }

    #[test]
    fn assumevalid_flag_overrides_network_default_and_accepts_zero_or_hash() {
        let hash_hex = "00000000000000000000ccebd6d74d9194d8dcdc1d177c478e094bfad51ba5ac";
        let flag = format!("--assumevalid={hash_hex}");
        let disabled = elo::chainparams::AssumeValid::parse("0").unwrap();
        let expected_hash = elo::chainparams::AssumeValid::parse(hash_hex).unwrap();

        let mainnet_zero = parse_options(&["--assumevalid=0", "mainnet"]).unwrap();
        assert_eq!(mainnet_zero.assume_valid, disabled);
        assert_eq!(
            parse_options(&["--assumevalid", "0", "mainnet"]).unwrap(),
            mainnet_zero
        );

        let regtest_hash = parse_options(&[&flag, "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(regtest_hash.assume_valid, expected_hash);
        assert_eq!(
            parse_options(&["--assumevalid", hash_hex, "regtest", "127.0.0.1"]).unwrap(),
            regtest_hash
        );
        assert_eq!(
            parse_options(&["regtest", "127.0.0.1", "--assumevalid=0"])
                .unwrap()
                .assume_valid,
            disabled
        );

        let all_six = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--nursery-bytes",
            "1048576",
            "--metrics",
            "9332",
            "--rpc",
            "18443",
            "--rpc-cookie",
            "/tmp/cookie",
            &flag,
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(all_six.assume_valid, expected_hash);
        assert_eq!(
            all_six.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: false,
                nursery_bytes: std::num::NonZeroUsize::new(1_048_576).unwrap(),
            })
        );

        assert_eq!(
            parse_options(&["--assumevalid"]),
            Err(super::ParseError::MissingValue("--assumevalid"))
        );
        assert_eq!(
            parse_options(&["--assumevalid=", "regtest", "127.0.0.1"]),
            Err(super::ParseError::InvalidAssumeValid(String::new()))
        );
        assert_eq!(
            parse_options(&["--assumevalid=xyz", "regtest", "127.0.0.1"]),
            Err(super::ParseError::InvalidAssumeValid(String::from("xyz")))
        );
        assert_eq!(
            parse_options(&["--assumevalid=0", "--assumevalid=0", "regtest", "127.0.0.1"]),
            Err(super::ParseError::DuplicateFlag("--assumevalid"))
        );
        assert_eq!(
            parse_options(&["--assumevalid=0"]),
            Err(super::ParseError::MissingNetwork)
        );
    }

    #[test]
    fn v1_flag_forces_v1_transport_and_combines_with_other_flags() {
        let forced = parse_options(&["--v1", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(forced.transport, elo::net::Transport::V1Only);
        assert_eq!(
            parse_options(&["regtest", "127.0.0.1", "--v1"]).unwrap(),
            forced
        );
        assert_eq!(
            parse_options(&["regtest", "--v1", "127.0.0.1"]).unwrap(),
            forced
        );

        let all_flags = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--nursery-bytes",
            "1048576",
            "--metrics",
            "9332",
            "--rpc",
            "18443",
            "--rpc-cookie",
            "/tmp/c",
            "--assumevalid=0",
            "--v1",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(all_flags.transport, elo::net::Transport::V1Only);
        assert_eq!(
            all_flags.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: false,
                nursery_bytes: std::num::NonZeroUsize::new(1_048_576).unwrap(),
            })
        );

        assert_eq!(
            parse_options(&["--v1"]),
            Err(super::ParseError::MissingNetwork)
        );
        assert_eq!(
            parse_options(&["--v1=1", "regtest", "127.0.0.1"]),
            Err(super::ParseError::UnexpectedValue("--v1"))
        );
        assert_eq!(
            parse_options(&["--v1", "--v1", "regtest", "127.0.0.1"]),
            Err(super::ParseError::DuplicateFlag("--v1"))
        );
    }

    #[test]
    fn script_threads_flag_sets_pool_size_and_rejects_bad_values() {
        let default_options = parse_options(&["regtest", "127.0.0.1"]).unwrap();
        assert_eq!(
            default_options.script_threads,
            elo::script_pool::ScriptThreads::default_count()
        );

        let max_text = elo::script_pool::SCRIPT_THREADS_MAX.to_string();
        let over_max_text = (elo::script_pool::SCRIPT_THREADS_MAX + 1).to_string();

        for (count_str, count) in [
            ("1", 1usize),
            ("4", 4),
            (max_text.as_str(), elo::script_pool::SCRIPT_THREADS_MAX),
        ] {
            let options =
                parse_options(&["--script-threads", count_str, "regtest", "127.0.0.1"]).unwrap();
            assert_eq!(
                options.script_threads,
                elo::script_pool::ScriptThreads::new(count).unwrap(),
                "{count_str}"
            );
            let inline = format!("--script-threads={count_str}");
            assert_eq!(
                parse_options(&["regtest", "127.0.0.1", &inline]).unwrap(),
                options
            );
        }

        let all_eight = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--nursery-bytes",
            "1048576",
            "--metrics",
            "9332",
            "--rpc",
            "18443",
            "--rpc-cookie",
            "/tmp/override.cookie",
            "--assumevalid=0",
            "--v1",
            "--script-threads",
            "4",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            all_eight.script_threads,
            elo::script_pool::ScriptThreads::new(4).unwrap()
        );
        assert_eq!(all_eight.transport, elo::net::Transport::V1Only);
        assert_eq!(
            all_eight.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: false,
                nursery_bytes: std::num::NonZeroUsize::new(1_048_576).unwrap(),
            })
        );

        assert_eq!(
            parse_options(&["--script-threads"]),
            Err(super::ParseError::MissingValue("--script-threads"))
        );
        for bad in ["", "0", over_max_text.as_str(), "-1", "abc"] {
            assert_eq!(
                parse_options(&["--script-threads", bad, "regtest", "127.0.0.1"]),
                Err(super::ParseError::InvalidScriptThreads(bad.to_string())),
                "{bad}"
            );
        }
        assert_eq!(
            parse_options(&[
                "--script-threads",
                "2",
                "--script-threads",
                "3",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--script-threads"))
        );
        assert_eq!(
            parse_options(&["regtest", "--script-threads", "2", "127.0.0.1"])
                .unwrap()
                .script_threads,
            elo::script_pool::ScriptThreads::new(2).unwrap()
        );
    }

    #[test]
    fn open_async_and_signal_stop_leave_datadir_valid_with_exit_code_zero() {
        let dir = std::env::temp_dir().join(format!("elo-open-async-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let network_dir = dir.join(elo::chainparams::Network::Regtest.dir_name());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let chain = elo::chain::Chain::open_async(
                elo::chainparams::Network::Regtest,
                network_dir.clone(),
                super::clock(),
                elo::chainparams::Network::Regtest.default_assume_valid(),
                elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                    .unwrap(),
            )
            .await
            .unwrap();
            let _metrics = elo::metrics::Metrics::new(&chain);
            drop(chain);
        });
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));

        let reopened = elo::chain::Chain::open(
            elo::chainparams::Network::Regtest,
            &network_dir,
            super::clock(),
            elo::chainparams::Network::Regtest.default_assume_valid(),
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        let _metrics = elo::metrics::Metrics::new(&reopened);
        drop(reopened);

        let code = super::stop(super::Signal::Terminate);
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::SUCCESS)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_async_failure_exits_with_failure_code() {
        let dir =
            std::env::temp_dir().join(format!("elo-storage-exit-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::write(&dir, b"not-a-directory").unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let open_error = runtime.block_on(async {
            elo::chain::Chain::open_async(
                elo::chainparams::Network::Regtest,
                dir.clone(),
                super::clock(),
                elo::chainparams::Network::Regtest.default_assume_valid(),
                elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                    .unwrap(),
            )
            .await
            .unwrap_err()
        });
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        let _ = std::fs::remove_file(&dir);

        let code = super::exit(&open_error);
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
    }

    #[test]
    fn blockfilterindex_flag_requires_datadir_and_combines_with_all_other_flags() {
        let first = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--blockfilterindex",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        let second = parse_options(&[
            "--blockfilterindex",
            "--datadir",
            "/tmp/elo",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: true,
                txindex: false,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );

        let all_eight = parse_options(&[
            "--blockfilterindex",
            "--datadir",
            "/tmp/elo",
            "--metrics",
            "9332",
            "--rpc",
            "18443",
            "--rpc-cookie",
            "/tmp/elo.cookie",
            "--assumevalid=0",
            "--v1",
            "--script-threads",
            "4",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            all_eight.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: true,
                txindex: false,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );
        assert!(all_eight.metrics.is_some());
        assert!(all_eight.rpc.is_some());
        assert_eq!(all_eight.transport, elo::net::Transport::V1Only);
        assert_eq!(
            all_eight.script_threads,
            elo::script_pool::ScriptThreads::new(4).unwrap()
        );

        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "regtest",
                "127.0.0.1",
                "--blockfilterindex",
            ])
            .unwrap(),
            first
        );

        assert_eq!(
            parse_options(&["--blockfilterindex", "regtest", "127.0.0.1"]),
            Err(super::ParseError::RequiresDatadir("--blockfilterindex"))
        );
        assert_eq!(
            parse_options(&["--blockfilterindex", "mainnet"]),
            Err(super::ParseError::RequiresDatadir("--blockfilterindex"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--blockfilterindex=true",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::UnexpectedValue("--blockfilterindex"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--blockfilterindex",
                "--blockfilterindex",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--blockfilterindex"))
        );
        assert_eq!(
            parse_options(&["--blockfilterindex"]),
            Err(super::ParseError::MissingNetwork)
        );
    }

    #[test]
    fn txindex_flag_requires_datadir_and_rejects_duplicates_or_values() {
        let first =
            parse_options(&["--datadir", "/tmp/elo", "--txindex", "regtest", "127.0.0.1"]).unwrap();
        let second =
            parse_options(&["--txindex", "--datadir", "/tmp/elo", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: true,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );
        let both = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--blockfilterindex",
            "--txindex",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            both.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: true,
                txindex: true,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );
        assert_eq!(
            parse_options(&["--txindex", "regtest", "127.0.0.1"]),
            Err(super::ParseError::RequiresDatadir("--txindex"))
        );
        assert_eq!(
            parse_options(&["--txindex", "mainnet"]),
            Err(super::ParseError::RequiresDatadir("--txindex"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--txindex=true",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::UnexpectedValue("--txindex"))
        );
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--txindex",
                "--txindex",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--txindex"))
        );
        assert_eq!(
            parse_options(&["--txindex"]),
            Err(super::ParseError::MissingNetwork)
        );
    }

    #[test]
    fn nursery_bytes_flag_sets_budget_and_rejects_invalid_values() {
        let default_opts =
            parse_options(&["--datadir", "/tmp/elo", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(
            default_opts.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: false,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );

        let custom = parse_options(&[
            "--nursery-bytes",
            "1048576",
            "--datadir",
            "/tmp/elo",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            custom.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: false,
                txindex: false,
                nursery_bytes: std::num::NonZeroUsize::new(1_048_576).unwrap(),
            })
        );

        let reordered = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--nursery-bytes=1048576",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(custom, reordered);
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "regtest",
                "127.0.0.1",
                "--nursery-bytes",
                "1048576",
            ])
            .unwrap(),
            custom
        );

        assert_eq!(
            parse_options(&["--nursery-bytes"]),
            Err(super::ParseError::MissingValue("--nursery-bytes"))
        );
        assert_eq!(
            parse_options(&["--nursery-bytes", "1024", "regtest", "127.0.0.1"]),
            Err(super::ParseError::RequiresDatadir("--nursery-bytes"))
        );
        for bad in ["", "0", "-1", "+1024", "64MiB"] {
            assert_eq!(
                parse_options(&[
                    "--datadir",
                    "/tmp/elo",
                    "--nursery-bytes",
                    bad,
                    "regtest",
                    "127.0.0.1",
                ]),
                Err(super::ParseError::InvalidNurseryBytes(bad.to_string())),
                "{bad}"
            );
        }
        assert_eq!(
            parse_options(&[
                "--datadir",
                "/tmp/elo",
                "--nursery-bytes",
                "1024",
                "--nursery-bytes",
                "2048",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--nursery-bytes"))
        );
    }

    #[test]
    fn asmap_and_no_asmap_flags_are_mutually_exclusive_and_combine_with_other_flags() {
        let embedded = parse_options(&["regtest", "127.0.0.1"]).unwrap();
        assert_eq!(embedded.asmap, super::AsmapOption::Embedded);

        let custom =
            parse_options(&["--asmap", "/var/lib/elo/map.dat", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(
            custom.asmap,
            super::AsmapOption::File(std::path::PathBuf::from("/var/lib/elo/map.dat"))
        );
        assert_eq!(
            parse_options(&["regtest", "127.0.0.1", "--asmap=/var/lib/elo/map.dat"]).unwrap(),
            custom
        );

        let disabled = parse_options(&["--no-asmap", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(disabled.asmap, super::AsmapOption::Disabled);
        assert_eq!(
            parse_options(&["regtest", "127.0.0.1", "--no-asmap"]).unwrap(),
            disabled
        );

        let all_nine = parse_options(&[
            "--datadir",
            "/tmp/elo",
            "--blockfilterindex",
            "--metrics",
            "9332",
            "--rpc",
            "18443",
            "--rpc-cookie",
            "/tmp/cookie",
            "--assumevalid=0",
            "--v1",
            "--script-threads",
            "4",
            "--asmap",
            "/tmp/ip_asn.dat",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            all_nine.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: true,
                txindex: false,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );
        assert_eq!(
            all_nine.asmap,
            super::AsmapOption::File(std::path::PathBuf::from("/tmp/ip_asn.dat"))
        );
        assert_eq!(all_nine.transport, elo::net::Transport::V1Only);
        assert_eq!(
            all_nine.script_threads,
            elo::script_pool::ScriptThreads::new(4).unwrap()
        );

        let all_nine_no_asmap = parse_options(&[
            "--no-asmap",
            "--datadir",
            "/tmp/elo",
            "--blockfilterindex",
            "--metrics",
            "9332",
            "--rpc",
            "18443",
            "--rpc-cookie",
            "/tmp/cookie",
            "--assumevalid=0",
            "--v1",
            "--script-threads",
            "4",
            "regtest",
            "127.0.0.1",
        ])
        .unwrap();
        assert_eq!(
            all_nine_no_asmap.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/tmp/elo"),
                blockfilterindex: true,
                txindex: false,
                nursery_bytes: elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            })
        );
        assert_eq!(all_nine_no_asmap.asmap, super::AsmapOption::Disabled);
        assert_eq!(all_nine_no_asmap.transport, elo::net::Transport::V1Only);
        assert_eq!(
            all_nine_no_asmap.script_threads,
            elo::script_pool::ScriptThreads::new(4).unwrap()
        );

        assert_eq!(
            parse_options(&["--asmap"]),
            Err(super::ParseError::MissingValue("--asmap"))
        );
        assert_eq!(
            parse_options(&["--asmap", ""]),
            Err(super::ParseError::EmptyPath("--asmap"))
        );
        assert_eq!(
            parse_options(&["--asmap=", "regtest", "127.0.0.1"]),
            Err(super::ParseError::EmptyPath("--asmap"))
        );
        assert_eq!(
            parse_options(&["--asmap", "", "regtest", "127.0.0.1"]),
            Err(super::ParseError::EmptyPath("--asmap"))
        );
        assert_eq!(
            parse_options(&["--asmap", "regtest"]),
            Err(super::ParseError::MissingNetwork)
        );
        assert_eq!(
            parse_options(&["--no-asmap"]),
            Err(super::ParseError::MissingNetwork)
        );
        assert_eq!(
            parse_options(&["--no-asmap=1", "regtest", "127.0.0.1"]),
            Err(super::ParseError::UnexpectedValue("--no-asmap"))
        );
        assert_eq!(
            parse_options(&[
                "--asmap",
                "/tmp/a",
                "--asmap",
                "/tmp/b",
                "regtest",
                "127.0.0.1",
            ]),
            Err(super::ParseError::DuplicateFlag("--asmap"))
        );
        assert_eq!(
            parse_options(&["--no-asmap", "--no-asmap", "regtest", "127.0.0.1"]),
            Err(super::ParseError::DuplicateFlag("--no-asmap"))
        );
        assert_eq!(
            parse_options(&["--asmap", "/tmp/a", "--no-asmap", "regtest", "127.0.0.1"]),
            Err(super::ParseError::ConflictingFlags("--asmap", "--no-asmap"))
        );
        assert_eq!(
            parse_options(&["--no-asmap", "--asmap", "/tmp/a", "regtest", "127.0.0.1"]),
            Err(super::ParseError::ConflictingFlags("--asmap", "--no-asmap"))
        );
    }

    #[test]
    fn help_version_double_dash_and_raw_unix_paths_are_handled() {
        use std::os::unix::ffi::OsStrExt;

        for args in [
            &["--help"][..],
            &["-h"],
            &["regtest", "--help"],
            &["--rpc", "18443", "-h"],
            &["regtest", "127.0.0.1", "--help"],
        ] {
            assert_eq!(parse_result(args), Ok(super::CliAction::Help), "{args:?}");
        }
        for args in [
            &["--version"][..],
            &["-V"],
            &["regtest", "--version"],
            &["--metrics", "9332", "-V"],
        ] {
            assert_eq!(
                parse_result(args),
                Ok(super::CliAction::Version),
                "{args:?}"
            );
        }

        assert_eq!(
            parse_result(&["--help=1"]),
            Err(super::ParseError::UnexpectedValue("--help"))
        );
        assert_eq!(
            parse_result(&["--version=1"]),
            Err(super::ParseError::UnexpectedValue("--version"))
        );
        assert_eq!(
            parse_result(&["-x", "regtest", "127.0.0.1"]),
            Err(super::ParseError::UnknownFlag(String::from("-x")))
        );
        assert_eq!(
            parse_result(&["--unknown=val", "regtest", "127.0.0.1"]),
            Err(super::ParseError::UnknownFlag(String::from(
                "--unknown=val"
            )))
        );
        assert_eq!(
            parse_result(&["-"]),
            Err(super::ParseError::UnknownNetwork(String::from("-")))
        );

        let after_dd = parse_options(&["--v1", "--", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(after_dd.transport, elo::net::Transport::V1Only);
        assert_eq!(after_dd.network, elo::chainparams::Network::Regtest);

        assert_eq!(
            parse_result(&["regtest", "--", "--help"]),
            Err(super::ParseError::InvalidPeer(String::from("--help")))
        );
        assert_eq!(
            parse_result(&["--", "--version"]),
            Err(super::ParseError::UnknownNetwork(String::from("--version")))
        );
        assert_eq!(
            parse_result(&["--", "--"]),
            Err(super::ParseError::UnknownNetwork(String::from("--")))
        );

        let datadir_is_help =
            parse_options(&["--datadir", "--help", "regtest", "127.0.0.1"]).unwrap();
        assert_eq!(
            datadir_is_help.storage.unwrap().datadir,
            std::path::PathBuf::from("--help")
        );

        let raw_datadir = std::ffi::OsStr::from_bytes(b"/tmp/elo-\xff/data");
        let raw_cookie = std::ffi::OsStr::from_bytes(b"/tmp/elo-\xfe/.cookie");
        let raw_asmap = std::ffi::OsStr::from_bytes(b"/tmp/elo-\xfd/asmap.dat");
        let space_args = vec![
            std::ffi::OsString::from("--datadir"),
            raw_datadir.to_os_string(),
            std::ffi::OsString::from("--rpc"),
            std::ffi::OsString::from("18443"),
            std::ffi::OsString::from("--rpc-cookie"),
            raw_cookie.to_os_string(),
            std::ffi::OsString::from("--asmap"),
            raw_asmap.to_os_string(),
            std::ffi::OsString::from("regtest"),
            std::ffi::OsString::from("127.0.0.1"),
        ];
        let inline_datadir = std::ffi::OsStr::from_bytes(b"--datadir=/tmp/elo-\xff/data");
        let inline_cookie = std::ffi::OsStr::from_bytes(b"--rpc-cookie=/tmp/elo-\xfe/.cookie");
        let inline_asmap = std::ffi::OsStr::from_bytes(b"--asmap=/tmp/elo-\xfd/asmap.dat");
        let inline_args = vec![
            inline_datadir.to_os_string(),
            std::ffi::OsString::from("--rpc=18443"),
            inline_cookie.to_os_string(),
            inline_asmap.to_os_string(),
            std::ffi::OsString::from("regtest"),
            std::ffi::OsString::from("127.0.0.1"),
        ];
        let space_parsed = super::parse(&space_args).unwrap();
        let inline_parsed = super::parse(&inline_args).unwrap();
        assert_eq!(space_parsed, inline_parsed);
        let super::CliAction::Run(raw_opts) = space_parsed else {
            panic!("expected Run");
        };
        assert_eq!(raw_opts.storage.unwrap().datadir.as_os_str(), raw_datadir);
        assert_eq!(raw_opts.rpc.unwrap().cookie.as_os_str(), raw_cookie);
        assert_eq!(
            raw_opts.asmap,
            super::AsmapOption::File(std::path::PathBuf::from(raw_asmap))
        );

        let non_utf8 = std::ffi::OsStr::from_bytes(b"\xff").to_os_string();
        let lossy = non_utf8.to_string_lossy().into_owned();
        assert_eq!(
            super::parse(&[
                std::ffi::OsString::from("--metrics"),
                non_utf8.clone(),
                std::ffi::OsString::from("regtest"),
                std::ffi::OsString::from("127.0.0.1"),
            ]),
            Err(super::ParseError::InvalidAddress {
                flag: "--metrics",
                value: lossy.clone(),
            })
        );
        assert_eq!(
            super::parse(&[
                std::ffi::OsString::from("--assumevalid"),
                non_utf8.clone(),
                std::ffi::OsString::from("regtest"),
                std::ffi::OsString::from("127.0.0.1"),
            ]),
            Err(super::ParseError::InvalidAssumeValid(lossy.clone()))
        );
        assert_eq!(
            super::parse(&[
                std::ffi::OsString::from("--nursery-bytes"),
                non_utf8.clone(),
                std::ffi::OsString::from("regtest"),
                std::ffi::OsString::from("127.0.0.1"),
            ]),
            Err(super::ParseError::InvalidNurseryBytes(lossy.clone()))
        );
        assert_eq!(
            super::parse(&[
                std::ffi::OsString::from("--script-threads"),
                non_utf8.clone(),
                std::ffi::OsString::from("regtest"),
                std::ffi::OsString::from("127.0.0.1"),
            ]),
            Err(super::ParseError::InvalidScriptThreads(lossy.clone()))
        );
        assert_eq!(
            super::parse(std::slice::from_ref(&non_utf8)),
            Err(super::ParseError::UnknownNetwork(lossy.clone()))
        );
        assert_eq!(
            super::parse(&[std::ffi::OsString::from("regtest"), non_utf8]),
            Err(super::ParseError::InvalidPeer(lossy))
        );
    }

    #[test]
    fn help_version_and_parse_error_messages_are_clear_and_complete() {
        assert_eq!(super::VERSION, format!("elo {}", env!("CARGO_PKG_VERSION")));
        for needle in [
            "<network>",
            "<peer>",
            "--datadir",
            "--blockfilterindex",
            "--txindex",
            "--nursery-bytes",
            "--metrics",
            "--rpc",
            "--rpc-cookie",
            "--assumevalid",
            "--v1",
            "--script-threads",
            "--asmap",
            "--no-asmap",
            "-h, --help",
            "-V, --version",
            "Exit codes:",
        ] {
            assert!(super::HELP.contains(needle), "missing {needle} in HELP");
        }
        assert!(super::USAGE.contains("<mainnet|testnet4|signet|regtest>"));

        let errors = [
            super::ParseError::UnknownFlag(String::from("--metric")),
            super::ParseError::UnexpectedValue("--v1"),
            super::ParseError::DuplicateFlag("--metrics"),
            super::ParseError::ConflictingFlags("--asmap", "--no-asmap"),
            super::ParseError::MissingValue("--datadir"),
            super::ParseError::EmptyPath("--datadir"),
            super::ParseError::InvalidAddress {
                flag: "--rpc",
                value: String::from("bad"),
            },
            super::ParseError::InvalidAssumeValid(String::from("xyz")),
            super::ParseError::InvalidNurseryBytes(String::from("0")),
            super::ParseError::InvalidScriptThreads(String::from("0")),
            super::ParseError::MissingNetwork,
            super::ParseError::UnknownNetwork(String::from("testnet3")),
            super::ParseError::UnexpectedPositional(String::from("extra")),
            super::ParseError::InvalidPeer(String::from("::1:8333")),
            super::ParseError::MissingRegtestPeer,
            super::ParseError::RpcRequiresDatadirOrCookie,
            super::ParseError::RpcCookieRequiresRpc,
            super::ParseError::RequiresDatadir("--blockfilterindex"),
        ];
        for error in errors {
            let rendered = error.to_string();
            assert!(!rendered.is_empty(), "{error:?}");
        }
    }

    #[test]
    fn load_asmap_loads_embedded_custom_file_or_disabled() {
        let (embedded, source) = super::load_asmap(&super::AsmapOption::Embedded)
            .unwrap()
            .unwrap();
        assert_eq!(embedded.byte_len(), 1_519_688);
        assert!(matches!(source, elo::logging::AsmapSource::Embedded));

        assert!(
            super::load_asmap(&super::AsmapOption::Disabled)
                .unwrap()
                .is_none()
        );

        let dir = std::env::temp_dir().join(format!("elo-main-asmap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("tiny.dat");
        std::fs::write(&file, [0x00, 0x00, 0x00]).unwrap();
        let file_option = super::AsmapOption::File(file.clone());
        let (loaded, source) = super::load_asmap(&file_option).unwrap().unwrap();
        assert_eq!(loaded.byte_len(), 3);
        assert!(matches!(source, elo::logging::AsmapSource::File(path) if path == file.as_path()));

        let missing = dir.join("missing.dat");
        assert!(super::load_asmap(&super::AsmapOption::File(missing)).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn anchors_live_in_the_network_dir_only_with_a_datadir_and_seeds() {
        let with_seeds = parse_options(&["--datadir", "/tmp/elo", "testnet4"]).unwrap();
        assert_eq!(
            super::anchors_dir(&with_seeds),
            Some(
                std::path::PathBuf::from("/tmp/elo")
                    .join(elo::chainparams::Network::Testnet4.dir_name())
            )
        );
        for args in [
            &["--datadir", "/tmp/elo", "testnet4", "127.0.0.1"][..],
            &["testnet4"],
            &["testnet4", "127.0.0.1"],
        ] {
            assert_eq!(
                super::anchors_dir(&parse_options(args).unwrap()),
                None,
                "{args:?}"
            );
        }
    }

    #[test]
    fn a_clean_stop_saves_the_connected_peer_for_the_next_start() {
        let dir = std::env::temp_dir().join(format!("elo-anchors-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let network = elo::chainparams::Network::Testnet4;
        let peer = std::net::SocketAddr::from(([198, 51, 100, 7], 48333));
        let connected = std::cell::Cell::new(Some(peer));

        super::save_anchors(None, network, &connected).unwrap();
        assert_eq!(elo::anchors::load(&dir, network).unwrap(), Vec::new());

        super::save_anchors(Some(&dir), network, &connected).unwrap();
        assert_eq!(
            elo::anchors::load(&dir, network).unwrap(),
            vec![elo::net::PeerAddress::new(peer).unwrap()]
        );

        super::save_anchors(Some(&dir), network, &std::cell::Cell::new(None)).unwrap();
        assert_eq!(elo::anchors::load(&dir, network).unwrap(), Vec::new());

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(super::save_anchors(Some(&dir), network, &connected).is_err());
    }

    #[test]
    fn the_node_dials_the_anchors_before_the_seeds() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let listener =
                tokio::net::TcpListener::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
                    .await
                    .unwrap();
            let anchor = elo::net::PeerAddress::new(listener.local_addr().unwrap()).unwrap();
            let network = elo::chainparams::Network::Testnet4;
            let mut chain = elo::chain::Chain::with_config(
                network,
                network.default_assume_valid(),
                elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                    .unwrap(),
            );
            let metrics = elo::metrics::Metrics::new(&chain);
            let peer = std::cell::RefCell::new(None);
            let connected = std::cell::Cell::new(None);
            let mut signals = super::Signals::new().unwrap();
            let source = elo::net::Source::Seeds(elo::net::Seeds::new(network).unwrap());
            let addrman = std::cell::RefCell::new(elo::addrman::AddrMan::new(
                [0x11; 32],
                network,
                elo::netgroup::NetGroupManager::disabled(),
            ));
            let node = super::node(
                &source,
                super::Anchors {
                    dial_first: vec![anchor].into_iter(),
                    connected: &connected,
                },
                super::AddressBook {
                    addrman: &addrman,
                    rng: elo::addrman::SystemAddrRng::from_seed(1),
                },
                elo::net::Transport::V1Only,
                &mut chain,
                &metrics,
                &peer,
                &mut signals,
            );
            let first = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                super::either(node, listener.accept()),
            )
            .await
            .unwrap();
            assert!(matches!(first, super::Either::Second(Ok(_))));
            assert_eq!(connected.get(), None);
        });
    }

    #[test]
    fn explicit_destination_wrong_magic_exits_immediately_with_failure() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let peer_thread = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = listener.accept().unwrap();
            let mut version_header = [0u8; 24];
            stream.read_exact(&mut version_header).unwrap();
            let payload_len = u32::from_le_bytes(version_header[16..20].try_into().unwrap());
            let mut version_payload = vec![0u8; usize::try_from(payload_len).unwrap()];
            stream.read_exact(&mut version_payload).unwrap();
            let mut wrong_header = [0u8; 24];
            wrong_header[..4].copy_from_slice(&[0xf9, 0xbe, 0xb4, 0xd9]);
            wrong_header[4..11].copy_from_slice(b"version");
            let _ = stream.write_all(&wrong_header);
        });

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let ended = runtime.block_on(async {
            let network = elo::chainparams::Network::Regtest;
            let mut chain = elo::chain::Chain::with_config(
                network,
                network.default_assume_valid(),
                elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                    .unwrap(),
            );
            let metrics = elo::metrics::Metrics::new(&chain);
            let peer = std::cell::RefCell::new(None);
            let connected = std::cell::Cell::new(None);
            let mut signals = super::Signals::new().unwrap();
            let source = elo::net::Source::Destination(elo::net::Destination::Address(
                elo::net::PeerAddress::new(peer_addr).unwrap(),
            ));
            let addrman = std::cell::RefCell::new(elo::addrman::AddrMan::new(
                [0x22; 32],
                network,
                elo::netgroup::NetGroupManager::disabled(),
            ));
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                super::node(
                    &source,
                    super::Anchors {
                        dial_first: Vec::new().into_iter(),
                        connected: &connected,
                    },
                    super::AddressBook {
                        addrman: &addrman,
                        rng: elo::addrman::SystemAddrRng::from_seed(2),
                    },
                    elo::net::Transport::V1Only,
                    &mut chain,
                    &metrics,
                    &peer,
                    &mut signals,
                ),
            )
            .await
            .unwrap()
        });
        peer_thread.join().unwrap();
        assert!(matches!(
            ended,
            super::NodeEnd::Exit(code) if format!("{code:?}") == format!("{:?}", std::process::ExitCode::FAILURE)
        ));
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "elo-main-config-test-{}-{}-{name}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn conf_loads_all_runtime_options_and_network_sections() {
        let dir = temp_dir("all-opts");
        let conf_path = dir.join("elo.toml");
        let hash = "0000000000000000000000000000000000000000000000000000000000000001";
        std::fs::write(
            &conf_path,
            format!(
                "\
datadir = \"/var/lib/elo\"
blockfilterindex = true
txindex = true
nursery-bytes = 1_048_576
metrics = 9090
rpc = \"127.0.0.1:8332\"
rpc-cookie = \"/run/elo/.cookie\"
assumevalid = \"{hash}\"
v1 = true
script-threads = 4
asmap = \"/etc/elo/asmap.dat\"

[testnet4]
datadir = \"/var/lib/elo-t4\"
blockfilterindex = false
txindex = false
v1 = false
no-asmap = true
assumevalid = 0
script-threads = 2

[regtest]
no-asmap = false
"
            ),
        )
        .unwrap();

        let conf_str = conf_path.to_str().unwrap();
        let main_opts = parse_options(&["--conf", conf_str, "mainnet"]).unwrap();
        assert_eq!(main_opts.network, elo::chainparams::Network::Mainnet);
        assert_eq!(main_opts.transport, elo::net::Transport::V1Only);
        assert_eq!(
            main_opts.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/var/lib/elo"),
                blockfilterindex: true,
                txindex: true,
                nursery_bytes: std::num::NonZeroUsize::new(1_048_576).unwrap(),
            })
        );
        assert_eq!(
            main_opts.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9090)))
        );
        assert_eq!(
            main_opts.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 8332)),
                cookie: std::path::PathBuf::from("/run/elo/.cookie"),
            })
        );
        assert_eq!(
            main_opts.assume_valid,
            elo::chainparams::AssumeValid::parse(hash).unwrap()
        );
        assert_eq!(
            main_opts.script_threads,
            elo::script_pool::ScriptThreads::new(4).unwrap()
        );
        assert_eq!(
            main_opts.asmap,
            super::AsmapOption::File(std::path::PathBuf::from("/etc/elo/asmap.dat"))
        );

        let t4_opts = parse_options(&["--conf", conf_str, "testnet4"]).unwrap();
        assert_eq!(t4_opts.transport, elo::net::Transport::V2FallbackV1);
        assert_eq!(
            t4_opts.storage.as_ref().unwrap().datadir,
            std::path::PathBuf::from("/var/lib/elo-t4")
        );
        assert!(!t4_opts.storage.as_ref().unwrap().blockfilterindex);
        assert!(!t4_opts.storage.as_ref().unwrap().txindex);
        assert_eq!(
            t4_opts.assume_valid,
            elo::chainparams::AssumeValid::parse("0").unwrap()
        );
        assert_eq!(
            t4_opts.script_threads,
            elo::script_pool::ScriptThreads::new(2).unwrap()
        );
        assert_eq!(t4_opts.asmap, super::AsmapOption::Disabled);

        let reg_opts = parse_options(&["--conf", conf_str, "regtest", "127.0.0.1:18444"]).unwrap();
        assert_eq!(reg_opts.asmap, super::AsmapOption::Embedded);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_flags_override_config_file_without_conflicts() {
        let dir = temp_dir("cli-override");
        let conf_path = dir.join("elo.toml");
        std::fs::write(
            &conf_path,
            "\
datadir = \"/from/conf\"
blockfilterindex = false
txindex = false
nursery-bytes = 2048
metrics = 9090
rpc = 8332
rpc-cookie = \"/from/conf/.cookie\"
assumevalid = \"0000000000000000000000000000000000000000000000000000000000000001\"
v1 = false
script-threads = 2
asmap = \"/from/conf/asmap.dat\"

[testnet4]
no-asmap = true
",
        )
        .unwrap();

        let conf_str = conf_path.to_str().unwrap();
        let main_opts = parse_options(&[
            "--conf",
            conf_str,
            "--datadir",
            "/from/cli",
            "--blockfilterindex",
            "--txindex",
            "--nursery-bytes",
            "4096",
            "--metrics",
            "9191",
            "--rpc",
            "8442",
            "--rpc-cookie",
            "/from/cli/.cookie",
            "--assumevalid=0",
            "--v1",
            "--script-threads",
            "3",
            "--no-asmap",
            "mainnet",
        ])
        .unwrap();
        assert_eq!(
            main_opts.storage,
            Some(super::StorageOptions {
                datadir: std::path::PathBuf::from("/from/cli"),
                blockfilterindex: true,
                txindex: true,
                nursery_bytes: std::num::NonZeroUsize::new(4096).unwrap(),
            })
        );
        assert_eq!(
            main_opts.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9191)))
        );
        assert_eq!(
            main_opts.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 8442)),
                cookie: std::path::PathBuf::from("/from/cli/.cookie"),
            })
        );
        assert_eq!(
            main_opts.assume_valid,
            elo::chainparams::AssumeValid::parse("0").unwrap()
        );
        assert_eq!(main_opts.transport, elo::net::Transport::V1Only);
        assert_eq!(
            main_opts.script_threads,
            elo::script_pool::ScriptThreads::new(3).unwrap()
        );
        assert_eq!(main_opts.asmap, super::AsmapOption::Disabled);

        let t4_opts = parse_options(&[
            "--conf",
            conf_str,
            "--asmap",
            "/from/cli/asmap.dat",
            "testnet4",
        ])
        .unwrap();
        assert_eq!(
            t4_opts.asmap,
            super::AsmapOption::File(std::path::PathBuf::from("/from/cli/asmap.dat"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn datadir_autoloads_elo_toml_when_present_and_ignores_when_absent() {
        let dir = temp_dir("autoload");
        let dir_str = dir.to_str().unwrap();

        let without_file = parse_options(&["--datadir", dir_str, "mainnet"]).unwrap();
        assert_eq!(without_file.transport, elo::net::Transport::V2FallbackV1);
        assert_eq!(without_file.metrics, None);

        std::fs::write(dir.join("elo.toml"), "v1 = true\nmetrics = 9095\n").unwrap();
        let with_file = parse_options(&["--datadir", dir_str, "mainnet"]).unwrap();
        assert_eq!(with_file.transport, elo::net::Transport::V1Only);
        assert_eq!(
            with_file.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9095)))
        );

        let explicit = dir.join("custom.toml");
        std::fs::write(&explicit, "metrics = 9099\n").unwrap();
        let with_explicit = parse_options(&[
            "--conf",
            explicit.to_str().unwrap(),
            "--datadir",
            dir_str,
            "mainnet",
        ])
        .unwrap();
        assert_eq!(with_explicit.transport, elo::net::Transport::V2FallbackV1);
        assert_eq!(
            with_explicit.metrics,
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9099)))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conf_validation_and_error_cases() {
        let dir = temp_dir("errors");
        let conf_path = dir.join("elo.toml");
        let conf_str = conf_path.to_str().unwrap();

        assert_eq!(
            parse_result(&["--conf"]),
            Err(super::ParseError::MissingValue("--conf"))
        );
        assert_eq!(
            parse_result(&["--conf=", "mainnet"]),
            Err(super::ParseError::EmptyPath("--conf"))
        );
        assert_eq!(
            parse_result(&["--conf", "a.toml", "--conf", "b.toml", "mainnet"]),
            Err(super::ParseError::DuplicateFlag("--conf"))
        );

        let missing = dir.join("does-not-exist.toml");
        assert!(matches!(
            parse_result(&["--conf", missing.to_str().unwrap(), "mainnet"]),
            Err(super::ParseError::ConfigIo { .. })
        ));

        std::fs::write(&conf_path, "blockfilterindex = true\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::RequiresDatadir("--blockfilterindex"))
        );

        std::fs::write(&conf_path, "txindex = true\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::RequiresDatadir("--txindex"))
        );

        std::fs::write(&conf_path, "rpc = 8332\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::RpcRequiresDatadirOrCookie)
        );
        let merged_rpc =
            parse_options(&["--conf", conf_str, "--datadir", "/var/lib/elo", "mainnet"]).unwrap();
        assert_eq!(
            merged_rpc.rpc,
            Some(super::RpcOptions {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 8332)),
                cookie: std::path::PathBuf::from("/var/lib/elo/.cookie"),
            })
        );

        std::fs::write(&conf_path, "rpc-cookie = \"/tmp/.cookie\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::RpcCookieRequiresRpc)
        );

        std::fs::write(&conf_path, "datadir = \"\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::EmptyPath("--datadir"))
        );

        std::fs::write(&conf_path, "nursery-bytes = 0\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::InvalidNurseryBytes("0".to_owned()))
        );

        std::fs::write(&conf_path, "script-threads = 0\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::InvalidScriptThreads("0".to_owned()))
        );

        std::fs::write(&conf_path, "metrics = \"not-an-addr\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::InvalidAddress {
                flag: "--metrics",
                value: "not-an-addr".to_owned(),
            })
        );

        std::fs::write(&conf_path, "rpc = \"not-an-addr\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::InvalidAddress {
                flag: "--rpc",
                value: "not-an-addr".to_owned(),
            })
        );

        std::fs::write(&conf_path, "rpc-cookie = \"\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::EmptyPath("--rpc-cookie"))
        );

        std::fs::write(&conf_path, "assumevalid = \"bad\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::InvalidAssumeValid("bad".to_owned()))
        );

        std::fs::write(&conf_path, "asmap = \"\"\n").unwrap();
        assert_eq!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::EmptyPath("--asmap"))
        );

        std::fs::write(&conf_path, "bogus = true\n").unwrap();
        assert!(matches!(
            parse_result(&["--conf", conf_str, "mainnet"]),
            Err(super::ParseError::Config(_))
        ));

        let bad_dir = temp_dir("bad-autoload");
        std::fs::create_dir(bad_dir.join("elo.toml")).unwrap();
        assert!(matches!(
            parse_result(&["--datadir", bad_dir.to_str().unwrap(), "mainnet"]),
            Err(super::ParseError::ConfigIo { .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&bad_dir);
    }

    #[test]
    fn addrman_dir_and_save_helpers_persist_when_dirty() {
        let dir = std::env::temp_dir().join(format!(
            "elo-main-addrman-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let no_datadir = parse_options(&["mainnet"]).unwrap();
        assert_eq!(super::addrman_dir(&no_datadir), None);

        let with_datadir =
            parse_options(&["--datadir", dir.to_str().unwrap(), "testnet4"]).unwrap();
        assert_eq!(
            super::addrman_dir(&with_datadir),
            Some(dir.join("testnet4"))
        );

        let addrman = std::cell::RefCell::new(elo::addrman::AddrMan::new(
            [0x33; 32],
            elo::chainparams::Network::Testnet4,
            elo::netgroup::NetGroupManager::disabled(),
        ));
        assert!(addrman.borrow().is_dirty());
        super::save_addrman(None, &addrman).unwrap();
        assert!(addrman.borrow().is_dirty());
        super::save_addrman(Some(&dir), &addrman).unwrap();
        assert!(!addrman.borrow().is_dirty());
        assert!(dir.join("addrman.dat").exists());

        std::fs::remove_file(dir.join("addrman.dat")).unwrap();
        super::save_addrman(Some(&dir), &addrman).unwrap();
        assert!(!dir.join("addrman.dat").exists());

        let mut rng = elo::addrman::SystemAddrRng::from_seed(5);
        assert!(addrman.borrow_mut().add(
            std::net::SocketAddr::from(([44, 1, 2, 3], 48333)),
            elo::seeds::SEED_SERVICES,
            1_700_000_000,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(70, 1, 1, 1)),
            0,
            1_700_000_000,
            &mut rng,
        ));
        assert!(addrman.borrow().is_dirty());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let in_flight: super::InFlightAddrmanSave = std::cell::RefCell::new(None);
        runtime.block_on(async {
            super::save_addrman_async(&dir, &addrman, &in_flight)
                .await
                .unwrap();
            assert!(!addrman.borrow().is_dirty());
            assert!(in_flight.borrow().is_none());
            assert!(dir.join("addrman.dat").exists());
            std::fs::remove_file(dir.join("addrman.dat")).unwrap();
            super::save_addrman_async(&dir, &addrman, &in_flight)
                .await
                .unwrap();
            assert!(!dir.join("addrman.dat").exists());

            let extra_addr = std::net::SocketAddr::from(([45, 2, 3, 4], 48333));
            assert!(addrman.borrow_mut().add(
                extra_addr,
                elo::seeds::SEED_SERVICES,
                1_700_000_010,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(70, 1, 1, 1)),
                0,
                1_700_000_010,
                &mut rng,
            ));
            let snapshot = addrman.borrow().snapshot_if_dirty().unwrap();
            let save_dir = dir.clone();
            in_flight
                .borrow_mut()
                .replace(tokio::task::spawn_blocking(move || {
                    snapshot.write(&save_dir)
                }));
            let after_addr = std::net::SocketAddr::from(([46, 3, 4, 5], 48333));
            assert!(addrman.borrow_mut().add(
                after_addr,
                elo::seeds::SEED_SERVICES,
                1_700_000_020,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(70, 1, 1, 1)),
                0,
                1_700_000_020,
                &mut rng,
            ));
            super::finish_and_save_addrman(Some(&dir), &addrman, &in_flight)
                .await
                .unwrap();
            assert!(in_flight.borrow().is_none());
            assert!(!addrman.borrow().is_dirty());
            let (reloaded, outcome) = elo::addrman::AddrMan::load(
                &dir,
                elo::chainparams::Network::Testnet4,
                elo::netgroup::NetGroupManager::disabled(),
                [0x99; 32],
            )
            .unwrap();
            assert_eq!(outcome, elo::addrman::LoadOutcome::Loaded);
            assert!(reloaded.get(extra_addr).is_some());
            assert!(reloaded.get(after_addr).is_some());

            let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let drained_flag = std::sync::Arc::clone(&drained);
            let drain_dir = dir.clone();
            let drain_addr = std::net::SocketAddr::from(([47, 4, 5, 6], 48333));
            assert!(addrman.borrow_mut().add(
                drain_addr,
                elo::seeds::SEED_SERVICES,
                1_700_000_030,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(70, 1, 1, 1)),
                0,
                1_700_000_030,
                &mut rng,
            ));
            let drain_snapshot = addrman.borrow().snapshot_if_dirty().unwrap();
            in_flight
                .borrow_mut()
                .replace(tokio::task::spawn_blocking(move || {
                    let result = drain_snapshot.write(&drain_dir);
                    drained_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    result
                }));
            super::drain_in_flight_addrman_save(&in_flight).await;
            assert!(in_flight.borrow().is_none());
            assert!(drained.load(std::sync::atomic::Ordering::SeqCst));
        });

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn address_book_records_received_seeds_good_attempts_and_filters_discouraged() {
        let net = elo::chainparams::Network::Mainnet;
        let addrman = std::cell::RefCell::new(elo::addrman::AddrMan::new(
            [0x44; 32],
            net,
            elo::netgroup::NetGroupManager::disabled(),
        ));
        let mut book = super::AddressBook {
            addrman: &addrman,
            rng: elo::addrman::SystemAddrRng::from_seed(9),
        };
        let mut discouraged = elo::misbehavior::Discouraged::new();
        let now = 1_700_000_000_u64;

        assert_eq!(book.len(), 0);
        assert_eq!(book.select_dialable(&discouraged, now), None);

        let a1 = std::net::SocketAddr::from(([44, 1, 1, 1], 8333));
        let a2 = std::net::SocketAddr::from(([45, 2, 2, 2], 8333));
        book.record_received(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(70, 1, 1, 1)),
            &[
                elo::net::ReceivedAddr {
                    addr: a1,
                    services: elo::seeds::SEED_SERVICES,
                    time: u32::try_from(now).unwrap(),
                },
                elo::net::ReceivedAddr {
                    addr: a2,
                    services: 1,
                    time: 0,
                },
            ],
            now,
        );
        assert_eq!(book.len(), 2);

        discouraged.discourage(a1.ip());
        assert_eq!(
            book.select_dialable(&discouraged, now)
                .unwrap()
                .socket_addr(),
            a2
        );
        discouraged.discourage(a2.ip());
        assert_eq!(book.select_dialable(&discouraged, now), None);

        book.record_attempt(a2, now + 10);
        assert_eq!(addrman.borrow().get(a2).unwrap().attempts, 1);
        book.record_good(a2, elo::seeds::SEED_SERVICES, now + 20);
        assert_eq!(
            addrman.borrow().get(a2).unwrap().table,
            elo::addrman::Table::Tried
        );
        assert_eq!(
            addrman.borrow().get(a2).unwrap().services,
            elo::seeds::SEED_SERVICES
        );
        book.record_connected(a2, now + 5_000);
        assert_eq!(addrman.borrow().get(a2).unwrap().last_seen, now + 5_000);

        let a3 = std::net::SocketAddr::from(([46, 3, 3, 3], 8333));
        book.record_good(a3, elo::seeds::SEED_SERVICES, now + 30);
        assert_eq!(
            addrman.borrow().get(a3).unwrap().table,
            elo::addrman::Table::Tried
        );

        let fixed = net.fixed_seeds();
        discouraged.discourage(fixed[0].ip());
        let candidates = book.record_fixed_seeds(fixed, &discouraged, now + 40);
        assert_eq!(candidates.len(), fixed.len() - 1);
        assert!(candidates.iter().all(|c| c.socket_addr() != fixed[0]));
        assert_eq!(
            addrman.borrow().get(fixed[1]).unwrap().last_seen,
            now + 40 - 604_800
        );
        assert!(addrman.borrow().get(fixed[0]).is_none());

        let pair = [candidates[0].socket_addr(), candidates[1].socket_addr()];
        let mut kept_order = false;
        let mut swapped_order = false;
        for seed in 0_u64..16 {
            let mut shuffle_book = super::AddressBook {
                addrman: &addrman,
                rng: elo::addrman::SystemAddrRng::from_seed(seed),
            };
            let order: Vec<std::net::SocketAddr> = shuffle_book
                .record_fixed_seeds(&pair, &discouraged, now + 40)
                .into_iter()
                .map(elo::net::PeerAddress::socket_addr)
                .collect();
            if order == pair {
                kept_order = true;
            } else if order == [pair[1], pair[0]] {
                swapped_order = true;
            } else {
                panic!("unexpected fixed-seed permutation: {order:?}");
            }
        }
        assert!(kept_order && swapped_order);

        let mut priority = std::collections::VecDeque::from([
            elo::net::PeerAddress::new(fixed[0]).unwrap(),
            elo::net::PeerAddress::new(fixed[1]).unwrap(),
        ]);
        assert_eq!(
            super::next_priority_candidate(&mut priority, &discouraged)
                .unwrap()
                .socket_addr(),
            fixed[1]
        );
        assert_eq!(
            super::next_priority_candidate(&mut priority, &discouraged),
            None
        );
    }
}

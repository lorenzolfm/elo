mod rpc_auth;

const READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const PEER_INFO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const END_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const RECONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const SYNC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const BITCOIND_START_ATTEMPTS: usize = 8;

const MINE_BLOCKS_PER_CALL_MAX: u32 = 500;

struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            eprintln!("remove {}: {error}", self.0.display());
        }
    }
}

struct Process(std::process::Child);

impl Process {
    fn signal(&self, name: &str) {
        let status = std::process::Command::new("kill")
            .arg("-s")
            .arg(name)
            .arg(self.0.id().to_string())
            .status()
            .unwrap();
        assert!(status.success(), "kill -s {name}: {status}");
    }

    fn exit_code(&mut self) -> Option<i32> {
        let deadline = std::time::Instant::now() + STOP_TIMEOUT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status.code();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "elo did not exit within {} s",
                STOP_TIMEOUT.as_secs()
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            eprintln!("kill process {}: {error}", self.0.id());
        }
        if let Err(error) = self.0.wait() {
            eprintln!("wait for process {}: {error}", self.0.id());
        }
    }
}

struct Bitcoind {
    process: Process,
    peer: std::net::SocketAddr,
    rpc_port: u16,
    datadir: TempDir,
}

impl Bitcoind {
    fn start() -> Self {
        Self::start_with(&[])
    }

    fn start_with(extra_args: &[&str]) -> Self {
        let path = std::env::var_os("BITCOIND").expect("BITCOIND holds the path of bitcoind");
        let lock = std::fs::File::create(std::env::temp_dir().join("elo-bitcoind.lock")).unwrap();
        lock.lock().unwrap();

        for attempt in 0..BITCOIND_START_ATTEMPTS {
            let peer_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let rpc_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let peer = peer_listener.local_addr().unwrap();
            let rpc_port = rpc_listener.local_addr().unwrap().port();
            drop(peer_listener);
            drop(rpc_listener);

            let datadir = TempDir(
                std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
                    "elo-bitcoind-{}-{}-{}",
                    std::process::id(),
                    peer.port(),
                    attempt
                )),
            );
            std::fs::create_dir(&datadir.0).unwrap();
            let stderr_path = datadir.0.join("stderr.log");
            let stderr_file = std::fs::File::create(&stderr_path).unwrap();

            let child = std::process::Command::new(&path)
                .arg("-regtest")
                .arg(format!("-datadir={}", datadir.0.display()))
                .arg(format!("-bind={peer}"))
                .arg("-listenonion=0")
                .arg("-natpmp=0")
                .arg("-server=1")
                .arg("-rpcallowip=127.0.0.1")
                .arg("-rpcbind=127.0.0.1")
                .arg(format!("-rpcport={rpc_port}"))
                .arg("-printtoconsole=0")
                .args(extra_args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::from(stderr_file))
                .spawn()
                .unwrap();
            let mut bitcoind = Self {
                process: Process(child),
                peer,
                rpc_port,
                datadir,
            };
            match bitcoind.wait_until_ready() {
                Ok(()) => {
                    drop(lock);
                    return bitcoind;
                }
                Err(status) => {
                    let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                    let port_busy = stderr.contains("Unable to bind to ")
                        || stderr.contains("Unable to start HTTP server.");
                    assert!(
                        port_busy && attempt + 1 < BITCOIND_START_ATTEMPTS,
                        "bitcoind exited with {status}: {stderr}"
                    );
                }
            }
        }
        unreachable!()
    }

    fn wait_until_ready(&mut self) -> Result<(), std::process::ExitStatus> {
        let start = std::time::Instant::now();
        while !self.rpc(&["uptime"]).status.success() {
            if let Some(status) = self.process.0.try_wait().unwrap() {
                return Err(status);
            }
            assert!(start.elapsed() < READY_TIMEOUT, "bitcoind is not ready");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Ok(())
    }

    fn cli(&self, command: &[&str]) -> String {
        let output = self.rpc(command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {command:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn mine(&self, blocks_count: u32, descriptor: &str) {
        let mut remaining = blocks_count;
        while remaining > 0 {
            let batch = remaining.min(MINE_BLOCKS_PER_CALL_MAX);
            self.cli(&["generatetodescriptor", &batch.to_string(), descriptor]);
            remaining -= batch;
        }
    }

    fn rpc(&self, command: &[&str]) -> std::process::Output {
        let path =
            std::env::var_os("BITCOIN_CLI").expect("BITCOIN_CLI holds the path of bitcoin-cli");
        std::process::Command::new(path)
            .arg("-regtest")
            .arg(format!("-datadir={}", self.datadir.0.display()))
            .arg(format!("-rpcport={}", self.rpc_port))
            .arg(format!("-rpcclienttimeout={}", RPC_TIMEOUT.as_secs()))
            .args(command)
            .output()
            .unwrap()
    }
}

#[test]
fn handshake_with_bitcoind_returns_its_version() {
    let bitcoind = Bitcoind::start();
    let elo = Elo::start(&bitcoind);
    let version = elo.event("version", SYNC_TIMEOUT);
    assert!(
        version.contains(&format!("peer={}", bitcoind.peer)),
        "{version}"
    );
    assert!(version.contains("version=70016 "), "{version}");
    assert!(version.contains("user_agent=/Satoshi:31.1.0/"), "{version}");
    assert!(version.contains("start_height=0"), "{version}");
    assert!(elo.events("end").is_empty(), "{:?}", elo.events("end"));
}

#[test]
fn v2_connection_to_bitcoind_uses_bip324_and_matches_session_id() {
    let bitcoind = Bitcoind::start_with(&["-v2transport=1"]);
    let hashes = bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let block_1 = hashes.split('"').nth(1).unwrap();

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-v2-session-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();
    let peer = bitcoind.peer.to_string();
    let datadir_arg = datadir.0.to_str().unwrap();

    let elo = Elo::start_with(&[
        "--datadir",
        datadir_arg,
        "--rpc",
        "127.0.0.1:0",
        "--peer",
        &peer,
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let rpc_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .unwrap()
        .split_once(" cookie=")
        .unwrap()
        .0
        .parse()
        .unwrap();

    elo.tip_at(bitcoind.peer, 1, block_1);
    assert!(elo.events("end").is_empty(), "{:?}", elo.events("end"));

    let elo_output = cli_command(
        &[
            "-regtest",
            &format!("-datadir={}", datadir.0.display()),
            &format!("-rpcport={}", rpc_address.port()),
        ],
        &["getpeerinfo"],
    );
    let stderr = String::from_utf8_lossy(&elo_output.stderr);
    assert!(
        elo_output.status.success(),
        "bitcoin-cli getpeerinfo: {stderr}"
    );
    let elo_peers = String::from_utf8(elo_output.stdout).unwrap();
    let core_peers = bitcoind.cli(&["getpeerinfo"]);

    assert_eq!(raw_field(&elo_peers, "version"), "70016");
    assert_eq!(string_field(&elo_peers, "transport_protocol_type"), "v2");
    assert_eq!(string_field(&core_peers, "transport_protocol_type"), "v2");
    let elo_session_id = string_field(&elo_peers, "session_id");
    assert_eq!(elo_session_id.len(), 64, "{elo_session_id}");
    assert!(
        elo_session_id.bytes().all(|b| b.is_ascii_hexdigit()),
        "{elo_session_id}"
    );
    assert_eq!(string_field(&core_peers, "session_id"), elo_session_id);
    assert!(elo.events("v2_fallback").is_empty());
    let versions = elo.events("version");
    assert_eq!(versions.len(), 1);
    assert!(versions[0].ends_with(&format!(" transport=v2 session_id={elo_session_id}")));
}

#[test]
fn v2_falls_back_to_v1_against_v1_only_bitcoind() {
    let bitcoind = Bitcoind::start_with(&["-v2transport=0"]);
    let hashes = bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let block_1 = hashes.split('"').nth(1).unwrap();

    let elo = Elo::start(&bitcoind);
    elo.tip_at(bitcoind.peer, 1, block_1);
    assert!(elo.events("end").is_empty(), "{:?}", elo.events("end"));

    assert_eq!(
        elo.events("v2_fallback"),
        [format!(
            "level=warn event=v2_fallback peer={}",
            bitcoind.peer
        )]
    );
    let versions = elo.events("version");
    assert_eq!(versions.len(), 1);
    assert!(versions[0].ends_with(" transport=v1"));

    let peer_info = bitcoind.cli(&["getpeerinfo"]);
    assert_eq!(string_field(&peer_info, "transport_protocol_type"), "v1");
}

#[test]
fn v1_flag_forces_v1_against_v2_bitcoind() {
    let bitcoind = Bitcoind::start_with(&["-v2transport=1"]);
    let elo = Elo::start_with(&["--v1", "--peer", &bitcoind.peer.to_string(), "regtest"]);
    elo.event("tip", SYNC_TIMEOUT);
    assert!(elo.events("end").is_empty(), "{:?}", elo.events("end"));

    assert!(elo.events("v2_fallback").is_empty());
    let versions = elo.events("version");
    assert_eq!(versions.len(), 1);
    assert!(versions[0].ends_with(" transport=v1"));

    let peer_info = bitcoind.cli(&["getpeerinfo"]);
    assert_eq!(string_field(&peer_info, "transport_protocol_type"), "v1");
}

#[test]
fn help_and_version_print_to_stdout_and_exit_with_0_or_1_when_stdout_fails() {
    for (flag, first_line) in [
        ("--help", "usage: elo [OPTIONS]"),
        ("--version", concat!("elo ", env!("CARGO_PKG_VERSION"))),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg(flag)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{flag}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.starts_with(first_line), "{flag}: {stdout}");
        assert!(stdout.ends_with('\n'), "{flag}: {stdout}");
        assert!(output.stderr.is_empty(), "{flag}");

        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg(flag)
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{flag}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.starts_with("level=error event=exit reason=\"stdout: "),
            "{flag}: {stderr}"
        );
    }
}

#[test]
fn stdout_error_after_the_handshake_exits_with_1() {
    let bitcoind = Bitcoind::start();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut elo = Process(
        std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--peer")
            .arg(bitcoind.peer.to_string())
            .arg("regtest")
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stderr = lines(elo.0.stderr.take().unwrap());

    let end = stderr
        .recv_timeout(END_TIMEOUT)
        .expect("elo wrote no exit line");
    assert!(
        end.starts_with("level=error event=exit reason=\"stdout: "),
        "{end}"
    );
    assert_eq!(elo.exit_code(), Some(1));
}

#[test]
fn stdout_error_at_a_signal_writes_the_stop_lines_to_stderr_and_exits_with_0() {
    let bitcoind = Bitcoind::start();
    let (reader, writer) = std::io::pipe().unwrap();
    let mut elo = Process(
        std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--peer")
            .arg(bitcoind.peer.to_string())
            .arg("regtest")
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stderr = lines(elo.0.stderr.take().unwrap());
    let (tip_sender, tip_receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut stdout = std::io::BufRead::lines(std::io::BufReader::new(reader));
        let tip = stdout.any(|line| event_name(&line.unwrap()) == Some("tip"));
        drop(stdout);
        tip_sender.send(tip).unwrap();
    });
    let tip = tip_receiver
        .recv_timeout(SYNC_TIMEOUT)
        .expect("elo logged no tip");
    assert!(tip, "elo closed stdout before a tip");
    assert_eq!(
        stderr.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty),
        "elo wrote to stderr or exited before the signal"
    );

    elo.signal("TERM");

    for expected in [
        "level=info event=stopping signal=SIGTERM phase=utxo_flush",
        "level=info event=stop signal=SIGTERM",
    ] {
        assert_eq!(stderr.recv_timeout(END_TIMEOUT).as_deref(), Ok(expected));
    }
    assert_eq!(elo.exit_code(), Some(0));
    assert_eq!(
        stderr.recv_timeout(END_TIMEOUT),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected),
        "elo wrote more to stderr after the stop line"
    );
}

#[test]
fn ping_from_bitcoind_gets_a_pong() {
    let bitcoind = Bitcoind::start();
    let mut elo = Process(
        std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--peer")
            .arg(bitcoind.peer.to_string())
            .arg("regtest")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );

    let start = std::time::Instant::now();
    while !bitcoind.cli(&["getpeerinfo"]).contains("\"pingtime\"") {
        assert_eq!(elo.0.try_wait().unwrap(), None, "elo exited");
        assert!(
            start.elapsed() < PEER_INFO_TIMEOUT,
            "bitcoind shows no pingtime"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[test]
fn our_ping_gets_a_pong_from_bitcoind() {
    let bitcoind = Bitcoind::start();
    let elo = Elo::start(&bitcoind);

    let start = std::time::Instant::now();
    loop {
        let peer_info = bitcoind.cli(&["getpeerinfo"]);
        let received = object_text(&peer_info, "bytesrecv_per_msg");
        let sent = object_text(&peer_info, "bytessent_per_msg");
        if received.contains("\"ping\"")
            && received.contains("\"pong\"")
            && sent.contains("\"pong\"")
        {
            break;
        }
        let ends = elo.events("end");
        assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
        assert!(
            start.elapsed() < PEER_INFO_TIMEOUT,
            "bitcoind shows no pong for our ping: {peer_info}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    let end = elo.event("end", END_TIMEOUT);
    assert_eq!(
        end,
        format!(
            "level=warn event=end destination={} reason=\"the peer closed the connection\" wait_ms=5000",
            bitcoind.peer
        )
    );
}

#[test]
fn closed_connection_gets_a_new_handshake_and_sync() {
    let bitcoind = Bitcoind::start();
    let elo = Elo::start(&bitcoind);
    let tip = elo.event("tip", SYNC_TIMEOUT);

    let close = std::time::Instant::now();
    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    elo.event("end", END_TIMEOUT);
    let version = elo.event("version", RECONNECT_TIMEOUT);
    let expected = format!(
        "level=info event=version peer={} version=70016 ",
        bitcoind.peer
    );
    assert!(version.starts_with(&expected), "{version}");
    let wait = close.elapsed();
    assert!(wait >= std::time::Duration::from_secs(5), "{wait:?}");
    assert_eq!(elo.event("tip", SYNC_TIMEOUT), tip);
}

#[test]
fn peer_with_a_name_gets_a_lookup_and_a_dial_to_its_address() {
    let bitcoind = Bitcoind::start();
    let named = format!("localhost:{}", bitcoind.peer.port());
    let elo = Elo::start_on(&named);

    let version = elo.event("version", SYNC_TIMEOUT);
    let expected = format!(
        "level=info event=version peer={} version=70016 ",
        bitcoind.peer
    );
    assert!(version.starts_with(&expected), "{version}");
    let ends = elo.events("end");
    assert!(ends.is_empty(), "{ends:?}");

    elo.event("tip", SYNC_TIMEOUT);
    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    let end = elo.event("end", END_TIMEOUT);
    assert!(
        end.starts_with(&format!("level=warn event=end destination={named} ")),
        "{end}"
    );
}

#[test]
fn signal_in_a_connection_exits_with_0() {
    let bitcoind = Bitcoind::start();
    for signal in ["TERM", "INT"] {
        let mut elo = Elo::start(&bitcoind);
        elo.event("tip", SYNC_TIMEOUT);
        elo.process.signal(signal);
        assert_eq!(elo.process.exit_code(), Some(0), "SIG{signal}");
        assert_eq!(
            elo.event("stop", END_TIMEOUT),
            format!("level=info event=stop signal=SIG{signal}")
        );
    }
}

#[test]
fn signal_in_the_wait_before_a_dial_exits_with_0() {
    let bitcoind = Bitcoind::start();
    let mut elo = Elo::start(&bitcoind);
    elo.event("tip", SYNC_TIMEOUT);

    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    let end = elo.event("end", END_TIMEOUT);
    assert!(end.ends_with(" wait_ms=5000"), "{end}");
    elo.process.signal("TERM");
    assert_eq!(elo.process.exit_code(), Some(0));
    assert_eq!(
        elo.event("stop", END_TIMEOUT),
        "level=info event=stop signal=SIGTERM"
    );
}

#[test]
fn next_connection_syncs_from_our_tip_and_keeps_it_against_a_branch_with_the_same_work() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let elo = Elo::start(&bitcoind);
    let first = bitcoind.cli(&["getbestblockhash"]);
    let ours = format!(
        "level=info event=tip peer={} height=1 hash={} ",
        bitcoind.peer,
        first.trim_end()
    );
    let tip = elo.event("tip", SYNC_TIMEOUT);
    assert!(tip.starts_with(&ours), "{tip}");

    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    elo.event("end", END_TIMEOUT);

    bitcoind.cli(&["invalidateblock", first.trim_end()]);
    bitcoind.cli(&["generatetodescriptor", "1", "raw(52)"]);

    let tip = elo.event("tip", RECONNECT_TIMEOUT);
    assert!(tip.starts_with(&ours), "{tip}");
    let ends = elo.events("end");
    assert_eq!(ends.len(), 1, "{ends:?}");
}

#[test]
fn branch_with_more_work_that_bitcoind_announces_takes_the_place_of_ours() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let first = bitcoind.cli(&["getbestblockhash"]);
    bitcoind.cli(&["invalidateblock", first.trim_end()]);
    bitcoind.cli(&["generatetodescriptor", "2", "raw(52)"]);
    let best = bitcoind.cli(&["getbestblockhash"]);
    let branch = bitcoind.cli(&["getblockhash", "1"]);
    bitcoind.cli(&["invalidateblock", branch.trim_end()]);
    bitcoind.cli(&["reconsiderblock", first.trim_end()]);
    let elo = Elo::start(&bitcoind);
    let tip = elo.event("tip", SYNC_TIMEOUT);
    let expected = format!(
        "level=info event=tip peer={} height=1 hash={} ",
        bitcoind.peer,
        first.trim_end()
    );
    assert!(tip.starts_with(&expected), "{tip}");

    wait_for_send_headers(&bitcoind, &elo);

    bitcoind.cli(&["reconsiderblock", branch.trim_end()]);
    let tip = elo.event("tip", SYNC_TIMEOUT);
    let chain_work = bitcoind.cli(&["getblockheader", best.trim_end()]);
    let chain_work = string_field(&chain_work, "chainwork");
    assert_eq!(
        tip,
        format!(
            "level=info event=tip peer={} height=2 hash={} work={chain_work}",
            bitcoind.peer,
            best.trim_end()
        )
    );
    let ends = elo.events("end");
    assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
}

#[test]
fn sync_from_bitcoind_logs_its_tip() {
    let bitcoind = Bitcoind::start();
    bitcoind.mine(2001, "raw(51)");
    let best = bitcoind.cli(&["getbestblockhash"]);
    let elo = Elo::start(&bitcoind);
    let tip = elo.event("tip", SYNC_TIMEOUT);
    let chain_work = bitcoind.cli(&["getblockheader", best.trim_end()]);
    let chain_work = string_field(&chain_work, "chainwork");
    assert_eq!(
        tip,
        format!(
            "level=info event=tip peer={} height=2001 hash={} work={chain_work}",
            bitcoind.peer,
            best.trim_end()
        )
    );
}

#[test]
fn block_that_bitcoind_mines_after_the_sync_logs_the_next_tip() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let elo = Elo::start(&bitcoind);
    elo.event("tip", SYNC_TIMEOUT);

    wait_for_send_headers(&bitcoind, &elo);
    bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let best = bitcoind.cli(&["getbestblockhash"]);

    let tip = elo.event("tip", SYNC_TIMEOUT);
    let chain_work = bitcoind.cli(&["getblockheader", best.trim_end()]);
    let chain_work = string_field(&chain_work, "chainwork");
    assert_eq!(
        tip,
        format!(
            "level=info event=tip peer={} height=2 hash={} work={chain_work}",
            bitcoind.peer,
            best.trim_end()
        )
    );
    let ends = elo.events("end");
    assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
}

#[test]
fn reorg_that_bitcoind_announces_with_an_inv_makes_elo_ask_for_the_headers() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    bitcoind.cli(&["generatetodescriptor", "30", "raw(51)"]);
    let best = bitcoind.cli(&["getbestblockhash"]);
    let second = bitcoind.cli(&["getblockhash", "2"]);
    bitcoind.cli(&["invalidateblock", second.trim_end()]);
    let elo = Elo::start(&bitcoind);
    let tip = elo.event("tip", SYNC_TIMEOUT);
    let expected = format!("level=info event=tip peer={} height=1 ", bitcoind.peer);
    assert!(tip.starts_with(&expected), "{tip}");
    wait_for_send_headers(&bitcoind, &elo);

    bitcoind.cli(&["generatetodescriptor", "29", "raw(52)"]);
    let ours = bitcoind.cli(&["getbestblockhash"]);
    elo.tip_at(bitcoind.peer, 30, ours.trim_end());

    bitcoind.cli(&["reconsiderblock", second.trim_end()]);
    let tip = elo.event("tip", SYNC_TIMEOUT);
    let chain_work = bitcoind.cli(&["getblockheader", best.trim_end()]);
    let chain_work = string_field(&chain_work, "chainwork");
    assert_eq!(
        tip,
        format!(
            "level=info event=tip peer={} height=31 hash={} work={chain_work}",
            bitcoind.peer,
            best.trim_end()
        )
    );
    let ends = elo.events("end");
    assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
}

#[test]
fn branch_that_bitcoind_sends_in_two_batches_takes_the_place_of_ours() {
    let bitcoind = Bitcoind::start();
    bitcoind.mine(2101, "raw(51)");
    let second = bitcoind.cli(&["getblockhash", "2"]);
    bitcoind.cli(&["invalidateblock", second.trim_end()]);
    bitcoind.mine(2200, "raw(52)");
    let best = bitcoind.cli(&["getbestblockhash"]);
    let branch = bitcoind.cli(&["getblockhash", "2"]);
    bitcoind.cli(&["invalidateblock", branch.trim_end()]);
    bitcoind.cli(&["reconsiderblock", second.trim_end()]);
    let elo = Elo::start(&bitcoind);
    let tip = elo.event("tip", SYNC_TIMEOUT);
    let expected = format!("level=info event=tip peer={} height=2101 ", bitcoind.peer);
    assert!(tip.starts_with(&expected), "{tip}");
    wait_for_send_headers(&bitcoind, &elo);

    bitcoind.cli(&["reconsiderblock", branch.trim_end()]);
    let tip = elo.tip_at(bitcoind.peer, 2201, best.trim_end());
    let chain_work = bitcoind.cli(&["getblockheader", best.trim_end()]);
    let chain_work = string_field(&chain_work, "chainwork");
    assert_eq!(
        tip,
        format!(
            "level=info event=tip peer={} height=2201 hash={} work={chain_work}",
            bitcoind.peer,
            best.trim_end()
        )
    );
    let ends = elo.events("end");
    assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
}

#[test]
fn branch_below_the_margin_takes_the_place_of_ours_after_a_low_work_sync() {
    let bitcoind = Bitcoind::start();
    bitcoind.mine(3001, "raw(51)");
    let second = bitcoind.cli(&["getblockhash", "2"]);
    bitcoind.cli(&["invalidateblock", second.trim_end()]);
    bitcoind.mine(3100, "raw(52)");
    let best = bitcoind.cli(&["getbestblockhash"]);
    let branch = bitcoind.cli(&["getblockhash", "2"]);
    bitcoind.cli(&["invalidateblock", branch.trim_end()]);
    bitcoind.cli(&["reconsiderblock", second.trim_end()]);
    let elo = Elo::start(&bitcoind);
    let tip = elo.event("tip", SYNC_TIMEOUT);
    let expected = format!("level=info event=tip peer={} height=3001 ", bitcoind.peer);
    assert!(tip.starts_with(&expected), "{tip}");

    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    elo.event("end", END_TIMEOUT);
    bitcoind.cli(&["reconsiderblock", branch.trim_end()]);

    let tip = elo.event("tip", RECONNECT_TIMEOUT);
    let chain_work = bitcoind.cli(&["getblockheader", best.trim_end()]);
    let chain_work = string_field(&chain_work, "chainwork");
    assert_eq!(
        tip,
        format!(
            "level=info event=tip peer={} height=3101 hash={} work={chain_work}",
            bitcoind.peer,
            best.trim_end()
        )
    );
    let ends = elo.events("end");
    assert_eq!(ends.len(), 1, "elo ended the connection again: {ends:?}");
}

#[test]
fn announcement_on_a_branch_that_lost_to_ours_after_a_low_work_sync_gets_no_getheaders() {
    let bitcoind = Bitcoind::start();
    bitcoind.mine(3001, "raw(51)");
    let second = bitcoind.cli(&["getblockhash", "2"]);
    bitcoind.cli(&["invalidateblock", second.trim_end()]);
    bitcoind.mine(2950, "raw(52)");
    bitcoind.cli(&["reconsiderblock", second.trim_end()]);
    let elo = Elo::start(&bitcoind);
    let ours = elo.event("tip", SYNC_TIMEOUT);
    let expected = format!("level=info event=tip peer={} height=3001 ", bitcoind.peer);
    assert!(ours.starts_with(&expected), "{ours}");

    elo.process.signal("STOP");
    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    bitcoind.cli(&["invalidateblock", second.trim_end()]);
    elo.process.signal("CONT");
    elo.event("end", END_TIMEOUT);

    assert_eq!(elo.event("tip", RECONNECT_TIMEOUT), ours);
    settle(&bitcoind, &elo, 1);
    assert_eq!(elo.events("tip"), [ours.clone(), ours]);

    let get_headers = message_bytes(&bitcoind, "bytesrecv_per_msg", "getheaders");
    let headers_sent = message_bytes(&bitcoind, "bytessent_per_msg", "headers");
    bitcoind.cli(&["generatetodescriptor", "1", "raw(52)"]);
    let start = std::time::Instant::now();
    while message_bytes(&bitcoind, "bytessent_per_msg", "headers") == headers_sent {
        assert!(
            start.elapsed() < PEER_INFO_TIMEOUT,
            "bitcoind sent no headers"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    pong_from(&bitcoind, &elo, 1);
    pong_from(&bitcoind, &elo, 1);
    assert_eq!(
        message_bytes(&bitcoind, "bytesrecv_per_msg", "getheaders"),
        get_headers
    );
}

#[test]
fn announcement_before_the_answer_to_our_getheaders_keeps_the_connection() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let elo = Elo::start(&bitcoind);
    elo.event("tip", SYNC_TIMEOUT);
    wait_for_send_headers(&bitcoind, &elo);

    for round in 0..10 {
        let tip = bitcoind.cli(&["getbestblockhash"]);
        bitcoind.cli(&["invalidateblock", tip.trim_end()]);
        let script = format!("raw({:x})", 0x53 + round % 2);
        bitcoind.cli(&["generatetodescriptor", "2", &script]);
    }
    settle(&bitcoind, &elo, 0);

    let best = bitcoind.cli(&["getbestblockhash"]);
    let tips = elo.events("tip");
    let expected = format!(
        "level=info event=tip peer={} height=11 hash={} ",
        bitcoind.peer,
        best.trim_end()
    );
    assert!(
        tips.last().is_some_and(|tip| tip.starts_with(&expected)),
        "{tips:?}"
    );
}

#[test]
fn metrics_of_elo_have_its_tip_its_chain_its_step_each_reconnect_and_the_bytes_of_each_command() {
    let bitcoind = Bitcoind::start();
    bitcoind.mine(2000, "raw(51)");
    let block_1_hash = bitcoind.cli(&["getblockhash", "1"]);
    let block_1 = bitcoind.cli(&["getblock", block_1_hash.trim_end(), "1"]);
    let coinbase_1_txid_little_endian = reverse_hex(array_string(&block_1, "tx", 0));
    let spend_two = format!(
        "0200000001{coinbase_1_txid_little_endian}0000000000ffffffff\
         02\
         00943577000000000151\
         00943577000000000151\
         00000000"
    );
    let block_2001_json =
        bitcoind.cli(&["generateblock", "raw(51)", &format!("[\"{spend_two}\"]")]);
    let block_2001_hash = string_field(&block_2001_json, "hash");
    let best = bitcoind.cli(&["getbestblockhash"]);
    assert_eq!(best.trim_end(), block_2001_hash);
    let chain_work = bitcoind.cli(&["getblockheader", best.trim_end()]);
    let chain_work = u128::from_str_radix(string_field(&chain_work, "chainwork"), 16).unwrap();
    let peer = bitcoind.peer.to_string();
    let elo = Elo::start_with(&["--metrics", "127.0.0.1:0", "--peer", &peer, "regtest"]);
    let listen = elo.event("metrics", SYNC_TIMEOUT);
    let address = listen
        .strip_prefix("level=info event=metrics address=")
        .unwrap();
    let address: std::net::SocketAddr = address.parse().unwrap();
    assert!(address.ip().is_loopback(), "{address}");
    assert_ne!(address.port(), 0);
    elo.event("tip", SYNC_TIMEOUT);

    let metrics = scrape(address);
    for line in [
        String::from("elo_header_tip_height 2001\n"),
        format!("elo_header_tip_work {chain_work}\n"),
        String::from("elo_header_chain_height 2001\n"),
        String::from("elo_header_presync_height 0\n"),
        String::from("elo_header_redownload_height 0\n"),
        String::from("elo_header_low_work_download{download=\"presync\"} 0\n"),
        String::from("elo_header_low_work_download{download=\"redownload\"} 0\n"),
        String::from("elo_peer_state{state=\"synced\"} 1\n"),
    ] {
        assert!(metrics.contains(&line), "{line}: {metrics}");
    }
    assert!(metrics.contains("elo_reconnects_total 0\n"), "{metrics}");

    elo.block_at(bitcoind.peer, 2001);
    settle(&bitcoind, &elo, 0);
    let metrics = scrape(address);
    for (direction, field) in [
        ("received", "bytessent_per_msg"),
        ("sent", "bytesrecv_per_msg"),
    ] {
        let mut expected = [0; COMMANDS.len() + 1];
        for (command, bytes) in per_message_bytes(&bitcoind, field) {
            let index = COMMANDS
                .iter()
                .position(|known| *known == command)
                .unwrap_or(COMMANDS.len());
            expected[index] += bytes;
        }
        for (command, &bytes) in COMMANDS.iter().zip(&expected[..COMMANDS.len()]) {
            let line =
                format!("elo_peer_{direction}_bytes_total{{command=\"{command}\"}} {bytes}\n");
            assert!(metrics.contains(&line), "{line}: {metrics}");
        }
        let actual_other: u64 = ["sendpackages", "ancpkginfo", "other"]
            .into_iter()
            .map(|command| {
                metric_u64(
                    &metrics,
                    &format!("elo_peer_{direction}_bytes_total{{command=\"{command}\"}}"),
                )
            })
            .sum();
        assert_eq!(
            actual_other,
            expected[COMMANDS.len()],
            "{direction}: {metrics}"
        );
    }
    assert!(
        metric_u64(
            &metrics,
            "elo_peer_sent_bytes_total{command=\"sendpackages\"}"
        ) > 0,
        "{metrics}"
    );
    for line in [
        "elo_block_height 2001\n",
        "elo_blocks_connected_total 2001\n",
        "elo_utxo_coins 2002\n",
        "elo_peer_received_messages_total{command=\"version\"} 1\n",
        "elo_peer_received_messages_total{command=\"verack\"} 1\n",
        "elo_peer_sent_messages_total{command=\"version\"} 1\n",
        "elo_peer_sent_messages_total{command=\"verack\"} 1\n",
        "elo_peer_sent_messages_total{command=\"sendpackages\"} 1\n",
        "elo_peer_sent_messages_total{command=\"sendheaders\"} 1\n",
    ] {
        assert!(metrics.contains(line), "{line}: {metrics}");
    }

    for line in [
        "elo_blocks_disconnected_total 0\n",
        "elo_chain_reorgs_total{kind=\"headers\"} 0\n",
        "elo_chain_reorgs_total{kind=\"blocks\"} 0\n",
    ] {
        assert!(metrics.contains(line), "{line}: {metrics}");
    }

    bitcoind.cli(&["invalidateblock", block_2001_hash]);
    let block_2_hash = bitcoind.cli(&["getblockhash", "2"]);
    let block_2 = bitcoind.cli(&["getblock", block_2_hash.trim_end(), "1"]);
    let coinbase_2_txid_little_endian = reverse_hex(array_string(&block_2, "tx", 0));
    let spend_three = format!(
        "0200000001{coinbase_2_txid_little_endian}0000000000ffffffff\
         03\
         002f6859000000000151\
         002f6859000000000151\
         002f6859000000000151\
         00000000"
    );
    bitcoind.cli(&["generateblock", "raw(51)", &format!("[\"{spend_three}\"]")]);
    bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let reorg_tip = elo.event("tip", SYNC_TIMEOUT);
    assert!(reorg_tip.contains(" height=2002 "), "{reorg_tip}");
    let best = bitcoind.cli(&["getbestblockhash"]);
    assert_eq!(
        elo.events("reorg"),
        [format!(
            "level=warn event=reorg peer={peer} fork_height=2000 old_height=2001 new_height=2002 \
             disconnected=1 old_hash={block_2001_hash} new_hash={}",
            best.trim_end()
        )]
    );
    elo.block_at(bitcoind.peer, 2002);
    settle(&bitcoind, &elo, 0);
    let metrics = scrape(address);
    for line in [
        "elo_block_height 2002\n",
        "elo_blocks_connected_total 2003\n",
        "elo_blocks_disconnected_total 1\n",
        "elo_chain_reorgs_total{kind=\"headers\"} 0\n",
        "elo_chain_reorgs_total{kind=\"blocks\"} 1\n",
        "elo_utxo_coins 2004\n",
    ] {
        assert!(metrics.contains(line), "{line}: {metrics}");
    }

    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    elo.event("end", END_TIMEOUT);
    let metrics = scrape(address);
    for line in [
        "elo_block_height 2002\n",
        "elo_blocks_connected_total 2003\n",
        "elo_blocks_disconnected_total 1\n",
        "elo_chain_reorgs_total{kind=\"headers\"} 0\n",
        "elo_chain_reorgs_total{kind=\"blocks\"} 1\n",
        "elo_utxo_coins 2004\n",
        "elo_peer_state{state=\"wait\"} 1\n",
        "elo_reconnects_total 1\n",
    ] {
        assert!(metrics.contains(line), "{line}: {metrics}");
    }
}

#[test]
fn getaddr_to_bitcoind_gets_23_percent_of_its_addresses_under_the_rate_limit() {
    let bitcoind = Bitcoind::start_with(&["-discover=0"]);
    let mut added = 0;
    for first in [
        1, 2, 3, 4, 5, 6, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
    ] {
        let result = bitcoind.cli(&["addpeeraddress", &format!("{first}.{first}.0.1"), "8333"]);
        if result.contains("\"success\": true") {
            added += 1;
        }
    }
    let expected = added * 23 / 100;
    assert!(expected >= 3, "{added}");
    let peer = bitcoind.peer.to_string();
    let elo = Elo::start_with(&["--metrics", "127.0.0.1:0", "--peer", &peer, "regtest"]);
    let listen = elo.event("metrics", SYNC_TIMEOUT);
    let address: std::net::SocketAddr = listen
        .strip_prefix("level=info event=metrics address=")
        .unwrap()
        .parse()
        .unwrap();

    let accepted = format!("elo_peer_addresses_total{{outcome=\"accepted\"}} {expected}\n");
    let start = std::time::Instant::now();
    let metrics = loop {
        let metrics = scrape(address);
        if metrics.contains(&accepted) {
            break metrics;
        }
        assert!(start.elapsed() < SYNC_TIMEOUT, "{accepted}: {metrics}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    for line in [
        "elo_peer_addresses_total{outcome=\"rate_limited\"} 0\n",
        "elo_peer_sent_messages_total{command=\"sendaddrv2\"} 1\n",
        "elo_peer_sent_messages_total{command=\"getaddr\"} 1\n",
        "elo_peer_received_messages_total{command=\"addrv2\"} 1\n",
        "elo_peer_received_messages_total{command=\"addr\"} 0\n",
    ] {
        assert!(metrics.contains(line), "{line}: {metrics}");
    }
    assert!(elo.events("end").is_empty());
}

#[test]
fn metrics_address_in_use_exits_with_1() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let mut elo = Elo::start_with(&["--metrics", &address, "--peer", "127.0.0.1", "regtest"]);
    let exit = elo.event("exit", END_TIMEOUT);
    assert!(
        exit.starts_with(&format!(
            "level=error event=exit reason=\"metrics: {address}: "
        )),
        "{exit}"
    );
    assert_eq!(elo.process.exit_code(), Some(1));
}

#[test]
fn blocks_from_bitcoind_are_downloaded_checked_and_logged() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "3", "raw(51)"]);
    let hashes: Vec<String> = (1..=3)
        .map(|height| {
            bitcoind
                .cli(&["getblockhash", &height.to_string()])
                .trim_end()
                .to_owned()
        })
        .collect();
    let elo = Elo::start(&bitcoind);
    elo.event("tip", SYNC_TIMEOUT);

    let first = elo.event("block", SYNC_TIMEOUT);
    assert_eq!(
        first,
        format!(
            "level=info event=block peer={} height=1 hash={} transactions=1",
            bitcoind.peer, hashes[0]
        )
    );
    let third = elo.block_at(bitcoind.peer, 3);
    assert_eq!(
        third,
        format!(
            "level=info event=block peer={} height=3 hash={} transactions=1",
            bitcoind.peer, hashes[2]
        )
    );

    wait_for_send_headers(&bitcoind, &elo);
    bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    let fourth = bitcoind.cli(&["getbestblockhash"]);
    let block = elo.event("block", SYNC_TIMEOUT);
    assert_eq!(
        block,
        format!(
            "level=info event=block peer={} height=4 hash={} transactions=1",
            bitcoind.peer,
            fourth.trim_end()
        )
    );
    let ends = elo.events("end");
    assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
}

#[test]
fn blocks_across_bip34_heights_and_witness_spends_pass_all_checks() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "126", "raw(51)"]);
    let block_1_hash = bitcoind.cli(&["getblockhash", "1"]);
    let block_1 = bitcoind.cli(&["getblock", block_1_hash.trim_end(), "1"]);
    let coinbase_txid = array_string(&block_1, "tx", 0);
    let coinbase_txid_le = reverse_hex(coinbase_txid);

    let p2wsh_op_true = "00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260";
    let legacy_spend = format!(
        "0200000001{coinbase_txid_le}0000000000ffffffff0100e1f5050000000022{p2wsh_op_true}00000000"
    );
    let block_127_json =
        bitcoind.cli(&["generateblock", "raw(51)", &format!("[\"{legacy_spend}\"]")]);
    let block_127_hash = string_field(&block_127_json, "hash");
    let block_127 = bitcoind.cli(&["getblock", block_127_hash, "1"]);
    let legacy_txid = array_string(&block_127, "tx", 1);
    let legacy_txid_le = reverse_hex(legacy_txid);

    let witness_spend = format!(
        "02000000000101{legacy_txid_le}0000000000ffffffff01c09ee60500000000015101015100000000"
    );
    let block_128_json = bitcoind.cli(&[
        "generateblock",
        "raw(51)",
        &format!("[\"{witness_spend}\"]"),
    ]);
    let block_128_hash = string_field(&block_128_json, "hash");

    let elo = Elo::start(&bitcoind);
    elo.event("tip", SYNC_TIMEOUT);

    assert_eq!(
        elo.block_at(bitcoind.peer, 128),
        format!(
            "level=info event=block peer={} height=128 hash={block_128_hash} transactions=2",
            bitcoind.peer
        )
    );
    let ends = elo.events("end");
    assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
}

#[test]
fn halving_fees_bip68_and_live_reorg_connect_and_disconnect_blocks() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "150", "raw(51)"]);
    let block_1_hash = bitcoind.cli(&["getblockhash", "1"]);
    let block_1 = bitcoind.cli(&["getblock", block_1_hash.trim_end(), "1"]);
    let cb_1_txid_le = reverse_hex(array_string(&block_1, "tx", 0));

    let block_2_hash = bitcoind.cli(&["getblockhash", "2"]);
    let block_2 = bitcoind.cli(&["getblock", block_2_hash.trim_end(), "1"]);
    let cb_2_txid_le = reverse_hex(array_string(&block_2, "tx", 0));

    let p2sh_op_true = "a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87";
    let p2wsh_op_true = "00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260";
    let tx_1 = format!(
        "0200000001{cb_1_txid_le}0000000000ffffffff\
         03\
         009435770000000017{p2sh_op_true}\
         009435770000000022{p2wsh_op_true}\
         0000000000000000066a04656c6f21\
         00000000"
    );
    let tx_1_decoded = bitcoind.cli(&["decoderawtransaction", &tx_1]);
    let tx_1_txid_le = reverse_hex(string_field(&tx_1_decoded, "txid"));

    let tx_2 = format!(
        "0200000001{tx_1_txid_le}0000000002015100000000\
         01\
         00b33f71000000000151\
         00000000"
    );
    let block_151_json = bitcoind.cli(&[
        "generateblock",
        "raw(51)",
        &format!("[\"{tx_1}\",\"{tx_2}\"]"),
    ]);
    let block_151_hash = string_field(&block_151_json, "hash");

    let tx_3 = format!(
        "02000000000101{tx_1_txid_le}010000000001000000\
         01\
         80a33a74000000000151\
         010151\
         00000000"
    );
    let block_152_json = bitcoind.cli(&["generateblock", "raw(51)", &format!("[\"{tx_3}\"]")]);
    let block_152_hash = string_field(&block_152_json, "hash");

    let elo = Elo::start(&bitcoind);
    elo.event("tip", SYNC_TIMEOUT);
    assert_eq!(
        elo.block_at(bitcoind.peer, 152),
        format!(
            "level=info event=block peer={} height=152 hash={block_152_hash} transactions=2",
            bitcoind.peer
        )
    );

    wait_for_send_headers(&bitcoind, &elo);
    bitcoind.cli(&["invalidateblock", block_151_hash]);
    let reorg_tx = format!(
        "0200000001{cb_2_txid_le}0000000000ffffffff\
         01\
         00286bee000000000151\
         00000000"
    );
    bitcoind.cli(&["generateblock", "raw(51)", &format!("[\"{reorg_tx}\"]")]);
    bitcoind.cli(&["generatetodescriptor", "2", "raw(51)"]);
    let reorg_153_hash = bitcoind.cli(&["getblockhash", "153"]);

    assert_eq!(
        elo.block_at(bitcoind.peer, 153),
        format!(
            "level=info event=block peer={} height=153 hash={} transactions=1",
            bitcoind.peer,
            reorg_153_hash.trim_end()
        )
    );
    let ends = elo.events("end");
    assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
}

#[test]
fn datadir_persists_headers_and_blocks_across_restart_and_rejects_corrupt_utxo_grid() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "60", "raw(51)"]);
    let hash_60 = bitcoind.cli(&["getblockhash", "60"]);
    let hash_60 = hash_60.trim_end();
    let peer = bitcoind.peer.to_string();

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-datadir-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let datadir_arg = datadir.0.to_str().unwrap();

    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--metrics",
            "127.0.0.1:0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let _ = elo.event("metrics", SYNC_TIMEOUT);
        let _ = elo.tip_at(bitcoind.peer, 60, hash_60);
        let _ = elo.block_at(bitcoind.peer, 60);
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }
    assert!(datadir.0.join("regtest").join("superblock").exists());
    assert!(
        datadir
            .0
            .join("regtest")
            .join("blocks")
            .join("blk00000.dat")
            .exists()
    );
    assert!(
        datadir
            .0
            .join("regtest")
            .join("undo")
            .join("rev00000.dat")
            .exists()
    );
    assert!(!datadir.0.join("regtest").join("filter_meta").exists());
    assert!(!datadir.0.join("regtest").join("filters").exists());
    assert!(datadir.0.join("regtest").join("utxo_grid").exists());

    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--metrics",
            "127.0.0.1:0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let listen = elo.event("metrics", SYNC_TIMEOUT);
        let address: std::net::SocketAddr = listen
            .strip_prefix("level=info event=metrics address=")
            .unwrap()
            .parse()
            .unwrap();
        let _ = elo.tip_at(bitcoind.peer, 60, hash_60);

        let metrics = scrape(address);
        assert!(metrics.contains("elo_block_height 60\n"), "{metrics}");
        assert!(
            metrics.contains("elo_peer_received_messages_total{command=\"headers\"} 1\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("elo_peer_received_bytes_total{command=\"headers\"} 103\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("elo_peer_sent_messages_total{command=\"getdata\"} 0\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("elo_peer_received_messages_total{command=\"block\"} 0\n"),
            "{metrics}"
        );

        let mut contender =
            Elo::start_with(&["--datadir", datadir_arg, "--peer", &peer, "regtest"]);
        let exit = contender.event("exit", END_TIMEOUT);
        assert!(
            exit.starts_with(&format!(
                "level=error event=exit reason=\"storage: {}: data directory is locked by another process\"",
                datadir.0.join("regtest").display()
            )),
            "{exit}"
        );
        assert_eq!(contender.process.exit_code(), Some(1));
        assert_eq!(contender.events("start").len(), 1);
        assert!(contender.events("ready").is_empty());

        let stale_45 = bitcoind.cli(&["getblockhash", "45"]);
        bitcoind.cli(&["invalidateblock", stale_45.trim_end()]);
        bitcoind.cli(&["generatetodescriptor", "17", "raw(52)"]);
        let hash_61 = bitcoind.cli(&["getblockhash", "61"]);
        let hash_61 = hash_61.trim_end();
        let _ = elo.tip_at(bitcoind.peer, 61, hash_61);
        let _ = elo.block_at(bitcoind.peer, 61);

        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }

    let hash_61 = bitcoind.cli(&["getblockhash", "61"]);
    let hash_61 = hash_61.trim_end();
    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--metrics",
            "127.0.0.1:0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let listen = elo.event("metrics", SYNC_TIMEOUT);
        let address: std::net::SocketAddr = listen
            .strip_prefix("level=info event=metrics address=")
            .unwrap()
            .parse()
            .unwrap();
        let _ = elo.tip_at(bitcoind.peer, 61, hash_61);
        let metrics = scrape(address);
        assert!(metrics.contains("elo_block_height 61\n"), "{metrics}");
        assert!(
            metrics.contains("elo_peer_received_bytes_total{command=\"headers\"} 103\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("elo_peer_sent_messages_total{command=\"getdata\"} 0\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("elo_peer_received_messages_total{command=\"block\"} 0\n"),
            "{metrics}"
        );
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }

    {
        let grid_path = datadir.0.join("regtest").join("utxo_grid");
        let mut bytes = std::fs::read(&grid_path).unwrap();
        assert!(!bytes.is_empty());
        for byte in bytes.iter_mut().step_by(4096) {
            *byte ^= 0xff;
        }
        std::fs::write(&grid_path, &bytes).unwrap();
    }

    {
        let mut corrupt = Elo::start_with(&["--datadir", datadir_arg, "--peer", &peer, "regtest"]);
        let exit = corrupt.event("exit", END_TIMEOUT);
        assert!(
            exit.starts_with(&format!(
                "level=error event=exit reason=\"storage: {}: corrupt store: unspent transaction output (UTXO) set is damaged; restore from backup or resync in a fresh data directory\"",
                datadir.0.join("regtest").display()
            )),
            "{exit}"
        );
        assert_eq!(corrupt.process.exit_code(), Some(1));
        assert_eq!(corrupt.events("start").len(), 1);
        assert!(corrupt.events("ready").is_empty());
    }
}

#[test]
fn sigkill_mid_sync_recovers_and_utxo_set_matches_bitcoind_gettxoutsetinfo() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "50", "raw(51)"]);

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-sigkill-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();
    let datadir_arg = datadir.0.to_str().unwrap();
    let peer = bitcoind.peer.to_string();

    let kill_height: u32 = 25;

    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--nursery-bytes",
            "2048",
            "--metrics",
            "127.0.0.1:0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        loop {
            let Some(line) = elo.event_by("block", deadline) else {
                panic!(
                    "elo did not reach kill height {kill_height} before timeout: {:?}",
                    elo.read.borrow()
                );
            };
            if let Some(h) = block_event_height(&line)
                && h >= kill_height
            {
                elo.process.signal("KILL");
                break;
            }
        }
        assert_eq!(elo.process.exit_code(), None);
    }

    bitcoind.cli(&["generatetodescriptor", "55", "raw(51)"]);
    for index in 1..=15u8 {
        let h_str = index.to_string();
        let block_hash = bitcoind.cli(&["getblockhash", &h_str]);
        let block_json = bitcoind.cli(&["getblock", block_hash.trim_end(), "1"]);
        let cb_txid_le = reverse_hex(array_string(&block_json, "tx", 0));
        let spend_tx = format!(
            "0200000001{cb_txid_le}0000000000ffffffff\
             03\
             00943577000000000151\
             00e1f50500000000025152\
             0000000000000000036a01{index:02x}\
             00000000"
        );
        bitcoind.cli(&["generateblock", "raw(51)", &format!("[\"{spend_tx}\"]")]);
    }

    let info = bitcoind.cli(&["gettxoutsetinfo", "hash_serialized_3"]);
    let expected_height = usize::try_from(u64_field(&info, "height")).unwrap();
    assert_eq!(expected_height, 120);
    let expected_bestblock = string_field(&info, "bestblock").to_string();
    let expected_txouts = u64_field(&info, "txouts");

    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--nursery-bytes",
            "2048",
            "--rpc",
            "127.0.0.1:0",
            "--metrics",
            "127.0.0.1:0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let listen = elo.event("metrics", SYNC_TIMEOUT);
        let address: std::net::SocketAddr = listen
            .strip_prefix("level=info event=metrics address=")
            .unwrap()
            .parse()
            .unwrap();
        let elo_port = rpc_address(&elo).port();
        let _ = elo.tip_at(
            bitcoind.peer,
            u32::try_from(expected_height).unwrap(),
            &expected_bestblock,
        );
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        let expected_height_line = format!("elo_block_height {expected_height}\n");
        let metrics = loop {
            let body = scrape(address);
            if body.contains(&expected_height_line) {
                break body;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "elo did not finish connecting blocks after SIGKILL recovery: {body}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        assert!(
            metrics.contains(&format!("elo_utxo_coins {expected_txouts}\n")),
            "{metrics}"
        );
        assert!(
            metric_value(&metrics, "elo_utxo_flushes_total") > 0,
            "{metrics}"
        );
        assert!(
            metric_value(&metrics, "elo_utxo_flush_bytes_total") > 0,
            "{metrics}"
        );
        assert!(
            metric_value(&metrics, "elo_utxo_compaction_bytes_total") > 0,
            "{metrics}"
        );
        for args in [
            &["gettxoutsetinfo"] as &[&str],
            &["gettxoutsetinfo", "hash_serialized_3"],
            &["gettxoutsetinfo", "none"],
        ] {
            let output = cli_command(
                &[
                    "-regtest",
                    &format!("-datadir={datadir_arg}"),
                    &format!("-rpcport={elo_port}"),
                ],
                args,
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{args:?}: {stderr}");
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                without_disk_size(&bitcoind.cli(args)),
                "{args:?}"
            );
        }
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }
}

fn rpc_address(elo: &Elo) -> std::net::SocketAddr {
    let event = elo.event("rpc", SYNC_TIMEOUT);
    let fields = event.strip_prefix("level=info event=rpc address=").unwrap();
    fields.split_once(' ').unwrap().0.parse().unwrap()
}

fn without_disk_size(text: &str) -> String {
    let (fields, _) = text.split_once(",\n  \"disk_size\": ").unwrap();
    format!("{fields}\n}}\n")
}

#[test]
fn rpc_matches_bitcoind_via_bitcoin_cli_and_stops_cleanly() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "5", "raw(51)"]);
    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-rpc-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();
    let datadir_arg = datadir.0.to_str().unwrap();
    let peer = bitcoind.peer.to_string();

    let mut elo = Elo::start_with(&[
        "--datadir",
        datadir_arg,
        "--rpc",
        "127.0.0.1:0",
        "--peer",
        &peer,
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let (rpc_addr, rest) = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .unwrap()
        .split_once(" cookie=")
        .unwrap();
    let rpc_cookie = rest.split_once(" allowip=").unwrap().0;
    let rpc_address: std::net::SocketAddr = rpc_addr.parse().unwrap();
    let cookie_path = datadir.0.join("regtest").join(".cookie");
    assert_eq!(rpc_cookie.trim_matches('"'), cookie_path.to_str().unwrap());
    assert!(cookie_path.exists());

    let best_hash = bitcoind.cli(&["getbestblockhash"]);
    let best_hash = best_hash.trim_end();
    let _ = elo.tip_at(bitcoind.peer, 5, best_hash);
    let _ = elo.block_at(bitcoind.peer, 5);

    let elo_rpc = |args: &[&str]| {
        cli_command(
            &[
                "-regtest",
                &format!("-datadir={}", datadir.0.display()),
                &format!("-rpcport={}", rpc_address.port()),
            ],
            args,
        )
    };
    let elo_cli = |args: &[&str]| {
        let output = elo_rpc(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    assert_eq!(
        elo_cli(&["getblockcount"]),
        bitcoind.cli(&["getblockcount"])
    );
    assert_eq!(
        elo_cli(&["getbestblockhash"]),
        bitcoind.cli(&["getbestblockhash"])
    );

    for height in ["0", "2", "5"] {
        assert_eq!(
            elo_cli(&["getblockhash", height]),
            bitcoind.cli(&["getblockhash", height]),
            "getblockhash {height}"
        );
    }
    assert_eq!(
        elo_cli(&["-named", "getblockhash", "height=3"]),
        bitcoind.cli(&["getblockhash", "3"])
    );
    for bad_height in ["6", "-1"] {
        let out = elo_rpc(&["getblockhash", bad_height]);
        assert!(!out.status.success(), "{bad_height}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("error code: -8"), "{stderr}");
    }

    for height in ["0", "2", "5"] {
        let hash = bitcoind.cli(&["getblockhash", height]);
        let hash = hash.trim_end();
        assert_eq!(
            elo_cli(&["getblockheader", hash, "false"]),
            bitcoind.cli(&["getblockheader", hash, "false"]),
            "getblockheader hex {height}"
        );

        let elo_hdr = elo_cli(&["getblockheader", hash]);
        let core_hdr = bitcoind.cli(&["getblockheader", hash]);
        for key in [
            "hash",
            "versionHex",
            "merkleroot",
            "bits",
            "target",
            "chainwork",
        ] {
            assert_eq!(
                string_field(&elo_hdr, key),
                string_field(&core_hdr, key),
                "height {height} field {key}"
            );
        }
        for key in [
            "confirmations",
            "height",
            "version",
            "time",
            "mediantime",
            "nonce",
            "nTx",
        ] {
            assert_eq!(
                raw_field(&elo_hdr, key),
                raw_field(&core_hdr, key),
                "height {height} field {key}"
            );
        }
        let elo_diff: f64 = raw_field(&elo_hdr, "difficulty").parse().unwrap();
        let core_diff: f64 = raw_field(&core_hdr, "difficulty").parse().unwrap();
        assert!(
            (elo_diff - core_diff).abs() < 1e-24,
            "{elo_diff} {core_diff}"
        );
        if height == "0" {
            assert!(!elo_hdr.contains("\"previousblockhash\""));
        } else {
            assert_eq!(
                string_field(&elo_hdr, "previousblockhash"),
                string_field(&core_hdr, "previousblockhash")
            );
        }
        if height == "5" {
            assert!(!elo_hdr.contains("\"nextblockhash\""));
        } else {
            assert_eq!(
                string_field(&elo_hdr, "nextblockhash"),
                string_field(&core_hdr, "nextblockhash")
            );
        }
    }

    let hash_2 = bitcoind.cli(&["getblockhash", "2"]);
    let hash_2 = hash_2.trim_end();
    assert_eq!(
        elo_cli(&[
            "-named",
            "getblockheader",
            &format!("blockhash={hash_2}"),
            "verbose=false",
        ]),
        bitcoind.cli(&["getblockheader", hash_2, "false"])
    );

    let unknown = elo_rpc(&["getblockheader", &"0".repeat(64)]);
    assert!(!unknown.status.success());
    let unknown_err = String::from_utf8_lossy(&unknown.stderr);
    assert!(unknown_err.contains("error code: -5"), "{unknown_err}");

    let elo_info = elo_cli(&["getblockchaininfo"]);
    let core_info = bitcoind.cli(&["getblockchaininfo"]);
    for key in ["chain", "bestblockhash", "bits", "target", "chainwork"] {
        assert_eq!(
            string_field(&elo_info, key),
            string_field(&core_info, key),
            "getblockchaininfo {key}"
        );
    }
    for key in [
        "blocks",
        "headers",
        "time",
        "mediantime",
        "initialblockdownload",
        "pruned",
    ] {
        assert_eq!(
            raw_field(&elo_info, key),
            raw_field(&core_info, key),
            "getblockchaininfo {key}"
        );
    }
    let elo_info_diff: f64 = raw_field(&elo_info, "difficulty").parse().unwrap();
    let core_info_diff: f64 = raw_field(&core_info, "difficulty").parse().unwrap();
    assert!((elo_info_diff - core_info_diff).abs() < 1e-24);
    let elo_progress: f64 = raw_field(&elo_info, "verificationprogress")
        .parse()
        .unwrap();
    let core_progress: f64 = raw_field(&core_info, "verificationprogress")
        .parse()
        .unwrap();
    assert!(
        (elo_progress - core_progress).abs() < 1e-6,
        "{elo_progress} {core_progress}"
    );
    let elo_size_on_disk: u64 = raw_field(&elo_info, "size_on_disk").parse().unwrap();
    assert!(elo_size_on_disk > 0, "{elo_info}");
    assert!(elo_info.contains("\"warnings\": ["), "{elo_info}");

    let mut unauth = std::net::TcpStream::connect(rpc_address).unwrap();
    std::io::Write::write_all(
        &mut unauth,
        b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
    )
    .unwrap();
    let mut unauth_reply = String::new();
    std::io::Read::read_to_string(&mut unauth, &mut unauth_reply).unwrap();
    assert!(
        unauth_reply.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
        "{unauth_reply}"
    );
    assert!(
        unauth_reply.contains("WWW-Authenticate: Basic realm=\"jsonrpc\"\r\n"),
        "{unauth_reply}"
    );

    let bad_creds = cli_command(
        &[
            "-regtest",
            "-rpcuser=wrong",
            "-rpcpassword=wrong",
            &format!("-rpcport={}", rpc_address.port()),
        ],
        &["getblockcount"],
    );
    assert!(!bad_creds.status.success());
    let bad_creds_err = String::from_utf8_lossy(&bad_creds.stderr);
    assert!(
        bad_creds_err.contains("Authorization failed"),
        "{bad_creds_err}"
    );

    assert_eq!(elo_cli(&["stop"]), "elo stopping\n");
    assert_eq!(
        elo.event("stop", END_TIMEOUT),
        "level=info event=stop reason=rpc"
    );
    assert_eq!(elo.process.exit_code(), Some(0));
    assert!(!cookie_path.exists());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let persisted_height = runtime.block_on(async {
        let (owner, persisted) = elo::chain::ChainOwner::open_with_nursery_bytes(
            elo::chainparams::Network::Regtest,
            datadir.0.join("regtest"),
            now,
            elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
        )
        .await
        .unwrap();
        let height = persisted.snapshot().block_count();
        drop(persisted);
        owner.shutdown_without_flush().await.unwrap();
        height
    });
    assert_eq!(persisted_height, 5);
}

#[test]
fn blocks_that_elo_generates_match_bitcoind_and_submitblock_gives_its_reasons() {
    let bitcoind = Bitcoind::start();
    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-mining-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();
    let elo = Elo::start_with(&[
        "--datadir",
        datadir.0.to_str().unwrap(),
        "--rpc",
        "127.0.0.1:0",
        "--bind",
        "127.0.0.1:0",
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let rpc_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .parse()
        .unwrap();
    let base_args = [
        String::from("-regtest"),
        format!("-datadir={}", datadir.0.display()),
        format!("-rpcport={}", rpc_address.port()),
    ];
    let elo_rpc = |args: &[&str]| cli_command(&base_args.each_ref().map(String::as_str), args);
    let elo_cli = |args: &[&str]| {
        let output = elo_rpc(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };
    let submit = |hex: &str| {
        let ours = elo_cli(&["submitblock", hex]);
        assert_eq!(bitcoind.cli(&["submitblock", hex]), ours);
        String::from(ours.trim_end())
    };
    let best = || {
        let best = elo_cli(&["getbestblockhash"]);
        assert_eq!(best, bitcoind.cli(&["getbestblockhash"]));
        String::from(best.trim_end())
    };

    let genesis = bitcoind.cli(&["getbestblockhash"]);
    assert_eq!(elo_cli(&["getbestblockhash"]), genesis);

    let witness_true = "bcrt1qft5p2uhsdcdc3l2ua4ap5qqfg4pjaqlp250x7us7a8qqhrxrxfsqseac85";
    let generated = elo_cli(&["generatetoaddress", "101", witness_true]);
    let generated: Vec<&str> = generated
        .split('"')
        .filter(|part| part.len() == 64)
        .collect();
    assert_eq!(generated.len(), 101);
    for hash in &generated {
        let hex = elo_cli(&["getblock", hash, "0"]);
        assert_eq!(bitcoind.cli(&["submitblock", hex.trim_end()]), "");
    }
    assert_eq!(best(), generated[100]);

    let coinbase = bitcoind.cli(&["getblock", generated[0], "1"]);
    let coinbase = array_strings(&coinbase, "tx").remove(0);
    let spend = format!(
        "02000000000101{}0000000000ffffffff01f0ca052a01000000015101015100000000",
        reverse_hex(coinbase)
    );
    for transactions in [format!("[\"{spend}\"]"), String::from("[]")] {
        let mined = elo_cli(&["generateblock", witness_true, &transactions]);
        let hash = string_field(&mined, "hash");
        let hex = elo_cli(&["getblock", hash, "0"]);
        assert_eq!(bitcoind.cli(&["submitblock", hex.trim_end()]), "");
        assert_eq!(best(), hash);
    }

    let tip = best();
    let info = bitcoind.cli(&["getblockheader", &tip]);
    let time = u32::try_from(u64_field(&info, "time")).unwrap();
    let prev = display_hex_to_bytes(&tip);
    let subsidy = regtest_subsidy(104);
    let block = |prev: [u8; 32], time: u32, coinbase: Vec<u8>| {
        let merkle_root = bitcoin_hashes::sha256d::Hash::hash(&coinbase).to_byte_array();
        let (header, _) = mine_regtest_header(prev, merkle_root, time);
        format!("{}01{}", hex_bytes(&header), hex_bytes(&coinbase))
    };
    let coinbase_of = |height: usize, value: u64| encode_coinbase_tx(height, value, &[0x51]);
    let good = block(prev, time + 1, coinbase_of(104, subsidy));
    let mut mutated = good.clone();
    mutated.replace_range(mutated.len() - 1.., "1");
    let greedy = block(prev, time + 1, coinbase_of(104, subsidy + 1));
    for (hex, reason) in [
        (tip_hex(&bitcoind, &tip), "duplicate"),
        (
            block([7; 32], time + 1, coinbase_of(104, subsidy)),
            "prev-blk-not-found",
        ),
        (block(prev, 1, coinbase_of(104, subsidy)), "time-too-old"),
        (
            block(prev, time + 100_000, coinbase_of(104, subsidy)),
            "time-too-new",
        ),
        (mutated, "bad-txnmrklroot"),
        (
            block(prev, time + 2, coinbase_of(105, subsidy)),
            "bad-cb-height",
        ),
        (greedy, "bad-cb-amount"),
    ] {
        assert_eq!(submit(&hex), reason);
        assert_eq!(best(), tip);
    }
    assert_eq!(submit(&good), "");
    assert_ne!(best(), tip);
    let sibling = block(prev, time + 3, coinbase_of(104, subsidy - 1));
    assert_eq!(submit(&sibling), "inconclusive");
    let header: Vec<u8> = (0..160)
        .step_by(2)
        .map(|index| u8::from_str_radix(&sibling[index..index + 2], 16).unwrap())
        .collect();
    let sibling_hash = bitcoin_hashes::sha256d::Hash::hash(&header).to_byte_array();
    let child = block(
        sibling_hash,
        time + 4,
        coinbase_of(105, regtest_subsidy(105)),
    );
    assert_eq!(submit(&child), "");
    assert_eq!(best(), elo_cli(&["getblockhash", "105"]).trim_end());

    let garbage = elo_rpc(&["submitblock", "00"]);
    let expected = bitcoind.rpc(&["submitblock", "00"]);
    assert_eq!(garbage.status.code(), expected.status.code());
    assert_eq!(garbage.stderr, expected.stderr);

    elo_cli(&["generatetoaddress", "2", witness_true]);
    bitcoind.cli(&["generatetodescriptor", "4", "raw(51)"]);
    assert_eq!(elo_cli(&["addnode", &bitcoind.peer.to_string(), "add"]), "");
    let mined = bitcoind.cli(&["getbestblockhash"]);
    let _ = elo.tip_at(bitcoind.peer, 109, mined.trim_end());
    let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
    while elo_cli(&["getbestblockhash"]) != mined {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let next = elo_cli(&["generatetoaddress", "1", witness_true]);
    let next = next.split('"').nth(1).unwrap();
    let relay_deadline = std::time::Instant::now() + SYNC_TIMEOUT;
    while bitcoind.cli(&["getbestblockhash"]).trim_end() != next {
        assert!(std::time::Instant::now() < relay_deadline);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(best(), next);
    let ends = elo.events("end");
    assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
    elo_cli(&["stop"]);
}

#[test]
fn wait_rpcs_give_the_answers_of_bitcoind_across_new_blocks_and_a_reorganization() {
    let bitcoind = Bitcoind::start();
    let cookie = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-wait-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&cookie.0).unwrap();
    let cookie_path = cookie.0.join("cookie");
    let elo = Elo::start_with(&[
        "--rpc",
        "127.0.0.1:0",
        "--rpc-cookie",
        cookie_path.to_str().unwrap(),
        "--connect",
        &bitcoind.peer.to_string(),
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let rpc_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .parse()
        .unwrap();
    let base_args = [
        String::from("-regtest"),
        format!("-rpccookiefile={}", cookie_path.display()),
        format!("-rpcport={}", rpc_address.port()),
        String::from("-rpcclienttimeout=0"),
    ];
    let elo_rpc = |args: &[&str]| cli_command(&base_args.each_ref().map(String::as_str), args);
    let genesis = bitcoind.cli(&["getbestblockhash"]);
    let genesis = genesis.trim_end();
    let _ = elo.tip_at(bitcoind.peer, 0, genesis);

    let compare = |args: &[&str]| {
        let ours = elo_rpc(args);
        let theirs = bitcoind.rpc(args);
        assert_eq!(ours.status.code(), theirs.status.code(), "{args:?}");
        assert_eq!(ours.stdout, theirs.stdout, "{args:?}");
    };
    let limit = SYNC_TIMEOUT.as_millis().to_string();
    let follow = |wait: &[&str], work: &dyn Fn()| {
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| elo_rpc(wait));
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(!waiting.is_finished(), "{wait:?} did not wait");
            work();
            let ours = waiting.join().unwrap();
            assert_eq!(ours.stdout, bitcoind.rpc(wait).stdout, "{wait:?}");
        });
    };
    let mine = || {
        bitcoind.cli(&["generatetodescriptor", "1", "raw(51)"]);
    };
    follow(&["waitfornewblock", &limit, genesis], &mine);
    follow(&["waitforblockheight", "2", &limit], &mine);
    let old_tip = bitcoind.cli(&["getbestblockhash"]);
    let old_tip = old_tip.trim_end();
    follow(&["waitfornewblock", &limit, old_tip], &|| {
        bitcoind.cli(&["invalidateblock", old_tip]);
        bitcoind.cli(&["generatetodescriptor", "2", "raw(52)"]);
    });
    let tip = bitcoind.cli(&["getbestblockhash"]);
    let tip = tip.trim_end();
    for args in [
        &["waitfornewblock", "50"][..],
        &["waitfornewblock", "0", old_tip],
        &["waitforblock", tip],
        &["waitforblock", old_tip, "50"],
        &["waitforblockheight", "-1"],
        &["waitforblockheight", "4", "50"],
        &["waitfornewblock", "-1"],
        &["waitfornewblock", "2147483648"],
        &["waitfornewblock", "0", "00"],
        &["waitforblock", "00"],
        &["waitforblockheight", "2147483648"],
        &["waitforblockheight", "3", "-1"],
    ] {
        compare(args);
    }
    assert!(elo_rpc(&["stop"]).status.success());
}

#[test]
fn peer_control_rpcs_manage_the_connection_and_give_the_answers_of_bitcoind() {
    let bitcoind = Bitcoind::start();
    let peer = bitcoind.peer.to_string();
    let cookie = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-peer-control-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&cookie.0).unwrap();
    let cookie_path = cookie.0.join("cookie");
    let mut elo = Elo::start_with(&[
        "--rpc",
        "127.0.0.1:0",
        "--rpc-cookie",
        cookie_path.to_str().unwrap(),
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let rpc_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .parse()
        .unwrap();
    let base_args = [
        String::from("-regtest"),
        format!("-rpccookiefile={}", cookie_path.display()),
        format!("-rpcport={}", rpc_address.port()),
    ];
    let elo_rpc = |args: &[&str]| cli_command(&base_args.each_ref().map(String::as_str), args);
    let elo_cli = |args: &[&str]| {
        let output = elo_rpc(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };

    for args in [
        &["listbanned"][..],
        &["setban", "1.2.3.4/24", "add", "60"],
        &["setban", "1.2.3.0/24", "add"],
        &["setban", "1.2.3.4", "add"],
        &["setban", "1.2.3.4/32", "add"],
        &["setban", "1.2.0.0/255.255.0.0", "add"],
        &["setban", "2a00:1450::1", "add"],
        &["setban", "1.2.3.4/33", "add"],
        &["setban", "::1/129", "add"],
        &["setban", "1.2.3.4/255.0.255.0", "add"],
        &["setban", "5.5.5.5", "add", "1", "true"],
        &["setban", "1.2.3.4/255.255.255.0", "remove"],
        &["setban", "1.2.3.4/255.255.255.0", "remove"],
        &["disconnectnode", "9.9.9.9:1"],
        &["disconnectnode", "", "99"],
        &["disconnectnode", "9.9.9.9:1", "99"],
        &["addnode", "127.0.0.1:1", "remove"],
        &["getaddednodeinfo", "127.0.0.1:1"],
        &["getaddednodeinfo"],
        &["addnode", "127.0.0.1:1", "add"],
        &["addnode", "127.0.0.1:1", "add"],
        &["getaddednodeinfo", "127.0.0.1:1"],
        &["addnode", "127.0.0.1:1", "remove"],
    ] {
        let ours = elo_rpc(args);
        let theirs = bitcoind.rpc(args);
        assert_eq!(ours.status.code(), theirs.status.code(), "{args:?}");
        assert_eq!(
            String::from_utf8(ours.stdout),
            String::from_utf8(theirs.stdout),
            "{args:?}"
        );
        assert_eq!(
            String::from_utf8(ours.stderr),
            String::from_utf8(theirs.stderr),
            "{args:?}"
        );
    }
    let banned = |list: &str| -> Vec<(String, u64)> {
        list.split("\"address\"")
            .skip(1)
            .map(|entry| {
                let address = String::from(entry.split('"').nth(1).unwrap());
                (address, u64_field(entry, "ban_duration"))
            })
            .collect()
    };
    let ours = banned(&elo_cli(&["listbanned"]));
    assert_eq!(ours.len(), 3);
    assert_eq!(ours, banned(&bitcoind.cli(&["listbanned"])));
    for output in [elo_cli(&["clearbanned"]), bitcoind.cli(&["clearbanned"])] {
        assert_eq!(output, "");
    }
    assert_eq!(elo_cli(&["listbanned"]), "[\n]\n");

    bitcoind.cli(&["generatetodescriptor", "2", "raw(51)"]);
    let tip = bitcoind.cli(&["getbestblockhash"]);
    assert_eq!(elo_cli(&["addnode", &peer, "add"]), "");
    let _ = elo.tip_at(bitcoind.peer, 2, tip.trim_end());
    assert!(elo_cli(&["getaddednodeinfo", &peer]).contains("\"outbound\""));
    assert!(elo_cli(&["getpeerinfo"]).contains("\"connection_type\": \"manual\""));

    assert_eq!(elo_cli(&["disconnectnode", &peer]), "");
    let end = elo.event("end", END_TIMEOUT);
    assert!(end.contains("disconnect requested over RPC"), "{end}");
    elo.event("version", SYNC_TIMEOUT);

    assert_eq!(elo_cli(&["setban", "127.0.0.0/8", "add"]), "");
    let end = elo.event("end", END_TIMEOUT);
    assert!(end.contains("peer address is banned"), "{end}");
    assert_eq!(elo_cli(&["getconnectioncount"]), "0\n");
    assert_eq!(
        elo_rpc(&["addnode", &peer, "onetry"]).status.code(),
        Some(8)
    );
    assert_eq!(elo_cli(&["setban", "127.0.0.0/8", "remove"]), "");
    elo.event("version", SYNC_TIMEOUT);

    assert_eq!(elo_cli(&["addnode", &peer, "remove"]), "");
    assert_eq!(elo_cli(&["getaddednodeinfo"]), "[\n]\n");
    let id = u64_field(&elo_cli(&["getpeerinfo"]), "id").to_string();
    assert_eq!(elo_cli(&["disconnectnode", "", &id]), "");
    elo.event("end", END_TIMEOUT);
    assert_eq!(elo_cli(&["getconnectioncount"]), "0\n");

    assert_eq!(elo_cli(&["addnode", &peer, "onetry", "false"]), "");
    let version = elo.event("version", SYNC_TIMEOUT);
    assert!(version.contains("transport=v1"), "{version}");
    assert_eq!(elo_cli(&["getaddednodeinfo"]), "[\n]\n");

    let totals = elo_cli(&["getnettotals"]);
    assert!(u64_field(&totals, "totalbytesrecv") > 0, "{totals}");
    assert!(u64_field(&totals, "totalbytessent") > 0, "{totals}");
    assert!(u64_field(&totals, "timemillis") > 0, "{totals}");
    assert!(totals.contains("\"timeframe\": 86400"), "{totals}");

    let addrman = elo_cli(&["getaddrmaninfo"]);
    for key in ["ipv4", "ipv6", "onion", "i2p", "cjdns", "all_networks"] {
        assert!(addrman.contains(&format!("\"{key}\"")), "{addrman}");
    }
    assert_eq!(elo_cli(&["getnodeaddresses", "0", "i2p"]), "[\n]\n");
    assert_eq!(elo_cli(&["getnodeaddresses", "0", "cjdns"]), "[\n]\n");
    assert_eq!(elo_cli(&["ping"]), "");

    assert_eq!(elo_cli(&["setnetworkactive", "false"]), "false\n");
    elo.event("end", END_TIMEOUT);
    assert_eq!(elo_cli(&["getconnectioncount"]), "0\n");
    assert!(elo_cli(&["getnetworkinfo"]).contains("\"networkactive\": false"));
    assert_eq!(elo_cli(&["setnetworkactive", "true"]), "true\n");
    assert!(elo_cli(&["getnetworkinfo"]).contains("\"networkactive\": true"));

    assert_eq!(elo_cli(&["stop"]), "elo stopping\n");
    assert_eq!(elo.process.exit_code(), Some(0));
}

fn tip_hex(bitcoind: &Bitcoind, hash: &str) -> String {
    let hex = bitcoind.cli(&["getblock", hash, "0"]);
    String::from(hex.trim_end())
}

#[test]
fn rpc_without_datadir_requires_cookie_flag_and_works_with_rpccookiefile() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "2", "raw(51)"]);
    let peer = bitcoind.peer.to_string();

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--rpc", "127.0.0.1:0", "--peer", &peer, "regtest"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    let cookie_dir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-rpc-cookie-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&cookie_dir.0).unwrap();
    let cookie_path = cookie_dir.0.join("elo.cookie");
    let cookie_arg = cookie_path.to_str().unwrap();

    let mut elo = Elo::start_with(&[
        "--rpc",
        "127.0.0.1:0",
        "--rpc-cookie",
        cookie_arg,
        "--peer",
        &peer,
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let (rpc_addr, rest) = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .unwrap()
        .split_once(" cookie=")
        .unwrap();
    let rpc_cookie = rest.split_once(" allowip=").unwrap().0;
    let rpc_address: std::net::SocketAddr = rpc_addr.parse().unwrap();
    assert_eq!(rpc_cookie.trim_matches('"'), cookie_arg);
    assert!(cookie_path.exists());

    let best_hash = bitcoind.cli(&["getbestblockhash"]);
    let best_hash = best_hash.trim_end();
    let _ = elo.tip_at(bitcoind.peer, 2, best_hash);
    for expected_height in 1..=2 {
        let line = elo.event("block", SYNC_TIMEOUT);
        let prefix = format!(
            "level=info event=block peer={} height={expected_height} ",
            bitcoind.peer
        );
        assert!(line.starts_with(&prefix), "{line}");
    }

    let elo_cli = |args: &[&str]| {
        let output = cli_command(
            &[
                "-regtest",
                &format!("-rpccookiefile={cookie_arg}"),
                &format!("-rpcport={}", rpc_address.port()),
            ],
            args,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    assert_eq!(
        elo_cli(&["getblockcount"]),
        bitcoind.cli(&["getblockcount"])
    );
    assert_eq!(
        elo_cli(&["getbestblockhash"]),
        bitcoind.cli(&["getbestblockhash"])
    );
    let hash_1 = bitcoind.cli(&["getblockhash", "1"]);
    let no_datadir_block = cli_command(
        &[
            "-regtest",
            &format!("-rpccookiefile={cookie_arg}"),
            &format!("-rpcport={}", rpc_address.port()),
        ],
        &["getblock", hash_1.trim_end()],
    );
    assert!(!no_datadir_block.status.success());
    let no_datadir_err = String::from_utf8_lossy(&no_datadir_block.stderr);
    assert!(
        no_datadir_err.contains("error code: -1"),
        "{no_datadir_err}"
    );
    assert_eq!(elo_cli(&["stop"]), "elo stopping\n");
    assert_eq!(elo.process.exit_code(), Some(0));
    assert!(!cookie_path.exists());
}

#[test]
fn serves_rpc_to_users_without_a_file_and_refuses_what_bitcoind_refuses() {
    const PASSWORD: &str = "correct:horse";
    const RPC_AUTH: &str = "alice:f7efda5c189b999524f151318c0c86d5$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";

    let bitcoind = Bitcoind::start_with(&[&format!("-rpcauth={RPC_AUTH}")]);
    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-rpc-auth-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();
    let mut elo = Elo::start_with(&[
        "--datadir",
        datadir.0.to_str().unwrap(),
        "--rpc",
        "127.0.0.1:0",
        "--rpc-auth",
        RPC_AUTH,
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let elo_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(!datadir.0.join("regtest").join(".cookie").exists());

    let run = |port: u16, user: &str, password: &str, command: &str| {
        cli_command(
            &[
                "-regtest",
                &format!("-rpcport={port}"),
                &format!("-rpcuser={user}"),
                &format!("-rpcpassword={password}"),
            ],
            &[command],
        )
    };
    for port in [bitcoind.rpc_port, elo_address.port()] {
        let accepted = run(port, "alice", PASSWORD, "getblockcount");
        assert_eq!(String::from_utf8_lossy(&accepted.stdout), "0\n", "{port}");
        for (user, password) in [("alice", "correct"), ("bob", PASSWORD)] {
            let refused = run(port, user, password, "getblockcount");
            let stderr = String::from_utf8_lossy(&refused.stderr);
            assert!(!refused.status.success(), "{port} {user}:{password}");
            assert!(stderr.contains("Authorization failed"), "{stderr}");
        }
    }
    let stopped = run(elo_address.port(), "alice", PASSWORD, "stop");
    assert_eq!(String::from_utf8_lossy(&stopped.stdout), "elo stopping\n");
    assert_eq!(elo.process.exit_code(), Some(0));
}

#[test]
fn rejects_a_bad_signature_that_the_peer_did_not_verify() {
    let secret = secp256k1::SecretKey::from_secret_bytes([7; 32]).unwrap();
    let public_key = secp256k1::PublicKey::from_secret_key(&secret).serialize();
    let mut pay_to_key = vec![u8::try_from(public_key.len()).unwrap()];
    pay_to_key.extend_from_slice(&public_key);
    pay_to_key.push(0xac);
    let mut signature = secp256k1::ecdsa::sign(secp256k1::Message::from_digest([9; 32]), &secret)
        .serialize_der()
        .to_vec();
    signature.push(0x01);
    let mut bad_script_sig = vec![u8::try_from(signature.len()).unwrap()];
    bad_script_sig.extend_from_slice(&signature);

    let genesis_hash =
        display_hex_to_bytes("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
    let genesis_time = 1_296_688_602_u32;

    let total_blocks = 2_125_usize;
    let mut raw_blocks = Vec::with_capacity(total_blocks);
    let mut raw_headers = Vec::with_capacity(total_blocks);
    let mut hashes_display = Vec::with_capacity(total_blocks);
    let mut prev_hash = genesis_hash;
    let mut prev_time = genesis_time;
    let mut cb_1_txid = [0_u8; 32];

    for height in 1..=total_blocks {
        let (cb_value, cb_script) = match height {
            1 => (5_000_000_000_u64, pay_to_key.as_slice()),
            _ => (0_u64, &[0x51][..]),
        };
        let coinbase = encode_coinbase_tx(height, cb_value, cb_script);
        let coinbase_txid = bitcoin_hashes::sha256d::Hash::hash(&coinbase).to_byte_array();
        if height == 1 {
            cb_1_txid = coinbase_txid;
        }
        let extra_tx = match height {
            102 => Some(encode_spend_tx(cb_1_txid, &bad_script_sig, 4_900_000_000)),
            _ => None,
        };
        let merkle_root = match &extra_tx {
            None => coinbase_txid,
            Some(tx) => {
                let txid = bitcoin_hashes::sha256d::Hash::hash(tx).to_byte_array();
                let mut pair = [0_u8; 64];
                pair[..32].copy_from_slice(&coinbase_txid);
                pair[32..].copy_from_slice(&txid);
                bitcoin_hashes::sha256d::Hash::hash(&pair).to_byte_array()
            }
        };
        let time = prev_time + 1;
        let (header, hash) = mine_regtest_header(prev_hash, merkle_root, time);
        let mut block =
            Vec::with_capacity(80 + 1 + coinbase.len() + extra_tx.as_ref().map_or(0, Vec::len));
        block.extend_from_slice(&header);
        match &extra_tx {
            None => {
                block.push(1);
                block.extend_from_slice(&coinbase);
            }
            Some(tx) => {
                block.push(2);
                block.extend_from_slice(&coinbase);
                block.extend_from_slice(tx);
            }
        }
        raw_headers.push(hex_bytes(&header));
        raw_blocks.push(hex_bytes(&block));
        hashes_display.push(bytes_to_display_hex(&hash));
        prev_hash = hash;
        prev_time = time;
    }

    let hash_104 = &hashes_display[103];
    let hash_tip = &hashes_display[total_blocks - 1];

    let bitcoind = Bitcoind::start_with(&[&format!("-assumevalid={hash_104}")]);
    for chunk in raw_headers.chunks(250) {
        rpc_batch(&bitcoind, "submitheader", chunk);
    }
    for chunk in raw_blocks.chunks(250) {
        rpc_batch(&bitcoind, "submitblock", chunk);
    }
    assert_eq!(
        bitcoind.cli(&["getblockcount"]).trim(),
        total_blocks.to_string()
    );
    assert_eq!(bitcoind.cli(&["getbestblockhash"]).trim(), hash_tip);

    let peer = bitcoind.peer.to_string();
    {
        let mut elo = Elo::start_with(&["--metrics", "127.0.0.1:0", "--peer", &peer, "regtest"]);
        let listen = elo.event("metrics", SYNC_TIMEOUT);
        let address: std::net::SocketAddr = listen
            .strip_prefix("level=info event=metrics address=")
            .unwrap()
            .parse()
            .unwrap();
        let _ = elo.tip_at(
            bitcoind.peer,
            u32::try_from(total_blocks).unwrap(),
            hash_tip,
        );
        let line = elo.event("block", SYNC_TIMEOUT);
        assert_eq!(
            line,
            format!(
                "level=info event=block peer={} height=1 hash={} transactions=1",
                bitcoind.peer, hashes_display[0],
            )
        );
        let end = elo.event("end", SYNC_TIMEOUT);
        assert!(
            end.contains("unconnectable block: a transaction input script fails with EvalFalse"),
            "{end}"
        );
        let metrics = scrape(address);
        assert!(metrics.contains("elo_block_height 101\n"), "{metrics}");
        assert!(
            metrics.contains("elo_blocks_connected_total 101\n"),
            "{metrics}"
        );
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }
}

fn encode_bip34_script_sig(height: usize) -> Vec<u8> {
    if height <= 16 {
        return vec![0x50 + u8::try_from(height).unwrap(), 0x00];
    }
    let mut payload = Vec::new();
    let mut remaining = height;
    while remaining > 0 {
        payload.push(remaining.to_le_bytes()[0]);
        remaining >>= 8;
    }
    if payload.last().unwrap() & 0x80 != 0 {
        payload.push(0x00);
    }
    let mut out = vec![u8::try_from(payload.len()).unwrap()];
    out.extend_from_slice(&payload);
    out
}

fn encode_coinbase_tx(height: usize, value: u64, script_pubkey: &[u8]) -> Vec<u8> {
    let script_sig = encode_bip34_script_sig(height);
    let mut out = Vec::new();
    out.extend_from_slice(&1_i32.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&[0_u8; 32]);
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.push(u8::try_from(script_sig.len()).unwrap());
    out.extend_from_slice(&script_sig);
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&value.to_le_bytes());
    out.push(u8::try_from(script_pubkey.len()).unwrap());
    out.extend_from_slice(script_pubkey);
    out.extend_from_slice(&0_u32.to_le_bytes());
    out
}

fn encode_spend_tx(prev_txid: [u8; 32], script_sig: &[u8], value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&2_i32.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&prev_txid);
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.push(u8::try_from(script_sig.len()).unwrap());
    out.extend_from_slice(script_sig);
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&value.to_le_bytes());
    out.push(1);
    out.push(0x51);
    out.extend_from_slice(&0_u32.to_le_bytes());
    out
}

fn mine_regtest_header(
    prev_hash: [u8; 32],
    merkle_root: [u8; 32],
    time: u32,
) -> ([u8; 80], [u8; 32]) {
    let mut header = [0_u8; 80];
    header[0..4].copy_from_slice(&4_i32.to_le_bytes());
    header[4..36].copy_from_slice(&prev_hash);
    header[36..68].copy_from_slice(&merkle_root);
    header[68..72].copy_from_slice(&time.to_le_bytes());
    header[72..76].copy_from_slice(&0x207f_ffff_u32.to_le_bytes());
    for nonce in 0..=u32::MAX {
        header[76..80].copy_from_slice(&nonce.to_le_bytes());
        let hash = bitcoin_hashes::sha256d::Hash::hash(&header).to_byte_array();
        if hash[31] < 0x7f {
            return (header, hash);
        }
    }
    panic!("no nonce mined regtest header");
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        use std::fmt::Write;
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

#[test]
fn blockfilterindex_matches_bitcoind_getblockfilter_across_spends_restart_and_reorg() {
    let bitcoind = Bitcoind::start_with(&["-blockfilterindex=1"]);
    let peer = bitcoind.peer.to_string();

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--blockfilterindex", "--peer", &peer, "regtest"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    bitcoind.cli(&["generatetodescriptor", "102", "raw(51)"]);
    let hash_1 = bitcoind.cli(&["getblockhash", "1"]);
    let block_1 = bitcoind.cli(&["getblock", hash_1.trim_end()]);
    let cb1_txid = array_string(&block_1, "tx", 0);

    let desc_info = bitcoind.cli(&[
        "getdescriptorinfo",
        "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)",
    ]);
    let descriptor = string_field(&desc_info, "descriptor");
    let derived = bitcoind.cli(&["deriveaddresses", descriptor]);
    let (_, rest) = derived.split_once('"').unwrap();
    let spend_address = rest.split_once('"').unwrap().0;
    let inputs = format!("[{{\"txid\":\"{cb1_txid}\",\"vout\":0}}]");
    let outputs = format!("[{{\"data\":\"deadbeef\"}},{{\"{spend_address}\":49.999}}]");
    let raw_tx = bitcoind.cli(&["createrawtransaction", &inputs, &outputs]);
    let txs_arg = format!("[\"{}\"]", raw_tx.trim_end());
    bitcoind.cli(&["generateblock", "raw(53)", &txs_arg]);
    bitcoind.cli(&["generatetodescriptor", "2", "raw(54)"]);
    let hash_105 = bitcoind.cli(&["getblockhash", "105"]);
    let hash_105 = hash_105.trim_end();

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-blockfilter-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let datadir_arg = datadir.0.to_str().unwrap();

    {
        let mut elo = Elo::start_with(&["--datadir", datadir_arg, "--peer", &peer, "regtest"]);
        let _ = elo.tip_at(bitcoind.peer, 105, hash_105);
        let _ = elo.block_at(bitcoind.peer, 105);
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }
    assert!(!datadir.0.join("regtest").join("filter_meta").exists());
    assert!(!datadir.0.join("regtest").join("filters").exists());

    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--blockfilterindex",
            "--rpc",
            "127.0.0.1:0",
            "--metrics",
            "127.0.0.1:0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let metrics_event = elo.event("metrics", SYNC_TIMEOUT);
        let metrics_address: std::net::SocketAddr = metrics_event
            .strip_prefix("level=info event=metrics address=")
            .unwrap()
            .parse()
            .unwrap();
        let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
        let (rpc_addr, _) = rpc_event
            .strip_prefix("level=info event=rpc address=")
            .unwrap()
            .split_once(" cookie=")
            .unwrap();
        let rpc_address: std::net::SocketAddr = rpc_addr.parse().unwrap();
        let elo_cli = |args: &[&str]| {
            let output = cli_command(
                &[
                    "-regtest",
                    &format!("-datadir={}", datadir.0.display()),
                    &format!("-rpcport={}", rpc_address.port()),
                ],
                args,
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
            String::from_utf8(output.stdout).unwrap()
        };

        let _ = elo.tip_at(bitcoind.peer, 105, hash_105);
        let _ = elo.index_at("blockfilter", 105);
        assert!(datadir.0.join("regtest").join("filter_meta").exists());
        assert!(
            datadir
                .0
                .join("regtest")
                .join("filters")
                .join("fltr00000.dat")
                .exists()
        );

        let stale_104 = bitcoind.cli(&["getblockhash", "104"]);
        bitcoind.cli(&["invalidateblock", stale_104.trim_end()]);
        bitcoind.cli(&["generatetodescriptor", "3", "raw(55)"]);
        let hash_106 = bitcoind.cli(&["getblockhash", "106"]);
        let hash_106 = hash_106.trim_end();
        let _ = elo.tip_at(bitcoind.peer, 106, hash_106);
        let _ = elo.block_at(bitcoind.peer, 106);
        let _ = elo.index_at("blockfilter", 106);

        let index_info = elo_cli(&["getindexinfo"]);
        assert!(
            index_info.contains("\"basic block filter index\""),
            "{index_info}"
        );
        assert!(index_info.contains("\"synced\": true"), "{index_info}");
        assert!(
            index_info.contains("\"best_block_height\": 106"),
            "{index_info}"
        );

        let body = scrape(metrics_address);
        for expected in [
            "elo_index_enabled{name=\"blockfilter\"} 1\n",
            "elo_index_enabled{name=\"txpos\"} 0\n",
            "elo_index_enabled{name=\"txid\"} 0\n",
            "elo_index_height{name=\"blockfilter\"} 106\n",
            "elo_index_lag_blocks{name=\"blockfilter\"} 0\n",
        ] {
            assert!(body.contains(expected), "missing {expected} in:\n{body}");
        }

        for height in 0..=106 {
            let block_hash = bitcoind.cli(&["getblockhash", &height.to_string()]);
            let block_hash = block_hash.trim_end();
            let expected = bitcoind.cli(&["getblockfilter", block_hash, "basic"]);
            let actual = elo_cli(&["getblockfilter", block_hash, "basic"]);
            assert_eq!(
                string_field(&actual, "filter"),
                string_field(&expected, "filter"),
                "live RPC filter mismatch at height {height}"
            );
            assert_eq!(
                string_field(&actual, "header"),
                string_field(&expected, "header"),
                "live RPC filter header mismatch at height {height}"
            );
        }

        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (owner, chain) = elo::chain::ChainOwner::open_with_nursery_bytes(
            elo::chainparams::Network::Regtest,
            datadir.0.join("regtest"),
            now,
            elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(chain.filter_height().await.unwrap(), Some(106));
        for height in 0..=106 {
            let block_hash = bitcoind.cli(&["getblockhash", &height.to_string()]);
            let block_hash = block_hash.trim_end();
            let rpc_filter = bitcoind.cli(&["getblockfilter", block_hash, "basic"]);
            let expected_filter = string_field(&rpc_filter, "filter");
            let expected_header = string_field(&rpc_filter, "header");

            let stored = chain
                .read_block_filter(height)
                .await
                .unwrap()
                .unwrap()
                .unwrap_or_else(|| panic!("missing filter at height {height}"));
            assert_eq!(
                stored.block_hash_display().to_string(),
                block_hash,
                "height {height}"
            );
            assert_eq!(
                hex_bytes(stored.bytes()),
                expected_filter,
                "filter mismatch at height {height}"
            );
            assert_eq!(
                stored.filter_header_display().to_string(),
                expected_header,
                "filter header mismatch at height {height}"
            );
        }
        drop(chain);
        owner.shutdown_without_flush().await.unwrap();
    });
}

fn array_strings<'a>(object: &'a str, field: &str) -> Vec<&'a str> {
    let key = format!("\"{field}\": [");
    let (_, rest) = object.split_once(&key).unwrap();
    let (array_body, _) = rest.split_once(']').unwrap();
    let mut out = Vec::new();
    let mut cursor = array_body;
    while let Some((_, after_open)) = cursor.split_once('"') {
        let (value, after_close) = after_open.split_once('"').unwrap();
        out.push(value);
        cursor = after_close;
    }
    out
}

#[test]
fn txindex_matches_bitcoind_getrawtransaction_across_spends_restart_and_reorg() {
    let bitcoind = Bitcoind::start_with(&["-txindex=1"]);
    let peer = bitcoind.peer.to_string();

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--txindex", "--peer", &peer, "regtest"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    bitcoind.cli(&["generatetodescriptor", "102", "raw(51)"]);
    let hash_1 = bitcoind.cli(&["getblockhash", "1"]);
    let block_1 = bitcoind.cli(&["getblock", hash_1.trim_end(), "1"]);
    let cb1_txid = array_string(&block_1, "tx", 0);
    let cb1_txid_le = reverse_hex(cb1_txid);
    let hash_2 = bitcoind.cli(&["getblockhash", "2"]);
    let block_2 = bitcoind.cli(&["getblock", hash_2.trim_end(), "1"]);
    let cb2_txid = array_string(&block_2, "tx", 0);
    let cb2_txid_le = reverse_hex(cb2_txid);

    let p2wsh_op_true = "00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260";
    let legacy_spend = format!(
        "0200000001{cb1_txid_le}0000000000ffffffff0100e1f5050000000022{p2wsh_op_true}00000000"
    );
    let block_103_json =
        bitcoind.cli(&["generateblock", "raw(53)", &format!("[\"{legacy_spend}\"]")]);
    let block_103_hash = string_field(&block_103_json, "hash");
    let block_103 = bitcoind.cli(&["getblock", block_103_hash, "1"]);
    let legacy_txid = array_string(&block_103, "tx", 1);
    let legacy_txid_le = reverse_hex(legacy_txid);

    let witness_spend = format!(
        "02000000000101{legacy_txid_le}0000000000ffffffff01c09ee60500000000015101015100000000"
    );
    let block_104_json = bitcoind.cli(&[
        "generateblock",
        "raw(54)",
        &format!("[\"{witness_spend}\"]"),
    ]);
    let stale_104_hash = string_field(&block_104_json, "hash").to_owned();
    let stale_104_block = bitcoind.cli(&["getblock", &stale_104_hash, "1"]);
    let stale_104_txids: Vec<String> = array_strings(&stale_104_block, "tx")
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(stale_104_txids.len(), 2);

    bitcoind.cli(&["generatetodescriptor", "1", "raw(54)"]);
    let stale_105_hash = bitcoind.cli(&["getblockhash", "105"]);
    let stale_105_hash = stale_105_hash.trim_end().to_owned();
    let stale_105_block = bitcoind.cli(&["getblock", &stale_105_hash, "1"]);
    let stale_105_txids: Vec<String> = array_strings(&stale_105_block, "tx")
        .into_iter()
        .map(str::to_owned)
        .collect();

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-txindex-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let datadir_arg = datadir.0.to_str().unwrap();

    {
        let mut elo = Elo::start_with(&["--datadir", datadir_arg, "--peer", &peer, "regtest"]);
        let _ = elo.tip_at(bitcoind.peer, 105, &stale_105_hash);
        let _ = elo.block_at(bitcoind.peer, 105);
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }
    for name in [
        "txpos_meta",
        "txpos_dir",
        "txpos_data",
        "txid_meta",
        "txid_grid",
        "electrum_meta",
        "electrum_grid",
    ] {
        assert!(
            !datadir.0.join("regtest").join(name).exists(),
            "unexpected {name} file when --txindex is disabled"
        );
    }

    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--txindex",
            "--rpc",
            "127.0.0.1:0",
            "--metrics",
            "127.0.0.1:0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let metrics_event = elo.event("metrics", SYNC_TIMEOUT);
        let metrics_address: std::net::SocketAddr = metrics_event
            .strip_prefix("level=info event=metrics address=")
            .unwrap()
            .parse()
            .unwrap();
        let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
        let (rpc_addr, _) = rpc_event
            .strip_prefix("level=info event=rpc address=")
            .unwrap()
            .split_once(" cookie=")
            .unwrap();
        let rpc_address: std::net::SocketAddr = rpc_addr.parse().unwrap();
        let elo_rpc = |args: &[&str]| {
            cli_command(
                &[
                    "-regtest",
                    &format!("-datadir={}", datadir.0.display()),
                    &format!("-rpcport={}", rpc_address.port()),
                ],
                args,
            )
        };
        let elo_cli = |args: &[&str]| {
            let output = elo_rpc(args);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
            String::from_utf8(output.stdout).unwrap()
        };

        let _ = elo.tip_at(bitcoind.peer, 105, &stale_105_hash);
        let _ = elo.index_at("txpos", 105);
        let _ = elo.index_at("txid", 105);
        assert!(
            datadir.0.join("regtest").join("txpos_meta").exists(),
            "missing txpos_meta file when --txindex is enabled"
        );

        bitcoind.cli(&["invalidateblock", &stale_104_hash]);
        let replacement_spend =
            format!("0200000001{cb2_txid_le}0000000000ffffffff0100e1f50500000000015200000000");
        bitcoind.cli(&[
            "generateblock",
            "raw(55)",
            &format!("[\"{replacement_spend}\"]"),
        ]);
        bitcoind.cli(&["generatetodescriptor", "2", "raw(55)"]);
        let hash_106 = bitcoind.cli(&["getblockhash", "106"]);
        let hash_106 = hash_106.trim_end();
        let _ = elo.tip_at(bitcoind.peer, 106, hash_106);
        let _ = elo.block_at(bitcoind.peer, 106);
        let _ = elo.index_at("txpos", 106);
        let _ = elo.index_at("txid", 106);

        let index_info = elo_cli(&["getindexinfo"]);
        assert!(index_info.contains("\"txindex\""), "{index_info}");
        assert!(index_info.contains("\"synced\": true"), "{index_info}");
        assert!(
            index_info.contains("\"best_block_height\": 106"),
            "{index_info}"
        );

        let body = scrape(metrics_address);
        for expected in [
            "elo_index_enabled{name=\"blockfilter\"} 0\n",
            "elo_index_enabled{name=\"txpos\"} 1\n",
            "elo_index_enabled{name=\"txid\"} 1\n",
            "elo_index_height{name=\"txpos\"} 106\n",
            "elo_index_height{name=\"txid\"} 106\n",
            "elo_index_lag_blocks{name=\"txpos\"} 0\n",
            "elo_index_lag_blocks{name=\"txid\"} 0\n",
        ] {
            assert!(body.contains(expected), "missing {expected} in:\n{body}");
        }

        assert_eq!(elo_cli(&["getindexinfo", ""]), index_info);
        let genesis_hash = bitcoind.cli(&["getblockhash", "0"]);
        let genesis = bitcoind.cli(&["getblock", genesis_hash.trim_end(), "1"]);
        let genesis_txid = array_string(&genesis, "tx", 0);
        let excluded = elo_rpc(&["getrawtransaction", genesis_txid]);
        assert!(!excluded.status.success());
        assert!(String::from_utf8_lossy(&excluded.stderr).contains("error code: -5"));

        let live_hex = elo_cli(&["getrawtransaction", legacy_txid, "false"]);
        assert_eq!(
            live_hex.trim_end(),
            bitcoind
                .cli(&["getrawtransaction", legacy_txid, "false"])
                .trim_end()
        );
        let live_json = elo_cli(&["getrawtransaction", legacy_txid, "true"]);
        assert_eq!(string_field(&live_json, "txid"), legacy_txid);
        assert_eq!(string_field(&live_json, "blockhash"), block_103_hash);
        assert!(!live_json.contains("\"in_active_chain\""));
        for txid in [legacy_txid, cb1_txid] {
            let args = ["getrawtransaction", txid, "2"];
            assert_eq!(elo_cli(&args), bitcoind.cli(&args), "{args:?}");
        }
        for (txid, hash) in [(legacy_txid, block_103_hash), (cb1_txid, hash_1.trim_end())] {
            let args = ["getrawtransaction", txid, "0", hash];
            assert_eq!(elo_cli(&args), bitcoind.cli(&args), "{args:?}");
            let args = ["getrawtransaction", txid, "2", hash];
            let lines = |text: &str| {
                let mut lines: Vec<String> = text
                    .lines()
                    .map(|line| String::from(line.trim_end_matches(',')))
                    .collect();
                lines.sort_unstable();
                lines
            };
            assert_eq!(
                lines(&elo_cli(&args)),
                lines(&bitcoind.cli(&args)),
                "{args:?}"
            );
        }
        let args = ["getrawtransaction", cb1_txid, "true", hash_1.trim_end()];
        let expected = bitcoind.cli(&args);
        let actual = elo_cli(&args);
        for field in [
            "in_active_chain",
            "blockhash",
            "confirmations",
            "time",
            "blocktime",
            "txid",
            "hash",
            "version",
            "size",
            "vsize",
            "weight",
            "locktime",
            "hex",
            "coinbase",
        ] {
            assert_eq!(
                raw_field(&actual, field),
                raw_field(&expected, field),
                "{field}"
            );
        }
        assert_eq!(
            array_strings(&actual, "txinwitness"),
            array_strings(&expected, "txinwitness")
        );
        for stale_txid in stale_104_txids.iter().chain(stale_105_txids.iter()) {
            let out = elo_rpc(&["getrawtransaction", stale_txid, "false"]);
            assert!(
                !out.status.success(),
                "stale tx {stale_txid} should fail live RPC after reorg"
            );
        }

        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
        for name in ["txpos_meta", "txid_meta", "txid_grid"] {
            assert!(
                datadir.0.join("regtest").join(name).exists(),
                "missing {name} file when --txindex is enabled"
            );
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (owner, chain) = elo::chain::ChainOwner::open_with_nursery_bytes(
            elo::chainparams::Network::Regtest,
            datadir.0.join("regtest"),
            now,
            elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(chain.txpos_height().await.unwrap(), Some(106));
        assert_eq!(chain.txid_height().await.unwrap(), Some(106));

        for height in 0..=106 {
            let block_hash = bitcoind.cli(&["getblockhash", &height.to_string()]);
            let block_hash = block_hash.trim_end();
            let block_json = bitcoind.cli(&["getblock", block_hash, "1"]);
            let txids = array_strings(&block_json, "tx");
            assert!(!txids.is_empty(), "empty tx list at height {height}");
            for txid_hex in txids {
                let txid = display_hex_to_bytes(txid_hex);
                let stored = chain
                    .read_transaction_by_txid(txid)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_or_else(|| panic!("missing tx {txid_hex} at height {height}"));
                assert_eq!(stored.block_height(), height, "tx {txid_hex}");
                assert_eq!(
                    stored.block_hash_display().to_string(),
                    block_hash,
                    "height {height} tx {txid_hex}"
                );
                if height == 0 {
                    let raw_genesis = bitcoind.cli(&["getblock", block_hash, "0"]);
                    let raw_genesis = raw_genesis.trim_end();
                    assert!(
                        raw_genesis.ends_with(&hex_bytes(stored.bytes())),
                        "genesis tx bytes mismatch"
                    );
                } else {
                    let expected_raw = bitcoind.cli(&["getrawtransaction", txid_hex, "false"]);
                    let expected_raw = expected_raw.trim_end();
                    assert_eq!(
                        hex_bytes(stored.bytes()),
                        expected_raw,
                        "raw tx mismatch at height {height} tx {txid_hex}"
                    );
                }
            }
        }
        for stale_txid in stale_104_txids.iter().chain(stale_105_txids.iter()) {
            assert_eq!(
                chain
                    .read_transaction_by_txid(display_hex_to_bytes(stale_txid))
                    .await
                    .unwrap()
                    .unwrap(),
                None,
                "stale tx {stale_txid} should be unwound after reorg"
            );
        }
        assert_eq!(
            chain
                .read_transaction_by_txid([0xaa; 32])
                .await
                .unwrap()
                .unwrap(),
            None
        );
        drop(chain);
        owner.shutdown_without_flush().await.unwrap();
    });
}

fn bytes_to_display_hex(bytes: &[u8; 32]) -> String {
    let mut reversed = *bytes;
    reversed.reverse();
    hex_bytes(&reversed)
}

fn display_hex_to_bytes(hex: &str) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    assert!(rem.is_empty());
    for (&[hi, lo], slot) in pairs.iter().zip(out.iter_mut().rev()) {
        let nibble = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("bad hex byte {b}"),
        };
        *slot = (nibble(hi) << 4) + nibble(lo);
    }
    out
}

fn rpc_batch(bitcoind: &Bitcoind, method: &str, hex_items: &[String]) {
    let cookie =
        std::fs::read_to_string(bitcoind.datadir.0.join("regtest").join(".cookie")).unwrap();
    let auth = rpc_auth::base64_encode(cookie.trim().as_bytes());
    let mut body = String::from("[");
    for (index, item) in hex_items.iter().enumerate() {
        if index > 0 {
            body.push(',');
        }
        use std::fmt::Write;
        write!(
            body,
            "{{\"jsonrpc\":\"2.0\",\"id\":{index},\"method\":\"{method}\",\"params\":[\"{item}\"]}}"
        )
        .unwrap();
    }
    body.push(']');
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Basic {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        bitcoind.rpc_port,
        body.len()
    );
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", bitcoind.rpc_port)).unwrap();
    std::io::Write::write_all(&mut stream, request.as_bytes()).unwrap();
    let mut response = String::new();
    std::io::Read::read_to_string(&mut stream, &mut response).unwrap();
    let (head, resp_body) = response.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("HTTP/1.1 200 OK\r\n"),
        "{head}\n{resp_body}"
    );
    assert!(
        !resp_body.contains("\"error\":{\"code\"") && resp_body.contains("\"result\":null"),
        "{resp_body}"
    );
    assert_eq!(
        resp_body.matches("\"result\":null").count(),
        hex_items.len(),
        "{resp_body}"
    );
}

#[test]
fn sigkill_during_sync_recovers_tip_utxo_and_resumes_from_last_commit() {
    let seed = crash_seed("sigkill_during_sync_recovers_tip_utxo_and_resumes_from_last_commit");
    let mut rng = Rng(seed);
    let bitcoind = Bitcoind::start();

    let total_blocks = 205_u64;
    let mut chain = SpendChain::mine_initial(&bitcoind, 101);
    chain.mine_spend_blocks(&bitcoind, total_blocks - 101, 0);
    assert_eq!(chain.height(), total_blocks);

    let (core_height, tip_hash, expected_tip_coins) = txoutset_info(&bitcoind);
    assert_eq!(core_height, total_blocks, "seed={seed}");
    assert_eq!(
        chain.expected_coins[usize::try_from(total_blocks).unwrap()],
        expected_tip_coins,
        "seed={seed}"
    );

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-crash-sync-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let datadir_arg = datadir.0.to_str().unwrap();

    let mut previous_start_headers = 0_u64;
    let mut previous_start_blocks = 0_u64;

    for header_kill_window_us in [2_000_u64, 6_000] {
        let mut run = GatedElo::start(&bitcoind, datadir_arg, false, seed);
        run.assert_monotonic_recovery(
            &mut previous_start_headers,
            &mut previous_start_blocks,
            &chain.expected_coins,
            seed,
        );
        run.gate.release();
        let _ = run.elo.event("version", SYNC_TIMEOUT);
        let delay = std::time::Duration::from_micros(rng.range(0, header_kill_window_us));
        std::thread::sleep(delay);
        run.elo.kill_and_assert_sigkill(seed);
        let logged_blocks = run.elo.drain_blocks_after_exit();
        assert_increasing_blocks(&logged_blocks, run.start_blocks + 1, total_blocks, seed);
        drop(run);
        wait_for_no_peers(&bitcoind, seed);
    }

    let block_kills = 4_u64;
    for round in 0..block_kills {
        let with_rpc = round == 0;
        let mut run = GatedElo::start(&bitcoind, datadir_arg, with_rpc, seed);
        run.assert_monotonic_recovery(
            &mut previous_start_headers,
            &mut previous_start_blocks,
            &chain.expected_coins,
            seed,
        );
        let remaining = total_blocks - run.start_blocks;
        if remaining <= 1 {
            run.stop_cleanly(seed);
            wait_for_no_peers(&bitcoind, seed);
            break;
        }

        run.gate.release();
        let _ = run.elo.tip_at(
            run.gate.address,
            u32::try_from(total_blocks).unwrap(),
            &tip_hash,
        );

        let line = run.elo.event("block", SYNC_TIMEOUT);
        assert_eq!(
            block_height(&line),
            run.start_blocks + 1,
            "seed={seed}: unexpected block height during round {round}: {line}"
        );
        let jitter = std::time::Duration::from_micros(rng.range(0, 15_000));
        std::thread::sleep(jitter);
        run.elo.kill_and_assert_sigkill(seed);
        let logged_blocks = run.elo.drain_blocks_after_exit();
        assert_increasing_blocks(&logged_blocks, run.start_blocks + 1, total_blocks, seed);
        drop(run);
        wait_for_no_peers(&bitcoind, seed);
    }

    {
        let mut run = GatedElo::start(&bitcoind, datadir_arg, true, seed);
        run.assert_monotonic_recovery(
            &mut previous_start_headers,
            &mut previous_start_blocks,
            &chain.expected_coins,
            seed,
        );
        run.gate.release();
        let _ = run.elo.tip_at(
            run.gate.address,
            u32::try_from(total_blocks).unwrap(),
            &tip_hash,
        );
        if run.start_blocks < total_blocks {
            let _ = run.elo.block_at(run.gate.address, total_blocks);
        }
        settle(&bitcoind, &run.elo, 0);

        let metrics = scrape_or_dump(run.metrics_address, &run.elo, seed);
        assert_eq!(
            metric_u64(&metrics, "elo_header_tip_height"),
            total_blocks,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(&metrics, "elo_header_chain_height"),
            total_blocks,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(&metrics, "elo_block_height"),
            total_blocks,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(&metrics, "elo_utxo_coins"),
            expected_tip_coins,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(
                &metrics,
                "elo_peer_received_messages_total{command=\"block\"}"
            ) + metric_u64(
                &metrics,
                "elo_peer_received_messages_total{command=\"cmpctblock\"}"
            ),
            total_blocks - run.start_blocks,
            "seed={seed}: final start downloaded more than blocks after last commit ({})",
            run.start_blocks
        );

        assert_rpc_tip_matches(&bitcoind, &datadir.0, run.rpc_address.unwrap().port(), seed);
        let ends = run.elo.events("end");
        assert!(
            ends.is_empty(),
            "seed={seed}: elo ended the connection: {ends:?}"
        );
        run.stop_cleanly(seed);
        wait_for_no_peers(&bitcoind, seed);
    }

    {
        let mut run = GatedElo::start(&bitcoind, datadir_arg, true, seed);
        assert_eq!(run.start_headers, total_blocks, "seed={seed}");
        assert_eq!(run.start_blocks, total_blocks, "seed={seed}");
        assert_eq!(run.start_coins, expected_tip_coins, "seed={seed}");

        run.gate.release();
        let _ = run.elo.tip_at(
            run.gate.address,
            u32::try_from(total_blocks).unwrap(),
            &tip_hash,
        );
        settle(&bitcoind, &run.elo, 0);

        let metrics = scrape_or_dump(run.metrics_address, &run.elo, seed);
        assert_eq!(
            metric_u64(
                &metrics,
                "elo_peer_received_messages_total{command=\"block\"}"
            ) + metric_u64(
                &metrics,
                "elo_peer_received_messages_total{command=\"cmpctblock\"}"
            ),
            0,
            "seed={seed}: clean restart downloaded blocks"
        );
        assert_eq!(
            metric_u64(
                &metrics,
                "elo_peer_sent_messages_total{command=\"getdata\"}"
            ),
            0,
            "seed={seed}: clean restart sent getdata"
        );
        assert_eq!(
            metric_u64(&metrics, "elo_utxo_coins"),
            expected_tip_coins,
            "seed={seed}"
        );
        assert_rpc_tip_matches(&bitcoind, &datadir.0, run.rpc_address.unwrap().port(), seed);
        run.stop_cleanly(seed);
    }
}

#[test]
fn offline_reorg_while_elo_is_down_recovers_tip_and_utxo_across_sigkill() {
    let seed = crash_seed("offline_reorg_while_elo_is_down_recovers_tip_and_utxo_across_sigkill");
    let mut rng = Rng(seed);
    let bitcoind = Bitcoind::start();

    let fork_height = 96_u64;
    let branch_a_tip = 115_u64;
    let branch_b_tip = 126_u64;

    let chain = SpendChain::mine_initial(&bitcoind, fork_height);
    assert_eq!(chain.height(), fork_height);
    let fork_snapshot = chain.clone();

    let mut branch_a = chain;
    branch_a.mine_coinbase_blocks(&bitcoind, 100 - fork_height, "raw(51)");
    branch_a.mine_spend_blocks(&bitcoind, branch_a_tip - 100, 0);
    assert_eq!(branch_a.height(), branch_a_tip);
    let branch_a_coins = branch_a.expected_coins;
    let (core_a_height, branch_a_hash, expected_a_coins) = txoutset_info(&bitcoind);
    assert_eq!(core_a_height, branch_a_tip, "seed={seed}");
    assert_eq!(
        branch_a_coins[usize::try_from(branch_a_tip).unwrap()],
        expected_a_coins,
        "seed={seed}"
    );
    let stale_block_hash = bitcoind
        .cli(&["getblockhash", &(fork_height + 1).to_string()])
        .trim_end()
        .to_owned();

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-crash-reorg-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let datadir_arg = datadir.0.to_str().unwrap();

    {
        let mut run = GatedElo::start(&bitcoind, datadir_arg, false, seed);
        run.gate.release();
        let _ = run.elo.tip_at(
            run.gate.address,
            u32::try_from(branch_a_tip).unwrap(),
            &branch_a_hash,
        );
        let _ = run.elo.block_at(run.gate.address, branch_a_tip);
        settle(&bitcoind, &run.elo, 0);
        let metrics = scrape_or_dump(run.metrics_address, &run.elo, seed);
        assert_eq!(
            metric_u64(&metrics, "elo_block_height"),
            branch_a_tip,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(&metrics, "elo_utxo_coins"),
            expected_a_coins,
            "seed={seed}"
        );
        run.stop_cleanly(seed);
        wait_for_no_peers(&bitcoind, seed);
    }

    bitcoind.cli(&["invalidateblock", &stale_block_hash]);
    assert_eq!(
        bitcoind.cli(&["getblockcount"]).trim_end(),
        fork_height.to_string(),
        "seed={seed}"
    );
    let mut branch_b = fork_snapshot;
    branch_b.mine_coinbase_blocks(&bitcoind, 100 - fork_height, "raw(52)");
    branch_b.mine_spend_blocks(&bitcoind, branch_b_tip - 100, 2);
    assert_eq!(branch_b.height(), branch_b_tip);
    let branch_b_coins = branch_b.expected_coins;
    let (core_b_height, branch_b_hash, expected_b_coins) = txoutset_info(&bitcoind);
    assert_eq!(core_b_height, branch_b_tip, "seed={seed}");
    assert_ne!(branch_a_hash, branch_b_hash, "seed={seed}");
    assert_eq!(
        branch_b_coins[usize::try_from(branch_b_tip).unwrap()],
        expected_b_coins,
        "seed={seed}"
    );

    let mut reorg_recovery = ReorgRecovery {
        fork_height,
        branch_a_tip,
        expected_a_coins,
        branch_b_tip,
        branch_b_coins: &branch_b_coins,
        progress: ReorgProgress::BeforeCommit,
        seed,
    };

    {
        let mut run = GatedElo::start(&bitcoind, datadir_arg, false, seed);
        assert_eq!(run.start_headers, branch_a_tip, "seed={seed}");
        assert_eq!(run.start_blocks, branch_a_tip, "seed={seed}");
        assert_eq!(run.start_coins, expected_a_coins, "seed={seed}");

        run.gate.release();
        let _ = run.elo.event("version", SYNC_TIMEOUT);
        let delay = std::time::Duration::from_micros(rng.range(0, 8_000));
        std::thread::sleep(delay);
        run.elo.kill_and_assert_sigkill(seed);
        let logged_blocks = run.elo.drain_blocks_after_exit();
        assert_increasing_blocks(&logged_blocks, fork_height + 1, branch_b_tip, seed);
        drop(run);
        wait_for_no_peers(&bitcoind, seed);
    }

    for round in 0..2_u64 {
        let mut run = GatedElo::start(&bitcoind, datadir_arg, false, seed);
        let effective_start = reorg_recovery.check(&run);

        let remaining = branch_b_tip - effective_start;
        if remaining <= 1 {
            run.stop_cleanly(seed);
            wait_for_no_peers(&bitcoind, seed);
            break;
        }

        run.gate.release();
        let _ = run.elo.tip_at(
            run.gate.address,
            u32::try_from(branch_b_tip).unwrap(),
            &branch_b_hash,
        );
        let line = run.elo.event("block", SYNC_TIMEOUT);
        assert_eq!(
            block_height(&line),
            effective_start + 1,
            "seed={seed}: reorg round {round} block mismatch: {line}"
        );
        let jitter = std::time::Duration::from_micros(rng.range(0, 12_000));
        std::thread::sleep(jitter);
        run.elo.kill_and_assert_sigkill(seed);
        let logged_blocks = run.elo.drain_blocks_after_exit();
        assert_increasing_blocks(&logged_blocks, effective_start + 1, branch_b_tip, seed);
        drop(run);
        wait_for_no_peers(&bitcoind, seed);
    }

    {
        let mut run = GatedElo::start(&bitcoind, datadir_arg, true, seed);
        let effective_start = reorg_recovery.check(&run);

        run.gate.release();
        let _ = run.elo.tip_at(
            run.gate.address,
            u32::try_from(branch_b_tip).unwrap(),
            &branch_b_hash,
        );
        if effective_start < branch_b_tip {
            let _ = run.elo.block_at(run.gate.address, branch_b_tip);
        }
        settle(&bitcoind, &run.elo, 0);

        let metrics = scrape_or_dump(run.metrics_address, &run.elo, seed);
        assert_eq!(
            metric_u64(&metrics, "elo_header_tip_height"),
            branch_b_tip,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(&metrics, "elo_header_chain_height"),
            branch_b_tip,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(&metrics, "elo_block_height"),
            branch_b_tip,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(&metrics, "elo_utxo_coins"),
            expected_b_coins,
            "seed={seed}"
        );
        assert_eq!(
            metric_u64(
                &metrics,
                "elo_peer_received_messages_total{command=\"block\"}"
            ) + metric_u64(
                &metrics,
                "elo_peer_received_messages_total{command=\"cmpctblock\"}"
            ),
            branch_b_tip - effective_start,
            "seed={seed}: reorg recovery downloaded blocks below fork/commit ({effective_start})"
        );

        assert_rpc_tip_matches(&bitcoind, &datadir.0, run.rpc_address.unwrap().port(), seed);
        let ends = run.elo.events("end");
        assert!(
            ends.is_empty(),
            "seed={seed}: elo ended the connection: {ends:?}"
        );
        run.stop_cleanly(seed);
    }
}

#[test]
fn rpc_block_chaintips_peer_network_uptime_and_help_match_bitcoind() {
    let bitcoind = Bitcoind::start();
    bitcoind.cli(&["generatetodescriptor", "5", "raw(51)"]);
    let hash_1 = bitcoind.cli(&["getblockhash", "1"]);
    let hash_1 = hash_1.trim_end();
    let hash_5 = bitcoind.cli(&["getblockhash", "5"]);
    let hash_5 = hash_5.trim_end();

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-rpc-extra-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();
    let peer = bitcoind.peer.to_string();
    let datadir_arg = datadir.0.to_str().unwrap();

    let mut elo = Elo::start_with(&[
        "--datadir",
        datadir_arg,
        "--rpc",
        "127.0.0.1:0",
        "--peer",
        &peer,
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let rpc_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .unwrap()
        .split_once(" cookie=")
        .unwrap()
        .0
        .parse()
        .unwrap();

    let _ = elo.tip_at(bitcoind.peer, 5, hash_5);
    let _ = elo.block_at(bitcoind.peer, 5);

    let elo_rpc = |args: &[&str]| {
        cli_command(
            &[
                "-regtest",
                &format!("-datadir={}", datadir.0.display()),
                &format!("-rpcport={}", rpc_address.port()),
            ],
            args,
        )
    };
    let elo_cli = |args: &[&str]| {
        let output = elo_rpc(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    let genesis_hash = bitcoind.cli(&["getblockhash", "0"]);
    for (height, hash, has_next) in [
        (0_usize, genesis_hash.trim_end(), true),
        (1_usize, hash_1, true),
        (5_usize, hash_5, false),
    ] {
        assert_eq!(
            elo_cli(&["getblock", hash, "0"]),
            bitcoind.cli(&["getblock", hash, "0"]),
            "getblock hex height {height}"
        );
        assert_eq!(
            elo_cli(&[
                "-named",
                "getblock",
                &format!("blockhash={hash}"),
                "verbosity=0",
            ]),
            bitcoind.cli(&["getblock", hash, "0"]),
            "getblock named verbosity=0 height {height}"
        );
        assert_eq!(
            elo_cli(&[
                "-named",
                "getblock",
                &format!("blockhash={hash}"),
                "verbose=false",
            ]),
            bitcoind.cli(&["getblock", hash, "0"]),
            "getblock named verbose=false height {height}"
        );

        let elo_blk = elo_cli(&["getblock", hash, "1"]);
        let core_blk = bitcoind.cli(&["getblock", hash, "1"]);
        assert_eq!(elo_cli(&["getblock", hash]), elo_blk);

        for key in [
            "hash",
            "versionHex",
            "merkleroot",
            "bits",
            "target",
            "chainwork",
        ] {
            assert_eq!(
                string_field(&elo_blk, key),
                string_field(&core_blk, key),
                "height {height} field {key}"
            );
        }
        if height > 0 {
            assert_eq!(
                string_field(&elo_blk, "previousblockhash"),
                string_field(&core_blk, "previousblockhash"),
                "height {height} previousblockhash"
            );
        } else {
            assert!(!elo_blk.contains("\"previousblockhash\""));
        }
        if has_next {
            assert_eq!(
                string_field(&elo_blk, "nextblockhash"),
                string_field(&core_blk, "nextblockhash"),
                "height {height} nextblockhash"
            );
        } else {
            assert!(!elo_blk.contains("\"nextblockhash\""));
        }
        for key in [
            "confirmations",
            "height",
            "version",
            "time",
            "mediantime",
            "nonce",
            "nTx",
            "strippedsize",
            "size",
            "weight",
        ] {
            assert_eq!(
                raw_field(&elo_blk, key),
                raw_field(&core_blk, key),
                "height {height} field {key}"
            );
        }
        let elo_diff: f64 = raw_field(&elo_blk, "difficulty").parse().unwrap();
        let core_diff: f64 = raw_field(&core_blk, "difficulty").parse().unwrap();
        assert!((elo_diff - core_diff).abs() < 1e-24);

        let elo_cb = object_text(&elo_blk, "coinbase_tx");
        let core_cb = object_text(&core_blk, "coinbase_tx");
        for key in ["version", "locktime", "sequence"] {
            assert_eq!(
                raw_field(elo_cb, key),
                raw_field(core_cb, key),
                "height {height} coinbase_tx.{key}"
            );
        }
        assert_eq!(
            string_field(elo_cb, "coinbase"),
            string_field(core_cb, "coinbase"),
            "height {height} coinbase_tx.coinbase"
        );
        assert_eq!(
            elo_cb.contains("\"witness\""),
            core_cb.contains("\"witness\""),
            "height {height} coinbase_tx.witness presence"
        );
        if core_cb.contains("\"witness\"") {
            assert_eq!(
                string_field(elo_cb, "witness"),
                string_field(core_cb, "witness"),
                "height {height} coinbase_tx.witness"
            );
            let stripped: u64 = raw_field(&elo_blk, "strippedsize").parse().unwrap();
            let size: u64 = raw_field(&elo_blk, "size").parse().unwrap();
            assert!(stripped < size, "{stripped} {size}");
        }
        assert_eq!(
            array_string(&elo_blk, "tx", 0),
            array_string(&core_blk, "tx", 0)
        );
    }

    let unknown_block = elo_rpc(&["getblock", &"0".repeat(64)]);
    assert!(!unknown_block.status.success());
    assert!(String::from_utf8_lossy(&unknown_block.stderr).contains("error code: -5"));

    assert_eq!(elo_cli(&["getchaintips"]), bitcoind.cli(&["getchaintips"]));

    let elo_diff: f64 = elo_cli(&["getdifficulty"]).trim().parse().unwrap();
    let core_diff: f64 = bitcoind.cli(&["getdifficulty"]).trim().parse().unwrap();
    assert!((elo_diff - core_diff).abs() < 1e-24);

    assert_eq!(
        elo_cli(&["getconnectioncount"]),
        bitcoind.cli(&["getconnectioncount"])
    );
    assert_eq!(elo_cli(&["getconnectioncount"]), "1\n");

    let elo_net = elo_cli(&["getnetworkinfo"]);
    let core_net = bitcoind.cli(&["getnetworkinfo"]);
    let elo_peers = elo_cli(&["getpeerinfo"]);
    let core_peers = bitcoind.cli(&["getpeerinfo"]);

    for key in [
        "protocolversion",
        "networkactive",
        "connections",
        "timeoffset",
        "relayfee",
        "incrementalfee",
    ] {
        assert_eq!(
            raw_field(&elo_net, key),
            raw_field(&core_net, key),
            "getnetworkinfo {key}"
        );
    }
    assert_eq!(raw_field(&elo_net, "version"), "230000");
    assert_eq!(raw_field(&elo_net, "connections_in"), "0");
    assert_eq!(raw_field(&elo_net, "connections_out"), "1");
    assert_eq!(raw_field(&elo_net, "localrelay"), "true");
    assert_eq!(
        string_field(&elo_net, "subversion"),
        string_field(&core_peers, "subver")
    );
    assert_eq!(
        string_field(&elo_net, "localservices"),
        string_field(&core_peers, "services")
    );
    assert_eq!(
        raw_field(&elo_net, "protocolversion"),
        raw_field(&core_peers, "version")
    );
    assert!(
        elo_net.contains("\"localservicesnames\": [\n  ]"),
        "{elo_net}"
    );
    assert!(elo_net.contains("\"localaddresses\": [\n  ]"), "{elo_net}");
    assert!(elo_net.contains("\"warnings\": [\n  ]"), "{elo_net}");

    assert_eq!(raw_field(&elo_peers, "id"), "0");
    assert_eq!(string_field(&elo_peers, "addr"), peer);
    assert_eq!(
        string_field(&elo_peers, "network"),
        string_field(&core_peers, "network")
    );
    assert_eq!(
        string_field(&elo_peers, "services"),
        string_field(&core_net, "localservices")
    );
    assert_eq!(
        raw_field(&elo_peers, "version"),
        raw_field(&core_net, "protocolversion")
    );
    assert_eq!(
        string_field(&elo_peers, "subver"),
        string_field(&core_net, "subversion")
    );
    assert_eq!(raw_field(&elo_peers, "inbound"), "false");
    assert_eq!(raw_field(&elo_peers, "relaytxes"), "true");
    assert_eq!(raw_field(&elo_peers, "synced_headers"), "5");
    assert_eq!(raw_field(&elo_peers, "synced_blocks"), "5");
    assert_eq!(string_field(&elo_peers, "connection_type"), "manual");
    assert_eq!(
        string_field(&elo_peers, "transport_protocol_type"),
        string_field(&core_peers, "transport_protocol_type")
    );
    assert_eq!(
        string_field(&elo_peers, "session_id"),
        string_field(&core_peers, "session_id")
    );
    let conntime: u64 = raw_field(&elo_peers, "conntime").parse().unwrap();
    assert!(conntime > 0);
    let bytessent: u64 = raw_field(&elo_peers, "bytessent").parse().unwrap();
    let bytesrecv: u64 = raw_field(&elo_peers, "bytesrecv").parse().unwrap();
    let lastsend: u64 = raw_field(&elo_peers, "lastsend").parse().unwrap();
    let lastrecv: u64 = raw_field(&elo_peers, "lastrecv").parse().unwrap();
    assert!(bytessent > 0, "{elo_peers}");
    assert!(bytesrecv > 0, "{elo_peers}");
    assert!(lastsend > 0, "{elo_peers}");
    assert!(lastrecv > 0, "{elo_peers}");
    assert!(elo_peers.contains("\"NETWORK\""), "{elo_peers}");
    assert!(elo_peers.contains("\"WITNESS\""), "{elo_peers}");

    let elo_uptime: u64 = elo_cli(&["uptime"]).trim().parse().unwrap();
    let core_uptime: u64 = bitcoind.cli(&["uptime"]).trim().parse().unwrap();
    assert!(elo_uptime <= core_uptime + 5, "{elo_uptime} {core_uptime}");

    let help = elo_cli(&["help"]);
    for expected in [
        "== Blockchain ==",
        "== Control ==",
        "== Network ==",
        "getblock \"blockhash\" ( verbosity )",
        "getchaintips",
        "getdifficulty",
        "getnetworkinfo",
        "getconnectioncount",
        "getpeerinfo",
        "uptime",
        "help ( \"command\" )",
    ] {
        assert!(help.contains(expected), "missing {expected} in {help}");
    }
    assert!(elo_cli(&["help", "getblock"]).starts_with("getblock \"blockhash\" ( verbosity )\n\n"));
    assert_eq!(
        elo_cli(&["help", "unknown_rpc"]),
        format!(
            "{}Run 'help' to list all commands.\n",
            bitcoind.cli(&["help", "unknown_rpc"])
        )
    );

    bitcoind.cli(&["-named", "disconnectnode", "nodeid=0"]);
    elo.event("end", END_TIMEOUT);
    assert_eq!(elo_cli(&["getconnectioncount"]), "0\n");
    assert_eq!(elo_cli(&["getpeerinfo"]), "[\n]\n");
    let net_after = elo_cli(&["getnetworkinfo"]);
    assert_eq!(raw_field(&net_after, "connections"), "0");
    assert_eq!(raw_field(&net_after, "connections_out"), "0");

    assert_eq!(elo_cli(&["stop"]), "elo stopping\n");
    assert_eq!(elo.process.exit_code(), Some(0));
}

#[test]
fn script_threads_flag_syncs_signed_blocks_on_one_and_four_threads() {
    let bitcoind = Bitcoind::start();
    let peer = bitcoind.peer.to_string();

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--script-threads", "0", "--peer", &peer, "regtest"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    bitcoind.cli(&["generatetodescriptor", "102", "raw(51)"]);
    let block_1_hash = bitcoind.cli(&["getblockhash", "1"]);
    let block_1 = bitcoind.cli(&["getblock", block_1_hash.trim_end(), "1"]);
    let cb_1_txid_le = reverse_hex(array_string(&block_1, "tx", 0));
    let block_2_hash = bitcoind.cli(&["getblockhash", "2"]);
    let block_2 = bitcoind.cli(&["getblock", block_2_hash.trim_end(), "1"]);
    let cb_2_txid_le = reverse_hex(array_string(&block_2, "tx", 0));

    let p2sh_op_true = "a914da1745e9b549bd0bfa1a569971c77eba30cd5a4b87";
    let p2wsh_op_true = "00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260";
    let tx_1 = format!(
        "0200000001{cb_1_txid_le}0000000000ffffffff\
         02\
         009435770000000017{p2sh_op_true}\
         009435770000000022{p2wsh_op_true}\
         00000000"
    );
    let tx_1_decoded = bitcoind.cli(&["decoderawtransaction", &tx_1]);
    let tx_1_txid_le = reverse_hex(string_field(&tx_1_decoded, "txid"));
    let tx_2 = format!(
        "02000000000102\
         {tx_1_txid_le}00000000020151ffffffff\
         {tx_1_txid_le}0100000000ffffffff\
         01\
         00286bee000000000151\
         00\
         010151\
         00000000"
    );
    let tx_3 = format!(
        "0200000001{cb_2_txid_le}0000000000ffffffff\
         01\
         00286bee000000000151\
         00000000"
    );
    let block_103_json = bitcoind.cli(&[
        "generateblock",
        "raw(51)",
        &format!("[\"{tx_1}\",\"{tx_2}\",\"{tx_3}\"]"),
    ]);
    let best_hash = string_field(&block_103_json, "hash");
    let total_height = 103u32;

    let mut collected = Vec::new();
    for threads in ["1", "4"] {
        let elo = Elo::start_with(&["--script-threads", threads, "--peer", &peer, "regtest"]);
        let _ = elo.tip_at(bitcoind.peer, total_height, best_hash);
        let tip_block = elo.block_at(bitcoind.peer, u64::from(total_height));
        assert!(
            tip_block.ends_with(" transactions=4"),
            "threads={threads} {tip_block}"
        );
        collected.push(tip_block);
    }
    assert_eq!(collected[0], collected[1]);
}

fn cli_command(base_args: &[&str], command: &[&str]) -> std::process::Output {
    let path = std::env::var_os("BITCOIN_CLI").expect("BITCOIN_CLI holds the path of bitcoin-cli");
    std::process::Command::new(path)
        .arg("-noconf")
        .args(base_args)
        .arg(format!("-rpcclienttimeout={}", RPC_TIMEOUT.as_secs()))
        .args(command)
        .output()
        .unwrap()
}

fn raw_field<'a>(object: &'a str, field: &str) -> &'a str {
    let key = format!("\"{field}\": ");
    let (_, rest) = object.split_once(&key).unwrap();
    rest.split([',', '\n', '}']).next().unwrap().trim()
}

fn array_string<'a>(object: &'a str, field: &str, index: usize) -> &'a str {
    let key = format!("\"{field}\": [");
    let (_, mut rest) = object.split_once(&key).unwrap();
    for _ in 0..index {
        let (_, next) = rest.split_once('"').unwrap();
        let (_, next) = next.split_once('"').unwrap();
        rest = next;
    }
    let (_, rest) = rest.split_once('"').unwrap();
    rest.split_once('"').unwrap().0
}

fn reverse_hex(hex: &str) -> String {
    assert_eq!(hex.len() % 2, 0);
    let mut out = String::with_capacity(hex.len());
    for index in (0..hex.len()).step_by(2).rev() {
        out.push_str(&hex[index..index + 2]);
    }
    out
}

fn scrape(address: std::net::SocketAddr) -> String {
    let mut stream = std::net::TcpStream::connect_timeout(&address, SYNC_TIMEOUT).unwrap();
    stream.set_read_timeout(Some(SYNC_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(SYNC_TIMEOUT)).unwrap();
    std::io::Write::write_all(
        &mut stream,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut response = String::new();
    std::io::Read::read_to_string(&mut stream, &mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        head,
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close",
            body.len()
        )
    );
    body.to_owned()
}

fn settle(bitcoind: &Bitcoind, elo: &Elo, ends: usize) {
    let start = std::time::Instant::now();
    loop {
        let before = relay_bytes(bitcoind);
        pong_from(bitcoind, elo, ends);
        pong_from(bitcoind, elo, ends);
        if relay_bytes(bitcoind) == before {
            return;
        }
        assert!(
            start.elapsed() < SYNC_TIMEOUT,
            "bitcoind and elo still relay headers"
        );
    }
}

fn relay_bytes(bitcoind: &Bitcoind) -> [u64; 5] {
    [
        message_bytes(bitcoind, "bytesrecv_per_msg", "getheaders"),
        message_bytes(bitcoind, "bytessent_per_msg", "headers"),
        message_bytes(bitcoind, "bytessent_per_msg", "inv"),
        message_bytes(bitcoind, "bytesrecv_per_msg", "getdata"),
        message_bytes(bitcoind, "bytessent_per_msg", "block"),
    ]
}

fn pong_from(bitcoind: &Bitcoind, elo: &Elo, ends: usize) {
    let start = std::time::Instant::now();
    let before = message_bytes(bitcoind, "bytesrecv_per_msg", "pong");
    bitcoind.cli(&["ping"]);
    while message_bytes(bitcoind, "bytesrecv_per_msg", "pong") == before {
        let all = elo.events("end");
        assert_eq!(all.len(), ends, "elo ended the connection: {all:?}");
        assert!(
            start.elapsed() < PEER_INFO_TIMEOUT,
            "bitcoind got no pong from elo"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let all = elo.events("end");
    assert_eq!(all.len(), ends, "elo ended the connection: {all:?}");
}

const COMMANDS: [&str; 22] = [
    "version",
    "verack",
    "ping",
    "pong",
    "getheaders",
    "headers",
    "wtxidrelay",
    "sendaddrv2",
    "sendheaders",
    "inv",
    "getdata",
    "block",
    "addr",
    "addrv2",
    "getaddr",
    "tx",
    "notfound",
    "feefilter",
    "sendcmpct",
    "cmpctblock",
    "getblocktxn",
    "blocktxn",
];

fn per_message_bytes(bitcoind: &Bitcoind, field: &str) -> Vec<(String, u64)> {
    let peer_info = bitcoind.cli(&["getpeerinfo"]);
    object_text(&peer_info, field)
        .split(',')
        .map(|pair| {
            let (message, bytes) = pair.split_once(':').unwrap();
            let message = message.trim().trim_matches('"');
            (message.to_owned(), bytes.trim().parse().unwrap())
        })
        .collect()
}

fn message_bytes(bitcoind: &Bitcoind, field: &str, message: &str) -> u64 {
    let peer_info = bitcoind.cli(&["getpeerinfo"]);
    let key = format!("\"{message}\": ");
    let Some((_, rest)) = object_text(&peer_info, field).split_once(&key) else {
        return 0;
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

fn wait_for_send_headers(bitcoind: &Bitcoind, elo: &Elo) {
    let start = std::time::Instant::now();
    loop {
        let peer_info = bitcoind.cli(&["getpeerinfo"]);
        if object_text(&peer_info, "bytesrecv_per_msg").contains("\"sendheaders\"") {
            return;
        }
        let ends = elo.events("end");
        assert!(ends.is_empty(), "elo ended the connection: {ends:?}");
        assert!(
            start.elapsed() < PEER_INFO_TIMEOUT,
            "bitcoind shows no sendheaders: {peer_info}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[test]
fn asmap_logs_embedded_and_custom_file_and_rejects_bad_files_and_supports_no_asmap() {
    let dir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("elo-asmap-cli-{}", std::process::id())),
    );
    std::fs::create_dir(&dir.0).unwrap();

    let embedded = Elo::start_with(&["--peer", "127.0.0.1:1", "regtest"]);
    let line = embedded.event("asmap", END_TIMEOUT);
    assert_eq!(
        line,
        "level=info event=asmap source=embedded bytes=1519688 \
         version=68adb8c892c488e6d6fbd55492a314578ce3ea1376f138fea1ef160fcf6fc049"
    );
    drop(embedded);

    let custom_path = dir.0.join("custom.dat");
    let custom_bytes: [u8; 59] = [
        0xfb, 0x03, 0xec, 0x0f, 0xb0, 0x3f, 0xc0, 0xfe, 0x00, 0xfb, 0x03, 0xec, 0x0f, 0xb0, 0x3f,
        0xc0, 0xfe, 0x00, 0xfb, 0x03, 0xec, 0x0f, 0xb0, 0xff, 0xff, 0xfe, 0xff, 0xed, 0xb0, 0xff,
        0xd4, 0x86, 0xe6, 0x28, 0x29, 0x00, 0x00, 0x40, 0x00, 0x00, 0x40, 0x00, 0x40, 0x99, 0x01,
        0x00, 0x80, 0x01, 0x80, 0x04, 0x00, 0x00, 0x05, 0x00, 0x06, 0x00, 0x1c, 0xf0, 0x39,
    ];
    std::fs::write(&custom_path, custom_bytes).unwrap();
    let custom_arg = custom_path.to_str().unwrap();
    let custom = Elo::start_with(&["--asmap", custom_arg, "--peer", "127.0.0.1:1", "regtest"]);
    let line = custom.event("asmap", END_TIMEOUT);
    assert_eq!(
        line,
        format!(
            "level=info event=asmap source={custom_arg} bytes=59 \
             version=bafc9da308f45179443bd1d22325400ac9104f741522d003e3fac86700f68895"
        )
    );
    drop(custom);

    let missing_path = dir.0.join("missing.dat");
    let missing_arg = missing_path.to_str().unwrap();
    let mut missing =
        Elo::start_with(&["--asmap", missing_arg, "--peer", "127.0.0.1:1", "regtest"]);
    let exit = missing.event("exit", END_TIMEOUT);
    assert!(
        exit.starts_with("level=error event=exit reason=\"asmap: "),
        "{exit}"
    );
    assert_eq!(missing.process.exit_code(), Some(1));

    let invalid_path = dir.0.join("invalid.dat");
    std::fs::write(&invalid_path, b"\xff\xff").unwrap();
    let invalid_arg = invalid_path.to_str().unwrap();
    let mut invalid =
        Elo::start_with(&["--asmap", invalid_arg, "--peer", "127.0.0.1:1", "regtest"]);
    let exit = invalid.event("exit", END_TIMEOUT);
    assert!(
        exit.starts_with("level=error event=exit reason=\"asmap: "),
        "{exit}"
    );
    assert_eq!(invalid.process.exit_code(), Some(1));

    let cookie_path = dir.0.join(".cookie");
    let cookie_arg = cookie_path.to_str().unwrap();
    let disabled = Elo::start_with(&[
        "--no-asmap",
        "--rpc",
        "0",
        "--rpc-cookie",
        cookie_arg,
        "--peer",
        "127.0.0.1:1",
        "regtest",
    ]);
    let _ = disabled.event("rpc", END_TIMEOUT);
    assert!(disabled.events("asmap").is_empty());
}

struct Elo {
    process: Process,
    stdout: std::sync::mpsc::Receiver<String>,
    stderr: std::sync::mpsc::Receiver<String>,
    read: std::cell::RefCell<Vec<String>>,
    passed: std::cell::Cell<usize>,
}

impl Elo {
    fn start(bitcoind: &Bitcoind) -> Self {
        Self::start_on(&bitcoind.peer.to_string())
    }

    fn start_on(peer: &str) -> Self {
        Self::start_with(&["--peer", peer, "regtest"])
    }

    fn start_with(args: &[&str]) -> Self {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = lines(child.stdout.take().unwrap());
        let stderr = lines(child.stderr.take().unwrap());
        Self {
            process: Process(child),
            stdout,
            stderr,
            read: std::cell::RefCell::default(),
            passed: std::cell::Cell::default(),
        }
    }

    fn event(&self, name: &str, timeout: std::time::Duration) -> String {
        match self.event_by(name, std::time::Instant::now() + timeout) {
            Some(line) => line,
            None => panic!(
                "elo logged no {name:?} event within {} s: {:?}",
                timeout.as_secs(),
                self.read.borrow()
            ),
        }
    }

    fn event_by(&self, name: &str, deadline: std::time::Instant) -> Option<String> {
        loop {
            let passed = self.passed.get();
            if let Some(line) = self.read.borrow().get(passed) {
                self.passed.set(passed + 1);
                if event_name(line) == Some(name) {
                    return Some(line.clone());
                }
                continue;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match self.stdout.recv_timeout(left) {
                Ok(line) => self.read.borrow_mut().push(line),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let stderr = self.stderr.iter().collect::<Vec<_>>().join("\n");
                    panic!("elo exited: {:?} {stderr}", self.read.borrow())
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return None,
            }
        }
    }

    fn tip_at(&self, peer: std::net::SocketAddr, height: u32, hash: &str) -> String {
        let prefix = format!("level=info event=tip peer={peer} height={height} hash={hash} ");
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        loop {
            let Some(tip) = self.event_by("tip", deadline) else {
                panic!(
                    "elo logged no tip at {prefix} within {} s: {:?}",
                    SYNC_TIMEOUT.as_secs(),
                    self.read.borrow()
                )
            };
            if tip.starts_with(&prefix) {
                return tip;
            }
            assert!(
                tip_height(&tip) < height,
                "elo logged a tip at or past {prefix}: {tip}"
            );
        }
    }

    fn block_at(&self, peer: std::net::SocketAddr, height: u64) -> String {
        let peer_prefix = format!("level=info event=block peer={peer} height=");
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        let mut previous = None;
        loop {
            let Some(line) = self.event_by("block", deadline) else {
                panic!(
                    "elo logged no block at height {height} within {} s: {:?}",
                    SYNC_TIMEOUT.as_secs(),
                    self.read.borrow()
                )
            };
            assert!(line.starts_with(&peer_prefix), "{line}");
            let current = block_height(&line);
            if let Some(prev) = previous {
                assert!(
                    current > prev,
                    "elo logged non-increasing block height {current} after {prev}: {line}"
                );
            }
            assert!(
                current <= height,
                "elo logged block past expected height {height}: {line}"
            );
            if current == height {
                return line;
            }
            previous = Some(current);
        }
    }

    fn index_at(&self, name: &str, height: u32) -> String {
        let expected = format!("level=info event=index name={name} height={height}");
        if self.events("index").iter().any(|line| line == &expected) {
            return expected;
        }
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        loop {
            let Some(line) = self.event_by("index", deadline) else {
                panic!(
                    "elo logged no index event {expected} within {} s: {:?}",
                    SYNC_TIMEOUT.as_secs(),
                    self.read.borrow()
                )
            };
            if line == expected {
                return line;
            }
        }
    }

    fn events(&self, name: &str) -> Vec<String> {
        let mut read = self.read.borrow_mut();
        read.extend(self.stdout.try_iter());
        read.iter()
            .filter(|line| event_name(line) == Some(name))
            .cloned()
            .collect()
    }

    fn kill_and_assert_sigkill(&mut self, seed: u64) {
        if let Some(status) = self.process.0.try_wait().unwrap() {
            let stdout = self.drain_all_stdout();
            let stderr = self.stderr.iter().collect::<Vec<_>>().join("\n");
            panic!(
                "seed={seed}: elo exited before SIGKILL with {status}: stdout={stdout:?} stderr={stderr}"
            );
        }
        self.process.0.kill().unwrap();
        let status = self.process.0.wait().unwrap();
        let signal = std::os::unix::process::ExitStatusExt::signal(&status);
        if signal != Some(SIGKILL_SIGNAL) {
            let stdout = self.drain_all_stdout();
            let stderr = self.stderr.iter().collect::<Vec<_>>().join("\n");
            panic!(
                "seed={seed}: expected SIGKILL ({SIGKILL_SIGNAL}), got {status}: stdout={stdout:?} stderr={stderr}"
            );
        }
    }

    fn drain_all_stdout(&mut self) -> Vec<String> {
        assert!(
            self.process.0.try_wait().unwrap().is_some(),
            "elo is still running"
        );
        let mut read = self.read.borrow_mut();
        read.extend(self.stdout.iter());
        read.clone()
    }

    fn drain_blocks_after_exit(&mut self) -> Vec<u64> {
        assert!(
            self.process.0.try_wait().unwrap().is_some(),
            "elo is still running"
        );
        let mut read = self.read.borrow_mut();
        read.extend(self.stdout.iter());
        read.iter()
            .filter(|line| event_name(line) == Some("block"))
            .map(|line| block_height(line))
            .collect()
    }

    fn snapshot_output(&self) -> (Vec<String>, String) {
        let mut read = self.read.borrow_mut();
        read.extend(self.stdout.try_iter());
        let stderr = self.stderr.try_iter().collect::<Vec<_>>().join("\n");
        (read.clone(), stderr)
    }
}

const SIGKILL_SIGNAL: i32 = 9;

const GATE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(2);

const REGTEST_HALVING_INTERVAL: u64 = 150;

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, lower: u64, upper: u64) -> u64 {
        assert!(lower < upper);
        let value = lower + self.next_u64() % (upper - lower);
        assert!(value >= lower);
        assert!(value < upper);
        value
    }
}

fn crash_seed(test_name: &str) -> u64 {
    let seed = match std::env::var("ELO_CRASH_SEED") {
        Ok(value) => value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .map_or_else(|| value.parse(), |hex| u64::from_str_radix(hex, 16))
            .expect("ELO_CRASH_SEED must be an unsigned 64-bit integer"),
        Err(std::env::VarError::NotPresent) => {
            let mut bytes = [0_u8; 8];
            let mut file = std::fs::File::open("/dev/urandom").unwrap();
            std::io::Read::read_exact(&mut file, &mut bytes).unwrap();
            u64::from_le_bytes(bytes)
        }
        Err(error) => panic!("read ELO_CRASH_SEED: {error}"),
    };
    eprintln!("{test_name}: ELO_CRASH_SEED={seed}");
    seed
}

enum GateState {
    Open,
    Connected(std::net::TcpStream, std::net::TcpStream),
    Stopped,
}

struct Gate {
    address: std::net::SocketAddr,
    release: Option<std::sync::mpsc::Sender<()>>,
    state: std::sync::Arc<std::sync::Mutex<GateState>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Gate {
    fn start(target: std::net::SocketAddr) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let state = std::sync::Arc::new(std::sync::Mutex::new(GateState::Open));
        let state_worker = std::sync::Arc::clone(&state);
        let worker = std::thread::spawn(move || {
            if release_rx.recv().is_err() {
                return;
            }
            let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
            let client = loop {
                {
                    let guard = state_worker.lock().unwrap();
                    if matches!(*guard, GateState::Stopped) {
                        return;
                    }
                }
                match listener.accept() {
                    Ok((client, _)) => break client,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return;
                        }
                        std::thread::sleep(GATE_POLL_INTERVAL);
                    }
                    Err(_) => return,
                }
            };
            client
                .set_nonblocking(false)
                .expect("set gate client socket blocking");
            client
                .set_nodelay(true)
                .expect("set gate client socket nodelay");
            let Ok(upstream) = std::net::TcpStream::connect(target) else {
                return;
            };
            upstream
                .set_nodelay(true)
                .expect("set gate upstream socket nodelay");
            let mut client_read = client.try_clone().expect("clone gate client reader");
            let mut client_write = client.try_clone().expect("clone gate client writer");
            let mut upstream_read = upstream.try_clone().expect("clone gate upstream reader");
            let mut upstream_write = upstream.try_clone().expect("clone gate upstream writer");
            {
                let mut guard = state_worker.lock().unwrap();
                if matches!(*guard, GateState::Stopped) {
                    return;
                }
                *guard = GateState::Connected(client, upstream);
            }
            let client_to_upstream = std::thread::spawn(move || {
                let _ = std::io::copy(&mut client_read, &mut upstream_write);
                let _ = upstream_write.shutdown(std::net::Shutdown::Both);
                let _ = client_read.shutdown(std::net::Shutdown::Both);
            });
            let _ = std::io::copy(&mut upstream_read, &mut client_write);
            let _ = client_write.shutdown(std::net::Shutdown::Both);
            let _ = upstream_read.shutdown(std::net::Shutdown::Both);
            client_to_upstream
                .join()
                .expect("gate client_to_upstream thread panicked");
            let mut guard = state_worker.lock().unwrap();
            if matches!(*guard, GateState::Connected(..)) {
                *guard = GateState::Open;
            }
        });
        Self {
            address,
            release: Some(release_tx),
            state,
            worker: Some(worker),
        }
    }

    fn release(&mut self) {
        let sender = self.release.take().expect("gate released more than once");
        sender.send(()).expect("gate worker exited before release");
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        let active = {
            let mut guard = self.state.lock().unwrap();
            std::mem::replace(&mut *guard, GateState::Stopped)
        };
        drop(self.release.take());
        if let GateState::Connected(client, upstream) = active {
            let _ = client.shutdown(std::net::Shutdown::Both);
            let _ = upstream.shutdown(std::net::Shutdown::Both);
        }
        if let Some(worker) = self.worker.take()
            && let Err(payload) = worker.join()
        {
            if !std::thread::panicking() {
                std::panic::resume_unwind(payload);
            }
            eprintln!("gate worker panicked during unwind");
        }
    }
}

struct GatedElo {
    elo: Elo,
    gate: Gate,
    metrics_address: std::net::SocketAddr,
    rpc_address: Option<std::net::SocketAddr>,
    start_headers: u64,
    start_blocks: u64,
    start_coins: u64,
}

impl GatedElo {
    fn start(bitcoind: &Bitcoind, datadir_arg: &str, with_rpc: bool, seed: u64) -> Self {
        let gate = Gate::start(bitcoind.peer);
        let peer_arg = gate.address.to_string();
        let mut args = vec!["--datadir", datadir_arg, "--metrics", "127.0.0.1:0"];
        if with_rpc {
            args.push("--rpc");
            args.push("127.0.0.1:0");
        }
        args.push("--connect");
        args.push(&peer_arg);
        args.push("regtest");
        let elo = Elo::start_with(&args);
        let metrics_line = elo.event("metrics", SYNC_TIMEOUT);
        let metrics_address: std::net::SocketAddr = metrics_line
            .strip_prefix("level=info event=metrics address=")
            .unwrap()
            .parse()
            .unwrap();
        let rpc_address = if with_rpc {
            let rpc_line = elo.event("rpc", SYNC_TIMEOUT);
            Some(
                rpc_line
                    .strip_prefix("level=info event=rpc address=")
                    .unwrap()
                    .split_once(" cookie=")
                    .unwrap()
                    .0
                    .parse()
                    .unwrap(),
            )
        } else {
            None
        };
        let recovered = scrape_or_dump(metrics_address, &elo, seed);
        let start_headers = metric_u64(&recovered, "elo_header_chain_height");
        let start_blocks = metric_u64(&recovered, "elo_block_height");
        let start_coins = metric_u64(&recovered, "elo_utxo_coins");
        assert!(
            start_blocks <= start_headers,
            "seed={seed}: recovered blocks {start_blocks} > headers {start_headers}"
        );
        Self {
            elo,
            gate,
            metrics_address,
            rpc_address,
            start_headers,
            start_blocks,
            start_coins,
        }
    }

    fn assert_monotonic_recovery(
        &self,
        previous_start_headers: &mut u64,
        previous_start_blocks: &mut u64,
        expected_coins: &[u64],
        seed: u64,
    ) {
        assert!(
            self.start_blocks <= self.start_headers,
            "seed={seed}: blocks {} > headers {}",
            self.start_blocks,
            self.start_headers
        );
        assert!(
            self.start_headers >= *previous_start_headers,
            "seed={seed}: header height regressed from {previous_start_headers} to {}",
            self.start_headers
        );
        assert!(
            self.start_blocks >= *previous_start_blocks,
            "seed={seed}: block height regressed from {previous_start_blocks} to {}",
            self.start_blocks
        );
        let block_index = usize::try_from(self.start_blocks).unwrap();
        assert!(
            block_index < expected_coins.len(),
            "seed={seed}: recovered height {} exceeds expected chain length {}",
            self.start_blocks,
            expected_coins.len()
        );
        assert_eq!(
            self.start_coins, expected_coins[block_index],
            "seed={seed}: recovered coins mismatch at height {}",
            self.start_blocks
        );
        *previous_start_headers = self.start_headers;
        *previous_start_blocks = self.start_blocks;
    }

    fn stop_cleanly(mut self, seed: u64) {
        self.elo.process.signal("TERM");
        assert_eq!(self.elo.process.exit_code(), Some(0), "seed={seed}");
    }
}

enum ReorgProgress {
    BeforeCommit,
    Committed { blocks_height: u64 },
}

struct ReorgRecovery<'a> {
    fork_height: u64,
    branch_a_tip: u64,
    expected_a_coins: u64,
    branch_b_tip: u64,
    branch_b_coins: &'a [u64],
    progress: ReorgProgress,
    seed: u64,
}

impl ReorgRecovery<'_> {
    fn check(&mut self, run: &GatedElo) -> u64 {
        let seed = self.seed;
        if run.start_headers == self.branch_b_tip {
            let minimum_blocks = match self.progress {
                ReorgProgress::BeforeCommit => self.fork_height,
                ReorgProgress::Committed { blocks_height } => blocks_height,
            };
            assert!(
                run.start_blocks >= minimum_blocks,
                "seed={seed}: reorg block height regressed to {} (min {minimum_blocks})",
                run.start_blocks
            );
            assert!(
                run.start_blocks <= self.branch_b_tip,
                "seed={seed}: reorg block height {} exceeds tip {}",
                run.start_blocks,
                self.branch_b_tip
            );
            let block_index = usize::try_from(run.start_blocks).unwrap();
            assert_eq!(
                run.start_coins, self.branch_b_coins[block_index],
                "seed={seed}: branch B recovered coins mismatch at height {}",
                run.start_blocks
            );
            self.progress = ReorgProgress::Committed {
                blocks_height: run.start_blocks,
            };
            run.start_blocks
        } else {
            assert!(
                matches!(self.progress, ReorgProgress::BeforeCommit),
                "seed={seed}: reorg header commit disappeared (got {})",
                run.start_headers
            );
            assert_eq!(run.start_headers, self.branch_a_tip, "seed={seed}");
            assert_eq!(run.start_blocks, self.branch_a_tip, "seed={seed}");
            assert_eq!(run.start_coins, self.expected_a_coins, "seed={seed}");
            self.fork_height
        }
    }
}

#[derive(Clone, Copy)]
enum SpendableKind {
    Bare,
    P2sh,
    P2wsh,
}

#[derive(Clone, Copy)]
enum OutputKind {
    Spendable(SpendableKind),
    OpReturn,
}

#[derive(Clone, Copy)]
struct SpendableCoin {
    txid_little_endian: [u8; 32],
    vout: u32,
    value: u64,
    kind: SpendableKind,
}

#[derive(Clone)]
struct LazyCoinbase {
    block_hash: String,
    txid_little_endian: Option<[u8; 32]>,
    value: u64,
}

#[derive(Clone)]
struct SpendChain {
    expected_coins: Vec<u64>,
    coinbases: Vec<LazyCoinbase>,
    op_true_pool: Vec<SpendableCoin>,
    p2sh_pool: Vec<SpendableCoin>,
    p2wsh_pool: Vec<SpendableCoin>,
}

impl SpendChain {
    fn mine_initial(bitcoind: &Bitcoind, count: u64) -> Self {
        let mut chain = Self {
            expected_coins: vec![0],
            coinbases: Vec::new(),
            op_true_pool: Vec::new(),
            p2sh_pool: Vec::new(),
            p2wsh_pool: Vec::new(),
        };
        chain.mine_coinbase_blocks(bitcoind, count, "raw(51)");
        assert_eq!(chain.height(), count);
        chain
    }

    fn mine_coinbase_blocks(&mut self, bitcoind: &Bitcoind, count: u64, descriptor: &str) {
        if count == 0 {
            return;
        }
        let hashes_json = bitcoind.cli(&["generatetodescriptor", &count.to_string(), descriptor]);
        let mut rest = hashes_json.as_str();
        for _ in 0..count {
            let next_height = self.height() + 1;
            let (_, after_open) = rest.split_once('"').unwrap();
            let (hash, after_close) = after_open.split_once('"').unwrap();
            rest = after_close;
            self.coinbases.push(LazyCoinbase {
                block_hash: hash.to_owned(),
                txid_little_endian: None,
                value: regtest_subsidy(next_height),
            });
            let previous_coins = *self.expected_coins.last().unwrap();
            self.expected_coins.push(previous_coins + 1);
        }
        assert!(!rest.contains('"'));
        assert_eq!(self.coinbases.len(), self.expected_coins.len() - 1);
    }

    fn coinbase(&mut self, bitcoind: &Bitcoind, index: usize) -> SpendableCoin {
        assert!(index < self.coinbases.len());
        let entry = &mut self.coinbases[index];
        assert!(entry.value > 0);
        let txid_little_endian = match entry.txid_little_endian {
            Some(txid_little_endian) => txid_little_endian,
            None => {
                let block = bitcoind.cli(&["getblock", &entry.block_hash, "1"]);
                let txid_little_endian = decode_hex_32(&reverse_hex(array_string(&block, "tx", 0)));
                entry.txid_little_endian = Some(txid_little_endian);
                txid_little_endian
            }
        };
        SpendableCoin {
            txid_little_endian,
            vout: 0,
            value: entry.value,
            kind: SpendableKind::Bare,
        }
    }

    fn height(&self) -> u64 {
        assert!(!self.expected_coins.is_empty());
        u64::try_from(self.expected_coins.len() - 1).unwrap()
    }

    fn mine_spend_blocks(&mut self, bitcoind: &Bitcoind, count: u64, pattern_shift: u64) {
        assert!(self.height() >= 100);
        let fee = 10_000_u64;
        for _ in 0..count {
            let next_height = self.height() + 1;
            let mature_index = usize::try_from(next_height - 101).unwrap();
            let pattern = (next_height + pattern_shift) % 5;
            let mut raw_txs: Vec<String> = Vec::new();
            let mut coin_delta = 1_i64;
            let mut created: Vec<SpendableCoin> = Vec::new();

            match pattern {
                0 => {
                    let input = self.coinbase(bitcoind, mature_index);
                    assert!(input.value > fee + 3);
                    let each = (input.value - fee) / 3;
                    let outputs = [
                        (each, OutputKind::Spendable(SpendableKind::Bare)),
                        (each, OutputKind::Spendable(SpendableKind::P2sh)),
                        (
                            input.value - fee - 2 * each,
                            OutputKind::Spendable(SpendableKind::P2wsh),
                        ),
                        (0, OutputKind::OpReturn),
                    ];
                    let (raw, txid_little_endian) = build_raw_tx(&[input], &outputs);
                    raw_txs.push(raw);
                    coin_delta += 2;
                    for (vout, &(value, kind)) in outputs.iter().enumerate() {
                        if let OutputKind::Spendable(spendable_kind) = kind {
                            created.push(SpendableCoin {
                                txid_little_endian,
                                vout: u32::try_from(vout).unwrap(),
                                value,
                                kind: spendable_kind,
                            });
                        }
                    }
                }
                1 if !self.p2sh_pool.is_empty() && !self.p2wsh_pool.is_empty() => {
                    let p2sh = self.p2sh_pool.pop().unwrap();
                    let p2wsh = self.p2wsh_pool.pop().unwrap();
                    assert!(p2sh.value + p2wsh.value > fee);
                    let total = p2sh.value + p2wsh.value - fee;
                    let outputs = [(total, OutputKind::Spendable(SpendableKind::Bare))];
                    let (raw, txid_little_endian) = build_raw_tx(&[p2sh, p2wsh], &outputs);
                    raw_txs.push(raw);
                    coin_delta -= 1;
                    created.push(SpendableCoin {
                        txid_little_endian,
                        vout: 0,
                        value: total,
                        kind: SpendableKind::Bare,
                    });
                }
                2 => {
                    let input = self.coinbase(bitcoind, mature_index);
                    assert!(input.value > 2 * fee + 2);
                    let half = (input.value - fee) / 2;
                    let tx1_outputs = [
                        (half, OutputKind::Spendable(SpendableKind::Bare)),
                        (
                            input.value - fee - half,
                            OutputKind::Spendable(SpendableKind::Bare),
                        ),
                    ];
                    let (tx1, tx1_txid_little_endian) = build_raw_tx(&[input], &tx1_outputs);
                    let child_input = SpendableCoin {
                        txid_little_endian: tx1_txid_little_endian,
                        vout: 0,
                        value: half,
                        kind: SpendableKind::Bare,
                    };
                    let child_half = (half - fee) / 2;
                    let tx2_outputs = [
                        (child_half, OutputKind::Spendable(SpendableKind::P2sh)),
                        (
                            half - fee - child_half,
                            OutputKind::Spendable(SpendableKind::P2wsh),
                        ),
                        (0, OutputKind::OpReturn),
                    ];
                    let (tx2, tx2_txid_little_endian) = build_raw_tx(&[child_input], &tx2_outputs);
                    raw_txs.push(tx1);
                    raw_txs.push(tx2);
                    coin_delta += 2;
                    created.push(SpendableCoin {
                        txid_little_endian: tx1_txid_little_endian,
                        vout: 1,
                        value: tx1_outputs[1].0,
                        kind: SpendableKind::Bare,
                    });
                    created.push(SpendableCoin {
                        txid_little_endian: tx2_txid_little_endian,
                        vout: 0,
                        value: tx2_outputs[0].0,
                        kind: SpendableKind::P2sh,
                    });
                    created.push(SpendableCoin {
                        txid_little_endian: tx2_txid_little_endian,
                        vout: 1,
                        value: tx2_outputs[1].0,
                        kind: SpendableKind::P2wsh,
                    });
                }
                3 if self.op_true_pool.len() >= 2 => {
                    let first = self.op_true_pool.pop().unwrap();
                    let second = self.op_true_pool.pop().unwrap();
                    assert!(first.value + second.value > fee);
                    let total = first.value + second.value - fee;
                    let outputs = [
                        (total, OutputKind::Spendable(SpendableKind::Bare)),
                        (0, OutputKind::OpReturn),
                    ];
                    let (raw, txid_little_endian) = build_raw_tx(&[first, second], &outputs);
                    raw_txs.push(raw);
                    coin_delta -= 1;
                    created.push(SpendableCoin {
                        txid_little_endian,
                        vout: 0,
                        value: total,
                        kind: SpendableKind::Bare,
                    });
                }
                _ => {
                    let input = self.coinbase(bitcoind, mature_index);
                    assert!(input.value > fee + 2);
                    let split = (input.value - fee) / 2;
                    let outputs = [
                        (split, OutputKind::Spendable(SpendableKind::Bare)),
                        (
                            input.value - fee - split,
                            OutputKind::Spendable(SpendableKind::Bare),
                        ),
                    ];
                    let (raw, txid_little_endian) = build_raw_tx(&[input], &outputs);
                    raw_txs.push(raw);
                    coin_delta += 1;
                    created.push(SpendableCoin {
                        txid_little_endian,
                        vout: 0,
                        value: outputs[0].0,
                        kind: SpendableKind::Bare,
                    });
                    created.push(SpendableCoin {
                        txid_little_endian,
                        vout: 1,
                        value: outputs[1].0,
                        kind: SpendableKind::Bare,
                    });
                }
            }

            let txs_json = format!(
                "[{}]",
                raw_txs
                    .iter()
                    .map(|tx| format!("\"{tx}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let generated = bitcoind.cli(&["generateblock", "raw(51)", &txs_json]);
            let block_hash = string_field(&generated, "hash").to_owned();
            self.coinbases.push(LazyCoinbase {
                block_hash,
                txid_little_endian: None,
                value: regtest_subsidy(next_height),
            });
            for coin in created {
                match coin.kind {
                    SpendableKind::Bare => self.op_true_pool.push(coin),
                    SpendableKind::P2sh => self.p2sh_pool.push(coin),
                    SpendableKind::P2wsh => self.p2wsh_pool.push(coin),
                }
            }
            let previous_coins = *self.expected_coins.last().unwrap();
            let next_coins = previous_coins.checked_add_signed(coin_delta).unwrap();
            self.expected_coins.push(next_coins);
        }
        assert_eq!(self.coinbases.len(), self.expected_coins.len() - 1);
    }
}

fn regtest_subsidy(height: u64) -> u64 {
    let halvings = height / REGTEST_HALVING_INTERVAL;
    if halvings >= 64 {
        0
    } else {
        5_000_000_000 >> halvings
    }
}

fn build_raw_tx(inputs: &[SpendableCoin], outputs: &[(u64, OutputKind)]) -> (String, [u8; 32]) {
    assert!(!inputs.is_empty());
    assert!(inputs.len() < 253);
    assert!(!outputs.is_empty());
    assert!(outputs.len() < 253);
    let segwit = inputs
        .iter()
        .any(|input| matches!(input.kind, SpendableKind::P2wsh));
    let mut legacy = Vec::new();
    legacy.extend_from_slice(&2_u32.to_le_bytes());
    legacy.push(u8::try_from(inputs.len()).unwrap());
    for input in inputs {
        legacy.extend_from_slice(&input.txid_little_endian);
        legacy.extend_from_slice(&input.vout.to_le_bytes());
        match input.kind {
            SpendableKind::Bare | SpendableKind::P2wsh => legacy.push(0x00),
            SpendableKind::P2sh => legacy.extend_from_slice(&[0x02, 0x01, 0x51]),
        }
        legacy.extend_from_slice(&0xffff_ffff_u32.to_le_bytes());
    }
    legacy.push(u8::try_from(outputs.len()).unwrap());
    for &(value, kind) in outputs {
        legacy.extend_from_slice(&value.to_le_bytes());
        match kind {
            OutputKind::Spendable(SpendableKind::Bare) => {
                legacy.extend_from_slice(&[0x01, 0x51]);
            }
            OutputKind::Spendable(SpendableKind::P2sh) => legacy.extend_from_slice(&[
                0x17, 0xa9, 0x14, 0xda, 0x17, 0x45, 0xe9, 0xb5, 0x49, 0xbd, 0x0b, 0xfa, 0x1a, 0x56,
                0x99, 0x71, 0xc7, 0x7e, 0xba, 0x30, 0xcd, 0x5a, 0x4b, 0x87,
            ]),
            OutputKind::Spendable(SpendableKind::P2wsh) => legacy.extend_from_slice(&[
                0x22, 0x00, 0x20, 0x4a, 0xe8, 0x15, 0x72, 0xf0, 0x6e, 0x1b, 0x88, 0xfd, 0x5c, 0xed,
                0x7a, 0x1a, 0x00, 0x09, 0x45, 0x43, 0x2e, 0x83, 0xe1, 0x55, 0x1e, 0x6f, 0x72, 0x1e,
                0xe9, 0xc0, 0x0b, 0x8c, 0xc3, 0x32, 0x60,
            ]),
            OutputKind::OpReturn => {
                legacy.extend_from_slice(&[0x06, 0x6a, 0x04, 0x65, 0x6c, 0x6f, 0x21]);
            }
        }
    }
    legacy.extend_from_slice(&0_u32.to_le_bytes());
    let txid = bitcoin_hashes::sha256d::Hash::hash(&legacy);
    let txid_little_endian = *txid.as_byte_array();
    if !segwit {
        return (encode_hex(&legacy), txid_little_endian);
    }
    let mut full = Vec::with_capacity(legacy.len() + 2 + inputs.len() * 3);
    full.extend_from_slice(&legacy[..4]);
    full.extend_from_slice(&[0x00, 0x01]);
    full.extend_from_slice(&legacy[4..legacy.len() - 4]);
    for input in inputs {
        match input.kind {
            SpendableKind::P2wsh => full.extend_from_slice(&[0x01, 0x01, 0x51]),
            SpendableKind::Bare | SpendableKind::P2sh => full.push(0x00),
        }
    }
    full.extend_from_slice(&legacy[legacy.len() - 4..]);
    (encode_hex(&full), txid_little_endian)
}

fn decode_hex_32(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0_u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        std::fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}")).unwrap();
    }
    assert_eq!(out.len(), bytes.len() * 2);
    out
}

fn txoutset_info(bitcoind: &Bitcoind) -> (u64, String, u64) {
    let info = bitcoind.cli(&["gettxoutsetinfo", "none"]);
    let height: u64 = raw_field(&info, "height").parse().unwrap();
    let bestblock = string_field(&info, "bestblock").to_owned();
    assert_eq!(bestblock.len(), 64);
    let txouts: u64 = raw_field(&info, "txouts").parse().unwrap();
    (height, bestblock, txouts)
}

fn scrape_or_dump(address: std::net::SocketAddr, elo: &Elo, seed: u64) -> String {
    let mut stream = match std::net::TcpStream::connect_timeout(&address, SYNC_TIMEOUT) {
        Ok(stream) => stream,
        Err(error) => {
            let (stdout, stderr) = elo.snapshot_output();
            panic!(
                "seed={seed}: connect metrics {address}: {error}; stdout={stdout:?} stderr={stderr}"
            );
        }
    };
    stream
        .set_read_timeout(Some(SYNC_TIMEOUT))
        .expect("set metrics read timeout");
    stream
        .set_write_timeout(Some(SYNC_TIMEOUT))
        .expect("set metrics write timeout");
    if let Err(error) = std::io::Write::write_all(
        &mut stream,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ) {
        let (stdout, stderr) = elo.snapshot_output();
        panic!("seed={seed}: write metrics {address}: {error}; stdout={stdout:?} stderr={stderr}");
    }
    let mut response = String::new();
    if let Err(error) = std::io::Read::read_to_string(&mut stream, &mut response) {
        let (stdout, stderr) = elo.snapshot_output();
        panic!("seed={seed}: read metrics {address}: {error}; stdout={stdout:?} stderr={stderr}");
    }
    let Some((head, body)) = response.split_once("\r\n\r\n") else {
        let (stdout, stderr) = elo.snapshot_output();
        panic!(
            "seed={seed}: incomplete metrics response {response:?}; stdout={stdout:?} stderr={stderr}"
        );
    };
    assert_eq!(
        head,
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
             Content-Length: {}\r\nConnection: close",
            body.len()
        ),
        "seed={seed}"
    );
    body.to_owned()
}

fn metric_u64(metrics: &str, name: &str) -> u64 {
    let prefix = format!("{name} ");
    for line in metrics.lines() {
        if let Some(value) = line.strip_prefix(&prefix) {
            return value
                .parse()
                .unwrap_or_else(|error| panic!("parse metric {name} from {line:?}: {error}"));
        }
    }
    panic!("metric {name} not found in:\n{metrics}");
}

fn block_height(line: &str) -> u64 {
    let height = line
        .split(' ')
        .nth(3)
        .and_then(|field| field.strip_prefix("height="));
    match height.map(str::parse) {
        Some(Ok(height)) => height,
        _ => panic!("no height in {line}"),
    }
}

fn assert_increasing_blocks(blocks: &[u64], expected_first: u64, max_height: u64, seed: u64) {
    assert!(expected_first >= 1);
    if let Some(&first) = blocks.first() {
        assert_eq!(
            first, expected_first,
            "seed={seed}: first logged block mismatch: {blocks:?}"
        );
    }
    let mut previous = None;
    for &height in blocks {
        if let Some(prev) = previous {
            assert!(
                height > prev,
                "seed={seed}: block heights not strictly increasing starting at {expected_first}: {blocks:?}"
            );
        }
        assert!(
            height <= max_height,
            "seed={seed}: block {height} exceeds tip {max_height}"
        );
        previous = Some(height);
    }
}

fn wait_for_no_peers(bitcoind: &Bitcoind, seed: u64) {
    let start = std::time::Instant::now();
    while bitcoind.cli(&["getpeerinfo"]).contains('{') {
        assert!(
            start.elapsed() < PEER_INFO_TIMEOUT,
            "seed={seed}: bitcoind still lists a dead peer"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn assert_rpc_tip_matches(
    bitcoind: &Bitcoind,
    datadir: &std::path::Path,
    rpc_port: u16,
    seed: u64,
) {
    assert_ne!(rpc_port, 0);
    let elo_cli = |args: &[&str]| {
        let output = cli_command(
            &[
                "-regtest",
                &format!("-datadir={}", datadir.display()),
                &format!("-rpcport={rpc_port}"),
            ],
            args,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "seed={seed}: bitcoin-cli {args:?}: {stderr}"
        );
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(
        elo_cli(&["getblockcount"]),
        bitcoind.cli(&["getblockcount"]),
        "seed={seed}: rpc getblockcount mismatch"
    );
    assert_eq!(
        elo_cli(&["getbestblockhash"]),
        bitcoind.cli(&["getbestblockhash"]),
        "seed={seed}: rpc getbestblockhash mismatch"
    );
}

fn event_name(line: &str) -> Option<&str> {
    line.split(' ').nth(1)?.strip_prefix("event=")
}

fn tip_height(tip: &str) -> u32 {
    let height = tip
        .split(' ')
        .nth(3)
        .and_then(|field| field.strip_prefix("height="));
    match height.map(str::parse) {
        Some(Ok(height)) => height,
        _ => panic!("no height in {tip}"),
    }
}

fn lines(pipe: impl std::io::Read + Send + 'static) -> std::sync::mpsc::Receiver<String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufRead::lines(std::io::BufReader::new(pipe)) {
            if sender.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    receiver
}

fn string_field<'a>(object: &'a str, field: &str) -> &'a str {
    let key = format!("\"{field}\": \"");
    let (_, rest) = object.split_once(&key).unwrap();
    rest.split_once('"').unwrap().0
}

fn object_text<'a>(peer_info: &'a str, field: &str) -> &'a str {
    let key = format!("\"{field}\": {{");
    let Some((_, rest)) = peer_info.split_once(&key) else {
        return "";
    };
    rest.split_once('}').unwrap().0
}

fn u64_field(object: &str, field: &str) -> u64 {
    let key = format!("\"{field}\": ");
    let (_, rest) = object.split_once(&key).unwrap();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().unwrap()
}

fn block_event_height(line: &str) -> Option<u32> {
    line.split(' ')
        .find_map(|part| part.strip_prefix("height="))
        .and_then(|value| value.parse().ok())
}

fn metric_value(metrics: &str, name: &str) -> u64 {
    let prefix = format!("{name} ");
    metrics
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn addrman_persists_secret_key_and_recovers_from_corrupt_file() {
    let bitcoind = Bitcoind::start();
    let peer = bitcoind.peer.to_string();
    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-addrman-persist-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let datadir_arg = datadir.0.to_str().unwrap();
    let addrman_path = datadir.0.join("regtest").join("addrman.dat");

    {
        let mut elo = Elo::start_with(&["--datadir", datadir_arg, "--peer", &peer, "regtest"]);
        let _ = elo.event("tip", SYNC_TIMEOUT);
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }
    assert!(addrman_path.exists());
    let first_bytes = std::fs::read(&addrman_path).unwrap();
    let first_am = elo::addrman::AddrMan::decode(
        elo::chainparams::Network::Regtest,
        elo::netgroup::NetGroupManager::disabled(),
        &first_bytes,
    )
    .unwrap();
    let first_secret = *first_am.secret_key();
    let first_entry = first_am.get(bitcoind.peer).unwrap();
    assert_eq!(first_entry.table, elo::addrman::Table::Tried);
    assert_eq!(
        first_entry.services & elo::seeds::SEED_SERVICES,
        elo::seeds::SEED_SERVICES
    );

    {
        let mut elo = Elo::start_with(&["--datadir", datadir_arg, "--peer", &peer, "regtest"]);
        let _ = elo.event("tip", SYNC_TIMEOUT);
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }
    let second_bytes = std::fs::read(&addrman_path).unwrap();
    let second_am = elo::addrman::AddrMan::decode(
        elo::chainparams::Network::Regtest,
        elo::netgroup::NetGroupManager::disabled(),
        &second_bytes,
    )
    .unwrap();
    assert_eq!(*second_am.secret_key(), first_secret);
    assert_eq!(
        second_am.get(bitcoind.peer).unwrap().table,
        elo::addrman::Table::Tried
    );

    std::fs::write(&addrman_path, b"corrupt addrman data").unwrap();
    std::fs::write(datadir.0.join("regtest/anchors.dat"), b"corrupt").unwrap();
    {
        let mut elo = Elo::start_with(&["--datadir", datadir_arg, "--peer", &peer, "regtest"]);
        for file in ["addrman.dat", "anchors.dat"] {
            assert_eq!(
                elo.event("peer_cache", SYNC_TIMEOUT),
                format!("level=warn event=peer_cache file={file} action=reset reason=corrupt")
            );
        }
        let _ = elo.event("tip", SYNC_TIMEOUT);
        elo.process.signal("TERM");
        assert_eq!(elo.process.exit_code(), Some(0));
    }
    let recovered_bytes = std::fs::read(&addrman_path).unwrap();
    let recovered_am = elo::addrman::AddrMan::decode(
        elo::chainparams::Network::Regtest,
        elo::netgroup::NetGroupManager::disabled(),
        &recovered_bytes,
    )
    .unwrap();
    assert_ne!(*recovered_am.secret_key(), first_secret);
    assert_eq!(
        recovered_am.get(bitcoind.peer).unwrap().table,
        elo::addrman::Table::Tried
    );
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let file_type = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn assert_restart_ready(ready: Option<&str>, hash: &str, indexes: &str) {
    let ready = ready.expect("missing ready event on restart");
    let elapsed = ready
        .strip_prefix(&format!(
            "level=info event=ready headers=110 blocks=110 hash={hash} elapsed_ms="
        ))
        .and_then(|rest| rest.strip_suffix(indexes))
        .unwrap_or_else(|| panic!("unexpected ready event: {ready}"));
    assert!(elapsed.parse::<u128>().is_ok(), "{ready}");
}

#[test]
fn migrates_real_format_3_fixture_on_startup_and_keeps_sync_height() {
    const FIXTURE_HEIGHT: u32 = 105;
    const FIXTURE_TIP_HASH: &str =
        "1cb8cbfcadd3df98a82bff2b19815adfb19f054d02c3ecc20127dbfff6d54fcd";

    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("format3")
        .join("regtest");
    assert!(fixture_dir.is_dir(), "missing {}", fixture_dir.display());

    let bitcoind = Bitcoind::start_with(&["-blockfilterindex=1"]);
    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-migrate-v3-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let regtest_dir = datadir.0.join("regtest");
    copy_dir_recursive(&fixture_dir, &regtest_dir);

    assert!(!regtest_dir.join("utxo_grid").exists());
    let sb_before = std::fs::read(regtest_dir.join("superblock")).unwrap();
    assert_eq!(u32::from_le_bytes(sb_before[4..8].try_into().unwrap()), 3);

    let datadir_arg = datadir.0.to_str().unwrap();
    let peer = bitcoind.peer.to_string();

    let elo_cli = |rpc_port: u16, args: &[&str]| -> String {
        let output = cli_command(
            &[
                "-regtest",
                &format!("-datadir={}", datadir.0.display()),
                &format!("-rpcport={rpc_port}"),
            ],
            args,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    let final_hash: String;
    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--blockfilterindex",
            "--nursery-bytes",
            "4096",
            "--metrics",
            "0",
            "--rpc",
            "0",
            "--peer",
            &peer,
            "regtest",
        ]);

        let mut saw_start = false;
        let mut saw_replay = false;
        let mut saw_done = false;
        let mut metrics_addr: Option<std::net::SocketAddr> = None;
        let mut rpc_addr: Option<std::net::SocketAddr> = None;
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        while rpc_addr.is_none() {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .expect("timed out waiting for migration and rpc startup");
            let line = elo
                .stdout
                .recv_timeout(remaining)
                .expect("elo exited before rpc startup");
            if line
                == format!(
                    "level=info event=migrate phase=start from=3 to=7 headers={FIXTURE_HEIGHT} blocks={FIXTURE_HEIGHT}"
                )
            {
                saw_start = true;
            } else if line.starts_with("level=info event=migrate phase=replay from=3 to=7 height=")
                && line.ends_with(&format!(" blocks={FIXTURE_HEIGHT}"))
            {
                saw_replay = true;
            } else if line
                == format!(
                    "level=info event=migrate phase=done from=3 to=7 headers={FIXTURE_HEIGHT} blocks={FIXTURE_HEIGHT}"
                )
            {
                saw_done = true;
            } else if let Some(rest) = line.strip_prefix("level=info event=metrics address=") {
                metrics_addr = Some(rest.parse().unwrap());
            } else if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
                rpc_addr = Some(rest.split_once(" cookie=").unwrap().0.parse().unwrap());
            }
        }
        assert!(saw_start, "expected migrate start log");
        assert!(saw_replay, "expected migrate replay log");
        assert!(saw_done, "expected migrate done log");
        let metrics_addr = metrics_addr.unwrap();
        let rpc_port = rpc_addr.unwrap().port();

        let _ = elo.tip_at(bitcoind.peer, FIXTURE_HEIGHT, FIXTURE_TIP_HASH);
        assert_eq!(elo_cli(rpc_port, &["getblockcount"]).trim(), "105");
        assert_eq!(
            elo_cli(rpc_port, &["getbestblockhash"]).trim(),
            FIXTURE_TIP_HASH
        );
        let metrics = scrape(metrics_addr);
        assert!(metrics.contains("elo_block_height 105\n"), "{metrics}");
        assert!(
            metrics.contains("elo_peer_received_messages_total{command=\"block\"} 0\n"),
            "{metrics}"
        );
        assert!(
            std::fs::metadata(regtest_dir.join("utxo_grid"))
                .unwrap()
                .len()
                > 0
        );

        for height in 1..=FIXTURE_HEIGHT {
            let hash = elo_cli(rpc_port, &["getblockhash", &height.to_string()]);
            let raw_hex = elo_cli(rpc_port, &["getblock", hash.trim(), "0"]);
            bitcoind.cli(&["submitblock", raw_hex.trim()]);
        }
        assert_eq!(bitcoind.cli(&["getbestblockhash"]).trim(), FIXTURE_TIP_HASH);

        bitcoind.cli(&["generatetodescriptor", "5", "raw(51)"]);
        final_hash = bitcoind.cli(&["getbestblockhash"]).trim().to_string();

        let expected_height = FIXTURE_HEIGHT + 5;
        let sync_deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        let mut synced_block = false;
        let mut indexed_filter = false;
        while !synced_block || !indexed_filter {
            let remaining = sync_deadline
                .checked_duration_since(std::time::Instant::now())
                .expect("timed out waiting for post-migration sync and filter index");
            let line = elo
                .stdout
                .recv_timeout(remaining)
                .expect("elo exited before syncing new blocks");
            if line.starts_with("level=info event=block ")
                && block_event_height(&line) == Some(expected_height)
            {
                synced_block = true;
            }
            if line == format!("level=info event=index name=blockfilter height={expected_height}") {
                indexed_filter = true;
            }
        }
        assert_eq!(
            elo_cli(rpc_port, &["getblockcount"]).trim(),
            expected_height.to_string()
        );
        assert_eq!(elo_cli(rpc_port, &["getbestblockhash"]).trim(), final_hash);

        let _ = elo_cli(rpc_port, &["stop"]);
        assert_eq!(elo.process.exit_code(), Some(0));
    }

    {
        let mut restarted = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--blockfilterindex",
            "--metrics",
            "0",
            "--rpc",
            "0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let mut ready = None;
        let mut metrics_addr: Option<std::net::SocketAddr> = None;
        let mut rpc_addr: Option<std::net::SocketAddr> = None;
        let mut saw_tip = false;
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        while !saw_tip || metrics_addr.is_none() || rpc_addr.is_none() {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .expect("timed out waiting for restarted elo");
            let line = restarted
                .stdout
                .recv_timeout(remaining)
                .expect("restarted elo exited early");
            assert!(
                !line.contains("event=migrate"),
                "migration must be idempotent, got: {line}"
            );
            if event_name(&line) == Some("ready") {
                assert!(ready.replace(line).is_none());
            } else if let Some(rest) = line.strip_prefix("level=info event=metrics address=") {
                metrics_addr = Some(rest.parse().unwrap());
            } else if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
                rpc_addr = Some(rest.split_once(" cookie=").unwrap().0.parse().unwrap());
            } else if line.starts_with("level=info event=tip ")
                && tip_height(&line) == FIXTURE_HEIGHT + 5
            {
                saw_tip = true;
            }
        }
        assert_restart_ready(ready.as_deref(), &final_hash, " blockfilter=110");
        let rpc_port = rpc_addr.unwrap().port();
        assert_eq!(elo_cli(rpc_port, &["getblockcount"]).trim(), "110");
        assert_eq!(elo_cli(rpc_port, &["getbestblockhash"]).trim(), final_hash);
        let metrics = scrape(metrics_addr.unwrap());
        assert!(metrics.contains("elo_block_height 110\n"), "{metrics}");
        assert!(
            metrics.contains("elo_peer_received_messages_total{command=\"block\"} 0\n"),
            "{metrics}"
        );
        restarted.process.signal("TERM");
        assert_eq!(restarted.process.exit_code(), Some(0));
    }
}

#[test]
fn stdout_failure_preserves_format_3_at_start_and_during_migration() {
    assert_stdout_failure_preserves_format(3);
}

fn assert_stdout_failure_preserves_format(version: u32) {
    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(format!("format{version}"))
        .join("regtest");
    assert!(fixture_dir.is_dir(), "missing {}", fixture_dir.display());

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-migrate-v{version}-stdout-err-{}",
            std::process::id()
        )),
    );
    let regtest_dir = datadir.0.join("regtest");
    copy_dir_recursive(&fixture_dir, &regtest_dir);

    let (reader, mut writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut elo = Process(
        std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--datadir")
            .arg(datadir.0.to_str().unwrap())
            .arg("--peer")
            .arg("127.0.0.1:1")
            .arg("regtest")
            .stdout(writer.try_clone().unwrap())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stderr = lines(elo.0.stderr.take().unwrap());
    let end = stderr
        .recv_timeout(END_TIMEOUT)
        .expect("elo wrote no exit line");
    assert!(
        end.starts_with("level=error event=exit reason=\"stdout: "),
        "{end}"
    );
    assert_eq!(elo.exit_code(), Some(1));

    assert!(!regtest_dir.join("lock").exists());

    let network = elo::chainparams::Network::Regtest;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let result = runtime.block_on(
        elo::chain::ChainOwner::open_with_nursery_bytes_and_progress(
            network,
            regtest_dir.clone(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            elo::chain::DEFAULT_MEMPOOL_BYTES,
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
            move |event| match event {
                elo::chain::OpenEvent::Migration(event) => {
                    elo::logging::Event::Migrate(event).write(&mut writer)
                }
                elo::chain::OpenEvent::MempoolEntry => Ok(()),
            },
        ),
    );
    assert!(matches!(
        result,
        Err(elo::chain::OpenChainProgressError::Progress(error)) if error.kind() == std::io::ErrorKind::BrokenPipe
    ));
    let sb_after = std::fs::read(regtest_dir.join("superblock")).unwrap();
    assert_eq!(
        u32::from_le_bytes(sb_after[4..8].try_into().unwrap()),
        version
    );
}

fn metrics_migration_datadir(tag: &str) -> TempDir {
    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("format3")
        .join("regtest");
    assert!(fixture_dir.is_dir(), "missing {}", fixture_dir.display());

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("elo-metrics-{tag}-{}", std::process::id())),
    );
    let regtest_dir = datadir.0.join("regtest");
    copy_dir_recursive(&fixture_dir, &regtest_dir);

    datadir
}

#[test]
fn metrics_bind_failure_precedes_migration_and_preserves_anchors() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let datadir = metrics_migration_datadir("busy");
    let regtest_dir = datadir.0.join("regtest");
    let anchors = regtest_dir.join("anchors.dat");
    elo::anchors::save(
        &regtest_dir,
        elo::chainparams::Network::Regtest,
        &["127.0.0.1:18444".parse().unwrap()],
    )
    .unwrap();
    let saved = std::fs::read(&anchors).unwrap();

    let mut elo = Elo::start_with(&[
        "--datadir",
        datadir.0.to_str().unwrap(),
        "--nursery-bytes",
        "4096",
        "--metrics",
        &address,
        "--peer",
        "127.0.0.1:1",
        "regtest",
    ]);
    let exit = elo.event("exit", SYNC_TIMEOUT);
    assert!(
        exit.starts_with(&format!(
            "level=error event=exit reason=\"metrics: {address}: "
        )),
        "{exit}"
    );
    assert_eq!(elo.process.exit_code(), Some(1));
    assert!(elo.events("migrate").is_empty());
    assert!(elo.events("metrics").is_empty());
    assert!(elo.events("ready").is_empty());
    assert_eq!(std::fs::read(&anchors).unwrap(), saved);
    let superblock = std::fs::read(regtest_dir.join("superblock")).unwrap();
    assert_eq!(u32::from_le_bytes(superblock[4..8].try_into().unwrap()), 3);
    assert!(!regtest_dir.join("utxo_grid").exists());

    let mut retry = Elo::start_with(&[
        "--datadir",
        datadir.0.to_str().unwrap(),
        "--nursery-bytes",
        "4096",
        "--metrics",
        "0",
        "--peer",
        "127.0.0.1:1",
        "regtest",
    ]);
    retry.event("metrics", SYNC_TIMEOUT);
    retry.event("ready", END_TIMEOUT);
    assert_eq!(
        retry.events("migrate").last().unwrap(),
        "level=info event=migrate phase=done from=3 to=7 headers=105 blocks=105"
    );
    assert!(!anchors.try_exists().unwrap());
    retry.process.signal("TERM");
    assert_eq!(retry.process.exit_code(), Some(0));
}

#[test]
fn signal_during_anchor_loading_stops_before_metrics_event() {
    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("elo-metrics-signal-{}", std::process::id())),
    );
    let regtest_dir = datadir.0.join("regtest");
    std::fs::create_dir_all(&regtest_dir).unwrap();
    let anchors = regtest_dir.join("anchors.dat");
    let status = std::process::Command::new("mkfifo")
        .arg(&anchors)
        .status()
        .unwrap();
    assert!(status.success());

    let mut elo = Elo::start_with(&[
        "--datadir",
        datadir.0.to_str().unwrap(),
        "--metrics",
        "0",
        "--peer",
        "127.0.0.1:1",
        "regtest",
    ]);
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let anchors_writer = anchors.clone();
    let writer = std::thread::spawn(move || {
        let pipe = std::fs::OpenOptions::new().write(true).open(anchors_writer);
        sender.send(pipe).unwrap();
    });
    let pipe = receiver
        .recv_timeout(SYNC_TIMEOUT)
        .expect("waiting for anchor reader")
        .unwrap();
    writer.join().unwrap();
    elo.process.signal("TERM");
    drop(pipe);

    assert_eq!(
        elo.event("stopping", END_TIMEOUT),
        "level=info event=stopping signal=SIGTERM phase=startup"
    );
    assert_eq!(
        elo.event("stop", END_TIMEOUT),
        "level=info event=stop signal=SIGTERM"
    );
    assert_eq!(elo.process.exit_code(), Some(0));
    assert!(elo.events("metrics").is_empty());
    assert!(elo.events("ready").is_empty());
    assert!(anchors.try_exists().unwrap());
}

#[test]
fn metrics_binds_after_migration_and_serves_immediately() {
    let datadir = metrics_migration_datadir("after-migrate");
    let datadir_arg = datadir.0.to_str().unwrap();
    let mut elo = Elo::start_with(&[
        "--datadir",
        datadir_arg,
        "--nursery-bytes",
        "4096",
        "--metrics",
        "0",
        "--rpc",
        "0",
        "--connect",
        "127.0.0.1:1",
        "regtest",
    ]);

    let listen = elo.event("metrics", SYNC_TIMEOUT);
    let address: std::net::SocketAddr = listen
        .strip_prefix("level=info event=metrics address=")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    assert_ne!(address.port(), 0);
    let metrics = scrape(address);
    assert!(
        metrics.lines().any(|line| line == "elo_block_height 105"),
        "{metrics}"
    );
    let rpc = elo.event("rpc", END_TIMEOUT);
    let (rpc_address, rest) = rpc
        .strip_prefix("level=info event=rpc address=")
        .unwrap()
        .split_once(" cookie=")
        .unwrap();
    let cookie = rest.split_once(" allowip=").unwrap().0;
    let rpc_address: std::net::SocketAddr = rpc_address.parse().unwrap();
    assert!(rpc_address.ip().is_loopback());
    assert_ne!(rpc_address.port(), 0);
    let cookie_path = datadir.0.join("regtest").join(".cookie");
    assert_eq!(cookie.trim_matches('"'), cookie_path.to_str().unwrap());
    assert!(cookie_path.is_file());

    let read = elo.read.borrow();
    let startup = read
        .iter()
        .map(String::as_str)
        .filter(|line| match event_name(line) {
            Some("migrate") => !line.starts_with("level=info event=migrate phase=replay "),
            Some("metrics" | "rpc") => true,
            _ => false,
        });
    assert!(
        startup.eq([
            "level=info event=migrate phase=start from=3 to=7 headers=105 blocks=105",
            "level=info event=migrate phase=done from=3 to=7 headers=105 blocks=105",
            &listen,
            &rpc,
        ]),
        "{read:?}"
    );
    elo.process.signal("TERM");
    assert_eq!(elo.process.exit_code(), Some(0));
    assert!(!cookie_path.try_exists().unwrap());
}

#[test]
fn metrics_not_logged_when_rpc_bind_fails() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc_address = taken.local_addr().unwrap().to_string();
    let cookie_dir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("elo-metrics-rpc-fail-{}", std::process::id())),
    );
    std::fs::create_dir(&cookie_dir.0).unwrap();
    let cookie_path = cookie_dir.0.join("elo.cookie");
    let cookie_arg = cookie_path.to_str().unwrap();

    let mut elo = Elo::start_with(&[
        "--metrics",
        "0",
        "--rpc",
        &rpc_address,
        "--rpc-cookie",
        cookie_arg,
        "--connect",
        "127.0.0.1:1",
        "regtest",
    ]);
    let exit = elo.event("exit", END_TIMEOUT);
    assert!(
        exit.starts_with(&format!(
            "level=error event=exit reason=\"rpc: {rpc_address}: "
        )),
        "{exit}"
    );
    assert_eq!(elo.process.exit_code(), Some(1));
    assert!(elo.events("metrics").is_empty());
}

#[test]
fn connect_multiple_bitcoind_peers_syncs_and_fails_over_on_disconnect() {
    let node_a = Bitcoind::start();
    let node_b = Bitcoind::start();
    let peer_a = node_a.peer.to_string();
    let peer_b = node_b.peer.to_string();

    let positional_status = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["regtest", &peer_a])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(positional_status.code(), Some(2));

    let conflict_status = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--peer", &peer_a, "--connect", &peer_b, "regtest"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(conflict_status.code(), Some(2));

    node_b.cli(&["addnode", &peer_a, "onetry"]);
    node_a.cli(&["generatetodescriptor", "5", "raw(51)"]);
    let hash_5 = node_a.cli(&["getbestblockhash"]);
    let hash_5 = hash_5.trim_end();
    let sync_deadline = std::time::Instant::now() + SYNC_TIMEOUT;
    while node_b.cli(&["getblockcount"]).trim() != "5" {
        assert!(
            std::time::Instant::now() < sync_deadline,
            "node_b did not sync 5 blocks from node_a"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let cookie_dir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-multi-connect-{}-{}",
            std::process::id(),
            node_a.peer.port()
        )),
    );
    std::fs::create_dir(&cookie_dir.0).unwrap();
    let cookie_path = cookie_dir.0.join("elo.cookie");
    let cookie_arg = cookie_path.to_str().unwrap();

    let mut elo = Elo::start_with(&[
        "--connect",
        &peer_a,
        "--connect",
        &peer_b,
        "--rpc",
        "127.0.0.1:0",
        "--rpc-cookie",
        cookie_arg,
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let rpc_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .unwrap()
        .split_once(" cookie=")
        .unwrap()
        .0
        .parse()
        .unwrap();

    let elo_cli = |args: &[&str]| {
        let output = cli_command(
            &[
                "-regtest",
                &format!("-rpccookiefile={cookie_arg}"),
                &format!("-rpcport={}", rpc_address.port()),
            ],
            args,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
    loop {
        if elo_cli(&["getconnectioncount"]).trim() == "2"
            && elo_cli(&["getblockcount"]).trim() == "5"
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "elo did not connect to both peers and sync 5 blocks"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(elo_cli(&["getbestblockhash"]).trim(), hash_5);
    let peers_json = elo_cli(&["getpeerinfo"]);
    assert!(peers_json.contains(&peer_a), "{peers_json}");
    assert!(peers_json.contains(&peer_b), "{peers_json}");
    assert!(
        peers_json.contains("\"connection_type\": \"manual\""),
        "{peers_json}"
    );
    assert!(
        !peers_json.contains("\"connection_type\": \"block-relay-only\""),
        "{peers_json}"
    );
    assert!(
        !peers_json.contains("\"connection_type\": \"outbound-full-relay\""),
        "{peers_json}"
    );

    let node_a_peers = node_a.cli(&["getpeerinfo"]);
    let elo_node_id = node_a_peers
        .split("\"id\": ")
        .skip(1)
        .find_map(|chunk| {
            chunk.contains("/elo:").then(|| {
                chunk
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap()
                    .to_owned()
            })
        })
        .expect("elo peer on node_a");
    node_a.cli(&["disconnectnode", "", &elo_node_id]);
    let end_line = elo.event("end", END_TIMEOUT);
    assert!(end_line.contains(&peer_a), "{end_line}");

    node_b.cli(&["generatetodescriptor", "2", "raw(51)"]);
    let hash_7 = node_b.cli(&["getbestblockhash"]);
    let hash_7 = hash_7.trim_end();
    let failover_deadline = std::time::Instant::now() + SYNC_TIMEOUT;
    while elo_cli(&["getblockcount"]).trim() != "7" {
        assert!(
            std::time::Instant::now() < failover_deadline,
            "elo did not sync height 7 from remaining peer node_b"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(elo_cli(&["getbestblockhash"]).trim(), hash_7);

    assert_eq!(elo_cli(&["stop"]), "elo stopping\n");
    assert_eq!(elo.process.exit_code(), Some(0));
}

#[test]
fn migrates_real_format_4_fixture_on_startup_and_keeps_sync_height() {
    assert_migrates_without_replay(4);
}

#[test]
fn migrates_real_format_5_fixture_on_startup_and_keeps_sync_height() {
    assert_migrates_without_replay(5);
}

fn assert_migrates_without_replay(version: u32) {
    const FIXTURE_HEIGHT: u32 = 105;
    const FIXTURE_TIP_HASH: &str =
        "474c3f310d19aee7cb0a90aac3a679aeb7c5e8e8b4d518460bb3eb230f8233b7";
    const FIXTURE_TX2_TXID: &str =
        "337fad123db10024b300a75d81955f3312a9a8b5d33c436205e8b95d62a1efcf";

    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(format!("format{version}"))
        .join("regtest");
    assert!(fixture_dir.is_dir(), "missing {}", fixture_dir.display());

    let bitcoind = Bitcoind::start_with(&["-blockfilterindex=1"]);
    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-migrate-v{version}-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let regtest_dir = datadir.0.join("regtest");
    copy_dir_recursive(&fixture_dir, &regtest_dir);

    assert!(
        std::fs::metadata(regtest_dir.join("utxo_grid"))
            .unwrap()
            .len()
            > 0
    );
    let sb_before = std::fs::read(regtest_dir.join("superblock")).unwrap();
    assert_eq!(
        u32::from_le_bytes(sb_before[4..8].try_into().unwrap()),
        version
    );

    let datadir_arg = datadir.0.to_str().unwrap();
    let peer = bitcoind.peer.to_string();

    let elo_cli = |rpc_port: u16, args: &[&str]| -> String {
        let output = cli_command(
            &[
                "-regtest",
                &format!("-datadir={}", datadir.0.display()),
                &format!("-rpcport={rpc_port}"),
            ],
            args,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    let final_hash: String;
    {
        let mut elo = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--blockfilterindex",
            "--nursery-bytes",
            "4096",
            "--metrics",
            "0",
            "--rpc",
            "0",
            "--peer",
            &peer,
            "regtest",
        ]);

        let mut saw_start = false;
        let mut saw_done = false;
        let mut metrics_addr: Option<std::net::SocketAddr> = None;
        let mut rpc_addr: Option<std::net::SocketAddr> = None;
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        while rpc_addr.is_none() {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .expect("timed out waiting for migration and rpc startup");
            let line = elo
                .stdout
                .recv_timeout(remaining)
                .expect("elo exited before rpc startup");
            if line
                == format!(
                    "level=info event=migrate phase=start from={version} to=7 headers={FIXTURE_HEIGHT} blocks={FIXTURE_HEIGHT}"
                )
            {
                saw_start = true;
            } else if line.contains("event=migrate phase=replay") {
                panic!("the migration must not replay blocks, got: {line}");
            } else if line
                == format!(
                    "level=info event=migrate phase=done from={version} to=7 headers={FIXTURE_HEIGHT} blocks={FIXTURE_HEIGHT}"
                )
            {
                saw_done = true;
            } else if let Some(rest) = line.strip_prefix("level=info event=metrics address=") {
                metrics_addr = Some(rest.parse().unwrap());
            } else if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
                rpc_addr = Some(rest.split_once(" cookie=").unwrap().0.parse().unwrap());
            }
        }
        assert!(saw_start, "expected migrate start log");
        assert!(saw_done, "expected migrate done log");
        let metrics_addr = metrics_addr.unwrap();
        let rpc_port = rpc_addr.unwrap().port();

        for name in [
            "txpos_meta",
            "txpos_dir",
            "txpos_data",
            "txid_meta",
            "txid_grid",
            "electrum_meta",
            "electrum_grid",
        ] {
            assert!(
                !regtest_dir.join(name).exists(),
                "unexpected {name} file when --txindex is disabled"
            );
        }

        let _ = elo.tip_at(bitcoind.peer, FIXTURE_HEIGHT, FIXTURE_TIP_HASH);
        assert_eq!(elo_cli(rpc_port, &["getblockcount"]).trim(), "105");
        assert_eq!(
            elo_cli(rpc_port, &["getbestblockhash"]).trim(),
            FIXTURE_TIP_HASH
        );
        let metrics = scrape(metrics_addr);
        assert!(metrics.contains("elo_block_height 105\n"), "{metrics}");
        assert!(
            metrics.contains("elo_peer_received_messages_total{command=\"block\"} 0\n"),
            "{metrics}"
        );

        for height in 1..=FIXTURE_HEIGHT {
            let hash = elo_cli(rpc_port, &["getblockhash", &height.to_string()]);
            let raw_hex = elo_cli(rpc_port, &["getblock", hash.trim(), "0"]);
            bitcoind.cli(&["submitblock", raw_hex.trim()]);
        }
        assert_eq!(bitcoind.cli(&["getbestblockhash"]).trim(), FIXTURE_TIP_HASH);

        for height in FIXTURE_HEIGHT - 5..=FIXTURE_HEIGHT {
            let hash = elo_cli(rpc_port, &["getblockhash", &height.to_string()]);
            for verbosity in ["2", "3"] {
                let request = ["getblock", hash.trim(), verbosity];
                assert_eq!(elo_cli(rpc_port, &request), bitcoind.cli(&request));
            }
        }

        bitcoind.cli(&["generatetodescriptor", "5", "raw(51)"]);
        final_hash = bitcoind.cli(&["getbestblockhash"]).trim().to_string();

        let expected_height = FIXTURE_HEIGHT + 5;
        let sync_deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        let mut synced_block = false;
        let mut indexed_filter = false;
        while !synced_block || !indexed_filter {
            let remaining = sync_deadline
                .checked_duration_since(std::time::Instant::now())
                .expect("timed out waiting for post-migration sync and filter index");
            let line = elo
                .stdout
                .recv_timeout(remaining)
                .expect("elo exited before syncing new blocks");
            if line.starts_with("level=info event=block ")
                && block_event_height(&line) == Some(expected_height)
            {
                synced_block = true;
            }
            if line == format!("level=info event=index name=blockfilter height={expected_height}") {
                indexed_filter = true;
            }
        }
        assert_eq!(
            elo_cli(rpc_port, &["getblockcount"]).trim(),
            expected_height.to_string()
        );
        assert_eq!(elo_cli(rpc_port, &["getbestblockhash"]).trim(), final_hash);

        let _ = elo_cli(rpc_port, &["stop"]);
        assert_eq!(elo.process.exit_code(), Some(0));
    }

    {
        let mut restarted = Elo::start_with(&[
            "--datadir",
            datadir_arg,
            "--blockfilterindex",
            "--txindex",
            "--metrics",
            "0",
            "--rpc",
            "0",
            "--peer",
            &peer,
            "regtest",
        ]);
        let mut ready = None;
        let mut metrics_addr: Option<std::net::SocketAddr> = None;
        let mut rpc_addr: Option<std::net::SocketAddr> = None;
        let mut saw_tip = false;
        let mut indexed_txpos = false;
        let mut indexed_txid = false;
        let expected_height = FIXTURE_HEIGHT + 5;
        let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
        while !saw_tip
            || metrics_addr.is_none()
            || rpc_addr.is_none()
            || !indexed_txpos
            || !indexed_txid
        {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .expect("timed out waiting for restarted elo");
            let line = restarted
                .stdout
                .recv_timeout(remaining)
                .expect("restarted elo exited early");
            assert!(
                !line.contains("event=migrate"),
                "migration must be idempotent, got: {line}"
            );
            if event_name(&line) == Some("ready") {
                assert!(ready.replace(line).is_none());
            } else if let Some(rest) = line.strip_prefix("level=info event=metrics address=") {
                metrics_addr = Some(rest.parse().unwrap());
            } else if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
                rpc_addr = Some(rest.split_once(" cookie=").unwrap().0.parse().unwrap());
            } else if line.starts_with("level=info event=tip ")
                && tip_height(&line) == expected_height
            {
                saw_tip = true;
            } else if line == format!("level=info event=index name=txpos height={expected_height}")
            {
                indexed_txpos = true;
            } else if line == format!("level=info event=index name=txid height={expected_height}") {
                indexed_txid = true;
            }
        }
        assert_restart_ready(
            ready.as_deref(),
            &final_hash,
            " blockfilter=110 txpos=0 txid=0",
        );
        let rpc_port = rpc_addr.unwrap().port();
        assert_eq!(elo_cli(rpc_port, &["getblockcount"]).trim(), "110");
        assert_eq!(elo_cli(rpc_port, &["getbestblockhash"]).trim(), final_hash);
        let metrics = scrape(metrics_addr.unwrap());
        assert!(metrics.contains("elo_block_height 110\n"), "{metrics}");
        assert!(
            metrics.contains("elo_peer_received_messages_total{command=\"block\"} 0\n"),
            "{metrics}"
        );
        restarted.process.signal("TERM");
        assert_eq!(restarted.process.exit_code(), Some(0));
    }

    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (owner, chain) = elo::chain::ChainOwner::open_with_nursery_bytes(
            elo::chainparams::Network::Regtest,
            regtest_dir,
            clock,
            elo::chain::DEFAULT_NURSERY_BYTES_BUDGET,
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
        )
        .await
        .expect("open migrated regtest store");
        assert_eq!(
            chain.txpos_height().await.unwrap(),
            Some((FIXTURE_HEIGHT + 5) as usize)
        );
        assert_eq!(
            chain.txid_height().await.unwrap(),
            Some((FIXTURE_HEIGHT + 5) as usize)
        );
        let stored_tx = chain
            .read_transaction_by_txid(display_hex_to_bytes(FIXTURE_TX2_TXID))
            .await
            .unwrap()
            .unwrap()
            .expect("tx2 present in txindex after the migration");
        assert_eq!(stored_tx.block_height(), 104);
        drop(chain);
        owner.shutdown_without_flush().await.unwrap();
    });
}

#[test]
fn stdout_failure_preserves_format_4_at_start_and_during_migration() {
    assert_stdout_failure_preserves_format(4);
}

#[test]
fn stdout_failure_preserves_format_5_at_start_and_during_migration() {
    assert_stdout_failure_preserves_format(5);
}

struct RestReply {
    status: String,
    content_type: String,
    cache_control: Option<String>,
    body: Vec<u8>,
}

fn rest_get(port: u16, target: &str) -> RestReply {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(RPC_TIMEOUT)).unwrap();
    let request =
        format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    let head_end = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    let body = reply.split_off(head_end + 4);
    let head = String::from_utf8(reply).unwrap();
    let header = |name: &str| {
        head.lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| String::from(value))
    };
    let length: usize = header("content-length").unwrap().parse().unwrap();
    assert_eq!(length, body.len(), "{target}: {head}");
    RestReply {
        status: String::from(head.lines().next().unwrap()),
        content_type: header("content-type").unwrap(),
        cache_control: header("cache-control"),
        body,
    }
}

fn push_script(script: &str) -> String {
    let length = script.len() / 2;
    assert!(length < 0x1_0000);
    if length < 0xfd {
        format!("{length:02x}{script}")
    } else {
        format!("fd{:02x}{:02x}{script}", length % 256, length / 256)
    }
}

fn outputs_hex(scripts: &[String], value: u64) -> String {
    assert!(scripts.len() < 0xfd);
    let outputs: String = scripts
        .iter()
        .map(|script| format!("{}{}", hex_bytes(&value.to_le_bytes()), push_script(script)))
        .collect();
    format!("{:02x}{outputs}", scripts.len())
}

#[test]
fn rest_and_getblock_replies_match_bitcoind_for_every_endpoint_format_and_error() {
    const KEY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const KEY_Y: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    const SIGNATURE: &str = "3006020101020101";
    let bitcoind = Bitcoind::start_with(&["-rest=1"]);
    bitcoind.cli(&["generatetodescriptor", "102", "raw(51)"]);
    let coinbase_txid = |height: &str| {
        let hash = bitcoind.cli(&["getblockhash", height]);
        let block = bitcoind.cli(&["getblock", hash.trim_end(), "1"]);
        reverse_hex(array_string(&block, "tx", 0))
    };
    let bytes_20 = "ab".repeat(20);
    let bytes_32 = "ff".repeat(32);
    let every_opcode: String = (0x4f..=0xff_u8).map(|byte| format!("{byte:02x}")).collect();
    let sighash_types = [
        "01", "02", "03", "81", "82", "83", "00", "04", "80", "84", "ff",
    ];
    let mut scripts = vec![String::from("7551"); sighash_types.len() + 4];
    let spendable = scripts.len();
    scripts.extend([
        String::from("0020") + "4ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260",
        String::new(),
        format!("2102{KEY}ac"),
        format!("4104{KEY}{KEY_Y}ac"),
        format!("4106{KEY}{KEY_Y}ac"),
        format!("2105{KEY}ac"),
        format!("76a914{bytes_20}88ac"),
        format!("76a914{}88ac", "00".repeat(20)),
        format!("a914{bytes_20}87"),
        format!("0014{bytes_20}"),
        format!("0020{bytes_32}"),
        format!("0015{bytes_20}ab"),
        format!("5120{KEY}"),
        format!("5120{bytes_32}"),
        format!("5220{KEY}"),
        format!("6028{bytes_20}{bytes_20}"),
        String::from("51024e73"),
        String::from("51020102"),
        format!("512102{KEY}2103{KEY}52ae"),
        format!("522102{KEY}4104{KEY}{KEY_Y}2102{KEY}53ae"),
        format!("512102{KEY}4106{KEY}{KEY_Y}52ae"),
        format!("522102{KEY}51ae"),
        String::from("6a"),
        String::from("6a04656c6f21"),
        String::from("6a0a656c"),
        String::from("4c05aabb"),
        String::from("0101010201810200800400000080047fffffff05010203040501800200ff"),
        format!("4c50{}", "cd".repeat(80)),
        format!("09{SIGNATURE}01"),
        every_opcode,
        "51".repeat(10_001),
    ]);
    let funding = format!(
        "0200000001{}0000000000ffffffff{}00000000",
        coinbase_txid("1"),
        outputs_hex(&scripts, 50_000_000)
    );
    let decoded = bitcoind.cli(&["decoderawtransaction", &funding]);
    let funding_txid = reverse_hex(string_field(&decoded, "txid"));
    let signature_inputs: String = (0_u32..)
        .zip(sighash_types)
        .map(|(vout, hash_type)| {
            format!(
                "{funding_txid}{}0a09{SIGNATURE}{hash_type}feffffff",
                hex_bytes(&vout.to_le_bytes())
            )
        })
        .collect();
    let signatures = format!(
        "01000000{:02x}{signature_inputs}{}65000000",
        sighash_types.len(),
        outputs_hex(&[String::from("51")], 549_999_999)
    );
    let mined = bitcoind.cli(&[
        "generateblock",
        "raw(51)",
        &format!("[\"{funding}\",\"{signatures}\"]"),
    ]);
    let zoo = String::from(string_field(&mined, "hash"));

    let pushes = ["0151", "4c0151", "4d010051", "5f"];
    let first_push = u32::try_from(sighash_types.len()).unwrap();
    let push_inputs: String = (first_push..)
        .zip(pushes)
        .map(|(vout, push)| {
            format!(
                "{funding_txid}{}{}00000000",
                hex_bytes(&vout.to_le_bytes()),
                push_script(push)
            )
        })
        .collect();
    let witness_vout = u32::try_from(spendable).unwrap();
    let spends = format!(
        "ffffffff0001{:02x}{push_inputs}{funding_txid}{}00ffffffff{}{}{}00000000",
        pushes.len() + 2,
        hex_bytes(&witness_vout.to_le_bytes()),
        format_args!("{}0000000000ffffffff", coinbase_txid("2")),
        outputs_hex(&[String::from("51"), String::from("6a0101")], 1),
        "00".repeat(pushes.len()) + "01015100"
    );
    let mined = bitcoind.cli(&["generateblock", "raw(51)", &format!("[\"{spends}\"]")]);
    let spending = String::from(string_field(&mined, "hash"));

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-rest-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();
    let elo = Elo::start_with(&[
        "--datadir",
        datadir.0.to_str().unwrap(),
        "--rpc",
        "127.0.0.1:0",
        "--rest",
        "--connect",
        &bitcoind.peer.to_string(),
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let rpc_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .parse()
        .unwrap();
    let deadline = std::time::Instant::now() + SYNC_TIMEOUT;
    let tip_target = "/rest/blockhashbyheight/104.hex";
    while rest_get(rpc_address.port(), tip_target).body != format!("{spending}\n").as_bytes() {
        assert!(std::time::Instant::now() < deadline, "elo did not sync");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let compare = |target: &str| {
        let ours = rest_get(rpc_address.port(), target);
        let theirs = rest_get(bitcoind.rpc_port, target);
        assert_eq!(
            ours.status,
            theirs.status,
            "{target}: {}",
            String::from_utf8_lossy(&ours.body)
        );
        assert_eq!(ours.content_type, theirs.content_type, "{target}");
        assert!(
            ours.body == theirs.body,
            "{target}\n ours: {}\nCore: {}",
            String::from_utf8_lossy(&ours.body),
            String::from_utf8_lossy(&theirs.body)
        );
        let is_raw_block = ours.status == "HTTP/1.1 200 OK"
            && target.starts_with("/rest/block")
            && !target.starts_with("/rest/blockhashbyheight/")
            && ours.content_type != "application/json";
        let expected = if is_raw_block {
            "public, immutable, max-age=86400"
        } else {
            "no-store"
        };
        assert_eq!(ours.cache_control.as_deref(), Some(expected), "{target}");
        if let Some(theirs) = theirs.cache_control {
            assert_eq!(theirs, expected, "{target}");
        }
        ours
    };

    let genesis = bitcoind.cli(&["getblockhash", "0"]);
    let genesis = genesis.trim_end();
    for hash in [genesis, &zoo, &spending, &zoo.to_uppercase()] {
        for extension in ["bin", "hex", "json"] {
            for (path, query) in [
                ("block/", ""),
                ("block/notxdetails/", ""),
                ("blockpart/", "?offset=0&size=80"),
                ("blockpart/", "?size=5&offset=100"),
                ("headers/", ""),
                ("headers/", "?count=1"),
                ("headers/2000/", ""),
                ("headers/2/", "?count=1"),
            ] {
                let reply = compare(&format!("/rest/{path}{hash}.{extension}{query}"));
                let is_part_json = path == "blockpart/" && extension == "json";
                assert_eq!(reply.status.ends_with(" 200 OK"), !is_part_json);
            }
        }
    }
    let raw = compare(&format!("/rest/block/{zoo}.bin")).body;
    for hash in [genesis, &zoo, &spending] {
        for verbosity in ["1", "2", "3"] {
            let command = ["getblock", hash, verbosity];
            let output = cli_command(
                &[
                    "-regtest",
                    &format!("-datadir={}", datadir.0.display()),
                    &format!("-rpcport={}", rpc_address.port()),
                ],
                &command,
            );
            assert!(output.status.success(), "{command:?}: {output:?}");
            let ours = String::from_utf8(output.stdout).unwrap();
            assert_eq!(ours, bitcoind.cli(&command), "{command:?}");
        }
    }
    let quoted_genesis = format!("\"{genesis}\"");
    let quoted_zoo = format!("\"{zoo}\"");
    let quoted_spending = format!("\"{spending}\"");
    for command in [
        vec!["getblockstats", "0"],
        vec!["getblockstats", "103"],
        vec!["getblockstats", "104"],
        vec!["getblockstats", &quoted_genesis],
        vec!["getblockstats", &quoted_zoo],
        vec!["getblockstats", &quoted_spending],
        vec![
            "getblockstats",
            "104",
            r#"["txs","totalfee","utxo_size_inc_actual"]"#,
        ],
    ] {
        let output = cli_command(
            &[
                "-regtest",
                &format!("-datadir={}", datadir.0.display()),
                &format!("-rpcport={}", rpc_address.port()),
            ],
            &command,
        );
        assert!(output.status.success(), "{command:?}: {output:?}");
        let ours = String::from_utf8(output.stdout).unwrap();
        assert_eq!(ours, bitcoind.cli(&command), "{command:?}");
    }
    let hex = bitcoind.cli(&["getblock", &zoo, "0"]);
    assert_eq!(hex_bytes(&raw), hex.trim_end());
    let block_size = raw.len();
    for height in ["0", "1", "104", "0104"] {
        for extension in ["bin", "hex", "json"] {
            compare(&format!("/rest/blockhashbyheight/{height}.{extension}"));
        }
    }

    let unknown = "00".repeat(31) + "01";
    let mut failures = vec![
        String::from("chaininfo.bin"),
        String::from("chaininfo.hex"),
        String::from("chaininfo"),
        String::from("blockhashbyheight/105.json"),
        String::from("blockhashbyheight/105"),
        String::from("blockhashbyheight/104"),
        String::from("blockhashbyheight/104.xml"),
        String::from("blockhashbyheight/-1.json"),
        String::from("blockhashbyheight/one.json"),
        String::from("blockhashbyheight/2147483648.json"),
        String::from("blockhashbyheight/.json"),
        String::from("blockhashbyheight/"),
        format!("headers/1/2/{zoo}.json"),
        format!("blockpart/{zoo}.bin"),
        format!("blockpart/{zoo}.bin?offset=0"),
        format!("blockpart/{zoo}.bin?size=1"),
        format!("blockpart/{zoo}.bin?offset=-1&size=1"),
        format!("blockpart/{zoo}.bin?offset=0&size=x"),
        format!("blockpart/{zoo}.bin?offset=0&size=0"),
        format!("blockpart/{zoo}.bin?offset=0&size={}", block_size + 1),
        format!("blockpart/{zoo}.bin?offset={block_size}&size=1"),
        format!("blockpart/{zoo}.bin?offset={}&size=2", u64::MAX),
        format!("blockpart/{zoo}?offset=0&size=1"),
        format!("blockpart/{unknown}.bin?offset=0&size=1"),
        String::from("blockpart/12.bin?offset=0&size=1"),
    ];
    for count in ["0", "2001", "-1", "x", "99999999999999999999"] {
        failures.push(format!("headers/{count}/{zoo}.json"));
        failures.push(format!("headers/{zoo}.json?count={count}"));
    }
    for path in ["block/", "block/notxdetails/", "headers/"] {
        for name in [
            zoo.clone(),
            format!("{zoo}."),
            format!("{zoo}.xml"),
            format!("{zoo}0.json"),
            format!("{}.json", &zoo[1..]),
            format!("{}z.json", &zoo[1..]),
            String::from(".json"),
        ] {
            failures.push(format!("{path}{name}"));
        }
    }
    for path in ["block/", "block/notxdetails/"] {
        failures.push(format!("{path}{unknown}.json"));
        failures.push(format!("{path}{unknown}"));
    }
    for target in &failures {
        let reply = compare(&format!("/rest/{target}"));
        assert_eq!(reply.content_type, "text/plain", "{target}");
        assert!(
            reply.status.contains(" 400 ") || reply.status.contains(" 404 "),
            "{target}: {}",
            reply.status
        );
    }
    for extension in ["bin", "hex", "json"] {
        compare(&format!("/rest/headers/{unknown}.{extension}"));
    }
    compare(&format!(
        "/rest/blockpart/{zoo}.bin?offset={}&size=1",
        block_size - 1
    ));

    let ours = rest_get(rpc_address.port(), "/rest/chaininfo.json");
    let theirs = rest_get(bitcoind.rpc_port, "/rest/chaininfo.json");
    assert_eq!(ours.status, theirs.status);
    assert_eq!(ours.content_type, theirs.content_type);
    assert_eq!(ours.cache_control.as_deref(), Some("no-store"));
    let masked = |reply: &RestReply| -> Vec<String> {
        let text = std::str::from_utf8(&reply.body).unwrap();
        assert!(text.ends_with("}\n"));
        text.split(',')
            .filter(|field| {
                !field.starts_with("\"size_on_disk\":")
                    && !field.starts_with("\"verificationprogress\":")
            })
            .map(String::from)
            .collect()
    };
    assert_eq!(masked(&ours), masked(&theirs));
}

const WITNESS_OP_TRUE: &str =
    "raw(00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260)";

struct RelayPair {
    elo: Elo,
    elo_port: u16,
    elo_datadir: TempDir,
    bitcoind: Bitcoind,
    coins: Vec<SpendableCoin>,
}

impl RelayPair {
    fn start(coins_count: u32) -> Self {
        Self::start_with(coins_count, &[])
    }

    fn start_with(coins_count: u32, extra_elo_args: &[&str]) -> Self {
        let bitcoind = Bitcoind::start_with(&["-whitelist=noban@127.0.0.1", "-txindex=1"]);
        let blocks_count = (coins_count + 100).to_string();
        bitcoind.cli(&["generatetodescriptor", &blocks_count, WITNESS_OP_TRUE]);
        let coins = (1..=coins_count)
            .map(|height| {
                let hash = bitcoind.cli(&["getblockhash", &height.to_string()]);
                let block = bitcoind.cli(&["getblock", hash.trim_end(), "1"]);
                SpendableCoin {
                    txid_little_endian: decode_hex_32(&reverse_hex(array_string(&block, "tx", 0))),
                    vout: 0,
                    value: regtest_subsidy(u64::from(height)),
                    kind: SpendableKind::P2wsh,
                }
            })
            .collect();
        let elo_datadir = TempDir(
            std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
                "elo-relay-{}-{}",
                std::process::id(),
                bitcoind.peer.port()
            )),
        );
        std::fs::create_dir(&elo_datadir.0).unwrap();
        let peer_arg = bitcoind.peer.to_string();
        let mut args = vec![
            "--datadir",
            elo_datadir.0.to_str().unwrap(),
            "--rpc",
            "127.0.0.1:0",
            "--peer",
            &peer_arg,
        ];
        args.extend_from_slice(extra_elo_args);
        args.push("regtest");
        let elo = Elo::start_with(&args);
        let elo_port = rpc_address(&elo).port();
        let pair = Self {
            elo,
            elo_port,
            elo_datadir,
            bitcoind,
            coins,
        };
        pair.wait_for_same(&["getbestblockhash"]);
        pair
    }

    fn elo_command(&self) -> std::process::Command {
        let path = std::env::var_os("BITCOIN_CLI").unwrap();
        let mut command = std::process::Command::new(path);
        command
            .arg("-noconf")
            .arg("-regtest")
            .arg(format!("-datadir={}", self.elo_datadir.0.display()))
            .arg(format!("-rpcport={}", self.elo_port));
        command
    }

    fn elo_rpc(&self, args: &[&str]) -> std::process::Output {
        self.elo_command().args(args).output().unwrap()
    }

    fn elo_cli(&self, args: &[&str]) -> String {
        let output = self.elo_rpc(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let events = self.elo.events("end");
        assert!(output.status.success(), "{args:?}: {stderr} {events:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn elo_cli_stdin(&self, method: &str, argument: &str) -> String {
        let mut child = self
            .elo_command()
            .arg("-stdin")
            .arg(method)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        std::io::Write::write_all(&mut stdin, argument.as_bytes()).unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{method}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn assert_same(&self, args: &[&str]) {
        let expected = self.bitcoind.rpc(args);
        let actual = self.elo_rpc(args);
        let stdout = |output: &std::process::Output| {
            without_local_fields(&String::from_utf8_lossy(&output.stdout))
        };
        let stderr = |output: &std::process::Output| {
            let text = String::from_utf8_lossy(&output.stderr);
            let lines: Vec<&str> = text.lines().map(without_debug_text).collect();
            lines.join("\n")
        };
        assert_eq!(stdout(&actual), stdout(&expected), "{args:?}");
        assert_eq!(stderr(&actual), stderr(&expected), "{args:?}");
        assert_eq!(actual.status.code(), expected.status.code(), "{args:?}");
    }

    fn wait_for_same(&self, args: &[&str]) {
        let start = std::time::Instant::now();
        loop {
            let expected = self.bitcoind.cli(args);
            let actual = self.elo_cli(args);
            if actual == expected {
                return;
            }
            assert!(
                start.elapsed() < SYNC_TIMEOUT,
                "{args:?}: elo has {actual}, bitcoind has {expected}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn mempool_txids(&self) -> (Vec<String>, Vec<String>) {
        let sorted = |text: String| {
            let mut txids: Vec<String> = text
                .split('"')
                .filter(|part| part.len() == 64)
                .map(String::from)
                .collect();
            txids.sort_unstable();
            txids
        };
        (
            sorted(self.elo_cli(&["getrawmempool"])),
            sorted(self.bitcoind.cli(&["getrawmempool"])),
        )
    }

    fn wait_for_mempools(&self, txids: &[&str]) {
        self.wait_for_txids(txids);
        for txid in txids {
            self.assert_same(&["getmempoolentry", txid]);
        }
        self.assert_same(&["getmempoolinfo"]);
    }

    fn wait_for_txids(&self, txids: &[&str]) {
        let mut expected: Vec<String> = txids.iter().map(ToString::to_string).collect();
        expected.sort_unstable();
        let start = std::time::Instant::now();
        loop {
            let (elo, bitcoind) = self.mempool_txids();
            if elo == expected && bitcoind == expected {
                return;
            }
            assert!(
                start.elapsed() < SYNC_TIMEOUT,
                "expected {expected:?}, elo has {elo:?}, bitcoind has {bitcoind:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn spend(&self, inputs: &[SpendableCoin], fee: u64) -> (String, String, SpendableCoin) {
        let total: u64 = inputs.iter().map(|input| input.value).sum();
        let value = total - fee;
        let output = (value, OutputKind::Spendable(SpendableKind::P2wsh));
        let (hex, txid_little_endian) = build_raw_tx(inputs, &[output]);
        let coin = SpendableCoin {
            txid_little_endian,
            vout: 0,
            value,
            kind: SpendableKind::P2wsh,
        };
        (hex, bytes_to_display_hex(&txid_little_endian), coin)
    }

    fn generate_block(&self, txs: &[&str]) {
        let txs: Vec<String> = txs.iter().map(|tx| format!("\"{tx}\"")).collect();
        let txs = format!("[{}]", txs.join(","));
        self.bitcoind.cli(&["generateblock", WITNESS_OP_TRUE, &txs]);
    }
}

fn without_local_fields(text: &str) -> String {
    const FIELDS: [&str; 6] = ["time", "usage", "unbroadcast", "asm", "desc", "address"];
    text.lines()
        .filter(|line| {
            !FIELDS
                .iter()
                .any(|field| line.trim_start().starts_with(&format!("\"{field}\": ")))
        })
        .map(|line| {
            if line.trim_start().starts_with("\"reject-details\": ") {
                without_debug_text(line)
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn without_debug_text(line: &str) -> &str {
    line.split_once(", ")
        .map_or(line, |(reason, _)| reason)
        .trim_end_matches('"')
}

#[test]
fn transactions_relay_both_ways_and_mempool_rpcs_match_bitcoind() {
    let pair = RelayPair::start(4);
    pair.wait_for_mempools(&[]);
    pair.assert_same(&["getmempoolfeeratediagram"]);
    pair.assert_same(&[
        "gettxspendingprevout",
        &format!(r#"[{{"txid":"{}","vout":0}}]"#, "00".repeat(32)),
    ]);

    let (parent_hex, parent, parent_coin) = pair.spend(&[pair.coins[0]], 1_000);
    pair.bitcoind.cli(&["sendrawtransaction", &parent_hex]);
    pair.wait_for_mempools(&[&parent]);

    let (child_hex, child, _) = pair.spend(&[parent_coin, pair.coins[1]], 5_000);
    let args = ["testmempoolaccept", &format!("[\"{child_hex}\"]")];
    pair.assert_same(&args);
    assert_eq!(pair.mempool_txids().0, std::slice::from_ref(&parent));
    assert_eq!(
        pair.elo_cli(&["sendrawtransaction", &child_hex]).trim_end(),
        child
    );
    pair.wait_for_mempools(&[&parent, &child]);
    let coin0_txid = bytes_to_display_hex(&pair.coins[0].txid_little_endian);
    let coin2_txid = bytes_to_display_hex(&pair.coins[2].txid_little_endian);
    let spending_query = format!(
        r#"[{{"txid":"{coin0_txid}","vout":{}}},{{"txid":"{parent}","vout":0}},{{"txid":"{coin2_txid}","vout":{}}}]"#,
        pair.coins[0].vout, pair.coins[2].vout
    );
    let negative_vout_query = format!(r#"[{{"txid":"{coin0_txid}","vout":-1}}]"#);
    for args in [
        &["getrawtransaction", &child] as &[&str],
        &["getrawtransaction", &child, "1"],
        &["testmempoolaccept", &format!("[\"{child_hex}\"]")],
        &["getmempoolentry", &"00".repeat(32)],
        &["getmempoolancestors", &parent],
        &["getmempoolancestors", &parent, "true"],
        &["getmempoolancestors", &child],
        &["getmempoolancestors", &child, "true"],
        &["getmempoolancestors", &"00".repeat(32)],
        &["getmempooldescendants", &parent],
        &["getmempooldescendants", &parent, "true"],
        &["getmempooldescendants", &child],
        &["getmempooldescendants", &child, "true"],
        &["getmempooldescendants", &"00".repeat(32)],
        &["getmempoolcluster", &parent],
        &["getmempoolcluster", &child],
        &["getmempoolcluster", &"00".repeat(32)],
        &["getmempoolfeeratediagram"],
        &["gettxspendingprevout", &spending_query],
        &["gettxspendingprevout", "[]"],
        &["gettxspendingprevout", &negative_vout_query],
        &["sendrawtransaction", "00"],
        &["sendrawtransaction", &child_hex],
        &["testmempoolaccept", "[]"],
        &["estimatesmartfee", "6"],
        &["estimatesmartfee", "0"],
        &["estimatesmartfee", "1009"],
        &["estimatesmartfee", "6", "fast"],
    ] {
        pair.assert_same(args);
    }
    let bad_hex = pair.elo_rpc(&["testmempoolaccept", "[\"00\"]"]);
    assert!(!bad_hex.status.success());
    let bad_hex_err = String::from_utf8(bad_hex.stderr).unwrap();
    assert!(
        bad_hex_err.contains("TX decode failed at index 0."),
        "{bad_hex_err}"
    );
    assert!(!bad_hex_err.contains("00"), "{bad_hex_err}");

    let (free_hex, _, _) = pair.spend(&[pair.coins[2]], 0);
    let args = ["testmempoolaccept", &format!("[\"{free_hex}\"]")];
    let free_test = pair.elo_cli(&args);
    assert_eq!(free_test, pair.bitcoind.cli(&args));
    assert!(
        free_test.contains("min relay fee not met, 0 < "),
        "{free_test}"
    );

    let coin = pair.coins[2];
    let output = OutputKind::Spendable(SpendableKind::P2wsh);
    let (dusty_hex, txid_little_endian) =
        build_raw_tx(&[coin], &[(coin.value, output), (0, output)]);
    let regular = SpendableCoin {
        txid_little_endian,
        vout: 0,
        value: coin.value,
        kind: SpendableKind::P2wsh,
    };
    let dust = SpendableCoin {
        vout: 1,
        value: 0,
        ..regular
    };
    let (sweep_hex, _, _) = pair.spend(&[regular, dust], 5_000);
    let args = [
        "testmempoolaccept",
        &format!(r#"["{dusty_hex}","{sweep_hex}"]"#),
    ];
    let package_test = pair.elo_cli(&args);
    assert_eq!(package_test, pair.bitcoind.cli(&args));
    assert!(
        package_test.contains("min relay fee not met, 0 < "),
        "{package_test}"
    );
    assert_eq!(package_test.matches(r#""allowed""#).count(), 1);

    let (signed_hex, _, _) = pair.spend(&[pair.coins[2]], 1_000);
    let unsigned_hex = signed_hex.strip_suffix("01015100000000").unwrap();
    let wrong_script_hex = format!("{unsigned_hex}01015200000000");
    let args = ["testmempoolaccept", &format!("[\"{wrong_script_hex}\"]")];
    pair.assert_same(&args);
    let wrong_script_test = pair.elo_cli(&args);
    assert!(
        wrong_script_test.contains("(Witness program hash mismatch)"),
        "{wrong_script_test}"
    );

    let (costly_hex, costly, _) = pair.spend(&[pair.coins[2]], 100_000_000);
    let burn = [
        (100_000_000, OutputKind::OpReturn),
        (4_899_990_000, OutputKind::Spendable(SpendableKind::P2wsh)),
    ];
    let (burn_hex, _) = build_raw_tx(&[pair.coins[3]], &burn);
    for args in [
        &["sendrawtransaction", &costly_hex, "2"] as &[&str],
        &["testmempoolaccept", &format!("[\"{costly_hex}\"]"), "0"],
        &["sendrawtransaction", &burn_hex],
        &["sendrawtransaction", &burn_hex, "0.1", "0.99999999"],
        &["sendrawtransaction", &burn_hex, "0.1", "-1"],
    ] {
        pair.assert_same(args);
    }
    for args in [
        &["sendrawtransaction", &costly_hex] as &[&str],
        &["sendrawtransaction", &costly_hex, "0.5"],
    ] {
        let output = pair.elo_rpc(args);
        assert_eq!(output.status.code(), pair.bitcoind.rpc(args).status.code());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.starts_with("error code: -25\n"), "{stderr}");
        assert!(stderr.contains("maxfeerate:"), "{stderr}");
        assert!(!stderr.contains("-maxtxfee"), "{stderr}");
    }
    let costly_test = pair.elo_cli(&["testmempoolaccept", &format!("[\"{costly_hex}\"]")]);
    assert!(
        costly_test.contains(r#""reject-reason": "max-fee-exceeded""#),
        "{costly_test}"
    );
    assert!(
        costly_test.contains(r#""reject-details": ""#),
        "{costly_test}"
    );
    assert_eq!(pair.mempool_txids().0.len(), 2);
    pair.elo_cli(&["sendrawtransaction", &costly_hex, "0"]);
    pair.wait_for_mempools(&[&parent, &child, &costly]);

    let hash = pair.bitcoind.cli(&["getblockhash", "1"]);
    let output = pair.elo_rpc(&["getrawtransaction", &child, "0", hash.trim_end()]);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("No such transaction found in the provided block."),
        "{stderr}"
    );
}

#[test]
fn transaction_with_the_largest_standard_weight_relays_to_bitcoind() {
    const OUTPUTS_COUNT: u16 = 2_324;
    const OUTPUT_VALUE: u64 = 2_000_000;
    let pair = RelayPair::start(1);
    let witness_program = &WITNESS_OP_TRUE["raw(".len()..WITNESS_OP_TRUE.len() - 1];
    let output = format!(
        "{}22{witness_program}",
        encode_hex(&OUTPUT_VALUE.to_le_bytes())
    );
    let hex = format!(
        "020000000001\
         01{}0000000000ffffffff\
         fd{}{}\
         01015100000000",
        encode_hex(&pair.coins[0].txid_little_endian),
        encode_hex(&OUTPUTS_COUNT.to_le_bytes()),
        output.repeat(usize::from(OUTPUTS_COUNT))
    );
    let txid = pair.elo_cli_stdin("sendrawtransaction", &format!("{hex}\n0"));
    pair.wait_for_mempools(&[txid.trim_end()]);
    let entry = pair.elo_cli(&["getmempoolentry", txid.trim_end()]);
    let weight = u64_field(&entry, "weight");
    assert!((399_900..=400_000).contains(&weight), "{weight}");
}

#[test]
fn utxo_queries_match_bitcoind_on_a_running_node() {
    const KEY: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let pair = RelayPair::start(4);
    let assert_output = |args: &[&str]| {
        let expected = pair.bitcoind.cli(args);
        assert_eq!(pair.elo_cli(args), expected, "{args:?}");
        expected
    };
    let assert_set = || {
        for args in [
            &["gettxoutsetinfo"] as &[&str],
            &["gettxoutsetinfo", "none"],
            &["-named", "gettxoutsetinfo", "hash_type=hash_serialized_3"],
        ] {
            let expected = without_disk_size(&pair.bitcoind.cli(args));
            assert_eq!(pair.elo_cli(args), expected, "{args:?}");
        }
    };
    assert_set();

    let bytes_20 = "ab".repeat(20);
    let scripts = [
        format!("76a914{bytes_20}88ac"),
        format!("a914{bytes_20}87"),
        format!("0014{bytes_20}"),
        format!("0020{}", "cd".repeat(32)),
        format!("5120{KEY}"),
        format!("2102{KEY}ac"),
        format!("512102{KEY}51ae"),
        String::from("51024e73"),
        String::from("7551"),
        String::new(),
        String::from("6a04656c6f21"),
    ];
    let coinbase = bytes_to_display_hex(&pair.coins[0].txid_little_endian);
    let zoo_hex = {
        let (hex, _) = build_raw_tx(
            &[pair.coins[0]],
            &[(1, OutputKind::Spendable(SpendableKind::P2wsh))],
        );
        let output = outputs_hex(
            &[String::from(
                &WITNESS_OP_TRUE["raw(".len()..WITNESS_OP_TRUE.len() - 1],
            )],
            1,
        );
        assert_eq!(hex.matches(&output).count(), 1);
        hex.replace(&output, &outputs_hex(&scripts, 123_456_789))
    };
    let decoded = pair.bitcoind.cli(&["decoderawtransaction", &zoo_hex]);
    let zoo = String::from(string_field(&decoded, "txid"));
    assert!(assert_output(&["gettxout", &coinbase, "0"]).contains("\"coinbase\": true"));
    pair.generate_block(&[&zoo_hex]);
    pair.wait_for_same(&["getbestblockhash"]);
    for (index, script) in scripts.iter().enumerate() {
        let output = assert_output(&["gettxout", &zoo, &index.to_string()]);
        assert_eq!(output.is_empty(), script.starts_with("6a"), "{script}");
    }
    assert_eq!(assert_output(&["gettxout", &coinbase, "0"]), "");
    assert_eq!(assert_output(&["gettxout", &zoo, "11"]), "");
    assert_eq!(assert_output(&["gettxout", &zoo, "4294967295"]), "");
    assert_eq!(assert_output(&["gettxout", &"00".repeat(32), "0"]), "");
    assert_eq!(
        assert_output(&["gettxout", &"00".repeat(32), "4294967295"]),
        ""
    );
    assert_set();

    let outputs = [
        (100_000_000, OutputKind::Spendable(SpendableKind::P2wsh)),
        (0, OutputKind::OpReturn),
    ];
    let (parent_hex, parent) = build_raw_tx(&[pair.coins[1]], &outputs);
    let parent_coin = SpendableCoin {
        txid_little_endian: parent,
        vout: 0,
        value: 100_000_000,
        kind: SpendableKind::P2wsh,
    };
    let parent = bytes_to_display_hex(&parent);
    let spent = bytes_to_display_hex(&pair.coins[1].txid_little_endian);
    pair.elo_cli(&["sendrawtransaction", &parent_hex, "0"]);
    pair.wait_for_txids(&[&parent]);
    for vout in ["0", "1"] {
        let output = assert_output(&["gettxout", &parent, vout]);
        assert!(output.contains("\"confirmations\": 0,"), "{output}");
    }
    assert_eq!(assert_output(&["gettxout", &parent, "2"]), "");
    assert_eq!(assert_output(&["gettxout", &parent, "0", "false"]), "");
    assert_eq!(assert_output(&["gettxout", &spent, "0"]), "");
    assert_ne!(assert_output(&["gettxout", &spent, "0", "false"]), "");
    assert_ne!(
        assert_output(&[
            "-named",
            "gettxout",
            &format!("txid={spent}"),
            "n=0",
            "include_mempool=false",
        ]),
        ""
    );
    let (child_hex, child, _) = pair.spend(&[parent_coin], 1_000);
    pair.elo_cli(&["sendrawtransaction", &child_hex]);
    pair.wait_for_txids(&[&parent, &child]);
    assert_eq!(assert_output(&["gettxout", &parent, "0"]), "");
    assert_ne!(assert_output(&["gettxout", &child, "0"]), "");
    assert_set();

    pair.generate_block(&[&parent, &child]);
    pair.wait_for_same(&["getbestblockhash"]);
    assert_eq!(assert_output(&["gettxout", &parent, "1"]), "");
    assert_ne!(assert_output(&["gettxout", &child, "0"]), "");
    assert_eq!(assert_output(&["gettxout", &spent, "0", "false"]), "");
    assert_set();

    for args in [
        &["gettxout", &parent, "-1"] as &[&str],
        &["gettxout", &parent, "4294967296"],
        &["gettxoutsetinfo", "sha256"],
        &["gettxoutsetinfo", "hash_serialized_3", "5"],
    ] {
        pair.assert_same(args);
    }
    let error_code = |output: std::process::Output| {
        let stderr = String::from_utf8(output.stderr).unwrap();
        String::from(stderr.lines().next().unwrap())
    };
    for (args, code) in [
        (&["gettxout", "00", "0"] as &[&str], "error code: -8"),
        (&["gettxout", &"zz".repeat(32), "0"], "error code: -8"),
        (&["gettxout", &parent, "\"0\""], "error code: -3"),
        (&["gettxout", &parent, "0", "1"], "error code: -3"),
    ] {
        assert_eq!(error_code(pair.elo_rpc(args)), code, "{args:?}");
        assert_eq!(error_code(pair.bitcoind.rpc(args)), code, "{args:?}");
    }
    let muhash = pair.elo_rpc(&["gettxoutsetinfo", "muhash"]);
    assert_eq!(error_code(muhash), "error code: -8");
}

#[test]
fn txoutproof_matches_bitcoind_with_blockhash_and_txindex() {
    let bitcoind = Bitcoind::start_with(&["-txindex=1"]);
    let peer = bitcoind.peer.to_string();

    bitcoind.cli(&["generatetodescriptor", "102", "raw(51)"]);
    let hash_1 = bitcoind.cli(&["getblockhash", "1"]).trim_end().to_owned();
    let block_1 = bitcoind.cli(&["getblock", &hash_1, "1"]);
    let cb1_txid = array_string(&block_1, "tx", 0).to_owned();
    let cb1_txid_le = reverse_hex(&cb1_txid);
    let hash_2 = bitcoind.cli(&["getblockhash", "2"]).trim_end().to_owned();
    let block_2 = bitcoind.cli(&["getblock", &hash_2, "1"]);
    let cb2_txid = array_string(&block_2, "tx", 0).to_owned();
    let cb2_txid_le = reverse_hex(&cb2_txid);

    let spend_1 =
        format!("0200000001{cb1_txid_le}0000000000ffffffff0100e1f50500000000015100000000");
    let spend_2 =
        format!("0200000001{cb2_txid_le}0000000000ffffffff0100e1f50500000000015100000000");
    let multi_json = bitcoind.cli(&[
        "generateblock",
        "raw(53)",
        &format!(r#"["{spend_1}","{spend_2}"]"#),
    ]);
    let multi_hash = string_field(&multi_json, "hash").to_owned();
    let multi_block = bitcoind.cli(&["getblock", &multi_hash, "1"]);
    let multi_cb = array_string(&multi_block, "tx", 0).to_owned();
    let multi_tx1 = array_string(&multi_block, "tx", 1).to_owned();
    let multi_tx2 = array_string(&multi_block, "tx", 2).to_owned();

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-txoutproof-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();

    let mut elo = Elo::start_with(&[
        "--datadir",
        &datadir.0.display().to_string(),
        "--txindex",
        "--rpc",
        "127.0.0.1:0",
        "--peer",
        &peer,
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let (rpc_addr, _) = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .unwrap()
        .split_once(" cookie=")
        .unwrap();
    let rpc_address: std::net::SocketAddr = rpc_addr.parse().unwrap();
    let elo_rpc = |args: &[&str]| {
        cli_command(
            &[
                "-regtest",
                &format!("-datadir={}", datadir.0.display()),
                &format!("-rpcport={}", rpc_address.port()),
            ],
            args,
        )
    };
    let elo_cli = |args: &[&str]| {
        let output = elo_rpc(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    let _ = elo.tip_at(bitcoind.peer, 103, &multi_hash);
    let _ = elo.index_at("txpos", 103);
    let _ = elo.index_at("txid", 103);

    let single_txids = format!(r#"["{cb1_txid}"]"#);
    let multi_txids = format!(r#"["{multi_tx2}","{multi_cb}"]"#);
    let all_multi_txids = format!(r#"["{multi_cb}","{multi_tx1}","{multi_tx2}"]"#);

    for args in [
        &["gettxoutproof", &single_txids, &hash_1] as &[&str],
        &["gettxoutproof", &single_txids],
        &["gettxoutproof", &multi_txids, &multi_hash],
        &["gettxoutproof", &multi_txids],
        &["gettxoutproof", &all_multi_txids, &multi_hash],
    ] {
        let expected_proof = bitcoind.cli(args);
        let actual_proof = elo_cli(args);
        assert_eq!(actual_proof, expected_proof, "{args:?}");

        let proof_hex = actual_proof.trim_end();
        assert_eq!(
            elo_cli(&["verifytxoutproof", proof_hex]),
            bitcoind.cli(&["verifytxoutproof", proof_hex]),
            "verifytxoutproof {args:?}"
        );
    }

    let error_code = |output: std::process::Output| {
        let stderr = String::from_utf8(output.stderr).unwrap();
        String::from(stderr.lines().next().unwrap())
    };
    let cross_block_txids = format!(r#"["{cb1_txid}","{multi_tx1}"]"#);
    let dup_txids = format!(r#"["{cb1_txid}","{cb1_txid}"]"#);
    for (args, code) in [
        (&["gettxoutproof", "[]"] as &[&str], "error code: -8"),
        (&["gettxoutproof", &dup_txids], "error code: -8"),
        (
            &["gettxoutproof", &cross_block_txids, &multi_hash],
            "error code: -5",
        ),
        (&["verifytxoutproof", "zz"], "error code: -8"),
    ] {
        assert_eq!(error_code(elo_rpc(args)), code, "{args:?}");
        assert_eq!(error_code(bitcoind.rpc(args)), code, "{args:?}");
    }
    let bad_proof = &["verifytxoutproof", "00"];
    assert_eq!(
        error_code(elo_rpc(bad_proof)),
        "error code: -22",
        "{bad_proof:?}"
    );
    assert_eq!(
        error_code(bitcoind.rpc(bad_proof)),
        "error code: -1",
        "{bad_proof:?}"
    );

    elo.process.signal("TERM");
    assert_eq!(elo.process.exit_code(), Some(0));
}

#[test]
fn replacements_get_the_answers_of_bitcoind() {
    let pair = RelayPair::start(3);
    let (first_hex, first, first_coin) = pair.spend(&[pair.coins[0]], 1_000);
    let (child_hex, child, _) = pair.spend(&[first_coin], 1_000);
    pair.elo_cli(&["sendrawtransaction", &first_hex]);
    pair.elo_cli(&["sendrawtransaction", &child_hex]);
    pair.wait_for_mempools(&[&first, &child]);

    let (same_fees, _, _) = pair.spend(&[pair.coins[0]], 1_500);
    let (no_relay_fee, _, _) = pair.spend(&[pair.coins[0]], 2_001);
    let (spends_conflict, _, _) = pair.spend(&[pair.coins[0], first_coin], 9_000);
    let (accepted_hex, accepted, _) = pair.spend(&[pair.coins[0], pair.coins[1]], 9_000);
    for hex in [&same_fees, &no_relay_fee, &spends_conflict, &accepted_hex] {
        pair.assert_same(&["testmempoolaccept", &format!("[\"{hex}\"]")]);
    }
    for hex in [&same_fees, &no_relay_fee, &spends_conflict] {
        pair.assert_same(&["sendrawtransaction", hex]);
    }
    pair.wait_for_mempools(&[&first, &child]);
    pair.elo_cli(&["sendrawtransaction", &accepted_hex]);
    pair.wait_for_mempools(&[&accepted]);

    let (from_peer_hex, from_peer, _) = pair.spend(&[pair.coins[1], pair.coins[2]], 20_000);
    pair.bitcoind.cli(&["sendrawtransaction", &from_peer_hex]);
    pair.wait_for_mempools(&[&from_peer]);
    pair.assert_same(&["sendrawtransaction", &accepted_hex]);
}

#[test]
fn blocks_and_reorgs_change_the_mempool_as_in_bitcoind() {
    let pair = RelayPair::start(3);
    let (parent_hex, parent, parent_coin) = pair.spend(&[pair.coins[0]], 1_000);
    let (child_hex, child, _) = pair.spend(&[parent_coin], 2_000);
    let (loser_hex, loser, loser_coin) = pair.spend(&[pair.coins[1]], 1_000);
    let (loser_child_hex, loser_child, _) = pair.spend(&[loser_coin], 1_000);
    let (other_hex, other, _) = pair.spend(&[pair.coins[2]], 3_000);
    for hex in [
        &parent_hex,
        &child_hex,
        &loser_hex,
        &loser_child_hex,
        &other_hex,
    ] {
        pair.elo_cli(&["sendrawtransaction", hex]);
    }
    pair.wait_for_mempools(&[&parent, &child, &loser, &loser_child, &other]);

    let (winner_hex, winner, _) = pair.spend(&[pair.coins[1]], 1_500);
    pair.generate_block(&[&parent, &winner_hex]);
    pair.wait_for_same(&["getbestblockhash"]);
    pair.wait_for_mempools(&[&child, &other]);
    pair.assert_same(&["getmempoolentry", &loser]);
    pair.assert_same(&["sendrawtransaction", &parent_hex]);
    pair.assert_same(&["testmempoolaccept", &format!("[\"{parent_hex}\"]")]);

    let tip = pair.bitcoind.cli(&["getbestblockhash"]);
    pair.bitcoind.cli(&["invalidateblock", tip.trim_end()]);
    pair.generate_block(&[]);
    pair.generate_block(&[]);
    pair.wait_for_same(&["getbestblockhash"]);
    pair.wait_for_txids(&[&parent, &child, &winner, &other]);
    pair.assert_same(&["getmempoolinfo"]);

    pair.bitcoind
        .cli(&["generatetodescriptor", "1", WITNESS_OP_TRUE]);
    pair.wait_for_same(&["getbestblockhash"]);
    pair.wait_for_mempools(&[]);
}

#[test]
fn fee_estimates_match_bitcoind() {
    const ROUNDS_COUNT: usize = 24;
    const FEES: [u64; 4] = [200, 700, 3_000, 12_000];
    let pair = RelayPair::start(1);
    let output = OutputKind::Spendable(SpendableKind::P2wsh);
    let value = 40_000_000;
    let (fan_hex, txid_little_endian) = build_raw_tx(
        &[pair.coins[0]],
        &vec![(value, output); ROUNDS_COUNT * FEES.len()],
    );
    pair.generate_block(&[&fan_hex]);
    pair.wait_for_same(&["getbestblockhash"]);

    for round in 0..ROUNDS_COUNT {
        let sent: Vec<String> = FEES
            .iter()
            .enumerate()
            .map(|(index, &fee)| {
                let coin = SpendableCoin {
                    txid_little_endian,
                    vout: u32::try_from(round * FEES.len() + index).unwrap(),
                    value,
                    kind: SpendableKind::P2wsh,
                };
                let (hex, txid, _) = pair.spend(&[coin], fee);
                pair.bitcoind.cli(&["sendrawtransaction", &hex]);
                txid
            })
            .collect();
        let start = std::time::Instant::now();
        while {
            let (elo, bitcoind) = pair.mempool_txids();
            elo != bitcoind
        } {
            assert!(start.elapsed() < SYNC_TIMEOUT, "round {round}");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let skipped = usize::from(round % 3 == 0);
        let mined: Vec<&str> = sent[skipped..].iter().map(String::as_str).collect();
        pair.generate_block(&mined);
        pair.wait_for_same(&["getbestblockhash"]);
    }
    pair.bitcoind.cli(&["syncwithvalidationinterfacequeue"]);
    let mut found = 0;
    for target in ["1", "2", "3", "6", "12", "25", "144", "1008"] {
        for mode in ["economical", "conservative", "unset"] {
            pair.assert_same(&["estimatesmartfee", target, mode]);
            let estimate = pair.elo_cli(&["estimatesmartfee", target, mode]);
            found += usize::from(estimate.contains("\"feerate\""));
        }
    }
    assert!(found > 0);
}

fn zmtp_greeting() -> [u8; 64] {
    let mut greeting = [0u8; 64];
    greeting[0] = 0xFF;
    greeting[9] = 0x7F;
    greeting[10] = 3;
    greeting[11] = 1;
    greeting[12..16].copy_from_slice(b"NULL");
    greeting
}

fn zmtp_command(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + name.len() + data.len());
    body.push(u8::try_from(name.len()).unwrap());
    body.extend_from_slice(name);
    body.extend_from_slice(data);
    let mut frame = Vec::with_capacity(2 + body.len());
    frame.push(0x04);
    frame.push(u8::try_from(body.len()).unwrap());
    frame.extend_from_slice(&body);
    frame
}

fn zmtp_read_frame(stream: &mut std::net::TcpStream) -> (u8, Vec<u8>) {
    use std::io::Read;

    let mut flags = [0u8; 1];
    stream.read_exact(&mut flags).unwrap();
    let len = if flags[0] & 0x02 != 0 {
        let mut len_bytes = [0u8; 8];
        stream.read_exact(&mut len_bytes).unwrap();
        usize::try_from(u64::from_be_bytes(len_bytes)).unwrap()
    } else {
        let mut len_byte = [0u8; 1];
        stream.read_exact(&mut len_byte).unwrap();
        usize::from(len_byte[0])
    };
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).unwrap();
    (flags[0], body)
}

fn zmtp_connect(addr: &str, prefix: &[u8]) -> std::net::TcpStream {
    use std::io::{Read, Write};

    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(SYNC_TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(SYNC_TIMEOUT)).unwrap();
    stream.write_all(&zmtp_greeting()).unwrap();
    let mut greeting = [0u8; 64];
    stream.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting[0], 0xFF);
    assert_eq!(greeting[9], 0x7F);
    assert_eq!(greeting[10], 3);

    let mut ready_data = Vec::new();
    ready_data.push(11);
    ready_data.extend_from_slice(b"Socket-Type");
    ready_data.extend_from_slice(&3u32.to_be_bytes());
    ready_data.extend_from_slice(b"SUB");
    stream
        .write_all(&zmtp_command(b"READY", &ready_data))
        .unwrap();
    let (flags, ready_body) = zmtp_read_frame(&mut stream);
    assert_eq!(flags & 0x04, 0x04);
    assert!(ready_body.starts_with(b"\x05READY"));

    if greeting[11] == 0 {
        let mut frame = Vec::with_capacity(3 + prefix.len());
        frame.push(0x00);
        frame.push(u8::try_from(1 + prefix.len()).unwrap());
        frame.push(0x01);
        frame.extend_from_slice(prefix);
        stream.write_all(&frame).unwrap();
    } else {
        stream
            .write_all(&zmtp_command(b"SUBSCRIBE", prefix))
            .unwrap();
    }
    stream.write_all(&zmtp_command(b"PING", b"\0\0")).unwrap();
    assert_eq!(zmtp_read_frame(&mut stream), (0x04, b"\x04PONG".to_vec()));
    stream
}

fn zmtp_read_multipart(stream: &mut std::net::TcpStream) -> (Vec<u8>, Vec<u8>, u32) {
    let (f1, topic) = zmtp_read_frame(stream);
    assert_eq!(f1 & 0x05, 0x01);
    let (f2, body) = zmtp_read_frame(stream);
    assert_eq!(f2 & 0x05, 0x01);
    let (f3, seq_bytes) = zmtp_read_frame(stream);
    assert_eq!(f3 & 0x05, 0x00);
    assert_eq!(seq_bytes.len(), 4);
    let seq = u32::from_le_bytes([seq_bytes[0], seq_bytes[1], seq_bytes[2], seq_bytes[3]]);
    (topic, body, seq)
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[test]
fn zmq_publishes_each_block_that_bitcoind_mines_after_the_initial_download() {
    let bitcoind = Bitcoind::start();
    let two_days_ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 2 * 24 * 60 * 60;
    bitcoind.cli(&["setmocktime", &two_days_ago.to_string()]);
    bitcoind.cli(&["generatetodescriptor", "2", WITNESS_OP_TRUE]);
    bitcoind.cli(&["setmocktime", "0"]);
    let cookie_dir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-zmq-rpc-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&cookie_dir.0).unwrap();
    let cookie_path = cookie_dir.0.join("elo.cookie");
    let cookie_arg = cookie_path.to_str().unwrap();

    let mut elo = Process(
        std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--peer")
            .arg(bitcoind.peer.to_string())
            .arg("--rpc")
            .arg("127.0.0.1:0")
            .arg("--rpc-cookie")
            .arg(cookie_arg)
            .arg("--zmqpubrawblock")
            .arg("127.0.0.1:0")
            .arg("--zmqpubhashblock")
            .arg("127.0.0.1:0")
            .arg("regtest")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = lines(elo.0.stdout.take().unwrap());

    let mut rpc_addr: Option<std::net::SocketAddr> = None;
    let mut raw_addr = None;
    let mut hash_addr = None;
    let mut synced = false;
    let deadline = std::time::Instant::now() + READY_TIMEOUT;
    while rpc_addr.is_none() || raw_addr.is_none() || hash_addr.is_none() || !synced {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for elo zmq and tip"
        );
        let line = stdout.recv_timeout(remaining).unwrap();
        if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
            rpc_addr = Some(rest.split_whitespace().next().unwrap().parse().unwrap());
        }
        if line.contains("event=zmq ") {
            let mut topic = None;
            let mut address = None;
            for part in line.split_whitespace() {
                if let Some(value) = part.strip_prefix("topic=") {
                    topic = Some(value.to_owned());
                } else if let Some(value) = part.strip_prefix("address=") {
                    address = Some(value.to_owned());
                }
            }
            match (topic.as_deref(), address) {
                (Some("rawblock"), Some(addr)) => raw_addr = Some(addr),
                (Some("hashblock"), Some(addr)) => hash_addr = Some(addr),
                _ => {}
            }
        }
        if line.contains("event=block ") && line.contains(" height=2 ") {
            synced = true;
        }
    }

    let rpc_address = rpc_addr.unwrap();
    let notifications_output = cli_command(
        &[
            "-regtest",
            &format!("-rpccookiefile={cookie_arg}"),
            &format!("-rpcport={}", rpc_address.port()),
        ],
        &["getzmqnotifications"],
    );
    let notifications_stderr = String::from_utf8_lossy(&notifications_output.stderr);
    assert!(
        notifications_output.status.success(),
        "bitcoin-cli getzmqnotifications: {notifications_stderr}"
    );
    let notifications_json = String::from_utf8(notifications_output.stdout).unwrap();
    let expected_notifications = format!(
        "[\n  {{\n    \"type\": \"pubrawblock\",\n    \"address\": \"tcp://{}\",\n    \"hwm\": 1000\n  }},\n  {{\n    \"type\": \"pubhashblock\",\n    \"address\": \"tcp://{}\",\n    \"hwm\": 1000\n  }}\n]\n",
        raw_addr.as_deref().unwrap(),
        hash_addr.as_deref().unwrap(),
    );
    assert_eq!(notifications_json, expected_notifications);

    let mut raw_client = zmtp_connect(raw_addr.as_deref().unwrap(), b"rawblock");
    let mut hash_client = zmtp_connect(hash_addr.as_deref().unwrap(), b"hashblock");

    let mined = bitcoind.cli(&["generatetodescriptor", "3", WITNESS_OP_TRUE]);
    let hashes: Vec<String> = mined
        .split('"')
        .filter(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .collect();
    assert_eq!(hashes.len(), 3);

    for (index, expected_hash) in hashes.iter().enumerate() {
        let expected_raw = bitcoind
            .cli(&["getblock", expected_hash, "0"])
            .trim()
            .to_owned();
        let expected_seq = u32::try_from(index).unwrap();

        let (raw_topic, raw_body, raw_seq) = zmtp_read_multipart(&mut raw_client);
        assert_eq!(raw_topic, b"rawblock");
        assert_eq!(bytes_to_hex(&raw_body), expected_raw);
        assert_eq!(raw_seq, expected_seq);

        let (hash_topic, hash_body, hash_seq) = zmtp_read_multipart(&mut hash_client);
        assert_eq!(hash_topic, b"hashblock");
        assert_eq!(bytes_to_hex(&hash_body), *expected_hash);
        assert_eq!(hash_seq, expected_seq);
    }

    elo.signal("SIGTERM");
    assert_eq!(elo.exit_code(), Some(0));
}

#[test]
fn zmq_publishes_transactions_on_mempool_accept_and_block_connect() {
    let bitcoind = Bitcoind::start_with(&["-whitelist=noban@127.0.0.1", "-txindex=1"]);
    let two_days_ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 2 * 24 * 60 * 60;
    bitcoind.cli(&["setmocktime", &two_days_ago.to_string()]);
    bitcoind.cli(&["generatetodescriptor", "100", WITNESS_OP_TRUE]);
    bitcoind.cli(&["setmocktime", "0"]);
    let coinbase_block_hash = bitcoind.cli(&["getblockhash", "1"]);
    let coinbase_block = bitcoind.cli(&["getblock", coinbase_block_hash.trim_end(), "1"]);
    let coin = SpendableCoin {
        txid_little_endian: decode_hex_32(&reverse_hex(array_string(&coinbase_block, "tx", 0))),
        vout: 0,
        value: regtest_subsidy(1),
        kind: SpendableKind::P2wsh,
    };

    let elo_datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-zmq-tx-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&elo_datadir.0).unwrap();
    let mut elo = Process(
        std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--datadir")
            .arg(&elo_datadir.0)
            .arg("--rpc")
            .arg("127.0.0.1:0")
            .arg("--peer")
            .arg(bitcoind.peer.to_string())
            .arg("--zmqpubrawblock")
            .arg("127.0.0.1:0")
            .arg("--zmqpubhashblock")
            .arg("127.0.0.1:0")
            .arg("--zmqpubrawtx")
            .arg("127.0.0.1:0")
            .arg("--zmqpubhashtx")
            .arg("127.0.0.1:0")
            .arg("regtest")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = lines(elo.0.stdout.take().unwrap());

    let mut rpc_addr = None;
    let mut rawtx_addr = None;
    let mut hashtx_addr = None;
    let mut synced = false;
    let deadline = std::time::Instant::now() + READY_TIMEOUT;
    while rpc_addr.is_none() || rawtx_addr.is_none() || hashtx_addr.is_none() || !synced {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for elo zmq, rpc, and tip"
        );
        let line = stdout.recv_timeout(remaining).unwrap();
        if line.contains("event=rpc ") {
            for part in line.split_whitespace() {
                if let Some(value) = part.strip_prefix("address=") {
                    rpc_addr = Some(value.to_owned());
                }
            }
        }
        if line.contains("event=zmq ") {
            let mut topic = None;
            let mut address = None;
            for part in line.split_whitespace() {
                if let Some(value) = part.strip_prefix("topic=") {
                    topic = Some(value.to_owned());
                } else if let Some(value) = part.strip_prefix("address=") {
                    address = Some(value.to_owned());
                }
            }
            match (topic.as_deref(), address) {
                (Some("rawtx"), Some(addr)) => rawtx_addr = Some(addr),
                (Some("hashtx"), Some(addr)) => hashtx_addr = Some(addr),
                _ => {}
            }
        }
        if line.contains("event=block ") && line.contains(" height=100 ") {
            synced = true;
        }
    }

    let mut rawtx_client = zmtp_connect(rawtx_addr.as_deref().unwrap(), b"rawtx");
    let mut hashtx_client = zmtp_connect(hashtx_addr.as_deref().unwrap(), b"hashtx");

    let mined_101 = bitcoind.cli(&["generatetodescriptor", "1", WITNESS_OP_TRUE]);
    let block_101_hash = mined_101
        .split('"')
        .find(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap()
        .to_owned();
    let block_101_info = bitcoind.cli(&["getblock", &block_101_hash, "1"]);
    let block_101_coinbase_txid = array_string(&block_101_info, "tx", 0);
    let block_101_coinbase_raw = bitcoind
        .cli(&[
            "getrawtransaction",
            block_101_coinbase_txid,
            "0",
            &block_101_hash,
        ])
        .trim()
        .to_owned();

    let (raw_topic, raw_body, raw_seq) = zmtp_read_multipart(&mut rawtx_client);
    assert_eq!(raw_topic, b"rawtx");
    assert_eq!(bytes_to_hex(&raw_body), block_101_coinbase_raw);
    assert_eq!(raw_seq, 0);

    let (hash_topic, hash_body, hash_seq) = zmtp_read_multipart(&mut hashtx_client);
    assert_eq!(hash_topic, b"hashtx");
    assert_eq!(bytes_to_hex(&hash_body), block_101_coinbase_txid);
    assert_eq!(hash_seq, 0);

    let output = (
        coin.value - 1_000,
        OutputKind::Spendable(SpendableKind::P2wsh),
    );
    let (tx_hex, txid_little_endian) = build_raw_tx(&[coin], &[output]);
    let txid_hex = bytes_to_display_hex(&txid_little_endian);

    let rpc_port: u16 = rpc_addr
        .as_deref()
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .port();
    let cookie = elo_datadir.0.join("regtest/.cookie");
    let rpc_port_arg = format!("-rpcport={rpc_port}");
    let cookie_arg = format!("-rpccookiefile={}", cookie.display());
    let sent = cli_command(
        &[
            "-regtest",
            "-rpcconnect=127.0.0.1",
            &rpc_port_arg,
            &cookie_arg,
        ],
        &["sendrawtransaction", &tx_hex],
    );
    assert!(
        sent.status.success(),
        "sendrawtransaction failed: {}",
        String::from_utf8_lossy(&sent.stderr)
    );
    assert_eq!(String::from_utf8(sent.stdout).unwrap().trim(), txid_hex);

    let (raw_topic, raw_body, raw_seq) = zmtp_read_multipart(&mut rawtx_client);
    assert_eq!(raw_topic, b"rawtx");
    assert_eq!(bytes_to_hex(&raw_body), tx_hex);
    assert_eq!(raw_seq, 1);

    let (hash_topic, hash_body, hash_seq) = zmtp_read_multipart(&mut hashtx_client);
    assert_eq!(hash_topic, b"hashtx");
    assert_eq!(bytes_to_hex(&hash_body), txid_hex);
    assert_eq!(hash_seq, 1);

    let txs_arg = format!("[\"{tx_hex}\"]");
    let generated = bitcoind.cli(&["generateblock", WITNESS_OP_TRUE, &txs_arg]);
    let block_hash = generated
        .split('"')
        .find(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap()
        .to_owned();
    let block_info = bitcoind.cli(&["getblock", &block_hash, "1"]);
    let coinbase_txid = array_string(&block_info, "tx", 0);
    let coinbase_raw = bitcoind
        .cli(&["getrawtransaction", coinbase_txid, "0", &block_hash])
        .trim()
        .to_owned();

    let (raw_topic, raw_body, raw_seq) = zmtp_read_multipart(&mut rawtx_client);
    assert_eq!(raw_topic, b"rawtx");
    assert_eq!(bytes_to_hex(&raw_body), coinbase_raw);
    assert_eq!(raw_seq, 2);

    let (hash_topic, hash_body, hash_seq) = zmtp_read_multipart(&mut hashtx_client);
    assert_eq!(hash_topic, b"hashtx");
    assert_eq!(bytes_to_hex(&hash_body), coinbase_txid);
    assert_eq!(hash_seq, 2);

    let (raw_topic, raw_body, raw_seq) = zmtp_read_multipart(&mut rawtx_client);
    assert_eq!(raw_topic, b"rawtx");
    assert_eq!(bytes_to_hex(&raw_body), tx_hex);
    assert_eq!(raw_seq, 3);

    let (hash_topic, hash_body, hash_seq) = zmtp_read_multipart(&mut hashtx_client);
    assert_eq!(hash_topic, b"hashtx");
    assert_eq!(bytes_to_hex(&hash_body), txid_hex);
    assert_eq!(hash_seq, 3);

    elo.signal("SIGTERM");
    assert_eq!(elo.exit_code(), Some(0));
}

#[test]
fn zmq_sequence_matches_bitcoind_byte_for_byte_on_regtest() {
    let bitcoind_zmq_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bitcoind_zmq_addr = bitcoind_zmq_listener.local_addr().unwrap();
    drop(bitcoind_zmq_listener);
    let bitcoind_zmq_arg = format!("-zmqpubsequence=tcp://{bitcoind_zmq_addr}");
    let bitcoind = Bitcoind::start_with(&[&bitcoind_zmq_arg]);

    let two_days_ago = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 2 * 24 * 60 * 60;
    bitcoind.cli(&["setmocktime", &two_days_ago.to_string()]);
    bitcoind.cli(&["generatetodescriptor", "100", WITNESS_OP_TRUE]);
    bitcoind.cli(&["setmocktime", "0"]);
    let coinbase_block_hash = bitcoind.cli(&["getblockhash", "1"]);
    let coinbase_block = bitcoind.cli(&["getblock", coinbase_block_hash.trim_end(), "1"]);
    let coin = SpendableCoin {
        txid_little_endian: decode_hex_32(&reverse_hex(array_string(&coinbase_block, "tx", 0))),
        vout: 0,
        value: regtest_subsidy(1),
        kind: SpendableKind::P2wsh,
    };

    let elo_datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-zmq-sequence-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&elo_datadir.0).unwrap();
    let mut elo = Process(
        std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--datadir")
            .arg(&elo_datadir.0)
            .arg("--rpc")
            .arg("127.0.0.1:0")
            .arg("--peer")
            .arg(bitcoind.peer.to_string())
            .arg("--zmqpubsequence")
            .arg("127.0.0.1:0")
            .arg("regtest")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = lines(elo.0.stdout.take().unwrap());

    let mut rpc_addr = None;
    let mut elo_sequence_addr = None;
    let mut synced = false;
    let deadline = std::time::Instant::now() + READY_TIMEOUT;
    while rpc_addr.is_none() || elo_sequence_addr.is_none() || !synced {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for elo zmq sequence, rpc, and tip"
        );
        let line = stdout.recv_timeout(remaining).unwrap();
        if line.contains("event=rpc ") {
            for part in line.split_whitespace() {
                if let Some(value) = part.strip_prefix("address=") {
                    rpc_addr = Some(value.to_owned());
                }
            }
        }
        if line.contains("event=zmq ") {
            let mut topic = None;
            let mut address = None;
            for part in line.split_whitespace() {
                if let Some(value) = part.strip_prefix("topic=") {
                    topic = Some(value.to_owned());
                } else if let Some(value) = part.strip_prefix("address=") {
                    address = Some(value.to_owned());
                }
            }
            if topic.as_deref() == Some("sequence") {
                elo_sequence_addr = address;
            }
        }
        if line.contains("event=block ") && line.contains(" height=100 ") {
            synced = true;
        }
    }

    let elo_sequence_addr = elo_sequence_addr.unwrap();
    let rpc_port: u16 = rpc_addr
        .as_deref()
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .port();
    let cookie = elo_datadir.0.join("regtest/.cookie");
    let rpc_port_arg = format!("-rpcport={rpc_port}");
    let cookie_arg = format!("-rpccookiefile={}", cookie.display());
    let elo_cli = |args: &[&str]| {
        let output = cli_command(
            &[
                "-regtest",
                "-rpcconnect=127.0.0.1",
                &rpc_port_arg,
                &cookie_arg,
            ],
            args,
        );
        assert!(
            output.status.success(),
            "elo cli {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let notifications = elo_cli(&["getzmqnotifications"]);
    assert_eq!(
        notifications,
        format!(
            "[\n  {{\n    \"type\": \"pubsequence\",\n    \"address\": \"tcp://{elo_sequence_addr}\",\n    \"hwm\": 1000\n  }}\n]\n"
        )
    );

    let mut bitcoind_sub = zmtp_connect(&bitcoind_zmq_addr.to_string(), b"sequence");
    let mut elo_sub = zmtp_connect(&elo_sequence_addr, b"sequence");

    let mined_101 = bitcoind.cli(&["generatetodescriptor", "1", WITNESS_OP_TRUE]);
    let block_101_hash = mined_101
        .split('"')
        .find(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap()
        .to_owned();
    let (btc_topic, btc_body, _) = zmtp_read_multipart(&mut bitcoind_sub);
    let (elo_topic, elo_body, elo_seq) = zmtp_read_multipart(&mut elo_sub);
    assert_eq!((elo_topic.as_slice(), elo_seq), (b"sequence".as_slice(), 0));
    assert_eq!((btc_topic, btc_body), (elo_topic, elo_body.clone()));
    assert_eq!(elo_body.len(), 33);
    assert_eq!(elo_body[32], b'C');
    assert_eq!(bytes_to_hex(&elo_body[..32]), block_101_hash);

    let (tx1_hex, tx1_le) = build_raw_tx(
        &[coin],
        &[(
            coin.value - 1_000,
            OutputKind::Spendable(SpendableKind::P2wsh),
        )],
    );
    let tx1_hex_id = bytes_to_display_hex(&tx1_le);
    assert_eq!(
        elo_cli(&["sendrawtransaction", &tx1_hex]).trim(),
        tx1_hex_id
    );
    let (btc_topic, btc_body, _) = zmtp_read_multipart(&mut bitcoind_sub);
    let (elo_topic, elo_body, elo_seq) = zmtp_read_multipart(&mut elo_sub);
    assert_eq!((elo_topic.as_slice(), elo_seq), (b"sequence".as_slice(), 1));
    assert_eq!((btc_topic, btc_body), (elo_topic, elo_body.clone()));
    assert_eq!(elo_body.len(), 41);
    assert_eq!(elo_body[32], b'A');
    assert_eq!(bytes_to_hex(&elo_body[..32]), tx1_hex_id);
    assert_eq!(u64::from_le_bytes(elo_body[33..41].try_into().unwrap()), 1);

    let (tx2_hex, tx2_le) = build_raw_tx(
        &[coin],
        &[(
            coin.value - 5_000,
            OutputKind::Spendable(SpendableKind::P2wsh),
        )],
    );
    let tx2_hex_id = bytes_to_display_hex(&tx2_le);
    assert_eq!(
        elo_cli(&["sendrawtransaction", &tx2_hex]).trim(),
        tx2_hex_id
    );
    let (btc_topic, btc_body, _) = zmtp_read_multipart(&mut bitcoind_sub);
    let (elo_topic, elo_body, elo_seq) = zmtp_read_multipart(&mut elo_sub);
    assert_eq!((elo_topic.as_slice(), elo_seq), (b"sequence".as_slice(), 2));
    assert_eq!((btc_topic, btc_body), (elo_topic, elo_body.clone()));
    assert_eq!(elo_body.len(), 41);
    assert_eq!(elo_body[32], b'R');
    assert_eq!(bytes_to_hex(&elo_body[..32]), tx1_hex_id);
    assert_eq!(u64::from_le_bytes(elo_body[33..41].try_into().unwrap()), 2);

    let (btc_topic, btc_body, _) = zmtp_read_multipart(&mut bitcoind_sub);
    let (elo_topic, elo_body, elo_seq) = zmtp_read_multipart(&mut elo_sub);
    assert_eq!((elo_topic.as_slice(), elo_seq), (b"sequence".as_slice(), 3));
    assert_eq!((btc_topic, btc_body), (elo_topic, elo_body.clone()));
    assert_eq!(elo_body.len(), 41);
    assert_eq!(elo_body[32], b'A');
    assert_eq!(bytes_to_hex(&elo_body[..32]), tx2_hex_id);
    assert_eq!(u64::from_le_bytes(elo_body[33..41].try_into().unwrap()), 3);

    let txs_arg = format!("[\"{tx2_hex}\"]");
    let generated_102 = bitcoind.cli(&["generateblock", WITNESS_OP_TRUE, &txs_arg]);
    let block_102_hash = generated_102
        .split('"')
        .find(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap()
        .to_owned();
    let (btc_topic, btc_body, _) = zmtp_read_multipart(&mut bitcoind_sub);
    let (elo_topic, elo_body, elo_seq) = zmtp_read_multipart(&mut elo_sub);
    assert_eq!((elo_topic.as_slice(), elo_seq), (b"sequence".as_slice(), 4));
    assert_eq!((btc_topic, btc_body), (elo_topic, elo_body.clone()));
    assert_eq!(elo_body.len(), 33);
    assert_eq!(elo_body[32], b'C');
    assert_eq!(bytes_to_hex(&elo_body[..32]), block_102_hash);

    let mined_103 = bitcoind.cli(&["generatetodescriptor", "1", WITNESS_OP_TRUE]);
    let block_103_hash = mined_103
        .split('"')
        .find(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap()
        .to_owned();
    let (btc_topic, btc_body, _) = zmtp_read_multipart(&mut bitcoind_sub);
    let (elo_topic, elo_body, elo_seq) = zmtp_read_multipart(&mut elo_sub);
    assert_eq!((elo_topic.as_slice(), elo_seq), (b"sequence".as_slice(), 5));
    assert_eq!((btc_topic, btc_body), (elo_topic, elo_body.clone()));
    assert_eq!(elo_body.len(), 33);
    assert_eq!(elo_body[32], b'C');
    assert_eq!(bytes_to_hex(&elo_body[..32]), block_103_hash);

    bitcoind.cli(&["invalidateblock", &block_103_hash]);
    let reorg_blocks = bitcoind.cli(&["generatetodescriptor", "2", "raw(52)"]);
    let reorg_hashes: Vec<String> = reorg_blocks
        .split('"')
        .filter(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .collect();
    assert_eq!(reorg_hashes.len(), 2);

    let (btc_topic, btc_body, _) = zmtp_read_multipart(&mut bitcoind_sub);
    let (elo_topic, elo_body, elo_seq) = zmtp_read_multipart(&mut elo_sub);
    assert_eq!((elo_topic.as_slice(), elo_seq), (b"sequence".as_slice(), 6));
    assert_eq!((btc_topic, btc_body), (elo_topic, elo_body.clone()));
    assert_eq!(elo_body.len(), 33);
    assert_eq!(elo_body[32], b'D');
    assert_eq!(bytes_to_hex(&elo_body[..32]), block_103_hash);

    for (offset, expected_hash) in reorg_hashes.iter().enumerate() {
        let expected_seq = 7 + u32::try_from(offset).unwrap();
        let (btc_topic, btc_body, _) = zmtp_read_multipart(&mut bitcoind_sub);
        let (elo_topic, elo_body, elo_seq) = zmtp_read_multipart(&mut elo_sub);
        assert_eq!(
            (elo_topic.as_slice(), elo_seq),
            (b"sequence".as_slice(), expected_seq)
        );
        assert_eq!((btc_topic, btc_body), (elo_topic, elo_body.clone()));
        assert_eq!(elo_body.len(), 33);
        assert_eq!(elo_body[32], b'C');
        assert_eq!(bytes_to_hex(&elo_body[..32]), *expected_hash);
    }

    elo.signal("SIGTERM");
    assert_eq!(elo.exit_code(), Some(0));
}

#[test]
fn electrum_server_matches_bitcoind_and_electrs_on_regtest() {
    use std::io::{BufRead, Write};

    fn electrum_rpc(
        reader: &mut std::io::BufReader<std::net::TcpStream>,
        writer: &mut std::net::TcpStream,
        request: &str,
    ) -> String {
        writeln!(writer, "{request}").unwrap();
        writer.flush().unwrap();
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF for {request}");
        line.trim_end().to_owned()
    }

    fn reversed_script_hash(script: &[u8]) -> String {
        let hash = bitcoin_hashes::sha256::Hash::hash(script);
        let mut out = String::with_capacity(64);
        for byte in hash.to_byte_array().iter().rev() {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    let bitcoind = Bitcoind::start();
    let mined = bitcoind.cli(&["generatetodescriptor", "105", WITNESS_OP_TRUE]);
    let hashes: Vec<String> = mined
        .split('"')
        .filter(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .collect();
    assert_eq!(hashes.len(), 105);

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("elo-electrum-l3-{}", std::process::id())),
    );
    std::fs::create_dir_all(&datadir.0).unwrap();
    let mut elo = Process(
        std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--datadir")
            .arg(&datadir.0)
            .args([
                "--txindex",
                "--electrumindex",
                "--electrum",
                "127.0.0.1:0",
                "--peer",
            ])
            .arg(bitcoind.peer.to_string())
            .arg("regtest")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = lines(elo.0.stdout.take().unwrap());

    let mut electrum_addr: Option<String> = None;
    let mut index_synced = false;
    let deadline = std::time::Instant::now() + READY_TIMEOUT;
    while electrum_addr.is_none() || !index_synced {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for elo electrum server and index"
        );
        let line = stdout.recv_timeout(remaining).unwrap();
        if let Some(rest) = line.strip_prefix("level=info event=electrum address=") {
            electrum_addr = Some(rest.split_whitespace().next().unwrap().to_owned());
        }
        if line.contains("event=index ")
            && line.contains("name=electrum ")
            && line.contains("height=105")
        {
            index_synced = true;
        }
    }

    let witness_op_true_script: [u8; 34] = [
        0x00, 0x20, 0x4a, 0xe8, 0x15, 0x72, 0xf0, 0x6e, 0x1b, 0x88, 0xfd, 0x5c, 0xed, 0x7a, 0x1a,
        0x00, 0x09, 0x45, 0x43, 0x2e, 0x83, 0xe1, 0x55, 0x1e, 0x6f, 0x72, 0x1e, 0xe9, 0xc0, 0x0b,
        0x8c, 0xc3, 0x32, 0x60,
    ];
    let scripthash = reversed_script_hash(&witness_op_true_script);

    let elo_stream = std::net::TcpStream::connect(electrum_addr.as_deref().unwrap()).unwrap();
    elo_stream.set_read_timeout(Some(READY_TIMEOUT)).unwrap();
    let mut elo_writer = elo_stream.try_clone().unwrap();
    let mut elo_reader = std::io::BufReader::new(elo_stream);

    let elo_balance = electrum_rpc(
        &mut elo_reader,
        &mut elo_writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"blockchain.scripthash.get_balance","params":["{scripthash}"]}}"#
        ),
    );
    let elo_history = electrum_rpc(
        &mut elo_reader,
        &mut elo_writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"blockchain.scripthash.get_history","params":["{scripthash}"]}}"#
        ),
    );
    let elo_utxos = electrum_rpc(
        &mut elo_reader,
        &mut elo_writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"blockchain.scripthash.listunspent","params":["{scripthash}"]}}"#
        ),
    );
    let elo_header = electrum_rpc(
        &mut elo_reader,
        &mut elo_writer,
        r#"{"jsonrpc":"2.0","id":4,"method":"blockchain.block.header","params":[1,105]}"#,
    );
    let elo_sub = electrum_rpc(
        &mut elo_reader,
        &mut elo_writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"blockchain.scripthash.subscribe","params":["{scripthash}"]}}"#
        ),
    );

    let expected_confirmed = 105i64 * 5_000_000_000;
    assert!(
        elo_balance.contains(&format!(
            "\"confirmed\":{expected_confirmed},\"unconfirmed\":0"
        )),
        "{elo_balance}"
    );
    assert_eq!(elo_history.matches("\"tx_hash\":").count(), 105);
    assert_eq!(elo_utxos.matches("\"tx_pos\":0").count(), 105);
    assert!(elo_header.contains("\"branch\":[\""), "{elo_header}");
    assert!(!elo_sub.contains("\"result\":null"), "{elo_sub}");

    if let Some(electrs_bin) = std::env::var_os("ELECTRS") {
        let electrs_db = TempDir(
            std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("elo-electrs-db-{}", std::process::id())),
        );
        std::fs::create_dir_all(&electrs_db.0).unwrap();
        let electrs_port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let electrs_addr = format!("127.0.0.1:{electrs_port}");
        let bitcoind_rpc = format!("127.0.0.1:{}", bitcoind.rpc_port);
        let _electrs = Process(
            std::process::Command::new(electrs_bin)
                .args(["--network", "regtest", "--db-dir"])
                .arg(&electrs_db.0)
                .arg("--daemon-dir")
                .arg(&bitcoind.datadir.0)
                .args([
                    "--daemon-rpc-addr",
                    &bitcoind_rpc,
                    "--daemon-p2p-addr",
                    &bitcoind.peer.to_string(),
                    "--electrum-rpc-addr",
                    &electrs_addr,
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let connect_deadline = std::time::Instant::now() + READY_TIMEOUT;
        let electrs_stream = loop {
            match std::net::TcpStream::connect(&electrs_addr) {
                Ok(stream) => break stream,
                Err(_) if std::time::Instant::now() < connect_deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(error) => panic!("timed out connecting to electrs: {error}"),
            }
        };
        electrs_stream
            .set_read_timeout(Some(READY_TIMEOUT))
            .unwrap();
        let mut electrs_writer = electrs_stream.try_clone().unwrap();
        let mut electrs_reader = std::io::BufReader::new(electrs_stream);

        let electrs_balance = electrum_rpc(
            &mut electrs_reader,
            &mut electrs_writer,
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"blockchain.scripthash.get_balance","params":["{scripthash}"]}}"#
            ),
        );
        let electrs_history = electrum_rpc(
            &mut electrs_reader,
            &mut electrs_writer,
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"blockchain.scripthash.get_history","params":["{scripthash}"]}}"#
            ),
        );
        let electrs_utxos = electrum_rpc(
            &mut electrs_reader,
            &mut electrs_writer,
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"blockchain.scripthash.listunspent","params":["{scripthash}"]}}"#
            ),
        );
        let electrs_header = electrum_rpc(
            &mut electrs_reader,
            &mut electrs_writer,
            r#"{"jsonrpc":"2.0","id":4,"method":"blockchain.block.header","params":[1,105]}"#,
        );
        let electrs_sub = electrum_rpc(
            &mut electrs_reader,
            &mut electrs_writer,
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"blockchain.scripthash.subscribe","params":["{scripthash}"]}}"#
            ),
        );

        assert_eq!(elo_balance, electrs_balance);
        assert_eq!(elo_history, electrs_history);
        assert_eq!(elo_utxos, electrs_utxos);
        assert_eq!(elo_header, electrs_header);
        assert_eq!(elo_sub, electrs_sub);
    }

    elo.signal("SIGTERM");
    assert_eq!(elo.exit_code(), Some(0));
}

#[test]
fn compact_block_relay_negotiates_v2_and_reconstructs_block_with_mempool_txs() {
    let pair = RelayPair::start(2);

    let start = std::time::Instant::now();
    loop {
        let peer_info = pair.bitcoind.cli(&["getpeerinfo"]);
        let received = object_text(&peer_info, "bytesrecv_per_msg");
        if received.contains("\"sendcmpct\"") {
            break;
        }
        assert!(
            start.elapsed() < PEER_INFO_TIMEOUT,
            "bitcoind did not receive sendcmpct from elo: {peer_info}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let (known_hex, known_txid, _) = pair.spend(&[pair.coins[0]], 2_000);
    pair.elo_cli(&["sendrawtransaction", &known_hex]);
    pair.wait_for_mempools(&[&known_txid]);

    let (missing_hex, _missing_txid, _) = pair.spend(&[pair.coins[1]], 2_000);
    pair.generate_block(&[&known_txid, &missing_hex]);
    pair.wait_for_same(&["getbestblockhash"]);
    pair.wait_for_mempools(&[]);

    let best = pair.bitcoind.cli(&["getbestblockhash"]);
    let best = best.trim_end();
    pair.assert_same(&["getblock", best, "0"]);

    let peer_info = pair.bitcoind.cli(&["getpeerinfo"]);
    let sent = object_text(&peer_info, "bytessent_per_msg");
    let received = object_text(&peer_info, "bytesrecv_per_msg");
    assert!(
        sent.contains("\"cmpctblock\""),
        "bitcoind did not send cmpctblock: {peer_info}"
    );
    assert!(
        received.contains("\"getblocktxn\"") && sent.contains("\"blocktxn\""),
        "expected getblocktxn/blocktxn exchange for missing tx: {peer_info}"
    );
}

#[test]
fn inbound_bitcoind_peer_receives_transaction_relayed_from_outbound_peer() {
    let source = Bitcoind::start_with(&["-whitelist=noban@127.0.0.1", "-txindex=1"]);
    source.cli(&["generatetodescriptor", "101", WITNESS_OP_TRUE]);
    let block_1_hash = source.cli(&["getblockhash", "1"]);
    let block_1 = source.cli(&["getblock", block_1_hash.trim_end(), "1"]);
    let coin = SpendableCoin {
        txid_little_endian: decode_hex_32(&reverse_hex(array_string(&block_1, "tx", 0))),
        vout: 0,
        value: regtest_subsidy(1),
        kind: SpendableKind::P2wsh,
    };
    let best = source.cli(&["getbestblockhash"]);
    let best = best.trim_end();

    let elo_datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-inbound-relay-{}-{}",
            std::process::id(),
            source.peer.port()
        )),
    );
    std::fs::create_dir(&elo_datadir.0).unwrap();
    let elo = Elo::start_with(&[
        "--datadir",
        elo_datadir.0.to_str().unwrap(),
        "--rpc",
        "127.0.0.1:0",
        "--bind",
        "127.0.0.1:0",
        "--peer",
        &source.peer.to_string(),
        "regtest",
    ]);
    let elo_rpc_port = rpc_address(&elo).port();
    let elo_cli = |args: &[&str]| {
        let output = cli_command(
            &[
                "-noconf",
                "-regtest",
                &format!("-datadir={}", elo_datadir.0.display()),
                &format!("-rpcport={elo_rpc_port}"),
            ],
            args,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    let sync_start = std::time::Instant::now();
    while elo_cli(&["getbestblockhash"]).trim_end() != best {
        assert!(
            sync_start.elapsed() < SYNC_TIMEOUT,
            "elo did not sync to source tip"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let net_info = elo_cli(&["getnetworkinfo"]);
    let local_section = net_info
        .split_once("\"localaddresses\"")
        .expect("localaddresses field in getnetworkinfo")
        .1;
    let listen_ip = string_field(local_section, "address");
    let listen_port = u64_field(local_section, "port");
    let elo_p2p = format!("{listen_ip}:{listen_port}");

    let inbound_peer = Bitcoind::start_with(&["-whitelist=noban@127.0.0.1"]);
    inbound_peer.cli(&["addnode", &elo_p2p, "onetry"]);

    let connect_start = std::time::Instant::now();
    loop {
        let elo_peers = elo_cli(&["getpeerinfo"]);
        let inbound_synced = inbound_peer.cli(&["getbestblockhash"]).trim_end() == best;
        let has_relaying_inbound = elo_peers.split("\"id\":").skip(1).any(|entry| {
            entry.contains("\"inbound\": true")
                && entry.contains("\"connection_type\": \"inbound\"")
                && entry.contains("\"relaytxes\": true")
        });
        if inbound_synced && has_relaying_inbound {
            break;
        }
        assert!(
            connect_start.elapsed() < SYNC_TIMEOUT,
            "inbound bitcoind did not sync with relaytxes=true: {elo_peers}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    let value = coin.value - 2_000;
    let output = (value, OutputKind::Spendable(SpendableKind::P2wsh));
    let (tx_hex, txid_le) = build_raw_tx(&[coin], &[output]);
    let txid = bytes_to_display_hex(&txid_le);
    source.cli(&["sendrawtransaction", &tx_hex]);

    let relay_start = std::time::Instant::now();
    loop {
        let elo_mempool = elo_cli(&["getrawmempool"]);
        let inbound_mempool = inbound_peer.cli(&["getrawmempool"]);
        if elo_mempool.contains(&txid) && inbound_mempool.contains(&txid) {
            break;
        }
        assert!(
            relay_start.elapsed() < SYNC_TIMEOUT,
            "tx {txid} did not relay to inbound peer; elo={elo_mempool} inbound={inbound_mempool}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn bitcoind_reconstructs_block_served_by_elo_via_cmpctblock_and_blocktxn() {
    let mut pair = RelayPair::start(2);

    let (known_hex, known_txid, _) = pair.spend(&[pair.coins[0]], 2_000);
    pair.elo_cli(&["sendrawtransaction", &known_hex]);
    pair.wait_for_mempools(&[&known_txid]);

    let (missing_hex, _missing_txid, _) = pair.spend(&[pair.coins[1]], 2_000);
    let transactions = format!(r#"["{known_txid}","{missing_hex}"]"#);
    let generated = pair
        .bitcoind
        .cli(&["generateblock", WITNESS_OP_TRUE, &transactions, "false"]);
    let block_hex = string_field(&generated, "hex");
    let block_hash = string_field(&generated, "hash");

    let submit_result = pair.elo_cli_stdin("submitblock", block_hex);
    assert_eq!(submit_result.trim(), "");

    pair.elo.process.signal("SIGTERM");
    assert_eq!(pair.elo.process.exit_code(), Some(0));

    let elo = Elo::start_with(&[
        "--datadir",
        pair.elo_datadir.0.to_str().unwrap(),
        "--rpc",
        "127.0.0.1:0",
        "--bind",
        "127.0.0.1:0",
        "--peer",
        &pair.bitcoind.peer.to_string(),
        "regtest",
    ]);
    pair.elo_port = rpc_address(&elo).port();
    pair.elo = elo;

    let wait_start = std::time::Instant::now();
    loop {
        if pair.bitcoind.cli(&["getbestblockhash"]).trim_end() == block_hash {
            break;
        }
        assert!(
            wait_start.elapsed() < std::time::Duration::from_secs(10),
            "bitcoind did not sync block {block_hash}; peer_info={}",
            pair.bitcoind.cli(&["getpeerinfo"])
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    pair.assert_same(&["getblock", block_hash, "0"]);

    let peer_info = pair.bitcoind.cli(&["getpeerinfo"]);
    let sent = object_text(&peer_info, "bytessent_per_msg");
    let received = object_text(&peer_info, "bytesrecv_per_msg");
    assert!(
        received.contains("\"cmpctblock\""),
        "bitcoind did not receive cmpctblock from elo: {peer_info}"
    );
    assert!(
        sent.contains("\"getblocktxn\"") && received.contains("\"blocktxn\""),
        "expected bitcoind getblocktxn -> elo blocktxn exchange for missing tx: {peer_info}"
    );
}

#[test]
fn bip331_1p1c_package_relays_both_ways_with_bitcoind() {
    let pair = RelayPair::start_with(2, &["--listen", "--bind", "127.0.0.1:0"]);
    pair.wait_for_mempools(&[]);

    let (parent1_hex, parent1, parent1_coin) = pair.spend(&[pair.coins[0]], 0);
    let (child1_hex, child1, _) = pair.spend(&[parent1_coin], 2_000);
    let package1 = format!(r#"["{parent1_hex}","{child1_hex}"]"#);
    let bitcoind_submit = pair.bitcoind.cli(&["submitpackage", &package1]);
    assert!(
        bitcoind_submit.contains(r#""package_msg": "success""#),
        "{bitcoind_submit}"
    );
    pair.wait_for_mempools(&[&parent1, &child1]);

    let (parent2_hex, parent2, parent2_coin) = pair.spend(&[pair.coins[1]], 0);
    let (child2_hex, child2, _) = pair.spend(&[parent2_coin], 2_000);
    let package2 = format!(r#"["{parent2_hex}","{child2_hex}"]"#);
    let elo_submit = pair.elo_cli(&["submitpackage", &package2]);
    assert!(
        elo_submit.contains(r#""package_msg": "success""#),
        "{elo_submit}"
    );
    pair.wait_for_mempools(&[&parent1, &child1, &parent2, &child2]);
}

#[test]
fn bip157_p2p_filters_match_bitcoind() {
    use std::io::{Read, Write};

    const REGTEST_MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];
    const NODE_COMPACT_FILTERS: u64 = 1 << 6;

    fn frame_v1(command: &str, payload: &[u8]) -> Vec<u8> {
        let mut cmd = [0u8; 12];
        cmd[..command.len()].copy_from_slice(command.as_bytes());
        let checksum = bitcoin_hashes::sha256d::Hash::hash(payload);
        let mut out = Vec::with_capacity(24 + payload.len());
        out.extend_from_slice(&REGTEST_MAGIC);
        out.extend_from_slice(&cmd);
        out.extend_from_slice(&(u32::try_from(payload.len()).unwrap()).to_le_bytes());
        out.extend_from_slice(&checksum.as_byte_array()[..4]);
        out.extend_from_slice(payload);
        out
    }

    fn read_v1(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        let mut header = [0u8; 24];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(&header[..4], &REGTEST_MAGIC);
        let cmd_end = header[4..16].iter().position(|&b| b == 0).unwrap_or(12);
        let command = std::str::from_utf8(&header[4..4 + cmd_end])
            .unwrap()
            .to_owned();
        let len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).unwrap();
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&payload);
        assert_eq!(&header[20..24], &checksum.as_byte_array()[..4]);
        (command, payload)
    }

    fn parse_hash_le(hex: &str) -> [u8; 32] {
        let hex = hex.trim();
        assert_eq!(hex.len(), 64);
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let offset = 62 - i * 2;
            *slot = u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap();
        }
        out
    }

    fn handshake_v1(addr: std::net::SocketAddr, nonce: u64) -> (std::net::TcpStream, u64) {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(READY_TIMEOUT)).unwrap();
        stream.set_write_timeout(Some(READY_TIMEOUT)).unwrap();
        let mut ver = Vec::new();
        ver.extend_from_slice(&70016i32.to_le_bytes());
        ver.extend_from_slice(&0u64.to_le_bytes());
        ver.extend_from_slice(&0i64.to_le_bytes());
        ver.extend_from_slice(&[0u8; 26]);
        ver.extend_from_slice(&[0u8; 26]);
        ver.extend_from_slice(&nonce.to_le_bytes());
        ver.push(0);
        ver.extend_from_slice(&0i32.to_le_bytes());
        ver.push(0);
        stream.write_all(&frame_v1("version", &ver)).unwrap();

        let mut peer_services = None;
        let mut got_verack = false;
        while peer_services.is_none() || !got_verack {
            let (cmd, payload) = read_v1(&mut stream);
            if cmd == "version" {
                peer_services = Some(u64::from_le_bytes(payload[4..12].try_into().unwrap()));
                stream.write_all(&frame_v1("verack", &[])).unwrap();
            } else if cmd == "verack" {
                got_verack = true;
            }
        }
        (stream, peer_services.unwrap())
    }

    fn read_until_command(stream: &mut std::net::TcpStream, target: &str) -> Vec<u8> {
        loop {
            let (cmd, payload) = read_v1(stream);
            if cmd == "ping" {
                stream.write_all(&frame_v1("pong", &payload)).unwrap();
                continue;
            }
            if cmd == target {
                return payload;
            }
        }
    }

    let bitcoind = Bitcoind::start_with(&["-blockfilterindex=1", "-peerblockfilters=1"]);
    let peer = bitcoind.peer.to_string();

    bitcoind.cli(&["generatetodescriptor", "102", "raw(51)"]);
    let hash_1 = bitcoind.cli(&["getblockhash", "1"]);
    let block_1 = bitcoind.cli(&["getblock", hash_1.trim_end()]);
    let cb1_txid = array_string(&block_1, "tx", 0);

    let desc_info = bitcoind.cli(&[
        "getdescriptorinfo",
        "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)",
    ]);
    let descriptor = string_field(&desc_info, "descriptor");
    let derived = bitcoind.cli(&["deriveaddresses", descriptor]);
    let (_, rest) = derived.split_once('"').unwrap();
    let spend_address = rest.split_once('"').unwrap().0;
    let inputs = format!("[{{\"txid\":\"{cb1_txid}\",\"vout\":0}}]");
    let outputs = format!("[{{\"data\":\"deadbeef\"}},{{\"{spend_address}\":49.999}}]");
    let raw_tx = bitcoind.cli(&["createrawtransaction", &inputs, &outputs]);
    let txs_arg = format!("[\"{}\"]", raw_tx.trim_end());
    bitcoind.cli(&["generateblock", "raw(53)", &txs_arg]);
    bitcoind.cli(&["generatetodescriptor", "2", "raw(54)"]);
    let hash_105_hex = bitcoind.cli(&["getblockhash", "105"]);
    let hash_105_hex = hash_105_hex.trim_end();
    let hash_105 = parse_hash_le(hash_105_hex);

    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-bip157-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    let datadir_arg = datadir.0.to_str().unwrap();

    let elo_p2p_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let elo_p2p_addr: std::net::SocketAddr = format!("127.0.0.1:{elo_p2p_port}").parse().unwrap();

    let mut elo = Elo::start_with(&[
        "--datadir",
        datadir_arg,
        "--blockfilterindex",
        "--bind",
        &elo_p2p_addr.to_string(),
        "--peer",
        &peer,
        "regtest",
    ]);
    let _ = elo.tip_at(bitcoind.peer, 105, hash_105_hex);
    let _ = elo.index_at("blockfilter", 105);

    let (mut btc_stream, btc_services) = handshake_v1(bitcoind.peer, 0x1001);
    let (mut elo_stream, elo_services) = handshake_v1(elo_p2p_addr, 0x1002);
    assert_ne!(btc_services & NODE_COMPACT_FILTERS, 0);
    assert_ne!(elo_services & NODE_COMPACT_FILTERS, 0);

    let mut getcfcheckpt = Vec::with_capacity(33);
    getcfcheckpt.push(0);
    getcfcheckpt.extend_from_slice(&hash_105);
    btc_stream
        .write_all(&frame_v1("getcfcheckpt", &getcfcheckpt))
        .unwrap();
    elo_stream
        .write_all(&frame_v1("getcfcheckpt", &getcfcheckpt))
        .unwrap();
    let btc_checkpt = read_until_command(&mut btc_stream, "cfcheckpt");
    let elo_checkpt = read_until_command(&mut elo_stream, "cfcheckpt");
    assert_eq!(elo_checkpt, btc_checkpt);

    for start_height in [0u32, 50u32, 102u32] {
        let mut getcfheaders = Vec::with_capacity(37);
        getcfheaders.push(0);
        getcfheaders.extend_from_slice(&start_height.to_le_bytes());
        getcfheaders.extend_from_slice(&hash_105);
        btc_stream
            .write_all(&frame_v1("getcfheaders", &getcfheaders))
            .unwrap();
        elo_stream
            .write_all(&frame_v1("getcfheaders", &getcfheaders))
            .unwrap();
        let btc_cfheaders = read_until_command(&mut btc_stream, "cfheaders");
        let elo_cfheaders = read_until_command(&mut elo_stream, "cfheaders");
        assert_eq!(elo_cfheaders, btc_cfheaders, "start_height={start_height}");
    }

    let mut getcfilters = Vec::with_capacity(37);
    getcfilters.push(0);
    getcfilters.extend_from_slice(&100u32.to_le_bytes());
    getcfilters.extend_from_slice(&hash_105);
    btc_stream
        .write_all(&frame_v1("getcfilters", &getcfilters))
        .unwrap();
    elo_stream
        .write_all(&frame_v1("getcfilters", &getcfilters))
        .unwrap();
    for height in 100..=105 {
        let btc_cfilter = read_until_command(&mut btc_stream, "cfilter");
        let elo_cfilter = read_until_command(&mut elo_stream, "cfilter");
        assert_eq!(elo_cfilter, btc_cfilter, "height={height}");
    }

    drop(btc_stream);
    drop(elo_stream);
    elo.process.signal("TERM");
    assert_eq!(elo.process.exit_code(), Some(0));
}

#[test]
fn signing_and_telemetry_rpcs_match_bitcoind() {
    const REGTEST_WIF_COMPRESSED: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
    const REGTEST_WIF_UNCOMPRESSED: &str = "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx";
    const MAINNET_WIF_COMPRESSED: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    const ADDR_COMPRESSED: &str = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r";
    const ADDR_UNCOMPRESSED: &str = "mtoKs9V381UAhUia3d7Vb9GNak8Qvmcsme";
    const BECH32_ADDR: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    const UNKNOWN_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    let pair = RelayPair::start(5);
    pair.wait_for_same(&["getbestblockhash"]);

    let genesis_hash = pair.bitcoind.cli(&["getblockhash", "0"]);
    let genesis_hash = genesis_hash.trim();
    let tip_hash = pair.bitcoind.cli(&["getbestblockhash"]);
    let tip_hash = tip_hash.trim();

    pair.assert_same(&["getdeploymentinfo"]);
    pair.assert_same(&["getdeploymentinfo", genesis_hash]);
    pair.assert_same(&["getdeploymentinfo", tip_hash]);
    pair.assert_same(&["getdeploymentinfo", UNKNOWN_HASH]);

    pair.assert_same(&["getchaintxstats"]);
    pair.assert_same(&["getchaintxstats", "0"]);
    pair.assert_same(&["getchaintxstats", "2"]);
    pair.assert_same(&["getchaintxstats", "2", tip_hash]);
    pair.assert_same(&["getchaintxstats", "0", genesis_hash]);
    pair.assert_same(&["getchaintxstats", "1000"]);
    pair.assert_same(&["getchaintxstats", "-1"]);
    pair.assert_same(&["getchaintxstats", "0", UNKNOWN_HASH]);

    for (wif, addr) in [
        (REGTEST_WIF_COMPRESSED, ADDR_COMPRESSED),
        (REGTEST_WIF_UNCOMPRESSED, ADDR_UNCOMPRESSED),
    ] {
        let elo_sig = pair.elo_cli(&["signmessagewithprivkey", wif, "elo parity test"]);
        let elo_sig = elo_sig.trim();
        let btc_sig = pair
            .bitcoind
            .cli(&["signmessagewithprivkey", wif, "elo parity test"]);
        let btc_sig = btc_sig.trim();
        assert_eq!(elo_sig, btc_sig);
        assert_eq!(
            pair.bitcoind
                .cli(&["verifymessage", addr, elo_sig, "elo parity test"])
                .trim(),
            "true"
        );
        assert_eq!(
            pair.elo_cli(&["verifymessage", addr, btc_sig, "elo parity test"])
                .trim(),
            "true"
        );
        pair.assert_same(&["verifymessage", addr, elo_sig, "different message"]);
        pair.assert_same(&["verifymessage", addr, btc_sig, "elo parity test"]);
    }

    pair.assert_same(&["verifymessage", BECH32_ADDR, "AAAA", "hi"]);
    pair.assert_same(&["verifymessage", "notanaddress", "AAAA", "hi"]);
    pair.assert_same(&["verifymessage", ADDR_COMPRESSED, "!!!", "hi"]);
    pair.assert_same(&["signmessagewithprivkey", MAINNET_WIF_COMPRESSED, "hi"]);

    pair.bitcoind
        .cli(&["generatetoaddress", "1", ADDR_COMPRESSED]);
    pair.bitcoind
        .cli(&["generatetoaddress", "100", BECH32_ADDR]);
    pair.wait_for_same(&["getbestblockhash"]);

    let funding_height = pair
        .bitcoind
        .cli(&["getblockcount"])
        .trim()
        .parse::<u64>()
        .unwrap()
        - 100;
    let funding_hash = pair
        .bitcoind
        .cli(&["getblockhash", &funding_height.to_string()]);
    let funding_block = pair.bitcoind.cli(&["getblock", funding_hash.trim(), "1"]);
    let funding_txid = array_string(&funding_block, "tx", 0);
    let raw_unsigned = pair.elo_cli(&[
        "createrawtransaction",
        &format!(r#"[{{"txid":"{funding_txid}","vout":0}}]"#),
        &format!(r#"[{{"{BECH32_ADDR}":49.999}}]"#),
    ]);
    let raw_unsigned = raw_unsigned.trim();
    let elo_signed = pair.elo_cli(&[
        "signrawtransactionwithkey",
        raw_unsigned,
        &format!(r#"["{REGTEST_WIF_COMPRESSED}"]"#),
    ]);
    assert!(
        elo_signed.contains(r#""complete": true"#) || elo_signed.contains(r#""complete":true"#),
        "{elo_signed}"
    );
    let signed_hex = string_field(&elo_signed, "hex");
    let accept = pair
        .bitcoind
        .cli(&["testmempoolaccept", &format!(r#"["{signed_hex}"]"#)]);
    assert!(accept.contains(r#""allowed": true"#), "{accept}");

    let keys = format!(r#"["{REGTEST_WIF_COMPRESSED}"]"#);
    let sign = ["signrawtransactionwithkey", raw_unsigned, keys.as_str()];
    pair.assert_same(&sign);
    pair.elo_cli(&["sendrawtransaction", signed_hex]);
    pair.wait_for_same(&["getrawmempool"]);
    pair.assert_same(&sign);

    pair.assert_same(&[
        "signrawtransactionwithkey",
        raw_unsigned,
        &format!(r#"["{REGTEST_WIF_COMPRESSED}"]"#),
        "[]",
        "BOGUS",
    ]);
    pair.assert_same(&[
        "signrawtransactionwithkey",
        raw_unsigned,
        &format!(r#"["{MAINNET_WIF_COMPRESSED}"]"#),
    ]);
}

#[test]
fn deployment_info_follows_the_test_deployment_like_bitcoind() {
    let pair = RelayPair::start(395);
    pair.wait_for_same(&["getbestblockhash"]);
    for height in [
        1, 101, 142, 143, 144, 145, 250, 251, 252, 286, 287, 288, 300, 430, 431, 432, 494, 495,
    ] {
        let hash = pair.bitcoind.cli(&["getblockhash", &height.to_string()]);
        pair.assert_same(&["getdeploymentinfo", hash.trim()]);
        pair.assert_same(&["getchaintxstats", "1", hash.trim()]);
    }
    pair.assert_same(&["getchaintxstats", "2147483648"]);
}

#[test]
fn signed_transactions_match_bitcoind() {
    const WIFS: [&str; 3] = [
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA",
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v",
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87KcLPVfXz",
    ];
    const PUBLIC_KEYS: [&str; 3] = [
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    ];
    let pair = RelayPair::start(1);
    pair.wait_for_same(&["getbestblockhash"]);
    let bitcoind = &pair.bitcoind;
    let [public_key, ..] = PUBLIC_KEYS;
    let derive = |descriptor: &str| {
        let info = bitcoind.cli(&["getdescriptorinfo", descriptor]);
        let descriptor = String::from(string_field(&info, "descriptor"));
        let addresses = bitcoind.cli(&["deriveaddresses", &descriptor]);
        String::from(addresses.split('"').nth(1).unwrap())
    };
    let script_of = |address: &str| {
        let info = bitcoind.cli(&["validateaddress", address]);
        String::from(string_field(&info, "scriptPubKey"))
    };
    let mut scripts = Vec::new();
    for descriptor in [
        format!("pkh({public_key})"),
        format!("wpkh({public_key})"),
        format!("rawtr({})", &public_key[2..]),
    ] {
        scripts.push((script_of(&derive(&descriptor)), String::new()));
    }
    let nested = script_of(&derive(&format!("sh(wpkh({public_key}))")));
    let redeem = scripts[1].0.clone();
    scripts.push((nested, format!(r#","redeemScript":"{redeem}""#)));
    let public_keys = format!(r#"["{}"]"#, PUBLIC_KEYS.join(r#"",""#));
    for kind in ["legacy", "p2sh-segwit", "bech32"] {
        let multisig = bitcoind.cli(&["createmultisig", "2", &public_keys, kind]);
        let script = string_field(&multisig, "redeemScript");
        let address = string_field(&multisig, "address");
        scripts.push((
            script_of(address),
            format!(r#","witnessScript":"{script}""#),
        ));
        scripts.push((script_of(address), format!(r#","redeemScript":"{script}""#)));
        if kind == "legacy" {
            scripts.push((String::from(script), String::new()));
        }
    }

    let txid = |index: usize| format!("{:02x}", index + 1).repeat(32);
    let inputs: Vec<String> = (0..scripts.len())
        .map(|index| format!(r#"{{"txid":"{}","vout":0}}"#, txid(index)))
        .collect();
    let prevtxs: Vec<String> = scripts
        .iter()
        .enumerate()
        .map(|(index, (script, rest))| {
            format!(
                r#"{{"txid":"{}","vout":0,"scriptPubKey":"{script}","amount":1.5{rest}}}"#,
                txid(index)
            )
        })
        .collect();
    let prevtxs = format!("[{}]", prevtxs.join(","));
    let raw = pair.elo_cli(&[
        "createrawtransaction",
        &format!("[{}]", inputs.join(",")),
        r#"[{"data":"00"},{"data":"01"}]"#,
    ]);
    let raw = raw.trim();
    let keys = |wifs: &[&str]| format!(r#"["{}"]"#, wifs.join(r#"",""#));
    for hash_type in [
        "DEFAULT",
        "ALL",
        "NONE",
        "SINGLE",
        "ALL|ANYONECANPAY",
        "NONE|ANYONECANPAY",
        "SINGLE|ANYONECANPAY",
    ] {
        let sign = |hex: &str, wifs: &[&str]| {
            let args = [
                "signrawtransactionwithkey",
                hex,
                &keys(wifs),
                &prevtxs,
                hash_type,
            ];
            pair.assert_same(&args);
            pair.elo_cli(&args)
        };
        let all = sign(raw, &WIFS);
        let is_complete = all.contains(r#""complete": true"#);
        assert_eq!(is_complete, !hash_type.starts_with("SINGLE"), "{all}");
        let partial = sign(raw, &WIFS[..1]);
        assert!(partial.contains(r#""complete": false"#), "{partial}");
        let second = sign(string_field(&partial, "hex"), &WIFS[2..]);
        assert_eq!(
            second.contains(r#""complete": true"#),
            is_complete,
            "{second}"
        );
    }
}

#[test]
fn bitcoind_and_p2p_peers_receive_unsolicited_tip_relay_via_cmpctblock_headers_and_inv() {
    use std::io::{Read, Write};

    const REGTEST_MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];

    fn frame_v1(command: &str, payload: &[u8]) -> Vec<u8> {
        let mut cmd = [0u8; 12];
        cmd[..command.len()].copy_from_slice(command.as_bytes());
        let checksum = bitcoin_hashes::sha256d::Hash::hash(payload);
        let mut out = Vec::with_capacity(24 + payload.len());
        out.extend_from_slice(&REGTEST_MAGIC);
        out.extend_from_slice(&cmd);
        out.extend_from_slice(&(u32::try_from(payload.len()).unwrap()).to_le_bytes());
        out.extend_from_slice(&checksum.as_byte_array()[..4]);
        out.extend_from_slice(payload);
        out
    }

    fn read_v1(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        let mut header = [0u8; 24];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(&header[..4], &REGTEST_MAGIC);
        let cmd_end = header[4..16].iter().position(|&b| b == 0).unwrap_or(12);
        let command = std::str::from_utf8(&header[4..4 + cmd_end])
            .unwrap()
            .to_owned();
        let len = usize::try_from(u32::from_le_bytes(header[16..20].try_into().unwrap())).unwrap();
        assert!(len <= 4_000_000);
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).unwrap();
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&payload);
        assert_eq!(&header[20..24], &checksum.as_byte_array()[..4]);
        (command, payload)
    }

    fn handshake_v1(addr: std::net::SocketAddr, nonce: u64) -> std::net::TcpStream {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(READY_TIMEOUT)).unwrap();
        let mut ver = Vec::new();
        ver.extend_from_slice(&70016_i32.to_le_bytes());
        ver.extend_from_slice(&9_u64.to_le_bytes());
        ver.extend_from_slice(&1_700_000_000_i64.to_le_bytes());
        ver.extend_from_slice(&0_u64.to_le_bytes());
        ver.extend_from_slice(&[0u8; 10]);
        ver.extend_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
        ver.extend_from_slice(&addr.port().to_be_bytes());
        ver.extend_from_slice(&9_u64.to_le_bytes());
        ver.extend_from_slice(&[0u8; 10]);
        ver.extend_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
        ver.extend_from_slice(&0_u16.to_be_bytes());
        ver.extend_from_slice(&nonce.to_le_bytes());
        ver.push(0);
        ver.extend_from_slice(&0_i32.to_le_bytes());
        ver.push(1);
        stream.write_all(&frame_v1("version", &ver)).unwrap();
        let mut got_version = false;
        let mut got_verack = false;
        for _ in 0..32 {
            if got_version && got_verack {
                break;
            }
            let (cmd, _) = read_v1(&mut stream);
            if cmd == "version" {
                got_version = true;
            } else if cmd == "verack" {
                got_verack = true;
            }
        }
        assert!(got_version && got_verack);
        stream.write_all(&frame_v1("verack", &[])).unwrap();
        stream
    }

    fn read_until_command(stream: &mut std::net::TcpStream, expected: &str) -> Vec<u8> {
        for _ in 0..64 {
            let (cmd, payload) = read_v1(stream);
            if cmd == "ping" {
                stream.write_all(&frame_v1("pong", &payload)).unwrap();
                continue;
            }
            if cmd == expected {
                return payload;
            }
        }
        panic!("did not receive expected command {expected}");
    }

    fn sync_peer_ping(stream: &mut std::net::TcpStream, nonce: u64) {
        let nonce_bytes = nonce.to_le_bytes();
        stream.write_all(&frame_v1("ping", &nonce_bytes)).unwrap();
        let pong = read_until_command(stream, "pong");
        assert_eq!(pong.as_slice(), &nonce_bytes);
    }

    fn hex_hash_to_wire(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut bytes = [0u8; 32];
        for (index, slot) in bytes.iter_mut().enumerate() {
            let start = hex.len() - 2 * (index + 1);
            *slot = u8::from_str_radix(&hex[start..start + 2], 16).unwrap();
        }
        bytes
    }

    let source = Bitcoind::start_with(&["-whitelist=noban@127.0.0.1"]);
    source.mine(10, WITNESS_OP_TRUE);
    let initial_tip = source.cli(&["getbestblockhash"]);
    let initial_tip = initial_tip.trim_end();

    let elo_datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-tip-relay-{}-{}",
            std::process::id(),
            source.peer.port()
        )),
    );
    std::fs::create_dir(&elo_datadir.0).unwrap();
    let mut elo = Elo::start_with(&[
        "--datadir",
        elo_datadir.0.to_str().unwrap(),
        "--rpc",
        "127.0.0.1:0",
        "--bind",
        "127.0.0.1:0",
        "--peer",
        &source.peer.to_string(),
        "regtest",
    ]);
    let elo_rpc_port = rpc_address(&elo).port();
    let elo_cli = |args: &[&str]| {
        let output = cli_command(
            &[
                "-noconf",
                "-regtest",
                &format!("-datadir={}", elo_datadir.0.display()),
                &format!("-rpcport={elo_rpc_port}"),
            ],
            args,
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    let sync_start = std::time::Instant::now();
    while elo_cli(&["getbestblockhash"]).trim_end() != initial_tip {
        assert!(sync_start.elapsed() < SYNC_TIMEOUT);
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let net_info = elo_cli(&["getnetworkinfo"]);
    let local_section = net_info
        .split_once("\"localaddresses\"")
        .expect("localaddresses field in getnetworkinfo")
        .1;
    let listen_ip = string_field(local_section, "address");
    let listen_port = u64_field(local_section, "port");
    let elo_p2p: std::net::SocketAddr = format!("{listen_ip}:{listen_port}").parse().unwrap();

    let mut inv_peer = handshake_v1(elo_p2p, 0x2001);
    sync_peer_ping(&mut inv_peer, 0x3001);
    let mut headers_peer = handshake_v1(elo_p2p, 0x2002);
    headers_peer
        .write_all(&frame_v1("sendheaders", &[]))
        .unwrap();
    sync_peer_ping(&mut headers_peer, 0x3002);
    let mut cmpct_peer = handshake_v1(elo_p2p, 0x2003);
    let mut hb_payload = Vec::with_capacity(9);
    hb_payload.push(1);
    hb_payload.extend_from_slice(&2_u64.to_le_bytes());
    cmpct_peer
        .write_all(&frame_v1("sendcmpct", &hb_payload))
        .unwrap();
    sync_peer_ping(&mut cmpct_peer, 0x3003);

    let follower = Bitcoind::start_with(&["-whitelist=noban@127.0.0.1"]);
    follower.cli(&["addnode", &elo_p2p.to_string(), "onetry"]);
    let follower_start = std::time::Instant::now();
    while follower.cli(&["getbestblockhash"]).trim_end() != initial_tip {
        assert!(follower_start.elapsed() < SYNC_TIMEOUT);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    source.mine(1, WITNESS_OP_TRUE);
    let new_tip = source.cli(&["getbestblockhash"]);
    let new_tip = new_tip.trim_end();
    let expected_tip_bytes = hex_hash_to_wire(new_tip);

    let inv_payload = read_until_command(&mut inv_peer, "inv");
    assert_eq!(inv_payload.len(), 37);
    assert_eq!(inv_payload[0], 1);
    assert_eq!(u32::from_le_bytes(inv_payload[1..5].try_into().unwrap()), 2);
    assert_eq!(&inv_payload[5..37], &expected_tip_bytes);

    let headers_payload = read_until_command(&mut headers_peer, "headers");
    assert!(headers_payload.len() >= 82);
    let header_count = usize::from(headers_payload[0]);
    assert!(header_count >= 1);
    let last_header_start = 1 + (header_count - 1) * 81;
    let last_header_hash = bitcoin_hashes::sha256d::Hash::hash(
        &headers_payload[last_header_start..last_header_start + 80],
    );
    assert_eq!(last_header_hash.as_byte_array(), &expected_tip_bytes);

    let cmpct_payload = read_until_command(&mut cmpct_peer, "cmpctblock");
    assert!(cmpct_payload.len() >= 88);
    let cmpct_header_hash = bitcoin_hashes::sha256d::Hash::hash(&cmpct_payload[..80]);
    assert_eq!(cmpct_header_hash.as_byte_array(), &expected_tip_bytes);

    let follow_start = std::time::Instant::now();
    while follower.cli(&["getbestblockhash"]).trim_end() != new_tip {
        assert!(follow_start.elapsed() < SYNC_TIMEOUT);
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    drop(inv_peer);
    drop(headers_peer);
    drop(cmpct_peer);
    elo.process.signal("TERM");
    assert_eq!(elo.process.exit_code(), Some(0));
}

#[test]
fn submitheader_enables_getblockfrompeer_and_matches_bitcoind_error_codes() {
    let bitcoind = Bitcoind::start();
    let datadir = TempDir(
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "elo-submitheader-{}-{}",
            std::process::id(),
            bitcoind.peer.port()
        )),
    );
    std::fs::create_dir(&datadir.0).unwrap();
    let mut elo = Elo::start_with(&[
        "--datadir",
        datadir.0.to_str().unwrap(),
        "--rpc",
        "127.0.0.1:0",
        "--bind",
        "127.0.0.1:0",
        "regtest",
    ]);
    let rpc_event = elo.event("rpc", SYNC_TIMEOUT);
    let rpc_address: std::net::SocketAddr = rpc_event
        .strip_prefix("level=info event=rpc address=")
        .and_then(|rest| rest.split(' ').next())
        .unwrap()
        .parse()
        .unwrap();
    let base_args = [
        String::from("-regtest"),
        format!("-datadir={}", datadir.0.display()),
        format!("-rpcport={}", rpc_address.port()),
    ];
    let elo_rpc = |args: &[&str]| cli_command(&base_args.each_ref().map(String::as_str), args);
    let elo_cli = |args: &[&str]| {
        let output = elo_rpc(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bitcoin-cli {args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };

    bitcoind.mine(1, WITNESS_OP_TRUE);
    let mined_hash = bitcoind.cli(&["getbestblockhash"]);
    let mined_hash = mined_hash.trim_end();
    let header_hex = bitcoind.cli(&["getblockheader", mined_hash, "false"]);
    let header_hex = header_hex.trim_end();

    let idle_peer = Bitcoind::start();
    assert_eq!(
        elo_cli(&["addnode", &idle_peer.peer.to_string(), "onetry"]),
        ""
    );
    let peer_deadline = std::time::Instant::now() + SYNC_TIMEOUT;
    let peer_id = loop {
        let peers = elo_cli(&["getpeerinfo"]);
        if peers.contains("\"id\":") && raw_field(&peers, "synced_headers") != "-1" {
            break u64_field(&peers, "id").to_string();
        }
        assert!(std::time::Instant::now() < peer_deadline);
        std::thread::sleep(std::time::Duration::from_millis(20));
    };

    let missing_before = elo_rpc(&["getblockfrompeer", mined_hash, &peer_id]);
    assert!(!missing_before.status.success());
    assert!(
        String::from_utf8_lossy(&missing_before.stderr).contains("Block header missing"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&missing_before.stderr)
    );

    assert_eq!(elo_cli(&["submitheader", header_hex]), "");
    assert_eq!(elo_cli(&["submitheader", header_hex]), "");
    assert_eq!(bitcoind.cli(&["submitheader", header_hex]), "");

    let header_info = elo_cli(&["getblockheader", mined_hash]);
    assert_eq!(u64_field(&header_info, "height"), 1);

    let fetched = elo_cli(&["getblockfrompeer", mined_hash, &peer_id]);
    assert_eq!(fetched, "{\n}\n");

    let bad_hex_ours = elo_rpc(&["submitheader", "00"]);
    let bad_hex_core = bitcoind.rpc(&["submitheader", "00"]);
    assert_eq!(bad_hex_ours.status.code(), bad_hex_core.status.code());
    assert!(String::from_utf8_lossy(&bad_hex_ours.stderr).contains("error code: -22"));
    assert!(String::from_utf8_lossy(&bad_hex_core.stderr).contains("error code: -22"));
    assert!(String::from_utf8_lossy(&bad_hex_ours.stderr).contains("Block header decode failed"));

    let tip_time = u32::try_from(u64_field(&header_info, "time")).unwrap();
    let (orphan_header, _) = mine_regtest_header([0x77; 32], [0x11; 32], tip_time + 1);
    let orphan_hex = hex_bytes(&orphan_header);
    let orphan_ours = elo_rpc(&["submitheader", &orphan_hex]);
    let orphan_core = bitcoind.rpc(&["submitheader", &orphan_hex]);
    assert_eq!(orphan_ours.status.code(), orphan_core.status.code());
    assert!(String::from_utf8_lossy(&orphan_ours.stderr).contains("error code: -25"));
    assert!(String::from_utf8_lossy(&orphan_core.stderr).contains("error code: -25"));

    let prev = display_hex_to_bytes(mined_hash);
    let mut bad_pow = [0_u8; 80];
    bad_pow[0..4].copy_from_slice(&4_i32.to_le_bytes());
    bad_pow[4..36].copy_from_slice(&prev);
    bad_pow[36..68].copy_from_slice(&[0x22; 32]);
    bad_pow[68..72].copy_from_slice(&(tip_time + 1).to_le_bytes());
    bad_pow[72..76].copy_from_slice(&0x207f_ffff_u32.to_le_bytes());
    let mut found_bad_pow = false;
    for nonce in 0..=u32::MAX {
        bad_pow[76..80].copy_from_slice(&nonce.to_le_bytes());
        let hash = bitcoin_hashes::sha256d::Hash::hash(&bad_pow).to_byte_array();
        if hash[31] >= 0x7f {
            found_bad_pow = true;
            break;
        }
    }
    assert!(found_bad_pow);
    let bad_pow_hex = hex_bytes(&bad_pow);
    let pow_ours = elo_rpc(&["submitheader", &bad_pow_hex]);
    let pow_core = bitcoind.rpc(&["submitheader", &bad_pow_hex]);
    assert_eq!(pow_ours.status.code(), pow_core.status.code());
    assert!(String::from_utf8_lossy(&pow_ours.stderr).contains("error code: -25"));
    assert!(String::from_utf8_lossy(&pow_core.stderr).contains("error code: -25"));

    drop(idle_peer);
    elo.process.signal("TERM");
    assert_eq!(elo.process.exit_code(), Some(0));
}

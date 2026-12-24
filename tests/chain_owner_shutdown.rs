#![forbid(unsafe_code)]

use std::io::{Read, Write};

const REGTEST_MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];
const REGTEST_GENESIS_TIME: u32 = 1_296_688_602;
const REGTEST_BITS: u32 = 0x207f_ffff;
const REGTEST_GENESIS_HASH: [u8; 32] = [
    0x06, 0x22, 0x6e, 0x46, 0x11, 0x1a, 0x0b, 0x59, 0xca, 0xaf, 0x12, 0x60, 0x43, 0xeb, 0x5b, 0xbf,
    0x28, 0xc3, 0x4f, 0x3a, 0x5e, 0x33, 0x2a, 0x1f, 0xc7, 0xb2, 0xb7, 0x3c, 0xf1, 0x88, 0x91, 0x0f,
];

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("elo-shutdown-{label}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_loopback_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn push_compact_size(out: &mut Vec<u8>, value: usize) {
    if value < 0xfd {
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(value as u16).to_le_bytes());
    } else {
        out.push(0xfe);
        out.extend_from_slice(&(value as u32).to_le_bytes());
    }
}

fn encode_header(
    version: i32,
    prev: &[u8; 32],
    merkle_root: &[u8; 32],
    time: u32,
    bits: u32,
    nonce: u32,
) -> [u8; 80] {
    let mut header = [0u8; 80];
    header[0..4].copy_from_slice(&version.to_le_bytes());
    header[4..36].copy_from_slice(prev);
    header[36..68].copy_from_slice(merkle_root);
    header[68..72].copy_from_slice(&time.to_le_bytes());
    header[72..76].copy_from_slice(&bits.to_le_bytes());
    header[76..80].copy_from_slice(&nonce.to_le_bytes());
    header
}

fn build_regtest_chain(count: usize, outputs_count: usize) -> Vec<([u8; 80], [u8; 32], Vec<u8>)> {
    let mut prev = REGTEST_GENESIS_HASH;
    let mut time = REGTEST_GENESIS_TIME;
    let mut blocks = Vec::with_capacity(count);
    for height in 1..=count {
        time += 1;
        let mut tx = Vec::new();
        tx.extend_from_slice(&1i32.to_le_bytes());
        tx.push(1);
        tx.extend_from_slice(&[0u8; 32]);
        tx.extend_from_slice(&u32::MAX.to_le_bytes());
        let script_sig = if height <= 16 {
            vec![0x50 + height as u8, 0x01, 0x02]
        } else {
            vec![0x01, height as u8, 0x01, 0x02]
        };
        push_compact_size(&mut tx, script_sig.len());
        tx.extend_from_slice(&script_sig);
        tx.extend_from_slice(&u32::MAX.to_le_bytes());
        push_compact_size(&mut tx, outputs_count);
        for _ in 0..outputs_count {
            tx.extend_from_slice(&0u64.to_le_bytes());
            tx.push(1);
            tx.push(0x51);
        }
        tx.extend_from_slice(&0u32.to_le_bytes());

        let merkle_root = bitcoin_hashes::sha256d::Hash::hash(&tx).to_byte_array();
        let mut nonce = 0u32;
        let (header, hash) = loop {
            let candidate =
                encode_header(0x2000_0000, &prev, &merkle_root, time, REGTEST_BITS, nonce);
            let hash = bitcoin_hashes::sha256d::Hash::hash(&candidate).to_byte_array();
            if hash[31] < 0x7f {
                break (candidate, hash);
            }
            nonce = nonce.checked_add(1).expect("regtest nonce space exhausted");
        };
        let mut raw_block = Vec::with_capacity(80 + 1 + tx.len());
        raw_block.extend_from_slice(&header);
        raw_block.push(1);
        raw_block.extend_from_slice(&tx);
        prev = hash;
        blocks.push((header, hash, raw_block));
    }
    blocks
}

fn send_v1_msg(
    stream: &mut std::net::TcpStream,
    command: &[u8],
    payload: &[u8],
) -> std::io::Result<()> {
    let checksum = bitcoin_hashes::sha256d::Hash::hash(payload).to_byte_array();
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&REGTEST_MAGIC);
    header[4..4 + command.len()].copy_from_slice(command);
    header[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[20..24].copy_from_slice(&checksum[..4]);
    stream.write_all(&header)?;
    stream.write_all(payload)
}

fn read_v1_msg(stream: &mut std::net::TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut header = [0u8; 24];
    stream.read_exact(&mut header)?;
    assert_eq!(&header[0..4], &REGTEST_MAGIC);
    let end = header[4..16].iter().position(|&b| b == 0).unwrap_or(12);
    let command = String::from_utf8_lossy(&header[4..4 + end]).into_owned();
    let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload)?;
    Ok((command, payload))
}

fn version_payload(height: i32) -> Vec<u8> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut out = Vec::new();
    out.extend_from_slice(&70016i32.to_le_bytes());
    out.extend_from_slice(&(1u64 | 8u64).to_le_bytes());
    out.extend_from_slice(&now.to_le_bytes());
    out.extend_from_slice(&[0u8; 26]);
    out.extend_from_slice(&[0u8; 26]);
    out.extend_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
    out.push(0);
    out.extend_from_slice(&height.to_le_bytes());
    out.push(0);
    out
}

fn headers_payload(headers: &[[u8; 80]]) -> Vec<u8> {
    let mut out = Vec::new();
    push_compact_size(&mut out, headers.len());
    for header in headers {
        out.extend_from_slice(header);
        out.push(0);
    }
    out
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn rpc_post(addr: std::net::SocketAddr, cookie: &str, body: &str) -> std::io::Result<String> {
    let mut stream = std::net::TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let auth = encode_base64(cookie.trim().as_bytes());
    let request = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn wait_for_connected_blocks(
    rpc_addr: std::net::SocketAddr,
    datadir: &std::path::Path,
) -> (String, usize) {
    let cookie_path = datadir.join("regtest").join(".cookie");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#;
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for connected blocks"
        );
        if let Ok(cookie) = std::fs::read_to_string(&cookie_path)
            && let Ok(response) = rpc_post(rpc_addr, &cookie, request)
            && let Some((_, result)) = response.split_once(r#""result":"#)
            && let Ok(height) = result.split([',', '}']).next().unwrap().parse::<usize>()
            && height >= 4
        {
            return (cookie, height);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn spawn_mock_peer(
    blocks: Vec<([u8; 80], [u8; 32], Vec<u8>)>,
    stop_peer: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        send_v1_msg(
            &mut stream,
            b"version",
            &version_payload(blocks.len() as i32),
        )
        .unwrap();
        let mut headers_sent = false;
        while !stop_peer.load(std::sync::atomic::Ordering::Acquire) {
            let (command, payload) = match read_v1_msg(&mut stream) {
                Ok(msg) => msg,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            };
            match command.as_str() {
                "version" => {
                    send_v1_msg(&mut stream, b"verack", &[]).unwrap();
                }
                "getheaders" => {
                    let out = if !headers_sent {
                        headers_sent = true;
                        let headers: Vec<[u8; 80]> = blocks.iter().map(|(h, _, _)| *h).collect();
                        headers_payload(&headers)
                    } else {
                        headers_payload(&[])
                    };
                    if send_v1_msg(&mut stream, b"headers", &out).is_err() {
                        break;
                    }
                }
                "getdata" => {
                    if payload.is_empty() {
                        continue;
                    }
                    let count = usize::from(payload[0]);
                    for idx in 0..count {
                        let start = 1 + idx * 36 + 4;
                        if start + 32 > payload.len() {
                            break;
                        }
                        let hash: [u8; 32] = payload[start..start + 32].try_into().unwrap();
                        if let Some((_, _, raw)) = blocks.iter().find(|(_, h, _)| *h == hash) {
                            if send_v1_msg(&mut stream, b"block", raw).is_err() {
                                return;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(15));
                        }
                    }
                }
                "ping" if send_v1_msg(&mut stream, b"pong", &payload).is_err() => return,
                _ => {}
            }
        }
    });
    (addr, handle)
}

fn lines(stream: impl Read + Send + 'static) -> std::sync::mpsc::Receiver<String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufRead::lines(std::io::BufReader::new(stream)) {
            if sender.send(line.unwrap()).is_err() {
                return;
            }
        }
    });
    receiver
}

fn next_line(log: &std::sync::mpsc::Receiver<String>, found: impl Fn(&str) -> bool) -> String {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let line = log.recv_timeout(left).expect("elo logged no such line");
        if found(&line) {
            return line;
        }
    }
}

fn is_stopping(line: &str) -> bool {
    line.contains(" event=stopping ")
}

fn stop_lines(log: &std::sync::mpsc::Receiver<String>) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        match log.recv_timeout(std::time::Duration::from_secs(15)) {
            Ok(line) if is_stopping(&line) || !lines.is_empty() => lines.push(line),
            Ok(_) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return lines,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("elo kept stdout open"),
        }
    }
}

fn signal(child: &std::process::Child, name: &str) {
    let status = std::process::Command::new("kill")
        .args(["-s", name, &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

fn make_fifo(path: &std::path::Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

fn wait_for_exit(
    child: &mut std::process::Child,
    timeout: std::time::Duration,
) -> std::process::ExitStatus {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "elo process did not exit within {timeout:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

fn reopen_and_verify_datadir(datadir: &std::path::Path) -> usize {
    let network_dir = datadir.join("regtest");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (owner, handle) = elo::chain::ChainOwner::open_with_nursery_bytes(
            elo::chainparams::Network::Regtest,
            network_dir,
            now,
            std::num::NonZeroUsize::new(64 * 1024).unwrap(),
            elo::script_pool::ScriptPool::new(elo::script_pool::ScriptThreads::new(1).unwrap())
                .unwrap(),
        )
        .await
        .unwrap();
        let count = handle.snapshot().block_count();
        owner.shutdown().await.unwrap();
        count
    })
}

#[test]
fn stop_rpc_during_active_sync_flushes_and_reopens_cleanly() {
    let datadir = unique_temp_dir("stop-rpc");
    let rpc_addr = free_loopback_addr();
    let blocks = build_regtest_chain(40, 2_500);
    let stop_peer = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (peer_addr, peer_thread) = spawn_mock_peer(blocks, stop_peer.clone());

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args([
            "--datadir",
            datadir.to_str().unwrap(),
            "--nursery-bytes",
            "67108864",
            "--blockfilterindex",
            "--v1",
            "--rpc",
            &rpc_addr.to_string(),
            "--script-threads",
            "1",
            "--no-asmap",
            "regtest",
            "--connect",
            &peer_addr.to_string(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let log = lines(child.stdout.take().unwrap());

    let (cookie, connected) = wait_for_connected_blocks(rpc_addr, &datadir);
    let response = rpc_post(
        rpc_addr,
        &cookie,
        r#"{"jsonrpc":"1.0","id":1,"method":"stop","params":[]}"#,
    )
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.contains("elo stopping"), "{response}");

    let status = wait_for_exit(&mut child, std::time::Duration::from_secs(15));
    stop_peer.store(true, std::sync::atomic::Ordering::Release);
    peer_thread.join().unwrap();
    assert!(status.success(), "expected clean exit 0, got {status:?}");
    assert_eq!(
        stop_lines(&log),
        [
            "level=info event=stopping reason=rpc phase=index_drain",
            "level=info event=stopping reason=rpc phase=utxo_flush",
            "level=info event=stopping reason=rpc phase=peer_cache",
            "level=info event=stop reason=rpc",
        ]
    );

    let reopened_blocks = reopen_and_verify_datadir(&datadir);
    assert!(
        reopened_blocks >= connected,
        "expected at least {connected} flushed blocks on reopen, got {reopened_blocks}"
    );
    let _ = std::fs::remove_dir_all(&datadir);
}

#[test]
fn sigint_during_active_sync_flushes_and_reopens_cleanly() {
    let datadir = unique_temp_dir("sigint");
    let rpc_addr = free_loopback_addr();
    let blocks = build_regtest_chain(40, 2_500);
    let stop_peer = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (peer_addr, peer_thread) = spawn_mock_peer(blocks, stop_peer.clone());

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args([
            "--datadir",
            datadir.to_str().unwrap(),
            "--nursery-bytes",
            "67108864",
            "--blockfilterindex",
            "--v1",
            "--rpc",
            &rpc_addr.to_string(),
            "--script-threads",
            "1",
            "--no-asmap",
            "regtest",
            "--connect",
            &peer_addr.to_string(),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let log = lines(child.stdout.take().unwrap());

    let (_, connected) = wait_for_connected_blocks(rpc_addr, &datadir);
    signal(&child, "INT");

    let status = wait_for_exit(&mut child, std::time::Duration::from_secs(15));
    stop_peer.store(true, std::sync::atomic::Ordering::Release);
    peer_thread.join().unwrap();
    assert!(status.success(), "expected clean exit 0, got {status:?}");
    assert_eq!(
        stop_lines(&log),
        [
            "level=info event=stopping signal=SIGINT phase=index_drain",
            "level=info event=stopping signal=SIGINT phase=utxo_flush",
            "level=info event=stopping signal=SIGINT phase=peer_cache",
            "level=info event=stop signal=SIGINT",
        ]
    );

    let reopened_blocks = reopen_and_verify_datadir(&datadir);
    assert!(
        reopened_blocks >= connected,
        "expected at least {connected} flushed blocks on reopen, got {reopened_blocks}"
    );
    let _ = std::fs::remove_dir_all(&datadir);
}

#[test]
fn a_signal_during_startup_logs_the_startup_phase_before_the_stop() {
    let datadir = unique_temp_dir("startup");
    let asmap = datadir.join("asmap.dat");
    make_fifo(&asmap);
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&datadir)
        .arg("--asmap")
        .arg(&asmap)
        .args(["--blockfilterindex", "--rpc", "0", "regtest"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let log = lines(child.stdout.take().unwrap());

    let mut pipe = std::fs::OpenOptions::new()
        .write(true)
        .open(&asmap)
        .unwrap();
    signal(&child, "INT");
    pipe.write_all(&[0; 3]).unwrap();
    drop(pipe);

    let status = wait_for_exit(&mut child, std::time::Duration::from_secs(15));
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        stop_lines(&log),
        [
            "level=info event=stopping signal=SIGINT phase=startup",
            "level=info event=stop signal=SIGINT",
        ]
    );
    let _ = std::fs::remove_dir_all(&datadir);
}

#[test]
fn repeat_signals_during_a_blocked_write_are_logged_and_do_not_end_the_shutdown() {
    let datadir = unique_temp_dir("repeat");
    let anchors = datadir.join("regtest").join("anchors.dat.tmp");
    std::fs::create_dir_all(anchors.parent().unwrap()).unwrap();
    make_fifo(&anchors);
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&datadir)
        .args(["--no-asmap", "--metrics", "0", "--peer", "127.0.0.1:1"])
        .arg("regtest")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let log = lines(child.stdout.take().unwrap());
    next_line(&log, |line| line.contains(" event=metrics "));

    signal(&child, "TERM");
    for phase in ["utxo_flush", "peer_cache"] {
        assert_eq!(
            next_line(&log, is_stopping),
            format!("level=info event=stopping signal=SIGTERM phase={phase}")
        );
    }
    signal(&child, "INT");
    assert_eq!(
        next_line(&log, is_stopping),
        "level=info event=stopping signal=SIGINT phase=peer_cache"
    );
    assert!(child.try_wait().unwrap().is_none());

    drop(std::fs::File::open(&anchors).unwrap());
    let status = wait_for_exit(&mut child, std::time::Duration::from_secs(15));
    assert_eq!(status.code(), Some(1));
    let exit = next_line(&log, |_| true);
    assert!(
        exit.starts_with("level=error event=exit reason=\"anchors: "),
        "{exit}"
    );
    let _ = std::fs::remove_dir_all(&datadir);
}

#[test]
fn a_signal_with_a_broken_stdout_flushes_and_logs_the_stop_to_stderr() {
    const BLOCKS: usize = 3;
    let datadir = unique_temp_dir("broken-stdout");
    let rpc_addr = free_loopback_addr();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&datadir)
        .args(["--no-asmap", "--rpc", &rpc_addr.to_string(), "regtest"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = lines(child.stderr.take().unwrap());
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut read_to = |event: &str| {
        let mut line = String::new();
        while !line.contains(event) {
            line.clear();
            assert_ne!(
                std::io::BufRead::read_line(&mut stdout, &mut line).unwrap(),
                0
            );
        }
    };
    read_to(" event=rpc ");
    let cookie = std::fs::read_to_string(datadir.join("regtest").join(".cookie")).unwrap();
    let generated = rpc_post(
        rpc_addr,
        &cookie,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"generatetoaddress","params":[{BLOCKS},"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]}}"#
        ),
    )
    .unwrap();
    assert!(generated.contains(r#""result":["#), "{generated}");
    read_to(&format!(" event=block height={BLOCKS} "));
    drop(stdout);

    signal(&child, "TERM");
    let status = wait_for_exit(&mut child, std::time::Duration::from_secs(15));
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        stop_lines(&stderr),
        [
            "level=info event=stopping signal=SIGTERM phase=utxo_flush",
            "level=info event=stopping signal=SIGTERM phase=peer_cache",
            "level=info event=stop signal=SIGTERM",
        ]
    );
    assert_eq!(reopen_and_verify_datadir(&datadir), BLOCKS);
    let _ = std::fs::remove_dir_all(&datadir);
}

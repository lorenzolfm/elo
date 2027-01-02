mod rpc_auth;

use std::io::{BufRead, Read, Write};

const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

const ADDRESSES: [(&str, &str); 4] = [
    (
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    (
        "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6",
        "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ),
    (
        "mfWxJ45yp2SFn7UciZyNpvDKrzbhyfKrY8",
        "76a914000000000000000000000000000000000000000088ac",
    ),
    (
        "2MsFDzHRUAMpjHxKyoEHU3aMCMsVtMqs1PV",
        "a914000000000000000000000000000000000000000087",
    ),
];

const WITNESS_TRUE: &str = "bcrt1qft5p2uhsdcdc3l2ua4ap5qqfg4pjaqlp250x7us7a8qqhrxrxfsqseac85";

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("elo-standalone-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Elo {
    process: std::process::Child,
    address: std::net::SocketAddr,
    metrics: Option<std::net::SocketAddr>,
    p2p: Option<std::net::SocketAddr>,
    cookie: std::path::PathBuf,
    log: std::sync::mpsc::Receiver<Vec<String>>,
}

impl Drop for Elo {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Elo {
    fn start(datadir: &TempDir, args: &[&str]) -> Elo {
        let expect_p2p = args.contains(&"--listen") || args.contains(&"--bind");
        let mut process = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--datadir")
            .arg(&datadir.0)
            .args(["--rpc", "127.0.0.1:0", "--metrics", "127.0.0.1:0"])
            .args(args)
            .arg("regtest")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = std::io::BufReader::new(process.stdout.take().unwrap());
        let (address_tx, address_rx) = std::sync::mpsc::channel();
        let (metrics_tx, metrics_rx) = std::sync::mpsc::channel();
        let (p2p_tx, p2p_rx) = std::sync::mpsc::channel();
        let (log_tx, log) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = Vec::new();
            for line in stdout.lines().map_while(Result::ok) {
                if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
                    let _ = address_tx.send(String::from(rest.split(' ').next().unwrap()));
                }
                if let Some(rest) = line.strip_prefix("level=info event=metrics address=") {
                    let _ = metrics_tx.send(String::from(rest.split(' ').next().unwrap()));
                }
                if let Some(rest) = line.strip_prefix("level=info event=p2p_listen address=") {
                    let _ = p2p_tx.send(String::from(rest.split(' ').next().unwrap()));
                }
                lines.push(line);
            }
            let _ = log_tx.send(lines);
        });
        let address = address_rx.recv_timeout(TIMEOUT).unwrap().parse().unwrap();
        let metrics = Some(metrics_rx.recv_timeout(TIMEOUT).unwrap().parse().unwrap());
        let p2p = if expect_p2p {
            Some(p2p_rx.recv_timeout(TIMEOUT).unwrap().parse().unwrap())
        } else {
            None
        };
        Elo {
            process,
            address,
            metrics,
            p2p,
            cookie: datadir.0.join("regtest").join(".cookie"),
            log,
        }
    }

    fn post(&self, body: &str) -> String {
        Elo::reply(self.send(body))
    }

    fn send(&self, body: &str) -> std::net::TcpStream {
        let auth = rpc_auth::base64_encode(&std::fs::read(&self.cookie).unwrap());
        let mut stream = std::net::TcpStream::connect(self.address).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        stream
    }

    fn reply(mut stream: std::net::TcpStream) -> String {
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (head, payload) = response.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        String::from(payload.trim_end())
    }

    fn request(&self, method: &str, target: &str) -> (String, Vec<u8>) {
        let mut stream = std::net::TcpStream::connect(self.address).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let request =
            format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).unwrap();
        let mut head = Vec::new();
        stream.read_to_end(&mut head).unwrap();
        let end = head.windows(4).position(|bytes| bytes == b"\r\n\r\n");
        let body = head.split_off(end.unwrap() + 4);
        (String::from_utf8(head).unwrap(), body)
    }

    fn start_wait(&self, method: &str, params: &str) -> std::net::TcpStream {
        self.send(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#
        ))
    }

    fn call(&self, method: &str, params: &str) -> String {
        self.post(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#
        ))
    }

    fn result(&self, method: &str, params: &str) -> String {
        let reply = self.call(method, params);
        assert!(reply.contains("\"result\":"), "{method} {params}: {reply}");
        reply
    }

    fn generate(&self, count: usize, address: &str) -> Vec<String> {
        let reply = self.result("generatetoaddress", &format!(r#"[{count},"{address}"]"#));
        let hashes: Vec<String> = reply
            .split('"')
            .filter(|part| part.len() == 64)
            .map(String::from)
            .collect();
        assert_eq!(hashes.len(), count, "{reply}");
        hashes
    }

    fn transaction_id(&self, hash: &str, index: usize) -> String {
        let block = self.result("getblock", &format!(r#"["{hash}",1]"#));
        let (_, transactions) = block.split_once("\"tx\":[").unwrap();
        String::from(transactions.split('"').nth(1 + 2 * index).unwrap())
    }

    fn block_hex(&self, hash: &str) -> String {
        String::from(text(
            &self.result("getblock", &format!(r#"["{hash}",0]"#)),
            "result",
        ))
    }

    fn stopped(mut self) -> Vec<String> {
        let deadline = std::time::Instant::now() + TIMEOUT;
        while std::time::Instant::now() < deadline {
            if let Some(status) = self.process.try_wait().unwrap() {
                assert_eq!(status.code(), Some(0));
                return self.log.recv_timeout(TIMEOUT).unwrap();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("elo did not stop");
    }

    fn stop(self) -> Vec<String> {
        self.result("stop", "[]");
        self.stopped()
    }

    fn terminate(self) -> Vec<String> {
        let status = std::process::Command::new("kill")
            .args(["-s", "TERM"])
            .arg(self.process.id().to_string())
            .status()
            .unwrap();
        assert!(status.success());
        self.stopped()
    }
}

fn text<'a>(object: &'a str, field: &str) -> &'a str {
    let marker = format!("\"{field}\":\"");
    let (_, rest) = object
        .split_once(&marker)
        .unwrap_or_else(|| panic!("no {field} in {object}"));
    rest.split('"').next().unwrap()
}

fn rpc_line(log: &[String]) -> &str {
    log.iter()
        .find(|line| line.starts_with("level=info event=rpc "))
        .unwrap()
}

fn assert_dialed_nothing(log: &[String]) {
    for line in log {
        for event in ["seed", "dial", "end", "bootstrap", "peer_cache", "panic"] {
            assert!(!line.contains(&format!("event={event} ")), "{line}");
        }
    }
}

fn reversed(hex: &str) -> String {
    let mut out = String::new();
    for index in (0..hex.len()).step_by(2).rev() {
        out.push_str(&hex[index..index + 2]);
    }
    out
}

fn spend(txid: &str, value: u64, witness: &str) -> String {
    let (marker, items) = if witness.is_empty() {
        ("", String::new())
    } else {
        ("0001", format!("01{:02x}{witness}", witness.len() / 2))
    };
    let value = reversed(&format!("{value:016x}"));
    format!(
        "02000000{marker}01{}0000000000ffffffff01{value}0151{items}00000000",
        reversed(txid)
    )
}

#[test]
fn regtest_without_peers_starts_with_no_warning_and_stops_on_rpc_and_on_a_signal() {
    let datadir = TempDir::new("start");
    let elo = Elo::start(&datadir, &[]);
    for method in ["getblockchaininfo", "getnetworkinfo"] {
        let info = elo.result(method, "[]");
        assert!(info.contains("\"warnings\":[]"), "{info}");
    }
    assert!(elo.result("getpeerinfo", "[]").contains("\"result\":[]"));
    assert_dialed_nothing(&elo.stop());

    let config = datadir.0.join("elo.toml");
    std::fs::write(&config, "peer = [\"127.0.0.1:1\"]\n[regtest]\npeer = []\n").unwrap();
    assert_dialed_nothing(&Elo::start(&datadir, &[]).terminate());
}

#[test]
fn generated_blocks_pay_each_address_type_and_persist_over_a_restart() {
    let datadir = TempDir::new("generate");
    let elo = Elo::start(&datadir, &["--txindex"]);
    assert!(
        elo.result("getblockchaininfo", "[]")
            .contains("\"initialblockdownload\":true")
    );
    let mut last = String::new();
    for (address, script) in ADDRESSES {
        last = elo.generate(1, address).remove(0);
        let block = elo.block_hex(&last);
        let output = format!("00f2052a01000000{:02x}{script}", script.len() / 2);
        assert!(block.contains(&output), "{address}: {block}");
    }
    let last_txid = elo.transaction_id(&last, 0);
    let info = elo.result("getblockchaininfo", "[]");
    assert!(info.contains("\"blocks\":4,\"headers\":4,"), "{info}");
    assert!(info.contains("\"initialblockdownload\":false"), "{info}");
    let log = elo.stop();
    assert_dialed_nothing(&log);
    assert!(
        log.iter()
            .any(|line| line.starts_with(&format!("level=info event=block height=4 hash={last} "))),
        "{log:?}"
    );

    let elo = Elo::start(&datadir, &["--txindex"]);
    assert_eq!(text(&elo.result("getbestblockhash", "[]"), "result"), last);
    let next = elo.generate(1, ADDRESSES[0].0).remove(0);
    let block = elo.result("getblock", &format!(r#"["{next}"]"#));
    assert_eq!(text(&block, "previousblockhash"), last);
    let transaction = elo.result("getrawtransaction", &format!(r#"["{last_txid}"]"#));
    assert!(elo.block_hex(&last).contains(text(&transaction, "result")));
    elo.terminate();
}

#[test]
fn generateblock_confirms_raw_transactions_with_fees_and_a_witness() {
    let datadir = TempDir::new("block");
    let elo = Elo::start(&datadir, &["--txindex"]);
    let first = elo.generate(1, WITNESS_TRUE).remove(0);
    elo.generate(100, ADDRESSES[0].0);
    let coinbase = elo.transaction_id(&first, 0);

    let parent = spend(&coinbase, 4_999_990_000, "51");
    let unsubmitted = elo.result(
        "generateblock",
        &format!(r#"["{WITNESS_TRUE}",["{parent}"],false]"#),
    );
    let hex = text(&unsubmitted, "hex");
    assert!(hex.contains("6a24aa21a9ed"), "{hex}");
    assert!(hex.contains("1019062a01000000220020"), "{hex}");
    assert!(elo.result("getblockcount", "[]").contains("\"result\":101"));

    let missing = elo.call(
        "generateblock",
        &format!(r#"["raw(51)",["{}"]]"#, spend(&"11".repeat(32), 1, "")),
    );
    assert!(
        missing.contains("TestBlockValidity failed: bad-txns-inputs-missingorspent"),
        "{missing}"
    );
    assert!(missing.contains("\"code\":-25"), "{missing}");
    let id = elo.call("generateblock", &format!(r#"["raw(51)",["{coinbase}"]]"#));
    assert!(id.contains("\"code\":-5"), "{id}");
    assert!(id.contains("not in mempool."), "{id}");

    let zeros = "00".repeat(32);
    let stripped = hex
        .replacen(
            &format!("02000000000101{zeros}"),
            &format!("0200000001{zeros}"),
            1,
        )
        .replacen(&format!("0120{zeros}"), "", 1);
    assert_eq!(stripped.len() + 4 + 68, hex.len());
    let submitted = elo.result("submitblock", &format!(r#"["{stripped}"]"#));
    assert!(submitted.contains("\"result\":null"), "{submitted}");
    let hash = String::from(text(&elo.result("getbestblockhash", "[]"), "result"));
    assert_eq!(elo.block_hex(&hash), hex);
    let txid = elo.transaction_id(&hash, 1);
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let reply = elo.call("getrawtransaction", &format!(r#"["{txid}"]"#));
        if reply.contains(&format!("\"result\":\"{parent}\"")) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{reply}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let indexed_v2 = elo.result("getrawtransaction", &format!(r#"["{txid}",2]"#));
    assert!(indexed_v2.contains(r#""fee":0.00010000,"#), "{indexed_v2}");
    assert!(
        indexed_v2.contains(r#""prevout":{"generated":true,"height":1,"value":50.00000000,"#),
        "{indexed_v2}"
    );
    assert!(
        indexed_v2.contains(&format!(r#""blockhash":"{hash}""#)),
        "{indexed_v2}"
    );
    assert!(!indexed_v2.contains("\"in_active_chain\":"), "{indexed_v2}");
    let explicit_v2 = elo.result("getrawtransaction", &format!(r#"["{txid}",2,"{hash}"]"#));
    assert!(
        explicit_v2.contains(r#""fee":0.00010000,"#),
        "{explicit_v2}"
    );
    assert!(
        explicit_v2.contains(r#""prevout":{"generated":true,"height":1,"value":50.00000000,"#),
        "{explicit_v2}"
    );
    assert!(
        explicit_v2.contains(r#""in_active_chain":true"#),
        "{explicit_v2}"
    );
    let again = elo.call("generateblock", &format!(r#"["raw(51)",["{parent}"]]"#));
    assert!(again.contains("bad-txns-BIP30"), "{again}");
    let child = spend(&txid, 4_999_990_000, "");
    elo.result("generateblock", &format!(r#"["raw(51)",["{child}"]]"#));
    assert!(elo.result("getblockcount", "[]").contains("\"result\":103"));
    elo.stop();
}

#[test]
fn submitblock_connects_a_branch_with_more_work_and_refuses_an_invalid_block() {
    let source_datadir = TempDir::new("source");
    let source = Elo::start(&source_datadir, &[]);
    let branch: Vec<String> = source
        .generate(12, ADDRESSES[1].0)
        .iter()
        .map(|hash| source.block_hex(hash))
        .collect();
    let branch_tip = source.result("getbestblockhash", "[]");
    source.stop();

    let datadir = TempDir::new("submit");
    let elo = Elo::start(&datadir, &[]);
    let submit = |hex: &str| elo.result("submitblock", &format!(r#"["{hex}"]"#));
    let ours = elo.generate(11, ADDRESSES[0].0);
    assert!(submit(&branch[1]).contains("\"result\":\"prev-blk-not-found\""));
    let mut mutated = branch[0].clone();
    let last = mutated.len() - 9;
    let digit = if &mutated[last..=last] == "0" {
        "1"
    } else {
        "0"
    };
    mutated.replace_range(last..=last, digit);
    assert!(submit(&mutated).contains("\"result\":\"bad-txnmrklroot\""));
    for block in &branch[..11] {
        assert!(submit(block).contains("\"result\":\"inconclusive\""));
    }
    assert!(submit(&branch[0]).contains("\"result\":\"duplicate\""));
    assert_eq!(
        text(&elo.result("getbestblockhash", "[]"), "result"),
        ours[10]
    );
    assert!(submit(&branch[11]).contains("\"result\":null"));
    assert_eq!(elo.result("getbestblockhash", "[]"), branch_tip);
    assert!(submit(&branch[11]).contains("\"result\":\"duplicate\""));
    let garbage = elo.call("submitblock", r#"["00"]"#);
    assert!(garbage.contains("\"code\":-22"), "{garbage}");
    elo.stop();

    let elo = Elo::start(&datadir, &[]);
    assert_eq!(elo.result("getbestblockhash", "[]"), branch_tip);
    elo.generate(1, ADDRESSES[0].0);
    elo.stop();
}

#[test]
fn rest_and_getblock_serve_blocks_with_their_spent_outputs_and_rest_is_off_by_default() {
    let datadir = TempDir::new("rest");
    let elo = Elo::start(&datadir, &["--rest"]);
    let first = elo.generate(1, WITNESS_TRUE).remove(0);
    elo.generate(100, ADDRESSES[0].0);
    let parent = spend(&elo.transaction_id(&first, 0), 4_999_990_000, "51");
    let mined = elo.result("generateblock", &format!(r#"["raw(51)",["{parent}"]]"#));
    let hash = text(&mined, "hash");
    let txid = elo.transaction_id(hash, 1);

    let (head, raw) = elo.request("GET", &format!("/rest/block/{hash}.bin"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("\r\nContent-Type: application/octet-stream\r\n"));
    let hex: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, elo.block_hex(hash));

    let (head, json) = elo.request("GET", &format!("/rest/block/{hash}.json"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let json = String::from_utf8(json).unwrap();
    let (_, transaction) = json.split_once(&format!("{{\"txid\":\"{txid}\"")).unwrap();
    for expected in [
        "\"txinwitness\":[\"51\"],\"prevout\":{\"generated\":true,\"height\":1,\"value\":50.00000000,",
        &format!("\"address\":\"{WITNESS_TRUE}\",\"type\":\"witness_v0_scripthash\""),
        "\"fee\":0.00010000,",
        &format!("\"hex\":\"{parent}\"}}]}}\n"),
    ] {
        assert!(transaction.contains(expected), "{expected}: {transaction}");
    }
    assert_eq!(
        elo.result("getblock", &format!(r#"["{hash}",3]"#)),
        format!(r#"{{"jsonrpc":"2.0","result":{},"id":1}}"#, json.trim_end())
    );
    let with_fee = elo.result("getblock", &format!(r#"["{hash}",2]"#));
    assert!(with_fee.contains("\"fee\":0.00010000,"), "{with_fee}");
    assert!(!with_fee.contains("\"prevout\":"), "{with_fee}");
    let (head, _) = elo.request("POST", "/rest/chaininfo.json");
    assert!(
        head.starts_with("HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\n"),
        "{head}"
    );
    let log = elo.stop();
    let line = rpc_line(&log);
    assert!(line.contains(" rest=true "), "{line}");

    let elo = Elo::start(&datadir, &[]);
    let (head, _) = elo.request("GET", "/rest/chaininfo.json");
    assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{head}");
    let log = elo.stop();
    let line = rpc_line(&log);
    assert!(!line.contains(" rest="), "{line}");
}

#[test]
fn rest_and_getblock_serve_block_json_until_the_spent_scripts_are_too_large() {
    const FUNDINGS_SERVED: usize = 3;
    const FUNDINGS_REFUSED: usize = 5;
    const OUTPUTS: usize = 90;
    const OUTPUT_VALUE: u64 = 50_000_000;
    const _: () = assert!(FUNDINGS_SERVED * OUTPUTS >= 0xfd);
    let datadir = TempDir::new("rest-limit");
    let elo = Elo::start(&datadir, &["--rest"]);
    let first = elo.generate(FUNDINGS_SERVED + FUNDINGS_REFUSED, WITNESS_TRUE);
    elo.generate(100, ADDRESSES[0].0);

    let script = format!("4d0802{}75", "00".repeat(520)).repeat(19) + "51";
    let script_length = script.len() / 2;
    assert!(script_length <= 10_000);
    let length = reversed(&format!("{script_length:04x}"));
    let value = reversed(&format!("{OUTPUT_VALUE:016x}"));
    let outputs = format!("{value}fd{length}{script}").repeat(OUTPUTS);
    let spend_outputs_of = |hashes: &[String]| {
        let mut inputs = String::new();
        for hash in hashes {
            let coinbase = reversed(&elo.transaction_id(hash, 0));
            let funding = format!(
                "02000000000101{coinbase}0000000000ffffffff{OUTPUTS:02x}{outputs}01015100000000"
            );
            let mined = elo.result("generateblock", &format!(r#"["raw(51)",["{funding}"]]"#));
            let txid = reversed(&elo.transaction_id(text(&mined, "hash"), 1));
            for index in 0..OUTPUTS {
                inputs.push_str(&format!("{txid}{index:02x}00000000ffffffff"));
            }
        }
        let count = reversed(&format!("{:04x}", hashes.len() * OUTPUTS));
        let spending = format!("02000000fd{count}{inputs}010000000000000000015100000000");
        let mined = elo.result("generateblock", &format!(r#"["raw(51)",["{spending}"]]"#));
        String::from(text(&mined, "hash"))
    };
    let (served, refused) = first.split_at(FUNDINGS_SERVED);

    let hash = spend_outputs_of(served);
    let (head, body) = elo.request("GET", &format!("/rest/block/{hash}.json"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(body.len() > FUNDINGS_SERVED * OUTPUTS * script_length);
    let served_txid = elo.transaction_id(&hash, 1);
    let served_tx = elo.result(
        "getrawtransaction",
        &format!(r#"["{served_txid}",2,"{hash}"]"#),
    );
    assert!(served_tx.contains("\"fee\":"), "{served_tx}");
    assert!(served_tx.contains("\"prevout\":"), "{served_tx}");
    assert!(
        served_tx.contains("\"in_active_chain\":true"),
        "{served_tx}"
    );

    let hash = spend_outputs_of(refused);
    let (head, body) = elo.request("GET", &format!("/rest/block/{hash}.json"));
    assert!(head.starts_with("HTTP/1.1 500 "), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("The outputs that {hash} spends are too large for JSON\r\n")
    );
    let (head, body) = elo.request("GET", &format!("/rest/spenttxouts/{hash}.json"));
    assert!(head.starts_with("HTTP/1.1 500 "), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("The outputs that {hash} spends are too large\r\n")
    );
    for target in [
        format!("block/{hash}.bin"),
        format!("block/notxdetails/{hash}.json"),
    ] {
        let (head, _) = elo.request("GET", &format!("/rest/{target}"));
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{target}: {head}");
    }
    elo.result("getblock", &format!(r#"["{hash}",1]"#));
    for verbosity in [2, 3] {
        assert_eq!(
            elo.call("getblock", &format!(r#"["{hash}",{verbosity}]"#)),
            r#"{"jsonrpc":"2.0","error":{"code":-1,"message":"The outputs that the block spends are too large for verbosity 2 or 3"},"id":1}"#
        );
    }
    let refused_txid = elo.transaction_id(&hash, 1);
    for verbosity in [0, 1] {
        elo.result(
            "getrawtransaction",
            &format!(r#"["{refused_txid}",{verbosity},"{hash}"]"#),
        );
    }
    assert_eq!(
        elo.call(
            "getrawtransaction",
            &format!(r#"["{refused_txid}",2,"{hash}"]"#)
        ),
        r#"{"jsonrpc":"2.0","error":{"code":-1,"message":"The outputs that the block spends are too large for verbosity 2"},"id":1}"#
    );
    elo.stop();
}

#[test]
fn wait_rpcs_follow_new_blocks_and_a_reorganization_and_end_on_a_stop_and_a_signal() {
    let best = |hash: &str, height: usize| {
        format!(r#"{{"jsonrpc":"2.0","result":{{"hash":"{hash}","height":{height}}},"id":1}}"#)
    };
    let source_datadir = TempDir::new("wait-source");
    let source = Elo::start(&source_datadir, &[]);
    let branch: Vec<(String, String)> = source
        .generate(3, ADDRESSES[1].0)
        .into_iter()
        .map(|hash| (source.block_hex(&hash), hash))
        .collect();
    source.stop();

    let datadir = TempDir::new("wait");
    let elo = Elo::start(&datadir, &["--blockfilterindex"]);
    let new_block = elo.start_wait("waitfornewblock", "[]");
    let height_2 = elo.start_wait("waitforblockheight", "[2]");
    let branch_tip = elo.start_wait("waitforblock", &format!(r#"["{}",0]"#, branch[2].1));
    let branch_block = elo.start_wait("waitforblock", &format!(r#"["{}"]"#, branch[0].1));
    let timed_out = elo.call("waitforblockheight", "[1,100]");
    assert!(timed_out.contains("\"height\":0"), "{timed_out}");
    for _ in 0..20 {
        elo.result("getblockcount", "[]");
    }

    let ours = elo.generate(1, ADDRESSES[0].0).remove(0);
    assert_eq!(Elo::reply(new_block), best(&ours, 1));
    let ours = elo.generate(1, ADDRESSES[0].0).remove(0);
    assert_eq!(Elo::reply(height_2), best(&ours, 2));

    let reorganized = elo.start_wait("waitfornewblock", &format!(r#"[60000,"{ours}"]"#));
    for (hex, _) in &branch {
        elo.result("submitblock", &format!(r#"["{hex}"]"#));
    }
    let expected = best(&branch[2].1, 3);
    for wait in [reorganized, branch_tip, branch_block] {
        assert_eq!(Elo::reply(wait), expected);
    }

    let waits: Vec<_> = (0..16)
        .map(|_| elo.start_wait("waitfornewblock", "[0]"))
        .collect();
    let deadline = std::time::Instant::now() + TIMEOUT;
    while !elo
        .call("waitfornewblock", "[1]")
        .contains("Too many wait requests")
    {
        assert!(std::time::Instant::now() < deadline);
    }
    let log = elo.stop();
    for wait in waits {
        assert_eq!(Elo::reply(wait), expected);
    }
    assert!(log.iter().all(|line| !line.contains("event=rpc_failure ")));

    let elo = Elo::start(&datadir, &[]);
    let wait = elo.start_wait("waitforblockheight", "[4]");
    assert!(elo.result("getblockcount", "[]").contains("\"result\":3"));
    elo.terminate();
    assert_eq!(Elo::reply(wait), expected);
}

#[test]
fn mempool_persists_across_restart_skips_confirmed_and_warns_on_corrupt_file() {
    let entry_time = |entry: &str| -> u64 {
        let (_, rest) = entry.split_once("\"time\":").unwrap();
        rest.split([',', '}']).next().unwrap().parse().unwrap()
    };
    let spend_p2wsh = |txid: &str, value: u64| -> String {
        let value = reversed(&format!("{value:016x}"));
        let script = "2200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260";
        format!(
            "02000000000101{}0000000000ffffffff01{value}{script}01015100000000",
            reversed(txid)
        )
    };

    let datadir = TempDir::new("mempool-persist");
    let mempool_path = datadir.0.join("regtest").join("mempool.dat");
    let mempool_tmp = datadir.0.join("regtest").join("mempool.dat.tmp");

    let elo = Elo::start(&datadir, &[]);
    let funded = elo.generate(2, WITNESS_TRUE);
    elo.generate(100, ADDRESSES[0].0);
    let coinbase_a = elo.transaction_id(&funded[0], 0);
    let coinbase_b = elo.transaction_id(&funded[1], 0);

    let parent_hex = spend_p2wsh(&coinbase_a, 4_999_990_000);
    let parent_txid = String::from(text(
        &elo.result("sendrawtransaction", &format!(r#"["{parent_hex}"]"#)),
        "result",
    ));
    let child_hex = spend_p2wsh(&parent_txid, 4_999_980_000);
    let child_txid = String::from(text(
        &elo.result("sendrawtransaction", &format!(r#"["{child_hex}"]"#)),
        "result",
    ));
    let other_hex = spend_p2wsh(&coinbase_b, 4_999_990_000);
    let other_txid = String::from(text(
        &elo.result("sendrawtransaction", &format!(r#"["{other_hex}"]"#)),
        "result",
    ));

    let parent_entry = elo.result("getmempoolentry", &format!(r#"["{parent_txid}"]"#));
    let child_entry = elo.result("getmempoolentry", &format!(r#"["{child_txid}"]"#));
    let other_entry = elo.result("getmempoolentry", &format!(r#"["{other_txid}"]"#));
    let parent_time = entry_time(&parent_entry);
    let child_time = entry_time(&child_entry);
    let other_time = entry_time(&other_entry);
    assert!(
        parent_entry.contains("\"unbroadcast\":true"),
        "{parent_entry}"
    );
    assert!(
        child_entry.contains("\"unbroadcast\":true"),
        "{child_entry}"
    );
    assert!(
        other_entry.contains("\"unbroadcast\":true"),
        "{other_entry}"
    );

    let log = elo.stop();
    assert_dialed_nothing(&log);
    assert!(
        !log.iter().any(|line| line.contains("event=mempool_save")),
        "{log:?}"
    );
    assert!(mempool_path.exists());
    assert!(!mempool_tmp.exists());
    let saved_with_all = std::fs::read(&mempool_path).unwrap();

    std::thread::sleep(std::time::Duration::from_secs(1));

    let elo = Elo::start(&datadir, &[]);
    let info = elo.result("getmempoolinfo", "[]");
    assert!(info.contains("\"size\":3,"), "{info}");
    assert!(info.contains("\"unbroadcastcount\":3"), "{info}");
    let raw = elo.result("getrawmempool", "[]");
    assert!(raw.contains(&parent_txid), "{raw}");
    assert!(raw.contains(&child_txid), "{raw}");
    assert!(raw.contains(&other_txid), "{raw}");

    let reloaded_parent = elo.result("getmempoolentry", &format!(r#"["{parent_txid}"]"#));
    let reloaded_child = elo.result("getmempoolentry", &format!(r#"["{child_txid}"]"#));
    let reloaded_other = elo.result("getmempoolentry", &format!(r#"["{other_txid}"]"#));
    assert_eq!(entry_time(&reloaded_parent), parent_time);
    assert_eq!(entry_time(&reloaded_child), child_time);
    assert_eq!(entry_time(&reloaded_other), other_time);
    assert!(reloaded_parent.contains("\"unbroadcast\":true"));
    assert!(reloaded_child.contains("\"unbroadcast\":true"));
    assert!(reloaded_other.contains("\"unbroadcast\":true"));

    elo.result("generateblock", &format!(r#"["raw(51)",["{other_txid}"]]"#));
    let log = elo.stop();
    assert_dialed_nothing(&log);
    assert!(
        log.iter().any(|line| {
            line == "level=info event=mempool_reload loaded=3 expired=0 rejected=0 errors=0"
        }),
        "{log:?}"
    );

    std::fs::write(&mempool_path, &saved_with_all).unwrap();
    let elo = Elo::start(&datadir, &[]);
    let info = elo.result("getmempoolinfo", "[]");
    assert!(info.contains("\"size\":2,"), "{info}");
    assert!(info.contains("\"unbroadcastcount\":2"), "{info}");
    let raw = elo.result("getrawmempool", "[]");
    assert!(raw.contains(&parent_txid), "{raw}");
    assert!(raw.contains(&child_txid), "{raw}");
    assert!(!raw.contains(&other_txid), "{raw}");
    let reloaded_parent = elo.result("getmempoolentry", &format!(r#"["{parent_txid}"]"#));
    let reloaded_child = elo.result("getmempoolentry", &format!(r#"["{child_txid}"]"#));
    assert_eq!(entry_time(&reloaded_parent), parent_time);
    assert_eq!(entry_time(&reloaded_child), child_time);
    let log = elo.stop();
    assert_dialed_nothing(&log);
    assert!(
        log.iter().any(|line| {
            line == "level=info event=mempool_reload loaded=2 expired=0 rejected=1 errors=0"
        }),
        "{log:?}"
    );

    std::fs::write(&mempool_path, b"corrupt-mempool-file").unwrap();
    let elo = Elo::start(&datadir, &[]);
    let info = elo.result("getmempoolinfo", "[]");
    assert!(info.contains("\"size\":0,"), "{info}");
    let raw = elo.result("getrawmempool", "[]");
    assert!(raw.contains("\"result\":[]"), "{raw}");
    let log = elo.stop();
    assert!(
        log.iter().any(|line| {
            line == "level=warn event=peer_cache file=mempool.dat action=reset reason=too_short"
        }),
        "{log:?}"
    );
    assert!(
        !log.iter().any(|line| line.contains("event=mempool_reload")),
        "{log:?}"
    );

    let mut bad_checksum = saved_with_all.clone();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] ^= 0xff;
    std::fs::write(&mempool_path, &bad_checksum).unwrap();
    let elo = Elo::start(&datadir, &[]);
    let info = elo.result("getmempoolinfo", "[]");
    assert!(info.contains("\"size\":0,"), "{info}");
    let log = elo.stop();
    assert!(
        log.iter().any(|line| {
            line == "level=warn event=peer_cache file=mempool.dat action=reset reason=checksum_mismatch"
        }),
        "{log:?}"
    );
}

#[test]
fn fee_estimates_persist_across_restart_and_warn_on_corrupt_file() {
    let spend_p2wsh = |txid: &str, value: u64| -> String {
        let value = reversed(&format!("{value:016x}"));
        let script = "2200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260";
        format!(
            "02000000000101{}0000000000ffffffff01{value}{script}01015100000000",
            reversed(txid)
        )
    };

    let datadir = TempDir::new("fee-persist");
    let fee_path = datadir.0.join("regtest").join("fee_estimates.dat");
    let fee_tmp = datadir.0.join("regtest").join("fee_estimates.dat.tmp");

    let elo = Elo::start(&datadir, &[]);
    let funded = elo.generate(30, WITNESS_TRUE);
    elo.generate(100, ADDRESSES[0].0);

    let before_training = elo.result("estimatesmartfee", "[6]");
    assert!(before_training.contains("\"errors\":"), "{before_training}");
    assert!(
        !before_training.contains("\"feerate\":"),
        "{before_training}"
    );

    for pair in funded.as_chunks::<2>().0 {
        let mut txids = Vec::with_capacity(2);
        for block_hash in pair {
            let coinbase = elo.transaction_id(block_hash, 0);
            let tx_hex = spend_p2wsh(&coinbase, 4_999_990_000);
            let txid = String::from(text(
                &elo.result("sendrawtransaction", &format!(r#"["{tx_hex}"]"#)),
                "result",
            ));
            txids.push(txid);
        }
        elo.result(
            "generateblock",
            &format!(r#"["raw(51)",["{}","{}"]]"#, txids[0], txids[1]),
        );
    }

    let trained_reply = elo.result("estimatesmartfee", "[6]");
    assert!(trained_reply.contains("\"feerate\":"), "{trained_reply}");
    assert!(!trained_reply.contains("\"errors\":"), "{trained_reply}");

    let log = elo.stop();
    assert_dialed_nothing(&log);
    assert!(fee_path.exists());
    assert!(!fee_tmp.exists());
    let trained_fee_bytes = std::fs::read(&fee_path).unwrap();

    let elo = Elo::start(&datadir, &[]);
    let after_restart = elo.result("estimatesmartfee", "[6]");
    assert_eq!(after_restart, trained_reply);
    elo.generate(2, ADDRESSES[0].0);
    let log = elo.stop();
    assert_dialed_nothing(&log);
    assert!(
        log.iter()
            .any(|line| line == "level=info event=fee_estimates_reload best_height=145 gap=0"),
        "{log:?}"
    );
    assert!(
        !log.iter()
            .any(|line| line.contains("file=fee_estimates.dat")),
        "{log:?}"
    );

    std::fs::write(&fee_path, &trained_fee_bytes).unwrap();
    let elo = Elo::start(&datadir, &[]);
    let after_gap = elo.result("estimatesmartfee", "[6]");
    assert!(after_gap.contains("\"feerate\":"), "{after_gap}");
    assert!(!after_gap.contains("\"errors\":"), "{after_gap}");
    elo.generate(1_000, ADDRESSES[0].0);
    elo.generate(7, ADDRESSES[0].0);
    let log = elo.stop();
    assert_dialed_nothing(&log);
    assert!(
        log.iter()
            .any(|line| line == "level=info event=fee_estimates_reload best_height=145 gap=2"),
        "{log:?}"
    );

    std::fs::write(&fee_path, &trained_fee_bytes).unwrap();
    let elo = Elo::start(&datadir, &[]);
    let after_stale = elo.result("estimatesmartfee", "[6]");
    assert!(after_stale.contains("\"errors\":"), "{after_stale}");
    assert!(!after_stale.contains("\"feerate\":"), "{after_stale}");
    let log = elo.stop();
    assert!(
        log.iter().any(|line| {
            line == "level=warn event=peer_cache file=fee_estimates.dat action=reset reason=stale"
        }),
        "{log:?}"
    );
    assert!(
        !log.iter()
            .any(|line| line.contains("event=fee_estimates_reload")),
        "{log:?}"
    );

    let elo = Elo::start(&datadir, &[]);
    let after_empty = elo.result("estimatesmartfee", "[6]");
    assert!(after_empty.contains("\"errors\":"), "{after_empty}");
    assert!(!after_empty.contains("\"feerate\":"), "{after_empty}");
    let log = elo.stop();
    assert!(
        !log.iter()
            .any(|line| line.contains("event=fee_estimates_reload")),
        "{log:?}"
    );
    assert!(
        !log.iter()
            .any(|line| line.contains("file=fee_estimates.dat")),
        "{log:?}"
    );

    let rollback_dir = TempDir::new("fee-rollback");
    let rollback_regtest = rollback_dir.0.join("regtest");
    std::fs::create_dir_all(&rollback_regtest).unwrap();
    std::fs::write(
        rollback_regtest.join("fee_estimates.dat"),
        &trained_fee_bytes,
    )
    .unwrap();
    let elo = Elo::start(&rollback_dir, &[]);
    let after_rollback = elo.result("estimatesmartfee", "[6]");
    assert!(after_rollback.contains("\"errors\":"), "{after_rollback}");
    assert!(!after_rollback.contains("\"feerate\":"), "{after_rollback}");
    let log = elo.stop();
    assert!(
        log.iter().any(|line| {
            line
                == "level=warn event=peer_cache file=fee_estimates.dat action=reset reason=rollback"
        }),
        "{log:?}"
    );
    assert!(
        !log.iter()
            .any(|line| line.contains("event=fee_estimates_reload")),
        "{log:?}"
    );

    std::fs::write(&fee_path, b"corrupt-fee-estimates").unwrap();
    let elo = Elo::start(&datadir, &[]);
    let after_corrupt = elo.result("estimatesmartfee", "[6]");
    assert!(after_corrupt.contains("\"errors\":"), "{after_corrupt}");
    assert!(!after_corrupt.contains("\"feerate\":"), "{after_corrupt}");
    let log = elo.stop();
    assert!(
        log.iter().any(|line| {
            line
                == "level=warn event=peer_cache file=fee_estimates.dat action=reset reason=too_short"
        }),
        "{log:?}"
    );
    assert!(
        !log.iter()
            .any(|line| line.contains("event=fee_estimates_reload")),
        "{log:?}"
    );
}

#[test]
fn generatetoaddress_commits_1000_blocks_in_one_call_persists_tip_and_returns_partial_prefix_on_maxtries()
 {
    let datadir = TempDir::new("generate-batch");
    let elo = Elo::start(&datadir, &[]);

    let partial_reply = elo.result(
        "generatetoaddress",
        &format!(r#"[200,"{}",20]"#, ADDRESSES[0].0),
    );
    let partial_hashes: Vec<String> = partial_reply
        .split('"')
        .filter(|part| part.len() == 64)
        .map(String::from)
        .collect();
    assert!(
        !partial_hashes.is_empty() && partial_hashes.len() < 200,
        "{partial_reply}"
    );
    let partial_count = partial_hashes.len();
    assert!(
        elo.result("getblockcount", "[]")
            .contains(&format!("\"result\":{partial_count}"))
    );
    assert_eq!(
        text(&elo.result("getbestblockhash", "[]"), "result"),
        partial_hashes.last().unwrap()
    );

    let batch_hashes = elo.generate(1_000, ADDRESSES[1].0);
    let total_height = partial_count + 1_000;
    assert!(
        elo.result("getblockcount", "[]")
            .contains(&format!("\"result\":{total_height}"))
    );
    assert_eq!(
        text(&elo.result("getbestblockhash", "[]"), "result"),
        batch_hashes.last().unwrap()
    );
    assert_eq!(
        text(
            &elo.result("getblockhash", &format!("[{}]", partial_count + 1)),
            "result"
        ),
        batch_hashes[0]
    );
    assert_eq!(
        text(
            &elo.result("getblockhash", &format!("[{}]", partial_count + 500)),
            "result"
        ),
        batch_hashes[499]
    );
    assert_eq!(
        text(
            &elo.result("getblockhash", &format!("[{total_height}]")),
            "result"
        ),
        batch_hashes[999]
    );
    elo.stop();

    let elo = Elo::start(&datadir, &[]);
    assert!(
        elo.result("getblockcount", "[]")
            .contains(&format!("\"result\":{total_height}"))
    );
    assert_eq!(
        text(&elo.result("getbestblockhash", "[]"), "result"),
        batch_hashes[999]
    );
    elo.stop();
}

#[test]
fn getzmqnotifications_reports_active_and_disabled_publishers() {
    let datadir = TempDir::new("zmq-notifications");

    let elo = Elo::start(&datadir, &[]);
    let disabled = elo.result("getzmqnotifications", "[]");
    assert!(disabled.contains("\"result\":[]"), "{disabled}");
    elo.stop();

    let elo = Elo::start(
        &datadir,
        &[
            "--zmqpubrawblock",
            "127.0.0.1:0",
            "--zmqpubhashblock",
            "127.0.0.1:0",
        ],
    );
    let enabled = elo.result("getzmqnotifications", "[]");
    let logs = elo.stop();

    let mut raw_addr = None;
    let mut hash_addr = None;
    for line in &logs {
        if line.contains("event=zmq ") {
            let mut topic = None;
            let mut address = None;
            for part in line.split_whitespace() {
                if let Some(value) = part.strip_prefix("topic=") {
                    topic = Some(value);
                } else if let Some(value) = part.strip_prefix("address=") {
                    address = Some(value);
                }
            }
            match (topic, address) {
                (Some("rawblock"), Some(addr)) => raw_addr = Some(addr),
                (Some("hashblock"), Some(addr)) => hash_addr = Some(addr),
                _ => {}
            }
        }
    }
    let raw_addr = raw_addr.expect("zmq rawblock log line");
    let hash_addr = hash_addr.expect("zmq hashblock log line");
    let expected = format!(
        r#""result":[{{"type":"pubrawblock","address":"tcp://{raw_addr}","hwm":1000}},{{"type":"pubhashblock","address":"tcp://{hash_addr}","hwm":1000}}]"#
    );
    assert!(enabled.contains(&expected), "{enabled}");
}

fn electrum_script_hash(script_hex: &str) -> String {
    let mut bytes = Vec::with_capacity(script_hex.len() / 2);
    for index in (0..script_hex.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&script_hex[index..index + 2], 16).unwrap());
    }
    let hash = bitcoin_hashes::sha256::Hash::hash(&bytes);
    let mut out = String::with_capacity(64);
    for byte in hash.to_byte_array().iter().rev() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn spend_witness_true_to_script(txid: &str, value: u64, script_hex: &str) -> String {
    let value = reversed(&format!("{value:016x}"));
    format!(
        "02000000000101{}0000000000ffffffff01{value}{:02x}{script_hex}01015100000000",
        reversed(txid),
        script_hex.len() / 2
    )
}

fn electrum_call(
    reader: &mut std::io::BufReader<std::net::TcpStream>,
    writer: &mut std::net::TcpStream,
    request: &str,
) -> String {
    writeln!(writer, "{request}").unwrap();
    writer.flush().unwrap();
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "unexpected EOF waiting for response to {request}");
    line.trim_end().to_owned()
}

fn electrum_read_line(reader: &mut std::io::BufReader<std::net::TcpStream>) -> String {
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "unexpected EOF waiting for notification");
    line.trim_end().to_owned()
}

#[test]
fn electrum_server_serves_all_methods_mempool_overlay_reorgs_and_push_notifications() {
    let missing_index = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--electrum", "127.0.0.1:0", "regtest"])
        .output()
        .unwrap();
    assert_eq!(missing_index.status.code(), Some(2));

    let datadir = TempDir::new("electrum-e2e");
    let mut process = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&datadir.0)
        .args([
            "--txindex",
            "--electrumindex",
            "--rpc",
            "127.0.0.1:0",
            "--electrum",
            "127.0.0.1:0",
            "regtest",
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = std::io::BufReader::new(process.stdout.take().unwrap());
    let (rpc_tx, rpc_rx) = std::sync::mpsc::channel();
    let (electrum_tx, electrum_rx) = std::sync::mpsc::channel();
    let (log_tx, log) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = Vec::new();
        for line in stdout.lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
                let _ = rpc_tx.send(String::from(rest.split(' ').next().unwrap()));
            }
            if let Some(rest) = line.strip_prefix("level=info event=electrum address=") {
                let _ = electrum_tx.send(String::from(rest.split(' ').next().unwrap()));
            }
            lines.push(line);
        }
        let _ = log_tx.send(lines);
    });
    let elo = Elo {
        process,
        address: rpc_rx.recv_timeout(TIMEOUT).unwrap().parse().unwrap(),
        metrics: None,
        p2p: None,
        cookie: datadir.0.join("regtest").join(".cookie"),
        log,
    };
    let electrum_addr: std::net::SocketAddr =
        electrum_rx.recv_timeout(TIMEOUT).unwrap().parse().unwrap();

    let first_block = elo.generate(1, WITNESS_TRUE).remove(0);
    elo.generate(100, ADDRESSES[0].0);
    let coinbase_txid = elo.transaction_id(&first_block, 0);

    let witness_true_script =
        "00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260";
    let witness_true_sh = electrum_script_hash(witness_true_script);
    let dest_sh = electrum_script_hash(ADDRESSES[1].1);

    let stream = std::net::TcpStream::connect(electrum_addr).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = std::io::BufReader::new(stream);

    let version = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":1,"method":"server.version","params":["test-client","1.4"]}"#,
    );
    assert!(version.contains("\"1.4\"]"), "{version}");

    let banner = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":2,"method":"server.banner","params":[]}"#,
    );
    assert!(text(&banner, "result").contains("elo"), "{banner}");

    let features = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":3,"method":"server.features","params":[]}"#,
    );
    assert!(
        features.contains("\"hash_function\":\"sha256\""),
        "{features}"
    );

    let peers = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":4,"method":"server.peers.subscribe","params":[]}"#,
    );
    assert!(peers.contains("\"result\":[]"), "{peers}");

    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let bal = electrum_call(
            &mut reader,
            &mut writer,
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"blockchain.scripthash.get_balance","params":["{witness_true_sh}"]}}"#
            ),
        );
        if bal.contains("\"confirmed\":5000000000,\"unconfirmed\":0") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for electrumindex to index height 1: {bal}"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    let history = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"blockchain.scripthash.get_history","params":["{witness_true_sh}"]}}"#
        ),
    );
    assert!(
        history.contains(&format!(r#"{{"tx_hash":"{coinbase_txid}","height":1}}"#)),
        "{history}"
    );

    let unspent = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"blockchain.scripthash.listunspent","params":["{witness_true_sh}"]}}"#
        ),
    );
    assert!(
        unspent.contains(&format!(
            r#"{{"tx_hash":"{coinbase_txid}","tx_pos":0,"height":1,"value":5000000000}}"#
        )),
        "{unspent}"
    );

    let header_proof = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":8,"method":"blockchain.block.header","params":[1,10]}"#,
    );
    assert_eq!(text(&header_proof, "header").len(), 160);
    assert_eq!(text(&header_proof, "root").len(), 64);
    assert!(header_proof.contains("\"branch\":[\""), "{header_proof}");

    let headers_proof = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":9,"method":"blockchain.block.headers","params":[0,5,10]}"#,
    );
    assert!(headers_proof.contains("\"count\":5"), "{headers_proof}");
    assert_eq!(text(&headers_proof, "hex").len(), 5 * 160);
    assert_eq!(text(&headers_proof, "root").len(), 64);

    let invalid_cp_range = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":90,"method":"blockchain.block.headers","params":[0,5,3]}"#,
    );
    assert!(
        invalid_cp_range.contains("\"code\":-32602"),
        "{invalid_cp_range}"
    );

    let excessive_cp_batch_items: Vec<String> = (0..=elo::electrum::BATCH_CHECKPOINT_REQUESTS_MAX)
        .map(|i| {
            format!(
                r#"{{"jsonrpc":"2.0","id":{i},"method":"blockchain.block.header","params":[0,10]}}"#
            )
        })
        .collect();
    let excessive_cp_batch = format!("[{}]", excessive_cp_batch_items.join(","));
    let excessive_cp_reply = electrum_call(&mut reader, &mut writer, &excessive_cp_batch);
    assert!(
        excessive_cp_reply.contains("\"code\":-32600"),
        "{excessive_cp_reply}"
    );

    let merkle = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"blockchain.transaction.get_merkle","params":["{coinbase_txid}",1]}}"#
        ),
    );
    assert!(
        merkle.contains("\"block_height\":1") && merkle.contains("\"pos\":0"),
        "{merkle}"
    );

    let id_pos = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":11,"method":"blockchain.transaction.id_from_pos","params":[1,0,true]}"#,
    );
    assert_eq!(text(&id_pos, "tx_hash"), coinbase_txid);

    let raw_tx = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":12,"method":"blockchain.transaction.get","params":["{coinbase_txid}",false]}}"#
        ),
    );
    assert!(!text(&raw_tx, "result").is_empty());

    let verbose_tx = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":13,"method":"blockchain.transaction.get","params":["{coinbase_txid}",true]}}"#
        ),
    );
    assert_eq!(text(&verbose_tx, "txid"), coinbase_txid);

    let sub_hdr = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":14,"method":"blockchain.headers.subscribe","params":[]}"#,
    );
    assert!(sub_hdr.contains("\"height\":101"), "{sub_hdr}");

    let sub_wt = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":15,"method":"blockchain.scripthash.subscribe","params":["{witness_true_sh}"]}}"#
        ),
    );
    let wt_status_before = text(&sub_wt, "result").to_owned();
    assert_eq!(wt_status_before.len(), 64);

    let sub_dest = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":16,"method":"blockchain.scripthash.subscribe","params":["{dest_sh}"]}}"#
        ),
    );
    assert!(sub_dest.contains("\"result\":null"), "{sub_dest}");

    let parent_hex =
        spend_witness_true_to_script(&coinbase_txid, 4_999_990_000, witness_true_script);
    let bcast_parent = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":17,"method":"blockchain.transaction.broadcast","params":["{parent_hex}"]}}"#
        ),
    );
    let parent_txid = text(&bcast_parent, "result").to_owned();
    assert_eq!(parent_txid.len(), 64);

    let notif1 = electrum_read_line(&mut reader);
    assert!(
        notif1.contains("\"method\":\"blockchain.scripthash.subscribe\"")
            && notif1.contains(&witness_true_sh)
            && !notif1.contains(&wt_status_before),
        "{notif1}"
    );

    let child_hex = spend_witness_true_to_script(&parent_txid, 4_999_980_000, ADDRESSES[1].1);
    let bcast_child = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":18,"method":"blockchain.transaction.broadcast","params":["{child_hex}"]}}"#
        ),
    );
    let child_txid = text(&bcast_child, "result").to_owned();
    assert_eq!(child_txid.len(), 64);

    let mut saw_wt = false;
    let mut saw_dest = false;
    for _ in 0..2 {
        let notif = electrum_read_line(&mut reader);
        assert!(
            notif.contains("\"method\":\"blockchain.scripthash.subscribe\""),
            "{notif}"
        );
        if notif.contains(&witness_true_sh) {
            saw_wt = true;
        }
        if notif.contains(&dest_sh) {
            saw_dest = true;
        }
    }
    assert!(saw_wt && saw_dest);

    let wt_bal_mempool = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":19,"method":"blockchain.scripthash.get_balance","params":["{witness_true_sh}"]}}"#
        ),
    );
    assert!(
        wt_bal_mempool.contains("\"confirmed\":5000000000,\"unconfirmed\":-5000000000"),
        "{wt_bal_mempool}"
    );

    let dest_mempool = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":20,"method":"blockchain.scripthash.get_mempool","params":["{dest_sh}"]}}"#
        ),
    );
    assert!(
        dest_mempool.contains(&format!(
            r#"{{"tx_hash":"{child_txid}","height":-1,"fee":10000}}"#
        )),
        "{dest_mempool}"
    );

    let hist = electrum_call(
        &mut reader,
        &mut writer,
        r#"{"jsonrpc":"2.0","id":21,"method":"mempool.get_fee_histogram","params":[]}"#,
    );
    assert!(!hist.contains("\"result\":[]"), "{hist}");

    let mempool_raw = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":22,"method":"blockchain.transaction.get","params":["{child_txid}",false]}}"#
        ),
    );
    assert_eq!(text(&mempool_raw, "result"), child_hex);

    let unsub1 = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":23,"method":"blockchain.scripthash.unsubscribe","params":["{witness_true_sh}"]}}"#
        ),
    );
    assert!(unsub1.contains("\"result\":true"), "{unsub1}");
    let unsub2 = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":24,"method":"blockchain.scripthash.unsubscribe","params":["{witness_true_sh}"]}}"#
        ),
    );
    assert!(unsub2.contains("\"result\":false"), "{unsub2}");

    let expected_dest_confirmed_status = {
        let payload = format!("{child_txid}:102:");
        let digest = bitcoin_hashes::sha256::Hash::hash(payload.as_bytes());
        let mut out = String::with_capacity(64);
        for byte in digest.as_byte_array() {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    };
    let _ = elo.result(
        "generateblock",
        &format!(r#"["{}",["{parent_hex}","{child_hex}"]]"#, ADDRESSES[0].0),
    );
    let mut saw_header_102 = false;
    let mut saw_dest_confirmed = false;
    let notif_deadline = std::time::Instant::now() + TIMEOUT;
    while !saw_header_102 || !saw_dest_confirmed {
        assert!(std::time::Instant::now() < notif_deadline);
        let msg = electrum_read_line(&mut reader);
        if msg.contains("\"method\":\"blockchain.headers.subscribe\"")
            && msg.contains("\"height\":102")
        {
            saw_header_102 = true;
        }
        if msg.contains("\"method\":\"blockchain.scripthash.subscribe\"")
            && msg.contains(&dest_sh)
            && msg.contains(&expected_dest_confirmed_status)
        {
            saw_dest_confirmed = true;
        }
    }

    let dest_bal = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":25,"method":"blockchain.scripthash.get_balance","params":["{dest_sh}"]}}"#
        ),
    );
    assert!(
        dest_bal.contains("\"confirmed\":4999980000,\"unconfirmed\":0"),
        "{dest_bal}"
    );

    elo.generate(1, ADDRESSES[2].0);
    let mut saw_header_103 = false;
    let tip_deadline = std::time::Instant::now() + TIMEOUT;
    while !saw_header_103 {
        assert!(std::time::Instant::now() < tip_deadline);
        let msg = electrum_read_line(&mut reader);
        if msg.contains("\"method\":\"blockchain.headers.subscribe\"")
            && msg.contains("\"height\":103")
        {
            saw_header_103 = true;
        }
    }

    drop(reader);
    drop(writer);
    elo.stop();
}

#[test]
fn assumeutxo_dumptxoutset_loadtxoutset_and_getchainstates_standalone() {
    let datadir_a = TempDir::new("assumeutxo-a");
    let node_a = Elo::start(&datadir_a, &[]);
    let hashes = node_a.generate(5, ADDRESSES[0].0);
    let tip = hashes.last().unwrap();

    let states = node_a.result("getchainstates", "[]");
    assert!(states.contains("\"headers\":5"), "{states}");
    assert!(states.contains("\"blocks\":5"), "{states}");
    assert!(
        states.contains(&format!("\"bestblockhash\":\"{tip}\"")),
        "{states}"
    );
    assert!(states.contains("\"validated\":true"), "{states}");

    let snapshot_path = datadir_a.0.join("utxo.dat");
    let snapshot_str = snapshot_path.to_str().unwrap();
    let dumped = node_a.result("dumptxoutset", &format!(r#"["{snapshot_str}","latest"]"#));
    assert!(dumped.contains("\"coins_written\":5"), "{dumped}");
    assert!(dumped.contains("\"base_height\":5"), "{dumped}");
    assert!(
        dumped.contains(&format!("\"base_hash\":\"{tip}\"")),
        "{dumped}"
    );
    assert!(dumped.contains("\"nchaintx\":6"), "{dumped}");
    assert!(snapshot_path.exists());

    let overwrite = node_a.call("dumptxoutset", &format!(r#"["{snapshot_str}"]"#));
    assert!(overwrite.contains("\"code\":-8"), "{overwrite}");

    let batch = node_a.post(&format!(
        r#"[{{"jsonrpc":"2.0","id":1,"method":"dumptxoutset","params":["{snapshot_str}.2"]}},{{"jsonrpc":"2.0","id":2,"method":"loadtxoutset","params":["{snapshot_str}"]}}]"#
    ));
    assert!(batch.contains("\"code\":-32600"), "{batch}");

    let datadir_b = TempDir::new("assumeutxo-b");
    let node_b = Elo::start(&datadir_b, &[]);
    let unknown_load = node_b.call("loadtxoutset", &format!(r#"["{snapshot_str}"]"#));
    assert!(unknown_load.contains("\"code\":-8"), "{unknown_load}");
    let states_b = node_b.result("getchainstates", "[]");
    assert!(states_b.contains("\"blocks\":0"), "{states_b}");
    assert!(states_b.contains("\"validated\":true"), "{states_b}");
    node_b.stop();

    node_a.stop();
    let mut node_a_reopened = Elo::start(&datadir_a, &[]);
    node_a_reopened.process.kill().unwrap();
    let _ = node_a_reopened.process.wait();
    let node_a_restarted = Elo::start(&datadir_a, &[]);
    let restarted_states = node_a_restarted.result("getchainstates", "[]");
    assert!(
        restarted_states.contains("\"headers\":5"),
        "{restarted_states}"
    );
    assert!(
        restarted_states.contains("\"blocks\":5"),
        "{restarted_states}"
    );
    assert!(
        restarted_states.contains(&format!("\"bestblockhash\":\"{tip}\"")),
        "{restarted_states}"
    );
    node_a_restarted.stop();
}

#[test]
fn electrum_broadcast_package_accepts_1p1c_cpfp() {
    let datadir = TempDir::new("electrum-package");
    let mut process = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&datadir.0)
        .args([
            "--txindex",
            "--electrumindex",
            "--rpc",
            "127.0.0.1:0",
            "--electrum",
            "127.0.0.1:0",
            "regtest",
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = std::io::BufReader::new(process.stdout.take().unwrap());
    let (rpc_tx, rpc_rx) = std::sync::mpsc::channel();
    let (electrum_tx, electrum_rx) = std::sync::mpsc::channel();
    let (log_tx, log) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = Vec::new();
        for line in stdout.lines().map_while(Result::ok) {
            if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
                let _ = rpc_tx.send(String::from(rest.split(' ').next().unwrap()));
            }
            if let Some(rest) = line.strip_prefix("level=info event=electrum address=") {
                let _ = electrum_tx.send(String::from(rest.split(' ').next().unwrap()));
            }
            lines.push(line);
        }
        let _ = log_tx.send(lines);
    });
    let elo = Elo {
        process,
        address: rpc_rx.recv_timeout(TIMEOUT).unwrap().parse().unwrap(),
        metrics: None,
        p2p: None,
        cookie: datadir.0.join("regtest").join(".cookie"),
        log,
    };
    let electrum_addr: std::net::SocketAddr =
        electrum_rx.recv_timeout(TIMEOUT).unwrap().parse().unwrap();

    let first_block = elo.generate(1, WITNESS_TRUE).remove(0);
    elo.generate(100, ADDRESSES[0].0);
    let coinbase_txid = elo.transaction_id(&first_block, 0);

    let witness_true_script =
        "00204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc33260";
    let parent_hex =
        spend_witness_true_to_script(&coinbase_txid, 5_000_000_000, witness_true_script);
    let decoded_parent = elo.result("decoderawtransaction", &format!(r#"["{parent_hex}"]"#));
    let parent_txid = text(&decoded_parent, "txid").to_owned();
    let child_hex = spend_witness_true_to_script(&parent_txid, 4_999_980_000, ADDRESSES[1].1);
    let decoded_child = elo.result("decoderawtransaction", &format!(r#"["{child_hex}"]"#));
    let child_txid = text(&decoded_child, "txid").to_owned();

    let stream = std::net::TcpStream::connect(electrum_addr).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = std::io::BufReader::new(stream);

    let solo_parent = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"blockchain.transaction.broadcast","params":["{parent_hex}"]}}"#
        ),
    );
    assert!(solo_parent.contains("\"error\":"), "{solo_parent}");

    let compact = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"blockchain.transaction.broadcast_package","params":[["{parent_hex}","{child_hex}"]]}}"#
        ),
    );
    assert!(
        compact.contains(r#""result":{"success":true}"#) && !compact.contains("\"errors\""),
        "{compact}"
    );

    let parent_raw = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"blockchain.transaction.get","params":["{parent_txid}",false]}}"#
        ),
    );
    assert_eq!(text(&parent_raw, "result"), parent_hex);

    let child_raw = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"blockchain.transaction.get","params":["{child_txid}",false]}}"#
        ),
    );
    assert_eq!(text(&child_raw, "result"), child_hex);

    let verbose = electrum_call(
        &mut reader,
        &mut writer,
        &format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"blockchain.transaction.broadcast_package","params":[["{parent_hex}","{child_hex}"],true]}}"#
        ),
    );
    assert!(
        verbose.contains(r#""package_msg":"success""#)
            && verbose.contains(r#""tx-results":"#)
            && verbose.contains(&parent_txid)
            && verbose.contains(&child_txid),
        "{verbose}"
    );

    drop(reader);
    drop(writer);
    elo.stop();
}

#[test]
fn utreexobridge_off_creates_no_file_and_on_survives_reorg_restart_and_sigkill() {
    let datadir = TempDir::new("utreexobridge");
    let utreexo_grid_path = datadir.0.join("regtest").join("utreexo_grid");
    let uproof_meta_path = datadir.0.join("regtest").join("uproof_meta");
    let uproofs_dir_path = datadir.0.join("regtest").join("uproofs");

    let elo_off = Elo::start(&datadir, &[]);
    assert!(!utreexo_grid_path.exists());
    assert!(!uproof_meta_path.exists());
    assert!(!uproofs_dir_path.exists());
    let off_roots = elo_off.call("getutreexoroots", "[]");
    assert!(off_roots.contains("\"code\":-1"), "{off_roots}");

    let hashes = elo_off.generate(120, ADDRESSES[0].0);
    let block_hexes: Vec<String> = hashes.iter().map(|h| elo_off.block_hex(h)).collect();
    assert!(!utreexo_grid_path.exists());
    assert!(!uproof_meta_path.exists());
    assert!(!uproofs_dir_path.exists());
    elo_off.stop();
    assert!(!utreexo_grid_path.exists());
    assert!(!uproof_meta_path.exists());
    assert!(!uproofs_dir_path.exists());

    let mut elo_kill = Elo::start(&datadir, &["--utreexobridge"]);
    let kill_deadline = std::time::Instant::now() + TIMEOUT;
    while !utreexo_grid_path.exists() {
        assert!(std::time::Instant::now() < kill_deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    elo_kill.process.kill().unwrap();
    let _ = elo_kill.process.wait();

    let elo_on = Elo::start(&datadir, &["--utreexobridge"]);
    let wait_for_bridge_height = |node: &Elo, target: u32| -> String {
        let deadline = std::time::Instant::now() + TIMEOUT;
        loop {
            let reply = node.result("getutreexoroots", "[]");
            if reply.contains(&format!("\"height\":{target},")) {
                return reply;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "bridge did not reach height {target}; last reply: {reply}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };

    let roots_120 = wait_for_bridge_height(&elo_on, 120);
    assert!(
        roots_120.contains(&format!("\"blockhash\":\"{}\"", hashes[119])),
        "{roots_120}"
    );
    assert!(roots_120.contains("\"num_leaves\":120"), "{roots_120}");

    let hist_100 = elo_on.result("getutreexoroots", "[100]");
    assert!(
        hist_100.contains("\"height\":100")
            && hist_100.contains(&format!("\"blockhash\":\"{}\"", hashes[99]))
            && hist_100.contains("\"num_leaves\":100"),
        "{hist_100}"
    );

    let above_tip = elo_on.call("getutreexoroots", "[121]");
    assert!(above_tip.contains("\"code\":-8"), "{above_tip}");

    let fork_datadir = TempDir::new("utreexobridge-fork");
    let fork_node = Elo::start(&fork_datadir, &[]);
    for hex in &block_hexes[..118] {
        assert!(
            fork_node
                .result("submitblock", &format!(r#"["{hex}"]"#))
                .contains("\"result\":null")
        );
    }
    let fork_new_hashes = fork_node.generate(3, ADDRESSES[1].0);
    let fork_new_hexes: Vec<String> = fork_new_hashes
        .iter()
        .map(|h| fork_node.block_hex(h))
        .collect();
    fork_node.stop();

    for hex in &fork_new_hexes {
        let _ = elo_on.result("submitblock", &format!(r#"["{hex}"]"#));
    }
    let reorged_roots = wait_for_bridge_height(&elo_on, 121);
    assert!(
        reorged_roots.contains(&format!("\"blockhash\":\"{}\"", fork_new_hashes[2])),
        "{reorged_roots}"
    );

    let mut metrics_stream = std::net::TcpStream::connect(elo_on.metrics.unwrap()).unwrap();
    metrics_stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    use std::io::{Read, Write};
    metrics_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut metrics_body = String::new();
    metrics_stream.read_to_string(&mut metrics_body).unwrap();
    assert!(
        metrics_body.contains("elo_utreexo_bridge_enabled 1\n")
            && metrics_body.contains("elo_utreexo_bridge_height 121\n")
            && metrics_body.contains("elo_utreexo_bridge_leaves 121\n")
            && metrics_body.contains("elo_utreexo_bridge_blocks_per_second ")
            && metrics_body.contains("elo_utreexo_bridge_grid_blocks ")
            && metrics_body.contains("elo_utreexo_bridge_proof_height 121\n")
            && metrics_body.contains("elo_utreexo_bridge_proof_first_height 1\n")
            && metrics_body.contains("elo_utreexo_bridge_proof_bytes "),
        "{metrics_body}"
    );
    let proof_bytes_line = metrics_body
        .lines()
        .find(|line| line.starts_with("elo_utreexo_bridge_proof_bytes "))
        .unwrap();
    let proof_bytes: u64 = proof_bytes_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(proof_bytes > 0, "{metrics_body}");
    assert!(uproofs_dir_path.is_dir());
    assert!(uproof_meta_path.is_file());

    let log = elo_on.stop();
    assert!(
        log.iter().any(|line| {
            line.contains("event=utreexo_bridge ")
                && line.contains("height=121")
                && line.contains("blocks_per_sec=")
                && line.contains("grid_blocks=")
        }),
        "{log:?}"
    );

    let fresh_datadir = TempDir::new("utreexobridge-fresh");
    let fresh = Elo::start(&fresh_datadir, &["--utreexobridge"]);
    for hex in block_hexes[..118].iter().chain(&fork_new_hexes) {
        assert!(
            fresh
                .result("submitblock", &format!(r#"["{hex}"]"#))
                .contains("\"result\":null")
        );
    }
    let fresh_roots = wait_for_bridge_height(&fresh, 121);
    assert_eq!(reorged_roots, fresh_roots);
    fresh.stop();
}

#[test]
fn utreexoproofsfrom_reports_metrics_and_refuses_lowering() {
    let datadir = TempDir::new("utreexoproofsfrom");
    let elo = Elo::start(&datadir, &["--utreexobridge", "--utreexoproofsfrom", "5"]);
    let _hashes = elo.generate(10, ADDRESSES[0].0);

    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let reply = elo.result("getutreexoroots", "[]");
        if reply.contains("\"height\":10,") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bridge did not reach height 10; last reply: {reply}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let mut metrics_stream = std::net::TcpStream::connect(elo.metrics.unwrap()).unwrap();
    metrics_stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    use std::io::{Read, Write};
    metrics_stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut metrics_body = String::new();
    metrics_stream.read_to_string(&mut metrics_body).unwrap();
    assert!(
        metrics_body.contains("elo_utreexo_bridge_proof_height 10\n")
            && metrics_body.contains("elo_utreexo_bridge_proof_first_height 5\n")
            && metrics_body.contains("elo_utreexo_bridge_proof_bytes "),
        "{metrics_body}"
    );
    let proof_bytes: u64 = metrics_body
        .lines()
        .find(|line| line.starts_with("elo_utreexo_bridge_proof_bytes "))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(proof_bytes > 0);
    elo.stop();

    let lowered = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args([
            "--no-conf",
            "--datadir",
            datadir.0.to_str().unwrap(),
            "--rpc",
            "127.0.0.1:0",
            "--utreexobridge",
            "--utreexoproofsfrom",
            "4",
            "regtest",
        ])
        .output()
        .unwrap();
    assert!(!lowered.status.success());
    let lowered_out = format!(
        "{}{}",
        String::from_utf8_lossy(&lowered.stdout),
        String::from_utf8_lossy(&lowered.stderr)
    );
    assert!(
        lowered_out.contains("--utreexoproofsfrom"),
        "expected clear refusal message, got: {lowered_out}"
    );

    let default_zero = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args([
            "--no-conf",
            "--datadir",
            datadir.0.to_str().unwrap(),
            "--rpc",
            "127.0.0.1:0",
            "--utreexobridge",
            "regtest",
        ])
        .output()
        .unwrap();
    assert!(!default_zero.status.success());
    let zero_out = format!(
        "{}{}",
        String::from_utf8_lossy(&default_zero.stdout),
        String::from_utf8_lossy(&default_zero.stderr)
    );
    assert!(
        zero_out.contains("--utreexoproofsfrom"),
        "expected clear refusal message, got: {zero_out}"
    );

    let restarted = Elo::start(&datadir, &["--utreexobridge", "--utreexoproofsfrom", "5"]);
    let roots = restarted.result("getutreexoroots", "[]");
    assert!(roots.contains("\"height\":10,"), "{roots}");
    restarted.stop();
}

mod utreexo_p2p {
    use bitcoin_hashes::{sha256, sha256d};
    use std::io::{Read, Write};

    pub const REGTEST_MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];
    pub const SERVICE_UTREEXO: u64 = 1 << 12;
    pub const SERVICE_UTREEXO_ARCHIVE: u64 = 1 << 13;
    pub const INV_TYPE_BLOCK: u32 = 2;
    pub const INV_TYPE_WITNESS_BLOCK: u32 = 0x4000_0002;
    pub const INV_TYPE_UTREEXO_BLOCK: u32 = 0x0100_0002;
    pub const V1_PAYLOAD_MAX: usize = 4_000_000;

    const UTREEXO_TAG_V1: [u8; 64] = [
        0x5b, 0x83, 0x2d, 0xb8, 0xca, 0x26, 0xc2, 0x5b, 0xe1, 0xc5, 0x42, 0xd6, 0xcc, 0xed, 0xdd,
        0xa8, 0xc1, 0x45, 0x61, 0x5c, 0xff, 0x5c, 0x35, 0x72, 0x7f, 0xb3, 0x46, 0x26, 0x10, 0x80,
        0x7e, 0x20, 0xae, 0x53, 0x4d, 0xc3, 0xf6, 0x42, 0x99, 0x19, 0x99, 0x31, 0x77, 0x2e, 0x03,
        0x78, 0x7d, 0x18, 0x15, 0x6e, 0xb3, 0x15, 0x1e, 0x0e, 0xd1, 0xb3, 0x09, 0x8b, 0xdc, 0x84,
        0x45, 0x86, 0x18, 0x85,
    ];

    const V2_SHORT_IDS: [&str; 30] = [
        "addr",
        "block",
        "blocktxn",
        "cmpctblock",
        "feefilter",
        "filteradd",
        "filterclear",
        "filterload",
        "getblocks",
        "getblocktxn",
        "getdata",
        "getheaders",
        "headers",
        "inv",
        "mempool",
        "merkleblock",
        "notfound",
        "ping",
        "pong",
        "sendcmpct",
        "tx",
        "getcfilters",
        "cfilter",
        "getcfheaders",
        "cfheaders",
        "getcfcheckpt",
        "cfcheckpt",
        "addrv2",
        "uproof",
        "getuproof",
    ];

    pub fn write_compact_size(out: &mut Vec<u8>, value: usize) {
        if value < 0xfd {
            out.push(value as u8);
        } else if value <= u16::MAX as usize {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        } else if value <= u32::MAX as usize {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        } else {
            out.push(0xff);
            out.extend_from_slice(&(value as u64).to_le_bytes());
        }
    }

    pub fn read_compact_u64(input: &mut &[u8]) -> u64 {
        let first = input[0];
        *input = &input[1..];
        match first {
            0..=0xfc => u64::from(first),
            0xfd => {
                let bytes: [u8; 2] = input[..2].try_into().unwrap();
                *input = &input[2..];
                u64::from(u16::from_le_bytes(bytes))
            }
            0xfe => {
                let bytes: [u8; 4] = input[..4].try_into().unwrap();
                *input = &input[4..];
                u64::from(u32::from_le_bytes(bytes))
            }
            0xff => {
                let bytes: [u8; 8] = input[..8].try_into().unwrap();
                *input = &input[8..];
                u64::from_le_bytes(bytes)
            }
        }
    }

    pub fn read_compact_size(input: &mut &[u8]) -> usize {
        usize::try_from(read_compact_u64(input)).unwrap()
    }

    pub fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            use std::fmt::Write as _;
            write!(&mut out, "{byte:02x}").unwrap();
        }
        out
    }

    pub fn hash_from_display_hex(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let s = std::str::from_utf8(chunk).unwrap();
            out[31 - i] = u8::from_str_radix(s, 16).unwrap();
        }
        out
    }

    pub fn large_op_true_script() -> Vec<u8> {
        let mut script = Vec::with_capacity(19 * 524 + 1);
        for _ in 0..19 {
            script.push(0x4d);
            script.extend_from_slice(&520u16.to_le_bytes());
            script.extend_from_slice(&[0xaa; 520]);
            script.push(0x75);
        }
        script.push(0x51);
        assert_eq!(script.len(), 9_957);
        script
    }

    pub fn build_fanout_tx(
        coinbase_txid_display: &str,
        outputs_count: usize,
        script: &[u8],
    ) -> String {
        let mut tx = Vec::new();
        tx.extend_from_slice(&2i32.to_le_bytes());
        tx.extend_from_slice(&[0x00, 0x01]);
        write_compact_size(&mut tx, 1);
        tx.extend_from_slice(&hash_from_display_hex(coinbase_txid_display));
        tx.extend_from_slice(&0u32.to_le_bytes());
        write_compact_size(&mut tx, 0);
        tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        write_compact_size(&mut tx, outputs_count);
        for _ in 0..outputs_count {
            tx.extend_from_slice(&50_000i64.to_le_bytes());
            write_compact_size(&mut tx, script.len());
            tx.extend_from_slice(script);
        }
        write_compact_size(&mut tx, 1);
        write_compact_size(&mut tx, 1);
        tx.push(0x51);
        tx.extend_from_slice(&0u32.to_le_bytes());
        hex_encode(&tx)
    }

    pub fn build_spend_many_tx(outpoints: &[([u8; 32], u32)], total_value: i64) -> String {
        let mut tx = Vec::new();
        tx.extend_from_slice(&2i32.to_le_bytes());
        write_compact_size(&mut tx, outpoints.len());
        for (txid, vout) in outpoints {
            tx.extend_from_slice(txid);
            tx.extend_from_slice(&vout.to_le_bytes());
            write_compact_size(&mut tx, 0);
            tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        }
        write_compact_size(&mut tx, 1);
        tx.extend_from_slice(&total_value.to_le_bytes());
        write_compact_size(&mut tx, 1);
        tx.push(0x51);
        tx.extend_from_slice(&0u32.to_le_bytes());
        hex_encode(&tx)
    }

    pub fn encode_version_payload(nonce: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(100);
        out.extend_from_slice(&70016i32.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        out.extend_from_slice(&[0u8; 26]);
        out.extend_from_slice(&[0u8; 26]);
        out.extend_from_slice(&nonce.to_le_bytes());
        write_compact_size(&mut out, 8);
        out.extend_from_slice(b"/csn:01/");
        out.extend_from_slice(&0i32.to_le_bytes());
        out.push(0);
        out
    }

    pub fn encode_getheaders(locator: &[[u8; 32]]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&70016i32.to_le_bytes());
        write_compact_size(&mut out, locator.len());
        for hash in locator {
            out.extend_from_slice(hash);
        }
        out.extend_from_slice(&[0u8; 32]);
        out
    }

    pub fn encode_getdata_block(hash: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(37);
        write_compact_size(&mut out, 1);
        out.extend_from_slice(&INV_TYPE_WITNESS_BLOCK.to_le_bytes());
        out.extend_from_slice(hash);
        out
    }

    pub fn encode_getuproof(
        block_hash: &[u8; 32],
        mask: u8,
        proof_bitmap: &[u8],
        leaf_bitmap: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(block_hash);
        out.push(mask);
        write_compact_size(&mut out, proof_bitmap.len());
        out.extend_from_slice(proof_bitmap);
        write_compact_size(&mut out, leaf_bitmap.len());
        out.extend_from_slice(leaf_bitmap);
        out
    }

    pub fn bitmap_from_range(start: usize, end: usize) -> Vec<u8> {
        let mut bm = vec![0u8; end.div_ceil(8)];
        for idx in start..end {
            bm[idx / 8] |= 1u8 << (idx % 8);
        }
        bm
    }

    pub enum PeerConn {
        V1(std::net::TcpStream),
        V2 {
            stream: std::net::TcpStream,
            cipher: Box<elo::bip324::Bip324Cipher>,
            buf: Vec<u8>,
        },
    }

    impl PeerConn {
        pub fn connect_v1(addr: std::net::SocketAddr, timeout: std::time::Duration) -> Self {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            stream.set_nodelay(true).unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            stream.set_write_timeout(Some(timeout)).unwrap();
            PeerConn::V1(stream)
        }

        pub fn connect_v2(
            addr: std::net::SocketAddr,
            seed: u8,
            timeout: std::time::Duration,
        ) -> Self {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream.set_nodelay(true).unwrap();
            stream.set_read_timeout(Some(timeout)).unwrap();
            stream.set_write_timeout(Some(timeout)).unwrap();

            let mut sk_bytes = [seed; elo::bip324::KEY_LEN];
            sk_bytes[0] = (seed & 0x7f) | 1;
            let sk = secp256k1::SecretKey::from_secret_bytes(sk_bytes).unwrap();
            let kp = elo::bip324::KeyPair::new(sk, [seed.wrapping_add(1); elo::bip324::KEY_LEN]);
            stream.write_all(&kp.pubkey()).unwrap();
            stream.flush().unwrap();

            let mut resp_pub = [0u8; elo::bip324::ELLSWIFT_PUBKEY_LEN];
            stream.read_exact(&mut resp_pub).unwrap();

            let mut cipher = kp.derive_cipher(
                &resp_pub,
                elo::chainparams::Network::Regtest,
                elo::bip324::Role::Initiator,
            );

            let mut init_reply =
                vec![0u8; elo::bip324::GARBAGE_TERMINATOR_LEN + elo::bip324::PACKET_EXPANSION];
            init_reply[..elo::bip324::GARBAGE_TERMINATOR_LEN]
                .copy_from_slice(cipher.send_garbage_terminator());
            cipher
                .encrypt(
                    &[],
                    &[],
                    elo::bip324::PacketKind::Genuine,
                    &mut init_reply[elo::bip324::GARBAGE_TERMINATOR_LEN..],
                )
                .unwrap();
            stream.write_all(&init_reply).unwrap();
            stream.flush().unwrap();

            let term = *cipher.recv_garbage_terminator();
            let mut garbage = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                stream.read_exact(&mut byte).unwrap();
                garbage.push(byte[0]);
                if garbage.len() >= term.len() && garbage[garbage.len() - term.len()..] == term {
                    garbage.truncate(garbage.len() - term.len());
                    break;
                }
                assert!(garbage.len() <= 4095 + term.len());
            }

            let mut first = true;
            loop {
                let mut len_enc = [0u8; elo::bip324::LENGTH_LEN];
                stream.read_exact(&mut len_enc).unwrap();
                let contents_len = cipher.decrypt_length(&len_enc);
                let mut ct =
                    vec![0u8; contents_len + elo::bip324::HEADER_LEN + elo::bip324::TAG_LEN];
                stream.read_exact(&mut ct).unwrap();
                let mut plain = vec![0u8; contents_len];
                let aad = if first {
                    first = false;
                    garbage.as_slice()
                } else {
                    &[]
                };
                let kind = cipher.decrypt(&ct, aad, &mut plain).unwrap();
                if kind == elo::bip324::PacketKind::Genuine {
                    break;
                }
            }

            PeerConn::V2 {
                stream,
                cipher: Box::new(cipher),
                buf: Vec::new(),
            }
        }

        pub fn send(&mut self, command: &str, payload: &[u8]) {
            match self {
                PeerConn::V1(stream) => {
                    let mut frame = Vec::with_capacity(24 + payload.len());
                    let mut header = [0u8; 24];
                    header[..4].copy_from_slice(&REGTEST_MAGIC);
                    header[4..4 + command.len()].copy_from_slice(command.as_bytes());
                    header[16..20]
                        .copy_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
                    let checksum = sha256d::Hash::hash(payload);
                    header[20..24].copy_from_slice(&checksum.as_byte_array()[..4]);
                    frame.extend_from_slice(&header);
                    frame.extend_from_slice(payload);
                    stream.write_all(&frame).unwrap();
                    stream.flush().unwrap();
                }
                PeerConn::V2 { stream, cipher, .. } => {
                    let contents = if let Some(idx) =
                        V2_SHORT_IDS.iter().position(|&known| known == command)
                    {
                        let mut c = Vec::with_capacity(1 + payload.len());
                        c.push(u8::try_from(idx + 1).unwrap());
                        c.extend_from_slice(payload);
                        c
                    } else {
                        let mut c = Vec::with_capacity(13 + payload.len());
                        c.push(0);
                        let mut cmd_bytes = [0u8; 12];
                        cmd_bytes[..command.len()].copy_from_slice(command.as_bytes());
                        c.extend_from_slice(&cmd_bytes);
                        c.extend_from_slice(payload);
                        c
                    };
                    let mut pkt = vec![0u8; contents.len() + elo::bip324::PACKET_EXPANSION];
                    cipher
                        .encrypt(&contents, &[], elo::bip324::PacketKind::Genuine, &mut pkt)
                        .unwrap();
                    stream.write_all(&pkt).unwrap();
                    stream.flush().unwrap();
                }
            }
        }

        pub fn recv(&mut self) -> Result<(String, Vec<u8>), std::io::Error> {
            match self {
                PeerConn::V1(stream) => {
                    let mut header = [0u8; 24];
                    stream.read_exact(&mut header)?;
                    assert_eq!(&header[..4], &REGTEST_MAGIC);
                    let end = header[4..16].iter().position(|&b| b == 0).unwrap_or(12);
                    let cmd = std::str::from_utf8(&header[4..4 + end]).unwrap().to_owned();
                    let len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
                    let mut payload = vec![0u8; len];
                    stream.read_exact(&mut payload)?;
                    let checksum = sha256d::Hash::hash(&payload);
                    assert_eq!(&checksum.as_byte_array()[..4], &header[20..24]);
                    Ok((cmd, payload))
                }
                PeerConn::V2 {
                    stream,
                    cipher,
                    buf,
                } => loop {
                    let mut len_enc = [0u8; elo::bip324::LENGTH_LEN];
                    stream.read_exact(&mut len_enc)?;
                    let contents_len = cipher.decrypt_length(&len_enc);
                    buf.resize(
                        contents_len + elo::bip324::HEADER_LEN + elo::bip324::TAG_LEN,
                        0,
                    );
                    stream.read_exact(buf)?;
                    let mut plain = vec![0u8; contents_len];
                    let kind = cipher.decrypt(buf, &[], &mut plain).unwrap();
                    if kind == elo::bip324::PacketKind::Decoy {
                        continue;
                    }
                    let first = plain[0];
                    if first == 0 {
                        let raw = &plain[1..13];
                        let end = raw.iter().position(|&b| b == 0).unwrap_or(12);
                        let cmd = std::str::from_utf8(&raw[..end]).unwrap().to_owned();
                        return Ok((cmd, plain[13..].to_vec()));
                    }
                    let cmd = V2_SHORT_IDS[usize::from(first - 1)].to_owned();
                    return Ok((cmd, plain[1..].to_vec()));
                },
            }
        }

        pub fn handshake(&mut self, nonce: u64) -> u64 {
            self.send("version", &encode_version_payload(nonce));
            let mut peer_services = None;
            let mut got_verack = false;
            while peer_services.is_none() || !got_verack {
                let (cmd, payload) = self.recv().unwrap();
                if cmd == "version" {
                    peer_services = Some(u64::from_le_bytes(payload[4..12].try_into().unwrap()));
                } else if cmd == "verack" {
                    got_verack = true;
                }
            }
            self.send("verack", &[]);
            peer_services.unwrap()
        }

        pub fn handshake_strict_relay_false(&mut self, nonce: u64) -> u64 {
            self.send("version", &encode_version_payload(nonce));
            let (first_cmd, first_payload) = self.recv().unwrap();
            assert_eq!(first_cmd, "version", "expected version first");
            let peer_services = u64::from_le_bytes(first_payload[4..12].try_into().unwrap());
            let mut saw_wtxidrelay = false;
            let mut saw_sendaddrv2 = false;
            let mut saw_verack = false;
            for _ in 0..3 {
                let (cmd, payload) = self.recv().unwrap();
                match cmd.as_str() {
                    "wtxidrelay" => {
                        assert!(payload.is_empty());
                        assert!(!saw_wtxidrelay, "duplicate wtxidrelay before verack");
                        saw_wtxidrelay = true;
                    }
                    "sendaddrv2" => {
                        assert!(payload.is_empty());
                        assert!(!saw_sendaddrv2, "duplicate sendaddrv2 before verack");
                        saw_sendaddrv2 = true;
                    }
                    "verack" => {
                        assert!(payload.is_empty());
                        saw_verack = true;
                        break;
                    }
                    other => panic!("unexpected pre-verack message for relay=false peer: {other}"),
                }
            }
            assert!(saw_wtxidrelay, "expected wtxidrelay before verack");
            assert!(saw_sendaddrv2, "expected sendaddrv2 before verack");
            assert!(
                saw_verack,
                "expected verack within 3 messages after version"
            );
            self.send("verack", &[]);
            peer_services
        }
    }

    pub struct ParsedInput {
        pub prev_txid: [u8; 32],
        pub vout: u32,
        pub witness: Vec<Vec<u8>>,
    }

    pub struct ParsedTx {
        pub txid: [u8; 32],
        pub inputs: Vec<ParsedInput>,
        pub outputs: Vec<(i64, Vec<u8>)>,
    }

    pub struct ParsedBlock {
        pub hash: [u8; 32],
        pub txs: Vec<ParsedTx>,
    }

    pub fn parse_block(raw: &[u8]) -> ParsedBlock {
        let header = &raw[..80];
        let hash = *sha256d::Hash::hash(header).as_byte_array();
        let mut cur = &raw[80..];
        let tx_count = read_compact_size(&mut cur);
        let mut txs = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            let mut stripped = Vec::new();
            stripped.extend_from_slice(&cur[..4]);
            cur = &cur[4..];
            let has_witness = cur[0] == 0x00 && cur[1] == 0x01;
            if has_witness {
                cur = &cur[2..];
            }
            let in_count = read_compact_size(&mut cur);
            write_compact_size(&mut stripped, in_count);
            let mut inputs = Vec::with_capacity(in_count);
            for _ in 0..in_count {
                let prev_txid: [u8; 32] = cur[..32].try_into().unwrap();
                let vout = u32::from_le_bytes(cur[32..36].try_into().unwrap());
                stripped.extend_from_slice(&cur[..36]);
                cur = &cur[36..];
                let script_len = read_compact_size(&mut cur);
                let script_sig = cur[..script_len].to_vec();
                write_compact_size(&mut stripped, script_len);
                stripped.extend_from_slice(&script_sig);
                cur = &cur[script_len..];
                stripped.extend_from_slice(&cur[..4]);
                cur = &cur[4..];
                inputs.push(ParsedInput {
                    prev_txid,
                    vout,
                    witness: Vec::new(),
                });
            }
            let out_count = read_compact_size(&mut cur);
            write_compact_size(&mut stripped, out_count);
            let mut outputs = Vec::with_capacity(out_count);
            for _ in 0..out_count {
                let value = i64::from_le_bytes(cur[..8].try_into().unwrap());
                stripped.extend_from_slice(&cur[..8]);
                cur = &cur[8..];
                let script_len = read_compact_size(&mut cur);
                let spk = cur[..script_len].to_vec();
                write_compact_size(&mut stripped, script_len);
                stripped.extend_from_slice(&spk);
                cur = &cur[script_len..];
                outputs.push((value, spk));
            }
            if has_witness {
                for input in &mut inputs {
                    let item_count = read_compact_size(&mut cur);
                    for _ in 0..item_count {
                        let len = read_compact_size(&mut cur);
                        input.witness.push(cur[..len].to_vec());
                        cur = &cur[len..];
                    }
                }
            }
            stripped.extend_from_slice(&cur[..4]);
            cur = &cur[4..];
            let txid = *sha256d::Hash::hash(&stripped).as_byte_array();
            txs.push(ParsedTx {
                txid,
                inputs,
                outputs,
            });
        }
        assert!(cur.is_empty());
        ParsedBlock { hash, txs }
    }

    #[derive(Clone)]
    pub struct DecodedLeaf {
        pub header_code: u32,
        pub amount: i64,
        pub script_tag: u8,
        pub other_script: Vec<u8>,
    }

    pub struct DecodedUProof {
        pub block_hash: [u8; 32],
        pub proof_hashes: Vec<[u8; 32]>,
        pub targets: Vec<u64>,
        pub leaves: Vec<DecodedLeaf>,
    }

    pub fn decode_uproof(raw: &[u8]) -> DecodedUProof {
        let mut cur = raw;
        let block_hash: [u8; 32] = cur[..32].try_into().unwrap();
        cur = &cur[32..];
        let hash_count = read_compact_size(&mut cur);
        let mut proof_hashes = Vec::with_capacity(hash_count);
        for _ in 0..hash_count {
            proof_hashes.push(cur[..32].try_into().unwrap());
            cur = &cur[32..];
        }
        let target_count = read_compact_size(&mut cur);
        let mut targets = Vec::with_capacity(target_count);
        for _ in 0..target_count {
            targets.push(read_compact_u64(&mut cur));
        }
        let leaf_count = read_compact_size(&mut cur);
        let mut leaves = Vec::with_capacity(leaf_count);
        for _ in 0..leaf_count {
            let header_code = u32::from_le_bytes(cur[..4].try_into().unwrap());
            let amount = i64::from_le_bytes(cur[4..12].try_into().unwrap());
            let script_tag = cur[12];
            cur = &cur[13..];
            let other_script = if script_tag == 0x00 {
                let len = read_compact_size(&mut cur);
                let bytes = cur[..len].to_vec();
                cur = &cur[len..];
                bytes
            } else {
                Vec::new()
            };
            leaves.push(DecodedLeaf {
                header_code,
                amount,
                script_tag,
                other_script,
            });
        }
        assert!(cur.is_empty());
        DecodedUProof {
            block_hash,
            proof_hashes,
            targets,
            leaves,
        }
    }

    pub fn utreexo_leaf_hash(
        block_hash: &[u8; 32],
        txid: &[u8; 32],
        vout: u32,
        header_code: u32,
        amount: i64,
        script_pubkey: &[u8],
    ) -> [u8; 32] {
        let mut pre = Vec::with_capacity(208 + 5 + script_pubkey.len());
        pre.extend_from_slice(&UTREEXO_TAG_V1);
        pre.extend_from_slice(&UTREEXO_TAG_V1);
        pre.extend_from_slice(block_hash);
        pre.extend_from_slice(txid);
        pre.extend_from_slice(&vout.to_le_bytes());
        pre.extend_from_slice(&header_code.to_le_bytes());
        pre.extend_from_slice(&amount.to_le_bytes());
        write_compact_size(&mut pre, script_pubkey.len());
        pre.extend_from_slice(script_pubkey);
        elo::utreexo::sha512_256(&pre)
    }

    fn is_spendable(script: &[u8]) -> bool {
        script.first() != Some(&0x6a) && script.len() <= 10_000
    }

    fn reconstruct_script(leaf: &DecodedLeaf, witness: &[Vec<u8>]) -> Vec<u8> {
        match leaf.script_tag {
            0x04 => {
                let witness_script = witness.last().expect("p2wsh witness script");
                let digest = sha256::Hash::hash(witness_script);
                let mut spk = Vec::with_capacity(34);
                spk.push(0x00);
                spk.push(0x20);
                spk.extend_from_slice(digest.as_byte_array());
                spk
            }
            0x00 => leaf.other_script.clone(),
            other => panic!("unexpected compact script tag {other:#x} in test block"),
        }
    }

    pub fn verify_and_apply_block(
        stump: &mut elo::utreexo::Stump,
        header_hashes: &[[u8; 32]],
        height: u32,
        block: &ParsedBlock,
        proof: &DecodedUProof,
    ) {
        assert_eq!(proof.block_hash, block.hash);
        assert_eq!(proof.targets.len(), proof.leaves.len());

        let mut intra_block: std::collections::HashSet<([u8; 32], u32)> =
            std::collections::HashSet::new();
        for tx in &block.txs {
            for (vout, _) in tx.outputs.iter().enumerate() {
                intra_block.insert((tx.txid, u32::try_from(vout).unwrap()));
            }
        }
        let mut spent_intra: std::collections::HashSet<([u8; 32], u32)> =
            std::collections::HashSet::new();
        let mut spent_hashes = Vec::new();
        let mut leaf_idx = 0usize;
        for tx in block.txs.iter().skip(1) {
            for input in &tx.inputs {
                if intra_block.contains(&(input.prev_txid, input.vout)) {
                    spent_intra.insert((input.prev_txid, input.vout));
                    continue;
                }
                let leaf = &proof.leaves[leaf_idx];
                leaf_idx += 1;
                let created_height = usize::try_from(leaf.header_code >> 1).unwrap();
                let created_block_hash = &header_hashes[created_height];
                let spk = reconstruct_script(leaf, &input.witness);
                spent_hashes.push(utreexo_leaf_hash(
                    created_block_hash,
                    &input.prev_txid,
                    input.vout,
                    leaf.header_code,
                    leaf.amount,
                    &spk,
                ));
            }
        }
        assert_eq!(leaf_idx, proof.leaves.len());

        let mut pairs: Vec<(u64, [u8; 32])> =
            proof.targets.iter().copied().zip(spent_hashes).collect();
        pairs.sort_unstable_by_key(|&(target, _)| target);
        let sorted_targets: Vec<u64> = pairs.iter().map(|&(t, _)| t).collect();
        let sorted_hashes: Vec<[u8; 32]> = pairs.iter().map(|&(_, h)| h).collect();

        let mut adds = Vec::new();
        for (tx_idx, tx) in block.txs.iter().enumerate() {
            let is_coinbase = tx_idx == 0;
            let header_code = height * 2 + u32::from(is_coinbase);
            for (vout, (amount, spk)) in tx.outputs.iter().enumerate() {
                let vout_u32 = u32::try_from(vout).unwrap();
                if !is_spendable(spk) || spent_intra.contains(&(tx.txid, vout_u32)) {
                    continue;
                }
                adds.push(utreexo_leaf_hash(
                    &block.hash,
                    &tx.txid,
                    vout_u32,
                    header_code,
                    *amount,
                    spk,
                ));
            }
        }

        let uproof = elo::utreexo::Proof::new(sorted_targets, proof.proof_hashes.clone()).unwrap();
        stump.modify(&adds, &sorted_hashes, &uproof).unwrap();
    }

    pub fn stump_matches_rpc(stump: &elo::utreexo::Stump, rpc_reply: &str) {
        assert!(
            rpc_reply.contains(&format!("\"num_leaves\":{}", stump.num_leaves())),
            "num_leaves mismatch: stump={} rpc={rpc_reply}",
            stump.num_leaves()
        );
        let expected_roots: Vec<String> = stump
            .roots()
            .iter()
            .map(|r| match r {
                Some(bytes) => format!("\"{}\"", hex_encode(bytes)),
                None => format!("\"{}\"", "0".repeat(64)),
            })
            .collect();
        let expected_json = format!("\"roots\":[{}]", expected_roots.join(","));
        assert!(
            rpc_reply.contains(&expected_json),
            "roots mismatch:\nexpected: {expected_json}\nrpc: {rpc_reply}"
        );
    }

    pub fn fetch_headers(conn: &mut PeerConn, locator: &[[u8; 32]]) -> Vec<([u8; 32], [u8; 32])> {
        conn.send("getheaders", &encode_getheaders(locator));
        loop {
            let (cmd, payload) = conn.recv().unwrap();
            if cmd == "headers" {
                let mut cur = payload.as_slice();
                let count = read_compact_size(&mut cur);
                let mut out = Vec::with_capacity(count);
                for _ in 0..count {
                    let hdr = &cur[..80];
                    let hash = *sha256d::Hash::hash(hdr).as_byte_array();
                    let prev: [u8; 32] = hdr[4..36].try_into().unwrap();
                    cur = &cur[80..];
                    let tx_count = read_compact_size(&mut cur);
                    assert_eq!(tx_count, 0);
                    out.push((hash, prev));
                }
                assert!(cur.is_empty());
                return out;
            }
        }
    }

    pub fn fetch_block(conn: &mut PeerConn, hash: &[u8; 32]) -> ParsedBlock {
        conn.send("getdata", &encode_getdata_block(hash));
        loop {
            let (cmd, payload) = conn.recv().unwrap();
            if cmd == "block" {
                let block = parse_block(&payload);
                assert_eq!(block.hash, *hash);
                return block;
            }
        }
    }

    pub fn fetch_uproof_full(
        conn: &mut PeerConn,
        hash: &[u8; 32],
    ) -> Result<(DecodedUProof, usize), Vec<u8>> {
        conn.send("getuproof", &encode_getuproof(hash, 0x07, &[], &[]));
        loop {
            let (cmd, payload) = conn.recv().unwrap();
            if cmd == "uproof" {
                let len = payload.len();
                return Ok((decode_uproof(&payload), len));
            }
            if cmd == "notfound" {
                return Err(payload);
            }
        }
    }

    pub fn fetch_uproof_partial_v1(conn: &mut PeerConn, hash: &[u8; 32]) -> DecodedUProof {
        conn.send("getuproof", &encode_getuproof(hash, 0x01, &[], &[]));
        let targets = loop {
            let (cmd, payload) = conn.recv().unwrap();
            if cmd == "uproof" {
                assert!(payload.len() <= V1_PAYLOAD_MAX);
                let part = decode_uproof(&payload);
                assert_eq!(part.block_hash, *hash);
                assert!(part.proof_hashes.is_empty());
                assert!(part.leaves.is_empty());
                break part.targets;
            }
        };

        conn.send("getuproof", &encode_getuproof(hash, 0x02, &[], &[]));
        let proof_hashes = loop {
            let (cmd, payload) = conn.recv().unwrap();
            if cmd == "uproof" {
                assert!(payload.len() <= V1_PAYLOAD_MAX);
                let part = decode_uproof(&payload);
                assert_eq!(part.block_hash, *hash);
                assert!(part.targets.is_empty());
                assert!(part.leaves.is_empty());
                break part.proof_hashes;
            }
        };

        let mut leaves = Vec::with_capacity(targets.len());
        let chunk_size = 100usize;
        let mut start = 0usize;
        while start < targets.len() {
            let end = (start + chunk_size).min(targets.len());
            let bm = bitmap_from_range(start, end);
            conn.send("getuproof", &encode_getuproof(hash, 0x00, &[], &bm));
            loop {
                let (cmd, payload) = conn.recv().unwrap();
                if cmd == "uproof" {
                    assert!(payload.len() <= V1_PAYLOAD_MAX);
                    let part = decode_uproof(&payload);
                    assert_eq!(part.block_hash, *hash);
                    assert!(part.targets.is_empty());
                    assert!(part.proof_hashes.is_empty());
                    assert_eq!(part.leaves.len(), end - start);
                    leaves.extend(part.leaves);
                    break;
                }
            }
            start = end;
        }
        assert_eq!(leaves.len(), targets.len());
        DecodedUProof {
            block_hash: *hash,
            proof_hashes,
            targets,
            leaves,
        }
    }
}

fn scrape_metrics(addr: std::net::SocketAddr) -> String {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream.set_nodelay(true).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut body = String::new();
    stream.read_to_string(&mut body).unwrap();
    body
}

fn wait_for_metrics(addr: std::net::SocketAddr, expected: &[&str]) -> String {
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let body = scrape_metrics(addr);
        if expected.iter().all(|needle| body.contains(needle)) {
            return body;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "metrics did not contain {expected:?}; last:\n{body}"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn wait_for_bridge_tip(node: &Elo, target_height: u32, expected_hash: &str) -> String {
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let reply = node.result("getutreexoroots", "[]");
        if reply.contains(&format!("\"height\":{target_height},"))
            && reply.contains(&format!("\"blockhash\":\"{expected_hash}\""))
        {
            return reply;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bridge did not reach height {target_height} ({expected_hash}); last: {reply}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn utreexo_bridge_l3_v2_and_v1_sync_oversized_partial_reorg_service_bits_and_misbehavior() {
    let datadir = TempDir::new("utreexo-l3");
    let elo_off = Elo::start(&datadir, &["--listen", "--bind", "127.0.0.1:0"]);
    let off_p2p = elo_off.p2p.unwrap();
    let off_netinfo = elo_off.result("getnetworkinfo", "[]");
    assert!(!off_netinfo.contains("\"UTREEXO\""), "{off_netinfo}");
    assert!(
        !off_netinfo.contains("\"UTREEXO_ARCHIVE\""),
        "{off_netinfo}"
    );
    {
        let mut off_conn = utreexo_p2p::PeerConn::connect_v1(off_p2p, TIMEOUT);
        let services = off_conn.handshake(0x1111);
        assert_eq!(services & utreexo_p2p::SERVICE_UTREEXO, 0);
        assert_eq!(services & utreexo_p2p::SERVICE_UTREEXO_ARCHIVE, 0);
        let fake_hash = [0x42u8; 32];
        assert!(utreexo_p2p::fetch_uproof_full(&mut off_conn, &fake_hash).is_err());
    }

    let coinbase_blocks = elo_off.generate(5, WITNESS_TRUE);
    let _maturity = elo_off.generate(100, ADDRESSES[0].0);
    let big_script = utreexo_p2p::large_op_true_script();
    let mut big_outpoints = Vec::with_capacity(450);
    for cb_hash in &coinbase_blocks {
        let cb_txid = elo_off.transaction_id(cb_hash, 0);
        let fanout_hex = utreexo_p2p::build_fanout_tx(&cb_txid, 90, &big_script);
        let mined = elo_off.result("generateblock", &format!(r#"["raw(51)",["{fanout_hex}"]]"#));
        let block_hash = text(&mined, "hash");
        let fanout_txid_display = elo_off.transaction_id(block_hash, 1);
        let fanout_txid = utreexo_p2p::hash_from_display_hex(&fanout_txid_display);
        for vout in 0..90u32 {
            big_outpoints.push((fanout_txid, vout));
        }
    }
    let spend_all_hex = utreexo_p2p::build_spend_many_tx(&big_outpoints, 450 * 50_000 - 10_000);
    let big_mined = elo_off.result(
        "generateblock",
        &format!(r#"["raw(51)",["{spend_all_hex}"]]"#),
    );
    let big_block_hash_display = text(&big_mined, "hash").to_owned();
    let big_block_hash = utreexo_p2p::hash_from_display_hex(&big_block_hash_display);
    let _block_112 = elo_off.generate(1, ADDRESSES[0].0);
    let genesis_reply = elo_off.result("getblockhash", "[0]");
    let genesis_hash = utreexo_p2p::hash_from_display_hex(text(&genesis_reply, "result"));
    elo_off.stop();

    let ((fork_a_hashes, fork_a_hexes), (fork_b_hashes, fork_b_hexes)) =
        std::thread::scope(|scope| {
            let datadir_path = &datadir.0;
            let fork_a = scope.spawn(move || {
                let fork_dir_a = TempDir::new("utreexo-l3-fork-a");
                copy_dir_all(datadir_path, &fork_dir_a.0);
                let fork_node_a = Elo::start(&fork_dir_a, &[]);
                let hashes = fork_node_a.generate(2, ADDRESSES[1].0);
                let hexes: Vec<String> = hashes.iter().map(|h| fork_node_a.block_hex(h)).collect();
                fork_node_a.stop();
                (hashes, hexes)
            });
            let fork_b = scope.spawn(move || {
                let fork_dir_b = TempDir::new("utreexo-l3-fork-b");
                copy_dir_all(datadir_path, &fork_dir_b.0);
                let fork_node_b = Elo::start(&fork_dir_b, &[]);
                let hashes = fork_node_b.generate(3, ADDRESSES[2].0);
                let hexes: Vec<String> = hashes.iter().map(|h| fork_node_b.block_hex(h)).collect();
                fork_node_b.stop();
                (hashes, hexes)
            });
            (fork_a.join().unwrap(), fork_b.join().unwrap())
        });

    let elo = Elo::start(
        &datadir,
        &["--utreexobridge", "--listen", "--bind", "127.0.0.1:0"],
    );
    let p2p_addr = elo.p2p.unwrap();
    let tip_113 = elo.generate(1, ADDRESSES[0].0).remove(0);
    let roots_113_rpc = wait_for_bridge_tip(&elo, 113, &tip_113);

    let netinfo_at_tip = elo.result("getnetworkinfo", "[]");
    assert!(netinfo_at_tip.contains("\"UTREEXO\""), "{netinfo_at_tip}");
    assert!(
        netinfo_at_tip.contains("\"UTREEXO_ARCHIVE\""),
        "{netinfo_at_tip}"
    );

    let (
        (mut v2, mut v2_chain_hashes, v2_stump_at_112),
        (mut v1, mut v1_chain_hashes, v1_stump_at_112),
    ) = std::thread::scope(|scope| {
        let v1_task = scope.spawn(move || {
            let mut v1 = utreexo_p2p::PeerConn::connect_v1(p2p_addr, TIMEOUT);
            let v1_services = v1.handshake(0x3333);
            assert_ne!(v1_services & utreexo_p2p::SERVICE_UTREEXO, 0);
            assert_ne!(v1_services & utreexo_p2p::SERVICE_UTREEXO_ARCHIVE, 0);

            let v1_headers = utreexo_p2p::fetch_headers(&mut v1, &[genesis_hash]);
            assert_eq!(v1_headers.len(), 113);
            let mut v1_chain_hashes = vec![genesis_hash];
            let mut v1_stump = elo::utreexo::Stump::new();
            let mut saw_v1_too_large_partial = false;
            for (idx, (hash, prev)) in v1_headers[..112].iter().enumerate() {
                let height = u32::try_from(idx + 1).unwrap();
                assert_eq!(*prev, *v1_chain_hashes.last().unwrap());
                v1_chain_hashes.push(*hash);
                let block = utreexo_p2p::fetch_block(&mut v1, hash);
                let proof = if *hash == big_block_hash {
                    let nf_payload = utreexo_p2p::fetch_uproof_full(&mut v1, hash)
                        .err()
                        .expect("v1 full request for >4MB proof must return notfound");
                    let mut cur = nf_payload.as_slice();
                    assert_eq!(utreexo_p2p::read_compact_size(&mut cur), 1);
                    assert_eq!(
                        u32::from_le_bytes(cur[..4].try_into().unwrap()),
                        utreexo_p2p::INV_TYPE_UTREEXO_BLOCK
                    );
                    assert_eq!(&cur[4..36], hash);

                    let ping_nonce = 0xabcd_ef01_2345_6789u64;
                    v1.send("ping", &ping_nonce.to_le_bytes());
                    loop {
                        let (cmd, payload) = v1.recv().unwrap();
                        if cmd == "pong" {
                            assert_eq!(payload, ping_nonce.to_le_bytes());
                            break;
                        }
                    }
                    saw_v1_too_large_partial = true;
                    utreexo_p2p::fetch_uproof_partial_v1(&mut v1, hash)
                } else {
                    utreexo_p2p::fetch_uproof_full(&mut v1, hash)
                        .expect("normal proof fits in v1")
                        .0
                };
                utreexo_p2p::verify_and_apply_block(
                    &mut v1_stump,
                    &v1_chain_hashes,
                    height,
                    &block,
                    &proof,
                );
            }
            assert!(saw_v1_too_large_partial);
            (v1, v1_chain_hashes, v1_stump)
        });

        let mut v2 = utreexo_p2p::PeerConn::connect_v2(p2p_addr, 0x31, TIMEOUT);
        let v2_services = v2.handshake(0x2222);
        assert_ne!(v2_services & utreexo_p2p::SERVICE_UTREEXO, 0);
        assert_ne!(v2_services & utreexo_p2p::SERVICE_UTREEXO_ARCHIVE, 0);
        v2.send("sendheaders", &[]);

        let v2_headers = utreexo_p2p::fetch_headers(&mut v2, &[genesis_hash]);
        assert_eq!(v2_headers.len(), 113);
        let mut v2_chain_hashes = vec![genesis_hash];
        let mut v2_stump = elo::utreexo::Stump::new();
        let mut v2_stump_at_112 = None;
        let mut saw_oversized_v2_proof = false;
        for (idx, (hash, prev)) in v2_headers.iter().enumerate() {
            let height = u32::try_from(idx + 1).unwrap();
            assert_eq!(*prev, *v2_chain_hashes.last().unwrap());
            v2_chain_hashes.push(*hash);
            let block = utreexo_p2p::fetch_block(&mut v2, hash);
            let (proof, wire_len) = utreexo_p2p::fetch_uproof_full(&mut v2, hash)
                .expect("v2 carries every proof whole");
            if *hash == big_block_hash {
                assert!(
                    wire_len > utreexo_p2p::V1_PAYLOAD_MAX,
                    "expected big proof > 4MB, got {wire_len}"
                );
                saw_oversized_v2_proof = true;
            }
            utreexo_p2p::verify_and_apply_block(
                &mut v2_stump,
                &v2_chain_hashes,
                height,
                &block,
                &proof,
            );
            if height == 112 {
                v2_stump_at_112 = Some(v2_stump.clone());
            }
        }
        assert!(saw_oversized_v2_proof);
        utreexo_p2p::stump_matches_rpc(&v2_stump, &roots_113_rpc);

        (
            (v2, v2_chain_hashes, v2_stump_at_112.unwrap()),
            v1_task.join().unwrap(),
        )
    });

    assert!(
        elo.result("submitblock", &format!(r#"["{}"]"#, fork_a_hexes[0]))
            .contains("\"result\":\"inconclusive\"")
    );
    assert!(
        elo.result("submitblock", &format!(r#"["{}"]"#, fork_a_hexes[1]))
            .contains("\"result\":null")
    );
    let expected_fork_a_tip = utreexo_p2p::hash_from_display_hex(&fork_a_hashes[1]);
    loop {
        let (cmd, payload) = v2.recv().unwrap();
        if cmd == "inv" {
            let mut cur = payload.as_slice();
            let count = utreexo_p2p::read_compact_size(&mut cur);
            assert_eq!(count, 1);
            let inv_type = u32::from_le_bytes(cur[..4].try_into().unwrap());
            let hash: [u8; 32] = cur[4..36].try_into().unwrap();
            assert_eq!(inv_type, utreexo_p2p::INV_TYPE_BLOCK);
            if hash == expected_fork_a_tip {
                break;
            }
        }
    }
    let reorg_headers_v2 =
        utreexo_p2p::fetch_headers(&mut v2, &[v2_chain_hashes[113], v2_chain_hashes[112]]);
    assert_eq!(reorg_headers_v2.len(), 2);
    assert_eq!(reorg_headers_v2[0].1, v2_chain_hashes[112]);
    v2_chain_hashes.truncate(113);
    let mut v2_stump = v2_stump_at_112;
    for (idx, (hash, prev)) in reorg_headers_v2.iter().enumerate() {
        let height = u32::try_from(113 + idx).unwrap();
        assert_eq!(*prev, *v2_chain_hashes.last().unwrap());
        v2_chain_hashes.push(*hash);
        let block = utreexo_p2p::fetch_block(&mut v2, hash);
        let (proof, _) = utreexo_p2p::fetch_uproof_full(&mut v2, hash)
            .expect("proof is ready when announced after reorg");
        utreexo_p2p::verify_and_apply_block(
            &mut v2_stump,
            &v2_chain_hashes,
            height,
            &block,
            &proof,
        );
    }
    let roots_114_rpc = wait_for_bridge_tip(&elo, 114, &fork_a_hashes[1]);
    utreexo_p2p::stump_matches_rpc(&v2_stump, &roots_114_rpc);
    drop(v2);

    let fork_a_headers_v1 = utreexo_p2p::fetch_headers(&mut v1, &[v1_chain_hashes[112]]);
    assert_eq!(fork_a_headers_v1.len(), 2);
    assert_eq!(fork_a_headers_v1[0].1, v1_chain_hashes[112]);
    let mut v1_stump = v1_stump_at_112.clone();
    for (idx, (hash, prev)) in fork_a_headers_v1.iter().enumerate() {
        let height = u32::try_from(113 + idx).unwrap();
        assert_eq!(*prev, *v1_chain_hashes.last().unwrap());
        v1_chain_hashes.push(*hash);
        let block = utreexo_p2p::fetch_block(&mut v1, hash);
        let (proof, _) =
            utreexo_p2p::fetch_uproof_full(&mut v1, hash).expect("normal proof fits in v1");
        utreexo_p2p::verify_and_apply_block(
            &mut v1_stump,
            &v1_chain_hashes,
            height,
            &block,
            &proof,
        );
    }
    utreexo_p2p::stump_matches_rpc(&v1_stump, &roots_114_rpc);

    assert!(
        elo.result("submitblock", &format!(r#"["{}"]"#, fork_b_hexes[0]))
            .contains("\"result\":\"inconclusive\"")
    );
    assert!(
        elo.result("submitblock", &format!(r#"["{}"]"#, fork_b_hexes[1]))
            .contains("\"result\":\"inconclusive\"")
    );
    assert!(
        elo.result("submitblock", &format!(r#"["{}"]"#, fork_b_hexes[2]))
            .contains("\"result\":null")
    );
    let expected_fork_b_tip = utreexo_p2p::hash_from_display_hex(&fork_b_hashes[2]);
    loop {
        let (cmd, payload) = v1.recv().unwrap();
        if cmd == "inv" {
            let mut cur = payload.as_slice();
            let count = utreexo_p2p::read_compact_size(&mut cur);
            assert_eq!(count, 1);
            let inv_type = u32::from_le_bytes(cur[..4].try_into().unwrap());
            let hash: [u8; 32] = cur[4..36].try_into().unwrap();
            assert_eq!(inv_type, utreexo_p2p::INV_TYPE_BLOCK);
            if hash == expected_fork_b_tip {
                break;
            }
        }
    }
    let reorg_headers_v1 = utreexo_p2p::fetch_headers(
        &mut v1,
        &[
            v1_chain_hashes[114],
            v1_chain_hashes[113],
            v1_chain_hashes[112],
        ],
    );
    assert_eq!(reorg_headers_v1.len(), 3);
    assert_eq!(reorg_headers_v1[0].1, v1_chain_hashes[112]);
    v1_chain_hashes.truncate(113);
    v1_stump = v1_stump_at_112;
    for (idx, (hash, prev)) in reorg_headers_v1.iter().enumerate() {
        let height = u32::try_from(113 + idx).unwrap();
        assert_eq!(*prev, *v1_chain_hashes.last().unwrap());
        v1_chain_hashes.push(*hash);
        let block = utreexo_p2p::fetch_block(&mut v1, hash);
        let (proof, _) = utreexo_p2p::fetch_uproof_full(&mut v1, hash)
            .expect("v1 fork proof ready when announced");
        utreexo_p2p::verify_and_apply_block(
            &mut v1_stump,
            &v1_chain_hashes,
            height,
            &block,
            &proof,
        );
    }
    let roots_115_rpc = wait_for_bridge_tip(&elo, 115, &fork_b_hashes[2]);
    utreexo_p2p::stump_matches_rpc(&v1_stump, &roots_115_rpc);

    let metrics_body = scrape_metrics(elo.metrics.unwrap());
    assert!(
        metrics_body.contains(
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"too_large\"} 1\n"
        ) && metrics_body.contains(
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v2\",reason=\"too_large\"} 0\n"
        ),
        "{metrics_body}"
    );
    for (metric, min_value) in [
        (
            "elo_utreexo_bridge_proofs_served_total{transport=\"v2\"} ",
            115u64,
        ),
        (
            "elo_utreexo_bridge_proofs_served_total{transport=\"v1\"} ",
            115u64,
        ),
        (
            "elo_utreexo_bridge_proof_bytes_served_total{transport=\"v2\"} ",
            4_000_000u64,
        ),
        (
            "elo_utreexo_bridge_proof_bytes_served_total{transport=\"v1\"} ",
            4_000_000u64,
        ),
    ] {
        let line = metrics_body
            .lines()
            .find(|l| l.starts_with(metric))
            .unwrap_or_else(|| panic!("missing {metric} in {metrics_body}"));
        let val: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert!(val >= min_value, "{line} < {min_value}");
    }

    let mut bad = utreexo_p2p::PeerConn::connect_v1(p2p_addr, TIMEOUT);
    let _ = bad.handshake(0x4444);
    loop {
        let (cmd, _) = bad.recv().unwrap();
        if cmd == "sendheaders" {
            break;
        }
    }
    bad.send("getuproof", &[0xff; 7]);
    let mut bad_disconnected = false;
    for _ in 0..16 {
        if bad.recv().is_err() {
            bad_disconnected = true;
            break;
        }
    }
    assert!(bad_disconnected);

    let ping_nonce = 0x1234_5678_9abc_def0u64;
    v1.send("ping", &ping_nonce.to_le_bytes());
    loop {
        let (cmd, payload) = v1.recv().unwrap();
        if cmd == "pong" {
            assert_eq!(payload, ping_nonce.to_le_bytes());
            break;
        }
    }
    let _ = wait_for_metrics(
        elo.metrics.unwrap(),
        &[
            "elo_peer_misbehavior_total 1\n",
            "elo_peer_disconnects_total{cause=\"misbehavior\"} 1\n",
        ],
    );
    drop(v1);
    elo.stop();
}

#[test]
fn utreexo_bridge_l3_proofs_from_height_and_oversized_frame_misbehavior() {
    let pruned_dir = TempDir::new("utreexo-l3-from5");
    let elo_from5 = Elo::start(
        &pruned_dir,
        &[
            "--utreexobridge",
            "--utreexoproofsfrom",
            "5",
            "--listen",
            "--bind",
            "127.0.0.1:0",
        ],
    );
    let from5_hashes = elo_from5.generate(6, ADDRESSES[0].0);
    let _ = wait_for_bridge_tip(&elo_from5, 6, &from5_hashes[5]);
    let from5_netinfo = elo_from5.result("getnetworkinfo", "[]");
    assert!(from5_netinfo.contains("\"UTREEXO\""), "{from5_netinfo}");
    assert!(
        !from5_netinfo.contains("\"UTREEXO_ARCHIVE\""),
        "{from5_netinfo}"
    );
    let mut from5_conn = utreexo_p2p::PeerConn::connect_v1(elo_from5.p2p.unwrap(), TIMEOUT);
    let from5_services = from5_conn.handshake(0x5555);
    assert_ne!(from5_services & utreexo_p2p::SERVICE_UTREEXO, 0);
    assert_eq!(from5_services & utreexo_p2p::SERVICE_UTREEXO_ARCHIVE, 0);
    let h1 = utreexo_p2p::hash_from_display_hex(&from5_hashes[0]);
    assert!(utreexo_p2p::fetch_uproof_full(&mut from5_conn, &h1).is_err());
    let h5 = utreexo_p2p::hash_from_display_hex(&from5_hashes[4]);
    let (p5, _) = utreexo_p2p::fetch_uproof_full(&mut from5_conn, &h5).unwrap();
    assert_eq!(p5.block_hash, h5);

    let mut oversized_conn = utreexo_p2p::PeerConn::connect_v1(elo_from5.p2p.unwrap(), TIMEOUT);
    let _ = oversized_conn.handshake(0x6666);
    loop {
        let (cmd, _) = oversized_conn.recv().unwrap();
        if cmd == "sendheaders" {
            break;
        }
    }
    let mut oversized_header = [0u8; 24];
    oversized_header[..4].copy_from_slice(&utreexo_p2p::REGTEST_MAGIC);
    oversized_header[4..13].copy_from_slice(b"getuproof");
    oversized_header[16..20].copy_from_slice(&(4_000_001u32).to_le_bytes());
    let utreexo_p2p::PeerConn::V1(ref mut raw_stream) = oversized_conn else {
        unreachable!()
    };
    raw_stream.write_all(&oversized_header).unwrap();
    raw_stream.flush().unwrap();
    let mut oversized_disconnected = false;
    for _ in 0..16 {
        if oversized_conn.recv().is_err() {
            oversized_disconnected = true;
            break;
        }
    }
    assert!(oversized_disconnected);

    let from5_ping = 0x7777_8888_9999_aaaau64;
    from5_conn.send("ping", &from5_ping.to_le_bytes());
    loop {
        let (cmd, payload) = from5_conn.recv().unwrap();
        if cmd == "pong" {
            assert_eq!(payload, from5_ping.to_le_bytes());
            break;
        }
    }
    let _ = wait_for_metrics(
        elo_from5.metrics.unwrap(),
        &[
            "elo_utreexo_bridge_proof_notfound_total{transport=\"v1\",reason=\"below_first_height\"} 1\n",
            "elo_peer_misbehavior_total 1\n",
            "elo_peer_disconnects_total{cause=\"misbehavior\"} 1\n",
        ],
    );
    drop(from5_conn);
    elo_from5.stop();
}

fn run_utreexo_relay_false_strict_handshake_l3(use_v2: bool) {
    let label = if use_v2 {
        "utreexo-l3-strict-v2"
    } else {
        "utreexo-l3-strict-v1"
    };
    let datadir = TempDir::new(label);
    let elo = Elo::start(
        &datadir,
        &["--utreexobridge", "--listen", "--bind", "127.0.0.1:0"],
    );
    let hashes = elo.generate(2, ADDRESSES[0].0);
    let roots_rpc = wait_for_bridge_tip(&elo, 2, &hashes[1]);
    let genesis_reply = elo.result("getblockhash", "[0]");
    let genesis_hash = utreexo_p2p::hash_from_display_hex(text(&genesis_reply, "result"));

    let p2p_addr = elo.p2p.unwrap();
    let mut conn = if use_v2 {
        utreexo_p2p::PeerConn::connect_v2(p2p_addr, 0x45, TIMEOUT)
    } else {
        utreexo_p2p::PeerConn::connect_v1(p2p_addr, TIMEOUT)
    };
    let services = conn.handshake_strict_relay_false(if use_v2 { 0x9102 } else { 0x9101 });
    assert_ne!(services & utreexo_p2p::SERVICE_UTREEXO, 0);
    assert_ne!(services & utreexo_p2p::SERVICE_UTREEXO_ARCHIVE, 0);

    let headers = utreexo_p2p::fetch_headers(&mut conn, &[genesis_hash]);
    assert_eq!(headers.len(), 2);
    let mut chain_hashes = vec![genesis_hash];
    let mut stump = elo::utreexo::Stump::new();
    for (idx, (hash, prev)) in headers.iter().enumerate() {
        let height = u32::try_from(idx + 1).unwrap();
        assert_eq!(*prev, *chain_hashes.last().unwrap());
        chain_hashes.push(*hash);
        let block = utreexo_p2p::fetch_block(&mut conn, hash);
        let (proof, _) = utreexo_p2p::fetch_uproof_full(&mut conn, hash).unwrap();
        utreexo_p2p::verify_and_apply_block(&mut stump, &chain_hashes, height, &block, &proof);
    }
    utreexo_p2p::stump_matches_rpc(&stump, &roots_rpc);

    drop(conn);
    let _ = wait_for_metrics(
        elo.metrics.unwrap(),
        &["elo_peer_disconnects_total{cause=\"remote\"} 1\n"],
    );
    let log = elo.stop();
    assert!(
        log.iter().any(|line| {
            line.starts_with("level=warn event=end ")
                && line.contains("reason=\"the peer closed the connection\"")
        }),
        "expected clean peer-closed disconnect log, got: {log:?}"
    );
    assert!(
        !log.iter()
            .any(|line| line.contains("peer send queue closed")),
        "unexpected send queue closed log: {log:?}"
    );
}

#[test]
fn utreexo_bridge_l3_v2_relay_false_strict_handshake_fetches_headers_block_and_proof() {
    run_utreexo_relay_false_strict_handshake_l3(true);
}

#[test]
fn utreexo_bridge_l3_v1_relay_false_strict_handshake_fetches_headers_block_and_proof() {
    run_utreexo_relay_false_strict_handshake_l3(false);
}

#[test]
fn dumpswiftsynchints_standalone_spends_reorg_and_determinism() {
    use std::os::unix::fs::PermissionsExt;

    let datadir = TempDir::new("swiftsync-hints");
    let elo = Elo::start(&datadir, &[]);

    let first_block = elo.generate(1, WITNESS_TRUE).remove(0);
    let second_block = elo.generate(1, WITNESS_TRUE).remove(0);
    elo.generate(99, ADDRESSES[0].0);

    let cb1 = elo.transaction_id(&first_block, 0);
    let cb2 = elo.transaction_id(&second_block, 0);

    let v1 = reversed(&format!("{:016x}", 4_000_000_000u64));
    let v2 = reversed(&format!("{:016x}", 900_000_000u64));
    let v0 = reversed(&format!("{:016x}", 0u64));
    let parent_hex = format!(
        "02000000000101{}0000000000ffffffff03{v1}0151{v0}066a04deadbeef{v2}015101015100000000",
        reversed(&cb1)
    );
    let parent_decoded = elo.result("decoderawtransaction", &format!(r#"["{parent_hex}"]"#));
    let parent_txid = String::from(text(&parent_decoded, "txid"));
    let child_hex = format!(
        "0200000001{}0000000000ffffffff02{v0}066a04cafebabe{}015100000000",
        reversed(&parent_txid),
        reversed(&format!("{:016x}", 3_900_000_000u64))
    );
    elo.result(
        "generateblock",
        &format!(r#"["raw(51)",["{parent_hex}","{child_hex}"]]"#),
    );

    let spend_cb2 = spend(&cb2, 4_900_000_000, "51");
    elo.result("generateblock", &format!(r#"["raw(51)",["{spend_cb2}"]]"#));

    let tip = String::from(text(&elo.result("getbestblockhash", "[]"), "result"));
    let hints_a = datadir.0.join("hints-a.bin");
    let hints_b = datadir.0.join("hints-b.bin");
    let reply_a = elo.result(
        "dumpswiftsynchints",
        &format!(r#"["{}"]"#, hints_a.to_str().unwrap()),
    );
    let reply_b = elo.result(
        "dumpswiftsynchints",
        &format!(r#"["{}"]"#, hints_b.to_str().unwrap()),
    );
    let bytes_a = std::fs::read(&hints_a).unwrap();
    let bytes_b = std::fs::read(&hints_b).unwrap();
    assert_eq!(bytes_a, bytes_b);
    let mode = std::fs::metadata(&hints_a).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let sha256_hex: String = bitcoin_hashes::sha256::Hash::hash(&bytes_a)
        .to_byte_array()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert!(reply_a.contains("\"height\":103,"), "{reply_a}");
    assert!(
        reply_a.contains(&format!("\"blockhash\":\"{tip}\"")),
        "{reply_a}"
    );
    assert!(
        reply_a.contains(&format!("\"bytes_written\":{}", bytes_a.len())),
        "{reply_a}"
    );
    assert!(
        reply_a.contains(&format!("\"sha256\":\"{sha256_hex}\"")),
        "{reply_a}"
    );
    assert!(
        reply_b.contains(&format!("\"sha256\":\"{sha256_hex}\"")),
        "{reply_b}"
    );

    let decoded = elo::swiftsync::Hintsfile::decode(&bytes_a).unwrap();
    assert_eq!(decoded.stop_height(), 103);
    let nz = |height: u32| std::num::NonZeroU32::new(height).unwrap();
    let offsets =
        |height: u32| -> Vec<u64> { decoded.block_hints(nz(height)).unwrap().iter().collect() };
    assert_eq!(offsets(1), Vec::<u64>::new());
    assert_eq!(offsets(2), Vec::<u64>::new());
    for h in 3..=101u32 {
        assert_eq!(offsets(h), vec![0]);
    }
    assert_eq!(offsets(102), vec![0, 4, 6]);
    assert_eq!(offsets(103), vec![0, 2]);
    let expected_unspent: u64 = (1..=103u32)
        .map(|h| decoded.block_hints(nz(h)).unwrap().len() as u64)
        .sum();
    assert!(
        reply_a.contains(&format!("\"unspent_outputs\":{expected_unspent}")),
        "{reply_a}"
    );

    let overwrite = elo.call(
        "dumpswiftsynchints",
        &format!(r#"["{}"]"#, hints_a.to_str().unwrap()),
    );
    assert!(overwrite.contains("\"code\":-8"), "{overwrite}");

    let batch = elo.post(&format!(
        r#"[{{"jsonrpc":"2.0","id":1,"method":"dumpswiftsynchints","params":["{}"]}}]"#,
        datadir.0.join("batch.bin").to_str().unwrap()
    ));
    assert!(batch.contains("\"code\":-32600"), "{batch}");

    let fork_dir = TempDir::new("swiftsync-hints-fork");
    let fork_node = Elo::start(&fork_dir, &[]);
    for height in 1..=101 {
        let hash_reply = elo.result("getblockhash", &format!("[{height}]"));
        let hash = String::from(text(&hash_reply, "result"));
        let hex = elo.block_hex(&hash);
        assert!(
            fork_node
                .result("submitblock", &format!(r#"["{hex}"]"#))
                .contains("\"result\":null")
        );
    }
    let fork_hashes = fork_node.generate(3, ADDRESSES[1].0);
    for (index, hash) in fork_hashes.iter().enumerate() {
        let hex = fork_node.block_hex(hash);
        let reply = elo.result("submitblock", &format!(r#"["{hex}"]"#));
        if index + 1 < fork_hashes.len() {
            assert!(reply.contains("\"result\":\"inconclusive\""), "{reply}");
        } else {
            assert!(reply.contains("\"result\":null"), "{reply}");
        }
    }
    assert!(elo.result("getblockcount", "[]").contains("\"result\":104"));

    let reorg_hints = datadir.0.join("reorg.bin");
    let fresh_hints = fork_dir.0.join("fresh.bin");
    elo.result(
        "dumpswiftsynchints",
        &format!(r#"["{}"]"#, reorg_hints.to_str().unwrap()),
    );
    fork_node.result(
        "dumpswiftsynchints",
        &format!(r#"["{}"]"#, fresh_hints.to_str().unwrap()),
    );
    assert_eq!(
        std::fs::read(&reorg_hints).unwrap(),
        std::fs::read(&fresh_hints).unwrap()
    );

    fork_node.stop();
    elo.stop();
}

#[test]
fn rest_core_data_endpoints_serve_tx_mempool_utxos_filters_and_spenttxouts() {
    let datadir = TempDir::new("rest-data");
    let elo = Elo::start(&datadir, &["--rest", "--txindex", "--blockfilterindex"]);
    let first_block = elo.generate(1, WITNESS_TRUE).remove(0);
    let second_block = elo.generate(1, WITNESS_TRUE).remove(0);
    elo.generate(100, ADDRESSES[0].0);

    let cb1_txid = elo.transaction_id(&first_block, 0);
    let cb2_txid = elo.transaction_id(&second_block, 0);
    let confirmed_hex = spend(&cb1_txid, 4_999_990_000, "51");
    let mined = elo.result(
        "generateblock",
        &format!(r#"["raw(51)",["{confirmed_hex}"]]"#),
    );
    let mined_hash = String::from(text(&mined, "hash"));
    let confirmed_txid = elo.transaction_id(&mined_hash, 1);

    let mempool_hex = spend_witness_true_to_script(&cb2_txid, 4_999_980_000, ADDRESSES[1].1);
    let sent = elo.result("sendrawtransaction", &format!(r#"["{mempool_hex}"]"#));
    let mempool_txid = String::from(text(&sent, "result"));

    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let info = elo.result("getindexinfo", "[]");
        if info
            .matches(r#""synced":true,"best_block_height":103"#)
            .count()
            == 2
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "indexes did not sync: {info}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    let (head, body) = elo.request("GET", &format!("/rest/tx/{mempool_txid}.hex"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("\r\nCache-Control: no-store\r\n"), "{head}");
    assert_eq!(String::from_utf8(body).unwrap(), format!("{mempool_hex}\n"));

    let (head, body) = elo.request("GET", &format!("/rest/tx/{mempool_txid}.json"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let tx_json = String::from_utf8(body).unwrap();
    assert!(
        tx_json.contains(&format!("\"txid\":\"{mempool_txid}\"")),
        "{tx_json}"
    );
    assert!(!tx_json.contains("\"blockhash\":"), "{tx_json}");

    let (head, body) = elo.request("GET", &format!("/rest/tx/{confirmed_txid}.hex"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("\r\nCache-Control: no-store\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("{confirmed_hex}\n")
    );

    let (head, body) = elo.request("GET", &format!("/rest/tx/{confirmed_txid}.json"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("\r\nCache-Control: no-store\r\n"), "{head}");
    let confirmed_json = String::from_utf8(body).unwrap();
    assert!(
        confirmed_json.contains(&format!("\"blockhash\":\"{mined_hash}\"")),
        "{confirmed_json}"
    );

    let genesis_hash = String::from(text(&elo.result("getblockhash", "[0]"), "result"));
    let genesis_txid = elo.transaction_id(&genesis_hash, 0);
    let (head, _) = elo.request("GET", &format!("/rest/tx/{genesis_txid}.json"));
    assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{head}");

    let unknown_txid = "00".repeat(32);
    let (head, body) = elo.request("GET", &format!("/rest/tx/{unknown_txid}.json"));
    assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("{unknown_txid} not found\r\n")
    );

    let (head, body) = elo.request("GET", "/rest/mempool/info.json");
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let info_json = String::from_utf8(body).unwrap();
    assert_eq!(
        elo.result("getmempoolinfo", "[]"),
        format!(
            r#"{{"jsonrpc":"2.0","result":{},"id":1}}"#,
            info_json.trim_end()
        )
    );
    for ext in ["bin", "hex"] {
        let (head, _) = elo.request("GET", &format!("/rest/mempool/info.{ext}"));
        assert!(
            head.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{ext}: {head}"
        );
        let (head, _) = elo.request("GET", &format!("/rest/mempool/contents.{ext}"));
        assert!(
            head.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{ext}: {head}"
        );
    }

    let (head, body) = elo.request("GET", "/rest/mempool/contents.json");
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let contents_verbose = String::from_utf8(body).unwrap();
    assert_eq!(
        elo.result("getrawmempool", "[true]"),
        format!(
            r#"{{"jsonrpc":"2.0","result":{},"id":1}}"#,
            contents_verbose.trim_end()
        )
    );

    let (head, body) = elo.request("GET", "/rest/mempool/contents.json?verbose=false");
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("[\"{mempool_txid}\"]\n")
    );

    let (head, body) = elo.request(
        "GET",
        "/rest/mempool/contents.json?verbose=false&mempool_sequence=true",
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let seq_json = String::from_utf8(body).unwrap();
    assert!(
        seq_json.contains(&format!("\"txids\":[\"{mempool_txid}\"]"))
            && seq_json.contains("\"mempool_sequence\":"),
        "{seq_json}"
    );

    let (head, _) = elo.request("GET", "/rest/mempool/contents.json?mempool_sequence=true");
    assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");

    let (head, _) = elo.request("GET", "/rest/mempool/not-a-valid-path");
    assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");

    let (head, body) = elo.request(
        "GET",
        &format!("/rest/getutxos/{confirmed_txid}-0/{cb2_txid}-0/{mempool_txid}-0.json"),
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let utxos_chain = String::from_utf8(body).unwrap();
    assert!(utxos_chain.contains("\"bitmap\":\"110\","), "{utxos_chain}");

    let (head, body) = elo.request(
        "GET",
        &format!(
            "/rest/getutxos/checkmempool/{confirmed_txid}-0/{cb2_txid}-0/{mempool_txid}-0.json"
        ),
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let utxos_mempool = String::from_utf8(body).unwrap();
    assert!(
        utxos_mempool.contains("\"bitmap\":\"101\","),
        "{utxos_mempool}"
    );

    let (head, bin_utxos) = elo.request(
        "GET",
        &format!("/rest/getutxos/checkmempool/{confirmed_txid}-0.bin"),
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("\r\nCache-Control: no-store\r\n"), "{head}");
    let (head, hex_utxos) = elo.request(
        "GET",
        &format!("/rest/getutxos/checkmempool/{confirmed_txid}-0.hex"),
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let bin_as_hex: String = bin_utxos.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        String::from_utf8(hex_utxos).unwrap(),
        format!("{bin_as_hex}\n")
    );

    let (head, _) = elo.request("GET", "/rest/getutxos/not-an-outpoint.json");
    assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");

    let rpc_filter = elo.result("getblockfilter", &format!(r#"["{mined_hash}","basic"]"#));
    let expected_filter = text(&rpc_filter, "filter");
    let expected_header = text(&rpc_filter, "header");

    let (head, body) = elo.request("GET", &format!("/rest/blockfilter/basic/{mined_hash}.json"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        head.contains("\r\nCache-Control: public, immutable, max-age=86400\r\n"),
        "{head}"
    );
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("{{\"filter\":\"{expected_filter}\"}}\n")
    );

    let (head, bin_filter) =
        elo.request("GET", &format!("/rest/blockfilter/basic/{mined_hash}.bin"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        head.contains("\r\nCache-Control: public, immutable, max-age=86400\r\n"),
        "{head}"
    );
    assert!(bin_filter.len() > 34);
    assert_eq!(bin_filter[0], 0);
    let block_hash_from_filter: String = bin_filter[1..33]
        .iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(block_hash_from_filter, mined_hash);

    let (head, _) = elo.request(
        "GET",
        &format!("/rest/blockfilter/unknown/{mined_hash}.json"),
    );
    assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");

    let (head, body) = elo.request(
        "GET",
        &format!("/rest/blockfilterheaders/basic/1/{mined_hash}.json"),
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(head.contains("\r\nCache-Control: no-store\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("[\"{expected_header}\"]\n")
    );

    let (head, body) = elo.request(
        "GET",
        &format!("/rest/blockfilterheaders/basic/{mined_hash}.json?count=1"),
    );
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("[\"{expected_header}\"]\n")
    );

    let (head, _) = elo.request(
        "GET",
        &format!("/rest/blockfilterheaders/basic/2001/{mined_hash}.json"),
    );
    assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");

    let (head, body) = elo.request("GET", &format!("/rest/spenttxouts/{mined_hash}.json"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        head.contains("\r\nCache-Control: public, immutable, max-age=86400\r\n"),
        "{head}"
    );
    let spent_json = String::from_utf8(body).unwrap();
    assert!(spent_json.starts_with("[[],[{"), "{spent_json}");
    assert!(
        spent_json.contains("\"generated\":true,\"height\":1,\"value\":50.00000000,"),
        "{spent_json}"
    );

    let (head, spent_bin) = elo.request("GET", &format!("/rest/spenttxouts/{mined_hash}.bin"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        head.contains("\r\nCache-Control: public, immutable, max-age=86400\r\n"),
        "{head}"
    );
    assert_eq!(&spent_bin[..3], &[0x02, 0x00, 0x01]);
    let (head, spent_hex) = elo.request("GET", &format!("/rest/spenttxouts/{mined_hash}.hex"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let spent_bin_hex: String = spent_bin.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        String::from_utf8(spent_hex).unwrap(),
        format!("{spent_bin_hex}\n")
    );

    let (head, genesis_spent_json) =
        elo.request("GET", &format!("/rest/spenttxouts/{genesis_hash}.json"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(String::from_utf8(genesis_spent_json).unwrap(), "[[]]\n");
    let (head, genesis_spent_bin) =
        elo.request("GET", &format!("/rest/spenttxouts/{genesis_hash}.bin"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(genesis_spent_bin, vec![0x01, 0x00]);

    elo.stop();

    let no_index = Elo::start(&datadir, &["--rest"]);
    let (head, body) = no_index.request("GET", &format!("/rest/tx/{mempool_txid}.hex"));
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(String::from_utf8(body).unwrap(), format!("{mempool_hex}\n"));

    let (head, body) = no_index.request("GET", &format!("/rest/tx/{genesis_txid}.json"));
    assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("{genesis_txid} not found\r\n")
    );

    let (head, body) = no_index.request("GET", &format!("/rest/tx/{confirmed_txid}.json"));
    assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!(
            "{confirmed_txid} not found (enable --txindex to serve confirmed transactions)\r\n"
        )
    );
    for (endpoint, count) in [("blockfilter", ""), ("blockfilterheaders", "1/")] {
        let (head, body) = no_index.request(
            "GET",
            &format!("/rest/{endpoint}/basic/{count}{mined_hash}.json"),
        );
        assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "Index is not enabled for filtertype basic (enable --blockfilterindex)\r\n"
        );
        let (head, body) = no_index.request(
            "GET",
            &format!("/rest/{endpoint}/unknown/{count}{mined_hash}.json"),
        );
        assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");
        assert_eq!(
            String::from_utf8(body).unwrap(),
            "Unknown filtertype unknown (available: basic)\r\n"
        );
    }
    let (head, body) = no_index.request("GET", &format!("/rest/blockfilter/{mined_hash}.json"));
    assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        "Invalid URI format. Expected /rest/blockfilter/<filtertype>/<blockhash>.<ext>\r\n"
    );
    no_index.stop();
}

fn wait_for_block_count(elo: &Elo, expected: usize) {
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        let count_json = elo.result("getblockcount", "[]");
        if count_json.contains(&format!("\"result\":{expected},"))
            || count_json.contains(&format!("\"result\":{expected}}}"))
        {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for block count {expected}, last reply: {count_json}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn run_elo_expect_failure(datadir: &TempDir, args: &[&str], network: &str) -> (i32, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&datadir.0)
        .args(args)
        .arg(network)
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "expected elo to fail, stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().unwrap_or(-1), combined)
}

#[test]
fn swiftsync_two_nodes_end_to_end_continuation_refusals_and_wrong_hints() {
    let server_dir = TempDir::new("swiftsync-e2e-server");
    let server = Elo::start(
        &server_dir,
        &["--listen", "--bind", "127.0.0.1:0", "--serve-bspent"],
    );
    let server_p2p = server.p2p.unwrap().to_string();

    let b1_hash = server.generate(1, WITNESS_TRUE).remove(0);
    let b2_hash = server.generate(1, WITNESS_TRUE).remove(0);
    let b3_hash = server.generate(1, WITNESS_TRUE).remove(0);
    server.generate(98, ADDRESSES[0].0);

    let cb1 = server.transaction_id(&b1_hash, 0);
    let spend1 = spend(&cb1, 4_999_990_000, "51");
    server.result("generateblock", &format!(r#"["raw(51)",["{spend1}"]]"#));

    let cb2 = server.transaction_id(&b2_hash, 0);
    let spend2 = spend(&cb2, 4_900_000_000, "51");
    server.result("generateblock", &format!(r#"["raw(51)",["{spend2}"]]"#));

    let hints_path = server_dir.0.join("hints-103.bin");
    let dump_reply = server.result(
        "dumpswiftsynchints",
        &format!(r#"["{}"]"#, hints_path.to_str().unwrap()),
    );
    assert!(dump_reply.contains("\"height\":103,"), "{dump_reply}");

    let cb3 = server.transaction_id(&b3_hash, 0);
    let spend3 = spend(&cb3, 4_800_000_000, "51");
    server.result("generateblock", &format!(r#"["raw(51)",["{spend3}"]]"#));
    server.result("generateblock", r#"["raw(51)",[]]"#);

    let expected_tip = String::from(text(&server.result("getbestblockhash", "[]"), "result"));
    let server_utxo = server.result("gettxoutsetinfo", "[]");
    let expected_hash_serialized = String::from(text(&server_utxo, "hash_serialized_3"));

    let normal_dir = TempDir::new("swiftsync-e2e-normal");
    let normal_node = Elo::start(&normal_dir, &["--connect", &server_p2p]);
    wait_for_block_count(&normal_node, 105);
    let normal_tip = String::from(text(
        &normal_node.result("getbestblockhash", "[]"),
        "result",
    ));
    let normal_utxo = normal_node.result("gettxoutsetinfo", "[]");
    let normal_hash_serialized = String::from(text(&normal_utxo, "hash_serialized_3"));
    assert_eq!(normal_tip, expected_tip);
    assert_eq!(normal_hash_serialized, expected_hash_serialized);
    normal_node.stop();

    let swift_dir = TempDir::new("swiftsync-e2e-client");
    let swift_node = Elo::start(
        &swift_dir,
        &[
            "--connect",
            &server_p2p,
            "--swiftsync",
            hints_path.to_str().unwrap(),
        ],
    );
    wait_for_block_count(&swift_node, 105);
    let swift_tip = String::from(text(&swift_node.result("getbestblockhash", "[]"), "result"));
    let swift_utxo = swift_node.result("gettxoutsetinfo", "[]");
    let swift_hash_serialized = String::from(text(&swift_utxo, "hash_serialized_3"));
    assert_eq!(swift_tip, normal_tip);
    assert_eq!(swift_hash_serialized, normal_hash_serialized);
    let swift_logs = swift_node.stop();
    assert!(
        swift_logs
            .iter()
            .any(|line| line.contains("event=swiftsync_complete height=103 ")),
        "expected swiftsync_complete log in {swift_logs:?}"
    );

    let (nonempty_code, nonempty_out) = run_elo_expect_failure(
        &swift_dir,
        &[
            "--connect",
            &server_p2p,
            "--swiftsync",
            hints_path.to_str().unwrap(),
        ],
        "regtest",
    );
    assert_ne!(nonempty_code, 0);
    assert!(
        nonempty_out.contains("empty coin store") || nonempty_out.contains("height 105"),
        "{nonempty_out}"
    );

    let wrong_net_dir = TempDir::new("swiftsync-e2e-wrong-net");
    let (wrong_net_code, wrong_net_out) = run_elo_expect_failure(
        &wrong_net_dir,
        &[
            "--connect",
            &server_p2p,
            "--swiftsync",
            hints_path.to_str().unwrap(),
        ],
        "testnet4",
    );
    assert_ne!(wrong_net_code, 0);
    assert!(wrong_net_out.contains("another network"), "{wrong_net_out}");

    let raw_hints = std::fs::read(&hints_path).unwrap();
    let decoded_hints = elo::swiftsync::Hintsfile::decode(&raw_hints).unwrap();
    let nz = |h: u32| std::num::NonZeroU32::new(h).unwrap();
    let mut bad_records = Vec::with_capacity(103);
    for h in 1..=103u32 {
        let mut record = decoded_hints.block_hints(nz(h)).unwrap().clone();
        if h == 5 {
            record = elo::swiftsync::EliasFano::empty();
        }
        bad_records.push(record);
    }
    let bad_hints = elo::swiftsync::Hintsfile::new_for_network(
        elo::chainparams::Network::Regtest.magic(),
        bad_records,
    )
    .unwrap();
    let mut bad_bytes = Vec::new();
    bad_hints.encode(&mut bad_bytes);
    let bad_hints_path = server_dir.0.join("bad-hints-103.bin");
    std::fs::write(&bad_hints_path, &bad_bytes).unwrap();

    let bad_dir = TempDir::new("swiftsync-e2e-bad-hints");
    let bad_node = Elo::start(
        &bad_dir,
        &[
            "--connect",
            &server_p2p,
            "--swiftsync",
            bad_hints_path.to_str().unwrap(),
        ],
    );
    wait_for_block_count(&bad_node, 105);
    let bad_tip = String::from(text(&bad_node.result("getbestblockhash", "[]"), "result"));
    let bad_utxo = bad_node.result("gettxoutsetinfo", "[]");
    let bad_hash_serialized = String::from(text(&bad_utxo, "hash_serialized_3"));
    assert_eq!(bad_tip, expected_tip);
    assert_eq!(bad_hash_serialized, expected_hash_serialized);
    let bad_logs = bad_node.stop();
    assert!(
        !bad_logs
            .iter()
            .any(|line| line.contains("event=swiftsync_complete ")),
        "did not expect swiftsync_complete log after fallback in {bad_logs:?}"
    );

    let fresh_after_bad_dir = TempDir::new("swiftsync-e2e-fresh-normal");
    let fresh_node = Elo::start(&fresh_after_bad_dir, &["--connect", &server_p2p]);
    wait_for_block_count(&fresh_node, 105);
    assert_eq!(
        text(&fresh_node.result("getbestblockhash", "[]"), "result"),
        expected_tip
    );
    fresh_node.stop();

    server.stop();

    let no_bspent_server_dir = TempDir::new("swiftsync-e2e-no-bspent");
    let no_bspent_server = Elo::start(
        &no_bspent_server_dir,
        &["--listen", "--bind", "127.0.0.1:0"],
    );
    let no_bspent_p2p = no_bspent_server.p2p.unwrap().to_string();
    no_bspent_server.result("generateblock", r#"["raw(51)",[]]"#);

    let missing_peer_dir = TempDir::new("swiftsync-e2e-missing-peer");
    let (missing_code, missing_out) = run_elo_expect_failure(
        &missing_peer_dir,
        &[
            "--connect",
            &no_bspent_p2p,
            "--swiftsync",
            hints_path.to_str().unwrap(),
        ],
        "regtest",
    );
    assert_ne!(missing_code, 0);
    assert!(
        missing_out.contains("spent coins") && missing_out.contains("not falling back"),
        "{missing_out}"
    );
    no_bspent_server.stop();
}

#[test]
fn bspent_pruned_block_refused_with_notfound_distinct_from_stall() {
    let dir = TempDir::new("swiftsync-pruned-bspent");
    let node = Elo::start(
        &dir,
        &[
            "--listen",
            "--bind",
            "127.0.0.1:0",
            "--serve-bspent",
            "--prune",
            "1",
        ],
    );
    let p2p_addr = node.p2p.unwrap();
    for _ in 0..305 {
        node.result("generateblock", r#"["raw(51)",[]]"#);
    }
    let h1 = String::from(text(&node.result("getblockhash", "[1]"), "result"));
    let h305 = String::from(text(&node.result("getblockhash", "[305]"), "result"));

    let _ = node.result("pruneblockchain", "[10]");

    let decode_hash = |hex: &str| -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[31 - i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    };
    let send_v1 = |stream: &mut std::net::TcpStream, cmd: &str, payload: &[u8]| {
        let mut header = [0u8; 24];
        header[..4].copy_from_slice(&elo::chainparams::Network::Regtest.magic());
        header[4..4 + cmd.len()].copy_from_slice(cmd.as_bytes());
        header[16..20].copy_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
        let checksum = bitcoin_hashes::sha256d::Hash::hash(payload);
        header[20..24].copy_from_slice(&checksum.as_byte_array()[..4]);
        stream.write_all(&header).unwrap();
        stream.write_all(payload).unwrap();
    };
    let recv_v1 = |stream: &mut std::net::TcpStream| -> (String, Vec<u8>) {
        let mut header = [0u8; 24];
        stream.read_exact(&mut header).unwrap();
        let cmd_end = header[4..16].iter().position(|&b| b == 0).unwrap_or(12);
        let cmd = String::from_utf8(header[4..4 + cmd_end].to_vec()).unwrap();
        let len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).unwrap();
        (cmd, payload)
    };

    let mut stream = std::net::TcpStream::connect(p2p_addr).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut ver = Vec::new();
    70016_i32.to_le_bytes().iter().for_each(|&b| ver.push(b));
    0_u64.to_le_bytes().iter().for_each(|&b| ver.push(b));
    1_700_000_000_i64
        .to_le_bytes()
        .iter()
        .for_each(|&b| ver.push(b));
    ver.extend_from_slice(&[0u8; 26]);
    ver.extend_from_slice(&[0u8; 26]);
    99_999_u64.to_le_bytes().iter().for_each(|&b| ver.push(b));
    ver.push(0);
    0_i32.to_le_bytes().iter().for_each(|&b| ver.push(b));
    ver.push(0);
    send_v1(&mut stream, "version", &ver);

    let mut got_verack = false;
    let mut got_version = false;
    while !(got_verack && got_version) {
        let (cmd, _payload) = recv_v1(&mut stream);
        if cmd == "version" {
            got_version = true;
            send_v1(&mut stream, "verack", &[]);
        } else if cmd == "verack" {
            got_verack = true;
        }
    }

    let hash_305 = decode_hash(&h305);
    let mut req_305 = Vec::with_capacity(33);
    req_305.push(1);
    req_305.extend_from_slice(&hash_305);
    send_v1(&mut stream, "getbspent", &req_305);
    loop {
        let (cmd, payload) = recv_v1(&mut stream);
        if cmd == "bspent" {
            assert_eq!(payload[0], 1);
            assert_eq!(&payload[1..33], &hash_305);
            break;
        }
    }

    let unknown_hash = [0xee; 32];
    let mut req_unknown = Vec::with_capacity(33);
    req_unknown.push(1);
    req_unknown.extend_from_slice(&unknown_hash);
    send_v1(&mut stream, "getbspent", &req_unknown);
    loop {
        let (cmd, payload) = recv_v1(&mut stream);
        if cmd == "notfound" {
            assert_eq!(payload[0], 1);
            assert_eq!(
                u32::from_le_bytes(payload[1..5].try_into().unwrap()),
                0x0200_0002
            );
            assert_eq!(&payload[5..37], &unknown_hash);
            break;
        }
    }

    let hash_1 = decode_hash(&h1);
    let mut req_1 = Vec::with_capacity(33);
    req_1.push(1);
    req_1.extend_from_slice(&hash_1);
    send_v1(&mut stream, "getbspent", &req_1);
    loop {
        let (cmd, payload) = recv_v1(&mut stream);
        if cmd == "notfound" {
            assert_eq!(payload[0], 1);
            assert_eq!(
                u32::from_le_bytes(payload[1..5].try_into().unwrap()),
                0x0200_0002
            );
            assert_eq!(&payload[5..37], &hash_1);
            break;
        }
        if cmd == "bspent" {
            assert_eq!(&payload[1..33], &hash_1);
            break;
        }
    }

    node.stop();
}

#[test]
fn descriptor_rpc_diagnostics_redact_keys_and_document_scan_ranges() {
    let datadir = TempDir::new("descriptor-diag");
    let elo = Elo::start(&datadir, &[]);

    let mistyped_wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENX";
    for (method, params) in [
        ("getdescriptorinfo", format!(r#"["wpkh({mistyped_wif})"]"#)),
        (
            "getdescriptorinfo",
            format!(r#"["multi({mistyped_wif},abc)"]"#),
        ),
        (
            "scantxoutset",
            format!(r#"["start",[{{"{mistyped_wif}":"raw(51)"}}]]"#),
        ),
        ("createmultisig", format!(r#"[1,["{mistyped_wif}"]]"#)),
        ("createmultisig", format!(r#"[1,["abc"],"{mistyped_wif}"]"#)),
    ] {
        let reply = elo.call(method, &params);
        assert!(reply.contains("\"code\":-5"), "{reply}");
        assert!(!reply.contains(mistyped_wif), "{reply}");
    }

    let sample_pk = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let info_reply = elo.result("getdescriptorinfo", &format!(r#"["wpkh({sample_pk})"]"#));
    let expected_checksum = text(&info_reply, "checksum");
    let bad_csum_reply = elo.call(
        "getdescriptorinfo",
        &format!(r#"["wpkh({sample_pk})#aaaaaaaa"]"#),
    );
    assert!(bad_csum_reply.contains("\"code\":-5"), "{bad_csum_reply}");
    assert!(bad_csum_reply.contains("aaaaaaaa"), "{bad_csum_reply}");
    assert!(
        bad_csum_reply.contains(expected_checksum),
        "{bad_csum_reply}"
    );

    let empty_ms_reply = elo.call("createmultisig", "[1,[]]");
    assert!(empty_ms_reply.contains("\"code\":-8"), "{empty_ms_reply}");
    assert!(empty_ms_reply.contains("At least one"), "{empty_ms_reply}");
    assert!(!empty_ms_reply.contains("> 20"), "{empty_ms_reply}");

    let bad_type_reply = elo.call(
        "createmultisig",
        &format!(r#"[1,["{sample_pk}"],"taproot"]"#),
    );
    assert!(bad_type_reply.contains("\"code\":-5"), "{bad_type_reply}");
    assert!(bad_type_reply.contains("legacy"), "{bad_type_reply}");
    assert!(bad_type_reply.contains("p2sh-segwit"), "{bad_type_reply}");
    assert!(bad_type_reply.contains("bech32"), "{bad_type_reply}");

    for method in ["scantxoutset", "scanblocks", "getdescriptoractivity"] {
        let help_reply = elo.result("help", &format!(r#"["{method}"]"#));
        assert!(help_reply.contains("0 to 1000"), "{method}: {help_reply}");
        assert!(
            help_reply.contains("end or [begin, end]"),
            "{method}: {help_reply}"
        );
    }

    elo.stop();
}

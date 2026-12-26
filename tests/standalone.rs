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
        let (log_tx, log) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut lines = Vec::new();
            for line in stdout.lines().map_while(Result::ok) {
                if let Some(rest) = line.strip_prefix("level=info event=rpc address=") {
                    let _ = address_tx.send(String::from(rest.split(' ').next().unwrap()));
                }
                lines.push(line);
            }
            let _ = log_tx.send(lines);
        });
        Elo {
            process,
            address: address_rx.recv_timeout(TIMEOUT).unwrap().parse().unwrap(),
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
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        write!(
            stream,
            "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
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
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        write!(
            stream,
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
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
    assert!(line.ends_with(" rest=true"), "{line}");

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

    std::fs::write(&mempool_path, b"corrupt-mempool-file").unwrap();
    let elo = Elo::start(&datadir, &[]);
    let info = elo.result("getmempoolinfo", "[]");
    assert!(info.contains("\"size\":0,"), "{info}");
    let raw = elo.result("getrawmempool", "[]");
    assert!(raw.contains("\"result\":[]"), "{raw}");
    let log = elo.stop();
    assert!(
        log.iter().any(|line| {
            line == "level=warn event=peer_cache file=mempool.dat action=reset reason=corrupt"
        }),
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

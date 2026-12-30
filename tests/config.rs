fn temp_dir(name: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "elo-cli-config-test-{}-{}-{name}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn missing_explicit_conf_exits_with_code_1() {
    let dir = temp_dir("missing");
    let missing = dir.join("missing.toml");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--conf", missing.to_str().unwrap(), "mainnet"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    std::fs::remove_dir_all(&dir).unwrap();
}

fn config_diagnostic(flag: &str, path: &std::path::Path) -> String {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg(flag)
        .arg(path)
        .arg("mainnet")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
    assert!(!stderr.contains("usage: elo"), "{stderr}");
    assert!(!stderr.contains("--help"), "{stderr}");
    stderr
}

#[test]
fn invalid_toml_config_exits_with_code_2() {
    let dir = temp_dir("invalid");
    let invalid = dir.join("invalid.toml");
    std::fs::write(&invalid, "unknown_key = true\n").unwrap();
    let stderr = config_diagnostic("--conf", &invalid);
    assert!(
        stderr.contains(&format!(
            "elo: {}:1: unknown key 'unknown_key'",
            invalid.display()
        )),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn autoloaded_config_semantic_error_reports_path_line_and_omits_usage() {
    let dir = temp_dir("autoload-semantic");
    let config_path = dir.join("elo.toml");
    std::fs::write(&config_path, "v1 = true\nrpc = \"not-an-addr\"\n").unwrap();
    let stderr = config_diagnostic("--datadir", &dir);
    assert!(
        stderr.contains(&format!(
            "elo: {}:2: invalid address 'not-an-addr' for 'rpc'",
            config_path.display()
        )),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn inactive_network_section_error_reports_path_line_and_omits_usage() {
    let dir = temp_dir("inactive-section");
    let config_path = dir.join("elo.toml");
    std::fs::write(
        &config_path,
        "[main]\nv1 = true\n\n[testnet4]\nscript-threads = 0\n",
    )
    .unwrap();
    let stderr = config_diagnostic("--conf", &config_path);
    assert!(
        stderr.contains(&format!(
            "elo: {}:5: invalid value '0' for 'script-threads'",
            config_path.display()
        )),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn config_cross_option_error_reports_path_line_and_omits_usage() {
    let dir = temp_dir("cross-option");
    let config_path = dir.join("elo.toml");
    std::fs::write(&config_path, "txindex = false\r\n[main]\r\ntxindex = true").unwrap();
    let stderr = config_diagnostic("--conf", &config_path);
    assert!(
        stderr.contains(&format!(
            "elo: {}:3: 'txindex' requires 'datadir'",
            config_path.display()
        )),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn config_error_escapes_control_characters_in_values() {
    let dir = temp_dir("escape");
    let path = dir.join("elo.toml");
    for key in ["rpc", "metrics"] {
        let text = format!(
            r#"[signet]
{key} = "bad\nline\r\u001b[0m"
"#
        );
        std::fs::write(&path, text).unwrap();
        let stderr = config_diagnostic("--conf", &path);
        assert!(stderr.starts_with(&format!("elo: {}:2: ", path.display())));
        assert!(stderr.contains(r"'bad\nline\r\u{1b}[0m'"), "{stderr:?}");
        assert!(stderr.contains(&format!("for '{key}'")), "{stderr:?}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cookie_collisions_report_the_setting_that_selected_the_path() {
    let dir = temp_dir("collision");
    let cookie = dir.join(".cookie");
    let temporary = dir.join(".cookie.tmp");
    let explicit = format!("rpc = 0\n[main]\nrpc-cookie = '{}'\n", cookie.display());
    let default = format!("datadir = '{}'\n[main]\nrpc = 0\n", dir.display());
    for (path, text, line, key) in [
        (&cookie, &explicit, 3, "rpc-cookie"),
        (&temporary, &explicit, 3, "rpc-cookie"),
        (&cookie, &default, 1, "datadir"),
        (&temporary, &default, 1, "datadir"),
    ] {
        std::fs::write(path, text).unwrap();
        let stderr = config_diagnostic("--conf", path);
        assert!(
            stderr.starts_with(&format!("elo: {}:{line}: ", path.display())),
            "{stderr}"
        );
        assert!(stderr.contains(&format!("'{key}'")), "{stderr}");
        assert!(stderr.contains("RPC cookie"), "{stderr}");
        assert_eq!(std::fs::read_to_string(path).unwrap(), *text);
        std::fs::remove_file(path).unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_flag_error_still_prints_usage() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--txindex", "mainnet"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("elo: '--txindex' requires '--datadir'"),
        "{stderr}"
    );
    assert!(stderr.contains("usage: elo"), "{stderr}");
    assert!(stderr.contains("--help"), "{stderr}");
}

fn startup_events(dir: &std::path::Path, args: &[&str]) -> (String, String) {
    use std::io::{BufRead, Read};

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .current_dir(dir)
        .args(args)
        .args(["--no-asmap", "--connect", "127.0.0.1:1", "regtest"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut lines = std::io::BufReader::new(stdout.take(2 * 16 * 1024)).lines();
        sender.send((lines.next(), lines.next())).unwrap();
    });
    let result = receiver.recv_timeout(std::time::Duration::from_secs(30));
    child.kill().unwrap();
    child.wait().unwrap();
    reader.join().unwrap();
    let (start, ready) = result.expect("timed out waiting for startup events");
    (
        start.expect("missing start event").unwrap(),
        ready.expect("missing ready event").unwrap(),
    )
}

fn assert_genesis_ready(ready: &str, indexes: &str) {
    let elapsed = ready
        .strip_prefix("level=info event=ready headers=0 blocks=0 hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206 elapsed_ms=")
        .and_then(|rest| rest.strip_suffix(indexes))
        .unwrap_or_else(|| panic!("unexpected ready event: {ready}"));
    assert!(!elapsed.is_empty(), "{ready}");
    assert!(elapsed.bytes().all(|byte| byte.is_ascii_digit()), "{ready}");
}

#[test]
fn in_memory_startup_emits_start_and_ready_at_genesis() {
    let (start, ready) = startup_events(std::path::Path::new("."), &["--script-threads", "2"]);
    assert_eq!(
        start,
        format!(
            "level=info event=start version={} network=regtest transport=v2 script_threads=2 storage=memory",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert_genesis_ready(&ready, "");
}

#[test]
fn datadir_startup_emits_start_with_auto_and_cli_config_and_ready_with_indexes() {
    let dir = temp_dir("startup-events");
    std::fs::write(dir.join("elo.toml"), "v1 = true\nscript-threads = 2\n").unwrap();
    let (start, ready) =
        startup_events(&dir, &["--datadir", ".", "--blockfilterindex", "--txindex"]);
    assert_eq!(
        start,
        format!(
            "level=info event=start version={} network=regtest transport=v1 script_threads=2 datadir=. config=./elo.toml config_source=auto",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert_genesis_ready(&ready, " blockfilter=0 txpos=0 txid=0");

    std::fs::write(
        dir.join("custom.toml"),
        "script-threads = 1\ndatadir = '.'\n",
    )
    .unwrap();
    let (start, ready) = startup_events(&dir, &["--conf", "custom.toml"]);
    assert_eq!(
        start,
        format!(
            "level=info event=start version={} network=regtest transport=v2 script_threads=1 datadir=. config=custom.toml config_source=cli",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert_genesis_ready(&ready, "");

    let (start, ready) = startup_events(
        &dir,
        &[
            "--datadir",
            ".",
            "--no-conf",
            "--script-threads",
            "1",
            "--txindex",
        ],
    );
    assert_eq!(
        start,
        format!(
            "level=info event=start version={} network=regtest transport=v2 script_threads=1 datadir=.",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert_genesis_ready(&ready, " txpos=0 txid=0");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn array_unknown_key_and_invalid_type_exit_with_code_2() {
    let dir = temp_dir("array-errors");
    let unknown = dir.join("unknown.toml");
    std::fs::write(&unknown, "peers = [\"127.0.0.1:18444\"]\n").unwrap();
    let stderr = config_diagnostic("--conf", &unknown);
    assert!(stderr.contains("unknown key 'peers'"), "{stderr}");

    let wrong_type = dir.join("wrong-type.toml");
    std::fs::write(&wrong_type, "peer = \"127.0.0.1:18444\"\n").unwrap();
    let stderr = config_diagnostic("--conf", &wrong_type);
    assert!(
        stderr.contains("expected array of strings for 'peer'"),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn peer_errors_report_the_item_line_and_escape_controls_even_in_inactive_sections() {
    let dir = temp_dir("peer-diagnostics");
    let path = dir.join("elo.toml");
    for key in ["peer", "connect"] {
        for section in ["[main]", "[signet]"] {
            std::fs::write(
                &path,
                format!(
                    r#"{section}
{key} = [
    "localhost",
    "bad\nline\r\u001b[0m",
]
"#
                ),
            )
            .unwrap();
            let stderr = config_diagnostic("--datadir", &dir);
            assert!(
                stderr.starts_with(&format!("elo: {}:4: invalid peer ", path.display())),
                "{stderr:?}"
            );
            assert!(stderr.contains(r"'bad\nline\r\u{1b}[0m'"), "{stderr:?}");
            assert!(stderr.contains(&format!("for '{key}'")), "{stderr}");
        }
        std::fs::write(
            &path,
            format!("{key} = ['127.0.0.1',\r\n '127.0.0.1:8333']"),
        )
        .unwrap();
        let stderr = config_diagnostic("--conf", &path);
        assert_eq!(
            stderr,
            format!(
                "elo: {}:2: duplicate peer '127.0.0.1:8333' for '{key}'\n",
                path.display()
            )
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn assert_regtest_dials_listener(
    conf: &std::path::Path,
    flags: &[&str],
    config: impl Fn(std::net::SocketAddr) -> String,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    std::fs::write(conf, config(listener.local_addr().unwrap())).unwrap();

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--conf", conf.to_str().unwrap()])
        .args(flags)
        .arg("regtest")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut connected = false;
    while std::time::Instant::now() < deadline {
        match listener.accept() {
            Ok(_) => {
                connected = true;
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("accepting regtest peer from {conf:?} {flags:?}: {error}");
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            let output = child.wait_with_output().unwrap();
            panic!(
                "elo exited early with {status}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        connected,
        "elo did not dial regtest peer from {conf:?} {flags:?}"
    );
}

#[test]
fn regtest_starts_from_conf_connect_and_multiline_peer_without_cli_flags() {
    let dir = temp_dir("regtest-conf");
    for key in ["connect", "peer"] {
        assert_regtest_dials_listener(&dir.join(format!("{key}.toml")), &[], |addr| {
            format!("[regtest]\n{key} = [\n  # local regtest peer\n  \"{addr}\",\n]\n")
        });
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn regtest_dials_its_peer_directly_when_the_global_proxy_is_cleared() {
    let dir = temp_dir("regtest-no-proxy");
    let dead_proxy = "proxy = \"127.0.0.1:1\"\n";
    assert_regtest_dials_listener(&dir.join("key.toml"), &[], |addr| {
        format!("{dead_proxy}[regtest]\nno-proxy = true\nconnect = [\"{addr}\"]\n")
    });
    assert_regtest_dials_listener(&dir.join("flag.toml"), &["--no-proxy"], |addr| {
        format!("{dead_proxy}[regtest]\nconnect = [\"{addr}\"]\n")
    });
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn proxy_onion_and_onlynet_config_errors_report_path_line_and_escape_controls() {
    let dir = temp_dir("proxy-diagnostics");
    let path = dir.join("elo.toml");
    for key in ["proxy", "onion"] {
        std::fs::write(
            &path,
            format!(
                r#"[signet]
{key} = "bad\nline\r\u001b[0m"
"#
            ),
        )
        .unwrap();
        let stderr = config_diagnostic("--conf", &path);
        assert!(
            stderr.starts_with(&format!(
                "elo: {}:2: invalid proxy address ",
                path.display()
            )),
            "{stderr:?}"
        );
        assert!(stderr.contains(r"'bad\nline\r\u{1b}[0m'"), "{stderr:?}");
        assert!(stderr.contains(&format!("for '{key}'")), "{stderr:?}");
    }

    std::fs::write(
        &path,
        r#"[main]
onlynet = [
  "ipv4",
  "bad\nnet\u001b[0m",
]
"#,
    )
    .unwrap();
    let stderr = config_diagnostic("--conf", &path);
    assert!(
        stderr.starts_with(&format!("elo: {}:4: invalid network ", path.display())),
        "{stderr:?}"
    );
    assert!(stderr.contains(r"'bad\nnet\u{1b}[0m'"), "{stderr:?}");

    std::fs::write(
        &path,
        "[main]\nonlynet = [\n  \"onion\",\n  \"onion\",\n]\n",
    )
    .unwrap();
    let stderr = config_diagnostic("--conf", &path);
    assert_eq!(
        stderr,
        format!(
            "elo: {}:4: duplicate network 'onion' for 'onlynet'\n",
            path.display()
        )
    );

    std::fs::write(&path, "[main]\nonlynet = []\n").unwrap();
    let stderr = config_diagnostic("--conf", &path);
    assert_eq!(
        stderr,
        format!(
            "elo: {}:2: expected non-empty array of strings for 'onlynet'\n",
            path.display()
        )
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn proxy_routing_validation_and_startup_events() {
    let tor_host = elo::net::NetAddr::TorV3([7u8; elo::net::TORV3_PUBKEY_LEN]).to_string();

    for (args, expected_fragments) in [
        (
            vec!["--onlynet", "onion", "mainnet"],
            vec!["--onlynet", "--proxy", "--onion"],
        ),
        (
            vec![
                "--connect",
                "127.0.0.1:18444",
                "--onlynet",
                "onion",
                "regtest",
            ],
            vec!["--connect", "--onlynet"],
        ),
        (
            vec!["--connect", tor_host.as_str(), "regtest"],
            vec!["--connect", "--proxy", "--onion"],
        ),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        for fragment in expected_fragments {
            assert!(
                stderr.contains(fragment),
                "expected '{fragment}' in stderr for {args:?}: {stderr}"
            );
        }
    }

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args([
            "--onlynet",
            "onion",
            "--onion",
            "127.0.0.1:9050",
            "--no-asmap",
            "--script-threads",
            "1",
            "mainnet",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    use std::io::BufRead;
    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut lines = Vec::new();
    for _ in 0..4 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        assert!(
            read > 0,
            "elo exited before emitting expected startup lines"
        );
        lines.push(line.trim_end().to_owned());
    }
    child.kill().unwrap();
    child.wait().unwrap();

    assert!(lines[0].starts_with("level=info event=start "), "{lines:?}");
    assert!(!lines[0].contains("onlynet="), "{lines:?}");
    assert!(!lines[0].contains("onion="), "{lines:?}");
    assert_eq!(
        lines[1],
        "level=info event=proxy onlynet=onion onion=127.0.0.1:9050"
    );
    assert!(lines[2].starts_with("level=info event=ready "), "{lines:?}");
    assert!(
        lines[3].starts_with("level=warn event=bootstrap reason="),
        "{lines:?}"
    );
    assert!(lines[3].contains("--peer"), "{lines:?}");
    assert!(lines[3].contains("--connect"), "{lines:?}");
    assert!(lines[3].contains("addrman.dat"), "{lines:?}");
}

#[test]
fn standalone_regtest_without_rpc_exits_with_code_2() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["regtest"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "elo: standalone regtest requires '--rpc' (with '--datadir', '--rpc-cookie', or '--rpc-auth'), '--listen'/'--bind', or '--peer'/'--connect' to dial a peer"
        ),
        "{stderr}"
    );
    assert!(stderr.contains("usage: elo"), "{stderr}");
    assert!(stderr.contains("--help"), "{stderr}");

    let dir = temp_dir("standalone-regtest-config");
    let conf = dir.join("elo.toml");
    std::fs::write(
        &conf,
        "peer = [\"127.0.0.1:18444\"]\n\n[regtest]\npeer = []\n",
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--conf", conf.to_str().unwrap(), "regtest"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        output.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
    assert!(
        stderr.contains(&format!(
            "elo: {}:4: standalone regtest requires 'rpc' (with 'datadir', 'rpc-cookie', or 'rpc-auth'), 'listen'/'bind', or 'peer'/'connect' to dial a peer",
            conf.display()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("usage: elo"), "{stderr}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn invalid_rpc_allowip_and_whitelist_options_exit_with_code_2() {
    let alice = "alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";
    for (args, expected) in [
        (
            &["--rpc-allowip", "10.0.0.0/24", "mainnet"][..],
            "'--rpc-allowip' requires '--rpc'",
        ),
        (
            &["--rpc-whitelist", "alice:getblockcount", "mainnet"][..],
            "'--rpc-whitelist' requires '--rpc'",
        ),
        (
            &["--no-rpc-whitelist-default", "mainnet"][..],
            "'--no-rpc-whitelist-default' requires '--rpc'",
        ),
        (
            &[
                "--rpc",
                "0",
                "--rpc-auth",
                alice,
                "--rpc-allowip",
                "10.0.0.0/33",
                "mainnet",
            ][..],
            "invalid value '10.0.0.0/33' for '--rpc-allowip'",
        ),
        (
            &[
                "--rpc",
                "0",
                "--rpc-auth",
                alice,
                "--rpc-whitelist",
                "alice:nonexistent",
                "mainnet",
            ][..],
            "unknown RPC method 'nonexistent' for '--rpc-whitelist'",
        ),
        (
            &[
                "--rpc",
                "0",
                "--rpc-auth",
                alice,
                "--rpc-whitelist",
                "alcie:getblockcount",
                "mainnet",
            ][..],
            "unknown RPC user 'alcie' for '--rpc-whitelist'",
        ),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}

#[test]
fn p2p_listen_validation_exits_with_code_2_and_active_listener_logs_event() {
    for (args, expected) in [
        (
            &["--listen", "--maxconnections", "19", "mainnet"][..],
            "'--maxconnections' value 19 leaves no inbound slots (expected 20..=135)",
        ),
        (
            &[
                "--listen",
                "--maxconnections",
                "8",
                "--connect",
                "127.0.0.1:8333",
                "mainnet",
            ][..],
            "'--maxconnections' value 8 leaves no inbound slots (expected 9..=135)",
        ),
        (
            &["--listen", "--maxconnections", "8", "regtest"][..],
            "'--maxconnections' value 8 leaves no inbound slots (expected 9..=135)",
        ),
        (
            &["--port", "8333", "mainnet"][..],
            "'--port' requires '--listen' or '--bind'",
        ),
        (
            &["--maxconnections", "50", "mainnet"][..],
            "'--maxconnections' requires '--listen' or '--bind'",
        ),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(
            output.stdout.is_empty(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args([
            "--listen",
            "--bind",
            "127.0.0.1:0",
            "--no-asmap",
            "--script-threads",
            "1",
            "regtest",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    use std::io::BufRead;
    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut lines = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        assert!(
            read > 0,
            "elo exited before emitting expected startup lines"
        );
        lines.push(line.trim_end().to_owned());
    }
    child.kill().unwrap();
    child.wait().unwrap();

    assert!(lines[0].starts_with("level=info event=start "), "{lines:?}");
    assert!(lines[1].starts_with("level=info event=ready "), "{lines:?}");
    assert!(
        lines[2].starts_with("level=info event=p2p_listen address=127.0.0.1:"),
        "{lines:?}"
    );
    assert!(
        lines[2].ends_with(" inbound_slots=127 max_connections=135"),
        "{lines:?}"
    );

    let dir = temp_dir("no-listen-override");
    let conf = dir.join("elo.toml");
    std::fs::write(&conf, "listen = true\nport = 8333\nmaxconnections = 64\n").unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args([
            "--conf",
            conf.to_str().unwrap(),
            "--no-listen",
            "--rpc",
            "127.0.0.1:0",
            "--rpc-cookie",
            dir.join("cookie").to_str().unwrap(),
            "--no-asmap",
            "--script-threads",
            "1",
            "regtest",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut lines = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        assert!(
            read > 0,
            "elo exited before emitting expected startup lines"
        );
        lines.push(line.trim_end().to_owned());
    }
    let signal_status = std::process::Command::new("kill")
        .args(["-s", "TERM"])
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(signal_status.success());

    const OUTPUT_LINES_MAX: usize = 64;
    let mut saw_eof = false;
    for _ in 0..OUTPUT_LINES_MAX {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        if read == 0 {
            saw_eof = true;
            break;
        }
        lines.push(line.trim_end().to_owned());
    }
    assert!(saw_eof, "elo emitted too many lines on shutdown: {lines:?}");
    let exit_status = child.wait().unwrap();
    assert_eq!(exit_status.code(), Some(0), "{lines:?}");

    assert!(lines[0].starts_with("level=info event=start "), "{lines:?}");
    assert!(lines[1].starts_with("level=info event=ready "), "{lines:?}");
    assert!(lines[2].starts_with("level=info event=rpc "), "{lines:?}");
    assert!(
        !lines.iter().any(|l| l.contains("event=p2p_listen")),
        "{lines:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

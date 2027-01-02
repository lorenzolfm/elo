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

    for (key, line) in [
        ("no-metrics", "no-metrics = false"),
        ("no-rpc", "no-rpc = false"),
        ("no-rpc-cookie", "no-rpc-cookie = false"),
    ] {
        std::fs::write(&path, format!("[main]\n{line}\n")).unwrap();
        let stderr = config_diagnostic("--conf", &path);
        assert_eq!(
            stderr,
            format!(
                "elo: {}:2: '{key}' accepts only 'true' (remove the key to keep the inherited setting)\n",
                path.display()
            )
        );
    }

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
    assert!(
        lines[2].starts_with("level=warn event=bootstrap reason="),
        "{lines:?}"
    );
    assert!(lines[2].contains("--peer"), "{lines:?}");
    assert!(lines[2].contains("--connect"), "{lines:?}");
    assert!(lines[2].contains("addrman.dat"), "{lines:?}");
    assert!(lines[3].starts_with("level=info event=ready "), "{lines:?}");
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
    assert!(
        lines[1].starts_with("level=info event=p2p_listen address=127.0.0.1:"),
        "{lines:?}"
    );
    assert!(
        lines[1].ends_with(" inbound_slots=127 max_connections=135"),
        "{lines:?}"
    );
    assert!(lines[2].starts_with("level=info event=ready "), "{lines:?}");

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
    assert!(lines[1].starts_with("level=info event=rpc "), "{lines:?}");
    assert!(lines[2].starts_with("level=info event=ready "), "{lines:?}");
    assert!(
        !lines.iter().any(|l| l.contains("event=p2p_listen")),
        "{lines:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn occupied_listener_ports_fail_before_opening_storage() {
    let blocker = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied = blocker.local_addr().unwrap().to_string();

    let cases: &[(&str, Vec<&str>, &str)] = &[
        (
            "p2p",
            vec!["--listen", "--bind", &occupied],
            "level=error event=exit reason=\"p2p: ",
        ),
        (
            "metrics",
            vec!["--metrics", &occupied, "--connect", "127.0.0.1:1"],
            "level=error event=exit reason=\"metrics: ",
        ),
        (
            "electrum",
            vec![
                "--electrum",
                &occupied,
                "--electrumindex",
                "--txindex",
                "--connect",
                "127.0.0.1:1",
            ],
            "level=error event=exit reason=\"electrum: ",
        ),
        (
            "zmq",
            vec!["--zmqpubhashblock", &occupied, "--connect", "127.0.0.1:1"],
            "level=error event=exit reason=\"zmq: ",
        ),
        (
            "rpc",
            vec!["--rpc", &occupied],
            "level=error event=exit reason=\"rpc: ",
        ),
    ];

    for (name, extra_args, expected_exit_prefix) in cases {
        let dir = temp_dir(&format!("port-conflict-{name}"));
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .arg("--datadir")
            .arg(&dir)
            .args(["--no-asmap", "--script-threads", "1"])
            .args(extra_args)
            .arg("regtest")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{name}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert!(
            lines.len() == 2,
            "{name}: expected start and exit lines only, got {lines:?}"
        );
        assert!(
            lines[0].starts_with("level=info event=start "),
            "{name}: {lines:?}"
        );
        assert!(
            lines[1].starts_with(expected_exit_prefix),
            "{name}: {lines:?}"
        );
        assert!(!stdout.contains("event=ready"), "{name}: {stdout}");
        assert!(
            !dir.join("regtest").exists(),
            "{name}: storage directory was created despite port conflict"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
    drop(blocker);
}

#[test]
fn ready_event_logs_after_all_listeners_and_rpc_cookie() {
    use std::io::BufRead;

    let dir = temp_dir("ready-after-listeners");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--listen",
            "--bind",
            "127.0.0.1:0",
            "--metrics",
            "127.0.0.1:0",
            "--rpc",
            "127.0.0.1:0",
            "--electrum",
            "127.0.0.1:0",
            "--electrumindex",
            "--txindex",
            "--zmqpubhashblock",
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

    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut lines = Vec::new();
    const STARTUP_LINES_MAX: usize = 32;
    let mut saw_ready = false;
    for _ in 0..STARTUP_LINES_MAX {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        assert!(
            read > 0,
            "elo exited before emitting event=ready: {lines:?}"
        );
        let trimmed = line.trim_end().to_owned();
        let is_ready = trimmed.starts_with("level=info event=ready ");
        lines.push(trimmed);
        if is_ready {
            saw_ready = true;
            break;
        }
    }
    assert!(saw_ready, "did not observe event=ready: {lines:?}");

    let cookie_path = dir.join("regtest").join(".cookie");
    let cookie = std::fs::read_to_string(&cookie_path)
        .unwrap_or_else(|error| panic!("RPC cookie missing at event=ready: {error}"));
    assert!(cookie.starts_with("__cookie__:"), "{cookie:?}");

    let signal_status = std::process::Command::new("kill")
        .args(["-s", "TERM"])
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(signal_status.success());
    let exit_status = child.wait().unwrap();
    assert_eq!(exit_status.code(), Some(0), "{lines:?}");

    assert!(lines[0].starts_with("level=info event=start "), "{lines:?}");
    assert!(
        lines.last().unwrap().starts_with("level=info event=ready "),
        "{lines:?}"
    );
    let ready_index = lines.len() - 1;
    for expected in [
        "level=info event=metrics address=127.0.0.1:",
        "level=info event=rpc address=127.0.0.1:",
        "level=info event=zmq topic=hashblock address=127.0.0.1:",
        "level=info event=electrum address=127.0.0.1:",
        "level=info event=p2p_listen address=127.0.0.1:",
    ] {
        let position = lines
            .iter()
            .position(|line| line.starts_with(expected))
            .unwrap_or_else(|| panic!("missing {expected} in {lines:?}"));
        assert!(
            position < ready_index,
            "{expected} was not before ready: {lines:?}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn post_open_startup_failure_skips_utxo_flush_and_ready_event() {
    let dir = temp_dir("post-open-startup-failure");
    let blocked_cookie = dir.join("blocked-cookie");
    std::fs::create_dir(&blocked_cookie).unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--rpc",
            "127.0.0.1:0",
            "--rpc-cookie",
            blocked_cookie.to_str().unwrap(),
            "--no-asmap",
            "--script-threads",
            "1",
            "regtest",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("level=info event=start "), "{lines:?}");
    assert!(
        lines[1].starts_with("level=error event=exit reason=\"rpc: "),
        "{lines:?}"
    );
    assert!(!stdout.contains("event=ready"), "{stdout}");
    assert!(!stdout.contains("utxo_flush"), "{stdout}");
    assert!(dir.join("regtest").exists());
    assert!(!dir.join("regtest").join("mempool.dat").exists());
    assert!(!dir.join("regtest").join("fee_estimates.dat").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn locked_datadir_with_different_ports_preserves_running_cookie() {
    use std::io::BufRead;

    let dir = temp_dir("locked-datadir-cookie");
    let mut first = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--rpc",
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

    let mut reader = std::io::BufReader::new(first.stdout.take().unwrap());
    const STARTUP_LINES_MAX: usize = 16;
    let mut saw_ready = false;
    for _ in 0..STARTUP_LINES_MAX {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        assert!(read > 0, "first elo exited before event=ready");
        if line.starts_with("level=info event=ready ") {
            saw_ready = true;
            break;
        }
    }
    assert!(saw_ready);

    let cookie_path = dir.join("regtest").join(".cookie");
    let cookie_before = std::fs::read_to_string(&cookie_path).unwrap();

    let second = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--rpc",
            "127.0.0.1:0",
            "--listen",
            "--bind",
            "127.0.0.1:0",
            "--no-asmap",
            "--script-threads",
            "1",
            "regtest",
        ])
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(1), "{second:?}");
    let second_stdout = String::from_utf8(second.stdout).unwrap();
    assert!(
        second_stdout.contains("level=error event=exit reason=\"storage: "),
        "{second_stdout}"
    );
    assert!(!second_stdout.contains("event=ready"), "{second_stdout}");

    let cookie_after = std::fs::read_to_string(&cookie_path).unwrap();
    assert_eq!(cookie_before, cookie_after);

    let signal_status = std::process::Command::new("kill")
        .args(["-s", "TERM"])
        .arg(first.id().to_string())
        .status()
        .unwrap();
    assert!(signal_status.success());
    let exit_status = first.wait().unwrap();
    assert_eq!(exit_status.code(), Some(0));
    std::fs::remove_dir_all(&dir).unwrap();
}

const TEST_ELECTRUM_TLS_CERT: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmjCCAUGgAwIBAgIUdNTxOzIbTE7a2t07AcGBEQqlgvswCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIzMDE1NDQzNVoYDzIxMjYxMjA2
MTU0NDM1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASfgSmwSa+yB4F3M7Bfrb8NwhMRjF/2uSfXS2tPmV+2eGlcr1DZSD6/
O70MGmU6sCqmVSivTHle2UWHSOjPbrRio28wbTAdBgNVHQ4EFgQUvXDROEr/N7qk
I6x5YwElmR8h8l0wHwYDVR0jBBgwFoAUvXDROEr/N7qkI6x5YwElmR8h8l0wDwYD
VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI
zj0EAwIDRwAwRAIgdxDBNM63CJa6hNXCO6vl4DRPQOnryn0IHY3GrQPpTlICID9k
KzyBoXEb7/oIfx55TJi0pnU/P6K3Xq3tQ7HTJqtc
-----END CERTIFICATE-----
";

const TEST_ELECTRUM_TLS_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQP+Sb3zKGr4fxe/O
9p0NVA+/AsoRZxgzGEECgZOWbUWhRANCAASfgSmwSa+yB4F3M7Bfrb8NwhMRjF/2
uSfXS2tPmV+2eGlcr1DZSD6/O70MGmU6sCqmVSivTHle2UWHSOjPbrRi
-----END PRIVATE KEY-----
";

const TEST_ELECTRUM_TLS_MISMATCH_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgM8aX5jlXQEejeygs
OztmHh3YLEBv6zeKmr7GjjgGH7KhRANCAASa4u5r9O+q8VBQxE079kHX8M50Epw8
kcweHjyKT461gtNvI6WO3hF2OugpQqOL+HNwjgq6IymLUejH6zHP0h42
-----END PRIVATE KEY-----
";

#[test]
fn electrum_tls_non_loopback_omits_exposed_warning_and_rejects_mismatched_key() {
    use std::io::BufRead;

    let dir = temp_dir("electrum-tls-startup");
    let cert_path = dir.join("electrum.crt");
    let key_path = dir.join("electrum.key");
    let mismatch_key_path = dir.join(format!("{}.key", "mismatch".repeat(24)));
    std::fs::write(&cert_path, TEST_ELECTRUM_TLS_CERT).unwrap();
    std::fs::write(&key_path, TEST_ELECTRUM_TLS_KEY).unwrap();
    std::fs::write(&mismatch_key_path, TEST_ELECTRUM_TLS_MISMATCH_KEY).unwrap();

    let mismatch = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--rpc",
            "127.0.0.1:0",
            "--txindex",
            "--electrumindex",
            "--electrum-tls",
            "127.0.0.1:0",
            "--electrum-tls-cert",
        ])
        .arg(&cert_path)
        .arg("--electrum-tls-key")
        .arg(&mismatch_key_path)
        .args(["--no-asmap", "--script-threads", "1", "regtest"])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(1), "{mismatch:?}");
    let mismatch_stdout = String::from_utf8(mismatch.stdout).unwrap();
    assert!(
        mismatch_stdout.contains("level=error event=exit reason=\"electrum-tls: "),
        "{mismatch_stdout}"
    );
    assert!(
        mismatch_stdout.contains("--electrum-tls-cert"),
        "{mismatch_stdout}"
    );
    assert!(
        mismatch_stdout.contains("--electrum-tls-key"),
        "{mismatch_stdout}"
    );
    assert!(
        mismatch_stdout.contains("private key does not match certificate public key"),
        "{mismatch_stdout}"
    );

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--rpc",
            "127.0.0.1:0",
            "--txindex",
            "--electrumindex",
            "--electrum-tls",
            "0.0.0.0:0",
            "--electrum-tls-cert",
        ])
        .arg(&cert_path)
        .arg("--electrum-tls-key")
        .arg(&key_path)
        .args([
            "--electrum-public-host",
            "example.org",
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
    let mut saw_ready = false;
    for _ in 0..32 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        assert!(read > 0, "elo exited before event=ready: {lines:?}");
        let trimmed = line.trim_end().to_owned();
        let is_ready = trimmed.starts_with("level=info event=ready ");
        lines.push(trimmed);
        if is_ready {
            saw_ready = true;
            break;
        }
    }
    assert!(saw_ready, "did not observe event=ready: {lines:?}");

    let signal_status = std::process::Command::new("kill")
        .args(["-s", "TERM"])
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(signal_status.success());
    let exit_status = child.wait().unwrap();
    assert_eq!(exit_status.code(), Some(0), "{lines:?}");

    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("level=info event=electrum_tls address=0.0.0.0:")),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("event=electrum_exposed")),
        "{lines:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn electrum_ws_and_wss_startup_logs_and_exposed_warning() {
    use std::io::BufRead;

    let dir = temp_dir("electrum-ws-wss-startup");
    let cert_path = dir.join("electrum.crt");
    let key_path = dir.join("electrum.key");
    let mismatch_key_path = dir.join("mismatch.key");
    std::fs::write(&cert_path, TEST_ELECTRUM_TLS_CERT).unwrap();
    std::fs::write(&key_path, TEST_ELECTRUM_TLS_KEY).unwrap();
    std::fs::write(&mismatch_key_path, TEST_ELECTRUM_TLS_MISMATCH_KEY).unwrap();

    let mismatch = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--rpc",
            "127.0.0.1:0",
            "--txindex",
            "--electrumindex",
            "--electrum-wss",
            "127.0.0.1:0",
            "--electrum-wss-cert",
        ])
        .arg(&cert_path)
        .arg("--electrum-wss-key")
        .arg(&mismatch_key_path)
        .args(["--no-asmap", "--script-threads", "1", "regtest"])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(1), "{mismatch:?}");
    let mismatch_stdout = String::from_utf8(mismatch.stdout).unwrap();
    assert!(
        mismatch_stdout.contains("level=error event=exit reason=\"electrum-wss: "),
        "{mismatch_stdout}"
    );
    assert!(
        mismatch_stdout.contains("--electrum-wss-cert"),
        "{mismatch_stdout}"
    );
    assert!(
        mismatch_stdout.contains("--electrum-wss-key"),
        "{mismatch_stdout}"
    );
    assert!(
        mismatch_stdout.contains("private key does not match certificate public key"),
        "{mismatch_stdout}"
    );

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--rpc",
            "127.0.0.1:0",
            "--txindex",
            "--electrumindex",
            "--electrum-wss",
            "0.0.0.0:0",
            "--electrum-wss-cert",
        ])
        .arg(&cert_path)
        .arg("--electrum-wss-key")
        .arg(&key_path)
        .args(["--no-asmap", "--script-threads", "1", "regtest"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut lines = Vec::new();
    let mut saw_ready = false;
    for _ in 0..32 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).unwrap();
        assert!(read > 0, "elo exited before event=ready: {lines:?}");
        let trimmed = line.trim_end().to_owned();
        let is_ready = trimmed.starts_with("level=info event=ready ");
        lines.push(trimmed);
        if is_ready {
            saw_ready = true;
            break;
        }
    }
    assert!(saw_ready, "did not observe event=ready: {lines:?}");

    let signal_status = std::process::Command::new("kill")
        .args(["-s", "TERM"])
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(signal_status.success());
    let exit_status = child.wait().unwrap();
    assert_eq!(exit_status.code(), Some(0), "{lines:?}");

    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("level=info event=electrum_wss address=0.0.0.0:")),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("event=electrum_exposed")),
        "{lines:?}"
    );

    let mut ws_child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--datadir")
        .arg(&dir)
        .args([
            "--rpc",
            "127.0.0.1:0",
            "--txindex",
            "--electrumindex",
            "--electrum-ws",
            "0.0.0.0:0",
            "--no-asmap",
            "--script-threads",
            "1",
            "regtest",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut ws_reader = std::io::BufReader::new(ws_child.stdout.take().unwrap());
    let mut ws_lines = Vec::new();
    let mut saw_ws_ready = false;
    for _ in 0..32 {
        let mut line = String::new();
        let read = ws_reader.read_line(&mut line).unwrap();
        assert!(read > 0, "elo exited before event=ready: {ws_lines:?}");
        let trimmed = line.trim_end().to_owned();
        let is_ready = trimmed.starts_with("level=info event=ready ");
        ws_lines.push(trimmed);
        if is_ready {
            saw_ws_ready = true;
            break;
        }
    }
    assert!(saw_ws_ready, "did not observe event=ready: {ws_lines:?}");

    let signal_status = std::process::Command::new("kill")
        .args(["-s", "TERM"])
        .arg(ws_child.id().to_string())
        .status()
        .unwrap();
    assert!(signal_status.success());
    let exit_status = ws_child.wait().unwrap();
    assert_eq!(exit_status.code(), Some(0), "{ws_lines:?}");

    assert!(
        ws_lines
            .iter()
            .any(|line| line.starts_with("level=info event=electrum_ws address=0.0.0.0:")),
        "{ws_lines:?}"
    );
    assert!(
        ws_lines
            .iter()
            .any(|line| line.starts_with("level=warn event=electrum_exposed address=0.0.0.0:")),
        "{ws_lines:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

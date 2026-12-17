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

#[test]
fn invalid_toml_config_exits_with_code_2() {
    let dir = temp_dir("invalid");
    let invalid = dir.join("invalid.toml");
    std::fs::write(&invalid, "unknown_key = true\n").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--conf", invalid.to_str().unwrap(), "mainnet"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown key 'unknown_key'"), "{stderr}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn array_unknown_key_and_invalid_type_exit_with_code_2() {
    let dir = temp_dir("array-errors");
    let unknown = dir.join("unknown.toml");
    std::fs::write(&unknown, "peers = [\"127.0.0.1:18444\"]\n").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--conf", unknown.to_str().unwrap(), "regtest"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unknown key 'peers'"), "{stderr}");

    let wrong_type = dir.join("wrong-type.toml");
    std::fs::write(&wrong_type, "peer = \"127.0.0.1:18444\"\n").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--conf", wrong_type.to_str().unwrap(), "regtest"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("expected array of strings for 'peer'"),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn regtest_starts_from_conf_connect_and_multiline_peer_without_cli_flags() {
    let dir = temp_dir("regtest-conf");
    for (name, key) in [("connect.toml", "connect"), ("peer.toml", "peer")] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let conf = dir.join(name);
        std::fs::write(
            &conf,
            format!("[regtest]\n{key} = [\n  # local regtest peer\n  \"{addr}\",\n]\n"),
        )
        .unwrap();

        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
            .args(["--conf", conf.to_str().unwrap(), "regtest"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut connected = false;
        while std::time::Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
                connected = true;
                break;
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

        let _ = child.kill();
        let _ = child.wait();
        assert!(connected, "elo did not dial regtest peer from {name}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

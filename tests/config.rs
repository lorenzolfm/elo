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

fn spawn_and_read_two_lines(args: &[&str]) -> (String, String) {
    use std::io::BufRead;

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = std::io::BufReader::new(stdout);
    let mut first = String::new();
    let mut second = String::new();
    reader.read_line(&mut first).unwrap();
    reader.read_line(&mut second).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    (
        first.trim_end_matches('\n').to_owned(),
        second.trim_end_matches('\n').to_owned(),
    )
}

#[test]
fn in_memory_startup_emits_start_and_ready_at_genesis() {
    let (start, ready) = spawn_and_read_two_lines(&[
        "--no-asmap",
        "--script-threads",
        "2",
        "--connect",
        "127.0.0.1:1",
        "regtest",
    ]);
    assert_eq!(
        start,
        format!(
            "level=info event=start version={} network=regtest transport=v2 script_threads=2 storage=memory",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert!(
        ready.starts_with(
            "level=info event=ready headers=0 blocks=0 hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206 elapsed_ms="
        ),
        "{ready}"
    );
    assert!(!ready.contains("blockfilter="), "{ready}");
    assert!(!ready.contains("txpos="), "{ready}");
    assert!(!ready.contains("txid="), "{ready}");
}

#[test]
fn datadir_startup_emits_start_with_auto_and_cli_config_and_ready_with_indexes() {
    let dir = temp_dir("startup-events");
    let dir_str = dir.to_str().unwrap();
    let auto_conf = dir.join("elo.toml");
    std::fs::write(&auto_conf, "v1 = true\nscript-threads = 2\n").unwrap();

    let (start, ready) = spawn_and_read_two_lines(&[
        "--datadir",
        dir_str,
        "--blockfilterindex",
        "--txindex",
        "--no-asmap",
        "--connect",
        "127.0.0.1:1",
        "regtest",
    ]);
    assert_eq!(
        start,
        format!(
            "level=info event=start version={} network=regtest transport=v1 script_threads=2 datadir={dir_str} config={} config_source=auto",
            env!("CARGO_PKG_VERSION"),
            auto_conf.display()
        )
    );
    assert!(
        ready.starts_with(
            "level=info event=ready headers=0 blocks=0 hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206 elapsed_ms="
        ),
        "{ready}"
    );
    assert!(ready.ends_with(" blockfilter=0 txpos=0 txid=0"), "{ready}");

    let cli_conf = dir.join("custom.toml");
    std::fs::write(&cli_conf, "script-threads = 1\n").unwrap();
    let (start_cli, ready_cli) = spawn_and_read_two_lines(&[
        "--conf",
        cli_conf.to_str().unwrap(),
        "--datadir",
        dir_str,
        "--no-asmap",
        "--connect",
        "127.0.0.1:1",
        "regtest",
    ]);
    assert_eq!(
        start_cli,
        format!(
            "level=info event=start version={} network=regtest transport=v2 script_threads=1 datadir={dir_str} config={} config_source=cli",
            env!("CARGO_PKG_VERSION"),
            cli_conf.display()
        )
    );
    assert!(
        ready_cli.starts_with(
            "level=info event=ready headers=0 blocks=0 hash=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206 elapsed_ms="
        ),
        "{ready_cli}"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

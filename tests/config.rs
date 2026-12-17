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

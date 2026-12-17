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
    assert!(
        stderr.contains(&format!(
            "elo: {}:1: unknown key 'unknown_key'",
            invalid.display()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("usage: elo"), "{stderr}");
    assert!(!stderr.contains("--help"), "{stderr}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn autoloaded_config_semantic_error_reports_path_line_and_omits_usage() {
    let dir = temp_dir("autoload-semantic");
    let config_path = dir.join("elo.toml");
    std::fs::write(&config_path, "v1 = true\nrpc = \"not-an-addr\"\n").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--datadir", dir.to_str().unwrap(), "mainnet"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "elo: {}:2: invalid address 'not-an-addr' for 'rpc'",
            config_path.display()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("usage: elo"), "{stderr}");
    assert!(!stderr.contains("--help"), "{stderr}");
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
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--conf", config_path.to_str().unwrap(), "mainnet"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "elo: {}:5: invalid value '0' for 'script-threads'",
            config_path.display()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("usage: elo"), "{stderr}");
    assert!(!stderr.contains("--help"), "{stderr}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn config_cross_option_error_reports_path_line_and_omits_usage() {
    let dir = temp_dir("cross-option");
    let config_path = dir.join("elo.toml");
    std::fs::write(&config_path, "v1 = true\ntxindex = true\n").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .args(["--conf", config_path.to_str().unwrap(), "mainnet"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "elo: {}:2: 'txindex' requires 'datadir'",
            config_path.display()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("usage: elo"), "{stderr}");
    assert!(!stderr.contains("--help"), "{stderr}");
    std::fs::remove_dir_all(&dir).unwrap();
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

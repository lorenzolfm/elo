use std::os::unix::fs::PermissionsExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "elo-torcontrol-it-{}-{}-{name}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn valid_v3_service_id() -> String {
    let pubkey = [0x42u8; 32];
    let onion = elo::net::NetAddr::TorV3(pubkey).to_string();
    onion.strip_suffix(".onion").unwrap().to_owned()
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    use bitcoin_hashes::{Hash, HashEngine, hmac, sha256};

    let mut engine = hmac::HmacEngine::<sha256::HashEngine>::new(key);
    engine.input(data);
    let bytes = engine.finalize().to_byte_array();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02X}");
    }
    out
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).unwrap();
        out.push(u8::from_str_radix(s, 16).unwrap());
    }
    out
}

#[test]
fn tor_controlport_end_to_end_persists_key_updates_localaddresses_and_sends_del_onion() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();

    runtime.block_on(async {
        let dir = temp_dir("safecookie-e2e");
        let cookie_path = dir.join("control_auth_cookie");
        let cookie = [0xABu8; 32];
        std::fs::write(&cookie_path, cookie).unwrap();
        let key_path = dir.join("onion_v3_private_key");
        let service_id = valid_v3_service_id();
        let private_key_blob = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = listener.local_addr().unwrap();

        let (commands_tx, mut commands_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let cookie_path_str = cookie_path.display().to_string();
        let service_id_server = service_id.clone();

        let server = tokio::spawn(async move {
            for session_idx in 0..2u8 {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut reader = tokio::io::BufReader::new(reader);
                let mut line = String::new();
                loop {
                    line.clear();
                    let read = reader.read_line(&mut line).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    let cmd = line.trim_end_matches(['\r', '\n']).to_owned();
                    let _ = commands_tx.send(cmd.clone());
                    if cmd.starts_with("PROTOCOLINFO") {
                        let reply = format!(
                            "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{cookie_path_str}\"\r\n250 OK\r\n"
                        );
                        writer.write_all(reply.as_bytes()).await.unwrap();
                    } else if let Some(rest) = cmd.strip_prefix("AUTHCHALLENGE SAFECOOKIE ") {
                        let client_nonce = decode_hex(rest);
                        let server_nonce = [0x55u8; 32];
                        let mut data = Vec::with_capacity(96);
                        data.extend_from_slice(&cookie);
                        data.extend_from_slice(&client_nonce);
                        data.extend_from_slice(&server_nonce);
                        let server_hash = hmac_sha256_hex(
                            b"Tor safe cookie authentication server-to-controller hash",
                            &data,
                        );
                        let server_nonce_hex = "55".repeat(32);
                        let reply = format!(
                            "250 AUTHCHALLENGE SERVERHASH={server_hash} SERVERNONCE={server_nonce_hex}\r\n"
                        );
                        writer.write_all(reply.as_bytes()).await.unwrap();
                    } else if cmd.starts_with("AUTHENTICATE ") {
                        writer.write_all(b"250 OK\r\n").await.unwrap();
                    } else if cmd == "GETINFO net/listeners/socks" {
                        writer
                            .write_all(
                                b"250-net/listeners/socks=\"127.0.0.1:9050\"\r\n250 OK\r\n",
                            )
                            .await
                            .unwrap();
                    } else if cmd.starts_with("ADD_ONION ") {
                        if session_idx == 0 {
                            assert!(cmd.starts_with("ADD_ONION NEW:ED25519-V3 "));
                            let reply = format!(
                                "250-ServiceID={service_id_server}\r\n250-PrivateKey=ED25519-V3:{private_key_blob}\r\n250 OK\r\n"
                            );
                            writer.write_all(reply.as_bytes()).await.unwrap();
                        } else {
                            assert!(
                                cmd.starts_with(&format!(
                                    "ADD_ONION ED25519-V3:{private_key_blob} "
                                )),
                                "expected reused private key on second startup, got: {cmd}"
                            );
                            let reply = format!(
                                "250-ServiceID={service_id_server}\r\n250 OK\r\n"
                            );
                            writer.write_all(reply.as_bytes()).await.unwrap();
                        }
                    } else if cmd.starts_with("DEL_ONION ") {
                        assert_eq!(cmd, format!("DEL_ONION {service_id_server}"));
                        writer.write_all(b"250 OK\r\n").await.unwrap();
                        break;
                    } else {
                        writer.write_all(b"510 Unrecognized command\r\n").await.unwrap();
                    }
                }
            }
        });

        let local_addresses = elo::net::SharedLocalAddresses::new();
        let target = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 18445));
        let config = elo::torcontrol::TorControlConfig {
            endpoint: elo::torcontrol::TorControlEndpoint::Tcp(control_addr),
            password: None,
            target,
            virtual_port: 18444,
            key_path: Some(key_path.clone()),
            local_addresses: local_addresses.clone(),
        };

        let (shut_tx_1, shut_rx_1) = tokio::sync::watch::channel(false);
        let controller_1 = elo::torcontrol::TorController::new(config.clone());
        let handle_1 = tokio::spawn(async move { controller_1.run(shut_rx_1).await });

        let expected_onion = format!("{service_id}.onion");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let entries = local_addresses.snapshot();
                if entries
                    .iter()
                    .any(|entry| entry.addr.addr().to_string() == expected_onion)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("onion address registered in SharedLocalAddresses");

        let meta = std::fs::metadata(&key_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let persisted = std::fs::read_to_string(&key_path).unwrap();
        assert_eq!(persisted.trim(), format!("ED25519-V3:{private_key_blob}"));

        let _ = shut_tx_1.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(5), handle_1)
            .await
            .unwrap()
            .unwrap();
        assert!(local_addresses.snapshot().is_empty());

        let (shut_tx_2, shut_rx_2) = tokio::sync::watch::channel(false);
        let controller_2 = elo::torcontrol::TorController::new(config);
        let handle_2 = tokio::spawn(async move { controller_2.run(shut_rx_2).await });

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let entries = local_addresses.snapshot();
                if entries
                    .iter()
                    .any(|entry| entry.addr.addr().to_string() == expected_onion)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("onion address re-registered on restart");

        let _ = shut_tx_2.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(5), handle_2)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();

        let mut seen_del = 0usize;
        while let Ok(cmd) = commands_rx.try_recv() {
            if cmd == format!("DEL_ONION {service_id}") {
                seen_del += 1;
            }
        }
        assert_eq!(seen_del, 2);

        std::fs::remove_dir_all(&dir).unwrap();
    });
}

#[test]
fn tor_controlport_unix_socket_with_hashedpassword_and_clean_shutdown() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();

    runtime.block_on(async {
        let dir = temp_dir("unix-password");
        let sock_path = dir.join("control.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let service_id = valid_v3_service_id();
        let service_id_server = service_id.clone();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (reader, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(reader);
            let mut line = String::new();
            let mut saw_del = false;
            loop {
                line.clear();
                let read = reader.read_line(&mut line).await.unwrap();
                if read == 0 {
                    break;
                }
                let cmd = line.trim_end_matches(['\r', '\n']);
                if cmd.starts_with("PROTOCOLINFO") {
                    writer
                        .write_all(
                            b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=HASHEDPASSWORD\r\n250 OK\r\n",
                        )
                        .await
                        .unwrap();
                } else if cmd == "AUTHENTICATE 733363723374" || cmd == "GETINFO net/listeners/socks"
                {
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                } else if cmd.starts_with("ADD_ONION NEW:ED25519-V3 ") {
                    let reply = format!("250-ServiceID={service_id_server}\r\n250 OK\r\n");
                    writer.write_all(reply.as_bytes()).await.unwrap();
                } else if cmd == format!("DEL_ONION {service_id_server}") {
                    saw_del = true;
                    writer.write_all(b"250 OK\r\n").await.unwrap();
                    break;
                } else {
                    panic!("unexpected command: {cmd}");
                }
            }
            assert!(saw_del);
        });

        let local_addresses = elo::net::SharedLocalAddresses::new();
        let config = elo::torcontrol::TorControlConfig {
            endpoint: elo::torcontrol::TorControlEndpoint::Unix(sock_path.clone()),
            password: elo::torcontrol::TorPassword::new("s3cr3t".to_owned()),
            target: std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 8334)),
            virtual_port: 8333,
            key_path: None,
            local_addresses: local_addresses.clone(),
        };

        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let controller = elo::torcontrol::TorController::new(config);
        let handle = tokio::spawn(async move { controller.run(shut_rx).await });

        let expected_onion = format!("{service_id}.onion");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if local_addresses
                    .snapshot()
                    .iter()
                    .any(|entry| entry.addr.addr().to_string() == expected_onion)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("onion address registered via unix socket");

        let _ = shut_tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
    });
}

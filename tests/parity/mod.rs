pub(super) fn manifest_file(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

pub(super) fn extract_direct_dependencies(cargo_toml: &str) -> std::collections::BTreeSet<String> {
    let mut deps = std::collections::BTreeSet::new();
    let mut in_dependencies = false;
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_dependencies = trimmed == "[dependencies]";
            continue;
        }
        if in_dependencies
            && !trimmed.is_empty()
            && let Some((name, _)) = trimmed.split_once('=')
        {
            let name = name.trim();
            if !name.is_empty() {
                deps.insert(name.to_owned());
            }
        }
    }
    assert!(
        !deps.is_empty(),
        "no direct dependencies parsed from Cargo.toml"
    );
    deps
}

pub(super) fn extract_networks(chainparams_rs: &str) -> std::collections::BTreeSet<String> {
    let body = find_block(chainparams_rs, "pub enum Network");
    let mut networks = std::collections::BTreeSet::new();
    for line in body.lines() {
        let variant = line.trim().trim_end_matches(',');
        if !variant.is_empty() && variant.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            networks.insert(variant.to_ascii_lowercase());
        }
    }
    assert!(!networks.is_empty(), "no Network variants parsed");
    networks
}

pub(super) fn reference_intro(reference: &str) -> &str {
    match reference.find("\n## ") {
        Some(end) => &reference[..end],
        None => reference,
    }
}

pub(super) fn extract_cli_synopsis(reference: &str) -> Result<String, String> {
    let intro = reference_intro(reference);
    let mut in_sh = false;
    for line in intro.lines() {
        let trimmed = line.trim();
        if trimmed == "```sh" {
            in_sh = true;
            continue;
        }
        if in_sh {
            if trimmed == "```" {
                in_sh = false;
                continue;
            }
            if trimmed.starts_with("elo ") {
                let synopsis = trimmed.split(" #").next().unwrap_or(trimmed).trim();
                return Ok(synopsis.to_owned());
            }
        }
    }
    Err("missing CLI synopsis in docs/reference.md".to_owned())
}

pub(super) fn find_block<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source
        .find(marker)
        .unwrap_or_else(|| panic!("missing '{marker}'"));
    let open = source[start..]
        .find('{')
        .map(|offset| start + offset)
        .unwrap_or_else(|| panic!("missing '{{' after '{marker}'"));
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, ch) in source[open..].char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[open + 1..open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unclosed block for '{marker}'");
}

pub(super) fn extract_long_flags(text: &str) -> std::collections::BTreeSet<String> {
    let mut flags = std::collections::BTreeSet::new();
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 2 < bytes.len() {
        if bytes[index] == b'-'
            && bytes[index + 1] == b'-'
            && bytes[index + 2].is_ascii_lowercase()
            && (index == 0
                || !matches!(
                    bytes[index - 1],
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'
                ))
        {
            let start = index;
            index += 2;
            while index < bytes.len() && matches!(bytes[index], b'a'..=b'z' | b'0'..=b'9' | b'-') {
                index += 1;
            }
            flags.insert(text[start..index].to_owned());
        } else {
            index += 1;
        }
    }
    flags
}

pub(super) fn extract_main_parse_flags(main_rs: &str) -> std::collections::BTreeSet<String> {
    let parse_fn = find_block(main_rs, "fn parse(args:");
    let mut flags = std::collections::BTreeSet::new();
    let mut rest = parse_fn;
    while let Some(pos) = rest.find("b\"--") {
        rest = &rest[pos + 2..];
        let quote = rest.find('"').expect("closed flag literal in parse");
        let candidate = &rest[..quote];
        if candidate.len() > 2
            && candidate
                .bytes()
                .skip(2)
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            flags.insert(candidate.to_owned());
        }
        rest = &rest[quote + 1..];
    }
    flags
}

pub(super) fn run_help() -> String {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_elo"))
        .arg("--help")
        .output()
        .expect("run elo --help");
    assert!(
        output.status.success(),
        "elo --help failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 --help output")
}

pub(super) fn help_positionals(help: &str) -> &str {
    let usage = help.lines().next().expect("usage line in --help");
    let positionals = usage
        .strip_prefix("usage: elo [OPTIONS] ")
        .unwrap_or_else(|| panic!("unexpected usage line in --help: {usage}"));
    assert!(!positionals.is_empty(), "no positionals in --help usage");
    positionals
}

pub(super) fn extract_help_flags(help: &str) -> std::collections::BTreeSet<String> {
    let options_start = help
        .find("\nOptions:\n")
        .expect("Options section in --help");
    let options_end = help[options_start..]
        .find("\n\n")
        .map(|offset| options_start + offset)
        .unwrap_or(help.len());
    let mut flags = std::collections::BTreeSet::new();
    for line in help[options_start..options_end].lines() {
        if line.starts_with("  -") {
            flags.extend(extract_long_flags(line));
        }
    }
    flags
}

pub(super) fn scrape_live_metrics_families() -> Vec<(String, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("tokio runtime");
    let body = runtime.block_on(async {
        let chain = elo::chain::Chain::new(elo::chainparams::Network::Regtest);
        let metrics = elo::metrics::Metrics::new(&chain);
        let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let listener = elo::metrics::Metrics::listen(addr).expect("bind metrics listener");
        let bound = listener.local_addr().expect("local_addr");

        const RESPONSE_BYTES_MAX: u64 = 32 * 1024;
        let client = async {
            let mut stream = tokio::net::TcpStream::connect(bound)
                .await
                .expect("connect metrics");
            stream
                .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .expect("write request");
            let mut response = Vec::new();
            stream
                .take(RESPONSE_BYTES_MAX + 1)
                .read_to_end(&mut response)
                .await
                .expect("read response");
            assert!(response.len() as u64 <= RESPONSE_BYTES_MAX);
            String::from_utf8(response).expect("UTF-8 metrics response")
        };

        let server = metrics.serve(listener);
        let mut server = std::pin::pin!(server);
        let mut client = std::pin::pin!(client);
        let scrape = std::future::poll_fn(|context| {
            if let std::task::Poll::Ready(output) = client.as_mut().poll(context) {
                return std::task::Poll::Ready(output);
            }
            match server.as_mut().poll(context) {
                std::task::Poll::Ready(never) => match never {},
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), scrape)
            .await
            .expect("metrics scrape timed out")
    });

    assert!(
        body.starts_with("HTTP/1.1 200 OK\r\n"),
        "metrics request failed"
    );
    let (_, payload) = body
        .split_once("\r\n\r\n")
        .expect("HTTP response separator in metrics scrape");
    let mut families = Vec::new();
    for line in payload.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            let name = parts.next().expect("metric name in # TYPE").to_owned();
            let kind = parts.next().expect("metric type in # TYPE").to_owned();
            families.push((name, kind));
        }
    }
    assert!(!families.is_empty(), "scraped zero metric families");
    families
}

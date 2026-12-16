fn manifest_file(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn find_block<'a>(source: &'a str, marker: &str) -> &'a str {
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

fn extract_tag_inner<'a>(
    html: &'a str,
    open_marker: &str,
    close_tag: &str,
) -> Result<&'a str, String> {
    let start = html
        .find(open_marker)
        .ok_or_else(|| format!("missing '{open_marker}' in site/index.html"))?;
    let after_open = &html[start + open_marker.len()..];
    let end = after_open
        .find(close_tag)
        .ok_or_else(|| format!("missing closing '{close_tag}' after '{open_marker}'"))?;
    Ok(&after_open[..end])
}

fn extract_code_tokens(html: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<code>") {
        rest = &rest[start + "<code>".len()..];
        let Some(end) = rest.find("</code>") else {
            break;
        };
        tokens.push(&rest[..end]);
        rest = &rest[end + "</code>".len()..];
    }
    tokens
}

fn unescape_html(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn extract_direct_dependencies(cargo_toml: &str) -> std::collections::BTreeSet<String> {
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
    deps
}

fn extract_fuzz_targets(fuzz_cargo_toml: &str) -> std::collections::BTreeSet<String> {
    let mut targets = std::collections::BTreeSet::new();
    let mut in_bin = false;
    for line in fuzz_cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_bin = trimmed == "[[bin]]";
            continue;
        }
        if in_bin && let Some(rest) = trimmed.strip_prefix("name") {
            let rest = rest.trim();
            if let Some(rest) = rest.strip_prefix('=') {
                let value = rest.trim().trim_matches('"');
                if !value.is_empty() {
                    targets.insert(value.to_owned());
                }
            }
        }
    }
    targets
}

fn extract_networks(chainparams_rs: &str) -> std::collections::BTreeSet<String> {
    let body = find_block(chainparams_rs, "pub enum Network");
    let mut networks = std::collections::BTreeSet::new();
    for line in body.lines() {
        let variant = line.trim().trim_end_matches(',');
        if !variant.is_empty() && variant.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            networks.insert(variant.to_ascii_lowercase());
        }
    }
    networks
}

fn extract_rpc_methods(rpc_rs: &str) -> std::collections::BTreeSet<String> {
    let help_fn = find_block(rpc_rs, "const fn help(self) -> HelpEntry");
    let mut methods = std::collections::BTreeSet::new();
    let mut rest = help_fn;
    let marker = "name: \"";
    while let Some(pos) = rest.find(marker) {
        rest = &rest[pos + marker.len()..];
        let Some(end) = rest.find('"') else {
            break;
        };
        methods.insert(rest[..end].to_owned());
        rest = &rest[end + 1..];
    }
    methods
}

fn extract_long_flags(text: &str) -> std::collections::BTreeSet<String> {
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

fn extract_main_parse_flags(main_rs: &str) -> std::collections::BTreeSet<String> {
    let parse_fn = find_block(main_rs, "fn parse(args:");
    let mut flags = std::collections::BTreeSet::new();
    let mut rest = parse_fn;
    while let Some(pos) = rest.find("b\"--") {
        rest = &rest[pos + 2..];
        let Some(quote) = rest.find('"') else {
            break;
        };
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

fn run_help() -> String {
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

fn help_positionals(help: &str) -> &str {
    let usage = help.lines().next().expect("usage line in --help");
    let positionals = usage
        .strip_prefix("usage: elo [OPTIONS] ")
        .unwrap_or_else(|| panic!("unexpected usage line in --help: {usage}"));
    assert!(!positionals.is_empty(), "no positionals in --help usage");
    positionals
}

fn extract_help_flags(help: &str) -> std::collections::BTreeSet<String> {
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

fn scrape_live_metrics_count() -> usize {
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
                .read_to_end(&mut response)
                .await
                .expect("read response");
            String::from_utf8(response).expect("UTF-8 metrics response")
        };

        let server = metrics.serve(listener);
        let mut server = std::pin::pin!(server);
        let mut client = std::pin::pin!(client);
        std::future::poll_fn(|context| {
            if let std::task::Poll::Ready(output) = client.as_mut().poll(context) {
                return std::task::Poll::Ready(output);
            }
            match server.as_mut().poll(context) {
                std::task::Poll::Ready(never) => match never {},
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        })
        .await
    });

    let (_, payload) = body
        .split_once("\r\n\r\n")
        .expect("HTTP response separator in metrics scrape");
    let count = payload
        .lines()
        .filter(|line| line.starts_with("# TYPE "))
        .count();
    assert!(count > 0, "scraped zero metric families");
    count
}

fn parse_hero_facts(html: &str) -> Result<std::collections::BTreeMap<String, String>, String> {
    let dl = extract_tag_inner(
        html,
        "<dl class=\"facts\" aria-label=\"Verified repository facts\">",
        "</dl>",
    )?;
    let mut facts = std::collections::BTreeMap::new();
    let mut rest = dl;
    while let Some(dt_start) = rest.find("<dt>") {
        let after_dt = &rest[dt_start + "<dt>".len()..];
        let dt_end = after_dt
            .find("</dt>")
            .ok_or_else(|| "unclosed <dt> in hero facts".to_owned())?;
        let label = after_dt[..dt_end].trim().to_owned();
        let after_label = &after_dt[dt_end + "</dt>".len()..];
        let dd_start = after_label
            .find("<dd>")
            .ok_or_else(|| format!("missing <dd> for fact '{label}'"))?;
        let after_dd = &after_label[dd_start + "<dd>".len()..];
        let dd_end = after_dd
            .find("</dd>")
            .ok_or_else(|| format!("unclosed <dd> for fact '{label}'"))?;
        let value = after_dd[..dd_end].trim().to_owned();
        facts.insert(label, value);
        rest = &after_dd[dd_end + "</dd>".len()..];
    }
    Ok(facts)
}

fn check_facts_parity(
    html: &str,
    cargo_toml: &str,
    lib_rs: &str,
    fuzz_cargo_toml: &str,
    chainparams_rs: &str,
) -> Result<(), String> {
    let facts = parse_hero_facts(html)?;
    let deps_count = extract_direct_dependencies(cargo_toml).len();
    let fuzz_count = extract_fuzz_targets(fuzz_cargo_toml).len();
    let networks_count = extract_networks(chainparams_rs).len();
    let unsafe_count = if lib_rs.contains("#![forbid(unsafe_code)]") {
        0
    } else {
        return Err("src/lib.rs is missing #![forbid(unsafe_code)]".to_owned());
    };

    for (label, expected) in [
        ("Direct deps", deps_count.to_string()),
        ("Unsafe code", unsafe_count.to_string()),
        ("Fuzz targets", fuzz_count.to_string()),
        ("Networks", networks_count.to_string()),
    ] {
        let actual = facts
            .get(label)
            .ok_or_else(|| format!("missing hero fact '{label}' in site/index.html"))?;
        if actual != &expected {
            return Err(format!(
                "site/index.html hero fact '{label}' is '{actual}', expected '{expected}'"
            ));
        }
    }
    Ok(())
}

fn check_fuzz_targets_parity(html: &str, fuzz_cargo_toml: &str) -> Result<(), String> {
    let expected = extract_fuzz_targets(fuzz_cargo_toml);
    let section = extract_tag_inner(
        html,
        "<h3>Fuzzed, mutated, and SIGKILL-tested</h3>",
        "</article>",
    )?;
    let count_phrase = format!("{} libFuzzer targets (", expected.len());
    if !section.contains(&count_phrase) {
        return Err(format!(
            "site/index.html fuzzing principle does not mention '{count_phrase}'"
        ));
    }
    let list_open = section
        .find(&count_phrase)
        .ok_or_else(|| "missing fuzz target list opening".to_owned())?
        + count_phrase.len();
    let list_close = section[list_open..]
        .find(')')
        .ok_or_else(|| "missing fuzz target list closing ')'".to_owned())?;
    let actual: std::collections::BTreeSet<String> =
        extract_code_tokens(&section[list_open..list_open + list_close])
            .into_iter()
            .map(str::to_owned)
            .collect();

    if actual != expected {
        let missing: Vec<&String> = expected.difference(&actual).collect();
        let extra: Vec<&String> = actual.difference(&expected).collect();
        return Err(format!(
            "site/index.html fuzz target list drifted from fuzz/Cargo.toml: missing={missing:?}, extra={extra:?}"
        ));
    }
    Ok(())
}

fn check_rpc_parity(html: &str, rpc_rs: &str) -> Result<(), String> {
    let expected = extract_rpc_methods(rpc_rs);
    let count = expected.len();

    let svg_pill = format!("JSON-RPC ({count} methods)");
    if !html.contains(&svg_pill) {
        return Err(format!(
            "site/index.html pipeline SVG is missing '{svg_pill}'"
        ));
    }

    let card = extract_tag_inner(html, "<h3>Cookie-authenticated JSON-RPC</h3>", "</article>")?;
    let card_count = format!("implementing {count} methods");
    if !card.contains(&card_count) {
        return Err(format!(
            "site/index.html JSON-RPC card is missing '{card_count}'"
        ));
    }

    let card_codes: std::collections::BTreeSet<String> = extract_code_tokens(card)
        .into_iter()
        .filter(|token| {
            !token.starts_with("--") && token.bytes().all(|byte| byte.is_ascii_lowercase())
        })
        .map(str::to_owned)
        .collect();
    if card_codes != expected {
        let missing: Vec<&String> = expected.difference(&card_codes).collect();
        let extra: Vec<&String> = card_codes.difference(&expected).collect();
        return Err(format!(
            "site/index.html JSON-RPC card methods drifted from src/rpc.rs: missing={missing:?}, extra={extra:?}"
        ));
    }

    let working = extract_tag_inner(html, "<h3>Working today</h3>", "</article>")?;
    let status_phrase = format!("Cookie-auth JSON-RPC ({count} ");
    if !working.contains(&status_phrase) {
        return Err(format!(
            "site/index.html Working today column is missing '{status_phrase}'"
        ));
    }
    Ok(())
}

fn check_metrics_parity(html: &str, live_count: usize) -> Result<(), String> {
    let svg_pill = format!("GET /metrics ({live_count} metrics)");
    if !html.contains(&svg_pill) {
        return Err(format!(
            "site/index.html pipeline SVG is missing '{svg_pill}'"
        ));
    }

    let card = extract_tag_inner(
        html,
        "<h3>Logfmt stdout &amp; Prometheus metrics</h3>",
        "</article>",
    )?;
    let card_phrase = format!("{live_count} Prometheus metrics");
    if !card.contains(&card_phrase) {
        return Err(format!(
            "site/index.html metrics card is missing '{card_phrase}'"
        ));
    }

    let working = extract_tag_inner(html, "<h3>Working today</h3>", "</article>")?;
    if !working.contains(&card_phrase) {
        return Err(format!(
            "site/index.html Working today column is missing '{card_phrase}'"
        ));
    }
    Ok(())
}

fn check_cli_parity(html: &str, main_rs: &str, help: &str) -> Result<(), String> {
    let usage_box = extract_tag_inner(html, "<div class=\"usage-box\">", "</div>\n\n")?;
    let raw_synopsis = extract_tag_inner(
        usage_box,
        "<pre tabindex=\"0\" role=\"region\" aria-label=\"CLI synopsis\"><code>",
        "</code></pre>",
    )?;
    let synopsis = unescape_html(raw_synopsis);
    let positionals = help_positionals(help);
    if !synopsis.ends_with(&format!(" {positionals}")) {
        return Err(format!(
            "site/index.html CLI synopsis does not end with --help positionals '{positionals}': '{synopsis}'"
        ));
    }

    let parse_flags = extract_main_parse_flags(main_rs);
    let help_flags = extract_help_flags(help);
    if parse_flags != help_flags {
        return Err(format!(
            "src/main.rs parse() flags {parse_flags:?} differ from elo --help flags {help_flags:?}"
        ));
    }

    let mut site_flags = extract_long_flags(&synopsis);
    let note = extract_tag_inner(usage_box, "<p class=\"usage-note\">", "</p>")?;
    for meta_flag in ["--help", "--version"] {
        if note.contains(meta_flag) {
            site_flags.insert(meta_flag.to_owned());
        }
    }

    if site_flags != parse_flags {
        let missing: Vec<&String> = parse_flags.difference(&site_flags).collect();
        let extra: Vec<&String> = site_flags.difference(&parse_flags).collect();
        return Err(format!(
            "site/index.html CLI flags drifted from src/main.rs: missing={missing:?}, extra={extra:?}"
        ));
    }
    Ok(())
}

fn check_transport_and_status_parity(html: &str, main_rs: &str) -> Result<(), String> {
    if !main_rs.contains("elo::net::Transport::V2FallbackV1") {
        return Err("src/main.rs no longer defaults to Transport::V2FallbackV1".to_owned());
    }

    let svg = extract_tag_inner(html, "<svg class=\"pipeline-svg\"", "</svg>")?;
    if !svg.contains(">P2P v2/v1</text>") {
        return Err("site/index.html pipeline SVG transport node is not 'P2P v2/v1'".to_owned());
    }
    let desc = extract_tag_inner(svg, "<desc id=\"pipeline-desc\">", "</desc>")?;
    if !desc.contains("BIP324 v2") || !desc.contains("v1 fallback") {
        return Err(
            "site/index.html pipeline SVG <desc> does not describe BIP324 v2 with v1 fallback"
                .to_owned(),
        );
    }

    let header_card = extract_tag_inner(html, "<h3>Anti-DoS header sync</h3>", "</article>")?;
    if !header_card.contains("BIP324 v2") || !header_card.contains("<code>--v1</code>") {
        return Err(
            "site/index.html header sync card does not describe BIP324 v2 default with --v1 fallback"
                .to_owned(),
        );
    }

    let working = extract_tag_inner(html, "<h3>Working today</h3>", "</article>")?;
    let in_tree = extract_tag_inner(
        html,
        "<h3>Built &amp; fuzzed, not wired yet</h3>",
        "</article>",
    )?;
    let planned = extract_tag_inner(html, "<h3>Not built yet</h3>", "</article>")?;

    for feature in ["BIP324 v2", "UTXO Coin Forest", "BIP158", "ASMap"] {
        if !working.contains(feature) {
            return Err(format!(
                "site/index.html Working today column is missing wired feature '{feature}'"
            ));
        }
    }

    for stale in ["BIP324", "UTXO Coin Forest", "BIP158", "ASMap"] {
        if in_tree.contains(stale) {
            return Err(format!(
                "site/index.html In-tree modules column still lists wired feature '{stale}'"
            ));
        }
        if planned.contains(stale) {
            return Err(format!(
                "site/index.html Planned column still lists wired feature '{stale}'"
            ));
        }
    }
    Ok(())
}

#[test]
fn site_facts_match_repo() {
    let html = manifest_file("site/index.html");
    let cargo_toml = manifest_file("Cargo.toml");
    let lib_rs = manifest_file("src/lib.rs");
    let fuzz_cargo_toml = manifest_file("fuzz/Cargo.toml");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    check_facts_parity(
        &html,
        &cargo_toml,
        &lib_rs,
        &fuzz_cargo_toml,
        &chainparams_rs,
    )
    .unwrap();
}

#[test]
fn site_fuzz_targets_match_fuzz_cargo_toml() {
    let html = manifest_file("site/index.html");
    let fuzz_cargo_toml = manifest_file("fuzz/Cargo.toml");
    check_fuzz_targets_parity(&html, &fuzz_cargo_toml).unwrap();
}

#[test]
fn site_rpc_methods_match_rpc_rs() {
    let html = manifest_file("site/index.html");
    let rpc_rs = manifest_file("src/rpc.rs");
    check_rpc_parity(&html, &rpc_rs).unwrap();
}

#[test]
fn site_metrics_count_matches_live_metrics() {
    let html = manifest_file("site/index.html");
    let live_count = scrape_live_metrics_count();
    check_metrics_parity(&html, live_count).unwrap();
}

#[test]
fn site_cli_matches_main_and_help() {
    let html = manifest_file("site/index.html");
    let main_rs = manifest_file("src/main.rs");
    let help = run_help();
    check_cli_parity(&html, &main_rs, &help).unwrap();
}

#[test]
fn site_transport_and_status_columns_match_main() {
    let html = manifest_file("site/index.html");
    let main_rs = manifest_file("src/main.rs");
    check_transport_and_status_parity(&html, &main_rs).unwrap();
}

#[test]
fn site_drift_checks_detect_stale_claims() {
    let html = manifest_file("site/index.html");
    let cargo_toml = manifest_file("Cargo.toml");
    let lib_rs = manifest_file("src/lib.rs");
    let fuzz_cargo_toml = manifest_file("fuzz/Cargo.toml");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    let rpc_rs = manifest_file("src/rpc.rs");
    let main_rs = manifest_file("src/main.rs");
    let help = run_help();
    let live_count = scrape_live_metrics_count();

    let stale_fuzz_fact = html.replacen(
        "<dt>Fuzz targets</dt>\n              <dd>20</dd>",
        "<dt>Fuzz targets</dt>\n              <dd>15</dd>",
        1,
    );
    assert_ne!(stale_fuzz_fact, html);
    assert!(
        check_facts_parity(
            &stale_fuzz_fact,
            &cargo_toml,
            &lib_rs,
            &fuzz_cargo_toml,
            &chainparams_rs,
        )
        .is_err()
    );

    let missing_fuzz_target = html.replacen(", <code>simulator</code>", "", 1);
    assert_ne!(missing_fuzz_target, html);
    assert!(check_fuzz_targets_parity(&missing_fuzz_target, &fuzz_cargo_toml).is_err());

    let stale_rpc_count = html.replacen("JSON-RPC (14 methods)", "JSON-RPC (6 methods)", 1);
    assert_ne!(stale_rpc_count, html);
    assert!(check_rpc_parity(&stale_rpc_count, &rpc_rs).is_err());

    let missing_rpc_method = html.replacen(", <code>getpeerinfo</code>", "", 1);
    assert_ne!(missing_rpc_method, html);
    assert!(check_rpc_parity(&missing_rpc_method, &rpc_rs).is_err());

    let stale_metrics = html.replacen("GET /metrics (25 metrics)", "GET /metrics (17 metrics)", 1);
    assert_ne!(stale_metrics, html);
    assert!(check_metrics_parity(&stale_metrics, live_count).is_err());

    let missing_cli_flag = html.replacen("[--v1] ", "", 1);
    assert_ne!(missing_cli_flag, html);
    assert!(check_cli_parity(&missing_cli_flag, &main_rs, &help).is_err());

    let stale_transport = html.replacen(">P2P v2/v1</text>", ">P2P v1</text>", 1);
    assert_ne!(stale_transport, html);
    assert!(check_transport_and_status_parity(&stale_transport, &main_rs).is_err());

    let stale_planned = html.replacen(
        "<li>Wiring Utreexo and SwiftSync into the live sync loop</li>",
        "<li>Wiring UTXO Coin Forest, Utreexo, SwiftSync, and BIP158 into the live sync loop</li>",
        1,
    );
    assert_ne!(stale_planned, html);
    assert!(check_transport_and_status_parity(&stale_planned, &main_rs).is_err());
}

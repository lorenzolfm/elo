mod parity;
mod rpc_auth;

use parity::*;

type Events = std::collections::BTreeMap<String, (String, std::collections::BTreeSet<String>)>;

fn readme_section<'a>(readme: &'a str, heading: &str) -> &'a str {
    let marker = format!("\n## {heading}\n");
    let start = readme
        .find(&marker)
        .map(|index| index + marker.len())
        .unwrap_or_else(|| panic!("missing section '## {heading}' in README.md"));
    let rest = &readme[start..];
    match rest.find("\n## ") {
        Some(end) => &rest[..end],
        None => rest,
    }
}

fn check_cli_parity(readme: &str, main_rs: &str, help: &str) -> Result<(), String> {
    let synopsis = extract_cli_synopsis(readme)?;
    let positionals = help_positionals(help);
    if !synopsis.ends_with(&format!(" {positionals}")) {
        return Err(format!(
            "README.md CLI synopsis does not end with the --help positionals {positionals}"
        ));
    }

    let parse_flags = extract_main_parse_flags(main_rs);
    let help_flags = extract_help_flags(help);
    if parse_flags != help_flags {
        return Err(format!(
            "src/main.rs parse() flags {parse_flags:?} differ from elo --help flags {help_flags:?}"
        ));
    }

    let mut readme_flags = extract_long_flags(&synopsis);
    let intro = readme_intro(readme);
    for meta_flag in ["--help", "--version"] {
        if intro.contains(&format!("`{meta_flag}`")) {
            readme_flags.insert(meta_flag.to_owned());
        }
    }

    if readme_flags != parse_flags {
        let missing: Vec<&String> = parse_flags.difference(&readme_flags).collect();
        let extra: Vec<&String> = readme_flags.difference(&parse_flags).collect();
        return Err(format!(
            "README.md CLI flags drifted from src/main.rs: missing={missing:?}, extra={extra:?}"
        ));
    }

    if !intro.contains("BIP324 v2") {
        return Err("README.md intro does not document BIP324 v2 default transport".to_owned());
    }
    if !intro.contains("`--rpc`") || !intro.contains("`--rpc-cookie`") {
        return Err("README.md intro does not document --rpc and --rpc-cookie rules".to_owned());
    }
    check_cookie_paths("README.md intro", intro)?;
    check_cookie_paths("elo --help", help)?;
    Ok(())
}

fn extract_config_keys(config_rs: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let apply_key = find_block(config_rs, "fn apply_key(");
    let match_key = find_block(apply_key, "match key");
    let mut keys = std::collections::BTreeSet::new();
    for (pattern, _) in split_match_arms(match_key) {
        if let Some(inner) = pattern.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
            && !keys.insert(inner.to_owned())
        {
            return Err(format!("duplicate config key '{inner}' in src/config.rs"));
        }
    }
    if keys.is_empty() {
        return Err("no config keys extracted from src/config.rs".to_owned());
    }
    Ok(keys)
}

fn extract_help_config_keys(help: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let marker = "Supported keys match the runtime";
    let start = help
        .find(marker)
        .ok_or_else(|| "elo --help missing supported config keys list".to_owned())?;
    let rest = &help[start + marker.len()..];
    let open = rest
        .find('(')
        .ok_or_else(|| "elo --help missing '(' in supported config keys list".to_owned())?;
    let after_open = &rest[open + 1..];
    let close = after_open
        .find(')')
        .ok_or_else(|| "elo --help missing ')' in supported config keys list".to_owned())?;
    let mut keys = std::collections::BTreeSet::new();
    for entry in after_open[..close].split(',') {
        let key = entry.trim();
        if !key.is_empty() {
            keys.insert(key.to_owned());
        }
    }
    if keys.is_empty() {
        return Err("no config keys extracted from elo --help".to_owned());
    }
    Ok(keys)
}

fn extract_readme_config_keys(readme: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let intro = readme_intro(readme);
    let marker = "Supported TOML keys match the";
    let start = intro
        .find(marker)
        .ok_or_else(|| "README.md intro missing supported TOML keys list".to_owned())?;
    let rest = &intro[start + marker.len()..];
    let open = rest
        .find('(')
        .ok_or_else(|| "README.md intro missing '(' in supported TOML keys list".to_owned())?;
    let after_open = &rest[open + 1..];
    let close = after_open
        .find(')')
        .ok_or_else(|| "README.md intro missing ')' in supported TOML keys list".to_owned())?;
    let keys: std::collections::BTreeSet<String> = backtick_tokens(&after_open[..close])
        .into_iter()
        .map(str::to_owned)
        .collect();
    if keys.is_empty() {
        return Err("no config keys extracted from README.md".to_owned());
    }
    Ok(keys)
}

fn check_config_parity(readme: &str, config_rs: &str, help: &str) -> Result<(), String> {
    let code_keys = extract_config_keys(config_rs)?;
    let help_keys = extract_help_config_keys(help)?;
    if help_keys != code_keys {
        return Err(format!(
            "elo --help config keys {help_keys:?} differ from src/config.rs keys {code_keys:?}"
        ));
    }
    let readme_keys = extract_readme_config_keys(readme)?;
    if readme_keys != code_keys {
        return Err(format!(
            "README.md config keys {readme_keys:?} differ from src/config.rs keys {code_keys:?}"
        ));
    }
    Ok(())
}

fn check_cookie_paths(source: &str, text: &str) -> Result<(), String> {
    let normalized = text
        .replace('`', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for rule in [
        "<datadir>/.cookie on mainnet",
        "<datadir>/<network>/.cookie on testnet4, signet, and regtest",
    ] {
        if !normalized.contains(rule) {
            return Err(format!("{source} does not document '{rule}'"));
        }
    }
    Ok(())
}

fn backtick_tokens(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else {
            break;
        };
        tokens.push(&rest[..end]);
        rest = &rest[end + 1..];
    }
    tokens
}

fn parse_table_rows(section: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut in_table = false;
    let mut saw_separator = false;
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('|') && trimmed.ends_with('|') {
            if !in_table {
                in_table = true;
                continue;
            }
            if !saw_separator {
                saw_separator = true;
                continue;
            }
            let cells: Vec<String> = trimmed[1..trimmed.len() - 1]
                .split('|')
                .map(|cell| cell.trim().to_owned())
                .collect();
            rows.push(cells);
        } else if in_table {
            break;
        }
    }
    rows
}

fn field_key_from_token(token: &str) -> Option<String> {
    let key = token.split('=').next()?;
    if !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
    {
        Some(key.to_owned())
    } else {
        None
    }
}

fn extract_readme_log_fields(cell: &str) -> std::collections::BTreeSet<String> {
    let mut fields = std::collections::BTreeSet::new();
    let (prefix, description) = match cell.split_once(':') {
        Some((prefix, description)) => (prefix, Some(description)),
        None => (cell, None),
    };
    for token in backtick_tokens(prefix) {
        if let Some(key) = field_key_from_token(token) {
            fields.insert(key);
        }
    }
    if let Some(mut rest) = description {
        while let Some(pos) = rest.find("also `") {
            rest = &rest[pos + "also ".len()..];
            while let Some(after_open) = rest.strip_prefix('`') {
                let Some(close) = after_open.find('`') else {
                    break;
                };
                if let Some(key) = field_key_from_token(&after_open[..close]) {
                    fields.insert(key);
                }
                rest = after_open[close + 1..].trim_start_matches(' ');
            }
        }
    }
    fields
}

fn parse_readme_log_table(readme: &str) -> Result<Events, String> {
    let section = readme_section(readme, "Log");
    let rows = parse_table_rows(section);
    if rows.is_empty() {
        return Err("missing Log table in README.md".to_owned());
    }
    let mut map = std::collections::BTreeMap::new();
    for row in rows {
        if row.len() != 3 {
            return Err(format!("expected 3 columns in Log table row: {row:?}"));
        }
        let event = backtick_tokens(&row[0])
            .into_iter()
            .next()
            .ok_or_else(|| format!("missing event name in Log row: {row:?}"))?
            .to_owned();
        let level = backtick_tokens(&row[1])
            .into_iter()
            .next()
            .ok_or_else(|| format!("missing level in Log row: {row:?}"))?
            .to_owned();
        let fields = extract_readme_log_fields(&row[2]);
        if map.insert(event.clone(), (level, fields)).is_some() {
            return Err(format!("duplicate event '{event}' in README.md Log table"));
        }
    }
    Ok(map)
}

fn split_match_arms(match_body: &str) -> Vec<(&str, &str)> {
    let mut arms = Vec::new();
    let bytes = match_body.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let pat_start = index;
        let mut depth = 0usize;
        let mut arrow = None;
        while index + 1 < bytes.len() {
            match bytes[index] {
                b'{' | b'(' | b'[' => depth += 1,
                b'}' | b')' | b']' => depth = depth.saturating_sub(1),
                b'=' if depth == 0 && bytes[index + 1] == b'>' => {
                    arrow = Some(index);
                    index += 2;
                    break;
                }
                _ => {}
            }
            index += 1;
        }
        let Some(arrow_pos) = arrow else {
            break;
        };
        let pattern = match_body[pat_start..arrow_pos].trim();
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let expr_start = index;
        let mut brace_depth = 0usize;
        let mut paren_depth = 0usize;
        let mut in_string = false;
        let mut escaped = false;
        let mut started_with_brace = false;
        if index < bytes.len() && bytes[index] == b'{' {
            started_with_brace = true;
        }
        while index < bytes.len() {
            let b = bytes[index];
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
                index += 1;
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' => brace_depth += 1,
                b'}' => {
                    brace_depth = brace_depth.saturating_sub(1);
                    if started_with_brace && brace_depth == 0 {
                        index += 1;
                        break;
                    }
                }
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b',' if brace_depth == 0 && paren_depth == 0 && !started_with_brace => {
                    break;
                }
                _ => {}
            }
            index += 1;
        }
        let expr = match_body[expr_start..index].trim();
        if index < bytes.len() && bytes[index] == b',' {
            index += 1;
        }
        arms.push((pattern, expr));
    }
    arms
}

fn extract_variant_names<'a>(pattern: &'a str, enum_name: &str) -> Vec<&'a str> {
    let prefix = format!("{enum_name}::");
    let mut variants = Vec::new();
    let mut rest = pattern;
    while let Some(pos) = rest.find(&prefix) {
        rest = &rest[pos + prefix.len()..];
        let len = rest
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .count();
        if len > 0 {
            variants.push(&rest[..len]);
            rest = &rest[len..];
        }
    }
    variants
}

fn extract_quoted_literal(text: &str) -> String {
    let start = text
        .find('"')
        .unwrap_or_else(|| panic!("missing quote in '{text}'"));
    let rest = &text[start + 1..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unclosed quote in '{text}'"));
    rest[..end].to_owned()
}

fn extract_field_calls(expr: &str) -> std::collections::BTreeSet<String> {
    let mut fields = std::collections::BTreeSet::new();
    let mut rest = expr;
    let marker = "line.field(\"";
    while let Some(pos) = rest.find(marker) {
        rest = &rest[pos + marker.len()..];
        let Some(end) = rest.find('"') else {
            break;
        };
        fields.insert(rest[..end].to_owned());
        rest = &rest[end + 1..];
    }
    fields
}

fn parse_logging_impl(logging_rs: &str, impl_marker: &str, enum_name: &str, out: &mut Events) {
    let impl_block = find_block(logging_rs, impl_marker);
    let name_block = find_block(impl_block, "fn name(&self)");
    let name_match = find_block(name_block, "match self");
    let mut variant_to_event: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for (pattern, expr) in split_match_arms(name_match) {
        let event_name = extract_quoted_literal(expr);
        for variant in extract_variant_names(pattern, enum_name) {
            variant_to_event.insert(variant.to_owned(), event_name.clone());
        }
    }

    let level_block = find_block(impl_block, "fn level(&self)");
    let level_match = find_block(level_block, "match self");
    let mut variant_to_level: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for (pattern, expr) in split_match_arms(level_match) {
        let level = match expr.trim() {
            "Level::Info" => "info",
            "Level::Warn" => "warn",
            "Level::Error" => "error",
            other => panic!("unexpected level expression: {other}"),
        };
        for variant in extract_variant_names(pattern, enum_name) {
            variant_to_level.insert(variant.to_owned(), level.to_owned());
        }
    }

    let line_block = find_block(impl_block, "fn line(&self)");
    let line_match = find_block(line_block, "match *self");
    for (pattern, expr) in split_match_arms(line_match) {
        let fields = extract_field_calls(expr);
        for variant in extract_variant_names(pattern, enum_name) {
            let event_name = variant_to_event
                .get(variant)
                .unwrap_or_else(|| panic!("missing event name for {enum_name}::{variant}"))
                .clone();
            let level = variant_to_level
                .get(variant)
                .unwrap_or_else(|| panic!("missing level for {enum_name}::{variant}"))
                .clone();
            let entry = out
                .entry(event_name.clone())
                .or_insert_with(|| (level.clone(), std::collections::BTreeSet::new()));
            assert_eq!(
                entry.0, level,
                "conflicting levels for event '{event_name}'"
            );
            entry.1.extend(fields.iter().cloned());
        }
    }
}

fn parse_logging_rs(logging_rs: &str) -> Events {
    let mut events = std::collections::BTreeMap::new();
    parse_logging_impl(logging_rs, "impl Event<'_>", "Event", &mut events);
    parse_logging_impl(logging_rs, "impl Last<'_>", "Last", &mut events);
    events
}

fn check_log_parity(readme: &str, logging_rs: &str) -> Result<(), String> {
    let expected = parse_logging_rs(logging_rs);
    let actual = parse_readme_log_table(readme)?;
    if actual != expected {
        return Err(format!(
            "README.md Log table drifted from src/logging.rs:\nexpected: {expected:#?}\nactual: {actual:#?}"
        ));
    }
    Ok(())
}

fn parse_readme_metrics_table(readme: &str) -> Result<Vec<(String, String)>, String> {
    let section = readme_section(readme, "Metrics");
    let rows = parse_table_rows(section);
    if rows.is_empty() {
        return Err("missing Metrics table in README.md".to_owned());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut metrics = Vec::new();
    for row in rows {
        if row.len() != 3 {
            return Err(format!("expected 3 columns in Metrics table row: {row:?}"));
        }
        let name = backtick_tokens(&row[0])
            .into_iter()
            .next()
            .ok_or_else(|| format!("missing metric name in Metrics row: {row:?}"))?
            .to_owned();
        let kind = row[1].clone();
        if !seen.insert(name.clone()) {
            return Err(format!(
                "duplicate metric '{name}' in README.md Metrics table"
            ));
        }
        metrics.push((name, kind));
    }
    Ok(metrics)
}

fn check_metrics_parity(readme: &str, live: &[(String, String)]) -> Result<(), String> {
    let documented = parse_readme_metrics_table(readme)?;
    if documented != live {
        return Err(format!(
            "README.md Metrics table drifted from elo::metrics::Metrics:\nexpected: {live:#?}\nactual: {documented:#?}"
        ));
    }
    Ok(())
}

fn parse_json_result_string(payload: &str) -> String {
    let marker = "\"result\":\"";
    let start = payload
        .find(marker)
        .map(|index| index + marker.len())
        .unwrap_or_else(|| panic!("missing JSON string result in RPC response: {payload}"));
    let mut chars = payload[start..].chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return out,
            '\\' => match chars.next().expect("incomplete JSON escape") {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => panic!("unexpected JSON escape \\{other} in RPC help"),
            },
            other => out.push(other),
        }
    }
    panic!("unterminated JSON string result in RPC response: {payload}");
}

#[derive(Debug, PartialEq, Eq)]
struct RpcRow {
    category: String,
    synopsis: String,
    summary: String,
}

async fn rpc_help(bound: std::net::SocketAddr, auth: &str, params: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const RESPONSE_BYTES_MAX: u64 = 32 * 1024;
    let rpc_body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"help","params":{params}}}"#);
    let request = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc_body}",
        rpc_body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(bound)
        .await
        .expect("connect rpc");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write rpc request");
    let mut response = Vec::new();
    stream
        .take(RESPONSE_BYTES_MAX + 1)
        .read_to_end(&mut response)
        .await
        .expect("read rpc response");
    assert!(response.len() as u64 <= RESPONSE_BYTES_MAX);
    let body = String::from_utf8(response).expect("UTF-8 rpc response");
    let (head, payload) = body
        .split_once("\r\n\r\n")
        .expect("HTTP response separator in rpc help scrape");
    assert!(
        head.starts_with("HTTP/1.1 200 "),
        "unexpected rpc help status: {head}"
    );
    parse_json_result_string(payload)
}

async fn rpc_rows(bound: std::net::SocketAddr, auth: &str) -> Vec<RpcRow> {
    let help_text = rpc_help(bound, auth, "[]").await;
    let mut category = None;
    let mut methods = Vec::new();
    for line in help_text.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(title) = line.strip_prefix("== ").and_then(|s| s.strip_suffix(" ==")) {
            category = Some(title);
            continue;
        }
        let name = line
            .split_whitespace()
            .next()
            .expect("RPC method name in synopsis");
        assert!(name.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        let detail = rpc_help(bound, auth, &format!(r#"["{name}"]"#)).await;
        let mut sections = detail.split("\n\n");
        assert_eq!(sections.next(), Some(line));
        let summary = sections.next().expect("RPC method summary");
        assert!(!summary.is_empty());
        methods.push(RpcRow {
            category: category.expect("RPC synopsis before category").to_owned(),
            synopsis: line.to_owned(),
            summary: summary.to_owned(),
        });
    }
    assert!(!methods.is_empty(), "scraped zero RPC methods");
    methods
}

fn scrape_live_rpc_methods() -> Vec<RpcRow> {
    static COOKIE_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .expect("tokio runtime");
    let cookie_path = std::env::temp_dir().join(format!(
        "elo-readme-rpc-{}-{}.cookie",
        std::process::id(),
        COOKIE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    runtime.block_on(async {
        let chain = elo::chain::Chain::new(elo::chainparams::Network::Regtest);
        let server = elo::rpc::Server::start(
            chain.view(),
            cookie_path.clone(),
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .expect("start rpc server");
        let credentials = std::fs::read_to_string(&cookie_path).expect("read rpc cookie");
        let auth = rpc_auth::base64_encode(credentials.as_bytes());
        let addr = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let listener = elo::rpc::Server::listen(addr).expect("bind rpc listener");
        let bound = listener.local_addr().expect("local_addr");

        let client = rpc_rows(bound, &auth);
        let serve = server.serve(listener, |_| Ok::<(), std::convert::Infallible>(()));
        let mut serve = std::pin::pin!(serve);
        let mut client = std::pin::pin!(client);
        let scrape = std::future::poll_fn(|context| {
            if let std::task::Poll::Ready(output) = client.as_mut().poll(context) {
                return std::task::Poll::Ready(output);
            }
            match serve.as_mut().poll(context) {
                std::task::Poll::Ready(result) => {
                    panic!("rpc server stopped before answering help: {result:?}")
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), scrape)
            .await
            .expect("RPC help scrape timed out")
    })
}

fn parse_readme_rpc_table(readme: &str) -> Result<Vec<RpcRow>, String> {
    let section = readme_section(readme, "RPC");
    let rows = parse_table_rows(section);
    if rows.is_empty() {
        return Err("missing RPC table in README.md".to_owned());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut methods = Vec::new();
    for row in rows {
        if row.len() != 3 {
            return Err(format!("expected 3 columns in RPC table row: {row:?}"));
        }
        let code = |cell: &str| {
            cell.strip_prefix('`')
                .and_then(|text| text.strip_suffix('`'))
                .filter(|text| !text.contains('`'))
                .map(str::to_owned)
                .ok_or_else(|| format!("expected a single code span in RPC row: {row:?}"))
        };
        let category = code(&row[0])?;
        let synopsis = code(&row[1])?;
        let name = synopsis
            .split_whitespace()
            .next()
            .ok_or_else(|| format!("empty synopsis in RPC row: {row:?}"))?
            .to_owned();
        if row[2].is_empty() {
            return Err(format!("missing summary in RPC row: {row:?}"));
        }
        if !seen.insert(name.clone()) {
            return Err(format!(
                "duplicate RPC method '{name}' in README.md RPC table"
            ));
        }
        methods.push(RpcRow {
            category,
            synopsis,
            summary: row[2].clone(),
        });
    }
    Ok(methods)
}

fn check_rpc_parity(readme: &str, live: &[RpcRow]) -> Result<(), String> {
    let section = readme_section(readme, "RPC");
    for required in [
        "POST /",
        "__cookie__:<hex>",
        "0600",
        "64 KiB",
        "64 requests",
        "30 s",
        "curl ",
        "16 MiB",
    ] {
        if !section.contains(required) {
            return Err(format!("README.md RPC section missing '{required}'"));
        }
    }
    check_cookie_paths("README.md RPC section", section)?;
    let documented = parse_readme_rpc_table(readme)?;
    if documented != live {
        return Err(format!(
            "README.md RPC table drifted from elo::rpc::Server:\nexpected: {live:#?}\nactual: {documented:#?}"
        ));
    }
    Ok(())
}

#[test]
fn readme_cli_matches_main() {
    let readme = manifest_file("README.md");
    let main_rs = manifest_file("src/main.rs");
    let help = run_help();
    check_cli_parity(&readme, &main_rs, &help).unwrap();
}

#[test]
fn readme_config_keys_match_config() {
    let readme = manifest_file("README.md");
    let config_rs = manifest_file("src/config.rs");
    let help = run_help();
    check_config_parity(&readme, &config_rs, &help).unwrap();
}

#[test]
fn readme_log_table_matches_logging() {
    let readme = manifest_file("README.md");
    let logging_rs = manifest_file("src/logging.rs");
    check_log_parity(&readme, &logging_rs).unwrap();
}

#[test]
fn readme_metrics_table_matches_metrics() {
    let readme = manifest_file("README.md");
    let live = scrape_live_metrics_families();
    check_metrics_parity(&readme, &live).unwrap();
}

#[test]
fn readme_rpc_table_matches_rpc() {
    let readme = manifest_file("README.md");
    let live = scrape_live_rpc_methods();
    check_rpc_parity(&readme, &live).unwrap();
}

#[test]
fn drift_checks_detect_removed_interfaces() {
    let readme = manifest_file("README.md");
    let main_rs = manifest_file("src/main.rs");
    let config_rs = manifest_file("src/config.rs");
    let logging_rs = manifest_file("src/logging.rs");
    let help = run_help();
    let live = scrape_live_metrics_families();
    let live_rpc = scrape_live_rpc_methods();

    let missing_flag = readme.replacen("[--v1] ", "", 1);
    assert_ne!(missing_flag, readme);
    assert!(check_cli_parity(&missing_flag, &main_rs, &help).is_err());

    let missing_config_key = readme.replacen(", and `connect`", "", 1);
    assert_ne!(missing_config_key, readme);
    assert!(check_config_parity(&missing_config_key, &config_rs, &help).is_err());

    let missing_help_config_key = help.replacen(", connect", "", 1);
    assert_ne!(missing_help_config_key, help);
    assert!(check_config_parity(&readme, &config_rs, &missing_help_config_key).is_err());

    let missing_cookie_rule = readme.replacen("`<datadir>/.cookie`", "`<datadir>/cookie`", 1);
    assert_ne!(missing_cookie_rule, readme);
    assert!(check_cli_parity(&missing_cookie_rule, &main_rs, &help).is_err());

    let swapped = help.replace("on mainnet", "on signet");
    assert_ne!(swapped, help);
    assert!(check_cli_parity(&readme, &main_rs, &swapped).is_err());

    let missing_event = readme.replacen(
        "| `rpc` | `info` | `address` `cookie`: elo serves JSON-RPC there and writes the RPC cookie file to `cookie` |\n",
        "",
        1,
    );
    assert_ne!(missing_event, readme);
    assert!(check_log_parity(&missing_event, &logging_rs).is_err());

    let missing_field = readme.replacen("also `scripts=skipped`", "", 1);
    assert_ne!(missing_field, readme);
    assert!(check_log_parity(&missing_field, &logging_rs).is_err());

    let missing_metric = readme.replacen(
        "| `elo_blocks_scripts_skipped_total` | counter | The blocks that connected with script checks skipped under `--assumevalid` |\n",
        "",
        1,
    );
    assert_ne!(missing_metric, readme);
    assert!(check_metrics_parity(&missing_metric, &live).is_err());

    let wrong_summary = readme.replacen("Returns a connected block", "Returns a header", 1);
    assert_ne!(wrong_summary, readme);
    assert!(check_rpc_parity(&wrong_summary, &live_rpc).is_err());

    let missing_rpc = readme.replacen(
        "| `Blockchain` | `getblock \"blockhash\" ( verbosity )` | Returns a connected block as hex (verbosity 0) or a JSON object (verbosity 1). Blocks other than genesis require --datadir. |\n",
        "",
        1,
    );
    assert_ne!(missing_rpc, readme);
    assert!(check_rpc_parity(&missing_rpc, &live_rpc).is_err());
}

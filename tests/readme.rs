type Events = std::collections::BTreeMap<String, (String, std::collections::BTreeSet<String>)>;

fn manifest_file(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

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

fn readme_intro(readme: &str) -> &str {
    match readme.find("\n## ") {
        Some(end) => &readme[..end],
        None => readme,
    }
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

fn extract_cli_synopsis(readme: &str) -> Result<String, String> {
    let intro = readme_intro(readme);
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
    Err("missing CLI synopsis in README.md".to_owned())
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

fn scrape_live_metrics_families() -> Vec<(String, String)> {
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

fn check_metrics_parity(readme: &str, live: &[(String, String)]) -> Result<(), String> {
    let documented = parse_readme_metrics_table(readme)?;
    if documented != live {
        return Err(format!(
            "README.md Metrics table drifted from elo::metrics::Metrics:\nexpected: {live:#?}\nactual: {documented:#?}"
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
fn drift_checks_detect_removed_interfaces() {
    let readme = manifest_file("README.md");
    let main_rs = manifest_file("src/main.rs");
    let logging_rs = manifest_file("src/logging.rs");
    let help = run_help();
    let live = scrape_live_metrics_families();

    let missing_flag = readme.replacen("[--v1] ", "", 1);
    assert_ne!(missing_flag, readme);
    assert!(check_cli_parity(&missing_flag, &main_rs, &help).is_err());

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
}

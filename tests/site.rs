mod parity;

use parity::*;

fn extract_tag_inner<'a>(
    html: &'a str,
    open_marker: &str,
    close_tag: &str,
) -> Result<&'a str, String> {
    let start = html
        .find(open_marker)
        .ok_or_else(|| format!("missing '{open_marker}'"))?;
    let after_open = &html[start + open_marker.len()..];
    let end = after_open
        .find(close_tag)
        .ok_or_else(|| format!("missing closing '{close_tag}' after '{open_marker}'"))?;
    Ok(&after_open[..end])
}

fn extract_code_tokens(html: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let mut tokens = std::collections::BTreeSet::new();
    let mut rest = html;
    while let Some(start) = rest.find("<code>") {
        rest = &rest[start + "<code>".len()..];
        let end = rest.find("</code>").ok_or("unclosed <code> in list")?;
        let token = &rest[..end];
        if !tokens.insert(token.to_owned()) {
            return Err(format!("duplicate list entry '{token}'"));
        }
        rest = &rest[end + "</code>".len()..];
    }
    Ok(tokens)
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
    assert!(
        !deps.is_empty(),
        "no direct dependencies parsed from Cargo.toml"
    );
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
    assert!(!targets.is_empty(), "no fuzz targets parsed");
    assert_eq!(
        targets.len(),
        fuzz_cargo_toml.matches("[[bin]]").count(),
        "expected one unique name per fuzz target"
    );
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
    assert!(!networks.is_empty(), "no Network variants parsed");
    networks
}

fn extract_rpc_methods(rpc_rs: &str) -> std::collections::BTreeSet<String> {
    let help_fn = find_block(rpc_rs, "const fn help(self) -> HelpEntry");
    let (_, table) = rpc_rs
        .split_once("const ALL: &[RpcMethod] = &[")
        .expect("RPC dispatch table");
    let (entries, _) = table.split_once("];").expect("end of RPC dispatch table");
    let mut methods = std::collections::BTreeSet::new();
    for entry in entries
        .split_terminator(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let arm = find_block(help_fn, &format!("{entry} => HelpEntry"));
        let name = extract_tag_inner(arm, "name: \"", "\"").expect("RPC method name");
        assert!(!name.is_empty());
        assert!(
            methods.insert(name.to_owned()),
            "duplicate RPC method '{name}'"
        );
    }
    assert!(!methods.is_empty());
    methods
}

fn parse_hero_facts(html: &str) -> Result<std::collections::BTreeMap<&str, usize>, String> {
    let dl = extract_tag_inner(
        html,
        "<dl class=\"facts\" aria-label=\"Verified repository facts\">",
        "</dl>",
    )?;
    let mut facts = std::collections::BTreeMap::new();
    for item in dl.split("<div class=\"fact\">").skip(1) {
        let (fact, _) = item.split_once("</div>").ok_or("unclosed hero fact")?;
        let label = extract_tag_inner(fact, "<dt>", "</dt>")?.trim();
        let value = extract_tag_inner(fact, "<dd>", "</dd>")?
            .trim()
            .parse::<usize>()
            .map_err(|_| format!("invalid count for hero fact '{label}'"))?;
        if facts.insert(label, value).is_some() {
            return Err(format!("duplicate hero fact '{label}'"));
        }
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
    if !lib_rs.contains("#![forbid(unsafe_code)]") {
        return Err("src/lib.rs is missing #![forbid(unsafe_code)]".to_owned());
    }

    for (label, expected) in [
        ("Direct deps", deps_count),
        ("Unsafe code", 0),
        ("Fuzz targets", fuzz_count),
        ("Networks", networks_count),
    ] {
        let actual = facts
            .get(label)
            .ok_or_else(|| format!("missing hero fact '{label}'"))?;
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
    let count_phrase = format!(" {} libFuzzer targets (", expected.len());
    let list = extract_tag_inner(section, &count_phrase, ")")?;
    let actual = extract_code_tokens(list)?;

    if actual != expected {
        let missing: Vec<&String> = expected.difference(&actual).collect();
        let extra: Vec<&String> = actual.difference(&expected).collect();
        return Err(format!(
            "site/index.html fuzz target list drifted from fuzz/Cargo.toml: missing={missing:?}, extra={extra:?}"
        ));
    }
    Ok(())
}

fn pipeline_svg(html: &str) -> Result<&str, String> {
    extract_tag_inner(html, "<svg class=\"pipeline-svg\"", "</svg>")
}

fn pipeline_description(svg: &str) -> Result<&str, String> {
    extract_tag_inner(svg, "<desc id=\"pipeline-desc\">", "</desc>")
}

fn check_rpc_parity(html: &str, rpc_rs: &str) -> Result<(), String> {
    let expected = extract_rpc_methods(rpc_rs);
    let count = expected.len();

    let svg = pipeline_svg(html)?;
    let description = pipeline_description(svg)?;
    if !description.contains(&format!(" {count} JSON-RPC methods")) {
        return Err(format!(
            "pipeline description must list {count} JSON-RPC methods"
        ));
    }
    let svg_pill = format!(">JSON-RPC ({count} methods)</text>");
    if !svg.contains(&svg_pill) {
        return Err(format!(
            "site/index.html pipeline SVG is missing '{svg_pill}'"
        ));
    }

    let card = extract_tag_inner(html, "<h3>Cookie-authenticated JSON-RPC</h3>", "</article>")?;
    let card_count = format!("implementing {count} methods");
    let (_, methods) = card
        .split_once(&card_count)
        .ok_or_else(|| format!("site/index.html JSON-RPC card is missing '{card_count}'"))?;
    let card_codes = extract_code_tokens(methods)?;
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
    let svg = pipeline_svg(html)?;
    let description = pipeline_description(svg)?;
    let card_phrase = format!(" {live_count} Prometheus metrics");
    if !description.contains(&card_phrase) {
        return Err(format!(
            "pipeline description must list {live_count} Prometheus metrics"
        ));
    }
    let svg_pill = format!(">GET /metrics ({live_count} metrics)</text>");
    if !svg.contains(&svg_pill) {
        return Err(format!(
            "site/index.html pipeline SVG is missing '{svg_pill}'"
        ));
    }

    let card = extract_tag_inner(
        html,
        "<h3>Logfmt stdout &amp; Prometheus metrics</h3>",
        "</article>",
    )?;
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
        "<pre tabindex=\"0\" role=\"region\" aria-labelledby=\"usage-heading\"><code>",
        "</code></pre>",
    )?;
    let synopsis = unescape_html(raw_synopsis);
    let readme = extract_cli_synopsis(&manifest_file("README.md"))?;
    if synopsis != readme {
        return Err(format!(
            "site CLI synopsis differs from README.md: expected '{readme}', found '{synopsis}'"
        ));
    }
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
    site_flags.extend(extract_long_flags(note));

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
    let parse = find_block(main_rs, "fn parse(args:");
    if !parse.contains("let mut force_v1 = false;")
        || !parse.contains("elo::net::Transport::V2FallbackV1")
    {
        return Err("src/main.rs no longer defaults to Transport::V2FallbackV1".to_owned());
    }

    let hero = extract_tag_inner(html, "<p class=\"hero-lead\">", "</p>")?;
    if !hero.contains("BIP324 v2") {
        return Err("hero is missing BIP324 v2".to_owned());
    }

    let svg = pipeline_svg(html)?;
    if !svg.contains(">P2P v2/v1</text>") {
        return Err("site/index.html pipeline SVG transport node is not 'P2P v2/v1'".to_owned());
    }
    let desc = pipeline_description(svg)?;
    if !desc.contains("BIP324 v2") || !desc.contains("v1 fallback") {
        return Err(
            "site/index.html pipeline SVG <desc> does not describe BIP324 v2 with v1 fallback"
                .to_owned(),
        );
    }

    let header_card = extract_tag_inner(html, "<h3>Anti-DoS header sync</h3>", "</article>")?;
    if !header_card.contains("BIP324 v2") || !header_card.contains("<code>--v1</code>") {
        return Err(
            "site/index.html header sync card does not describe BIP324 v2 default with a --v1 override"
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

fn extract_html_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let pattern = format!("{name}=\"");
    let mut rest = tag;
    while let Some(pos) = rest.find(&pattern) {
        let preceded_by_space = pos > 0 && rest.as_bytes()[pos - 1].is_ascii_whitespace();
        let after = &rest[pos + pattern.len()..];
        if preceded_by_space {
            let end = after.find('"')?;
            return Some(&after[..end]);
        }
        rest = after;
    }
    None
}

fn check_code_blocks_accessibility(html: &str) -> Result<(), String> {
    let mut ids = std::collections::BTreeSet::new();
    let mut labelledby_attrs = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        rest = &rest[start + 1..];
        let end = rest.find('>').ok_or("unclosed HTML tag")?;
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        if tag.starts_with('/') || tag.starts_with('!') {
            continue;
        }
        if let Some(id) = extract_html_attr(tag, "id") {
            let trimmed = id.trim();
            if trimmed.is_empty() {
                return Err("empty id attribute in site/index.html".to_owned());
            }
            if !ids.insert(trimmed.to_owned()) {
                return Err(format!("duplicate id '{trimmed}' in site/index.html"));
            }
        }
        if let Some(refs) = extract_html_attr(tag, "aria-labelledby") {
            labelledby_attrs.push(refs);
        }
    }

    for refs in labelledby_attrs {
        let mut token_count = 0usize;
        for token in refs.split_ascii_whitespace() {
            token_count += 1;
            if !ids.contains(token) {
                return Err(format!(
                    "dangling aria-labelledby reference '{token}' in site/index.html"
                ));
            }
        }
        if token_count == 0 {
            return Err("empty aria-labelledby attribute in site/index.html".to_owned());
        }
    }

    let mut copy_labels = std::collections::BTreeSet::new();
    let mut region_refs = std::collections::BTreeSet::new();
    let mut block_count = 0usize;
    for chunk in html.split("<div class=\"code-wrap\"").skip(1) {
        block_count += 1;
        let open_end = chunk.find('>').ok_or("unclosed .code-wrap opening tag")?;
        let wrap_tag = &chunk[..open_end];
        let copy_label = extract_html_attr(wrap_tag, "data-copy-label")
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .ok_or("code-wrap missing non-empty data-copy-label")?;
        if !copy_labels.insert(copy_label) {
            return Err(format!("duplicate data-copy-label '{copy_label}'"));
        }

        let after_open = &chunk[open_end + 1..];
        let body_end = after_open
            .find("</div>")
            .ok_or("unclosed .code-wrap element")?;
        let body = &after_open[..body_end];
        if body.matches("<pre").count() != 1 {
            return Err(format!(
                "code-wrap '{copy_label}' must contain exactly one <pre>"
            ));
        }
        let pre_start = body.find("<pre").ok_or("code-wrap missing <pre>")?;
        let pre_rest = &body[pre_start + 1..];
        let pre_end = pre_rest.find('>').ok_or("unclosed <pre> tag")?;
        let pre_tag = &pre_rest[..pre_end];
        if extract_html_attr(pre_tag, "tabindex") != Some("0") {
            return Err(format!(
                "code-wrap '{copy_label}' <pre> missing tabindex=\"0\""
            ));
        }
        if extract_html_attr(pre_tag, "role") != Some("region") {
            return Err(format!(
                "code-wrap '{copy_label}' <pre> missing role=\"region\""
            ));
        }
        let labelledby = extract_html_attr(pre_tag, "aria-labelledby")
            .ok_or_else(|| format!("code-wrap '{copy_label}' <pre> missing aria-labelledby"))?;
        let normalized_refs: Vec<&str> = labelledby.split_ascii_whitespace().collect();
        if normalized_refs.is_empty() {
            return Err(format!(
                "code-wrap '{copy_label}' <pre> has empty aria-labelledby"
            ));
        }
        if !region_refs.insert(normalized_refs) {
            return Err(format!(
                "code-wrap '{copy_label}' <pre> reuses aria-labelledby '{labelledby}'"
            ));
        }
        let code_text = extract_tag_inner(&pre_rest[pre_end + 1..], "<code>", "</code>")?;
        if code_text.trim().is_empty() {
            return Err(format!("code-wrap '{copy_label}' has empty <code>"));
        }
    }

    if block_count == 0 {
        return Err("site/index.html has no .code-wrap blocks".to_owned());
    }
    Ok(())
}

fn strip_html_tags(fragment: &str) -> Result<String, String> {
    let mut out = String::with_capacity(fragment.len());
    let mut rest = fragment;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        rest = &rest[start + 1..];
        let end = rest.find('>').ok_or("unclosed HTML tag in log line")?;
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(unescape_html(&out))
}

fn extract_hero_log_lines(html: &str) -> Result<Vec<String>, String> {
    let list = extract_tag_inner(html, "<ul class=\"log-lines\">", "</ul>")?;
    let mut lines = Vec::new();
    let mut rest = list;
    while let Some(start) = rest.find("<li>") {
        rest = &rest[start + "<li>".len()..];
        let end = rest.find("</li>").ok_or("unclosed <li> in .log-lines")?;
        let line = strip_html_tags(&rest[..end])?.trim().to_owned();
        if line.is_empty() {
            return Err("empty <li> in .log-lines".to_owned());
        }
        lines.push(line);
        rest = &rest[end + "</li>".len()..];
    }
    if lines.is_empty() {
        return Err("site/index.html .log-lines has no <li> entries".to_owned());
    }
    Ok(lines)
}

fn extract_readme_log_sample(readme: &str) -> Result<Vec<String>, String> {
    let marker = "\n## Log\n";
    let start = readme
        .find(marker)
        .map(|index| index + marker.len())
        .ok_or_else(|| "missing section '## Log' in README.md".to_owned())?;
    let rest = &readme[start..];
    let section = match rest.find("\n## ") {
        Some(end) => &rest[..end],
        None => rest,
    };
    let sample = extract_tag_inner(section, "```text\n", "\n```")?;
    let lines: Vec<String> = sample
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    if lines.is_empty() {
        return Err("README.md Log sample is empty".to_owned());
    }
    Ok(lines)
}

fn extract_version_required_keys(
    logging_rs: &str,
) -> Result<std::collections::BTreeSet<String>, String> {
    let impl_block = find_block(logging_rs, "impl Event<'_>");
    let line_block = find_block(impl_block, "fn line(&self)");
    let start = line_block
        .find("Event::Version")
        .ok_or_else(|| "missing Event::Version arm in src/logging.rs".to_owned())?;
    let body = find_block(&line_block[start..], "=>");
    let mut keys = std::collections::BTreeSet::new();
    let mut rest = body;
    let marker = "line.field(\"";
    while let Some(pos) = rest.find(marker) {
        rest = &rest[pos + marker.len()..];
        let end = rest
            .find('"')
            .ok_or_else(|| "unclosed field literal in Event::Version".to_owned())?;
        let key = &rest[..end];
        if !matches!(key, "asn" | "session_id") {
            keys.insert(key.to_owned());
        }
        rest = &rest[end + 1..];
    }
    if keys.is_empty() {
        return Err("no Event::Version fields parsed from src/logging.rs".to_owned());
    }
    Ok(keys)
}

fn parse_logfmt_keys(line: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let mut keys = std::collections::BTreeSet::new();
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let key_start = index;
        while index < bytes.len() && bytes[index] != b'=' && !bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] != b'=' || index == key_start {
            return Err(format!("malformed logfmt token in '{line}'"));
        }
        let key = &line[key_start..index];
        if !keys.insert(key.to_owned()) {
            return Err(format!("duplicate logfmt key '{key}' in '{line}'"));
        }
        index += 1;
        if index < bytes.len() && bytes[index] == b'"' {
            index += 1;
            let mut escaped = false;
            while index < bytes.len() {
                let b = bytes[index];
                index += 1;
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    break;
                }
            }
        } else {
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                index += 1;
            }
        }
    }
    Ok(keys)
}

fn check_hero_logfmt_parity(html: &str, readme: &str, logging_rs: &str) -> Result<(), String> {
    let hero_lines = extract_hero_log_lines(html)?;
    let readme_lines = extract_readme_log_sample(readme)?;
    let matches_readme = readme_lines
        .windows(hero_lines.len())
        .any(|window| window == hero_lines.as_slice());
    if !matches_readme {
        return Err(format!(
            "site/index.html hero .log-lines drifted from README.md Log sample:\nhero: {hero_lines:#?}\nreadme: {readme_lines:#?}"
        ));
    }

    let version_line = hero_lines
        .iter()
        .find(|line| {
            line.split_ascii_whitespace()
                .any(|token| token == "event=version")
        })
        .ok_or_else(|| {
            "site/index.html hero .log-lines is missing an event=version line".to_owned()
        })?;
    let actual_keys = parse_logfmt_keys(version_line)?;
    let required_keys = extract_version_required_keys(logging_rs)?;
    let missing: Vec<&String> = required_keys
        .iter()
        .filter(|key| !actual_keys.contains(*key))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "site/index.html hero event=version line is missing required Event::Version keys {missing:?}: '{version_line}'"
        ));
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
    let live_count = scrape_live_metrics_families().len();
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
fn site_code_blocks_have_valid_accessibility_labels() {
    let html = manifest_file("site/index.html");
    check_code_blocks_accessibility(&html).unwrap();
}

#[test]
fn site_hero_logfmt_matches_readme_and_logging() {
    let html = manifest_file("site/index.html");
    let readme = manifest_file("README.md");
    let logging_rs = manifest_file("src/logging.rs");
    check_hero_logfmt_parity(&html, &readme, &logging_rs).unwrap();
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
    let live_count = scrape_live_metrics_families().len();

    let fuzz_count = extract_fuzz_targets(&fuzz_cargo_toml).len();
    let rpc_count = extract_rpc_methods(&rpc_rs).len();
    let stale_fuzz_fact = html.replacen(
        &format!("<dt>Fuzz targets</dt>\n              <dd>{fuzz_count}</dd>"),
        "<dt>Fuzz targets</dt>\n              <dd>0</dd>",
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

    let duplicate_fact = html.replacen("<dt>Networks</dt>", "<dt>Direct deps</dt>", 1);
    assert!(parse_hero_facts(&duplicate_fact).is_err());

    let missing_fuzz_target = html.replacen(", <code>simulator</code>", "", 1);
    assert_ne!(missing_fuzz_target, html);
    assert!(check_fuzz_targets_parity(&missing_fuzz_target, &fuzz_cargo_toml).is_err());

    let stale_rpc_count = html.replacen(
        &format!("JSON-RPC ({rpc_count} methods)"),
        "JSON-RPC (0 methods)",
        1,
    );
    assert_ne!(stale_rpc_count, html);
    assert!(check_rpc_parity(&stale_rpc_count, &rpc_rs).is_err());

    let unregistered = rpc_rs.replacen("RpcMethod::GetPeerInfo,", "", 1);
    assert!(check_rpc_parity(&html, &unregistered).is_err());

    let missing_rpc_method = html.replacen(", <code>getpeerinfo</code>", "", 1);
    assert_ne!(missing_rpc_method, html);
    assert!(check_rpc_parity(&missing_rpc_method, &rpc_rs).is_err());

    let stale_metrics = html.replacen(
        &format!("GET /metrics ({live_count} metrics)"),
        "GET /metrics (0 metrics)",
        1,
    );
    assert_ne!(stale_metrics, html);
    assert!(check_metrics_parity(&stale_metrics, live_count).is_err());

    let stale_description = html.replacen(
        &format!("{rpc_count} JSON-RPC methods"),
        "0 JSON-RPC methods",
        1,
    );
    assert_ne!(stale_description, html);
    assert!(check_rpc_parity(&stale_description, &rpc_rs).is_err());

    let phrase = format!("{live_count} Prometheus metrics");
    assert_eq!(html.matches(&phrase).count(), 3);
    for (start, _) in html.match_indices(&phrase) {
        let mut stale = html.clone();
        stale.insert(start, '1');
        assert!(check_metrics_parity(&stale, live_count).is_err());
    }

    assert!(extract_code_tokens("<code>unterminated").is_err());
    let duplicate_target = html.replacen(
        "<code>simulator</code>",
        "<code>simulator</code>, <code>simulator</code>",
        1,
    );
    assert!(check_fuzz_targets_parity(&duplicate_target, &fuzz_cargo_toml).is_err());
    let duplicate_method = html.replacen(
        "<code>help</code>",
        "<code>help</code>, <code>help</code>",
        1,
    );
    assert!(check_rpc_parity(&duplicate_method, &rpc_rs).is_err());

    let forced_v1 = main_rs.replacen(
        "elo::net::Transport::V2FallbackV1",
        "elo::net::Transport::V1Only",
        1,
    );
    assert!(check_transport_and_status_parity(&html, &forced_v1).is_err());

    let stale_note = html.replacen("elo --version", "elo --version-old", 1);
    assert!(check_cli_parity(&stale_note, &main_rs, &help).is_err());

    let missing_cli_flag = html.replacen("[--v1] ", "", 1);
    assert_ne!(missing_cli_flag, html);
    assert!(check_cli_parity(&missing_cli_flag, &main_rs, &help).is_err());

    let wrong_argument = html.replacen("--script-threads &lt;count&gt;", "--script-threads", 1);
    assert!(check_cli_parity(&wrong_argument, &main_rs, &help).is_err());

    let stale_hero = html.replacen("BIP324 v2", "v1", 1);
    assert!(check_transport_and_status_parity(&stale_hero, &main_rs).is_err());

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

    let duplicate_id = html.replacen("id=\"step-4-heading\"", "id=\"step-3-heading\"", 1);
    assert_ne!(duplicate_id, html);
    assert!(check_code_blocks_accessibility(&duplicate_id).is_err());

    let dangling_ref = html.replacen(
        "aria-labelledby=\"step-1-heading\"",
        "aria-labelledby=\"missing-heading\"",
        1,
    );
    assert_ne!(dangling_ref, html);
    assert!(check_code_blocks_accessibility(&dangling_ref).is_err());

    let duplicate_region_ref = html.replacen(
        "aria-labelledby=\"step-2-heading step-2-regtest-label\"",
        "aria-labelledby=\"step-2-heading step-2-signet-label\"",
        1,
    );
    assert_ne!(duplicate_region_ref, html);
    assert!(check_code_blocks_accessibility(&duplicate_region_ref).is_err());

    let unfocusable_pre = html.replacen(
        "<pre tabindex=\"0\" role=\"region\" aria-labelledby=\"step-1-heading\">",
        "<pre role=\"region\" aria-labelledby=\"step-1-heading\">",
        1,
    );
    assert_ne!(unfocusable_pre, html);
    assert!(check_code_blocks_accessibility(&unfocusable_pre).is_err());

    let duplicate_copy_label = html.replacen(
        "data-copy-label=\"Verify reproducibility\"",
        "data-copy-label=\"CLI synopsis\"",
        1,
    );
    assert_ne!(duplicate_copy_label, html);
    assert!(check_code_blocks_accessibility(&duplicate_copy_label).is_err());

    let readme = manifest_file("README.md");
    let logging_rs = manifest_file("src/logging.rs");

    let missing_role = html.replacen(" <span class=\"k\">role</span>=manual", "", 1);
    assert_ne!(missing_role, html);
    assert!(check_hero_logfmt_parity(&missing_role, &readme, &logging_rs).is_err());

    let missing_transport = html.replacen(" <span class=\"k\">transport</span>=v1", "", 1);
    assert_ne!(missing_transport, html);
    assert!(check_hero_logfmt_parity(&missing_transport, &readme, &logging_rs).is_err());

    let readme_missing_role = readme.replacen(" role=manual", "", 1);
    assert_ne!(readme_missing_role, readme);
    assert!(check_hero_logfmt_parity(&missing_role, &readme_missing_role, &logging_rs).is_err());

    let readme_missing_transport = readme.replacen(" transport=v1", "", 1);
    assert_ne!(readme_missing_transport, readme);
    assert!(
        check_hero_logfmt_parity(&missing_transport, &readme_missing_transport, &logging_rs)
            .is_err()
    );
}

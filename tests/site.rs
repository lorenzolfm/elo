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

const CODE_BLOCKS_MAX: usize = 32;
const ARIA_LABEL_IDS_MAX: usize = 4;
const NON_TEXT_CONTRAST_MIN: f64 = 3.0;
const CSS_BLOCKS_MAX: usize = 512;
const CSS_NESTING_MAX: usize = 8;
const CLAMP_RATIO_MAX: f64 = 2.5;

const NUMBER_WORDS: [&str; 13] = [
    "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
    "eleven", "twelve",
];

struct Sources {
    cargo_toml: String,
    lib_rs: String,
    fuzz_cargo_toml: String,
    chainparams_rs: String,
    p2p_bounds_rs: String,
    misbehavior_rs: String,
    logging_rs: String,
    storage_rs: String,
    peer_manager_rs: String,
}

impl Sources {
    fn read() -> Self {
        Self {
            cargo_toml: manifest_file("Cargo.toml"),
            lib_rs: manifest_file("src/lib.rs"),
            fuzz_cargo_toml: manifest_file("fuzz/Cargo.toml"),
            chainparams_rs: manifest_file("src/chainparams.rs"),
            p2p_bounds_rs: manifest_file("src/p2p_bounds.rs"),
            misbehavior_rs: manifest_file("src/misbehavior.rs"),
            logging_rs: manifest_file("src/logging.rs"),
            storage_rs: manifest_file("src/storage.rs"),
            peer_manager_rs: manifest_file("src/peer_manager.rs"),
        }
    }
}

fn number_after(source: &str, marker: &str) -> Result<usize, String> {
    let start = source
        .find(marker)
        .ok_or_else(|| format!("missing '{marker}' in source"))?;
    let rest = source[start + marker.len()..].trim_start();
    let end = rest
        .find(|ch: char| !ch.is_ascii_digit() && !matches!(ch, '_' | ' ' | '*'))
        .unwrap_or(rest.len());
    rest[..end].split('*').try_fold(1usize, |product, factor| {
        let factor = factor
            .trim()
            .replace('_', "")
            .parse::<usize>()
            .map_err(|_| format!("'{marker}' is not followed by a number"))?;
        product
            .checked_mul(factor)
            .ok_or_else(|| format!("'{marker}' overflows"))
    })
}

fn grouped(number: usize) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn require(html: &str, phrase: &str) -> Result<(), String> {
    if html.contains(phrase) {
        Ok(())
    } else {
        Err(format!("site/index.html is missing '{phrase}'"))
    }
}

fn check_facts_and_claims_parity(html: &str, sources: &Sources) -> Result<(), String> {
    assert!(!html.is_empty());
    let deps = extract_direct_dependencies(&sources.cargo_toml);
    let listed = extract_tag_inner(html, "<p class=\"crates\">", "</p>")?;
    let mut crates = std::collections::BTreeSet::new();
    for entry in listed.split("<code>").skip(1) {
        let (name, _) = entry.split_once("</code>").ok_or("unclosed crate name")?;
        if !crates.insert(name.to_owned()) {
            return Err(format!("site/index.html lists '{name}' twice"));
        }
    }
    if crates != deps {
        return Err(format!(
            "site/index.html crates drifted: actual={crates:?}, expected={deps:?}"
        ));
    }
    let count = NUMBER_WORDS
        .get(deps.len())
        .ok_or("too many dependencies to write as a word")?;
    let count = format!("{}{}", count[..1].to_ascii_uppercase(), &count[1..]);
    require(
        html,
        &format!("<h2>{count} dependencies, no unsafe code</h2>"),
    )?;
    require(html, &format!("<p>{count} direct crates."))?;
    if !sources.lib_rs.contains("#![forbid(unsafe_code)]") {
        return Err("src/lib.rs is missing #![forbid(unsafe_code)]".to_owned());
    }

    let fuzz_count = extract_fuzz_targets(&sources.fuzz_cargo_toml).len();
    require(html, &format!("<p>{fuzz_count} fuzz targets "))?;

    let listed = extract_tag_inner(html, "Full validation and storage on ", ".")?;
    let listed: Vec<&str> = listed
        .split(", ")
        .flat_map(|part| part.split(" and "))
        .collect();
    let networks = extract_networks(&sources.chainparams_rs);
    if listed.len() != networks.len() || !listed.iter().all(|name| networks.contains(*name)) {
        return Err(format!(
            "site/index.html networks drifted: actual={listed:?}, expected={networks:?}"
        ));
    }

    let peers = number_after(&sources.peer_manager_rs, "OUTBOUND_FULL_MAX: usize =")?
        + number_after(&sources.peer_manager_rs, "BLOCK_RELAY_ONLY_MAX: usize =")?;
    let peers = NUMBER_WORDS
        .get(peers)
        .ok_or("too many peers to write as a word")?;
    require(
        html,
        &format!("By default it talks to {peers} peers at once."),
    )?;

    let sector_kib = number_after(&sources.storage_rs, "SECTOR_SIZE: usize =")? / 1024;
    require(html, &format!("Checksummed sectors of {sector_kib} KiB,"))?;

    let halving = number_after(
        find_from(
            &sources.chainparams_rs,
            "const SUBSIDY_HALVING_INTERVAL_MAINNET",
        )?,
        "NonZeroUsize::new(",
    )?;
    require(
        html,
        &format!("At block {} the reward halves", grouped(halving)),
    )?;
    let segwit = number_after(
        find_block(&sources.chainparams_rs, "fn segwit_height"),
        "Network::Mainnet =>",
    )?;
    require(html, &format!("At {} SegWit arrives", grouped(segwit)))?;
    let newest = extract_tag_inner(html, "<p class=\"tip\"><span>", "</span>")?
        .replace(',', "")
        .parse::<usize>()
        .map_err(|_| "the newest header is not a number")?;
    let next = (newest / halving + 1) * halving;
    require(html, &format!("The next halving is at {}.", grouped(next)))
}

fn check_fuzz_schedule_parity(html: &str, ci_toml: &str, garimpo_toml: &str) -> Result<(), String> {
    check_image_is_published_each_night(ci_toml, garimpo_toml, "elo-fuzz-image").map_err(
        |error| format!("site/index.html says that the fuzz inputs run every night, but {error}"),
    )?;
    let card = extract_tag_inner(html, "<h2>Then try to break it</h2>", "</article>")?;
    require(card, "Their saved inputs run again every night.")?;
    if mentions_pull_request_checks(card) || card.contains("push") {
        return Err(
            "site/index.html says that pull requests or pushes run the fuzz inputs, but only the nightly build does"
                .to_owned(),
        );
    }
    Ok(())
}

fn check_limits_parity(html: &str, sources: &Sources) -> Result<(), String> {
    let mib = 1024 * 1024;
    let expected = [
        grouped(number_after(
            &sources.p2p_bounds_rs,
            "BLOCK_DOWNLOAD_WINDOW: usize =",
        )?),
        grouped(number_after(
            &sources.p2p_bounds_rs,
            "BLOCKS_IN_FLIGHT_MAX: usize =",
        )?),
        format!(
            "{} MiB",
            number_after(
                &sources.p2p_bounds_rs,
                "OUT_OF_ORDER_BUFFER_BYTES_MAX: usize =",
            )? / mib
        ),
        grouped(number_after(
            &sources.misbehavior_rs,
            "DISCOURAGED_MAX: usize =",
        )?),
        format!(
            "{} KiB",
            number_after(&sources.logging_rs, "assert!(LINE_LENGTH_MAX <=")? / 1024
        ),
    ];
    let list = extract_tag_inner(html, "<dl class=\"steps\">", "</dl>")?;
    let mut actual = Vec::new();
    for entry in list.split("<dt>").skip(1) {
        let (value, _) = entry.split_once("</dt>").ok_or("unclosed <dt>")?;
        actual.push(value);
    }
    if actual != expected {
        return Err(format!(
            "site/index.html limits drifted: actual={actual:?}, expected={expected:?}"
        ));
    }
    Ok(())
}

fn check_transport_and_status_parity(html: &str, main_rs: &str, help: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!main_rs.is_empty());
    let parse = find_block(main_rs, "fn parse(args:");
    if !parse.contains("let mut force_v1 = None;")
        || !parse.contains("Some(false) | None => elo::net::Transport::V2FallbackV1")
    {
        return Err("src/main.rs no longer defaults to Transport::V2FallbackV1".to_owned());
    }

    let built = extract_tag_inner(html, "<h2>What it does</h2>", "</div>")?;
    let unbuilt = extract_tag_inner(html, "<h2>What it doesn’t do yet</h2>", "</div>")?;
    require(built, "Encrypted connections")?;
    let features = [
        ("Tor", "--onion"),
        ("block filters", "--blockfilterindex"),
        ("a transaction index", "--txindex"),
        ("JSON-RPC", "--rpc"),
        ("Prometheus metrics", "--metrics"),
    ];
    let flags = extract_main_parse_flags(main_rs);
    for (feature, flag) in features {
        require(built, feature)?;
        if !flags.contains(flag) || !help.contains(flag) {
            return Err(format!(
                "elo has no '{flag}', but the site lists '{feature}'"
            ));
        }
        if unbuilt.contains(feature) {
            return Err(format!(
                "the site lists wired feature '{feature}' as not built"
            ));
        }
    }
    for wired in ["BIP324", "Encrypted", "UTXO Coin Forest", "BIP158", "ASMap"] {
        if unbuilt.contains(wired) {
            return Err(format!(
                "the site lists wired feature '{wired}' as not built"
            ));
        }
    }
    Ok(())
}

fn find_from<'a>(source: &'a str, marker: &str) -> Result<&'a str, String> {
    source
        .find(marker)
        .map(|start| &source[start..])
        .ok_or_else(|| format!("missing '{marker}' in source"))
}

fn datadir_collides_with_repo_data(path: &str) -> bool {
    assert!(!path.is_empty());
    let mut normalized = path.trim();
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    normalized == "data" || normalized.starts_with("data/")
}

fn extract_quickstart_elo_args(line: &str) -> Option<Vec<&str>> {
    let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
    let first = *tokens.first()?;
    if first == "./target/release/elo" || first == "./result/bin/elo" || first == "elo" {
        return Some(tokens[1..].to_vec());
    }
    if first == "docker" && tokens.get(1) == Some(&"run") {
        let image_index = tokens
            .iter()
            .position(|token| token.starts_with("ghcr.io/lorenzolfm/elo:"))?;
        return Some(tokens[image_index + 1..].to_vec());
    }
    None
}

struct InstallCard<'a> {
    html: &'a str,
    code_text: &'a str,
}

fn extract_install_cards(html: &str) -> Result<Vec<InstallCard<'_>>, String> {
    let install = extract_tag_inner(html, "<section id=\"install\"", "</section>")?;
    let mut cards = Vec::new();
    for chunk in install.split("<div class=\"command\">").skip(1) {
        let (card, _) = chunk
            .split_once("</div>")
            .ok_or("unclosed .command in install section")?;
        let (_, code_text) = extract_tag_inner(card, "<code", "</code>")?
            .split_once('>')
            .ok_or("unclosed <code> tag in install section")?;
        cards.push(InstallCard {
            html: card,
            code_text,
        });
    }
    Ok(cards)
}

fn check_quickstart_and_reference_links(
    html: &str,
    main_rs: &str,
    chainparams_rs: &str,
) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!main_rs.is_empty());
    let valid_flags = extract_main_parse_flags(main_rs);
    assert!(!valid_flags.is_empty());
    let networks = extract_networks(chainparams_rs);

    let mut elo_command_count = 0usize;
    for card in extract_install_cards(html)? {
        for line in card.code_text.lines() {
            let trimmed = line.trim();
            let Some(args) = extract_quickstart_elo_args(trimmed) else {
                continue;
            };
            elo_command_count += 1;
            let mut saw_network = false;
            let mut index = 0usize;
            while index < args.len() {
                let token = args[index];
                if let Some((flag, value)) = token.split_once('=')
                    && flag.starts_with("--")
                {
                    if !valid_flags.contains(flag) {
                        return Err(format!(
                            "site/index.html quickstart uses unknown elo flag '{flag}'"
                        ));
                    }
                    if value.is_empty() {
                        return Err(format!(
                            "site/index.html quickstart flag '{flag}=' is missing its value"
                        ));
                    }
                    if flag == "--datadir" && datadir_collides_with_repo_data(value) {
                        return Err(
                            "site/index.html quickstart --datadir collides with data/ip_asn.dat"
                                .to_owned(),
                        );
                    }
                    index += 1;
                    continue;
                }
                if token.starts_with("--") {
                    if !valid_flags.contains(token) {
                        return Err(format!(
                            "site/index.html quickstart uses unknown elo flag '{token}'"
                        ));
                    }
                    if token == "--datadir" {
                        let value = args
                            .get(index + 1)
                            .ok_or("site/index.html quickstart --datadir is missing its path")?;
                        if datadir_collides_with_repo_data(value) {
                            return Err(
                                "site/index.html quickstart --datadir collides with data/ip_asn.dat"
                                    .to_owned(),
                            );
                        }
                        index += 2;
                        continue;
                    }
                    index += 1;
                    continue;
                }
                if networks.contains(token) {
                    saw_network = true;
                }
                index += 1;
            }
            if !saw_network && !args.contains(&"--help") && !args.contains(&"--version") {
                return Err(format!(
                    "site/index.html quickstart elo command is missing a valid network: '{trimmed}'"
                ));
            }
        }
    }
    if elo_command_count == 0 {
        return Err("site/index.html quickstart has no elo command".to_owned());
    }

    let reference_url = "https://github.com/lorenzolfm/elo/blob/main/docs/reference.md";
    if !html.contains(&format!("href=\"{reference_url}\"")) {
        return Err(format!("site/index.html is missing link '{reference_url}'"));
    }
    if !manifest_dir().join("docs/reference.md").is_file() {
        return Err("docs/reference.md is missing from repository".to_owned());
    }
    Ok(())
}

fn check_linux_notices(html: &str, lib_rs: &str) -> Result<(), String> {
    if !builds_only_on_linux(lib_rs) {
        return Ok(());
    }
    if html.contains("for your platform") {
        return Err("site/index.html offers a build 'for your platform'".to_owned());
    }
    for card in extract_install_cards(html)? {
        let code_text = card.code_text;
        let only_docker = code_text.lines().all(|line| line.starts_with("docker "));
        if !only_docker && !card.html.contains("Linux") {
            return Err(format!(
                "site/index.html does not mention Linux next to the commands '{code_text}'"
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

fn contains_new_tab_notice(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("new tab") || lower.contains("new window")
}

fn check_code_blocks_and_links_accessibility(html: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    const { assert!(CODE_BLOCKS_MAX > 0) };
    const { assert!(ARIA_LABEL_IDS_MAX > 0) };
    let mut ids = std::collections::BTreeSet::new();
    let mut labelledby_attrs = Vec::new();
    let mut fragment_hrefs = Vec::new();
    let mut saw_copy_status = false;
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
            if id.is_empty() || id.bytes().any(|byte| byte.is_ascii_whitespace()) {
                return Err(format!("invalid id attribute '{id}' in site/index.html"));
            }
            if !ids.insert(id.to_owned()) {
                return Err(format!("duplicate id '{id}' in site/index.html"));
            }
            if id == "copy-status"
                && extract_html_attr(tag, "role") == Some("status")
                && extract_html_attr(tag, "aria-live") == Some("polite")
            {
                saw_copy_status = true;
            }
        }
        if let Some(refs) = extract_html_attr(tag, "aria-labelledby") {
            labelledby_attrs.push(refs);
        }
        if let Some(href) = extract_html_attr(tag, "href")
            && let Some(fragment) = href.strip_prefix('#')
        {
            fragment_hrefs.push(fragment);
        }
        if extract_html_attr(tag, "target") == Some("_blank") {
            let rel = extract_html_attr(tag, "rel").ok_or_else(|| {
                format!("target=\"_blank\" element missing rel attribute: <{tag}>")
            })?;
            let rel_tokens: std::collections::BTreeSet<&str> =
                rel.split_ascii_whitespace().collect();
            if !rel_tokens.contains("noopener") || !rel_tokens.contains("noreferrer") {
                return Err(format!(
                    "target=\"_blank\" element missing noopener noreferrer in rel=\"{rel}\""
                ));
            }
            let inner = rest.split_once("</a>").map_or("", |(body, _)| body);
            let has_notice = extract_html_attr(tag, "aria-label")
                .is_some_and(contains_new_tab_notice)
                || extract_html_attr(tag, "title").is_some_and(contains_new_tab_notice)
                || contains_new_tab_notice(inner);
            if !has_notice {
                return Err(format!(
                    "target=\"_blank\" element missing new-tab notice: <{tag}>"
                ));
            }
        }
    }

    if !saw_copy_status {
        return Err(
            "site/index.html is missing #copy-status live region (role=\"status\" aria-live=\"polite\")"
                .to_owned(),
        );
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

    for fragment in fragment_hrefs {
        if fragment.is_empty() || !ids.contains(fragment) {
            return Err(format!(
                "dangling internal anchor href='#{fragment}' in site/index.html"
            ));
        }
    }

    check_code_blocks(html)?;
    check_copy_buttons(html)
}

fn check_code_blocks(html: &str) -> Result<(), String> {
    let mut region_refs = std::collections::BTreeSet::new();
    let mut block_count = 0usize;
    for chunk in html.split("<pre").skip(1) {
        block_count += 1;
        let (tag, body) = chunk.split_once('>').ok_or("unclosed <pre> tag")?;
        if extract_html_attr(tag, "tabindex") != Some("0") {
            return Err(format!("<pre{tag}> missing tabindex=\"0\""));
        }
        if extract_html_attr(tag, "role") != Some("region") {
            return Err(format!("<pre{tag}> missing role=\"region\""));
        }
        let labelledby = extract_html_attr(tag, "aria-labelledby")
            .ok_or_else(|| format!("<pre{tag}> missing aria-labelledby"))?;
        let refs: Vec<&str> = labelledby.split_ascii_whitespace().collect();
        if refs.is_empty() {
            return Err(format!("<pre{tag}> has empty aria-labelledby"));
        }
        if refs.len() > ARIA_LABEL_IDS_MAX {
            return Err(format!(
                "<pre{tag}> aria-labelledby exceeds bound {ARIA_LABEL_IDS_MAX}"
            ));
        }
        if !region_refs.insert(refs) {
            return Err(format!("<pre> reuses aria-labelledby '{labelledby}'"));
        }
        let (body, _) = body.split_once("</pre>").ok_or("unclosed <pre> element")?;
        if !body.starts_with("<code") || !body.ends_with("</code>") {
            return Err(format!("<pre{tag}> must contain only <code>"));
        }
        let (_, code_text) = extract_tag_inner(body, "<code", "</code>")?
            .split_once('>')
            .ok_or("unclosed <code> tag")?;
        if code_text.trim().is_empty() {
            return Err(format!("<pre{tag}> has empty <code>"));
        }
    }
    if block_count == 0 {
        return Err("site/index.html has no <pre> blocks".to_owned());
    }
    if block_count > CODE_BLOCKS_MAX {
        return Err(format!(
            "site/index.html has {block_count} <pre> blocks, exceeding bound {CODE_BLOCKS_MAX}"
        ));
    }
    Ok(())
}

fn check_copy_buttons(html: &str) -> Result<(), String> {
    let mut labels = std::collections::BTreeSet::new();
    for chunk in html.split("<div class=\"command\">").skip(1) {
        let (command, _) = chunk.split_once("</div>").ok_or("unclosed .command")?;
        if command.matches("<pre").count() != 1 {
            return Err("a .command must contain exactly one <pre>".to_owned());
        }
        let after_pre = extract_tag_inner(command, "</pre>", "</button>")?;
        let button = after_pre
            .trim_start()
            .strip_prefix("<button")
            .ok_or("a .command must have its copy button right after its <pre>")?;
        let (tag, text) = button.split_once('>').ok_or("unclosed <button> tag")?;
        let (code_tag, _) = extract_tag_inner(command, "<code", "</code>")?
            .split_once('>')
            .ok_or("unclosed <code> tag")?;
        let code_id = extract_html_attr(code_tag, "id").ok_or("a command <code> has no id")?;
        if extract_html_attr(tag, "data-copy") != Some(code_id) {
            return Err(format!(
                "copy button does not copy '{code_id}': <button{tag}>"
            ));
        }
        if extract_html_attr(tag, "type") != Some("button") {
            return Err(format!(
                "copy button missing type=\"button\": <button{tag}>"
            ));
        }
        if !tag.split_ascii_whitespace().any(|attr| attr == "hidden") {
            return Err(format!(
                "copy button must stay hidden until the script runs: <button{tag}>"
            ));
        }
        let label = extract_html_attr(tag, "aria-label")
            .map(str::trim)
            .filter(|label| label.starts_with("Copy "))
            .ok_or_else(|| format!("copy button has no label: <button{tag}>"))?;
        if text != "Copy" {
            return Err(format!("copy button must show 'Copy', not '{text}'"));
        }
        if !labels.insert(label) {
            return Err(format!("duplicate copy button label '{label}'"));
        }
    }
    if labels.is_empty() {
        return Err("site/index.html has no copy buttons".to_owned());
    }
    if labels.len() != html.matches("data-copy=").count() {
        return Err("site/index.html has a copy button outside a .command".to_owned());
    }
    Ok(())
}

fn check_assets_are_self_hosted(html: &str, css: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!css.is_empty());
    let mut loaded = Vec::new();
    for chunk in html.split('<').skip(1) {
        let (tag, _) = chunk.split_once('>').ok_or("unclosed HTML tag")?;
        for name in ["src", "srcset", "poster"] {
            loaded.extend(extract_html_attr(tag, name));
        }
        if tag.starts_with("link ") && extract_html_attr(tag, "rel") != Some("canonical") {
            loaded.push(extract_html_attr(tag, "href").ok_or("<link> without href")?);
        }
    }
    if css.contains("@import") {
        return Err("site/styles.css imports another stylesheet".to_owned());
    }
    for chunk in css.split("url(").skip(1) {
        let (path, _) = chunk.split_once(')').ok_or("unclosed CSS url()")?;
        loaded.push(path.trim_matches('"'));
    }
    assert!(!loaded.is_empty());
    for path in loaded {
        if path.contains(':') || path.starts_with('/') || path.contains("..") {
            return Err(format!("the site loads '{path}' from outside site/"));
        }
    }

    let faces: Vec<&str> = css.split("@font-face").skip(1).collect();
    if faces.is_empty() {
        return Err("site/styles.css declares no fonts".to_owned());
    }
    for face in faces {
        let face = find_block(face, "{");
        if !face.contains("url(\"fonts/") || !face.contains("font-display: swap") {
            return Err(format!("font is not self-hosted with swap: {face}"));
        }
    }
    Ok(())
}

fn css_base_property<'a>(mut css: &'a str, selector: &str, property: &str) -> Option<&'a str> {
    assert!(!selector.is_empty());
    assert!(!property.is_empty());
    let mut value = None;
    while let Some((selectors, after_open)) = css.split_once('{') {
        let body = find_block(css, "{");
        css = &after_open[body.len() + 1..];
        if !selectors
            .split(',')
            .any(|candidate| candidate.trim() == selector)
        {
            continue;
        }
        for declaration in body.split(';') {
            let Some((name, candidate)) = declaration.split_once(':') else {
                continue;
            };
            if name.trim() == property {
                value = Some(candidate.trim());
            }
        }
    }
    value
}

fn check_css_base_declarations(
    css: &str,
    declarations: &[(&str, &str, &str)],
) -> Result<(), String> {
    assert!(!declarations.is_empty());
    for &(selector, property, expected) in declarations {
        let actual = css_base_property(css, selector, property);
        if actual != Some(expected) {
            return Err(format!(
                "site/styles.css {selector} expected '{property}: {expected}', got {actual:?}"
            ));
        }
    }
    Ok(())
}

fn check_code_blocks_wrapping(css: &str) -> Result<(), String> {
    check_css_base_declarations(
        css,
        &[
            ("pre", "white-space", "pre-wrap"),
            ("pre", "overflow-wrap", "anywhere"),
            (".log", "max-width", "100%"),
            (".command pre", "max-width", "100%"),
        ],
    )
}

fn check_reflow_and_button_wrapping(css: &str) -> Result<(), String> {
    check_css_base_declarations(
        css,
        &[
            (
                "h2",
                "font-size",
                "clamp(2.0625rem, 1.375rem + 2.6vw, 5rem)",
            ),
            ("h2", "overflow-wrap", "break-word"),
            (".command button", "max-width", "100%"),
            (".command button", "text-align", "center"),
            (".command button", "overflow-wrap", "anywhere"),
        ],
    )
}

fn check_text_spacing_guardrails(css: &str) -> Result<(), String> {
    for (selector, property) in [
        ("body", "overflow"),
        ("body", "overflow-x"),
        ("dt", "white-space"),
        (".live .stage", "overflow-x"),
        (".live .stage", "overflow-y"),
    ] {
        if let Some(value) = css_base_property(css, selector, property) {
            return Err(format!(
                "site/styles.css {selector} must not declare '{property}', got '{value}'"
            ));
        }
    }
    check_css_base_declarations(
        css,
        &[
            (".live .stage", "overflow", "auto"),
            (".live .steps > .now", "position", "relative"),
            (".live .steps > .now", "max-height", "none"),
            (".live .steps > .now", "overflow", "visible"),
            (".count", "overflow-wrap", "anywhere"),
            (".tip span", "overflow-wrap", "anywhere"),
            (".crates", "overflow-wrap", "anywhere"),
            ("dt", "overflow-wrap", "break-word"),
        ],
    )
}

fn palette_luminance(css: &str, color: &str) -> Result<f64, String> {
    let name = color
        .strip_prefix("var(")
        .and_then(|rest| rest.strip_suffix(')'))
        .ok_or_else(|| format!("'{color}' is not a palette color"))?;
    let hex = css_base_property(css, ":root", name)
        .and_then(|value| value.strip_prefix('#'))
        .filter(|hex| hex.len() == 6)
        .ok_or_else(|| format!("site/styles.css has no six-digit hex color '{name}'"))?;
    let rgb = u32::from_str_radix(hex, 16).map_err(|error| format!("'{name}': {error}"))?;
    let [_, red, green, blue] = rgb.to_be_bytes().map(|channel| {
        let channel = f64::from(channel) / 255.0;
        if channel <= 0.04045 {
            channel / 12.92
        } else {
            ((channel + 0.055) / 1.055).powf(2.4)
        }
    });
    Ok(0.2126 * red + 0.7152 * green + 0.0722 * blue)
}

fn contrast_ratio(css: &str, ink: &str, ground: &str) -> Result<f64, String> {
    let ink = palette_luminance(css, ink)?;
    let ground = palette_luminance(css, ground)?;
    let ratio = (ink.max(ground) + 0.05) / (ink.min(ground) + 0.05);
    assert!(ratio >= 1.0);
    assert!(ratio <= 21.001);
    Ok(ratio)
}

fn check_focus_outline_contrast(html: &str, css: &str) -> Result<(), String> {
    let declarations = [
        (
            ":focus-visible",
            "outline",
            "4px solid var(--ink, currentColor)",
        ),
        (":focus-visible", "outline-offset", "4px"),
        (".live .stage:focus-visible", "outline-offset", "-4px"),
        (".skip:focus-visible", "outline-color", "var(--black)"),
        (
            ".skip:focus-visible",
            "box-shadow",
            "0 0 0 4px var(--white)",
        ),
    ];
    check_css_base_declarations(css, &declarations)?;
    let outlines = declarations
        .iter()
        .filter(|(_, property, _)| property.starts_with("outline"))
        .count();
    if css.matches("outline").count() != outlines {
        return Err(
            "site/styles.css sets an outline outside the :focus-visible rules checked here"
                .to_owned(),
        );
    }

    let mut surfaces = std::collections::BTreeSet::from([".still footer".to_owned()]);
    for chunk in html.split("data-field=\"").skip(1) {
        let (field, _) = chunk.split_once('"').ok_or("unclosed data-field")?;
        surfaces.insert(format!("[data-field=\"{field}\"]"));
    }
    assert!(surfaces.len() > 1);
    for surface in surfaces {
        check_css_base_declarations(css, &[(&surface, "color", "var(--ink)")])?;
        let [ink, ground] = ["--ink", "background"].map(|property| {
            css_base_property(css, &surface, property)
                .ok_or_else(|| format!("site/styles.css {surface} has no '{property}'"))
        });
        let ratio = contrast_ratio(css, ink?, ground?)?;
        if ratio < NON_TEXT_CONTRAST_MIN {
            return Err(format!(
                "site/styles.css {surface} focus outline contrast is {ratio:.2}, below {NON_TEXT_CONTRAST_MIN}"
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CssHideEffect {
    DisplayNone,
    VisibilityHidden,
    VisibilityCollapse,
    ContentVisibilityHidden,
    OpacityZero,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AllowedTopBarHide {
    HeightDisplayNone,
    HeightOpacityZero,
    GoneUnfocusedVisibilityHidden,
}

impl AllowedTopBarHide {
    fn permits(self, effect: CssHideEffect) -> bool {
        match self {
            Self::HeightDisplayNone => effect == CssHideEffect::DisplayNone,
            Self::HeightOpacityZero => effect == CssHideEffect::OpacityZero,
            Self::GoneUnfocusedVisibilityHidden => effect == CssHideEffect::VisibilityHidden,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TopNavSelectorKind {
    Unrelated,
    AllowedHide(AllowedTopBarHide),
    TargetsNav,
}

fn is_css_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

fn css_selector_has_element(selector: &str, element: &str) -> bool {
    assert!(!selector.is_empty());
    assert!(!element.is_empty());
    assert!(element.bytes().all(|byte| byte.is_ascii_lowercase()));
    let lower = selector.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find(element) {
        let start = offset + pos;
        let end = start + element.len();
        assert!(end <= bytes.len());
        let prev_ok = start == 0
            || (!is_css_ident_byte(bytes[start - 1])
                && bytes[start - 1] != b'.'
                && bytes[start - 1] != b'#');
        let next_ok = end == bytes.len() || !is_css_ident_byte(bytes[end]);
        if prev_ok && next_ok {
            return true;
        }
        offset = end;
    }
    false
}

fn css_selector_has_class(selector: &str, class_name: &str) -> bool {
    assert!(!selector.is_empty());
    assert!(!class_name.is_empty());
    assert!(class_name.bytes().all(|byte| byte.is_ascii_lowercase()));
    let pattern = format!(".{class_name}");
    let lower = selector.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find(&pattern) {
        let end = offset + pos + pattern.len();
        assert!(end <= bytes.len());
        if end == bytes.len() || !is_css_ident_byte(bytes[end]) {
            return true;
        }
        offset = end;
    }
    false
}

fn strip_css_important(value: &str) -> &str {
    assert!(!value.is_empty());
    assert_eq!(value, value.trim());
    if let Some((before, after)) = value.rsplit_once('!')
        && after.trim().eq_ignore_ascii_case("important")
    {
        return before.trim();
    }
    value
}

fn parse_css_hide_effect(name: &str, value: &str) -> Option<CssHideEffect> {
    assert!(!name.is_empty());
    assert_eq!(name, name.trim());
    let cleaned = strip_css_important(value);
    if name.eq_ignore_ascii_case("display") && cleaned.eq_ignore_ascii_case("none") {
        return Some(CssHideEffect::DisplayNone);
    }
    if name.eq_ignore_ascii_case("visibility") {
        if cleaned.eq_ignore_ascii_case("hidden") {
            return Some(CssHideEffect::VisibilityHidden);
        }
        if cleaned.eq_ignore_ascii_case("collapse") {
            return Some(CssHideEffect::VisibilityCollapse);
        }
        return None;
    }
    if name.eq_ignore_ascii_case("content-visibility") && cleaned.eq_ignore_ascii_case("hidden") {
        return Some(CssHideEffect::ContentVisibilityHidden);
    }
    if name.eq_ignore_ascii_case("opacity") {
        let number = cleaned.strip_suffix('%').unwrap_or(cleaned);
        if let Ok(parsed) = number.parse::<f64>()
            && parsed <= 0.0
        {
            return Some(CssHideEffect::OpacityZero);
        }
    }
    None
}

fn classify_top_nav_selector(selector: &str) -> TopNavSelectorKind {
    assert!(!selector.is_empty());
    assert_eq!(selector, selector.trim());
    match selector {
        ".top .height" | ".live .top .height" => {
            return TopNavSelectorKind::AllowedHide(AllowedTopBarHide::HeightDisplayNone);
        }
        ".live .top .height.away" => {
            return TopNavSelectorKind::AllowedHide(AllowedTopBarHide::HeightOpacityZero);
        }
        ".live .top.gone:not(:focus-within)" => {
            return TopNavSelectorKind::AllowedHide(
                AllowedTopBarHide::GoneUnfocusedVisibilityHidden,
            );
        }
        _ => {}
    }
    let lower = selector.to_ascii_lowercase();
    let targets_nav = css_selector_has_element(selector, "nav")
        || css_selector_has_element(selector, "header")
        || css_selector_has_class(selector, "top")
        || (lower.contains("aria-label") && lower.contains("site"))
        || lower.contains("reference.md")
        || lower.contains("docs/reference")
        || lower == "a"
        || lower == "*";
    if targets_nav {
        TopNavSelectorKind::TargetsNav
    } else {
        TopNavSelectorKind::Unrelated
    }
}

fn check_css_top_nav_visibility(css: &str) -> Result<(), String> {
    assert!(!css.is_empty());
    const { assert!(CSS_BLOCKS_MAX > 0) };
    const { assert!(CSS_NESTING_MAX > 0) };

    let mut stack = vec![(css, 0usize)];
    let mut blocks_checked = 0usize;
    let mut top_nav_wraps = false;

    while let Some((mut slice, depth)) = stack.pop() {
        assert!(depth <= CSS_NESTING_MAX);
        while let Some((raw_prelude, after_open)) = slice.split_once('{') {
            blocks_checked += 1;
            if blocks_checked > CSS_BLOCKS_MAX {
                return Err(format!(
                    "site/styles.css exceeds CSS block bound {CSS_BLOCKS_MAX}"
                ));
            }
            let body = find_block(slice, "{");
            assert!(body.len() < after_open.len());
            assert_eq!(after_open.as_bytes()[body.len()], b'}');
            slice = &after_open[body.len() + 1..];

            let prelude = raw_prelude.rsplit(';').next().unwrap_or(raw_prelude).trim();
            if prelude.is_empty() {
                continue;
            }
            if prelude.starts_with('@') {
                if body.contains('{') {
                    let next_depth = depth + 1;
                    if next_depth > CSS_NESTING_MAX {
                        return Err(format!(
                            "site/styles.css exceeds CSS nesting bound {CSS_NESTING_MAX}"
                        ));
                    }
                    stack.push((body, next_depth));
                }
                continue;
            }

            for selector in prelude.split(',').map(str::trim) {
                if selector.is_empty() {
                    continue;
                }
                let kind = classify_top_nav_selector(selector);
                for declaration in body.split(';') {
                    let Some((name, value)) = declaration.split_once(':') else {
                        continue;
                    };
                    let name = name.trim();
                    let value = value.trim();
                    if name.is_empty() || value.is_empty() {
                        continue;
                    }
                    if selector == ".top nav" && name.eq_ignore_ascii_case("flex-wrap") {
                        let cleaned = strip_css_important(value);
                        if cleaned.eq_ignore_ascii_case("wrap") {
                            top_nav_wraps = true;
                        } else if cleaned.eq_ignore_ascii_case("nowrap") {
                            return Err(format!(
                                "site/styles.css disables wrapping on top navigation with '{selector} {{ {name}: {value}; }}'"
                            ));
                        }
                    }
                    let Some(effect) = parse_css_hide_effect(name, value) else {
                        continue;
                    };
                    match kind {
                        TopNavSelectorKind::Unrelated => {}
                        TopNavSelectorKind::AllowedHide(allowed) if allowed.permits(effect) => {}
                        TopNavSelectorKind::AllowedHide(_) | TopNavSelectorKind::TargetsNav => {
                            return Err(format!(
                                "site/styles.css hides top navigation with '{selector} {{ {name}: {value}; }}'"
                            ));
                        }
                    }
                }
            }
        }
    }

    if blocks_checked == 0 {
        return Err("site/styles.css has no CSS rules".to_owned());
    }
    if !top_nav_wraps {
        return Err("site/styles.css does not set 'flex-wrap: wrap' on '.top nav'".to_owned());
    }
    Ok(())
}

fn check_top_nav_links_visible(html: &str, css: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!css.is_empty());
    let header = extract_tag_inner(html, "<header class=\"top\"", "</header>")?;
    let (header_attrs, header_body) = header
        .split_once('>')
        .ok_or("unclosed <header class=\"top\"> tag")?;
    let header_hidden = header_attrs.split_ascii_whitespace().any(|attr| {
        attr.eq_ignore_ascii_case("hidden") || attr.to_ascii_lowercase().starts_with("hidden=")
    });
    if header_hidden {
        return Err("site/index.html hides <header class=\"top\"> with hidden".to_owned());
    }
    if extract_html_attr(header_attrs, "aria-hidden") == Some("true") {
        return Err(
            "site/index.html hides <header class=\"top\"> with aria-hidden=\"true\"".to_owned(),
        );
    }
    if extract_html_attr(header_attrs, "style").is_some() {
        return Err("site/index.html sets inline style on <header class=\"top\">".to_owned());
    }
    let nav = extract_tag_inner(header_body, "<nav aria-label=\"Site\">", "</nav>")?;
    let reference_link =
        "<a href=\"https://github.com/lorenzolfm/elo/blob/main/docs/reference.md\">Reference</a>";
    if !nav.contains(reference_link) {
        return Err(format!(
            "site/index.html top navigation is missing '{reference_link}'"
        ));
    }
    check_css_top_nav_visibility(css)
}

const STILL_STACKED_MEDIA: &str = "@media (max-width: 1024px), (max-aspect-ratio: 120/100)";
const STILL_HERO_MEDIA: &str = "@media (max-width: 759px), (max-aspect-ratio: 86/100)";
const STILL_COLUMN_MAX_WIDTH: &str = "min(50vw, 1100px)";
const STILL_ARTWORK_WIDTH_CAP: &str = "min(40vw, 83.333vh) auto";
const HTML_SECTIONS_MAX: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FieldColor {
    White,
    Blue,
    Orange,
}

impl FieldColor {
    fn from_html_attr(value: &str) -> Result<Self, String> {
        assert!(!value.is_empty());
        assert_eq!(value, value.trim());
        match value {
            "white" => Ok(Self::White),
            "blue" => Ok(Self::Blue),
            "orange" => Ok(Self::Orange),
            other => Err(format!("unknown data-field color '{other}'")),
        }
    }

    fn css_var(self) -> &'static str {
        match self {
            Self::White => "var(--white)",
            Self::Blue => "var(--blue)",
            Self::Orange => "var(--orange)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StillSection {
    id: &'static str,
    selector: &'static str,
    field: FieldColor,
    desktop_image: &'static str,
    flat_image: &'static str,
}

impl StillSection {
    fn desktop_background(self) -> String {
        assert!(!self.desktop_image.is_empty());
        assert!(self.desktop_image.ends_with(".webp"));
        format!(
            "{} url(stills/{}) right 0 top 0 / {STILL_ARTWORK_WIDTH_CAP} fixed no-repeat",
            self.field.css_var(),
            self.desktop_image,
        )
    }

    fn flat_background_image(self) -> String {
        assert!(!self.flat_image.is_empty());
        assert!(self.flat_image.ends_with("-flat.webp"));
        format!("url(stills/{})", self.flat_image)
    }
}

const STILL_SECTIONS: [StillSection; 8] = [
    StillSection {
        id: "headers",
        selector: ".still #headers",
        field: FieldColor::White,
        desktop_image: "headers.webp",
        flat_image: "headers-flat.webp",
    },
    StillSection {
        id: "blocks",
        selector: ".still #blocks",
        field: FieldColor::Blue,
        desktop_image: "blue.webp",
        flat_image: "blue-flat.webp",
    },
    StillSection {
        id: "broken",
        selector: ".still #broken",
        field: FieldColor::White,
        desktop_image: "broken.webp",
        flat_image: "broken-flat.webp",
    },
    StillSection {
        id: "limits",
        selector: ".still #limits",
        field: FieldColor::Orange,
        desktop_image: "orange.webp",
        flat_image: "orange-flat.webp",
    },
    StillSection {
        id: "plug",
        selector: ".still #plug",
        field: FieldColor::Blue,
        desktop_image: "blue.webp",
        flat_image: "blue-flat.webp",
    },
    StillSection {
        id: "code",
        selector: ".still #code",
        field: FieldColor::White,
        desktop_image: "white.webp",
        flat_image: "white-flat.webp",
    },
    StillSection {
        id: "status",
        selector: ".still #status",
        field: FieldColor::Blue,
        desktop_image: "status.webp",
        flat_image: "status-flat.webp",
    },
    StillSection {
        id: "install",
        selector: ".still #install",
        field: FieldColor::Orange,
        desktop_image: "orange.webp",
        flat_image: "orange-flat.webp",
    },
];

fn css_block_property_bounded<'a>(
    mut css: &'a str,
    selector: &str,
    property: &str,
    blocks_checked: &mut usize,
) -> Result<Option<&'a str>, String> {
    assert!(!selector.is_empty());
    assert_eq!(selector, selector.trim());
    assert!(!property.is_empty());
    assert_eq!(property, property.trim());
    const { assert!(CSS_BLOCKS_MAX > 0) };

    let mut value = None;
    while let Some((selectors, after_open)) = css.split_once('{') {
        *blocks_checked += 1;
        if *blocks_checked > CSS_BLOCKS_MAX {
            return Err(format!(
                "site/styles.css exceeds CSS block bound {CSS_BLOCKS_MAX}"
            ));
        }
        let body = find_block(css, "{");
        assert!(body.len() < after_open.len());
        assert_eq!(after_open.as_bytes()[body.len()], b'}');
        css = &after_open[body.len() + 1..];
        if !selectors
            .split(',')
            .any(|candidate| candidate.trim() == selector)
        {
            continue;
        }
        for declaration in body.split(';') {
            let Some((name, candidate)) = declaration.split_once(':') else {
                continue;
            };
            if name.trim() == property {
                value = Some(candidate.trim());
            }
        }
    }
    Ok(value)
}

fn css_media_property<'a>(
    mut css: &'a str,
    media_query: &str,
    selector: &str,
    property: &str,
) -> Result<Option<&'a str>, String> {
    assert!(!css.is_empty());
    assert!(!media_query.is_empty());
    assert_eq!(media_query, media_query.trim());
    assert!(!selector.is_empty());
    assert_eq!(selector, selector.trim());
    assert!(!property.is_empty());
    assert_eq!(property, property.trim());
    const { assert!(CSS_BLOCKS_MAX > 0) };

    let mut value = None;
    let mut blocks_checked = 0usize;
    while let Some((prelude, after_open)) = css.split_once('{') {
        blocks_checked += 1;
        if blocks_checked > CSS_BLOCKS_MAX {
            return Err(format!(
                "site/styles.css exceeds CSS block bound {CSS_BLOCKS_MAX}"
            ));
        }
        let body = find_block(css, "{");
        assert!(body.len() < after_open.len());
        assert_eq!(after_open.as_bytes()[body.len()], b'}');
        css = &after_open[body.len() + 1..];
        let prelude = prelude.rsplit(';').next().unwrap_or(prelude).trim();
        if prelude != media_query {
            continue;
        }
        if let Some(found) =
            css_block_property_bounded(body, selector, property, &mut blocks_checked)?
        {
            value = Some(found);
        }
    }
    Ok(value)
}

fn check_css_base_declarations_bounded(
    css: &str,
    declarations: &[(&str, &str, &str)],
) -> Result<(), String> {
    assert!(!css.is_empty());
    assert!(!declarations.is_empty());
    for &(selector, property, expected) in declarations {
        let mut blocks_checked = 0usize;
        let actual = css_block_property_bounded(css, selector, property, &mut blocks_checked)?;
        if actual != Some(expected) {
            return Err(format!(
                "site/styles.css {selector} expected '{property}: {expected}', got {actual:?}"
            ));
        }
    }
    Ok(())
}

fn check_css_base_absent(css: &str, forbidden: &[(&str, &str)]) -> Result<(), String> {
    assert!(!css.is_empty());
    assert!(!forbidden.is_empty());
    for &(selector, property) in forbidden {
        let mut blocks_checked = 0usize;
        if let Some(value) =
            css_block_property_bounded(css, selector, property, &mut blocks_checked)?
        {
            return Err(format!(
                "site/styles.css {selector} must not declare '{property}', got '{value}'"
            ));
        }
    }
    Ok(())
}

fn check_css_media_declarations(
    css: &str,
    media_query: &str,
    declarations: &[(&str, &str, &str)],
) -> Result<(), String> {
    assert!(!css.is_empty());
    assert!(!media_query.is_empty());
    assert!(!declarations.is_empty());
    for &(selector, property, expected) in declarations {
        let actual = css_media_property(css, media_query, selector, property)?;
        if actual != Some(expected) {
            return Err(format!(
                "site/styles.css {media_query} {selector} expected '{property}: {expected}', got {actual:?}"
            ));
        }
    }
    Ok(())
}

fn check_css_media_absent(
    css: &str,
    media_query: &str,
    forbidden: &[(&str, &str)],
) -> Result<(), String> {
    assert!(!css.is_empty());
    assert!(!media_query.is_empty());
    assert!(!forbidden.is_empty());
    for &(selector, property) in forbidden {
        if let Some(value) = css_media_property(css, media_query, selector, property)? {
            return Err(format!(
                "site/styles.css {media_query} {selector} must not declare '{property}', got '{value}'"
            ));
        }
    }
    Ok(())
}

fn check_still_html_sections(html: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    const { assert!(HTML_SECTIONS_MAX > STILL_SECTIONS.len()) };

    let mut saw_hero = false;
    let mut seen_sections = std::collections::BTreeMap::new();
    let mut section_count = 0usize;
    for chunk in html.split("<section").skip(1) {
        if !chunk.starts_with(|ch: char| ch.is_ascii_whitespace() || ch == '>') {
            continue;
        }
        section_count += 1;
        if section_count > HTML_SECTIONS_MAX {
            return Err(format!(
                "site/index.html exceeds section bound {HTML_SECTIONS_MAX}"
            ));
        }
        let (tag, _) = chunk.split_once('>').ok_or("unclosed <section> tag")?;
        let id = extract_html_attr(tag, "id")
            .ok_or_else(|| format!("<section{tag}> is missing an id attribute"))?;
        let raw_field = extract_html_attr(tag, "data-field")
            .ok_or_else(|| format!("<section id=\"{id}\"> is missing data-field"))?;
        let field = FieldColor::from_html_attr(raw_field)?;
        let class = extract_html_attr(tag, "class").unwrap_or("");
        if class.split_ascii_whitespace().any(|token| token == "hero") {
            if id != "start" || field != FieldColor::Orange {
                return Err(format!(
                    "hero section expected id='start' data-field='orange', got id='{id}' field={field:?}"
                ));
            }
            if saw_hero {
                return Err("site/index.html defines multiple hero sections".to_owned());
            }
            saw_hero = true;
            continue;
        }
        if seen_sections.insert(id, field).is_some() {
            return Err(format!("duplicate section id '{id}' in site/index.html"));
        }
    }
    if !saw_hero {
        return Err("site/index.html is missing the hero section".to_owned());
    }
    let expected: std::collections::BTreeMap<&str, FieldColor> = STILL_SECTIONS
        .iter()
        .map(|section| (section.id, section.field))
        .collect();
    assert_eq!(expected.len(), STILL_SECTIONS.len());
    if seen_sections != expected {
        return Err(format!(
            "site/index.html still sections drifted: actual={seen_sections:?}, expected={expected:?}"
        ));
    }
    Ok(())
}

fn check_still_section_backgrounds(css: &str) -> Result<(), String> {
    assert!(!css.is_empty());
    const { assert!(!STILL_SECTIONS.is_empty()) };

    for section in STILL_SECTIONS {
        let desktop_background = section.desktop_background();
        let flat_image = section.flat_background_image();
        check_css_base_declarations_bounded(
            css,
            &[(section.selector, "background", &desktop_background)],
        )?;
        check_css_base_absent(
            css,
            &[
                (section.selector, "background-size"),
                (section.selector, "background-position"),
                (section.selector, "background-attachment"),
                (section.selector, "background-repeat"),
                (section.selector, "background-image"),
                (section.selector, "background-color"),
            ],
        )?;
        check_css_media_declarations(
            css,
            STILL_STACKED_MEDIA,
            &[
                (section.selector, "background-attachment", "scroll"),
                (section.selector, "background-position", "top left"),
                (section.selector, "background-size", "100% auto"),
                (section.selector, "background-image", &flat_image),
            ],
        )?;
        check_css_media_absent(
            css,
            STILL_STACKED_MEDIA,
            &[(section.selector, "background")],
        )?;
        check_css_media_absent(
            css,
            STILL_HERO_MEDIA,
            &[
                (section.selector, "background"),
                (section.selector, "background-attachment"),
                (section.selector, "background-position"),
                (section.selector, "background-size"),
                (section.selector, "background-image"),
                (section.selector, "background-color"),
            ],
        )?;
    }
    Ok(())
}

fn check_still_contrast_layout(html: &str, css: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!css.is_empty());

    check_still_html_sections(html)?;

    check_css_base_declarations_bounded(
        css,
        &[
            (".still .top nav", "background", "var(--orange)"),
            (".still .top nav", "box-shadow", "0 0 0 10px var(--orange)"),
            (".still .stage > *", "max-width", STILL_COLUMN_MAX_WIDTH),
            (".still .inside", "max-width", STILL_COLUMN_MAX_WIDTH),
            (
                ".still #limits .stage > *",
                "max-width",
                STILL_COLUMN_MAX_WIDTH,
            ),
            (".still #limits h2", "max-width", STILL_COLUMN_MAX_WIDTH),
            (
                ".still #status .stage > div",
                "max-width",
                STILL_COLUMN_MAX_WIDTH,
            ),
            (".still .hero h1", "max-width", "none"),
            (".still .threaded", "left", "55%"),
            (".still .threaded", "width", "45%"),
        ],
    )?;
    check_css_base_absent(css, &[(".still .top nav", "background-color")])?;

    check_still_section_backgrounds(css)?;

    check_css_media_declarations(
        css,
        STILL_STACKED_MEDIA,
        &[
            (".still .pin", "padding-top", "58vw"),
            (".still .install", "padding-top", "58vw"),
            (".still .pin .stage > *", "max-width", "none"),
            (".still .inside", "max-width", "none"),
            (".still #limits .stage > *", "max-width", "none"),
            (".still #limits h2", "max-width", "none"),
            (".still #status .stage > div", "max-width", "none"),
        ],
    )?;
    check_css_media_absent(
        css,
        STILL_STACKED_MEDIA,
        &[
            (".still .stage > *", "max-width"),
            (".still .lede", "max-width"),
            (".still .top nav", "background"),
            (".still .top nav", "background-color"),
        ],
    )?;

    check_css_media_declarations(
        css,
        STILL_HERO_MEDIA,
        &[
            (".still .top nav", "box-shadow", "0 0 0 5px var(--orange)"),
            (".still .lede", "max-width", "64%"),
        ],
    )?;
    check_css_media_absent(
        css,
        STILL_HERO_MEDIA,
        &[
            (".still .top nav", "background"),
            (".still .top nav", "background-color"),
            (".still .pin", "padding-top"),
            (".still .install", "padding-top"),
            (".still .stage > *", "max-width"),
        ],
    )
}

fn is_css_wide_keyword(value: &str) -> bool {
    value.eq_ignore_ascii_case("inherit")
        || value.eq_ignore_ascii_case("initial")
        || value.eq_ignore_ascii_case("unset")
        || value.eq_ignore_ascii_case("revert")
        || value.eq_ignore_ascii_case("revert-layer")
}

fn parse_positive_rem(token: &str) -> Option<f64> {
    let trimmed = token.trim();
    if trimmed.len() <= 3 || !trimmed[trimmed.len() - 3..].eq_ignore_ascii_case("rem") {
        return None;
    }
    let number = trimmed[..trimmed.len() - 3].trim();
    if number.starts_with('-') {
        return None;
    }
    let value = number.parse::<f64>().ok()?;
    (value.is_finite() && value > 0.0).then_some(value)
}

fn css_value_has_forbidden_font_unit(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() {
            while index < bytes.len() && (bytes[index].is_ascii_digit() || bytes[index] == b'.') {
                index += 1;
            }
            let unit_start = index;
            while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
                index += 1;
            }
            let unit = &lower[unit_start..index];
            if matches!(
                unit,
                "px" | "vh" | "svh" | "lvh" | "dvh" | "vmin" | "vmax" | "vi" | "vb"
            ) {
                return true;
            }
        } else {
            index += 1;
        }
    }
    false
}

fn split_top_level_commas(input: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, byte) in input.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Err(format!("unbalanced ')' in '{input}'"));
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                parts.push(input[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(format!("unbalanced '(' in '{input}'"));
    }
    parts.push(input[start..].trim());
    Ok(parts)
}

fn extract_matching_paren(input: &str, open_index: usize) -> Result<&str, String> {
    assert_eq!(input.as_bytes()[open_index], b'(');
    let mut depth = 0usize;
    for (offset, byte) in input[open_index..].bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(&input[open_index + 1..open_index + offset]);
                }
            }
            _ => {}
        }
    }
    Err(format!("unclosed '(' in '{input}'"))
}

fn extract_font_shorthand_size(value: &str) -> Result<&str, String> {
    let lower = value.to_ascii_lowercase();
    for func in ["clamp(", "min(", "max(", "calc("] {
        if let Some(pos) = lower.find(func) {
            let open_index = pos + func.len() - 1;
            let inner = extract_matching_paren(value, open_index)?;
            let end = open_index + 1 + inner.len() + 1;
            return Ok(&value[pos..end]);
        }
    }
    for token in value.split_ascii_whitespace() {
        let candidate = token.split_once('/').map_or(token, |(size, _)| size);
        let has_unit = candidate
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_digit() || byte == b'.')
            && candidate
                .bytes()
                .any(|byte| byte.is_ascii_alphabetic() || byte == b'%');
        if has_unit {
            return Ok(candidate);
        }
    }
    Err(format!("could not parse font size in shorthand '{value}'"))
}

fn preferred_value_has_positive_rem(preferred: &str) -> bool {
    let bytes = preferred.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index].is_ascii_digit() || bytes[index] == b'.' {
            let start = index;
            let mut prev = start;
            while prev > 0 && bytes[prev - 1].is_ascii_whitespace() {
                prev -= 1;
            }
            let negated = prev > 0 && bytes[prev - 1] == b'-';
            while index < bytes.len() && (bytes[index].is_ascii_digit() || bytes[index] == b'.') {
                index += 1;
            }
            let unit_start = index;
            while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
                index += 1;
            }
            if !negated
                && preferred[unit_start..index].eq_ignore_ascii_case("rem")
                && parse_positive_rem(&preferred[start..index]).is_some()
            {
                return true;
            }
        } else {
            index += 1;
        }
    }
    false
}

fn check_clamp_font_size(selector: &str, property: &str, size: &str) -> Result<(), String> {
    let open = size
        .find('(')
        .ok_or_else(|| format!("malformed clamp() in {selector} {property}: '{size}'"))?;
    let inner = extract_matching_paren(size, open)?;
    if open + 1 + inner.len() + 1 != size.len() {
        return Err(format!(
            "trailing tokens after clamp() in {selector} {property}: '{size}'"
        ));
    }
    let parts = split_top_level_commas(inner)?;
    if parts.len() != 3 {
        return Err(format!(
            "{selector} {property} clamp() must have 3 arguments, got '{size}'"
        ));
    }
    let min_rem = parse_positive_rem(parts[0]).ok_or_else(|| {
        format!(
            "{selector} {property} clamp() minimum must be a positive rem value, got '{}'",
            parts[0]
        )
    })?;
    let max_rem = parse_positive_rem(parts[2]).ok_or_else(|| {
        format!(
            "{selector} {property} clamp() maximum must be a positive rem value, got '{}'",
            parts[2]
        )
    })?;
    if max_rem < min_rem {
        return Err(format!(
            "{selector} {property} clamp() maximum {max_rem}rem is smaller than minimum {min_rem}rem"
        ));
    }
    if max_rem > min_rem * CLAMP_RATIO_MAX + 1e-9 {
        return Err(format!(
            "{selector} {property} clamp() ratio {max_rem}rem / {min_rem}rem exceeds {CLAMP_RATIO_MAX}"
        ));
    }
    if !preferred_value_has_positive_rem(parts[1]) {
        return Err(format!(
            "{selector} {property} clamp() preferred value must include a positive rem offset, got '{}'",
            parts[1]
        ));
    }
    Ok(())
}

fn check_font_size_value(selector: &str, property: &str, raw_value: &str) -> Result<(), String> {
    let cleaned = strip_css_important(raw_value);
    if is_css_wide_keyword(cleaned) {
        return Ok(());
    }
    let size = if property.eq_ignore_ascii_case("font") {
        extract_font_shorthand_size(cleaned)?
    } else {
        cleaned
    };
    if css_value_has_forbidden_font_unit(size) {
        return Err(format!(
            "site/styles.css {selector} {property} uses forbidden px or viewport-height unit in '{raw_value}'"
        ));
    }
    let lower = size.to_ascii_lowercase();
    if lower.starts_with("clamp(") {
        return check_clamp_font_size(selector, property, size);
    }
    if parse_positive_rem(size).is_none() {
        return Err(format!(
            "site/styles.css {selector} {property} must use rem or rem-anchored clamp(), got '{raw_value}'"
        ));
    }
    Ok(())
}

fn check_text_resize_typography(css: &str) -> Result<(), String> {
    assert!(!css.is_empty());
    const { assert!(CSS_BLOCKS_MAX > 0) };
    const { assert!(CSS_NESTING_MAX > 0) };

    let mut stack = vec![(css, 0usize)];
    let mut blocks_checked = 0usize;
    let mut font_declarations_checked = 0usize;

    while let Some((mut slice, depth)) = stack.pop() {
        assert!(depth <= CSS_NESTING_MAX);
        while let Some((raw_prelude, after_open)) = slice.split_once('{') {
            blocks_checked += 1;
            if blocks_checked > CSS_BLOCKS_MAX {
                return Err(format!(
                    "site/styles.css exceeds CSS block bound {CSS_BLOCKS_MAX}"
                ));
            }
            let body = find_block(slice, "{");
            assert!(body.len() < after_open.len());
            assert_eq!(after_open.as_bytes()[body.len()], b'}');
            slice = &after_open[body.len() + 1..];

            let prelude = raw_prelude.rsplit(';').next().unwrap_or(raw_prelude).trim();
            if prelude.is_empty() {
                continue;
            }
            if prelude.starts_with('@') {
                if body.contains('{') {
                    let next_depth = depth + 1;
                    if next_depth > CSS_NESTING_MAX {
                        return Err(format!(
                            "site/styles.css exceeds CSS nesting bound {CSS_NESTING_MAX}"
                        ));
                    }
                    stack.push((body, next_depth));
                }
                continue;
            }

            for declaration in body.split(';') {
                let Some((name, value)) = declaration.split_once(':') else {
                    continue;
                };
                let name = name.trim();
                let value = value.trim();
                if name.is_empty() || value.is_empty() {
                    continue;
                }
                if name.eq_ignore_ascii_case("font-size") || name.eq_ignore_ascii_case("font") {
                    font_declarations_checked += 1;
                    check_font_size_value(prelude, name, value)?;
                }
            }
        }
    }

    if font_declarations_checked == 0 {
        return Err("site/styles.css has no font-size or font declarations".to_owned());
    }
    Ok(())
}

#[test]
fn site_facts_and_claims_match_repo() {
    let html = manifest_file("site/index.html");
    let sources = Sources::read();
    check_facts_and_claims_parity(&html, &sources).unwrap();
    check_limits_parity(&html, &sources).unwrap();
}

#[test]
fn site_fuzz_schedule_matches_ci() {
    let html = manifest_file("site/index.html");
    let ci_toml = manifest_file("ci.toml");
    let garimpo_toml = manifest_file("garimpo.toml");
    check_fuzz_schedule_parity(&html, &ci_toml, &garimpo_toml).unwrap();
}

#[test]
fn site_transport_and_status_match_main() {
    let html = manifest_file("site/index.html");
    let main_rs = manifest_file("src/main.rs");
    check_transport_and_status_parity(&html, &main_rs, &run_help()).unwrap();
}

#[test]
fn site_quickstart_and_reference_links_valid() {
    let html = manifest_file("site/index.html");
    let main_rs = manifest_file("src/main.rs");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    check_quickstart_and_reference_links(&html, &main_rs, &chainparams_rs).unwrap();
    check_linux_notices(&html, &manifest_file("src/lib.rs")).unwrap();
}

#[test]
fn site_code_blocks_and_links_have_valid_accessibility() {
    let html = manifest_file("site/index.html");
    check_code_blocks_and_links_accessibility(&html).unwrap();
}

#[test]
fn site_assets_are_self_hosted() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    check_assets_are_self_hosted(&html, &css).unwrap();
    for (from, to) in [
        (
            "href=\"styles.css\"",
            "href=\"https://example.com/styles.css\"",
        ),
        ("href=\"fonts/", "href=\"//example.com/fonts/"),
        ("src=\"app.js\"", "src=\"https://example.com/app.js\""),
        ("srcset=\"stills/", "srcset=\"https://example.com/stills/"),
    ] {
        let external = mutated(&html, from, to);
        assert!(
            check_assets_are_self_hosted(&external, &css).is_err(),
            "{to}"
        );
    }
    for (from, to) in [
        ("url(\"fonts/", "url(\"https://example.com/fonts/"),
        ("url(stills/", "url(https://example.com/stills/"),
        ("font-display: swap;", ""),
        (":root", "@import \"other.css\"; :root"),
    ] {
        let external = mutated(&css, from, to);
        assert!(
            check_assets_are_self_hosted(&html, &external).is_err(),
            "{to}"
        );
    }
}

#[test]
fn site_code_blocks_wrap_long_lines() {
    let css = manifest_file("site/styles.css");
    check_code_blocks_wrapping(&css).unwrap();
}

#[test]
fn site_code_block_wrapping_detects_drift() {
    let css = "pre { overflow-wrap: anywhere; white-space: pre-wrap; }
               .log, .command pre { max-width: 100%; }";
    check_code_blocks_wrapping(css).unwrap();

    for declaration in [
        "white-space: pre-wrap;",
        "overflow-wrap: anywhere;",
        "max-width: 100%;",
    ] {
        let missing = mutated(css, declaration, "");
        assert!(
            check_code_blocks_wrapping(&missing).is_err(),
            "{declaration}"
        );
    }

    let overridden = mutated(css, "pre-wrap;", "pre-wrap; white-space: pre;");
    assert!(check_code_blocks_wrapping(&overridden).is_err());
    let overridden = format!("{css} pre {{ overflow-wrap: normal; }}");
    assert!(check_code_blocks_wrapping(&overridden).is_err());
    let print_only = format!("@media print {{ {css} }}");
    assert!(check_code_blocks_wrapping(&print_only).is_err());
}

#[test]
fn site_headings_and_buttons_reflow() {
    let css = manifest_file("site/styles.css");
    check_reflow_and_button_wrapping(&css).unwrap();
}

#[test]
fn site_reflow_checks_detect_drift() {
    let css =
        "h2 { font-size: clamp(2.0625rem, 1.375rem + 2.6vw, 5rem); overflow-wrap: break-word; }
               .command button { max-width: 100%; text-align: center; overflow-wrap: anywhere; }";
    check_reflow_and_button_wrapping(css).unwrap();

    for declaration in [
        "font-size: clamp(2.0625rem, 1.375rem + 2.6vw, 5rem);",
        "overflow-wrap: break-word;",
        "max-width: 100%;",
        "text-align: center;",
        "overflow-wrap: anywhere;",
    ] {
        let missing = mutated(css, declaration, "");
        assert!(
            check_reflow_and_button_wrapping(&missing).is_err(),
            "{declaration}"
        );
    }

    let overridden = format!("{css} h2 {{ overflow-wrap: normal; }}");
    assert!(check_reflow_and_button_wrapping(&overridden).is_err());
    let overridden = format!("{css} .command button {{ overflow-wrap: normal; }}");
    assert!(check_reflow_and_button_wrapping(&overridden).is_err());
    let overridden = mutated(css, "2.0625rem", "2.875rem");
    assert!(check_reflow_and_button_wrapping(&overridden).is_err());
    let print_only = format!("@media print {{ {css} }}");
    assert!(check_reflow_and_button_wrapping(&print_only).is_err());
}

#[test]
fn site_text_spacing_avoids_clipping() {
    let css = manifest_file("site/styles.css");
    check_text_spacing_guardrails(&css).unwrap();
}

#[test]
fn site_text_spacing_checks_detect_drift() {
    let css = manifest_file("site/styles.css");
    for (from, to) in [
        ("overflow: auto;", "overflow: hidden;"),
        ("overflow: auto;", ""),
        ("position: relative; inset: auto;", "inset: auto;"),
        ("max-height: none;", ""),
        ("overflow: visible;", ""),
        ("overflow-wrap: break-word; margin-left", "margin-left"),
        (
            "letter-spacing: -0.04em; overflow-wrap: anywhere;",
            "letter-spacing: -0.04em;",
        ),
        ("tabular-nums;\n  overflow-wrap: anywhere;", "tabular-nums;"),
    ] {
        let drifted = mutated(&css, from, to);
        assert!(
            check_text_spacing_guardrails(&drifted).is_err(),
            "'{from}' to '{to}'"
        );
    }

    for extra in [
        "body { overflow-x: clip; }",
        "body { overflow: hidden; }",
        "dt { white-space: nowrap; }",
        ".live .stage { overflow-x: clip; }",
        ".live .stage { overflow-y: hidden; }",
    ] {
        let overridden = format!("{css} {extra}");
        assert!(
            check_text_spacing_guardrails(&overridden).is_err(),
            "{extra}"
        );
    }
}

#[test]
fn site_focus_outlines_have_high_contrast() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    check_focus_outline_contrast(&html, &css).unwrap();
}

#[test]
fn site_focus_outline_contrast_detects_drift() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");

    for (from, to) in [
        ("var(--ink, currentColor)", "currentColor"),
        ("outline-offset: 4px;", ""),
        ("outline-offset: -4px;", ""),
        ("outline-color: var(--black);", ""),
        ("box-shadow: 0 0 0 4px var(--white);", ""),
        ("--ink: var(--white);", "--ink: var(--black);"),
        ("--ink: var(--orange);", ""),
        ("color: var(--ink);", "color: var(--blue);"),
        ("--blue: #1540e8;", "--blue: #c9d4f7;"),
        ("--blue: #1540e8;", "--blue: blue;"),
    ] {
        let drifted = mutated(&css, from, to);
        assert!(
            check_focus_outline_contrast(&html, &drifted).is_err(),
            "'{from}' to '{to}'"
        );
    }

    for extra in [
        ".log { outline: none; }",
        ".dark .stage .log { outline: 2px solid var(--white); }",
        "@media (max-width: 759px) { pre:focus-visible { outline-color: var(--white); } }",
    ] {
        let overridden = format!("{css} {extra}");
        assert!(
            check_focus_outline_contrast(&html, &overridden).is_err(),
            "{extra}"
        );
    }

    let unknown_field = mutated(&html, "data-field=\"blue\"", "data-field=\"green\"");
    assert!(check_focus_outline_contrast(&unknown_field, &css).is_err());
    let print_only = format!("@media print {{ {css} }}");
    assert!(check_focus_outline_contrast(&html, &print_only).is_err());
}

#[test]
fn site_top_nav_keeps_reference_link_visible() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    check_top_nav_links_visible(&html, &css).unwrap();
}

#[test]
fn site_top_nav_visibility_detects_drift() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");

    for (from, to) in [
        (
            "<a href=\"https://github.com/lorenzolfm/elo/blob/main/docs/reference.md\">Reference</a>",
            "",
        ),
        (
            "<header class=\"top\" data-over=\"orange\">",
            "<header class=\"top\" hidden data-over=\"orange\">",
        ),
        (
            "<header class=\"top\" data-over=\"orange\">",
            "<header class=\"top\" aria-hidden=\"true\" data-over=\"orange\">",
        ),
        (
            "<header class=\"top\" data-over=\"orange\">",
            "<header class=\"top\" style=\"display: none\" data-over=\"orange\">",
        ),
        (
            "<nav aria-label=\"Site\">",
            "<nav aria-label=\"Site\" hidden>",
        ),
    ] {
        let drifted = mutated(&html, from, to);
        assert!(check_top_nav_links_visible(&drifted, &css).is_err(), "{to}");
    }

    for extra in [
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .top nav a:nth-child(2) { display: none; } }",
        "@media (max-width: 345px) { .top nav a:nth-child(2) { visibility: hidden; } }",
        "@media (max-width: 759px) { @supports (display: flex) { .top nav { display: none; } } }",
        "@charset \"utf-8\"; .top nav { display: none; }",
        ".top nav a:nth-child(2) { display: none; }",
        ".top nav a:nth-child(2) { display: none !important; }",
        ".top nav a:nth-child(2) { DISPLAY: NONE; }",
        ".top nav a:nth-child(2) { visibility: collapse; }",
        ".top nav a:nth-child(2) { content-visibility: hidden; }",
        ".top nav a:nth-child(2) { opacity: 0; }",
        ".top nav { display: none; }",
        ".top a { display: none; }",
        "header { display: none; }",
        "header a:nth-child(2) { display: none; }",
        ".live .top.gone { visibility: hidden; }",
        ".live .top.gone:not(:focus-within) { display: none; }",
        ".top .height ~ a { display: none; }",
        "[aria-label=\"Site\"] { display: none; }",
        "a[href*=\"reference.md\"] { display: none; }",
        "@media (max-width: 345px) { .top nav { flex-wrap: nowrap; } }",
    ] {
        let hidden = format!("{css}\n{extra}");
        assert!(
            check_top_nav_links_visible(&html, &hidden).is_err(),
            "{extra}"
        );
    }

    let without_wrap = mutated(&css, "flex-wrap: wrap; ", "");
    assert!(check_top_nav_links_visible(&html, &without_wrap).is_err());

    let deep_nesting = format!(
        "{css}\n{}{}{}",
        "@media all { ".repeat(CSS_NESTING_MAX + 1),
        ".unused { color: red; }",
        " }".repeat(CSS_NESTING_MAX + 1),
    );
    assert!(check_top_nav_links_visible(&html, &deep_nesting).is_err());
}

#[test]
fn site_still_separates_text_and_artwork() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    check_still_contrast_layout(&html, &css).unwrap();
}

#[test]
fn site_still_contrast_layout_detects_drift() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    check_still_contrast_layout(&html, &css).unwrap();

    for (from, to) in [
        (
            ".still .top nav { background: var(--orange); box-shadow: 0 0 0 10px var(--orange); }",
            "",
        ),
        ("box-shadow: 0 0 0 10px var(--orange);", "box-shadow: none;"),
        ("box-shadow: 0 0 0 5px var(--orange);", "box-shadow: none;"),
        (
            "max-width: min(50vw, 1100px);",
            "max-width: min(56vw, 1100px);",
        ),
        ("min(40vw, 83.333vh) auto", "auto 100vh"),
        (
            "right 0 top 0 / min(40vw, 83.333vh) auto",
            "left 0 top 0 / min(40vw, 83.333vh) auto",
        ),
        ("fixed no-repeat;", "fixed repeat;"),
        (
            "left: 55%; top: -14.84%; width: 45%;",
            "left: 35%; top: -14.84%; width: 45%;",
        ),
        (
            "@media (max-width: 1024px), (max-aspect-ratio: 120/100)",
            "@media (max-width: 759px), (max-aspect-ratio: 86/100)",
        ),
        (".still .pin, .still .install { padding-top: 58vw; }", ""),
        ("background-size: 100% auto;", "background-size: cover;"),
        (
            "background-image: url(stills/headers-flat.webp);",
            "background-image: url(stills/headers.webp);",
        ),
        (".still .pin .stage > *,", ".still .stage > *,"),
    ] {
        let drifted = mutated(&css, from, to);
        assert!(
            check_still_contrast_layout(&html, &drifted).is_err(),
            "'{from}' to '{to}'"
        );
    }

    for extra in [
        ".still #limits .stage > * { max-width: 62vw; }",
        ".still #headers { background-size: auto 100vh; }",
        ".still #headers { background-position: left top; }",
        ".still #headers { background-repeat: repeat; }",
        ".still .top nav { background: transparent; }",
        ".still .top nav { background-color: transparent; }",
        "@media (max-width: 1024px), (max-aspect-ratio: 120/100) { .still #headers { background: var(--white) url(stills/headers.webp) right 0 top 0 / auto 100vh fixed no-repeat; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .still .top nav { background: transparent; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .still .pin { padding-top: 0; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .still #headers { background-size: cover; } }",
    ] {
        let overridden = format!("{css}\n{extra}");
        assert!(
            check_still_contrast_layout(&html, &overridden).is_err(),
            "{extra}"
        );
    }

    let extra_section = mutated(
        &html,
        "</main>",
        "<section id=\"extra\" class=\"pin\" data-field=\"white\"></section></main>",
    );
    assert!(check_still_contrast_layout(&extra_section, &css).is_err());

    let field_drift = mutated(
        &html,
        "<section id=\"headers\" class=\"pin long\" data-keep=\"in\" data-field=\"white\"",
        "<section id=\"headers\" class=\"pin long\" data-keep=\"in\" data-field=\"blue\"",
    );
    assert!(check_still_contrast_layout(&field_drift, &css).is_err());

    let too_many_blocks = format!(
        "{css}\n{}",
        ".unused { color: red; }\n".repeat(CSS_BLOCKS_MAX)
    );
    assert!(check_still_contrast_layout(&html, &too_many_blocks).is_err());
}

#[test]
fn site_typography_uses_rem_anchored_fluid_sizing() {
    let css = manifest_file("site/styles.css");
    check_text_resize_typography(&css).unwrap();
}

#[test]
fn site_typography_resize_checks_detect_drift() {
    let css = manifest_file("site/styles.css");
    check_text_resize_typography(&css).unwrap();

    for extra in [
        "p { font-size: 16px; }",
        "p { FONT-SIZE: 16px !important; }",
        "p { font: 700 17px/1 Archivo, sans-serif; }",
        "p { font: 500 clamp(17px, 0.62vw + 13.2px, 26px) / 1.4 Archivo, sans-serif; }",
        "h2 { font-size: clamp(2rem, 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 0rem + 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, -1rem + 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, min(4.7vw, 8.8vh), 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 3vh, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 3vmin, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 3vmax, 5rem); }",
        "h2 { font-size: clamp(2rem, 16px + 2vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 2vw, 5.5rem); }",
        "h2 { font-size: 5vw; }",
        "h2 { font-size: 5vh; }",
        "@media (max-width: 759px) { h2 { font-size: 28px; } }",
        "@media (max-width: 759px) { dt { font-size: clamp(2.75rem, 16vw, 6rem); } }",
        "@media (max-width: 345px) { .top { font-size: 14px; } }",
        "@media (max-width: 759px) { @supports (display: grid) { body { font-size: 16px; } } }",
    ] {
        let drifted = format!("{css}\n{extra}");
        assert!(
            check_text_resize_typography(&drifted).is_err(),
            "accepted {extra}"
        );
    }

    assert!(check_text_resize_typography("body { color: black; }").is_err());
}

#[test]
fn site_fact_checks_detect_stale_claims() {
    let html = manifest_file("site/index.html");
    let sources = Sources::read();
    check_facts_and_claims_parity(&html, &sources).unwrap();
    let fuzz_count = extract_fuzz_targets(&sources.fuzz_cargo_toml).len();
    let fuzz_claim = format!("{fuzz_count} fuzz targets");
    for (from, to) in [
        (fuzz_claim.as_str(), "0 fuzz targets"),
        ("<h2>Three dependencies", "<h2>Two dependencies"),
        ("Three direct crates", "Four direct crates"),
        ("<code>tokio</code>", "<code>runtime</code>"),
        ("<code>tokio</code>", ""),
        (
            "<code>tokio</code>",
            "<code>tokio</code> <code>tokio</code>",
        ),
        (
            "<code>tokio</code>",
            "<code>tokio</code> <code>serde</code>",
        ),
        ("mainnet, testnet4,", "mainnet, testnet3,"),
        ("mainnet, testnet4,", "mainnet,"),
        ("ten peers", "eight peers"),
        ("sectors of 4 KiB", "sectors of 8 KiB"),
        ("At block 210,000", "At block 200,000"),
        ("At 481,824", "At 481,825"),
        ("at 1,050,000", "at 1,260,000"),
    ] {
        let stale = mutated(&html, from, to);
        assert!(
            check_facts_and_claims_parity(&stale, &sources).is_err(),
            "{to}"
        );
    }
    for (from, to) in [
        ("<dt>1,024</dt>", "<dt>1,025</dt>"),
        ("<dt>16</dt>", "<dt>32</dt>"),
        ("<dt>64 MiB</dt>", "<dt>64 GiB</dt>"),
        ("<dt>50,000</dt>", "<dt>5,000</dt>"),
        ("<dt>16 KiB</dt>", "<dt>8 KiB</dt>"),
        ("</dl>", "<div><dt>1</dt><dd>unverified</dd></div></dl>"),
    ] {
        let stale = mutated(&html, from, to);
        assert!(check_limits_parity(&stale, &sources).is_err(), "{to}");
    }

    let allowed = Sources {
        lib_rs: mutated(&sources.lib_rs, "forbid(unsafe_code)", "allow(unsafe_code)"),
        ..Sources::read()
    };
    assert!(check_facts_and_claims_parity(&html, &allowed).is_err());
    let window = Sources {
        p2p_bounds_rs: mutated(&sources.p2p_bounds_rs, "= 1_024;", "= 2_048;"),
        ..Sources::read()
    };
    assert!(check_limits_parity(&html, &window).is_err());
}

#[test]
fn site_fuzz_schedule_checks_detect_drift() {
    let html = manifest_file("site/index.html");
    let ci_toml = manifest_file("ci.toml");
    let garimpo_toml = manifest_file("garimpo.toml");
    let claim = "Their saved inputs run again every night.";
    for to in [
        "",
        "Their saved inputs run again on every pull request.",
        "Their saved inputs run again on every push to main.",
        "Their saved inputs run again every night. Every PR runs them too.",
        "Their saved inputs run again every night. Every push runs them too.",
        "Their saved inputs run again every night. <code>nix flake check</code> runs them too.",
        "On x86_64 Linux, Nix also replays the fuzz corpus and tests the site container.",
    ] {
        let stale = mutated(&html, claim, to);
        let error = check_fuzz_schedule_parity(&stale, &ci_toml, &garimpo_toml).unwrap_err();
        assert!(error.contains("site/index.html"), "{error}");
    }

    for job in [
        "elo-fuzz",
        "elo-fuzz-image",
        "packages.x86_64-linux.elo-fuzz",
    ] {
        let gated = mutated(
            &ci_toml,
            "\nneeds = [",
            &format!("\nneeds = [\n  \"{job}\","),
        );
        let error = check_fuzz_schedule_parity(&html, &gated, &garimpo_toml).unwrap_err();
        assert!(
            error.contains("site/index.html") && error.contains("every pull request"),
            "{job}: {error}"
        );
    }
}

#[test]
fn site_status_checks_detect_stale_claims() {
    let html = manifest_file("site/index.html");
    let main_rs = manifest_file("src/main.rs");
    let help = run_help();
    for (from, to) in [
        (
            "elo::net::Transport::V2FallbackV1",
            "elo::net::Transport::V1Only",
        ),
        (
            "Some(false) | None => elo::net::Transport::V2FallbackV1",
            "Some(false) => elo::net::Transport::V2FallbackV1, None => elo::net::Transport::V1Only",
        ),
    ] {
        let stale = mutated(&main_rs, from, to);
        assert!(check_transport_and_status_parity(&html, &stale, &help).is_err());
    }
    let unlisted = help.replace("--txindex", "--other");
    assert_ne!(unlisted, help);
    assert!(check_transport_and_status_parity(&html, &main_rs, &unlisted).is_err());
    for (from, to) in [
        ("Encrypted connections", "Plain connections"),
        ("JSON-RPC", "REST"),
        ("No wallet,", "No wallet, no UTXO Coin Forest,"),
        ("No wallet,", "No wallet, no Tor,"),
    ] {
        let stale = mutated(&html, from, to);
        assert!(
            check_transport_and_status_parity(&stale, &main_rs, &help).is_err(),
            "{to}"
        );
    }
}

#[test]
fn site_quickstart_checks_detect_drift() {
    let html = manifest_file("site/index.html");
    let main_rs = manifest_file("src/main.rs");
    let chainparams_rs = manifest_file("src/chainparams.rs");
    let datadir = "--datadir /tmp/elo-data";
    for (from, to) in [
        (datadir, "--datadir ./data"),
        (datadir, "--datadir=./data"),
        (datadir, "--datadir data"),
        (datadir, "--datadir="),
        (datadir, "--bogus-flag"),
        ("elo:main signet", "elo:main --bogus-flag signet"),
        ("elo:main signet", "elo:main testnet3"),
        ("/tmp/elo-data signet", "/tmp/elo-data testnet3"),
    ] {
        let stale = mutated(&html, from, to);
        assert!(
            check_quickstart_and_reference_links(&stale, &main_rs, &chainparams_rs).is_err(),
            "{to}"
        );
    }

    let missing_reference = html.replace(
        "href=\"https://github.com/lorenzolfm/elo/blob/main/docs/reference.md\"",
        "href=\"https://github.com/lorenzolfm/elo\"",
    );
    assert_ne!(missing_reference, html);
    assert!(
        check_quickstart_and_reference_links(&missing_reference, &main_rs, &chainparams_rs)
            .is_err()
    );
}

#[test]
fn site_linux_notice_checks_detect_drift() {
    let html = manifest_file("site/index.html");
    let lib_rs = manifest_file("src/lib.rs");
    assert!(builds_only_on_linux(&lib_rs));
    let silent = html.replace("Linux", "a computer");
    assert!(check_linux_notices(&silent, &lib_rs).is_err());
    for (from, to) in [
        ("git clone ", "docker --version\ngit clone "),
        (
            "\ncd elo\nnix build\n",
            " &amp;&amp; cd elo &amp;&amp; cargo build --release\n",
        ),
    ] {
        let stale = mutated(&silent, from, to);
        assert!(check_linux_notices(&stale, &lib_rs).is_err(), "{to}");
    }
    let any_platform = mutated(
        &html,
        "</main>",
        "<p>Run the CI checks for your platform.</p></main>",
    );
    assert!(check_linux_notices(&any_platform, &lib_rs).is_err());

    let portable = mutated(&lib_rs, "target_os = \"linux\"", "unix");
    check_linux_notices(&silent, &portable).unwrap();
}

#[test]
fn site_accessibility_checks_detect_drift() {
    let html = manifest_file("site/index.html");
    let docker_pre = "<pre tabindex=\"0\" role=\"region\" aria-labelledby=\"docker-heading\">";
    let docker_ref = "aria-labelledby=\"docker-heading\"";
    for (from, to) in [
        ("id=\"nix-heading\"", "id=\"docker-heading\""),
        ("id=\"nix-heading\"", "id=\"nix heading\""),
        (
            docker_pre,
            "<pre role=\"region\" aria-labelledby=\"docker-heading\">",
        ),
        (
            docker_pre,
            "<pre tabindex=\"0\" aria-labelledby=\"docker-heading\">",
        ),
        (docker_pre, "<pre tabindex=\"0\" role=\"region\">"),
        (docker_ref, "aria-labelledby=\"missing-heading\""),
        (docker_ref, "aria-labelledby=\"nix-heading\""),
        (docker_ref, "aria-labelledby=\"\""),
        (
            docker_ref,
            "aria-labelledby=\"docker-heading nix-heading kill-heading restart-heading rebuild-heading\"",
        ),
        ("href=\"#install\"", "href=\"#missing-section\""),
        ("id=\"copy-status\"", "id=\"other-status\""),
        ("data-copy=\"nix\"", "data-copy=\"docker\""),
        ("data-copy=\"nix\"", "data-other=\"nix\""),
        ("Copy the Nix commands", "Copy the Docker command"),
        ("aria-label=\"Copy the Nix commands\"", ""),
        (" hidden>Copy", ">Copy"),
        (" hidden>Copy", " hidden>Copy command"),
        ("</main>", "<button data-copy=\"nix\">Copy</button></main>"),
    ] {
        let stale = mutated(&html, from, to);
        assert!(
            check_code_blocks_and_links_accessibility(&stale).is_err(),
            "{to}"
        );
    }

    let with_link = |link: &str| html.replacen("</body>", &format!("{link}</body>"), 1);
    for rejected_link in [
        r#"<a href="https://example.com" target="_blank" rel="noopener">Example (opens in a new tab)</a>"#,
        r#"<a href="https://example.com" target="_blank" rel="noopener noreferrer">Example</a>"#,
        r#"<a href="HTTPS://example.com" target="_blank" rel="noopener noreferrer">Example</a>"#,
        r#"<a href="//example.com" target="_blank" rel="noopener noreferrer">Example</a>"#,
        r##"<a href="#start" target="_blank" rel="noopener noreferrer">Example</a>"##,
    ] {
        let rejected = with_link(rejected_link);
        assert_ne!(rejected, html);
        assert!(
            check_code_blocks_and_links_accessibility(&rejected).is_err(),
            "accepted {rejected_link}"
        );
    }
    for accepted_link in [
        r#"<a href="https://example.com">Example</a>"#,
        r#"<a href="https://example.com" target="_blank" rel="noopener noreferrer">Example (opens in a new tab)</a>"#,
        r#"<a href="https://example.com" target="_blank" rel="noopener noreferrer">Example (opens in a new window)</a>"#,
        r#"<a href="https://example.com" target="_blank" rel="noopener noreferrer" aria-label="Example (opens in a new tab)">Example</a>"#,
        r#"<a href="https://example.com" target="_blank" rel="noopener noreferrer" title="Opens in a new tab">Example</a>"#,
    ] {
        let accepted = with_link(accepted_link);
        assert_ne!(accepted, html);
        assert_eq!(
            check_code_blocks_and_links_accessibility(&accepted),
            Ok(()),
            "rejected {accepted_link}"
        );
    }
}

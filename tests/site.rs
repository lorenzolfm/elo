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
const CSS_PAREN_DEPTH_MAX: usize = 16;
const CSS_SHORTHAND_TOKENS_MAX: usize = 64;
const CSS_PREFERRED_TERMS_MAX: usize = 8;
const CLAMP_RATIO_MAX: f64 = 2.5;
const CLAMP_RATIO_EPSILON: f64 = 1e-9;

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

fn check_transport_and_status_parity(
    html: &str,
    main_rs: &str,
    help: &str,
    rpc_methods: &std::collections::BTreeSet<String>,
) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!main_rs.is_empty());
    assert!(!help.is_empty());
    assert!(!rpc_methods.is_empty());
    let parse = find_block(main_rs, "fn parse(args:");
    if !parse.contains("let mut force_v1 = None;")
        || !parse.contains("Some(false) | None => elo::net::Transport::V2FallbackV1")
    {
        return Err("src/main.rs no longer defaults to Transport::V2FallbackV1".to_owned());
    }

    let built = extract_tag_inner(html, "<h2>What it does</h2>", "</div>")?;
    let unbuilt = extract_tag_inner(html, "<h2>What it doesn’t do yet</h2>", "</div>")?;
    require(built, "Encrypted connections")?;
    let copy = StatusCopy {
        source_name: "the site",
        built,
        unbuilt,
    };
    let sources = StatusSources {
        main_rs,
        help,
        rpc_methods,
    };
    check_status_features(
        &copy,
        &sources,
        &[
            (
                "inbound P2P connections",
                FeatureBacking::CliFlag("--listen"),
            ),
            ("Tor", FeatureBacking::CliFlag("--onion")),
            ("pruning", FeatureBacking::CliFlag("--prune")),
            (
                "block filters",
                FeatureBacking::CliFlag("--blockfilterindex"),
            ),
            ("a transaction index", FeatureBacking::CliFlag("--txindex")),
            ("Electrum 1.4", FeatureBacking::CliFlag("--electrum")),
            ("Electrum 1.4", FeatureBacking::CliFlag("--electrumindex")),
            (
                "ZMQ notifications",
                FeatureBacking::CliFlag("--zmqpubrawblock"),
            ),
            ("JSON-RPC", FeatureBacking::CliFlag("--rpc")),
            ("Prometheus metrics", FeatureBacking::CliFlag("--metrics")),
            (
                "mining block templates",
                FeatureBacking::RpcMethod("getblocktemplate"),
            ),
            (
                "AssumeUTXO snapshots",
                FeatureBacking::RpcMethod("loadtxoutset"),
            ),
            (
                "AssumeUTXO snapshots",
                FeatureBacking::RpcMethod("dumptxoutset"),
            ),
        ],
        &[
            "bip324",
            "encrypted",
            "utxo coin forest",
            "bip158",
            "asmap",
            "incoming peers",
            "inbound p2p",
            "block templates",
            "electrum",
            "zmq",
            "pruning",
            "assumeutxo",
        ],
    )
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FontProperty {
    FontSize,
    Font,
}

impl FontProperty {
    fn parse(name: &str) -> Option<Self> {
        assert!(!name.is_empty());
        assert_eq!(name, name.trim());
        if name.eq_ignore_ascii_case("font-size") {
            Some(Self::FontSize)
        } else if name.eq_ignore_ascii_case("font") {
            Some(Self::Font)
        } else {
            None
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::FontSize => "font-size",
            Self::Font => "font",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PositiveRem(f64);

#[derive(Clone, Copy, Debug)]
struct PositiveVw(f64);

#[derive(Clone, Copy, Debug)]
struct RemAnchoredPreferred {
    rem_offset: PositiveRem,
    vw_slope: PositiveVw,
}

#[derive(Clone, Copy, Debug)]
struct FluidClamp {
    min: PositiveRem,
    preferred: RemAnchoredPreferred,
    max: PositiveRem,
}

#[derive(Clone, Copy, Debug)]
enum FontSize {
    CssWideKeyword,
    FixedRem(PositiveRem),
    FluidClamp(FluidClamp),
}

fn strip_ascii_unit_suffix<'a>(token: &'a str, unit: &str) -> Option<&'a str> {
    assert!(!unit.is_empty());
    assert!(unit.is_ascii());
    let bytes = token.as_bytes();
    let unit_len = unit.len();
    if bytes.len() <= unit_len {
        return None;
    }
    let split_at = bytes.len() - unit_len;
    if !bytes[split_at..].eq_ignore_ascii_case(unit.as_bytes()) {
        return None;
    }
    assert!(token.is_char_boundary(split_at));
    Some(&token[..split_at])
}

fn parse_positive_css_number(raw: &str) -> Option<f64> {
    if raw.is_empty() || raw != raw.trim() {
        return None;
    }
    let first = *raw.as_bytes().first()?;
    if !first.is_ascii_digit() && first != b'.' && first != b'+' {
        return None;
    }
    let value = raw.parse::<f64>().ok()?;
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    assert!(value.is_finite());
    assert!(value > 0.0);
    Some(value)
}

impl PositiveRem {
    fn parse(token: &str) -> Option<Self> {
        let trimmed = token.trim();
        let number = strip_ascii_unit_suffix(trimmed, "rem")?;
        let value = parse_positive_css_number(number)?;
        assert!(value.is_finite());
        assert!(value > 0.0);
        Some(Self(value))
    }

    fn new(value: f64) -> Self {
        assert!(value.is_finite());
        assert!(value > 0.0);
        Self(value)
    }

    fn value(self) -> f64 {
        assert!(self.0.is_finite());
        assert!(self.0 > 0.0);
        self.0
    }
}

impl PositiveVw {
    fn parse(token: &str) -> Option<Self> {
        let trimmed = token.trim();
        for unit in ["svw", "lvw", "dvw", "vw"] {
            if let Some(number) = strip_ascii_unit_suffix(trimmed, unit) {
                let value = parse_positive_css_number(number)?;
                assert!(value.is_finite());
                assert!(value > 0.0);
                return Some(Self(value));
            }
        }
        None
    }

    fn new(value: f64) -> Self {
        assert!(value.is_finite());
        assert!(value > 0.0);
        Self(value)
    }

    fn value(self) -> f64 {
        assert!(self.0.is_finite());
        assert!(self.0 > 0.0);
        self.0
    }
}

fn is_css_wide_keyword(value: &str) -> bool {
    assert!(!value.is_empty());
    assert_eq!(value, value.trim());
    value.eq_ignore_ascii_case("inherit")
        || value.eq_ignore_ascii_case("initial")
        || value.eq_ignore_ascii_case("unset")
        || value.eq_ignore_ascii_case("revert")
        || value.eq_ignore_ascii_case("revert-layer")
}

fn extract_matching_paren(input: &str, open_index: usize) -> Result<(&str, usize), String> {
    const { assert!(CSS_PAREN_DEPTH_MAX > 0) };
    assert!(open_index < input.len());
    assert_eq!(input.as_bytes()[open_index], b'(');
    let mut depth = 0usize;
    for (offset, byte) in input[open_index..].bytes().enumerate() {
        match byte {
            b'(' => {
                depth += 1;
                if depth > CSS_PAREN_DEPTH_MAX {
                    return Err(format!(
                        "parenthesis depth exceeds bound {CSS_PAREN_DEPTH_MAX} in '{input}'"
                    ));
                }
            }
            b')' => {
                assert!(depth > 0);
                depth -= 1;
                if depth == 0 {
                    let close_index = open_index + offset;
                    assert!(close_index > open_index);
                    assert_eq!(input.as_bytes()[close_index], b')');
                    return Ok((&input[open_index + 1..close_index], close_index));
                }
            }
            _ => {}
        }
    }
    Err(format!("unclosed '(' in '{input}'"))
}

fn split_top_level_commas(input: &str) -> Result<Vec<&str>, String> {
    const { assert!(CSS_PAREN_DEPTH_MAX > 0) };
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (index, byte) in input.bytes().enumerate() {
        match byte {
            b'(' => {
                depth += 1;
                if depth > CSS_PAREN_DEPTH_MAX {
                    return Err(format!(
                        "parenthesis depth exceeds bound {CSS_PAREN_DEPTH_MAX} in '{input}'"
                    ));
                }
            }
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
    assert!(!parts.is_empty());
    Ok(parts)
}

fn unwrap_css_function<'a>(value: &'a str, name: &str) -> Result<Option<&'a str>, String> {
    assert!(!name.is_empty());
    assert!(name.is_ascii());
    let trimmed = value.trim();
    let prefix_len = name.len() + 1;
    if trimmed.len() < prefix_len
        || !trimmed.as_bytes()[..name.len()].eq_ignore_ascii_case(name.as_bytes())
        || trimmed.as_bytes()[name.len()] != b'('
    {
        return Ok(None);
    }
    let (inner, close_index) = extract_matching_paren(trimmed, name.len())?;
    if close_index + 1 != trimmed.len() {
        return Err(format!("trailing tokens after {name}() in '{trimmed}'"));
    }
    Ok(Some(inner))
}

fn split_css_addition_terms(input: &str) -> Result<Vec<&str>, String> {
    const { assert!(CSS_PREFERRED_TERMS_MAX > 0) };
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty preferred expression".to_owned());
    }
    let bytes = trimmed.as_bytes();
    let mut terms = Vec::new();
    let mut start = 0usize;
    for index in 0..bytes.len() {
        if bytes[index] == b'+'
            && index > 0
            && index + 1 < bytes.len()
            && bytes[index - 1].is_ascii_whitespace()
            && bytes[index + 1].is_ascii_whitespace()
        {
            terms.push(trimmed[start..index].trim());
            if terms.len() >= CSS_PREFERRED_TERMS_MAX {
                return Err(format!(
                    "preferred expression exceeds term bound {CSS_PREFERRED_TERMS_MAX}: '{input}'"
                ));
            }
            start = index + 1;
        }
    }
    terms.push(trimmed[start..].trim());
    assert!(!terms.is_empty());
    assert!(terms.len() <= CSS_PREFERRED_TERMS_MAX);
    Ok(terms)
}

impl RemAnchoredPreferred {
    fn parse(raw: &str) -> Result<Self, String> {
        let mut expr = raw.trim();
        if let Some(inner) = unwrap_css_function(expr, "calc")? {
            expr = inner.trim();
        }
        let terms = split_css_addition_terms(expr)?;
        let mut rem_total = 0.0f64;
        let mut vw_total = 0.0f64;
        for term in terms {
            if let Some(rem) = PositiveRem::parse(term) {
                rem_total += rem.value();
            } else if let Some(vw) = PositiveVw::parse(term) {
                vw_total += vw.value();
            } else {
                return Err(format!(
                    "clamp() preferred value must be a sum of positive rem and viewport-width terms, got '{raw}'"
                ));
            }
        }
        if rem_total <= 0.0 || !rem_total.is_finite() {
            return Err(format!(
                "clamp() preferred value must include a positive rem offset, got '{raw}'"
            ));
        }
        if vw_total <= 0.0 || !vw_total.is_finite() {
            return Err(format!(
                "clamp() preferred value must include a positive viewport-width slope, got '{raw}'"
            ));
        }
        let preferred = Self {
            rem_offset: PositiveRem::new(rem_total),
            vw_slope: PositiveVw::new(vw_total),
        };
        assert!(preferred.rem_offset.value() > 0.0);
        assert!(preferred.vw_slope.value() > 0.0);
        Ok(preferred)
    }
}

impl FluidClamp {
    fn parse(size: &str) -> Result<Self, String> {
        const { assert!(CLAMP_RATIO_MAX > 1.0) };
        const { assert!(CLAMP_RATIO_MAX <= 2.5) };
        const { assert!(CLAMP_RATIO_EPSILON > 0.0) };
        const { assert!(CLAMP_RATIO_EPSILON < 1e-6) };

        let inner = unwrap_css_function(size, "clamp")?
            .ok_or_else(|| format!("malformed clamp() expression '{size}'"))?;
        let parts = split_top_level_commas(inner)?;
        let [min_raw, preferred_raw, max_raw] = parts.as_slice() else {
            return Err(format!("clamp() must have 3 arguments, got '{size}'"));
        };
        let min = PositiveRem::parse(min_raw).ok_or_else(|| {
            format!("clamp() minimum must be a positive rem value, got '{min_raw}'")
        })?;
        let max = PositiveRem::parse(max_raw).ok_or_else(|| {
            format!("clamp() maximum must be a positive rem value, got '{max_raw}'")
        })?;
        if max.value() < min.value() {
            return Err(format!(
                "clamp() maximum {}rem is smaller than minimum {}rem",
                max.value(),
                min.value()
            ));
        }
        if max.value() > min.value() * CLAMP_RATIO_MAX + CLAMP_RATIO_EPSILON {
            return Err(format!(
                "clamp() ratio {}rem / {}rem exceeds {CLAMP_RATIO_MAX}",
                max.value(),
                min.value()
            ));
        }
        let preferred = RemAnchoredPreferred::parse(preferred_raw)?;
        assert!(min.value() <= max.value());
        assert!(max.value() <= min.value() * CLAMP_RATIO_MAX + CLAMP_RATIO_EPSILON);
        Ok(Self {
            min,
            preferred,
            max,
        })
    }
}

fn tokenize_font_shorthand(value: &str) -> Result<Vec<&str>, String> {
    const { assert!(CSS_SHORTHAND_TOKENS_MAX > 0) };
    const { assert!(CSS_PAREN_DEPTH_MAX > 0) };
    assert!(!value.is_empty());
    assert_eq!(value, value.trim());

    let bytes = value.as_bytes();
    let mut tokens = Vec::new();
    let mut token_start: Option<usize> = None;
    let mut paren_depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (index, &byte) in bytes.iter().enumerate() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active_quote {
                quote = None;
            }
            continue;
        }
        match byte {
            b'"' | b'\'' => {
                if token_start.is_none() {
                    token_start = Some(index);
                }
                quote = Some(byte);
            }
            b'(' => {
                if token_start.is_none() {
                    token_start = Some(index);
                }
                paren_depth += 1;
                if paren_depth > CSS_PAREN_DEPTH_MAX {
                    return Err(format!(
                        "parenthesis depth exceeds bound {CSS_PAREN_DEPTH_MAX} in '{value}'"
                    ));
                }
            }
            b')' => {
                if paren_depth == 0 {
                    return Err(format!("unbalanced ')' in '{value}'"));
                }
                paren_depth -= 1;
            }
            b'/' if paren_depth == 0 => {
                if let Some(start) = token_start.take() {
                    tokens.push(&value[start..index]);
                }
                tokens.push(&value[index..index + 1]);
            }
            b if b.is_ascii_whitespace() && paren_depth == 0 => {
                if let Some(start) = token_start.take() {
                    tokens.push(&value[start..index]);
                }
            }
            _ => {
                if token_start.is_none() {
                    token_start = Some(index);
                }
            }
        }
        if tokens.len() > CSS_SHORTHAND_TOKENS_MAX {
            return Err(format!(
                "font shorthand exceeds token bound {CSS_SHORTHAND_TOKENS_MAX}: '{value}'"
            ));
        }
    }
    if quote.is_some() {
        return Err(format!("unclosed quote in font shorthand '{value}'"));
    }
    if paren_depth != 0 {
        return Err(format!("unbalanced '(' in font shorthand '{value}'"));
    }
    if let Some(start) = token_start {
        tokens.push(&value[start..]);
    }
    if tokens.len() > CSS_SHORTHAND_TOKENS_MAX {
        return Err(format!(
            "font shorthand exceeds token bound {CSS_SHORTHAND_TOKENS_MAX}: '{value}'"
        ));
    }
    assert!(!tokens.is_empty());
    Ok(tokens)
}

fn is_font_shorthand_prefix_token(token: &str) -> bool {
    assert!(!token.is_empty());
    if token.eq_ignore_ascii_case("normal")
        || token.eq_ignore_ascii_case("italic")
        || token.eq_ignore_ascii_case("oblique")
        || token.eq_ignore_ascii_case("small-caps")
        || token.eq_ignore_ascii_case("bold")
        || token.eq_ignore_ascii_case("bolder")
        || token.eq_ignore_ascii_case("lighter")
        || token.eq_ignore_ascii_case("ultra-condensed")
        || token.eq_ignore_ascii_case("extra-condensed")
        || token.eq_ignore_ascii_case("condensed")
        || token.eq_ignore_ascii_case("semi-condensed")
        || token.eq_ignore_ascii_case("semi-expanded")
        || token.eq_ignore_ascii_case("expanded")
        || token.eq_ignore_ascii_case("extra-expanded")
        || token.eq_ignore_ascii_case("ultra-expanded")
    {
        return true;
    }
    parse_positive_css_number(token).is_some_and(|weight| weight <= 1000.0)
}

fn is_css_angle_token(token: &str) -> bool {
    assert!(!token.is_empty());
    let unsigned = token.strip_prefix('-').unwrap_or(token);
    for unit in ["grad", "turn", "deg", "rad"] {
        if let Some(number) = strip_ascii_unit_suffix(unsigned, unit)
            && !number.is_empty()
            && number == number.trim()
            && number.parse::<f64>().is_ok_and(f64::is_finite)
        {
            return true;
        }
    }
    false
}

fn extract_font_shorthand_size(value: &str) -> Result<&str, String> {
    let tokens = tokenize_font_shorthand(value)?;
    if let Some(slash_index) = tokens.iter().position(|&token| token == "/") {
        if slash_index == 0 || slash_index + 2 >= tokens.len() {
            return Err(format!("malformed font shorthand '{value}'"));
        }
        return Ok(tokens[slash_index - 1]);
    }
    let mut index = 0usize;
    let mut after_oblique = false;
    while index < tokens.len() {
        let token = tokens[index];
        if after_oblique && is_css_angle_token(token) {
            after_oblique = false;
            index += 1;
            continue;
        }
        if is_font_shorthand_prefix_token(token) {
            after_oblique = token.eq_ignore_ascii_case("oblique");
            index += 1;
            continue;
        }
        break;
    }
    if index + 1 >= tokens.len() {
        return Err(format!("could not parse font size in shorthand '{value}'"));
    }
    Ok(tokens[index])
}

impl FontSize {
    fn parse(property: FontProperty, raw_value: &str) -> Result<Self, String> {
        assert!(!raw_value.is_empty());
        assert_eq!(raw_value, raw_value.trim());
        let cleaned = strip_css_important(raw_value);
        if cleaned.is_empty() {
            return Err(format!("empty font size in '{raw_value}'"));
        }
        if is_css_wide_keyword(cleaned) {
            return Ok(Self::CssWideKeyword);
        }
        let size = match property {
            FontProperty::FontSize => cleaned,
            FontProperty::Font => extract_font_shorthand_size(cleaned)?,
        };
        if size.len() >= 6 && size.as_bytes()[..6].eq_ignore_ascii_case(b"clamp(") {
            let clamp = FluidClamp::parse(size)?;
            assert!(clamp.preferred.rem_offset.value() > 0.0);
            assert!(clamp.min.value() <= clamp.max.value());
            return Ok(Self::FluidClamp(clamp));
        }
        if let Some(rem) = PositiveRem::parse(size) {
            assert!(rem.value() > 0.0);
            return Ok(Self::FixedRem(rem));
        }
        Err(format!(
            "must use rem or rem-anchored clamp(), got '{raw_value}'"
        ))
    }
}

fn find_next_css_block(slice: &str) -> Result<Option<(&str, &str, &str)>, String> {
    let bytes = slice.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut open_index = None;
    for (index, &byte) in bytes.iter().enumerate() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active_quote {
                quote = None;
            }
            continue;
        }
        match byte {
            b'"' | b'\'' => quote = Some(byte),
            b'{' => {
                open_index = Some(index);
                break;
            }
            _ => {}
        }
    }
    let Some(open_index) = open_index else {
        return Ok(None);
    };
    assert_eq!(bytes[open_index], b'{');

    let mut depth = 0usize;
    quote = None;
    escaped = false;
    for (offset, &byte) in bytes[open_index..].iter().enumerate() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active_quote {
                quote = None;
            }
            continue;
        }
        match byte {
            b'"' | b'\'' => quote = Some(byte),
            b'{' => depth += 1,
            b'}' => {
                assert!(depth > 0);
                depth -= 1;
                if depth == 0 {
                    let close_index = open_index + offset;
                    assert!(close_index > open_index);
                    assert_eq!(bytes[close_index], b'}');
                    return Ok(Some((
                        &slice[..open_index],
                        &slice[open_index + 1..close_index],
                        &slice[close_index + 1..],
                    )));
                }
            }
            _ => {}
        }
    }
    Err("unclosed '{' in site/styles.css".to_owned())
}

fn check_css_declarations_typography(
    selector: &str,
    declarations: &str,
    font_declarations_checked: &mut usize,
) -> Result<(), String> {
    assert!(!selector.is_empty());
    let checked_before = *font_declarations_checked;
    for declaration in declarations.split(';') {
        let Some((name, value)) = declaration.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || value.is_empty() {
            continue;
        }
        let Some(property) = FontProperty::parse(name) else {
            continue;
        };
        *font_declarations_checked += 1;
        let parsed = FontSize::parse(property, value).map_err(|reason| {
            format!("site/styles.css {selector} {}: {reason}", property.as_str())
        })?;
        match parsed {
            FontSize::CssWideKeyword => {}
            FontSize::FixedRem(rem) => assert!(rem.value() > 0.0),
            FontSize::FluidClamp(clamp) => {
                assert!(clamp.min.value() <= clamp.max.value());
                assert!(clamp.preferred.rem_offset.value() > 0.0);
                assert!(clamp.preferred.vw_slope.value() > 0.0);
            }
        }
    }
    assert!(*font_declarations_checked >= checked_before);
    Ok(())
}

struct CssBlock<'a> {
    context: Option<&'a str>,
    body: &'a str,
    depth: usize,
}

fn check_text_resize_typography(css: &str) -> Result<(), String> {
    assert!(!css.is_empty());
    const { assert!(CSS_BLOCKS_MAX > 0) };
    const { assert!(CSS_NESTING_MAX > 0) };

    let mut stack = vec![CssBlock {
        context: None,
        body: css,
        depth: 0,
    }];
    let mut blocks_checked = 0usize;
    let mut font_declarations_checked = 0usize;

    while let Some(block) = stack.pop() {
        assert!(block.depth <= CSS_NESTING_MAX);
        let mut remaining = block.body;
        while let Some((before_open, nested_body, after_close)) = find_next_css_block(remaining)? {
            blocks_checked += 1;
            if blocks_checked > CSS_BLOCKS_MAX {
                return Err(format!(
                    "site/styles.css exceeds CSS block bound {CSS_BLOCKS_MAX}"
                ));
            }
            let (preceding_decls, raw_prelude) = match before_open.rsplit_once(';') {
                Some((decls, prelude)) => (Some(decls), prelude),
                None => (None, before_open),
            };
            if let (Some(owner), Some(decls)) = (block.context, preceding_decls) {
                check_css_declarations_typography(owner, decls, &mut font_declarations_checked)?;
            }
            let nested_prelude = raw_prelude.trim();
            let next_depth = if block.context.is_some() {
                block.depth + 1
            } else {
                0
            };
            if next_depth > CSS_NESTING_MAX {
                return Err(format!(
                    "site/styles.css exceeds CSS nesting bound {CSS_NESTING_MAX}"
                ));
            }
            let context = if nested_prelude.is_empty() {
                "<anonymous>"
            } else {
                nested_prelude
            };
            stack.push(CssBlock {
                context: Some(context),
                body: nested_body,
                depth: next_depth,
            });
            remaining = after_close;
        }
        if let Some(owner) = block.context {
            check_css_declarations_typography(owner, remaining, &mut font_declarations_checked)?;
        }
    }

    if font_declarations_checked == 0 {
        return Err("site/styles.css has no font-size or font declarations".to_owned());
    }
    Ok(())
}

const STILL_STACKED_MEDIA: &str = "@media (max-width: 1024px), (max-aspect-ratio: 120/100)";
const STILL_HERO_MEDIA: &str = "@media (max-width: 759px), (max-aspect-ratio: 86/100)";
const STILL_COLUMN_MAX_WIDTH: &str = "min(50vw, 1100px)";
const STILL_ARTWORK_WIDTH_CAP: &str = "min(40vw, 83.333vh) auto";
const STILL_EDGE_INSET: &str = "clamp(20px, 4.2vw, 72px)";
const STILL_STAGE_PADDING: &str = "clamp(84px, 13vh, 140px) var(--edge) clamp(20px, 3.4vh, 40px)";
const STILL_HERO_STAGE_SELECTOR: &str = ".still .hero .stage";
const STILL_PLUG_CARD_SELECTOR: &str = ".still #plug article:nth-child(2)";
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

fn css_property_matches(actual: &str, expected: &str) -> bool {
    assert!(!expected.is_empty());
    assert_eq!(expected, expected.trim());
    if expected.starts_with("--") {
        actual == expected
    } else {
        actual.eq_ignore_ascii_case(expected)
    }
}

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
        let selectors = selectors.rsplit(';').next().unwrap_or(selectors);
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
            if css_property_matches(name.trim(), property) {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NestedRuleScope {
    TopLevel,
    AllowedAtRule,
    DisallowedNested,
}

fn check_css_nested_rules_absent(
    css: &str,
    allowed_at_rules: &[&str],
    forbidden: &[(&str, &str)],
) -> Result<(), String> {
    assert!(!css.is_empty());
    assert!(!forbidden.is_empty());
    const { assert!(CSS_BLOCKS_MAX > 0) };
    const { assert!(CSS_NESTING_MAX > 0) };

    for &allowed in allowed_at_rules {
        assert!(!allowed.is_empty());
        assert_eq!(allowed, allowed.trim());
        assert!(allowed.starts_with('@'));
    }
    for &(selector, property) in forbidden {
        assert!(!selector.is_empty());
        assert_eq!(selector, selector.trim());
        assert!(!property.is_empty());
        assert_eq!(property, property.trim());
    }

    let mut stack = vec![(css, 0usize, NestedRuleScope::TopLevel)];
    let mut blocks_checked = 0usize;

    while let Some((mut remaining, depth, scope)) = stack.pop() {
        assert!(depth <= CSS_NESTING_MAX);
        while let Some((before_open, body, after_close)) = find_next_css_block(remaining)? {
            blocks_checked += 1;
            if blocks_checked > CSS_BLOCKS_MAX {
                return Err(format!(
                    "site/styles.css exceeds CSS block bound {CSS_BLOCKS_MAX}"
                ));
            }
            remaining = after_close;

            let prelude = before_open.rsplit(';').next().unwrap_or(before_open).trim();
            if prelude.is_empty() {
                continue;
            }
            if prelude.starts_with('@') {
                if find_next_css_block(body)?.is_none() {
                    continue;
                }
                let next_depth = depth + 1;
                if next_depth > CSS_NESTING_MAX {
                    return Err(format!(
                        "site/styles.css exceeds CSS nesting bound {CSS_NESTING_MAX}"
                    ));
                }
                let next_scope = match scope {
                    NestedRuleScope::TopLevel if allowed_at_rules.contains(&prelude) => {
                        NestedRuleScope::AllowedAtRule
                    }
                    NestedRuleScope::TopLevel
                    | NestedRuleScope::AllowedAtRule
                    | NestedRuleScope::DisallowedNested => NestedRuleScope::DisallowedNested,
                };
                stack.push((body, next_depth, next_scope));
                continue;
            }

            let has_nested_block = find_next_css_block(body)?.is_some();
            let matches_forbidden_selector = prelude
                .split(',')
                .map(str::trim)
                .any(|candidate| forbidden.iter().any(|&(selector, _)| candidate == selector));

            if matches_forbidden_selector && has_nested_block {
                return Err(format!(
                    "site/styles.css '{prelude}' must not contain nested blocks"
                ));
            }

            if scope == NestedRuleScope::DisallowedNested && matches_forbidden_selector {
                for candidate in prelude.split(',').map(str::trim) {
                    for declaration in body.split(';') {
                        let Some((name, value)) = declaration.split_once(':') else {
                            continue;
                        };
                        let name = name.trim();
                        let value = value.trim();
                        for &(selector, property) in forbidden {
                            if candidate == selector && css_property_matches(name, property) {
                                return Err(format!(
                                    "site/styles.css nested rule {selector} must not declare '{property}', got '{value}'"
                                ));
                            }
                        }
                    }
                }
            }

            if has_nested_block {
                let next_depth = depth + 1;
                if next_depth > CSS_NESTING_MAX {
                    return Err(format!(
                        "site/styles.css exceeds CSS nesting bound {CSS_NESTING_MAX}"
                    ));
                }
                stack.push((body, next_depth, NestedRuleScope::DisallowedNested));
            }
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
            (":root", "--edge", STILL_EDGE_INSET),
            (".stage", "padding", STILL_STAGE_PADDING),
            (".still .top nav", "background", "var(--orange)"),
            (".still .top nav", "box-shadow", "0 0 0 10px var(--orange)"),
            (
                STILL_HERO_STAGE_SELECTOR,
                "padding-top",
                "max(74px, 5.63vw)",
            ),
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
            (
                STILL_PLUG_CARD_SELECTOR,
                "--bleed",
                "min(32px, var(--edge))",
            ),
            (STILL_PLUG_CARD_SELECTOR, "padding", "5vh var(--bleed)"),
            (
                STILL_PLUG_CARD_SELECTOR,
                "margin-left",
                "calc(-1 * var(--bleed))",
            ),
            (".still .threaded", "left", "55%"),
            (".still .threaded", "width", "45%"),
        ],
    )?;
    check_css_base_absent(
        css,
        &[
            (".still .top nav", "background-color"),
            (".still", "--edge"),
            (".still .stage", "--edge"),
            (".still #plug", "--edge"),
            (STILL_PLUG_CARD_SELECTOR, "--edge"),
            (".stage", "padding-left"),
            (".stage", "padding-inline"),
            (".stage", "padding-inline-start"),
            (".still .stage", "padding"),
            (".still .stage", "padding-left"),
            (".still .stage", "padding-inline"),
            (".still .stage", "padding-inline-start"),
            (".still .pin .stage", "padding"),
            (".still .pin .stage", "padding-left"),
            (".still .pin .stage", "padding-inline"),
            (".still .pin .stage", "padding-inline-start"),
            (STILL_HERO_STAGE_SELECTOR, "padding"),
            (STILL_HERO_STAGE_SELECTOR, "padding-block"),
            (STILL_HERO_STAGE_SELECTOR, "padding-block-start"),
            (STILL_PLUG_CARD_SELECTOR, "padding-left"),
            (STILL_PLUG_CARD_SELECTOR, "padding-right"),
            (STILL_PLUG_CARD_SELECTOR, "padding-inline"),
            (STILL_PLUG_CARD_SELECTOR, "padding-inline-start"),
            (STILL_PLUG_CARD_SELECTOR, "padding-inline-end"),
            (STILL_PLUG_CARD_SELECTOR, "margin"),
            (STILL_PLUG_CARD_SELECTOR, "margin-inline"),
            (STILL_PLUG_CARD_SELECTOR, "margin-inline-start"),
        ],
    )?;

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
            (
                STILL_HERO_STAGE_SELECTOR,
                "padding-top",
                "max(74px, 22.56vw)",
            ),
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
    )?;

    check_css_nested_rules_absent(
        css,
        &[STILL_HERO_MEDIA],
        &[(STILL_HERO_STAGE_SELECTOR, "padding-top")],
    )?;
    check_css_nested_rules_absent(
        css,
        &[],
        &[
            (":root", "--edge"),
            (".still", "--edge"),
            (".still .stage", "--edge"),
            (".still #plug", "--edge"),
            (STILL_PLUG_CARD_SELECTOR, "--edge"),
            (".stage", "padding"),
            (".stage", "padding-left"),
            (".stage", "padding-inline"),
            (".stage", "padding-inline-start"),
            (".still .stage", "padding"),
            (".still .stage", "padding-left"),
            (".still .stage", "padding-inline"),
            (".still .stage", "padding-inline-start"),
            (".still .pin .stage", "padding"),
            (".still .pin .stage", "padding-left"),
            (".still .pin .stage", "padding-inline"),
            (".still .pin .stage", "padding-inline-start"),
            (STILL_HERO_STAGE_SELECTOR, "padding"),
            (STILL_HERO_STAGE_SELECTOR, "padding-block"),
            (STILL_HERO_STAGE_SELECTOR, "padding-block-start"),
            (STILL_PLUG_CARD_SELECTOR, "--bleed"),
            (STILL_PLUG_CARD_SELECTOR, "padding"),
            (STILL_PLUG_CARD_SELECTOR, "padding-left"),
            (STILL_PLUG_CARD_SELECTOR, "padding-right"),
            (STILL_PLUG_CARD_SELECTOR, "padding-inline"),
            (STILL_PLUG_CARD_SELECTOR, "padding-inline-start"),
            (STILL_PLUG_CARD_SELECTOR, "padding-inline-end"),
            (STILL_PLUG_CARD_SELECTOR, "margin"),
            (STILL_PLUG_CARD_SELECTOR, "margin-left"),
            (STILL_PLUG_CARD_SELECTOR, "margin-inline"),
            (STILL_PLUG_CARD_SELECTOR, "margin-inline-start"),
        ],
    )
}

const LIVE_PORTRAIT_MEDIA: &str = STILL_HERO_MEDIA;
const LIVE_COLUMN_MAX_WIDTH: &str = "min(50vw, 1080px)";
const LIVE_RIGHT_COLUMN_WIDTH: &str = "min(46vw, 960px)";
const LIVE_HERO_WORDMARK_WIDTH: &str = "min(100%, 200svh - 480px)";
const LIVE_HERO_LEDE_WIDTH: &str = "min(46%, 0.64 * var(--wordmark))";
const LIVE_HERO_SHORT_MEDIA: &str = "@media (max-height: 799px)";
const LIVE_HERO_SHORTEST_MEDIA: &str = "@media (max-height: 599px)";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveCssScope {
    Base,
    PortraitMedia,
    OtherConditional,
}

#[derive(Clone, Copy)]
struct LiveCssBlock<'a> {
    scope: LiveCssScope,
    selector_owner: Option<&'a str>,
    body: &'a str,
    depth: usize,
}

fn css_selector_matches(selector_list: &str, selector: &str) -> bool {
    assert!(!selector.is_empty());
    assert_eq!(selector, selector.trim());
    selector_list
        .split(',')
        .any(|candidate| candidate.trim() == selector)
}

fn scan_live_css_declarations<'a>(
    css: &'a str,
    mut on_declaration: impl FnMut(LiveCssScope, &'a str, &'a str, &'a str) -> Result<(), String>,
) -> Result<(), String> {
    assert!(!css.is_empty());
    const { assert!(CSS_BLOCKS_MAX > 0) };
    const { assert!(CSS_NESTING_MAX > 0) };

    let mut stack = vec![LiveCssBlock {
        scope: LiveCssScope::Base,
        selector_owner: None,
        body: css,
        depth: 0,
    }];
    let mut blocks_checked = 0usize;

    while let Some(block) = stack.pop() {
        let mut remaining = block.body;
        let mut children = Vec::new();
        while let Some((before_open, after_open)) = remaining.split_once('{') {
            blocks_checked += 1;
            if blocks_checked > CSS_BLOCKS_MAX {
                return Err(format!(
                    "site/styles.css exceeds CSS block bound {CSS_BLOCKS_MAX}"
                ));
            }
            let nested_body = find_block(remaining, "{");
            assert!(nested_body.len() < after_open.len());
            assert_eq!(after_open.as_bytes()[nested_body.len()], b'}');
            let after_close = &after_open[nested_body.len() + 1..];

            let (leading_decls, raw_prelude) = match before_open.rsplit_once(';') {
                Some((decls, prelude)) => (decls, prelude.trim()),
                None => ("", before_open.trim()),
            };
            if let Some(owner) = block.selector_owner {
                for declaration in leading_decls.split(';') {
                    let Some((name, value)) = declaration.split_once(':') else {
                        continue;
                    };
                    on_declaration(block.scope, owner, name.trim(), value.trim())?;
                }
            }

            let next_depth = block.depth + 1;
            if next_depth > CSS_NESTING_MAX {
                return Err(format!(
                    "site/styles.css exceeds CSS nesting bound {CSS_NESTING_MAX}"
                ));
            }

            let (next_scope, next_owner) = if raw_prelude.starts_with('@') {
                let next_scope = if block.scope == LiveCssScope::Base
                    && block.selector_owner.is_none()
                    && raw_prelude == LIVE_PORTRAIT_MEDIA
                {
                    LiveCssScope::PortraitMedia
                } else {
                    LiveCssScope::OtherConditional
                };
                (next_scope, block.selector_owner)
            } else if block.selector_owner.is_some() {
                (LiveCssScope::OtherConditional, Some(raw_prelude))
            } else {
                (block.scope, Some(raw_prelude))
            };

            children.push(LiveCssBlock {
                scope: next_scope,
                selector_owner: next_owner,
                body: nested_body,
                depth: next_depth,
            });
            remaining = after_close;
        }

        if let Some(owner) = block.selector_owner {
            for declaration in remaining.split(';') {
                let Some((name, value)) = declaration.split_once(':') else {
                    continue;
                };
                on_declaration(block.scope, owner, name.trim(), value.trim())?;
            }
        }

        stack.extend(children.into_iter().rev());
    }

    Ok(())
}

fn check_live_html_zones(html: &str) -> Result<(), String> {
    assert!(!html.is_empty());

    let start = extract_tag_inner(html, "<section id=\"start\"", "</section>")?;
    if !start.contains("<svg class=\"wordmark\"") {
        return Err("site/index.html #start is missing .wordmark".to_owned());
    }
    if !start.contains("<rect class=\"hole\"") {
        return Err("site/index.html #start is missing .hole".to_owned());
    }
    if !start.contains("<div class=\"lede\">") {
        return Err("site/index.html #start is missing .lede".to_owned());
    }

    let status = extract_tag_inner(html, "<section id=\"status\"", "</section>")?;
    let stage_start = status
        .find("<div class=\"stage\">")
        .ok_or("site/index.html #status is missing .stage")?;
    let status_stage = &status[stage_start..];
    let built_pos = status_stage
        .find("<div class=\"built\">")
        .ok_or("site/index.html #status .stage is missing .built")?;
    let unbuilt_pos = status_stage
        .find("<div class=\"unbuilt\">")
        .ok_or("site/index.html #status .stage is missing .unbuilt")?;
    if built_pos >= unbuilt_pos {
        return Err("site/index.html #status .built must precede .unbuilt".to_owned());
    }

    let blocks = extract_tag_inner(html, "<section id=\"blocks\"", "</section>")?;
    let (blocks_tag, blocks_body) = blocks
        .split_once('>')
        .ok_or("site/index.html #blocks has unclosed <section>")?;
    let blocks_classes = extract_html_attr(blocks_tag, "class").unwrap_or("");
    if !blocks_classes
        .split_ascii_whitespace()
        .any(|class| class == "right")
    {
        return Err("site/index.html #blocks must carry the 'right' class".to_owned());
    }
    if !blocks_body.contains("<div class=\"steps\">") {
        return Err("site/index.html #blocks is missing .steps".to_owned());
    }
    if !blocks_body.contains("<div class=\"tally\">") {
        return Err("site/index.html #blocks is missing .tally".to_owned());
    }

    let limits = extract_tag_inner(html, "<section id=\"limits\"", "</section>")?;
    if !limits.contains("<dl class=\"steps\">") {
        return Err("site/index.html #limits is missing .steps".to_owned());
    }

    let install = extract_tag_inner(html, "<section id=\"install\"", "</section>")?;
    if !install.contains("<div class=\"inside\">") {
        return Err("site/index.html #install is missing .inside".to_owned());
    }
    if !install.contains("<footer>") {
        return Err("site/index.html #install is missing <footer>".to_owned());
    }

    Ok(())
}

fn check_live_contrast_layout(html: &str, css: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!css.is_empty());
    const { assert!(!LIVE_COLUMN_MAX_WIDTH.is_empty()) };
    const { assert!(!LIVE_RIGHT_COLUMN_WIDTH.is_empty()) };
    const { assert!(!LIVE_HERO_WORDMARK_WIDTH.is_empty()) };
    const { assert!(!LIVE_HERO_LEDE_WIDTH.is_empty()) };
    const { assert!(!LIVE_PORTRAIT_MEDIA.is_empty()) };

    check_live_html_zones(html)?;
    check_css_media_declarations(
        css,
        LIVE_HERO_SHORT_MEDIA,
        &[(
            ".live .lede .lead",
            "font-size",
            "clamp(1.3125rem, 0.95rem + 1vw, 1.75rem)",
        )],
    )?;
    check_css_media_declarations(
        css,
        LIVE_HERO_SHORTEST_MEDIA,
        &[
            (".live .lede", "font-size", "1.0625rem"),
            (".live .lede .lead", "font-size", "1.3125rem"),
        ],
    )?;

    let required_base = [
        (".live .home", "background", "var(--over)"),
        (".live .top nav", "background", "var(--over)"),
        (".live .hero", "--wordmark", LIVE_HERO_WORDMARK_WIDTH),
        (".live .hero .wordmark", "width", "var(--wordmark)"),
        (".live .lede", "width", LIVE_HERO_LEDE_WIDTH),
        (".live .right .steps > *", "width", LIVE_RIGHT_COLUMN_WIDTH),
        (".live #status .stage", "justify-content", "space-between"),
        (".live #status .stage", "gap", "24px"),
        ("#status .stage > div", "max-width", "min(62vw, 1080px)"),
        (".live .install .inside", "max-width", LIVE_COLUMN_MAX_WIDTH),
        (".live .install footer", "max-width", LIVE_COLUMN_MAX_WIDTH),
    ];
    let required_portrait = [
        (".live .hero .wordmark", "width", "100%"),
        (".live .lede", "width", "100%"),
        (".live .lede", "max-width", "27em"),
        (".live .right .steps > *", "width", "100%"),
        (".live .install", "padding-top", "34svh"),
        (".live .install .inside", "max-width", "none"),
        (".live .install footer", "max-width", "none"),
        ("#status .stage > div", "max-width", "100%"),
    ];
    let forbidden_anywhere = [
        (".live .home", "background-color"),
        (".live .top nav", "background-color"),
        (".live .hero .wordmark", "inline-size"),
        (".live .lede", "inline-size"),
        (".live .lede", "max-inline-size"),
        (".live .right .steps", "background"),
        (".live .right .steps", "background-color"),
        (".live .right .steps", "background-image"),
        (".live .right .steps > *", "background"),
        (".live .right .steps > *", "background-color"),
        (".live .right .steps > *", "background-image"),
        (".live .right .steps > *", "inline-size"),
        (".live #status .stage", "row-gap"),
        (".live #status .stage > div", "background"),
        (".live #status .stage > div", "background-color"),
        (".live #status .stage > div", "background-image"),
        ("#status .stage > div", "max-inline-size"),
        (".live .install", "padding"),
        (".live .install", "padding-block"),
        (".live .install", "padding-block-start"),
        (".live .install .inside", "background"),
        (".live .install .inside", "background-color"),
        (".live .install .inside", "background-image"),
        (".live .install .inside", "max-inline-size"),
        (".live .install footer", "background"),
        (".live .install footer", "background-color"),
        (".live .install footer", "background-image"),
        (".live .install footer", "max-inline-size"),
    ];
    let forbidden_outside_base = [
        (".live .home", "background"),
        (".live .top nav", "background"),
        (".live .hero", "--wordmark"),
        (".live #status .stage", "justify-content"),
        (".live #status .stage", "gap"),
    ];
    let forbidden_in_other_conditional = [
        (".live .hero .wordmark", "width"),
        (".live .lede", "width"),
        (".live .lede", "max-width"),
        (".live .right .steps > *", "width"),
        (".live .install", "padding-top"),
        (".live .install .inside", "max-width"),
        (".live .install footer", "max-width"),
        ("#status .stage > div", "max-width"),
    ];

    let mut base_actual: [Option<&str>; 11] = [None; 11];
    let mut portrait_actual: [Option<&str>; 8] = [None; 8];
    assert_eq!(base_actual.len(), required_base.len());
    assert_eq!(portrait_actual.len(), required_portrait.len());

    scan_live_css_declarations(css, |scope, selector_list, name, value| {
        for &(selector, property) in &forbidden_anywhere {
            if css_selector_matches(selector_list, selector) && css_property_matches(name, property)
            {
                return Err(format!(
                    "site/styles.css {selector} must not declare '{property}', got '{value}'"
                ));
            }
        }
        match scope {
            LiveCssScope::Base => {
                for (index, &(selector, property, _)) in required_base.iter().enumerate() {
                    if css_selector_matches(selector_list, selector)
                        && css_property_matches(name, property)
                    {
                        base_actual[index] = Some(value);
                    }
                }
            }
            LiveCssScope::PortraitMedia => {
                for &(selector, property) in &forbidden_outside_base {
                    if css_selector_matches(selector_list, selector)
                        && css_property_matches(name, property)
                    {
                        return Err(format!(
                            "site/styles.css {LIVE_PORTRAIT_MEDIA} {selector} must not declare '{property}', got '{value}'"
                        ));
                    }
                }
                for (index, &(selector, property, _)) in required_portrait.iter().enumerate() {
                    if css_selector_matches(selector_list, selector)
                        && css_property_matches(name, property)
                    {
                        portrait_actual[index] = Some(value);
                    }
                }
            }
            LiveCssScope::OtherConditional => {
                for &(selector, property) in &forbidden_outside_base {
                    if css_selector_matches(selector_list, selector)
                        && css_property_matches(name, property)
                    {
                        return Err(format!(
                            "site/styles.css conditional {selector} must not declare '{property}', got '{value}'"
                        ));
                    }
                }
                for &(selector, property) in &forbidden_in_other_conditional {
                    if css_selector_matches(selector_list, selector)
                        && css_property_matches(name, property)
                    {
                        return Err(format!(
                            "site/styles.css conditional {selector} must not declare '{property}', got '{value}'"
                        ));
                    }
                }
            }
        }
        Ok(())
    })?;

    for (index, &(selector, property, expected)) in required_base.iter().enumerate() {
        let actual = base_actual[index];
        if actual != Some(expected) {
            return Err(format!(
                "site/styles.css {selector} expected '{property}: {expected}', got {actual:?}"
            ));
        }
    }
    for (index, &(selector, property, expected)) in required_portrait.iter().enumerate() {
        let actual = portrait_actual[index];
        if actual != Some(expected) {
            return Err(format!(
                "site/styles.css {LIVE_PORTRAIT_MEDIA} {selector} expected '{property}: {expected}', got {actual:?}"
            ));
        }
    }

    Ok(())
}

fn parse_js_positive_const(js: &str, name: &str) -> Result<f64, String> {
    assert!(!js.is_empty());
    assert!(!name.is_empty());
    let prefix = format!("const {name} =");
    let (_, after) = js
        .split_once(&prefix)
        .ok_or_else(|| format!("site/app.js is missing {name} constant"))?;
    let (raw_value, _) = after
        .split_once(';')
        .ok_or_else(|| format!("site/app.js {name} constant is missing ';'"))?;
    let value: f64 = raw_value.trim().parse().map_err(|_| {
        format!(
            "site/app.js {name} must be a number, got '{}'",
            raw_value.trim()
        )
    })?;
    if !value.is_finite() || value <= 0.0 {
        return Err(format!(
            "site/app.js {name} must be finite and positive, got {value}"
        ));
    }
    Ok(value)
}

fn check_live_blocks_chain_clearance(js: &str) -> Result<(), String> {
    assert!(!js.is_empty());

    let blocks_gap = parse_js_positive_const(js, "BLOCKS_GAP")?;
    let blocks_r_min = parse_js_positive_const(js, "BLOCKS_R_MIN")?;
    assert!(blocks_gap > 0.0);
    assert!(blocks_r_min > 0.0);

    let wide_blocks = js_section_between(
        js,
        "\n  blocks: [",
        "\n  broken: [",
        "wide.blocks",
        "wide.broken",
    )?;
    let key_count = wide_blocks.matches("{ at:").count();
    if key_count == 0 {
        return Err("site/app.js wide.blocks has no keyframes".to_owned());
    }
    let flag_count = wide_blocks.matches("clearRight: 1").count();
    if flag_count != key_count {
        return Err(format!(
            "site/app.js wide.blocks expected all {key_count} keys to carry 'clearRight: 1', got {flag_count}"
        ));
    }

    let helper_body = js_section_between(
        js,
        "\nconst blocksTextLeft =",
        "\nconst blocksMaxRadius =",
        "blocksTextLeft()",
        "blocksMaxRadius()",
    )?;
    for needle in [
        "\"#blocks .steps > *, #blocks .tally\"",
        "if (!elements.length) return null;",
        "getBoundingClientRect().left",
        "Number.isFinite(left)",
    ] {
        if !helper_body.contains(needle) {
            return Err(format!(
                "site/app.js blocksTextLeft() is missing '{needle}'"
            ));
        }
    }

    let radius_body = js_section_between(
        js,
        "\nconst blocksMaxRadius =",
        "\nconst measure =",
        "blocksMaxRadius()",
        "measure()",
    )?;
    for needle in [
        "Math.cos(roll)",
        "Math.cos(tilt)",
        "cosRoll <= 0 || cosTilt <= 0 || canvasHeight <= 0",
        "Math.tan(roll)",
        "Math.tan(tilt)",
        "BLOCKS_GAP",
        "CAMERA * cosRoll",
        "radialAvail <= 0 || scaleW <= 0",
        "Math.hypot((CAMERA * scaleW) / cosRoll + radialAvail * tanRoll * tanTilt, radialAvail / cosTilt)",
        "LINK_REACH",
    ] {
        if !radius_body.contains(needle) {
            return Err(format!(
                "site/app.js blocksMaxRadius() is missing '{needle}'"
            ));
        }
    }

    let measure_body = js_section_between(
        js,
        "\nconst measure =",
        "\nconst around = (",
        "measure()",
        "around()",
    )?;
    for needle in [
        "const textLeft = portrait ? null : blocksTextLeft();",
        "if (key.clearRight && textLeft !== null)",
        "blocksMaxRadius(key, textLeft, width, canvasHeight, swell)",
        "key.r = Math.min(key.r, Math.max(BLOCKS_R_MIN, maxBlockR))",
    ] {
        if !measure_body.contains(needle) {
            return Err(format!(
                "site/app.js measure() blocks clearance clamp is missing '{needle}'"
            ));
        }
    }

    let begin_body = js_section_between(
        js,
        "\nconst begin =",
        "\nstillness.addEventListener(",
        "begin()",
        "stillness listener",
    )?;
    if !begin_body.contains("#blocks .tally") {
        return Err("site/app.js begin() must observe #blocks .tally in ResizeObserver".to_owned());
    }

    Ok(())
}

const LIVE_SHORT_MOBILE_MEDIA: &str = "@media (max-height: 719px) and (max-width: 759px)";

fn js_section_between<'a>(
    js: &'a str,
    start_marker: &str,
    end_marker: &str,
    start_label: &str,
    end_label: &str,
) -> Result<&'a str, String> {
    assert!(!js.is_empty());
    assert!(!start_marker.is_empty());
    assert!(!end_marker.is_empty());
    let start = js
        .find(start_marker)
        .ok_or_else(|| format!("site/app.js is missing {start_label}"))?;
    let end = js
        .find(end_marker)
        .ok_or_else(|| format!("site/app.js is missing {end_label}"))?;
    if start >= end {
        return Err(format!(
            "site/app.js {start_label} must precede {end_label}"
        ));
    }
    assert!(start < end);
    Ok(&js[start..end])
}

fn strip_html_tags(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut inside_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => inside_tag = true,
            '>' => inside_tag = false,
            _ if !inside_tag => output.push(ch),
            _ => {}
        }
    }
    output
}

fn html_has_non_empty_heading(fragment: &str, tags: &[&str]) -> bool {
    assert!(!tags.is_empty());
    for &tag in tags {
        assert!(!tag.is_empty());
        let open_prefix = format!("<{tag}");
        let close_tag = format!("</{tag}>");
        for chunk in fragment.split(&open_prefix).skip(1) {
            if !chunk.starts_with(|ch: char| ch.is_ascii_whitespace() || ch == '>') {
                continue;
            }
            let Some((_, after_open)) = chunk.split_once('>') else {
                continue;
            };
            let Some((inner, _)) = after_open.split_once(&close_tag) else {
                continue;
            };
            if !strip_html_tags(inner).trim().is_empty() {
                return true;
            }
        }
    }
    false
}

fn check_html_stage_headings(html: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    const { assert!(HTML_SECTIONS_MAX > 0) };

    let mut stage_count = 0usize;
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
        let Some((tag, body_and_rest)) = chunk.split_once('>') else {
            return Err("site/index.html has unclosed <section>".to_owned());
        };
        let Some((body, _)) = body_and_rest.split_once("</section>") else {
            return Err(format!(
                "site/index.html <section{tag}> is missing </section>"
            ));
        };
        let Some((_, stage_body)) = body.split_once("<div class=\"stage\">") else {
            continue;
        };
        stage_count += 1;
        let id = extract_html_attr(tag, "id").unwrap_or("unknown");
        if !html_has_non_empty_heading(stage_body, &["h1", "h2"]) {
            return Err(format!(
                "site/index.html #{id} .stage must contain a non-empty h1 or h2 heading"
            ));
        }
        let mut article_count = 0usize;
        for article_chunk in stage_body.split("<article").skip(1) {
            if !article_chunk.starts_with(|ch: char| ch.is_ascii_whitespace() || ch == '>') {
                continue;
            }
            article_count += 1;
            if article_count > HTML_SECTIONS_MAX {
                return Err(format!(
                    "site/index.html #{id} exceeds step article bound {HTML_SECTIONS_MAX}"
                ));
            }
            let Some((_, after_open)) = article_chunk.split_once('>') else {
                return Err(format!("site/index.html #{id} has unclosed <article>"));
            };
            let Some((article_body, _)) = after_open.split_once("</article>") else {
                return Err(format!("site/index.html #{id} is missing </article>"));
            };
            if !html_has_non_empty_heading(article_body, &["h2"]) {
                return Err(format!(
                    "site/index.html #{id} step <article> must contain a non-empty h2 heading"
                ));
            }
        }
    }

    if stage_count == 0 {
        return Err("site/index.html has no .stage containers".to_owned());
    }
    Ok(())
}

fn check_live_stage_focusability(html: &str, css: &str, js: &str) -> Result<(), String> {
    assert!(!html.is_empty());
    assert!(!css.is_empty());
    assert!(!js.is_empty());
    const { assert!(!LIVE_SHORT_MOBILE_MEDIA.is_empty()) };

    check_html_stage_headings(html)?;
    check_css_media_declarations(
        css,
        LIVE_SHORT_MOBILE_MEDIA,
        &[
            (".live .stage", "padding-top", "64px"),
            (".live #status .stage", "padding-top", "64px"),
        ],
    )?;

    if !js.contains("const stages = [...document.querySelectorAll(\".stage\")];") {
        return Err("site/app.js must collect all .stage containers".to_owned());
    }

    let stage_label_body = js_section_between(
        js,
        "\nconst stageLabel =",
        "\nconst clearStage =",
        "stageLabel()",
        "clearStage()",
    )?;
    for needle in [
        "stage.querySelector(\".steps > .now h2\")",
        "stage.querySelector(\"h1, h2\")",
    ] {
        if !stage_label_body.contains(needle) {
            return Err(format!("site/app.js stageLabel() is missing '{needle}'"));
        }
    }

    let clear_body = js_section_between(
        js,
        "\nconst clearStage =",
        "\nconst syncStage =",
        "clearStage()",
        "syncStage()",
    )?;
    for needle in [
        "stage.removeAttribute(\"tabindex\")",
        "stage.removeAttribute(\"role\")",
        "stage.removeAttribute(\"aria-label\")",
    ] {
        if !clear_body.contains(needle) {
            return Err(format!("site/app.js clearStage() is missing '{needle}'"));
        }
    }

    let sync_body = js_section_between(
        js,
        "\nconst syncStage =",
        "\nconst syncStages =",
        "syncStage()",
        "syncStages()",
    )?;
    for needle in [
        "document.activeElement === stage",
        "!root.classList.contains(\"live\")",
        "stage.scrollHeight > stage.clientHeight + 1",
        "stage.scrollWidth > stage.clientWidth + 1",
        "stage.setAttribute(\"tabindex\", \"0\")",
        "clearStage(stage)",
    ] {
        if !sync_body.contains(needle) {
            return Err(format!("site/app.js syncStage() is missing '{needle}'"));
        }
    }
    let label_then_body = js_section_between(
        sync_body,
        "if (label)",
        "} else {",
        "syncStage() label branch",
        "syncStage() empty-label branch",
    )?;
    for needle in [
        "stage.setAttribute(\"role\", \"region\")",
        "stage.setAttribute(\"aria-label\", label)",
    ] {
        if !label_then_body.contains(needle) {
            return Err(format!(
                "site/app.js syncStage() if (label) branch is missing '{needle}'"
            ));
        }
    }
    let label_else_start = sync_body
        .find("if (label)")
        .and_then(|pos| sync_body[pos..].find("} else {").map(|offset| pos + offset))
        .ok_or("site/app.js syncStage() is missing empty-label else branch")?;
    let label_else_tail = &sync_body[label_else_start..];
    for needle in [
        "stage.removeAttribute(\"role\")",
        "stage.removeAttribute(\"aria-label\")",
    ] {
        if !label_else_tail.contains(needle) {
            return Err(format!(
                "site/app.js syncStage() empty-label branch is missing '{needle}'"
            ));
        }
    }

    let sync_stages_body = js_section_between(
        js,
        "\nconst syncStages =",
        "\nconst wear =",
        "syncStages()",
        "wear()",
    )?;
    if !sync_stages_body.contains("stages.forEach((stage) => syncStage(stage))") {
        return Err("site/app.js syncStages() must sync each stage".to_owned());
    }

    let wear_body = js_section_between(
        js,
        "\nconst wear =",
        "\nconst goStill =",
        "wear()",
        "goStill()",
    )?;
    if !wear_body.contains("look === \"still\"")
        || !wear_body.contains("stages.forEach(clearStage)")
    {
        return Err("site/app.js wear(\"still\") must clear stage focusability".to_owned());
    }

    let measure_body = js_section_between(
        js,
        "\nconst measure =",
        "\nconst around = (",
        "measure()",
        "around()",
    )?;
    if !measure_body.contains("syncStages();") {
        return Err("site/app.js measure() must call syncStages()".to_owned());
    }

    let set_steps_body = js_section_between(
        js,
        "\nconst setSteps =",
        "\nconst draw =",
        "setSteps()",
        "draw()",
    )?;
    for needle in ["group.closest(\".stage\")", "syncStage(stage)"] {
        if !set_steps_body.contains(needle) {
            return Err(format!("site/app.js setSteps() is missing '{needle}'"));
        }
    }

    let begin_body = js_section_between(
        js,
        "\nconst begin =",
        "\nstillness.addEventListener(",
        "begin()",
        "stillness listener",
    )?;
    if !begin_body.contains(
        "document.querySelectorAll(\".stage, #status .built, #status .unbuilt, #limits .steps, #blocks .tally\")",
    ) {
        return Err(
            "site/app.js begin() must observe all .stage containers in ResizeObserver".to_owned(),
        );
    }

    let focusin_body = js_section_between(
        js,
        "\ndocument.addEventListener(\"focusin\"",
        "\ndocument.addEventListener(\"focusout\"",
        "focusin listener",
        "focusout listener",
    )?;
    for needle in [
        "target.closest?.(\".live .steps > *\")",
        "!step.contains(document.activeElement)",
        "target.matches?.(\".live .stage\")",
        "layout.spans.find(",
        "section.classList.contains(\"off\")",
        "scrollY >= span.top - 1 && scrollY <= span.top + span.length + 1",
        "document.activeElement !== stage",
        "scrollTo({ top: current.top, behavior: \"instant\" });",
        "request();",
    ] {
        if !focusin_body.contains(needle) {
            return Err(format!(
                "site/app.js focusin listener is missing '{needle}'"
            ));
        }
    }

    let focusout_start = js
        .find("\ndocument.addEventListener(\"focusout\"")
        .ok_or("site/app.js is missing focusout listener")?;
    let focusout_tail = &js[focusout_start..];
    for needle in [
        "target.matches?.(\".live .stage\") && target !== relatedTarget",
        "syncStage(target, false)",
    ] {
        if !focusout_tail.contains(needle) {
            return Err(format!(
                "site/app.js focusout listener is missing '{needle}'"
            ));
        }
    }

    Ok(())
}

fn check_live_canvas_density_and_pace(js: &str) -> Result<(), String> {
    assert!(!js.is_empty());

    let sharpness_min = parse_js_positive_const(js, "SHARPNESS_MIN")?;
    if sharpness_min >= 1.0 {
        return Err(format!(
            "site/app.js SHARPNESS_MIN must be in (0, 1), got {sharpness_min}"
        ));
    }

    let paint_mark_body = js_section_between(
        js,
        "\nconst paintMark =",
        "\nconst viewOf =",
        "paintMark()",
        "viewOf()",
    )?;
    if !paint_mark_body.contains("sheet.width = Math.max(1, Math.min(4096, Math.ceil(width)));") {
        return Err("site/app.js paintMark() must clamp sheet.width to at least 1".to_owned());
    }

    let watch_pace_body = js_section_between(
        js,
        "\nconst watchPace =",
        "\nconst markPace =",
        "watchPace()",
        "markPace()",
    )?;
    if !watch_pace_body
        .contains("if (sharpness <= SHARPNESS_MIN) {\n    goStill();\n    return;\n  }")
    {
        return Err("site/app.js watchPace() must go still at minimum sharpness".to_owned());
    }
    if !watch_pace_body.contains("measure(Math.max(SHARPNESS_MIN, sharpness * 0.75));") {
        return Err("site/app.js watchPace() must request a bounded sharpness step".to_owned());
    }

    let measure_body = js_section_between(
        js,
        "\nconst measure =",
        "\nconst around = (",
        "measure()",
        "around()",
    )?;
    if measure_body.matches("sharpness = nextSharpness;").count() != 1 {
        return Err("site/app.js measure() must commit a sharpness step exactly once".to_owned());
    }
    let mut remaining = measure_body;
    for statement in [
        "const measure = (nextSharpness = sharpness) => {",
        "const width = innerWidth;",
        "const pixelRatio = Math.min(devicePixelRatio || 1, portrait ? 2.5 : 2);",
        "const clientHeight = canvas.clientHeight;",
        "const sizeAt = (scale) => {",
        "const density = Math.max(SHARPNESS_MIN, pixelRatio * scale);",
        "width: Math.max(1, Math.round(width * density))",
        "height: Math.max(1, Math.round(clientHeight * density))",
        "const next = sizeAt(nextSharpness);",
        "if (nextSharpness < sharpness) {",
        "const current = sizeAt(sharpness);",
        "if (next.width === current.width && next.height === current.height) return goStill();",
        "sharpness = nextSharpness;",
        "if (canvas.width !== next.width || canvas.height !== next.height)",
        "canvas.width = next.width;",
        "canvas.height = next.height;",
        "paintMark(forge, wordmark.getBoundingClientRect().width * next.density);",
    ] {
        let (_, rest) = remaining.split_once(statement).ok_or_else(|| {
            format!("site/app.js measure() is missing '{statement}' or runs it out of order")
        })?;
        remaining = rest;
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
    let rpc_methods = scrape_live_rpc_method_names();
    check_transport_and_status_parity(&html, &main_rs, &run_help(), &rpc_methods).unwrap();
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
fn site_typography_uses_rem_anchored_fluid_sizing() {
    let css = manifest_file("site/styles.css");
    check_text_resize_typography(&css).unwrap();
}

#[test]
fn site_typography_resize_checks_detect_drift() {
    let css = manifest_file("site/styles.css");
    check_text_resize_typography(&css).unwrap();

    for valid in [
        "h2 { font-size: clamp(2rem, 2vw + 1rem, 5rem); }",
        "h2 { font-size: clamp(2rem, calc(1rem + 2svw), 5rem); }",
        "p { font: 500 1.0625rem Archivo, sans-serif; }",
        "p { font: oblique 14deg 700 1.0625rem Archivo, sans-serif; }",
        "p { font: 500 100% 1.0625rem / 1.4 Archivo, sans-serif; }",
        "code { font: inherit !important; }",
    ] {
        let extended = format!("{css}\n{valid}");
        check_text_resize_typography(&extended).unwrap_or_else(|err| {
            panic!("rejected valid '{valid}': {err}");
        });
    }

    for extra in [
        "p { font-size: 16px; }",
        "p { FONT-SIZE: 16px !important; }",
        "p { font-size: 2 rem; }",
        "p { font-size: a€x; }",
        "p { font-size: !important; }",
        "p { font: 700 17px/1 Archivo, sans-serif; }",
        "p { font: 700 17px Archivo, sans-serif; }",
        "p { font: 500 16px / clamp(1rem, 1rem + 1vw, 2rem) sans-serif; }",
        "p { font: 500 calc(clamp(1rem, 1rem + 1vw, 2rem) + 4px) / 1.4 sans-serif; }",
        "p { font: 500 16px \"clamp(1rem, 1rem + 1vw, 2rem)\"; }",
        "p { font: 500 clamp(17px, 0.62vw + 13.2px, 26px) / 1.4 Archivo, sans-serif; }",
        "p { font: 500 1rem; }",
        "h2 { font-size: clamp(2rem, 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 1.5rem, 5rem); }",
        "h2 { font-size: clamp(2rem, 0rem + 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 0vw, 5rem); }",
        "h2 { font-size: clamp(2rem, -1rem + 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, -(1rem) + 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 0 * 1rem + 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem - 1rem + 4vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem - 2vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem+2vw, 5rem); }",
        "h2 { font-size: clamp(2rem, min(4.7vw, 8.8vh), 5rem); }",
        "h2 { font-size: clamp(2rem, max(0.01rem, 10vw), 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 3vh, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 3vmin, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 3vmax, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 3svmin, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 3dvb, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 12pt, 5rem); }",
        "h2 { font-size: clamp(2rem, 16px + 2vw, 5rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 2vw, 5.001rem); }",
        "h2 { font-size: clamp(3rem, 1rem + 2vw, 2rem); }",
        "h2 { font-size: clamp(2rem, 1rem + 2vw); }",
        "h2 { font-size: clamp(2rem, 1rem + 2vw, 5rem) extra; }",
        "h2 { font-size: 5vw; }",
        "h2 { font-size: 5vh; }",
        "main { h2 { font-size: 16px; } }",
        "h2 { @media (max-width: 759px) { font-size: 28px; } }",
        "@media (max-width: 759px) { h2 { font-size: 28px; } }",
        "@media (max-width: 759px) { dt { font-size: clamp(2.75rem, 16vw, 6rem); } }",
        "@media (max-width: 345px) { .top { font-size: 14px; } }",
        "@media (max-width: 759px) { @supports (display: grid) { body { font-size: 16px; } } }",
        "body { font-size: 1rem;",
    ] {
        let drifted = format!("{css}\n{extra}");
        assert!(
            check_text_resize_typography(&drifted).is_err(),
            "accepted {extra}"
        );
    }

    let deep_nesting = format!(
        "{css}\n{}{}{}",
        "@media all { ".repeat(CSS_NESTING_MAX + 1),
        ".unused { color: red; }",
        " }".repeat(CSS_NESTING_MAX + 1),
    );
    assert!(check_text_resize_typography(&deep_nesting).is_err());

    assert!(check_text_resize_typography("body { color: black; }").is_err());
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
        ("--edge: clamp(20px, 4.2vw, 72px);", "--edge: 32px;"),
        (
            "padding: clamp(84px, 13vh, 140px) var(--edge) clamp(20px, 3.4vh, 40px);",
            "padding: clamp(84px, 13vh, 140px) 12px clamp(20px, 3.4vh, 40px);",
        ),
        ("padding-top: max(74px, 5.63vw);", "padding-top: 5.63vw;"),
        ("padding-top: max(74px, 22.56vw);", "padding-top: 22.56vw;"),
        ("--bleed: min(32px, var(--edge));", "--bleed: 32px;"),
        ("padding: 5vh var(--bleed);", "padding: 5vh 32px;"),
        (
            "margin-left: calc(-1 * var(--bleed));",
            "margin-left: -32px;",
        ),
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
        ".still .hero .stage { padding-top: 5.63vw; }",
        ".still .hero .stage { PADDING-TOP: 5.63vw; }",
        ".still .hero .stage { padding: 5.63vw var(--edge) 12vh; }",
        ".still .hero .stage { padding-block-start: 5.63vw; }",
        ".still .hero .stage { @media (max-width: 345px) { padding-top: 5.63vw; } }",
        ".still #plug article:nth-child(2) { --bleed: 32px; }",
        ".still #plug article:nth-child(2) { --edge: 32px; }",
        ".still #plug article:nth-child(2) { padding: 5vh 32px; }",
        ".still #plug article:nth-child(2) { padding-left: 32px; }",
        ".still #plug article:nth-child(2) { padding-inline: 32px; }",
        ".still #plug article:nth-child(2) { margin: 0 0 0 -32px; }",
        ".still #plug article:nth-child(2) { margin-left: -32px; }",
        ".still #plug article:nth-child(2) { MARGIN-LEFT: -32px; }",
        ".still #plug article:nth-child(2) { margin-inline-start: -32px; }",
        ".still .stage { padding-left: 0; }",
        ".still .pin .stage { padding: 7vh 0; }",
        "@media (max-width: 1024px), (max-aspect-ratio: 120/100) { .still .hero .stage { padding-top: 5.63vw; } }",
        "@media (max-width: 1024px), (max-aspect-ratio: 120/100) { .still .pin .stage { padding: 7vh 0; } }",
        "@media (max-width: 1024px), (max-aspect-ratio: 120/100) { .still #plug article:nth-child(2) { padding: 5vh 32px; } }",
        "@media (max-width: 1024px), (max-aspect-ratio: 120/100) { .still #plug article:nth-child(2) { margin-left: -32px; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .still .hero .stage { padding-top: 22.56vw; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .still .hero .stage { padding: 22.56vw var(--edge) 12vh; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { @supports (padding: 0) { .still .hero .stage { padding-top: 22.56vw; } } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .still #plug article:nth-child(2) { padding: 5vh 32px; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .still #plug article:nth-child(2) { margin-left: -32px; } }",
        "@media (max-width: 345px) { .still .hero .stage { padding-top: 22.56vw; } }",
        "@media (max-width: 345px) { .still #plug article:nth-child(2) { --bleed: 32px; } }",
        "@media (max-width: 345px) { .still #plug article:nth-child(2) { margin-left: -32px; } }",
        "@media (max-width: 345px) { :root { --edge: 10px; } }",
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

    let deep_nesting = format!(
        "{css}\n{}{}{}",
        "@media all { ".repeat(CSS_NESTING_MAX + 1),
        ".unused { color: red; }",
        " }".repeat(CSS_NESTING_MAX + 1),
    );
    assert!(check_still_contrast_layout(&html, &deep_nesting).is_err());
}

#[test]
fn site_live_separates_text_and_chain() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    check_live_contrast_layout(&html, &css).unwrap();
}

#[test]
fn site_live_contrast_layout_detects_drift() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    check_live_contrast_layout(&html, &css).unwrap();

    for (from, to) in [
        ("<svg class=\"wordmark\"", "<svg"),
        ("<rect class=\"hole\"", "<rect"),
        ("<div class=\"lede\">", "<div>"),
        ("<div class=\"built\">", "<div>"),
        ("<div class=\"unbuilt\">", "<div>"),
        (
            "<section id=\"blocks\" class=\"pin long right\"",
            "<section id=\"blocks\" class=\"pin long\"",
        ),
        (
            "<section id=\"blocks\" class=\"pin long right\" data-field=\"blue\" data-heights=\"0:210000 0.26:210000 0.36:481824 0.62:481824 0.72:709632 1:709632\">\n  <div class=\"stage\">\n    <div class=\"steps\">",
            "<section id=\"blocks\" class=\"pin long right\" data-field=\"blue\" data-heights=\"0:210000 0.26:210000 0.36:481824 0.62:481824 0.72:709632 1:709632\">\n  <div class=\"stage\">\n    <div>",
        ),
        (
            "<div class=\"tally\">\n      <p class=\"mark\"><span data-step=\"0\">First halving</span>",
            "<div>\n      <p class=\"mark\"><span data-step=\"0\">First halving</span>",
        ),
        ("<dl class=\"steps\">", "<dl>"),
        ("<div class=\"inside\">", "<div>"),
        ("<footer>", "<div class=\"foot\">"),
    ] {
        let drifted = mutated(&html, from, to);
        assert!(
            check_live_contrast_layout(&drifted, &css).is_err(),
            "'{from}' to '{to}'"
        );
    }

    for (from, to) in [
        (
            ".live .hero { --wordmark: min(100%, 200svh - 480px); height: 170vh; }",
            ".live .hero { --wordmark: 100%; height: 170vh; }",
        ),
        (
            ".live .hero .wordmark { width: var(--wordmark); }",
            ".live .hero .wordmark { width: 100%; }",
        ),
        (
            ".live .lede { margin-top: auto; width: min(46%, 0.64 * var(--wordmark)); }",
            ".live .lede { margin-top: auto; width: 46%; }",
        ),
        (
            ".live .lede { margin-top: auto; width: min(46%, 0.64 * var(--wordmark)); }",
            ".live .lede { margin-top: auto; }",
        ),
        (".live .hero .wordmark { width: 100%; }", ""),
        (
            ".live .lede .lead { font-size: clamp(1.3125rem, 0.95rem + 1vw, 1.75rem); }",
            "",
        ),
        (".live .lede { font-size: 1.0625rem; }", ""),
        (".live .lede .lead { font-size: 1.3125rem; }", ""),
        (
            ".live .lede { width: 100%; max-width: 27em; }",
            ".live .lede { max-width: 27em; }",
        ),
        (
            ".live .lede { width: 100%; max-width: 27em; }",
            ".live .lede { width: 100%; }",
        ),
        (
            ".live .install .inside { min-height: 100vh; max-width: min(50vw, 1080px); }",
            ".live .install .inside { min-height: 100vh; }",
        ),
        (
            ".live .install .inside { min-height: 100vh; max-width: min(50vw, 1080px); }",
            ".live .install .inside { min-height: 100vh; max-width: 1100px; }",
        ),
        (
            ".live .install footer { max-width: min(50vw, 1080px); }",
            "",
        ),
        (
            ".live .install footer { max-width: min(50vw, 1080px); }",
            ".live .install footer { max-width: 1100px; }",
        ),
        (
            ".live .install .inside, .live .install footer { max-width: none; }",
            "",
        ),
        (".live .install { padding-top: 34svh; }", ""),
        (
            ".live #status .stage { justify-content: space-between; gap: 24px; }",
            ".live #status .stage { justify-content: space-between; }",
        ),
        (
            ".live #status .stage { justify-content: space-between; gap: 24px; }",
            ".live #status .stage { gap: 24px; }",
        ),
        (
            "#status .stage > div { max-width: min(62vw, 1080px); display: grid; gap: 16px; }",
            "#status .stage > div { max-width: 80vw; display: grid; gap: 16px; }",
        ),
        (
            ".live .right .steps > * { inset: 0 0 auto auto; width: min(46vw, 960px); }",
            ".live .right .steps > * { inset: 0 0 auto auto; width: 60vw; }",
        ),
        (
            ".live .steps > *, .live .right .steps > * { inset: 0 auto auto 0; width: 100%; }",
            ".live .steps > * { inset: 0 auto auto 0; width: 100%; }",
        ),
    ] {
        let drifted = mutated(&css, from, to);
        assert!(
            check_live_contrast_layout(&html, &drifted).is_err(),
            "'{from}' to '{to}'"
        );
    }

    for extra in [
        ".live .hero .wordmark { inline-size: 100%; }",
        ".live .lede { inline-size: 46%; }",
        ".live .lede { max-inline-size: 46%; }",
        "@media (max-height: 719px) { .live .lede { width: 46%; } }",
        "@media (max-height: 719px) { .live .hero { --wordmark: 100%; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live .hero { --wordmark: 100%; } }",
        "@media (max-height: 799px) { .live .lede .lead { font-size: 2.25rem; } }",
        "@media (max-height: 599px) { .live .lede .lead { font-size: 2.25rem; } }",
        "@media (max-height: 599px) { .live .lede { font-size: 1.625rem; } }",
        "@media (max-width: 1024px) { .live .hero .wordmark { width: 100%; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live .lede { width: 46%; } }",
        ".live .right .steps { background: var(--blue); }",
        ".live .right .steps { background-color: var(--blue); }",
        ".live .right .steps { background-image: linear-gradient(var(--blue), var(--blue)); }",
        ".live .right .steps > * { background: var(--blue); }",
        ".live .right .steps > * { background-color: var(--blue); }",
        ".live .right .steps > * { background-image: linear-gradient(var(--blue), var(--blue)); }",
        ".live .right .steps > * { inline-size: 60vw; }",
        "@media (max-width: 1024px) { .live .right .steps > * { width: 60vw; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live .right .steps > * { width: min(46vw, 960px); } }",
        ".live .install .inside { max-width: 1100px; }",
        ".live .install .inside { MAX-WIDTH: 1100px; }",
        ".live .install .inside { max-inline-size: 1100px; }",
        ".live .install .inside { background: var(--orange); }",
        ".live .install .inside { BACKGROUND: var(--orange); }",
        ".live .install .inside { background-color: var(--orange); }",
        ".live .install .inside { background-image: linear-gradient(var(--orange), var(--orange)); }",
        ".live .install footer { max-width: 1100px; }",
        ".live .install footer { max-inline-size: 1100px; }",
        ".live .install footer { background: var(--orange); }",
        ".live .install footer { background-color: var(--orange); }",
        ".live .install { padding: 0; }",
        ".live .install { padding-block-start: 0; }",
        ".live .home { background-color: transparent; }",
        ".live .top nav { background-color: transparent; }",
        ".live #status .stage { row-gap: 0; }",
        ".live #status .stage { GAP: 0; }",
        ".live #status .stage > div { background: var(--blue); }",
        ".live #status .stage > div { BACKGROUND-COLOR: var(--blue); }",
        "#status .stage > div { max-inline-size: 90vw; }",
        "@media (max-width: 1024px) { .live .install .inside { max-width: 100%; } }",
        "@media (max-width: 1024px) { .live .install footer { max-width: 100%; } }",
        "@media (max-height: 719px) { .live #status .stage { gap: 0; } }",
        "@media (max-width: 345px) { .live .install { padding-top: 0; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live .install .inside { max-width: min(50vw, 1100px); } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live .install footer { max-width: min(50vw, 1100px); } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live .install .inside { background: var(--orange); } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live .install footer { background-color: var(--orange); } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live #status .stage > div { background-color: var(--blue); } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { @supports (gap: 1px) { .live .install .inside { max-width: 50vw; } } }",
        ".live .install .inside { @media all { max-width: 100%; } }",
        ".live .install footer { @media all { max-width: 100%; } }",
    ] {
        let overridden = format!("{css}\n{extra}");
        assert!(
            check_live_contrast_layout(&html, &overridden).is_err(),
            "{extra}"
        );
    }

    let too_many_blocks = format!(
        "{css}\n{}",
        ".unused { color: red; }\n".repeat(CSS_BLOCKS_MAX)
    );
    assert!(check_live_contrast_layout(&html, &too_many_blocks).is_err());

    let deep_nesting = format!(
        "{css}\n{}{}{}",
        "@media all { ".repeat(CSS_NESTING_MAX + 1),
        ".unused { color: red; }",
        " }".repeat(CSS_NESTING_MAX + 1),
    );
    assert!(check_live_contrast_layout(&html, &deep_nesting).is_err());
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
        ("<h2>Five dependencies", "<h2>Two dependencies"),
        ("Five direct crates", "Four direct crates"),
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
    let rpc_methods = scrape_live_rpc_method_names();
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
        assert!(check_transport_and_status_parity(&html, &stale, &help, &rpc_methods).is_err());
    }
    for flag in [
        "--txindex",
        "--listen",
        "--rpc",
        "--electrum",
        "--electrumindex",
        "--prune",
        "--zmqpubrawblock",
    ] {
        let unlisted = replace_help_option_flag(&help, flag);
        assert!(
            check_transport_and_status_parity(&html, &main_rs, &unlisted, &rpc_methods).is_err(),
            "{flag}"
        );
    }
    for rpc in ["getblocktemplate", "loadtxoutset", "dumptxoutset"] {
        let mut missing_rpc = rpc_methods.clone();
        assert!(missing_rpc.remove(rpc));
        assert!(
            check_transport_and_status_parity(&html, &main_rs, &help, &missing_rpc).is_err(),
            "{rpc}"
        );
    }
    let descriptor_wallet = mutated(&html, "No wallet yet.", "No descriptor wallet yet.");
    check_transport_and_status_parity(&descriptor_wallet, &main_rs, &help, &rpc_methods).unwrap();
    for (from, to) in [
        ("Encrypted connections", "Plain connections"),
        ("inbound P2P connections", "outbound-only peers"),
        ("pruning", "archival storage"),
        ("AssumeUTXO snapshots", "full sync only"),
        ("mining block templates", "header relay"),
        ("Electrum 1.4", "custom index"),
        ("ZMQ notifications", "webhooks"),
        ("JSON-RPC", "REST"),
        ("No wallet yet.", "No wallet yet, no UTXO Coin Forest."),
        ("No wallet yet.", "No wallet yet, no Tor."),
        ("No wallet yet.", "No wallet yet, no incoming peers."),
        ("No wallet yet.", "No wallet yet, no inbound P2P."),
        ("No wallet yet.", "No wallet yet, no block templates."),
        ("No wallet yet.", "No wallet yet, no Electrum."),
        ("No wallet yet.", "No wallet yet, no ZMQ."),
        ("No wallet yet.", "No wallet yet, no pruning."),
        ("No wallet yet.", "No wallet yet, no AssumeUTXO."),
    ] {
        let stale = mutated(&html, from, to);
        assert!(
            check_transport_and_status_parity(&stale, &main_rs, &help, &rpc_methods).is_err(),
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

#[test]
fn site_live_stages_are_focusable_on_overflow() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    let js = manifest_file("site/app.js");
    check_live_stage_focusability(&html, &css, &js).unwrap();
}

#[test]
fn site_live_stage_focusability_detects_drift() {
    let html = manifest_file("site/index.html");
    let css = manifest_file("site/styles.css");
    let js = manifest_file("site/app.js");
    check_live_stage_focusability(&html, &css, &js).unwrap();

    for (from, to) in [
        ("<h2>Everything has a limit</h2>", "<h2></h2>"),
        ("<h2>One bad link</h2>", "<h3>One bad link</h3>"),
    ] {
        let drifted = mutated(&html, from, to);
        assert!(
            check_live_stage_focusability(&drifted, &css, &js).is_err(),
            "html '{from}' to '{to}'"
        );
    }

    for (from, to) in [
        (".live #status .stage { padding-top: 64px; }", ""),
        (
            ".live #status .stage { padding-top: 64px; }",
            ".live #status .stage { padding-top: 96px; }",
        ),
    ] {
        let drifted = mutated(&css, from, to);
        assert!(
            check_live_stage_focusability(&html, &drifted, &js).is_err(),
            "css '{from}' to '{to}'"
        );
    }

    for (from, to) in [
        (
            "document.querySelectorAll(\".stage\")",
            "document.querySelectorAll(\"#status .stage\")",
        ),
        ("!root.classList.contains(\"live\")", "false"),
        ("stage.scrollHeight > stage.clientHeight + 1", "false"),
        ("stage.scrollWidth > stage.clientWidth + 1", "false"),
        ("stage.querySelector(\".steps > .now h2\")", "null"),
        ("stage.querySelector(\"h1, h2\")", "null"),
        ("document.activeElement === stage", "false"),
        ("stage.setAttribute(\"tabindex\", \"0\")", ""),
        ("stage.setAttribute(\"role\", \"region\")", ""),
        ("stage.setAttribute(\"aria-label\", label)", ""),
        (
            "stage.setAttribute(\"tabindex\", \"0\");\n    const label = stageLabel(stage);\n    if (label) {\n      stage.setAttribute(\"role\", \"region\");",
            "stage.setAttribute(\"tabindex\", \"0\");\n    stage.setAttribute(\"role\", \"region\");\n    const label = stageLabel(stage);\n    if (label) {",
        ),
        (
            "} else {\n      stage.removeAttribute(\"role\");",
            "} else {",
        ),
        ("stage.removeAttribute(\"tabindex\")", ""),
        ("stage.removeAttribute(\"role\")", ""),
        ("stage.removeAttribute(\"aria-label\")", ""),
        ("stages.forEach(clearStage)", ""),
        ("syncStages();", ""),
        ("group.closest(\".stage\")", "null"),
        ("syncStage(stage)", ""),
        ("if (stage) syncStage(stage);", ""),
        (
            "document.querySelectorAll(\".stage, #status .built, #status .unbuilt, #limits .steps, #blocks .tally\")",
            "document.querySelectorAll(\"#status .stage, #status .built, #status .unbuilt, #limits .steps, #blocks .tally\")",
        ),
        ("target.closest?.(\".live .steps > *\")", "null"),
        ("!step.contains(document.activeElement)", "false"),
        ("target.matches?.(\".live .stage\")", "false"),
        (
            "scrollY >= span.top - 1 && scrollY <= span.top + span.length + 1",
            "scrollY >= span.top && scrollY <= span.top + span.length",
        ),
        ("document.activeElement !== stage", "false"),
        (
            "document.addEventListener(\"focusout\"",
            "document.addEventListener(\"blur\"",
        ),
        ("target !== relatedTarget", "true"),
        ("syncStage(target, false)", ""),
        (
            "scrollTo({ top: current.top, behavior: \"instant\" });",
            "scrollTo({ top: current.top, behavior: \"smooth\" });",
        ),
    ] {
        let drifted = mutated(&js, from, to);
        assert!(
            check_live_stage_focusability(&html, &css, &drifted).is_err(),
            "js '{from}' to '{to}'"
        );
    }
}

#[test]
fn site_live_blocks_clamps_chain_radius() {
    let js = manifest_file("site/app.js");
    check_live_blocks_chain_clearance(&js).unwrap();
}

#[test]
fn site_live_blocks_chain_clearance_detects_drift() {
    let js = manifest_file("site/app.js");
    check_live_blocks_chain_clearance(&js).unwrap();

    for (from, to) in [
        ("const BLOCKS_GAP = 16;", ""),
        ("const BLOCKS_GAP = 16;", "const BLOCKS_GAP = 0;"),
        ("const BLOCKS_GAP = 16;", "const BLOCKS_GAP = -4;"),
        ("const BLOCKS_R_MIN = 0.022;", ""),
        ("const BLOCKS_R_MIN = 0.022;", "const BLOCKS_R_MIN = 0;"),
        ("pull: 52, clearRight: 1", "pull: 52"),
        ("pull: 62, clearRight: 1", "pull: 62"),
        ("pull: 73, clearRight: 1", "pull: 73"),
        (
            "    { at: 1, x: -0.62, y: 0, r: 0.15, tilt: -10, roll: -14, twist: 440, pull: 73, clearRight: 1 },",
            "    { at: 0.8, x: -0.62, y: 0, r: 0.15, tilt: -10, roll: -14, twist: 440, pull: 73, clearRight: 1 },\n    { at: 1, x: -0.62, y: 0, r: 0.15, tilt: -10, roll: -14, twist: 440, pull: 73 },",
        ),
        (
            "\"#blocks .steps > *, #blocks .tally\"",
            "\"#blocks .steps > *\"",
        ),
        ("if (!elements.length) return null;", ""),
        ("getBoundingClientRect().left", "offsetLeft"),
        ("Number.isFinite(left)", "true"),
        ("cosRoll <= 0 || cosTilt <= 0 || canvasHeight <= 0", "false"),
        ("Math.tan(roll)", "0"),
        ("Math.tan(tilt)", "0"),
        ("CAMERA * cosRoll", "cosRoll"),
        ("radialAvail <= 0 || scaleW <= 0", "radialAvail <= 0"),
        (
            "Math.hypot((CAMERA * scaleW) / cosRoll + radialAvail * tanRoll * tanTilt, radialAvail / cosTilt)",
            "CAMERA",
        ),
        (
            "const textLeft = portrait ? null : blocksTextLeft();",
            "const textLeft = portrait ? 0 : blocksTextLeft();",
        ),
        ("if (key.clearRight && textLeft !== null)", "if (false)"),
        (
            "key.r = Math.min(key.r, Math.max(BLOCKS_R_MIN, maxBlockR))",
            "key.r = key.r",
        ),
        (
            ".stage, #status .built, #status .unbuilt, #limits .steps, #blocks .tally",
            ".stage, #status .built, #status .unbuilt, #limits .steps",
        ),
    ] {
        let drifted = mutated(&js, from, to);
        assert!(
            check_live_blocks_chain_clearance(&drifted).is_err(),
            "js '{from}' to '{to}'"
        );
    }
}

#[test]
fn site_live_canvas_density_scales_sub_1x_and_fast_falls_back() {
    let js = manifest_file("site/app.js");
    check_live_canvas_density_and_pace(&js).unwrap();
}

#[test]
fn site_live_canvas_density_and_pace_detects_drift() {
    let js = manifest_file("site/app.js");
    check_live_canvas_density_and_pace(&js).unwrap();

    for (from, to) in [
        ("const SHARPNESS_MIN = 0.4;", ""),
        ("const SHARPNESS_MIN = 0.4;", "const SHARPNESS_MIN = 0;"),
        ("const SHARPNESS_MIN = 0.4;", "const SHARPNESS_MIN = 1;"),
        (
            "sheet.width = Math.max(1, Math.min(4096, Math.ceil(width)));",
            "sheet.width = Math.min(4096, Math.ceil(width));",
        ),
        (
            "Math.max(SHARPNESS_MIN, pixelRatio * scale)",
            "Math.max(1, pixelRatio * scale)",
        ),
        (
            "Math.max(1, Math.round(width * density))",
            "Math.round(width * density)",
        ),
        (
            "Math.max(1, Math.round(clientHeight * density))",
            "Math.round(clientHeight * density)",
        ),
        ("if (sharpness <= SHARPNESS_MIN)", "if (false)"),
        ("goStill();\n    return;", "return;"),
        (
            "measure(Math.max(SHARPNESS_MIN, sharpness * 0.75));",
            "measure();",
        ),
        ("nextSharpness = sharpness", "nextSharpness = 1"),
        (
            "if (nextSharpness < sharpness)",
            "if (nextSharpness <= sharpness)",
        ),
        (
            "const current = sizeAt(sharpness);",
            "const current = canvas;",
        ),
        (
            "const next = sizeAt(nextSharpness);",
            "const next = sizeAt(sharpness);",
        ),
        (
            "const current = sizeAt(sharpness);",
            "sharpness = nextSharpness;\n    const current = sizeAt(sharpness);",
        ),
        (
            "next.width === current.width &&",
            "next.width === current.width ||",
        ),
        ("return goStill();", "return;"),
        ("sharpness = nextSharpness;", ""),
        ("width * next.density", "width"),
    ] {
        let drifted = mutated(&js, from, to);
        assert!(
            check_live_canvas_density_and_pace(&drifted).is_err(),
            "js '{from}' to '{to}'"
        );
    }
}

fn check_no_smooth_scroll_behavior(css: &str) -> Result<(), String> {
    assert!(!css.is_empty());

    scan_live_css_declarations(css, |_scope, selector_list, name, value| {
        if !css_property_matches(name, "scroll-behavior") {
            return Ok(());
        }
        if !value.is_empty() {
            let keyword = strip_css_important(value);
            if !keyword.is_empty()
                && (keyword.eq_ignore_ascii_case("auto") || is_css_wide_keyword(keyword))
            {
                return Ok(());
            }
        }
        Err(format!(
            "site/styles.css {selector_list} scroll-behavior must be 'auto' or a CSS-wide keyword, got '{value}'"
        ))
    })
}

#[test]
fn site_css_disallows_smooth_scroll_behavior() {
    let css = manifest_file("site/styles.css");
    check_no_smooth_scroll_behavior(&css).unwrap();
}

#[test]
fn site_css_smooth_scroll_behavior_detects_drift() {
    for css in [
        ".live { scroll-behavior: smooth; }",
        "html { scroll-behavior: smooth; }",
        "@media (min-width: 1px) { .live { scroll-behavior: smooth; } }",
        "@media (max-width: 759px), (max-aspect-ratio: 86/100) { .live { scroll-behavior: smooth; } }",
        ".live { SCROLL-BEHAVIOR: SMOOTH !important; }",
        "html { scroll-behavior: smooth!important; }",
        ".live { --motion: smooth; scroll-behavior: var(--motion); }",
        "html { scroll-behavior: var(--motion, smooth); }",
        "html { scroll-behavior: ; }",
        "html { scroll-behavior: !important; }",
        "html { scroll-behavior: auto !invalid; }",
    ] {
        assert!(
            check_no_smooth_scroll_behavior(css).is_err(),
            "expected scroll-behavior drift detection for '{css}'"
        );
    }

    check_no_smooth_scroll_behavior(".live { scroll-behavior: auto; }").unwrap();
    check_no_smooth_scroll_behavior("html { SCROLL-BEHAVIOR: AUTO !IMPORTANT; }").unwrap();
    check_no_smooth_scroll_behavior(":root { --motion: smooth; scroll-behavior: initial; }")
        .unwrap();
}
